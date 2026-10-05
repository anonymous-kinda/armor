"""
Active Directory security group membership operations.

Single responsibility: resolve group DNs, read group rosters, and add/remove
computers from groups. Independent of computer/VIP lookup - depends only on
an LdapQueryExecutor for the underlying LDAP/COM work, so it can be
constructed and used entirely on its own, e.g.:

    executor = LdapQueryExecutor()
    groups = ADGroupService(executor)
    groups.add_to_group(computer_dn, group_dn)
"""
import logging
from typing import Dict, List, Optional

try:
    import win32com.client
except ImportError:
    pass

from src.services.ldap_query_executor import LdapQueryExecutor

logger = logging.getLogger(__name__)

# ADSI/COM HRESULTs that mean "the change you asked for was already true".
# IADsGroup::Add on a computer that is already in the group, and Remove on one
# that isn't in it, both leave AD in exactly the state the caller wanted - so
# they are logged and reported as success rather than as failed actions the
# pipeline would then re-plan on every subsequent run. Which of the equivalent
# Win32 codes ADSI picks depends on the object/provider path taken, so match
# any of them (HRESULT = 0x80070000 | win32 error code).
_ERROR_OBJECT_ALREADY_EXISTS = 0x80071392  # 5010 - what an add of an existing member raises in practice
_ERROR_MEMBER_IN_GROUP = 0x80070528        # 1320
_ERROR_MEMBER_IN_ALIAS = 0x80070562        # 1378
_ERROR_MEMBER_NOT_IN_GROUP = 0x80070529    # 1321
_ERROR_MEMBER_NOT_IN_ALIAS = 0x80070561    # 1377
_ERROR_NO_SUCH_MEMBER = 0x8007056B         # 1387

_ADD_ALREADY_DONE_CODES = frozenset(
    (_ERROR_OBJECT_ALREADY_EXISTS, _ERROR_MEMBER_IN_GROUP, _ERROR_MEMBER_IN_ALIAS)
)
_REMOVE_ALREADY_DONE_CODES = frozenset(
    (_ERROR_MEMBER_NOT_IN_GROUP, _ERROR_MEMBER_NOT_IN_ALIAS, _ERROR_NO_SUCH_MEMBER)
)


def _com_error_code(exc: Exception) -> Optional[int]:
    """
    Pull the provider-level HRESULT out of a pywin32 com_error.

    A com_error's args are (hresult, description, excepinfo, argerror). When the
    call went through IDispatch - everything ADSI does - hresult is the generic
    DISP_E_EXCEPTION (0x80020009, "Exception occurred") and the code that
    actually says what went wrong is excepinfo[5]. That is why these errors print
    as -2147352567 with the real story buried in the inner tuple, e.g.
    (-2147352567, 'Exception occurred', (0, None, None, None, 0, -2147019886), None)
    where -2147019886 is 0x80071392, ERROR_OBJECT_ALREADY_EXISTS.

    Returns the code as an unsigned 32-bit int, or None if this isn't a com_error.
    """
    args = getattr(exc, "args", ()) or ()
    code = args[0] if args else None
    excepinfo = args[2] if len(args) > 2 else None
    if isinstance(excepinfo, (tuple, list)) and len(excepinfo) > 5 and excepinfo[5]:
        code = excepinfo[5]
    if not isinstance(code, int):
        return None
    return code & 0xFFFFFFFF


def _com_code_str(exc: Exception) -> str:
    """Human-readable HRESULT for log lines ('0x80071392', or '<non-COM>')."""
    code = _com_error_code(exc)
    return f"0x{code:08X}" if code is not None else "<non-COM>"


class ADGroupService:
    """Manages AD security group membership: lookup, rosters, add/remove."""

    def __init__(self, executor: LdapQueryExecutor):
        self._executor = executor
        self._group_membership_cache: Dict[str, List[str]] = {}
        self._group_dn_cache: Dict[str, str] = {}

    def get_group_members(self, group_name: str) -> List[str]:
        """
        Get members of an AD security group (recursive).

        Args:
            group_name: Name or DN of the group

        Returns:
            List of computer names in the group
        """
        # Check cache
        if group_name in self._group_membership_cache:
            return self._group_membership_cache[group_name]

        logger.info("Querying AD group membership: %s", group_name)
        logger.debug(f"Retrieving members for group {group_name} using recursive LDAP filter.")

        # First, find the group
        ldap_filter = f"(&(objectClass=group)(|(name={group_name})(cn={group_name})))"

        try:
            # Only the DN is used - the roster itself comes from the recursive
            # filter below. Asking for `member` here would also be quietly
            # truncated at AD's MaxValRange (1500 values per attribute).
            results = self._executor.execute_query(ldap_filter, ['distinguishedName'])

            if not results:
                logger.warning("AD group not found: %s", group_name)
                return []

            group_dn = results[0].get('distinguishedName', '')

            # Now query for all computers that are members (recursive via LDAP_MATCHING_RULE_IN_CHAIN)
            # OID 1.2.840.113556.1.4.1941 = LDAP_MATCHING_RULE_IN_CHAIN (recursive)
            member_filter = f"(&(objectClass=computer)(memberOf:1.2.840.113556.1.4.1941:={group_dn}))"

            member_results = self._executor.execute_query(member_filter, ['name'])

            members = [r.get('name', '') for r in member_results if r.get('name')]

            self._group_membership_cache[group_name] = members
            logger.info("Group membership retrieved for %s: %d members", group_name, len(members))
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(f"Members of {group_name}: {members}")

            return members

        except Exception as e:
            # Deliberately re-raised rather than degraded to []. QuarantineReconciler
            # treats these rosters as ground truth and diffs against them: an empty
            # roster is indistinguishable from "this group really has no members", so
            # swallowing the error makes it plan an ADD for every target host (AD then
            # rejects the ones already in the group with ERROR_OBJECT_ALREADY_EXISTS)
            # and zero REMOVEs, silently releasing nothing. Failing the run is the
            # safer outcome than reconciling against a roster known to be wrong.
            logger.error("Failed to get group members for %s: %s", group_name, str(e), exc_info=True)
            raise

    def get_group_dn(self, group_name: str) -> Optional[str]:
        """
        Resolve a group name to its Distinguished Name (DN). Cached: there are
        only ever a handful of distinct security groups per region, but this
        is called once per quarantine/release action in Phase 6 - uncached,
        that's a redundant full LDAP round-trip (COM init + a new ADODB
        connection) per action to resolve the same DN over and over.

        Args:
            group_name: Name (CN or sAMAccountName) of the group

        Returns:
            DN of the group or None if not found
        """
        if group_name in self._group_dn_cache:
            return self._group_dn_cache[group_name]

        ldap_filter = f"(&(objectClass=group)(|(name={group_name})(cn={group_name})(sAMAccountName={group_name})))"
        try:
            results = self._executor.execute_query(ldap_filter, ['distinguishedName'])
            if results:
                dn = results[0].get('distinguishedName')
                if dn:
                    self._group_dn_cache[group_name] = dn
                return dn
            # Not found: don't cache - a transient AD hiccup or ordering issue
            # shouldn't stick a permanent miss for the rest of this run
            # (matches get_group_members' behavior of not negative-caching).
            return None
        except Exception as e:
            logger.error("Failed to resolve Group DN for %s: %s", group_name, str(e), exc_info=True)
            return None

    def add_to_group(self, computer_dn: str, group_dn: str) -> bool:
        """
        Add a computer to a security group.

        Args:
            computer_dn: Distinguished name of the computer
            group_dn: Distinguished name of the group

        Returns:
            True if successful, False otherwise
        """
        if not computer_dn or not group_dn:
            logger.error('Computer DN and Group DN are required')
            return False

        logger.info("Adding computer %s to group %s", computer_dn, group_dn)

        self._executor.init_com()
        group = None
        try:
            group = win32com.client.GetObject(f"LDAP://{group_dn}")
            group.Add(f"LDAP://{computer_dn}")

            self._invalidate_cache_for_group(group_dn)

            logger.info("Successfully added %s to group %s", computer_dn, group_dn)
            return True

        except Exception as e:
            if _com_error_code(e) in _ADD_ALREADY_DONE_CODES:
                logger.warning("Computer %s is already a member of group %s - treating as success",
                               computer_dn, group_dn)
                self._invalidate_cache_for_group(group_dn)
                return True
            logger.error("Failed to add computer %s to group %s: %s (%s)",
                         computer_dn, group_dn, str(e), _com_code_str(e), exc_info=True)
            return False
        finally:
            # Drop this thread's reference to the ADSI group object before
            # CoUninitialize() below - see LdapQueryExecutor.execute_query
            # for why leaving a local COM reference outstanding across
            # CoUninitialize is the pattern behind these COM issues.
            group = None
            self._executor.uninit_com()

    def remove_from_group(self, computer_dn: str, group_dn: str) -> bool:
        """
        Remove a computer from a security group.

        Args:
            computer_dn: Distinguished name of the computer
            group_dn: Distinguished name of the group

        Returns:
            True if successful, False otherwise
        """
        if not computer_dn or not group_dn:
            logger.error('Computer DN and Group DN are required')
            return False

        logger.info("Removing computer %s from group %s", computer_dn, group_dn)

        self._executor.init_com()
        group = None
        try:
            group = win32com.client.GetObject(f"LDAP://{group_dn}")
            group.Remove(f"LDAP://{computer_dn}")

            self._invalidate_cache_for_group(group_dn)

            logger.info("Successfully removed %s from group %s", computer_dn, group_dn)
            return True

        except Exception as e:
            if _com_error_code(e) in _REMOVE_ALREADY_DONE_CODES:
                logger.warning("Computer %s is not a member of group %s - treating as success",
                               computer_dn, group_dn)
                self._invalidate_cache_for_group(group_dn)
                return True
            logger.error("Failed to remove computer %s from group %s: %s (%s)",
                         computer_dn, group_dn, str(e), _com_code_str(e), exc_info=True)
            return False
        finally:
            # Drop this thread's reference to the ADSI group object before
            # CoUninitialize() below - see LdapQueryExecutor.execute_query
            # for why leaving a local COM reference outstanding across
            # CoUninitialize is the pattern behind these COM issues.
            group = None
            self._executor.uninit_com()

    def _invalidate_cache_for_group(self, group_dn: str) -> None:
        for key in list(self._group_membership_cache.keys()):
            if key.lower() in group_dn.lower():
                del self._group_membership_cache[key]

    def clear_cache(self) -> None:
        """Clear the group membership and group DN caches."""
        self._group_membership_cache.clear()
        self._group_dn_cache.clear()
