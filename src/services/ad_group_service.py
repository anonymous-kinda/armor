"""
Active Directory security group membership operations.

Single responsibility: resolve group DNs, read group rosters, and add/remove
computers from groups. Independent of computer/VIP lookup - depends only on
an LdapQueryExecutor for the underlying LDAP/COM work, so it can be
constructed and used entirely on its own, e.g.:

    executor = LdapQueryExecutor()
    groups = ADGroupService(executor)
    groups.add_to_group(computer_dn, group_dn)

Every ADsPath comes from the executor (LdapQueryExecutor.adspath), so when the
executor is pinned to a domain controller the writes land on the same DC every
read in the run used. A removal that AD answers with a "not a member" code is
never taken at its word: it is verified by name on that DC, and the answer is a
RemoveResult rather than a bool.
"""
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

try:
    import win32com.client
except ImportError:
    pass

from src.models.group_membership import (
    RemoveOutcome,
    RemoveResult,
    REMOVE_FAILURE_AD_ERROR,
    REMOVE_FAILURE_IDENTITY_MISMATCH,
    REMOVE_FAILURE_MISSING_DN,
    REMOVE_FAILURE_NESTED_MEMBERSHIP,
    REMOVE_FAILURE_STILL_MEMBER,
    REMOVE_FAILURE_VERIFICATION_FAILED,
)
from src.services.ldap_query_executor import (
    AdsiExtendedError,
    LdapQueryExecutor,
    escape_filter_value,
    read_adsi_extended_error,
)

logger = logging.getLogger(__name__)

# ADSI/COM HRESULTs that mean "the change you asked for was already true".
# IADsGroup::Add on a computer that is already in the group leaves AD in exactly
# the state the caller wanted, so it is logged and reported as success rather than
# as a failed action the pipeline would then re-plan on every subsequent run.
# Which of the equivalent Win32 codes ADSI picks depends on the object/provider
# path taken, so match any of them (HRESULT = 0x80070000 | win32 error code).
_ERROR_OBJECT_ALREADY_EXISTS = 0x80071392  # 5010 - what an add of an existing member raises in practice
_ERROR_MEMBER_IN_GROUP = 0x80070528        # 1320
_ERROR_MEMBER_IN_ALIAS = 0x80070562        # 1378

_ADD_ALREADY_DONE_CODES = frozenset(
    (_ERROR_OBJECT_ALREADY_EXISTS, _ERROR_MEMBER_IN_GROUP, _ERROR_MEMBER_IN_ALIAS)
)

# The remove side is NOT symmetric with the add side: these codes only MAY mean
# "not a member", so a removal that raises one is always verified on the pinned
# DC and never trusted.
#   0x80072035 is LDAP 53 (unwillingToPerform). Through ADSI's LDAP provider it is
#   what IADsGroup.Remove returns for a DN that is not a direct member on the DC
#   that took the write - ADsGetLastError reads "00000561: SvcErr ... problem 5003
#   (WILL_NOT_PERFORM)", 0x561 being ERROR_MEMBER_NOT_IN_ALIAS - the twin of the
#   add side's 0x80071392. But it is a GENERIC code (a real policy refusal looks
#   the same), which is exactly why it cannot be believed on its own.
#   The three NetAPI codes are what older providers returned; same treatment.
_LDAP_UNWILLING_TO_PERFORM = 0x80072035
_ERROR_MEMBER_NOT_IN_GROUP = 0x80070529    # 1321
_ERROR_MEMBER_NOT_IN_ALIAS = 0x80070561    # 1377
_ERROR_NO_SUCH_MEMBER = 0x8007056B         # 1387

_REMOVE_NOT_A_MEMBER_CODES = frozenset(
    (_LDAP_UNWILLING_TO_PERFORM, _ERROR_MEMBER_NOT_IN_GROUP,
     _ERROR_MEMBER_NOT_IN_ALIAS, _ERROR_NO_SUCH_MEMBER)
)

# LDAP_MATCHING_RULE_IN_CHAIN: memberOf walked recursively through nested groups.
_IN_CHAIN = "1.2.840.113556.1.4.1941"

_ADSI_METHOD = {"add": "Add", "remove": "Remove"}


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


def _rdn_value(dn: str) -> str:
    r"""Value of a DN's first RDN, honouring backslash escapes ("CN=a\,b,OU=x" -> "a,b")."""
    value: List[str] = []
    seen_equals = False
    i = 0
    while i < len(dn):
        char = dn[i]
        if char == "\\" and i + 1 < len(dn):
            pair = dn[i + 1:i + 3]
            if len(pair) == 2 and all(c in "0123456789abcdefABCDEF" for c in pair):
                escaped, i = chr(int(pair, 16)), i + 3
            else:
                escaped, i = dn[i + 1], i + 2
            if seen_equals:
                value.append(escaped)
            continue
        if char == ",":
            break
        if seen_equals:
            value.append(char)
        elif char == "=":
            seen_equals = True
        i += 1
    return "".join(value)


@dataclass(frozen=True)
class _Attempt:
    """What one IADsGroup Add/Remove did. error is None on success."""
    error: Optional[Exception]
    code: Optional[int]
    extended: Optional[AdsiExtendedError]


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
            member_filter = f"(&(objectClass=computer)(memberOf:{_IN_CHAIN}:={group_dn}))"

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
            True if successful (including already a member), False otherwise
        """
        fields = self._log_fields("add", computer_dn, group_dn)
        if not computer_dn or not group_dn:
            logger.error("Computer DN and Group DN are required", extra=fields)
            return False

        logger.info("Adding computer to group", extra=fields)

        attempt = self._modify_membership("add", computer_dn, group_dn)
        fields = self._log_fields("add", computer_dn, group_dn)  # the DC is pinned by now

        if attempt.error is None:
            self._invalidate_cache_for_group(group_dn)
            logger.info("Successfully added computer to group", extra=fields)
            return True

        diagnosis = self._diagnosis(attempt)
        if attempt.code in _ADD_ALREADY_DONE_CODES:
            logger.warning("Computer is already a member of group - treating as success",
                           extra={**fields, **diagnosis})
            self._invalidate_cache_for_group(group_dn)
            return True

        logger.error("Failed to add computer to group", extra={**fields, **diagnosis},
                     exc_info=attempt.error)
        return False

    def remove_from_group(self, computer_dn: str, group_dn: str,
                          member_name: Optional[str] = None) -> RemoveResult:
        """
        Remove a computer from a security group.

        A "not a member" answer from AD is not believed: it is checked on the
        pinned DC by name, and only a verified absence is success.

        Args:
            computer_dn: Distinguished name of the computer
            group_dn: Distinguished name of the group
            member_name: The reconciler's join key for the host, used for the
                verification query; defaults to the DN's own first RDN value

        Returns:
            RemoveResult - REMOVED, ALREADY_ABSENT (verified), or a falsy FAILED
            carrying why and what the DC said
        """
        fields = self._log_fields("remove", computer_dn, group_dn)
        if not computer_dn or not group_dn:
            logger.error("Computer DN and Group DN are required", extra=fields)
            return RemoveResult(RemoveOutcome.FAILED, failure_reason=REMOVE_FAILURE_MISSING_DN)

        logger.info("Removing computer from group", extra=fields)

        attempt = self._modify_membership("remove", computer_dn, group_dn)
        fields = self._log_fields("remove", computer_dn, group_dn)  # the DC is pinned by now
        dc = fields["domain_controller"]

        if attempt.error is None:
            self._invalidate_cache_for_group(group_dn)
            logger.info("Successfully removed computer from group", extra=fields)
            return RemoveResult(RemoveOutcome.REMOVED, domain_controller=dc)

        diagnosis = self._diagnosis(attempt)
        result_fields = dict(
            domain_controller=dc,
            hresult=diagnosis["hresult"],
            extended_error=diagnosis["extended_error"],
            extended_error_code=diagnosis["extended_error_code"],
        )
        failure_reason = REMOVE_FAILURE_AD_ERROR
        member_dns: Tuple[str, ...] = ()
        verification_error = ""
        name = member_name or _rdn_value(computer_dn)

        if attempt.code in _REMOVE_NOT_A_MEMBER_CODES:
            # Outside the COM window above: the verification is a query of its own.
            try:
                failure_reason, member_dns = self._verify_not_member(computer_dn, group_dn, name)
            except Exception as verify_exc:
                # "Couldn't ask" is never "not a member".
                failure_reason = REMOVE_FAILURE_VERIFICATION_FAILED
                verification_error = str(verify_exc)
            if not failure_reason:
                self._invalidate_cache_for_group(group_dn)
                logger.warning("Computer is not a member of group (verified) - treating as success",
                               extra={**fields, **diagnosis, "member_name": name})
                return RemoveResult(RemoveOutcome.ALREADY_ABSENT, **result_fields)

        logger.error("Failed to remove computer from group",
                     extra={**fields, **diagnosis, "member_name": name,
                            "failure_reason": failure_reason, "member_dns": list(member_dns),
                            "verification_error": verification_error},
                     exc_info=attempt.error)
        return RemoveResult(RemoveOutcome.FAILED, failure_reason=failure_reason,
                            member_dns=member_dns, **result_fields)

    def _modify_membership(self, operation: str, computer_dn: str, group_dn: str) -> _Attempt:
        """
        Run one IADsGroup Add/Remove inside its own COM window.

        Both ADsPaths come from the executor, and are built before COM starts and
        outside the try: a domain-controller selection error is sticky and must
        propagate as itself, not be absorbed as one more failed write.
        """
        group_path = self._executor.adspath(group_dn)
        member_path = self._executor.adspath(computer_dn)

        self._executor.init_com()
        group = None
        try:
            group = win32com.client.GetObject(group_path)
            getattr(group, _ADSI_METHOD[operation])(member_path)
            return _Attempt(None, None, None)
        except Exception as e:
            # ADsGetLastError is per-thread state: nothing may run before this.
            extended = read_adsi_extended_error()
            return _Attempt(e, _com_error_code(e), extended)
        finally:
            # Drop this thread's reference to the ADSI group object before
            # CoUninitialize() below - see LdapQueryExecutor.execute_query
            # for why leaving a local COM reference outstanding across
            # CoUninitialize is the pattern behind these COM issues.
            group = None
            self._executor.uninit_com()

    def _verify_not_member(self, computer_dn: str, group_dn: str, name: str) -> Tuple[str, Tuple[str, ...]]:
        """
        Ask the DC (the pinned one - every query goes through the executor) whether
        the host is really not in the group. Returns ("", ()) when it is not;
        otherwise a REMOVE_FAILURE_* reason and the DNs found. Raises if a query
        fails: the caller must treat that as "unknown", never "absent".

        The question is asked by NAME as well as by DN. A DN-only check would say
        "absent" for every run in which the removal hit a differently-placed object
        with the same name, while the real member stays in the group.
        """
        identity = (f"(|(name={escape_filter_value(name)})"
                    f"(distinguishedName={escape_filter_value(computer_dn)}))")
        group_value = escape_filter_value(group_dn)
        direct = self._member_dns(f"(&(objectClass=computer){identity}(memberOf={group_value}))")
        if direct:
            if any(dn.lower() == computer_dn.lower() for dn in direct):
                return REMOVE_FAILURE_STILL_MEMBER, ()
            return REMOVE_FAILURE_IDENTITY_MISMATCH, direct
        nested = self._member_dns(
            f"(&(objectClass=computer){identity}(memberOf:{_IN_CHAIN}:={group_value}))")
        if nested:
            return REMOVE_FAILURE_NESTED_MEMBERSHIP, nested
        return "", ()

    def _member_dns(self, ldap_filter: str) -> Tuple[str, ...]:
        rows = self._executor.execute_query(ldap_filter, ['distinguishedName'])
        raw = [r.get("distinguishedName") for r in rows]
        if not all(raw):
            # A matching row the DC returned without a DN is an answer we can't
            # read - dropping it would turn "a member exists" into "absent".
            raise ValueError("verification row without distinguishedName")
        return tuple(str(dn) for dn in raw)

    def _log_fields(self, operation: str, computer_dn: str, group_dn: str) -> Dict[str, Any]:
        return {
            "operation": operation,
            "computer_dn": computer_dn,
            "group_dn": group_dn,
            "domain_controller": self._executor.domain_controller,
        }

    @staticmethod
    def _diagnosis(attempt: _Attempt) -> Dict[str, Any]:
        """The failure's identifying fields, for log extras and RemoveResult."""
        extended = attempt.extended
        return {
            "hresult": _com_code_str(attempt.error) if attempt.error else "",
            "error": str(attempt.error),
            "extended_error": extended.text if extended else "",
            "extended_error_code": extended.code if extended else None,
            "adsi_provider": extended.provider if extended else "",
        }

    def _invalidate_cache_for_group(self, group_dn: str) -> None:
        for key in list(self._group_membership_cache.keys()):
            if key.lower() in group_dn.lower():
                del self._group_membership_cache[key]

    def clear_cache(self) -> None:
        """Clear the group membership and group DN caches."""
        self._group_membership_cache.clear()
        self._group_dn_cache.clear()
