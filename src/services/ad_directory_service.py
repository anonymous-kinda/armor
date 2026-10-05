"""
Active Directory computer and VIP-user identity lookups.

Single responsibility: resolve computer objects (with caching) and determine
VIP status via the seeAlso-linked-user method. Depends only on an
LdapQueryExecutor for the underlying LDAP work, plus an optional config
provider for VIP attribute names / approved VIP types.
"""
import logging
import re
import time
from datetime import datetime, timezone
from typing import Optional, Dict, List, Any
from dataclasses import dataclass

from src.services.ldap_query_executor import LdapQueryExecutor

logger = logging.getLogger(__name__)

# lastLogonTimestamp (and other AD Integer8 attributes) is a Windows FILETIME:
# 100-nanosecond intervals since 1601-01-01 00:00:00 UTC. This is the offset
# to the Unix epoch (1970-01-01) in the same units, used to convert to a
# regular Unix timestamp before handing off to datetime.fromtimestamp().
_FILETIME_EPOCH_OFFSET = 116444736000000000
_FILETIME_TICKS_PER_SECOND = 10_000_000


def _filetime_to_iso(value: Any) -> str:
    """Convert an AD Integer8 FILETIME value (as returned for lastLogonTimestamp)
    to an ISO-8601 UTC string. AD represents "never logged on" / "no value" as
    0 (or occasionally the int64 max) - both map to ''."""
    if not value:
        return ""
    try:
        filetime = int(value)
    except (TypeError, ValueError):
        return ""
    if filetime <= 0 or filetime >= 0x7FFFFFFFFFFFFFFF:
        return ""
    try:
        seconds = (filetime - _FILETIME_EPOCH_OFFSET) / _FILETIME_TICKS_PER_SECOND
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


# whenCreated/whenChanged are Generalized-Time syntax attributes. ADSI's OLE DB
# provider normally marshals these as native COM dates (pywin32 hands back a
# datetime-like object), but some providers return the raw LDAP generalized-time
# string ("20240115103000.0Z") instead - handle both rather than assuming one.
_AD_GENERALIZED_TIME_FORMATS = ("%Y%m%d%H%M%S.%fZ", "%Y%m%d%H%M%SZ")


def _when_created_to_iso(value: Any) -> str:
    """Convert an AD whenCreated value (datetime-like or generalized-time string)
    to an ISO-8601 UTC string. Returns '' if missing or unparseable."""
    if not value:
        return ""
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    try:
        raw = str(value).strip()
        for fmt in _AD_GENERALIZED_TIME_FORMATS:
            try:
                return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc).isoformat()
            except ValueError:
                continue
    except Exception:
        pass
    logger.warning("Could not parse AD whenCreated value: %r", value)
    return ""


@dataclass
class VIPUserData:
    """Data class for VIP user information."""
    display_name: str = ""
    sam_account_name: str = ""
    user_principal_name: str = ""
    computer_dn: str = ""
    vip_type: str = ""
    computer_name: str = ""

    def populate_from_ad_user(self, ad_user: Dict[str, Any], vip_attr: str = 'extensionAttribute7') -> None:
        """Populate from AD user dictionary."""
        self.display_name = ad_user.get('displayName', '') or ''
        self.sam_account_name = ad_user.get('sAMAccountName', '') or ''
        self.user_principal_name = ad_user.get('userPrincipalName', '') or ''

        # Extract computer DN from seeAlso attribute
        see_also = ad_user.get('seeAlso', '')
        if see_also:
            if isinstance(see_also, (list, tuple)):
                self.computer_dn = see_also[0] if see_also else ''
            else:
                self.computer_dn = see_also
            # Extract computer name from DN (CN=computername,OU=...)
            if self.computer_dn:
                match = re.match(r'^CN=([^,]+)', self.computer_dn, re.IGNORECASE)
                if match:
                    self.computer_name = match.group(1)

        self.vip_type = ad_user.get(vip_attr, '') or ''


class ADComputerDirectory:
    """Looks up AD computer objects and VIP-user assignments, with in-memory caching."""

    # Computer attributes to retrieve from AD
    COMPUTER_ATTRIBUTES = [
        'name', 'dNSHostName', 'sAMAccountName', 'distinguishedName',
        'userAccountControl', 'operatingSystem', 'operatingSystemVersion',
        'whenCreated', 'whenChanged', 'lastLogonTimestamp', 'memberOf'
    ]

    def __init__(self, executor: LdapQueryExecutor, config_provider=None):
        """
        Args:
            executor: LdapQueryExecutor for the underlying LDAP work.
            config_provider: Optional configuration provider for VIP attribute names.
        """
        self._executor = executor
        self.config = config_provider

        self._computer_cache: Dict[str, Dict[str, Any]] = {}
        self._vip_user_cache: Dict[str, VIPUserData] = {}
        self._computer_to_vip_map: Dict[str, VIPUserData] = {}

        self._last_cache_refresh: Optional[datetime] = None
        self._cache_expiration_minutes = 60
        self._batch_size = 100

        if self.config:
            self._vip_attr = self.config.get_vip_attribute()
        else:
            self._vip_attr = 'extensionAttribute7'

        self.VIP_USER_ATTRIBUTES = [
            'displayName', 'sAMAccountName', 'userPrincipalName',
            'seeAlso', self._vip_attr
        ]

    # -------------------------------------------------------------------------
    # Computer Operations
    # -------------------------------------------------------------------------

    @staticmethod
    def _normalize_name(computer_name: str) -> str:
        """Lowercase and strip any domain suffix (Tenable's dns_name is an FQDN; AD CNs are short names)."""
        return computer_name.lower().split('.')[0]

    def get_computer_info(self, computer_name: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve computer object from AD.
        Checks cache first, then queries AD.

        Args:
            computer_name: Computer name (short name or FQDN)

        Returns:
            Dictionary of computer attributes, or None if not found
        """
        name_key = self._normalize_name(computer_name)

        # Check cache
        if name_key in self._computer_cache:
            logger.debug("Cache hit for computer: %s", name_key)
            return self._computer_cache[name_key]

        logger.debug("Cache miss for %s. Querying AD...", name_key)
        ldap_filter = f"(&(objectClass=computer)(name={name_key}))"

        try:
            results = self._executor.execute_query(ldap_filter, self.COMPUTER_ATTRIBUTES)

            if results:
                computer = self._normalize_computer_result(results[0])
                self._computer_cache[name_key] = computer
                if logger.isEnabledFor(logging.DEBUG):
                    logger.debug("AD Computer Info for %s: %s", name_key, computer)
                return computer

            logger.warning("Computer not found in AD: %s", name_key)
            self._computer_cache[name_key] = None  # Negative caching
            return None

        except Exception as e:
            # Re-raised, not degraded to None. None means "this computer is not
            # in AD", which the eligibility engine reads as a SCOPE GATE ->
            # COMPLIANT -> not in any target set, and the reconciler then plans a
            # REMOVE for it. Returning None because a *query failed* therefore
            # releases a quarantined host on a transient AD error. "Not found"
            # and "couldn't ask" must not collapse into the same answer.
            logger.error("Failed to query computer %s: %s", name_key, str(e), exc_info=True)
            raise

    def get_computers_batch(self, computer_names: List[str]) -> Dict[str, Any]:
        """
        Batch computer lookup with efficient AD queries.
        Processes in batches to avoid query limits.

        Args:
            computer_names: List of computer names to look up

        Returns:
            Dict with 'Found' (dict of name -> attrs) and 'NotFound' (list of names)
        """
        found: Dict[str, Dict[str, Any]] = {}
        not_found: List[str] = []

        # Normalize names and check cache first
        names_to_query = []
        for name in computer_names:
            name_key = self._normalize_name(name)
            if name_key in self._computer_cache:
                found[name_key] = self._computer_cache[name_key]
            else:
                names_to_query.append(name_key)

        if not names_to_query:
            return {'Found': found, 'NotFound': not_found}

        num_batches = (len(names_to_query) + self._batch_size - 1) // self._batch_size
        logger.info("Starting AD batch query for %d computers (%d batches of up to %d)",
                    len(names_to_query), num_batches, self._batch_size)
        start_time = time.perf_counter()

        # Process in batches
        for i in range(0, len(names_to_query), self._batch_size):
            batch = names_to_query[i:i + self._batch_size]
            batch_num = i // self._batch_size + 1

            # Build OR filter for batch
            name_filters = "".join([f"(name={name})" for name in batch])
            ldap_filter = f"(&(objectClass=computer)(|{name_filters}))"

            logger.debug("AD batch query %d/%d (%d names)", batch_num, num_batches, len(batch))

            try:
                results = self._executor.execute_query(ldap_filter, self.COMPUTER_ATTRIBUTES)

                found_in_batch = set()
                for result in results:
                    computer = self._normalize_computer_result(result)
                    name_key = computer['Name'].lower()
                    found[name_key] = computer
                    self._computer_cache[name_key] = computer
                    found_in_batch.add(name_key)

                # Track not found
                for name in batch:
                    if name not in found_in_batch:
                        logger.debug("Batch query: %s not found, caching as None", name)
                        not_found.append(name)
                        self._computer_cache[name] = None

            except Exception as e:
                # Same reasoning as get_computer_info: NotFound feeds "not AD-managed",
                # so booking a failed batch as 100 not-found hosts is a mass release
                # waiting to happen. Fail the run instead of enriching from a partial
                # view of AD.
                logger.error("AD batch query failed at index %d (batch %d/%d): %s",
                             i, batch_num, num_batches, str(e), exc_info=True)
                raise

        elapsed = time.perf_counter() - start_time
        logger.info("AD batch query complete in %.2fs. Found: %d, Not Found: %d", elapsed, len(found), len(not_found))
        return {'Found': found, 'NotFound': not_found}

    def _normalize_computer_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize AD computer result to standard dictionary format."""
        # Handle user account control to determine Enabled status
        uac = result.get('userAccountControl', 0) or 0
        is_enabled = not bool(uac & 0x2)  # ACCOUNTDISABLE flag

        # Parse memberOf to list of group names
        member_of_raw = result.get('memberOf') or []
        if isinstance(member_of_raw, str):
            member_of_raw = [member_of_raw]
        member_of = []
        for dn in member_of_raw:
            match = re.match(r'^CN=([^,]+)', dn, re.IGNORECASE)
            if match:
                member_of.append(match.group(1))

        return {
            'Name': result.get('name', ''),
            'DNSHostName': result.get('dNSHostName', ''),
            'SamAccountName': result.get('sAMAccountName', ''),
            'DistinguishedName': result.get('distinguishedName', ''),
            'Enabled': is_enabled,
            'OperatingSystem': result.get('operatingSystem', ''),
            'OperatingSystemVersion': result.get('operatingSystemVersion', ''),
            'Created': _when_created_to_iso(result.get('whenCreated')),
            'Modified': result.get('whenChanged'),
            'LastLogonDate': _filetime_to_iso(result.get('lastLogonTimestamp')),
            'MemberOf': member_of
        }

    # -------------------------------------------------------------------------
    # VIP User Operations
    # -------------------------------------------------------------------------

    def refresh_vip_cache(self) -> None:
        """
        Refresh VIP user cache from Active Directory.
        Queries users with VIP extension attributes.
        """
        logger.info('Starting VIP user cache refresh')

        # Query for VIP users (those with the configured VIP attribute set)
        ldap_filter = f"(&(objectClass=user)({self._vip_attr}=*)(seeAlso=*))"

        try:
            results = self._executor.execute_query(ldap_filter, self.VIP_USER_ATTRIBUTES)

            self._vip_user_cache.clear()
            self._computer_to_vip_map.clear()

            for result in results:
                vip_user = VIPUserData()
                vip_user.populate_from_ad_user(result, self._vip_attr)

                if vip_user.computer_name:
                    computer_key = self._normalize_name(vip_user.computer_name)
                    if computer_key in self._computer_to_vip_map:
                        logger.warning("Duplicate VIP computer mapping for %s, keeping first", computer_key)
                        continue

                    self._vip_user_cache[vip_user.sam_account_name] = vip_user
                    self._computer_to_vip_map[computer_key] = vip_user

            self._last_cache_refresh = datetime.now(timezone.utc)
            logger.info("VIP cache refresh complete. Mapped %d computers", len(self._computer_to_vip_map))

        except Exception as e:
            logger.error("VIP cache refresh failed: %s", str(e), exc_info=True)
            raise

    def is_vip_computer(self, computer_name: str) -> bool:
        """Check if a computer is assigned to a VIP user whose VIP type is approved."""
        self._ensure_vip_cache_fresh()
        vip = self._computer_to_vip_map.get(self._normalize_name(computer_name))
        if not vip:
            return False
        approved_types = self.config.get_approved_vip_types() if self.config else []
        return vip.vip_type in approved_types

    def get_vip_user(self, computer_name: str) -> Optional[VIPUserData]:
        """Get VIP user data for a computer, if assigned."""
        self._ensure_vip_cache_fresh()
        return self._computer_to_vip_map.get(self._normalize_name(computer_name))

    def _ensure_vip_cache_fresh(self) -> None:
        """Refresh VIP cache if expired."""
        if self._last_cache_refresh is None:
            self.refresh_vip_cache()
            return

        age_minutes = (datetime.now(timezone.utc) - self._last_cache_refresh).total_seconds() / 60
        if age_minutes > self._cache_expiration_minutes:
            self.refresh_vip_cache()

    def is_user_vip(self, sam_account_name: str) -> bool:
        """
        Check if a user is VIP by SAM account name.
        Kept for backwards compatibility.
        """
        self._ensure_vip_cache_fresh()
        return sam_account_name in self._vip_user_cache

    def clear_cache(self) -> None:
        """Clear computer and VIP caches."""
        self._computer_cache.clear()
        self._vip_user_cache.clear()
        self._computer_to_vip_map.clear()
        self._last_cache_refresh = None
