"""
Low-level LDAP/ADSI query execution for Active Directory.

Single responsibility: execute LDAP queries and resolve AD objects via ADSI/COM,
including COM lifecycle management. No caching, no business logic - just the
wire protocol that ADComputerDirectory and ADGroupService both depend on.
"""
import logging
from typing import Optional, Dict, List, Any

try:
    import win32com.client
    import pythoncom
except ImportError:
    # Not on Windows / pywin32 unavailable - module still imports cleanly (e.g. for
    # tests that mock this on a non-Windows dev machine), but any code path that
    # actually needs COM will fail naturally when it tries to use it.
    pass

logger = logging.getLogger(__name__)

# The ADsDSOObject provider does NOT page search results by default. A domain
# controller caps any single unpaged search at its MaxPageSize LDAP policy
# (1000 objects out of the box); the recordset then fails on the row that
# crosses that cap with ERROR_DS_SIZELIMIT_EXCEEDED (0x80072023, "The size
# limit for this request was exceeded"), surfacing as a com_error whose generic
# outer HRESULT is DISP_E_EXCEPTION (0x80020009) - see _com_error_code in
# ad_group_service.py for why the useful code is buried in the inner tuple.
#
# Crucially it is raised from rs.MoveNext(), not from Execute(): the first 1000
# rows come back fine and the query only blows up partway through iteration.
# That is why narrow queries (get_computer_info, get_group_dn) and the
# 100-name-per-batch queries in ADComputerDirectory.get_computers_batch all
# succeed in the same process where a domain-wide one (a group roster, the VIP
# user sweep) fails - it is result-set size, not batching or concurrency.
#
# Setting "Page Size" makes the provider issue a paged search (LDAP
# paged-results control) and walk every page transparently, removing the cap.
# It can only be set on an ADODB.Command - Connection.Execute() gives nowhere
# to put it - which is why execute_query goes through a Command object.
LDAP_PAGE_SIZE = 1000
LDAP_QUERY_TIMEOUT_SECONDS = 120


def _materialize_field_value(val: Any) -> Any:
    """
    Integer8-syntax AD attributes (e.g. lastLogonTimestamp) come back from the
    ADsDSOObject OLE DB provider as a live IADsLargeInteger COM object (exposing
    HighPart/LowPart), not a plain scalar - unlike string/date/SAFEARRAY fields,
    which pywin32 already marshals to plain Python values the moment .Value is
    read. Combine HighPart/LowPart into a plain Python int right here, while rs
    (and this thread's COM apartment) are still alive.

    Deferring this - storing the raw COM object in the row dict and converting
    it later in a caller like ADComputerDirectory._normalize_computer_result,
    which always runs after execute_query() has already closed rs/conn and
    called CoUninitialize() - reads a disposed COM reference and raises
    DISP_E_MEMBERNOTFOUND (0x80020003, "Member not found").
    """
    if hasattr(val, 'HighPart') and hasattr(val, 'LowPart'):
        low = val.LowPart
        if low < 0:
            low += 1 << 32
        return (val.HighPart << 32) + low
    return val


class LdapQueryExecutor:
    """Executes LDAP queries against Active Directory via ADSI/COM."""

    def __init__(self):
        self._default_naming_context: Optional[str] = None

    def init_com(self) -> None:
        """Initialize COM for the current thread."""
        pythoncom.CoInitialize()

    def uninit_com(self) -> None:
        """Uninitialize COM for the current thread."""
        pythoncom.CoUninitialize()

    def get_default_naming_context(self) -> str:
        """
        Get the default naming context (domain DN) via RootDSE.
        This auto-discovers the domain without explicit configuration.
        """
        if self._default_naming_context:
            return self._default_naming_context

        root_dse = None
        try:
            root_dse = win32com.client.GetObject("LDAP://RootDSE")
            self._default_naming_context = root_dse.Get("defaultNamingContext")
            logger.info("Auto-discovered AD domain: %s", self._default_naming_context)
            logger.debug(f"RootDSE Discovery Complete. Context: {self._default_naming_context}")
            return self._default_naming_context
        except Exception as e:
            logger.error("Failed to discover AD domain via RootDSE: %s", str(e), exc_info=True)
            raise
        finally:
            # This runs inside execute_query()'s COM apartment (called from
            # its try block, before CoUninitialize()) - drop the reference
            # here rather than leaving it to this function's own return, for
            # the same reason as the rs/conn cleanup there.
            root_dse = None

    def _apply_search_preferences(self, cmd: Any) -> None:
        """
        Apply the ADsDSOObject search preferences to an ADODB.Command.

        "Page Size" is the one that matters and is deliberately NOT tolerant of
        failure: without it the provider runs an unpaged search that dies partway
        through iteration on any result set larger than the DC's MaxPageSize (see
        LDAP_PAGE_SIZE above), which is the whole reason this Command exists.
        Falling back to an unpaged query would silently reintroduce that bug.

        "Cache Results" off keeps the provider from holding the entire result set
        in memory - we only ever walk it forward once - and "Timeout" bounds a
        query that the DC never finishes. Both are conveniences: if a provider
        version doesn't expose them, log and carry on.
        """
        cmd.Properties("Page Size").Value = LDAP_PAGE_SIZE

        for name, value in (("Timeout", LDAP_QUERY_TIMEOUT_SECONDS), ("Cache Results", False)):
            try:
                cmd.Properties(name).Value = value
            except Exception:
                logger.debug("AD provider rejected optional search preference %s=%r",
                             name, value, exc_info=True)

    def execute_query(
        self,
        ldap_filter: str,
        attributes: List[str],
        base_dn: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Execute an LDAP query using ADSI with automatic authentication.

        Args:
            ldap_filter: LDAP filter string (e.g., "(objectClass=computer)")
            attributes: List of attribute names to retrieve
            base_dn: Optional base DN (defaults to domain root)

        Returns:
            List of dictionaries with attribute values
        """
        self.init_com()
        conn = None
        cmd = None
        rs = None
        try:
            if not base_dn:
                base_dn = self.get_default_naming_context()

            # Create ADO connection
            conn = win32com.client.Dispatch("ADODB.Connection")
            conn.Provider = "ADsDSOObject"
            conn.Open("Active Directory Provider")

            # Build query string
            attr_str = ",".join(attributes)
            query = f"<LDAP://{base_dn}>;{ldap_filter};{attr_str};subtree"

            logger.debug("Executing AD query: %s", query)

            # Execute through a Command rather than conn.Execute() - the paging
            # search preference has no other home. See LDAP_PAGE_SIZE above.
            cmd = win32com.client.Dispatch("ADODB.Command")
            cmd.ActiveConnection = conn  # provider properties exist only once this is set
            self._apply_search_preferences(cmd)
            cmd.CommandText = query

            # Command.Execute() marshals its [out] RecordsAffected alongside the
            # return value, so pywin32 hands back a tuple - but only when it can
            # resolve ADO's type info; unwrap defensively either way.
            executed = cmd.Execute()
            rs = executed[0] if isinstance(executed, tuple) else executed

            results = []
            while not rs.EOF:
                row = {}
                for attr in attributes:
                    try:
                        val = rs.Fields(attr).Value
                        # Handle multi-valued attributes
                        if val is not None:
                            if hasattr(val, '__iter__') and not isinstance(val, str):
                                row[attr] = list(val)
                            else:
                                row[attr] = _materialize_field_value(val)
                        else:
                            row[attr] = None
                    except Exception:
                        row[attr] = None
                results.append(row)
                rs.MoveNext()

            if logger.isEnabledFor(logging.DEBUG):
                 logger.debug(f"LDAP Query returned {len(results)} results. Filter: {ldap_filter}")

            return results

        except Exception as e:
            logger.error("AD query failed: %s", str(e), exc_info=True)
            raise
        finally:
            # rs/conn must be explicitly closed - releasing the live AD/LDAP
            # session - before CoUninitialize() tears down this thread's COM
            # apartment below. Closing them only on the success path (as
            # before) left a connection open on the AD side, with its
            # interface pointer still outstanding across CoUninitialize,
            # whenever a query failed mid-flight (a bad filter, a dropped
            # connection during iteration, etc.) - exactly the kind of thing
            # that surfaces as COM errors on this thread's later queries.
            # Wrapped so a failure while closing an already-broken object
            # can't mask the real exception or skip CoUninitialize below.
            #
            # Closing them isn't quite enough on its own: rs/conn are still
            # local variables here, so their COM interface pointers aren't
            # actually released (refcounted to zero) until this frame is torn
            # down - which happens AFTER this finally block, i.e. after
            # CoUninitialize() below already ran. Explicitly rebinding to
            # None drops this thread's last reference right here, forcing
            # Python to release the interface pointer while the apartment
            # backing it still exists, instead of leaving it outstanding
            # across CoUninitialize.
            if rs is not None:
                try:
                    rs.Close()
                except Exception:
                    logger.debug("Failed to close AD recordset during cleanup", exc_info=True)
                finally:
                    rs = None
            # The Command holds its own reference to conn, and is a COM object
            # in its own right - drop it here, between the recordset it produced
            # and the connection it wraps, for the same reason as both.
            cmd = None
            if conn is not None:
                try:
                    conn.Close()
                except Exception:
                    logger.debug("Failed to close AD connection during cleanup", exc_info=True)
                finally:
                    conn = None
            self.uninit_com()
