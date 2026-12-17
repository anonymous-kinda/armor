"""
Low-level LDAP/ADSI query execution for Active Directory.

Single responsibility: execute LDAP queries and resolve AD objects via ADSI/COM,
including COM lifecycle management. No caching, no business logic - just the
wire protocol that ADComputerDirectory and ADGroupService both depend on.
"""
import logging
from dataclasses import dataclass
from typing import Optional, Dict, List, Any

from src.services.domain_controller import DomainControllerSelector, PinnedDomainController

try:
    import win32com.client
    import pythoncom
except ImportError:
    # Not on Windows / pywin32 unavailable - module still imports cleanly (e.g. for
    # tests that mock this on a non-Windows dev machine), but any code path that
    # actually needs COM will fail naturally when it tries to use it.
    pass

# Separate guard: ADsGetLastError lives in a different pywin32 module, and its
# absence must only cost the extended-error diagnostics, never COM itself.
try:
    from win32com.adsi import adsi as _adsi  # type: ignore[import-untyped]
except ImportError:
    _adsi = None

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


def escape_filter_value(value: str) -> str:
    """
    Escape a value for use inside an LDAP search filter (RFC 4515).

    The backslash goes first: escaping it after the others would re-escape the
    backslash each of them introduces.
    """
    for char, escaped in (("\\", "\\5c"), ("*", "\\2a"), ("(", "\\28"),
                          (")", "\\29"), ("\x00", "\\00")):
        value = value.replace(char, escaped)
    return value


@dataclass(frozen=True)
class AdsiExtendedError:
    """The provider-specific error behind a generic ADSI com_error."""
    code: int
    text: str
    provider: str


def read_adsi_extended_error() -> Optional[AdsiExtendedError]:
    """
    Read ADSI's extended error for the failure that just happened.

    ADsGetLastError reads per-thread state, so call this on the failing thread,
    as the first thing in the except block - before any other ADSI call or
    uninit_com() can overwrite or discard it. It runs on an error path, so it
    never raises: no pywin32 ADSI, or no extended error, is just None.
    """
    if _adsi is None:
        return None
    try:
        code, text, provider = _adsi.ADsGetLastError()
        return AdsiExtendedError(code=int(code), text=str(text), provider=str(provider))
    except Exception:
        return None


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

    def __init__(self, dc_selector: Optional[DomainControllerSelector] = None):
        """
        dc_selector=None keeps every bind serverless (any DC the locator picks).
        With a selector, every ADsPath this executor builds is pinned to the one
        DC it chooses - see pinned_domain_controller().
        """
        self._default_naming_context: Optional[str] = None
        self._dc_selector = dc_selector
        self._selection_done = False
        self._pinned: Optional[PinnedDomainController] = None
        self._selection_error: Optional[Exception] = None

    def init_com(self) -> None:
        """Initialize COM for the current thread."""
        pythoncom.CoInitialize()

    def uninit_com(self) -> None:
        """Uninitialize COM for the current thread."""
        pythoncom.CoUninitialize()

    def pinned_domain_controller(self) -> Optional[PinnedDomainController]:
        """
        The DC every bind is pinned to, or None for serverless binding.

        Selection runs lazily, exactly once per executor. A successful result
        (None included: the selector chose serverless) is cached, so there is no
        mid-run failover - a DC that dies mid-run fails the run's reads and the
        next run selects afresh. A failed selection is remembered and re-raised
        on every later call: silently binding serverless after the operator's
        configured DCs all failed is the behaviour that configuration forbids.
        """
        if self._dc_selector is None:
            return None
        if self._selection_error is not None:
            raise self._selection_error
        if not self._selection_done:
            try:
                self._pinned = self._dc_selector.select(self.read_root_dse)
            except Exception as exc:
                self._selection_error = exc
                raise
            self._selection_done = True
        return self._pinned

    @property
    def domain_controller(self) -> str:
        """The pinned DC's name, or "" - never triggers selection, so it is safe
        to read for logging and reports on any path."""
        return self._pinned.dns_host_name if self._pinned else ""

    def adspath(self, dn: str) -> str:
        """
        The one builder for every ADsPath in the services layer.

        Server-qualified when pinned, serverless otherwise. A raw f"LDAP://{dn}"
        anywhere else reintroduces the read/write DC race this exists to remove.
        ADsPath requires '/' in the DN to be backslash-escaped.
        """
        escaped = dn.replace("/", "\\/")
        pinned = self.pinned_domain_controller()
        if pinned:
            return f"LDAP://{pinned.dns_host_name}/{escaped}"
        return f"LDAP://{escaped}"

    def read_root_dse(self, server: Optional[str]) -> Dict[str, Any]:
        """
        Read a DC's RootDSE (the serverless one when server is None) as plain
        Python values. Owns its COM apartment, so it works as a domain controller
        selector's reader before any query has initialised COM.
        """
        path = f"LDAP://{server}/RootDSE" if server else "LDAP://RootDSE"
        self.init_com()
        root = None
        try:
            root = win32com.client.GetObject(path)
            try:
                # Only DC selection needs this, and the selector reads "" as
                # no_dns_host_name - so an unreadable value must not fail the
                # serverless naming-context discovery, which never needed it.
                # `or ""` because str(None) would pin to a host called "None".
                dns_host_name = str(root.Get("dnsHostName") or "")
            except Exception:
                logger.debug("RootDSE dnsHostName unreadable", exc_info=True)
                dns_host_name = ""
            default_naming_context = str(root.Get("defaultNamingContext"))
            try:
                capabilities: Optional[List[str]] = [
                    str(c) for c in root.GetEx("supportedCapabilities")]
            except Exception:
                # Unreadable is not "writable": the selector decides what None means.
                logger.debug("RootDSE supportedCapabilities unreadable", exc_info=True)
                capabilities = None
            return {
                "dnsHostName": dns_host_name,
                "defaultNamingContext": default_naming_context,
                "supportedCapabilities": capabilities,
            }
        finally:
            # COM lifecycle invariant: drop the interface pointer while this
            # thread's apartment still exists, i.e. before uninit_com().
            root = None
            self.uninit_com()

    def get_default_naming_context(self) -> str:
        """
        Get the default naming context (domain DN) via RootDSE.
        This auto-discovers the domain without explicit configuration; when a DC
        is pinned its own naming context is used, with no serverless read.
        """
        pinned = self.pinned_domain_controller()
        if pinned:
            return pinned.default_naming_context
        if self._default_naming_context:
            return self._default_naming_context

        try:
            self._default_naming_context = self.read_root_dse(None)["defaultNamingContext"]
        except Exception as e:
            logger.error("Failed to discover AD domain via RootDSE",
                         extra={"error": str(e)}, exc_info=True)
            raise
        logger.info("Auto-discovered AD domain",
                    extra={"default_naming_context": self._default_naming_context})
        return self._default_naming_context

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
        # Resolved before init_com(): selecting a DC (or reading the naming
        # context) has its own COM window, and a selection error must surface
        # as itself - not as an "AD query failed" from inside this one.
        base_path = self.adspath(base_dn or self.get_default_naming_context())

        self.init_com()
        conn = None
        cmd = None
        rs = None
        try:
            # Create ADO connection
            conn = win32com.client.Dispatch("ADODB.Connection")
            conn.Provider = "ADsDSOObject"
            conn.Open("Active Directory Provider")

            # Build query string
            attr_str = ",".join(attributes)
            query = f"<{base_path}>;{ldap_filter};{attr_str};subtree"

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
