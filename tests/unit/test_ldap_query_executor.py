"""
Unit tests for LdapQueryExecutor, in particular execute_query()'s COM
lifecycle: the ADODB Connection/Recordset must be closed (releasing their
live AD/LDAP session) before CoUninitialize() tears down the apartment,
on every exit path - not just the success path.
"""
import gc
import logging
import weakref

import pytest
from unittest.mock import MagicMock, Mock, patch

from src.services import ldap_query_executor as lqe
from src.services.domain_controller import (
    NoUsableDomainControllerError,
    PinnedDomainController,
)
from src.services.ldap_query_executor import (
    LDAP_PAGE_SIZE,
    AdsiExtendedError,
    LdapQueryExecutor,
    escape_filter_value,
    read_adsi_extended_error,
)


@pytest.fixture
def executor():
    ex = LdapQueryExecutor()
    ex._default_naming_context = "DC=corp"  # skip RootDSE discovery
    return ex


class TestExecuteQueryComCleanup:
    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_closes_rs_and_conn_on_success(self, mock_win32com, mock_pythoncom, executor):
        mock_conn = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = True  # empty result set - loop body never runs
        mock_conn.Execute.return_value = (mock_rs, None)
        mock_win32com.client.Dispatch.return_value = mock_conn

        results = executor.execute_query("(objectClass=computer)", ["name"])

        assert results == []
        mock_rs.Close.assert_called_once()
        mock_conn.Close.assert_called_once()
        mock_pythoncom.CoInitialize.assert_called_once()
        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_closes_rs_and_conn_when_iteration_raises(self, mock_win32com, mock_pythoncom, executor):
        """A failure DURING iteration (connection open, recordset exists)
        must still close both before CoUninitialize - the path the original
        code skipped entirely (it only called .Close() after the loop)."""
        mock_conn = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = False
        mock_rs.MoveNext.side_effect = RuntimeError("AD connection dropped mid-fetch")
        mock_conn.Execute.return_value = (mock_rs, None)
        mock_win32com.client.Dispatch.return_value = mock_conn

        with pytest.raises(RuntimeError, match="AD connection dropped mid-fetch"):
            executor.execute_query("(objectClass=computer)", ["name"])

        mock_rs.Close.assert_called_once()
        mock_conn.Close.assert_called_once()
        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_closes_conn_when_execute_itself_raises(self, mock_win32com, mock_pythoncom, executor):
        """A failure from conn.Execute() means rs was never assigned - conn
        (which IS open at this point) must still be closed."""
        mock_conn = MagicMock()
        mock_conn.Execute.side_effect = RuntimeError("LDAP filter rejected by server")
        mock_win32com.client.Dispatch.return_value = mock_conn

        with pytest.raises(RuntimeError, match="LDAP filter rejected by server"):
            executor.execute_query("(objectClass=computer)", ["name"])

        mock_conn.Close.assert_called_once()
        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_no_close_attempted_when_connection_never_created(self, mock_win32com, mock_pythoncom, executor):
        """If Dispatch() itself fails, there's no conn/rs object at all -
        cleanup must not blow up trying to call .Close() on None."""
        mock_win32com.client.Dispatch.side_effect = RuntimeError("COM class not registered")

        with pytest.raises(RuntimeError, match="COM class not registered"):
            executor.execute_query("(objectClass=computer)", ["name"])

        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_cleanup_failure_does_not_mask_original_exception(self, mock_win32com, mock_pythoncom, executor):
        """If .Close() itself raises during cleanup (connection already in a
        bad state), the ORIGINAL failure must still propagate, and
        CoUninitialize() must still run."""
        mock_conn = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = False
        mock_rs.MoveNext.side_effect = RuntimeError("original failure")
        mock_rs.Close.side_effect = RuntimeError("close also failed")
        mock_conn.Execute.return_value = (mock_rs, None)
        mock_win32com.client.Dispatch.return_value = mock_conn

        with pytest.raises(RuntimeError, match="original failure"):
            executor.execute_query("(objectClass=computer)", ["name"])

        mock_conn.Close.assert_called_once()
        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_rs_closed_before_conn(self, mock_win32com, mock_pythoncom, executor):
        """Correct ADO teardown order: close the recordset before the
        connection it depends on."""
        call_order = []
        mock_conn = MagicMock()
        mock_conn.Close.side_effect = lambda: call_order.append("conn")
        mock_rs = MagicMock()
        mock_rs.EOF = True
        mock_rs.Close.side_effect = lambda: call_order.append("rs")
        mock_conn.Execute.return_value = (mock_rs, None)
        mock_win32com.client.Dispatch.return_value = mock_conn

        executor.execute_query("(objectClass=computer)", ["name"])

        assert call_order == ["rs", "conn"]


class TestLargeIntegerMaterialization:
    """Integer8-syntax attributes (e.g. lastLogonTimestamp) come back from the
    ADsDSOObject provider as a live IADsLargeInteger COM object (HighPart/LowPart),
    not a plain scalar. execute_query() must combine it into a plain Python int
    itself, while rs is still open - deferring that to a caller (which always
    runs after rs/conn are closed and CoUninitialize() has already run) reads a
    disposed COM reference and raises DISP_E_MEMBERNOTFOUND (0x80020003)."""

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_large_integer_field_materialized_to_plain_int(self, mock_win32com, mock_pythoncom, executor):
        mock_conn = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = False

        def eof_after_first(*_a, **_k):
            mock_rs.EOF = True
        mock_rs.MoveNext.side_effect = eof_after_first

        # Plain Mock (not MagicMock): must NOT look iterable, matching the real
        # IADsLargeInteger COM object - MagicMock auto-configures __iter__,
        # which would wrongly route this through the multi-valued-attribute
        # branch instead of the LargeInteger one.
        large_int = Mock(spec=["HighPart", "LowPart"])
        large_int.HighPart = 30
        large_int.LowPart = -1500000000  # LowPart is a signed 32-bit LONG in COM

        field_mock = MagicMock()
        field_mock.Value = large_int
        mock_rs.Fields.return_value = field_mock

        mock_conn.Execute.return_value = (mock_rs, None)
        mock_win32com.client.Dispatch.return_value = mock_conn

        results = executor.execute_query("(objectClass=computer)", ["lastLogonTimestamp"])

        assert len(results) == 1
        value = results[0]["lastLogonTimestamp"]
        assert isinstance(value, int)
        assert value == (30 << 32) + (large_int.LowPart + (1 << 32))

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_plain_scalar_fields_pass_through_unchanged(self, mock_win32com, mock_pythoncom, executor):
        """Fields without HighPart/LowPart (ordinary strings, etc.) must not be
        touched by the LargeInteger materialization path."""
        mock_conn = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = False

        def eof_after_first(*_a, **_k):
            mock_rs.EOF = True
        mock_rs.MoveNext.side_effect = eof_after_first

        field_mock = MagicMock()
        field_mock.Value = "WORKSTATION01"
        mock_rs.Fields.return_value = field_mock

        mock_conn.Execute.return_value = (mock_rs, None)
        mock_win32com.client.Dispatch.return_value = mock_conn

        results = executor.execute_query("(objectClass=computer)", ["name"])

        assert results[0]["name"] == "WORKSTATION01"


class TestPagedSearch:
    """The ADsDSOObject provider runs an UNPAGED search unless "Page Size" is set,
    and an unpaged search dies partway through iteration - from rs.MoveNext(), not
    from Execute() - once the result set crosses the DC's MaxPageSize policy
    (1000 by default): ERROR_DS_SIZELIMIT_EXCEEDED, 0x80072023, "The size limit
    for this request was exceeded". That preference can only be set on an
    ADODB.Command, so execute_query must go through one rather than calling
    Connection.Execute()."""

    @staticmethod
    def _dispatch_map(mock_win32com, mock_conn, mock_cmd):
        mock_win32com.client.Dispatch.side_effect = lambda progid: {
            "ADODB.Connection": mock_conn,
            "ADODB.Command": mock_cmd,
        }[progid]

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_page_size_preference_is_set_before_execute(self, mock_win32com, mock_pythoncom, executor):
        mock_conn = MagicMock()
        mock_cmd = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = True
        mock_cmd.Execute.return_value = (mock_rs, None)
        # A bare MagicMock returns the SAME child for every Properties(...) call
        # regardless of argument, so keep one property object per name.
        props = {}
        mock_cmd.Properties.side_effect = lambda name: props.setdefault(name, MagicMock())
        self._dispatch_map(mock_win32com, mock_conn, mock_cmd)

        executor.execute_query("(objectClass=computer)", ["name"])

        assert props["Page Size"].Value == LDAP_PAGE_SIZE
        # ...and the query itself ran on the Command, not on the (unpageable)
        # Connection.Execute() path this replaced.
        mock_cmd.Execute.assert_called_once()
        mock_conn.Execute.assert_not_called()
        assert mock_cmd.CommandText.endswith("(objectClass=computer);name;subtree")
        assert mock_cmd.ActiveConnection is mock_conn

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_optional_preference_rejection_does_not_fail_the_query(self, mock_win32com, mock_pythoncom, executor):
        """Timeout/Cache Results are conveniences - a provider that doesn't
        expose them must not take the whole query down with it."""
        mock_conn = MagicMock()
        mock_cmd = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = True
        mock_cmd.Execute.return_value = (mock_rs, None)

        def properties(name):
            if name in ("Timeout", "Cache Results"):
                raise RuntimeError(f"provider does not support {name}")
            return MagicMock()
        mock_cmd.Properties.side_effect = properties
        self._dispatch_map(mock_win32com, mock_conn, mock_cmd)

        assert executor.execute_query("(objectClass=computer)", ["name"]) == []

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_page_size_rejection_fails_loudly(self, mock_win32com, mock_pythoncom, executor):
        """Page Size is not optional: silently falling back to an unpaged query
        is exactly the size-limit bug this replaced, so it must surface."""
        mock_conn = MagicMock()
        mock_cmd = MagicMock()
        mock_cmd.Properties.side_effect = RuntimeError("provider does not support Page Size")
        self._dispatch_map(mock_win32com, mock_conn, mock_cmd)

        with pytest.raises(RuntimeError, match="Page Size"):
            executor.execute_query("(objectClass=computer)", ["name"])

        mock_cmd.Execute.assert_not_called()
        mock_conn.Close.assert_called_once()
        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_recordset_returned_bare_is_still_usable(self, mock_win32com, mock_pythoncom, executor):
        """Command.Execute() normally hands back (recordset, RecordsAffected)
        because RecordsAffected is an [out] param, but pywin32 only unpacks that
        when it can resolve ADO's type info - handle the bare-recordset shape too."""
        mock_conn = MagicMock()
        mock_cmd = MagicMock()
        mock_rs = MagicMock()
        mock_rs.EOF = True
        mock_cmd.Execute.return_value = mock_rs  # not a tuple
        self._dispatch_map(mock_win32com, mock_conn, mock_cmd)

        assert executor.execute_query("(objectClass=computer)", ["name"]) == []
        mock_rs.Close.assert_called_once()


DC_FQDN = "dc01.corp.example.com"
DOMAIN_NC = "DC=corp,DC=example,DC=com"


def pinned_dc(host=DC_FQDN, nc=DOMAIN_NC):
    return PinnedDomainController(
        dns_host_name=host, default_naming_context=nc,
        is_read_only=False, source="configured", configured_as="dc01")


def pinned_executor():
    selector = MagicMock()
    selector.select.return_value = pinned_dc()
    return LdapQueryExecutor(dc_selector=selector), selector


class TestAdsPath:
    """adspath() is the one builder for every ADsPath in the services layer: a
    raw f"LDAP://..." anywhere else is a serverless bind that can land on a
    different DC than the one this run pinned."""

    def test_unpinned_adspath_is_serverless(self):
        assert LdapQueryExecutor().adspath("CN=G,DC=corp") == "LDAP://CN=G,DC=corp"

    def test_pinned_adspath_is_server_qualified(self):
        ex, _ = pinned_executor()
        assert ex.adspath("CN=G,DC=corp") == f"LDAP://{DC_FQDN}/CN=G,DC=corp"

    def test_slash_in_dn_escaped_in_adspath(self):
        """A '/' in an RDN (e.g. CN=Dept/Finance) must be backslash-escaped or
        ADSI reads the rest as a path segment."""
        dn = "CN=Dept/Finance,DC=corp"
        assert LdapQueryExecutor().adspath(dn) == "LDAP://CN=Dept\\/Finance,DC=corp"
        ex, _ = pinned_executor()
        assert ex.adspath(dn) == f"LDAP://{DC_FQDN}/CN=Dept\\/Finance,DC=corp"


class TestDomainControllerSelection:
    def test_pinned_adspath_and_query_base_are_server_qualified(self):
        ex, _ = pinned_executor()
        mock_conn, mock_cmd, mock_rs = MagicMock(), MagicMock(), MagicMock()
        mock_rs.EOF = True
        mock_cmd.Execute.return_value = (mock_rs, None)
        with patch.object(lqe, "pythoncom", create=True), \
                patch.object(lqe, "win32com", create=True) as mock_win32com:
            mock_win32com.client.Dispatch.side_effect = lambda progid: {
                "ADODB.Connection": mock_conn, "ADODB.Command": mock_cmd}[progid]

            ex.execute_query("(objectClass=computer)", ["name"])

        assert mock_cmd.CommandText.startswith(
            "<LDAP://dc01.corp.example.com/DC=corp,DC=example,DC=com>;")

    def test_selection_runs_once_even_after_query_failure(self):
        ex, selector = pinned_executor()
        with patch.object(lqe, "pythoncom", create=True), \
                patch.object(lqe, "win32com", create=True) as mock_win32com:
            mock_win32com.client.Dispatch.side_effect = RuntimeError("COM class not registered")
            for _ in range(2):
                with pytest.raises(RuntimeError, match="COM class not registered"):
                    ex.execute_query("(objectClass=computer)", ["name"])

        selector.select.assert_called_once_with(ex.read_root_dse)

    def test_serverless_fallback_selection_is_also_cached(self):
        """A selector that returns None (the serverless fallback) is a successful
        selection: it must not be retried on every call."""
        selector = MagicMock()
        selector.select.return_value = None
        ex = LdapQueryExecutor(dc_selector=selector)

        assert ex.pinned_domain_controller() is None
        assert ex.pinned_domain_controller() is None
        assert ex.adspath("CN=G,DC=corp") == "LDAP://CN=G,DC=corp"
        selector.select.assert_called_once()

    def test_selection_failure_is_sticky_and_never_falls_back_to_serverless(self):
        selector = MagicMock()
        selector.select.side_effect = NoUsableDomainControllerError("none usable")
        ex = LdapQueryExecutor(dc_selector=selector)

        for _ in range(3):
            with pytest.raises(NoUsableDomainControllerError):
                ex.adspath("CN=G,DC=corp")

        selector.select.assert_called_once()

    def test_selection_error_propagates_without_com_init(self, caplog):
        selector = MagicMock()
        selector.select.side_effect = NoUsableDomainControllerError("none usable")
        ex = LdapQueryExecutor(dc_selector=selector)

        with patch.object(lqe, "pythoncom", create=True) as mock_pythoncom, \
                patch.object(lqe, "win32com", create=True), \
                caplog.at_level(logging.DEBUG):
            with pytest.raises(NoUsableDomainControllerError):
                ex.execute_query("(objectClass=computer)", ["name"])

        mock_pythoncom.CoInitialize.assert_not_called()
        mock_pythoncom.CoUninitialize.assert_not_called()
        assert not [r for r in caplog.records if r.getMessage().startswith("AD query failed")]

    def test_pinned_naming_context_needs_no_serverless_root_dse(self):
        ex, _ = pinned_executor()
        ex.read_root_dse = MagicMock()

        assert ex.get_default_naming_context() == DOMAIN_NC
        ex.read_root_dse.assert_not_called()

    def test_unpinned_naming_context_read_once_via_root_dse(self):
        ex = LdapQueryExecutor()
        ex.read_root_dse = MagicMock(return_value={"defaultNamingContext": DOMAIN_NC})

        assert ex.get_default_naming_context() == DOMAIN_NC
        assert ex.get_default_naming_context() == DOMAIN_NC
        ex.read_root_dse.assert_called_once_with(None)

    def test_domain_controller_property_never_selects(self):
        ex, selector = pinned_executor()

        assert ex.domain_controller == ""
        selector.select.assert_not_called()

        ex.pinned_domain_controller()
        assert ex.domain_controller == DC_FQDN

    def test_no_selector_means_no_pinned_dc(self):
        ex = LdapQueryExecutor()
        assert ex.pinned_domain_controller() is None
        assert ex.domain_controller == ""


class TestReadRootDse:
    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_read_root_dse_uses_server_path_and_returns_plain_values(self, mock_win32com, mock_pythoncom):
        root = MagicMock()
        values = {"dnsHostName": "dc01.corp.example.com", "defaultNamingContext": DOMAIN_NC}
        root.Get.side_effect = values.__getitem__
        root.GetEx.return_value = ("1.2.3", "4.5.6")
        mock_win32com.client.GetObject.return_value = root

        ex = LdapQueryExecutor()
        result = ex.read_root_dse("dc01")
        serverless = ex.read_root_dse(None)

        paths = [c.args[0] for c in mock_win32com.client.GetObject.call_args_list]
        assert paths == ["LDAP://dc01/RootDSE", "LDAP://RootDSE"]
        assert result == {
            "dnsHostName": "dc01.corp.example.com",
            "defaultNamingContext": DOMAIN_NC,
            "supportedCapabilities": ["1.2.3", "4.5.6"],
        }
        assert serverless == result
        root.GetEx.assert_called_with("supportedCapabilities")
        assert mock_pythoncom.CoInitialize.call_count == 2
        assert mock_pythoncom.CoUninitialize.call_count == 2

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_unreadable_capabilities_become_none(self, mock_win32com, mock_pythoncom):
        root = MagicMock()
        root.Get.return_value = "x"
        root.GetEx.side_effect = RuntimeError("attribute not found")
        mock_win32com.client.GetObject.return_value = root

        assert LdapQueryExecutor().read_root_dse(None)["supportedCapabilities"] is None

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_unreadable_dns_host_name_is_empty_and_naming_context_still_discovered(
            self, mock_win32com, mock_pythoncom):
        # The serverless path only ever needed defaultNamingContext; reading
        # dnsHostName for DC selection must not make that discovery fail.
        root = MagicMock()

        def get(attr):
            if attr == "dnsHostName":
                raise RuntimeError("attribute not found")
            return DOMAIN_NC
        root.Get.side_effect = get
        root.GetEx.return_value = ()
        mock_win32com.client.GetObject.return_value = root

        ex = LdapQueryExecutor()
        assert ex.read_root_dse(None)["dnsHostName"] == ""
        assert ex.get_default_naming_context() == DOMAIN_NC

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_none_dns_host_name_is_empty_not_the_string_none(self, mock_win32com, mock_pythoncom):
        # str(None) == "None" would pin every action to a host called "None".
        root = MagicMock()
        root.Get.side_effect = lambda attr: None if attr == "dnsHostName" else DOMAIN_NC
        root.GetEx.return_value = ()
        mock_win32com.client.GetObject.return_value = root

        assert LdapQueryExecutor().read_root_dse("dc01")["dnsHostName"] == ""

    @patch("src.services.ldap_query_executor.pythoncom", create=True)
    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_read_root_dse_failure_propagates_and_uninitialises_com(self, mock_win32com, mock_pythoncom):
        mock_win32com.client.GetObject.side_effect = RuntimeError("server not operational")

        with pytest.raises(RuntimeError, match="server not operational"):
            LdapQueryExecutor().read_root_dse("dc01")

        mock_pythoncom.CoUninitialize.assert_called_once()

    @patch("src.services.ldap_query_executor.win32com", create=True)
    def test_read_root_dse_uses_server_path_and_releases_object_before_uninit(self, mock_win32com):
        """COM lifecycle invariant: the RootDSE object must be unreferenced by
        the time CoUninitialize() fires. Same weakref pattern as
        test_ad_group_service.py."""

        class _RootDse:
            def Get(self, _name):
                return "x"

            def GetEx(self, _name):
                return ["1.2.3"]

        holder = {}

        def make_root(_path):
            root = _RootDse()
            holder["ref"] = weakref.ref(root)
            return root

        mock_win32com.client.GetObject.side_effect = make_root
        captured = {}

        def on_uninit():
            gc.collect()
            captured["alive"] = holder["ref"]() is not None

        ex = LdapQueryExecutor()
        ex.init_com = MagicMock()
        ex.uninit_com = MagicMock(side_effect=on_uninit)

        ex.read_root_dse("dc01")

        assert ex.uninit_com.called, "uninit_com never ran - test wired wrong"
        assert captured["alive"] is False


class TestEscapeFilterValue:
    def test_escape_filter_value_rfc4515(self):
        assert escape_filter_value("plain-host01") == "plain-host01"
        assert escape_filter_value("a*b") == "a\\2ab"
        assert escape_filter_value("(x)") == "\\28x\\29"
        assert escape_filter_value("a\\b") == "a\\5cb"
        assert escape_filter_value("a\x00b") == "a\\00b"

    def test_backslash_escaped_first_so_escapes_are_not_double_escaped(self):
        # If '*' were escaped before the backslash, the backslash it introduces
        # would be escaped again.
        assert escape_filter_value("*\\") == "\\2a\\5c"


class TestReadAdsiExtendedError:
    def test_read_adsi_extended_error_parses_tuple_and_swallows_failure(self):
        fake = MagicMock()
        text = "00000561: SvcErr: DSID-031A1254, problem 5003 (WILL_NOT_PERFORM), data 0"
        fake.ADsGetLastError.return_value = (1, text, "LDAP Provider")
        with patch.object(lqe, "_adsi", fake):
            assert read_adsi_extended_error() == AdsiExtendedError(
                code=1, text=text, provider="LDAP Provider")

        fake.ADsGetLastError.side_effect = RuntimeError("no last error")
        with patch.object(lqe, "_adsi", fake):
            assert read_adsi_extended_error() is None

    def test_read_adsi_extended_error_is_none_when_adsi_unavailable(self):
        with patch.object(lqe, "_adsi", None):
            assert read_adsi_extended_error() is None
