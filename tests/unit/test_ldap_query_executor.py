"""
Unit tests for LdapQueryExecutor, in particular execute_query()'s COM
lifecycle: the ADODB Connection/Recordset must be closed (releasing their
live AD/LDAP session) before CoUninitialize() tears down the apartment,
on every exit path - not just the success path.
"""
import pytest
from unittest.mock import MagicMock, Mock, patch

from src.services.ldap_query_executor import LDAP_PAGE_SIZE, LdapQueryExecutor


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
