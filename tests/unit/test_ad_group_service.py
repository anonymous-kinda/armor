"""
Unit tests for ADGroupService.

Includes real coverage of add_to_group/remove_from_group against a mocked
win32com.client COM layer - previously these method bodies were never
exercised by any test (only ever referenced as bare MagicMock stand-ins).
"""
import gc
import weakref

import pytest
from unittest.mock import MagicMock, patch
from src.services.ad_group_service import ADGroupService
from src.services.ldap_query_executor import LdapQueryExecutor


@pytest.fixture
def executor():
    return LdapQueryExecutor()

@pytest.fixture
def group_service(executor):
    return ADGroupService(executor)


class FakeComError(Exception):
    """Stand-in for pywin32's com_error, which can't be constructed off-Windows.

    Same args shape: (hresult, description, excepinfo, argerror), where hresult
    is the generic DISP_E_EXCEPTION and the real provider code sits at
    excepinfo[5] - the shape ADSI errors actually arrive in.
    """


def com_error(scode: int) -> FakeComError:
    return FakeComError(-2147352567, "Exception occurred",
                        (0, None, None, None, 0, scode), None)


ALREADY_EXISTS = -2147019886   # 0x80071392 ERROR_OBJECT_ALREADY_EXISTS
NOT_A_MEMBER = -2147023519     # 0x80070561 ERROR_MEMBER_NOT_IN_ALIAS
ACCESS_DENIED = -2147024891    # 0x80070005 E_ACCESSDENIED


class TestGroupCache:
    """Test group membership cache."""

    def test_group_cache_hit(self, group_service):
        """Test group membership cache."""
        group_service._group_membership_cache["Test_Quarantine_Group"] = [
            "COMPUTER1",
            "COMPUTER2",
            "COMPUTER3"
        ]

        members = group_service.get_group_members("Test_Quarantine_Group")
        assert len(members) == 3
        assert "COMPUTER1" in members

    def test_group_members_queries_when_not_cached(self, group_service, executor):
        """A cache miss queries AD: first resolves the group DN, then its recursive member list."""
        executor.execute_query = MagicMock(side_effect=[
            [{"distinguishedName": "CN=Q_GRP,DC=corp"}],
            [{"name": "HOST1"}, {"name": "HOST2"}],
        ])

        members = group_service.get_group_members("Q_GRP")

        assert members == ["HOST1", "HOST2"]
        assert executor.execute_query.call_count == 2
        # Result gets cached for next time
        assert group_service._group_membership_cache["Q_GRP"] == ["HOST1", "HOST2"]

    def test_group_members_not_found_returns_empty(self, group_service, executor):
        executor.execute_query = MagicMock(return_value=[])
        assert group_service.get_group_members("NoSuchGroup") == []

    def test_group_members_query_failure_propagates(self, group_service, executor):
        """A failed roster query must NOT degrade to an empty list: the reconciler
        treats these rosters as ground truth, so "[] because AD errored" reads as
        "the group is empty" and turns one failed query into an ADD for every
        target host plus zero releases."""
        executor.execute_query = MagicMock(side_effect=Exception("size limit exceeded"))

        with pytest.raises(Exception, match="size limit exceeded"):
            group_service.get_group_members("Q_GRP")

        assert "Q_GRP" not in group_service._group_membership_cache


class TestGetGroupDn:
    def test_resolves_dn(self, group_service, executor):
        executor.execute_query = MagicMock(return_value=[{"distinguishedName": "CN=Q_GRP,DC=corp"}])
        assert group_service.get_group_dn("Q_GRP") == "CN=Q_GRP,DC=corp"

    def test_not_found_returns_none(self, group_service, executor):
        executor.execute_query = MagicMock(return_value=[])
        assert group_service.get_group_dn("NoSuchGroup") is None

    def test_query_error_returns_none(self, group_service, executor):
        executor.execute_query = MagicMock(side_effect=Exception("LDAP down"))
        assert group_service.get_group_dn("Q_GRP") is None

    def test_successful_resolution_is_cached(self, group_service, executor):
        """Every other AD read path here (get_computer_info, get_computers_batch,
        get_group_members) caches; get_group_dn didn't. There are only ever a
        handful of distinct groups per region, but this is called once per
        quarantine/release action in Phase 6 - uncached, that's a redundant
        full LDAP round-trip (COM init + new ADODB connection) per action
        resolving the same DN over and over."""
        executor.execute_query = MagicMock(return_value=[{"distinguishedName": "CN=Q_GRP,DC=corp"}])

        first = group_service.get_group_dn("Q_GRP")
        second = group_service.get_group_dn("Q_GRP")

        assert first == "CN=Q_GRP,DC=corp"
        assert second == "CN=Q_GRP,DC=corp"
        executor.execute_query.assert_called_once()

    def test_not_found_result_is_not_cached(self, group_service, executor):
        """A miss must not stick - retry live next call (matches
        get_group_members' behavior of not negative-caching a failed lookup)."""
        executor.execute_query = MagicMock(return_value=[])

        group_service.get_group_dn("NoSuchGroup")
        group_service.get_group_dn("NoSuchGroup")

        assert executor.execute_query.call_count == 2

    def test_error_is_not_cached(self, group_service, executor):
        """A transient AD hiccup must not poison the cache with a permanent None."""
        executor.execute_query = MagicMock(side_effect=Exception("LDAP down"))

        group_service.get_group_dn("Q_GRP")
        group_service.get_group_dn("Q_GRP")

        assert executor.execute_query.call_count == 2

    def test_cache_is_keyed_per_group_name(self, group_service, executor):
        executor.execute_query = MagicMock(side_effect=[
            [{"distinguishedName": "CN=A,DC=corp"}],
            [{"distinguishedName": "CN=B,DC=corp"}],
        ])

        assert group_service.get_group_dn("GRP_A") == "CN=A,DC=corp"
        assert group_service.get_group_dn("GRP_B") == "CN=B,DC=corp"
        assert executor.execute_query.call_count == 2


class TestAddToGroup:
    def test_missing_dns_returns_false(self, group_service):
        assert group_service.add_to_group("", "CN=Q_GRP,DC=corp") is False
        assert group_service.add_to_group("CN=host,DC=corp", "") is False

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_success(self, mock_win32com, group_service, executor):
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_group = MagicMock()
        mock_win32com.client.GetObject.return_value = mock_group

        result = group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result is True
        mock_win32com.client.GetObject.assert_called_with("LDAP://CN=Q_GRP,DC=corp")
        mock_group.Add.assert_called_with("LDAP://CN=host,DC=corp")
        executor.init_com.assert_called_once()
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_failure_returns_false(self, mock_win32com, group_service, executor):
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_win32com.client.GetObject.side_effect = Exception("COM error")

        result = group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result is False
        # COM is still uninitialized even on failure
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_when_already_a_member_is_success(self, mock_win32com, group_service, executor):
        """IADsGroup::Add on an existing member raises ERROR_OBJECT_ALREADY_EXISTS.
        The end state is what we wanted, so report success - otherwise the pipeline
        re-plans the same ADD every run and logs a failure every run."""
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_group = MagicMock()
        mock_group.Add.side_effect = com_error(ALREADY_EXISTS)
        mock_win32com.client.GetObject.return_value = mock_group
        group_service._group_membership_cache["Q_GRP"] = ["OLDHOST"]

        assert group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp") is True
        assert "Q_GRP" not in group_service._group_membership_cache
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_other_com_error_still_fails(self, mock_win32com, group_service, executor):
        """Only "already true" outcomes are absolved - a permissions failure is
        still a failure."""
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_group = MagicMock()
        mock_group.Add.side_effect = com_error(ACCESS_DENIED)
        mock_win32com.client.GetObject.return_value = mock_group

        assert group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp") is False

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_invalidates_cache_for_group(self, mock_win32com, group_service, executor):
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_win32com.client.GetObject.return_value = MagicMock()
        group_service._group_membership_cache["Q_GRP"] = ["OLDHOST"]

        group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert "Q_GRP" not in group_service._group_membership_cache


class TestRemoveFromGroup:
    def test_missing_dns_returns_false(self, group_service):
        assert group_service.remove_from_group("", "CN=Q_GRP,DC=corp") is False
        assert group_service.remove_from_group("CN=host,DC=corp", "") is False

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_success(self, mock_win32com, group_service, executor):
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_group = MagicMock()
        mock_win32com.client.GetObject.return_value = mock_group

        result = group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result is True
        mock_group.Remove.assert_called_with("LDAP://CN=host,DC=corp")
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_when_not_a_member_is_success(self, mock_win32com, group_service, executor):
        """Mirror of the add case: removing a computer that isn't in the group
        already leaves AD in the desired state."""
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_group = MagicMock()
        mock_group.Remove.side_effect = com_error(NOT_A_MEMBER)
        mock_win32com.client.GetObject.return_value = mock_group

        assert group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp") is True
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_failure_returns_false(self, mock_win32com, group_service, executor):
        executor.init_com = MagicMock()
        executor.uninit_com = MagicMock()
        mock_win32com.client.GetObject.side_effect = Exception("COM error")

        result = group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result is False
        executor.uninit_com.assert_called_once()


class _AdsiGroup:
    """Stand-in for the ADSI group object GetObject returns.

    A plain class, not a MagicMock, for two reasons: it supports weak references
    with no strong ref retained anywhere by the mock framework, and it keeps the
    reference graph small enough to reason about (only Add/Remove hang off it,
    and their recorded call args are strings, not the object itself).
    """
    def __init__(self):
        self.Add = MagicMock()
        self.Remove = MagicMock()


def _group_object_alive_at_uninit(mock_win32com, executor, call) -> bool:
    """Run `call`, reporting whether the ADSI group object was still strongly
    referenced at the moment uninit_com() fired.

    GetObject is wired as a side_effect factory rather than a return_value so the
    mock itself never retains the object - the only strong reference in existence
    is the one inside the method under test.
    """
    ref_holder = {}

    def make_group(_path):
        group = _AdsiGroup()
        ref_holder["ref"] = weakref.ref(group)
        return group

    mock_win32com.client.GetObject.side_effect = make_group

    captured = {}

    def on_uninit():
        gc.collect()
        captured["alive"] = ref_holder["ref"]() is not None

    executor.init_com = MagicMock()
    executor.uninit_com = MagicMock(side_effect=on_uninit)

    call()

    assert executor.uninit_com.called, "uninit_com never ran - test wired wrong"
    return captured["alive"]


class TestComReferenceDroppedBeforeUninit:
    """The ADSI group object must be released before CoUninitialize() runs.

    This is the same COM lifecycle invariant LdapQueryExecutor.execute_query is
    held to (see tests/unit/test_ldap_query_executor.py): a Python local still
    holding a live COM interface pointer when CoUninitialize() fires is what
    caused the intermittent COM failures on subsequent calls on the same thread.

    Unlike rs/conn there, there is no .Close() here to assert an ordering
    against - add_to_group/remove_from_group implement the invariant purely by
    rebinding `group = None` in their finally, before uninit_com(). So the
    observable proxy is a weakref: if the rebind ran, no strong reference to the
    object survives into uninit_com. Deleting those rebinds otherwise passes the
    entire suite silently, which is what these two tests exist to prevent.
    """

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_to_group_drops_group_reference_before_uninit(self, mock_win32com, group_service, executor):
        alive = _group_object_alive_at_uninit(
            mock_win32com, executor,
            lambda: group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp"),
        )
        assert alive is False, (
            "ADSI group object still referenced when CoUninitialize() ran - "
            "the `group = None` rebind in add_to_group's finally is missing"
        )

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_from_group_drops_group_reference_before_uninit(self, mock_win32com, group_service, executor):
        alive = _group_object_alive_at_uninit(
            mock_win32com, executor,
            lambda: group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp"),
        )
        assert alive is False, (
            "ADSI group object still referenced when CoUninitialize() ran - "
            "the `group = None` rebind in remove_from_group's finally is missing"
        )


class TestClearCache:
    def test_clear_cache(self, group_service):
        group_service._group_membership_cache["group1"] = ["pc1"]
        group_service._group_dn_cache["group1"] = "CN=group1,DC=corp"
        group_service.clear_cache()
        assert len(group_service._group_membership_cache) == 0
        assert len(group_service._group_dn_cache) == 0
