"""
Unit tests for ADGroupService.

Includes real coverage of add_to_group/remove_from_group against a mocked
win32com.client COM layer - previously these method bodies were never
exercised by any test (only ever referenced as bare MagicMock stand-ins).
"""
import ast
import gc
import logging
import weakref
from pathlib import Path

import pytest
from unittest.mock import MagicMock, patch
from src.models.group_membership import (
    RemoveOutcome,
    REMOVE_FAILURE_AD_ERROR,
    REMOVE_FAILURE_IDENTITY_MISMATCH,
    REMOVE_FAILURE_MISSING_DN,
    REMOVE_FAILURE_NESTED_MEMBERSHIP,
    REMOVE_FAILURE_STILL_MEMBER,
    REMOVE_FAILURE_VERIFICATION_FAILED,
)
from src.services.ad_group_service import ADGroupService
from src.services.domain_controller import PinnedDomainController
from src.services.ldap_query_executor import AdsiExtendedError, LdapQueryExecutor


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
UNWILLING = -2147016651        # 0x80072035 LDAP 53 unwillingToPerform

IN_CHAIN_OID = "1.2.840.113556.1.4.1941"
COMPUTER_DN = "CN=host,OU=WS,DC=corp"
GROUP_DN = "CN=Q_GRP,DC=corp"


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
        # The roster filter still walks nested groups through the shared OID
        assert executor.execute_query.call_args_list[1].args[0] == (
            f"(&(objectClass=computer)(memberOf:{IN_CHAIN_OID}:=CN=Q_GRP,DC=corp))")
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


# -----------------------------------------------------------------------------
# Test helpers for the write paths
# -----------------------------------------------------------------------------

def _com(executor, order=None):
    """Replace COM init/uninit with mocks; optionally record the call order."""
    executor.init_com = MagicMock()
    executor.uninit_com = MagicMock(
        side_effect=(lambda: order.append("uninit")) if order is not None else None)


def _stub_verification(executor, direct=(), nested=(), order=None):
    """Answer the verification queries by filter: the in-chain one is `nested`,
    the plain memberOf one is `direct`. Every filter seen is kept on the mock."""
    def execute_query(ldap_filter, attributes, base_dn=None):
        if order is not None:
            order.append("query")
        rows = nested if IN_CHAIN_OID in ldap_filter else direct
        return [{"distinguishedName": dn} for dn in rows]

    executor.execute_query = MagicMock(side_effect=execute_query)
    return executor.execute_query


def _filters(query_mock):
    return [c.args[0] for c in query_mock.call_args_list]


def _group_raising(mock_win32com, error):
    group = MagicMock()
    group.Remove.side_effect = error
    group.Add.side_effect = error
    mock_win32com.client.GetObject.return_value = group
    return group


def _pinned_executor(host="dc01.corp"):
    selector = MagicMock()
    selector.select.return_value = PinnedDomainController(
        dns_host_name=host, default_naming_context="DC=corp",
        is_read_only=False, source="configured", configured_as=host)
    return LdapQueryExecutor(dc_selector=selector)


def _record(caplog, message):
    matches = [r for r in caplog.records if r.getMessage() == message]
    assert len(matches) == 1, [r.getMessage() for r in caplog.records]
    return matches[0]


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
    def test_missing_dns_is_failed_missing_dn(self, group_service):
        for computer_dn, group_dn in (("", GROUP_DN), (COMPUTER_DN, "")):
            result = group_service.remove_from_group(computer_dn, group_dn)
            assert result.outcome is RemoveOutcome.FAILED
            assert result.failure_reason == REMOVE_FAILURE_MISSING_DN
            assert not result

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_success(self, mock_win32com, group_service, executor):
        _com(executor)
        mock_group = MagicMock()
        mock_win32com.client.GetObject.return_value = mock_group

        result = group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result.outcome is RemoveOutcome.REMOVED
        assert result
        mock_group.Remove.assert_called_with("LDAP://CN=host,DC=corp")
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_failure_returns_falsy_failed(self, mock_win32com, group_service, executor):
        _com(executor)
        mock_win32com.client.GetObject.side_effect = Exception("COM error")

        result = group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_AD_ERROR
        assert not result
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_when_not_a_member_is_verified_absent(self, mock_win32com, group_service, executor):
        """Mirror of the add case, but never trusted: a not-a-member code only
        becomes success once the DC says the host is not in the group."""
        _com(executor)
        _group_raising(mock_win32com, com_error(NOT_A_MEMBER))
        _stub_verification(executor)

        result = group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp")

        assert result.outcome is RemoveOutcome.ALREADY_ABSENT
        assert result
        executor.uninit_com.assert_called_once()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_unwilling_and_absent_on_pinned_dc_is_already_absent(self, mock_win32com, group_service, executor):
        """The production symptom: IADsGroup.Remove returns 0x80072035 for a
        host that is not a direct member on the DC that took the write. Today
        that is logged as a failed release on every run."""
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        _stub_verification(executor)

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert result.outcome is RemoveOutcome.ALREADY_ABSENT
        assert result.hresult == "0x80072035"

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_unwilling_still_member_is_failed_still_member(self, mock_win32com, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        _stub_verification(executor, direct=["cn=HOST,ou=ws,dc=corp"])  # case-insensitive match

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_STILL_MEMBER
        assert not result

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_identity_mismatch_reports_actual_member_dns(self, mock_win32com, group_service, executor):
        """A different object with this name is the member. Reporting "absent"
        here is the silent false-success loop: every run purges approvals and
        audits a release while the real member stays in the group."""
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        other = "CN=host,OU=Old,DC=corp"
        _stub_verification(executor, direct=[other])

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_IDENTITY_MISMATCH
        assert result.member_dns == (other,)

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_nested_only_membership_is_failed(self, mock_win32com, group_service, executor):
        """Not a direct member but present through a nested group: IADsGroup.Remove
        cannot release it, so it is not "already absent"."""
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        query = _stub_verification(executor, nested=[COMPUTER_DN])

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_NESTED_MEMBERSHIP
        assert result.member_dns == (COMPUTER_DN,)
        assert len(_filters(query)) == 2

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_nested_check_runs_only_when_direct_is_empty(self, mock_win32com, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        query = _stub_verification(executor, direct=[COMPUTER_DN])

        group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert not any(IN_CHAIN_OID in f for f in _filters(query))

    @pytest.mark.parametrize("failing_query", [0, 1])
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_verification_query_error_is_failed_never_absent(
            self, mock_win32com, failing_query, group_service, executor, caplog):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        calls = []

        def execute_query(ldap_filter, attributes, base_dn=None):
            calls.append(ldap_filter)
            if len(calls) - 1 == failing_query:
                raise Exception("LDAP down")
            return []

        executor.execute_query = MagicMock(side_effect=execute_query)

        with caplog.at_level(logging.INFO):
            result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_VERIFICATION_FAILED
        assert _record(caplog, "Failed to remove computer from group").verification_error == "LDAP down"

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_member_row_without_dn_is_unverifiable_not_absent(self, mock_win32com, group_service, executor):
        # The DC answered with a matching member row but no distinguishedName.
        # That is "couldn't tell", never "absent" - dropping the row would book
        # a removal that did not happen as success.
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        executor.execute_query = MagicMock(return_value=[{"distinguishedName": None}])

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_VERIFICATION_FAILED

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_verification_filters_escape_name_dn_and_group(self, mock_win32com, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        query = _stub_verification(executor)

        group_service.remove_from_group(
            "CN=a\\,b,OU=x,DC=corp", "CN=G(1),OU=y,DC=corp", member_name="ab*c")

        direct, nested = _filters(query)
        assert direct == (
            "(&(objectClass=computer)"
            "(|(name=ab\\2ac)(distinguishedName=CN=a\\5c,b,OU=x,DC=corp))"
            "(memberOf=CN=G\\281\\29,OU=y,DC=corp))")
        assert nested == (
            "(&(objectClass=computer)"
            "(|(name=ab\\2ac)(distinguishedName=CN=a\\5c,b,OU=x,DC=corp))"
            f"(memberOf:{IN_CHAIN_OID}:=CN=G\\281\\29,OU=y,DC=corp))")
        for call in query.call_args_list:
            assert call.args[1] == ["distinguishedName"]

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_verification_without_member_name_uses_dn_rdn(self, mock_win32com, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        query = _stub_verification(executor)

        group_service.remove_from_group("CN=HOST01,OU=WS,DC=corp", GROUP_DN)
        group_service.remove_from_group("CN=a\\,b,OU=WS,DC=corp", GROUP_DN)

        first, _, second, _ = _filters(query)
        assert "(name=HOST01)" in first
        assert "(name=a,b)" in second

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_other_com_error_fails_without_verification(self, mock_win32com, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(ACCESS_DENIED))
        query = _stub_verification(executor)

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN)

        assert result.outcome is RemoveOutcome.FAILED
        assert result.failure_reason == REMOVE_FAILURE_AD_ERROR
        assert result.hresult == "0x80070005"
        query.assert_not_called()

    @patch("src.services.ad_group_service.read_adsi_extended_error")
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_extended_error_read_before_uninit_and_before_any_query(
            self, mock_win32com, mock_read_extended, group_service, executor):
        """ADsGetLastError is per-thread state: it must be read before CoUninitialize
        and before the verification query runs its own ADSI calls over it."""
        order = []
        _com(executor, order)
        _group_raising(mock_win32com, com_error(UNWILLING))
        _stub_verification(executor, order=order)

        def read_extended():
            order.append("extended")
            return AdsiExtendedError(code=0x561, text="00000561: SvcErr", provider="Active Directory")

        mock_read_extended.side_effect = read_extended

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert order[:3] == ["extended", "uninit", "query"]
        assert result.outcome is RemoveOutcome.ALREADY_ABSENT

    @patch("src.services.ad_group_service.read_adsi_extended_error", return_value=None)
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_missing_extended_error_still_fails_cleanly(self, mock_win32com, _read, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(ACCESS_DENIED))

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN)

        assert result.outcome is RemoveOutcome.FAILED
        assert result.extended_error == ""
        assert result.extended_error_code is None

    @patch("src.services.ad_group_service.read_adsi_extended_error")
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_failed_result_carries_diagnosis(self, mock_win32com, mock_read_extended, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(ACCESS_DENIED))
        mock_read_extended.return_value = AdsiExtendedError(
            code=5, text="00000005: SecErr", provider="Active Directory")

        result = group_service.remove_from_group(COMPUTER_DN, GROUP_DN)

        assert result.extended_error == "00000005: SecErr"
        assert result.extended_error_code == 5

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_already_absent_invalidates_cache(self, mock_win32com, group_service, executor):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        _stub_verification(executor)
        group_service._group_membership_cache["Q_GRP"] = ["OLDHOST"]

        group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        assert "Q_GRP" not in group_service._group_membership_cache

    @patch("src.services.ad_group_service.read_adsi_extended_error", return_value=None)
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_already_absent_logs_stable_warning_with_fields(
            self, mock_win32com, _read, group_service, executor, caplog):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        _stub_verification(executor)

        with caplog.at_level(logging.INFO):
            group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        record = _record(caplog, "Computer is not a member of group (verified) - treating as success")
        assert record.levelno == logging.WARNING
        assert (record.operation, record.computer_dn, record.group_dn, record.member_name,
                record.hresult) == ("remove", COMPUTER_DN, GROUP_DN, "host", "0x80072035")

    @patch("src.services.ad_group_service.read_adsi_extended_error")
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_failed_remove_logs_stable_message_with_diagnosis(
            self, mock_win32com, mock_read_extended, group_service, executor, caplog):
        _com(executor)
        _group_raising(mock_win32com, com_error(UNWILLING))
        mock_read_extended.return_value = AdsiExtendedError(
            code=0x561, text="00000561: SvcErr", provider="Active Directory")
        _stub_verification(executor, direct=[COMPUTER_DN])

        with caplog.at_level(logging.INFO):
            group_service.remove_from_group(COMPUTER_DN, GROUP_DN, member_name="host")

        record = _record(caplog, "Failed to remove computer from group")
        assert record.levelno == logging.ERROR
        assert record.exc_info is not None
        assert record.operation == "remove"
        assert record.failure_reason == REMOVE_FAILURE_STILL_MEMBER
        assert record.hresult == "0x80072035"
        assert record.extended_error == "00000561: SvcErr"
        assert record.extended_error_code == 0x561
        assert record.adsi_provider == "Active Directory"
        assert record.member_name == "host"
        assert tuple(record.member_dns) == ()

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_lifecycle_logs_keep_legacy_text(self, mock_win32com, group_service, executor, caplog):
        _com(executor)
        mock_win32com.client.GetObject.return_value = MagicMock()

        with caplog.at_level(logging.INFO):
            group_service.remove_from_group(COMPUTER_DN, GROUP_DN)

        assert _record(caplog, "Removing computer from group").operation == "remove"
        assert _record(caplog, "Successfully removed computer from group").group_dn == GROUP_DN


class TestWritePathsAndLogging:
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_write_paths_come_from_executor_adspath(self, mock_win32com):
        """Both the group bind and the member reference are server-qualified, so
        the write lands on the DC every read in this run used."""
        executor = _pinned_executor("dc01.corp")
        _com(executor)
        service = ADGroupService(executor)
        group = MagicMock()
        mock_win32com.client.GetObject.return_value = group

        service.add_to_group("CN=H,OU=WS,DC=corp", "CN=G,DC=corp")
        mock_win32com.client.GetObject.assert_called_with("LDAP://dc01.corp/CN=G,DC=corp")
        group.Add.assert_called_with("LDAP://dc01.corp/CN=H,OU=WS,DC=corp")

        service.remove_from_group("CN=H,OU=WS,DC=corp", "CN=G,DC=corp")
        group.Remove.assert_called_with("LDAP://dc01.corp/CN=H,OU=WS,DC=corp")

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_dc_selection_error_propagates_without_com(self, mock_win32com):
        """A sticky selection failure must abort (Raise rule), not become a
        FAILED remove that looks like one more AD hiccup."""
        selector = MagicMock()
        selector.select.side_effect = RuntimeError("no usable DC")
        executor = LdapQueryExecutor(dc_selector=selector)
        _com(executor)
        service = ADGroupService(executor)

        with pytest.raises(RuntimeError, match="no usable DC"):
            service.remove_from_group(COMPUTER_DN, GROUP_DN)
        executor.init_com.assert_not_called()

    @patch("src.services.ad_group_service.read_adsi_extended_error")
    @patch("src.services.ad_group_service.win32com", create=True)
    def test_failed_add_logs_stable_message_with_hresult_dc_and_dns(
            self, mock_win32com, mock_read_extended, caplog):
        executor = _pinned_executor("dc01.corp")
        _com(executor)
        service = ADGroupService(executor)
        _group_raising(mock_win32com, com_error(ACCESS_DENIED))
        mock_read_extended.return_value = AdsiExtendedError(
            code=5, text="00000005: SecErr", provider="Active Directory")

        with caplog.at_level(logging.INFO):
            assert service.add_to_group(COMPUTER_DN, GROUP_DN) is False

        record = _record(caplog, "Failed to add computer to group")
        assert record.levelno == logging.ERROR
        assert record.exc_info is not None
        assert record.operation == "add"
        assert (record.computer_dn, record.group_dn) == (COMPUTER_DN, GROUP_DN)
        assert record.domain_controller == "dc01.corp"
        assert record.hresult == "0x80070005"
        assert record.extended_error == "00000005: SecErr"
        assert record.extended_error_code == 5
        assert record.adsi_provider == "Active Directory"

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_lifecycle_logs_keep_legacy_text(self, mock_win32com, group_service, executor, caplog):
        _com(executor)
        mock_win32com.client.GetObject.return_value = MagicMock()

        with caplog.at_level(logging.INFO):
            group_service.add_to_group(COMPUTER_DN, GROUP_DN)

        assert _record(caplog, "Adding computer to group").operation == "add"
        assert _record(caplog, "Successfully added computer to group").computer_dn == COMPUTER_DN

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_already_member_logs_stable_warning(self, mock_win32com, group_service, executor, caplog):
        _com(executor)
        _group_raising(mock_win32com, com_error(ALREADY_EXISTS))

        with caplog.at_level(logging.INFO):
            assert group_service.add_to_group(COMPUTER_DN, GROUP_DN) is True

        record = _record(caplog, "Computer is already a member of group - treating as success")
        assert record.levelno == logging.WARNING

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_failure_messages_keep_legacy_prefix(self, mock_win32com, group_service, executor, caplog):
        """Existing greps and alerts match on the leading text."""
        _com(executor)
        _group_raising(mock_win32com, com_error(ACCESS_DENIED))

        with caplog.at_level(logging.INFO):
            group_service.remove_from_group(COMPUTER_DN, GROUP_DN)
            group_service.add_to_group(COMPUTER_DN, GROUP_DN)

        errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert any(m.startswith("Failed to remove computer") for m in errors)
        assert any(m.startswith("Failed to add computer") for m in errors)
        # Stable: the variable data is in extra, never in the message.
        assert all(COMPUTER_DN not in m and GROUP_DN not in m for m in errors)

    def test_no_raw_ldap_paths_outside_executor(self):
        """LdapQueryExecutor.adspath is the only ADsPath builder: a raw
        "LDAP://<dn>" anywhere else reintroduces the read/write DC race."""
        src = Path(__file__).resolve().parents[2] / "src"
        offenders = []
        for path in sorted(src.rglob("*.py")):
            if path.name == "ldap_query_executor.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docstrings = {
                id(node.body[0].value)
                for node in ast.walk(tree)
                if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.body and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
            }
            for node in ast.walk(tree):
                if isinstance(node, ast.JoinedStr):
                    first = node.values[0] if node.values else None
                    text = first.value if isinstance(first, ast.Constant) else ""
                elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and id(node) not in docstrings):
                    text = node.value
                else:
                    continue
                if text.startswith("LDAP://"):
                    offenders.append(f"{path.relative_to(src)}:{node.lineno}")
        assert offenders == []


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


def _group_object_alive_at_uninit(mock_win32com, executor, call, error=None) -> bool:
    """Run `call`, reporting whether the ADSI group object was still strongly
    referenced at the moment uninit_com() fired.

    GetObject is wired as a side_effect factory rather than a return_value so the
    mock itself never retains the object - the only strong reference in existence
    is the one inside the method under test. `error`, when given, makes the
    group's Add/Remove raise so the error path is the one measured.
    """
    ref_holder = {}

    def make_group(_path):
        group = _AdsiGroup()
        if error is not None:
            group.Add.side_effect = error
            group.Remove.side_effect = error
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
    against - _modify_membership (behind add_to_group/remove_from_group)
    implements the invariant purely by rebinding `group = None` in its finally,
    before uninit_com(). So the observable proxy is a weakref: if the rebind
    ran, no strong reference to the object survives into uninit_com. Deleting
    that rebind otherwise passes the entire suite silently, which is what these
    tests exist to prevent.
    """

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_add_to_group_drops_group_reference_before_uninit(self, mock_win32com, group_service, executor):
        alive = _group_object_alive_at_uninit(
            mock_win32com, executor,
            lambda: group_service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp"),
        )
        assert alive is False, (
            "ADSI group object still referenced when CoUninitialize() ran - "
            "the `group = None` rebind in _modify_membership's finally is missing"
        )

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_remove_from_group_drops_group_reference_before_uninit(self, mock_win32com, group_service, executor):
        alive = _group_object_alive_at_uninit(
            mock_win32com, executor,
            lambda: group_service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp"),
        )
        assert alive is False, (
            "ADSI group object still referenced when CoUninitialize() ran - "
            "the `group = None` rebind in _modify_membership's finally is missing"
        )

    @patch("src.services.ad_group_service.win32com", create=True)
    def test_modify_membership_error_path_drops_group_reference_before_uninit(
            self, mock_win32com, group_service, executor):
        """The error path reads the extended error inside the COM window and must
        still release the group object before CoUninitialize()."""
        attempts = []
        alive = _group_object_alive_at_uninit(
            mock_win32com, executor,
            lambda: attempts.append(group_service._modify_membership("remove", COMPUTER_DN, GROUP_DN)),
            error=com_error(ACCESS_DENIED),
        )
        assert attempts[0].error is not None
        assert alive is False, (
            "ADSI group object still referenced when CoUninitialize() ran on the "
            "error path - the `group = None` rebind in _modify_membership's finally is missing"
        )


class TestClearCache:
    def test_clear_cache(self, group_service):
        group_service._group_membership_cache["group1"] = ["pc1"]
        group_service._group_dn_cache["group1"] = "CN=group1,DC=corp"
        group_service.clear_cache()
        assert len(group_service._group_membership_cache) == 0
        assert len(group_service._group_dn_cache) == 0
