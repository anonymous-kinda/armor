import unittest
from unittest.mock import MagicMock, patch

from src.core.quarantine_action_executor import QuarantineActionExecutor
from src.models.asset_record import AssetRecord
from src.models.group_membership import (
    REMOVE_FAILURE_IDENTITY_MISMATCH,
    REMOVE_FAILURE_NESTED_MEMBERSHIP,
    REMOVE_FAILURE_VERIFICATION_FAILED,
    RemoveOutcome,
    RemoveResult,
)
from src.utils.run_status import get_run_status, CATEGORY_AD_ACTION


class TestExecuteOnlineCheck(unittest.TestCase):
    """execute()'s online check: the default (live, per-call) path, and the
    online_override fast path Pipeline Phase 6 uses to feed in a batch-
    precomputed status instead of blocking on a fresh ping per action."""

    def setUp(self):
        self.ad = MagicMock()
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
        self.ad.remove_from_group.return_value = True
        self.audit = MagicMock()

    def test_online_override_true_skips_live_checker(self):
        online_checker = MagicMock()
        executor = QuarantineActionExecutor(self.ad, self.audit, "CON", online_checker=online_checker)

        result = executor.execute("host1.corp", "Q_GRP", "remove", "released", require_online=True, online_override=True)

        self.assertTrue(result)
        online_checker.assert_not_called()
        self.ad.remove_from_group.assert_called_once()

    def test_online_override_false_skips_action_without_calling_checker(self):
        online_checker = MagicMock()
        executor = QuarantineActionExecutor(self.ad, self.audit, "CON", online_checker=online_checker)

        result = executor.execute("host1.corp", "Q_GRP", "remove", "released", require_online=True, online_override=False)

        self.assertFalse(result)
        online_checker.assert_not_called()
        self.ad.remove_from_group.assert_not_called()
        self.audit.log_action.assert_called_once_with(
            "released_skipped_offline", uuid="", dns_name="host1.corp", region="CON", reason="System Offline"
        )

    def test_online_override_none_falls_back_to_live_checker(self):
        """Standalone usage (no Pipeline batching involved) must behave exactly
        as before this fix: online_override defaults to None, so execute()
        calls the live checker per action, unchanged."""
        online_checker = MagicMock(return_value=True)
        executor = QuarantineActionExecutor(self.ad, self.audit, "CON", online_checker=online_checker)

        result = executor.execute("host1.corp", "Q_GRP", "remove", "released", require_online=True)

        self.assertTrue(result)
        online_checker.assert_called_once_with("host1.corp")

    def test_require_online_false_ignores_override(self):
        online_checker = MagicMock()
        executor = QuarantineActionExecutor(self.ad, self.audit, "CON", online_checker=online_checker)

        result = executor.execute("host1.corp", "Q_GRP", "add", "quarantined", require_online=False, online_override=False)

        self.assertTrue(result)
        online_checker.assert_not_called()


class TestDispositionNote(unittest.TestCase):
    """execute()'s optional disposition_note lets a caller (Pipeline Phase 6)
    annotate the success audit reason with context the bare action/group
    can't express on its own - e.g. "this REMOVE is a tier change, not a
    release" - without renaming the audit_ref action-type string itself."""

    def setUp(self):
        self.ad = MagicMock()
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
        self.ad.remove_from_group.return_value = True
        self.ad.add_to_group.return_value = True
        self.audit = MagicMock()
        self.executor = QuarantineActionExecutor(self.ad, self.audit, "CON")

    def test_note_appended_to_reason_when_given(self):
        self.executor.execute(
            "host1.corp", "Q_GRP", "remove", "released", require_online=False,
            disposition_note="tier change, not a release - target phase is now PreQuarantine",
        )

        self.audit.log_action.assert_called_once_with(
            "released", uuid="", dns_name="host1.corp", region="CON",
            reason="Remove from Q_GRP Executed (tier change, not a release - target phase is now PreQuarantine)",
        )

    def test_reason_unchanged_when_note_omitted(self):
        """Default (no note) must produce byte-for-byte the same reason text
        as before this parameter existed - standalone/existing callers are
        unaffected."""
        self.executor.execute("host1.corp", "Q_GRP", "remove", "released", require_online=False)

        self.audit.log_action.assert_called_once_with(
            "released", uuid="", dns_name="host1.corp", region="CON",
            reason="Remove from Q_GRP Executed",
        )

    def test_note_only_affects_success_reason_not_failure_reasons(self):
        self.ad.remove_from_group.return_value = False

        self.executor.execute(
            "host1.corp", "Q_GRP", "remove", "released", require_online=False,
            disposition_note="tier change",
        )

        # Failure audits now carry diagnostic fields too; the note must still
        # never leak into the failure reason itself.
        self.audit.log_action.assert_called_once()
        self.assertEqual(self.audit.log_action.call_args.args, ("released_failed",))
        self.assertEqual(
            self.audit.log_action.call_args.kwargs["reason"],
            "Remove from Q_GRP Failed (AD operation unsuccessful)",
        )


class TestPrecheckOnline(unittest.TestCase):
    """precheck_online() must batch through network_utils.check_hosts_online,
    honoring whatever checker this executor was built with - the same seam
    execute() itself uses - so tests/callers that inject a fake online_checker
    still get consistent behavior for the batched precheck path."""

    def setUp(self):
        self.ad = MagicMock()
        self.audit = MagicMock()

    def test_uses_configured_online_checker(self):
        online_checker = MagicMock(side_effect=lambda h: h != "offline-host")
        executor = QuarantineActionExecutor(self.ad, self.audit, "CON", online_checker=online_checker)

        with patch("src.core.quarantine_action_executor.network_utils.check_hosts_online") as mock_batch:
            mock_batch.return_value = {"host1": True, "offline-host": False}
            result = executor.precheck_online(["host1", "offline-host"])

        self.assertEqual(result, {"host1": True, "offline-host": False})
        mock_batch.assert_called_once_with(["host1", "offline-host"], checker=online_checker)

    @patch("src.core.quarantine_action_executor.network_utils.is_system_online")
    def test_defaults_to_module_is_system_online_when_no_override_configured(self, mock_is_online):
        executor = QuarantineActionExecutor(self.ad, self.audit, "CON")

        with patch("src.core.quarantine_action_executor.network_utils.check_hosts_online") as mock_batch:
            mock_batch.return_value = {"host1": True}
            executor.precheck_online(["host1"])

        mock_batch.assert_called_once_with(["host1"], checker=mock_is_online)


class TestResolveAssetIdentity(unittest.TestCase):
    def test_resolves_real_asset_directly(self):
        ad = MagicMock()
        executor = QuarantineActionExecutor(ad, MagicMock(), "CON")
        asset = AssetRecord(uuid="u1", dns_name="host1.corp", ip_address="1.1.1.1", netbios_name="", mac_address="",
                             ad_distinguished_name="CN=host1,DC=corp")

        dns_name, uuid, dn = executor._resolve_asset_identity(asset)

        self.assertEqual(dns_name, "host1.corp")
        self.assertEqual(uuid, "u1")
        self.assertEqual(dn, "CN=host1,DC=corp")
        ad.get_computer_info.assert_not_called()

    def test_resolves_ghost_host_via_ad_lookup(self):
        ad = MagicMock()
        ad.get_computer_info.return_value = {"DistinguishedName": "CN=ghost,DC=corp"}
        executor = QuarantineActionExecutor(ad, MagicMock(), "CON")

        dns_name, uuid, dn = executor._resolve_asset_identity("ghost.corp")

        self.assertEqual(dns_name, "ghost.corp")
        self.assertEqual(uuid, "")
        self.assertEqual(dn, "CN=ghost,DC=corp")
        ad.get_computer_info.assert_called_once_with("ghost.corp")


if __name__ == '__main__':
    unittest.main()


class TestFailuresDegradeTheRun(unittest.TestCase):
    """Every genuine failure exit marks the run degraded so main.py can exit
    non-zero. execute() returns False for skipped-offline too, which is NOT a
    failure - that distinction is the point of marking at the failure sites
    rather than on the return value."""

    def setUp(self):
        self.ad = MagicMock()
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
        self.audit = MagicMock()
        self.executor = QuarantineActionExecutor(self.ad, self.audit, "CON")
        get_run_status().reset()

    def test_ad_operation_failure_degrades(self):
        self.ad.add_to_group.return_value = False
        asset = AssetRecord(uuid="1", dns_name="host1.corp", ip_address="", netbios_name="",
                            mac_address="", ad_distinguished_name="CN=host1,DC=corp")

        result = self.executor.execute(asset, "Q_GRP", "add", "quarantined", require_online=False)

        self.assertFalse(result)
        self.assertEqual(get_run_status().counts(), {CATEGORY_AD_ACTION: 1})

    def test_unresolvable_group_dn_degrades(self):
        self.ad.get_group_dn.return_value = None
        asset = AssetRecord(uuid="1", dns_name="host1.corp", ip_address="", netbios_name="",
                            mac_address="", ad_distinguished_name="CN=host1,DC=corp")

        self.executor.execute(asset, "Q_GRP", "add", "quarantined", require_online=False)

        self.assertEqual(get_run_status().counts(), {CATEGORY_AD_ACTION: 1})

    def test_missing_asset_dn_degrades(self):
        asset = AssetRecord(uuid="1", dns_name="host1.corp", ip_address="", netbios_name="",
                            mac_address="", ad_distinguished_name="")

        self.executor.execute(asset, "Q_GRP", "add", "quarantined", require_online=False)

        self.assertEqual(get_run_status().counts(), {CATEGORY_AD_ACTION: 1})

    def test_offline_skip_does_not_degrade(self):
        """An offline host is a designed-for outcome (S-02) picked up by a future
        run, not a failure of this one."""
        result = self.executor.execute("host1.corp", "Q_GRP", "remove", "released",
                                       require_online=True, online_override=False)

        self.assertFalse(result)
        self.assertFalse(get_run_status().is_degraded)

    def test_successful_action_does_not_degrade(self):
        self.ad.add_to_group.return_value = True
        asset = AssetRecord(uuid="1", dns_name="host1.corp", ip_address="", netbios_name="",
                            mac_address="", ad_distinguished_name="CN=host1,DC=corp")

        self.executor.execute(asset, "Q_GRP", "add", "quarantined", require_online=False)

        self.assertFalse(get_run_status().is_degraded)


def _asset(name="host1", dns="host1.corp", dn="CN=host1,DC=corp"):
    return AssetRecord(uuid="u1", dns_name=dns, ip_address="", netbios_name="",
                       mac_address="", ad_distinguished_name=dn)


class TestRemoveOutcomes(unittest.TestCase):
    def setUp(self):
        self.ad = MagicMock()
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
        self.audit = MagicMock()
        self.report = MagicMock()
        self.executor = QuarantineActionExecutor(self.ad, self.audit, "CON")
        get_run_status().reset()

    def test_already_absent_is_success_with_distinct_audit_and_report(self):
        self.ad.remove_from_group.return_value = RemoveResult(
            RemoveOutcome.ALREADY_ABSENT, domain_controller="dc01.corp",
            hresult="0x80072030", extended_error="no such object")

        result = self.executor.execute(_asset(), "Q_GRP", "remove", "released",
                                       report=self.report, require_online=False)

        self.assertTrue(result)
        self.assertFalse(get_run_status().is_degraded)
        self.audit.log_action.assert_called_once_with(
            "released", uuid="u1", dns_name="host1.corp", region="CON",
            reason="Remove from Q_GRP Already Absent (verified on dc01.corp)",
            outcome="already_absent", computer_dn="CN=host1,DC=corp",
            group_dn="CN=Q_GRP,DC=corp", group_name="Q_GRP",
            hresult="0x80072030", extended_error="no such object",
            domain_controller="dc01.corp",
        )
        self.report.record_action.assert_called_once_with(
            "host1.corp", "REMOVE", "Q_GRP", "Already Absent", already_absent=True)

    def test_already_absent_serverless_bind_and_disposition_note(self):
        self.ad.remove_from_group.return_value = RemoveResult(RemoveOutcome.ALREADY_ABSENT)

        self.executor.execute(_asset(), "Q_GRP", "remove", "released", require_online=False,
                              disposition_note="tier change")

        self.assertEqual(
            self.audit.log_action.call_args.kwargs["reason"],
            "Remove from Q_GRP Already Absent (verified on serverless bind) (tier change)")

    def test_removed_result_success_audit_and_report_unchanged(self):
        self.ad.remove_from_group.return_value = RemoveResult(
            RemoveOutcome.REMOVED, domain_controller="dc01.corp")

        result = self.executor.execute(_asset(), "Q_GRP", "remove", "released",
                                       report=self.report, require_online=False)

        self.assertTrue(result)
        self.audit.log_action.assert_called_once_with(
            "released", uuid="u1", dns_name="host1.corp", region="CON",
            reason="Remove from Q_GRP Executed")
        self.report.record_action.assert_called_once_with(
            "host1.corp", "REMOVE", "Q_GRP", "Executed")

    def test_remove_failure_audit_carries_diagnostics(self):
        self.ad.remove_from_group.return_value = RemoveResult(
            RemoveOutcome.FAILED, domain_controller="dc01.corp", hresult="0x1",
            extended_error="boom", failure_reason=REMOVE_FAILURE_IDENTITY_MISMATCH,
            member_dns=("CN=other,DC=corp",))

        result = self.executor.execute(_asset(), "Q_GRP", "remove", "released",
                                       report=self.report, require_online=False)

        self.assertFalse(result)
        self.audit.log_action.assert_called_once_with(
            "released_failed", uuid="u1", dns_name="host1.corp", region="CON",
            reason="Remove from Q_GRP Failed (AD operation unsuccessful)",
            group_name="Q_GRP", computer_dn="CN=host1,DC=corp", group_dn="CN=Q_GRP,DC=corp",
            hresult="0x1", extended_error="boom", domain_controller="dc01.corp",
            failure_reason=REMOVE_FAILURE_IDENTITY_MISMATCH, member_dns=["CN=other,DC=corp"],
        )
        self.report.record_action.assert_called_once_with(
            "host1.corp", "FAILED", "Q_GRP", "Identity Mismatch")
        self.assertEqual(get_run_status().counts(), {CATEGORY_AD_ACTION: 1})

    def test_failure_reason_selects_report_reason(self):
        cases = {
            REMOVE_FAILURE_NESTED_MEMBERSHIP: "Nested Membership",
            REMOVE_FAILURE_VERIFICATION_FAILED: "Verification Failed",
            "ad_error": "AD Operation Unsuccessful",
            "still_member": "AD Operation Unsuccessful",
        }
        for failure_reason, expected in cases.items():
            with self.subTest(failure_reason=failure_reason):
                report = MagicMock()
                self.ad.remove_from_group.return_value = RemoveResult(
                    RemoveOutcome.FAILED, failure_reason=failure_reason)

                self.executor.execute(_asset(), "Q_GRP", "remove", "released",
                                      report=report, require_online=False)

                report.record_action.assert_called_once_with(
                    "host1.corp", "FAILED", "Q_GRP", expected)

    def test_add_failure_audit_carries_dns_and_group_name(self):
        self.ad.add_to_group.return_value = False

        self.executor.execute(_asset(), "Q_GRP", "add", "quarantined", require_online=False)

        self.audit.log_action.assert_called_once_with(
            "quarantined_failed", uuid="u1", dns_name="host1.corp", region="CON",
            reason="Add to Q_GRP Failed (AD operation unsuccessful)",
            group_name="Q_GRP", computer_dn="CN=host1,DC=corp", group_dn="CN=Q_GRP,DC=corp",
        )

    def test_group_dn_and_missing_dn_failure_audits_carry_group_name(self):
        self.ad.get_group_dn.return_value = None
        self.executor.execute(_asset(), "Q_GRP", "add", "quarantined", require_online=False)
        self.assertEqual(self.audit.log_action.call_args.kwargs["group_name"], "Q_GRP")

        self.audit.reset_mock()
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
        self.executor.execute(_asset(dn=""), "Q_GRP", "add", "quarantined", require_online=False)
        self.assertEqual(self.audit.log_action.call_args.kwargs["group_name"], "Q_GRP")

    def test_legacy_bool_directory_results_still_work(self):
        self.ad.remove_from_group.return_value = True
        ok = self.executor.execute(_asset(), "Q_GRP", "remove", "released", require_online=False)
        self.assertTrue(ok)
        self.assertFalse(get_run_status().is_degraded)

        self.ad.remove_from_group.return_value = False
        bad = self.executor.execute(_asset(), "Q_GRP", "remove", "released", require_online=False)
        self.assertFalse(bad)
        self.assertEqual(get_run_status().counts(), {CATEGORY_AD_ACTION: 1})

    def test_plain_success_audit_unchanged(self):
        self.ad.add_to_group.return_value = True

        self.executor.execute(_asset(), "Q_GRP", "add", "quarantined", require_online=False)

        self.audit.log_action.assert_called_once_with(
            "quarantined", uuid="u1", dns_name="host1.corp", region="CON",
            reason="Add to Q_GRP Executed")




class TestMemberName(unittest.TestCase):
    """The roster CN reaches the directory so a removal is verified against the
    member the group actually holds, not the object the DN happens to name."""

    def setUp(self):
        self.ad = MagicMock()
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
        self.ad.remove_from_group.return_value = True
        self.executor = QuarantineActionExecutor(self.ad, MagicMock(), "CON")

    def test_member_name_defaults_to_asset_name(self):
        asset = _asset()
        self.executor.execute(asset, "Q_GRP", "remove", "released", require_online=False)
        self.ad.remove_from_group.assert_called_once_with(
            "CN=host1,DC=corp", "CN=Q_GRP,DC=corp", member_name=asset.name)

    def test_ghost_dn_resolved_by_member_name_not_dns_label(self):
        self.ad.get_computer_info.return_value = {"DistinguishedName": "CN=ghost-cn,DC=corp"}

        self.executor.execute("ghostdns.corp", "Q_GRP", "remove", "released",
                              require_online=False, member_name="ghost-cn")

        self.ad.get_computer_info.assert_called_once_with("ghost-cn")
        self.ad.remove_from_group.assert_called_once_with(
            "CN=ghost-cn,DC=corp", "CN=Q_GRP,DC=corp", member_name="ghost-cn")

    def test_ghost_without_member_name_still_resolved_by_dns_name(self):
        self.ad.get_computer_info.return_value = {"DistinguishedName": "CN=ghost,DC=corp"}

        self.executor.execute("ghost.corp", "Q_GRP", "remove", "released", require_online=False)

        self.ad.get_computer_info.assert_called_once_with("ghost.corp")
