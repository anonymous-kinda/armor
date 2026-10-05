import unittest
from unittest.mock import MagicMock, patch

from src.core.quarantine_action_executor import QuarantineActionExecutor
from src.models.asset_record import AssetRecord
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

        self.audit.log_action.assert_called_once_with(
            "released_failed", uuid="", dns_name="host1.corp", region="CON",
            reason="Remove from Q_GRP Failed (AD operation unsuccessful)",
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
