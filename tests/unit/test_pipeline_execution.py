import unittest
from unittest.mock import MagicMock, patch
from src.core.pipeline import Pipeline
from src.models.asset_record import AssetRecord
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity, LifecyclePhase
from datetime import datetime, timezone

class TestPipelineExecution(unittest.TestCase):

    def setUp(self):
        self.config = MagicMock()
        self.config.data_path = MagicMock()
        self.config.system.display_utc_offset_hours = 0  # ExecutionReport needs a real int, not a MagicMock, for timedelta math
        self.config.should_approve_pending.return_value = False # Fix: don't trigger Phase 0 promotion in these execution-flow tests
        self.tenable = MagicMock()
        self.ad = MagicMock()
        self.ad.get_group_members.return_value = []  # Fix: group rosters must be iterable; empty by default, overridden per-test
        self.ad.is_vip_computer.return_value = False
        self.approvals = MagicMock()
        self.approvals.approvals = {}
        # Phase 3.3 prunes unjustified approvals and audit-logs only when it
        # actually removed something. A bare MagicMock return is truthy, which
        # would add a phantom audit entry to every test here.
        self.approvals.prune_stale.return_value = 0
        self.audit = MagicMock()
        self.circuit = MagicMock()
        self.circuit.check.return_value = True

        # Mock Engine to avoid complex logic during pipeline flow test
        self.engine_mock = MagicMock()
        
    # Phase 7's SQUIRE export pings the hosts it is about to hand to a scanner,
    # so it is patched out here: these two tests are about PHASE 6's gate, and
    # without the patch a bare assert_not_called() would be pinned on the export
    # rather than on the reconciliation it means to describe.
    @patch('src.core.pipeline.export_squire_json')
    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_quarantine_success(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls, mock_squire):
        # Setup
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")
        
        # Mock Inventory
        mock_repo = mock_inv_cls.return_value
        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="", is_server=False, ad_distinguished_name="CN=test,DC=com")
        
        # Add Approved Vulnerability
        # Add Approved Vulnerability
        v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
        v.is_q_eligible = True
        v.is_approved = True
        asset.vulnerabilities.append(v)
        
        asset.lifecycle_phase = LifecyclePhase.QUARANTINE # Target state
        asset.is_quarantined = True
        asset.days_until_quarantine = -1

        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        # Mock Config Groups
        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        self.ad.get_group_members.return_value = []  # not currently in any group

        # Mock Online
        mock_online.return_value = True

        # Mock AD
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.add_to_group.return_value = True
        self.ad.get_computer_info.return_value = {"DistinguishedName": "CN=test,DC=com", "OperatingSystem": "Windows 10"}

        # Execute
        pipeline.execute("CON")

        # Verify
        # Adding to Quarantine is a directory-only change and never requires an
        # online check (only releasing does) - so Phase 6 must not call
        # is_system_online. (Phase 7's SQUIRE export does ping, for a different
        # reason; it is patched out above so this pins the reconciliation gate.)
        mock_online.assert_not_called()
        # Should call add_to_group
        # (Note: Pipeline calls self.ad.get_group_dn(target_group_name))
        self.ad.add_to_group.assert_called()
        self.audit.log_action.assert_called()

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_release_success(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        # Setup
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")
        
        mock_repo = mock_inv_cls.return_value
        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="", is_server=False, ad_distinguished_name="CN=test,DC=com")
        asset.lifecycle_phase = LifecyclePhase.COMPLIANT # Target state (Released)
        asset.is_quarantined = False
        asset.days_until_quarantine = 99

        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        # Currently IN the workstation Quarantine group (short name, per get_group_members())
        self.ad.get_group_members.side_effect = lambda g: ["test-pc"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.get_computer_info.return_value = {"DistinguishedName": "CN=test,DC=com", "OperatingSystem": "Windows 10"}

        pipeline.execute("CON")
        
        self.ad.remove_from_group.assert_called()
        self.audit.log_action.assert_called()

    @patch('src.core.pipeline.export_squire_json')
    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_quarantine_add_proceeds_when_offline(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls, mock_squire):
        """Adding to Quarantine is a directory-only change - it must proceed even
        if the host doesn't answer a ping (only releasing requires online, S-02)."""
        # Setup
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        mock_repo = mock_inv_cls.return_value
        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="")
        asset.lifecycle_phase = LifecyclePhase.QUARANTINE
        asset.is_quarantined = True
        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        self.ad.get_group_members.return_value = []  # not currently in any group -> ADD action
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.add_to_group.return_value = True

        # Mock Offline - must NOT block a Quarantine ADD
        mock_online.return_value = False
        self.ad.get_computer_info.return_value = {"DistinguishedName": "CN=test,DC=com", "OperatingSystem": "Windows 10"}

        pipeline.execute("CON")

        # ADD never checks online status at all (short-circuited by
        # require_online=False). Phase 7's export check is patched out above.
        mock_online.assert_not_called()
        self.ad.add_to_group.assert_called()
        self.audit.log_action.assert_called_with("quarantined", uuid="1", dns_name="test-pc", region="CON", reason="Add to Q_GRP Executed")

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_quarantine_remove_skipped_when_offline(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """Releasing from Quarantine still requires the host to answer online first."""
        # Setup
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        mock_repo = mock_inv_cls.return_value
        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="")
        asset.lifecycle_phase = LifecyclePhase.COMPLIANT  # no longer eligible -> target REMOVE
        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        self.ad.get_group_members.side_effect = lambda g: ["test-pc"] if g == "Q_GRP" else []

        # Mock Offline - must still block a Quarantine REMOVE
        mock_online.return_value = False
        self.ad.get_computer_info.return_value = {"DistinguishedName": "CN=test,DC=com", "OperatingSystem": "Windows 10"}

        pipeline.execute("CON")

        # Verify NO AD calls
        self.ad.remove_from_group.assert_not_called()
        self.audit.log_action.assert_called_with("released_skipped_offline", uuid="1", dns_name="test-pc", region="CON", reason="System Offline")

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_batches_state_persistence_across_multiple_removals(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """Releasing N hosts in one run must persist approvals/snapshot cleanup
        once for the whole batch, not once per host - a full read-modify-write
        of the merged state file per removal is the difference between Phase 6
        finishing quickly and it thrashing disk N times."""
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        asset1 = AssetRecord(uuid="1", dns_name="host1.corp", ip_address="1.1.1.1", netbios_name="", mac_address="", ad_distinguished_name="CN=host1,DC=com")
        asset1.lifecycle_phase = LifecyclePhase.COMPLIANT
        asset2 = AssetRecord(uuid="2", dns_name="host2.corp", ip_address="1.1.1.2", netbios_name="", mac_address="", ad_distinguished_name="CN=host2,DC=com")
        asset2.lifecycle_phase = LifecyclePhase.COMPLIANT

        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {"1": asset1, "2": asset2}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        # Both currently IN the Quarantine group -> both are REMOVE candidates.
        self.ad.get_group_members.side_effect = lambda g: ["host1", "host2"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.remove_from_group.return_value = True

        pipeline.execute("CON")

        self.assertEqual(self.ad.remove_from_group.call_count, 2)
        # Exactly one save for the whole batch, not one per removed host.
        self.approvals.save.assert_called_once()
        mock_snapshot_cls.return_value.remove_all_for_hosts.assert_called_once()
        purged = mock_snapshot_cls.return_value.remove_all_for_hosts.call_args[0][0]
        self.assertEqual(sorted(purged), ["host1", "host2"])
        # The old per-host method must not be used anymore from this call site.
        mock_snapshot_cls.return_value.remove_all_for_host.assert_not_called()

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_full_release_purges_approvals_and_snapshot(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """Baseline/regression: a host whose target phase is genuinely COMPLIANT
        (no corresponding ADD elsewhere) is really leaving the system - its
        approvals and snapshot entry MUST still be purged. The downgrade/
        escalation tests below must not suppress this legitimate case."""
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="", ad_distinguished_name="CN=test,DC=com")
        asset.lifecycle_phase = LifecyclePhase.COMPLIANT  # Genuinely released - remediated, no longer any concern
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        self.ad.get_group_members.side_effect = lambda g: ["test-pc"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.remove_from_group.return_value = True

        pipeline.execute("CON")

        self.ad.remove_from_group.assert_called_once()
        self.approvals.remove_all_for_host.assert_called_once_with("test-pc")
        self.approvals.save.assert_called_once()
        mock_snapshot_cls.return_value.remove_all_for_hosts.assert_called_once_with(["test-pc"])
        self.audit.log_action.assert_called_once_with(
            "released", uuid="1", dns_name="test-pc", region="CON",
            reason="Remove from Q_GRP Executed",
        )

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_quarantine_to_prequarantine_downgrade_preserves_state(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """A host that downgrades from Quarantine to Pre-Quarantine in the same
        run (e.g. it just became VIP, or a new OU exclusion was configured)
        generates BOTH a REMOVE-from-Quarantine action (correcting AD state left
        over from before it was protected) AND an ADD-to-Pre-Quarantine action.
        It is still actively under review - its approvals and snapshot entry
        must survive, not be wiped as if it were fully released."""
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="", ad_distinguished_name="CN=test,DC=com")
        asset.lifecycle_phase = LifecyclePhase.PRE_QUARANTINE  # Target this run: downgraded, not released
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        # Currently in Quarantine (from a prior run, before VIP protection applied);
        # not yet in Pre-Quarantine.
        self.ad.get_group_members.side_effect = lambda g: ["test-pc"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=GRP,DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.add_to_group.return_value = True

        pipeline.execute("CON")

        # Both AD actions really happen - this isn't about blocking the move.
        self.ad.remove_from_group.assert_called_once()
        self.ad.add_to_group.assert_called_once()

        # But the host is not fully leaving - approvals/snapshot must survive.
        self.approvals.remove_all_for_host.assert_not_called()
        self.approvals.save.assert_not_called()
        mock_snapshot_cls.return_value.remove_all_for_hosts.assert_not_called()

        # The audit trail for the REMOVE must not read as a plain, unqualified
        # "released" - a reviewer scanning the log would otherwise conclude
        # this host is no longer any concern, when it's actively moving tiers.
        remove_calls = [
            c for c in self.audit.log_action.call_args_list
            if c.args and c.args[0] == "released"
        ]
        self.assertEqual(len(remove_calls), 1)
        self.assertIn("tier change", remove_calls[0].kwargs["reason"])
        self.assertIn("PRE_QUARANTINE", remove_calls[0].kwargs["reason"])

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_prequarantine_to_quarantine_escalation_preserves_state(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """Symmetric case: a host escalating from Pre-Quarantine to full
        Quarantine (e.g. VIP status was revoked) also produces a REMOVE (from
        Pre-Quarantine) paired with an ADD (to Quarantine) in the same run.
        Same bug, opposite direction - must not purge either."""
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="", mac_address="", ad_distinguished_name="CN=test,DC=com")
        asset.lifecycle_phase = LifecyclePhase.QUARANTINE  # Target this run: escalated
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        # Currently in Pre-Quarantine only; not yet in Quarantine.
        self.ad.get_group_members.side_effect = lambda g: ["test-pc"] if g == "PRE_Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=GRP,DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.add_to_group.return_value = True

        pipeline.execute("CON")

        self.ad.remove_from_group.assert_called_once()
        self.ad.add_to_group.assert_called_once()

        self.approvals.remove_all_for_host.assert_not_called()
        self.approvals.save.assert_not_called()
        mock_snapshot_cls.return_value.remove_all_for_hosts.assert_not_called()

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_execution_ghost_host_removal_still_purges(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """A ghost host (fully remediated, absent from this run's Tenable data
        and thus from target_phases entirely) has no target phase to check -
        it must default to being treated as COMPLIANT and still get purged."""
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")

        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {}  # no in-scan assets this run
        pipeline.repo = mock_repo

        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP"
        }
        # Ghost host still sitting in the Quarantine group from a prior run.
        self.ad.get_group_members.side_effect = lambda g: ["ghost-pc"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.get_computer_info.return_value = {"DNSHostName": "ghost-pc.corp.com", "DistinguishedName": "CN=ghost,DC=com"}

        pipeline.execute("CON")

        self.ad.remove_from_group.assert_called_once()
        # Purge key is the reconciler join key, not AD's DNSHostName: a ghost's
        # DNSHostName first label can differ from the roster CN it was approved under.
        self.approvals.remove_all_for_host.assert_called_once_with("ghost-pc")
        self.approvals.save.assert_called_once()
        mock_snapshot_cls.return_value.remove_all_for_hosts.assert_called_once_with(["ghost-pc"])

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_ghost_removal_passes_roster_name_to_the_remove(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """The remove is verified against the roster CN, not whatever
        DNSHostName resolved the DN from."""
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {}
        pipeline.repo = mock_repo
        self.config.get_security_groups.return_value = {"workstation": "Q_GRP", "pre_q_workstation": "PRE_Q_GRP"}
        self.ad.get_group_members.side_effect = lambda g: ["ghost-pc"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.get_computer_info.return_value = {"DNSHostName": "other.corp.com", "DistinguishedName": "CN=other,DC=com"}

        pipeline.execute("CON")

        self.assertEqual(self.ad.remove_from_group.call_args.kwargs["member_name"], "ghost-pc")

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_failed_remove_result_does_not_purge_approvals(self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        from src.models.group_membership import RemoveOutcome, RemoveResult
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {}
        pipeline.repo = mock_repo
        self.config.get_security_groups.return_value = {"workstation": "Q_GRP", "pre_q_workstation": "PRE_Q_GRP"}
        self.ad.get_group_members.side_effect = lambda g: ["ghost-pc"] if g == "Q_GRP" else []
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.remove_from_group.return_value = RemoveResult(
            RemoveOutcome.FAILED, failure_reason="identity_mismatch")
        self.ad.get_computer_info.return_value = {"DNSHostName": "ghost-pc.corp.com", "DistinguishedName": "CN=ghost,DC=com"}

        pipeline.execute("CON")

        self.approvals.remove_all_for_host.assert_not_called()
        mock_snapshot_cls.return_value.remove_all_for_hosts.assert_not_called()

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    def test_phase0_resets_flag_before_promotion_and_records_both(self, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """The approve_pending authorization is single-use: it must be reset (and
        audit-recorded) before promotion runs, and the promotion count must also
        be audit-recorded, so there's a durable trail independent of the
        transient settings.toml flag."""
        self.config.should_approve_pending.return_value = True
        self.config.reset_approval_flag.return_value = True
        self.config.get_security_groups.return_value = {}
        mock_snapshot_cls.return_value.promote_to_approvals.return_value = 3

        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {}
        pipeline.repo = mock_repo

        pipeline.execute("CON")

        self.config.reset_approval_flag.assert_called_once_with("CON")
        mock_snapshot_cls.return_value.promote_to_approvals.assert_called_once_with(self.approvals)
        self.audit.log_action.assert_any_call(
            "bulk_approval_authorized", region="CON",
            reason="approve_pending flag detected true", flag_reset_confirmed=True,
        )
        self.audit.log_action.assert_any_call("bulk_approval_promoted", region="CON", count=3)

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    def test_phase0_skips_promotion_when_flag_reset_not_confirmed(self, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls):
        """If the on-disk flag reset can't be confirmed (write failure, or a
        concurrent process already cleared it), fail closed: skip promotion this
        run rather than risk consuming the same authorization twice."""
        self.config.should_approve_pending.return_value = True
        self.config.reset_approval_flag.return_value = False
        self.config.get_security_groups.return_value = {}

        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit, None, "1", region="CON")
        mock_repo = mock_inv_cls.return_value
        mock_repo.assets = {}
        pipeline.repo = mock_repo

        pipeline.execute("CON")

        mock_snapshot_cls.return_value.promote_to_approvals.assert_not_called()
        self.audit.log_action.assert_called_once_with(
            "bulk_approval_authorized", region="CON",
            reason="approve_pending flag detected true", flag_reset_confirmed=False,
        )


class TestDegradedRunReporting(unittest.TestCase):
    """A run that finished every phase but couldn't do some of the work is not a
    successful run - main.py turns result.success into the process exit code, and
    a scheduled task that reports green is how a half-working run goes unnoticed."""

    def setUp(self):
        self.config = MagicMock()
        self.config.system.display_utc_offset_hours = 0  # ExecutionReport needs a real int, not a MagicMock, for timedelta math
        self.config.should_approve_pending.return_value = False
        self.config.get_security_groups.return_value = {
            "workstation": "Q_GRP",
            "pre_q_workstation": "PRE_Q_GRP",
        }
        self.tenable = MagicMock()
        self.ad = MagicMock()
        self.ad.is_vip_computer.return_value = False
        self.ad.get_group_members.return_value = []
        self.ad.get_group_dn.return_value = "CN=Q_GRP,DC=com"
        self.ad.get_computer_info.return_value = {
            "DistinguishedName": "CN=test,DC=com", "OperatingSystem": "Windows 10"}
        self.approvals = MagicMock()
        self.approvals.approvals = {}
        # Phase 3.3 prunes unjustified approvals and audit-logs only when it
        # actually removed something. A bare MagicMock return is truthy, which
        # would add a phantom audit entry to every test here.
        self.approvals.prune_stale.return_value = 0
        self.audit = MagicMock()
        self.circuit = MagicMock()

    def _quarantine_target_pipeline(self):
        pipeline = Pipeline(self.config, self.tenable, self.ad, self.approvals,
                            self.audit, self.circuit, None, "1", region="CON")
        asset = AssetRecord(uuid="1", dns_name="test-pc", ip_address="1.1.1.1", netbios_name="",
                            mac_address="", is_server=False, ad_distinguished_name="CN=test,DC=com")
        v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL,
                       first_seen=datetime.now(timezone.utc), plugin_name="Test")
        v.is_q_eligible = True
        v.is_approved = True
        asset.vulnerabilities.append(v)
        asset.lifecycle_phase = LifecyclePhase.QUARANTINE
        asset.is_quarantined = True

        mock_repo = MagicMock()
        mock_repo.assets = {"1": asset}
        pipeline.repo = mock_repo
        return pipeline

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online', return_value=True)
    def test_failed_ad_action_makes_the_run_unsuccessful(self, *_mocks):
        pipeline = self._quarantine_target_pipeline()
        self.ad.add_to_group.return_value = False  # AD write fails

        result = pipeline.execute("CON")

        self.assertFalse(result.success)
        self.assertIn("ad_action", result.reason)
        self.assertIn("test-pc", result.reason)

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online', return_value=True)
    def test_clean_run_stays_successful(self, *_mocks):
        pipeline = self._quarantine_target_pipeline()
        self.ad.add_to_group.return_value = True

        result = pipeline.execute("CON")

        self.assertTrue(result.success)
        self.assertEqual(result.reason, "")


# ---------------------------------------------------------------------------
# _build_reconciliation_inputs - short-name collision resolution
#
# More than one AssetRecord can normalize to the same short name (same host
# under two Tenable UUIDs after an agent reinstall, or a genuine cross-domain
# collision). AD only has one object per short name, so a plain dict
# comprehension's last-write-wins - order driven by Tenable's page pagination,
# not anything meaningful - could silently pick a stale Compliant duplicate
# over a genuine Quarantine target, dropping a real action.
# ---------------------------------------------------------------------------

def _asset(dns_name, phase, is_server=False, in_scope=True, dn="CN=x,DC=corp"):
    a = AssetRecord(uuid=f"u-{dns_name}", ip_address="1.1.1.1", dns_name=dns_name,
                    netbios_name="", mac_address="", ad_distinguished_name=dn)
    a.lifecycle_phase = phase
    a.is_server = is_server
    a.is_workstation = not is_server
    a.in_scope = in_scope
    return a


class TestReconciliationInputCollisions(unittest.TestCase):

    def test_no_collision_passes_through_unchanged(self):
        a = _asset("host1.corp", LifecyclePhase.QUARANTINE)
        b = _asset("host2.corp", LifecyclePhase.PRE_QUARANTINE)

        target_phases, server_hosts, assets_by_name, collisions = (
            Pipeline._build_reconciliation_inputs([a, b])
        )

        self.assertEqual(target_phases, {"host1": LifecyclePhase.QUARANTINE, "host2": LifecyclePhase.PRE_QUARANTINE})
        self.assertEqual(assets_by_name, {"host1": a, "host2": b})
        self.assertEqual(collisions, [])

    def test_collision_prefers_quarantine_over_stale_compliant(self):
        """The core bug: a stale duplicate (e.g. an old scan UUID for the same
        host, now Compliant) must never silently override a live Quarantine
        target for the same short name."""
        stale = _asset("host1.corp", LifecyclePhase.COMPLIANT)
        fresh = _asset("host1.corp", LifecyclePhase.QUARANTINE)

        # Order matters for a naive last-write-wins dict comprehension - prove
        # the fix is order-independent by trying both orderings.
        for ordering in ([stale, fresh], [fresh, stale]):
            target_phases, _, assets_by_name, collisions = Pipeline._build_reconciliation_inputs(ordering)
            self.assertEqual(target_phases["host1"], LifecyclePhase.QUARANTINE)
            self.assertIs(assets_by_name["host1"], fresh)
            self.assertEqual(len(collisions), 1)

    def test_collision_prefers_pre_quarantine_over_compliant(self):
        stale = _asset("host1.corp", LifecyclePhase.COMPLIANT)
        aging = _asset("host1.corp", LifecyclePhase.PRE_QUARANTINE)

        target_phases, _, assets_by_name, _ = Pipeline._build_reconciliation_inputs([stale, aging])

        self.assertEqual(target_phases["host1"], LifecyclePhase.PRE_QUARANTINE)
        self.assertIs(assets_by_name["host1"], aging)

    def test_collision_uses_winners_identity_for_reconciliation(self):
        """target_phases and assets_by_name must be sourced from the SAME
        winning asset - never a phase from one Tenable record paired with the
        AD distinguished_name of a different one, which would apply an AD
        action against the wrong object."""
        stale = _asset("host1.corp", LifecyclePhase.COMPLIANT, dn="CN=stale,DC=corp")
        fresh = _asset("host1.corp", LifecyclePhase.QUARANTINE, dn="CN=fresh,DC=corp")

        _, _, assets_by_name, _ = Pipeline._build_reconciliation_inputs([stale, fresh])

        self.assertEqual(assets_by_name["host1"].ad_distinguished_name, "CN=fresh,DC=corp")

    def test_collision_is_reported_with_all_dns_names_and_winner(self):
        # Same short label ("host1"), two different FQDN suffixes - realistic
        # for a stale scan record left over from a domain migration or an old
        # scan zone alongside the host's current one.
        a = _asset("host1.olddomain.corp", LifecyclePhase.COMPLIANT)
        b = _asset("host1.newdomain.corp", LifecyclePhase.QUARANTINE)

        _, _, _, collisions = Pipeline._build_reconciliation_inputs([a, b])

        self.assertEqual(len(collisions), 1)
        short_name, dns_names, winner_dns_name = collisions[0]
        self.assertEqual(short_name, "host1")  # both derive to the same AssetRecord.name
        self.assertCountEqual(dns_names, ["host1.olddomain.corp", "host1.newdomain.corp"])
        self.assertEqual(winner_dns_name, "host1.newdomain.corp")

    def test_three_way_collision_resolves_to_single_winner(self):
        a = _asset("hostA.corp", LifecyclePhase.COMPLIANT)
        b = _asset("hostB.corp", LifecyclePhase.PRE_QUARANTINE)
        c = _asset("hostC.corp", LifecyclePhase.QUARANTINE)
        # All three share the same short name via a manual override, simulating
        # a genuine cross-domain collision rather than dns-derived sameness.
        a.name = b.name = c.name = "sharedname"

        target_phases, _, assets_by_name, collisions = Pipeline._build_reconciliation_inputs([a, b, c])

        self.assertEqual(target_phases["sharedname"], LifecyclePhase.QUARANTINE)
        self.assertIs(assets_by_name["sharedname"], c)
        self.assertEqual(len(collisions), 1)
        self.assertCountEqual(collisions[0][1], ["hostA.corp", "hostB.corp", "hostC.corp"])

    def test_same_severity_tie_breaks_deterministically(self):
        """Two colliding assets with equally severe phases must resolve the
        same way on every run, not depend on inventory dict iteration order."""
        a = _asset("host1.corp", LifecyclePhase.QUARANTINE)
        b = _asset("host2.corp", LifecyclePhase.QUARANTINE)
        a.name = b.name = "sharedname"

        winners = set()
        for ordering in ([a, b], [b, a]):
            _, _, assets_by_name, _ = Pipeline._build_reconciliation_inputs(ordering)
            winners.add(assets_by_name["sharedname"].dns_name)
        self.assertEqual(len(winners), 1, "tie-break must not depend on input order")

    def test_server_classification_follows_the_winning_asset(self):
        """server_hosts must reflect whichever asset actually gets reconciled
        - not just 'any colliding asset happened to be a server' - so the
        group-selection key (server vs workstation) stays consistent with the
        identity used for the AD action."""
        stale_server = _asset("host1.corp", LifecyclePhase.COMPLIANT, is_server=True)
        fresh_workstation = _asset("host1.corp", LifecyclePhase.QUARANTINE, is_server=False)

        _, server_hosts, _, _ = Pipeline._build_reconciliation_inputs([stale_server, fresh_workstation])

        self.assertNotIn("host1", server_hosts)

    def test_ghost_hosts_unaffected_by_a_same_run_collision(self):
        """Regression guard: an in-scan collision must not perturb reconciler
        inputs for hosts entirely absent this run (ghost hosts don't appear
        in this function's input at all, by construction)."""
        a = _asset("host1.corp", LifecyclePhase.COMPLIANT)
        b = _asset("host1.corp", LifecyclePhase.QUARANTINE)
        c = _asset("host2.corp", LifecyclePhase.PRE_QUARANTINE)

        target_phases, _, _, _ = Pipeline._build_reconciliation_inputs([a, b, c])

        self.assertEqual(set(target_phases.keys()), {"host1", "host2"})


class TestPipelineRunAnalytics(unittest.TestCase):
    """Guards the WIRING of ExecutionReport's run analytics into the pipeline.

    The tallies themselves are unit-tested in test_reporting.py; what is easy to
    break here is the plumbing - Phase 1 handing over the findings that never
    entered the inventory, and Phase 3.2 calling record_asset_analytics() once
    per asset after the second evaluate_asset() pass. EligibilityEngine is
    mocked out so each asset's final state is exactly what the test sets.
    """

    def setUp(self):
        self.config = MagicMock()
        self.config.data_path = MagicMock()
        self.config.system.display_utc_offset_hours = 0
        self.config.should_approve_pending.return_value = False
        self.config.get_security_groups.return_value = {
            "server": "Q_SRV",
            "workstation": "Q_WS",
            "pre_q_server": "PRE_Q_SRV",
            "pre_q_workstation": "PRE_Q_WS",
        }
        self.tenable = MagicMock()
        self.ad = MagicMock()
        self.ad.get_group_members.return_value = []
        self.ad.is_vip_computer.return_value = False
        self.ad.get_computer_info.return_value = None
        self.approvals = MagicMock()
        self.approvals.approvals = {}
        # Phase 3.3 prunes unjustified approvals and audit-logs only when it
        # actually removed something. A bare MagicMock return is truthy, which
        # would add a phantom audit entry to every test here.
        self.approvals.prune_stale.return_value = 0
        self.audit = MagicMock()
        self.circuit = MagicMock()

    @staticmethod
    def _vuln(plugin_id, phase, is_q_eligible=False, suppression_reason=""):
        vuln = VulnRecord(
            plugin_id=plugin_id,
            severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc),
            plugin_name=f"Plugin {plugin_id}",
        )
        vuln.lifecycle_phase = phase
        vuln.is_q_eligible = is_q_eligible
        vuln.suppression_reason = suppression_reason
        return vuln

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_analytics_reach_the_report(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls
    ):
        pipeline = Pipeline(
            self.config, self.tenable, self.ad, self.approvals, self.audit,
            self.circuit, None, "1", region="CON",
        )
        mock_repo = mock_inv_cls.return_value
        mock_repo.dropped_no_identifier = 2
        mock_repo.duplicates_collapsed = 0
        mock_repo.superseded_findings = 0
        mock_repo.superseded_assets = 0
        mock_repo.would_supersede_assets = 0
        mock_repo.would_supersede_findings = 0
        # Phase 1 derives its input totals from what Tenable returned, so the
        # fetch must be consistent with the inventory the mock reports: 5
        # findings parsed = 3 folded into assets + 2 with no usable identifier.
        self.tenable.get_vulnerabilities.return_value = [
            self._vuln(str(i), LifecyclePhase.COMPLIANT) for i in range(5)
        ]

        # Phase 2 re-derives is_server/is_workstation from ad_operating_system
        # via classify_type(), so seed the OS rather than the flag.
        quarantined = AssetRecord(
            uuid="1", dns_name="srv1", ip_address="", netbios_name="", mac_address="",
            ad_distinguished_name="CN=srv1,DC=com",
            ad_operating_system="Windows Server 2019",
        )
        quarantined.vulnerabilities = [self._vuln("100", LifecyclePhase.QUARANTINE, True)]
        quarantined.lifecycle_phase = LifecyclePhase.QUARANTINE
        quarantined.is_quarantined = True

        # Out of ARMOR's remit: its two findings are real but unactionable.
        out_of_scope = AssetRecord(
            uuid="2", dns_name="linux1", ip_address="", netbios_name="", mac_address="",
        )
        out_of_scope.vulnerabilities = [
            self._vuln("100", LifecyclePhase.QUARANTINE, True),
            self._vuln("200", LifecyclePhase.COMPLIANT),
        ]
        out_of_scope.lifecycle_phase = LifecyclePhase.COMPLIANT
        out_of_scope.in_scope = False
        out_of_scope.scope_exclusion_reason = "Non-Windows OS"

        mock_repo.assets = {"1": quarantined, "2": out_of_scope}
        pipeline.repo = mock_repo
        mock_online.return_value = True
        self.ad.get_group_dn.return_value = "CN=Q_SRV,DC=com"
        self.ad.add_to_group.return_value = True

        report = pipeline.execute("CON").report

        # Phase 3.2 ran record_asset_analytics() for every asset, not just the
        # server/workstation ones the summary lists cover.
        self.assertEqual(report.asset_phase_counts, {"Quarantine": 1, "Compliant": 1})
        self.assertEqual(report.asset_type_counts, {"server": 1, "unknown": 1})
        self.assertEqual(report.vuln_phase_counts, {"Quarantine": 2, "Compliant": 1})
        self.assertEqual(report.overdue_asset_count, 2)
        self.assertEqual(
            report.q_eligible_blocked_counts, {"Out of Scope: Non-Windows OS": 1}
        )
        self.assertEqual(report.plugin_driver_counts, {"100": 2})

        # Phase 1 handed over what never made it into the inventory, and the
        # scope gate's findings were added on top.
        self.assertEqual(
            report.dropped_vuln_counts,
            {"No Usable Identifier": 2, "Out of Scope: Non-Windows OS": 2},
        )
        self.assertEqual(report.dropped_vuln_count, 4)

        # The whole point of the identities: they must hold on a real run, not
        # only on hand-built reports.
        self.assertEqual(
            report.reconciliation_failures, [],
            f"reconciliation did not balance on a real pipeline run:\n"
            f"{report.generate_summary()}",
        )



    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_supersession_counts_reach_the_structured_report_record(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snapshot_cls
    ):
        """The text summary carries the supersession lines; the structured
        record Elastic reads must carry the same four numbers, so a dashboard
        can see how many identities were (or would have been) superseded."""
        pipeline = Pipeline(
            self.config, self.tenable, self.ad, self.approvals, self.audit,
            self.circuit, None, "1", region="CON",
        )
        mock_repo = mock_inv_cls.return_value
        mock_repo.dropped_no_identifier = 0
        mock_repo.duplicates_collapsed = 0
        mock_repo.superseded_findings = 3
        mock_repo.superseded_assets = 1
        mock_repo.would_supersede_assets = 2
        mock_repo.would_supersede_findings = 7
        mock_repo.assets = {}
        pipeline.repo = mock_repo
        self.tenable.get_vulnerabilities.return_value = []
        mock_online.return_value = True

        with self.assertLogs("src.core.pipeline", level="INFO") as logs:
            pipeline.execute("CON")

        [record] = [r for r in logs.records
                    if r.getMessage().startswith("Execution report generated")]
        self.assertEqual(record.superseded_assets, 1)
        self.assertEqual(record.superseded_findings, 3)
        self.assertEqual(record.would_supersede_assets, 2)
        self.assertEqual(record.would_supersede_findings, 7)


class TestPhase6WriteBack(unittest.TestCase):
    """Phase 6 observes three things the export previously could not show: was
    the host reachable, which AD groups is it ACTUALLY in, and what did this
    run try to do to it. All three were computed and discarded."""

    def setUp(self):
        self.config = MagicMock()
        self.config.data_path = MagicMock()
        self.config.system.display_utc_offset_hours = 0
        self.config.should_approve_pending.return_value = False
        self.config.get_security_groups.return_value = {
            "workstation": "Q_WS",
            "server": "Q_SRV",
            "pre_q_workstation": "PRE_Q_WS",
            "pre_q_server": "PRE_Q_SRV",
        }
        self.tenable = MagicMock()
        self.ad = MagicMock()
        self.ad.is_vip_computer.return_value = False
        self.ad.get_group_dn.return_value = "CN=Q_WS,DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.add_to_group.return_value = True
        self.approvals = MagicMock()
        self.approvals.approvals = {}
        self.approvals.prune_stale.return_value = 0
        self.audit = MagicMock()
        self.circuit = MagicMock()

    def _pipeline(self):
        return Pipeline(
            self.config,
            self.tenable,
            self.ad,
            self.approvals,
            self.audit,
            self.circuit,
            None,
            "1",
            region="CON",
        )

    @staticmethod
    def _asset(dns_name, phase):
        asset = AssetRecord(
            uuid="1",
            dns_name=dns_name,
            ip_address="1.1.1.1",
            netbios_name="",
            mac_address="",
            ad_distinguished_name="CN=x,DC=com",
        )
        asset.lifecycle_phase = phase
        # EligibilityEngine is mocked in these tests, so _commit_phase never
        # runs to set the two mirror flags. Set them here so the record is
        # internally consistent, the way a real evaluated asset always is.
        asset.is_quarantined = phase == LifecyclePhase.QUARANTINE
        asset.is_pre_quarantined = phase == LifecyclePhase.PRE_QUARANTINE
        return asset

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_offline_release_records_is_online_false_and_the_skip(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """The exact scenario the field exists for: a host sits in Quarantine,
        nothing on it is eligible any more, so the run tries to release it -
        and it does not answer. Previously the only trace was a SKIP_OFFLINE
        row in the report, with nothing on the host's own export line."""
        pipeline = self._pipeline()
        asset = self._asset("stuck-pc", LifecyclePhase.COMPLIANT)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.side_effect = lambda g: (
            ["stuck-pc"] if g == "Q_WS" else []
        )
        mock_online.return_value = False

        pipeline.execute("CON")

        self.assertIs(asset.is_online, False)
        self.assertEqual(asset.ad_group_state, "quarantine")
        self.assertEqual(asset.ad_current_groups, ["Q_WS"])
        self.assertEqual(asset.reconciliation_actions, ["REMOVE Q_WS: SKIPPED_OFFLINE"])
        self.ad.remove_from_group.assert_not_called()

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_unchecked_host_keeps_is_online_none(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """Only a release is online-gated, so ARMOR never pings the rest of the
        fleet. None must mean NOT CHECKED - collapsing it to False would read
        as 'we asked and it did not answer' for ~99% of every run."""
        pipeline = self._pipeline()
        asset = self._asset("quiet-pc", LifecyclePhase.COMPLIANT)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.return_value = []  # nothing to do for this host

        pipeline.execute("CON")

        self.assertIsNone(asset.is_online)
        mock_online.assert_not_called()
        self.assertEqual(asset.ad_group_state, "none")
        self.assertEqual(asset.reconciliation_actions, [])

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_membership_is_matched_case_insensitively(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """get_group_members returns AD's `name` attribute verbatim, in
        whatever case the computer object was created with. Matching it
        literally against the lowercased join key would report ad_group_state
        'none' for a host that is plainly in the group."""
        pipeline = self._pipeline()
        asset = self._asset("mixed-pc", LifecyclePhase.PRE_QUARANTINE)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.side_effect = lambda g: (
            ["MiXeD-PC.corp.example.com"] if g == "PRE_Q_WS" else []
        )

        pipeline.execute("CON")

        self.assertEqual(asset.ad_group_state, "pre_quarantine")
        self.assertEqual(asset.ad_current_groups, ["PRE_Q_WS"])

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_a_host_in_both_groups_is_reported_as_both(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """A tier change adds to one group before the other removal completes,
        and an offline host stays in both until a later run finishes the
        release - so 'both' is a real state that has to be nameable."""
        pipeline = self._pipeline()
        asset = self._asset("tier-pc", LifecyclePhase.PRE_QUARANTINE)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.side_effect = lambda g: (
            ["tier-pc"] if g in ("Q_WS", "PRE_Q_WS") else []
        )
        mock_online.return_value = False  # the release cannot complete this run

        pipeline.execute("CON")

        self.assertEqual(asset.ad_group_state, "both")
        self.assertCountEqual(asset.ad_current_groups, ["Q_WS", "PRE_Q_WS"])


    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_a_group_added_this_run_shows_up_in_the_observed_membership(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """The regression: the rosters are read at the TOP of Phase 6, so a host
        this run adds to a group was exported with is_pre_quarantined=True next
        to ad_group_state="none" - which reads as "the decision never took
        effect" when the add had in fact just succeeded."""
        pipeline = self._pipeline()
        asset = self._asset("new-pc", LifecyclePhase.PRE_QUARANTINE)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.return_value = []  # in no group when the run starts

        pipeline.execute("CON")

        self.ad.add_to_group.assert_called()
        self.assertEqual(asset.reconciliation_actions, ["ADD PRE_Q_WS: EXECUTED"])
        self.assertEqual(asset.ad_current_groups, ["PRE_Q_WS"])
        self.assertEqual(asset.ad_group_state, "pre_quarantine")
        # The flag and the observation must agree once the action succeeded.
        self.assertTrue(asset.is_pre_quarantined)

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_a_successful_release_clears_the_observed_membership(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        pipeline = self._pipeline()
        asset = self._asset("freed-pc", LifecyclePhase.COMPLIANT)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.side_effect = lambda g: ["freed-pc"] if g == "Q_WS" else []
        mock_online.return_value = True

        pipeline.execute("CON")

        self.assertEqual(asset.reconciliation_actions, ["REMOVE Q_WS: EXECUTED"])
        self.assertEqual(asset.ad_current_groups, [])
        self.assertEqual(asset.ad_group_state, "none")

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_a_skipped_release_keeps_the_host_where_AD_still_has_it(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """The legitimate divergence the field exists to expose: the decision
        says Compliant, AD still has it in Quarantine, and is_online says why.
        Only a SUCCESSFUL action may move the observed membership."""
        pipeline = self._pipeline()
        asset = self._asset("stuck-pc", LifecyclePhase.COMPLIANT)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.side_effect = lambda g: ["stuck-pc"] if g == "Q_WS" else []
        mock_online.return_value = False

        pipeline.execute("CON")

        self.assertEqual(asset.ad_current_groups, ["Q_WS"])
        self.assertEqual(asset.ad_group_state, "quarantine")
        self.assertIs(asset.is_online, False)
        self.assertFalse(asset.is_quarantined)

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_a_failed_add_does_not_claim_membership_it_never_got(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        pipeline = self._pipeline()
        asset = self._asset("broken-pc", LifecyclePhase.PRE_QUARANTINE)
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.return_value = []
        self.ad.add_to_group.return_value = False  # AD rejected the write

        pipeline.execute("CON")

        self.assertEqual(asset.reconciliation_actions, ["ADD PRE_Q_WS: FAILED"])
        self.assertEqual(asset.ad_current_groups, [])
        self.assertEqual(asset.ad_group_state, "none")

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    @patch('src.core.pipeline.EtpManager')
    @patch('src.core.pipeline.AssetInventory')
    @patch('src.utils.network_utils.is_system_online')
    def test_a_successful_action_updates_every_colliding_record(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """Two Tenable records (a stale duplicate scan and a fresh one) that
        normalize to the same AD short name are the same physical machine.
        _stamp_ad_membership gives both an identical BEFORE snapshot; the
        winner is the only one the reconciler acts on, but a successful
        action's AFTER snapshot must still land on both, or the loser's
        export line permanently disagrees with the winner's about where AD
        actually has this host."""
        pipeline = self._pipeline()
        loser = self._asset("collide.olddomain.corp", LifecyclePhase.COMPLIANT)
        winner = self._asset("collide.newdomain.corp", LifecyclePhase.QUARANTINE)
        mock_inv_cls.return_value.assets = {"1": loser, "2": winner}
        pipeline.repo = mock_inv_cls.return_value
        self.ad.get_group_members.return_value = []  # in no group when the run starts

        pipeline.execute("CON")

        self.ad.add_to_group.assert_called_once()
        self.assertEqual(winner.reconciliation_actions, ["ADD Q_WS: EXECUTED"])
        self.assertEqual(winner.ad_current_groups, ["Q_WS"])
        self.assertEqual(winner.ad_group_state, "quarantine")
        # The loser drove no action of its own (reconciliation_actions stays
        # empty), but it is the same real machine, so its ground truth must
        # match the winner's, not the stale pre-action snapshot.
        self.assertEqual(loser.reconciliation_actions, [])
        self.assertEqual(loser.ad_current_groups, ["Q_WS"])
        self.assertEqual(loser.ad_group_state, "quarantine")


class TestShortNameCollisionStamping(unittest.TestCase):
    def test_each_colliding_asset_names_the_others(self):
        """The run log and the execution report both name a collision, but only
        the export can answer it per host - and per host is what separates a
        stale duplicate scan record from two genuinely different machines."""
        a = AssetRecord(
            uuid="u1",
            dns_name="host1.olddomain.corp",
            ip_address="",
            netbios_name="",
            mac_address="",
        )
        b = AssetRecord(
            uuid="u2",
            dns_name="host1.newdomain.corp",
            ip_address="",
            netbios_name="",
            mac_address="",
        )

        Pipeline._build_reconciliation_inputs([a, b])

        self.assertEqual(a.short_name_collision_with, ["host1.newdomain.corp"])
        self.assertEqual(b.short_name_collision_with, ["host1.olddomain.corp"])

    def test_an_uncontested_asset_records_no_collision(self):
        solo = AssetRecord(
            uuid="u1",
            dns_name="host1.corp",
            ip_address="",
            netbios_name="",
            mac_address="",
        )

        Pipeline._build_reconciliation_inputs([solo])

        self.assertEqual(solo.short_name_collision_with, [])


class TestPhase6RemovePurgeGate(unittest.TestCase):
    """A host can now have several REMOVEs in one run (one per roster group that
    holds it), and Pre-Quarantine removals run before Quarantine ones. Approvals
    and snapshot rows may only be purged once EVERY planned removal for the host
    has completed - otherwise a host still sitting in a Quarantine group because
    it was offline (S-02) loses the approvals that justify it."""

    def setUp(self):
        self.config = MagicMock()
        self.config.data_path = MagicMock()
        self.config.system.display_utc_offset_hours = 0
        self.config.should_approve_pending.return_value = False
        self.config.get_security_groups.return_value = {
            "workstation": "Q_WS",
            "server": "Q_SRV",
            "pre_q_workstation": "PRE_Q_WS",
            "pre_q_server": "PRE_Q_SRV",
        }
        self.tenable = MagicMock()
        self.ad = MagicMock()
        self.ad.is_vip_computer.return_value = False
        self.ad.get_group_dn.side_effect = lambda name: f"CN={name},DC=com"
        self.ad.remove_from_group.return_value = True
        self.ad.add_to_group.return_value = True
        self.approvals = MagicMock()
        self.approvals.approvals = {}
        self.approvals.prune_stale.return_value = 0
        self.audit = MagicMock()
        self.circuit = MagicMock()

    def _pipeline(self):
        return Pipeline(
            self.config, self.tenable, self.ad, self.approvals, self.audit,
            self.circuit, None, ["1"], region="CON",
        )

    def _members(self, rosters):
        self.ad.get_group_members.side_effect = lambda g: rosters.get(g, [])

    @staticmethod
    def _compliant_asset(dns_name="h.corp"):
        asset = AssetRecord(
            uuid="1", dns_name=dns_name, ip_address="1.1.1.1", netbios_name="",
            mac_address="", ad_distinguished_name="CN=h,DC=com",
        )
        asset.lifecycle_phase = LifecyclePhase.COMPLIANT
        return asset

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_offline_quarantine_skip_blocks_purge_even_if_preq_remove_succeeded(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """The Pre-Q REMOVE runs first and succeeds; the Quarantine REMOVE is
        then skipped because the host is offline. The host is STILL in a
        Quarantine group, so its approvals must survive (CLAUDE.md)."""
        asset = self._compliant_asset()
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline = self._pipeline()
        pipeline.repo = mock_inv_cls.return_value
        self._members({"PRE_Q_WS": ["h"], "Q_SRV": ["h"]})
        mock_online.return_value = False

        pipeline.execute("CON")

        self.assertEqual(self.ad.remove_from_group.call_count, 1)  # only the Pre-Q one
        self.approvals.remove_all_for_host.assert_not_called()
        self.approvals.save.assert_not_called()
        mock_snap_cls.return_value.remove_all_for_hosts.assert_not_called()

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_host_in_both_preq_groups_purged_once(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        asset = self._compliant_asset()
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline = self._pipeline()
        pipeline.repo = mock_inv_cls.return_value
        self._members({"PRE_Q_WS": ["h"], "PRE_Q_SRV": ["h"]})

        pipeline.execute("CON")

        self.assertEqual(self.ad.remove_from_group.call_count, 2)
        self.approvals.remove_all_for_host.assert_called_once_with("h")
        self.approvals.save.assert_called_once()
        mock_snap_cls.return_value.remove_all_for_hosts.assert_called_once_with(["h"])

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_partial_remove_failure_blocks_purge(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        asset = self._compliant_asset()
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline = self._pipeline()
        pipeline.repo = mock_inv_cls.return_value
        self._members({"PRE_Q_WS": ["h"], "PRE_Q_SRV": ["h"]})
        # One of the two removals fails at the AD layer.
        self.ad.remove_from_group.side_effect = (
            lambda dn, group_dn, **_kw: group_dn != "CN=PRE_Q_SRV,DC=com"
        )

        pipeline.execute("CON")

        self.assertEqual(self.ad.remove_from_group.call_count, 2)
        self.approvals.remove_all_for_host.assert_not_called()
        self.approvals.save.assert_not_called()
        mock_snap_cls.return_value.remove_all_for_hosts.assert_not_called()

    @patch("src.core.pipeline.SnapshotManager")
    @patch("src.core.pipeline.EligibilityEngine")
    @patch("src.core.pipeline.EtpManager")
    @patch("src.core.pipeline.AssetInventory")
    @patch("src.utils.network_utils.is_system_online")
    def test_removal_dropped_for_missing_group_config_blocks_purge(
        self, mock_online, mock_inv_cls, mock_etp_cls, mock_engine_cls, mock_snap_cls
    ):
        """A REMOVE dropped because its group has no configured name never ran,
        so the host is still in that group - it counts as a planned removal."""
        asset = self._compliant_asset()
        mock_inv_cls.return_value.assets = {"1": asset}
        pipeline = self._pipeline()
        pipeline.repo = mock_inv_cls.return_value
        self.config.get_security_groups.return_value = {
            "workstation": "Q_WS",
            "pre_q_workstation": "PRE_Q_WS",
            "pre_q_server": "PRE_Q_SRV",
            "server": "",
        }
        self._members({"PRE_Q_WS": ["h"], "": ["h"]})
        mock_online.return_value = True

        pipeline.execute("CON")

        self.approvals.remove_all_for_host.assert_not_called()
        mock_snap_cls.return_value.remove_all_for_hosts.assert_not_called()
