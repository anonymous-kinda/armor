
import unittest
import json
import logging
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

from src.core.pipeline import Pipeline
from src.core.state_file import QuarantineStateFile
from src.config.provider import ConfigProvider
from src.services.tenable_service import TenableService
from src.services.ad_service import ADService
from src.core.approval_store import ApprovalStore
from src.utils.audit_logger import AuditLogger
from src.core.circuit_breaker import CircuitBreaker
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity

class TestSnapshotIntegration(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path("tmp_test_snapshot")
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir = self.test_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        
        # Mock Config Path
        self.settings_path = self.test_dir / "settings.toml"
        # Create minimal settings
        self.settings_path.write_text("""
[quarantine]
max_systems_per_plugin = 50
[quarantine.severity_thresholds.Critical]
min = 5
quarantine_days = 15
[authorization.CON]
approve_pending = false
[regions.CON]
tenable_url = "https://mock"
[regions.CON.security_groups]
server = "Q_SVR"
workstation = "Q_WS"
pre_q_server = "PRE_Q_SVR"
pre_q_workstation = "PRE_Q_WS"
""")

        # Mocks
        self.config_mock = ConfigProvider(config_path=self.settings_path, base_path=self.test_dir)
        self.tenable_mock = MagicMock(spec=TenableService)
        self.ad_mock = MagicMock(spec=ADService)
        self.ad_mock.is_vip_computer.return_value = False # Fix: default to non-VIP unless a test says otherwise
        self.ad_mock.get_group_members.return_value = [] # Fix: group rosters must be iterable; empty (not in any group) by default
        self.state_file = QuarantineStateFile(self.config_mock.get_state_path("CON"))
        self.approval_store = ApprovalStore(self.state_file)
        self.audit_mock = MagicMock(spec=AuditLogger)
        self.cb_mock = MagicMock(spec=CircuitBreaker)
        self.cb_mock.check.return_value = True

        self.pipeline = Pipeline(
            config=self.config_mock,
            tenable=self.tenable_mock,
            ad=self.ad_mock,
            approvals=self.approval_store,
            audit=self.audit_mock,
            circuit_breaker=self.cb_mock,
            export_path=self.config_mock.get_export_path("CON"),
            repository_ids=["1"],
            region="CON"
        )

        # Mock is_system_online to avoid real subprocess/ping calls in tests
        self.online_patcher = patch('src.utils.network_utils.is_system_online', return_value=True)
        self.mock_online = self.online_patcher.start()

    def tearDown(self):
        self.online_patcher.stop()
        if self.test_dir.exists():
            shutil.rmtree(self.test_dir)

    def test_full_snapshot_approval_lifecycle(self):
        # 1. Setup Vulnerable Asset (Host1)
        vuln = VulnRecord(
            plugin_id="10001",
            plugin_name="Critical Vuln",
            dns_name="host1.corp.com",
            severity=Severity.CRITICAL,
            age_in_days=30, # Quarantine Eligible
            uuid="uuid-1",
            ip_address="1.1.1.1",
            first_seen=datetime(2024, 1, 1, tzinfo=timezone.utc)
        )
        self.tenable_mock.get_vulnerabilities.return_value = [vuln]
        
        # AD Setup - Host1 is in AD, Windows
        self.ad_mock.get_computer_info.return_value = {
            "DistinguishedName": "CN=Host1,OU=Servers,DC=corp",
            "OperatingSystem": "Windows Server 2019",
            "MemberOf": [] # Not currently quarantined
        }
        self.ad_mock.get_group_dn.side_effect = lambda g: f"CN={g},DC=corp"
        self.ad_mock.add_to_group.return_value = True
        self.ad_mock.remove_from_group.return_value = True

        # --- RUN 1: Generate Snapshot (Monday 9am) ---
        logging.info("--- RUN 1: Generating Snapshot ---")
        self.pipeline.execute(region="CON")
        
        # Verify Snapshot Created
        state_path = self.config_mock.get_state_path("CON")
        self.assertTrue(state_path.exists(), "Quarantine state file should exist")

        with open(state_path) as f:
            state = json.load(f)

        pending = state["snapshot"]["status"]["pending_approval"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["dns_name"], "host1.corp.com")
        
        # Verify Pre-Q Action (Fallback behavior)
        # Should be added to Pre-Q group, NOT Quarantine group
        self.ad_mock.add_to_group.assert_called_with(
            "CN=Host1,OU=Servers,DC=corp", 
            "CN=PRE_Q_SVR,DC=corp"
        )
        
        # Reset mocks for next run
        self.ad_mock.reset_mock()
        
        # --- APPROVAL STEPS ---
        # 2. Simulate User Approval
        logging.info("--- USER ACTION: Approving Pending ---")
        # Modify settings.toml directly
        pipeline_config = self.pipeline.config
        current_text = pipeline_config.settings_path.read_text()
        pipeline_config.settings_path.write_text(current_text.replace("approve_pending = false", "approve_pending = true"))
        
        # Reload config in pipeline to pick up change (Simulate new run)
        pipeline_config.load()
        
        # --- RUN 2: Process Approval & Quarantine ---
        logging.info("--- RUN 2: Processing Approval ---")
        self.pipeline.execute(region="CON")
        
        # Verify Approval Store
        self.assertTrue(self.approval_store.is_approved("host1.corp.com", "10001"))
        
        # Verify Config Reset
        reset_text = pipeline_config.settings_path.read_text()
        self.assertIn("approve_pending = false", reset_text)
        
        # Verify AD Action (Quarantine Add)
        self.ad_mock.add_to_group.assert_called()
        
        # --- RUN 3: Cleanup/Release ---
        logging.info("--- RUN 3: Cleanup/Release flow ---")

        # Update Vuln to be Compliant (Age 1, below the Critical threshold's
        # min=5 - must genuinely land in COMPLIANT, not PRE_QUARANTINE, or this
        # is actually a Quarantine->Pre-Quarantine downgrade, not a release,
        # and approvals/snapshot must NOT be purged for that case (see Pipeline
        # Phase 6's target-phase-gated purge).
        vuln.age_in_days = 1
        self.tenable_mock.get_vulnerabilities.return_value = [vuln]
        
        # Update AD state: Host IS inside Q group now (group membership comes from
        # get_group_members(), not asset.ad_member_of/MemberOf)
        self.ad_mock.get_group_members.side_effect = lambda g: ["host1"] if g == "Q_SVR" else []
        
        # Execute
        self.pipeline.execute(region="CON")
        
        # Verify AD Remove Action
        self.ad_mock.remove_from_group.assert_called()
        
        # Verify Approval REMOVED
        self.assertFalse(self.approval_store.is_approved("host1.corp.com", "10001"), "Approval should be revoked upon release")

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    unittest.main()


class TestSnapshotIdeologyEndToEnd(unittest.TestCase):
    """The two invariants, exercised through the real engine + snapshot +
    approval store together.

    1. A device only enters the authorizer's list once a finding has actually
       REACHED Quarantine - not while it is still aging toward it.
    2. A device only reaches Quarantine via an approval that was granted from a
       snapshot it appeared in, and never while an exemption matches.
    """

    def setUp(self):
        from src.config.provider import ConfigProvider
        from src.core.eligibility_engine import EligibilityEngine
        from src.core.snapshot_manager import SnapshotManager
        from src.core.approval_store import ApprovalStore
        from src.core.state_file import QuarantineStateFile

        self.config = ConfigProvider(Path("src/config/settings.toml"))
        self.config.load()
        self.engine = EligibilityEngine(self.config)
        self.tmp = Path(tempfile.mkdtemp()) / "state.json"
        state_file = QuarantineStateFile(self.tmp)
        self.store = ApprovalStore(state_file)
        self.snapshots = SnapshotManager(state_file)

    def _asset(self, age_days, dn="CN=h,OU=Normal,DC=corp", vip=False):
        from src.models.asset_record import AssetRecord
        from src.models.vuln_record import VulnRecord
        from src.models.enums import Severity
        a = AssetRecord(uuid="u1", ip_address="1.1.1.1", dns_name="host1.corp.com",
                        netbios_name="", mac_address="", ad_distinguished_name=dn,
                        ad_operating_system="Windows Server 2019")
        a.is_vip = vip
        a.vulnerabilities = [VulnRecord(
            plugin_id="100", severity=Severity.CRITICAL, plugin_name="Critical",
            first_seen=datetime.now(timezone.utc) - timedelta(days=age_days))]
        return a

    def _run(self, asset):
        """One pipeline pass over a single asset (Phases 3, 3.3 and 4)."""
        for v in asset.vulnerabilities:
            self.engine.evaluate_vulnerability(v, asset.dns_name)
            v.is_approved = self.store.is_approved(asset.dns_name, v.plugin_id)
        self.engine.evaluate_asset(asset)
        self.engine.apply_safety_thresholds([asset])
        self.engine.evaluate_asset(asset)
        self.store.prune_stale([asset])
        snapshot = self.snapshots.generate_snapshot([asset])
        self.snapshots.save_snapshot(snapshot)
        return snapshot

    def test_aging_vuln_is_not_approvable_until_it_is_overdue(self):
        """Critical: min=7, quarantine_days=15. Day 8 is aging; day 15 is
        actionable. Approving on day 8 was how a device reached Quarantine
        without ever having been shown as a Quarantine candidate."""
        day8 = self._run(self._asset(8))
        self.assertEqual(day8["counts"]["in_snapshot"], 0)
        self.assertEqual(day8["counts"]["aging"], 1)

        # An authorization granted while it is merely aging approves nothing.
        self.assertEqual(self.snapshots.promote_to_approvals(self.store), 0)
        self.assertEqual(self.store.approvals, {})

        day15 = self._run(self._asset(15))
        self.assertEqual(day15["counts"]["in_snapshot"], 1)
        self.assertEqual(day15["counts"]["aging"], 0)

    def test_approval_promotes_then_quarantines_on_the_next_run(self):
        self._run(self._asset(20))
        self.assertEqual(self.snapshots.promote_to_approvals(self.store), 1)
        # Keyed on the short name, so a dns_name format change cannot orphan it.
        self.assertIn("host1:100", self.store.approvals)
        self.assertEqual(self.store.approvals["host1:100"].approved_phase, "Quarantine")

        asset = self._asset(21)
        self._run(asset)
        self.assertEqual(asset.lifecycle_phase, "Quarantine")
        self.assertTrue(asset.is_quarantined)

    def test_approval_survives_a_tenable_dns_name_format_change(self):
        """Tenable's dns_name is not stable for the same host across runs. The
        approval used to stop matching, so the host sat in pending_approval
        forever and re-approving never stuck."""
        self._run(self._asset(20))
        self.snapshots.promote_to_approvals(self.store)

        asset = self._asset(21)
        asset.dns_name = "HOST1.a-different-suffix.local"  # same machine
        self._run(asset)

        self.assertEqual(asset.lifecycle_phase, "Quarantine")

    def test_exempt_host_never_enters_the_list_and_is_never_quarantined(self):
        for label, kw in [("OU", {"dn": "CN=h,OU=PROTECTED,DC=corp"}), ("VIP", {"vip": True})]:
            with self.subTest(exemption=label):
                self.store.approvals.clear()
                asset = self._asset(30, **kw)
                snapshot = self._run(asset)

                self.assertEqual(snapshot["counts"]["in_snapshot"], 0, label)
                self.assertEqual(snapshot["counts"]["exempted"], 1, label)
                self.assertFalse(asset.in_snapshot, label)

                # Even a bulk authorization cannot promote it.
                self.assertEqual(self.snapshots.promote_to_approvals(self.store), 0, label)
                self.assertEqual(self.store.approvals, {}, label)

    def test_remediated_vuln_loses_its_approval(self):
        """An approval is a statement about the present. Once the finding is no
        longer overdue the record is pruned, so a regression needs fresh
        sign-off rather than silently re-arming an old one."""
        self._run(self._asset(20))
        self.snapshots.promote_to_approvals(self.store)
        self.assertTrue(self.store.is_approved("host1.corp.com", "100"))

        self._run(self._asset(1))  # patched: back below the min threshold

        self.assertEqual(self.store.approvals, {})
