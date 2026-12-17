import unittest
import tempfile
from unittest.mock import MagicMock
from pathlib import Path
from datetime import datetime, timezone

from src.core.pipeline import Pipeline
from src.core.reporting import ExecutionReport
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity

class TestReportingFlow(unittest.TestCase):
    def setUp(self):
        # Isolate all file output (export JSONL, merged state file) to a temp
        # dir - these must never land in the repo's real data/ directory or
        # cwd (previously Path("export.json") / Path("./data/quarantine_state_test.json")
        # wrote real files into the working tree on every test run).
        self._tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(self._tmpdir.name)

        self.config = MagicMock()
        self.config.quarantine.severity_thresholds = {"Critical": {"min": 0, "quarantine_days": 10}}
        self.config.quarantine.infinite_days = 9999
        self.config.quarantine.max_systems_per_plugin = 100
        self.config.data_path = tmp_path
        # Use distinct names where one is NOT a substring of the other
        self.config.get_security_groups.return_value = {
            "server": "GRP_ARMOR_Q", "workstation": "GRP_ARMOR_Q",
            "pre_q_server": "GRP_ARMOR_PRE", "pre_q_workstation": "GRP_ARMOR_PRE"
        }
        self.config.get_plugin_exemptions.return_value = []
        self.config.get_ous_to_exclude.return_value = []
        self.config.should_approve_pending.return_value = False
        self.config.audit_path = tmp_path / "audit.json"
        self.config.get_state_path.return_value = tmp_path / "quarantine_state_test.json"
        self.config.get_repository_ids.return_value = ["1"]
        self.config.get_vip_groups.return_value = []
        self.config.system.display_utc_offset_hours = 0 # Fix: ExecutionReport needs a real int, not a MagicMock, for timedelta math

        self.tenable = MagicMock()
        self.ad = MagicMock()
        self.ad.is_vip_computer.return_value = False # Fix: default to non-VIP unless a test says otherwise
        self.ad.get_group_members.return_value = [] # Fix: group rosters must be iterable; empty by default
        self.approvals = MagicMock()
        self.audit = MagicMock()
        self.circuit_breaker = MagicMock()
        self.circuit_breaker.check.return_value = True

        # Mock is_system_online to be True by default
        self.patcher = unittest.mock.patch('src.utils.network_utils.is_system_online', return_value=True)
        self.mock_iso = self.patcher.start()

        self.export_path = tmp_path / "export.json"
        self.pipeline = Pipeline(
            self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit_breaker, self.export_path, "1", region="Global"
        )

        self.pipeline.engine.etp_manager = MagicMock()
        self.pipeline.engine.etp_manager.is_exempt.return_value = False

    def tearDown(self):
        self.patcher.stop()
        self._tmpdir.cleanup()


    def test_reporting_basic(self):
        # Setup Data
        vuln1 = VulnRecord(
            uuid="uuid1", 
            plugin_id="101", 
            severity=Severity.CRITICAL, 
            first_seen=datetime.now(timezone.utc), 
            plugin_name="Test Plugin",
            ip_address="1.2.3.4", 
            dns_name="server1.corp", 
            age_in_days=15 # Older than 10 -> Quarantine Eligible
        )
        self.tenable.get_vulnerabilities.return_value = [vuln1]
        
        self.ad.get_computer_info.return_value = {
            "DistinguishedName": "CN=server1,OU=Servers,DC=corp",
            "OperatingSystem": "Windows Server 2019",
            "MemberOf": ["CN=OldGroup,DC=corp"]
        }
        self.ad.get_group_dn.return_value = "CN=GRP_ARMOR_Q,DC=corp"
        
        # Approvals: server1:101 is APPROVED -> Quarantine
        self.approvals.is_approved.return_value = True
        
        # Execute
        result = self.pipeline.execute(region="Global")
        
        # Verify Report
        self.assertTrue(result.success)
        report = result.report
        self.assertIsInstance(report, ExecutionReport)
        
        # Check Initial State
        self.assertIn("server1.corp", report.initial_states)
        self.assertEqual(report.initial_states["server1.corp"], ["CN=OldGroup,DC=corp"])
        
        # Check Lists
        self.assertIn("server1.corp", report.quarantine_server)
        
        # Check Actions
        # Should be added to GRP_ARMOR_Q
        actions = report.actions
        self.assertTrue(any(a.action_type == "ADD" and a.group_name == "GRP_ARMOR_Q" for a in actions))
        
        print("\n--- TEST REPORT OUTPUT ---")
        print(report.generate_summary())
        print("--------------------------")

    def test_reporting_server_vs_workstation(self):
         # Setup Data: 1 Server (Q), 1 Workstation (PreQ)
        vuln1 = VulnRecord(
            uuid="uuidS", 
            plugin_id="101", 
            severity=Severity.CRITICAL, 
            first_seen=datetime.now(timezone.utc), 
            plugin_name="Plugin S",
            ip_address="1.1.1.1", 
            dns_name="server.corp", 
            age_in_days=15
        )
        vuln2 = VulnRecord(
            uuid="uuidW", 
            plugin_id="102", 
            severity=Severity.CRITICAL, 
            first_seen=datetime.now(timezone.utc), 
            plugin_name="Plugin W",
            ip_address="2.2.2.2", 
            dns_name="workstation.corp", 
            age_in_days=5
        ) 
        
        self.tenable.get_vulnerabilities.return_value = [vuln1, vuln2]
        
        def ad_side_effect(dns):
            if "server" in dns.lower():
                return {"DistinguishedName": "CN=S,DC=corp", "OperatingSystem": "Windows Server 2019", "MemberOf": []}
            return {"DistinguishedName": "CN=W,DC=corp", "OperatingSystem": "Windows 10", "MemberOf": []}
        self.ad.get_computer_info.side_effect = ad_side_effect
        self.ad.get_group_dn.return_value = "CN=Group,DC=corp"
        
        # Server approved -> Q (Age 15 >= 10)
        # Workstation approved -> PreQ (Age 5 < 10)
        self.approvals.is_approved.return_value = True
        
        result = self.pipeline.execute()
        report = result.report
        
        self.assertIn("server.corp", report.quarantine_server)
        self.assertIn("workstation.corp", report.pre_quarantine_workstation)

    def test_reporting_exemptions(self):
        # Asset in Excluded OU
        self.config.get_ous_to_exclude.return_value = ["ExcludedOU"]
        
        vuln1 = VulnRecord(
            uuid="uuidEx", plugin_id="101", severity=Severity.CRITICAL, 
            first_seen=datetime.now(timezone.utc), plugin_name="P",
            ip_address="3.3.3.3", dns_name="excluded.corp", age_in_days=20
        )
        self.tenable.get_vulnerabilities.return_value = [vuln1]
        
        self.ad.get_computer_info.return_value = {
            "DistinguishedName": "CN=Ex,OU=ExcludedOU,DC=corp",
            "OperatingSystem": "Windows Server 2019",
            "MemberOf": []
        }
        
        result = self.pipeline.execute()
        report = result.report

        # Verify exemption list
        self.assertTrue(any(e['dns_name'] == "excluded.corp" and "OU Exclusion" in e['reason'] for e in report.exemptions_applied))

        # OU Exclusion is a PROTECTIVE downgrade (Quarantine -> Pre-Quarantine),
        # not a full exemption (confirmed 2026-08-31) - the asset is still
        # non-compliant and still gets added to the Pre-Quarantine AD group,
        # it just never reaches full Quarantine.
        self.assertEqual(len(report.actions), 1)
        self.assertTrue(any(a.action_type == "ADD" and a.group_name == "GRP_ARMOR_PRE" for a in report.actions))

    def test_reporting_offline_handling(self):
        # 1. Q Removal -> Should Skip if Offline
        # 2. PreQ Removal -> Should Execute even if Offline
        
        # Recreate pipeline with modified config
        # Adjust config: Min=5, Q=10
        self.config.quarantine.severity_thresholds = {"Critical": {"min": 5, "quarantine_days": 10}}
        
        # Use Recreated pipeline instance to ensure config is clean
        self.pipeline = Pipeline(
            self.config, self.tenable, self.ad, self.approvals, self.audit, self.circuit_breaker, self.export_path, "1", region="Global"
        )
        self.pipeline.engine.etp_manager = MagicMock()
        self.pipeline.engine.etp_manager.is_exempt.return_value = False
        
        self.mock_iso.return_value = False # ALL OFFLINE
        
        # Asset1 (asset-q): Age=2 (<Min) -> Compliant. In Q Group. -> Remove from Q.
        vuln1 = VulnRecord(uuid="u1", plugin_id="1", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="P", dns_name="asset-q.corp", age_in_days=2)
        
        # Asset2 (asset-p): Age=2 (<Min) -> Compliant. In PreQ Group. -> Remove from PreQ.
        vuln2 = VulnRecord(uuid="u2", plugin_id="1", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="P", dns_name="asset-p.corp", age_in_days=2)
        
        self.tenable.get_vulnerabilities.return_value = [vuln1, vuln2]
        
        # Set up AD state
        # asset-q is in GRP_ARMOR_Q
        # asset-p is in GRP_ARMOR_PRE
        def ad_side_effect(dns):
            if "asset-q" in dns:
                return {"DistinguishedName": "CN=Q,DC=corp", "OperatingSystem": "Windows 10", "MemberOf": ["CN=GRP_ARMOR_Q,DC=corp"]}
            return {"DistinguishedName": "CN=P,DC=corp", "OperatingSystem": "Windows 10", "MemberOf": ["CN=GRP_ARMOR_PRE,DC=corp"]}
        self.ad.get_computer_info.side_effect = ad_side_effect
        
        self.ad.remove_from_group.return_value = True
        self.ad.get_group_dn.return_value = "CN=Group,DC=corp"

        # Group membership now comes from get_group_members(), not asset.ad_member_of
        def group_members_side_effect(group_name):
            if group_name == "GRP_ARMOR_Q":
                return ["asset-q"]
            if group_name == "GRP_ARMOR_PRE":
                return ["asset-p"]
            return []
        self.ad.get_group_members.side_effect = group_members_side_effect

        result = self.pipeline.execute()
        report = result.report
        
        # print("\nDEBUG OFFLINE REPORT:")
        # print(report.actions)
        
        # Asset1 (asset-q) -> Target Compliant. In Q Group. Action: Remove from Q.
        # Offline. Should record SKIP_OFFLINE.
        actions_q = [a for a in report.actions if a.asset_name == "asset-q.corp"]
        self.assertTrue(any(a.action_type == "SKIP_OFFLINE" for a in actions_q), f"Expected SKIP_OFFLINE for asset-q, got {actions_q}")
        
        # Asset2 (asset-p) -> Target Compliant. In PreQ Group. Action: Remove from PreQ.
        # Offline. Should record REMOVE (Executed) because require_online=False.
        actions_preq = [a for a in report.actions if a.asset_name == "asset-p.corp"]
        self.assertTrue(any(a.action_type == "REMOVE" for a in actions_preq), f"Expected REMOVE for asset-p, got {actions_preq}")

if __name__ == '__main__':
    unittest.main()
