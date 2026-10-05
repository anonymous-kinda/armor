import unittest
import unittest.mock
import tempfile
import csv
import time
from pathlib import Path
from datetime import datetime, timedelta
from src.core.etp_manager import EtpManager

class TestEtpManager(unittest.TestCase):

    def setUp(self):
        # Create a temporary CSV file
        self.temp_dir = tempfile.TemporaryDirectory()
        self.csv_path = Path(self.temp_dir.name) / "etp.csv"
        
        # Create dummy data
        # Valid future date
        self.future_date_iso = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
        self.future_date_us = (datetime.now() + timedelta(days=30)).strftime("%m/%d/%Y")
        
        # Past date
        self.past_date = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d")
        
        data = [
            # Standard exact match
            {'Hostname': 'host1', 'PluginID': '1001', 'Expiration Date': self.future_date_iso, 'Justification': 'Test'},
            # Short name in CSV, FQDN in input
            {'Hostname': 'host2', 'PluginID': 'ALL', 'Expiration Date': self.future_date_iso, 'Justification': 'Test'},
            # Expired
            {'Hostname': 'expired-host', 'PluginID': '1002', 'Expiration Date': self.past_date, 'Justification': 'Expired'},
            # Multi-plugin
            {'Hostname': 'host3', 'PluginID': '2001, 2002, 2003', 'Expiration Date': self.future_date_us, 'Justification': 'Multi'},
            # Hostname with domain in CSV, short in input
            {'Hostname': 'host4.example.com', 'PluginID': '3001', 'Expiration Date': self.future_date_iso, 'Justification': 'Domain'},
            # Hostname with @ in CSV
            {'Hostname': 'host5@example.com', 'PluginID': '4001', 'Expiration Date': self.future_date_iso, 'Justification': 'At'},
        ]
        
        with open(self.csv_path, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['Hostname', 'PluginID', 'Justification', 'Expiration Date'])
            writer.writeheader()
            writer.writerows(data)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_load_exemptions(self):
        manager = EtpManager(self.csv_path)
        self.assertEqual(len(manager.exemptions), 6)

    def test_is_exempt_specific_plugin(self):
        manager = EtpManager(self.csv_path)
        # Should match exact plugin
        self.assertTrue(manager.is_exempt('host1', '1001'))
        # Should not match other plugin
        self.assertFalse(manager.is_exempt('host1', '9999'))

    def test_is_exempt_all_plugins(self):
        manager = EtpManager(self.csv_path)
        # Should match any plugin
        self.assertTrue(manager.is_exempt('host2', '1234'))
        self.assertTrue(manager.is_exempt('host2.example.com', '5678')) # Test short CSV matching FQDN input

    def test_is_exempt_expired(self):
        manager = EtpManager(self.csv_path)
        # Should return False for expired
        self.assertFalse(manager.is_exempt('expired-host', '1002'))

    def test_multi_plugin(self):
        manager = EtpManager(self.csv_path)
        self.assertTrue(manager.is_exempt('host3', '2001'))
        self.assertTrue(manager.is_exempt('host3', '2002'))
        self.assertTrue(manager.is_exempt('host3', '2003'))
        self.assertFalse(manager.is_exempt('host3', '2004'))

    def test_hostname_matching_complex(self):
        manager = EtpManager(self.csv_path)
        
        # CSV: host4.example.com (base: host4) -> Input: host4 (base: host4)
        self.assertTrue(manager.is_exempt('host4', '3001'))
        
        # CSV: host5@example.com (base: host5) -> Input: host5.other.com (base: host5)
        self.assertTrue(manager.is_exempt('host5.other.com', '4001'))
        
        # Mismatch
        self.assertFalse(manager.is_exempt('host6', '1001'))

    def test_date_format_us(self):
        manager = EtpManager(self.csv_path)
        # host3 has MM/DD/YYYY
        self.assertTrue(manager.is_exempt('host3', '2001'))

    def test_case_insensitivity(self):
        manager = EtpManager(self.csv_path)
        self.assertTrue(manager.is_exempt('HOST1', '1001'))
        self.assertTrue(manager.is_exempt('Host3.EXAMPLE.com', '2001'))

    def test_missing_file(self):
        manager = EtpManager(Path('non_existent.csv'))
        self.assertEqual(len(manager.exemptions), 0)


class TestEtpManagerScale(unittest.TestCase):
    """is_exempt() is called once per (host, plugin) pair evaluated - i.e. once
    per vulnerability in a Tenable scan. A linear scan of the whole exemptions
    list per call makes that O(vulns * exemptions), which becomes a real
    contributor to multi-hour DEBUG-mode Phase 3 runs once the ETP CSV grows
    into the hundreds/thousands of rows typical of a multi-year enterprise
    exemption list."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.csv_path = Path(self.temp_dir.name) / "etp_large.csv"
        future = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")

        rows = [
            {'Hostname': f'unrelated-host-{i}', 'PluginID': '9999', 'Expiration Date': future, 'Justification': 'x'}
            for i in range(5000)
        ]
        rows.append({'Hostname': 'target-host', 'PluginID': '1234', 'Expiration Date': future, 'Justification': 'x'})

        with open(self.csv_path, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['Hostname', 'PluginID', 'Justification', 'Expiration Date'])
            writer.writeheader()
            writer.writerows(rows)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_is_exempt_lookup_is_indexed_not_linear_scan(self):
        manager = EtpManager(self.csv_path)

        start = time.perf_counter()
        for _ in range(2000):
            self.assertTrue(manager.is_exempt('target-host', '1234'))
        elapsed = time.perf_counter() - start

        # Measured on this codebase: an indexed-by-hostname lookup does 2000
        # calls against a 5001-row CSV in milliseconds; the old linear-scan
        # implementation takes ~2.4s at this size - this threshold cleanly
        # separates the two without being flaky on slow CI hardware.
        self.assertLess(elapsed, 1.0, f"is_exempt took {elapsed:.2f}s for 2000 calls - looks like a linear scan again")

    def test_is_exempt_still_correct_with_large_exemption_list(self):
        manager = EtpManager(self.csv_path)
        self.assertTrue(manager.is_exempt('target-host', '1234'))
        self.assertFalse(manager.is_exempt('target-host', '9999'))
        self.assertTrue(manager.is_exempt('unrelated-host-42', '9999'))
        self.assertFalse(manager.is_exempt('never-seen-host', '1234'))



class TestEtpLoadFailures(unittest.TestCase):
    """ETP is the highest-precedence (ABSOLUTE) exemption in the chain, so an
    empty exemption list means "quarantine everyone". A load failure must never
    be able to produce that state quietly."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

    def test_unreadable_csv_raises(self):
        csv_path = Path(self.temp_dir.name) / "etp.csv"
        csv_path.write_text("Hostname,PluginID\nhost1,1001\n", encoding="utf-8")

        with unittest.mock.patch("builtins.open", side_effect=PermissionError("file locked")):
            with self.assertRaises(PermissionError):
                EtpManager(csv_path)

    def test_missing_file_is_still_tolerated(self):
        """A genuinely absent CSV stays a warning + empty list (documented behavior)."""
        manager = EtpManager(Path(self.temp_dir.name) / "does_not_exist.csv")
        self.assertEqual(manager.exemptions, [])

    def test_renamed_headers_are_reported_not_silently_dropped(self):
        """The realistic corruption: Excel or the WinForms GUI renames the header
        row, every data row fails validation, and the file reads as "0 exemptions"
        - identical to an empty policy while quarantining every exempt host."""
        csv_path = Path(self.temp_dir.name) / "etp.csv"
        csv_path.write_text("host_name,plugin_id\nhost1,1001\nhost2,1002\n", encoding="utf-8")

        with self.assertLogs("src.core.etp_manager", level="ERROR") as captured:
            manager = EtpManager(csv_path)

        self.assertEqual(manager.exemptions, [])
        self.assertIn("2 of 2", captured.output[0])
