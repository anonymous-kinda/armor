import time
import unittest
from unittest.mock import patch, MagicMock
from src.utils.network_utils import is_system_online, check_hosts_online

class TestNetworkUtils(unittest.TestCase):

    @patch('subprocess.run')
    def test_is_system_online_success(self, mock_run):
        # Setup mock to return success
        mock_process = MagicMock()
        mock_process.returncode = 0
        mock_run.return_value = mock_process
        
        result = is_system_online("test-host")
        self.assertTrue(result)
        mock_run.assert_called_once()

    @patch('subprocess.run')
    def test_is_system_online_failure(self, mock_run):
        # Setup mock to return failure (offline)
        mock_process = MagicMock()
        mock_process.returncode = 1
        mock_run.return_value = mock_process
        
        result = is_system_online("offline-host")
        self.assertFalse(result)

    @patch('subprocess.run')
    def test_is_system_online_exception(self, mock_run):
        # Setup mock to raise exception
        mock_run.side_effect = Exception("Network error")
        
        result = is_system_online("error-host")
        self.assertFalse(result)

    def test_is_system_online_empty_input(self):
        self.assertFalse(is_system_online(""))
        self.assertFalse(is_system_online(None))


class TestCheckHostsOnline(unittest.TestCase):
    """check_hosts_online batches is_system_online across many hosts
    concurrently, instead of the Phase 6 reconciliation loop blocking on one
    ping (up to ~1s each) at a time for every quarantine/release action."""

    def test_runs_checks_concurrently_not_serially(self):
        """N hosts each taking ~0.2s to check must complete in well under
        N * 0.2s wall-clock if they're actually running concurrently."""
        def slow_checker(host, timeout=1000):
            time.sleep(0.2)
            return host != "offline"

        hosts = ["h1", "h2", "h3", "h4", "h5", "offline"]
        start = time.perf_counter()
        results = check_hosts_online(hosts, checker=slow_checker)
        elapsed = time.perf_counter() - start

        self.assertEqual(results, {
            "h1": True, "h2": True, "h3": True, "h4": True, "h5": True, "offline": False,
        })
        # Serial would take ~1.2s; concurrent should be close to one slot (~0.2-0.4s).
        self.assertLess(elapsed, 0.8, f"took {elapsed:.2f}s - looks serial, not concurrent")

    def test_deduplicates_hostnames(self):
        calls = []

        def checker(host, timeout=1000):
            calls.append(host)
            return True

        results = check_hosts_online(["a", "a", "b", "a"], checker=checker)

        self.assertEqual(sorted(calls), ["a", "b"])
        self.assertEqual(results, {"a": True, "b": True})

    def test_skips_falsy_hostnames(self):
        results = check_hosts_online(["", None, "real-host"], checker=lambda h, timeout=1000: True)
        self.assertEqual(results, {"real-host": True})

    def test_empty_input_returns_empty_dict_without_calling_checker(self):
        checker = MagicMock()
        self.assertEqual(check_hosts_online([], checker=checker), {})
        checker.assert_not_called()

    def test_checker_exception_maps_host_to_false(self):
        def flaky_checker(host, timeout=1000):
            if host == "bad-host":
                raise RuntimeError("ping subprocess exploded")
            return True

        results = check_hosts_online(["good-host", "bad-host"], checker=flaky_checker)

        self.assertEqual(results, {"good-host": True, "bad-host": False})

    @patch('src.utils.network_utils.is_system_online')
    def test_defaults_to_is_system_online(self, mock_is_online):
        mock_is_online.return_value = True
        results = check_hosts_online(["host1"])
        self.assertEqual(results, {"host1": True})
        mock_is_online.assert_called_once_with("host1", 1000)
