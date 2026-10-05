import unittest
from unittest.mock import patch
from src.services.ad_service import ADService

class TestADEnrichmentFlow(unittest.TestCase):
    def setUp(self):
        self.ad_service = ADService()
        # Mock the internal cache to be empty initially
        self.ad_service._computers._computer_cache = {}

    def test_negative_caching(self):
        """Test that missing computers are cached as None/NotFound to prevent re-querying."""
        # 1. Mock the LDAP executor to return nothing (simulating not found)
        with patch.object(self.ad_service._computers._executor, 'execute_query', return_value=[]) as mock_query:
            # First attempt
            result1 = self.ad_service.get_computer_info("missing-pc")
            self.assertIsNone(result1)
            self.assertEqual(mock_query.call_count, 1, "Should query AD on first miss")
            
            # Second attempt - should hit cache (negative cache)
            result2 = self.ad_service.get_computer_info("missing-pc")
            self.assertIsNone(result2)
            self.assertEqual(mock_query.call_count, 1, "Should NOT query AD again (negative cache)")

    def test_batch_lookup_populates_cache(self):
        """Test that get_computers_batch populates cache for both found and missing items."""
        
        # Setup mock return for "found-pc"
        mock_result = [{
            'name': 'found-pc',
            'dNSHostName': 'found-pc.domain.com',
            'sAMAccountName': 'found-pc$',
            'distinguishedName': 'CN=found-pc,OU=Workstations,DC=test',
            'userAccountControl': 4096,
            'operatingSystem': 'Windows 10',
            'operatingSystemVersion': '10.0',
            'whenCreated': '20202020',
            'whenChanged': '20202020',
            'lastLogonTimestamp': '123456',
            'memberOf': ['CN=Group1,OU=Groups,DC=test']
        }]
        
        with patch.object(self.ad_service._computers._executor, 'execute_query', return_value=mock_result) as mock_query:
            results = self.ad_service.get_computers_batch(["found-pc", "missing-pc"])

            # Verify results structure
            self.assertIn("found-pc", results['Found'])
            self.assertIn("missing-pc", results['NotFound'])

            # Verify Cache State
            # "found-pc" should be in cache as dict
            self.assertIn("found-pc", self.ad_service._computers._computer_cache)
            self.assertIsNotNone(self.ad_service._computers._computer_cache["found-pc"])

            # "missing-pc" should be in cache as None (Negative Cache)
            # CAUTION: This depends on implementation. If we implement negative caching, this key should exist.
            self.assertIn("missing-pc", self.ad_service._computers._computer_cache)
            self.assertIsNone(self.ad_service._computers._computer_cache["missing-pc"])
            
            # Verify subsequent individual lookup hits cache
            mock_query.reset_mock()
            self.ad_service.get_computer_info("found-pc")
            self.ad_service.get_computer_info("missing-pc")
            mock_query.assert_not_called()

if __name__ == '__main__':
    unittest.main()
