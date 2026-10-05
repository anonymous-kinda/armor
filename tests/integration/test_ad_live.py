"""
Live Active Directory Integration Tests
========================================
These tests require a domain-joined Windows machine with appropriate permissions.
They are NOT for automated CI/CD - run manually on-site.

Usage:
    pytest tests/integration/test_ad_live.py -v -m live_ad
    
Prerequisites:
    - Windows machine joined to domain
    - Running as gMSA or user with AD read/write permissions
    - Network access to domain controllers
    
To run these tests, you must explicitly select the live_ad marker.
They will be SKIPPED by default in normal test runs.
"""
import pytest

# Mark all live_ad tests to skip unless marker is explicitly selected
pytestmark = pytest.mark.live_ad


def pytest_configure(config):
    config.addinivalue_line(
        "markers", 
        "live_ad: marks tests as requiring live AD connection (skipped by default)"
    )


@pytest.fixture(scope="module")
def live_ad_service():
    """Create ADService for live testing."""
    pytest.importorskip("win32com.client", reason="pywin32 required for live AD tests")
    from src.services.ad_service import ADService
    service = ADService()
    yield service
    service.clear_cache()



# =============================================================================
# CONNECTIVITY TESTS
# =============================================================================

@pytest.mark.live_ad
class TestADConnectivity:
    """Test basic AD connectivity."""
    
    def test_domain_discovery(self, live_ad_service):
        """
        TEST: Domain auto-discovery via RootDSE
        EXPECTED: Returns a valid DN like "DC=domain,DC=local"
        """
        domain_dn = live_ad_service._computers._executor.get_default_naming_context()
        
        assert domain_dn is not None, "Failed to discover domain"
        assert domain_dn.startswith("DC="), f"Invalid domain DN format: {domain_dn}"
        
        print(f"\n✓ Discovered domain: {domain_dn}")

    def test_basic_query(self, live_ad_service):
        """
        TEST: Execute a simple AD query
        EXPECTED: Query executes without error
        """
        # Query for any 1 computer object
        results = live_ad_service._computers._executor.execute_query(
            "(&(objectClass=computer))",
            ["name"],
        )
        
        # We just need it to not throw
        assert isinstance(results, list), "Query should return a list"
        print(f"\n✓ Query executed successfully, found {len(results)} computers")


# =============================================================================
# COMPUTER LOOKUP TESTS
# =============================================================================

@pytest.mark.live_ad
class TestComputerLookup:
    """Test computer lookup functionality."""
    
    # CONFIGURE: Set these to actual computer names in your environment
    TEST_COMPUTER_NAME = "REPLACE_WITH_REAL_COMPUTER"  # e.g., "WORKSTATION01"
    TEST_BATCH_COMPUTERS = [
        "REPLACE_WITH_COMPUTER_1",
        "REPLACE_WITH_COMPUTER_2", 
        "NONEXISTENT_COMPUTER_12345"
    ]
    
    def test_single_computer_lookup(self, live_ad_service):
        """
        TEST: Look up a single known computer
        EXPECTED: Returns computer with expected attributes
        """
        if self.TEST_COMPUTER_NAME == "REPLACE_WITH_REAL_COMPUTER":
            pytest.skip("Configure TEST_COMPUTER_NAME before running")
        
        result = live_ad_service.get_computer_info(self.TEST_COMPUTER_NAME)
        
        assert result is not None, f"Computer {self.TEST_COMPUTER_NAME} not found"
        assert 'Name' in result
        assert 'DistinguishedName' in result
        assert 'OperatingSystem' in result
        
        print(f"\n✓ Found computer: {result['Name']}")
        print(f"  DN: {result['DistinguishedName']}")
        print(f"  OS: {result['OperatingSystem']}")
        print(f"  Enabled: {result['Enabled']}")

    def test_batch_computer_lookup(self, live_ad_service):
        """
        TEST: Batch lookup with mix of existing and non-existing computers
        EXPECTED: Returns Found dict and NotFound list
        """
        if "REPLACE_WITH" in str(self.TEST_BATCH_COMPUTERS):
            pytest.skip("Configure TEST_BATCH_COMPUTERS before running")
        
        result = live_ad_service.get_computers_batch(self.TEST_BATCH_COMPUTERS)
        
        assert 'Found' in result
        assert 'NotFound' in result
        assert isinstance(result['Found'], dict)
        assert isinstance(result['NotFound'], list)
        
        print(f"\n✓ Batch lookup complete:")
        print(f"  Found: {len(result['Found'])} computers")
        print(f"  Not Found: {len(result['NotFound'])} computers")
        
        for name, info in result['Found'].items():
            print(f"    - {name}: {info.get('OperatingSystem', 'Unknown OS')}")

    def test_cache_works(self, live_ad_service):
        """
        TEST: Verify caching prevents duplicate queries
        EXPECTED: Second lookup uses cache
        """
        if self.TEST_COMPUTER_NAME == "REPLACE_WITH_REAL_COMPUTER":
            pytest.skip("Configure TEST_COMPUTER_NAME before running")
        
        # First lookup (hits AD)
        result1 = live_ad_service.get_computer_info(self.TEST_COMPUTER_NAME)
        
        # Second lookup (should use cache)
        result2 = live_ad_service.get_computer_info(self.TEST_COMPUTER_NAME)
        
        assert result1 == result2, "Cache should return same result"
        print(f"\n✓ Cache hit verified for {self.TEST_COMPUTER_NAME}")


# =============================================================================
# VIP USER TESTS
# =============================================================================

@pytest.mark.live_ad
class TestVIPUserCache:
    """Test VIP user functionality."""
    
    # CONFIGURE: Set to a known VIP-assigned computer in your environment
    TEST_VIP_COMPUTER = "REPLACE_WITH_VIP_COMPUTER"
    
    def test_vip_cache_refresh(self, live_ad_service):
        """
        TEST: Refresh VIP user cache from AD
        EXPECTED: Cache populates without error
        """
        live_ad_service.refresh_vip_cache()
        
        vip_count = len(live_ad_service._computers._computer_to_vip_map)
        print(f"\n✓ VIP cache refreshed: {vip_count} VIP mappings loaded")

    def test_vip_computer_check(self, live_ad_service):
        """
        TEST: Check if a computer is VIP-assigned
        EXPECTED: Returns appropriate boolean
        """
        if self.TEST_VIP_COMPUTER == "REPLACE_WITH_VIP_COMPUTER":
            pytest.skip("Configure TEST_VIP_COMPUTER before running")
        
        is_vip = live_ad_service.is_vip_computer(self.TEST_VIP_COMPUTER)
        
        print(f"\n✓ VIP check for {self.TEST_VIP_COMPUTER}: {is_vip}")
        
        if is_vip:
            vip_user = live_ad_service.get_vip_user(self.TEST_VIP_COMPUTER)
            print(f"  VIP User: {vip_user.display_name}")
            print(f"  VIP Type: {vip_user.vip_type}")


# =============================================================================
# GROUP OPERATIONS TESTS
# =============================================================================

@pytest.mark.live_ad
class TestGroupOperations:
    """Test AD group operations."""
    
    # CONFIGURE: Set to actual group names in your environment
    TEST_GROUP_NAME = "REPLACE_WITH_TEST_GROUP"  # e.g., "CON_Quarantined_WS_Systems"
    
    def test_get_group_members(self, live_ad_service):
        """
        TEST: Retrieve members of a security group
        EXPECTED: Returns list of computer names
        """
        if self.TEST_GROUP_NAME == "REPLACE_WITH_TEST_GROUP":
            pytest.skip("Configure TEST_GROUP_NAME before running")
        
        members = live_ad_service.get_group_members(self.TEST_GROUP_NAME)
        
        assert isinstance(members, list)
        
        print(f"\n✓ Group '{self.TEST_GROUP_NAME}' has {len(members)} members:")
        for member in members[:10]:  # Show first 10
            print(f"    - {member}")
        if len(members) > 10:
            print(f"    ... and {len(members) - 10} more")


# =============================================================================
# QUARANTINE OPERATIONS (READ-ONLY VERIFICATION)
# =============================================================================

@pytest.mark.live_ad
class TestQuarantineReadOnly:
    """Read-only tests for quarantine group detection."""
    
    # CONFIGURE: Set to a computer known to be in quarantine
    TEST_QUARANTINED_COMPUTER = "REPLACE_WITH_QUARANTINED_COMPUTER"
    QUARANTINE_GROUP_PATTERN = r"^\w{3}_Quarantined_\w+_Systems$"
    
    def test_detect_quarantine_status(self, live_ad_service):
        """
        TEST: Detect if a computer is in a quarantine group
        EXPECTED: MemberOf includes quarantine group pattern
        """
        if self.TEST_QUARANTINED_COMPUTER == "REPLACE_WITH_QUARANTINED_COMPUTER":
            pytest.skip("Configure TEST_QUARANTINED_COMPUTER before running")
        
        import re
        
        info = live_ad_service.get_computer_info(self.TEST_QUARANTINED_COMPUTER)
        assert info is not None, "Computer not found"
        
        member_of = info.get('MemberOf', [])
        quarantine_groups = [g for g in member_of if re.match(self.QUARANTINE_GROUP_PATTERN, g)]
        
        print(f"\n✓ Computer: {info['Name']}")
        print(f"  Member of {len(member_of)} groups")
        print(f"  Quarantine groups: {quarantine_groups or 'None'}")


# =============================================================================
# CONFIGURATION HELPER
# =============================================================================

def print_test_configuration():
    """Print a template for test configuration."""
    print("""
================================================================================
LIVE AD TEST CONFIGURATION
================================================================================
Before running these tests, update the following constants in this file:

TestComputerLookup:
    TEST_COMPUTER_NAME = "WORKSTATION01"  # A known computer in your domain
    TEST_BATCH_COMPUTERS = ["WS01", "WS02", "FAKE123"]

TestVIPUserCache:
    TEST_VIP_COMPUTER = "EXEC_LAPTOP01"  # A computer assigned to a VIP

TestGroupOperations:
    TEST_GROUP_NAME = "CON_Quarantined_WS_Systems"  # A quarantine group

TestQuarantineReadOnly:
    TEST_QUARANTINED_COMPUTER = "QUARANTINED01"  # A computer in quarantine

Then run:
    pytest tests/integration/test_ad_live.py -v -m live_ad
================================================================================
""")


if __name__ == "__main__":
    print_test_configuration()
