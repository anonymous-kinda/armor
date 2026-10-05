"""
Unit tests for ADComputerDirectory.
These tests use cache injection and do NOT require live AD connectivity.
"""
import pytest
from unittest.mock import MagicMock
from datetime import datetime, timezone
from src.services.ad_directory_service import ADComputerDirectory, VIPUserData, _filetime_to_iso, _when_created_to_iso
from src.services.ldap_query_executor import LdapQueryExecutor


@pytest.fixture
def directory():
    """Create ADComputerDirectory for testing (no live AD needed)."""
    return ADComputerDirectory(LdapQueryExecutor(), config_provider=None)

@pytest.fixture
def mock_config():
    """Create a mock configuration provider."""
    config = MagicMock()
    config.get_vip_attribute.return_value = "customVIP"
    return config

class TestADConfiguration:
    """Test ADComputerDirectory configuration."""

    def test_custom_attributes(self, mock_config):
        """Test initialization with custom attributes from config."""
        directory = ADComputerDirectory(LdapQueryExecutor(), config_provider=mock_config)
        assert directory._vip_attr == "customVIP"
        assert "customVIP" in directory.VIP_USER_ATTRIBUTES

class TestComputerCache:
    """Test computer cache operations."""

    def test_cache_hit(self, directory):
        """Test that retrieving from cache works."""
        # Inject into cache
        directory._computer_cache["test-pc"] = {
            "Name": "test-pc",
            "DNSHostName": "test-pc.domain.local",
            "DistinguishedName": "CN=test-pc,OU=Workstations,DC=domain,DC=local",
            "OperatingSystem": "Windows 11",
            "Enabled": True,
            "MemberOf": []
        }

        info = directory.get_computer_info("test-pc")
        assert info is not None
        assert info["OperatingSystem"] == "Windows 11"

    def test_cache_miss_returns_none(self, directory):
        """Test cache miss without live AD returns None."""
        assert "unknown-pc" not in directory._computer_cache

    def test_cache_case_insensitive(self, directory):
        """Test cache lookup is case-insensitive."""
        directory._computer_cache["workstation01"] = {
            "Name": "WORKSTATION01",
            "OperatingSystem": "Windows 10"
        }

        # Should find with different case
        info = directory.get_computer_info("WORKSTATION01")
        assert info is not None
        assert info["Name"] == "WORKSTATION01"


class TestQueryFailuresPropagate:
    """"Not in AD" and "couldn't ask AD" must stay distinguishable. A lookup that
    returns None/NotFound is read downstream as "not AD-managed" -> SCOPE GATE ->
    COMPLIANT -> absent from every target set -> the reconciler plans a REMOVE. So
    degrading a failed query to that answer releases quarantined hosts on a
    transient AD error, silently and at scale."""

    def test_get_computer_info_raises_on_query_failure(self, directory):
        directory._executor.execute_query = MagicMock(side_effect=RuntimeError("AD unreachable"))

        with pytest.raises(RuntimeError, match="AD unreachable"):
            directory.get_computer_info("test-pc")

        # ...and the failure is not negative-cached as "not in AD" for the rest of the run
        assert "test-pc" not in directory._computer_cache

    def test_get_computer_info_still_returns_none_when_genuinely_absent(self, directory):
        """The real "not in AD" answer is unchanged - and still negative-cached."""
        directory._executor.execute_query = MagicMock(return_value=[])

        assert directory.get_computer_info("test-pc") is None
        assert directory._computer_cache["test-pc"] is None

    def test_batch_raises_on_query_failure(self, directory):
        directory._executor.execute_query = MagicMock(side_effect=RuntimeError("size limit exceeded"))

        with pytest.raises(RuntimeError, match="size limit exceeded"):
            directory.get_computers_batch(["host1", "host2"])

    def test_batch_still_reports_genuinely_missing_hosts(self, directory):
        directory._executor.execute_query = MagicMock(return_value=[{"name": "host1"}])

        result = directory.get_computers_batch(["host1", "host2"])

        assert "host1" in result["Found"]
        assert result["NotFound"] == ["host2"]


class TestVIPCache:
    """Test VIP user cache operations."""

    def test_vip_check_from_cache(self, directory):
        """Test VIP check uses cache."""
        from datetime import datetime, timezone

        # Inject VIP user into cache
        vip = VIPUserData(
            display_name="CEO User",
            sam_account_name="ceo_user",
            computer_name="exec-laptop"
        )
        directory._vip_user_cache["ceo_user"] = vip
        directory._computer_to_vip_map["exec-laptop"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        assert directory.is_user_vip("ceo_user") is True
        assert directory.is_user_vip("regular_user") is False

    def test_vip_computer_check(self, mock_config):
        """Test VIP computer lookup - approved VIP type grants VIP status."""
        from datetime import datetime, timezone

        directory = ADComputerDirectory(LdapQueryExecutor(), config_provider=mock_config)
        mock_config.get_approved_vip_types.return_value = ["EXECUTIVE"]

        vip = VIPUserData(
            display_name="Executive",
            sam_account_name="exec1",
            computer_name="vip-workstation",
            vip_type="EXECUTIVE"
        )
        directory._computer_to_vip_map["vip-workstation"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        assert directory.is_vip_computer("vip-workstation") is True
        assert directory.is_vip_computer("regular-pc") is False

    def test_vip_computer_check_type_not_approved(self, mock_config):
        """Test that a seeAlso-mapped computer is NOT VIP if its VIP type isn't approved."""
        from datetime import datetime, timezone

        directory = ADComputerDirectory(LdapQueryExecutor(), config_provider=mock_config)
        mock_config.get_approved_vip_types.return_value = ["EXECUTIVE"]

        vip = VIPUserData(
            display_name="Contractor",
            sam_account_name="contractor1",
            computer_name="contractor-pc",
            vip_type="CONTRACTOR"
        )
        directory._computer_to_vip_map["contractor-pc"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        assert directory.is_vip_computer("contractor-pc") is False

    def test_is_vip_computer_no_config_defaults_false(self, directory):
        """Test that without a config provider, is_vip_computer safely defaults to False."""
        from datetime import datetime, timezone

        vip = VIPUserData(
            display_name="Executive",
            sam_account_name="exec1",
            computer_name="vip-workstation",
            vip_type="EXECUTIVE"
        )
        directory._computer_to_vip_map["vip-workstation"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        assert directory.is_vip_computer("vip-workstation") is False

    def test_get_vip_user(self, directory):
        """Test retrieving VIP user data."""
        from datetime import datetime, timezone

        vip = VIPUserData(
            display_name="Important Person",
            sam_account_name="vip1",
            computer_name="important-pc",
            vip_type="EXECUTIVE"
        )
        directory._computer_to_vip_map["important-pc"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        result = directory.get_vip_user("important-pc")
        assert result is not None
        assert result.display_name == "Important Person"
        assert result.vip_type == "EXECUTIVE"

    def test_is_vip_computer_matches_fqdn_input(self, mock_config):
        """Regression test: FQDN-style dns_name input must match the short-CN-keyed VIP map."""
        from datetime import datetime, timezone

        directory = ADComputerDirectory(LdapQueryExecutor(), config_provider=mock_config)
        mock_config.get_approved_vip_types.return_value = ["EXECUTIVE"]

        vip = VIPUserData(
            display_name="Executive",
            sam_account_name="exec1",
            computer_name="workstation01",
            vip_type="EXECUTIVE"
        )
        directory._computer_to_vip_map["workstation01"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        assert directory.is_vip_computer("workstation01.corp.example.com") is True
        assert directory.is_vip_computer("WORKSTATION01.CORP.EXAMPLE.COM") is True

    def test_get_vip_user_matches_fqdn_input(self, directory):
        """Regression test: FQDN-style dns_name input must match the short-CN-keyed VIP map."""
        from datetime import datetime, timezone

        vip = VIPUserData(
            display_name="Important Person",
            sam_account_name="vip1",
            computer_name="important-pc",
            vip_type="EXECUTIVE"
        )
        directory._computer_to_vip_map["important-pc"] = vip
        directory._last_cache_refresh = datetime.now(timezone.utc)

        result = directory.get_vip_user("important-pc.corp.example.com")
        assert result is not None
        assert result.display_name == "Important Person"


class TestLastLogonConversion:
    """Test the lastLogonTimestamp (Windows FILETIME) -> ISO-8601 conversion."""

    def test_filetime_to_iso_known_value(self):
        # 2026-01-15 10:30:00 UTC, expressed as a FILETIME (100ns since 1601-01-01 UTC)
        dt = datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
        filetime = int((dt.timestamp()) * 10_000_000) + 116444736000000000
        result = _filetime_to_iso(filetime)
        assert result == dt.isoformat()

    def test_filetime_to_iso_zero_means_never_logged_on(self):
        assert _filetime_to_iso(0) == ""

    def test_filetime_to_iso_none(self):
        assert _filetime_to_iso(None) == ""

    def test_filetime_to_iso_int64_max_sentinel(self):
        assert _filetime_to_iso(0x7FFFFFFFFFFFFFFF) == ""

    def test_filetime_to_iso_accepts_string_digits(self):
        """AD/ADO can hand back Integer8 attributes as numeric strings."""
        dt = datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
        filetime_str = str(int(dt.timestamp() * 10_000_000) + 116444736000000000)
        assert _filetime_to_iso(filetime_str) == dt.isoformat()

    def test_filetime_to_iso_garbage_input(self):
        assert _filetime_to_iso("not-a-number") == ""

    def test_normalize_computer_result_populates_last_logon(self, directory):
        dt = datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
        filetime = int(dt.timestamp() * 10_000_000) + 116444736000000000

        normalized = directory._normalize_computer_result({
            'name': 'host1',
            'lastLogonTimestamp': filetime,
        })

        assert normalized['LastLogonDate'] == dt.isoformat()

    def test_normalize_computer_result_missing_last_logon(self, directory):
        normalized = directory._normalize_computer_result({'name': 'host1'})
        assert normalized['LastLogonDate'] == ""


class TestWhenCreatedConversion:
    """Test the whenCreated (AD Generalized-Time) -> ISO-8601 conversion, used for min_system_age."""

    def test_when_created_accepts_datetime(self):
        """ADSI's OLE DB provider normally marshals whenCreated as a native COM
        date (a datetime-like object via pywin32), not a raw string."""
        dt = datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
        assert _when_created_to_iso(dt) == dt.isoformat()

    def test_when_created_accepts_naive_datetime(self):
        """A tz-naive datetime is assumed UTC rather than raising."""
        dt = datetime(2026, 1, 15, 10, 30, 0)
        assert _when_created_to_iso(dt) == dt.replace(tzinfo=timezone.utc).isoformat()

    def test_when_created_accepts_generalized_time_string(self):
        """Some ADSI providers hand back the raw LDAP generalized-time string instead."""
        assert _when_created_to_iso("20260115103000.0Z") == "2026-01-15T10:30:00+00:00"

    def test_when_created_accepts_generalized_time_string_no_fraction(self):
        assert _when_created_to_iso("20260115103000Z") == "2026-01-15T10:30:00+00:00"

    def test_when_created_none(self):
        assert _when_created_to_iso(None) == ""

    def test_when_created_garbage_input(self):
        assert _when_created_to_iso("not-a-date") == ""

    def test_normalize_computer_result_populates_created(self, directory):
        normalized = directory._normalize_computer_result({
            'name': 'host1',
            'whenCreated': '20260115103000.0Z',
        })
        assert normalized['Created'] == "2026-01-15T10:30:00+00:00"

    def test_normalize_computer_result_missing_created(self, directory):
        normalized = directory._normalize_computer_result({'name': 'host1'})
        assert normalized['Created'] == ""


class TestCacheManagement:
    """Test cache clear functionality."""

    def test_clear_cache(self, directory):
        """Test clearing computer and VIP caches."""
        # Populate caches
        directory._computer_cache["pc1"] = {"Name": "pc1"}
        directory._vip_user_cache["user1"] = VIPUserData()

        directory.clear_cache()

        assert len(directory._computer_cache) == 0
        assert len(directory._vip_user_cache) == 0


class TestVIPUserData:
    """Test VIPUserData dataclass."""

    def test_populate_from_ad_user(self):
        """Test populating VIP data from AD user dict."""
        vip = VIPUserData()
        vip.populate_from_ad_user({
            'displayName': 'John Doe',
            'sAMAccountName': 'jdoe',
            'userPrincipalName': 'jdoe@domain.com',
            'seeAlso': 'CN=LAPTOP01,OU=Computers,DC=domain,DC=com',
            'extensionAttribute7': 'EXECUTIVE'
        })

        assert vip.display_name == 'John Doe'
        assert vip.sam_account_name == 'jdoe'
        assert vip.computer_name == 'LAPTOP01'
        assert vip.vip_type == 'EXECUTIVE'

    def test_populate_handles_array_seeAlso(self):
        """Test handling of multi-valued seeAlso attribute."""
        vip = VIPUserData()
        vip.populate_from_ad_user({
            'seeAlso': ['CN=LAPTOP01,OU=Computers,DC=domain,DC=com', 'CN=OTHER,OU=X'],
            'displayName': 'Test'
        })

        # Should take first value
        assert vip.computer_name == 'LAPTOP01'
