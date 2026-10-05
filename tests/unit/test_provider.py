"""
Unit tests for ConfigProvider.
"""
import pytest
from unittest.mock import patch
from src.config.provider import ConfigProvider

@pytest.fixture
def mock_settings():
    return {
        "quarantine": {
            "max_systems_per_plugin": 100,
            "severity_thresholds": {"Critical": {"quarantine_days": 7}},
            "circuit_breaker_threshold": 25
        },
        "regions": {
            "CON": {
                "security_groups": {},
                "tenable_url": "https://con.test.com"
            }
        },
        "ad": {
            "vip_extension_attribute": "ext7"
        }
    }

@patch("src.config.provider.tomllib.load")
@patch("builtins.open")
@patch("pathlib.Path.exists")
def test_config_load(mock_exists, mock_open, mock_toml, mock_settings):
    """Test loading configuration from TOML."""
    mock_exists.return_value = True
    mock_toml.return_value = mock_settings
    
    provider = ConfigProvider()
    
    # Verify Quarantine Config
    assert provider.quarantine.max_systems_per_plugin == 100
    assert provider.quarantine.circuit_breaker_threshold == 25
    assert provider.quarantine.severity_thresholds["Critical"]["quarantine_days"] == 7
    
    # Verify AD Config
    assert provider.get_vip_attribute() == "ext7"

@patch("src.config.provider.tomllib.load")
@patch("builtins.open")
@patch("pathlib.Path.exists")
@patch("src.config.secure_manager.SecureConfigManager")
def test_get_tenable_creds_url_priority(MockSecureManager, mock_exists, mock_open, mock_toml, mock_settings):
    """Test that URL from settings is prioritized over secure config."""
    mock_exists.return_value = True
    mock_toml.return_value = mock_settings
    
    # Mock Secure Manager to return creds WITHOUT url (new behavior)
    mock_manager = MockSecureManager.return_value
    mock_manager.get_credential.return_value = {
        "access_key": "acc",
        "promise_key": "sec"
    }
    
    provider = ConfigProvider()
    creds = provider.get_tenable_creds("CON")
    
    # Should get URL from settings
    assert creds["url"] == "https://con.test.com"
    assert creds["access_key"] == "acc"

@patch("src.config.provider.tomllib.load")
@patch("builtins.open")
@patch("pathlib.Path.exists")
@patch("src.config.secure_manager.SecureConfigManager")
def test_get_tenable_creds_secure_url_fallback(MockSecureManager, mock_exists, mock_open, mock_toml, mock_settings):
    """Test that if settings URL is missing, we use secure config URL (backward compat)."""
    # Remove URL from settings
    mock_settings["regions"]["CON"].pop("tenable_url")
    mock_toml.return_value = mock_settings
    mock_exists.return_value = True
    
    # Mock Secure Manager to return creds WITH url (old behavior)
    mock_manager = MockSecureManager.return_value
    mock_manager.get_credential.return_value = {
        "access_key": "acc",
        "promise_key": "sec",
        "url": "https://secure.test.com"
    }
    
    provider = ConfigProvider()
    creds = provider.get_tenable_creds("CON")
    
    # Should get URL from secure config
    assert creds["url"] == "https://secure.test.com"


@patch("src.config.provider.tomllib.load")
@patch("builtins.open")
@patch("pathlib.Path.exists")
def test_malformed_settings_toml_raises(mock_exists, mock_open, mock_toml):
    """A mid-parse failure leaves a PARTIALLY applied config that looks loaded -
    exemptions and severity_thresholds fall back to {}, which reads downstream as
    "no exemptions" and "nothing is ever quarantine-eligible" - and the run then
    performs real AD writes off it. settings.toml is edited by a regex-based GUI
    that can mangle it, so this has to stop the run, not warn."""
    mock_exists.return_value = True
    mock_toml.side_effect = ValueError("Invalid TOML: expected '=' after key")

    with pytest.raises(ValueError, match="Invalid TOML"):
        ConfigProvider()


@patch("src.config.provider.tomllib.load")
@patch("builtins.open")
@patch("pathlib.Path.exists")
def test_display_utc_offset_hours_parsed_from_settings(mock_exists, mock_open, mock_toml, mock_settings):
    """A valid in-range [system].display_utc_offset_hours is loaded as-is."""
    mock_exists.return_value = True
    mock_settings["system"] = {"display_utc_offset_hours": -10}
    mock_toml.return_value = mock_settings

    provider = ConfigProvider()

    assert provider.system.display_utc_offset_hours == -10


@patch("src.config.provider.tomllib.load")
@patch("builtins.open")
@patch("pathlib.Path.exists")
def test_invalid_display_utc_offset_hours_falls_back_to_default(mock_exists, mock_open, mock_toml, mock_settings, caplog):
    """An out-of-range or non-numeric offset only affects report display text,
    never an eligibility/AD decision, so it degrades (warn + keep default)
    rather than raising - unlike a malformed settings.toml overall."""
    mock_exists.return_value = True
    mock_settings["system"] = {"display_utc_offset_hours": "not-a-number"}
    mock_toml.return_value = mock_settings

    provider = ConfigProvider()

    assert provider.system.display_utc_offset_hours == 0
    assert "display_utc_offset_hours" in caplog.text
