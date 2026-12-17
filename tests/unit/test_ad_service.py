"""
Unit tests for the ADService facade.

Detailed behavioral coverage lives with each collaborator now:
- Computer/VIP lookup: test_ad_directory_service.py
- Group membership: test_ad_group_service.py

These tests only confirm the facade wires up and delegates to those
collaborators correctly.
"""
import logging
from types import SimpleNamespace

import pytest
from unittest.mock import MagicMock
from src.services.ad_service import ADService, VIPUserData
from src.services.domain_controller import DomainControllerSelector


@pytest.fixture
def mock_config():
    config = MagicMock()
    config.get_vip_attribute.return_value = "customVIP"
    return config


def test_config_flows_through_to_computer_directory(mock_config):
    """Config passed to ADService reaches the internal ADComputerDirectory."""
    service = ADService(config_provider=mock_config)
    assert service._computers._vip_attr == "customVIP"
    assert "customVIP" in service.VIP_USER_ATTRIBUTES


def test_computer_lookup_delegates_to_directory():
    service = ADService()
    service._computers = MagicMock()
    service._computers.get_computer_info.return_value = {"Name": "pc1"}

    result = service.get_computer_info("pc1")

    assert result == {"Name": "pc1"}
    service._computers.get_computer_info.assert_called_once_with("pc1")


def test_computers_batch_delegates_to_directory():
    service = ADService()
    service._computers = MagicMock()
    service._computers.get_computers_batch.return_value = {"Found": {}, "NotFound": []}

    service.get_computers_batch(["pc1", "pc2"])

    service._computers.get_computers_batch.assert_called_once_with(["pc1", "pc2"])


def test_vip_methods_delegate_to_directory():
    service = ADService()
    service._computers = MagicMock()

    service.is_vip_computer("pc1")
    service.get_vip_user("pc1")
    service.is_user_vip("user1")
    service.refresh_vip_cache()

    service._computers.is_vip_computer.assert_called_once_with("pc1")
    service._computers.get_vip_user.assert_called_once_with("pc1")
    service._computers.is_user_vip.assert_called_once_with("user1")
    service._computers.refresh_vip_cache.assert_called_once()


def test_group_methods_delegate_to_group_service():
    service = ADService()
    service._groups = MagicMock()
    service._groups.get_group_dn.return_value = "CN=Q_GRP,DC=corp"
    service._groups.add_to_group.return_value = True
    service._groups.remove_from_group.return_value = True
    service._groups.get_group_members.return_value = ["HOST1"]

    assert service.get_group_dn("Q_GRP") == "CN=Q_GRP,DC=corp"
    assert service.add_to_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp") is True
    assert service.remove_from_group("CN=host,DC=corp", "CN=Q_GRP,DC=corp") is True
    assert service.get_group_members("Q_GRP") == ["HOST1"]

    service._groups.get_group_dn.assert_called_once_with("Q_GRP")
    service._groups.add_to_group.assert_called_once_with("CN=host,DC=corp", "CN=Q_GRP,DC=corp")
    service._groups.remove_from_group.assert_called_once_with(
        "CN=host,DC=corp", "CN=Q_GRP,DC=corp", member_name=None)
    service._groups.get_group_members.assert_called_once_with("Q_GRP")


def test_remove_passes_member_name_through_and_returns_result_unchanged():
    service = ADService()
    service._groups = MagicMock()
    result = object()
    service._groups.remove_from_group.return_value = result

    assert service.remove_from_group("CN=h,DC=corp", "CN=G,DC=corp", member_name="h") is result

    service._groups.remove_from_group.assert_called_once_with(
        "CN=h,DC=corp", "CN=G,DC=corp", member_name="h")


def test_region_builds_selector_from_configured_dcs(mock_config):
    mock_config.get_domain_controllers.return_value = ["dc01.corp", "dc02.corp"]

    service = ADService(config_provider=mock_config, region="CON")

    mock_config.get_domain_controllers.assert_called_once_with("CON")
    selector = service._executor._dc_selector
    assert isinstance(selector, DomainControllerSelector)
    assert selector.candidates == ("dc01.corp", "dc02.corp")


def test_empty_dc_list_still_builds_a_selector_that_discovers(mock_config):
    """An empty list is not "serverless": the selector auto-discovers and pins."""
    mock_config.get_domain_controllers.return_value = []

    service = ADService(config_provider=mock_config, region="CON")

    assert isinstance(service._executor._dc_selector, DomainControllerSelector)
    assert service._executor._dc_selector.candidates == ()


def test_no_region_is_serverless(caplog):
    with caplog.at_level(logging.WARNING):
        service = ADService()

    assert service._executor._dc_selector is None
    assert not [r for r in caplog.records if "without a region" in r.getMessage()]


def test_config_without_region_warns_and_stays_serverless(mock_config, caplog):
    with caplog.at_level(logging.WARNING):
        service = ADService(config_provider=mock_config)

    assert service._executor._dc_selector is None
    mock_config.get_domain_controllers.assert_not_called()
    warnings = [r for r in caplog.records
                if r.getMessage() == "AD service constructed without a region - domain controller not pinned"]
    assert len(warnings) == 1 and warnings[0].levelno == logging.WARNING


def test_domain_controller_delegates_to_executor():
    service = ADService()
    service._executor = SimpleNamespace(domain_controller="dc01.corp")

    assert service.domain_controller == "dc01.corp"


def test_clear_cache_clears_both_collaborators():
    service = ADService()
    service._computers = MagicMock()
    service._groups = MagicMock()

    service.clear_cache()

    service._computers.clear_cache.assert_called_once()
    service._groups.clear_cache.assert_called_once()


def test_vip_user_data_reexported():
    """VIPUserData stays importable from ad_service for backward compatibility."""
    vip = VIPUserData(display_name="Test")
    assert vip.display_name == "Test"
