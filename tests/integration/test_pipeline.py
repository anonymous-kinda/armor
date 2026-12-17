import pytest
from unittest.mock import MagicMock
from src.core.pipeline import Pipeline
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity
from src.services.tenable_service import TenableService
from src.services.ad_service import ADService
from src.core.approval_store import ApprovalStore
from src.utils.audit_logger import AuditLogger
from src.core.circuit_breaker import CircuitBreaker
from src.config.provider import ConfigProvider
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

@pytest.fixture(autouse=True)
def mock_network():
    with patch('src.utils.network_utils.is_system_online', return_value=True):
        yield

@pytest.fixture
def mock_components(tmp_path):
    config = MagicMock(spec=ConfigProvider)
    config.get_plugin_exemptions.return_value = []
    config.should_approve_pending.return_value = False # Fix: don't trigger Phase 0 promotion in these execution-flow tests
    
    # Configure quarantine settings accessors
    config.quarantine = MagicMock()
    config.quarantine.infinite_days = 9999
    config.quarantine.circuit_breaker_threshold = 50
    config.quarantine.max_systems_per_plugin = 50 # Fix: Set max limit for safety check
    config.quarantine.severity_thresholds = {
        "Critical": {"min": 14, "max": 30, "quarantine_days": 14}
    }
    config.get_security_groups.return_value = { # Fix: was never configured, causing MagicMock group names downstream
        "server": "Q_SVR", "workstation": "Q_WS",
        "pre_q_server": "PRE_Q_SVR", "pre_q_workstation": "PRE_Q_WS"
    }
    config.get_vip_groups.return_value = []
    config.system.display_utc_offset_hours = 0 # Fix: ExecutionReport needs a real int, not a MagicMock, for timedelta math

    tenable = MagicMock(spec=TenableService)
    ad = MagicMock(spec=ADService)
    ad.is_vip_computer.return_value = False # Fix: default to non-VIP unless a test says otherwise
    ad.get_group_members.return_value = [] # Fix: group rosters must be iterable; empty by default
    approvals = MagicMock(spec=ApprovalStore)
    approvals.approvals = {}
    approvals.prune_stale.return_value = 0

    audit_path = tmp_path / "audit.jsonl"
    config.audit_path = audit_path # Fix: Set path on mock so verification works
    audit = AuditLogger(audit_path)

    circuit_breaker = MagicMock(spec=CircuitBreaker)
    circuit_breaker = MagicMock(spec=CircuitBreaker)
    circuit_breaker.check.return_value = True

    config.data_path = tmp_path / "data" # Fix: Set data_path for ETPManager
    config.get_state_path.return_value = tmp_path / "quarantine_state_TEST.json" # Fix: real per-region state path

    return config, tenable, ad, approvals, audit, circuit_breaker

def test_pipeline_execution_flow(mock_components, tmp_path):
    """Test a standard pipeline execution flow"""
    config, tenable, ad, approvals, audit, circuit_breaker = mock_components
    
    # 1. Setup Mock Data
    # Vulnerability that is old enough to be eligible
    vuln = VulnRecord(
        plugin_id="123",
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc) - timedelta(days=20),
        plugin_name="Test Vuln",
        dns_name="host.corp",
        uuid="uuid-1",
        ip_address="1.2.3.4"
    )
    tenable.get_vulnerabilities.return_value = [vuln]
    
    # AD Lookup
    ad.get_computer_info.return_value = {"DistinguishedName": "CN=host,DC=corp", "OperatingSystem": "Windows 10 Enterprise"}
    
    # Approvals: Assume approved
    approvals.is_approved.side_effect = lambda dns, pid: (dns == "host.corp" and pid == "123")
    
    # 2. Initialize Pipeline
    export_path = tmp_path / "export.json"
    pipeline = Pipeline(config, tenable, ad, approvals, audit, circuit_breaker, export_path, repository_ids=["1"], region="CON")

    # 3. Execute
    result = pipeline.execute(region="CON")
    
    # 4. Verify Success
    assert result.success is True
    assert result.assets_processed == 1
    
    # Verify interactions
    tenable.get_vulnerabilities.assert_called_once()
    ad.get_computer_info.assert_called_with("host.corp")
    approvals.is_approved.assert_called_with("host.corp", "123")
    # Circuit breaker is disabled by design (see Pipeline Phase 5) - never invoked.
    circuit_breaker.check.assert_not_called()
    
    # Verify Export
    assert export_path.exists()
    
    # Verify Audit Log
    assert config.audit_path.exists()
    with open(config.audit_path, 'r') as f:
        logs = f.readlines()
        # We expect some logs (pipeline start?) or at least the action if we trigger it.
        # In this test case, we mark 'is_approved' = True.
        # Logic in pipeline: if days_until_q <= 0 (it is, -20 days) AND approved (it is) -> Quarantined.
        # So Phase 5 should log "quarantined".
        assert len(logs) > 0
        assert "quarantined" in logs[0]

def test_pipeline_populates_ad_last_logon(mock_components, tmp_path):
    """Phase 2 (AD Enrichment) must copy ADService's LastLogonDate into
    AssetRecord.ad_last_logon - this was previously fetched from AD and
    modeled on AssetRecord but never actually wired together."""
    config, tenable, ad, approvals, audit, circuit_breaker = mock_components

    vuln = VulnRecord(
        plugin_id="123",
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc) - timedelta(days=20),
        plugin_name="Test Vuln",
        dns_name="host.corp",
        uuid="uuid-1",
        ip_address="1.2.3.4"
    )
    tenable.get_vulnerabilities.return_value = [vuln]

    ad.get_computer_info.return_value = {
        "DistinguishedName": "CN=host,DC=corp",
        "OperatingSystem": "Windows 10 Enterprise",
        "LastLogonDate": "2026-01-15T10:30:00+00:00",
    }
    approvals.is_approved.return_value = False

    export_path = tmp_path / "export.json"
    pipeline = Pipeline(config, tenable, ad, approvals, audit, circuit_breaker, export_path, repository_ids=["1"], region="CON")

    result = pipeline.execute(region="CON")

    assert result.success is True
    asset = next(iter(pipeline.repo.assets.values()))
    assert asset.ad_last_logon == "2026-01-15T10:30:00+00:00"

def test_pipeline_ad_last_logon_defaults_empty_when_absent(mock_components, tmp_path):
    """No LastLogonDate key (or a falsy value) from ADService must not crash
    enrichment and must leave ad_last_logon at its empty-string default."""
    config, tenable, ad, approvals, audit, circuit_breaker = mock_components

    vuln = VulnRecord(
        plugin_id="123",
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc) - timedelta(days=20),
        plugin_name="Test Vuln",
        dns_name="host.corp",
        uuid="uuid-1",
        ip_address="1.2.3.4"
    )
    tenable.get_vulnerabilities.return_value = [vuln]

    ad.get_computer_info.return_value = {"DistinguishedName": "CN=host,DC=corp", "OperatingSystem": "Windows 10 Enterprise"}
    approvals.is_approved.return_value = False

    export_path = tmp_path / "export.json"
    pipeline = Pipeline(config, tenable, ad, approvals, audit, circuit_breaker, export_path, repository_ids=["1"], region="CON")

    result = pipeline.execute(region="CON")

    assert result.success is True
    asset = next(iter(pipeline.repo.assets.values()))
    assert asset.ad_last_logon == ""

def test_pipeline_circuit_breaker_disabled(mock_components, tmp_path):
    """Circuit breaker is disabled by design - even a tripped mock must not halt the run."""
    config, tenable, ad, approvals, audit, circuit_breaker = mock_components

    # Configure the mock as if it would trip - the pipeline must never even ask.
    circuit_breaker.check.return_value = False
    circuit_breaker.reason = "Too many actions"

    tenable.get_vulnerabilities.return_value = []

    pipeline = Pipeline(config, tenable, ad, approvals, audit, circuit_breaker, tmp_path / "exp.json", repository_ids=["1"], region="CON")

    result = pipeline.execute()

    assert result.success is True
    assert result.halted is False
    circuit_breaker.check.assert_not_called()
