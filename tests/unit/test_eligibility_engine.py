import pytest
from unittest.mock import MagicMock
from src.core.eligibility_engine import (
    EligibilityEngine,
    SUPPRESSION_ETP,
    SUPPRESSION_GLOBAL_PLUGIN,
    SUPPRESSION_SAFETY_CAP,
)
from src.config.provider import ConfigProvider
from src.models.vuln_record import VulnRecord
from src.models.asset_record import AssetRecord
from src.models.enums import Severity, LifecyclePhase
from datetime import datetime, timedelta, timezone

@pytest.fixture
def mock_config():
    # Mock config with quarantine settings
    mock = MagicMock(spec=ConfigProvider)
    # Configure quarantine.json properties mocked
    mock.quarantine = MagicMock()
    mock.quarantine.infinite_days = 9999
    mock.quarantine.max_systems_per_plugin = 2
    
    # Granular Thresholds
    mock.quarantine.severity_thresholds = {
        "Critical": {"min": 7, "max": 14, "quarantine_days": 15, "poam": 28},
        "High": {"min": 15, "max": 29, "quarantine_days": 30, "poam": 60}
    }
    
    mock.get_plugin_exemptions.return_value = ["IGNORE_ME"]
    mock.get_ous_to_exclude.return_value = ["OU=ExcludedOU", "OU=TestOU"]
    mock.get_max_sys_q_overrides.return_value = []
    mock.quarantine.min_system_age = 3
    return mock

@pytest.fixture
def mock_etp_manager():
    mock = MagicMock()
    mock.is_exempt.return_value = False
    return mock

@pytest.fixture
def engine(mock_config, mock_etp_manager):
    return EligibilityEngine(mock_config, mock_etp_manager)

def test_vuln_eligibility_severity(engine):
    """Test Critical severity logic (0-7: Safe, 7-15: Pre-Q, 15+: Q)"""
    # 1. Safe Window (Age 5)
    vuln = VulnRecord(
        plugin_id="1", severity=Severity.CRITICAL, 
        first_seen=datetime.now(timezone.utc) - timedelta(days=5),
        plugin_name="Test"
    )
    vuln.age_in_days = 5
    
    engine.evaluate_vulnerability(vuln)
    assert vuln.lifecycle_phase == "Compliant" # Using string or Enum if imported
    assert vuln.is_q_eligible is False
    
    # 2. Pre-Quarantine Window (Age 10)
    vuln.age_in_days = 10
    engine.evaluate_vulnerability(vuln)
    assert vuln.lifecycle_phase == "PreQuarantine" # Enum.PRE_QUARANTINE
    assert vuln.is_q_eligible is False
    
    # 3. Quarantine Window (Age 20)
    vuln.age_in_days = 20
    engine.evaluate_vulnerability(vuln)
    assert vuln.lifecycle_phase == "Quarantine"
    assert vuln.is_q_eligible is True
    assert vuln.days_until_quarantine == 0 # max(0, 15-20) -> 0

def test_etp_exemption(engine, mock_etp_manager):
    """Test ETP Manager integration"""
    mock_etp_manager.is_exempt.return_value = True
    
    vuln = VulnRecord(plugin_id="1", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
    vuln.age_in_days = 20
    
    engine.evaluate_vulnerability(vuln, "host1")
    assert vuln.lifecycle_phase == "Compliant"
    assert vuln.is_q_eligible is False
    mock_etp_manager.is_exempt.assert_called_with("host1", "1")

def _make_quarantine_ready_asset(dns_name: str, ad_dn: str, is_vip: bool = False, ad_created_date: str = "") -> AssetRecord:
    """An asset with one approved, Quarantine-eligible vuln - i.e. it WOULD
    reach full Quarantine at A2 if no PROTECTIVE exemption (A3) applies."""
    asset = AssetRecord(
        uuid="u1", ip_address="1.1.1.1", dns_name=dns_name,
        netbios_name="", mac_address="",
        ad_distinguished_name=ad_dn,
        ad_operating_system="Windows 10 Enterprise",
        ad_created_date=ad_created_date,
        is_vip=is_vip,
    )
    v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = "Quarantine"
    v.is_approved = True
    v.is_q_eligible = True
    v.days_until_quarantine = 0
    asset.vulnerabilities.append(v)
    return asset

def test_ou_exclusion_downgrades_not_removes(engine):
    """OU exclusion is PROTECTIVE like VIP - a Quarantine-eligible asset in an
    excluded OU is downgraded to Pre-Quarantine, NOT dropped to Compliant.
    It must still be visible/counted as non-compliant (confirmed 2026-08-31)."""
    asset = _make_quarantine_ready_asset("host1", "CN=host1,OU=ExcludedOU,DC=com")

    engine.evaluate_asset(asset)

    assert asset.is_excluded is True
    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.is_quarantined is False
    assert "OU Exclusion" in asset.exemption_categories
    assert asset.pre_quarantine_reason == "OU Exclusion"

def test_ou_exclusion_matched_but_nothing_to_downgrade(engine):
    """An OU-excluded asset with nothing Quarantine-worthy still RECORDS the
    match - the exemption is a fact about the asset, not a consequence of the
    phase it happened to land on - but nothing is downgraded and the phase is
    unaffected.

    Matching used to be computed inside the downgrade branch, so these facts
    only existed for already-approved assets and were invisible for the entire
    population SnapshotManager shows an authorizer."""
    asset = AssetRecord(
        uuid="u1", ip_address="1.1.1.1", dns_name="host1",
        netbios_name="", mac_address="",
        ad_distinguished_name="CN=host1,OU=ExcludedOU,DC=com",
        ad_operating_system="Windows 10 Enterprise",
    )

    engine.evaluate_asset(asset)

    assert asset.is_excluded is True
    assert asset.exemption_categories == ["OU Exclusion"]
    assert asset.exemption_downgrade_applied is False
    assert asset.lifecycle_phase == "Compliant"
    assert asset.in_snapshot is False

def test_min_system_age_downgrades_new_computer(engine):
    """A computer created less than min_system_age (3d) days ago, with a
    Quarantine-eligible vuln, is downgraded to Pre-Quarantine (PROTECTIVE),
    not dropped to Compliant."""
    asset = _make_quarantine_ready_asset(
        "newhost", "CN=newhost,OU=Workstations,DC=com",
        ad_created_date=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
    )

    engine.evaluate_asset(asset)

    assert asset.is_excluded is True
    assert asset.lifecycle_phase == "PreQuarantine"
    assert "Minimum System Age" in asset.exemption_categories
    assert "Minimum System Age" in asset.exemption_reason

def test_min_system_age_allows_old_computer(engine):
    """A computer at/beyond min_system_age with an eligible vuln reaches full
    Quarantine normally - age alone doesn't trigger the downgrade."""
    asset = _make_quarantine_ready_asset(
        "oldhost", "CN=oldhost,OU=Workstations,DC=com",
        ad_created_date=(datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
    )

    engine.evaluate_asset(asset)

    assert asset.is_excluded is False
    assert asset.lifecycle_phase == "Quarantine"
    assert asset.exemption_reason == ""

def test_min_system_age_skipped_when_created_date_unknown(engine):
    """No whenCreated data (empty ad_created_date) must not block evaluation -
    the asset reaches full Quarantine as if the age check didn't exist."""
    asset = _make_quarantine_ready_asset("unknownhost", "CN=unknownhost,OU=Workstations,DC=com", ad_created_date="")

    engine.evaluate_asset(asset)

    assert asset.is_excluded is False
    assert asset.lifecycle_phase == "Quarantine"
    assert asset.exemption_reason == ""

def test_multiple_protective_exemptions_all_recorded(engine):
    """A host that's both VIP and OU-excluded must have BOTH categories
    recorded and counted, not just the first match."""
    asset = _make_quarantine_ready_asset("multi-host", "CN=multi-host,OU=ExcludedOU,DC=com", is_vip=True)

    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == "PreQuarantine"
    assert set(asset.exemption_categories) == {"OU Exclusion", "VIP Fallback"}
    assert "OU Exclusion" in asset.pre_quarantine_reason
    assert "VIP Fallback" in asset.pre_quarantine_reason

def test_asset_is_q_eligible_independent_of_exemption(engine):
    """asset.is_q_eligible (the asset-level rollup of vuln.is_q_eligible) must
    stay True even when a PROTECTIVE exemption downgrades the final phase -
    it answers 'is this asset vulnerable', not 'did it reach Quarantine'."""
    asset = _make_quarantine_ready_asset("host1", "CN=host1,OU=ExcludedOU,DC=com")

    engine.evaluate_asset(asset)

    assert asset.is_q_eligible is True
    assert asset.lifecycle_phase == "PreQuarantine"

def _make_capped_asset(index: int, plugin_id: str = "100") -> AssetRecord:
    """An asset with one approved, Quarantine-eligible vuln, ready for evaluate_asset()."""
    a = AssetRecord(
        uuid=f"u{index}", ip_address="1.2.3.4", dns_name=f"host{index}",
        netbios_name="", mac_address="",
        ad_distinguished_name=f"CN=host{index},DC=corp",
        ad_operating_system="Windows 10 Enterprise",
    )
    v = VulnRecord(plugin_id=plugin_id, severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = "Quarantine"
    v.is_approved = True
    v.is_q_eligible = True
    a.vulnerabilities.append(v)
    return a

def test_safety_thresholds(engine):
    """Test max systems per plugin safety logic (limit=2)"""
    assets = [_make_capped_asset(i) for i in range(3)]

    engine.apply_safety_thresholds(assets)

    # Count eligible
    count_eligible = sum(1 for a in assets if a.vulnerabilities[0].is_q_eligible)
    assert count_eligible == 0

def _asset_with(engine, *vulns):
    """In-scope workstation carrying the given vulns, fully evaluated."""
    asset = AssetRecord(
        uuid="u1", dns_name="host01.corp.local", ip_address="1.1.1.1",
        netbios_name="", mac_address="",
        ad_distinguished_name="CN=host01,OU=Workstations,DC=corp",
        ad_operating_system="Windows 10 Enterprise",
    )
    for v in vulns:
        asset.vulnerabilities.append(v)
        engine.evaluate_vulnerability(v, asset.dns_name)
    engine.evaluate_asset(asset)
    return asset


def _aged(plugin_id, severity, age):
    return VulnRecord(
        plugin_id=plugin_id, severity=severity, plugin_name="Test",
        first_seen=datetime.now(timezone.utc) - timedelta(days=age),
    )


def test_days_until_quarantine_forecasts_from_too_young_vulns(engine):
    """asset.days_until_quarantine is a FORECAST, so a finding still too young to
    be visible (age < min: COMPLIANT, but counting down) must contribute.

    This filter used to key on lifecycle_phase, which dropped exactly that
    population - most hosts on most days - so a brand-new Critical reported
    vuln.days_until_quarantine=15 while its asset reported infinite_days,
    i.e. 'never', to every early-warning dashboard reading the export.
    """
    vuln = _aged("100", Severity.CRITICAL, age=0)      # min=7, quarantine_days=15
    asset = _asset_with(engine, vuln)

    assert vuln.lifecycle_phase == LifecyclePhase.COMPLIANT
    assert vuln.suppression_reason == ""
    assert vuln.days_until_quarantine == 15
    # The asset must agree with its own driver, not report 9999.
    assert asset.days_until_quarantine == 15
    assert asset.is_pre_quarantined is False


def test_days_until_quarantine_takes_soonest_across_severities(engine):
    """min() across every non-suppressed finding, regardless of phase - the
    soonest countdown wins even when it belongs to the COMPLIANT one."""
    aging_high = _aged("200", Severity.HIGH, age=20)       # min=15, q=30 -> Pre-Q, 10 days
    young_crit = _aged("100", Severity.CRITICAL, age=8)    # min=7,  q=15 -> Pre-Q, 7 days
    asset = _asset_with(engine, aging_high, young_crit)

    assert aging_high.days_until_quarantine == 10
    assert young_crit.days_until_quarantine == 7
    assert asset.days_until_quarantine == 7


def test_days_until_quarantine_ignores_suppressed_vulns(engine, mock_etp_manager):
    """V1/V2/X1 findings are not counting down and must not drive the forecast -
    the one thing the old phase-based filter got right, kept."""
    # V2: globally exempt plugin, overdue. Engine sets its countdown to
    # infinite_days, so it is a no-op in min() even if it leaked through.
    exempt = _aged("IGNORE_ME", Severity.CRITICAL, age=60)
    young = _aged("100", Severity.CRITICAL, age=2)         # -> 13 days
    asset = _asset_with(engine, exempt, young)

    assert exempt.suppression_reason == SUPPRESSION_GLOBAL_PLUGIN
    assert asset.days_until_quarantine == 13

    # V1: ETP on the only finding -> nothing is counting down at all.
    mock_etp_manager.is_exempt.return_value = True
    etp_only = _asset_with(engine, _aged("100", Severity.CRITICAL, age=60))
    assert etp_only.vulnerabilities[0].suppression_reason == SUPPRESSION_ETP
    assert etp_only.days_until_quarantine == 9999


def test_safety_thresholds_suppress_quarantine(engine):
    """The revoked is_q_eligible flag must actually suppress full Quarantine, not
    just flip a flag nothing downstream reads (the exact bug this test used to
    miss) - but the asset must land at Pre-Quarantine, tagged exempt and still
    visible, not vanish to Compliant."""
    assets = [_make_capped_asset(i) for i in range(3)]  # 3 devices, limit=2 -> all capped

    engine.apply_safety_thresholds(assets)
    for a in assets:
        engine.evaluate_asset(a)
        assert a.lifecycle_phase == "PreQuarantine"
        assert a.is_quarantined is False
        assert a.is_pre_quarantined is True
        assert a.exemption_categories == [EligibilityEngine.EXEMPTION_SAFETY_CAP]
        assert a.exemption_downgrade_applied is True
        assert a.pre_quarantine_reason == EligibilityEngine.EXEMPTION_SAFETY_CAP
        # A host held at Pre-Quarantine only by X1 must not report a stale
        # days_until_quarantine=0 for a plugin that isn't actually counting
        # down, or carry over an exemption_reason from an earlier call - the
        # cap itself has no OU/Min-Age/VIP reason to attach.
        assert a.days_until_quarantine == 9999
        assert a.exemption_reason == ""

def test_safety_thresholds_suppresses_vip_fallback_reason(engine):
    """evaluate_asset() runs twice per asset per pipeline run (before and after
    apply_safety_thresholds) and must be idempotent.

    VIP is a fact about the asset, so exemption_reason legitimately still says
    "VIP Fallback" after the cap revokes the driving vuln - and now that X1 is
    tagged like any other PROTECTIVE match, exemption_categories/
    exemption_downgrade_applied correctly reflect that the safety cap (not the
    VIP match, which never had anything to block here) is what is now holding
    this asset at Pre-Quarantine."""
    asset = _make_capped_asset(0, plugin_id="100")
    asset.is_vip = True

    # First call (pre-cap): VIP fallback sets exemption_reason.
    engine.evaluate_asset(asset)
    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.exemption_reason == "VIP Fallback"
    assert asset.exemption_categories == [EligibilityEngine.EXEMPTION_VIP]

    # Cap trips (e.g. 2+ other devices share this plugin this run).
    other = _make_capped_asset(1, plugin_id="100")
    engine.apply_safety_thresholds([asset, other])
    assert asset.vulnerabilities[0].is_q_eligible is False

    # Second call (post-cap): still Pre-Quarantine, now via X1 rather than the
    # (still-true, still-recorded) VIP fact.
    engine.evaluate_asset(asset)
    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.exemption_reason == "VIP Fallback"
    assert asset.exemption_categories == [
        EligibilityEngine.EXEMPTION_VIP,
        EligibilityEngine.EXEMPTION_SAFETY_CAP,
    ]
    assert asset.exemption_downgrade_applied is True
    assert asset.pre_quarantine_reason == EligibilityEngine.EXEMPTION_SAFETY_CAP
    assert asset.in_snapshot is False

def test_capped_plugin_does_not_block_quarantine_driven_by_another_plugin(engine):
    """X1 is scoped to the capped PLUGIN, not the host. An asset with a capped
    vuln (plugin WIDE) plus a genuinely different, approved, overdue, uncapped
    vuln (plugin NARROW) must still reach Quarantine on NARROW's strength.

    The EXEMPTION_SAFETY_CAP tag rides on asset.exemption_categories alongside
    the host-wide OU/Min-Age/VIP categories, so _commit_phase's final guard -
    which treats any matching category as grounds to refuse Quarantine - has to
    exclude it, or the cap silently blocks an unrelated Quarantine AND degrades
    the whole region's run to a non-zero exit."""
    from src.utils.run_status import get_run_status

    # 3 hosts share plugin WIDE (limit=2) -> WIDE trips the cap.
    assets = [_make_capped_asset(i, plugin_id="WIDE") for i in range(3)]

    narrow = VulnRecord(plugin_id="NARROW", severity=Severity.CRITICAL,
                        first_seen=datetime.now(timezone.utc), plugin_name="Test")
    narrow.lifecycle_phase = LifecyclePhase.QUARANTINE
    narrow.is_q_eligible = True
    narrow.is_approved = True
    assets[0].vulnerabilities.append(narrow)

    engine.apply_safety_thresholds(assets)
    engine.evaluate_asset(assets[0])

    assert assets[0].vulnerabilities[0].is_q_eligible is False   # WIDE capped
    assert narrow.is_q_eligible is True                          # NARROW untouched
    assert assets[0].lifecycle_phase == "Quarantine"
    assert get_run_status().is_degraded is False


def test_safety_thresholds_boundary_trips_at_exact_limit(engine):
    """'300 devices or more' means the cap trips when count == limit, not only when count > limit."""
    assets = [_make_capped_asset(i) for i in range(2)]  # exactly == max_systems_per_plugin (2)

    engine.apply_safety_thresholds(assets)

    assert all(a.vulnerabilities[0].is_q_eligible is False for a in assets)

def test_safety_thresholds_under_limit_not_tripped(engine):
    """A plugin under the limit must be left untouched and still quarantine normally."""
    assets = [_make_capped_asset(0, plugin_id="200")]  # 1 device, limit=2 -> not tripped

    engine.apply_safety_thresholds(assets)
    assert assets[0].vulnerabilities[0].is_q_eligible is True

    engine.evaluate_asset(assets[0])
    assert assets[0].lifecycle_phase == "Quarantine"

def test_safety_threshold_bypass_plugin_is_never_capped(engine, mock_config):
    """A plugin ID listed in max_sys_q_overrides is fully exempt from X1 - a
    full bypass, not a raised threshold - and gets no tag anywhere, matching
    an ordinary vuln that was never near the limit."""
    mock_config.get_max_sys_q_overrides.return_value = ["999"]
    assets = [_make_capped_asset(i, plugin_id="999") for i in range(5)]  # well over limit=2

    engine.apply_safety_thresholds(assets)

    for asset in assets:
        vuln = asset.vulnerabilities[0]
        assert vuln.is_q_eligible is True
        assert vuln.suppression_reason == ""
        engine.evaluate_asset(asset)
        assert asset.lifecycle_phase == "Quarantine"
        assert EligibilityEngine.EXEMPTION_SAFETY_CAP not in asset.exemption_categories

def test_safety_threshold_bypass_does_not_affect_other_plugins(engine, mock_config):
    """Bypassing one plugin must not weaken the cap for a different plugin
    sharing the same run - counts are kept per plugin ID, so the two can't
    leak into each other."""
    mock_config.get_max_sys_q_overrides.return_value = ["BYPASSED"]
    bypassed_assets = [_make_capped_asset(i, plugin_id="BYPASSED") for i in range(5)]
    capped_assets = [_make_capped_asset(100 + i, plugin_id="CAPPED") for i in range(3)]  # over limit=2

    engine.apply_safety_thresholds(bypassed_assets + capped_assets)

    assert all(a.vulnerabilities[0].is_q_eligible is True for a in bypassed_assets)
    assert all(a.vulnerabilities[0].is_q_eligible is False for a in capped_assets)

def test_vip_fallback(engine):
    """Test VIP fallback from Quarantine to Pre-Quarantine"""
    asset = AssetRecord(
        uuid="u1", dns_name="vip-pc", ip_address="1.1.1.1", netbios_name="", mac_address="",
        ad_distinguished_name="CN=vip,DC=com",
        ad_operating_system="Windows 10 Enterprise",
        is_vip=True
    )
    # Add Q-eligible vuln + Approved
    v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = "Quarantine" # using string match for enum
    v.is_approved = True
    v.is_q_eligible = True # evaluate_vulnerability() always sets this alongside QUARANTINE
    v.days_until_quarantine = 0
    asset.vulnerabilities.append(v)
    
    engine.evaluate_asset(asset)
    
    # Should be Pre-Quarantine because VIP
    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.is_quarantined is False
    assert asset.is_pre_quarantined is True
    assert asset.pre_quarantine_reason == "VIP Fallback"

def _make_asset_with_vuln(phase, is_q_eligible, is_approved):
    asset = AssetRecord(
        uuid="u1", dns_name="host1", ip_address="1.1.1.1", netbios_name="", mac_address="",
        ad_distinguished_name="CN=host1,DC=com",
        ad_operating_system="Windows 10 Enterprise",
    )
    v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = phase
    v.is_q_eligible = is_q_eligible
    v.is_approved = is_approved
    v.days_until_quarantine = 5
    asset.vulnerabilities.append(v)
    return asset

def test_pre_quarantine_reason_genuine_aging(engine):
    """A vuln still in its own Pre-Q window -> asset.pre_quarantine_reason == 'Pre-Q Vuln'."""
    asset = _make_asset_with_vuln("PreQuarantine", is_q_eligible=False, is_approved=False)

    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.pre_quarantine_reason == "Pre-Q Vuln"

def test_pre_quarantine_reason_unapproved_quarantine_fallback(engine):
    """A fully overdue Quarantine-eligible vuln blocked only on approval must be
    labeled distinctly from genuine aging - this is the actionable backlog case."""
    asset = _make_asset_with_vuln("Quarantine", is_q_eligible=True, is_approved=False)

    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.pre_quarantine_reason == "Unapproved Q Vuln (Fallback)"

def test_pre_quarantine_reason_cleared_when_compliant(engine):
    """pre_quarantine_reason must not leak from a prior evaluate_asset() call
    (it's re-run twice per pipeline run) once the asset is no longer Pre-Q."""
    asset = _make_asset_with_vuln("PreQuarantine", is_q_eligible=False, is_approved=False)
    engine.evaluate_asset(asset)
    assert asset.pre_quarantine_reason == "Pre-Q Vuln"

    # Vuln resolves entirely (e.g. safety-capped or remediated) -> Compliant
    asset.vulnerabilities[0].lifecycle_phase = "Compliant"
    asset.vulnerabilities[0].is_q_eligible = False
    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == "Compliant"
    assert asset.pre_quarantine_reason == ""


# ---------------------------------------------------------------------------
# A1 SCOPE GATE - records its outcome instead of only forcing COMPLIANT
# ---------------------------------------------------------------------------

def _scope_gate_asset(dn: str = "CN=host1,DC=com", os_string: str = "Windows 10 Enterprise") -> AssetRecord:
    """An asset carrying one overdue, Quarantine-eligible vuln, so the only
    thing deciding its outcome is the A1 scope gate."""
    asset = AssetRecord(
        uuid="u1", ip_address="1.1.1.1", dns_name="host1", netbios_name="", mac_address="",
        ad_distinguished_name=dn, ad_operating_system=os_string,
    )
    v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL,
                   first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = LifecyclePhase.QUARANTINE
    v.is_q_eligible = True
    v.is_approved = True
    asset.vulnerabilities.append(v)
    return asset


@pytest.mark.parametrize("dn,os_string,expected_reason", [
    ("", "Windows 10 Enterprise", "Not in AD"),
    ("CN=host1,DC=com", "Red Hat Enterprise Linux 8", "Non-Windows OS"),
    ("CN=host1,DC=com", "", "Unknown OS"),
])
def test_scope_gate_records_reason_and_forces_compliant(engine, dn, os_string, expected_reason):
    """All three A1 causes must be individually identifiable. LifecyclePhase
    alone cannot express "Compliant because out of remit" vs "Compliant because
    healthy", so in_scope/scope_exclusion_reason carry the distinction."""
    asset = _scope_gate_asset(dn, os_string)

    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == LifecyclePhase.COMPLIANT
    assert asset.in_scope is False
    assert asset.scope_exclusion_reason == expected_reason
    assert asset.is_quarantined is False
    assert asset.is_pre_quarantined is False


def test_unknown_os_is_gated_not_treated_as_workstation(engine):
    """An AD-joined computer object with no operatingSystem value must not be
    quarantined as a Windows workstation - it is not classifiable at all."""
    asset = _scope_gate_asset(dn="CN=host1,DC=com", os_string="")
    asset.classify_type()

    engine.evaluate_asset(asset)

    assert asset.is_server is False and asset.is_workstation is False
    assert asset.in_scope is False
    assert asset.lifecycle_phase == LifecyclePhase.COMPLIANT


def test_in_scope_asset_leaves_scope_fields_clean(engine):
    """Regression guard: a normal AD-joined Windows host is unaffected."""
    asset = _scope_gate_asset()

    engine.evaluate_asset(asset)

    assert asset.in_scope is True
    assert asset.scope_exclusion_reason == ""
    assert asset.lifecycle_phase == LifecyclePhase.QUARANTINE


def test_scope_fields_reset_between_passes(engine):
    """evaluate_asset() runs twice per pipeline run and must be idempotent: a
    stale in_scope=False from an earlier call must not survive."""
    asset = _scope_gate_asset(dn="", os_string="Windows 10 Enterprise")
    engine.evaluate_asset(asset)
    assert asset.in_scope is False

    asset.ad_distinguished_name = "CN=host1,DC=com"
    engine.evaluate_asset(asset)

    assert asset.in_scope is True
    assert asset.scope_exclusion_reason == ""


def test_asset_q_eligible_computed_for_out_of_scope_assets(engine):
    """asset.is_q_eligible is set BEFORE the A1 gate, so it covers the same
    population as the vuln-level count. It used to sit after the gate's early
    return, which dropped out-of-scope hosts from the asset total but not the
    vuln total - making the two numbers silently incomparable."""
    asset = _scope_gate_asset(dn="", os_string="Windows 10 Enterprise")

    engine.evaluate_asset(asset)

    assert asset.in_scope is False
    assert asset.is_q_eligible is True, "vulnerability exposure is real even when out of remit"
    assert any(v.is_q_eligible for v in asset.vulnerabilities)


def test_scope_gate_ignores_tenable_operating_system(engine):
    """A1 must gate on AD's operatingSystem only. tenable_operating_system is
    diagnostic-only context for a human reviewing the gate hit - it must never
    rescue a host from (or push a host into) the SCOPE GATE."""
    asset = _scope_gate_asset(dn="CN=host1,DC=com", os_string="")
    asset.tenable_operating_system = "Microsoft Windows 11 Enterprise Build 22631"

    engine.evaluate_asset(asset)

    assert asset.in_scope is False
    assert asset.scope_exclusion_reason == "Unknown OS"


# ---------------------------------------------------------------------------
# suppression_reason: which rule zeroed a finding out
#
# V1 and V2 both leave lifecycle_phase=COMPLIANT with is_q_eligible=False -
# identical to a finding that is simply too young - and X1 leaves
# lifecycle_phase=QUARANTINE with is_q_eligible revoked, identical to a finding
# nothing suppressed. Without this field none of the three can be counted.
# ---------------------------------------------------------------------------

def _overdue_critical(plugin_id="1"):
    return VulnRecord(
        plugin_id=plugin_id,
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc) - timedelta(days=90),
        plugin_name="Overdue Critical",
    )


def test_etp_exemption_records_its_suppression_reason(engine, mock_etp_manager):
    mock_etp_manager.is_exempt.return_value = True
    vuln = _overdue_critical()

    engine.evaluate_vulnerability(vuln, "host1")

    assert vuln.suppression_reason == SUPPRESSION_ETP
    assert vuln.lifecycle_phase == LifecyclePhase.COMPLIANT


def test_global_plugin_exemption_records_its_suppression_reason(engine):
    vuln = _overdue_critical(plugin_id="IGNORE_ME")

    engine.evaluate_vulnerability(vuln, "host1")

    assert vuln.suppression_reason == SUPPRESSION_GLOBAL_PLUGIN
    assert vuln.lifecycle_phase == LifecyclePhase.COMPLIANT


def test_normally_evaluated_vuln_has_no_suppression_reason(engine):
    vuln = _overdue_critical()

    engine.evaluate_vulnerability(vuln, "host1")

    assert vuln.suppression_reason == ""
    assert vuln.lifecycle_phase == LifecyclePhase.QUARANTINE


def test_suppression_reason_is_reset_on_re_evaluation(engine, mock_etp_manager):
    """evaluate_vulnerability() must be a pure function of the current run's
    inputs, like evaluate_asset()'s own field resets."""
    mock_etp_manager.is_exempt.return_value = True
    vuln = _overdue_critical()
    engine.evaluate_vulnerability(vuln, "host1")
    assert vuln.suppression_reason == SUPPRESSION_ETP

    mock_etp_manager.is_exempt.return_value = False
    engine.evaluate_vulnerability(vuln, "host1")

    assert vuln.suppression_reason == ""


def test_safety_cap_records_its_suppression_reason(engine):
    """X1 leaves lifecycle_phase at QUARANTINE, so the revocation is otherwise
    invisible in final state."""
    assets = []
    for i in range(3):  # max_systems_per_plugin is 2 in mock_config
        vuln = _overdue_critical(plugin_id="9999")
        asset = AssetRecord(
            uuid=f"u{i}", ip_address="", dns_name=f"host{i}", netbios_name="", mac_address=""
        )
        asset.add_vulnerability(vuln)
        engine.evaluate_vulnerability(vuln, asset.dns_name)
        assets.append(asset)

    engine.apply_safety_thresholds(assets)

    for asset in assets:
        vuln = asset.vulnerabilities[0]
        assert vuln.is_q_eligible is False
        assert vuln.suppression_reason == SUPPRESSION_SAFETY_CAP
        assert vuln.lifecycle_phase == LifecyclePhase.QUARANTINE


# --------------------------------------------------------------------------
# The invariant: nothing lands on Quarantine without exemption evaluation, and
# nothing lands on Quarantine that was never on an authorizer's list.
# --------------------------------------------------------------------------

def _overdue_asset(dns_name="host1", **kw):
    """An asset with one fully overdue, eligible, APPROVED Critical - i.e. one
    that A2 will route to QUARANTINE unless something stops it."""
    asset = AssetRecord(
        uuid="u1", ip_address="1.1.1.1", dns_name=dns_name,
        netbios_name="", mac_address="",
        ad_distinguished_name=kw.pop("dn", f"CN={dns_name},OU=Normal,DC=com"),
        ad_operating_system="Windows 10 Enterprise",
        **kw,
    )
    v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL,
                   first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = LifecyclePhase.QUARANTINE
    v.is_q_eligible = True
    v.is_approved = True
    asset.vulnerabilities = [v]
    return asset


def test_ou_exclusion_evaluated_for_unapproved_asset(engine):
    """THE BUG. A3 matching used to run only inside `if phase == QUARANTINE`,
    and A2 only reaches QUARANTINE for an already-APPROVED asset. So for the
    entire unapproved population - exactly what SnapshotManager shows an
    authorizer - exemption state was silently empty, and an OU-excluded host
    with an overdue unapproved vuln was listed as 'pending approval' for a
    Quarantine that A3 would have refused to perform."""
    asset = _overdue_asset(dn="CN=host1,OU=ExcludedOU,DC=com")
    asset.vulnerabilities[0].is_approved = False  # the population that matters

    engine.evaluate_asset(asset)

    assert asset.exemption_categories == ["OU Exclusion"]
    assert asset.is_excluded is True
    assert "ExcludedOU" in asset.exemption_reason
    # Unapproved, so it was never headed for Quarantine - nothing was downgraded.
    assert asset.exemption_downgrade_applied is False
    assert asset.lifecycle_phase == "PreQuarantine"


def test_min_system_age_evaluated_for_unapproved_asset(engine):
    """Same bug, second category."""
    asset = _overdue_asset()
    asset.vulnerabilities[0].is_approved = False
    asset.ad_created_date = datetime.now(timezone.utc).isoformat()

    engine.evaluate_asset(asset)

    assert asset.exemption_categories == ["Minimum System Age"]
    assert asset.is_excluded is True


def test_naive_ad_created_date_does_not_raise(engine):
    """whenCreated that round-trips without an offset parses naive, and
    subtracting it from an aware now() raises TypeError - previously caught only
    as ValueError. That branch was nearly unreachable while it ran solely for
    approved assets; it now runs for every in-scope asset on both passes."""
    asset = _overdue_asset()
    asset.ad_created_date = datetime.now().replace(microsecond=0).isoformat()  # naive

    engine.evaluate_asset(asset)  # must not raise

    assert asset.exemption_categories == ["Minimum System Age"]


def test_unparseable_ad_created_date_skips_the_check(engine):
    """An unusable creation date means the check is SKIPPED, not that the host
    is 'new' - claiming otherwise would exempt every host AD gave bad data for."""
    asset = _overdue_asset()
    asset.ad_created_date = "not-a-date"

    engine.evaluate_asset(asset)

    assert asset.exemption_categories == []
    assert asset.lifecycle_phase == "Quarantine"


def test_approved_asset_in_excluded_ou_is_downgraded_not_quarantined(engine):
    """The consequence still applies where it always did."""
    asset = _overdue_asset(dn="CN=host1,OU=ExcludedOU,DC=com")

    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == "PreQuarantine"
    assert asset.exemption_downgrade_applied is True
    assert asset.pre_quarantine_reason == "OU Exclusion"


def test_clean_approved_asset_still_reaches_quarantine(engine):
    """The whole point of the guard is that it never fires on a legitimate
    Quarantine - this is the path that must keep working."""
    asset = _overdue_asset()

    engine.evaluate_asset(asset)

    assert asset.lifecycle_phase == "Quarantine"
    assert asset.is_quarantined is True
    assert asset.exemption_categories == []


def test_quarantine_guard_blocks_and_degrades(engine):
    """_commit_phase is the last line of defence before a machine is routed to a
    Quarantine AD group. It re-checks every precondition against recorded facts
    rather than trusting statement ordering upstream. It should be dead weight -
    so this drives it directly."""
    from src.utils.run_status import get_run_status, CATEGORY_QUARANTINE_GUARD

    asset = _overdue_asset()
    asset.exemption_categories = ["VIP Fallback"]  # a fact A2 must not override

    engine._commit_phase(asset, LifecyclePhase.QUARANTINE)

    assert asset.lifecycle_phase == "PreQuarantine"  # fail-safe direction
    assert asset.is_quarantined is False
    status = get_run_status()
    assert status.is_degraded is True
    assert CATEGORY_QUARANTINE_GUARD in status.counts()


def test_quarantine_guard_blocks_unapproved(engine):
    """No approved, eligible, overdue vuln means no Quarantine - regardless of
    what the caller asks for."""
    from src.utils.run_status import get_run_status

    asset = _overdue_asset()
    asset.vulnerabilities[0].is_approved = False

    engine._commit_phase(asset, LifecyclePhase.QUARANTINE)

    assert asset.lifecycle_phase == "PreQuarantine"
    assert get_run_status().is_degraded is True


def test_unapproved_overdue_reports_backlog_not_aging(engine):
    """A host with an aging vuln alongside a fully overdue unapproved one is an
    approval backlog item. Preferring 'Pre-Q Vuln' hid the actionable cause
    behind an unrelated vuln that happened to also be present."""
    asset = _overdue_asset()
    asset.vulnerabilities[0].is_approved = False
    aging = VulnRecord(plugin_id="200", severity=Severity.MEDIUM,
                       first_seen=datetime.now(timezone.utc), plugin_name="Aging")
    aging.lifecycle_phase = LifecyclePhase.PRE_QUARANTINE
    asset.vulnerabilities.append(aging)

    engine.evaluate_asset(asset)

    assert asset.pre_quarantine_reason == "Unapproved Q Vuln (Fallback)"



# ---------------------------------------------------------------------------
# phase_reason - the always-populated explanation of AssetRecord.lifecycle_phase
# ---------------------------------------------------------------------------


class TestPhaseReason:
    """pre_quarantine_reason answers "why" for exactly one phase, and is
    correctly blank on a Quarantine or Compliant asset - and equally blank on a
    host sitting in a Pre-Quarantine AD group from a previous run whose phase is
    now something else. phase_reason is the field that is never blank."""

    def test_every_phase_gets_a_reason(self, engine):
        aging = _asset_with(engine, _aged("1", Severity.CRITICAL, 9))
        assert aging.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE
        assert "aging" in aging.phase_reason

        healthy = _asset_with(engine, _aged("1", Severity.CRITICAL, 2))
        assert healthy.lifecycle_phase == LifecyclePhase.COMPLIANT
        # A Compliant asset is where pre_quarantine_reason is blank by design,
        # and where an operator most needs to know it is merely NOT YET overdue
        # rather than healthy.
        assert healthy.pre_quarantine_reason == ""
        assert healthy.phase_reason.startswith("Compliant:")
        assert "next to land" in healthy.phase_reason

        overdue = _overdue_critical()
        approved = _asset_with(engine, overdue)
        overdue.is_approved = True
        engine.evaluate_asset(approved)
        assert approved.lifecycle_phase == LifecyclePhase.QUARANTINE
        assert approved.pre_quarantine_reason == ""
        assert approved.phase_reason.startswith("Quarantine:")

    def test_the_reason_names_the_driving_finding_with_its_dates(self, engine):
        """The specific ask: which vulnerability, first seen when, how old."""
        vuln = _overdue_critical(plugin_id="158794")
        asset = _asset_with(engine, vuln)

        assert "plugin 158794" in asset.phase_reason
        assert "first seen" in asset.phase_reason
        assert "age 90d" in asset.phase_reason
        assert "past its 15d threshold" in asset.phase_reason

        assert vuln.is_phase_driver is True
        assert asset.phase_driver_plugin_id == "158794"
        assert asset.phase_driver_severity == "Critical"
        assert asset.phase_driver_age_days == 90
        assert asset.phase_driver_first_seen == vuln.first_seen.isoformat()

    def test_exactly_one_finding_is_flagged_as_the_driver(self, engine):
        older = _overdue_critical(plugin_id="100")
        newer = _aged("200", Severity.CRITICAL, 20)
        asset = _asset_with(engine, older, newer)

        drivers = [v.plugin_id for v in asset.vulnerabilities if v.is_phase_driver]
        assert drivers == [
            "100"
        ], "the most overdue finding is the one that explains the phase"
        assert asset.phase_driver_plugin_id == "100"

    def test_an_out_of_scope_host_explains_itself_and_has_no_driver(self, engine):
        """A1 returns before _commit_phase ever runs, so this is the other end
        of the "every evaluated asset carries an explanation" invariant."""
        asset = AssetRecord(
            uuid="u1",
            dns_name="linux01.corp.local",
            ip_address="",
            netbios_name="",
            mac_address="",
            ad_distinguished_name="CN=linux01,DC=corp",
            ad_operating_system="Red Hat Enterprise Linux 9",
        )
        vuln = _overdue_critical()
        asset.vulnerabilities.append(vuln)
        engine.evaluate_vulnerability(vuln, asset.dns_name)
        engine.evaluate_asset(asset)

        assert asset.in_scope is False
        assert "out of ARMOR's remit" in asset.phase_reason
        assert "Non-Windows OS" in asset.phase_reason
        assert "not actionable" in asset.phase_reason
        assert asset.phase_driver_plugin_id == ""
        assert vuln.is_phase_driver is False

    def test_a_host_with_no_findings_says_so(self, engine):
        asset = _asset_with(engine)
        assert (
            asset.phase_reason
            == "Compliant: Tenable reported no findings for this host this run"
        )

    def test_a_fully_suppressed_host_is_not_confused_with_a_healthy_one(
        self, engine, mock_etp_manager
    ):
        """V1/V2 leave COMPLIANT + is_q_eligible False, identical from the phase
        alone to a finding that is simply too young."""
        mock_etp_manager.is_exempt.return_value = True
        asset = _asset_with(engine, _overdue_critical())

        assert asset.lifecycle_phase == LifecyclePhase.COMPLIANT
        assert "was suppressed" in asset.phase_reason
        assert "ETP Exemption" in asset.phase_reason

    def test_the_explanation_is_recomputed_not_accumulated(self, engine):
        """evaluate_asset runs twice per asset per run, and the second pass's
        outcome can legitimately differ from the first."""
        vuln = _overdue_critical()
        asset = _asset_with(engine, vuln)
        assert "missing approval" in asset.phase_reason

        vuln.is_approved = True
        engine.evaluate_asset(asset)

        assert asset.phase_reason.startswith("Quarantine:")
        assert "missing approval" not in asset.phase_reason
        assert [v.plugin_id for v in asset.vulnerabilities if v.is_phase_driver] == [
            "1"
        ]


class TestInfiniteDaysIsOneValue:
    def test_the_scope_gate_uses_configured_infinite_days(
        self, mock_config, mock_etp_manager
    ):
        """_gate_out_of_scope hardcoded 9999. utils/decision_oracle.py already
        read the config value here, so the two disagreed - silently, until
        someone retuned infinite_days."""
        mock_config.quarantine.infinite_days = 3650
        engine = EligibilityEngine(mock_config, mock_etp_manager)
        asset = AssetRecord(
            uuid="u1",
            dns_name="nowhere",
            ip_address="",
            netbios_name="",
            mac_address="",
        )

        engine.evaluate_asset(asset)

        assert asset.days_until_quarantine == 3650

    def test_an_unconfigured_severity_reports_never_not_a_countdown(self, engine):
        """settings.toml configures Critical/High/Medium/Low only, so every Info
        finding hits the fallback. max(0, infinite - age) yielded 9909 for a
        90-day-old one: a plausible-looking number that means nothing."""
        vuln = VulnRecord(
            plugin_id="1",
            severity=Severity.INFO,
            plugin_name="Info finding",
            first_seen=datetime.now(timezone.utc) - timedelta(days=90),
        )
        engine.evaluate_vulnerability(vuln, "host01")

        assert vuln.days_until_quarantine == 9999
        assert vuln.lifecycle_phase == LifecyclePhase.COMPLIANT
        assert vuln.is_q_eligible is False


class TestPhaseReasonAgreesWithPreQuarantineReason:
    """phase_reason is the readable form of the same verdict pre_quarantine_reason
    records as a category. If the two ever name different causes for one host, one
    of them is lying to whoever is reading it."""

    def _capped_pair(self, engine, vip):
        """Two hosts sharing one plugin, which trips the cap (max_systems_per_plugin=2)."""
        assets = []
        for i in range(2):
            asset = AssetRecord(
                uuid=f"u{i}", ip_address="", dns_name=f"host{i}.corp.local",
                netbios_name="", mac_address="",
                ad_distinguished_name="CN=x,OU=Workstations,DC=corp",
                ad_operating_system="Windows 10 Enterprise",
            )
            if vip:
                asset.is_vip = True
                asset.vip_reason = "VIP GROUP: Executives"
            asset.classify_type()
            shared = _aged("777", Severity.CRITICAL, 40)
            asset.add_vulnerability(shared)
            engine.evaluate_vulnerability(shared, asset.dns_name)
            engine.evaluate_asset(asset)
            assets.append(asset)
        engine.apply_safety_thresholds(assets)
        for asset in assets:
            engine.evaluate_asset(asset)
        return assets

    def test_a_capped_vip_host_is_not_blamed_on_the_vip(self, engine):
        """The regression: exemption_downgrade_applied is set by the X1 block as
        well as by A3, so it alone cannot tell "a shield blocked this" from "a
        shield merely matched". A VIP host whose only overdue finding was capped
        recorded pre_quarantine_reason="Max Systems Per Plugin" while phase_reason
        said "downgraded by VIP Fallback" - two different causes for one host."""
        asset = self._capped_pair(engine, vip=True)[0]

        assert asset.pre_quarantine_reason == EligibilityEngine.EXEMPTION_SAFETY_CAP
        assert "mass-action safety cap" in asset.phase_reason
        assert "would have quarantined, downgraded by" not in asset.phase_reason
        # The VIP is still a real fact and must not be lost - just not blamed.
        assert "also shielded by VIP Fallback" in asset.phase_reason
        assert "VIP GROUP: Executives" in asset.phase_reason

    def test_a_capped_host_with_no_shield_reads_the_same_minus_the_note(self, engine):
        asset = self._capped_pair(engine, vip=False)[0]

        assert asset.pre_quarantine_reason == EligibilityEngine.EXEMPTION_SAFETY_CAP
        assert "mass-action safety cap" in asset.phase_reason
        assert "also shielded by" not in asset.phase_reason

    def test_a_genuine_a3_downgrade_still_names_the_exemption(self, engine):
        """The case the A3 branch is actually for: A2 reached QUARANTINE on an
        approved finding and A3 took it back down."""
        vuln = _overdue_critical(plugin_id="999")
        asset = _asset_with(engine, vuln)
        asset.is_vip = True
        asset.vip_reason = "VIP GROUP: Executives"
        vuln.is_approved = True
        engine.evaluate_asset(asset)

        assert asset.pre_quarantine_reason == EligibilityEngine.EXEMPTION_VIP
        assert "would have quarantined, downgraded by VIP Fallback" in asset.phase_reason
        assert "VIP GROUP: Executives" in asset.phase_reason
        assert "already approved" in asset.phase_reason
