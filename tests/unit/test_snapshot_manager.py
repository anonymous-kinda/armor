import pytest
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import MagicMock
import tempfile

from src.core.eligibility_engine import EligibilityEngine, SUPPRESSION_SAFETY_CAP
from src.core.snapshot_manager import SnapshotManager
from src.core.state_file import QuarantineStateFile
from src.models.asset_record import AssetRecord
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity, LifecyclePhase


@pytest.fixture
def temp_file():
    with tempfile.NamedTemporaryFile(delete=False, suffix='.json') as f:
        path = Path(f.name)
    path.unlink()
    yield path
    if path.exists():
        path.unlink()


@pytest.fixture
def manager(temp_file):
    return SnapshotManager(QuarantineStateFile(temp_file))


def _snapshot_with(pending=None, exempted=None, approved=None):
    return {
        "status": {
            "pending_approval": pending or [],
            "exempted": exempted or [],
            "approved": approved or [],
        }
    }


def test_remove_all_for_host_removes_across_all_buckets(manager):
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "host1.corp", "vulnerabilities": [{"plugin_id": "100"}]}],
        exempted=[{"dns_name": "host1.corp", "vulnerabilities": [{"plugin_id": "200"}]}],
        approved=[{"dns_name": "host2.corp", "vulnerabilities": [{"plugin_id": "300"}]}],
    ))

    removed = manager.remove_all_for_host("HOST1.corp")

    assert removed is True
    snap = manager.load_snapshot()
    assert snap["status"]["pending_approval"] == []
    assert snap["status"]["exempted"] == []
    assert len(snap["status"]["approved"]) == 1  # host2 untouched


def test_remove_all_for_host_no_match_returns_false(manager):
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "host2.corp", "vulnerabilities": [{"plugin_id": "100"}]}],
    ))
    assert manager.remove_all_for_host("nonexistent.corp") is False


def test_remove_all_for_host_no_snapshot_returns_false(manager):
    assert manager.remove_all_for_host("host1.corp") is False


def test_remove_all_for_hosts_removes_multiple_hosts_in_one_pass(manager):
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "host1.corp", "vulnerabilities": [{"plugin_id": "100"}]}],
        exempted=[{"dns_name": "host2.corp", "vulnerabilities": [{"plugin_id": "200"}]}],
        approved=[{"dns_name": "host3.corp", "vulnerabilities": [{"plugin_id": "300"}]}],
    ))

    removed = manager.remove_all_for_hosts(["HOST1.corp", "host2.corp"])

    assert removed == 2
    snap = manager.load_snapshot()
    assert snap["status"]["pending_approval"] == []
    assert snap["status"]["exempted"] == []
    assert len(snap["status"]["approved"]) == 1  # host3 untouched


def test_remove_all_for_hosts_does_a_single_load_and_save(manager):
    """Phase 6 may release many hosts in one run - purging them must be one
    read-modify-write of the merged state file, not one per host (the old
    per-host remove_all_for_host, called in a loop, did a full JSON load+parse
    and a full JSON dump per host).

    save_section() itself does one more internal load (by design - it re-reads
    to avoid clobbering the sibling 'approvals' section, see QuarantineStateFile),
    so the correct fixed cost here is 2 loads total, not N*2 - and exactly 1
    save regardless of how many hosts are in the batch."""
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "host1.corp", "vulnerabilities": [{"plugin_id": "100"}]}],
        exempted=[{"dns_name": "host2.corp", "vulnerabilities": [{"plugin_id": "200"}]}],
    ))

    manager.state_file.load = MagicMock(wraps=manager.state_file.load)
    manager.state_file.save_section = MagicMock(wraps=manager.state_file.save_section)

    removed = manager.remove_all_for_hosts(["host1.corp", "host2.corp", "host-not-present.corp"])

    assert removed == 2
    assert manager.state_file.load.call_count == 2
    assert manager.state_file.save_section.call_count == 1


def test_remove_all_for_hosts_no_matches_does_not_save(manager):
    """If nothing in the batch actually matched, skip the write entirely -
    no point serializing the document back out unchanged."""
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "host1.corp", "vulnerabilities": [{"plugin_id": "100"}]}],
    ))

    manager.state_file.save_section = MagicMock(wraps=manager.state_file.save_section)

    removed = manager.remove_all_for_hosts(["nonexistent.corp"])

    assert removed == 0
    manager.state_file.save_section.assert_not_called()


def test_remove_all_for_hosts_matches_short_name_across_fqdn_formats(manager):
    """A ghost host's release-time dns_name (resolved fresh from AD, or a bare
    short-name fallback) can be a different FQDN form than whatever Tenable
    reported when the snapshot record was originally written - Tenable's
    dns_name format isn't consistent, even for the same host across scan runs.
    Purging must key on the short name, or these rows would be silently
    stranded in the snapshot forever."""
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "host1.old-tenable-suffix.corp", "vulnerabilities": [{"plugin_id": "100"}]}],
        exempted=[{"dns_name": "host2.corp", "vulnerabilities": [{"plugin_id": "200"}]}],
    ))

    # Released under AD's DNSHostName - a different FQDN form, same short name.
    removed = manager.remove_all_for_hosts(["host1.ad.corp.local"])

    assert removed == 1
    snap = manager.load_snapshot()
    assert snap["status"]["pending_approval"] == []
    assert len(snap["status"]["exempted"]) == 1  # host2 untouched


def test_remove_all_for_hosts_matches_bare_short_name_fallback(manager):
    """Covers the AD-lookup-miss fallback in Pipeline Phase 6, where a ghost
    host's real_dns_name falls back to the bare short name with no domain
    suffix at all."""
    manager.save_snapshot(_snapshot_with(
        pending=[{"dns_name": "ghost-pc.corp.local", "vulnerabilities": [{"plugin_id": "100"}]}],
    ))

    removed = manager.remove_all_for_hosts(["ghost-pc"])

    assert removed == 1
    snap = manager.load_snapshot()
    assert snap["status"]["pending_approval"] == []


def test_remove_all_for_hosts_empty_list_does_not_load(manager):
    """No hosts to purge - must not even touch the state file."""
    manager.state_file.load = MagicMock(wraps=manager.state_file.load)

    removed = manager.remove_all_for_hosts([])

    assert removed == 0
    manager.state_file.load.assert_not_called()


def _make_vuln(phase, is_q_eligible, is_approved, suppression_reason=""):
    v = VulnRecord(plugin_id="100", severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc), plugin_name="Test")
    v.lifecycle_phase = phase
    v.is_q_eligible = is_q_eligible
    v.is_approved = is_approved
    v.suppression_reason = suppression_reason
    return v


def test_generate_snapshot_excludes_q_eligible_false_vuln_without_suppression_reason(manager):
    """A QUARANTINE vuln with is_q_eligible=False and no recorded suppression
    reason is not a real X1 cap (which always stamps suppression_reason) - it
    must not appear in pending_approval/approved/exempted. Defensive/edge-case
    only; see test_generate_snapshot_shows_safety_capped_vuln_as_exempted for
    what an actual X1 cap does."""
    capped = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=False, is_approved=True)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities.append(capped)

    snapshot = manager.generate_snapshot([asset])

    assert snapshot["status"]["pending_approval"] == []
    assert snapshot["status"]["approved"] == []
    assert snapshot["status"]["exempted"] == []


def test_generate_snapshot_shows_safety_capped_vuln_as_exempted(manager):
    """A vuln the X1 mass-action cap suppressed (suppression_reason ==
    SUPPRESSION_SAFETY_CAP) must still surface in the snapshot for visibility -
    EligibilityEngine downgrades the asset to Pre-Quarantine and tags it with
    EXEMPTION_SAFETY_CAP, and the snapshot must route it to 'exempted', never
    to 'pending_approval' or 'approved' - approving it would authorize a
    Quarantine the cap already blocked."""
    capped = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=False, is_approved=False,
                         suppression_reason=SUPPRESSION_SAFETY_CAP)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities.append(capped)
    asset.exemption_categories = [EligibilityEngine.EXEMPTION_SAFETY_CAP]

    snapshot = manager.generate_snapshot([asset])

    assert snapshot["status"]["pending_approval"] == []
    assert snapshot["status"]["approved"] == []
    assert len(snapshot["status"]["exempted"]) == 1
    assert EligibilityEngine.EXEMPTION_SAFETY_CAP in snapshot["status"]["exempted"][0]["reason"]
    assert snapshot["counts"]["exempted_by_category"] == {EligibilityEngine.EXEMPTION_SAFETY_CAP: 1}


def test_generate_snapshot_host_wide_shield_and_cap_produce_one_exempted_record(manager):
    """One asset, one entry per bucket. A host-wide shield (VIP/OU/Min-Age)
    exempts the asset's ENTIRE overdue population - capped vulns included - so
    both groups belong in a single exempted record. Emitting one record per
    group double-counted the asset in counts['exempted'] (documented as a count
    of ASSETS) and double-tallied its host-wide category."""
    capped = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=False, is_approved=False,
                         suppression_reason=SUPPRESSION_SAFETY_CAP)
    capped.plugin_id = "WIDE"
    shielded = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    shielded.plugin_id = "NARROW"
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities = [capped, shielded]
    asset.is_vip = True
    asset.exemption_reason = "VIP Fallback"
    asset.exemption_categories = [
        EligibilityEngine.EXEMPTION_VIP,
        EligibilityEngine.EXEMPTION_SAFETY_CAP,
    ]

    snapshot = manager.generate_snapshot([asset])

    assert asset.snapshot_buckets == ["exempted"]
    assert len(snapshot["status"]["exempted"]) == 1
    assert snapshot["counts"]["exempted"] == 1
    assert snapshot["counts"]["exempted_by_category"] == {
        EligibilityEngine.EXEMPTION_VIP: 1,
        EligibilityEngine.EXEMPTION_SAFETY_CAP: 1,
    }
    listed = {v["plugin_id"] for v in snapshot["status"]["exempted"][0]["vulnerabilities"]}
    assert listed == {"WIDE", "NARROW"}
    assert snapshot["status"]["pending_approval"] == []


def test_generate_snapshot_lists_approved_but_exempted_host_in_both_buckets(manager):
    """A shielded host whose overdue drivers are ALL already approved must still
    appear in the exempted bucket, not only in 'approved'.

    The shield outranks the approval - while it matches, A3 downgrades the asset
    and that approval can never be consumed - so 'approved' alone reads as "this
    will be quarantined" when it won't, and a reviewer scanning exempted for VIPs
    misses the host where the exemption is doing the most work. One asset, one
    record per bucket."""
    approved = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=True)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities = [approved]
    asset.is_vip = True
    asset.exemption_reason = "VIP Fallback"
    asset.exemption_categories = [EligibilityEngine.EXEMPTION_VIP]

    snapshot = manager.generate_snapshot([asset])

    assert asset.snapshot_buckets == ["approved", "exempted"]
    assert len(snapshot["status"]["approved"]) == 1
    assert len(snapshot["status"]["exempted"]) == 1
    assert snapshot["counts"]["exempted"] == 1
    assert snapshot["counts"]["exempted_by_category"] == {EligibilityEngine.EXEMPTION_VIP: 1}
    assert snapshot["status"]["exempted"][0]["reason"] == "VIP Fallback"
    # Never an approval question - promote_to_approvals reads pending_approval only.
    assert snapshot["status"]["pending_approval"] == []


def test_generate_snapshot_approved_host_without_shield_is_not_exempted(manager):
    """Guard on the above: an approved host with NO exemption is genuinely on its
    way to Quarantine, so it belongs in 'approved' alone."""
    approved = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=True)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities = [approved]

    snapshot = manager.generate_snapshot([asset])

    assert asset.snapshot_buckets == ["approved"]
    assert snapshot["status"]["exempted"] == []
    assert snapshot["counts"]["exempted"] == 0


def test_generate_snapshot_capped_vuln_does_not_shield_unrelated_pending_vuln(manager):
    """X1 is scoped to one plugin, not the whole host: a host with a capped vuln
    (plugin AAA) and a genuinely different, unrelated, unapproved overdue vuln
    (plugin BBB) must still put BBB in front of an authorizer - the cap must
    never silently exempt vulnerabilities it didn't touch."""
    capped = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=False, is_approved=False,
                         suppression_reason=SUPPRESSION_SAFETY_CAP)
    capped.plugin_id = "AAA"
    pending = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    pending.plugin_id = "BBB"
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities = [capped, pending]
    asset.exemption_categories = [EligibilityEngine.EXEMPTION_SAFETY_CAP]

    snapshot = manager.generate_snapshot([asset])

    assert len(snapshot["status"]["pending_approval"]) == 1
    assert snapshot["status"]["pending_approval"][0]["vulnerabilities"][0]["plugin_id"] == "BBB"
    assert len(snapshot["status"]["exempted"]) == 1
    assert snapshot["status"]["exempted"][0]["vulnerabilities"][0]["plugin_id"] == "AAA"


def test_generate_snapshot_excludes_aging_pre_quarantine_vuln(manager):
    """An aging Pre-Quarantine vuln is NOT an approval question yet.

    Listing one meant a Critical at day 8 (min=7, quarantine_days=15) was put in
    front of an authorizer, promoted into a permanent (dns_name, plugin_id)
    approval on the next bulk flip, and then auto-quarantined on day 15 with no
    second look - a device reaching Quarantine without ever having been shown as
    a Quarantine candidate. It is counted as aging instead, and stays fully
    visible in the risk-exposure export."""
    v = _make_vuln(LifecyclePhase.PRE_QUARANTINE, is_q_eligible=False, is_approved=False)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities.append(v)

    snapshot = manager.generate_snapshot([asset])

    assert snapshot["status"]["pending_approval"] == []
    assert snapshot["status"]["exempted"] == []
    assert snapshot["status"]["approved"] == []
    assert snapshot["counts"]["aging"] == 1
    assert snapshot["counts"]["in_snapshot"] == 0


def test_generate_snapshot_includes_uncapped_quarantine_vuln(manager):
    """Regression guard: a normal, uncapped QUARANTINE vuln still surfaces as
    pending approval (or approved) exactly as before this fix."""
    v = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities.append(v)

    snapshot = manager.generate_snapshot([asset])

    assert len(snapshot["status"]["pending_approval"]) == 1


def test_generate_snapshot_counts_vuln_vs_asset_eligibility_and_categories(manager):
    """snapshot['counts'] must distinguish vuln-level vs asset-level Quarantine
    eligibility, and tally exempted_by_category - the concrete numbers behind
    'how many systems are vulnerable, and which exemption category routed each'."""
    # Asset A: 2 Q-eligible vulns, downgraded via OU Exclusion + VIP (both categories)
    asset_a = AssetRecord(uuid="uA", ip_address="1.1.1.1", dns_name="hostA", netbios_name="", mac_address="")
    asset_a.is_q_eligible = True
    asset_a.is_vip = True
    asset_a.is_excluded = True
    asset_a.exemption_categories = ["OU Exclusion", "VIP Fallback"]
    asset_a.pre_quarantine_reason = "OU Exclusion, VIP Fallback"
    v1 = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    v2 = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    asset_a.vulnerabilities = [v1, v2]

    # Asset B: 1 Q-eligible vuln, plain pending approval (no exemption)
    asset_b = AssetRecord(uuid="uB", ip_address="1.1.1.2", dns_name="hostB", netbios_name="", mac_address="")
    asset_b.is_q_eligible = True
    v3 = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    asset_b.vulnerabilities = [v3]

    snapshot = manager.generate_snapshot([asset_a, asset_b])

    counts = snapshot["counts"]
    assert counts["vuln_q_eligible"] == 3  # v1, v2, v3
    assert counts["asset_q_eligible"] == 2  # asset_a, asset_b
    assert counts["exempted"] == 1
    assert counts["exempted_by_category"] == {"OU Exclusion": 1, "VIP Fallback": 1}
    assert counts["pending_approval"] == 1
    assert counts["in_snapshot"] == 1  # asset_b only - asset_a is shielded


def test_generate_snapshot_records_pre_quarantine_reason(manager):
    """pending_approval records must carry pre_quarantine_reason (set by
    EligibilityEngine.evaluate_asset, A4 stage) so a reviewer can tell genuine
    aging apart from an approval-blocked backlog item without re-deriving it
    from the raw vulnerabilities list."""
    v = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")
    asset.vulnerabilities.append(v)
    asset.pre_quarantine_reason = "Unapproved Q Vuln (Fallback)"

    snapshot = manager.generate_snapshot([asset])

    record = snapshot["status"]["pending_approval"][0]
    assert record["pre_quarantine_reason"] == "Unapproved Q Vuln (Fallback)"
    assert record["in_snapshot"] is True


# ---------------------------------------------------------------------------
# A1 SCOPE GATE: out-of-scope hosts must never reach an approval queue
# ---------------------------------------------------------------------------

def _out_of_scope_asset(dns_name: str, reason: str) -> AssetRecord:
    """A host gated out by A1 that still carries an overdue QUARANTINE vuln -
    vuln phases are computed per (host, plugin) BEFORE the asset-level gate, so
    the vulns look actionable even though the asset can never be acted on."""
    asset = AssetRecord(uuid=f"u-{dns_name}", ip_address="1.2.3.4", dns_name=dns_name,
                        netbios_name="", mac_address="")
    asset.in_scope = False
    asset.scope_exclusion_reason = reason
    asset.lifecycle_phase = LifecyclePhase.COMPLIANT
    asset.is_q_eligible = True
    asset.vulnerabilities.append(_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False))
    return asset


def test_out_of_scope_assets_never_enter_pending_approval(manager):
    """The reported bug: a network device (router/switch) showed up in pending
    approvals. Not in AD -> no AD group action is possible -> asking a reviewer
    to approve its quarantine is meaningless, and a bulk approval then writes
    permanent ApprovalStore records that nothing ever cleans up."""
    router = _out_of_scope_asset("core-switch01.corp", "Not in AD")
    linux = _out_of_scope_asset("rhel01.corp", "Non-Windows OS")
    blank_os = _out_of_scope_asset("mystery01.corp", "Unknown OS")

    snapshot = manager.generate_snapshot([router, linux, blank_os])

    assert snapshot["status"]["pending_approval"] == []
    assert snapshot["status"]["exempted"] == []
    assert snapshot["status"]["approved"] == []


def test_out_of_scope_assets_are_counted_not_silently_dropped(manager):
    """Skipping them from the buckets must not make them invisible - a region
    whose AD lookups are quietly failing would otherwise look clean."""
    snapshot = manager.generate_snapshot([
        _out_of_scope_asset("core-switch01.corp", "Not in AD"),
        _out_of_scope_asset("sw02.corp", "Not in AD"),
        _out_of_scope_asset("rhel01.corp", "Non-Windows OS"),
    ])

    counts = snapshot["counts"]
    assert counts["out_of_scope"] == 3
    assert counts["out_of_scope_by_reason"] == {"Not in AD": 2, "Non-Windows OS": 1}


def test_eligibility_counts_split_by_scope(manager):
    """vuln_q_eligible/asset_q_eligible cover every asset (true exposure); the
    _in_scope pair covers only what ARMOR can act on. The difference is exactly
    'vulnerable but out of remit' rather than an unexplained discrepancy."""
    out = _out_of_scope_asset("core-switch01.corp", "Not in AD")

    in_scope = AssetRecord(uuid="uB", ip_address="1.1.1.2", dns_name="hostB",
                           netbios_name="", mac_address="")
    in_scope.is_q_eligible = True
    in_scope.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    counts = manager.generate_snapshot([out, in_scope])["counts"]

    assert counts["total_assets"] == 2
    assert counts["vuln_q_eligible"] == 2
    assert counts["asset_q_eligible"] == 2
    assert counts["vuln_q_eligible_in_scope"] == 1
    assert counts["asset_q_eligible_in_scope"] == 1


def test_aging_count_not_inflated_by_out_of_scope_hosts(manager):
    """A router or Linux host can never be quarantined, so it is neither
    pending nor aging - it is only out_of_scope."""
    out = _out_of_scope_asset("core-switch01.corp", "Not in AD")

    counts = manager.generate_snapshot([out])["counts"]

    assert counts["pending_approval"] == 0
    assert counts["in_snapshot"] == 0
    assert counts["aging"] == 0


def test_snapshot_record_carries_scope_and_classification_fields(manager):
    """A reviewer must be able to tell what a record IS from the record itself,
    without cross-referencing the risk_exposure export."""
    asset = AssetRecord(uuid="uB", ip_address="1.1.1.2", dns_name="hostB",
                        netbios_name="", mac_address="")
    asset.ad_distinguished_name = "CN=hostB,OU=Workstations,DC=corp,DC=com"
    asset.ad_operating_system = "Windows 10 Enterprise"
    # classify_type() is what Pipeline Phase 2 calls, and it is the single
    # place is_server/is_workstation/asset_type are decided - setting the
    # booleans by hand would leave asset_type at its "unknown" default.
    asset.classify_type()
    asset.lifecycle_phase = LifecyclePhase.PRE_QUARANTINE
    asset.pre_quarantine_reason = "Unapproved Q Vuln (Fallback)"
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    record = manager.generate_snapshot([asset])["status"]["pending_approval"][0]

    assert record["lifecycle_phase"] == "PreQuarantine"
    assert record["asset_type"] == "workstation"
    assert record["in_scope"] is True
    assert record["scope_exclusion_reason"] == ""
    assert record["ad_distinguished_name"] == "CN=hostB,OU=Workstations,DC=corp,DC=com"
    assert record["os"] == "Windows 10 Enterprise"


def test_unknown_asset_type_when_os_missing(manager):
    """An in-scope-looking record with no OS reports asset_type 'unknown'
    rather than silently reading as a workstation."""
    asset = AssetRecord(uuid="uC", ip_address="1.1.1.3", dns_name="hostC",
                        netbios_name="", mac_address="")
    asset.ad_operating_system = None  # AD returns no value, not ""
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    record = manager.generate_snapshot([asset])["status"]["pending_approval"][0]

    assert record["asset_type"] == "unknown"
    assert record["os"] == "", "None must normalize to '' so the export field has one type"


def test_overdue_vip_is_exempted_never_pending(manager):
    """A VIP host with a genuinely overdue vuln belongs in `exempted`, never on
    the authorizer's list. Approving it would authorize a Quarantine that the A3
    downgrade refuses to perform, leaving a permanent approval record that
    nothing ever cleans up."""
    asset = AssetRecord(uuid="uV", ip_address="1.1.1.4", dns_name="ceo-laptop.corp",
                        netbios_name="", mac_address="")
    asset.ad_operating_system = "Windows 11 Enterprise"
    asset.is_vip = True
    asset.vip_reason = "VIP GROUP: Executives"
    asset.exemption_categories = ["VIP Fallback"]
    asset.exemption_reason = "VIP Fallback"
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    snapshot = manager.generate_snapshot([asset])

    assert snapshot["status"]["pending_approval"] == []
    assert len(snapshot["status"]["exempted"]) == 1
    assert snapshot["counts"]["exempted_by_category"] == {"VIP Fallback": 1}
    assert snapshot["counts"]["in_snapshot"] == 0
    assert asset.in_snapshot is False


def test_vip_with_no_recorded_categories_still_never_pending(manager):
    """Defensive: exemption_categories is authoritative, but is_vip is set in
    Phase 2 independently of the engine. If some path leaves an overdue VIP with
    no categories recorded, it must still not reach the authorizer's list."""
    asset = AssetRecord(uuid="uV", ip_address="1.1.1.4", dns_name="ceo-laptop.corp",
                        netbios_name="", mac_address="")
    asset.ad_operating_system = "Windows 11 Enterprise"
    asset.is_vip = True
    asset.vip_reason = "VIP GROUP: Executives"
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    snapshot = manager.generate_snapshot([asset])

    assert snapshot["status"]["pending_approval"] == []
    assert snapshot["counts"]["exempted_by_category"] == {"VIP (Uncategorized)": 1}
    # vip_reason survives evaluate_asset()'s reset of exemption_reason, so the
    # matched VIP method is still reported rather than a generic "VIP/Exempt".
    assert snapshot["status"]["exempted"][0]["reason"] == "VIP GROUP: Executives"


def test_a3_downgraded_asset_still_reports_real_categories(manager):
    """Regression guard: a genuine A3 downgrade is unaffected by the new label."""
    asset = AssetRecord(uuid="uD", ip_address="1.1.1.5", dns_name="hostD",
                        netbios_name="", mac_address="")
    asset.ad_operating_system = "Windows 10 Enterprise"
    asset.is_vip = True
    asset.is_excluded = True
    asset.exemption_categories = ["OU Exclusion", "VIP Fallback"]
    asset.exemption_reason = "OU Exclusion (PROTECTED); VIP Fallback"
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    snapshot = manager.generate_snapshot([asset])

    assert snapshot["counts"]["exempted_by_category"] == {"OU Exclusion": 1, "VIP Fallback": 1}
    assert snapshot["status"]["exempted"][0]["reason"] == "OU Exclusion (PROTECTED); VIP Fallback"


def test_snapshot_record_carries_tenable_os_diagnostic(manager):
    """tenable_os is diagnostic only - present so a reviewer can tell a
    genuinely unclassifiable device apart from an AD data-quality problem on a
    host Tenable's own scan already fingerprinted as Windows."""
    asset = AssetRecord(uuid="uE", ip_address="1.1.1.6", dns_name="hostE",
                        netbios_name="", mac_address="")
    asset.tenable_operating_system = "Microsoft Windows 11 Enterprise Build 22631"
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    record = manager.generate_snapshot([asset])["status"]["pending_approval"][0]

    assert record["tenable_os"] == "Microsoft Windows 11 Enterprise Build 22631"


def test_snapshot_record_tenable_os_defaults_empty(manager):
    asset = AssetRecord(uuid="uF", ip_address="1.1.1.7", dns_name="hostF",
                        netbios_name="", mac_address="")
    asset.vulnerabilities = [_make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)]

    record = manager.generate_snapshot([asset])["status"]["pending_approval"][0]

    assert record["tenable_os"] == ""


# --------------------------------------------------------------------------
# promote_to_approvals: previously untested, and the place the old ideology
# actually did its damage.
# --------------------------------------------------------------------------

def _promote_snapshot(pending=(), exempted=()):
    return {
        "timestamp": "2026-09-04T00:00:00+00:00",
        "status": {"pending_approval": list(pending), "exempted": list(exempted), "approved": []},
        "counts": {},
    }


def _promote_record(dns_name, vulns):
    return {"dns_name": dns_name, "uuid": "u1", "vulnerabilities": [
        {"plugin_id": pid, "severity": "Critical", "phase": phase} for pid, phase in vulns
    ]}


def test_promote_writes_approvals_for_pending_quarantine_drivers(manager):
    from src.core.approval_store import ApprovalStore, APPROVABLE_PHASE
    manager.state_file.save_section("snapshot", _promote_snapshot(
        pending=[_promote_record("host1", [("100", "QUARANTINE")])]))
    store = ApprovalStore(manager.state_file)

    assert manager.promote_to_approvals(store) == 1
    assert store.is_approved("host1", "100") is True
    assert store.approvals["host1:100"].approved_phase == APPROVABLE_PHASE
    # Provenance: which snapshot the authorizer was looking at.
    assert store.approvals["host1:100"].approved_from_snapshot == "2026-09-04T00:00:00+00:00"


def test_promote_never_approves_the_exempted_bucket(manager):
    """Approving an exempted host authorizes a Quarantine that the A3 downgrade
    refuses to perform, so the record can never be consumed and never be cleaned
    up - the release GC only fires on a successful AD removal, which never
    happens for a host that was never added."""
    from src.core.approval_store import ApprovalStore
    manager.state_file.save_section("snapshot", _promote_snapshot(
        exempted=[_promote_record("ceo-laptop", [("100", "QUARANTINE")])]))
    store = ApprovalStore(manager.state_file)

    assert manager.promote_to_approvals(store) == 0
    assert store.is_approved("ceo-laptop", "100") is False


def test_promote_skips_vulns_not_recorded_at_quarantine_phase(manager):
    """Defence in depth against a snapshot written by an older build. A finding
    that is merely aging is not an approvable thing - approving one is exactly
    how a device used to reach Quarantine without ever being shown as a
    Quarantine candidate."""
    from src.core.approval_store import ApprovalStore
    manager.state_file.save_section("snapshot", _promote_snapshot(
        pending=[_promote_record("host1", [("100", "PRE_QUARANTINE"), ("200", "QUARANTINE")])]))
    store = ApprovalStore(manager.state_file)

    assert manager.promote_to_approvals(store) == 1
    assert store.is_approved("host1", "100") is False   # aging - not approvable
    assert store.is_approved("host1", "200") is True     # overdue - approvable


def test_promote_with_no_snapshot_is_a_noop(manager):
    from src.core.approval_store import ApprovalStore
    assert manager.promote_to_approvals(ApprovalStore(manager.state_file)) == 0


def test_export_fields_marked_on_pending_asset(manager):
    """in_snapshot / snapshot_buckets are stamped onto the AssetRecord itself so
    Phase 7's export carries them - that is how Elastic counts the queue."""
    asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="host1",
                        netbios_name="", mac_address="")
    driver = _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False)
    aging = _make_vuln(LifecyclePhase.PRE_QUARANTINE, is_q_eligible=False, is_approved=False)
    aging.plugin_id = "200"
    asset.vulnerabilities = [driver, aging]

    manager.generate_snapshot([asset])

    assert asset.in_snapshot is True
    assert asset.snapshot_buckets == ["pending_approval"]
    assert driver.in_snapshot is True
    assert aging.in_snapshot is False  # not what the authorizer is signing off



# ---------------------------------------------------------------------------
# snapshot_assets - the distinct total that makes the buckets reconcilable
# ---------------------------------------------------------------------------


def _overdue_asset(dns_name, *vulns, **kwargs):
    asset = AssetRecord(
        uuid=f"u-{dns_name}",
        ip_address="",
        dns_name=dns_name,
        netbios_name="",
        mac_address="",
    )
    asset.ad_distinguished_name = f"CN={dns_name},DC=corp,DC=com"
    asset.ad_operating_system = "Windows 10 Enterprise"
    asset.classify_type()
    asset.lifecycle_phase = LifecyclePhase.PRE_QUARANTINE
    asset.vulnerabilities = list(vulns)
    for key, value in kwargs.items():
        setattr(asset, key, value)
    return asset


def test_snapshot_assets_counts_a_two_bucket_asset_once(manager):
    """A shielded host whose drivers are already approved holds one record in
    'approved' and one in 'exempted', deliberately - so the three bucket counts
    sum to more than the number of assets. Without a distinct total published
    next to them that reads as double-counting, and there is nothing for the
    execution report's snapshot identity to check against."""
    asset = _overdue_asset(
        "vip01",
        _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=True),
        is_vip=True,
        exemption_categories=["VIP Fallback"],
        exemption_reason="VIP Fallback",
    )

    counts = manager.generate_snapshot([asset])["counts"]

    assert counts["approved"] == 1
    assert counts["exempted"] == 1
    assert counts["pending_approval"] == 0
    # One asset, two records.
    assert counts["snapshot_assets"] == 1
    assert counts["overdue_in_scope"] == 1
    assert sorted(asset.snapshot_buckets) == ["approved", "exempted"]


def test_snapshot_assets_matches_the_overdue_population(manager):
    """The two numbers ExecutionReport's snapshot-coverage identity compares.
    They come from opposite ends of the same loop: one counts what COULD be
    listed, the other what actually was."""
    plain = _overdue_asset(
        "plain01",
        _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False),
    )
    capped = _overdue_asset(
        "capped01",
        _make_vuln(
            LifecyclePhase.QUARANTINE,
            is_q_eligible=False,
            is_approved=False,
            suppression_reason="Mass-Action Safety Cap",
        ),
        exemption_categories=["Max Systems Per Plugin"],
    )
    aging = _overdue_asset(
        "aging01",
        _make_vuln(
            LifecyclePhase.PRE_QUARANTINE, is_q_eligible=False, is_approved=False
        ),
    )

    counts = manager.generate_snapshot([plain, capped, aging])["counts"]

    # The aging host has nothing overdue, so it is counted but never listed.
    assert counts["aging"] == 1
    assert counts["overdue_in_scope"] == 2
    assert counts["snapshot_assets"] == 2
    assert counts["pending_approval"] == 1
    assert counts["exempted"] == 1


def test_the_approved_record_agrees_with_the_asset_about_in_snapshot(manager):
    """Every record carries in_snapshot so a reviewer can filter for the
    actionable list without knowing which bucket they are looking at. The
    approved record is appended before the pending_approval branch runs, so it
    used to ship a stale false for an asset that landed in both."""
    asset = _overdue_asset(
        "mixed01",
        _make_vuln(LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=True),
    )
    unapproved = _make_vuln(
        LifecyclePhase.QUARANTINE, is_q_eligible=True, is_approved=False
    )
    unapproved.plugin_id = "200"
    asset.vulnerabilities.append(unapproved)

    snapshot = manager.generate_snapshot([asset])

    assert asset.in_snapshot is True
    assert snapshot["status"]["approved"][0]["in_snapshot"] is True
    assert snapshot["status"]["pending_approval"][0]["in_snapshot"] is True
    assert snapshot["counts"]["snapshot_assets"] == 1
