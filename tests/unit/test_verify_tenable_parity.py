"""utils/verify_tenable_parity.py: live Tenable rows vs export rows under agent-identity supersession."""
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import verify_tenable_parity as vtp  # noqa: E402

RUN = datetime(2026, 12, 1, tzinfo=timezone.utc)
OLD_UUID = "11111111-1111-1111-1111-111111111111"
NEW_UUID = "22222222-2222-2222-2222-222222222222"
# Epoch seconds as Tenable.sc sends them.
OLD_FIRST = str(int(datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()))
NEW_FIRST = str(int(datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp()))


def row(uuid, plugin, first_seen):
    return {"dnsName": "host1.example.test", "pluginID": plugin, "uuid": uuid,
            "firstSeen": first_seen, "severity": {"name": "High"}, "pluginName": f"P{plugin}",
            "ip": "", "netbiosName": "", "macAddress": "", "operatingSystem": ""}


def vuln(uuid, plugin, first_seen_dt):
    return {"plugin_id": plugin, "uuid": uuid, "first_seen": first_seen_dt.isoformat(),
            "severity": "High", "plugin_name": f"P{plugin}", "ip_address": "",
            "netbios_name": "", "mac_address": "",
            "age_in_days": (RUN - first_seen_dt).days, "lifecycle_phase": "Quarantine"}


def exported_asset(uuid, vulns, superseded=(), would=()):
    return {"name": "host1", "dns_name": "host1.example.test", "uuid": uuid,
            "tenable_operating_system": "", "vulnerabilities": vulns,
            "superseded_identities": [{"uuid": u} for u in superseded],
            "would_supersede_identities": [{"uuid": u} for u in would]}


def args():
    return SimpleNamespace(host=None, sample=None, strict_drift=False, age_tolerance=1)


def compare(raw, export):
    report = vtp.CheckReport(name="t", description="t", region="CON")
    vtp.compare_rows(report, raw, export, RUN, args())
    return report


def fails(report):
    return [(f.check, f.subject) for f in report.findings if f.severity == "FAIL"]


NEW_DT = datetime(2026, 11, 1, tzinfo=timezone.utc)
OLD_DT = datetime(2026, 6, 1, tzinfo=timezone.utc)


def test_plugin_only_the_superseded_uuid_reports_is_not_a_presence_fail():
    raw = [row(NEW_UUID, "100", NEW_FIRST), row(OLD_UUID, "200", OLD_FIRST)]
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)], superseded=[OLD_UUID])]
    report = compare(raw, export)
    assert fails(report) == []
    assert report.stats["SC rows from superseded agent identities (ignored)"] == 1
    assert any(f.check == "tenable.superseded_rows" for f in report.findings)


def test_plugin_both_uuids_report_compares_the_surviving_row():
    # Stale row first, as page order might deliver it.
    raw = [row(OLD_UUID, "100", OLD_FIRST), row(NEW_UUID, "100", NEW_FIRST)]
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)], superseded=[OLD_UUID])]
    report = compare(raw, export)
    assert fails(report) == []


def test_setting_off_both_identities_exported_each_compared_against_its_own_row():
    # Supersession off: both AssetRecords are exported under one short name, and the
    # survivor merely REPORTS the stale one in would_supersede_identities.
    raw = [row(OLD_UUID, "100", OLD_FIRST), row(NEW_UUID, "100", NEW_FIRST)]
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)], would=[OLD_UUID]),
              exported_asset(OLD_UUID, [vuln(OLD_UUID, "100", OLD_DT)])]
    report = compare(raw, export)
    assert fails(report) == []
    assert "SC rows from superseded agent identities (ignored)" not in report.stats
    assert report.compared["tenable.field_parity"] == 2


def test_a_real_first_seen_mismatch_still_fails():
    raw = [row(NEW_UUID, "100", OLD_FIRST)]
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)])]
    report = compare(raw, export)
    assert ("tenable.field.first_seen", "host1:100") in fails(report)


def test_two_exported_identities_but_one_live_row_is_drift_not_a_field_fail():
    # Setting off, both identities exported for plugin 100, but Tenable now returns
    # only the current identity's row. The stale identity's finding must not be
    # compared against the other identity's row.
    raw = [row(NEW_UUID, "100", NEW_FIRST)]
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)], would=[OLD_UUID]),
              exported_asset(OLD_UUID, [vuln(OLD_UUID, "100", OLD_DT)])]
    report = compare(raw, export)
    assert fails(report) == []
    assert report.compared["tenable.field_parity"] == 1
    assert any(f.check == "tenable.presence" and f.severity == "INFO" for f in report.findings)


def test_agent_and_agentless_identity_each_compared_against_its_own_row():
    # An agentless scan (no UUID, keyed dns:...) beside an agent of the same host:
    # each has its own live row, so both are field-compared and nothing is drift.
    agentless = "dns:host1.example.test"
    raw = [row(NEW_UUID, "100", NEW_FIRST), row("", "100", OLD_FIRST)]
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)]),
              # The asset is keyed dns:...; the finding itself keeps Tenable's empty uuid.
              exported_asset(agentless, [vuln("", "100", OLD_DT)])]
    report = compare(raw, export)
    assert fails(report) == []
    assert report.compared["tenable.field_parity"] == 2


def test_virtual_host_with_no_reported_uuid_matches_its_own_empty_uuid_row():
    # A virtual host keyed vw:... whose Tenable row carried no UUID beside another
    # identity of the same short name: its own row is the empty-uuid one.
    virtual = "vw:host1.example.test"
    raw = [row(NEW_UUID, "100", NEW_FIRST), row("", "100", OLD_FIRST)]
    vw_vuln = dict(vuln(virtual, "100", OLD_DT), tenable_reported_uuid="")
    export = [exported_asset(NEW_UUID, [vuln(NEW_UUID, "100", NEW_DT)]),
              exported_asset(virtual, [vw_vuln])]
    report = compare(raw, export)
    assert report.compared["tenable.field_parity"] == 2
    assert not any(f.check == "tenable.presence" for f in report.findings)
