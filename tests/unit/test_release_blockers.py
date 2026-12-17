"""utils/release_blockers.py: why each quarantined host would or would not be released."""
import json
import subprocess
import sys
from pathlib import Path

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import release_blockers as rb  # noqa: E402

G = {"workstation": "WS_Q", "server": "SVR_Q", "pre_q_workstation": "WS_PQ", "pre_q_server": "SVR_PQ"}


def vuln(phase="Quarantine", age=40, seen=2, reason=""):
    return {"plugin_id": "1", "lifecycle_phase": phase, "age_in_days": age,
            "days_since_last_seen": seen, "suppression_reason": reason}


def asset(name, phase, before, actions=(), vulns=None, typ="workstation", **kw):
    a = {"name": name, "dns_name": f"{name}.example.test", "lifecycle_phase": phase,
         "asset_type": typ, "ad_current_groups": list(before), "reconciliation_actions": list(actions),
         "vulnerabilities": vulns if vulns is not None else [], "pre_quarantine_reason": "",
         "exemption_categories": [], "in_scope": True}
    a.update(kw)
    return a


def run(export, audit=(), prior=(), stale=30):
    return rb.build_report(export, list(audit), G, stale_days=stale, prior_audit=list(prior))


def one(rep, name):
    return next(h for h in rep["hosts"] if h["host"] == name)


def test_executed_remove_to_compliant_is_would_release():
    # after-run groups are empty; the executed REMOVE puts it back into the BEFORE set
    rep = run([asset("a", "Compliant", [], ["REMOVE WS_Q: EXECUTED"])])
    assert one(rep, "a")["reason"] == "would_release"
    assert one(rep, "a")["groups_before"] == ["WS_Q"]


def test_executed_remove_with_noncompliant_target_is_tier_change():
    rep = run([asset("a", "PreQuarantine", ["WS_PQ"], ["REMOVE WS_Q: EXECUTED", "ADD WS_PQ: EXECUTED"])])
    assert one(rep, "a")["reason"] == "tier_change"


def test_offline_skip_blocks():
    rep = run([asset("a", "Compliant", ["WS_Q"], ["REMOVE WS_Q: SKIPPED_OFFLINE"], is_online=False)])
    assert one(rep, "a")["reason"] == "blocked_offline"


def test_failed_and_unconfigured_group_block():
    rep = run([asset("a", "Compliant", ["WS_Q"], ["REMOVE WS_Q: FAILED"]),
               asset("b", "Compliant", ["WS_Q"], ["REMOVE from QUARANTINE: NO GROUP CONFIGURED"])])
    assert one(rep, "a")["reason"] == "blocked_ad_error"
    assert one(rep, "b")["reason"] == "blocked_no_group_config"


def test_still_overdue_stays_with_stale_evidence():
    rep = run([asset("a", "Quarantine", ["WS_Q"], vulns=[vuln(age=90, seen=200), vuln(age=10, seen=120)])])
    h = one(rep, "a")
    assert h["reason"] == "stays_open_findings"
    assert h["evidence"]["freshness"] == "stale"
    assert h["evidence"]["findings"] == 2 and h["evidence"]["oldest_age_days"] == 90
    assert h["evidence"]["last_seen_days_min"] == 120 and h["evidence"]["last_seen_days_max"] == 200


def test_fresh_and_unknown_freshness():
    rep = run([asset("a", "Quarantine", ["WS_Q"], vulns=[vuln(seen=3), vuln(seen=300)]),
               asset("b", "Quarantine", ["WS_Q"], vulns=[vuln(seen=None)])])
    assert one(rep, "a")["evidence"]["freshness"] == "fresh"
    assert one(rep, "b")["evidence"]["freshness"] == "unknown"


def test_suppressed_findings_are_not_drivers():
    rep = run([asset("a", "Quarantine", ["WS_Q"], vulns=[vuln(reason="ETP Exemption"), vuln()])])
    assert one(rep, "a")["evidence"]["findings"] == 1


def test_preq_reasons():
    rep = run([
        asset("a", "PreQuarantine", ["WS_PQ"], pre_quarantine_reason="Unapproved Q Vuln (Fallback)"),
        asset("b", "PreQuarantine", ["WS_PQ"], pre_quarantine_reason="Pre-Q Vuln"),
        asset("c", "PreQuarantine", ["WS_PQ"], pre_quarantine_reason="Max Systems Per Plugin"),
        asset("d", "PreQuarantine", ["WS_PQ"], pre_quarantine_reason="OU Exclusion, VIP Fallback",
              exemption_categories=["OU Exclusion"]),
        asset("e", "Compliant", ["WS_Q"]),   # in a group, target compliant, no action planned
    ])
    assert [one(rep, n)["reason"] for n in "abcde"] == [
        "stays_pending_approval", "stays_aging", "stays_safety_cap", "stays_exempt", "stays_unexplained"]


def test_group_flags():
    rep = run([asset("a", "Quarantine", ["SVR_Q"], typ="workstation", vulns=[vuln()]),
               asset("b", "Quarantine", ["WS_Q", "WS_PQ"], vulns=[vuln()])])
    assert "wrong_group_type" in one(rep, "a")["flags"]
    assert "in_both_tiers" in one(rep, "b")["flags"]


def test_duplicate_tenable_identity_flag_and_winner():
    rep = run([asset("a", "Quarantine", ["WS_Q"], vulns=[vuln(seen=300)], dns_name="a.x.test"),
               asset("a", "Compliant", ["WS_Q"], vulns=[], dns_name="a2.x.test")])
    assert len(rep["hosts"]) == 1
    h = one(rep, "a")
    assert "duplicate_identity" in h["flags"] and h["reason"] == "stays_open_findings"


def test_ghost_hosts_come_from_the_audit_log():
    audit = [{"action": "released", "dns_name": "g1.example.test", "reason": "Remove from WS_Q Executed"},
             {"action": "released_skipped_offline", "dns_name": "g2.example.test"},
             {"action": "released_pre_q_failed", "dns_name": "g3.example.test", "reason": "x"}]
    rep = run([], audit)
    assert one(rep, "g1")["reason"] == "would_release" and one(rep, "g1")["ghost"]
    assert one(rep, "g2")["reason"] == "blocked_offline"
    assert one(rep, "g3")["reason"] == "blocked_ad_error"


def test_prior_failures_flag_and_summary():
    prior = [{"action": "released_failed", "dns_name": "a.example.test"}] * 3
    rep = run([asset("a", "Quarantine", ["WS_Q"], vulns=[vuln(seen=300)]),
               asset("b", "Compliant", [], ["REMOVE WS_Q: EXECUTED"])], prior=prior)
    assert "prior_remove_failed" in one(rep, "a")["flags"]
    assert one(rep, "a")["prior_failures"] == 3
    s = rep["summary"]
    assert s["hosts_in_groups"] == 2
    assert s["by_reason"] == {"stays_open_findings": 1, "would_release": 1}
    assert s["stays_open_findings_by_freshness"] == {"stale": 1}
    assert s["by_flag"]["prior_remove_failed"] == 1


def test_hosts_only_being_added_are_not_listed():
    rep = run([asset("a", "Quarantine", ["WS_Q"], ["ADD WS_Q: EXECUTED"], vulns=[vuln()])])
    assert rep["hosts"] == [] and rep["summary"]["planned_adds"] == 1


def test_summary_only_render_names_no_host():
    rep = run([asset("secret1", "Compliant", [], ["REMOVE WS_Q: EXECUTED"])])
    assert "secret1" not in rb.render(rep, summary_only=True)
    assert "secret1" in rb.render(rep, summary_only=False)


def test_module_is_read_only_by_construction():
    src = (UTILS / "release_blockers.py").read_text(encoding="utf-8")
    for banned in ("import src", "from src", "pytenable", "win32com", "add_to_group(",
                   "remove_from_group(", "ADService", "import requests", "shutil", "unlink("):
        assert banned not in src, banned


def test_cli_writes_only_the_json_it_is_asked_for(tmp_path):
    sb = tmp_path / "sb"
    (sb / "data").mkdir(parents=True)
    (sb / "logs").mkdir()
    (sb / "src" / "config").mkdir(parents=True)
    (sb / "src" / "config" / "settings.toml").write_text(
        "[regions.ENT.security_groups]\n" + "\n".join(f'{k} = "{v}"' for k, v in G.items()) + "\n")
    rows = [asset("a", "Compliant", [], ["REMOVE WS_Q: EXECUTED"])]
    (sb / "data" / "risk_exposure_ENT.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    before = sorted(p for p in sb.rglob("*"))
    out = tmp_path / "out.json"
    r = subprocess.run([sys.executable, str(UTILS / "release_blockers.py"), "--region", "ENT",
                        "--sandbox", str(sb), "--json", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "would_release" in r.stdout
    assert sorted(p for p in sb.rglob("*")) == before
    assert json.loads(out.read_text())["summary"]["by_reason"] == {"would_release": 1}


def test_remove_aimed_at_wrong_group_is_blocked_not_released():
    # workstation filed only in the SERVER group; reconciler aims at the WS group;
    # the preview's fake success leaves END == [SVR_Q]
    rep = run([asset("a", "Compliant", ["SVR_Q"], ["REMOVE WS_Q: EXECUTED"], typ="workstation")])
    h = one(rep, "a")
    assert h["reason"] == "unclear_group_filing"
    assert h["groups_before"] == ["SVR_Q"]
    assert "wrong_group_type" in h["flags"]


def test_host_in_both_groups_of_one_tier_is_not_a_clean_release():
    # Roster-driven reconciler: a host in BOTH groups of one tier gets one REMOVE per
    # group. One went through, the other failed, so END still holds SVR_Q. Both
    # groups were memberships before the run - neither REMOVE is "aimed wrong".
    rep = run([asset("a", "Compliant", ["SVR_Q"],
                     ["REMOVE WS_Q: EXECUTED", "REMOVE SVR_Q: FAILED (Verification Failed)"])])
    h = one(rep, "a")
    assert h["reason"] == "blocked_ad_error"
    assert sorted(h["groups_before"]) == ["SVR_Q", "WS_Q"]
    assert "in_both_types_of_one_tier" in h["flags"]
    assert h["groups_before_possible"] == [sorted(h["groups_before"])]


def test_host_in_both_groups_of_one_tier_released_from_both_is_flagged():
    rep = run([asset("a", "Compliant", [], ["REMOVE WS_Q: EXECUTED", "REMOVE SVR_Q: EXECUTED"])])
    h = one(rep, "a")
    assert h["reason"] == "would_release"
    assert sorted(h["groups_before"]) == ["SVR_Q", "WS_Q"]
    assert "in_both_types_of_one_tier" in h["flags"]


def test_type_picked_remove_leaves_group_filing_ambiguous():
    # Code that picks the REMOVE's group from the host's TYPE (unmodified armor main):
    # END [SVR_Q] after an executed REMOVE WS_Q, with no REMOVE of SVR_Q, is what both
    # "filed only in SVR_Q" and "filed in both" leave behind. Both are listed.
    rep = run([asset("a", "Compliant", ["SVR_Q"], ["REMOVE WS_Q: EXECUTED"], typ="workstation")])
    h = one(rep, "a")
    assert h["reason"] == "unclear_group_filing"
    assert h["groups_before"] == ["SVR_Q"]
    assert h["groups_before_possible"] == [["SVR_Q"], ["SVR_Q", "WS_Q"]]
    assert "SVR_Q (or SVR_Q,WS_Q)" in rb.render(rep)


def test_tier_change_still_reconstructs_before():
    rep = run([asset("a", "PreQuarantine", ["WS_PQ"], ["REMOVE WS_Q: EXECUTED", "ADD WS_PQ: EXECUTED"])])
    assert one(rep, "a")["groups_before"] == ["WS_Q"]


def test_planned_adds_counts_only_hosts_not_listed():
    rep = run([asset("a", "PreQuarantine", ["WS_PQ"], ["REMOVE WS_Q: EXECUTED", "ADD WS_PQ: EXECUTED"]),
               asset("b", "Quarantine", ["WS_Q"], ["ADD WS_Q: EXECUTED"], vulns=[vuln()])])
    assert rep["summary"]["planned_adds"] == 1


def test_quarantine_guard_demotion_is_unexplained():
    rep = run([asset("a", "PreQuarantine", ["WS_PQ"], pre_quarantine_reason="Blocked by Quarantine Guard")])
    assert one(rep, "a")["reason"] == "stays_unexplained"
