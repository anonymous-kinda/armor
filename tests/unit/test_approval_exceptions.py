"""utils/approval_exceptions.py: read-only clear-versus-exception report over the pending approval list.

Design: armor-iii docs/design/exception-based-approvals.md, section 8 step 0.
"""
import ast
import json
import os
import sys
from pathlib import Path

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import approval_exceptions as ae  # noqa: E402

RUN = "2026-12-14T06:00:00+00:00"


def ago(days):
    from datetime import datetime, timedelta
    return (datetime.fromisoformat(RUN) - timedelta(days=days)).isoformat()


def pending(dns, uuid, plugins, phase="QUARANTINE"):
    return {"dns_name": dns, "uuid": uuid,
            "vulnerabilities": [{"plugin_id": p, "phase": phase, "severity": "Critical"} for p in plugins]}


def state(*records, ts=RUN):
    return {"snapshot": {"timestamp": ts, "status": {"pending_approval": list(records),
                                                     "exempted": [], "approved": []}}}


def rec(dns, uuid, seen, tos="Microsoft Windows 11", ados="Windows 11 Enterprise", would=()):
    """An export line. `seen` maps plugin_id -> days since last seen (None = Tenable gave no last-seen)."""
    return {"name": dns.split(".")[0].lower(), "dns_name": dns, "uuid": uuid,
            "tenable_operating_system": tos, "ad_operating_system": ados,
            "would_supersede_identities": [{"uuid": u} for u in would],
            "vulnerabilities": [{"plugin_id": p, "last_seen": (ago(d) if d is not None else None)}
                                for p, d in seen.items()]}


def build(st, export, stale=30):
    return ae.build_report(st, export, stale_days=stale)


def key(rep, k):
    return next(i for i in rep["items"] if i["key"] == k)


def test_fresh_single_record_is_clear():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])), [rec("pc1.a.test", "u1", {"100": 2, "200": 1})])
    assert key(rep, "pc1:100")["class"] == "clear"
    assert key(rep, "pc1:100")["reasons"] == []
    assert rep["summary"]["clear"] == 1 and rep["summary"]["exception"] == 0


def test_record_age_uses_newest_last_seen_of_the_record_not_the_finding():
    # the finding is old, but the record was seen yesterday: not X-AGE, only the per-finding badge
    rep = build(state(pending("pc1.a.test", "u1", ["100"])), [rec("pc1.a.test", "u1", {"100": 45, "200": 1})])
    item = key(rep, "pc1:100")
    assert item["class"] == "clear"
    assert item["badges"] == ["B-FINDING-AGE"]


def test_whole_record_stale_is_x_age():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])), [rec("pc1.a.test", "u1", {"100": 45, "200": 40})])
    item = key(rep, "pc1:100")
    assert item["class"] == "exception" and "X-AGE" in item["reasons"]
    assert item["evidence"]["record_last_seen_days"] == 40


def test_unknown_last_seen_fails_toward_exception():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])), [rec("pc1.a.test", "u1", {"100": None})])
    assert "X-AGE" in key(rep, "pc1:100")["reasons"]
    assert key(rep, "pc1:100")["evidence"]["record_last_seen_days"] is None


def test_threshold_is_a_setting():
    st, ex = state(pending("pc1.a.test", "u1", ["100"])), [rec("pc1.a.test", "u1", {"100": 20})]
    assert key(build(st, ex, stale=30), "pc1:100")["class"] == "clear"
    assert key(build(st, ex, stale=14), "pc1:100")["class"] == "exception"


def test_age_is_measured_at_the_snapshot_time_not_now():
    # the record was seen 2 days before the snapshot; re-running the report months later must not change that
    rep = build(state(pending("pc1.a.test", "u1", ["100"])), [rec("pc1.a.test", "u1", {"100": 2})])
    assert key(rep, "pc1:100")["evidence"]["record_last_seen_days"] == 2


def test_stale_partner_record_makes_the_key_an_exception_held_wins():
    # two Tenable records for one name: the fresh one is listed, the stale one also has the plugin
    rep = build(state(pending("pc1.a.test", "u-new", ["100"])),
                [rec("pc1.a.test", "u-new", {"100": 1}), rec("pc1.a.test", "u-old", {"100": 60})])
    item = key(rep, "pc1:100")
    assert item["class"] == "exception"
    assert "X-AGE" in item["reasons"] and "X-DUPLICATE" in item["reasons"]


def test_same_domain_duplicate_that_supersession_would_retire_is_a_badge_only():
    rep = build(state(pending("pc1.a.test", "u-new", ["100"])),
                [rec("pc1.a.test", "u-new", {"100": 1}, would=["u-old"]), rec("pc1.a.test", "u-old", {"300": 1})])
    item = key(rep, "pc1:100")
    assert item["class"] == "clear"
    assert "B-REPLACED" in item["badges"]


def test_cross_domain_collision_is_x_collision():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])),
                [rec("pc1.a.test", "u1", {"100": 1}), rec("PC1.b.test", "u2", {"300": 1})])
    item = key(rep, "pc1:100")
    assert "X-COLLISION" in item["reasons"]
    assert "X-DUPLICATE" not in item["reasons"]


def test_tenable_non_windows_on_ad_windows_is_x_os():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])),
                [rec("pc1.a.test", "u1", {"100": 1}, tos="Linux Kernel 5.15")])
    assert key(rep, "pc1:100")["reasons"] == ["X-OS"]


def test_blank_tenable_os_is_not_x_os():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])),
                [rec("pc1.a.test", "u1", {"100": 1}, tos="")])
    assert key(rep, "pc1:100")["class"] == "clear"


def test_pending_key_with_no_export_record_is_an_exception():
    rep = build(state(pending("pc1.a.test", "u1", ["100"])), [])
    assert key(rep, "pc1:100")["reasons"] == ["X-NO-RECORD"]


def test_only_quarantine_phase_findings_are_approvable_like_promote_to_approvals():
    rep = build(state(pending("pc1.a.test", "u1", ["100"], phase="PRE_QUARANTINE")),
                [rec("pc1.a.test", "u1", {"100": 1})])
    assert rep["items"] == []
    assert rep["summary"]["skipped_not_quarantine_phase"] == 1


def test_one_item_per_approval_key_across_records_and_fqdn_drift():
    # the same host listed under two dns_name spellings collapses to one approval key
    rep = build(state(pending("pc1.a.test", "u1", ["100"]), pending("PC1", "u1", ["100"])),
                [rec("pc1.a.test", "u1", {"100": 1})])
    assert [i["key"] for i in rep["items"]] == ["pc1:100"]


def test_summary_counts_and_alarm():
    recs = [pending(f"h{i}.a.test", f"u{i}", ["100"]) for i in range(10)]
    ex = [rec(f"h{i}.a.test", f"u{i}", {"100": 60 if i < 2 else 1}) for i in range(10)]
    s = build(state(*recs), ex)["summary"]
    assert (s["keys"], s["hosts"], s["clear"], s["exception"]) == (10, 10, 8, 2)
    assert s["by_reason"] == {"X-AGE": 2}
    assert s["exception_ratio"] == 0.2


def _files(base):
    return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in sorted(base.rglob("*")) if p.is_file()}


def test_main_writes_nothing_and_reads_a_data_folder(tmp_path, capsys):
    data = tmp_path / "data"
    data.mkdir()
    (data / "quarantine_state_ENT.json").write_text(json.dumps(state(pending("pc1.a.test", "u1", ["100"]))))
    (data / "risk_exposure_ENT.jsonl").write_text(json.dumps(rec("pc1.a.test", "u1", {"100": 60})) + "\n")
    before = _files(tmp_path)
    assert ae.main(["--region", "ENT", "--data", str(data)]) == 0
    assert _files(tmp_path) == before
    out = capsys.readouterr().out
    assert "X-AGE" in out and "pc1" in out


def test_summary_only_prints_no_host_names(tmp_path, capsys):
    data = tmp_path / "data"
    data.mkdir()
    (data / "quarantine_state_ENT.json").write_text(json.dumps(state(pending("pc1.a.test", "u1", ["100"]))))
    (data / "risk_exposure_ENT.jsonl").write_text(json.dumps(rec("pc1.a.test", "u1", {"100": 60})) + "\n")
    assert ae.main(["--region", "ENT", "--data", str(data), "--summary-only"]) == 0
    assert "pc1" not in capsys.readouterr().out


def test_missing_input_is_exit_2(tmp_path):
    assert ae.main(["--region", "ENT", "--data", str(tmp_path)]) == 2


def test_never_imports_the_pipeline_and_opens_nothing_for_writing_but_json():
    tree = ast.parse((UTILS / "approval_exceptions.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(a.name.split(".")[0] == "src" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "src"
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("write_text", "write_bytes"):
            # the only write is the --json file the operator asks for
            assert "json" in ast.unparse(node.func.value)
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "open":
            assert False, "open() is not used; reads go through _common loaders"


def test_plugin_held_only_by_a_record_supersession_would_retire_is_x_stale_identity():
    # the fresh record no longer has plugin 100; only the stale, provably replaced record does
    rep = build(state(pending("pc1.a.test", "u-old", ["100"])),
                [rec("pc1.a.test", "u-new", {"300": 1}, would=["u-old"]), rec("pc1.a.test", "u-old", {"100": 50})])
    item = key(rep, "pc1:100")
    assert item["class"] == "exception"
    assert "X-STALE-IDENTITY" in item["reasons"]
