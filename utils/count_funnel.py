#!/usr/bin/env python3
"""
Account for every number, end to end: from the record count Tenable.sc reports
to the group membership Active Directory ends up with, with each drop along the
way named and attributed.

    python utils/count_funnel.py --region CON
    python utils/count_funnel.py --region CON --tenable --ad     # add live sources

This is the report to put in front of someone who asks "why did 41,900 findings
turn into 12 quarantined machines". Every stage shows its count, the change
from the stage above, and what caused that change. Where a change cannot be
attributed to a known cause, it is reported as an unexplained residual rather
than absorbed silently - an unexplained residual is the single most useful
signal that something upstream is quietly losing data.

Offline by default (export + state + logs + audit). --tenable adds a live
record count from Security Center; --ad adds live group rosters. Read-only.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts, CheckReport
import decision_oracle as O

QUARANTINE = "Quarantine"
PRE_QUARANTINE = "PreQuarantine"

_FETCHED = re.compile(r"Successfully fetched (\d+) records|Loaded (\d+) records from mock file")
_INVENTORY = re.compile(r"Inventory built\. Total unique assets: (\d+)")
_BUILDING = re.compile(r"Building inventory from (\d+) vulnerabilities")
# ExecutionReport.generate_summary(): "Superseded Agent Identities: N (M findings dropped)".
# Read only when the structured superseded_* fields are absent from the record.
_SUPERSEDED_TEXT = re.compile(r"Superseded Agent Identities:\s*(\d+)\s*\((\d+) findings? dropped\)")


def _exec_report(run_log: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The structured payload of the run's Phase 6 execution-report record.

    Preferred over scraping log prose: these fields are published for machine
    consumption and cannot drift when a message is reworded. Returns {} for a
    run that predates them, so every caller must tolerate missing keys.
    """
    recs = [r for r in run_log if (r.get("data") or {}).get("report_text") is not None]
    return (recs[-1].get("data") or {}) if recs else {}


def build_report(args, ad=None) -> CheckReport:
    art = Artifacts(base=args.base_path, region=args.region)
    report = CheckReport(
        name="count_funnel",
        description="Tenable record count -> export -> eligibility -> actions -> AD, "
                    "with every drop attributed.",
        region=args.region,
    )

    export = art.load_export()
    state = art.load_state()
    snapshot = state.get("snapshot") or {}
    counts = snapshot.get("counts") or {}
    log_records = _log(art)
    run_id = _latest_run(log_records)
    run_log = [r for r in log_records if not run_id or r.get("run_id") == run_id]
    audit = _audit(art)
    as_of = C.run_timestamp(export, state, art)

    rows: List[Tuple[str, Any, str, str]] = []

    # ---- 1. Tenable -------------------------------------------------------
    live_total = _live_total(args, art, report) if args.tenable else None
    dropped = sum(int((r.get("data") or {}).get("dropped_records") or 0) for r in run_log)

    # Prefer the run's own structured totals over scraping its prose. The log
    # MESSAGE "Successfully fetched N records" reports len(records) AFTER
    # unparseable rows are discarded, so reading it as the raw fetch count and
    # then subtracting `dropped` removed the parse failures twice - understating
    # the baseline and reporting a negative residual on exactly the runs where
    # something did go wrong. ExecutionReport publishes the true raw count.
    totals = _exec_report(run_log)
    fetched = totals.get("tenable_records_fetched")
    parsed = totals.get("vulns_parsed")
    in_inventory = totals.get("vulns_in_inventory")
    duplicates = totals.get("duplicates_collapsed")
    superseded_findings, superseded_assets = _superseded(totals)
    would_findings = int(totals.get("would_supersede_findings") or 0)
    would_assets = int(totals.get("would_supersede_assets") or 0)
    if parsed is None:
        # Older log (or an archived run) without the structured totals: the
        # scraped number IS the parsed count, so reconstruct the raw fetch.
        parsed = _first_int(run_log, _FETCHED)
        fetched = None if parsed is None else parsed + dropped
    building = _first_int(run_log, _BUILDING)

    if live_total is not None:
        rows.append(("Tenable.sc totalRecords (live, now)", live_total, "", "live query by this tool"))
    if fetched is not None:
        delta = "" if live_total is None else _delta(fetched, live_total)
        rows.append(("records fetched by the run", fetched, delta,
                     "difference vs live is scan drift since the run" if live_total else
                     "from the run's own log line"))
    if dropped:
        rows.append(("records dropped as unparseable", -dropped, "",
                     "each one is a finding this run could not act on (run marked degraded)"))
    no_id = sum(int((r.get("data") or {}).get("dropped_no_identifier") or 0) for r in run_log)
    if no_id:
        rows.append(("records dropped with no usable identifier", -no_id, "",
                     "no UUID, DNS, NetBIOS or IP - cannot be attributed to any host"))
    if fetched is None:
        report.note("no 'records fetched' line found in the log for this run - the funnel starts "
                    "at the export instead (mock-data runs and archived logs look like this)")
    if duplicates:
        rows.append(("findings collapsed as duplicates", -duplicates, "",
                     "a repeated (asset uuid, plugin) - one survives de-duplication"))
    if superseded_findings:
        rows.append(("findings of superseded agent identities", -superseded_findings, "",
                     f"{superseded_assets} stale Tenable agent UUID(s) removed in Phase 1 "
                     "(supersede_stale_agents = true); the host's current UUID reports its own"))
    if would_findings:
        rows.append(("  findings that would be superseded (setting off)", would_findings, "",
                     f"{would_assets} stale agent UUID(s) still exported as their own asset - "
                     "reported only, nothing subtracted"))
    if building is not None and parsed is not None and building != parsed:
        report.warn("funnel.parse", "Phase 1",
                    "records handed to inventory build do not equal the records that parsed",
                    expected=parsed, actual=building)

    # ---- 2. Export --------------------------------------------------------
    export_findings = sum(len(a.get("vulnerabilities") or []) for a in export)
    export_assets = len(export)
    # Baseline for the export comparison is what actually entered the inventory.
    # Every attrition step above is now measured, so anything left over is
    # genuinely unexplained rather than absorbed de-duplication.
    if in_inventory is not None:
        prev = in_inventory
    elif parsed is not None:
        prev = parsed - no_id - (duplicates or 0) - superseded_findings
    else:
        prev = None
    rows.append(("findings in the export", export_findings,
                 _delta(export_findings, prev) if prev is not None else "",
                 "collapsed duplicates: one (asset uuid, plugin) survives de-duplication"))
    if prev is not None:
        residual = prev - export_findings
        report.counted("funnel.record_accounting")
        if residual < 0:
            report.fail("funnel.record_accounting", args.region,
                        "the export holds MORE findings than the run fetched - impossible unless "
                        "the export is from a different run than the log",
                        expected=f"<= {prev}", actual=export_findings)
        elif residual:
            report.warn("funnel.record_accounting", args.region,
                        f"{residual} finding(s) entered the inventory but are absent from the "
                        "export, with no step accounting for them - de-duplication and "
                        "identifier-less drops are both measured and already subtracted",
                        expected=prev, actual=export_findings)

    inventory_assets = _first_int(run_log, _INVENTORY)
    if inventory_assets is not None and inventory_assets != export_assets:
        report.fail("funnel.asset_accounting", args.region,
                    "assets built in Phase 1 and assets written in Phase 7 disagree",
                    expected=inventory_assets, actual=export_assets)
    rows.append(("unique assets", export_assets, "",
                 "findings grouped by Tenable asset UUID (VW/VD hosts keyed by DNS name)"))

    # ---- 3. Scope and eligibility ----------------------------------------
    out_of_scope = sum(1 for a in export if not a.get("in_scope", True))
    by_reason: Dict[str, int] = {}
    for a in export:
        if not a.get("in_scope", True):
            reason = a.get("scope_exclusion_reason") or "Unknown"
            by_reason[reason] = by_reason.get(reason, 0) + 1
    in_scope = export_assets - out_of_scope
    rows.append(("  out of scope (A1 scope gate)", -out_of_scope, "",
                 ", ".join(f"{k}: {v}" for k, v in sorted(by_reason.items())) or "-"))
    rows.append(("assets in ARMOR's remit", in_scope, "", "AD-managed Windows hosts"))

    # V1/V2 absolute exemptions, re-derived (the export records the outcome,
    # not which rule produced it).
    cfg = O.OracleConfig.from_settings(art.load_settings())
    etp = O.EtpRules.load(art.etp_path)
    oracle = O.evaluate_run(export, cfg, etp, state.get("approvals", {}) or {}, as_of)
    stage_counts: Dict[str, int] = {}
    for decision in oracle.assets.values():
        for v in decision.vulns:
            stage_counts[v.stage] = stage_counts.get(v.stage, 0) + 1
    rows.append(("  findings exempted by ETP (V1)", -stage_counts.get("V1", 0), "",
                 f"{art.etp_path.name}, {len(etp.rows)} row(s) loaded"))
    rows.append(("  findings exempted by plugin list (V2)", -stage_counts.get("V2", 0), "",
                 f"plugins_never_q = {cfg.plugins_never_q or '[]'}"))

    capped = sum(1 for d in oracle.assets.values() for v in d.vulns if v.capped_by_safety)
    if capped or oracle.capped_plugins:
        rows.append(("  findings suppressed by the X1 safety cap", -capped, "",
                     f"plugin(s) {sorted(oracle.capped_plugins)} each hit "
                     f"max_systems_per_plugin={cfg.max_systems_per_plugin}"))

    rows.append(("findings Quarantine-eligible by age/severity",
                 counts.get("vuln_q_eligible", "?"), "",
                 f"in scope: {counts.get('vuln_q_eligible_in_scope', '?')}"))
    rows.append(("assets carrying at least one such finding",
                 counts.get("asset_q_eligible", "?"), "",
                 f"in scope: {counts.get('asset_q_eligible_in_scope', '?')}"))

    # ---- 4. Target phases -------------------------------------------------
    phases: Dict[str, int] = {}
    for a in export:
        phases[a.get("lifecycle_phase", "?")] = phases.get(a.get("lifecycle_phase", "?"), 0) + 1
    pre_q_reasons: Dict[str, int] = {}
    for a in export:
        if a.get("lifecycle_phase") == PRE_QUARANTINE:
            reason = a.get("pre_quarantine_reason") or "(none)"
            pre_q_reasons[reason] = pre_q_reasons.get(reason, 0) + 1

    rows.append(("target: Quarantine", phases.get(QUARANTINE, 0), "",
                 "eligible AND approved AND not protected by A3"))
    rows.append(("target: Pre-Quarantine", phases.get(PRE_QUARANTINE, 0), "",
                 ", ".join(f"{k}: {v}" for k, v in sorted(pre_q_reasons.items())) or "-"))
    rows.append(("target: Compliant", phases.get("Compliant", 0), "",
                 f"includes the {out_of_scope} out-of-scope host(s)"))

    # ---- 5. Actions -------------------------------------------------------
    executed, failed, skipped = _audit_tally(audit)
    rows.append(("AD changes executed", sum(executed.values()), "",
                 ", ".join(f"{k}: {v}" for k, v in sorted(executed.items())) or "-"))
    if skipped:
        rows.append(("  deferred, host offline (S-02)", sum(skipped.values()), "",
                     "release deferred to a future run"))
    if failed:
        rows.append(("  FAILED", sum(failed.values()), "",
                     "run should have exited non-zero"))

    # ---- 6. Live AD -------------------------------------------------------
    if args.ad:
        _live_ad_rows(args, art, export, rows, report, ad)

    report.note("\n" + C.table(["stage", "count", "vs above", "why"],
                               [(r[0], r[1], r[2], r[3]) for r in rows]))
    _timings(report, run_log)
    report.stats["run_id"] = run_id or "(unknown)"
    report.stats["run timestamp"] = as_of.isoformat()
    return report


# ---------------------------------------------------------------------------

def _log(art: Artifacts) -> List[Dict[str, Any]]:
    try:
        return art.load_log()
    except FileNotFoundError:
        return []


def _audit(art: Artifacts) -> List[Dict[str, Any]]:
    try:
        return art.load_audit()
    except FileNotFoundError:
        return []


def _latest_run(log_records: Sequence[Dict[str, Any]]) -> Optional[str]:
    ids = [r.get("run_id") for r in log_records if r.get("run_id")]
    return ids[-1] if ids else None


def _first_int(records: Sequence[Dict[str, Any]], pattern: re.Pattern) -> Optional[int]:
    for record in records:
        m = pattern.search(str(record.get("message", "")))
        if m:
            return int(next(g for g in m.groups() if g))
    return None


def _superseded(totals: Dict[str, Any]) -> Tuple[int, int]:
    """(findings, assets) removed by agent-identity supersession this run.

    The structured fields first; the report text line for a record that carries
    the text but predates the fields; (0, 0) when neither says anything.
    """
    if totals.get("superseded_findings") is not None:
        return int(totals["superseded_findings"] or 0), int(totals.get("superseded_assets") or 0)
    m = _SUPERSEDED_TEXT.search(str(totals.get("report_text") or ""))
    if m:
        return int(m.group(2)), int(m.group(1))
    return 0, 0


def _delta(value: int, previous: Optional[int]) -> str:
    if previous is None:
        return ""
    diff = value - previous
    return f"{diff:+d}" if diff else "="


def _audit_tally(audit: Sequence[Dict[str, Any]]):
    executed: Dict[str, int] = {}
    failed: Dict[str, int] = {}
    skipped: Dict[str, int] = {}
    for record in audit:
        action = str(record.get("action", ""))
        if action.endswith("_skipped_offline"):
            skipped[action[: -len("_skipped_offline")]] = \
                skipped.get(action[: -len("_skipped_offline")], 0) + 1
        elif action.endswith("_failed"):
            failed[action[: -len("_failed")]] = failed.get(action[: -len("_failed")], 0) + 1
        elif action in ("quarantined", "released", "pre_quarantined", "released_pre_q"):
            executed[action] = executed.get(action, 0) + 1
    return executed, failed, skipped


def _live_total(args, art: Artifacts, report: CheckReport) -> Optional[int]:
    try:
        import verify_tenable_parity as T                # noqa: PLC0415
        rows, total = T._fetch(_fetch_args(args), art, report)
        return int(total) if total is not None else len(rows)
    except Exception as exc:                              # noqa: BLE001
        report.warn("funnel.tenable", args.region, f"live Tenable count unavailable: {exc}")
        return None


def _fetch_args(args):
    import argparse                                       # noqa: PLC0415
    return argparse.Namespace(url=None, access_key=None, secret_key=None,
                              repository_id=getattr(args, "repository_id", None),
                              max_pages=None)


def _live_ad_rows(args, art: Artifacts, export, rows, report: CheckReport, ad=None) -> None:
    try:
        if ad is None:
            import verify_ad_parity as A                  # noqa: PLC0415
            ad = A._connect(art)
        groups = C.group_names(art.load_settings(), args.region)
        live = {key: {C.short(n) for n in ad.get_group_members(name)}
                for key, name in groups.items() if name}
    except Exception as exc:                              # noqa: BLE001
        report.warn("funnel.ad", args.region, f"live AD rosters unavailable: {exc}")
        return
    q = len(live.get("server", set()) | live.get("workstation", set()))
    pre_q = len(live.get("pre_q_server", set()) | live.get("pre_q_workstation", set()))
    target_q = sum(1 for a in export if a.get("lifecycle_phase") == QUARANTINE)
    target_pre_q = sum(1 for a in export if a.get("lifecycle_phase") == PRE_QUARANTINE)
    rows.append(("AD now: Quarantine group members", q, _delta(q, target_q),
                 "any difference must be an offline deferral or a failed action"))
    rows.append(("AD now: Pre-Quarantine group members", pre_q, _delta(pre_q, target_pre_q),
                 "see verify_ad_parity for a per-host account"))


def _timings(report: CheckReport, run_log: Sequence[Dict[str, Any]]) -> None:
    timings = []
    for record in run_log:
        message = str(record.get("message", ""))
        if message.startswith("EXIT ") and message.endswith("s)"):
            name, _, elapsed = message[len("EXIT "):].rpartition(" (")
            timings.append((name, elapsed.rstrip("s)")))
    if timings:
        report.note("\n" + C.table(["phase", "elapsed (s)"], timings))


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--tenable", action="store_true", help="Also fetch the live record count from SC")
    p.add_argument("--ad", action="store_true", help="Also read live AD group rosters")
    p.add_argument("--repository-id", help="Override the repository id (with --tenable)")
    args = p.parse_args(argv)
    args.show = C.INFO if args.show == C.WARN else args.show
    return C.finish([build_report(args)], args)


if __name__ == "__main__":
    raise SystemExit(main())
