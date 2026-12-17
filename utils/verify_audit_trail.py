#!/usr/bin/env python3
"""
Prove that what the run *did* to Active Directory is exactly what its own data
said it should do - and that the audit log is a complete record of it.

    python utils/verify_audit_trail.py --region CON
    python utils/verify_audit_trail.py --region CON --run-id 4f2ab119

The closed loop this checks, all from artifacts on disk:

    pre-run AD membership   (export's ad_member_of, captured in Phase 2,
                             before any change was made)
          + target phase    (export's lifecycle_phase)
          => the actions that had to happen
          vs audit log      (logs/audit_<REGION>_<date>.jsonl - what happened)

An action in the audit log with no reason to exist, or a needed action with no
audit record, is a FAIL. Offline skips are called out separately: they are a
designed-for deferral (S-02), not a failure, and they are the legitimate reason
live AD can still differ from the target state after a clean run.

Also checks the run's own health in the structured log: every phase entered and
exited, no unexplained ERROR/CRITICAL, degradation summary present if the run
degraded (in which case main.py exited non-zero).

Offline: reads only data/ and logs/. No Tenable or AD access.
"""
from __future__ import annotations

import ast
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts, CheckReport

QUARANTINE = "Quarantine"
PRE_QUARANTINE = "PreQuarantine"

# audit action -> (group tier, add/remove), mirroring Pipeline Phase 6's audit_refs
ACTION_MAP = {
    "quarantined": ("QUARANTINE", "ADD"),
    "released": ("QUARANTINE", "REMOVE"),
    "pre_quarantined": ("PRE_QUARANTINE", "ADD"),
    "released_pre_q": ("PRE_QUARANTINE", "REMOVE"),
}
PHASES = ["Phase 0: Authorization", "Phase 1: Build Inventory", "Phase 2: AD Enrichment",
          "Phase 3: Evaluation", "Phase 4: Snapshot", "Phase 5: Circuit Breaker",
          "Phase 6: Reconcile & Execute", "Phase 7: Export"]


def build_report(args) -> CheckReport:
    art = Artifacts(base=args.base_path, region=args.region)
    report = CheckReport(
        name="verify_audit_trail",
        description=("Pre-run AD membership + target phase => required actions, diffed against "
                     "the audit log; plus run health from the structured log."),
        region=args.region,
    )

    export = art.load_export()
    settings = art.load_settings()
    groups = C.group_names(settings, args.region)
    if not groups:
        report.fail("audit.config", args.region, "no security_groups configured for this region")
        return report

    log_records = _load_log(report, art)
    run_id, window = _select_run(report, log_records, args.run_id)
    audit = _load_audit(report, art, window)
    rosters = _rosters_from_log(log_records, run_id)

    report.stats.update({
        "run_id verified": run_id or "(unknown)",
        "run window": f"{window[0].isoformat()} .. {window[1].isoformat()}" if window else "(all)",
        "audit records in window": len(audit),
        "log records for run": len([r for r in log_records if not run_id or r.get("run_id") == run_id]),
        "security groups": groups,
    })

    report.stats["pre-run AD state source"] = (
        "reconciler DEBUG rosters (authoritative)" if rosters
        else "export ad_member_of (fallback - run with --debug for the real rosters)")

    _check_audit_shape(report, audit, args.region)
    _check_targets(report, export, rosters)
    _check_actions(report, export, audit, groups, rosters)
    _check_run_health(report, log_records, run_id, audit)
    _check_bulk_approval(report, audit, art)
    return report


# ---------------------------------------------------------------------------

def _load_log(report: CheckReport, art: Artifacts) -> List[Dict[str, Any]]:
    try:
        records = art.load_log()
    except FileNotFoundError:
        report.skip("log.*", f"no main log found in {art.logs}")
        return []
    if not records:
        report.skip("log.*", "main log is empty")
    return records


def _load_audit(report: CheckReport, art: Artifacts, window) -> List[Dict[str, Any]]:
    try:
        records = art.load_audit()
    except FileNotFoundError:
        report.fail("audit.file", str(art.logs),
                    "no audit log found - every AD change this system makes is supposed to be "
                    "recorded there, so an absent file cannot be treated as 'no changes'")
        return []
    if window:
        start, end = window
        return [r for r in records
                if (ts := C.parse_ts(r.get("timestamp"))) and start <= ts <= end]
    return records


def _select_run(report: CheckReport, log_records: Sequence[Dict[str, Any]],
                wanted: Optional[str]) -> Tuple[Optional[str], Optional[Tuple]]:
    """Pick which run to verify and bound its time window.

    The audit log carries no run_id (one file per region per day, possibly
    several runs), so the window comes from the chosen run's own log records.
    """
    run_ids: List[str] = []
    for r in log_records:
        rid = r.get("run_id")
        if rid and rid not in run_ids:
            run_ids.append(rid)
    if len(run_ids) > 1:
        report.note(f"log contains {len(run_ids)} run(s) today: {run_ids}; "
                    f"verifying {'the requested' if wanted else 'the most recent'} one")
    run_id = wanted or (run_ids[-1] if run_ids else None)
    if wanted and wanted not in run_ids:
        report.fail("log.run_id", wanted, "no log records carry this run_id",
                    actual=run_ids)
        return wanted, None
    if not run_id:
        return None, None

    stamps = [ts for r in log_records if r.get("run_id") == run_id
              and (ts := C.parse_ts(r.get("timestamp")))]
    if not stamps:
        return run_id, None
    # A second of slack each way: audit lines are written from inside the same
    # phases, but the two files are flushed independently.
    return run_id, (min(stamps) - timedelta(seconds=1), max(stamps) + timedelta(seconds=1))


def _check_audit_shape(report: CheckReport, audit: Sequence[Dict[str, Any]], region: str) -> None:
    for record in audit:
        report.counted("audit.record_shape")
        action = record.get("action", "")
        subject = f"{record.get('dns_name', '?')} / {action or '(no action)'}"
        for field in ("timestamp", "action"):
            if not record.get(field):
                report.fail("audit.record_shape", subject, f"audit record is missing {field}")
        if action.startswith(tuple(ACTION_MAP)) and not record.get("dns_name"):
            report.fail("audit.record_shape", subject, "group-change record has no dns_name")
        if record.get("region") and record["region"] != region:
            report.fail("audit.record_shape", subject,
                        "audit record is tagged with a different region",
                        expected=region, actual=record.get("region"))
        if not record.get("reason"):
            report.warn("audit.record_shape", subject, "audit record carries no reason text")


def _classify(asset: Dict[str, Any]) -> str:
    if asset.get("is_server"):
        return "server"
    if asset.get("is_workstation"):
        return "workstation"
    return "unknown"


_LIST_LINE = re.compile(r"^(\w+)=(\[.*?\])\s+(\w+)=(\[.*\])$")


def _rosters_from_log(log_records, run_id):
    """The real pre-run group rosters, if the run was logged at DEBUG.

    QuarantineReconciler logs the exact sets it diffed - `current_q`/
    `current_pre_q` (AD ground truth as read that run) and `target_q`/
    `target_pre_q` (what it decided). Those are far better evidence than each
    computer's own memberOf: they are what the decision was actually made
    from. Absent (INFO-level run), the caller falls back to memberOf.
    """
    found = {}
    for record in log_records:
        if run_id and record.get("run_id") != run_id:
            continue
        m = _LIST_LINE.match(str(record.get("message", "")).strip())
        if not m:
            continue
        try:
            found[m.group(1)] = set(ast.literal_eval(m.group(2)))
            found[m.group(3)] = set(ast.literal_eval(m.group(4)))
        except (ValueError, SyntaxError):
            continue
    if {"current_q", "current_pre_q", "target_q", "target_pre_q"} <= set(found):
        return found
    return None


def _targets_from_export(export):
    """Recompute Phase 6's target sets from the export, resolving collisions
    the same way Pipeline._build_reconciliation_inputs does."""
    target_q, target_pre_q = set(), set()
    for host, records in C.index_export(export).items():
        phase = C.pick_winner(records).get("lifecycle_phase")
        if phase == QUARANTINE:
            target_q.add(host)
        elif phase == PRE_QUARANTINE:
            target_pre_q.add(host)
    return target_q, target_pre_q


def _check_targets(report, export, rosters):
    """The sets the reconciler diffed vs the same sets recomputed from the export.

    This is where a short-name collision resolved to the wrong asset, or a host
    dropped between evaluation and reconciliation, would show up.
    """
    if not rosters:
        report.skip("reconcile.target_sets",
                    "run was not logged at DEBUG, so the reconciler's own target sets "
                    "are not in the log to compare against")
        return
    mine_q, mine_pre_q = _targets_from_export(export)
    for label, mine, theirs in (("Quarantine", mine_q, rosters["target_q"]),
                                ("Pre-Quarantine", mine_pre_q, rosters["target_pre_q"])):
        report.counted("reconcile.target_sets")
        missing = sorted(mine - theirs)
        extra = sorted(theirs - mine)
        for host in missing:
            report.fail("reconcile.target_sets", host,
                        f"export says this host's target is {label}, but the reconciler's "
                        f"{label} target set did not contain it")
        for host in extra:
            report.fail("reconcile.target_sets", host,
                        f"reconciler targeted this host for {label}, but the export does not")


def _check_actions(report: CheckReport, export: Sequence[Dict[str, Any]],
                   audit: Sequence[Dict[str, Any]], groups: Dict[str, str],
                   rosters: Optional[Dict[str, Set[str]]]) -> None:
    q_groups = {groups.get("server", ""), groups.get("workstation", "")} - {""}
    pre_q_groups = {groups.get("pre_q_server", ""), groups.get("pre_q_workstation", "")} - {""}

    # What actually happened, keyed by (short name, tier, ADD/REMOVE).
    happened: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for record in audit:
        action = record.get("action", "")
        base, outcome = action, "EXECUTED"
        for suffix, label in (("_skipped_offline", "SKIPPED_OFFLINE"), ("_failed", "FAILED")):
            if action.endswith(suffix):
                base, outcome = action[: -len(suffix)], label
                break
        if base not in ACTION_MAP:
            continue
        tier, direction = ACTION_MAP[base]
        happened.setdefault((C.short(record.get("dns_name")), tier, direction), []).append(
            {"outcome": outcome, "record": record})

    by_short = C.index_export(export)
    in_scan = set(by_short)

    # ---- what SHOULD have happened -------------------------------------
    # Preferred source: the rosters the reconciler actually diffed. Fallback:
    # each computer's own memberOf as captured in Phase 2. The fallback is
    # reported at WARN rather than FAIL because memberOf is a second view of
    # the same fact and can legitimately be incomplete (an attribute the batch
    # query did not return), so a mismatch there is a lead, not a verdict -
    # verify_ad_parity settles it against live AD.
    required: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    if rosters:
        target_q, target_pre_q = _targets_from_export(export)
        for tier, current, target in (("QUARANTINE", rosters["current_q"], target_q),
                                      ("PRE_QUARANTINE", rosters["current_pre_q"], target_pre_q)):
            for host in sorted(target - current):
                required[(host, tier, "ADD")] = {"pre": "not a member", "target": tier}
            for host in sorted(current - target):
                required[(host, tier, "REMOVE")] = {"pre": "member", "target": "not " + tier}
        severity = report.fail
    else:
        for host, records in by_short.items():
            asset = C.pick_winner(records)
            member_of = set(asset.get("ad_member_of") or [])
            target = asset.get("lifecycle_phase")
            for tier, currently_in, target_phase in (
                ("QUARANTINE", bool(member_of & q_groups), QUARANTINE),
                ("PRE_QUARANTINE", bool(member_of & pre_q_groups), PRE_QUARANTINE),
            ):
                should_be_in = target == target_phase
                if should_be_in != currently_in:
                    required[(host, tier, "ADD" if should_be_in else "REMOVE")] = {
                        "pre": sorted(member_of), "target": target}
        severity = report.warn

    # ---- diff against the audit log ------------------------------------
    for key, context in sorted(required.items()):
        host, tier, direction = key
        report.counted("audit.expected_actions")
        entries = happened.get(key)
        display = _display_name(by_short.get(host), host)
        if not entries:
            severity("audit.expected_actions", display,
                     f"{direction} {tier} was required this run but no audit record exists",
                     expected=f"{direction} {tier}", actual="nothing in the audit log",
                     pre_run_state=context["pre"], target=context["target"])
            continue
        for entry in entries:
            record = entry["record"]
            if entry["outcome"] == "FAILED":
                report.fail("audit.action_outcome", display,
                            f"{direction} {tier} is recorded as FAILED - this host is not in its "
                            "target state and the run should have exited non-zero",
                            actual=record.get("reason"))
            elif entry["outcome"] == "SKIPPED_OFFLINE":
                if (direction, tier) != ("REMOVE", "QUARANTINE"):
                    report.warn("audit.action_outcome", display,
                                f"{direction} {tier} was skipped as offline, but only a Quarantine "
                                "REMOVE is supposed to require the host to answer online",
                                actual=record.get("action"))
                else:
                    report.info("audit.offline_skip", display,
                                "release deferred because the host did not answer online (S-02) - "
                                "it stays in the group until a future run reaches it")

    # ---- anything in the audit log that nothing accounts for -----------
    for key, entries in sorted(happened.items()):
        host, tier, direction = key
        if key in required:
            continue
        report.counted("audit.unexpected_actions")
        record = entries[0]["record"]
        display = _display_name(by_short.get(host), host)
        if host not in in_scan and direction == "REMOVE":
            report.info("audit.ghost_host", display,
                        f"{direction} {tier} for a host absent from this run's Tenable data - a "
                        "ghost-host release, which is what diffing against AD rosters exists for",
                        outcome=entries[0]["outcome"])
        else:
            report.fail("audit.unexpected_actions", display,
                        f"{direction} {tier} happened, but this run's data called for no such "
                        "action on this host",
                        expected="no action",
                        actual=f"{direction} {tier} ({entries[0]['outcome']})",
                        in_this_run=host in in_scan,
                        target_phase=(C.pick_winner(by_short[host]).get("lifecycle_phase")
                                      if host in in_scan else "(not in export)"))

    # ---- group naming sanity -------------------------------------------
    for record in audit:
        group = record.get("group") or record.get("group_name")
        if not group:
            continue
        report.counted("audit.action_group")
        if group not in (q_groups | pre_q_groups):
            report.fail("audit.action_group", record.get("dns_name", "?"),
                        "audit record names a group that is not one of this region's four "
                        "configured quarantine groups",
                        expected=sorted(q_groups | pre_q_groups), actual=group)


def _display_name(records, host: str) -> str:
    if records:
        return C.pick_winner(records).get("dns_name") or host
    return host


X1_SIGNAL_EVENTS = frozenset({"x1_cap_tripped", "x1_cap_effect"})


def _check_run_health(report: CheckReport, log_records: Sequence[Dict[str, Any]],
                      run_id: Optional[str], audit: Sequence[Dict[str, Any]]) -> None:
    if not log_records:
        return
    run = [r for r in log_records if not run_id or r.get("run_id") == run_id]

    entered = {r.get("message", "")[len("ENTER "):] for r in run
               if str(r.get("message", "")).startswith("ENTER ")}
    exited = {r.get("message", "").split(" (")[0][len("EXIT "):] for r in run
              if str(r.get("message", "")).startswith("EXIT ")}
    for phase in PHASES:
        report.counted("log.phases")
        if phase not in entered:
            report.fail("log.phases", phase, "phase was never entered in this run")
        elif phase not in exited:
            report.fail("log.phases", phase,
                        "phase was entered but never exited - the run died inside it")

    # The X1 trip signal is a deliberate ERROR/WARNING about an operational event, not a run failure.
    run = [r for r in run if (r.get("data") or {}).get("event") not in X1_SIGNAL_EVENTS]
    errors = [r for r in run if r.get("level") in ("ERROR", "CRITICAL")]
    degraded = [r for r in run if "completed DEGRADED" in str(r.get("message", ""))]
    report.stats["ERROR/CRITICAL log records"] = len(errors)
    report.stats["run degraded"] = bool(degraded)

    if degraded:
        data = degraded[-1].get("data") or {}
        report.fail("log.degradation", run_id or "(run)",
                    "the run completed DEGRADED - some work did not succeed and main.py "
                    "exited non-zero; the region is not fully in its target state",
                    actual=data.get("degradations") or degraded[-1].get("message"))
    for record in errors:
        if "completed DEGRADED" in str(record.get("message", "")):
            continue
        report.warn("log.errors", record.get("location", "?"),
                    str(record.get("message", ""))[:300], phase=record.get("phase"),
                    level=record.get("level"))

    # An ERROR-level line with no degradation is worth a look: either the error
    # was benign (and should not be ERROR) or it went unrecorded.
    if errors and not degraded:
        report.warn("log.errors", run_id or "(run)",
                    f"{len(errors)} ERROR/CRITICAL line(s) but the run did not mark itself "
                    "degraded - check whether that failure should have")

    # evaluate_asset runs twice per asset per run, so count distinct hosts.
    unknown_os = sorted({(r.get("data") or {}).get("dns_name") for r in run
                         if (r.get("data") or {}).get("exemption_type") == "Unknown OS"})
    if unknown_os:
        report.warn("log.unknown_os", run_id or "(run)",
                    f"{len(unknown_os)} host(s) hit the A1 'Unknown OS' scope gate - these are "
                    "in AD with an empty operatingSystem, so any existing quarantine membership "
                    "gets reconciled away; confirm each is genuinely not a Windows host",
                    actual=unknown_os[:20])

    # Stage X1 emits two kinds of line: apply_safety_thresholds' per-vuln
    # revocation, which carries plugin_id, and evaluate_asset's per-asset
    # tagging, which does not. Mixing them put a None into the set and
    # sorted() then raised on None < str, crashing the whole tool.
    capped = [r for r in run if (r.get("data") or {}).get("exemption_stage") == "X1"]
    if capped:
        plugins = sorted({p for r in capped
                          if (p := (r.get("data") or {}).get("plugin_id")) is not None})
        report.warn("log.safety_cap", run_id or "(run)",
                    f"the X1 mass-action cap fired for plugin(s) {plugins} - every host driven "
                    "by them was suppressed from Quarantine this run",
                    actual=len(capped))


def _check_bulk_approval(report: CheckReport, audit: Sequence[Dict[str, Any]],
                         art: Artifacts) -> None:
    authorized = [r for r in audit if r.get("action") == "bulk_approval_authorized"]
    promoted = [r for r in audit if r.get("action") == "bulk_approval_promoted"]
    if not authorized and not promoted:
        return
    report.stats["bulk approval this run"] = True
    for record in authorized:
        report.counted("audit.bulk_approval")
        confirmed = str(record.get("flag_reset_confirmed")).lower()
        if confirmed != "true":
            report.fail("audit.bulk_approval", art.region,
                        "approve_pending was detected but the flag reset could not be confirmed - "
                        "promotion was skipped this run to avoid consuming the authorization twice",
                        actual=record.get("flag_reset_confirmed"))
    for record in promoted:
        report.info("audit.bulk_approval", art.region,
                    f"bulk approval promoted {record.get('count')} approval(s) from the snapshot")
    settings = art.load_settings()
    still_set = (settings.get("authorization", {}).get(art.region, {}) or {}).get("approve_pending")
    if still_set:
        report.fail("audit.bulk_approval", art.region,
                    "approve_pending is still true in settings.toml after a run that consumed it "
                    "- the next run would promote everything again",
                    actual=still_set)


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--run-id", help="Verify a specific run_id (default: the most recent in the log)")
    args = p.parse_args(argv)
    return C.finish([build_report(args)], args)


if __name__ == "__main__":
    raise SystemExit(main())
