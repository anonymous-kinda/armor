#!/usr/bin/env python3
"""
Which findings on the approval list does the evidence agree on, and which does it not?

    python utils/approval_exceptions.py --region ENT --data /scratch/armor-copy/data
    python utils/approval_exceptions.py --region ENT --data /scratch/armor-copy/data --summary-only
    python utils/approval_exceptions.py --region ENT --data /scratch/armor-copy/data --json exceptions.json

Run it against a COPY of `data/` before setting `approve_pending`. It reads two files, the
state file (`quarantine_state_<REGION>.json`, its snapshot's `pending_approval` bucket: what
`approve_pending` would promote) and the risk export (`risk_exposure_<REGION>.jsonl`, the same
run's full Tenable picture), and sorts every approval key (`short_name:plugin_id`, the identity
`ApprovalStore` uses) into:

  clear      the evidence for it agrees with itself
  exception  some piece of evidence disagrees; the design would hold it for a person

It changes nothing. `approve_pending` is all or nothing, so this cannot leave a key out; it tells
the person whether this is a week to approve, and what to raise with the Tenable owners.
Design: armor-iii `docs/design/exception-based-approvals.md`, section 8 step 0. Whether any of
this ever gates an approval is the owner's decision, not this tool's.

READ-ONLY by construction: it imports nothing from `src/`, opens no Tenable or AD connection, and
writes nothing except the --json file it is asked for (a test pins all three).

Reasons (an exception carries one or more):
  X-AGE            Every Tenable record behind the key is considered; one whose NEWEST last-seen
                   (across all its findings, not just this one) is older than --stale-days, or
                   that has no last-seen at all, makes the key an exception. Age alone is an
                   assumption (it cannot tell a retired machine from an unscanned one); it is the
                   interim the design names until the four-state classifier exists.
  X-STALE-IDENTITY The plugin is held only by a Tenable record that supersession would retire
                   (`would_supersede_identities` on a partner; supersession is report-only here),
                   so approving would quarantine on a record the machine has moved on from.
  X-DUPLICATE      More than one Tenable record for the name in one domain, and supersession
                   could not prove one replaced the other. Production cannot tell a declined
                   supersession (Disagree) from two live agents (overlap) from the export alone.
  X-COLLISION      Records for the name in different DNS domains: probably two machines.
  X-OS             Tenable's own scan says non-Windows while AD says Windows (a reused name?).
  X-NO-RECORD      The key is listed but the export has no record for the host.
  X-NO-FINDING     The export has records for the host, but none carries this plugin, so nothing
                   in the export says the key is still true.
  X-UNLISTED       The export carries the finding but did not mark it as listed for approval
                   (`in_snapshot` on the finding, `pending_approval` in the record's
                   `snapshot_buckets`), so the export and the list disagree about this key.

X-DUPLICATE, X-STALE-IDENTITY, X-NO-RECORD, X-NO-FINDING and X-UNLISTED are report-only codes outside the
design's section 4 catalog. They lean toward exception on purpose; once supersession records its
decline reasons, X-DUPLICATE maps to X-DISAGREE or the B-OVERLAP badge.

Badges (shown and counted, never make an exception):
  B-FINDING-AGE    This finding is older than --stale-days though its record is fresh (the check
                   may not have run on the last scan, for example an uncredentialed one).
  B-REPLACED       A partner record supersession would retire exists, but the key does not rest
                   on it alone.
  B-OS-AMBIGUOUS   Tenable's OS fingerprint holds several guesses (one per line), so it is not
                   read as a disagreement with AD.

The tool refuses (exit 2) rather than report on mismatched inputs: a state file with no snapshot,
an export line with no run_timestamp, export lines from two runs, an export whose run did not
start within MAX_RUN_GAP_HOURS before the snapshot, an empty export beside a non-empty list, an
export that carries pending keys' findings but lists none of them (the same run's snapshot stamps `in_snapshot` on each
listed finding, so an export from another run lists none of them, whatever its clock says), or an
input that does not parse. A report built from two different runs would be silently wrong.
Known residual: the snapshot carries no run id, so if two runs fall within MAX_RUN_GAP_HOURS and
the second stops between Phase 4 and Phase 7, keys listed by both runs are judged on the first
run's export (at most that many hours old); keys new to the second run still get X-UNLISTED.

Age is measured at the snapshot's own timestamp, not at "now", so re-running the report later
gives the same answer.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C

DEFAULT_STALE_DAYS = 30
MAX_RUN_GAP_HOURS = 12            # export run start to snapshot; daily runs are 24 h apart
APPROVABLE_PHASE = "QUARANTINE"   # promote_to_approvals skips any other snapshot phase


class InputMismatch(Exception):
    """The inputs cannot be reported on together; main() exits 2."""


def _domain(dns_name: str) -> str:
    parts = (dns_name or "").lower().split(".", 1)
    return parts[1] if len(parts) == 2 else ""


def _days(at: datetime, value: Any) -> Optional[int]:
    ts = C.parse_ts(value)
    return C.days_between(at, ts) if ts else None


def _record_last_seen_days(record: Dict[str, Any], at: datetime) -> Optional[int]:
    """Days since the record's NEWEST last-seen, across all its findings. None = none known."""
    days = [d for d in (_days(at, v.get("last_seen")) for v in C.iter_vulns(record)) if d is not None]
    return min(days) if days else None


def _has_plugin(record: Dict[str, Any], plugin: str) -> bool:
    return any(str(v.get("plugin_id")) == plugin for v in C.iter_vulns(record))


def _finding_last_seen_days(record: Dict[str, Any], plugin: str, at: datetime) -> Optional[int]:
    for v in C.iter_vulns(record):
        if str(v.get("plugin_id")) == plugin:
            return _days(at, v.get("last_seen"))
    return None


def _listed(record: Dict[str, Any], plugin: str) -> bool:
    """The same run's snapshot put this record's finding for `plugin` in pending_approval."""
    return "pending_approval" in (record.get("snapshot_buckets") or []) and any(
        str(v.get("plugin_id")) == plugin and v.get("in_snapshot") is True for v in C.iter_vulns(record))


def _is_windows(text: Any) -> bool:
    return "windows" in str(text or "").lower()


def _os_guesses(text: Any) -> List[str]:
    return [line.strip() for line in str(text or "").splitlines() if line.strip()]


def _classify(host: str, plugin: str, records: List[Dict[str, Any]], at: datetime,
              stale_days: int) -> Dict[str, Any]:
    reasons: List[str] = []
    badges: List[str] = []
    evidence: Dict[str, Any] = {"records": len(records), "record_last_seen_days": None,
                                "finding_last_seen_days": None, "domains": [], "uuids": []}
    if not records:
        return {"reasons": ["X-NO-RECORD"], "badges": [], "evidence": evidence}

    evidence["uuids"] = sorted(str(r.get("uuid", "")) for r in records)
    domains = sorted({_domain(r.get("dns_name", "")) for r in records} - {""})
    evidence["domains"] = domains
    retired = {str(i.get("uuid")) for r in records for i in (r.get("would_supersede_identities") or [])}
    live = [r for r in records if str(r.get("uuid", "")) not in retired]
    retiring = [r for r in records if str(r.get("uuid", "")) in retired]

    if len(domains) > 1:
        reasons.append("X-COLLISION")
    elif len(live) > 1:
        reasons.append("X-DUPLICATE")
    holders = [r for r in live if _has_plugin(r, plugin)]
    if not holders and not any(_has_plugin(r, plugin) for r in retiring):
        reasons.append("X-NO-FINDING")
    elif retiring:
        if not holders:
            reasons.append("X-STALE-IDENTITY")
        else:
            badges.append("B-REPLACED")

    # Age: every live record that carries this plugin. Held wins: one stale record is enough.
    ages = [_record_last_seen_days(r, at) for r in holders]
    known = [a for a in ages if a is not None]
    evidence["record_last_seen_days"] = max(known) if known else None
    if any(a is None or a > stale_days for a in ages):
        reasons.append("X-AGE")
    finding_ages = [d for d in (_finding_last_seen_days(r, plugin, at) for r in holders) if d is not None]
    evidence["finding_last_seen_days"] = max(finding_ages) if finding_ages else None
    if "X-AGE" not in reasons and finding_ages and max(finding_ages) > stale_days:
        badges.append("B-FINDING-AGE")

    for r in records:
        guesses = _os_guesses(r.get("tenable_operating_system"))
        if not guesses or not _is_windows(r.get("ad_operating_system")):
            continue
        if len(guesses) > 1:
            if "B-OS-AMBIGUOUS" not in badges:
                badges.append("B-OS-AMBIGUOUS")
        elif not _is_windows(guesses[0]) and "X-OS" not in reasons:
            reasons.append("X-OS")

    if "X-NO-FINDING" not in reasons and not any(_listed(r, plugin) for r in records):
        reasons.append("X-UNLISTED")

    order = ["X-NO-RECORD", "X-NO-FINDING", "X-UNLISTED", "X-AGE", "X-STALE-IDENTITY", "X-DUPLICATE", "X-COLLISION", "X-OS"]
    return {"reasons": sorted(reasons, key=order.index), "badges": badges, "evidence": evidence}


def build_report(state: Dict[str, Any], export: Sequence[Dict[str, Any]],
                 stale_days: int = DEFAULT_STALE_DAYS) -> Dict[str, Any]:
    snapshot = state.get("snapshot")
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("status"), dict):
        raise InputMismatch("the state file has no snapshot with a status block")
    at = C.parse_ts(snapshot.get("timestamp"))
    if at is None:
        raise InputMismatch("the snapshot has no timestamp")
    run_stamps = {str(line.get("run_timestamp") or "") for line in export}
    if "" in run_stamps:
        raise InputMismatch("an export line has no run_timestamp")
    if len(run_stamps) > 1:
        raise InputMismatch(f"export lines come from {len(run_stamps)} runs")
    export_run = next(iter(run_stamps), "")
    if export_run:
        run_at = C.parse_ts(export_run)
        if run_at is None or run_at > at or (at - run_at).total_seconds() > MAX_RUN_GAP_HOURS * 3600:
            raise InputMismatch(f"export run {export_run} is not the run of snapshot {snapshot.get('timestamp')}")
    by_host = C.index_export(export)

    keys: Dict[str, Dict[str, Any]] = {}
    skipped = 0
    for rec in (snapshot.get("status") or {}).get("pending_approval") or []:
        host = C.short(rec.get("dns_name"))
        for v in rec.get("vulnerabilities") or []:
            if v.get("phase") != APPROVABLE_PHASE:
                skipped += 1
                continue
            plugin = str(v.get("plugin_id"))
            keys.setdefault(f"{host}:{plugin}", {"host": host, "plugin_id": plugin,
                                                   "severity": v.get("severity", "")})

    if keys and not export:
        raise InputMismatch("the export is empty but the approval list is not")
    carried = [(k, r) for k in keys.values() for r in by_host.get(k["host"], []) if _has_plugin(r, k["plugin_id"])]
    if carried and not any(_listed(r, k["plugin_id"]) for k, r in carried):
        raise InputMismatch("the export lists none of the pending keys: it is not the snapshot's run")

    items = []
    for key in sorted(keys):
        k = keys[key]
        c = _classify(k["host"], k["plugin_id"], by_host.get(k["host"], []), at, stale_days)
        items.append({"key": key, **k, "class": "exception" if c["reasons"] else "clear", **c})

    exceptions = [i for i in items if i["class"] == "exception"]
    by_reason = Counter(r for i in exceptions for r in i["reasons"])
    by_badge = Counter(b for i in items for b in i["badges"])
    summary = {
        "snapshot_timestamp": snapshot.get("timestamp", ""),
        "export_run_timestamp": export_run,
        "stale_days": stale_days,
        "keys": len(items),
        "hosts": len({i["host"] for i in items}),
        "clear": len(items) - len(exceptions),
        "exception": len(exceptions),
        "exception_hosts": len({i["host"] for i in exceptions}),
        "exception_ratio": round(len(exceptions) / len(items), 4) if items else 0.0,
        "by_reason": dict(sorted(by_reason.items())),
        "by_badge": dict(sorted(by_badge.items())),
        "skipped_not_quarantine_phase": skipped,
    }
    return {"summary": summary, "items": items}


def render(report: Dict[str, Any], summary_only: bool = False) -> str:
    s = report["summary"]
    out = ["", "=" * 78, "APPROVAL LIST: CLEAR vs EXCEPTION (read-only; nothing was approved or changed)",
           "=" * 78,
           f"snapshot                          : {s['snapshot_timestamp'] or '(no timestamp)'}",
           f"export run started                : {s['export_run_timestamp'] or '(empty export)'}",
           f"approval keys on the list         : {s['keys']} on {s['hosts']} hosts",
           f"clear                             : {s['clear']}",
           f"exception (would be held)         : {s['exception']} on {s['exception_hosts']} hosts"
           f" ({s['exception_ratio']:.0%} of the list)",
           f"stale threshold (days)            : {s['stale_days']}",
           f"listed findings not at Quarantine : {s['skipped_not_quarantine_phase']} (approve_pending skips these too)",
           "", "Exceptions per reason (a key can carry several):"]
    out.append(C.table(["reason", "keys"], sorted(s["by_reason"].items())) if s["by_reason"] else "  none")
    if s["by_badge"]:
        out += ["", "Badges (shown, never held):", C.table(["badge", "keys"], sorted(s["by_badge"].items()))]
    if s["by_reason"]:
        top = max(s["by_reason"].items(), key=lambda kv: kv[1])[0]
        out += ["", f"Most common reason: {top}."]
        if top == "X-AGE":
            out.append("Many stale records usually means a scan-coverage problem for the Tenable owners,"
                       " not hosts to review one by one.")
    if not summary_only:
        rows = []
        for i in report["items"]:
            if i["class"] != "exception":
                continue
            e = i["evidence"]
            rows.append((i["host"], i["plugin_id"], i["severity"], ",".join(i["reasons"]),
                         e["record_last_seen_days"] if e["record_last_seen_days"] is not None else "-",
                         e["records"], ",".join(e["domains"]) or "-", ",".join(i["badges"]) or "-"))
        out += ["", "Exceptions:", C.table(
            ["host", "plugin", "severity", "reasons", "record_last_seen_days", "records", "domains", "badges"],
            rows) if rows else "  none"]
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--region", required=True, choices=C.REGIONS)
    p.add_argument("--data", required=True, type=Path,
                   help="A COPY of the data/ folder (holds quarantine_state_<REGION>.json and risk_exposure_<REGION>.jsonl)")
    p.add_argument("--stale-days", type=int, default=DEFAULT_STALE_DAYS)
    p.add_argument("--summary-only", action="store_true", help="Counts only; no host names in the output")
    p.add_argument("--json", help="Write the full report here (the only file this tool writes)")
    args = p.parse_args(argv)

    art = C.Artifacts(base=args.data.parent, region=args.region)
    state_path = args.data / art.state_path.name
    export_path = args.data / art.export_path.name
    missing = [str(x) for x in (state_path, export_path) if not x.exists()]
    if missing:
        print("not found: " + ", ".join(missing), file=sys.stderr)
        return 2
    out_path = Path(args.json).resolve() if args.json else None
    data_dir = args.data.resolve()
    if out_path is not None and (out_path == data_dir or data_dir in out_path.parents):
        print(f"--json may not point into the data folder: {out_path}", file=sys.stderr)
        return 2
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        report = build_report(state, C.load_ndjson(export_path), stale_days=args.stale_days)
    except (InputMismatch, ValueError) as exc:   # json.JSONDecodeError is a ValueError
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(render(report, args.summary_only))
    if out_path is not None:
        out_path.write_text(json.dumps(
            report if not args.summary_only else {"summary": report["summary"]}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
