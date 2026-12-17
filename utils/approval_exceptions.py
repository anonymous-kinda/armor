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

Badges (shown and counted, never make an exception):
  B-FINDING-AGE    This finding is older than --stale-days though its record is fresh (the check
                   may not have run on the last scan, for example an uncredentialed one).
  B-REPLACED       A partner record supersession would retire exists, but the key does not rest
                   on it alone.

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
APPROVABLE_PHASE = "QUARANTINE"   # promote_to_approvals skips any other snapshot phase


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


def _is_windows(text: Any) -> bool:
    return "windows" in str(text or "").lower()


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
    if retiring:
        holders_live = [r for r in live if _has_plugin(r, plugin)]
        if not holders_live and any(_has_plugin(r, plugin) for r in retiring):
            reasons.append("X-STALE-IDENTITY")
        else:
            badges.append("B-REPLACED")

    # Age: every live record that carries this plugin. Held wins: one stale record is enough.
    holders = [r for r in live if _has_plugin(r, plugin)] or live
    ages = [_record_last_seen_days(r, at) for r in holders]
    known = [a for a in ages if a is not None]
    evidence["record_last_seen_days"] = max(known) if known else None
    if any(a is None or a > stale_days for a in ages):
        reasons.append("X-AGE")
    finding_ages = [d for d in (_finding_last_seen_days(r, plugin, at) for r in holders) if d is not None]
    evidence["finding_last_seen_days"] = max(finding_ages) if finding_ages else None
    if "X-AGE" not in reasons and finding_ages and max(finding_ages) > stale_days:
        badges.append("B-FINDING-AGE")

    if any(r.get("tenable_operating_system") and not _is_windows(r.get("tenable_operating_system"))
           and _is_windows(r.get("ad_operating_system")) for r in records):
        reasons.append("X-OS")

    order = ["X-NO-RECORD", "X-AGE", "X-STALE-IDENTITY", "X-DUPLICATE", "X-COLLISION", "X-OS"]
    return {"reasons": sorted(reasons, key=order.index), "badges": badges, "evidence": evidence}


def build_report(state: Dict[str, Any], export: Sequence[Dict[str, Any]],
                 stale_days: int = DEFAULT_STALE_DAYS) -> Dict[str, Any]:
    snapshot = state.get("snapshot") or {}
    at = C.parse_ts(snapshot.get("timestamp")) or C.run_timestamp(export, state)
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
    state = json.loads(state_path.read_text(encoding="utf-8"))
    report = build_report(state, C.load_ndjson(export_path), stale_days=args.stale_days)
    print(render(report, args.summary_only))
    if args.json:
        Path(args.json).write_text(json.dumps(
            report if not args.summary_only else {"summary": report["summary"]}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
