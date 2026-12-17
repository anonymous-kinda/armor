#!/usr/bin/env python3
"""
Why would each quarantined host be released - or not?

    python utils/preview_run.py --region ENT --assume-online --sandbox /scratch/preview
    python utils/release_blockers.py --region ENT --sandbox /scratch/preview
    python utils/release_blockers.py --region ENT --sandbox /scratch/preview --summary-only
    python utils/release_blockers.py --region ENT --sandbox /scratch/preview \\
        --prior-audit logs/audit_ENT_20261216.jsonl --json blockers.json

Reads what a kept preview sandbox holds (the export and the audit log of the
preview run, and the sandbox copy of settings.toml) and lists every host that is
in a quarantine or pre-quarantine group at the START of that run, with the one
reason it would or would not leave, a list of secondary flags, and the evidence
(how many findings hold it, how old, how recently Tenable last saw them). A
count per reason closes the report.

READ-ONLY by construction: it never imports the pipeline package, opens no Tenable or AD
connection, and writes nothing except the --json file it is asked for. Like the
other utils/ tools it re-derives from artifacts rather than from engine objects.

How membership BEFORE the run is recovered: the export's `ad_current_groups` is
the END state (successful adds/removes folded in - and in a preview every
intercepted write "succeeds"), so BEFORE = END + groups with an executed REMOVE
- groups with an executed ADD, read from each host's `reconciliation_actions`.
Hosts that left Tenable entirely ("ghost hosts") have no export line; they are
recovered from the sandbox audit log instead. A successful or offline-skipped
release record names only the tier in its action (`released`/`released_pre_q`);
failed and verified-already-absent records also carry `group_name`. A ghost whose REMOVE was dropped for NO GROUP CONFIGURED leaves no
audit record and is NOT listed. preview_run clears a reused sandbox's earlier
audit and export files, so the log holds one run.

Reasons, one per host:
  would_release          REMOVE would run and the host's target is Compliant
  tier_change            REMOVE would run, but the target is still Pre-Q/Quarantine
  blocked_offline        Quarantine REMOVE skipped: host did not answer
  blocked_ad_error       group or computer DN could not be resolved / AD refused
  blocked_no_group_config  no group configured for the REMOVE
  unclear_group_filing   only from code that picks a REMOVE's group by the host's
                         TYPE (unmodified armor main). The reconciler on this branch
                         is roster-driven - one REMOVE per group whose roster holds
                         the host (_build_removes) - so its exports do not produce
                         this reason. It means: an executed REMOVE of one group of a
                         tier, while END still holds the OTHER group of that tier and
                         no REMOVE of it was planned. Two causes look identical: the
                         host is filed only in the other group (real AD refuses,
                         0x80072035, host stays), or it is in BOTH (the remove works,
                         the host stays in the other). `groups_before_possible` lists
                         both. Either way it is not a clean release. A preview cannot
                         show the first: it intercepts the write and reports success.
  stays_open_findings    in Quarantine and still has findings at Quarantine phase
  stays_pending_approval in Pre-Q, overdue, waiting for a human approval
  stays_aging            in Pre-Q, findings still ageing
  stays_safety_cap       in Pre-Q because of the mass-action cap
  stays_exempt           in Pre-Q because of OU / min-age / VIP
  stays_unexplained      in a group, no REMOVE planned, and the phase does not
                         justify it - the one to investigate first

"Stale or unscanned?" is not decided here. Each driver set carries `freshness`:
fresh (some finding seen within --stale-days), stale (every known last-seen is
older), unknown (Tenable reported no last-seen). That is evidence, not a verdict.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C

DEFAULT_STALE_DAYS = 30
SUPPRESSIONS_THAT_DRIVE_NOTHING = {"ETP Exemption", "Global Plugin Exemption"}
Q_KEYS = ("workstation", "server")
PREQ_KEYS = ("pre_q_workstation", "pre_q_server")

_ACTION = re.compile(r"^(ADD|REMOVE)\s+(?P<group>.+?):\s+(?P<outcome>EXECUTED|SKIPPED_OFFLINE|FAILED)(?:\s+\(.*\))?$")
_ACTION_DROPPED = re.compile(r"^(ADD|REMOVE)\s+.+:\s+NO GROUP CONFIGURED$")
_AUDIT = re.compile(r"^(released|released_pre_q)(_skipped_offline|_failed)?$")

# When one host has several planned REMOVEs, the most blocking one is its reason.
_REMOVE_PRECEDENCE = ["blocked_ad_error", "blocked_no_group_config", "unclear_group_filing", "blocked_offline",
                      "tier_change", "would_release"]


def _parse_actions(actions: Iterable[str]) -> List[Dict[str, str]]:
    out = []
    for text in actions or []:
        m = _ACTION.match(text.strip())
        if m:
            out.append({"verb": text.split()[0], "group": m.group("group"), "outcome": m.group("outcome")})
        elif _ACTION_DROPPED.match(text.strip()):
            out.append({"verb": text.split()[0], "group": "", "outcome": "NO_GROUP_CONFIG"})
    return out


def _tier_of(group: str, names: Dict[str, str]) -> str:
    if group in {names.get(k, k) for k in Q_KEYS}:
        return "Q"
    if group in {names.get(k, k) for k in PREQ_KEYS}:
        return "PQ"
    return ""


def _before_groups(winner: Dict[str, Any], actions: List[Dict[str, str]],
                   names: Dict[str, str]) -> "tuple[List[str], List[str]]":
    """(groups the host was in when the run started, REMOVEs whose group is ambiguous).

    `ad_current_groups` is the END state: Pipeline folds a REMOVE in only if the
    group was actually in the host's membership. An executed REMOVE of group G
    therefore puts G back into BEFORE - except in one shape: END still holds the
    other group of G's tier and NO REMOVE of that group was planned. A roster-driven
    reconciler (this branch) never leaves that shape, because it plans a REMOVE for
    every group of the tier whose roster holds the host. Code that picks the group
    by host TYPE does: the host was filed only in the other group (the REMOVE is a
    no-op in the preview, 0x80072035 in real AD) or in both (the REMOVE worked). G is
    then returned as ambiguous, not added to BEFORE.
    """
    end = list(winner.get("ad_current_groups") or [])
    groups = list(end)
    removed = {a["group"] for a in actions if a["verb"] == "REMOVE" and a["group"]}
    ambiguous: List[str] = []
    for a in actions:
        if not a["group"]:
            continue
        if a["outcome"] != "EXECUTED":
            continue
        if a["verb"] == "REMOVE" and a["group"] not in groups:
            tier = _tier_of(a["group"], names)
            unplanned_sibling = [g for g in end if g != a["group"] and tier
                                 and _tier_of(g, names) == tier and g not in removed]
            if unplanned_sibling:
                ambiguous.append(a["group"])
            else:
                groups.append(a["group"])
        elif a["verb"] == "ADD" and a["group"] in groups:
            groups.remove(a["group"])
    return groups, ambiguous


def _evidence(records: List[Dict[str, Any]], stale_days: int) -> Dict[str, Any]:
    drivers = [v for r in records for v in (r.get("vulnerabilities") or [])
               if v.get("lifecycle_phase") in ("Quarantine", "PreQuarantine")
               and (v.get("suppression_reason") or "") not in SUPPRESSIONS_THAT_DRIVE_NOTHING]
    seen = [v["days_since_last_seen"] for v in drivers if v.get("days_since_last_seen") is not None]
    if not seen:
        fresh = "unknown"
    elif min(seen) <= stale_days:
        fresh = "fresh"
    else:
        fresh = "stale"
    return {
        "findings": len(drivers),
        "oldest_age_days": max((v.get("age_in_days") or 0 for v in drivers), default=None),
        "last_seen_days_min": min(seen) if seen else None,
        "last_seen_days_max": max(seen) if seen else None,
        "freshness": fresh if drivers else "none",
    }


def _stays_reason(winner: Dict[str, Any], groups: List[str], names: Dict[str, str]) -> str:
    phase = winner.get("lifecycle_phase")
    in_q = bool(set(groups) & {names.get(k, k) for k in Q_KEYS})
    in_pq = bool(set(groups) & {names.get(k, k) for k in PREQ_KEYS})
    if phase == "Quarantine" and in_q and not in_pq:
        return "stays_open_findings"
    if phase == "PreQuarantine" and in_pq and not in_q:
        why = winner.get("pre_quarantine_reason") or ""
        if "Quarantine Guard" in why:
            return "stays_unexplained"
        if "Unapproved Q Vuln" in why:
            return "stays_pending_approval"
        if "Max Systems Per Plugin" in why:
            return "stays_safety_cap"
        if why == "Pre-Q Vuln":
            return "stays_aging"
        if winner.get("exemption_categories") or why:
            return "stays_exempt"
    return "stays_unexplained"


def _group_flags(groups: List[str], names: Dict[str, str], asset_type: str) -> List[str]:
    flags = []
    q = {names.get(k, k) for k in Q_KEYS}
    pq = {names.get(k, k) for k in PREQ_KEYS}
    if set(groups) & q and set(groups) & pq:
        flags.append("in_both_tiers")
    if len(set(groups) & q) > 1 or len(set(groups) & pq) > 1:
        flags.append("in_both_types_of_one_tier")
    server_groups = {names.get("server", "server"), names.get("pre_q_server", "pre_q_server")}
    ws_groups = {names.get("workstation", "workstation"), names.get("pre_q_workstation", "pre_q_workstation")}
    if asset_type == "workstation" and set(groups) & server_groups:
        flags.append("wrong_group_type")
    if asset_type == "server" and set(groups) & ws_groups:
        flags.append("wrong_group_type")
    return flags


def build_report(export: List[Dict[str, Any]], audit: List[Dict[str, Any]], names: Dict[str, str],
                 stale_days: int = DEFAULT_STALE_DAYS,
                 prior_audit: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    prior: Counter = Counter()
    for rec in prior_audit or []:
        m = _AUDIT.match(str(rec.get("action", "")))
        if m and m.group(2) == "_failed":
            prior[C.short(rec.get("dns_name"))] += 1

    index = C.index_export(export)
    hosts: List[Dict[str, Any]] = []
    planned_adds = 0

    for key, records in index.items():
        winner = C.pick_winner(records)
        actions = _parse_actions(winner.get("reconciliation_actions"))
        before, wrong = _before_groups(winner, actions, names)
        if not before:
            if any(a["verb"] == "ADD" for a in actions):
                planned_adds += 1
            continue
        removes = [a for a in actions if a["verb"] == "REMOVE"]
        flags = _group_flags(before, names, winner.get("asset_type", ""))
        if len(records) > 1:
            flags.append("duplicate_identity")
        if winner.get("is_online") is False:
            flags.append("host_offline")
        if prior.get(key):
            flags.append("prior_remove_failed")

        if removes:
            kinds = []
            for r in removes:
                if r["group"] in wrong:
                    kinds.append("unclear_group_filing")
                elif r["outcome"] == "SKIPPED_OFFLINE":
                    kinds.append("blocked_offline")
                elif r["outcome"] == "FAILED":
                    kinds.append("blocked_ad_error")
                elif r["outcome"] == "NO_GROUP_CONFIG":
                    kinds.append("blocked_no_group_config")
                else:
                    kinds.append("would_release" if winner.get("lifecycle_phase") in ("Compliant", "Resolved")
                                 else "tier_change")
            reason = next(k for k in _REMOVE_PRECEDENCE if k in kinds)
            if reason in ("tier_change", "would_release") and len(set(kinds)) > 1:
                flags.append("partial_release")
        else:
            reason = _stays_reason(winner, before, names)

        hosts.append({
            "host": key, "ghost": False, "reason": reason, "flags": sorted(set(flags)),
            "phase": winner.get("lifecycle_phase"), "asset_type": winner.get("asset_type", ""),
            "groups_before": before,
            # Every BEFORE the evidence allows: one entry when it is certain; with an
            # ambiguous type-picked REMOVE, also the "filed in both groups" reading.
            "groups_before_possible": [sorted(before)] + ([sorted(set(before) | set(wrong))] if wrong else []),
            "is_online": winner.get("is_online"),
            "pre_quarantine_reason": winner.get("pre_quarantine_reason", ""),
            "prior_failures": prior.get(key, 0),
            "evidence": _evidence(records, stale_days),
        })

    ghosts: Dict[str, List[str]] = {}
    for rec in audit:
        m = _AUDIT.match(str(rec.get("action", "")))
        host = C.short(rec.get("dns_name"))
        if m and host and host not in index:
            ghosts.setdefault(host, []).append(rec["action"])
    for host, acts in ghosts.items():
        if any(a.endswith("_failed") for a in acts):
            reason = "blocked_ad_error"
        elif any(a.endswith("_skipped_offline") for a in acts):
            reason = "blocked_offline"
        else:
            reason = "would_release"
        flags = ["not_in_tenable"] + (["prior_remove_failed"] if prior.get(host) else [])
        hosts.append({
            "host": host, "ghost": True, "reason": reason, "flags": flags, "phase": None,
            "asset_type": "", "groups_before": [], "groups_before_possible": [[]], "is_online": False if reason == "blocked_offline" else None,
            "pre_quarantine_reason": "", "prior_failures": prior.get(host, 0),
            "evidence": {"findings": 0, "oldest_age_days": None, "last_seen_days_min": None,
                         "last_seen_days_max": None, "freshness": "none"},
        })

    hosts.sort(key=lambda h: (h["reason"], h["host"]))
    stays = [h for h in hosts if h["reason"] == "stays_open_findings"]
    summary = {
        "hosts_in_groups": len(hosts),
        "planned_adds": planned_adds,
        "stale_days": stale_days,
        "by_reason": dict(Counter(h["reason"] for h in hosts)),
        "by_flag": dict(Counter(f for h in hosts for f in h["flags"])),
        "stays_open_findings_by_freshness": dict(Counter(h["evidence"]["freshness"] for h in stays)),
        "hosts_with_prior_remove_failures": sum(1 for h in hosts if h["prior_failures"]),
    }
    return {"summary": summary, "hosts": hosts}


def render(report: Dict[str, Any], summary_only: bool = False) -> str:
    s = report["summary"]
    out = ["", "=" * 78, "RELEASE BLOCKERS (read-only report from a preview sandbox)", "=" * 78,
           f"hosts currently in a quarantine/pre-quarantine group : {s['hosts_in_groups']}",
           f"hosts the run would newly add (not in a group yet)   : {s['planned_adds']}",
           f"stale threshold (days since Tenable last saw finding) : {s['stale_days']}", "",
           "Count per reason:"]
    out.append(C.table(["reason", "hosts"], sorted(s["by_reason"].items())) if s["by_reason"] else "  none")
    if s["by_flag"]:
        out += ["", "Count per flag (a host can carry several):",
                C.table(["flag", "hosts"], sorted(s["by_flag"].items()))]
    if s["stays_open_findings_by_freshness"]:
        out += ["", "Hosts that stay quarantined for open findings, by freshness of those findings:",
                C.table(["freshness", "hosts"], sorted(s["stays_open_findings_by_freshness"].items()))]
    out.append(f"\nHosts whose releases already failed in the prior audit: {s['hosts_with_prior_remove_failures']}")
    if not summary_only:
        rows = []
        for h in report["hosts"]:
            e = h["evidence"]
            rows.append((h["reason"], h["host"], _groups_cell(h), e["freshness"],
                         e["findings"], e["oldest_age_days"] if e["oldest_age_days"] is not None else "-",
                         f"{e['last_seen_days_min']}-{e['last_seen_days_max']}" if e["last_seen_days_min"] is not None else "-",
                         ",".join(h["flags"]) or "-"))
        out += ["", "Per host:", C.table(
            ["reason", "host", "groups", "freshness", "findings", "oldest_age", "last_seen_days", "flags"], rows)]
    return "\n".join(out)


def _groups_cell(h: Dict[str, Any]) -> str:
    possible = h.get("groups_before_possible") or [h["groups_before"]]
    first = ",".join(h["groups_before"]) or "-"
    others = [",".join(p) or "-" for p in possible[1:]]
    return first + (f" (or {' or '.join(others)})" if others else "")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--region", required=True, choices=C.REGIONS)
    p.add_argument("--sandbox", required=True, type=Path,
                   help="Kept sandbox from `preview_run.py --sandbox DIR` (holds the preview's export, audit, settings)")
    p.add_argument("--stale-days", type=int, default=DEFAULT_STALE_DAYS)
    p.add_argument("--prior-audit", nargs="*", default=[], type=Path,
                   help="Audit logs from earlier REAL runs, read only, to flag hosts whose release already failed")
    p.add_argument("--summary-only", action="store_true", help="Counts only; no host names in the output")
    p.add_argument("--json", help="Write the full report here (the only file this tool writes)")
    args = p.parse_args(argv)

    art = C.Artifacts(base=args.sandbox, region=args.region)
    if not art.export_path.exists():
        print(f"no export in the sandbox: {art.export_path}\nRun preview_run.py with --sandbox first.", file=sys.stderr)
        return 2
    report = build_report(art.load_export(), art.load_audit(), C.group_names(art.load_settings(), args.region),
                          stale_days=args.stale_days,
                          prior_audit=[r for f in args.prior_audit for r in C.load_ndjson(f)])
    print(render(report, args.summary_only))
    if args.json:
        Path(args.json).write_text(json.dumps(
            report if not args.summary_only else {"summary": report["summary"]}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
