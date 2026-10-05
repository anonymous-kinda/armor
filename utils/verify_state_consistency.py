#!/usr/bin/env python3
"""
Prove the artifacts a run leaves behind agree with each other: the export, the
snapshot, the approval store, and the counts the run reported in its log.

    python utils/verify_state_consistency.py --region CON

Every number a human reads (the snapshot's `counts` block, the execution
report, the review buckets) is derived from the same asset list that is written
to the export. This tool recomputes each of them from the export and diffs, so
"the report says 41 pending" is backed by 41 actual records rather than by a
counter that was incremented somewhere else. It also checks the invariants that
have to hold no matter what the data looks like - an out-of-scope host is never
listed for approval, `name` is always the short form of `dns_name`, an approval
never outlives the host it was granted for.

Offline: reads only data/ and logs/. No Tenable or AD access.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts, CheckReport

QUARANTINE = "Quarantine"
PRE_QUARANTINE = "PreQuarantine"
COMPLIANT = "Compliant"
# Spelled out rather than imported from src/, so this stays an INDEPENDENT
# recount: importing the engine's own constants would make the two agree by
# construction on exactly the strings this exists to check.
SUPPRESSION_SAFETY_CAP = "Mass-Action Safety Cap"
EXEMPTION_SAFETY_CAP = "Max Systems Per Plugin"


def build_report(args) -> CheckReport:
    art = Artifacts(base=args.base_path, region=args.region)
    report = CheckReport(
        name="verify_state_consistency",
        description=("Export vs snapshot vs approvals vs the run's own reported counts, "
                     "plus the invariants that must hold across all of them."),
        region=args.region,
    )

    export = art.load_export()
    state = art.load_state()
    snapshot = state.get("snapshot") or {}
    approvals = state.get("approvals", {}) or {}

    report.stats.update({
        "assets in export": len(export),
        "snapshot timestamp": snapshot.get("timestamp", "(missing)"),
        "approvals on disk": len(approvals),
        "state file": str(art.state_path),
    })

    if not snapshot:
        report.fail("state.snapshot_present", str(art.state_path),
                    "state file has no 'snapshot' section - Phase 4 did not run or did not save")
        return report

    recomputed = recompute_snapshot(export)
    _check_counts(report, snapshot, recomputed)
    _check_buckets(report, snapshot, recomputed, export)
    _check_approvals(report, approvals, export, art)
    _check_export_invariants(report, export)
    _check_reported_counts(report, art, recomputed, snapshot)
    return report


# ---------------------------------------------------------------------------
# Recompute the snapshot from the export, following SnapshotManager's rules
# ---------------------------------------------------------------------------

def recompute_snapshot(export: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Rebuild the snapshot's buckets and counts from the export alone.

    Mirrors SnapshotManager.generate_snapshot's rules:
      * only a QUARANTINE-phase finding that is still is_q_eligible is a
        "driver" - an aging PRE_QUARANTINE vuln is deliberately NOT one, since
        the snapshot is the authorizer's list and approving an aging finding
        would auto-quarantine it later with no second look;
      * a host with no drivers is counted as "aging" if anything on it is
        PRE_QUARANTINE, and is otherwise not listed at all;
      * an X1 safety-capped finding IS still a driver even though its
        is_q_eligible was revoked - it stays QUARANTINE-phase and is listed in
        `exempted`, never promoted;
      * a HOST-WIDE shield (OU / Min-Age / VIP, never the plugin-scoped cap
        tag) covers the asset's entire overdue population, so approved,
        unapproved and capped drivers merge into ONE `exempted` record;
      * with no host-wide shield the groups answer separately and land in
        DIFFERENT buckets: unapproved -> `pending_approval` (the authorizer's
        list, and the only bucket bulk approval promotes), capped -> `exempted`;
      * approved drivers put the host in `approved`, independently, so an
        asset can legitimately hold a record in two buckets at once.
    """
    counts = {
        "total_assets": len(export),
        "vuln_q_eligible": 0, "asset_q_eligible": 0,
        "vuln_q_eligible_in_scope": 0, "asset_q_eligible_in_scope": 0,
        "out_of_scope": 0, "out_of_scope_by_reason": {},
        "in_snapshot": 0, "pending_approval": 0, "aging": 0,
        "exempted": 0, "exempted_by_category": {},
        "exemption_downgrades_applied": 0, "approved": 0,
        "snapshot_assets": 0, "overdue_in_scope": 0,
    }
    buckets: Dict[str, List[str]] = {"pending_approval": [], "exempted": [], "approved": []}

    # Counted over EVERY asset, before the scope gate skips anything below.
    counts["exemption_downgrades_applied"] = sum(
        1 for a in export if a.get("exemption_downgrade_applied"))

    for asset in export:
        in_scope = bool(asset.get("in_scope", True))
        vulns = asset.get("vulnerabilities") or []
        eligible_here = sum(1 for v in vulns if v.get("is_q_eligible"))
        counts["vuln_q_eligible"] += eligible_here
        if asset.get("is_q_eligible"):
            counts["asset_q_eligible"] += 1
        if in_scope:
            counts["vuln_q_eligible_in_scope"] += eligible_here
            if asset.get("is_q_eligible"):
                counts["asset_q_eligible_in_scope"] += 1
        else:
            counts["out_of_scope"] += 1
            reason = asset.get("scope_exclusion_reason") or "Unknown"
            counts["out_of_scope_by_reason"][reason] = \
                counts["out_of_scope_by_reason"].get(reason, 0) + 1
            continue

        # A capped finding keeps lifecycle_phase == QUARANTINE and loses only
        # is_q_eligible, so it must be recognised by suppression_reason - not
        # by eligibility, which would drop it out of the driver set entirely.
        capped_vulns, approved_vulns, pending_vulns = [], [], []
        for vuln in vulns:
            if vuln.get("lifecycle_phase") != QUARANTINE:
                continue
            is_capped = vuln.get("suppression_reason") == SUPPRESSION_SAFETY_CAP
            if not (vuln.get("is_q_eligible") or is_capped):
                continue
            if is_capped:
                capped_vulns.append(vuln)
            elif vuln.get("is_approved"):
                approved_vulns.append(vuln)
            else:
                pending_vulns.append(vuln)

        if not (capped_vulns or approved_vulns or pending_vulns):
            if any(v.get("lifecycle_phase") == PRE_QUARANTINE for v in vulns):
                counts["aging"] += 1
            continue

        counts["overdue_in_scope"] += 1
        name = asset.get("dns_name") or ""
        listed = False

        if approved_vulns:
            counts["approved"] += 1
            buckets["approved"].append(name)
            listed = True

        # HOST-WIDE shields only. EXEMPTION_SAFETY_CAP rides on the same list
        # but is scoped to the capped plugin, so it must not route a genuinely
        # different, non-capped vuln to "exempted" - those stay an approval
        # question.
        host_wide = [c for c in (asset.get("exemption_categories") or [])
                     if c != EXEMPTION_SAFETY_CAP] or (
            ["VIP (Uncategorized)"] if asset.get("is_vip")
            else ["Excluded (Uncategorized)"] if asset.get("is_excluded")
            else [])

        if host_wide:
            # The shield covers everything this asset carries, approved
            # drivers included - one merged record, one increment.
            counts["exempted"] += 1
            buckets["exempted"].append(name)
            listed = True
            for tag in host_wide + ([EXEMPTION_SAFETY_CAP] if capped_vulns else []):
                counts["exempted_by_category"][tag] = \
                    counts["exempted_by_category"].get(tag, 0) + 1
        else:
            if pending_vulns:
                counts["pending_approval"] += 1
                counts["in_snapshot"] += 1
                buckets["pending_approval"].append(name)
                listed = True
            if capped_vulns:
                counts["exempted"] += 1
                buckets["exempted"].append(name)
                listed = True
                counts["exempted_by_category"][EXEMPTION_SAFETY_CAP] = \
                    counts["exempted_by_category"].get(EXEMPTION_SAFETY_CAP, 0) + 1

        if listed:
            counts["snapshot_assets"] += 1

    return {"counts": counts, "buckets": buckets}


def _recount_report_analytics(export: List[Dict[str, Any]]) -> Dict[str, Any]:
    """A second, independent implementation of ExecutionReport's run analytics,
    computed from the export alone.

    The report's own numbers are produced while the pipeline runs, from live
    objects; these are produced afterwards, from the file it wrote. Agreement
    between the two means the counters describe the assets that were actually
    exported - which is what makes them evidence rather than assertion. Kept
    deliberately separate from _recompute_from_export() above: that one models
    SnapshotManager's bucketing, this one models record_asset_analytics.
    """
    out: Dict[str, Any] = {
        "asset_phase_counts": {}, "vuln_phase_counts": {}, "asset_type_counts": {},
        "vuln_suppression_counts": {}, "q_eligible_blocked_counts": {},
        "overdue_asset_count": 0, "total_assets": len(export),
        "vulns_in_inventory": 0,
    }

    def bump(key, name, amount=1):
        out[key][name] = out[key].get(name, 0) + amount

    for asset in export:
        bump("asset_phase_counts", asset.get("lifecycle_phase") or "")
        bump("asset_type_counts",
             "server" if asset.get("is_server")
             else "workstation" if asset.get("is_workstation")
             else "unknown")

        vulns = asset.get("vulnerabilities") or []
        out["vulns_in_inventory"] += len(vulns)
        overdue = [v for v in vulns if v.get("lifecycle_phase") == QUARANTINE]
        for vuln in vulns:
            bump("vuln_phase_counts", vuln.get("lifecycle_phase") or "")
            if vuln.get("suppression_reason"):
                bump("vuln_suppression_counts", vuln["suppression_reason"])

        if not overdue:
            continue
        out["overdue_asset_count"] += 1
        if asset.get("lifecycle_phase") == QUARANTINE:
            continue

        # Mirrors record_asset_analytics' ordered first-match: scope gate >
        # safety cap > protective exemption > missing approval.
        if not asset.get("in_scope", True):
            reason = f"Out of Scope: {asset.get('scope_exclusion_reason') or 'Unspecified'}"
        elif not any(v.get("is_q_eligible") for v in overdue):
            reason = "Mass-Action Safety Cap"
        elif asset.get("exemption_categories"):
            reason = ", ".join(asset["exemption_categories"])
        elif asset.get("pre_quarantine_reason"):
            reason = asset["pre_quarantine_reason"]
        else:
            reason = "Other"
        bump("q_eligible_blocked_counts", reason)

    return out


def _check_counts(report: CheckReport, snapshot: Dict[str, Any], recomputed: Dict[str, Any]) -> None:
    stored = snapshot.get("counts") or {}
    if not stored:
        report.fail("state.counts_present", "snapshot.counts",
                    "snapshot has no counts block - nothing to reconcile against")
        return
    for key, expected in recomputed["counts"].items():
        report.counted("state.counts")
        actual = stored.get(key)
        if actual != expected:
            report.fail("state.counts", f"snapshot.counts.{key}",
                        "count does not match a recount over the export",
                        expected=expected, actual=actual)


def _check_buckets(report: CheckReport, snapshot: Dict[str, Any], recomputed: Dict[str, Any],
                   export: Sequence[Dict[str, Any]]) -> None:
    status = snapshot.get("status") or {}
    # Exact dns_name first, short name only as a fallback: two exported assets
    # can share a short name (a stale Tenable record alongside a fresh one), and
    # collapsing them here would compare a snapshot record against the wrong
    # asset - reporting a mismatch that is this tool's fault, not the run's.
    by_dns = {(a.get("dns_name") or "").lower(): a for a in export}
    by_short: Dict[str, Dict[str, Any]] = {}
    for a in export:
        by_short.setdefault(C.short(a.get("dns_name")), a)

    def lookup(dns_name: str) -> Optional[Dict[str, Any]]:
        return by_dns.get((dns_name or "").lower()) or by_short.get(C.short(dns_name))

    for bucket in ("pending_approval", "exempted", "approved"):
        listed = status.get(bucket) or []
        listed_names = [r.get("dns_name", "") for r in listed]
        expected_names = recomputed["buckets"][bucket]
        report.counted("state.bucket_membership", len(listed))

        missing = sorted(set(map(C.short, expected_names)) - set(map(C.short, listed_names)))
        extra = sorted(set(map(C.short, listed_names)) - set(map(C.short, expected_names)))
        for host in missing:
            report.fail("state.bucket_membership", host,
                        f"belongs in snapshot bucket '{bucket}' by the export, but is not listed")
        for host in extra:
            report.fail("state.bucket_membership", host,
                        f"listed in snapshot bucket '{bucket}' but the export does not put it there")

        # Every listed record must describe the same asset the export describes.
        for record in listed:
            asset = lookup(record.get("dns_name", ""))
            if asset is None:
                report.fail("state.bucket_vs_export", record.get("dns_name", "?"),
                            f"snapshot bucket '{bucket}' lists a host absent from the export")
                continue
            report.counted("state.bucket_vs_export")
            if not asset.get("in_scope", True):
                report.fail("state.scope_gate_leak", record.get("dns_name", "?"),
                            f"out-of-scope host is listed in '{bucket}' - a bulk approval would "
                            "write permanent approvals for a host that can never be actioned",
                            actual=asset.get("scope_exclusion_reason"))
            for field, snap_key in (("lifecycle_phase", "lifecycle_phase"),
                                    ("in_scope", "in_scope"),
                                    ("scope_exclusion_reason", "scope_exclusion_reason"),
                                    ("pre_quarantine_reason", "pre_quarantine_reason"),
                                    ("ad_distinguished_name", "ad_distinguished_name"),
                                    ("is_vip", "is_vip"),
                                    ("is_q_eligible", "is_q_eligible"),
                                    ("exemption_downgrade_applied", "exemption_downgrade_applied"),
                                    ("in_snapshot", "in_snapshot")):
                if snap_key not in record:
                    continue
                if record.get(snap_key) != asset.get(field):
                    report.fail("state.bucket_vs_export", record.get("dns_name", "?"),
                                f"snapshot '{bucket}' record disagrees with the export on {field}",
                                expected=asset.get(field), actual=record.get(snap_key))
            expected_type = ("server" if asset.get("is_server")
                             else "workstation" if asset.get("is_workstation") else "unknown")
            if record.get("asset_type") not in (None, expected_type):
                report.fail("state.bucket_vs_export", record.get("dns_name", "?"),
                            "snapshot asset_type disagrees with the export's classification",
                            expected=expected_type, actual=record.get("asset_type"))
            if sorted(record.get("exemption_categories") or []) != \
                    sorted(asset.get("exemption_categories") or []):
                report.fail("state.bucket_vs_export", record.get("dns_name", "?"),
                            "snapshot exemption_categories disagree with the export",
                            expected=asset.get("exemption_categories"),
                            actual=record.get("exemption_categories"))


def _check_approvals(report: CheckReport, approvals: Dict[str, Any],
                     export: Sequence[Dict[str, Any]], art: Artifacts) -> None:
    by_short: Dict[str, List[Dict[str, Any]]] = C.index_export(export)
    plugins_by_short: Dict[str, set] = {
        host: {str(v.get("plugin_id")) for rec in recs for v in (rec.get("vulnerabilities") or [])}
        for host, recs in by_short.items()
    }

    for key, record in approvals.items():
        report.counted("state.approvals")
        host_part, _, plugin_part = key.partition(":")
        plugin = str(record.get("plugin_id") or plugin_part)
        host = C.short(host_part)

        if host not in by_short:
            # Nothing revisits a host once it is off every quarantine group, so
            # an approval for a host that no longer appears anywhere is
            # permanent state nothing will ever clean up.
            report.warn("state.orphan_approval", host_part,
                        "approval exists for a host absent from this run's export - if it is also "
                        "absent from all four AD groups, nothing will ever remove this record",
                        plugin_id=plugin, approved_by=record.get("approved_by"),
                        approved_at=record.get("approved_at"))
            continue

        if plugin not in plugins_by_short.get(host, set()):
            report.info("state.stale_approval", f"{host_part}:{plugin}",
                        "host is still scanned but no longer reports this plugin - the approval "
                        "is inert (approvals are only purged when a host leaves every group)")

        for rec in by_short[host]:
            if not rec.get("in_scope", True):
                report.warn("state.approval_out_of_scope", host_part,
                            "approval exists for a host the A1 scope gate now excludes",
                            actual=rec.get("scope_exclusion_reason"), plugin_id=plugin)
                break

        if host_part != host_part.lower():
            report.warn("state.approval_key_case", key,
                        "approval key is not lowercased; is_approved() lowercases the dns_name "
                        "before lookup, so this record can never match")


def _check_export_invariants(report: CheckReport, export: Sequence[Dict[str, Any]]) -> None:
    seen_uuid: Dict[str, str] = {}
    by_short: Dict[str, List[str]] = {}

    for asset in export:
        host = asset.get("dns_name") or ""
        report.counted("state.export_invariants")

        expected_name = C.short(asset.get("hostname") or host)
        if asset.get("name") != expected_name:
            report.fail("state.export_invariants", host,
                        "AssetRecord.name is not the short form of hostname - it is the AD "
                        "join key, so reconciliation would look up the wrong object",
                        expected=expected_name, actual=asset.get("name"))

        if not asset.get("in_scope", True) and asset.get("lifecycle_phase") != COMPLIANT:
            report.fail("state.export_invariants", host,
                        "out-of-scope asset is not Compliant - the scope gate forces Compliant",
                        expected=COMPLIANT, actual=asset.get("lifecycle_phase"))

        if asset.get("exemption_categories") and asset.get("lifecycle_phase") != PRE_QUARANTINE:
            report.fail("state.export_invariants", host,
                        "A3 exemption categories are recorded but the phase is not PreQuarantine "
                        "- A3 only ever downgrades Quarantine to PreQuarantine",
                        expected=PRE_QUARANTINE, actual=asset.get("lifecycle_phase"),
                        categories=asset.get("exemption_categories"))

        if bool(asset.get("pre_quarantine_reason")) != (asset.get("lifecycle_phase") == PRE_QUARANTINE):
            report.fail("state.export_invariants", host,
                        "pre_quarantine_reason is set iff the asset is PreQuarantine",
                        expected=asset.get("lifecycle_phase"),
                        actual=asset.get("pre_quarantine_reason"))

        # is_virtual must agree with the synthetic key the virtual-host rule
        # writes. Deliberately re-derived from the uuid STRING rather than
        # trusting the flag: the pipeline sets the two in separate statements,
        # so this catches a rung that assigns the key without recording the
        # fact (or vice versa) - the exact "consequence applied, fact not
        # recorded" bug class this codebase keeps hitting. The "vw:" prefix is
        # fixed even though the PATTERN that selects hosts is configurable, so
        # this stays valid across any retuning of
        # [quarantine].virtual_host_pattern.
        is_virtual = bool(asset.get("is_virtual"))
        keyed_virtual = str(asset.get("uuid") or "").startswith("vw:")
        if is_virtual != keyed_virtual:
            report.fail("state.export_invariants", host,
                        "is_virtual disagrees with the asset key - the virtual-host rule "
                        "records the flag and writes the 'vw:' key in the same branch",
                        expected=keyed_virtual, actual=is_virtual,
                        uuid=asset.get("uuid"))

        # The pre-override UUID is kept only where an override happened.
        if asset.get("tenable_reported_uuid") and not is_virtual:
            report.fail("state.export_invariants", host,
                        "tenable_reported_uuid is set on an asset that is not virtual - it "
                        "records the UUID the virtual-host rule overwrote, so it cannot "
                        "exist without one",
                        actual=asset.get("tenable_reported_uuid"))

        uuid = asset.get("uuid") or ""
        if uuid and uuid in seen_uuid and seen_uuid[uuid] != host:
            report.fail("state.export_invariants", host,
                        "two exported assets share one Tenable UUID",
                        actual=uuid, other=seen_uuid[uuid])
        seen_uuid.setdefault(uuid, host)

        if asset.get("name"):
            by_short.setdefault(asset["name"], []).append(host)

    for name, hosts in by_short.items():
        if len(hosts) > 1:
            winner = C.pick_winner([a for a in export if a.get("name") == name])
            report.warn("state.short_name_collision", name,
                        f"{len(hosts)} exported assets normalise to one AD join key; only the "
                        "most severe one is reconciled",
                        actual=hosts, reconciled_as=winner.get("dns_name"),
                        phase=winner.get("lifecycle_phase"))


def _check_reported_counts(report: CheckReport, art: Artifacts, recomputed: Dict[str, Any],
                           snapshot: Dict[str, Any]) -> None:
    """Compare the numbers the run *reported* against a recount of the export."""
    try:
        log_records = art.load_log()
    except FileNotFoundError:
        report.skip("state.reported_counts", "no main log file found")
        return
    if not log_records:
        report.skip("state.reported_counts", "main log is empty")
        return

    exec_reports = [r for r in log_records
                    if (r.get("data") or {}).get("report_text") is not None]
    if not exec_reports:
        report.skip("state.reported_counts",
                    "no 'Execution report generated' record in the log for this region")
        return
    data = exec_reports[-1].get("data") or {}
    run_id = exec_reports[-1].get("run_id")
    report.stats["report read from run_id"] = run_id

    counts = recomputed["counts"]
    analytics = _recount_report_analytics(art.load_export())
    expectations = {
        "vuln_q_eligible_count": counts["vuln_q_eligible"],
        "asset_q_eligible_count": counts["asset_q_eligible"],
        "out_of_scope": counts["out_of_scope"],
        "out_of_scope_by_reason": counts["out_of_scope_by_reason"],
        # Run analytics, each independently recomputed from the export above.
        # These were previously reported but never verified, so a counter that
        # silently stopped incrementing would have gone unnoticed indefinitely.
        "asset_phase_counts": analytics["asset_phase_counts"],
        "vuln_phase_counts": analytics["vuln_phase_counts"],
        "asset_type_counts": analytics["asset_type_counts"],
        "vuln_suppression_counts": analytics["vuln_suppression_counts"],
        "q_eligible_blocked_counts": analytics["q_eligible_blocked_counts"],
        "overdue_asset_count": analytics["overdue_asset_count"],
        "total_assets": analytics["total_assets"],
        "vulns_in_inventory": analytics["vulns_in_inventory"],
    }
    for key, expected in expectations.items():
        report.counted("state.reported_counts")
        if data.get(key) != expected:
            report.fail("state.reported_counts", f"ExecutionReport.{key}",
                        "the run reported a number a recount of the export disagrees with",
                        expected=expected, actual=data.get(key), run_id=run_id)

    # The run grades its own conservation identities; a failure there means a
    # counter is wrong even if every number above happens to agree.
    failed = data.get("reconciliation_failure_count")
    if failed is not None:
        report.counted("state.reported_counts")
        if failed:
            report.fail("state.reported_counts", "ExecutionReport reconciliation",
                        "the run's own [Reconciliation] identities did not balance - "
                        "at least one counter does not account for the others",
                        expected=0, actual=failed, run_id=run_id)

    snap_logs = [r for r in log_records if (r.get("data") or {}).get("snapshot_counts")]
    if snap_logs:
        logged = snap_logs[-1]["data"]["snapshot_counts"]
        stored = snapshot.get("counts") or {}
        report.counted("state.reported_counts")
        if logged != stored:
            differing = {k: (logged.get(k), stored.get(k)) for k in set(logged) | set(stored)
                         if logged.get(k) != stored.get(k)}
            report.fail("state.reported_counts", "snapshot counts",
                        "the counts logged in Phase 4 differ from the counts saved in the "
                        "state file", expected=differing, actual=None)

    # Phase 3's own per-phase tally, when DEBUG logging was on.
    phase_logs = [r for r in log_records if (r.get("data") or {}).get("phase_counts")]
    if phase_logs:
        logged = phase_logs[-1]["data"]["phase_counts"]
        report.stats["Phase 3 logged phase tally"] = logged


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    args = p.parse_args(argv)
    return C.finish([build_report(args)], args)


if __name__ == "__main__":
    raise SystemExit(main())
