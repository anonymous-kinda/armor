#!/usr/bin/env python3
"""
Prove the eligibility rules were applied correctly, by re-deriving every
decision in a finished run from the run's own inputs and diffing the result
against what the run actually recorded.

    python utils/verify_decisions.py --region CON
    python utils/verify_decisions.py --region CON --host host5257.example.com --show INFO

The re-derivation lives in utils/decision_oracle.py and shares no code with
src/core/eligibility_engine.py - it is written from the documented rule
precedence instead. Agreement on every asset and every finding therefore means
the implementation and the specification say the same thing about this
region's real data; a disagreement prints both sides with the inputs.

Offline: needs only data/risk_exposure_<REGION>.jsonl, the state file,
settings.toml and data/etp_exemptions.csv. No Tenable or AD access.

What this does NOT prove: that the AD-sourced facts feeding those rules are
correct (verify_ad_parity.py), or that Tenable's findings arrived intact
(verify_tenable_parity.py).
"""
from __future__ import annotations

import sys
from typing import Any, Dict, List

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts, CheckReport
import decision_oracle as O


def build_report(args) -> CheckReport:
    art = Artifacts(base=args.base_path, region=args.region)
    report = CheckReport(
        name="verify_decisions",
        description=("Independent re-derivation of every V1-V3 / A1-A3 / X1 decision "
                     "from the export, settings.toml, the ETP CSV and the approval store."),
        region=args.region,
    )

    export = art.load_export()
    state = art.load_state()
    approvals = state.get("approvals", {}) or {}
    settings = art.load_settings()
    cfg = O.OracleConfig.from_settings(settings)
    etp = O.EtpRules.load(art.etp_path)
    as_of = C.run_timestamp(export, state, art)

    if args.host:
        want = C.short(args.host)
        export = [a for a in export if C.short(a.get("dns_name")) == want
                  or C.short(a.get("name")) == want]
        if not export:
            report.fail("decisions.host_lookup", args.host, "no exported asset matches this host")
            return report

    report.stats.update({
        "export": str(art.export_path),
        "assets in export": len(export),
        "findings in export": sum(len(a.get("vulnerabilities") or []) for a in export),
        "approvals loaded": len(approvals),
        "ETP rows loaded": len(etp.rows),
        "run timestamp used as 'now'": as_of.isoformat(),
        "age source": args.age_source,
        "max_systems_per_plugin": cfg.max_systems_per_plugin,
        "min_system_age": cfg.min_system_age,
        "excluded OUs": cfg.excluded_ous,
        "plugins_never_q": cfg.plugins_never_q or "(none)",
    })
    if etp.bad_rows:
        report.fail("decisions.etp_headers", str(art.etp_path),
                    f"{etp.bad_rows} ETP row(s) lack Hostname/PluginID headers and are ignored "
                    "by both the pipeline and this check - the header row may have been mangled")

    result = O.evaluate_run(export, cfg, etp, approvals, as_of, age_source=args.age_source)

    if result.capped_plugins:
        report.stats["plugins hit by X1 mass-action cap"] = result.capped_plugins
        for plugin, n in sorted(result.capped_plugins.items()):
            report.info("decisions.safety_cap", f"plugin {plugin}",
                        f"X1 revoked Quarantine eligibility on {n} host(s) "
                        f"(>= max_systems_per_plugin {cfg.max_systems_per_plugin})")

    for record in export:
        key = O.asset_key(record)
        decision = result.get(key)
        if decision is None:                     # pragma: no cover - defensive
            report.fail("decisions.coverage", key, "oracle produced no decision for this asset")
            continue
        _compare_vulns(report, record, decision, as_of, args)
        _compare_asset(report, record, decision)

    _check_quarantine_guard(report, art)
    _summarise(report, result)
    return report


def _check_quarantine_guard(report: CheckReport, art: Artifacts) -> None:
    """The engine's last-line guard should never fire.

    _commit_phase re-checks every precondition for QUARANTINE and demotes the
    asset if one does not hold. It is meant to be dead weight - a trip means a
    rule upstream of it is wrong, and the run exits non-zero.
    """
    try:
        records = art.load_log()
    except FileNotFoundError:
        return
    trips = [r for r in records if (r.get("data") or {}).get("exemption_stage") == "GUARD"]
    report.stats["quarantine guard trips"] = len(trips)
    for record in trips:
        data = record.get("data") or {}
        report.fail("decisions.quarantine_guard", data.get("dns_name", "?"),
                    "the final Quarantine guard blocked this asset - an upstream rule let an "
                    "asset reach Quarantine that should not have",
                    actual=data.get("violation"), run_id=record.get("run_id"))


# ---------------------------------------------------------------------------

def _compare_vulns(report: CheckReport, record: Dict[str, Any], decision: O.AssetDecision,
                   as_of, args) -> None:
    host = record.get("dns_name") or record.get("name") or "(unnamed)"
    by_plugin = {d.plugin_id: d for d in decision.vulns}

    for vuln in record.get("vulnerabilities") or []:
        plugin = str(vuln.get("plugin_id", ""))
        subject = f"{host}:{plugin}"
        expect = by_plugin.get(plugin)
        if expect is None:                       # pragma: no cover - defensive
            report.fail("decisions.vuln_coverage", subject, "no re-derived decision for this finding")
            continue

        evidence = {"severity": vuln.get("severity"), "age_in_days": vuln.get("age_in_days"),
                    "first_seen": vuln.get("first_seen"), "stage": expect.stage,
                    "why": expect.reason}

        report.counted("decisions.vuln_phase")
        if vuln.get("lifecycle_phase") != expect.lifecycle_phase:
            report.fail("decisions.vuln_phase", subject, "recorded finding phase disagrees",
                        expected=expect.lifecycle_phase, actual=vuln.get("lifecycle_phase"), **evidence)

        report.counted("decisions.vuln_eligibility")
        if bool(vuln.get("is_q_eligible")) != expect.is_q_eligible:
            report.fail("decisions.vuln_eligibility", subject, "is_q_eligible disagrees",
                        expected=expect.is_q_eligible, actual=bool(vuln.get("is_q_eligible")),
                        capped_by_safety=expect.capped_by_safety, **evidence)

        report.counted("decisions.vuln_days_until_q")
        if int(vuln.get("days_until_quarantine", -1)) != expect.days_until_quarantine:
            report.fail("decisions.vuln_days_until_q", subject, "days_until_quarantine disagrees",
                        expected=expect.days_until_quarantine,
                        actual=vuln.get("days_until_quarantine"), **evidence)

        report.counted("decisions.vuln_approval")
        if bool(vuln.get("is_approved")) != expect.is_approved:
            # Phase 6 purges a released host's approvals AFTER evaluation, so a
            # host released this run can legitimately show approved-at-eval but
            # unapproved-in-file. Anything else is a real disagreement.
            sev = report.warn if not expect.is_approved and vuln.get("is_approved") else report.fail
            sev("decisions.vuln_approval", subject,
                "is_approved disagrees with the approval store on disk",
                expected=expect.is_approved, actual=bool(vuln.get("is_approved")),
                hint="a host released in Phase 6 has its approvals purged after evaluation",
                **evidence)

        # suppression_reason is the only record of WHICH rule zeroed a finding
        # out - V1 and V2 both leave Compliant/not-eligible, and X1 leaves a
        # Quarantine-phase vuln with eligibility revoked, so without it those
        # are indistinguishable from a finding that was simply too young.
        if "suppression_reason" in vuln:
            report.counted("decisions.suppression_reason")
            expected_suppression = O.expected_suppression(expect)
            if (vuln.get("suppression_reason") or "") != expected_suppression:
                report.fail("decisions.suppression_reason", subject,
                            "the recorded suppression rule is not the one the precedence chain "
                            "says fired",
                            expected=expected_suppression or "(none - decided by V3)",
                            actual=vuln.get("suppression_reason") or "(none)", **evidence)

        # Age arithmetic: the one value re-derived from raw Tenable data rather
        # than taken as given, so the whole quarantine clock rests on it.
        first_seen = O._parse_dt(vuln.get("first_seen"))
        if first_seen:
            report.counted("decisions.age_arithmetic")
            recomputed = max(0, (as_of - first_seen).days)
            recorded = int(vuln.get("age_in_days") or 0)
            drift = abs(recomputed - recorded)
            if drift > args.age_tolerance:
                report.fail("decisions.age_arithmetic", subject,
                            f"age_in_days is {drift}d away from (run time - first_seen)",
                            expected=recomputed, actual=recorded,
                            first_seen=vuln.get("first_seen"), run_time=as_of.isoformat())
            elif drift:
                report.info("decisions.age_arithmetic", subject,
                            f"age_in_days differs by {drift}d from (run time - first_seen) - "
                            "within tolerance; ages are computed at fetch time, the run "
                            "timestamp is Phase 4",
                            expected=recomputed, actual=recorded)
        elif vuln.get("first_seen"):
            report.fail("decisions.age_arithmetic", subject,
                        "first_seen is present but unparseable", actual=vuln.get("first_seen"))


def _compare_asset(report: CheckReport, record: Dict[str, Any], d: O.AssetDecision) -> None:
    host = record.get("dns_name") or record.get("name") or "(unnamed)"
    ev = {"dn": record.get("ad_distinguished_name"), "ad_os": record.get("ad_operating_system"),
          "is_vip": record.get("is_vip"), "vulns": len(record.get("vulnerabilities") or [])}

    report.counted("decisions.asset_scope")
    if bool(record.get("in_scope", True)) != d.in_scope or \
            (record.get("scope_exclusion_reason") or "") != d.scope_exclusion_reason:
        report.fail("decisions.asset_scope", host, "A1 scope gate outcome disagrees",
                    expected=(d.in_scope, d.scope_exclusion_reason),
                    actual=(record.get("in_scope"), record.get("scope_exclusion_reason")), **ev)

    report.counted("decisions.asset_phase")
    if record.get("lifecycle_phase") != d.lifecycle_phase:
        report.fail("decisions.asset_phase", host, "final asset lifecycle_phase disagrees",
                    expected=d.lifecycle_phase, actual=record.get("lifecycle_phase"),
                    trace=" | ".join(d.trace), **ev)

    report.counted("decisions.asset_classification")
    if bool(record.get("is_server")) != d.is_server or \
            bool(record.get("is_workstation")) != d.is_workstation:
        report.fail("decisions.asset_classification", host,
                    "server/workstation/unknown classification disagrees",
                    expected=(d.is_server, d.is_workstation),
                    actual=(record.get("is_server"), record.get("is_workstation")), **ev)

    report.counted("decisions.asset_eligibility")
    if bool(record.get("is_q_eligible")) != d.is_q_eligible:
        report.fail("decisions.asset_eligibility", host, "asset-level is_q_eligible disagrees",
                    expected=d.is_q_eligible, actual=record.get("is_q_eligible"), **ev)

    report.counted("decisions.asset_pre_q_reason")
    if (record.get("pre_quarantine_reason") or "") != d.pre_quarantine_reason:
        report.fail("decisions.asset_pre_q_reason", host, "pre_quarantine_reason disagrees",
                    expected=d.pre_quarantine_reason, actual=record.get("pre_quarantine_reason"), **ev)

    report.counted("decisions.asset_exemptions")
    if sorted(record.get("exemption_categories") or []) != sorted(d.exemption_categories):
        report.fail("decisions.asset_exemptions", host, "A3 exemption_categories disagree",
                    expected=d.exemption_categories, actual=record.get("exemption_categories"), **ev)
    elif d.exemption_categories and (record.get("exemption_reason") or "") != d.exemption_reason:
        report.warn("decisions.asset_exemptions", host,
                    "exemption_categories agree but the human-readable detail differs",
                    expected=d.exemption_reason, actual=record.get("exemption_reason"))

    if "exemption_downgrade_applied" in record:
        report.counted("decisions.asset_exemption_downgrade")
        if bool(record.get("exemption_downgrade_applied")) != d.exemption_downgrade_applied:
            report.fail("decisions.asset_exemption_downgrade", host,
                        "exemption_downgrade_applied disagrees - whether a protective exemption "
                        "actually BLOCKED a Quarantine, as opposed to merely matching",
                        expected=d.exemption_downgrade_applied,
                        actual=record.get("exemption_downgrade_applied"),
                        categories=record.get("exemption_categories"), **ev)

    report.counted("decisions.asset_days_until_q")
    if int(record.get("days_until_quarantine", -1)) != d.days_until_quarantine:
        report.fail("decisions.asset_days_until_q", host, "asset days_until_quarantine disagrees",
                    expected=d.days_until_quarantine, actual=record.get("days_until_quarantine"), **ev)

    # Internal flag consistency - cheap, and catches a half-applied re-evaluation.
    report.counted("decisions.asset_flag_consistency")
    if bool(record.get("is_quarantined")) != (record.get("lifecycle_phase") == O.QUARANTINE) or \
            bool(record.get("is_pre_quarantined")) != (record.get("lifecycle_phase") == O.PRE_QUARANTINE):
        report.fail("decisions.asset_flag_consistency", host,
                    "is_quarantined / is_pre_quarantined disagree with lifecycle_phase",
                    expected=record.get("lifecycle_phase"),
                    actual=(record.get("is_quarantined"), record.get("is_pre_quarantined")))


def _summarise(report: CheckReport, result: O.OracleResult) -> None:
    phases: Dict[str, int] = {}
    for d in result.assets.values():
        phases[d.lifecycle_phase] = phases.get(d.lifecycle_phase, 0) + 1
    report.stats["re-derived asset phases"] = phases
    report.stats["re-derived out of scope"] = sum(1 for d in result.assets.values() if not d.in_scope)
    compared = sum(report.compared.values())
    bad = report.count(C.FAIL)
    report.stats["comparisons made"] = compared
    report.stats["comparisons disagreeing"] = bad
    if compared:
        report.stats["agreement"] = f"{100.0 * (compared - bad) / compared:.4f}%"


def main(argv: List[str] | None = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--host", help="Verify a single host instead of the whole region")
    p.add_argument("--age-source", choices=["recorded", "first_seen"], default="recorded",
                   help="Derive vuln age from the recorded age_in_days (default) or recompute "
                        "it from first_seen against the run timestamp")
    p.add_argument("--age-tolerance", type=int, default=1,
                   help="Days of drift allowed between age_in_days and (run time - first_seen) "
                        "before it is a FAIL (default 1: ages are computed in Phase 1, the run "
                        "timestamp is written in Phase 4)")
    args = p.parse_args(argv)
    return C.finish([build_report(args)], args)


if __name__ == "__main__":
    raise SystemExit(main())
