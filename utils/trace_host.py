#!/usr/bin/env python3
"""
Everything ARMOR-III knows about one host, from every source, on one page -
with the decision re-derived step by step so the outcome can be read rather
than trusted.

    python utils/trace_host.py --region CON --host workstation01
    python utils/trace_host.py --region CON --host workstation01 --tenable --ad
    python utils/trace_host.py --region CON --host workstation01 --json host.json

This is the tool for the question "why is this machine quarantined / not
quarantined", and for the spot-check of comparing First Seen in the Security
Center console against what the pipeline recorded - it just does that
comparison for every finding on the host at once, and then shows the arithmetic
that turned those dates into a lifecycle phase.

Sections: identity, Tenable findings (live with --tenable), the derivation
(V1-V3 per finding, A1-A3 plus X1 for the asset), Active Directory (live with
--ad), the review snapshot, approvals, the audit trail, and the log lines that
mention the host.

Read-only everywhere.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts
import decision_oracle as O


def trace(args) -> Dict[str, Any]:
    art = Artifacts(base=args.base_path, region=args.region)
    want = C.short(args.host)
    out: Dict[str, Any] = {"host": args.host, "short_name": want, "region": args.region}
    blocks: List[str] = []

    export = art.load_export()
    state = art.load_state()
    approvals = state.get("approvals", {}) or {}
    snapshot = state.get("snapshot") or {}
    as_of = C.run_timestamp(export, state, art)
    settings = art.load_settings()
    groups = C.group_names(settings, args.region)

    matches = [a for a in export if C.short(a.get("dns_name")) == want or a.get("name") == want]
    out["export_records"] = len(matches)

    # ---- identity ---------------------------------------------------------
    header = [f"HOST {args.host}   region={args.region}   run={as_of.isoformat()}"]
    if not matches:
        header.append("NOT PRESENT in this run's export - either it was not scanned, or it is a "
                      "'ghost host' that dropped out of Tenable's results entirely.")
    blocks.append(_block("IDENTITY", "\n".join(header) + "\n" + _identity_table(matches)))

    if len(matches) > 1:
        winner = C.pick_winner(matches)
        blocks.append(_block("SHORT-NAME COLLISION",
                             f"{len(matches)} Tenable assets normalise to '{want}'. Only one can "
                             f"be reconciled against the single AD object; the pipeline keeps the "
                             f"most severe outcome, here {winner.get('dns_name')} "
                             f"({winner.get('lifecycle_phase')}).\n" +
                             C.table(["dns_name", "uuid", "phase", "in_scope", "findings"],
                                     [(a.get("dns_name"), a.get("uuid"), a.get("lifecycle_phase"),
                                       a.get("in_scope"), len(a.get("vulnerabilities") or []))
                                      for a in matches])))

    asset = C.pick_winner(matches) if matches else None
    out["asset"] = asset

    # ---- Tenable ----------------------------------------------------------
    if args.tenable:
        blocks.append(_block("TENABLE.SC (live)", _tenable_block(args, art, want, asset, out)))

    # ---- export findings + derivation -------------------------------------
    if asset:
        blocks.append(_block("FINDINGS AS RECORDED (export)", _findings_table(asset)))

        cfg = O.OracleConfig.from_settings(settings)
        etp = O.EtpRules.load(art.etp_path)
        result = O.evaluate_run(export, cfg, etp, approvals, as_of)
        decision = result.get(O.asset_key(asset))
        out["derivation"] = _derivation_dict(decision, asset)
        blocks.append(_block("DERIVATION (re-derived from the rules, not read back)",
                             _derivation_text(decision, asset, cfg, result)))

    # ---- AD ---------------------------------------------------------------
    if args.ad:
        blocks.append(_block("ACTIVE DIRECTORY (live)", _ad_block(art, args, want, asset, groups, out)))
    elif asset:
        blocks.append(_block("ACTIVE DIRECTORY (as recorded by the run)", C.table(
            ["field", "value"],
            [("distinguishedName", asset.get("ad_distinguished_name") or "(none)"),
             ("operatingSystem", asset.get("ad_operating_system") or "(empty)"),
             ("whenCreated", asset.get("ad_created_date") or "(unknown)"),
             ("lastLogon", asset.get("ad_last_logon") or "(unknown)"),
             ("memberOf (pre-run)", ", ".join(asset.get("ad_member_of") or []) or "(none)"),
             ("is_vip", f"{asset.get('is_vip')}  {asset.get('vip_reason') or ''}"),
             ("classification", "server" if asset.get("is_server")
              else "workstation" if asset.get("is_workstation") else "unknown")])))

    # ---- snapshot / approvals / audit / log --------------------------------
    blocks.append(_block("REVIEW SNAPSHOT", _snapshot_block(snapshot, want, out)))
    blocks.append(_block("APPROVALS ON FILE", _approvals_block(approvals, want, out)))
    blocks.append(_block("AUDIT TRAIL", _audit_block(art, want, out)))
    blocks.append(_block("LOG LINES", _log_block(art, want, args.log_lines, out)))

    out["text"] = "\n".join(blocks)
    return out


# ---------------------------------------------------------------------------

def _block(title: str, body: str) -> str:
    return f"\n{'=' * 78}\n{title}\n{'=' * 78}\n{body}"


def _identity_table(matches: List[Dict[str, Any]]) -> str:
    if not matches:
        return "(no export record)"
    asset = C.pick_winner(matches)
    return C.table(["field", "value"], [
        ("dns_name", asset.get("dns_name")),
        ("name (AD join key)", asset.get("name")),
        ("Tenable uuid", asset.get("uuid")),
        ("ip / netbios / mac", f"{asset.get('ip_address')} / {asset.get('netbios_name')} / "
                               f"{asset.get('mac_address')}"),
        ("Tenable OS (diagnostic)", asset.get("tenable_operating_system") or "(none)"),
        ("lifecycle_phase", asset.get("lifecycle_phase")),
        ("in_scope", f"{asset.get('in_scope')}  {asset.get('scope_exclusion_reason') or ''}"),
        ("pre_quarantine_reason", asset.get("pre_quarantine_reason") or "-"),
        ("exemption_categories", asset.get("exemption_categories") or "-"),
        ("days_until_quarantine", asset.get("days_until_quarantine")),
        ("findings", len(asset.get("vulnerabilities") or [])),
    ])


def _findings_table(asset: Dict[str, Any]) -> str:
    rows = [(v.get("plugin_id"), v.get("severity"), str(v.get("first_seen"))[:19],
             v.get("age_in_days"), v.get("lifecycle_phase"), v.get("is_q_eligible"),
             v.get("is_approved"), v.get("days_until_quarantine"),
             (v.get("plugin_name") or "")[:44])
            for v in sorted(asset.get("vulnerabilities") or [],
                            key=lambda v: -int(v.get("age_in_days") or 0))]
    if not rows:
        return "(no findings)"
    return C.table(["plugin", "severity", "first_seen", "age", "phase", "eligible",
                    "approved", "days->Q", "plugin name"], rows)


def _tenable_block(args, art: Artifacts, want: str, asset, out) -> str:
    try:
        import verify_tenable_parity as T
        fetch_args = argparse.Namespace(url=args.url, access_key=args.access_key,
                                        secret_key=args.secret_key,
                                        repository_id=args.repository_id, max_pages=None)
        from _common import CheckReport
        sink = CheckReport(name="trace", description="", region=args.region)
        rows, total = T._fetch(fetch_args, art, sink)
    except Exception as exc:                              # noqa: BLE001
        return f"live query failed: {exc}"

    mine = [r for r in rows if C.short(r.get("dnsName") or r.get("netbiosName")) == want]
    out["tenable_rows"] = mine
    if not mine:
        return (f"Security Center returned no findings for this host right now "
                f"(repository total: {total}).")

    exported = {str(v.get("plugin_id")): v for v in (asset.get("vulnerabilities") or [])} if asset else {}
    body = C.table(
        ["plugin", "severity", "SC firstSeen", "export first_seen", "match", "SC lastSeen", "port"],
        [(str(r.get("pluginID")),
          (r.get("severity") or {}).get("name") if isinstance(r.get("severity"), dict) else r.get("severity"),
          _iso(r.get("firstSeen")),
          _iso((exported.get(str(r.get("pluginID"))) or {}).get("first_seen")) or "(absent)",
          "OK" if _iso(r.get("firstSeen")) ==
                  _iso((exported.get(str(r.get("pluginID"))) or {}).get("first_seen")) else "DIFFERS",
          _iso(r.get("lastSeen")), r.get("port"))
         for r in sorted(mine, key=lambda r: str(r.get("pluginID")))])
    only_export = sorted(set(exported) - {str(r.get("pluginID")) for r in mine})
    if only_export:
        body += ("\n\nIn the export but no longer in Security Center (remediated or mitigated "
                 f"since the run): {', '.join(only_export)}")
    return body


def _derivation_text(decision, asset, cfg, result) -> str:
    if decision is None:
        return "(no decision - asset absent from the export)"
    lines: List[str] = []
    for v in sorted(decision.vulns, key=lambda v: -v.age_in_days):
        lines.append(f"  plugin {v.plugin_id} [{v.severity}]")
        for step in v.trace:
            lines.append(f"      {step}")
        lines.append(f"      => {v.lifecycle_phase}, q_eligible={v.is_q_eligible}, "
                     f"approved={v.is_approved} (stage {v.stage})")
    lines.append("  asset")
    for step in decision.trace:
        lines.append(f"      {step}")
    lines.append(f"      => {decision.lifecycle_phase}"
                 + (f", pre_quarantine_reason={decision.pre_quarantine_reason!r}"
                    if decision.pre_quarantine_reason else ""))
    recorded = asset.get("lifecycle_phase")
    verdict = ("MATCHES the recorded outcome" if recorded == decision.lifecycle_phase
               else f"DISAGREES with the recorded outcome ({recorded}) - investigate")
    lines.append(f"\n  re-derived outcome {decision.lifecycle_phase}: {verdict}")
    lines.append(f"  thresholds in force: " +
                 ", ".join(f"{sev}(min={t.get('min')},Q={t.get('quarantine_days')})"
                           for sev, t in sorted(cfg.severity_thresholds.items())))
    return "\n".join(lines)


def _derivation_dict(decision, asset) -> Dict[str, Any]:
    if decision is None:
        return {}
    return {
        "lifecycle_phase": decision.lifecycle_phase,
        "matches_recorded": decision.lifecycle_phase == asset.get("lifecycle_phase"),
        "in_scope": decision.in_scope,
        "scope_exclusion_reason": decision.scope_exclusion_reason,
        "pre_quarantine_reason": decision.pre_quarantine_reason,
        "exemption_categories": decision.exemption_categories,
        "asset_trace": decision.trace,
        "vulns": [{"plugin_id": v.plugin_id, "severity": v.severity, "age_in_days": v.age_in_days,
                   "phase": v.lifecycle_phase, "is_q_eligible": v.is_q_eligible,
                   "is_approved": v.is_approved, "stage": v.stage, "trace": v.trace}
                  for v in decision.vulns],
    }


def _ad_block(art: Artifacts, args, want: str, asset, groups: Dict[str, str], out) -> str:
    try:
        import verify_ad_parity as A
        ad = A._connect(art)
        info = ad.get_computer_info(args.host)
        memberships = {name: want in {C.short(m) for m in ad.get_group_members(name)}
                       for name in groups.values() if name}
        vip_by_user = ad.is_vip_computer(args.host)
    except Exception as exc:                              # noqa: BLE001
        return f"live AD query failed: {exc}"

    out["ad_live"] = {"info": info, "group_membership": memberships, "vip_by_see_also": vip_by_user}
    if not info:
        return "computer object not found in AD."

    rows = [("distinguishedName", info.get("DistinguishedName")),
            ("operatingSystem", info.get("OperatingSystem") or "(empty)"),
            ("whenCreated", info.get("Created")),
            ("lastLogon", info.get("LastLogonDate")),
            ("enabled", info.get("Enabled")),
            ("memberOf", ", ".join(info.get("MemberOf") or []) or "(none)"),
            ("VIP via seeAlso user", vip_by_user)]
    for name, is_member in memberships.items():
        rows.append((f"in {name}", is_member))
    body = C.table(["field", "value"], rows)
    if asset:
        drift = [(f, asset.get(k) or "", info.get(a) or "")
                 for f, k, a in (("distinguishedName", "ad_distinguished_name", "DistinguishedName"),
                                 ("operatingSystem", "ad_operating_system", "OperatingSystem"),
                                 ("whenCreated", "ad_created_date", "Created"))
                 if (asset.get(k) or "") != (info.get(a) or "")]
        if drift:
            body += "\n\nDIFFERS from what the run recorded:\n" + C.table(
                ["field", "run recorded", "AD now"], drift)
    return body


def _snapshot_block(snapshot: Dict[str, Any], want: str, out) -> str:
    status = snapshot.get("status") or {}
    found = []
    for bucket in ("pending_approval", "exempted", "approved"):
        for record in status.get(bucket) or []:
            if C.short(record.get("dns_name")) == want:
                found.append((bucket, record))
    out["snapshot"] = [{"bucket": b, **r} for b, r in found]
    if not found:
        return ("not listed in the review snapshot (no active findings, or gated out by the A1 "
                "scope check - the snapshot deliberately omits hosts that cannot be actioned)")
    body = []
    for bucket, record in found:
        body.append(f"bucket: {bucket}   reason: {record.get('reason', '-')}   "
                    f"phase: {record.get('lifecycle_phase')}   "
                    f"pre_q_reason: {record.get('pre_quarantine_reason') or '-'}")
        body.append(C.table(["plugin", "severity", "phase", "age", "days->Q"],
                            [(v.get("plugin_id"), v.get("severity"), v.get("phase"),
                              v.get("age"), v.get("days_until_quarantine"))
                             for v in record.get("vulnerabilities") or []]))
    return "\n".join(body)


def _approvals_block(approvals: Dict[str, Any], want: str, out) -> str:
    mine = {k: v for k, v in approvals.items() if C.short(k.split(":")[0]) == want}
    out["approvals"] = mine
    if not mine:
        return ("no approvals on file for this host - a Quarantine-eligible finding without an "
                "approval falls back to Pre-Quarantine")
    return C.table(["key", "plugin", "severity", "approved_at", "approved_by"],
                   [(k, v.get("plugin_id"), v.get("severity"), v.get("approved_at"),
                     v.get("approved_by")) for k, v in sorted(mine.items())])


def _audit_block(art: Artifacts, want: str, out) -> str:
    try:
        records = art.load_audit()
    except FileNotFoundError:
        return "(no audit log found)"
    mine = [r for r in records if C.short(r.get("dns_name")) == want]
    out["audit"] = mine
    if not mine:
        return "no AD group changes recorded for this host in the retained audit logs"
    return C.table(["timestamp", "action", "reason"],
                   [(r.get("timestamp"), r.get("action"), (r.get("reason") or "")[:60])
                    for r in mine])


def _log_block(art: Artifacts, want: str, limit: int, out) -> str:
    try:
        records = art.load_log()
    except FileNotFoundError:
        return "(no log found)"
    mine = [r for r in records
            if want in str(r.get("message", "")).lower()
            or C.short((r.get("data") or {}).get("dns_name")) == want]
    out["log"] = mine[-limit:]
    if not mine:
        return "no log lines mention this host (run with --debug for per-decision lines)"
    return C.table(["timestamp", "level", "phase", "message"],
                   [(str(r.get("timestamp"))[:19], r.get("level"),
                     (r.get("phase") or "").replace("Phase ", "P"),
                     str(r.get("message", ""))[:96]) for r in mine[-limit:]])


def _iso(value) -> str:
    ts = C.parse_ts(value)
    return ts.isoformat() if ts else ""


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--host", required=True, help="Hostname (FQDN or short name)")
    p.add_argument("--tenable", action="store_true", help="Also query Security Center live")
    p.add_argument("--ad", action="store_true", help="Also query Active Directory live")
    p.add_argument("--log-lines", type=int, default=40, help="How many log lines to show")
    p.add_argument("--repository-id", help="Override the repository id (with --tenable)")
    p.add_argument("--url", help="Override the Tenable.sc URL")
    p.add_argument("--access-key", help="Override the Tenable.sc access key")
    p.add_argument("--secret-key", help="Override the Tenable.sc secret key")
    args = p.parse_args(argv)

    result = trace(args)
    print(result["text"])
    if args.json:
        payload = {k: v for k, v in result.items() if k != "text"}
        Path(args.json).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        print(f"\nJSON written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
