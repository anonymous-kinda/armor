"""
Read-only comparison: what would ISE enforcement have applied, given what production ARMOR decided?

Takes the risk-exposure export (data/risk_exposure_<REGION>.jsonl; use the sandbox copy a `preview_run.py` run wrote),
reads two ISE collections with a read-only account (the ANC endpoint list and the ANC policy list), and reports:

  targets                 every host this run puts at Quarantine or Pre-Quarantine, with one status:
    already_applied         every MAC Tenable reports for it holds the expected ANC policy in ISE
    would_apply             none does: ISE enforcement would have to add it
    partial                 some MACs hold it, some do not (multi-NIC host)
    other_policy            a MAC holds a different ANC policy than the target tier/type
    unmappable              Tenable reports no usable MAC, so ISE could never be pointed at this host
    ambiguous_mac           a MAC is claimed by more than one host in the export; never decided by guess
  would_release           hosts that are NOT targets but hold one of the configured policies in ISE
  unmatched_ise_entries   ISE entries holding a configured policy whose MAC no export host reports (never released)
  foreign_policy_entries  ISE entries holding some other policy (not ARMOR's; counted, never listed)

The host-to-MAC mapping is Tenable's (asset and finding MACs). That is the same assumption the armor-iii observe run
makes with endpoint_source = "tenable": it says which MACs ISE holds a policy on, not that the MAC is the NIC that is
live on the network. The ANC list cannot say whether ISE knows an endpoint at all, only whether it holds a policy.

The tool has no write path: ise_readonly.py can only build GET requests, and this file never touches a changing call.
The password is read from the ARMOR_ISE_PASSWORD environment variable, never from an argument. Policy names are
runtime arguments (--policy KEY=NAME, or --policy-file); none are stored in the repository.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ise_readonly import IseApiError, IseUnreachable, ReadOnlyIseClient, normalize_mac  # noqa: E402

POLICY_KEYS = ("quarantine_server", "quarantine_workstation", "pre_quarantine_server", "pre_quarantine_workstation")
_TIER = {"quarantine": "quarantine", "prequarantine": "pre_quarantine", "pre_quarantine": "pre_quarantine"}
_SEVERITY = {"quarantine": 2, "pre_quarantine": 1}


def short_name(host: str) -> str:
    return (host or "").strip().lower().split(".")[0]


_PLACEHOLDER_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def _macs_of(value) -> Set[str]:
    """Every MAC in one field; a multi-NIC host can report several separated by newlines, commas or semicolons."""
    out = {normalize_mac(t) for t in re.split(r"[\s,;]+", str(value or ""))}
    return out - {""} - _PLACEHOLDER_MACS


def load_export(path: Path) -> Dict[str, dict]:
    """host short name -> {tier, kind, macs, collision}. When several records share a short name the winner is chosen
    as pipeline._build_reconciliation_inputs does (most severe outcome, then in_scope, then dns_name) and only the
    winner's MACs are used: two different machines can share a short name across domains."""
    records: Dict[str, List[dict]] = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                a = json.loads(line)
            except ValueError as e:
                raise ValueError(f"{path}:{n}: not JSON ({e})") from e
            name = short_name(a.get("name") or a.get("dns_name") or a.get("netbios_name") or "")
            if not name:
                continue
            tier = _TIER.get(str(a.get("lifecycle_phase", "")).lower()) if a.get("in_scope", True) else None
            kind = a.get("asset_type")
            if kind not in ("server", "workstation"):
                tier = None                      # unknown type: the reconciler never targets it
            macs = _macs_of(a.get("mac_address"))
            for v in a.get("vulnerabilities", []) or []:
                macs |= _macs_of(v.get("mac_address"))
            records.setdefault(name, []).append({"tier": tier, "kind": kind, "macs": macs,
                                                 "key": (_SEVERITY.get(tier, 0), bool(a.get("in_scope", True)),
                                                         str(a.get("dns_name", "")))})
    hosts: Dict[str, dict] = {}
    for name, recs in records.items():
        w = max(recs, key=lambda r: r["key"])
        hosts[name] = {"tier": w["tier"], "kind": w["kind"], "macs": w["macs"], "collision": len(recs) > 1}
    return hosts


def compare(hosts: Dict[str, dict], anc: Dict[str, str], policies_on_ise: Iterable[str],
            policy_map: Dict[str, str]) -> dict:
    on_ise = set(policies_on_ise)
    configured = {v for v in policy_map.values() if v}
    owners: Dict[str, Set[str]] = {}
    for name, h in hosts.items():
        for m in h["macs"]:
            owners.setdefault(m, set()).add(name)
    ambiguous = {m for m, o in owners.items() if len(o) > 1}

    targets: Dict[str, dict] = {}
    would_release: List[str] = []
    for name in sorted(hosts):
        h = hosts[name]
        macs = sorted(h["macs"])
        if h["tier"]:
            expected = policy_map.get(f"{h['tier']}_{h['kind']}", "")
            held = {m: anc.get(m) for m in macs}
            if not expected:
                status = "policy_not_configured"
            elif not macs:
                status = "unmappable"
            elif any(m in ambiguous for m in macs):
                status = "ambiguous_mac"
            else:
                have = [p for p in held.values() if p]
                if not have:
                    status = "would_apply"
                elif any(p != expected for p in have):
                    status = "other_policy"
                elif len(have) == len(macs):
                    status = "already_applied"
                else:
                    status = "partial"
            targets[name] = {"tier": h["tier"], "asset_type": h["kind"], "expected_policy": expected,
                             "status": status, "macs": len(macs), "macs_holding_policy": sum(1 for p in held.values() if p)}
        elif any(anc.get(m) in configured for m in macs if m not in ambiguous):
            would_release.append(name)

    unmatched: Dict[str, int] = {}
    foreign = 0
    for mac, pol in anc.items():
        if pol not in configured:
            foreign += 1
        elif mac not in owners:
            unmatched[pol] = unmatched.get(pol, 0) + 1
    by_status: Dict[str, int] = {}
    for t in targets.values():
        by_status[t["status"]] = by_status.get(t["status"], 0) + 1
    return {
        "counts": {"export_hosts": len(hosts), "targets": len(targets), "by_status": by_status,
                   "would_release": len(would_release), "ise_anc_entries": len(anc)},
        "targets": targets,
        "would_release": would_release,
        "unmatched_ise_entries": {"count": sum(unmatched.values()), "policies": unmatched},
        "foreign_policy_entries": foreign,
        "ambiguous_macs": len(ambiguous),
        "short_name_collisions": sum(1 for h in hosts.values() if h.get("collision")),
        "policies_missing_on_ise": sorted(k for k, v in policy_map.items() if v and v not in on_ise),
        "policies_not_configured": sorted(k for k in POLICY_KEYS if not policy_map.get(k)),
    }


def counts_only(report: dict) -> dict:
    """The report with every host name removed."""
    return {k: v for k, v in report.items() if k not in ("targets", "would_release")}


def render(report: dict, counts: bool) -> str:
    c = report["counts"]
    lines = ["ISE read-only comparison (nothing was changed in ISE or AD)",
             f"  hosts in export: {c['export_hosts']}   ISE ANC entries: {c['ise_anc_entries']}",
             f"  targets (Quarantine or Pre-Quarantine): {c['targets']}"]
    for s in ("already_applied", "would_apply", "partial", "other_policy", "unmappable", "ambiguous_mac", "policy_not_configured"):
        lines.append(f"    {s:16} {c['by_status'].get(s, 0)}")
    lines.append(f"  would release (hold a configured policy, not a target): {c['would_release']}")
    lines.append(f"  ISE entries matching no export host: {report['unmatched_ise_entries']['count']}")
    lines.append(f"  ISE entries holding another team's policy: {report['foreign_policy_entries']}")
    lines.append(f"  MACs claimed by more than one host: {report['ambiguous_macs']}")
    lines.append(f"  short names shared by several export records: {report['short_name_collisions']}")
    if report["policies_missing_on_ise"]:
        lines.append(f"  WARNING: policy not on this ISE for: {', '.join(report['policies_missing_on_ise'])}")
    if report["policies_not_configured"]:
        lines.append(f"  WARNING: no policy name given for: {', '.join(report['policies_not_configured'])}")
    if not counts:
        for s in ("would_apply", "partial", "other_policy", "unmappable", "ambiguous_mac", "policy_not_configured"):
            names = [n for n, t in report["targets"].items() if t["status"] == s]
            if names:
                lines.append(f"  {s}: {', '.join(names)}")
        if report["would_release"]:
            lines.append(f"  would_release: {', '.join(report['would_release'])}")
    return "\n".join(lines)


def _policy_map(args) -> Dict[str, str]:
    m: Dict[str, str] = {}
    if args.policy_file:
        m.update(json.loads(Path(args.policy_file).read_text(encoding="utf-8")))
    for item in args.policy or []:
        k, _, v = item.partition("=")
        m[k.strip()] = v.strip()
    bad = sorted(set(m) - set(POLICY_KEYS))
    if bad:
        raise SystemExit(f"unknown policy key(s) {bad}; expected {list(POLICY_KEYS)}")
    return m


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Read-only: what would ISE enforcement have applied for this export?")
    p.add_argument("--export", required=True, help="risk_exposure_<REGION>.jsonl (use the preview-run sandbox copy)")
    p.add_argument("--ise-url", required=True)
    p.add_argument("--ise-user", required=True, help="a read-only (ERS Operator) account; password in ARMOR_ISE_PASSWORD")
    p.add_argument("--ca-bundle", help="PEM file that REPLACES the system trust store for ISE")
    p.add_argument("--policy", action="append", help=f"KEY=ANC policy name; KEY is one of {', '.join(POLICY_KEYS)}")
    p.add_argument("--policy-file", help="JSON object of the same KEY: name pairs")
    p.add_argument("--json-out", help="write the full report here")
    p.add_argument("--counts-only", action="store_true", help="no host names in the printed or written report")
    p.add_argument("--allow-insecure-http", action="store_true", help="lab and tests only: accept an http:// ISE URL")
    a = p.parse_args(argv)

    if not a.ise_url.lower().startswith("https://") and not a.allow_insecure_http:
        raise SystemExit("--ise-url must be https:// (credentials travel in the request)")
    password = os.environ.get("ARMOR_ISE_PASSWORD", "")
    if not password:
        raise SystemExit("set ARMOR_ISE_PASSWORD (the password is never taken from an argument)")
    policy_map = _policy_map(a)
    try:
        hosts = load_export(Path(a.export))
        client = ReadOnlyIseClient(a.ise_url, a.ise_user, password, ca_bundle=a.ca_bundle,
                                   allow_http=a.allow_insecure_http)
        report = compare(hosts, client.list_anc(), client.list_policies(), policy_map)
    except (IseUnreachable, IseApiError, ValueError, OSError, KeyError, TypeError) as e:
        print(f"FAILED, nothing was changed: {e}", file=sys.stderr)
        return 1
    out = counts_only(report) if a.counts_only else report
    print(render(report, a.counts_only))
    if a.json_out:
        Path(a.json_out).write_text(json.dumps(out, indent=2, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
