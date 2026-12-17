#!/usr/bin/env python3
"""
Prove the two things only live Active Directory can prove: that the AD facts
the run made decisions from were read correctly, and that AD ended up in the
state the run intended.

    python utils/verify_ad_parity.py --region CON
    python utils/verify_ad_parity.py --region CON --host workstation01
    python utils/verify_ad_parity.py --region CON --sample 300 --skip-vip

Two halves:

  INPUTS   For each exported asset, re-read the computer object and compare
           distinguishedName, operatingSystem, whenCreated and memberOf against
           what the run recorded - then re-derive the server/workstation/unknown
           classification and the A1 scope-gate verdict from the live values.
           A wrong OS string here is not cosmetic: it decides whether a host is
           in ARMOR's remit at all, and "Unknown OS" silently reconciles an
           existing quarantine membership away.

  OUTCOME  Read all four security-group rosters and compare them against the
           target state in the export. After a clean run these must be equal.
           Any difference has to be explained by an audit record - an offline
           release that was deferred (S-02), or a failed action - and anything
           left over is a host in the wrong group right now.

Windows + pywin32 + a domain-joined session with rights to read the directory.
Read-only: it issues LDAP reads and never calls add/remove.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts, CheckReport

QUARANTINE = "Quarantine"
PRE_QUARANTINE = "PreQuarantine"


def build_report(args, ad=None) -> CheckReport:
    art = Artifacts(base=args.base_path, region=args.region)
    report = CheckReport(
        name="verify_ad_parity",
        description=("Live AD vs the export: computer attributes and classification the run "
                     "decided from, and the group membership the run was supposed to produce."),
        region=args.region,
    )

    export = art.load_export()
    settings = art.load_settings()
    groups = C.group_names(settings, args.region)
    vip_groups = ((settings.get("quarantine", {}) or {}).get("exemptions", {}) or {}).get("vip_groups", [])

    if ad is None:
        try:
            ad = _connect(art)
        except Exception as exc:                    # noqa: BLE001 - reported, not raised
            report.skip("ad.*", f"could not create an AD connection: {exc}")
            report.note("This tool needs a domain-joined Windows host with pywin32 installed "
                        "and rights to read AD; the offline tools still run without it.")
            return report

    report.stats.update({
        "assets in export": len(export),
        "security groups": groups,
        "VIP groups configured": vip_groups or "(none)",
    })

    _check_group_dns(report, ad, groups)
    _check_attributes(report, ad, export, vip_groups, args)
    _check_group_convergence(report, ad, export, groups, art)
    return report


def _connect(art: Artifacts):
    from src.config.provider import ConfigProvider       # noqa: PLC0415
    from src.services.ad_service import ADService        # noqa: PLC0415
    config = ConfigProvider(config_path=art.settings_path, base_path=art.base)
    return ADService(config_provider=config, region=art.region)


# ---------------------------------------------------------------------------
# INPUTS
# ---------------------------------------------------------------------------

def _check_group_dns(report: CheckReport, ad, groups: Dict[str, str]) -> None:
    """A group name that does not resolve fails every action taken against it."""
    for key, name in sorted(groups.items()):
        if not name:
            report.fail("ad.group_config", key, "no group name configured for this tier")
            continue
        report.counted("ad.group_config")
        try:
            dn = ad.get_group_dn(name)
        except Exception as exc:                    # noqa: BLE001
            report.fail("ad.group_config", name, f"group DN lookup raised: {exc}")
            continue
        if not dn:
            report.fail("ad.group_config", name,
                        "configured group does not resolve to a DN in AD - every add/remove "
                        "against it fails and the region silently stops being enforced")


def _check_attributes(report: CheckReport, ad, export: Sequence[Dict[str, Any]],
                      vip_groups: Sequence[str], args) -> None:
    assets = _select(export, args)
    names = [a.get("dns_name") for a in assets if a.get("dns_name")]
    if not names:
        report.skip("ad.attributes", "no assets with a dns_name to look up")
        return
    report.stats["assets compared against live AD"] = len(names)

    try:
        ad.get_computers_batch(names)               # warms the directory cache
    except Exception as exc:                        # noqa: BLE001
        report.fail("ad.attributes", "(batch)", f"batched AD lookup raised: {exc}")
        return

    vip_lower = {g.lower() for g in vip_groups}

    for asset in assets:
        host = asset.get("dns_name") or asset.get("name") or ""
        if not host:
            continue
        try:
            info = ad.get_computer_info(host)
        except Exception as exc:                    # noqa: BLE001
            report.fail("ad.attributes", host, f"AD lookup raised: {exc}")
            continue
        report.counted("ad.attributes")

        if not info:
            if asset.get("ad_distinguished_name"):
                report.fail("ad.attributes", host,
                            "the run found this computer in AD but it does not resolve now - "
                            "if that is a deletion, the next run gates it out of scope and "
                            "reconciles away any quarantine membership",
                            expected=asset.get("ad_distinguished_name"), actual=None)
            else:
                report.info("ad.attributes", host,
                            "not in AD now, and the run did not find it either (scope gate: "
                            f"{asset.get('scope_exclusion_reason')!r})")
            continue

        live_dn = info.get("DistinguishedName") or ""
        live_os = info.get("OperatingSystem") or ""
        live_created = info.get("Created") or ""
        live_member_of = list(info.get("MemberOf") or [])

        if live_dn != (asset.get("ad_distinguished_name") or ""):
            report.fail("ad.attributes", host,
                        "distinguishedName differs from what the run recorded - the OU exclusion "
                        "check is a substring match on this value, and actions target this DN",
                        expected=live_dn, actual=asset.get("ad_distinguished_name"))
        if live_os != (asset.get("ad_operating_system") or ""):
            report.fail("ad.attributes", host,
                        "operatingSystem differs from what the run recorded - it decides scope "
                        "and server/workstation classification",
                        expected=live_os, actual=asset.get("ad_operating_system"),
                        tenable_os=asset.get("tenable_operating_system"))
        if live_created != (asset.get("ad_created_date") or ""):
            report.warn("ad.attributes", host,
                        "whenCreated differs from what the run recorded (drives the minimum "
                        "system age downgrade)",
                        expected=live_created, actual=asset.get("ad_created_date"))

        # Classification and scope re-derived from the LIVE values.
        report.counted("ad.classification")
        is_server, is_workstation = _classify(live_os)
        if (is_server, is_workstation) != (bool(asset.get("is_server")), bool(asset.get("is_workstation"))):
            report.fail("ad.classification", host,
                        "server/workstation/unknown classification does not follow from AD's "
                        "current operatingSystem",
                        expected=(is_server, is_workstation),
                        actual=(asset.get("is_server"), asset.get("is_workstation")),
                        ad_os=live_os)

        report.counted("ad.scope_gate")
        scope_reason = ("" if (live_dn and live_os and "windows" in live_os.lower())
                        else "Not in AD" if not live_dn
                        else "Non-Windows OS" if live_os else "Unknown OS")
        if scope_reason != (asset.get("scope_exclusion_reason") or ""):
            report.fail("ad.scope_gate", host,
                        "the A1 scope verdict does not follow from AD's current attributes",
                        expected=scope_reason or "(in scope)",
                        actual=asset.get("scope_exclusion_reason") or "(in scope)",
                        dn=live_dn, ad_os=live_os)

        if not args.skip_member_of:
            report.counted("ad.member_of")
            recorded = set(asset.get("ad_member_of") or [])
            live = set(live_member_of)
            # Quarantine groups legitimately differ: the export holds pre-run
            # membership and the run then changed it. Everything else should not.
            quarantine_related = {g for g in recorded ^ live if _is_quarantine_group(g)}
            other_diff = (recorded ^ live) - quarantine_related
            if other_diff:
                report.warn("ad.member_of", host,
                            "group membership outside the quarantine groups changed since the "
                            "run - relevant if any of these are VIP groups",
                            expected=sorted(recorded), actual=sorted(live),
                            differing=sorted(other_diff))

        if not args.skip_vip:
            _check_vip(report, ad, asset, host, live_member_of, vip_lower)


def _check_vip(report: CheckReport, ad, asset: Dict[str, Any], host: str,
               live_member_of: Sequence[str], vip_lower: Set[str]) -> None:
    report.counted("ad.vip")
    by_group = bool({g.lower() for g in live_member_of} & vip_lower)
    try:
        by_user = bool(ad.is_vip_computer(host))
    except Exception as exc:                        # noqa: BLE001
        report.warn("ad.vip", host, f"VIP (seeAlso) lookup raised: {exc}")
        return
    expected = by_group or by_user
    if expected != bool(asset.get("is_vip")):
        report.fail("ad.vip", host,
                    "VIP status does not follow from AD - VIP caps the worst outcome at "
                    "Pre-Quarantine, so getting it wrong either shields a host that should be "
                    "quarantined or quarantines one that should be shielded",
                    expected=expected, actual=asset.get("is_vip"),
                    by_group_membership=by_group, by_see_also_user=by_user,
                    recorded_reason=asset.get("vip_reason"))


# ---------------------------------------------------------------------------
# OUTCOME
# ---------------------------------------------------------------------------

def _check_group_convergence(report: CheckReport, ad, export: Sequence[Dict[str, Any]],
                             groups: Dict[str, str], art: Artifacts) -> None:
    live: Dict[str, Set[str]] = {}
    for key in ("server", "workstation", "pre_q_server", "pre_q_workstation"):
        name = groups.get(key)
        if not name:
            continue
        try:
            live[key] = {C.short(n) for n in ad.get_group_members(name)}
        except Exception as exc:                    # noqa: BLE001
            report.fail("ad.group_read", name, f"reading the group roster raised: {exc}")
            return

    target_q: Set[str] = set()
    target_pre_q: Set[str] = set()
    servers: Set[str] = set()
    display: Dict[str, str] = {}
    for host, records in C.index_export(export).items():
        asset = C.pick_winner(records)
        display[host] = asset.get("dns_name") or host
        if asset.get("is_server"):
            servers.add(host)
        phase = asset.get("lifecycle_phase")
        if phase == QUARANTINE:
            target_q.add(host)
        elif phase == PRE_QUARANTINE:
            target_pre_q.add(host)

    deferred, failed = _audit_exceptions(art)
    live_q = live.get("server", set()) | live.get("workstation", set())
    live_pre_q = live.get("pre_q_server", set()) | live.get("pre_q_workstation", set())

    report.stats.update({
        "live Quarantine members": len(live_q),
        "live Pre-Quarantine members": len(live_pre_q),
        "target Quarantine": len(target_q),
        "target Pre-Quarantine": len(target_pre_q),
        "offline releases deferred (from audit)": len(deferred),
    })

    for tier, live_set, target_set in (("Quarantine", live_q, target_q),
                                       ("Pre-Quarantine", live_pre_q, target_pre_q)):
        for host in sorted(target_set - live_set):
            report.counted("ad.group_convergence")
            report.fail("ad.group_convergence", display.get(host, host),
                        f"target phase is {tier} but the host is not in the {tier} group now",
                        expected=f"member of {tier}", actual="not a member")
        for host in sorted(live_set - target_set):
            report.counted("ad.group_convergence")
            if host in deferred:
                report.info("ad.group_convergence", display.get(host, host),
                            f"still in the {tier} group because its release was deferred - the "
                            "host was offline this run (S-02); a future run releases it")
            elif host in failed:
                report.fail("ad.group_convergence", display.get(host, host),
                            f"still in the {tier} group because the removal FAILED this run",
                            actual=failed[host])
            else:
                report.fail("ad.group_convergence", display.get(host, host),
                            f"in the {tier} group but nothing this run targets it - it should "
                            "have been released, and no audit record explains why it was not",
                            expected="not a member",
                            in_export=host in display,
                            target_phase=(C.pick_winner(C.index_export(export)[host]).get("lifecycle_phase")
                                          if host in display else "(not in export)"))

    # Server hosts must live in the server-tier group, not the workstation one.
    for key, tier, expect_server in (("server", "Quarantine", True),
                                     ("workstation", "Quarantine", False),
                                     ("pre_q_server", "Pre-Quarantine", True),
                                     ("pre_q_workstation", "Pre-Quarantine", False)):
        for host in sorted(live.get(key, set())):
            if host not in display:
                continue                            # ghost host: no classification this run
            report.counted("ad.group_split")
            if (host in servers) != expect_server:
                report.fail("ad.group_split", display[host],
                            f"host is in {groups.get(key)} but this run classifies it as "
                            f"{'a server' if host in servers else 'a workstation'}",
                            expected=("server tier" if host in servers else "workstation tier"),
                            actual=groups.get(key))


def _audit_exceptions(art: Artifacts):
    """Hosts whose group state legitimately differs from target, per the audit log."""
    deferred: Set[str] = set()
    failed: Dict[str, str] = {}
    try:
        records = art.load_audit()
    except FileNotFoundError:
        return deferred, failed
    for record in records:
        action = str(record.get("action", ""))
        host = C.short(record.get("dns_name"))
        if not host:
            continue
        if action.endswith("_skipped_offline"):
            deferred.add(host)
        elif action.endswith("_failed"):
            failed[host] = str(record.get("reason", ""))
    return deferred, failed


# ---------------------------------------------------------------------------

def _select(export: Sequence[Dict[str, Any]], args) -> List[Dict[str, Any]]:
    if args.host:
        want = C.short(args.host)
        return [a for a in export if C.short(a.get("dns_name")) == want or a.get("name") == want]
    if args.sample:
        return sorted(export, key=lambda a: a.get("dns_name") or "")[: args.sample]
    return list(export)


def _classify(ad_os: str):
    """
    (is_server, is_workstation) from AD's live operatingSystem, mirroring
    AssetRecord.classify_type: POSITIVE identification of Windows first, then
    "server" splits the two, and both False is a real third outcome.

    This used to type any non-empty OS as a workstation and carried the legacy
    PowerShell `'red hat' -> Server` case on top, so a realm-joined RHEL host
    came back as a Windows server - a false FAIL against an engine that had
    already been corrected to call it unknown.
    """
    low = (ad_os or "").lower()
    if "windows" not in low:
        return False, False
    is_server = "server" in low
    return is_server, not is_server


def _is_quarantine_group(name: str) -> bool:
    low = name.lower()
    return "quarantine" in low or "_preq_" in low or "quarantined" in low


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--host", help="Check a single host")
    p.add_argument("--sample", type=int, help="Check only the first N assets (by dns_name)")
    p.add_argument("--skip-vip", action="store_true",
                   help="Skip VIP re-derivation (the seeAlso sweep is the slowest AD query)")
    p.add_argument("--skip-member-of", action="store_true",
                   help="Skip the non-quarantine memberOf comparison")
    args = p.parse_args(argv)
    return C.finish([build_report(args)], args)


if __name__ == "__main__":
    raise SystemExit(main())
