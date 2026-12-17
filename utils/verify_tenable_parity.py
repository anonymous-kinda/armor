#!/usr/bin/env python3
"""
Prove the export faithfully represents what Tenable Security Center actually
holds - the check you would otherwise do by hand, opening a host in the SC
console and comparing First Seen / severity / plugin against the export.

    python utils/verify_tenable_parity.py --region CON
    python utils/verify_tenable_parity.py --region CON --host host5257.example.com
    python utils/verify_tenable_parity.py --region CON --sample 200

It re-queries SC for the same population the pipeline queried (same repository,
same severity filter) but fetches it a *different way*: sequential paging at a
different page size, one page at a time. That is deliberate. The pipeline
fetches page 0 and then pulls every remaining page in parallel off
`totalRecords`; if that ever drops, duplicates or misaligns a page, a
sequential re-fetch is what notices - a parallel re-fetch using the same code
would reproduce the same gap and call it a match.

Then, per (host, plugin), it compares every field the pipeline reads:
firstSeen -> first_seen (and the age derived from it, which is the entire
quarantine clock), severity, plugin name, IP, MAC, NetBIOS, asset UUID and
Tenable's OS fingerprint.

Live data moves. Findings whose firstSeen is *after* the run are reported as
drift, not as defects, and so are findings that have since been remediated -
both are counted separately so you can see how much of the delta is time and
how much is a real disagreement. Run this as soon after the pipeline run as you
can; --strict-drift turns those into failures when you know nothing changed.

Needs: Tenable credentials for the region (same env vars / secure store the
pipeline uses) and network access to SC. Read-only: it only issues analysis
queries.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts, CheckReport

# Deliberately not PAGE_SIZE from src/services/tenable_service.py: a different
# page size exercises different page boundaries.
VERIFY_PAGE_SIZE = 1000


def build_report(args) -> CheckReport:
    art = Artifacts(base=args.base_path, region=args.region)
    report = CheckReport(
        name="verify_tenable_parity",
        description=("Export vs a fresh, independently-paged Tenable.sc query: record counts "
                     "and every field the pipeline reads, per (host, plugin)."),
        region=args.region,
    )

    export = art.load_export()
    state = _try_state(art)
    run_time = C.run_timestamp(export, state, art)

    try:
        raw, total_records = _fetch(args, art, report)
    except Exception as exc:                      # noqa: BLE001 - surfaced as a finding
        report.fail("tenable.fetch", args.region, f"could not query Tenable.sc: {exc}")
        return report

    report.stats.update({
        "run timestamp (export)": run_time.isoformat(),
        "Tenable totalRecords": total_records,
        "rows fetched by this tool": len(raw),
        "page size used here": VERIFY_PAGE_SIZE,
        "assets in export": len(export),
        "findings in export": sum(len(a.get("vulnerabilities") or []) for a in export),
    })

    report.counted("tenable.total_records")
    if total_records is not None and len(raw) != int(total_records):
        report.fail("tenable.total_records", args.region,
                    "this tool's own sequential fetch did not return as many rows as SC says "
                    "exist - paging is losing records somewhere",
                    expected=int(total_records), actual=len(raw))

    compare_rows(report, raw, export, run_time, args)
    return report


def compare_rows(report: CheckReport, raw: Sequence[Dict[str, Any]],
                 export: Sequence[Dict[str, Any]], run_time, args) -> None:
    """Index both sides and compare them - everything after the fetch."""
    raw = _drop_superseded_rows(raw, export, report)
    live = _index_live(raw, report)
    exported = _index_export(export)
    _compare_counts(report, live, exported)
    _compare_fields(report, live, exported, run_time, args)


# ---------------------------------------------------------------------------

def _try_state(art: Artifacts) -> Optional[Dict[str, Any]]:
    try:
        return art.load_state()
    except (FileNotFoundError, ValueError):
        return None


def _fetch(args, art: Artifacts, report: CheckReport) -> Tuple[List[Dict[str, Any]], Optional[int]]:
    """Sequentially page the same query the pipeline runs, at a different page size."""
    from tenable.sc import TenableSC                      # noqa: PLC0415 - optional at import time

    url, access_key, secret_key = _credentials(args, art)
    repo_id = args.repository_id or _repository_id(art, args.region)
    report.stats["Tenable URL"] = url
    report.stats["repository id"] = repo_id

    sc = TenableSC(url, access_key=access_key, secret_key=secret_key)
    query = [("repository", "=", [{"id": r.strip()} for r in str(repo_id).split(",")]), ("severity", "=", "1,2,3,4")]

    rows: List[Dict[str, Any]] = []
    total: Optional[int] = None
    offset = 0
    while True:
        page = sc.analysis.vulns(*query, tool="vulndetails", sourceType="cumulative",
                                 json_result=True, offset=offset, limit=VERIFY_PAGE_SIZE)
        results = page.get("results", []) or []
        if total is None and page.get("totalRecords") is not None:
            total = int(page["totalRecords"])
        rows.extend(results)
        offset += VERIFY_PAGE_SIZE
        if not results or len(results) < VERIFY_PAGE_SIZE:
            break
        if total is not None and offset >= total:
            break
        if args.max_pages and offset // VERIFY_PAGE_SIZE >= args.max_pages:
            report.note(f"stopped after --max-pages {args.max_pages} page(s); "
                        "count checks are not meaningful on a partial fetch")
            break
    try:
        sc.logout()
    except Exception:                                     # noqa: BLE001 - best effort
        pass
    return rows, total


def _credentials(args, art: Artifacts):
    if args.url and args.access_key and args.secret_key:
        return args.url, args.access_key, args.secret_key
    try:
        from dotenv import load_dotenv                    # noqa: PLC0415
        load_dotenv()
    except ImportError:
        pass
    from src.config.provider import ConfigProvider        # noqa: PLC0415
    config = ConfigProvider(config_path=art.settings_path, base_path=art.base)
    creds = config.get_tenable_creds(art.region)
    if not creds or not all(creds.get(k) for k in ("url", "access_key", "secret_key")):
        raise RuntimeError(f"no complete Tenable credentials found for region {art.region} "
                           "(env vars, .env, or the encrypted secure store)")
    return creds["url"], creds["access_key"], creds["secret_key"]


def _repository_id(art: Artifacts, region: str) -> str:
    settings = art.load_settings()
    repo = (settings.get("regions", {}).get(region, {}) or {}).get("repository_id")
    if not repo:
        raise RuntimeError(f"no repository_id configured for region {region}")
    return str(repo)


# ---------------------------------------------------------------------------

def _drop_superseded_rows(raw: Sequence[Dict[str, Any]], export: Sequence[Dict[str, Any]],
                          report: CheckReport) -> List[Dict[str, Any]]:
    """Leave out live rows of agent identities the run superseded.

    With [quarantine].supersede_stale_agents = true, Phase 1 removes a stale agent
    UUID's findings from the inventory and records the UUID on the survivor's
    `superseded_identities`. Tenable.sc still returns those rows, so keyed on
    (host, plugin) they would read as findings the export lost (a plugin only the
    stale UUID reports) or be compared in place of the survivor's row (a plugin
    both report). Only `superseded_identities` counts: with the setting off the
    stale identity is merely reported in `would_supersede_identities` and is still
    exported as its own asset, so its rows must still be compared.
    """
    superseded = {str(ident.get("uuid")).lower()
                  for asset in export
                  for ident in (asset.get("superseded_identities") or [])
                  if ident.get("uuid")}
    if not superseded:
        return list(raw)
    kept = [r for r in raw if str(r.get("uuid") or "").lower() not in superseded]
    ignored = len(raw) - len(kept)
    if ignored:
        report.stats["SC rows from superseded agent identities (ignored)"] = ignored
        report.info("tenable.superseded_rows", "(fetch)",
                    f"{ignored} SC row(s) belong to {len(superseded)} agent identit(ies) the run "
                    "superseded (superseded_identities in the export); they are not compared",
                    actual=sorted(superseded))
    return kept


def _index_live(raw: Sequence[Dict[str, Any]], report: CheckReport) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    live: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    unusable = 0
    for row in raw:
        host = C.short(row.get("dnsName") or row.get("netbiosName") or row.get("ip"))
        plugin = str(row.get("pluginID", ""))
        if not host or not plugin:
            unusable += 1
            continue
        live[(host, plugin)].append(row)
    if unusable:
        report.warn("tenable.row_identity", "(fetch)",
                    f"{unusable} SC row(s) have no usable host identity or plugin id")

    # SC can return several rows for one (host, plugin) - different ports or
    # protocols. AssetRecord.add_vulnerability keys on uuid:plugin_id, so only
    # the FIRST one encountered survives into the export; if they disagree on
    # firstSeen, which one that is depends on page arrival order, which is not
    # deterministic once pages are fetched in parallel.
    for key, rows in live.items():
        if len(rows) > 1 and len({str(r.get("firstSeen")) for r in rows}) > 1:
            report.warn("tenable.duplicate_rows", f"{key[0]}:{key[1]}",
                        f"SC returns {len(rows)} rows for this host/plugin with differing "
                        "firstSeen values; only one survives de-duplication and which one is "
                        "not deterministic under parallel paging",
                        actual=sorted({str(r.get("firstSeen")) for r in rows}),
                        ports=sorted({str(r.get("port")) for r in rows}))
    return live


def _index_export(export: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    # A list per key, not last-write-wins: two exported assets can share a short
    # name (two agent identities supersession declined or was switched off for, or a
    # genuine cross-domain collision), and each one's finding must be compared.
    out: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for asset in export:
        host = C.short(asset.get("dns_name") or asset.get("name"))
        for vuln in asset.get("vulnerabilities") or []:
            out[(host, str(vuln.get("plugin_id")))].append({"asset": asset, "vuln": vuln})
    return dict(out)


def _matching_row(live_rows: Sequence[Dict[str, Any]], vuln: Dict[str, Any]) -> Dict[str, Any]:
    """The exported finding's own live row (same Tenable UUID, or no UUID for an
    agentless identity - see _same_uuid), else the first.

    `tenable_reported_uuid` first: on a virtual host the export's `uuid` is the
    synthetic `vw:<dns_name>` key and the value Tenable sent is kept there.
    """
    for r in live_rows:
        if _same_uuid(r, vuln):
            return r
    return live_rows[0]


# Keys the inventory synthesises when Tenable reported no UUID (an agentless scan).
# The finding normally keeps an empty uuid (only the asset gets the key); either
# way, such a finding's own live row is one with no uuid. "vw:" is not here: a virtual
# host keeps the UUID Tenable sent in tenable_reported_uuid.
_NO_UUID_PREFIXES = ("dns:", "netbios:", "ip:")


def _same_uuid(row: Dict[str, Any], vuln: Dict[str, Any]) -> bool:
    """Whether `row` is the exported finding's own live row."""
    have = str(row.get("uuid") or "").lower()
    own = str(vuln.get("uuid") or "").lower()
    if not vuln.get("tenable_reported_uuid") and (not own or own.startswith(_NO_UUID_PREFIXES)):
        return have == ""
    want = str(vuln.get("tenable_reported_uuid") or vuln.get("uuid") or "").lower()
    return bool(want) and have == want


def _compare_counts(report: CheckReport, live, exported) -> None:
    live_hosts = {h for h, _ in live}
    export_hosts = {h for h, _ in exported}
    report.stats["distinct hosts in SC now"] = len(live_hosts)
    report.stats["distinct hosts in export"] = len(export_hosts)
    report.stats["(host,plugin) pairs in SC now"] = len(live)
    report.stats["(host,plugin) pairs in export"] = len(exported)


def _compare_fields(report: CheckReport, live, exported, run_time, args) -> None:
    only_host = C.short(args.host) if args.host else None
    keys = set(live) | set(exported)
    if only_host:
        keys = {k for k in keys if k[0] == only_host}
        if not keys:
            report.fail("tenable.host_lookup", args.host,
                        "host appears in neither the export nor Tenable.sc")
            return
    elif args.sample:
        hosts = sorted({k[0] for k in keys})[: args.sample]
        keys = {k for k in keys if k[0] in set(hosts)}
        report.note(f"compared a sample of {len(hosts)} host(s) (--sample); "
                    "counts above still cover the whole region")

    new_since_run = remediated_since_run = 0

    for key in sorted(keys):
        host, plugin = key
        subject = f"{host}:{plugin}"
        live_rows = live.get(key)
        exp = exported.get(key)

        if live_rows and not exp:
            first_seen = C.parse_ts(live_rows[0].get("firstSeen"))
            if first_seen and first_seen > run_time:
                new_since_run += 1
                report.info("tenable.presence", subject,
                            "in SC but not in the export - first seen after the run, so the run "
                            "could not have known about it",
                            first_seen=first_seen.isoformat(), run_time=run_time.isoformat())
            else:
                report.fail("tenable.presence", subject,
                            "in SC (first seen before the run) but missing from the export - a "
                            "finding this run could not act on; check the log for dropped records",
                            first_seen=first_seen.isoformat() if first_seen else None,
                            severity=_sev(live_rows[0]), dns=live_rows[0].get("dnsName"))
            report.counted("tenable.presence")
            continue

        if exp and not live_rows:
            remediated_since_run += 1
            level = report.fail if args.strict_drift else report.info
            level("tenable.presence", subject,
                  "in the export but no longer in SC - normally means it was remediated or "
                  "mitigated after the run (the next run drops it, and a host whose findings all "
                  "disappear becomes a release candidate)",
                  actual=exp[0]["vuln"].get("lifecycle_phase"), run_time=run_time.isoformat())
            report.counted("tenable.presence")
            continue

        for entry in exp:
            row = _matching_row(live_rows, entry["vuln"])
            if len(exp) > 1 and not _same_uuid(row, entry["vuln"]):
                # Several identities exported for this (host, plugin) - supersession
                # off, or a short-name collision - and none of the live rows is this
                # one's. Comparing it against another identity's row would report
                # field drift that is not there; it is presence drift instead.
                remediated_since_run += 1
                level = report.fail if args.strict_drift else report.info
                level("tenable.presence", subject,
                      "an exported identity for this host and plugin has no live row of its "
                      "own in SC any more (another identity of the same name still has one)",
                      actual=entry["vuln"].get("uuid"), run_time=run_time.isoformat())
                report.counted("tenable.presence")
                continue
            _compare_entry(report, subject, row, entry["vuln"], entry["asset"], run_time, args)

    if new_since_run:
        report.stats["findings new in SC since the run"] = new_since_run
    if remediated_since_run:
        report.stats["export findings no longer in SC"] = remediated_since_run


def _compare_entry(report: CheckReport, subject: str, row: Dict[str, Any], vuln: Dict[str, Any],
                   asset: Dict[str, Any], run_time, args) -> None:
    report.counted("tenable.field_parity")

    _cmp(report, subject, "first_seen", _iso(row.get("firstSeen")), _iso(vuln.get("first_seen")),
         "the first_seen that the entire quarantine clock is derived from")
    _cmp(report, subject, "severity", _sev(row), vuln.get("severity"),
         "severity selects which age thresholds apply")
    _cmp(report, subject, "plugin_name", row.get("pluginName"), vuln.get("plugin_name"))
    _cmp(report, subject, "ip", row.get("ip"), vuln.get("ip_address"))
    _cmp(report, subject, "netbios", row.get("netbiosName"), vuln.get("netbios_name"))
    _cmp(report, subject, "mac", row.get("macAddress"), vuln.get("mac_address"))
    _cmp(report, subject, "uuid", row.get("uuid"), vuln.get("uuid"),
         "the asset UUID that groups findings into one AssetRecord")
    _cmp(report, subject, "tenable_os", row.get("operatingSystem"),
         asset.get("tenable_operating_system"), severity="info")

    # The arithmetic itself, against SC's own firstSeen rather than the
    # export's copy of it - this is the manual spot-check, automated.
    first_seen = C.parse_ts(row.get("firstSeen"))
    if first_seen:
        report.counted("tenable.age_arithmetic")
        expected_age = max(0, (run_time - first_seen).days)
        recorded = int(vuln.get("age_in_days") or 0)
        if abs(expected_age - recorded) > args.age_tolerance:
            report.fail("tenable.age_arithmetic", subject,
                        "age_in_days does not follow from SC's firstSeen and the run time",
                        expected=expected_age, actual=recorded,
                        first_seen=first_seen.isoformat(), run_time=run_time.isoformat())

    if args.host:
        _dump_host_row(report, subject, row, vuln, asset)


def _cmp(report: CheckReport, subject: str, field: str, live_value, export_value,
         why: str = "", severity: str = "fail") -> None:
    live_value = "" if live_value is None else live_value
    export_value = "" if export_value is None else export_value
    if str(live_value) == str(export_value):
        return
    message = f"{field} differs between Tenable.sc and the export"
    if why:
        message += f" - {why}"
    (report.info if severity == "info" else report.fail)(
        f"tenable.field.{field}", subject, message,
        expected=live_value, actual=export_value)


def _sev(row: Dict[str, Any]) -> str:
    sev = row.get("severity")
    if isinstance(sev, dict):
        return str(sev.get("name", ""))
    return str(sev or "")


def _iso(value) -> str:
    ts = C.parse_ts(value)
    return ts.isoformat() if ts else ""


def _dump_host_row(report: CheckReport, subject: str, row, vuln, asset) -> None:
    """Full side-by-side field dump for a single-host investigation."""
    rows = [
        ("firstSeen", _iso(row.get("firstSeen")), _iso(vuln.get("first_seen"))),
        ("lastSeen (SC only)", _iso(row.get("lastSeen")), "-"),
        ("severity", _sev(row), vuln.get("severity")),
        ("pluginName", row.get("pluginName"), vuln.get("plugin_name")),
        ("ip", row.get("ip"), vuln.get("ip_address")),
        ("netbiosName", row.get("netbiosName"), vuln.get("netbios_name")),
        ("macAddress", row.get("macAddress"), vuln.get("mac_address")),
        ("uuid", row.get("uuid"), vuln.get("uuid")),
        ("operatingSystem", row.get("operatingSystem"), asset.get("tenable_operating_system")),
        ("age_in_days", "-", vuln.get("age_in_days")),
        ("lifecycle_phase", "-", vuln.get("lifecycle_phase")),
        ("days_until_quarantine", "-", vuln.get("days_until_quarantine")),
    ]
    report.note(f"\n{subject}\n" + C.table(["field", "Tenable.sc", "export"], rows))


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--host", help="Compare a single host and print a field-by-field table")
    p.add_argument("--sample", type=int,
                   help="Compare only the first N hosts (alphabetically) - for a quick pass "
                        "over a very large region")
    p.add_argument("--strict-drift", action="store_true",
                   help="Treat findings that disappeared from SC since the run as failures "
                        "rather than expected drift")
    p.add_argument("--age-tolerance", type=int, default=1,
                   help="Days of slack allowed between age_in_days and (run time - firstSeen)")
    p.add_argument("--max-pages", type=int,
                   help="Stop after N pages (smoke test against a huge repository)")
    p.add_argument("--repository-id", help="Override the repository id from settings.toml")
    p.add_argument("--url", help="Override the Tenable.sc URL")
    p.add_argument("--access-key", help="Override the Tenable.sc access key")
    p.add_argument("--secret-key", help="Override the Tenable.sc secret key")
    args = p.parse_args(argv)
    return C.finish([build_report(args)], args)


if __name__ == "__main__":
    raise SystemExit(main())
