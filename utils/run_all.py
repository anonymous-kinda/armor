#!/usr/bin/env python3
"""
Run the whole verification suite for a region and print one verdict.

    python utils/run_all.py --region CON                     # offline checks only
    python utils/run_all.py --region CON --tenable --ad      # full production proof
    python utils/run_all.py --region CON --tenable --ad --json verify_CON.json

Offline (always): the decision re-derivation, the artifact cross-checks, the
audit trail, and the count funnel. These need nothing but data/ and logs/, so
they can be run on any machine, including long after the run.

Live (opt-in): --tenable compares the export against a fresh Security Center
query; --ad compares recorded AD facts and the resulting group membership
against the live directory. Both are read-only.

Exit code: 0 if nothing failed, 1 if any check produced a FAIL (or any WARN
with --fail-on warn). Run it straight after the pipeline, from the same host,
so live drift stays small.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import CheckReport


def _ns(args, **extra) -> argparse.Namespace:
    base = {"region": args.region, "base_path": args.base_path, "limit": args.limit,
            "show": args.show, "json": None, "fail_on": args.fail_on}
    base.update(extra)
    return argparse.Namespace(**base)


def main(argv: Optional[List[str]] = None) -> int:
    p = C.base_parser(__doc__)
    p.add_argument("--tenable", action="store_true", help="Include the live Tenable.sc comparison")
    p.add_argument("--ad", action="store_true", help="Include the live Active Directory comparison")
    p.add_argument("--sample", type=int, help="Limit the live comparisons to N hosts")
    p.add_argument("--skip-funnel", action="store_true", help="Skip the count funnel report")
    args = p.parse_args(argv)

    reports: List[CheckReport] = []

    import verify_decisions
    import verify_state_consistency
    import verify_audit_trail

    for label, fn, namespace in [
        ("verify_decisions", verify_decisions.build_report,
         _ns(args, host=None, age_source="recorded", age_tolerance=1)),
        ("verify_state_consistency", verify_state_consistency.build_report, _ns(args)),
        ("verify_audit_trail", verify_audit_trail.build_report, _ns(args, run_id=None)),
    ]:
        reports.append(_safe(label, fn, namespace, args))

    if args.tenable:
        import verify_tenable_parity
        reports.append(_safe("verify_tenable_parity", verify_tenable_parity.build_report,
                             _ns(args, host=None, sample=args.sample, strict_drift=False,
                                 age_tolerance=1, max_pages=None, repository_id=None,
                                 url=None, access_key=None, secret_key=None), args))

    if args.ad:
        import verify_ad_parity
        reports.append(_safe("verify_ad_parity", verify_ad_parity.build_report,
                             _ns(args, host=None, sample=args.sample, skip_vip=False,
                                 skip_member_of=False), args))

    if not args.skip_funnel:
        import count_funnel
        reports.append(_safe("count_funnel", count_funnel.build_report,
                             _ns(args, tenable=args.tenable, ad=args.ad, repository_id=None), args))

    return C.finish(reports, args)


def _safe(label: str, fn, namespace, args) -> CheckReport:
    """A tool that blows up is a failed check, not a failed suite."""
    try:
        return fn(namespace)
    except Exception as exc:                      # noqa: BLE001
        report = CheckReport(name=label, description="(did not complete)", region=args.region)
        report.fail(f"{label}.crashed", label, f"{type(exc).__name__}: {exc}")
        return report


if __name__ == "__main__":
    raise SystemExit(main())
