#!/usr/bin/env python3
"""
Run the real pipeline against live Tenable and live AD, but intercept every
directory write - so you can see exactly what a run would do before it does it,
and prove that a run just completed is convergent.

    python utils/preview_run.py --region CON                    # what would the next run do?
    python utils/preview_run.py --region CON --expect-no-actions  # post-run idempotency proof
    python utils/preview_run.py --region CON --mock-data fuzzed.json

Two uses:

  PRE-FLIGHT   Before a change to thresholds, exemptions or approvals goes
               live, see the exact add/remove list it produces.

  CONVERGENCE  Immediately after a real run, a preview should plan *nothing* -
               the run already moved AD to the target state. Anything it still
               wants to do is either a host that was offline (deferred by
               design) or a genuine failure to converge. --expect-no-actions
               turns that into a pass/fail with a non-zero exit code.

How the isolation works, since ARMOR-III has no dry-run mode by design:

  * every path the pipeline writes to is redirected into a throwaway sandbox
    directory - the state file (approvals + snapshot) is COPIED there first, so
    the run sees real approvals but cannot modify the real file; the export,
    the audit log and the run log all land in the sandbox too;
  * [paths].squire_export_dir is rewritten in the sandbox's settings copy
    (_redirect_squire_dir). It is the one path ConfigProvider does not resolve
    against the install root, so a base_path alone would leave Phase 7 writing
    SQUIRE's live <REGION>_SQUIRE_Data.json;
  * ADService is wrapped in a proxy that passes reads straight through and
    records add_to_group / remove_from_group instead of performing them.

Reads are real: live Tenable, live AD, real online checks (--assume-online
skips the pings). Nothing outside the sandbox is written.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import uuid as uuidmod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as C
from _common import Artifacts


class InterceptedAD:
    """Read-through proxy over ADService that records writes instead of doing them.

    Every read (computer lookups, group rosters, VIP resolution) goes to the
    real directory, so the plan is computed from real ground truth. The two
    mutating calls return True - the value a successful change returns - so the
    pipeline continues exactly as it would have, and the actions it believes it
    performed are collected here instead of in AD.
    """

    def __init__(self, inner):
        self._inner = inner
        self.writes: List[Tuple[str, str, str]] = []

    def __getattr__(self, item):
        return getattr(self._inner, item)

    def add_to_group(self, computer_dn: str, group_dn: str) -> bool:
        self.writes.append(("ADD", computer_dn, group_dn))
        return True

    def remove_from_group(self, computer_dn: str, group_dn: str, member_name=None) -> bool:
        self.writes.append(("REMOVE", computer_dn, group_dn))
        return True


def preview(args, ad_override=None, tenable_override=None) -> int:
    art = Artifacts(base=args.base_path, region=args.region)
    sandbox = Path(args.sandbox) if args.sandbox else Path(tempfile.mkdtemp(prefix="armor-preview-"))
    _build_sandbox(art, sandbox)

    print(_banner(art, sandbox, args))

    from src.config.provider import ConfigProvider
    from src.core.approval_store import ApprovalStore
    from src.core.circuit_breaker import CircuitBreaker
    from src.core.pipeline import Pipeline
    from src.core.state_file import QuarantineStateFile
    from src.utils.audit_logger import AuditLogger
    from src.utils.logging_setup import setup_logging
    from src.utils.logging_utils import set_region_context, set_run_id
    from src.utils import network_utils

    setup_logging(sandbox / "logs", region=args.region,
                  level="DEBUG" if args.debug else "INFO")
    if not args.debug:
        # The sandbox log file still gets everything; the console keeps the
        # plan readable. --debug puts the run's own output back on screen.
        import logging
        root = logging.getLogger()
        root.handlers = [h for h in root.handlers
                         if isinstance(h, logging.FileHandler)
                         or not isinstance(h, logging.StreamHandler)]
    set_region_context(args.region)
    set_run_id("prev" + uuidmod.uuid4().hex[:4])

    config = ConfigProvider(config_path=sandbox / "src" / "config" / "settings.toml",
                            base_path=sandbox)
    state_file = QuarantineStateFile(config.get_state_path(args.region))
    approvals = ApprovalStore(state_file)
    approvals.load()

    # The overrides let a caller drive this whole flow against stand-in
    # services instead of live Tenable/AD; the CLI never passes them.
    # (utils/selftest.py builds its own Pipeline rather than going through
    # here, so nothing in-tree exercises them today.)
    tenable = tenable_override or _tenable(args, config, art)
    ad = InterceptedAD(ad_override or _ad(config, args.region))

    original_online = network_utils.is_system_online
    if args.assume_online:
        network_utils.is_system_online = lambda host, timeout=1000: True
    try:
        pipeline = Pipeline(
            config=config, tenable=tenable, ad=ad, approvals=approvals,
            audit=AuditLogger(config.audit_path(args.region)),
            circuit_breaker=CircuitBreaker(max_actions=config.quarantine.circuit_breaker_threshold),
            export_path=config.get_export_path(args.region),
            repository_ids=(ConfigProvider.split_repository_ids(args.repository_id, "--repository-id")
                            if args.repository_id else config.get_repository_ids(args.region)),
            region=args.region,
        )
        result = pipeline.execute(args.region)
    finally:
        network_utils.is_system_online = original_online

    exit_code = _render(result, ad, sandbox, args)

    if args.keep or args.sandbox:
        print(f"\nSandbox kept at {sandbox} (export, state, logs and audit from this preview).")
    else:
        shutil.rmtree(sandbox, ignore_errors=True)
    return exit_code


# ---------------------------------------------------------------------------

def _build_sandbox(art: Artifacts, sandbox: Path) -> None:
    (sandbox / "data").mkdir(parents=True, exist_ok=True)
    (sandbox / "logs").mkdir(parents=True, exist_ok=True)
    (sandbox / "src" / "config").mkdir(parents=True, exist_ok=True)
    settings = sandbox / "src" / "config" / "settings.toml"
    shutil.copy2(art.settings_path, settings)
    _redirect_squire_dir(settings)
    for source in (art.state_path, art.etp_path):
        if source.exists():
            shutil.copy2(source, sandbox / "data" / source.name)


# The one path ConfigProvider does NOT resolve against base_path, so the only
# pipeline write a sandbox alone does not contain.
SANDBOX_SQUIRE_DIR = "data/squire_preview"


def _redirect_squire_dir(settings: Path) -> None:
    """Point [paths].squire_export_dir at the sandbox in the copied settings.

    Every other path the pipeline writes is derived from the install root, so
    constructing ConfigProvider with base_path=sandbox is enough to contain it.
    This one is not: it normally points at SQUIRE's own input directory, and
    ConfigProvider uses absolute/drive-letter/UNC values as-is (see
    _is_absolute_destination) - so without this rewrite a preview on a
    production host would overwrite SQUIRE's live <REGION>_SQUIRE_Data.json
    with a preview of the *next* run's scan targets, and SQUIRE would go on to
    re-scan against it. A relative value resolves under base_path, so the file
    lands in the sandbox next to the export.

    Line-based on purpose: the file is copied back to nothing and only read by
    tomllib here, but keeping the edit to the one key leaves the rest of the
    operator's settings byte-for-byte intact for the banner and the log.
    """
    try:
        lines = settings.read_text(encoding="utf-8").splitlines(keepends=True)
    except OSError as exc:                                   # unreadable copy
        raise SystemExit(f"could not read sandbox settings.toml: {exc}")

    replacement = f"squire_export_dir = '{SANDBOX_SQUIRE_DIR}'\n"
    for i, line in enumerate(lines):
        if line.lstrip().startswith("squire_export_dir"):
            lines[i] = replacement
            break
    else:
        # No key to replace. Insert under an existing [paths] table rather than
        # appending a second one - tomllib rejects a duplicate table.
        for i, line in enumerate(lines):
            if line.strip() == "[paths]":
                lines.insert(i + 1, replacement)
                break
        else:
            if lines and not lines[-1].endswith("\n"):
                lines.append("\n")
            lines.append(f"\n[paths]\n{replacement}")

    settings.write_text("".join(lines), encoding="utf-8")


def _banner(art: Artifacts, sandbox: Path, args) -> str:
    return (
        "\n" + "=" * 78 +
        f"\nARMOR-III PREVIEW - region {args.region}"
        "\nNO ACTIVE DIRECTORY CHANGES WILL BE MADE. Reads are live; every group"
        "\nadd/remove is intercepted and listed instead."
        f"\n  reading state from : {art.state_path}"
        f"\n  sandbox (writes)   : {sandbox}"
        f"\n  started            : {datetime.now(timezone.utc).isoformat()}\n"
        + "=" * 78
    )


def _tenable(args, config, art: Artifacts):
    if args.mock_data:
        from src.services.mock_tenable_service import MockTenableService
        path = Path(args.mock_data)
        if not path.exists():
            raise SystemExit(f"mock data file not found: {path}")
        return MockTenableService(path)
    from src.services.tenable_service import TenableService
    creds = config.get_tenable_creds(args.region)
    if not creds or not all(creds.get(k) for k in ("url", "access_key", "secret_key")):
        raise SystemExit(f"no complete Tenable credentials found for region {args.region}")
    return TenableService(creds["url"], creds["access_key"], creds["secret_key"])


def _ad(config, region):
    from src.services.ad_service import ADService
    return ADService(config_provider=config, region=region)


def _render(result, ad: InterceptedAD, sandbox: Path, args) -> int:
    report = result.report
    print("\n" + "=" * 78)
    print("WOULD-BE ACTIVE DIRECTORY CHANGES")
    print("=" * 78)
    if not ad.writes:
        print("none - AD already matches this run's target state")
    else:
        print(C.table(["action", "computer", "group"],
                      [(action, dn.split(",")[0].replace("CN=", ""),
                        gdn.split(",")[0].replace("CN=", "")) for action, dn, gdn in ad.writes]))

    if report is not None:
        deferred = [a for a in report.actions if a.action_type == "SKIP_OFFLINE"]
        failed = [a for a in report.actions if a.action_type == "FAILED"]
        if deferred:
            print("\nDeferred because the host did not answer online (a real run would also "
                  "defer these):")
            print(C.table(["host", "group"],
                          [(a.asset_name, a.group_name) for a in deferred]))
        if failed:
            print("\nWould have FAILED:")
            print(C.table(["host", "group", "reason"],
                          [(a.asset_name, a.group_name, a.reason) for a in failed]))
        print("\n" + report.generate_summary())

    print("\n" + "=" * 78)
    print(f"Preview complete. assets={result.assets_processed} "
          f"planned_changes={len(ad.writes)} success={result.success}"
          + (f" reason={result.reason}" if result.reason else ""))
    print("=" * 78)

    if args.json:
        payload = {
            "region": args.region,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "assets_processed": result.assets_processed,
            "success": result.success,
            "reason": result.reason,
            "planned_changes": [{"action": a, "computer_dn": dn, "group_dn": g}
                                for a, dn, g in ad.writes],
        }
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"JSON written to {args.json}")

    if args.expect_no_actions and ad.writes:
        print("\nFAIL: --expect-no-actions was set but this preview plans "
              f"{len(ad.writes)} change(s). Directly after a clean run, a preview should plan "
              "nothing; each planned change is a host that did not converge (or new scan data "
              "that arrived since).")
        return 1
    if not result.success:
        return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--region", required=True, choices=C.REGIONS)
    p.add_argument("--base-path", default=str(C.REPO_ROOT), type=Path,
                   help="ARMOR-III install root holding data/ and logs/")
    p.add_argument("--mock-data", help="Use a mock Tenable JSON file instead of the live API")
    p.add_argument("--assume-online", action="store_true",
                   help="Skip the ICMP checks and treat every host as online")
    p.add_argument("--expect-no-actions", action="store_true",
                   help="Exit non-zero if any change is planned (post-run convergence proof)")
    p.add_argument("--sandbox", help="Write the sandbox here instead of a temp dir (implies --keep)")
    p.add_argument("--keep", action="store_true", help="Keep the sandbox directory afterwards")
    p.add_argument("--debug", action="store_true", help="DEBUG-level logging inside the sandbox")
    p.add_argument("--repository-id", help="Override the repository id from settings.toml")
    p.add_argument("--json", help="Write the planned changes to this path as JSON")
    args = p.parse_args(argv)
    return preview(args)


if __name__ == "__main__":
    raise SystemExit(main())
