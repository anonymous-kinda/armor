"""
SQUIRE scan-targeting export.

SQUIRE is a separate service that re-scans quarantined hosts in Tenable to
confirm whether the findings that got them quarantined are actually fixed. It
reads one file per region, `<REGION>_SQUIRE_Data.json`, and picks from it the
single bucket matching the scan mode it was launched with.

Its schema is NOT ours to choose - `SQUIRE-II/src/infrastructure/config/
unified_config_loader.py` reads exactly three top-level keys off the JSON
(`quarantine`, `pre-quarantine`, `servers`), each `{"assets": [...],
"plugins": [...]}`, and each maps to its own POLICY_ID/SCAN_ID pair in
squire.conf. A key it does not recognise is silently ignored, so a renamed or
"improved" bucket does not fail loudly - SQUIRE just scans nothing. Keep the
three names exactly as they are.

Three decisions are worth stating because none is self-evident from the code:

MEMBERSHIP COMES FROM AD, NOT FROM THIS RUN'S DECISION. Every bucket is built
from `AssetRecord.ad_current_groups` - where AD actually had the host at the
end of the run, including this run's successful adds/removes (Phase 6 stamps
it, `_apply_action_to_membership` folds the deltas in). Using
`lifecycle_phase` instead would be the run's *intent*, and the two diverge
exactly where it matters: a host whose AD add failed is not quarantined and
must not be scanned as though it were, and an offline host that should have
been released still IS quarantined and still needs its findings confirmed.
Routing off the group name also settles server-vs-workstation from the same
fact as the phase, so the two can never come from different sources.

DRIVERS ARE `phase + not suppressed`, NOT `is_q_eligible`. The plugins in a
bucket are the findings that put the host there - the ones whose remediation
would release it, which is exactly what needs re-scanning. The obvious spelling
of that is `v.is_q_eligible`, and it is wrong here: the engine sets
is_q_eligible=False for EVERY PRE_QUARANTINE finding (eligibility_engine.py,
"Not yet Q eligible"), so the pre-quarantine bucket would ship zero plugins and
SQUIRE would scan those hosts against an empty policy. `not
v.suppression_reason` is equivalent at QUARANTINE phase - X1's mass-action cap
is the only thing that revokes is_q_eligible there, and it stamps the reason as
it does so - while still populating the aging bucket.

ONLY HOSTS THAT ANSWER ARE EXPORTED. A scan aimed at an unreachable host
confirms nothing - it consumes a scan window and comes back empty, which is
indistinguishable from "the findings are gone" - so every candidate is pinged
once and the silent ones are held over for a later run. See
build_squire_payload on why this is not the fleet-wide ping AssetRecord
.is_online warns against, and on why it agrees with the release gate.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from src.models.asset_record import AssetRecord
from src.models.enums import LifecyclePhase
from src.utils.network_utils import check_hosts_online
from src.utils.run_status import get_run_status, CATEGORY_SQUIRE_EXPORT

logger = logging.getLogger(__name__)

# The three keys SQUIRE reads. Order here is the order they are written, purely
# so the file reads top-down the way an operator expects.
BUCKET_QUARANTINE = "quarantine"
BUCKET_PRE_QUARANTINE = "pre-quarantine"
BUCKET_SERVERS = "servers"
SQUIRE_BUCKETS: Tuple[str, ...] = (
    BUCKET_QUARANTINE,
    BUCKET_PRE_QUARANTINE,
    BUCKET_SERVERS,
)

# settings.toml security_groups key -> (SQUIRE bucket, the lifecycle phase whose
# findings put a host in THAT group).
#
# SQUIRE has three buckets and ARMOR has four groups, so the two server groups
# merge: SQUIRE runs one "servers" scan mode against one policy and does not
# distinguish a quarantined server from a pre-quarantined one. The phase still
# differs per group, so a merged server host contributes the findings that
# actually drove it - QUARANTINE findings if it is in the Q server group,
# PRE_QUARANTINE findings if it is in the pre-Q one.
_GROUP_ROUTING: Dict[str, Tuple[str, LifecyclePhase]] = {
    "workstation": (BUCKET_QUARANTINE, LifecyclePhase.QUARANTINE),
    "pre_q_workstation": (BUCKET_PRE_QUARANTINE, LifecyclePhase.PRE_QUARANTINE),
    "server": (BUCKET_SERVERS, LifecyclePhase.QUARANTINE),
    "pre_q_server": (BUCKET_SERVERS, LifecyclePhase.PRE_QUARANTINE),
}


def _scan_target(asset: AssetRecord) -> str:
    """
    The string SQUIRE hands to Tenable as a scan target.

    IP first: it is what SQUIRE's own sample inputs carry, and it needs no
    resolution on the scanner side. dns_name is the fallback for a host Tenable
    reported without one - worth scanning by name rather than dropping, even
    though ARMOR's dns_name format is not stable run to run (see
    host_identity.short_name).
    """
    return (asset.ip_address or "").strip() or (asset.dns_name or "").strip()


def _driver_plugin_ids(asset: AssetRecord, phase: LifecyclePhase) -> Set[int]:
    """
    Plugin IDs of the findings that put this host at `phase` - see the module
    docstring on why this is not `is_q_eligible`.

    SQUIRE types plugins as int (it writes them into a scan policy); ARMOR
    carries plugin_id as str throughout, because it is also an approval-key
    component and a dict key. A non-numeric id cannot be a Tenable plugin, so
    it is dropped here rather than corrupting the policy.
    """
    plugin_ids: Set[int] = set()
    for vuln in asset.vulnerabilities:
        if vuln.lifecycle_phase != phase or vuln.suppression_reason:
            continue
        try:
            plugin_ids.add(int(vuln.plugin_id))
        except (TypeError, ValueError):
            logger.warning(
                "Skipping non-numeric plugin id %r on %s for the SQUIRE export",
                vuln.plugin_id, asset.dns_name,
                extra={"dns_name": asset.dns_name, "plugin_id": vuln.plugin_id},
            )
    return plugin_ids


def _iso_z(moment: datetime) -> str:
    """
    ISO-8601 with a "Z" suffix rather than "+00:00".

    Both are the same instant and SQUIRE parses either (datetime.fromisoformat
    learned "Z" in 3.11, which SQUIRE runs), but "Z" is what its own sample
    inputs and every other timestamp it handles carry. An aware value is
    normalised to UTC first so the swap can only ever fire on a genuine UTC
    offset; a naive one is left exactly as isoformat rendered it rather than
    being stamped with a timezone it never claimed.
    """
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.isoformat().replace("+00:00", "Z")


def build_squire_payload(
    assets: Iterable[AssetRecord],
    security_groups: Dict[str, str],
    region: str,
    last_updated: datetime,
    online_check: Optional[Callable[[Iterable[str]], Dict[str, bool]]] = None,
) -> Dict[str, Any]:
    """
    Build the SQUIRE payload. Does not mutate the assets.

    An asset lands in a bucket once per group it is actually in, so a host
    caught mid-tier-change (ad_group_state == "both") is offered to both scan
    modes rather than silently belonging to neither.

    ONLY REACHABLE HOSTS ARE EXPORTED. A Tenable scan against a host that is not
    answering produces no findings to confirm remediation with - it just burns a
    scan window and lands in SQUIRE's results as an indistinguishable blank - so
    every candidate is pinged once and the unreachable ones are dropped from
    both lists (the plugin list is a per-bucket union, so a host that is not
    being scanned must not contribute the plugins nobody is scanning for).
    This is NOT the fleet ping that AssetRecord.is_online warns against: the
    candidate set is exactly the hosts AD already has in a quarantine or
    pre-quarantine group, which is the same small population Phase 6 is willing
    to ping on a release. `online_check` is the batch checker (injected for
    tests, defaulting to network_utils.check_hosts_online) - the same injection
    QuarantineActionExecutor takes for its own online gate.

    A host that stays offline is therefore never re-scanned and never confirmed
    remediated - but it is also never released, because a Quarantine REMOVE is
    online-gated for the same reason (S-02). The two gates agree by design.
    """
    # AD returns group names in whatever case the object was created with, and
    # settings.toml is hand-edited, so match case-insensitively - the same trap
    # _stamp_ad_membership and QuarantineReconciler document for their own
    # name matching.
    name_to_key = {
        name.casefold(): key
        for key, name in security_groups.items()
        if key in _GROUP_ROUTING and name
    }

    targets: Dict[str, List[str]] = {bucket: [] for bucket in SQUIRE_BUCKETS}
    seen: Dict[str, Set[str]] = {bucket: set() for bucket in SQUIRE_BUCKETS}
    plugins: Dict[str, Set[int]] = {bucket: set() for bucket in SQUIRE_BUCKETS}
    dropped_no_target = 0
    dropped_offline = 0

    # Routing first, reachability second: the candidates are what gets pinged,
    # so the ping runs once over the whole batch (concurrently, inside
    # check_hosts_online) instead of one blocking ping per asset in the loop -
    # the same shape Phase 6 uses for its release checks.
    candidates: List[Tuple[AssetRecord, List[str], str]] = []

    for asset in assets:
        keys = [
            name_to_key[group.casefold()]
            for group in asset.ad_current_groups
            if group.casefold() in name_to_key
        ]
        if not keys:
            continue

        target = _scan_target(asset)
        if not target:
            # In a quarantine group but Tenable gave us neither an IP nor a DNS
            # name, so there is nothing SQUIRE could aim a scan at. Counted
            # rather than passed through as "" - an empty string in the target
            # list is a scan config SQUIRE would accept and fail on.
            dropped_no_target += 1
            logger.warning(
                "Host in a quarantine group has no IP or DNS name; omitted from the "
                "SQUIRE export (uuid=%s, groups=%s)",
                asset.uuid, asset.ad_current_groups,
                extra={"uuid": asset.uuid, "ad_current_groups": asset.ad_current_groups},
            )
            continue

        candidates.append((asset, keys, target))

    check = online_check or check_hosts_online
    online = check([target for _, _, target in candidates]) if candidates else {}

    for asset, keys, target in candidates:
        # .get(..., False) rather than a bare lookup: check_hosts_online only
        # returns the hosts it actually checked, and an unknown answer is not
        # evidence the host is up. Erring toward "skip" costs one deferred
        # re-scan; erring the other way puts a dead target in a scan policy.
        if not online.get(target, False):
            dropped_offline += 1
            logger.debug(
                "Host %s (%s) is in a quarantine group but did not answer; omitted "
                "from the SQUIRE export - a scan against it would return nothing",
                asset.dns_name, target,
                extra={"dns_name": asset.dns_name, "scan_target": target,
                       "ad_current_groups": asset.ad_current_groups},
            )
            continue

        for key in keys:
            bucket, phase = _GROUP_ROUTING[key]
            # The two server groups merge into one bucket, so the same host can
            # reach `servers` twice. Dedupe on the target, not the asset.
            if target.casefold() not in seen[bucket]:
                seen[bucket].add(target.casefold())
                targets[bucket].append(target)
            plugins[bucket] |= _driver_plugin_ids(asset, phase)

    payload: Dict[str, Any] = {
        "region": region,
        "last_updated": _iso_z(last_updated),
    }
    for bucket in SQUIRE_BUCKETS:
        payload[bucket] = {
            "assets": targets[bucket],
            "plugins": sorted(plugins[bucket]),
        }

    # Diagnostics, not schema - SQUIRE ignores keys it does not recognise, and
    # these are the only record of a host that AD says is quarantined but that
    # no scan will cover this cycle.
    if dropped_no_target:
        payload["dropped_no_target"] = dropped_no_target
    if dropped_offline:
        payload["dropped_offline"] = dropped_offline

    return payload


def export_squire_json(
    path: Path,
    assets: Iterable[AssetRecord],
    security_groups: Dict[str, str],
    region: str,
    last_updated: datetime,
    online_check: Optional[Callable[[Iterable[str]], Dict[str, bool]]] = None,
) -> bool:
    """
    Write the SQUIRE payload for one region. Returns True on success.

    DEGRADES rather than raises, and that is the deliberate half of the
    raise-vs-degrade rule (CLAUDE.md, Failure handling). By the time this runs
    the AD writes are already done and correct; a SQUIRE file that could not be
    written makes the run incomplete, not wrong, and aborting here would throw
    away a finished region's work over a downstream consumer's input file.

    What it must never do is leave SQUIRE a file that *parses* but is empty -
    that is indistinguishable from "nothing is quarantined" and silently stops
    the re-scan. So both failure paths leave the previous file untouched: the
    write goes to a temp file and lands with a single atomic replace (never a
    delete followed by a move), and a region with no security groups configured
    (where Phase 6 skipped every membership stamp, so every bucket would come
    out empty for a reason that has nothing to do with the fleet) is refused
    outright.
    """
    if not security_groups:
        logger.error(
            "No security groups configured for region %s - skipping the SQUIRE export. "
            "Membership could not be read, so every bucket would be empty, which SQUIRE "
            "cannot tell apart from 'nothing is quarantined'. Leaving %s as it was.",
            region, path,
        )
        get_run_status().degrade(
            CATEGORY_SQUIRE_EXPORT, f"{region}: no security groups configured"
        )
        return False

    payload = build_squire_payload(
        assets, security_groups, region, last_updated, online_check=online_check
    )
    temp_path = path.with_name(path.name + ".tmp")

    try:
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(temp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=4)
            f.write("\n")

        # Single atomic swap, NOT unlink-then-rename. Those are two calls with
        # a window between them: if the destination is removed and the move
        # then fails (a share that drops, an AV hold on the temp file), the
        # previous target list is already gone and SQUIRE reads an absent file
        # as "nothing is quarantined" - the exact outcome this function's
        # temp-then-move exists to prevent. Path.replace is os.replace, which
        # overwrites atomically on POSIX and on Windows (MoveFileEx with
        # MOVEFILE_REPLACE_EXISTING), so the unlink is unnecessary as well as
        # unsafe.
        temp_path.replace(path)

    except Exception as e:
        logger.error(
            "Failed to write the SQUIRE export for %s to %s: %s",
            region, path, e, exc_info=True,
        )
        # Guarded separately, and not with missing_ok= alone: that only
        # swallows FileNotFoundError, while an unreachable destination raises
        # NotADirectoryError/OSError from the unlink itself. Letting the
        # CLEANUP throw would propagate out of this handler and abort the run -
        # the exact outcome the degrade below exists to prevent, reached only
        # on the path where something has already gone wrong.
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            logger.debug("Could not remove the SQUIRE temp file %s", temp_path, exc_info=True)
        get_run_status().degrade(CATEGORY_SQUIRE_EXPORT, f"{region}: {e}")
        return False

    logger.info(
        "SQUIRE export written to %s (quarantine: %d host(s)/%d plugin(s); "
        "pre-quarantine: %d/%d; servers: %d/%d; %d host(s) omitted as offline)",
        path,
        len(payload[BUCKET_QUARANTINE]["assets"]), len(payload[BUCKET_QUARANTINE]["plugins"]),
        len(payload[BUCKET_PRE_QUARANTINE]["assets"]), len(payload[BUCKET_PRE_QUARANTINE]["plugins"]),
        len(payload[BUCKET_SERVERS]["assets"]), len(payload[BUCKET_SERVERS]["plugins"]),
        payload.get("dropped_offline", 0),
        extra={
            "squire_export_path": str(path),
            "squire_quarantine_assets": len(payload[BUCKET_QUARANTINE]["assets"]),
            "squire_quarantine_plugins": len(payload[BUCKET_QUARANTINE]["plugins"]),
            "squire_pre_quarantine_assets": len(payload[BUCKET_PRE_QUARANTINE]["assets"]),
            "squire_pre_quarantine_plugins": len(payload[BUCKET_PRE_QUARANTINE]["plugins"]),
            "squire_servers_assets": len(payload[BUCKET_SERVERS]["assets"]),
            "squire_servers_plugins": len(payload[BUCKET_SERVERS]["plugins"]),
            "squire_dropped_no_target": payload.get("dropped_no_target", 0),
            "squire_dropped_offline": payload.get("dropped_offline", 0),
        },
    )
    return True
