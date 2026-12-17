import json
import logging
import re
from datetime import datetime
from typing import Dict, List, Optional, Pattern, Set
from pathlib import Path
from dataclasses import asdict
from src.core.identity_supersession import first_observed, resolve
from src.models.asset_record import AssetRecord
from src.models.vuln_record import VulnRecord
from src.utils.host_identity import DEFAULT_VIRTUAL_HOST_PATTERN

logger = logging.getLogger(__name__)


def _json_default(value):
    """json.dumps fallback: sets (e.g. AssetRecord.plugin_ids) become sorted
    lists rather than a stringified {'a', 'b'}; EVERY datetime (first_seen,
    last_seen, patch_date and the four enrichment dates) uses isoformat() so
    Elastic's dynamic date detection recognizes them - str(datetime) uses a
    space separator that it won't match; everything else falls back to str()."""
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


class AssetInventory:
    """
    In-memory container for the current run's asset and vulnerability inventory.
    Stateless: Builds fresh from Tenable data each run.
    """
    
    def __init__(
        self,
        virtual_host_pattern: Optional[Pattern[str]] = None,
        supersede_stale_agents: bool = False,
    ):
        """
        virtual_host_pattern: compiled, case-insensitive regex identifying
        virtual machines by dns_name (ConfigProvider.get_virtual_host_pattern()).
        Optional so AssetInventory stays constructible standalone in tests and
        so src/core/ keeps depending on plain values rather than reaching for a
        ConfigProvider of its own; Pipeline passes the configured one, and
        ConfigProvider.get_virtual_host_pattern() can never return None.

        The fallback comes from src/utils/host_identity.py - the leaf module
        both this and ConfigProvider depend on - rather than from the config
        package, so neither layer owns a value the other has to import across
        a boundary to stay consistent with.
        """
        self.assets: Dict[str, AssetRecord] = {} # Keyed by UUID
        self.metadata: Dict = {}
        self._virtual_host_pattern: Pattern[str] = virtual_host_pattern or re.compile(
            DEFAULT_VIRTUAL_HOST_PATTERN, re.IGNORECASE
        )
        # Findings discarded by build_inventory() because no identifier of any
        # kind could be resolved (see the identifier ladder below). Counted, not
        # just warned about: each one is a real Tenable finding this run cannot
        # act on, and at INFO verbosity the per-record warnings are the only
        # trace they ever existed. ExecutionReport reports the total.
        self.dropped_no_identifier: int = 0
        # Findings discarded by AssetRecord.add_vulnerability() as duplicates of
        # a (uuid, plugin_id) already held. Tenable legitimately reports the same
        # finding more than once, so this is normal attrition rather than a
        # fault - but it has to be COUNTED, not inferred: it is the third term in
        # "parsed = in inventory + identifier-less + collapsed", and without it
        # that identity does not close and every duplicate looks like a finding
        # that vanished for no reason.
        self.duplicates_collapsed: int = 0
        # Assets whose key came from the virtual-host rule rather than Tenable's
        # UUID. Surfaced at INFO (not just the DEBUG build-stats line it used to
        # share with the other rungs) because the pattern is now configurable
        # and unanchored: a mistuned one silently overwrites real UUIDs across
        # the fleet, and a sudden jump in this number is the first symptom.
        self.virtual_assets: int = 0
        # Agent-identity supersession ([quarantine].supersede_stale_agents).
        # OFF by default: the stale record is only REPORTED (would_supersede_*),
        # never removed. ON: removed and counted in superseded_*.
        self._supersede = supersede_stale_agents is True
        self._agent_keys: Set[str] = set()
        self.superseded_assets: int = 0
        self.superseded_findings: int = 0
        self.would_supersede_assets: int = 0
        self.would_supersede_findings: int = 0

    def build_inventory(self, vulnerabilities: List[VulnRecord]) -> None:
        """
        Build asset inventory from a list of vulnerability records.
        Groups vulnerabilities by Asset UUID.
        Handles Virtual Workstations (VW/VD) by identifying via DNS name.
        """
        logger.info(f"Building inventory from {len(vulnerabilities)} vulnerabilities...")

        # Reset rather than accumulate: build_inventory() rebuilds self.assets
        # from scratch, so its drop count must describe this build only.
        self.dropped_no_identifier = 0
        self.duplicates_collapsed = 0
        self.virtual_assets = 0
        self.superseded_assets = 0
        self.superseded_findings = 0
        self.would_supersede_assets = 0
        self.would_supersede_findings = 0
        self._agent_keys = set()

        # Configured via [quarantine].virtual_host_pattern (see settings.toml
        # for the naming convention and the false-positive tuning note); the
        # default matches the production convention of "vw"/"vd" followed by
        # digits, plus the older dot-bounded "host.vw.corp" form.
        vw_regex = self._virtual_host_pattern
        
        for vuln in vulnerabilities:
            # Identifier Logic
            # Priority:
            # 1. VW Regex on DNS (Overrides UUID for Virtual Workstations)
            # 2. Tenable UUID (Standard)
            # 3. DNS Name (Fallback 1)
            # 4. NetBIOS Name (Fallback 2)
            # 5. IP Address (Fallback 3)

            asset_key = None
            
            # 1. VW Check
            #
            # This rung is the only one that overwrites a POPULATED uuid: the
            # rungs below synthesize a key precisely because Tenable reported
            # none. The overwrite is deliberate - cloned VMs all report their
            # master image's UUID, so keying on it merges dozens of distinct
            # machines into one AssetRecord - but it is also destructive, so
            # both the fact (is_virtual) and the discarded value
            # (tenable_reported_uuid) are RECORDED rather than left implicit in
            # the "vw:" key prefix and a DEBUG line.
            is_virtual = False
            reported_uuid = ""
            if vuln.dns_name and vw_regex.search(vuln.dns_name):
                 is_virtual = True
                 reported_uuid = vuln.uuid
                 asset_key = f"vw:{vuln.dns_name.lower()}"
                 vuln.uuid = asset_key # Synthetic UUID
                 vuln.tenable_reported_uuid = reported_uuid
                 logger.debug("Resolved Asset Key [%s] via VW Regex for %s (Tenable-reported UUID: %s)",
                              asset_key, vuln.dns_name, reported_uuid or "<none>")

            # 2. UUID
            elif vuln.uuid:
                asset_key = vuln.uuid
                self._agent_keys.add(asset_key)  # Tenable-reported UUID only

            # 3. DNS Name
            elif vuln.dns_name:
                asset_key = f"dns:{vuln.dns_name.lower()}"
                logger.debug("Resolved Asset Key [%s] via DNS fallback (No UUID)", asset_key)

            # 4. NetBIOS Name
            elif vuln.netbios_name:
                asset_key = f"netbios:{vuln.netbios_name.lower()}"
                logger.debug("Resolved Asset Key [%s] via NetBIOS fallback", asset_key)

            # 5. IP Address
            elif vuln.ip_address:
                asset_key = f"ip:{vuln.ip_address}"
                logger.debug("Resolved Asset Key [%s] via IP fallback", asset_key)

            if not asset_key:
                self.dropped_no_identifier += 1
                logger.warning("Skipping vulnerability %s with NO usable identifier (UUID, DNS, NetBIOS, or IP)", vuln.plugin_id)
                continue
                
            if asset_key not in self.assets:
                # Create new asset record
                # If original UUID was empty, we assign our synthetic key as the UUID
                final_uuid = vuln.uuid if vuln.uuid else asset_key
                
                self.assets[asset_key] = AssetRecord(
                    uuid=final_uuid,
                    dns_name=vuln.dns_name or "",
                    netbios_name=vuln.netbios_name or "",
                    ip_address=vuln.ip_address or "",
                    mac_address=vuln.mac_address or "",
                    # Set from the rung that resolved THIS asset's key, i.e.
                    # from the first finding that created it - the same
                    # one-time-seed rule as the identity fields above. A later
                    # finding for the same host takes the same branch (the key
                    # is what routed it here), so there is nothing to re-check.
                    is_virtual=is_virtual,
                    tenable_reported_uuid=reported_uuid,
                    # Diagnostic only (see AssetRecord.tenable_operating_system) -
                    # seeded from this first vuln, same precedent as the identity
                    # fields above; not re-checked on later vulns for this asset.
                    tenable_operating_system=vuln.operating_system or "",
                )
                logger.debug("Created new AssetRecord for key [%s] (IP: %s, DNS: %s)", asset_key, vuln.ip_address, vuln.dns_name)
            
            # Add vuln to asset. add_vulnerability() silently ignores a repeat
            # of a (uuid, plugin_id) it already holds, so the length check is
            # what makes that drop visible - there is no return value to read.
            _before = len(self.assets[asset_key].vulnerabilities)
            self.assets[asset_key].add_vulnerability(vuln)
            if len(self.assets[asset_key].vulnerabilities) == _before:
                self.duplicates_collapsed += 1
            
        self._resolve_stale_agent_identities()

        # Counted over self.assets - the inventory - rather than incremented as
        # assets are created, because build_inventory() deliberately does NOT
        # clear self.assets. Incrementing would describe only the latest build
        # while every consumer (ExecutionReport's per-asset pass, the export)
        # reports on the whole dict, and the two would silently diverge.
        self.virtual_assets = sum(1 for a in self.assets.values() if a.is_virtual)

        # Log Summary of Resolution Methods
        if logger.isEnabledFor(logging.DEBUG):
            uuid_count = sum(1 for k in self.assets.keys() if ':' not in k) # Rough heuristic for UUIDs
            dns_count = sum(1 for k in self.assets.keys() if k.startswith('dns:'))
            
            logger.debug(f"Inventory Build Stats: VWs={self.virtual_assets}, UUIDs={uuid_count}, DNS-Fallbacks={dns_count}")
            
        if self.dropped_no_identifier:
            logger.warning(
                "%d of %d vulnerability record(s) were DROPPED with no usable identifier "
                "(UUID, DNS, NetBIOS or IP) and are absent from this run's inventory entirely",
                self.dropped_no_identifier, len(vulnerabilities),
                extra={"dropped_no_identifier": self.dropped_no_identifier,
                       "input_records": len(vulnerabilities)},
            )

        logger.info(
            "Inventory built. Total unique assets: %d (%d identified as virtual; findings: "
            "%d in inventory, %d duplicate(s) collapsed, %d with no usable identifier)",
            len(self.assets), self.virtual_assets,
            sum(len(a.vulnerabilities) for a in self.assets.values()),
            self.duplicates_collapsed, self.dropped_no_identifier,
            extra={"duplicates_collapsed": self.duplicates_collapsed,
                   "dropped_no_identifier": self.dropped_no_identifier,
                   "virtual_assets": self.virtual_assets,
                   "superseded_assets": self.superseded_assets,
                   "superseded_findings": self.superseded_findings,
                   "would_supersede_assets": self.would_supersede_assets,
                   "would_supersede_findings": self.would_supersede_findings},
        )

    def _resolve_stale_agent_identities(self) -> None:
        """
        Find Tenable agent identities that are provably a stale earlier image of
        another (re-imaged machine; rules in identity_supersession). With
        supersession ON the stale record is removed and recorded on the
        survivor. With it OFF (default) nothing changes: the pair is only
        reported, on the survivor's would_supersede_identities and in the log.
        """
        agent_assets = [self.assets[k] for k in self._agent_keys if k in self.assets]
        resolution = resolve(agent_assets)

        for decision in resolution.supersessions:
            stale, survivor, identity = decision.stale, decision.survivor, decision.identity
            fields = {
                "short_name": survivor.name,
                "superseded_uuid": identity.uuid,
                "superseded_last_seen": identity.last_seen.isoformat() if identity.last_seen else None,
                "current_uuid": survivor.uuid,
                "current_first_seen": first_observed(survivor).isoformat(),
                "finding_count": identity.finding_count,
                "matched_on": identity.matched_on,
            }
            if self._supersede:
                del self.assets[stale.uuid]  # an agent asset's key IS its uuid
                self._agent_keys.discard(stale.uuid)
                survivor.superseded_identities.append(identity)
                self.superseded_assets += 1
                self.superseded_findings += identity.finding_count
                logger.info("Superseded stale Tenable agent identity", extra=fields)
            else:
                survivor.would_supersede_identities.append(identity)
                self.would_supersede_assets += 1
                self.would_supersede_findings += identity.finding_count
                logger.info(
                    "Stale Tenable agent identity would be superseded "
                    "(supersede_stale_agents is off; nothing removed)", extra=fields)

        for declined in resolution.declined:
            logger.info(
                "Stale agent identity not superseded",
                extra={
                    "short_name": declined.survivor.name,
                    "stale_uuid": declined.stale.uuid,
                    "current_uuid": declined.survivor.uuid,
                    "decline_reason": declined.reason,
                },
            )

    def export_to_json(
        self,
        path: Path,
        region: str = "",
        run_id: str = "",
        run_timestamp: str = "",
    ) -> None:
        """
        Export the full inventory to NDJSON (one AssetRecord per line) for
        Elastic/SIEM ingestion. At ~15k assets/region, this lets shippers
        (Filebeat/Logstash) stream and bulk-index line-by-line instead of
        parsing one multi-MB JSON array into memory.

        region/run_id/run_timestamp are stamped onto every line when supplied.
        They are NOT AssetRecord fields - an asset is not run-aware and should
        not become so - but without them a line in Elastic cannot be attributed
        to a run at all, and every consumer had to recover the run time from
        the log instead. They make every other field here filterable per run.
        """
        temp_path = path.with_suffix('.tmp')
        try:
            # Ensure directory exists
            if not path.parent.exists():
                path.parent.mkdir(parents=True, exist_ok=True)

            # Atomic write
            run_meta = {
                key: value
                for key, value in (
                    ("region", region),
                    ("run_id", run_id),
                    ("run_timestamp", run_timestamp),
                )
                if value
            }
            with open(temp_path, 'w', encoding='utf-8') as f:
                for asset in self.assets.values():
                    record = asdict(asset)
                    if run_meta:
                        record.update(run_meta)
                    f.write(json.dumps(record, default=_json_default))
                    f.write('\n')

            if path.exists():
                path.unlink()
            temp_path.rename(path)

            logger.info(f"Exported {len(self.assets)} assets to {path}")

        except Exception as e:
            logger.error(f"Failed to export risk exposure data: {e}", exc_info=True)
            temp_path.unlink(missing_ok=True)
            raise
