import logging
from collections import Counter
from typing import Dict, Iterable, List, Optional, Set, Tuple
from dataclasses import dataclass

from src.models.enums import LifecyclePhase
from src.models.asset_record import AssetRecord
from src.core.asset_inventory import AssetInventory
from src.core.eligibility_engine import EligibilityEngine, SUPPRESSION_SAFETY_CAP
from src.core.approval_store import ApprovalStore
from src.core.circuit_breaker import CircuitBreaker
from src.core.reconciler import QuarantineReconciler
from src.core.quarantine_action_executor import QuarantineActionExecutor
from src.services.tenable_service import TenableService
from src.services.ad_service import ADService
from src.utils.audit_logger import AuditLogger
from src.config.provider import ConfigProvider
from src.core.etp_manager import EtpManager
from src.core.snapshot_manager import SnapshotManager
from src.core.state_file import QuarantineStateFile
from src.core.reporting import ExecutionReport, DROP_NO_IDENTIFIER, DROP_PARSE_FAILURE
from src.core.squire_export import export_squire_json
from src.utils.logging_utils import get_run_id, phase
from src.utils.run_status import get_run_status, CATEGORY_TENABLE_PARSE
from src.utils.host_identity import short_name as _short_name
from pathlib import Path


logger = logging.getLogger(__name__)

@dataclass
class PipelineResult:
    success: bool
    halted: bool = False
    reason: str = ""
    assets_processed: int = 0
    report: Optional[ExecutionReport] = None

class Pipeline:
    # Ranks LifecyclePhase by how action-worthy it is, most severe first.
    # POAM/ERROR are never actually assigned by EligibilityEngine today (see
    # CLAUDE.md) but are ranked for completeness rather than defaulting them
    # to 0 alongside COMPLIANT/RESOLVED, which would be the wrong direction
    # if they're ever wired up.
    _PHASE_SEVERITY: Dict[LifecyclePhase, int] = {
        LifecyclePhase.QUARANTINE: 4,
        LifecyclePhase.PRE_QUARANTINE: 3,
        LifecyclePhase.POAM: 2,
        LifecyclePhase.ERROR: 1,
        LifecyclePhase.COMPLIANT: 0,
        LifecyclePhase.RESOLVED: 0,
    }

    @staticmethod
    def _group_by_short_name(
        assets: Iterable[AssetRecord],
    ) -> Dict[str, List[AssetRecord]]:
        """Every AssetRecord, grouped by AD join key - winners AND collision
        losers alike. Shared by _build_reconciliation_inputs (which picks one
        winner per group) and Phase 6's post-action write-back (which must
        update every group member, since they all represent the same real AD
        object)."""
        by_name: Dict[str, List[AssetRecord]] = {}
        for asset in assets:
            if asset.name:
                by_name.setdefault(asset.name, []).append(asset)
        return by_name

    @staticmethod
    def _build_reconciliation_inputs(
        assets: Iterable[AssetRecord],
    ) -> Tuple[Dict[str, LifecyclePhase], Set[str], Dict[str, AssetRecord], List[Tuple[str, List[str], str]]]:
        """
        Build the three per-short-name structures Phase 6 reconciliation needs
        (target_phases, server_hosts, assets_by_name) from this run's asset
        inventory, keyed by AssetRecord.name - the reconciler's AD join key
        (lowercased, domain-suffix-stripped short name).

        More than one AssetRecord can normalize to the same short name - most
        commonly the same physical host under two Tenable UUIDs (a stale scan
        record alongside a fresh one after an agent reinstall), or a genuine
        cross-domain short-name collision (see QuarantineReconciler's
        docstring: AD computer short names are assumed unique across the
        domain, which this method does not assume about Tenable's asset keys).
        AD only has ONE object per short name, so a collision must resolve to
        a single target rather than being left to a dict comprehension's
        last-write-wins - which silently picked whichever asset the inventory
        dict happened to iterate last, an order driven by Tenable's page
        pagination rather than anything meaningful, and just as capable of
        dropping a genuine Quarantine target as of dropping a stale Compliant
        one.

        Resolution: prefer the more severe lifecycle_phase (_PHASE_SEVERITY),
        so a collision can never cause a real Quarantine-eligible host to be
        silently skipped in favor of a stale Compliant duplicate; ties broken
        by in_scope then dns_name for a deterministic, reproducible pick.
        target_phases, server_hosts and assets_by_name are all sourced from
        that SAME winning asset, so the phase a host is reconciled to and the
        AD identity (distinguished_name) later used to act on it never come
        from two different Tenable records.

        Returns (target_phases, server_hosts, assets_by_name, collisions) -
        collisions is a list of (short_name, [dns_names involved], winner's
        dns_name) for the caller to log and report. A collision is a
        data-quality signal worth surfacing, not something to resolve quietly.

        Also STAMPS AssetRecord.short_name_collision_with on every asset in a
        colliding group (the same "record it where a reader will look" move
        SnapshotManager makes with in_snapshot). The run log and the execution
        report both name the collision, but only the export can answer it per
        host - and per host is what distinguishes the two causes: two records
        for one machine left behind by an agent reinstall, versus two
        genuinely DIFFERENT machines sharing a short name across domains, only
        one of which ARMOR can ever act on.
        """
        by_name = Pipeline._group_by_short_name(assets)

        target_phases: Dict[str, LifecyclePhase] = {}
        server_hosts: Set[str] = set()
        assets_by_name: Dict[str, AssetRecord] = {}
        collisions: List[Tuple[str, List[str], str]] = []

        for name, group in by_name.items():
            if len(group) > 1:
                winner = max(
                    group,
                    key=lambda a: (
                        Pipeline._PHASE_SEVERITY.get(a.lifecycle_phase, 0),
                        a.in_scope,
                        a.dns_name,
                    ),
                )
                collisions.append((name, [a.dns_name for a in group], winner.dns_name))
                for asset in group:
                    asset.short_name_collision_with = [
                        other.dns_name for other in group if other is not asset
                    ]
            else:
                winner = group[0]

            target_phases[name] = winner.lifecycle_phase
            assets_by_name[name] = winner
            if winner.is_server:
                server_hosts.add(name)

        return target_phases, server_hosts, assets_by_name, collisions

    @staticmethod
    def _cap_only_demotions(assets_by_name) -> Set[str]:
        """Join keys whose target is Pre-Quarantine ONLY because the X1 cap held back an approved finding.

        Read off recorded state, re-deciding nothing: in scope, at PRE_QUARANTINE, at least one finding at QUARANTINE
        that is approved and carries SUPPRESSION_SAFETY_CAP, and no host-wide shield (every exemption category except
        X1's own plugin-scoped tag, plus the is_vip/is_excluded flags). Undo the cap and that finding is approved and
        eligible again, so the cap is the only cause. pre_quarantine_reason is not used: it names the actionable
        cause first."""
        hosts = set()
        for name, asset in assets_by_name.items():
            if not getattr(asset, "in_scope", False) or asset.lifecycle_phase != LifecyclePhase.PRE_QUARANTINE:
                continue
            host_wide = [c for c in asset.exemption_categories if c != EligibilityEngine.EXEMPTION_SAFETY_CAP]
            if host_wide or asset.is_vip or asset.is_excluded:
                continue
            if any(v.lifecycle_phase == LifecyclePhase.QUARANTINE and v.is_approved
                   and v.suppression_reason == SUPPRESSION_SAFETY_CAP for v in asset.vulnerabilities):
                hosts.add(name)
        return hosts

    def _record_x1_trips(self, report: ExecutionReport, region: str, security_groups) -> None:
        """Say, per plugin that tripped the X1 cap, how many hosts left Quarantine because of it and how many are
        still in a Quarantine group. Read off recorded state and the report; decides and changes nothing.

        A host is attributed to a tripped plugin when it is a cap-only demotion (_cap_only_demotions) carrying an
        approved, capped finding of that plugin. Released = an executed Quarantine REMOVE this run; waiting = still in
        a Quarantine group at the end of the run (offline, failed or not attempted).
        """
        trips = getattr(self.engine, "x1_trips", None)
        if not isinstance(trips, (list, tuple)) or not trips:
            return
        _, _, assets_by_name, _ = self._build_reconciliation_inputs(self.repo.assets.values())
        capped = self._cap_only_demotions(assets_by_name)
        q_groups = {(security_groups or {}).get(k, "") or k for k in self._Q_GROUP_KEYS}
        removed = {_short_name(a.asset_name) for a in report.actions
                   if a.action_type == "REMOVE" and a.group_name in q_groups}
        released_all: Set[str] = set()
        waiting_all: Set[str] = set()
        for trip in trips:
            hosts = [h for h in capped
                     if any(v.plugin_id == trip.plugin_id and v.is_approved and v.suppression_reason == SUPPRESSION_SAFETY_CAP
                            and v.lifecycle_phase == LifecyclePhase.QUARANTINE for v in assets_by_name[h].vulnerabilities)]
            released_hosts = {h for h in hosts if h in removed and not (set(assets_by_name[h].ad_current_groups) & q_groups)}
            waiting_hosts = {h for h in hosts if set(assets_by_name[h].ad_current_groups) & q_groups}
            released, waiting = len(released_hosts), len(waiting_hosts)
            released_all |= released_hosts
            waiting_all |= waiting_hosts
            report.record_x1_trip(trip.plugin_id, trip.plugin_name, trip.count, trip.limit, released, waiting)
            logger.warning(
                "X1 cap effect for plugin %s (%s): %d host(s) left Quarantine this run because of the cap, %d still in "
                "a Quarantine group (offline, failed or not attempted). [X1]",
                trip.plugin_id, trip.plugin_name or "name unknown", released, waiting,
                extra={"exemption_stage": "X1", "event": "x1_cap_effect", "plugin_id": trip.plugin_id,
                       "plugin_name": trip.plugin_name, "eligible_findings": trip.count, "max_limit": trip.limit,
                       "released": released, "waiting": waiting})
            self.audit.log_action("x1_cap_tripped", region=region, plugin_id=trip.plugin_id,
                                  plugin_name=trip.plugin_name, count=trip.count, limit=trip.limit,
                                  released=released, waiting=waiting)
        # A host capped by two tripped plugins is in both plugins' counts above; these totals count each host once.
        report.x1_released_hosts = len(released_all)
        report.x1_waiting_hosts = len(waiting_all)

    def _record_x1_trips_safely(self, report: ExecutionReport, region: str, security_groups) -> None:
        """_record_x1_trips behind a guard: it runs after Phase 6's writes, and a broken tally (like a failed
        reconciliation identity) must not stop a region. Logged at ERROR; the run is not degraded."""
        try:
            self._record_x1_trips(report, region, security_groups)
        except Exception:
            logger.error("X1 cap trip tally failed", exc_info=True)

    # Which security_groups keys belong to which tier. Used both to stamp
    # membership and to re-derive ad_group_state after an action changes it.
    _Q_GROUP_KEYS = ("server", "workstation")
    _PRE_Q_GROUP_KEYS = ("pre_q_server", "pre_q_workstation")

    @classmethod
    def _derive_group_state(
        cls, group_names: Iterable[str], security_groups: Dict[str, str]
    ) -> str:
        """"quarantine" | "pre_quarantine" | "both" | "none", from group NAMES."""
        names = set(group_names)
        q_names = {security_groups.get(k, "") or k for k in cls._Q_GROUP_KEYS}
        pre_q_names = {security_groups.get(k, "") or k for k in cls._PRE_Q_GROUP_KEYS}
        in_q = bool(names & q_names)
        in_pre_q = bool(names & pre_q_names)
        if in_q and in_pre_q:
            # Not necessarily a fault - a tier change adds to one group before
            # the other removal completes, and an offline host stays in both
            # until a later run finishes the release - but it should not
            # persist across runs.
            return "both"
        if in_q:
            return "quarantine"
        if in_pre_q:
            return "pre_quarantine"
        return "none"

    @classmethod
    def _apply_action_to_membership(
        cls,
        asset: AssetRecord,
        action: str,
        group_name: str,
        security_groups: Dict[str, str],
    ) -> None:
        """
        Fold one SUCCESSFUL AD change into the membership recorded on the asset.

        The rosters are read once, at the top of Phase 6, because that snapshot
        is what the reconciler has to diff against - re-reading them per action
        would race with the changes this run is making. But that left the
        stamped membership a BEFORE picture, which was actively misleading:
        every host this run added to a group exported `is_pre_quarantined: true`
        next to `ad_group_state: "none"`, which reads as "the decision never
        took effect" when the add had in fact just succeeded. Applying the delta
        here makes the field mean what a reader assumes - where AD has this host
        at the END of the run - and keeps it comparable to lifecycle_phase. The
        BEFORE state stays recoverable: it is this list minus the successful
        entries in reconciliation_actions.
        """
        if not group_name:
            return
        if action == "ADD":
            if group_name not in asset.ad_current_groups:
                asset.ad_current_groups.append(group_name)
        elif action == "REMOVE":
            if group_name in asset.ad_current_groups:
                asset.ad_current_groups.remove(group_name)
        asset.ad_group_state = cls._derive_group_state(
            asset.ad_current_groups, security_groups
        )

    @classmethod
    def _stamp_ad_membership(
        cls,
        assets: Iterable[AssetRecord],
        ad_members: Dict[str, Set[str]],
        security_groups: Dict[str, str],
    ) -> None:
        """
        Record, on each asset, which quarantine groups AD ACTUALLY has it in.

        Every other quarantine field on an AssetRecord is a target - what this
        run decided the host should be. That is not the same as where it is,
        and the two diverge exactly when something went wrong: a release that
        was skipped because the host was offline, an AD write that failed, a
        tier change caught mid-flight. Without this the export could not answer
        "is this machine quarantined right now", only "should it be" - so
        diagnosing a stuck host meant a separate trip to AD.

        The rosters come back from ADGroupService as AD's `name` attribute
        verbatim, in whatever case the computer object was created with, so
        they must be normalized before matching AssetRecord.name - the same
        trap QuarantineReconciler documents at length for its own set diffs.
        """
        all_keys = cls._Q_GROUP_KEYS + cls._PRE_Q_GROUP_KEYS
        normalized: Dict[str, Set[str]] = {
            key: {_short_name(n) for n in ad_members.get(key, set())}
            for key in all_keys
        }

        for asset in assets:
            if not asset.name:
                continue
            asset.ad_current_groups = [
                security_groups.get(key, "") or key
                for key in all_keys
                if asset.name in normalized[key]
            ]
            asset.ad_group_state = cls._derive_group_state(
                asset.ad_current_groups, security_groups
            )

    def __init__(
        self,
        config: ConfigProvider,
        tenable: TenableService,
        ad: ADService,
        approvals: ApprovalStore,
        audit: AuditLogger,
        circuit_breaker: CircuitBreaker,
        export_path: Path,
        repository_ids: List[str],
        region: str
    ):
        self.config = config
        self.tenable = tenable
        self.ad = ad
        self.approvals = approvals
        self.audit = audit
        self.circuit_breaker = circuit_breaker
        self.export_path = export_path
        self.repository_ids = repository_ids
        self.region = region

        # Initialize ETP Manager
        etp_path = config.data_path / "etp_exemptions.csv"
        etp_manager = EtpManager(etp_path)

        self.engine = EligibilityEngine(config, etp_manager)

        # Initialize Snapshot Manager (per-region merged state file)
        state_file = QuarantineStateFile(config.get_state_path(region))
        self.snapshot_manager = SnapshotManager(state_file)

        self.reconciler = QuarantineReconciler()
        self.action_executor = QuarantineActionExecutor(ad, audit, region)

        # Virtual-host pattern comes from config so it can be tuned without a
        # code change (see settings.toml's tuning note). Already compiled and
        # validated by ConfigProvider.load().
        self.repo = AssetInventory(
            config.get_virtual_host_pattern(),
            supersede_stale_agents=config.get_supersede_stale_agents() is True,
        )

    def execute(self, region: Optional[str] = None) -> PipelineResult:
        """
        Execute the full ARMOR-III pipeline.
        """
        region = region or self.region
        if region != self.region:
            logger.warning(f"execute() region '{region}' differs from Pipeline's configured region '{self.region}'; using '{region}' for this run.")
        logger.info(f"Starting ARMOR-III Pipeline (Region: {region})")
        
        report = ExecutionReport(region, display_utc_offset_hours=self.config.system.display_utc_offset_hours)
        
        
        try:
            # Phase 0: Authorization Check & Bulk Approval
            with phase("Phase 0: Authorization"):
                if self.config.should_approve_pending(region):
                    logger.info(f"Authorization Triggered for {region}. Resetting flag before promotion so this authorization can't be consumed twice.")

                    # Reset (and record) the authorization BEFORE promoting, not
                    # after - this is a one-time, single-use grant, so it must be
                    # invalidated as the very first step. If we can't confirm the
                    # flag was actually cleared on disk, fail closed: skip
                    # promotion this run rather than risk consuming the same
                    # "true" authorization again on a future run.
                    reset_confirmed = self.config.reset_approval_flag(region)
                    self.audit.log_action(
                        "bulk_approval_authorized",
                        region=region,
                        reason="approve_pending flag detected true",
                        flag_reset_confirmed=reset_confirmed,
                    )

                    if not reset_confirmed:
                        logger.error(
                            f"Could not confirm approve_pending flag reset for {region} in settings.toml "
                            "(write failed, or it was already cleared by another process). Skipping bulk "
                            "approval promotion this run to avoid consuming the authorization twice - "
                            "re-check settings.toml."
                        )
                    else:
                        count = self.snapshot_manager.promote_to_approvals(self.approvals)
                        if count > 0:
                            logger.info(f"Successfully promoted {count} items.")
                        self.audit.log_action(
                            "bulk_approval_promoted",
                            region=region,
                            count=count,
                        )
                else:
                    logger.debug(f"No authorization trigger for {region}.")

            # 1. Build View of World (Stateless)
            with phase("Phase 1: Build Inventory"):
                logger.info("Fetching Data and Building Inventory")
                vulns = self.tenable.get_vulnerabilities(self.repository_ids)
                self.repo.build_inventory(vulns)

                # Findings that never became part of the inventory at all - no
                # asset carries them, so the per-asset analytics below can never
                # see them and they'd otherwise vanish from every total.
                parse_failures = get_run_status().counts().get(CATEGORY_TENABLE_PARSE, 0)
                report.record_dropped_vulns(DROP_NO_IDENTIFIER, self.repo.dropped_no_identifier)
                report.record_dropped_vulns(DROP_PARSE_FAILURE, parse_failures)

                # Input totals for the [Reconciliation] identities. get_vulnerabilities()
                # returns only records that PARSED, so the raw fetch size is that
                # plus the parse failures counted above.
                in_inventory = sum(len(a.vulnerabilities) for a in self.repo.assets.values())
                report.record_inventory_totals(
                    fetched=len(vulns) + parse_failures,
                    parsed=len(vulns),
                    in_inventory=in_inventory,
                    assets=len(self.repo.assets),
                    duplicates_collapsed=self.repo.duplicates_collapsed,
                    superseded_findings=self.repo.superseded_findings,
                    superseded_assets=self.repo.superseded_assets,
                    would_supersede_assets=self.repo.would_supersede_assets,
                    would_supersede_findings=self.repo.would_supersede_findings,
                )

                logger.debug(f"Inventory Summary: Total Assets={len(self.repo.assets)}, Total Vulnerabilities={len(vulns)}")

            # 2. Enrich (AD)
            with phase("Phase 2: AD Enrichment"):
                # Pre-fetch AD info in batch
                dns_names = [asset.dns_name for asset in self.repo.assets.values() if asset.dns_name]
                if dns_names:
                    logger.info(f"Pre-fetching AD info for {len(dns_names)} assets...")
                    self.ad.get_computers_batch(dns_names)

                for asset in self.repo.assets.values():
                    if asset.dns_name:
                        # Lookup computer info (DN, OS)
                        info = self.ad.get_computer_info(asset.dns_name)
                        if info:
                            # `or ""` on both: LdapQueryExecutor stores an absent
                            # LDAP attribute as None (the key exists), so .get()'s
                            # default never fires and None lands in a str-typed
                            # field - which then exports as null for some hosts
                            # and "" for others. Matches the two lines below.
                            asset.ad_distinguished_name = info.get('DistinguishedName', "") or ""
                            asset.ad_operating_system = info.get('OperatingSystem', "") or ""
                            asset.ad_last_logon = info.get('LastLogonDate', "") or ""
                            asset.ad_created_date = info.get('Created', "") or ""

                            # Populate member_of if available in info
                            if 'MemberOf' in info:
                                asset.ad_member_of = info.get('MemberOf', [])
                                report.record_initial_state(asset.dns_name, asset.ad_member_of)

                    # Classify OS Type
                    asset.classify_type()

                    # VIP Evaluation (Method 1: Group Membership, Method 2: seeAlso VIP User)
                    vip_groups = self.config.get_vip_groups()
                    matched = asset.evaluate_vip_status(vip_groups)
                    if matched:
                        logger.debug("VIP (Method 1: Group Membership) - %s: %s", asset.dns_name, asset.exemption_reason)
                    elif asset.dns_name and self.ad.is_vip_computer(asset.dns_name):
                        vip_user = self.ad.get_vip_user(asset.dns_name)
                        asset.is_vip = True
                        asset.exemption_reason = f"VIP USER: {vip_user.display_name}" if vip_user else "VIP USER"
                        # Also on vip_reason, which evaluate_asset() never resets -
                        # a VIP host that is only aging never reaches the A3
                        # downgrade, so exemption_reason is cleared and this is
                        # the only surviving record of which method matched.
                        asset.vip_reason = asset.exemption_reason
                        logger.debug("VIP (Method 2: seeAlso User) - %s: %s", asset.dns_name, asset.exemption_reason)

                    if logger.isEnabledFor(logging.DEBUG):
                         logger.debug("Asset %s classified as: Server=%s, Workstation=%s (OS: %s, MemberOf count: %d, VIP: %s)",
                                      asset.dns_name, asset.is_server, asset.is_workstation,
                                      asset.ad_operating_system, len(asset.ad_member_of), asset.is_vip)

            # 3. Evaluate Eligibility & Approvals
            with phase("Phase 3: Evaluation"):
                logger.info("Evaluating eligibility")
                for asset in self.repo.assets.values():
                    # Evaluate individual vulnerabilities
                    for vuln in asset.vulnerabilities:
                        self.engine.evaluate_vulnerability(vuln, asset.dns_name)

                        # Check approval state for specific vuln-asset pair
                        if self.approvals.is_approved(asset.dns_name, vuln.plugin_id):
                            logger.debug("++ APPROVAL FOUND for %s:%s", asset.dns_name, vuln.plugin_id)
                            vuln.is_approved = True
                        else:
                            # Log if it was Q eligible but not approved
                            if vuln.lifecycle_phase == LifecyclePhase.QUARANTINE:
                                logger.debug("-- NO APPROVAL for %s:%s (Will fallback)", asset.dns_name, vuln.plugin_id)

                    # Evaluate asset-level eligibility (calculates days_until_quarantine)
                    self.engine.evaluate_asset(asset)

                # 3.1 Apply Safety Thresholds (Max Sys Per Plugin)
                self.engine.apply_safety_thresholds(list(self.repo.assets.values()))

                # 3.2 Finalize Lifecycle Phase (re-eval after safety checks)
                counts = {lifecycle_phase: 0 for lifecycle_phase in LifecyclePhase}
                for asset in self.repo.assets.values():
                    self.engine.evaluate_asset(asset)
                    counts[asset.lifecycle_phase] = counts.get(asset.lifecycle_phase, 0) + 1

                    # Report Population
                    if asset.is_server:
                        if asset.lifecycle_phase == LifecyclePhase.QUARANTINE:
                            report.add_to_summary_list("quarantine_server", asset.dns_name)
                        elif asset.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE:
                            report.add_to_summary_list("pre_quarantine_server", asset.dns_name)
                    elif asset.is_workstation:
                        if asset.lifecycle_phase == LifecyclePhase.QUARANTINE:
                            report.add_to_summary_list("quarantine_workstation", asset.dns_name)
                        elif asset.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE:
                            report.add_to_summary_list("pre_quarantine_workstation", asset.dns_name)

                    if not asset.in_scope:
                        report.record_scope_exclusion(asset.scope_exclusion_reason)

                    if asset.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE:
                        report.record_pre_quarantine_reason(asset.pre_quarantine_reason)

                    # Exemption tallies cover the OVERDUE population only. A3
                    # matching is unconditional now, so every VIP/OU/new host
                    # carries categories whether or not they are doing any work -
                    # counting all of them would bury the ones that actually
                    # blocked something under a pile of merely-aging VIPs, and
                    # this is meant to be the "every category a host matched"
                    # complement to q_eligible_blocked_counts' one-reason view
                    # over the same set of hosts.
                    if asset.exemption_categories and any(
                        v.lifecycle_phase == LifecyclePhase.QUARANTINE
                        for v in asset.vulnerabilities
                    ):
                        report.record_exemption_categories(asset.exemption_categories)
                        if asset.exemption_reason:
                            report.record_exemption(asset.dns_name, asset.exemption_reason)

                    # Phase/type distributions, vuln-level suppressions (V1/V2/X1),
                    # per-plugin drivers, and why an overdue asset didn't reach
                    # Quarantine. Read purely off state the engine already
                    # recorded, so it re-derives no rule - see record_asset_analytics.
                    report.record_asset_analytics(asset)

                # 3.3 Approval GC. Runs AFTER both evaluate_asset passes, so
                # every vuln has its final lifecycle_phase - which makes this
                # pure garbage collection that cannot influence the decisions
                # this run already made, only clean the store for future ones.
                pruned = self.approvals.prune_stale(list(self.repo.assets.values()))
                if pruned:
                    self.audit.log_action(
                        "approvals_pruned",
                        region=region,
                        count=pruned,
                        reason="no longer justified by this run's evaluation",
                    )
                report.pruned_approval_count = pruned

                vuln_q_eligible_count = sum(1 for a in self.repo.assets.values() for v in a.vulnerabilities if v.is_q_eligible)
                asset_q_eligible_count = sum(1 for a in self.repo.assets.values() if a.is_q_eligible)
                report.record_eligibility_totals(vuln_q_eligible_count, asset_q_eligible_count)

                logger.debug(
                    "Evaluation complete. Asset counts by phase: %s. Vuln-eligible=%d, Asset-eligible=%d",
                    counts, vuln_q_eligible_count, asset_q_eligible_count,
                    extra={"phase_counts": {str(k): v for k, v in counts.items()},
                           "vuln_q_eligible_count": vuln_q_eligible_count,
                           "asset_q_eligible_count": asset_q_eligible_count},
                )

            # Snapshot Generation
            with phase("Phase 4: Snapshot"):
                snapshot = self.snapshot_manager.generate_snapshot(list(self.repo.assets.values()))
                self.snapshot_manager.save_snapshot(snapshot)
                report.record_snapshot_counts(snapshot.get("counts", {}))
                logger.info("Snapshot updated.")

            # Circuit Breaker: disabled by design. It assumed a fully-automated
            # workflow with no human approval step; EligibilityEngine's per-plugin
            # max_systems_per_plugin threshold (Phase 3.1) is the mass-action
            # safety check instead. CircuitBreaker (class, config, constructor
            # wiring) is kept dormant in case it's needed again.
            with phase("Phase 5: Circuit Breaker"):
                logger.debug("Circuit breaker disabled by design; skipping check.")

            # Execute Actions (Reconciliation: AD group membership is ground truth,
            # diffed against this run's target lifecycle phases. Covers both in-scan
            # assets and "ghost" hosts that dropped out of Tenable's results entirely,
            # e.g. a Pre-Quarantine host that got fully remediated - it never required
            # an approval record, so it can only be caught by diffing actual AD state.)
            with phase("Phase 6: Reconcile & Execute"):
                actions_taken = 0

                security_groups = self.config.get_security_groups(region)
                logger.debug(f"Security Group Configuration for {region}: {security_groups}")

                if not security_groups:
                    logger.error("No security groups configured for region %s. Skipping execution.", region)
                else:
                    ad_members = {
                        "server": set(self.ad.get_group_members(security_groups.get("server", ""))),
                        "workstation": set(self.ad.get_group_members(security_groups.get("workstation", ""))),
                        "pre_q_server": set(self.ad.get_group_members(security_groups.get("pre_q_server", ""))),
                        "pre_q_workstation": set(self.ad.get_group_members(security_groups.get("pre_q_workstation", ""))),
                    }
                    logger.debug("AD ground truth: server=%d, workstation=%d, pre_q_server=%d, pre_q_workstation=%d",
                                 len(ad_members["server"]), len(ad_members["workstation"]),
                                 len(ad_members["pre_q_server"]), len(ad_members["pre_q_workstation"]))

                    # Ground truth, recorded on every asset before anything is
                    # planned - so the export shows where AD actually had this
                    # host at the start of the run, independent of whether an
                    # action was planned for it or whether that action worked.
                    self._stamp_ad_membership(
                        self.repo.assets.values(), ad_members, security_groups
                    )

                    target_phases, server_hosts, assets_by_name, collisions = (
                        self._build_reconciliation_inputs(self.repo.assets.values())
                    )
                    # Every AssetRecord sharing an AD join key, not just the
                    # reconciliation winner - needed below so a successful
                    # action's AD ground truth is folded into every record
                    # that represents this same real machine, not just the
                    # one _build_reconciliation_inputs picked to act on.
                    assets_by_short_name = self._group_by_short_name(
                        self.repo.assets.values()
                    )
                    for short_name, dns_names, winner_dns_name in collisions:
                        logger.warning(
                            "Short-name collision: %d Tenable asset(s) normalize to the same AD "
                            "join key %r (%s). Using %s (most severe outcome this run) for "
                            "reconciliation - the others are not represented in this run's target "
                            "state. Likely a stale/duplicate Tenable record for the same host (e.g. "
                            "an old scan UUID left behind by an agent reinstall); investigate rather "
                            "than assume this is expected.",
                            len(dns_names), short_name, dns_names, winner_dns_name,
                            extra={"short_name": short_name, "colliding_dns_names": dns_names,
                                   "winner_dns_name": winner_dns_name},
                        )
                        report.record_short_name_collision(short_name, dns_names, winner_dns_name)

                    plan = self.reconciler.reconcile(target_phases, ad_members, security_groups, server_hosts)
                    report.planned_action_count = plan.total_actions

                    audit_refs = {
                        ("QUARANTINE", "ADD"): "quarantined",
                        ("QUARANTINE", "REMOVE"): "released",
                        ("PRE_QUARANTINE", "ADD"): "pre_quarantined",
                        ("PRE_QUARANTINE", "REMOVE"): "released_pre_q",
                    }

                    # Every REMOVE planned for each host, counted from the whole
                    # plan including those dropped below for missing group config:
                    # a dropped REMOVE never ran, so the host is still in that
                    # group and must still hold back the purge. A host can have
                    # several REMOVEs per run (one per roster group that holds it,
                    # across tiers too), so "its REMOVE succeeded" has no single answer.
                    planned_removes = Counter(
                        item.dns_name for item in plan.all_actions() if item.action == "REMOVE"
                    )
                    completed_removes: Counter = Counter()

                    # Resolve every action's target identity up front (cheap for
                    # in-scan assets; a cache-hit AD lookup for ghost hosts - see
                    # ADComputerDirectory's cache), so the online-status check
                    # below can run once, concurrently, over the whole batch
                    # instead of blocking on one ping at a time inside the loop.
                    resolved_actions = []
                    for item in plan.all_actions():
                        if not item.group_name:
                            # Counted, not just logged: this action leaves the
                            # plan without ever reaching report.actions, so
                            # len(report.actions) silently under-counts what
                            # the run intended to do. The [Reconciliation]
                            # identity for action coverage needs the number.
                            logger.warning("Missing group config for %s (Server=%s, %s) in region %s",
                                            item.dns_name, item.is_server, item.group_type, region)
                            report.dropped_action_count += 1
                            dropped = f"{item.action} from {item.group_type}: NO GROUP CONFIGURED"
                            dropped_asset = assets_by_name.get(item.dns_name)
                            if dropped_asset is not None:
                                dropped_asset.reconciliation_actions.append(dropped)
                            continue

                        asset = assets_by_name.get(item.dns_name)
                        if asset is not None:
                            target = asset
                            real_dns_name = asset.dns_name
                            logger.debug("Action target %s: in-scan asset (%s)", item.dns_name, real_dns_name)
                        else:
                            # Ghost host: no AssetRecord this run. item.dns_name is a short
                            # name (the reconciler's join key) - prefer AD's DNSHostName for
                            # a readable audit trail. If that lookup doesn't return one, fall
                            # back to the bare short name rather than fail the action: this
                            # is safe for cleanup specifically because
                            # ApprovalStore.remove_all_for_host / SnapshotManager's purge
                            # match on short_name(), not the exact dns_name string - which
                            # matters here because the ORIGINAL approval/snapshot rows were
                            # written under whatever dns_name Tenable reported at the time,
                            # a format that isn't consistent (unlike AD's) even for the same
                            # host across runs, so exact-string matching against it can't be
                            # relied on regardless of which form we resolve here.
                            info = self.ad.get_computer_info(item.dns_name)
                            real_dns_name = (info.get('DNSHostName') if info else "") or item.dns_name
                            target = real_dns_name
                            logger.debug("Action target %s: ghost host (absent from this run's Tenable data), resolved via AD lookup to %s", item.dns_name, real_dns_name)

                        resolved_actions.append((item, target, real_dns_name))

                    hosts_to_check = [
                        real_dns_name for item, _, real_dns_name in resolved_actions if item.require_online
                    ]
                    online_status = self.action_executor.precheck_online(hosts_to_check)

                    # Record reachability on the asset itself. Only release
                    # candidates are ever checked (require_online is true only
                    # for a REMOVE from a Quarantine group - S-02), so is_online
                    # stays None for almost every host, which is the correct
                    # answer: ARMOR does not ping the fleet and must not start.
                    # False here is the whole diagnosis for "this host should
                    # have been released and wasn't" - previously visible only
                    # as a SKIP_OFFLINE row in the report, with nothing on the
                    # host's own export line.
                    for _item, _target, _real_dns in resolved_actions:
                        if not _item.require_online:
                            continue
                        _asset = assets_by_name.get(_item.dns_name)
                        if _asset is not None and _real_dns in online_status:
                            _asset.is_online = online_status[_real_dns]

                    for item, target, real_dns_name in resolved_actions:
                        audit_ref = audit_refs[(item.group_type, item.action)]

                        # A REMOVE from one group does NOT mean the host is leaving
                        # the system entirely - a same-run Quarantine<->Pre-Quarantine
                        # tier change (e.g. newly VIP, or a new OU exclusion) produces
                        # a REMOVE from one group paired with an ADD to the other.
                        # final_phase is this run's actual target (ghost hosts have no
                        # entry in target_phases at all - absent this run's Tenable
                        # data entirely, so they default to COMPLIANT too).
                        final_phase = None
                        disposition_note = None
                        if item.action == "REMOVE":
                            final_phase = target_phases.get(item.dns_name, LifecyclePhase.COMPLIANT)
                            if final_phase != LifecyclePhase.COMPLIANT:
                                # audit_ref is still "released"/"released_pre_q" - a
                                # stable, potentially externally-consumed action-type
                                # string this doesn't rename - so the reason text is
                                # the only place a reviewer can tell this apart from a
                                # genuine release.
                                disposition_note = f"tier change, not a release - target phase is now {final_phase.name}"

                        success = self.action_executor.execute(
                            target, item.group_name, item.action.lower(), audit_ref, report,
                            require_online=item.require_online,
                            online_override=online_status.get(real_dns_name),
                            disposition_note=disposition_note,
                            member_name=item.dns_name,
                        )
                        # What was attempted and what became of it, on the
                        # host's own record. "SKIPPED_OFFLINE" is inferred
                        # rather than returned separately because execute()
                        # returns False for both a skip and a failure - the
                        # online status it was given is what tells them apart.
                        asset_for_action = assets_by_name.get(item.dns_name)
                        if asset_for_action is not None:
                            if success:
                                outcome = "EXECUTED"
                            elif item.require_online and online_status.get(real_dns_name) is False:
                                outcome = "SKIPPED_OFFLINE"
                            else:
                                outcome = "FAILED"
                            note = f" ({disposition_note})" if disposition_note else ""
                            asset_for_action.reconciliation_actions.append(
                                f"{item.action} {item.group_name}: {outcome}{note}"
                            )
                            if success:
                                # Keep ad_current_groups/ad_group_state meaning
                                # "where AD has this host now" rather than
                                # "where it had it before this run started" -
                                # for EVERY AssetRecord sharing this AD join
                                # key, not just the reconciliation winner.
                                # _stamp_ad_membership gave every colliding
                                # record (winner and loser alike) an identical
                                # BEFORE snapshot; folding the action into only
                                # the winner would leave the loser's AFTER
                                # snapshot stale, so two exported lines for the
                                # same physical host would permanently
                                # disagree about where AD actually has it.
                                for sibling in assets_by_short_name.get(item.dns_name, ()):
                                    self._apply_action_to_membership(
                                        sibling, item.action, item.group_name,
                                        security_groups,
                                    )

                        if success:
                            actions_taken += 1
                            if item.action == "REMOVE":
                                completed_removes[item.dns_name] += 1
                                if final_phase != LifecyclePhase.COMPLIANT:
                                    logger.debug(
                                        "Host %s removed from %s but target phase is %s this run "
                                        "(moving tiers, not leaving) - preserving approvals/snapshot",
                                        real_dns_name, item.group_name, final_phase.name,
                                    )

                    # PURGE GATE. A host is released, and its approvals and snapshot
                    # rows purged, only when EVERY removal planned for it completed
                    # AND its target this run is COMPLIANT (ghost hosts have no
                    # target, which reads as COMPLIANT). Gating per REMOVE would
                    # strip the approvals of a host still in a Quarantine group:
                    # Pre-Quarantine removals run first and are not online-gated, so
                    # one could succeed and purge before the same host's Quarantine
                    # REMOVE is skipped as offline (S-02). It also purges a host
                    # with two REMOVEs once, not twice. Keyed on the reconciler join
                    # key, the form approvals were stored under (both stores match
                    # on short_name()).
                    released_hosts = sorted(
                        host for host, planned in planned_removes.items()
                        if completed_removes.get(host, 0) == planned
                        and target_phases.get(host, LifecyclePhase.COMPLIANT) == LifecyclePhase.COMPLIANT
                    )
                    for host in released_hosts:
                        self.approvals.remove_all_for_host(host)

                    if released_hosts:
                        logger.debug("Purging persisted approval/snapshot state for %d released host(s): %s",
                                      len(released_hosts), released_hosts)
                        self.approvals.save()
                        self.snapshot_manager.remove_all_for_hosts(released_hosts)

                # Which domain controller the run's AD writes went through. A
                # test double answers with a bare mock, never a string, and an
                # unpinned (serverless) service answers "" - both read as "none".
                dc = getattr(self.ad, "domain_controller", "")
                report.domain_controller = dc if isinstance(dc, str) else ""

                self._record_x1_trips_safely(report, region, security_groups)

                logger.info(f"Execution complete. {actions_taken} actions logged to audit.")

                # Final Report: emitted as a single structured record (full text plus
                # queryable counts) rather than one bare INFO line per line of text -
                # the latter fragments one report into N unrelated JSON log records.
                report_summary = report.generate_summary()

                # A counter that stopped adding up is a reporting defect, not a
                # work failure - the AD actions above already happened and were
                # correct - so this is loud but does NOT degrade the run: a
                # broken tally must not stop a region from being quarantined.
                reconciliation_failures = report.reconciliation_failures
                if reconciliation_failures:
                    logger.error(
                        "Execution report FAILED %d reconciliation check(s) for %s - the counts "
                        "below do not account for each other, so at least one counter is wrong. "
                        "The run's AD actions are unaffected: %s",
                        len(reconciliation_failures), region,
                        "; ".join(f"{label}: {detail}" for label, _, detail in reconciliation_failures),
                        extra={"reconciliation_failures": {
                            label: detail for label, _, detail in reconciliation_failures
                        }},
                    )
                logger.info(
                    "Execution report generated for %s",
                    region,
                    extra={
                        "vuln_q_eligible_count": report.vuln_q_eligible_count,
                        "asset_q_eligible_count": report.asset_q_eligible_count,
                        "quarantine_server": len(report.quarantine_server),
                        "quarantine_workstation": len(report.quarantine_workstation),
                        "pre_quarantine_server": len(report.pre_quarantine_server),
                        "pre_quarantine_workstation": len(report.pre_quarantine_workstation),
                        "pre_quarantine_breakdown": report.pre_quarantine_breakdown,
                        "exemption_category_counts": report.exemption_category_counts,
                        "out_of_scope": report.out_of_scope_count,
                        "out_of_scope_by_reason": report.scope_exclusion_counts,
                        "asset_phase_counts": report.asset_phase_counts,
                        "vuln_phase_counts": report.vuln_phase_counts,
                        "asset_type_counts": report.asset_type_counts,
                        "vuln_suppression_counts": report.vuln_suppression_counts,
                        "overdue_asset_count": report.overdue_asset_count,
                        "q_eligible_blocked_counts": report.q_eligible_blocked_counts,
                        "dropped_vuln_count": report.dropped_vuln_count,
                        "dropped_vuln_counts": report.dropped_vuln_counts,
                        "top_driver_plugins": dict(report.top_driver_plugins),
                        "tenable_records_fetched": report.tenable_records_fetched,
                        "vulns_parsed": report.vulns_parsed,
                        "vulns_in_inventory": report.vulns_in_inventory,
                        "total_assets": report.total_assets,
                        "virtual_asset_count": report.virtual_asset_count,
                        # Agent-identity supersession ([quarantine].supersede_stale_agents):
                        # what was removed with it on, and what WOULD have been with it off.
                        "superseded_assets": report.superseded_assets,
                        "superseded_findings": report.superseded_findings,
                        "would_supersede_assets": report.would_supersede_assets,
                        "would_supersede_findings": report.would_supersede_findings,
                        "reconciliation_failure_count": len(reconciliation_failures),
                        "short_name_collisions": len(report.short_name_collisions),
                        # The identities themselves, not just how many. A count
                        # tells a dashboard something happened; only these say
                        # WHICH hosts were set aside and which record won, and
                        # the text summary was previously the sole durable
                        # record of that.
                        "short_name_collision_detail": report.short_name_collisions,
                        "snapshot_assets": report.snapshot_asset_count,
                        "snapshot_overdue_in_scope": report.snapshot_overdue_in_scope_count,
                        "exemptions_applied": len(report.exemptions_applied),
                        # actions_taken keeps its name (Elastic dashboards read it)
                        # but not its old value: it counted len(report.actions),
                        # which includes FAILED and SKIP_OFFLINE records, so it
                        # disagreed with the "N actions logged to audit" line right
                        # above it. Both now mean "actually executed".
                        "actions_taken": report.executed_action_count,
                        "actions_attempted": len(report.actions),
                        "actions_failed": report.failed_action_count,
                        "actions_skipped_offline": report.skipped_offline_count,
                        "actions_already_absent": report.already_absent_count,
                        "domain_controller": report.domain_controller,
                        "x1_cap_trips": report.x1_cap_trips,
                        "x1_cap_trip_count": len(report.x1_cap_trips),
                        "x1_released_hosts": report.x1_released_hosts,
                        "x1_waiting_hosts": report.x1_waiting_hosts,
                        "actions_planned": report.planned_action_count,
                        "actions_dropped_no_group": report.dropped_action_count,
                        "report_text": report_summary,
                    },
                )

            # Export
            with phase("Phase 7: Export"):
                # Stamped per line rather than held as AssetRecord fields: an
                # asset is not run-aware. Without them a line in Elastic cannot
                # be attributed to a run at all - consumers had to recover the
                # run time from the log - so every other field on the line is
                # unfilterable by run.
                self.repo.export_to_json(
                    self.export_path,
                    region=region,
                    run_id=get_run_id(),
                    run_timestamp=report.timestamp.isoformat(),
                )
                logger.debug(f"Exported {len(self.repo.assets)} assets to {self.export_path}")

                # SQUIRE scan-targeting export. Re-reads the security groups
                # rather than carrying Phase 6's local copy, because Phase 6
                # skips its whole block when a region has none configured -
                # passing a variable that may never have been assigned would
                # trade a clear "no groups, nothing stamped" signal for a
                # NameError. Routing reads the membership Phase 6 stamped on
                # each asset (ad_current_groups), so this must stay after it.
                #
                # online_check: the export only targets hosts that answer, and
                # it pings them through the executor so the SQUIRE gate and the
                # Phase 6 release gate consult the SAME checker - including a
                # test/preview override, which would otherwise apply to one and
                # not the other.
                export_squire_json(
                    self.config.get_squire_export_path(region),
                    self.repo.assets.values(),
                    self.config.get_security_groups(region),
                    region=region,
                    last_updated=report.timestamp,
                    online_check=self.action_executor.precheck_online,
                )

            # A run that finished every phase but couldn't do some of the work is
            # not a successful run. Anything that marked itself degraded (dropped
            # Tenable records, unwritable audit lines, failed AD actions) lands
            # here, and main.py turns it into a non-zero exit code - otherwise the
            # scheduled task reports green and nobody looks at the log.
            run_status = get_run_status()
            if run_status.is_degraded:
                summary = run_status.summary()
                logger.error(
                    "Run for %s completed DEGRADED - some work did not succeed: %s",
                    region, summary, extra={"degradations": run_status.counts()},
                )
                return PipelineResult(
                    success=False, assets_processed=len(self.repo.assets),
                    report=report, reason=summary,
                )

            return PipelineResult(success=True, assets_processed=len(self.repo.assets), report=report)

        except Exception as e:
            logger.error(f"Pipeline Failed: {e}", exc_info=True)
            raise
