from dataclasses import dataclass, field
from typing import Any, List, Dict
from datetime import datetime, timezone, timedelta
import logging

from src.core.eligibility_engine import EligibilityEngine
from src.models.asset_record import AssetRecord
from src.models.enums import LifecyclePhase

logger = logging.getLogger(__name__)

# How many plugin IDs to name in the "top drivers" section. The tally itself is
# complete; only the printed list is capped.
TOP_DRIVER_PLUGINS = 10

# dropped_vuln_counts keys for the two PRE-INVENTORY losses. Constants because
# the [Reconciliation] identities address them by name, and a typo would turn a
# real accounting check into a silent zero.
DROP_PARSE_FAILURE = "Tenable Record Parse Failure"
DROP_NO_IDENTIFIER = "No Usable Identifier"

@dataclass
class ActionRecord:
    asset_name: str
    action_type: str  # "ADD", "REMOVE", "SKIP_OFFLINE", "EXEMPTED_TO_PRE_Q"
    group_name: str
    reason: str
    timestamp: datetime = field(default_factory=datetime.now)
    # A REMOVE that AD verified was already absent (see QuarantineActionExecutor);
    # a subset of executed actions, action_type stays "REMOVE".
    already_absent: bool = False

class ExecutionReport:
    def __init__(self, region: str, display_utc_offset_hours: int = 0):
        self.region = region
        self.timestamp = datetime.now(timezone.utc)
        self._display_utc_offset_hours = display_utc_offset_hours
        self.actions: List[ActionRecord] = []
        self.domain_controller: str = ""  # DC the run was pinned to; "" = serverless
        # One entry per plugin that tripped the X1 cap this run: plugin_id, plugin_name, count, limit, released
        # (hosts that left Quarantine because of it) and waiting (still in a Quarantine group).
        self.x1_cap_trips: List[Dict[str, Any]] = []
        # Distinct hosts across ALL tripped plugins: a host capped by two plugins is in both rows but once here.
        self.x1_released_hosts: int = 0
        self.x1_waiting_hosts: int = 0
        self.initial_states: Dict[str, List[str]] = {}  # dns_name -> [groups]
        
        # Tracking lists for final report
        self.quarantine_server: List[str] = []      # List of DNS names
        self.quarantine_workstation: List[str] = []
        self.pre_quarantine_server: List[str] = []
        self.pre_quarantine_workstation: List[str] = []
        
        # Specific tracking for exemptions
        self.exemptions_applied: List[Dict[str, str]] = []  # List of {"dns_name": name, "reason": reason}

        # Breakdown of WHY assets landed in Pre-Quarantine (EligibilityEngine's A2/A3
        # stages) - "Pre-Q Vuln" (aging, nothing to do), "Unapproved Q Vuln
        # (Fallback)" (overdue, blocked only on approval - actionable backlog), or a
        # comma-joined exemption_categories string (OU/Min-Age/VIP downgrade).
        # Without this, pre_quarantine_server/workstation counts merge all of
        # these into one undifferentiated number.
        self.pre_quarantine_breakdown: Dict[str, int] = {}

        # Two distinct numbers: how many VULNERABILITIES are individually
        # Quarantine-eligible by severity/age (vuln.is_q_eligible) vs how many
        # ASSETS carry at least one such vuln (asset.is_q_eligible) -
        # independent of approval or any PROTECTIVE exemption. Set once via
        # record_eligibility_totals(); not incremented per-asset like the
        # other counters here.
        self.vuln_q_eligible_count: int = 0
        self.asset_q_eligible_count: int = 0

        # Tally of EligibilityEngine A1 SCOPE GATE exclusions - "Not in AD",
        # "Non-Windows OS", "Unknown OS". These assets are forced COMPLIANT and
        # can never receive an AD action, so they appear in none of the
        # quarantine/pre-quarantine lists above; without this they are simply
        # invisible, and a region whose AD lookups are silently failing looks
        # identical to a region that is genuinely clean.
        self.scope_exclusion_counts: Dict[str, int] = {}

        # Short-name collisions found by Pipeline._build_reconciliation_inputs:
        # more than one Tenable asset normalized to the same AD join key this
        # run. Each entry is {"short_name", "dns_names", "winner_dns_name"} -
        # the others were NOT represented in this run's reconciliation target,
        # so this is the only record of what got set aside.
        self.short_name_collisions: List[Dict[str, Any]] = []

        # Tally of exemption_categories over the OVERDUE population (assets
        # with >=1 vuln at QUARANTINE phase), e.g. {"OU Exclusion": 4, "VIP
        # Fallback": 1} - a host matching more than one counts toward each.
        # NOT "downgraded assets": A3 matching became unconditional, so every
        # VIP/OU/brand-new host now carries categories whether or not they
        # blocked anything, and counting all of them would bury the ones doing
        # real work under merely-aging VIPs. Pipeline Phase 3.2 applies that
        # gate, making this the "every category matched" complement to
        # q_eligible_blocked_counts' one-reason view over the same population.
        # For "how many downgrades actually fired", see
        # exemption_downgrades_applied.
        self.exemption_category_counts: Dict[str, int] = {}

        # Snapshot queue, mirrored from SnapshotManager's counts block (Phase 4)
        # via record_snapshot_counts(). The report had no view of the approval
        # queue at all, so a run's summary could not answer the one operational
        # question the snapshot exists to answer: how many devices are waiting
        # on a signature right now, and how many are shielded or still aging.
        self.in_snapshot_count: int = 0
        self.snapshot_exempted_count: int = 0
        self.snapshot_approved_count: int = 0
        self.aging_count: int = 0
        self.exemption_downgrades_applied: int = 0
        # DISTINCT assets appearing in at least one snapshot bucket. The three
        # bucket counts above legitimately sum to MORE than this, because one
        # asset can hold a record in two buckets at once (an approved host that
        # a host-wide shield also downgrades is in both "approved" and
        # "exempted", deliberately). Without a distinct total published
        # alongside them, that reads as double-counting and the snapshot
        # numbers cannot be reconciled against anything.
        self.snapshot_asset_count: int = 0
        # In-scope assets carrying at least one finding that reached QUARANTINE
        # phase - the exact population SnapshotManager routes into buckets, and
        # so the other side of the snapshot coverage identity.
        self.snapshot_overdue_in_scope_count: int = 0
        # Approvals dropped by Phase 3.3 because this run's evaluation no longer
        # justifies them (see ApprovalStore.prune_stale).
        self.pruned_approval_count: int = 0

        # ------------------------------------------------------------------
        # Run analytics, all filled by record_asset_analytics() from recorded
        # final state - no rule is ever re-evaluated here, so these can't
        # disagree with what the pipeline actually did.
        # ------------------------------------------------------------------

        # Final asset-level LifecyclePhase distribution over EVERY asset. The
        # quarantine_*/pre_quarantine_* lists above cover only assets that
        # classified as server or workstation and only those two phases, so a
        # COMPLIANT asset - or an "unknown" one that classified as neither -
        # appears in none of them and was previously uncountable.
        self.asset_phase_counts: Dict[str, int] = {}

        # Vuln-level LifecyclePhase distribution across every finding on every
        # asset. Distinct from the asset-level counts above and from the
        # eligibility totals: those answer "how many hosts", this answers "how
        # much work is behind them".
        self.vuln_phase_counts: Dict[str, int] = {}

        # server / workstation / unknown, over every asset.
        self.asset_type_counts: Dict[str, int] = {}
        # Assets whose identity came from the virtual-host rule rather than
        # Tenable's UUID (AssetRecord.is_virtual). Reported at the top level
        # rather than left to the export because the pattern driving it is
        # configurable and unanchored ([quarantine].virtual_host_pattern): a
        # mistuned pattern overwrites real UUIDs fleet-wide, and a jump in this
        # number against a previous run is the symptom. Purely descriptive - no
        # decision anywhere reads is_virtual.
        self.virtual_asset_count: int = 0

        # VulnRecord.suppression_reason tally: which vuln-level rule zeroed a
        # finding out - "ETP Exemption" (V1), "Global Plugin Exemption" (V2),
        # "Mass-Action Safety Cap" (X1). These three were previously logged and
        # nothing more; exemption_category_counts covers the A3 PROTECTIVE
        # categories (OU / Minimum System Age / VIP), a different tier acting
        # at a different scope.
        self.vuln_suppression_counts: Dict[str, int] = {}

        # Assets carrying at least one finding aged past its own quarantine
        # threshold (vuln.lifecycle_phase == QUARANTINE). Deliberately NOT the
        # same population as asset_q_eligible_count: that one is read after
        # apply_safety_thresholds() has revoked is_q_eligible, so a
        # safety-capped host silently drops out of it. A vuln's lifecycle_phase
        # survives the cap, so this total is stable and is the correct
        # denominator for q_eligible_blocked_counts below.
        self.overdue_asset_count: int = 0

        # Of those overdue assets, the ones that did NOT end up in Quarantine,
        # tallied by the single most-final reason they didn't (scope gate >
        # safety cap > A3 exemption > missing approval). One reason per asset,
        # so these sum to exactly overdue_asset_count - quarantined assets.
        self.q_eligible_blocked_counts: Dict[str, int] = {}

        # Per-plugin count of assets that plugin makes overdue - "what is
        # actually driving this run's exposure", which no existing count says.
        self.plugin_driver_counts: Dict[str, int] = {}

        # Input accounting, set once by record_inventory_totals() in Phase 1.
        # Without these the report describes only what SURVIVED to be counted,
        # and there is no way to prove nothing went missing between Tenable and
        # the summary - a silently halved fetch produces a smaller but entirely
        # self-consistent report. These are the left-hand side of the
        # [Reconciliation] identities.
        self.tenable_records_fetched: int = 0
        self.vulns_parsed: int = 0
        self.vulns_in_inventory: int = 0
        self.total_assets: int = 0
        # Duplicate (uuid, plugin_id) findings collapsed by the inventory build.
        # Normal Tenable attrition, but it must be measured rather than inferred:
        # it is the third term of the "findings reached inventory" identity, and
        # treating it as an unexplained residual would make every duplicate look
        # like a silently lost finding.
        self.duplicates_collapsed: int = 0
        self.superseded_findings: int = 0
        self.superseded_assets: int = 0
        self.would_supersede_findings: int = 0
        self.would_supersede_assets: int = 0

        # Findings that no rule ever got to weigh in on, by cause: the
        # per-scope-reason counts are findings on hosts the A1 SCOPE GATE
        # removed, plus Tenable records dropped before they became findings at
        # all. scope_exclusion_counts above counts HOSTS; this counts the
        # findings lost with them, which is the number that says how much
        # exposure is invisible to the run.
        self.dropped_vuln_counts: Dict[str, int] = {}

        # Planned actions that never reached the executor because the region
        # had no AD group name configured for them. They appear in no other
        # counter - record_action is never called - so without this
        # len(self.actions) silently under-counts the plan.
        self.dropped_action_count: int = 0
        # ReconciliationPlan.total_actions, recorded by Phase 6 so the actions
        # actually attempted can be checked against the actions planned.
        self.planned_action_count: int = 0

    # Action outcome counts. record_action() files ADD/REMOVE (executed), FAILED
    # and SKIP_OFFLINE into one list, so len(self.actions) is "attempted", not
    # "taken" - reporting it as the latter made a run where every AD write failed
    # read exactly like a clean one.
    @property
    def executed_action_count(self) -> int:
        return sum(1 for a in self.actions if a.action_type in ("ADD", "REMOVE"))

    @property
    def failed_action_count(self) -> int:
        return sum(1 for a in self.actions if a.action_type == "FAILED")

    @property
    def skipped_offline_count(self) -> int:
        """Not failures: an offline host is deferred to a future run by design (S-02)."""
        return sum(1 for a in self.actions if a.action_type == "SKIP_OFFLINE")

    @property
    def already_absent_count(self) -> int:
        """REMOVEs AD verified were already absent - a subset of executed_action_count."""
        return sum(1 for a in self.actions if a.already_absent)

    def record_initial_state(self, asset_name: str, groups: List[str]):
        """Record the initial AD group membership of an asset."""
        self.initial_states[asset_name] = groups

    def record_x1_trip(self, plugin_id: str, plugin_name: str, count: int, limit: int, released: int, waiting: int):
        """Record one tripped X1 plugin with its effect on Quarantine membership."""
        self.x1_cap_trips.append({"plugin_id": plugin_id, "plugin_name": plugin_name, "count": count,
                                  "limit": limit, "released": released, "waiting": waiting})

    def record_action(self, asset_name: str, action: str, group: str, reason: str,
                      already_absent: bool = False):
        """Record an action taken on an asset."""
        record = ActionRecord(
            asset_name=asset_name,
            action_type=action,
            group_name=group,
            reason=reason,
            already_absent=already_absent,
        )
        self.actions.append(record)
        logger.debug(f"Report Action Recorded: {action} {group} for {asset_name} ({reason})")

    def record_exemption(self, asset_name: str, reason: str):
        """Record an exemption applied to an asset."""
        self.exemptions_applied.append({"dns_name": asset_name, "reason": reason})

    def record_pre_quarantine_reason(self, reason: str):
        """Tally why an asset landed in Pre-Quarantine (see AssetRecord.pre_quarantine_reason)."""
        if reason:
            self.pre_quarantine_breakdown[reason] = self.pre_quarantine_breakdown.get(reason, 0) + 1

    @property
    def out_of_scope_count(self) -> int:
        """Total assets gated out by A1 this run (sum of scope_exclusion_counts)."""
        return sum(self.scope_exclusion_counts.values())

    def record_short_name_collision(self, short_name: str, dns_names: List[str], winner_dns_name: str):
        """Record a short-name collision resolved by Pipeline._build_reconciliation_inputs.

        dns_names is kept as a LIST. It used to be flattened with ", ".join to
        satisfy a Dict[str, str] annotation, which meant the only structured
        copy of who collided lived in the log record's `extra` - a consumer
        reading the report had to split the string back apart to recover it.
        """
        self.short_name_collisions.append({
            "short_name": short_name,
            "dns_names": list(dns_names),
            "winner_dns_name": winner_dns_name,
        })

    def record_scope_exclusion(self, reason: str):
        """Tally an A1 SCOPE GATE exclusion (see AssetRecord.scope_exclusion_reason)."""
        key = reason or "Unspecified"
        self.scope_exclusion_counts[key] = self.scope_exclusion_counts.get(key, 0) + 1

    def record_exemption_categories(self, categories: List[str]):
        """Tally the PROTECTIVE exemption categories MATCHING one asset (see
        AssetRecord.exemption_categories). Matching is unconditional since A3
        was split into fact-finding and consequence, so the caller decides which
        population to count - Pipeline Phase 3.2 restricts it to overdue assets."""
        for category in categories:
            self.exemption_category_counts[category] = self.exemption_category_counts.get(category, 0) + 1

    def record_eligibility_totals(self, vuln_q_eligible_count: int, asset_q_eligible_count: int):
        """Set the vuln-level vs asset-level Quarantine-eligibility totals for this run."""
        self.vuln_q_eligible_count = vuln_q_eligible_count
        self.asset_q_eligible_count = asset_q_eligible_count

    @staticmethod
    def _bump(counter: Dict[str, int], key: str, amount: int = 1) -> None:
        counter[key] = counter.get(key, 0) + amount

    def record_asset_analytics(self, asset: AssetRecord) -> None:
        """
        Tally one asset's final-state analytics. Call once per asset AFTER the
        second evaluate_asset() pass (Pipeline Phase 3.2), when lifecycle_phase,
        is_q_eligible, scope and exemption state are all settled.

        Everything here is read off state the engine already recorded on the
        asset and its vulns - no rule is re-evaluated - so these counts describe
        what the run actually did rather than a second opinion about it.
        """
        self._bump(self.asset_phase_counts, asset.lifecycle_phase.value)
        self._bump(self.asset_type_counts, self._asset_type(asset))
        if asset.is_virtual:
            self.virtual_asset_count += 1

        overdue_plugins = []
        for vuln in asset.vulnerabilities:
            self._bump(self.vuln_phase_counts, vuln.lifecycle_phase.value)
            if vuln.suppression_reason:
                self._bump(self.vuln_suppression_counts, vuln.suppression_reason)
            if vuln.lifecycle_phase == LifecyclePhase.QUARANTINE:
                overdue_plugins.append(vuln.plugin_id)

        # Findings lost with an out-of-scope host. Their vuln-level phases were
        # computed before the A1 gate ran, so they are real, aged findings that
        # simply cannot be acted on - the host has no AD object to add to a group.
        if not asset.in_scope:
            self._bump(
                self.dropped_vuln_counts,
                f"Out of Scope: {asset.scope_exclusion_reason or 'Unspecified'}",
                len(asset.vulnerabilities),
            )

        if not overdue_plugins:
            return

        self.overdue_asset_count += 1
        for plugin_id in set(overdue_plugins):
            self._bump(self.plugin_driver_counts, plugin_id)

        if asset.lifecycle_phase == LifecyclePhase.QUARANTINE:
            return

        # Overdue but not quarantined. Ordered first-match, mirroring the
        # engine's own precedence, so each asset contributes exactly one reason -
        # a host that is both out of scope AND VIP is reported under the check
        # that actually decided its fate, not under both. (Every A3 category a
        # host matched is still counted independently in
        # exemption_category_counts; this is the "one reason per host" view.)
        #
        # HOST-WIDE categories only. X1's tag rides along in
        # exemption_categories but is scoped to the plugin it capped, so it
        # cannot answer "what blocked THIS host": an asset whose real blocker is
        # a different plugin's missing approval would otherwise be filed under
        # the cap, contradicting the pre_quarantine_reason the engine recorded
        # for it and breaking this branch's promise to mirror that precedence.
        # A host where the cap really is the blocker - every overdue finding
        # capped - is already caught one branch above. Same host-wide-only
        # filter _commit_phase and SnapshotManager apply, for the same reason.
        host_wide_exemptions = [
            c for c in asset.exemption_categories
            if c != EligibilityEngine.EXEMPTION_SAFETY_CAP
        ]

        if not asset.in_scope:
            reason = f"Out of Scope: {asset.scope_exclusion_reason or 'Unspecified'}"
        elif not any(
            v.is_q_eligible
            for v in asset.vulnerabilities
            if v.lifecycle_phase == LifecyclePhase.QUARANTINE
        ):
            # Every overdue finding had is_q_eligible revoked. X1 is the only
            # thing that does that after V3 sets it, so the mass-action cap
            # suppressed this host outright.
            reason = "Mass-Action Safety Cap"
        elif host_wide_exemptions:
            reason = ", ".join(host_wide_exemptions)
        elif asset.pre_quarantine_reason:
            reason = asset.pre_quarantine_reason
        else:
            reason = "Other"
        self._bump(self.q_eligible_blocked_counts, reason)

    def record_snapshot_counts(self, counts: Dict[str, int]) -> None:
        """Mirror SnapshotManager's counts block onto the report (Phase 4).

        Copied rather than recomputed so the two can never disagree: the
        snapshot file and the run summary describe the same queue.
        """
        self.in_snapshot_count = counts.get("in_snapshot", 0)
        self.snapshot_exempted_count = counts.get("exempted", 0)
        self.snapshot_approved_count = counts.get("approved", 0)
        self.aging_count = counts.get("aging", 0)
        self.exemption_downgrades_applied = counts.get("exemption_downgrades_applied", 0)
        self.snapshot_asset_count = counts.get("snapshot_assets", 0)
        self.snapshot_overdue_in_scope_count = counts.get("overdue_in_scope", 0)

    def record_inventory_totals(
        self, fetched: int, parsed: int, in_inventory: int, assets: int,
        duplicates_collapsed: int = 0, superseded_findings: int = 0,
        superseded_assets: int = 0, would_supersede_assets: int = 0,
        would_supersede_findings: int = 0,
    ) -> None:
        """Record Phase 1's input totals: raw Tenable records, records that
        parsed into findings, findings that made it into the inventory, the
        duplicates collapsed on the way in, and the assets built from them."""
        self.tenable_records_fetched = fetched
        self.vulns_parsed = parsed
        self.vulns_in_inventory = in_inventory
        self.total_assets = assets
        self.duplicates_collapsed = duplicates_collapsed
        self.superseded_findings = superseded_findings
        self.superseded_assets = superseded_assets
        self.would_supersede_assets = would_supersede_assets
        self.would_supersede_findings = would_supersede_findings

    def record_dropped_vulns(self, reason: str, count: int) -> None:
        """
        Record findings lost before the eligibility rules could see them (a
        Tenable record that wouldn't parse, a record with no usable identifier).
        Complements the per-asset scope-gate drops recorded above, which are a
        different population and must never be summed with these: a finding lost
        here is absent from the inventory entirely, while a scope-gated one is
        present and counted in vuln_phase_counts. Only the DROP_* reasons below
        belong in the input-accounting identities.
        """
        if count:
            self._bump(self.dropped_vuln_counts, reason, count)

    @property
    def dropped_vuln_count(self) -> int:
        """Total findings this run could not act on for any reason."""
        return sum(self.dropped_vuln_counts.values())

    @property
    def top_driver_plugins(self) -> List[tuple]:
        """(plugin_id, asset_count) for the plugins driving the most overdue
        assets, most first."""
        return sorted(
            self.plugin_driver_counts.items(), key=lambda kv: (-kv[1], kv[0])
        )[:TOP_DRIVER_PLUGINS]

    @staticmethod
    def _asset_type(asset: AssetRecord) -> str:
        """"unknown" is a real third outcome, not a workstation - see
        AssetRecord.is_server/is_workstation."""
        if asset.is_server:
            return "server"
        if asset.is_workstation:
            return "workstation"
        return "unknown"

    def add_to_summary_list(self, list_type: str, asset_name: str):
        """Add asset to specific summary list (list_type must name one of the
        List[str] summary attributes above, e.g. "quarantine_server")."""
        getattr(self, list_type).append(asset_name)

    def reconciliation_checks(self) -> List[tuple]:
        """
        Conservation identities over this run's counters, as
        (label, ok, detail) triples.

        Every one of these MUST balance by construction. They exist because a
        report can be internally consistent and still wrong: a fetch that
        silently returned half the records, or a counter that stops being
        incremented after a refactor, both produce a smaller report that looks
        perfectly healthy on its own. These are the arithmetic that makes that
        detectable - the difference between "the numbers look plausible" and
        "the numbers account for every record Tenable returned".

        A MISMATCH is a defect in the COUNTERS, not in the AD actions the run
        took, so it is reported loudly rather than degrading the run: a broken
        tally must not stop a region from being quarantined.
        """
        quarantined = self.asset_phase_counts.get(LifecyclePhase.QUARANTINE.value, 0)
        pre_quarantined = self.asset_phase_counts.get(LifecyclePhase.PRE_QUARANTINE.value, 0)
        blocked = sum(self.q_eligible_blocked_counts.values())

        def check(label, left, right, left_desc, right_desc):
            return (
                label,
                left == right,
                f"{left} {left_desc} vs {right} {right_desc}",
            )

        # Both sides of the two input identities come from independent sources -
        # the fetch/inventory totals from Phase 1, the drop counts from
        # RunStatus and AssetInventory - so these are real checks, not algebra.
        parse_failures = self.dropped_vuln_counts.get(DROP_PARSE_FAILURE, 0)
        no_identifier = self.dropped_vuln_counts.get(DROP_NO_IDENTIFIER, 0)

        return [
            # Input accounting: nothing between Tenable and the inventory
            # vanished unrecorded.
            check("Tenable records accounted for",
                  self.tenable_records_fetched,
                  self.vulns_parsed + parse_failures,
                  "fetched", f"parsed ({self.vulns_parsed}) + parse failures ({parse_failures})"),
            # Every parsed finding either entered the inventory, had no usable
            # identifier, or collapsed into a (uuid, plugin_id) already held.
            # That is an exact partition - omitting the duplicates was wrong,
            # and made this fail on any run where Tenable repeated a finding.
            check("Findings reached inventory",
                  self.vulns_parsed,
                  self.vulns_in_inventory + no_identifier + self.duplicates_collapsed
                  + self.superseded_findings,
                  "parsed",
                  f"in inventory ({self.vulns_in_inventory}) + identifier-less "
                  f"({no_identifier}) + duplicates ({self.duplicates_collapsed}) "
                  f"+ superseded ({self.superseded_findings})"),
            # Every finding in the inventory got a phase.
            check("Findings have a phase",
                  self.vulns_in_inventory,
                  sum(self.vuln_phase_counts.values()),
                  "in inventory", "counted by phase"),
            # Every asset got a phase and a type - no asset silently uncounted.
            check("Assets have a phase",
                  self.total_assets,
                  sum(self.asset_phase_counts.values()),
                  "assets", "counted by phase"),
            check("Assets have a type",
                  self.total_assets,
                  sum(self.asset_type_counts.values()),
                  "assets", "counted by type"),
            # The overdue population splits cleanly into quarantined + blocked,
            # with exactly one reason recorded per blocked host.
            check("Overdue assets split cleanly",
                  self.overdue_asset_count,
                  quarantined + blocked,
                  "overdue", f"quarantined ({quarantined}) + blocked ({blocked})"),
            # A quarantined/pre-quarantined asset is always classifiable: A1
            # gates out every host with no AD operatingSystem, so one landing
            # here as "unknown" means the scope gate let something through.
            check("Quarantine lists match phase count",
                  len(self.quarantine_server) + len(self.quarantine_workstation),
                  quarantined,
                  "in Q lists", "at Quarantine phase"),
            check("Pre-Quarantine lists match phase count",
                  len(self.pre_quarantine_server) + len(self.pre_quarantine_workstation),
                  pre_quarantined,
                  "in Pre-Q lists", "at Pre-Quarantine phase"),
            # Every asset SnapshotManager could have listed either got listed
            # or is accounted for. Both sides are SnapshotManager's own
            # counters (copied in by record_snapshot_counts, not recounted
            # here), but they are incremented by different logic in the same
            # per-asset loop - the left on the overdue-and-in-scope test, the
            # right only once the asset has landed in a bucket - so a routing
            # branch that stops firing shows up here instead of just producing
            # a shorter list. Weaker than the other nine for that reason:
            # anything that skips the loop iteration drops both sides
            # together. Distinct assets, not the sum of the three buckets: one
            # asset can legitimately hold a record in two of them.
            check("Snapshot covers the overdue population",
                  self.snapshot_overdue_in_scope_count,
                  self.snapshot_asset_count,
                  "in-scope assets with an overdue finding",
                  "distinct assets in a snapshot bucket"),
            # Everything the reconciler planned either reached the executor or
            # was dropped for missing group config. Nothing evaporates.
            check("Planned actions accounted for",
                  self.planned_action_count,
                  len(self.actions) + self.dropped_action_count,
                  "planned",
                  f"attempted ({len(self.actions)}) + dropped for missing group config "
                  f"({self.dropped_action_count})"),
            # NOTE: there is deliberately no "scope exclusions accounted for"
            # identity. out_of_scope_count is DEFINED as
            # sum(scope_exclusion_counts.values()), so both sides of such a
            # check would be the same expression and it could never fail -
            # algebra dressed as a check, which is exactly what the docstring
            # above says these must not be. The population it purported to
            # check is already covered by "Assets have a phase" above.
        ]

    @property
    def reconciliation_failures(self) -> List[tuple]:
        """The subset of reconciliation_checks() that did not balance."""
        return [c for c in self.reconciliation_checks() if not c[1]]

    @staticmethod
    def _breakdown(title: str, counts: Dict[str, int]) -> List[str]:
        """One "[Title]" section, highest count first, or nothing if empty."""
        if not counts:
            return []
        lines = [f"\n[{title}]"]
        lines.extend(
            f"{key:<35} {count}"
            for key, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        )
        return lines

    def generate_summary(self) -> str:
        """Generate a human-readable text summary of the execution."""
        lines = []
        lines.append(f"ARMOR-III Execution Report - {self.region}")
        local_time = self.timestamp + timedelta(hours=self._display_utc_offset_hours)
        lines.append(f"Timestamp: {local_time.strftime('%Y-%m-%d %H:%M:%S')} (UTC{self._display_utc_offset_hours:+d})")
        lines.append(f"Domain Controller: {self.domain_controller or '(serverless)'}")
        if self.x1_cap_trips:
            lines.append(f"\n[X1 Cap Trips] {len(self.x1_cap_trips)} plugin(s) reached the Mass-Action Safety Cap "
                         "(contact Tenable support: no patch yet, or the plugin is misreading devices)")
            lines.append(f"{self.x1_released_hosts} host(s) released, {self.x1_waiting_hosts} host(s) waiting "
                         "(distinct hosts; the per-plugin rows below can overlap when a host is capped by "
                         "more than one plugin)")
            for t in self.x1_cap_trips:
                lines.append(f"Plugin {t['plugin_id']} ({t['plugin_name'] or 'name unknown'}): "
                             f"{t['count']} hosts over limit {t['limit']}, released {t['released']} from Quarantine "
                             f"this run, waiting {t['waiting']} still in a Quarantine group")
            lines.append("")
        lines.append("=" * 50)
        
        lines.append(f"\n[Input]")
        lines.append(f"Tenable Records Fetched: {self.tenable_records_fetched}")
        lines.append(f"Findings Parsed: {self.vulns_parsed}")
        lines.append(f"Findings In Inventory: {self.vulns_in_inventory}")
        lines.append(f"Duplicate Findings Collapsed: {self.duplicates_collapsed}")
        lines.append(f"Superseded Agent Identities: {self.superseded_assets} "
                     f"({self.superseded_findings} findings dropped)")
        lines.append(f"Would Supersede (setting off, nothing removed): "
                     f"{self.would_supersede_assets} identities "
                     f"({self.would_supersede_findings} findings)")
        lines.append(f"Assets Built: {self.total_assets}")
        lines.append(f"  Identified as Virtual: {self.virtual_asset_count}")

        lines.append(f"\n[Summary Counts]")
        lines.append(f"Vulnerabilities Quarantine-Eligible: {self.vuln_q_eligible_count}")
        lines.append(f"Assets Quarantine-Eligible: {self.asset_q_eligible_count}")
        lines.append(f"Assets With an Overdue Vuln: {self.overdue_asset_count}")
        lines.append(f"Quarantine (Servers): {len(self.quarantine_server)}")
        lines.append(f"Quarantine (Workstations): {len(self.quarantine_workstation)}")
        lines.append(f"Pre-Quarantine (Servers): {len(self.pre_quarantine_server)}")
        lines.append(f"Pre-Quarantine (Workstations): {len(self.pre_quarantine_workstation)}")
        lines.append(f"Out of Scope (A1 Scope Gate): {self.out_of_scope_count}")
        lines.append(f"Vulns Not Actionable: {self.dropped_vuln_count}")
        lines.append(f"Short-Name Collisions: {len(self.short_name_collisions)}")
        lines.append(f"Exemptions Applied: {len(self.exemptions_applied)}")
        lines.append(f"Actions Planned: {self.planned_action_count}")
        lines.append(f"Actions Attempted: {len(self.actions)}")
        lines.append(f"  Executed: {self.executed_action_count}")
        lines.append(f"    Already Absent (verified): {self.already_absent_count}")
        lines.append(f"  Failed: {self.failed_action_count}")
        lines.append(f"  Skipped (Offline): {self.skipped_offline_count}")
        lines.append(f"  Dropped (no group configured): {self.dropped_action_count}")

        lines.extend(self._breakdown("Assets by Lifecycle Phase", self.asset_phase_counts))
        lines.extend(self._breakdown("Assets by Type", self.asset_type_counts))
        lines.extend(self._breakdown("Vulnerabilities by Lifecycle Phase", self.vuln_phase_counts))

        if self.overdue_asset_count:
            # Summed from the very counts printed below rather than derived as
            # (overdue - asset_phase_counts["Quarantine"]): the two are always
            # equal, but a headline that disagreed with the lines under it would
            # be worse than no headline at all.
            blocked = sum(self.q_eligible_blocked_counts.values())
            lines.append(
                f"\n[Overdue Assets Not Quarantined] "
                f"{blocked} of {self.overdue_asset_count}"
            )
            # Says so explicitly because this section and [Pre-Quarantine
            # Breakdown] can legitimately name DIFFERENT reasons for the same
            # host, and that looks like a bug otherwise. A3 matching is
            # unconditional, so an overdue, unapproved, VIP host carries both
            # "Unapproved Q Vuln (Fallback)" (A2's cause, what pre_quarantine_
            # reason keeps) and a VIP category. This section answers "what is
            # actually preventing Quarantine", where the exemption is the more
            # final answer: approving that host would change nothing, because
            # A3 would downgrade it right back.
            lines.append(
                "(most-final reason each; an exemption outranks a missing "
                "approval, so this can differ from [Pre-Quarantine Breakdown])"
            )
            if self.q_eligible_blocked_counts:
                for reason, count in sorted(
                    self.q_eligible_blocked_counts.items(), key=lambda kv: (-kv[1], kv[0])
                ):
                    lines.append(f"{reason:<35} {count}")
            else:
                lines.append("None - every overdue asset reached Quarantine.")

        # V1/V2/X1, at vuln scope - distinct from the A3 asset-scope categories
        # below, which is why they are reported as their own section rather than
        # merged into one "exemptions" number.
        lines.extend(self._breakdown(
            "Vuln Suppressions (V1 ETP / V2 Never-Q / X1 Safety Cap)",
            self.vuln_suppression_counts,
        ))

        lines.extend(self._breakdown("Vulns Not Actionable, by Cause", self.dropped_vuln_counts))

        if self.plugin_driver_counts:
            lines.append(
                f"\n[Top Plugins Driving Overdue Assets] "
                f"(top {min(TOP_DRIVER_PLUGINS, len(self.plugin_driver_counts))} "
                f"of {len(self.plugin_driver_counts)})"
            )
            for plugin_id, count in self.top_driver_plugins:
                lines.append(f"Plugin {plugin_id:<28} {count}")

        if self.pre_quarantine_breakdown:
            lines.append(f"\n[Pre-Quarantine Breakdown]")
            for reason, count in sorted(self.pre_quarantine_breakdown.items()):
                lines.append(f"{reason:<35} {count}")

        if self.short_name_collisions:
            lines.append(f"\n[Short-Name Collisions]")
            for c in self.short_name_collisions:
                lines.append(f"{c['short_name']:<25} kept={c['winner_dns_name']:<25} all=[{c['dns_names']}]")

        if self.scope_exclusion_counts:
            lines.append(f"\n[Out of Scope Breakdown]")
            for reason, count in sorted(self.scope_exclusion_counts.items()):
                lines.append(f"{reason:<35} {count}")

        if self.exemption_category_counts:
            lines.append(f"\n[Exemption Category Counts]")
            for category, count in sorted(self.exemption_category_counts.items()):
                lines.append(f"{category:<35} {count}")

        lines.append(f"\n[Snapshot Queue]")
        # The distinct total is printed FIRST and the three buckets indented
        # under it, because they sum to more than it whenever an asset holds a
        # record in two buckets - which is by design, and reads as a
        # double-count if the reconciling number isn't in front of them.
        lines.append(f"{'Assets listed (distinct)':<35} {self.snapshot_asset_count}"
                     f"   of {self.snapshot_overdue_in_scope_count} in-scope with an overdue finding")
        lines.append(f"{'  In Snapshot (awaiting approval)':<35} {self.in_snapshot_count}")
        lines.append(f"{'  Exempted (shielded, not promotable)':<35} {self.snapshot_exempted_count}")
        lines.append(f"{'  Approved (driving Quarantine)':<35} {self.snapshot_approved_count}")
        lines.append(f"{'  (buckets overlap: one asset can be in two)':<35}")
        lines.append(f"{'Aging (not yet approvable)':<35} {self.aging_count}")
        lines.append(f"{'Quarantines blocked by exemption':<35} {self.exemption_downgrades_applied}")
        lines.append(f"{'Approvals pruned (unjustified)':<35} {self.pruned_approval_count}")
        
        # Placed before the detail dumps rather than after, so a MISMATCH is
        # visible without scrolling past every action taken.
        checks = self.reconciliation_checks()
        failures = [c for c in checks if not c[1]]
        lines.append(
            f"\n[Reconciliation] {len(checks) - len(failures)}/{len(checks)} balanced"
            + ("" if not failures else "  *** MISMATCH - a counter is wrong ***")
        )
        for label, ok, detail in checks:
            lines.append(f"{('OK' if ok else 'FAIL'):<5} {label:<38} {detail}")

        lines.append(f"\n[Actions Detail]")
        if not self.actions:
            lines.append("No actions taken.")
        else:
            for action in self.actions:
                lines.append(f"{action.action_type:<15} {action.asset_name:<25} Group: {action.group_name:<20} Reason: {action.reason}")

        lines.append(f"\n[Exemptions Detail]")
        if not self.exemptions_applied:
            lines.append("No exemptions applied.")
        else:
            for ex in self.exemptions_applied:
                lines.append(f"{ex['dns_name']:<25} Reason: {ex['reason']}")
                
        return "\n".join(lines)
