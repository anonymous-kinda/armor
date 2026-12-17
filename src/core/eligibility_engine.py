from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from datetime import datetime, timezone
from src.models.vuln_record import VulnRecord
from src.models.asset_record import AssetRecord
from src.models.enums import LifecyclePhase
from src.config.provider import ConfigProvider
from src.utils.logging_utils import debug_trace
from src.utils.run_status import get_run_status, CATEGORY_QUARANTINE_GUARD
import logging

logger = logging.getLogger(__name__)

# VulnRecord.suppression_reason values. Constants rather than inline literals so
# the writers here and ExecutionReport's reader can't drift into near-duplicate
# spellings, and so they stay greppable in the JSONL export - same reasoning as
# run_status.CATEGORY_*.
SUPPRESSION_ETP = "ETP Exemption"
SUPPRESSION_GLOBAL_PLUGIN = "Global Plugin Exemption"
SUPPRESSION_SAFETY_CAP = "Mass-Action Safety Cap"


@dataclass
class X1Trip:
    """One plugin that reached [quarantine].max_systems_per_plugin this run (T1 spec 015). A record, not a decision."""
    plugin_id: str
    plugin_name: str
    count: int
    limit: int
    hosts: List[str] = field(default_factory=list)   # dns names whose finding the cap revoked


class EligibilityEngine:
    """
    Evaluates business rules to determine if a vulnerability or asset
    is eligible for quarantine actions.

    ORDER OF PRECEDENCE
    ====================
    Two independent tracks feed into the final AD action taken for an asset.
    Vuln-level checks (evaluate_vulnerability) run first, once per (host,
    plugin); asset-level checks (evaluate_asset) run second, once per asset,
    and roll up the per-vuln results. A cross-asset safety net
    (apply_safety_thresholds) runs between two passes of evaluate_asset() -
    see Pipeline Phase 3 - and can retroactively revoke a vuln's eligibility
    computed in the first pass; evaluate_asset()'s second pass re-derives
    everything (idempotent) so the state after that second pass is what
    actually drives Phase 6 reconciliation.

    Tiers, in order of how "final" they are:
      SCOPE GATE - not AD-managed / not Windows / unknown OS: fully out of
                   ARMOR's remit, Compliant, no AD group action possible. This
                   is the ONLY tier that removes an asset from view entirely -
                   everything below still shows up as non-compliant somewhere.
                   The outcome is recorded on the asset (in_scope=False plus
                   scope_exclusion_reason), because LifecyclePhase.COMPLIANT on
                   its own cannot distinguish "out of remit" from "healthy".
      ABSOLUTE   - a specific VULNERABILITY doesn't count this run (ETP,
                   Global Plugin Exemption): Compliant for that vuln, no
                   effect on any other vuln the same host might have.
      COMPUTED   - the normal age/severity/approval-driven determination.
      PROTECTIVE - caps the WORST outcome for an otherwise-Quarantine asset
                   (blocks full Quarantine) but does NOT remove it from
                   Pre-Quarantine or review - it still lands in the real
                   Pre-Quarantine AD group and still gets counted. OU
                   Exclusion, Minimum System Age, and VIP are all this tier -
                   none of them make a vulnerable asset invisible. X1 (Mass-
                   Action Safety Cap, below) is tagged the same way for
                   visibility, though it is scoped to one plugin rather than
                   the whole host - see has_safety_capped in evaluate_asset().

    Vuln-level (evaluate_vulnerability), checked in this order per (host, plugin):
      V1. ETP exemption            [ABSOLUTE]  EtpManager CSV (host+plugin+expiration)
      V2. Global Plugin Exemption  [ABSOLUTE]  settings.toml [quarantine.exemptions].plugins_never_q
      V3. Severity/Age Thresholds  [COMPUTED]  settings.toml [quarantine.severity_thresholds]

    Asset-level (evaluate_asset), checked in this order per asset:
      A1. Scope Gate               [SCOPE GATE]   out of ARMOR's remit entirely. Three
                                                   causes, recorded in
                                                   scope_exclusion_reason: "Not in AD"
                                                   (no distinguishedName), "Non-Windows OS",
                                                   and "Unknown OS" (in AD, but AD holds no
                                                   operatingSystem value - not classifiable
                                                   as a Windows server or workstation, and
                                                   logged at WARNING rather than DEBUG).
      A2. Aggregate Phase          [COMPUTED]     rolls up V1-V3 results + ApprovalStore.
                                                   asset.is_q_eligible is set just BEFORE A1 -
                                                   the asset-level counterpart to
                                                   vuln.is_q_eligible, independent of
                                                   approval/exemption AND of scope, so that it
                                                   and the vuln-level count cover the same
                                                   population (see below).
      A3. Protective Exemptions    [PROTECTIVE]   OU Exclusion (settings.toml
                                                   [quarantine.exemptions].ous), Minimum System
                                                   Age (settings.toml [quarantine].min_system_age
                                                   vs AD whenCreated), and VIP status (see VIP
                                                   evaluation). MATCHING runs for every in-scope
                                                   asset on every pass; only the DOWNGRADE is
                                                   conditional on A2 having landed on QUARANTINE.
                                                   More than one can match the same asset at once
                                                   (all recorded in asset.exemption_categories,
                                                   not just the first match), downgrading it once
                                                   to Pre-Quarantine and setting
                                                   exemption_downgrade_applied.
                                                   Confirmed 2026-08-31: none of these three make
                                                   an asset ABSOLUTE/invisible - that was the
                                                   pre-2026-08-31 behavior for OU/Min-Age and was
                                                   corrected to match VIP's tier (see
                                                   armor_iii_design_decisions memory).
    Snapshot membership (asset.in_snapshot / vuln.in_snapshot) is NOT decided
    here - SnapshotManager.generate_snapshot() stamps it as it builds the
    pending_approval bucket, because that branch is the definition. evaluate_asset
    only CLEARS it, so a stale True from a previous run can't survive. What this
    engine owns is everything that branch reads: in_scope, the per-vuln phases,
    is_q_eligible, is_approved, and exemption_categories.

      GUARD. Final Quarantine Guard [SAFETY NET]  _commit_phase() - the sole assigner of
                                                   asset.lifecycle_phase outside A1, re-checking
                                                   every QUARANTINE precondition against recorded
                                                   facts. Demotes to Pre-Quarantine and degrades
                                                   the run if one is violated. Should be dead
                                                   weight; exists so "nothing lands on Quarantine
                                                   without exemption evaluation" is an enforced
                                                   invariant rather than a property of statement
                                                   ordering.

    A2's should_be_pre_q outcome has three distinct causes, and A3's downgrade
    is a fourth - all persisted on AssetRecord.pre_quarantine_reason (not just
    logged and discarded), since a reviewer needs to tell them apart:
      "Pre-Q Vuln"                    - a vuln is genuinely still aging, nothing to approve yet
      "Unapproved Q Vuln (Fallback)"  - overdue for Quarantine, blocked only on a missing approval
      "Max Systems Per Plugin"        - overdue, but X1 capped this plugin's mass action this run
      <comma-joined exemption_categories> - would have reached Quarantine, downgraded by A3 (or by X1, if that is the only category present)
    The first three are decided by A2, which prefers the ACTIONABLE one first
    (missing approval), then the safety cap, then plain aging: a host with
    both an aging vuln and an overdue unapproved one reports the backlog, not
    the aging. A3's downgrade overwrites all three when it fires.

    Cross-asset, between the two evaluate_asset() passes (see Pipeline Phase 3):
      X1. Mass-Action Safety Cap   [SAFETY NET, tagged PROTECTIVE]  apply_safety_thresholds() -
                                                  if a single plugin makes max_systems_per_plugin+
                                                  hosts Quarantine-eligible this run, revoke
                                                  is_q_eligible for every vuln driven by that
                                                  plugin, approved or not. evaluate_asset()'s
                                                  second pass (A2) honors the revocation - a
                                                  revoked vuln can no longer drive Quarantine on
                                                  its own, so the asset lands at Pre-Quarantine
                                                  instead, tagged EXEMPTION_SAFETY_CAP and still
                                                  visible in the snapshot's exempted bucket. Unlike
                                                  OU/Min-Age/VIP this tag is scoped to the capped
                                                  vuln, not the whole host: it never pulls a
                                                  different, non-capped, approved vuln on the same
                                                  asset back out of Quarantine.
    """

    # PROTECTIVE exemption category tags. Constants for the same reason as
    # SUPPRESSION_* above: they are counted by ExecutionReport and SnapshotManager
    # and carried into the export, so a near-duplicate spelling would silently
    # split a category in two.
    EXEMPTION_OU = "OU Exclusion"
    EXEMPTION_MIN_AGE = "Minimum System Age"
    EXEMPTION_VIP = "VIP Fallback"
    # X1's own tag - see the has_safety_capped handling in evaluate_asset().
    # Deliberately not folded into _match_protective_exemptions()/categories:
    # that function's category list drives an unconditional "any category
    # downgrades the whole host from Quarantine" rule (correct for OU/Min-Age/
    # VIP, which are host-wide shields), but the safety cap is scoped to one
    # plugin - it must never block a genuinely different, non-capped, approved
    # vuln on the same host from reaching Quarantine.
    EXEMPTION_SAFETY_CAP = "Max Systems Per Plugin"

    # AssetRecord.pre_quarantine_reason values that are not just a join of
    # exemption_categories. Constants for the same reason as the tags above -
    # ExecutionReport.pre_quarantine_breakdown counts them, _explain_phase
    # branches on them, and utils/ tools match on them, so a near-duplicate
    # spelling would silently split a category or break an explanation.
    PRE_Q_UNAPPROVED = "Unapproved Q Vuln (Fallback)"
    PRE_Q_AGING = "Pre-Q Vuln"
    PRE_Q_GUARD = "Blocked by Quarantine Guard"

    def __init__(self, config_provider: ConfigProvider, etp_manager=None):
        self.config = config_provider
        self.etp_manager = etp_manager
        self._ous_cache = None
        # Distinct severity strings already warned about (see V3). One line per
        # unrecognized severity, not one per finding carrying it.
        self._warned_unconfigured_severities: Set[str] = set()
        # Plugins that tripped X1 in the latest apply_safety_thresholds call (reset per call).
        self.x1_trips: List[X1Trip] = []

    def _match_protective_exemptions(self, asset: AssetRecord):
        """
        A3 fact-finding [PROTECTIVE]: which protective exemptions match this
        asset right now. Returns (categories, details).

        Called for EVERY in-scope asset on every pass - never gated on the phase
        A2 computed. That gating was the bug: A3 used to both find these facts
        and apply their consequence inside one `if phase == QUARANTINE` block,
        and A2 only reaches QUARANTINE for an already-approved asset, so the
        entire unapproved population - which is exactly what an authorizer is
        shown - carried empty exemption state. An OU-excluded or brand-new host
        with an overdue unapproved vuln therefore appeared in pending_approval,
        asking for sign-off on a quarantine the downgrade below would have
        refused to perform.

        Cost is why this can simply always run: a handful of substring matches
        against a pre-lowered OU list plus one date parse per asset.
        """
        categories: List[str] = []
        details: List[str] = []

        dn_lower = asset.ad_distinguished_name.lower()
        # Match on the lowered form, but report the OU as configured -
        # exemption_reason is read by humans and ends up in the snapshot.
        matched_ou = next(
            (original for original, lowered in self._excluded_ous if lowered in dn_lower),
            None,
        )
        if matched_ou:
            categories.append(self.EXEMPTION_OU)
            details.append(f"{self.EXEMPTION_OU} ({matched_ou})")

        min_age_days = self.config.quarantine.min_system_age
        if asset.ad_created_date:
            created = None
            try:
                created = datetime.fromisoformat(asset.ad_created_date)
            except (ValueError, TypeError):
                # Unparseable whenCreated: the check is SKIPPED, not failed
                # closed. An asset with no usable creation date is not thereby
                # "new" - claiming it was would exempt every host AD gave us bad
                # data for.
                created = None
            if created is not None:
                # AD's whenCreated is UTC. A value that round-trips without an
                # offset parses naive, and subtracting it from an aware now()
                # raises TypeError - which only ever showed up here because this
                # branch was nearly unreachable. It runs for every asset now.
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - created).days
                if age_days < min_age_days:
                    categories.append(self.EXEMPTION_MIN_AGE)
                    details.append(f"{self.EXEMPTION_MIN_AGE} ({age_days}d < {min_age_days}d min)")

        if asset.is_vip:
            categories.append(self.EXEMPTION_VIP)
            details.append(self.EXEMPTION_VIP)

        return categories, details

    @property
    def _excluded_ous(self):
        """Excluded OUs as (original, lowered) pairs, computed once.

        _match_protective_exemptions runs for every in-scope asset on both
        evaluate_asset passes now, rather than for the rare already-approved
        one, so the per-call lower() of the whole OU list is worth hoisting.
        """
        if self._ous_cache is None:
            self._ous_cache = [(ou, ou.lower()) for ou in self.config.get_ous_to_exclude()]
        return self._ous_cache

    def _commit_phase(self, asset: AssetRecord, phase: LifecyclePhase) -> None:
        """
        The ONLY place asset.lifecycle_phase is assigned outside the A1 scope
        gate, and the last line of defence before a machine is routed to a
        Quarantine AD group.

        Re-checks every precondition for QUARANTINE against the facts recorded
        on the asset, rather than trusting that the branches above ran in the
        right order. Nothing should ever reach this guard - if the code above is
        correct it is dead weight - but "no device lands on Quarantine without
        exemption evaluation" is worth more as an enforced invariant than as a
        property of how the preceding forty lines happen to be sequenced.

        Fails SAFE rather than raising: the asset is demoted to Pre-Quarantine,
        so it is still reviewed and still lands in a real AD group, and the run
        finishes for the other assets. But it degrades the run, so main.py exits
        non-zero - a guard trip means an upstream rule is wrong.
        """
        if phase == LifecyclePhase.QUARANTINE:
            violation = None
            # HOST-WIDE shields only. EXEMPTION_SAFETY_CAP rides on the same
            # list but is scoped to one plugin: an asset can legitimately reach
            # Quarantine on a different, non-capped, approved vuln while
            # carrying the tag, and treating it as a violation here would both
            # block that Quarantine and degrade the whole run to a non-zero
            # exit. The capped vuln itself is already excluded from the
            # approved-and-eligible check below by its revoked is_q_eligible.
            host_wide = [
                c for c in asset.exemption_categories if c != self.EXEMPTION_SAFETY_CAP
            ]
            if not asset.in_scope:
                violation = f"out of scope ({asset.scope_exclusion_reason or 'unspecified'})"
            elif host_wide:
                violation = f"protective exemption(s) match: {', '.join(host_wide)}"
            elif not any(
                v.lifecycle_phase == LifecyclePhase.QUARANTINE and v.is_approved and v.is_q_eligible
                for v in asset.vulnerabilities
            ):
                violation = "no approved, eligible, overdue vulnerability"

            if violation:
                logger.error(
                    "Asset %s BLOCKED from QUARANTINE by final guard (%s) - demoted to "
                    "PRE_QUARANTINE. This is a bug upstream in evaluate_asset; the run "
                    "continues but exits non-zero.",
                    asset.dns_name, violation,
                    extra={"exemption_stage": "GUARD", "dns_name": asset.dns_name,
                           "violation": violation},
                )
                get_run_status().degrade(
                    CATEGORY_QUARANTINE_GUARD, f"{asset.dns_name}: {violation}"
                )
                phase = LifecyclePhase.PRE_QUARANTINE
                if not asset.pre_quarantine_reason:
                    asset.pre_quarantine_reason = self.PRE_Q_GUARD

        asset.lifecycle_phase = phase
        asset.is_quarantined = (phase == LifecyclePhase.QUARANTINE)
        asset.is_pre_quarantined = (phase == LifecyclePhase.PRE_QUARANTINE)
        self._explain_phase(asset)

    # ------------------------------------------------------------------
    # Phase explanation. Populates AssetRecord.phase_reason and the
    # phase_driver_* fields, and flags the driving VulnRecord.
    #
    # Called from the tail of the only two methods that ever assign
    # asset.lifecycle_phase - _commit_phase() above and _gate_out_of_scope() -
    # so that "an evaluated asset always carries an explanation of its phase"
    # is structural rather than something every caller has to remember. Same
    # technique _commit_phase itself uses for the Quarantine invariant.
    #
    # DERIVED, NEVER RE-DECIDED. Every branch reads state the engine has
    # already committed (the phase, pre_quarantine_reason, exemption_*, and
    # each vuln's own recorded verdict) and reformats it. No rule is
    # re-evaluated, so the explanation cannot disagree with the outcome it
    # describes - the rule ExecutionReport.record_asset_analytics follows for
    # the same reason.
    # ------------------------------------------------------------------

    # Selection keys. plugin_id is the second term in both so a tie resolves
    # the same way on every run rather than following list order.
    @staticmethod
    def _by_age(vuln: VulnRecord) -> Tuple[int, str]:
        return (vuln.age_in_days, vuln.plugin_id)

    @staticmethod
    def _by_countdown(vuln: VulnRecord) -> Tuple[int, str]:
        return (vuln.days_until_quarantine, vuln.plugin_id)

    # _most_overdue/_soonest take a list a branch has ALREADY established is
    # non-empty and return a VulnRecord, so those callers need no guard; the
    # _pick_* pair take a list that may be empty and return an Optional.
    @classmethod
    def _most_overdue(cls, vulns: List[VulnRecord]) -> VulnRecord:
        """Oldest finding in a KNOWN NON-EMPTY list."""
        return max(vulns, key=cls._by_age)

    @classmethod
    def _soonest(cls, vulns: List[VulnRecord]) -> VulnRecord:
        """Finding closest to its own Quarantine date, from a KNOWN NON-EMPTY list."""
        return min(vulns, key=cls._by_countdown)

    @classmethod
    def _pick_most_overdue(cls, vulns: List[VulnRecord]) -> Optional[VulnRecord]:
        """Oldest finding, or None if the list is empty."""
        return max(vulns, key=cls._by_age, default=None)

    @classmethod
    def _pick_soonest(cls, vulns: List[VulnRecord]) -> Optional[VulnRecord]:
        """Finding closest to its own Quarantine date, or None if none exist."""
        return min(vulns, key=cls._by_countdown, default=None)

    def _threshold_days(self, vuln: VulnRecord) -> Optional[int]:
        """This finding's configured quarantine_days, or None if unconfigured."""
        thresholds = self.config.quarantine.severity_thresholds or {}
        entry = thresholds.get(vuln.severity.value)
        if not entry:
            return None
        q_days = entry.get("quarantine_days")
        return int(q_days) if q_days is not None else None

    def _describe(self, vuln: VulnRecord) -> str:
        """
        One finding, in the form a reviewer asked for: which plugin, how
        severe, when it was first seen, how old it is now, and how that
        compares to the threshold that governs it.
        """
        head = f"plugin {vuln.plugin_id}"
        if vuln.plugin_name:
            head += f' "{vuln.plugin_name}"'
        first_seen = vuln.first_seen.date().isoformat() if vuln.first_seen else "unknown"
        detail = f"{vuln.severity.value}, first seen {first_seen}, age {vuln.age_in_days}d"

        q_days = self._threshold_days(vuln)
        if q_days is not None and q_days < self.config.quarantine.infinite_days:
            if vuln.age_in_days >= q_days:
                detail += f", {vuln.age_in_days - q_days}d past its {q_days}d threshold"
            else:
                detail += f", quarantine at {q_days}d"
        if vuln.suppression_reason:
            detail += f", suppressed by {vuln.suppression_reason}"
        return f"{head} ({detail})"

    def _explain_phase(self, asset: AssetRecord) -> None:
        """Record WHY this asset landed on the phase just committed."""
        for vuln in asset.vulnerabilities:
            vuln.is_phase_driver = False
        asset.phase_driver_plugin_id = ""
        asset.phase_driver_plugin_name = ""
        asset.phase_driver_severity = ""
        asset.phase_driver_first_seen = ""
        asset.phase_driver_age_days = 0
        asset.phase_driver_days_until_quarantine = 0

        driver, reason = self._derive_phase_explanation(asset)
        asset.phase_reason = reason

        if driver is not None:
            driver.is_phase_driver = True
            asset.phase_driver_plugin_id = driver.plugin_id
            asset.phase_driver_plugin_name = driver.plugin_name
            asset.phase_driver_severity = driver.severity.value
            asset.phase_driver_first_seen = (
                driver.first_seen.isoformat() if driver.first_seen else ""
            )
            asset.phase_driver_age_days = driver.age_in_days
            asset.phase_driver_days_until_quarantine = driver.days_until_quarantine

    def _derive_phase_explanation(
        self, asset: AssetRecord
    ) -> Tuple[Optional[VulnRecord], str]:
        """(driving finding or None, human sentence). Pure; writes nothing."""
        vulns = asset.vulnerabilities

        # A1 SCOPE GATE. No finding explains this - the HOST is out of remit,
        # and its findings were never weighed. Names the OS both sources saw,
        # since "AD says nothing, Tenable fingerprinted it as Windows" is an AD
        # data-quality problem and "both say Linux" is not.
        if not asset.in_scope:
            reason = asset.scope_exclusion_reason or "unspecified"
            text = f"Compliant: out of ARMOR's remit ({reason}"
            if reason == "Not in AD":
                # Quoting an AD operatingSystem here would contradict the
                # reason itself. Tenable's own fingerprint is the useful
                # diagnostic: it says what the missing computer object was.
                if asset.tenable_operating_system:
                    text += f"; Tenable fingerprinted it as {asset.tenable_operating_system!r}"
            elif asset.ad_operating_system:
                text += f"; AD operatingSystem={asset.ad_operating_system!r}"
            elif asset.tenable_operating_system:
                text += f"; AD holds no operatingSystem, Tenable saw {asset.tenable_operating_system!r}"
            text += ")"
            if vulns:
                text += f" - {len(vulns)} finding(s) not actionable, no AD group action possible"
            return None, text

        overdue = [v for v in vulns if v.lifecycle_phase == LifecyclePhase.QUARANTINE]
        approved_q = [v for v in overdue if v.is_approved and v.is_q_eligible]
        unapproved_q = [v for v in overdue if not v.is_approved and v.is_q_eligible]
        capped = [v for v in vulns if v.suppression_reason == SUPPRESSION_SAFETY_CAP]

        if asset.lifecycle_phase == LifecyclePhase.QUARANTINE:
            driver = self._pick_most_overdue(approved_q or overdue)
            if driver is None:
                return None, "Quarantine: no driving finding recorded - investigate"
            return driver, f"Quarantine: approved overdue finding - {self._describe(driver)}"

        if asset.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE:
            return self._explain_pre_quarantine(asset, overdue, approved_q, unapproved_q, capped)

        # COMPLIANT and in scope - the healthy population, plus the two cases
        # that look identical to it from lifecycle_phase alone.
        if not vulns:
            return None, "Compliant: Tenable reported no findings for this host this run"

        live = [v for v in vulns if not v.suppression_reason]
        if not live:
            tally: dict = {}
            for vuln in vulns:
                tally[vuln.suppression_reason] = tally.get(vuln.suppression_reason, 0) + 1
            detail = ", ".join(f"{n} x {rule}" for rule, n in sorted(tally.items()))
            return None, (
                f"Compliant: every one of its {len(vulns)} finding(s) was suppressed ({detail}) - "
                "vulnerable, but no rule counts it"
            )

        driver = self._soonest(live)  # live is non-empty: checked just above
        infinite = self.config.quarantine.infinite_days
        if driver.days_until_quarantine >= infinite:
            return driver, (
                "Compliant: nothing on this host is counting down - no configured severity "
                f"threshold governs its findings (nearest: {self._describe(driver)})"
            )
        return driver, (
            "Compliant: no quarantine-eligible findings; the next to land is "
            f"{self._describe(driver)}, in {driver.days_until_quarantine}d"
        )

    def _explain_pre_quarantine(
        self,
        asset: AssetRecord,
        overdue: List[VulnRecord],
        approved_q: List[VulnRecord],
        unapproved_q: List[VulnRecord],
        capped: List[VulnRecord],
    ) -> Tuple[Optional[VulnRecord], str]:
        """
        Pre-Quarantine has four legitimate causes and one bug. Branch order
        mirrors the engine's own precedence, so this agrees with
        pre_quarantine_reason rather than offering a second opinion - with one
        deliberate addition: where A3's downgrade OVERWRITES a missing-approval
        tag (an exemption is the more final answer, so pre_quarantine_reason
        keeps only it), this reports both facts, because a reviewer needs to
        know an approval is also outstanding for the day the exemption lifts.
        """
        # HOST-WIDE shields only. The X1 cap tag rides on the same list but is
        # scoped to one plugin - the same filter _commit_phase, SnapshotManager
        # and ExecutionReport each apply, for the same reason.
        host_wide = [c for c in asset.exemption_categories if c != self.EXEMPTION_SAFETY_CAP]

        if asset.pre_quarantine_reason == self.PRE_Q_GUARD:
            driver = self._pick_most_overdue(approved_q or overdue)
            text = (
                "PreQuarantine: BUG - the final Quarantine guard refused this asset and demoted "
                "it. An upstream rule in evaluate_asset is wrong; the run also exits non-zero"
            )
            return driver, text if driver is None else f"{text}. Would-be driver: {self._describe(driver)}"

        # A shield that MATCHED is not necessarily the thing holding this asset
        # back, and saying so when it isn't contradicts pre_quarantine_reason.
        # exemption_downgrade_applied alone cannot distinguish them: the X1
        # block sets it too, whenever the cap leaves an asset at Pre-Quarantine.
        # So a VIP host whose only overdue finding was capped carries
        # exemption_downgrade_applied=True and a VIP category while A2 recorded
        # "Max Systems Per Plugin" - and this branch used to blame the VIP.
        # The exact signature of an A3 downgrade is that A3 OVERWROTE the
        # reason with its own categories, so test for that; every other branch
        # notes a matched-but-inert shield as a trailing fact instead.
        def _shield_note() -> str:
            if not host_wide:
                return ""
            tags = ", ".join(host_wide)
            # exemption_reason is A3's detail string, which for VIP is just the
            # generic tag again - so fall through to vip_reason, and drop the
            # parenthetical entirely when it would only repeat the tags.
            detail = asset.exemption_reason if asset.exemption_reason != tags else ""
            detail = detail or (asset.vip_reason if asset.is_vip else "")
            suffix = f" ({detail})" if detail else ""
            return (
                f" [also shielded by {tags}{suffix}, which would block Quarantine "
                "on its own once this clears]"
            )

        if host_wide and asset.pre_quarantine_reason == ", ".join(host_wide):
            driver = self._pick_most_overdue(approved_q or overdue)
            text = f"PreQuarantine: would have quarantined, downgraded by {', '.join(host_wide)}"
            if asset.exemption_reason and asset.exemption_reason != ", ".join(host_wide):
                text += f" [{asset.exemption_reason}]"
            elif asset.is_vip and asset.vip_reason:
                text += f" [{asset.vip_reason}]"
            if driver is not None:
                text += f" - {self._describe(driver)}"
            if unapproved_q:
                text += (
                    " (the exemption is the more final reason, but this host is ALSO still "
                    "missing an approval - it will quarantine as soon as the exemption lifts "
                    "only if that approval is granted)"
                )
            elif approved_q:
                text += (
                    " (already approved - the approval sits valid and unconsumed, and will fire "
                    "with no new signature the moment the exemption stops matching)"
                )
            return driver, text

        if unapproved_q:
            driver = self._most_overdue(unapproved_q)
            return driver, (
                "PreQuarantine: overdue and blocked only on a missing approval - "
                f"{self._describe(driver)}{_shield_note()}"
            )

        if capped:
            driver = self._most_overdue(capped)
            return driver, (
                "PreQuarantine: held by the mass-action safety cap - at least "
                f"{self.config.quarantine.max_systems_per_plugin} hosts share this plugin this "
                f"run, so it cannot drive a Quarantine on its own - {self._describe(driver)}"
                f"{_shield_note()}"
            )

        aging = [
            v for v in asset.vulnerabilities
            if v.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE and not v.suppression_reason
        ]
        driver = self._pick_soonest(aging)
        if driver is not None:
            return driver, (
                "PreQuarantine: still aging, nothing to approve yet - "
                f"{self._describe(driver)}, quarantine in {driver.days_until_quarantine}d"
                f"{_shield_note()}"
            )

        return None, (
            "PreQuarantine: no driving finding recorded - investigate "
            f"(pre_quarantine_reason={asset.pre_quarantine_reason!r})"
        )

    @debug_trace
    def evaluate_vulnerability(self, vuln: VulnRecord, asset_name: str = "") -> None:
        """
        Determine if a specific vulnerability is eligible for quarantine or pre-quarantine.
        Calculates lifecycle phase and days remaining.
        """
        logger.debug("Evaluating Vuln %s on %s (Severity: %s, Age: %sd)", vuln.plugin_id, asset_name, vuln.severity, vuln.age_in_days)

        # Reset for the same reason evaluate_asset() resets its own fields: this
        # must be a pure function of the current run's inputs, not accumulate a
        # stale verdict from a previous call on the same record.
        vuln.suppression_reason = ""

        # V1. ETP Check [ABSOLUTE] - highest precedence: checked before this
        # vuln's phase is ever computed, so nothing downstream can override it.
        if self.etp_manager and self.etp_manager.is_exempt(asset_name, vuln.plugin_id):
            logger.debug("-> EXEMPT [V1: ETP, ABSOLUTE] - %s:%s", asset_name, vuln.plugin_id,
                         extra={"exemption_stage": "V1", "exemption_type": "ETP", "exemption_tier": "ABSOLUTE",
                                "dns_name": asset_name, "plugin_id": vuln.plugin_id})
            vuln.lifecycle_phase = LifecyclePhase.COMPLIANT
            vuln.days_until_quarantine = self.config.quarantine.infinite_days
            vuln.is_q_eligible = False
            vuln.suppression_reason = SUPPRESSION_ETP
            return

        # V2. Global Plugin Exemption [ABSOLUTE]
        if vuln.plugin_id in self.config.get_plugin_exemptions():
            logger.debug("-> EXEMPT [V2: Global Plugin Exemption, ABSOLUTE] - %s", vuln.plugin_id,
                         extra={"exemption_stage": "V2", "exemption_type": "Global Plugin Exemption",
                                "exemption_tier": "ABSOLUTE", "dns_name": asset_name, "plugin_id": vuln.plugin_id})
            vuln.lifecycle_phase = LifecyclePhase.COMPLIANT
            vuln.days_until_quarantine = self.config.quarantine.infinite_days
            vuln.is_q_eligible = False
            vuln.suppression_reason = SUPPRESSION_GLOBAL_PLUGIN
            return

        # V3. Severity/Age Thresholds [COMPUTED]
        severity_str = vuln.severity.value  # e.g. "Critical"
        thresholds = self.config.quarantine.severity_thresholds.get(severity_str)

        # Fallback if severity not configured. WARNING, not DEBUG: this means
        # an entire severity class can never be quarantined, which is a config
        # gap worth seeing without --debug. Severity.INFO always lands here
        # (settings.toml configures only Critical/High/Medium/Low), and so does
        # any Tenable severity rename, which VulnRecord.from_dict coerces to
        # Info. Live runs filter severity=1,2,3,4 so Info is normally absent -
        # but --mock-data and a rename both reach it.
        infinite_days = self.config.quarantine.infinite_days
        if not thresholds:
            if severity_str not in self._warned_unconfigured_severities:
                self._warned_unconfigured_severities.add(severity_str)
                logger.warning(
                    "No [quarantine.severity_thresholds] entry for severity %r - every finding at "
                    "this severity is treated as never-quarantinable. Warned once per distinct value.",
                    severity_str,
                    extra={"exemption_stage": "V3", "severity": severity_str},
                )
            thresholds = {"min": infinite_days, "quarantine_days": infinite_days}

        min_days = thresholds.get("min", infinite_days)
        q_days = thresholds.get("quarantine_days", infinite_days)

        age = vuln.age_in_days

        # Calculate countdowns. The infinite case is assigned the sentinel
        # DIRECTLY rather than counted down from it: max(0, infinite - age) on
        # an aged finding yields something like 9899, which reads as a real
        # countdown and is not one. "Never" must stay exactly one value, so
        # that days_until_quarantine == infinite_days is a reliable test.
        if q_days >= infinite_days:
            vuln.days_until_quarantine = infinite_days
        else:
            vuln.days_until_quarantine = max(0, q_days - age)

        # Determine Phase
        if age < min_days:
            # Too young (Invisible/Compliant)
            logger.debug("-> COMPLIANT (Too young: Age %s < Min %s)", age, min_days)
            vuln.lifecycle_phase = LifecyclePhase.COMPLIANT
            vuln.is_q_eligible = False

        elif age >= min_days and age < q_days:
            # Pre-Quarantine Window
            logger.debug("-> PRE_QUARANTINE (In Window: Min %s <= Age %s < Q_Days %s). Days until Q: %s", min_days, age, q_days, vuln.days_until_quarantine)
            vuln.lifecycle_phase = LifecyclePhase.PRE_QUARANTINE
            vuln.is_q_eligible = False # Not yet Q eligible

        else:
            # Quarantine Eligible (Age >= Quarantine Days)
            logger.debug("-> QUARANTINE ELIGIBLE (Overdue: Age %s >= Q_Days %s)", age, q_days)
            vuln.lifecycle_phase = LifecyclePhase.QUARANTINE
            vuln.is_q_eligible = True

    def _gate_out_of_scope(self, asset: AssetRecord, reason: str) -> None:
        """Record an A1 SCOPE GATE outcome on the asset and force it Compliant.

        lifecycle_phase alone cannot express "Compliant because out of ARMOR's
        remit" vs "Compliant because healthy" - both are COMPLIANT - so the
        reason is persisted instead of only logged.
        """
        asset.in_scope = False
        asset.scope_exclusion_reason = reason
        asset.lifecycle_phase = LifecyclePhase.COMPLIANT
        asset.is_quarantined = False
        asset.is_pre_quarantined = False
        # infinite_days, not a hardcoded 9999: this used to be a @staticmethod
        # with no access to config, so a retuned infinite_days would have left
        # out-of-scope hosts reporting a different "never" from every other
        # path - and from utils/decision_oracle.py, which already reads config
        # here and would then report a false FAIL in verify_decisions.py.
        asset.days_until_quarantine = self.config.quarantine.infinite_days
        # A gated host has no AD object ARMOR can act on, so it can never be
        # quarantined and must never be put in front of an authorizer. Cleared
        # explicitly rather than left at the reset default so this stays true
        # even if a caller reaches the gate by another path.
        asset.in_snapshot = False
        asset.snapshot_buckets = []
        for vuln in asset.vulnerabilities:
            vuln.in_snapshot = False
        # A1 returns early, so _commit_phase never runs for a gated asset -
        # this is the other end of the "every evaluated asset carries an
        # explanation" invariant. It also clears is_phase_driver.
        self._explain_phase(asset)

    @debug_trace
    def evaluate_asset(self, asset: AssetRecord) -> None:
        """
        Determine if an asset is eligible for quarantine or pre-quarantine.
        Updates distinct fields and calculates aggregated metrics.
        """
        infinite_days = self.config.quarantine.infinite_days

        # Reset per call: evaluate_asset() runs twice per asset per pipeline run
        # (once before apply_safety_thresholds, once after), and must be idempotent
        # rather than accumulate stale state (e.g. a VIP-fallback reason) from the
        # first call when the second call's outcome legitimately differs.
        asset.exemption_reason = ""
        asset.exemption_categories = []
        asset.exemption_downgrade_applied = False
        asset.pre_quarantine_reason = ""
        asset.is_excluded = False
        asset.in_scope = True
        asset.scope_exclusion_reason = ""
        asset.in_snapshot = False
        asset.snapshot_buckets = []
        asset.phase_reason = ""
        for _v in asset.vulnerabilities:
            _v.in_snapshot = False
            _v.is_phase_driver = False

        # Raw vuln-level Q-eligibility rolled up to the asset - "is this asset
        # vulnerable enough to warrant Quarantine at all", independent of
        # approval status and of every PROTECTIVE exemption below. This is
        # the asset-level counterpart to VulnRecord.is_q_eligible, tracked
        # separately so "vulnerable" and "actually routed to Quarantine" are
        # two distinct, individually countable numbers - not just one.
        #
        # Computed BEFORE the A1 scope gate below, deliberately: it used to sit
        # after the gate's early return, so an out-of-scope host contributed to
        # the vuln-level count but silently vanished from the asset-level one.
        # The two totals were then over different populations, and their
        # difference read as "assets with several eligible vulns" when it was
        # really "hosts we cannot act on". Both now cover every asset; the
        # actionable subset is obtained by filtering on in_scope.
        asset.is_q_eligible = any(v.is_q_eligible for v in asset.vulnerabilities)

        # A1. Not in AD / non-Windows / unknown OS [SCOPE GATE] - out of ARMOR's
        # remit entirely (not a policy exemption - these hosts aren't AD-managed
        # Windows systems at all, so there's no AD group action possible). This
        # is the ONLY place scope is decided; the outcome is recorded on the
        # asset (in_scope / scope_exclusion_reason) so SnapshotManager and
        # ExecutionReport can read the decision instead of re-deriving it.
        if not asset.ad_distinguished_name:
            logger.debug("Asset %s SKIPPED [A1: Not in AD, SCOPE GATE]", asset.dns_name,
                         extra={"exemption_stage": "A1", "exemption_type": "Not in AD",
                                "exemption_tier": "SCOPE GATE", "dns_name": asset.dns_name})
            self._gate_out_of_scope(asset, "Not in AD")
            return

        if asset.ad_operating_system and "windows" not in asset.ad_operating_system.lower():
            logger.debug("Asset %s SKIPPED [A1: Non-Windows OS, SCOPE GATE] (%s)", asset.dns_name, asset.ad_operating_system,
                         extra={"exemption_stage": "A1", "exemption_type": "Non-Windows OS",
                                "exemption_tier": "SCOPE GATE", "dns_name": asset.dns_name,
                                "operating_system": asset.ad_operating_system})
            self._gate_out_of_scope(asset, "Non-Windows OS")
            return

        # Unknown OS: AD has the computer object but no operatingSystem value.
        # Previously this fell through both the gate above (which requires a
        # non-empty OS to test) and classify_type() (which defaulted to
        # workstation), so a never-joined account, cluster name object or
        # Samba-joined appliance was treated as a Windows workstation and could
        # be added to the workstation Quarantine group. WARNING rather than
        # DEBUG: unlike the two gates above this one is not self-evidently
        # correct - a real Windows host with a blank OS attribute lands here
        # too, and gating it out means any existing Quarantine membership is
        # reconciled away. These need to be eyeballed at INFO-level verbosity.
        if not asset.ad_operating_system:
            logger.warning(
                "Asset %s SKIPPED [A1: Unknown OS, SCOPE GATE] - in AD (%s) but operatingSystem is empty; "
                "not classifiable as a Windows server or workstation",
                asset.dns_name, asset.ad_distinguished_name,
                extra={"exemption_stage": "A1", "exemption_type": "Unknown OS",
                       "exemption_tier": "SCOPE GATE", "dns_name": asset.dns_name,
                       "distinguished_name": asset.ad_distinguished_name},
            )
            self._gate_out_of_scope(asset, "Unknown OS")
            return

        # A2. Aggregate Phase [COMPUTED]
        # Priority: Quarantine (if Approved) > Pre-Quarantine > Compliant

        # Q Logic: Must be Q-Eligible AND Approved
        # (Assuming Pre-Q is automatic/doesn't require approval)

        # is_q_eligible is checked here (not just lifecycle_phase) so a vuln
        # capped by apply_safety_thresholds() (mass-action safety net) can never
        # drive full Quarantine on its own - see has_safety_capped below for
        # where it still keeps the asset visible at Pre-Quarantine instead.
        has_approved_q = any(
            v.lifecycle_phase == LifecyclePhase.QUARANTINE and v.is_approved and v.is_q_eligible
            for v in asset.vulnerabilities
        )

        # Pre-Q Logic: Any Pre-Q OR (Any Q that is NOT approved - Fallback)
        has_pre_q = any(
            v.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE
            for v in asset.vulnerabilities
        )
        has_unapproved_q = any(
            v.lifecycle_phase == LifecyclePhase.QUARANTINE and not v.is_approved and v.is_q_eligible
            for v in asset.vulnerabilities
        )
        # X1 fallout: apply_safety_thresholds() only clears is_q_eligible, it
        # never touches lifecycle_phase - so a capped vuln (still QUARANTINE,
        # now is_q_eligible=False) drives neither has_unapproved_q nor
        # has_pre_q above. Without this, an asset whose only overdue vuln got
        # capped fell all the way through to COMPLIANT and vanished, instead
        # of staying visible at Pre-Quarantine and tagged exempt the way OU/
        # Min-Age/VIP already are.
        has_safety_capped = any(
            v.suppression_reason == SUPPRESSION_SAFETY_CAP for v in asset.vulnerabilities
        )

        should_be_pre_q = has_pre_q or has_unapproved_q or has_safety_capped

        # Calculate Minimum Days. Filtered on suppression, NOT on lifecycle_phase.
        # This is a forecast - "how long until this host is quarantine-eligible" -
        # so a finding that is merely too young to be visible yet (age < min:
        # COMPLIANT, but carrying a real V3 countdown) still counts. Filtering on
        # phase dropped exactly that population, and since it is most hosts on
        # most days, the field reported infinite_days - "never" - for the hosts an
        # early-warning dashboard most needs to see. A brand-new Critical read
        # vuln.days_until_quarantine=15 while its asset read 9999.
        #
        # Suppressed findings are the ones that genuinely are not counting down,
        # and each already self-excludes correctly:
        #   V1/V2 (ETP / Global Plugin) - set days_until_quarantine=infinite_days
        #     when they neutralize the finding, so they are no-ops in the min()
        #     even before this filter.
        #   X1 (Mass-Action Safety Cap) - still QUARANTINE at days=0 with
        #     is_q_eligible revoked. Excluding it keeps a host held at
        #     Pre-Quarantine only by the X1 tag from reporting a misleadingly
        #     urgent days_until_quarantine=0 for a plugin the cap already blocked.
        # (An A1-gated asset never reaches here - _gate_out_of_scope overwrites
        # days_until_quarantine directly.)
        relevant_days = [
            v.days_until_quarantine
            for v in asset.vulnerabilities
            if not v.suppression_reason
        ]
        if relevant_days:
            asset.days_until_quarantine = min(relevant_days)
        else:
            asset.days_until_quarantine = infinite_days

        # A2 (cont'd). Assign Preliminary Phase. should_be_pre_q's two causes are
        # NOT operationally equivalent, so the reason is persisted onto the asset
        # (not just logged and discarded) - a reviewer needs to tell "still aging,
        # nothing to do yet" apart from "fully overdue, blocked only on approval".
        if has_approved_q:
            q_vulns = [v.plugin_id for v in asset.vulnerabilities if v.lifecycle_phase == LifecyclePhase.QUARANTINE and v.is_approved]
            logger.debug("Asset %s -> QUARANTINE [A2: Aggregate Phase, COMPUTED] (Eligible & Approved). Drivers: %s", asset.dns_name, q_vulns,
                         extra={"exemption_stage": "A2", "dns_name": asset.dns_name, "outcome": "QUARANTINE", "drivers": q_vulns})
            phase = LifecyclePhase.QUARANTINE
        elif should_be_pre_q:
            # The ACTIONABLE cause wins. This used to prefer "Pre-Q Vuln"
            # whenever any aging vuln existed, so a host with one aging Medium
            # alongside a fully overdue unapproved Critical was reported as
            # "still aging" - hiding a real approval backlog item behind an
            # unrelated vuln that happened to also be present.
            #
            # Order: missing approval, then the safety cap, then plain aging.
            # The cap sits ABOVE aging deliberately - it used to sit below (as
            # "leave blank and let the X1 block fill it in", which only writes
            # into a blank), so a host with one aging Medium alongside a
            # capped overdue Critical reported "Pre-Q Vuln" and the cap
            # vanished from the field entirely. That contradicted this class's
            # own docstring and made a capped host indistinguishable from an
            # ordinary aging one in [Pre-Quarantine Breakdown].
            if has_unapproved_q:
                reason = self.PRE_Q_UNAPPROVED
            elif has_safety_capped:
                reason = self.EXEMPTION_SAFETY_CAP
            elif has_pre_q:
                reason = self.PRE_Q_AGING
            else:
                reason = ""
            driver_vulns = [v.plugin_id for v in asset.vulnerabilities if v.lifecycle_phase in (LifecyclePhase.PRE_QUARANTINE, LifecyclePhase.QUARANTINE)]
            logger.debug("Asset %s -> PRE_QUARANTINE [A2: Aggregate Phase, COMPUTED] (%s). Drivers: %s", asset.dns_name, reason, driver_vulns,
                         extra={"exemption_stage": "A2", "dns_name": asset.dns_name, "outcome": "PRE_QUARANTINE",
                                "pre_quarantine_reason": reason, "drivers": driver_vulns})
            phase = LifecyclePhase.PRE_QUARANTINE
            asset.pre_quarantine_reason = reason
        else:
            logger.debug("Asset %s -> COMPLIANT [A2: Aggregate Phase, COMPUTED] (No active triggers)", asset.dns_name,
                         extra={"exemption_stage": "A2", "dns_name": asset.dns_name, "outcome": "COMPLIANT"})
            phase = LifecyclePhase.COMPLIANT

        # A3. Protective Exemptions [PROTECTIVE] - OU Exclusion, Minimum System
        # Age, and VIP status are all the same tier: none of them remove a
        # vulnerable asset from view. They only cap the WORST outcome (block
        # full Quarantine), downgrading to Pre-Quarantine - the asset still
        # shows up as non-compliant, still lands in the real Pre-Quarantine AD
        # group, and still gets reviewed.
        #
        # MATCHING is unconditional (every in-scope asset, every pass); only the
        # DOWNGRADE is conditional on A2 having landed on QUARANTINE. Those two
        # used to live in the same `if phase == QUARANTINE` block, which meant
        # the facts only existed for assets that were already approved - so
        # SnapshotManager, which sees the unapproved population, could not tell
        # an exempt host from a normal one and listed OU-excluded and brand-new
        # hosts as "pending approval". See _match_protective_exemptions.
        categories, details = self._match_protective_exemptions(asset)
        asset.exemption_categories = categories
        asset.exemption_reason = "; ".join(details)
        asset.is_excluded = any(
            c in (self.EXEMPTION_OU, self.EXEMPTION_MIN_AGE) for c in categories
        )

        if categories and phase == LifecyclePhase.QUARANTINE:
            logger.debug("Asset %s -> PRE_QUARANTINE [A3: Protective Exemption Downgrade, PROTECTIVE] (Quarantine -> Pre-Quarantine). Categories: %s", asset.dns_name, categories,
                         extra={"exemption_stage": "A3", "exemption_type": "Protective Exemption Downgrade",
                                "exemption_tier": "PROTECTIVE", "dns_name": asset.dns_name, "categories": categories})
            phase = LifecyclePhase.PRE_QUARANTINE
            asset.exemption_downgrade_applied = True
            asset.pre_quarantine_reason = ", ".join(categories)
        elif categories:
            # Matched but nothing to block - the common case (a merely-aging VIP
            # host). Recorded as a fact, but pre_quarantine_reason keeps A2's
            # answer: the exemption is not what is holding this asset back.
            logger.debug("Asset %s matched protective exemption(s) with no downgrade needed (phase=%s). Categories: %s", asset.dns_name, phase.value, categories,
                         extra={"exemption_stage": "A3", "exemption_type": "Protective Exemption Match",
                                "exemption_tier": "PROTECTIVE", "dns_name": asset.dns_name,
                                "categories": categories, "downgrade_applied": False})

        # X1 tagging - deliberately separate from the categories block above.
        # That block's "any category downgrades the whole host" rule is right
        # for OU/Min-Age/VIP (host-wide shields) but wrong here: the cap is
        # scoped to one plugin, so it must never pull a genuinely different,
        # non-capped, approved vuln on the same host back out of Quarantine.
        # It only (a) tags the asset so SnapshotManager routes it to
        # "exempted" instead of "pending_approval" - without this tag, a
        # capped vuln with no other exemption would have empty
        # exemption_categories and be listed as an approval question the
        # engine will never honor - and (b) fills in pre_quarantine_reason /
        # exemption_downgrade_applied when the cap is what is actually holding
        # this asset at Pre-Quarantine.
        if has_safety_capped:
            if self.EXEMPTION_SAFETY_CAP not in asset.exemption_categories:
                asset.exemption_categories = asset.exemption_categories + [self.EXEMPTION_SAFETY_CAP]
            if phase == LifecyclePhase.PRE_QUARANTINE:
                asset.exemption_downgrade_applied = True
                if not asset.pre_quarantine_reason:
                    asset.pre_quarantine_reason = self.EXEMPTION_SAFETY_CAP
            logger.debug(
                "Asset %s carries a Mass-Action Safety Cap exemption tag [X1, SAFETY NET]",
                asset.dns_name,
                extra={"exemption_stage": "X1", "exemption_type": self.EXEMPTION_SAFETY_CAP,
                       "exemption_tier": "SAFETY NET", "dns_name": asset.dns_name,
                       "phase": phase.value},
            )

        self._commit_phase(asset, phase)

    @debug_trace
    def apply_safety_thresholds(self, assets: List[AssetRecord]) -> None:
        """
        X1. Mass-Action Safety Cap [SAFETY NET] - per-plugin mass-action safety
        check: if a single plugin ID makes max_systems_per_plugin (or more)
        devices Quarantine-eligible - approved or not, doesn't matter - revoke
        eligibility for every device driven by that plugin this run.
        evaluate_asset() (called again after this, see A2) checks
        is_q_eligible, so a revoked vuln can never drive full Quarantine on
        its own; it downgrades the asset to Pre-Quarantine instead (tagged
        EXEMPTION_SAFETY_CAP), the same as an asset that matched OU/Min-Age/
        VIP - still visible, still reviewed, just never auto-quarantined.

        Plugin IDs in [quarantine.exemptions].max_sys_q_overrides are fully
        exempt from this cap - never counted toward their own total, so they
        can never trip it, however many hosts they touch this run. No tag
        records this; a bypassed vuln is indistinguishable downstream from one
        that was simply never near the limit.
        """
        max_limit = self.config.quarantine.max_systems_per_plugin
        bypassed_plugins = set(self.config.get_max_sys_q_overrides())
        plugin_counts = {}
        self.x1_trips = []
        trips: Dict[str, X1Trip] = {}

        # Count currently eligible (bypassed plugins are excluded here, which
        # is sufficient to exempt them - see docstring)
        for asset in assets:
            for vuln in asset.vulnerabilities:
                if vuln.is_q_eligible and vuln.plugin_id not in bypassed_plugins:
                    plugin_counts[vuln.plugin_id] = plugin_counts.get(vuln.plugin_id, 0) + 1

        # Apply limits
        for asset in assets:
            for vuln in asset.vulnerabilities:
                if vuln.is_q_eligible:
                     count = plugin_counts.get(vuln.plugin_id, 0)
                     if count >= max_limit:
                         vuln.is_q_eligible = False
                         vuln.suppression_reason = SUPPRESSION_SAFETY_CAP
                         trip = trips.setdefault(vuln.plugin_id, X1Trip(vuln.plugin_id, "", count, max_limit))
                         trip.plugin_name = trip.plugin_name or (vuln.plugin_name or "")
                         trip.hosts.append(asset.dns_name)
                         logger.warning("Safety Threshold: Plugin %s reaches/exceeds limit (%d >= %d). Revoking eligibility for %s. [X1: Mass-Action Safety Cap, SAFETY NET]", vuln.plugin_id, count, max_limit, asset.dns_name,
                                        extra={"exemption_stage": "X1", "exemption_type": "Mass-Action Safety Cap",
                                               "exemption_tier": "SAFETY NET", "dns_name": asset.dns_name,
                                               "plugin_id": vuln.plugin_id, "count": count, "max_limit": max_limit})
                     else:
                         logger.debug("Safety Threshold: Plugin %s within limit (%d < %d) for %s.", vuln.plugin_id, count, max_limit, asset.dns_name)

        # One loud line per tripped plugin; the per-host WARNING above stays as it was.
        for trip in trips.values():
            self.x1_trips.append(trip)
            logger.error(
                "X1 cap tripped for plugin %s (%s): %d hosts Quarantine-eligible, limit %d. Eligibility revoked "
                "for %d host(s). No patch yet, or the plugin is misreading devices: contact Tenable support. [X1]",
                trip.plugin_id, trip.plugin_name or "name unknown", trip.count, trip.limit, len(trip.hosts),
                extra={"exemption_stage": "X1", "event": "x1_cap_tripped", "plugin_id": trip.plugin_id,
                       "plugin_name": trip.plugin_name, "eligible_findings": trip.count, "max_limit": trip.limit,
                       "hosts_revoked": len(trip.hosts)})

        if logger.isEnabledFor(logging.DEBUG):
            # Log summary of counts for active plugins
            active_counts = {k:v for k,v in plugin_counts.items() if v > 0}
            logger.debug(f"Safety Threshold Counts (Max: {max_limit}): {active_counts}")
