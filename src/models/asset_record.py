from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Set
from src.models.vuln_record import VulnRecord
from src.models.enums import LifecyclePhase

@dataclass
class SupersededIdentity:
    """One stale Tenable agent identity recognised as an earlier image of the
    machine an AssetRecord describes (a re-image gives the agent a new UUID
    while Tenable keeps returning the old UUID's frozen findings).
    DIAGNOSTIC ONLY: nothing reads it to decide a phase or an AD action."""
    uuid: str
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    finding_count: int
    plugin_ids: List[str]
    matched_on: List[str]  # subset of fqdn, netbios, mac, ip


@dataclass
class AssetRecord:
    # Identifiers
    uuid: str  # Tenable UUID (Primary Key)
    ip_address: str
    dns_name: str
    netbios_name: str
    mac_address: str

    # True when this host's asset key came from AssetInventory's virtual-host
    # rule rather than from Tenable's UUID - i.e. its dns_name matched the
    # configured pattern ([quarantine].virtual_host_pattern, default "vw"/"vd"
    # followed by digits) and `uuid` above holds a synthetic "vw:<dns_name>"
    # key instead of what Tenable reported.
    #
    # The rule exists because virtual desktops cloned from one master image all
    # report the SAME Tenable UUID; keying on it would collapse dozens of
    # distinct machines into a single AssetRecord. Splitting on dns_name keeps
    # them separate - see AssetInventory.build_inventory.
    #
    # DIAGNOSTIC ONLY, in the exact sense tenable_operating_system is: no
    # eligibility, exemption, scope, snapshot-routing or AD-action decision
    # reads it, and none may start. It is recorded rather than left implicit in
    # the "vw:" prefix on `uuid` because that prefix is a string-sniff every
    # consumer would have to re-derive for itself - the same reason asset_type
    # exists alongside is_server/is_workstation.
    is_virtual: bool = False
    # The UUID Tenable reported for this host before the virtual-host rule
    # replaced it, seeded from whichever finding first created this asset (same
    # one-time-seed precedent as dns_name/netbios_name/ip_address/mac_address
    # above). Empty for every non-virtual asset. See
    # VulnRecord.tenable_reported_uuid for why it is worth keeping: it is the
    # only thing that distinguishes a genuine clone (its UUID is shared with
    # dozens of siblings) from a pattern false positive (its UUID is unique),
    # and therefore the only evidence available for tuning the pattern.
    tenable_reported_uuid: str = ""

    # ECS-style host identity (host.hostname / host.name). Auto-derived from
    # dns_name in __post_init__ if not passed explicitly - existing callers
    # that only set dns_name keep working unchanged.
    hostname: str = ""  # Raw value exactly as Tenable reports it (== dns_name)
    name: str = ""  # Normalized short name (lowercased, domain suffix stripped) -
                     # used as the AD group-membership join key, since
                     # ADService.get_group_members() returns short/sAMAccountName-style names.

    # Aggregated Data
    vulnerabilities: List[VulnRecord] = field(default_factory=list)
    plugin_ids: Set[str] = field(default_factory=set)
    
    # AD Enrichment Data
    ad_distinguished_name: str = ""
    ad_last_logon: str = ""
    ad_created_date: str = ""  # ISO-8601 UTC; AD's whenCreated, used for the min-system-age check
    ad_operating_system: str = ""
    # Tenable's own scan-detected OS fingerprint (VulnRecord.operating_system,
    # seeded from whichever finding first created this asset - same precedent
    # as dns_name/netbios_name/ip_address/mac_address below). DIAGNOSTIC ONLY:
    # never read by classify_type(), the A1 SCOPE GATE, or anything else that
    # decides an outcome - AD's operatingSystem is the sole authority there,
    # matching the legacy PowerShell system (AssetRecord.ps1 classified off
    # ADOperatingSystem only; its own Tenable-sourced OperatingSystem field was
    # used solely in a diagnostic log line). This exists purely so a reviewer
    # looking at an "Unknown OS" / "Non-Windows OS" SCOPE GATE hit (see
    # scope_exclusion_reason) can immediately tell whether that's a genuinely
    # unclassifiable device or an AD data-quality problem on a host Tenable's
    # own credentialed scan already fingerprinted as Windows - without a
    # separate trip to the Tenable console.
    tenable_operating_system: str = ""
    is_vip: bool = False
    ad_member_of: List[str] = field(default_factory=list)
    
    # OS Classification, set by classify_type() (see there for the full
    # rationale). Both False means the OS is UNKNOWN - either AD returned no
    # operatingSystem value, or it returned one that isn't Windows - and is
    # deliberately not the same as "workstation" in either case. Both used to
    # fall through to is_workstation=True, which silently promoted
    # never-joined computer accounts, cluster name objects (CNO/VCO), and
    # non-Windows appliances (Linux, network gear, ESXi) into the Windows
    # workstation Quarantine group.
    is_server: bool = False
    is_workstation: bool = False
    # The same classification as one string: "server" | "workstation" |
    # "unknown". Set by classify_type() from the two booleans above, so it can
    # never disagree with them. Carried as a field rather than left to each
    # consumer because the export previously shipped only the two booleans -
    # meaning "unknown" was expressible only as the absence of both, and
    # SnapshotManager / ExecutionReport each had to re-derive the string
    # separately to say so. One derivation, one place, and the export can be
    # faceted on it directly.
    asset_type: str = "unknown"

    # SCOPE GATE result, recorded by EligibilityEngine's A1 stage (the single
    # place scope is decided - nothing else re-derives it). in_scope=False means
    # this host is outside ARMOR's remit entirely: no AD group action is
    # possible, and lifecycle_phase is forced to COMPLIANT. That makes
    # "COMPLIANT because healthy" and "COMPLIANT because out of scope"
    # distinguishable, which LifecyclePhase alone cannot do.
    in_scope: bool = True
    scope_exclusion_reason: str = ""  # "" | "Not in AD" | "Non-Windows OS" | "Unknown OS"

    # Which VIP method matched, with its detail (e.g. "VIP GROUP: Executives",
    # "VIP USER: Jane Doe"). Set once during AD enrichment and never reset,
    # unlike exemption_reason - which evaluate_asset() clears on every call, so
    # a VIP asset that never reaches the A3 downgrade would otherwise lose the
    # only record of WHY it is VIP.
    vip_reason: str = ""
    
    # Quarantine State
    lifecycle_phase: LifecyclePhase = LifecyclePhase.PRE_QUARANTINE
    is_quarantined: bool = False
    is_pre_quarantined: bool = False
    # Rolled up from vuln.is_q_eligible across all of this asset's vulns -
    # "does this asset have vulnerability severity/age that alone warrants
    # Quarantine", independent of approval status or any exemption below.
    # This is the asset-level counterpart to VulnRecord.is_q_eligible; the two
    # are tracked separately on purpose so "vulnerable" and "actually routed
    # to Quarantine" can be counted and reported as distinct numbers.
    is_q_eligible: bool = False
    is_excluded: bool = False  # True if OU Exclusion or Minimum System Age MATCHED (see exemption_categories)
    exemption_reason: str = "" # Human-readable detail (e.g. "OU Exclusion (PROTECTED); VIP Fallback")
    # Type-only tags for whichever PROTECTIVE exemptions MATCH this asset this
    # run (e.g. ["OU Exclusion", "VIP Fallback"] - a host can match more than
    # one simultaneously). Kept separate from exemption_reason's free-text
    # detail so category counts ("how many were OU-excluded vs VIP this run")
    # don't have to parse dynamic OU names/ages back out of a string.
    #
    # These are FACTS, evaluated for every in-scope asset on every run,
    # independent of what phase the asset landed on. They used to be computed
    # only inside the A3 downgrade branch, which ran solely when A2 had already
    # landed on QUARANTINE - and A2 only reaches QUARANTINE for an already-
    # APPROVED asset. So for the entire unapproved population (i.e. everything
    # SnapshotManager shows an authorizer) this list was silently empty, and an
    # OU-excluded or too-young host was listed as "pending approval" for a
    # quarantine that A3 would have refused to perform anyway. Computing the
    # consequence and the fact in the same branch is the same bug already fixed
    # for in_scope and is_q_eligible: facts are recorded unconditionally,
    # consequences are applied conditionally.
    exemption_categories: List[str] = field(default_factory=list)
    # True only when the exemptions above ACTUALLY blocked a Quarantine this run
    # (the asset had an approved, eligible, overdue vuln and was downgraded to
    # Pre-Quarantine). exemption_categories being non-empty means "shielded";
    # this means "the shield was struck". The difference matters for reporting:
    # a merely-aging VIP host matches a category but prevented nothing.
    exemption_downgrade_applied: bool = False
    # True iff this asset is listed in SnapshotManager's pending_approval
    # bucket - the list handed to an authorizer. Derived by EligibilityEngine
    # (the single place the decision is made) and read by SnapshotManager
    # rather than re-derived there, matching the in_scope precedent.
    #
    # Semantics, deliberately strict: at least one vulnerability has actually
    # REACHED LifecyclePhase.QUARANTINE and is still is_q_eligible, it is not
    # yet approved, the asset is in scope, and NO protective exemption matches.
    # An asset merely aging through its pre-quarantine window is not in the
    # snapshot - there is nothing to approve yet - and neither is an exempt one.
    in_snapshot: bool = False
    # Which snapshot bucket(s) this asset occupies: "pending_approval",
    # "exempted" and/or "approved". A list because an asset with both approved
    # and unapproved quarantine drivers legitimately occupies two at once.
    snapshot_buckets: List[str] = field(default_factory=list)
    # Why this asset is in PRE_QUARANTINE specifically. One of: "" (not
    # Pre-Quarantine), "Pre-Q Vuln" (a vuln is genuinely still aging through
    # its own pre-quarantine window - nothing to approve yet), "Unapproved Q
    # Vuln (Fallback)" (a vuln is fully overdue for Quarantine and blocked
    # only on a missing approval - an actionable backlog item), or a
    # comma-joined list of exemption_categories (would have reached
    # Quarantine, downgraded by one or more PROTECTIVE exemptions).
    pre_quarantine_reason: str = ""

    # WHY this asset is in the phase it is in - for EVERY phase, not just
    # Pre-Quarantine, and naming the specific finding that decided it.
    #
    # pre_quarantine_reason above answers the same question for exactly one
    # phase, as a short categorical tag that ExecutionReport counts into
    # pre_quarantine_breakdown. It is deliberately left alone: it is blank on a
    # Quarantine or Compliant asset, and blank is also the correct answer for a
    # host sitting in a Pre-Quarantine AD group from a PREVIOUS run whose phase
    # is now Compliant (remediated), out of scope, or Quarantine. Nothing else
    # explained those, which is what this field is for.
    #
    # Derived, never re-decided: written by EligibilityEngine._explain_phase()
    # from state the engine has already committed, so it can never disagree
    # with the outcome it describes - the same rule
    # ExecutionReport.record_asset_analytics follows. _explain_phase is called
    # from the tail of BOTH methods that assign lifecycle_phase (_commit_phase
    # and _gate_out_of_scope), so an evaluated asset always has one.
    #
    # INVARIANT: an empty phase_reason on an evaluated asset is a bug. It is
    # the only way to detect an AssetRecord that reached the export without
    # ever being evaluated - which otherwise looks like a healthy
    # Pre-Quarantine host, since lifecycle_phase defaults to PRE_QUARANTINE
    # while is_pre_quarantined defaults to False.
    phase_reason: str = ""
    # The single finding that best explains phase_reason, flattened into
    # separate fields so Elastic can facet on them without parsing the
    # sentence. All empty/zero when no one finding decided the phase (out of
    # scope, every finding suppressed, no findings at all). The finding itself
    # is flagged VulnRecord.is_phase_driver.
    phase_driver_plugin_id: str = ""
    phase_driver_plugin_name: str = ""
    phase_driver_severity: str = ""
    phase_driver_first_seen: str = ""  # ISO-8601 UTC, copied from the driver
    phase_driver_age_days: int = 0
    phase_driver_days_until_quarantine: int = 0

    # Other Tenable assets that normalized to this asset's short name (`name`)
    # this run - i.e. the AD join key is ambiguous. Recorded per host by
    # Pipeline._build_reconciliation_inputs so the export shows it, not just
    # the run log: AD holds ONE computer object per short name, so only one of
    # these records can drive an AD action and the rest are invisible to
    # reconciliation. See ExecutionReport.short_name_collisions.
    short_name_collision_with: List[str] = field(default_factory=list)

    # Forecast: the smallest per-finding countdown across this asset's
    # non-suppressed vulnerabilities - "how long until this host is
    # quarantine-eligible", NOT "the worst of what is already visible". A
    # finding still too young to have entered its pre-quarantine window
    # (COMPLIANT, but counting down) is included; only findings a rule actually
    # zeroed out (VulnRecord.suppression_reason) are excluded. infinite_days
    # therefore means "nothing on this host is counting down", which at asset
    # level still has several causes - an A1 scope gate (see in_scope /
    # scope_exclusion_reason), every finding suppressed by V1/V2/X1, or no
    # findings at all.
    days_until_quarantine: int = 9999

    # ------------------------------------------------------------------
    # Phase 6 (Reconcile & Execute) write-back. Everything below records what
    # the run OBSERVED and DID, as opposed to what it decided - all of it was
    # previously computed and discarded, leaving the export unable to answer
    # "is this host actually in the group right now" or "why did nothing
    # happen to it". All stay at their defaults when Phase 6 is skipped (no
    # security groups configured for the region).
    # ------------------------------------------------------------------

    # ICMP reachability, as observed by this run. None means NOT CHECKED, which
    # is the normal case: only a release (a REMOVE from a Quarantine group)
    # requires the host to answer first (S-02, see QuarantineReconciler's
    # require_online), so ARMOR never pings the other ~99% of the fleet and
    # must not start - that would be thousands of subprocesses per run.
    # False is the diagnosis for "this host should have been released and was
    # not": without it, a skipped release was only visible as a SKIP_OFFLINE
    # row in the execution report, with nothing on the host's own export line.
    is_online: Optional[bool] = None

    # The AD security groups this host is ACTUALLY in, read from the rosters
    # the reconciler fetched as ground truth. Every other quarantine field on
    # this record is a TARGET - what this run decided the host should be -
    # which is not the same thing and diverges exactly when something went
    # wrong (an offline release, a failed AD write, a tier change mid-flight).
    ad_current_groups: List[str] = field(default_factory=list)
    # The same fact as one facetable value: "quarantine" | "pre_quarantine" |
    # "both" | "none". "both" is not necessarily a fault - a tier change adds
    # to one group before the other removal completes - but it should not
    # persist across runs.
    ad_group_state: str = "none"

    # What this run planned and what became of it, e.g.
    # ["REMOVE from CON_Quarantined_SVR_Systems: SKIPPED_OFFLINE"]. Empty means
    # the host was already where it should be and no action was planned.
    reconciliation_actions: List[str] = field(default_factory=list)

    # Stale agent identities removed from this host (supersession ON), or that
    # WOULD have been removed (supersession OFF, the default - nothing is
    # removed, this is the report-only column). Diagnostic only.
    superseded_identities: List[SupersededIdentity] = field(default_factory=list)
    would_supersede_identities: List[SupersededIdentity] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.hostname:
            self.hostname = self.dns_name
        if not self.name:
            self.name = self.hostname.lower().split('.')[0] if self.hostname else ""
        # Not a dataclass field (no annotation) so it's excluded from asdict()/
        # export_to_json - purely an internal index for add_vulnerability's
        # duplicate check. Built from self.vulnerabilities so pre-populating
        # that list directly (as some tests/callers do) stays consistent.
        self._vuln_keys = {v.key for v in self.vulnerabilities}

    def classify_type(self) -> None:
        """
        Classify this asset as Windows Server, Windows Workstation, or Unknown
        from the AD operatingSystem string. Idempotent and pure - it derives
        only from state already on the record, so it is safe to call more
        than once (Pipeline Phase 2 does; so could a future caller).

          no "windows" in OS (incl. empty/None) -> Unknown (both flags False)
          "windows" + "server"                  -> Server
          "windows", no "server"                -> Workstation

        Sets asset_type to the same answer as one string, so nothing
        downstream has to reconstruct "unknown" from two Falses.

        This is POSITIVE IDENTIFICATION, not a residual: a host is only ever
        typed once AD's own operatingSystem string has affirmed it is
        Windows. Both flags False is a real third outcome meaning "not a
        Windows machine we can act on", not "probably a workstation".

        Two former fallbacks are deliberately gone:

        1. Empty OS used to fall through to Workstation. AD leaves
           operatingSystem empty on pre-staged/never-joined computer
           accounts, cluster name objects (CNO/VCO) and stale objects. (Note
           the value can be None as well as "" - AD returns no value for the
           attribute rather than an empty one.)
        2. ANY other non-empty OS used to fall through to Workstation too, so
           "Ubuntu 22.04", "Cisco IOS", "VMware ESXi" and "Mac OS X" - every
           realm/Samba-joined non-Windows appliance in AD - were counted as
           Windows workstations. A1's SCOPE GATE already excluded these from
           AD action (via its own separate "windows" substring check), but
           classify_type() still recorded is_workstation=True on them first,
           which is what fed the workstation totals in
           ExecutionReport.asset_type_counts and SnapshotManager's exported
           asset_type - so a fleet of Linux/network-appliance accounts
           inflated the workstation numbers even though no Quarantine action
           was ever possible on them. Same bug as (1), the other half of the
           input space; fixing them separately would leave this one behind.

        Also gone: the legacy `'red hat' in OS -> Server` special case
        (`_legacy/ADService.ps1`'s `-imatch 'server|red hat'`), which typed
        realm-joined RHEL boxes as Windows *servers*. A non-Windows host has
        no Windows server/workstation type at all - that's what Unknown
        records now.

        Within the Windows namespace, "server" is an exhaustive discriminator
        rather than another fallback: every Windows Server SKU since Windows
        2000 carries "Server" in AD's operatingSystem string ("Windows Server
        2019 Standard", "Windows Storage Server 2016"), and no client SKU
        ever does ("Windows 10 Enterprise", "Windows 11 Pro") - so splitting
        on it is a decision over a closed, well-understood set, not a guess.
        An allowlist of known client families was considered and rejected:
        an unrecognized FUTURE client string ("Windows 12 Pro") would land in
        Unknown, A1 would gate a real managed workstation out of scope, and
        the reconciler would then release any Quarantine membership it
        already had - failing open on exactly the one case where matching on
        "windows" is provably safe to fail closed instead.
        """
        os_lower = (self.ad_operating_system or "").lower()

        if "windows" not in os_lower:
            self.is_server = False
            self.is_workstation = False
            self.asset_type = "unknown"
            return

        self.is_server = "server" in os_lower
        self.is_workstation = not self.is_server
        self.asset_type = "server" if self.is_server else "workstation"

    def evaluate_vip_status(self, vip_groups: List[str]) -> bool:
        """
        Method 1 (Group Membership) VIP check, ported from legacy
        AssetRecord.EvaluateVIPStatus. Method 2 (seeAlso/VIP-user) is
        evaluated separately by the pipeline via ADService.is_vip_computer().
        """
        if vip_groups and self.ad_member_of:
            member_of_lower = {g.lower() for g in self.ad_member_of}
            for vip_group in vip_groups:
                if vip_group.lower() in member_of_lower:
                    self.is_vip = True
                    self.exemption_reason = f"VIP GROUP: {vip_group}"
                    self.vip_reason = f"VIP GROUP: {vip_group}"
                    return True
        return False

    def add_vulnerability(self, vuln: VulnRecord) -> None:
        """Add a vulnerability to this asset"""
        # O(1) amortized dedup via a key set, instead of rebuilding
        # [v.key for v in self.vulnerabilities] on every call (O(n) per add,
        # O(n^2) for a host with n findings - real Tenable scans can put
        # thousands of findings on a single heavily-vulnerable host).
        if vuln.key not in self._vuln_keys:
            self.vulnerabilities.append(vuln)
            self.plugin_ids.add(vuln.plugin_id)
            self._vuln_keys.add(vuln.key)

    def __str__(self) -> str:
        return f"Asset(uuid={self.uuid}, ip={self.ip_address}, vulns={len(self.vulnerabilities)})"
