import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Any, Set
from src.models.enums import Severity, LifecyclePhase

logger = logging.getLogger(__name__)

# Distinct severity strings already warned about this process - see from_dict.
_WARNED_SEVERITIES: Set[str] = set()


# --------------------------------------------------------------------------
# Tenable.sc coercion helpers.
#
# Every scalar in a vulndetails response arrives as a STRING - '' is Tenable's
# absent-marker and '-1' its date sentinel - and three values (severity, family,
# repository) arrive as nested objects. These exist so from_dict can read ~50
# fields without ~50 inline try/except blocks.
# --------------------------------------------------------------------------

def _opt_float(raw: Any) -> Optional[float]:
    """Tenable scalar -> float, or None when Tenable never scored it.

    A 0.0 default is unusable here: 0.0 is a legitimate score - assetExposureScore
    is the string '0' on 40 of the 344 records in the reference capture - so
    "scored zero" and "never scored" would collapse into one value. None is the
    only honest empty, and it serializes to JSON null.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _opt_epoch(raw: Any) -> Optional[datetime]:
    """Tenable epoch-seconds string -> aware UTC datetime, or None. NEVER raises.

    Handles all four of Tenable's ways of saying "no date": absent, '', the
    explicit '-1' sentinel (seolDate is '-1' on 338/344 in the reference
    capture), and a non-positive epoch - which would otherwise render as 1970
    and produce a ~20,000-day age. Out-of-range epochs are caught too;
    OverflowError/OSError are platform-dependent and are NOT ValueError
    subclasses, which is exactly what the old inline patchPubDate block missed.

    Every caller is a diagnostic column, so an unusable value must cost that
    column and never the record. Contrast the firstSeen block in from_dict,
    which raises on purpose because it drives the quarantine clock.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text == "-1":
        return None
    try:
        ts = int(text)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


# Tenable.sc is not consistent about its own booleans - see _sc_bool.
_TRUE_TOKENS = frozenset({"1", "true", "yes", "y"})


def _sc_bool(raw: Any) -> bool:
    """Tenable.sc flag -> bool.

    SC disagrees with itself: hasBeenMitigated/acceptRisk/recastRisk arrive as
    '0'/'1' while exploitAvailable arrives as 'Yes'/'No'. Both spellings (plus
    'true', which nothing observed sends but the previous implementation
    assumed) map to True; anything else, including '', is False.

    For these flags absence really does mean "not set" - unlike the scores
    above, where absence means unknown and must stay None.
    """
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in _TRUE_TOKENS


def _nested(raw: Any, key: str) -> str:
    """Pull one scalar out of a Tenable nested object, as a string.

    severity, family and repository are the only three non-string values in the
    payload. Extracting a named scalar rather than storing the object is not
    tidiness: repository.description is a 9,000+ character blob of IP
    declarations and change-log text in the reference capture, and asdict()
    would copy it onto every finding in the export.
    """
    if isinstance(raw, dict):
        value = raw.get(key, "")
        return "" if value is None else str(value)
    return ""


def _key_drivers(raw: Any) -> dict[str, str]:
    """Decode keyDrivers, which arrives as JSON *inside a string*.

    e.g. '{"internet exposure":"external","device capability":"","device type":
    "general_purpose"}'. The sub-keys contain SPACES - those are Tenable's
    spellings, not ours (_legacy/VulnRecord.ps1:244-246 exploded the same
    three). Never raises: a malformed blob costs three columns, not the record.
    """
    if not raw:
        return {}
    try:
        decoded = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    except (ValueError, TypeError):
        return {}
    if not isinstance(decoded, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in decoded.items()}


@dataclass
class VulnRecord:
    plugin_id: str
    severity: Severity
    first_seen: datetime
    plugin_name: str
    description: str = ""
    synopsis: str = ""
    solution: str = ""
    dns_name: str = ""
    netbios_name: str = ""
    ip_address: str = ""
    mac_address: str = ""
    uuid: str = ""  # Tenable asset UUID
    # The UUID Tenable actually reported for this finding, kept ONLY when
    # AssetInventory's virtual-host rule replaced `uuid` above with a synthetic
    # `vw:<dns_name>` key (see AssetInventory.build_inventory). Empty for every
    # other finding, including the dns:/netbios:/ip: fallback rungs - those
    # synthesize a key because Tenable reported NO uuid, so nothing is lost and
    # there is nothing to record. The virtual rung is the only one that
    # overwrites a POPULATED value.
    #
    # Recorded rather than discarded because the overwrite is otherwise
    # unrecoverable, and it is the only evidence that says whether the rule
    # fired correctly: cloned VMs share one master-image UUID, so a genuine
    # virtual desktop's reported uuid is one of dozens of siblings carrying the
    # same value, while a hostname that merely happens to contain "vd0"/"vw1"
    # (e.g. "srvd01") carries a UUID no other host reports. Grouping the export
    # by this field is how the configurable pattern gets tuned - without it a
    # false positive and a true positive look identical.
    #
    # DIAGNOSTIC ONLY: nothing matches, joins or dedups on it. `uuid` remains
    # the identity used everywhere, including VulnRecord.key.
    tenable_reported_uuid: str = ""
    # Tenable's lastSeen - when this finding was most recently OBSERVED, as
    # opposed to first_seen (when the clock started). Diagnostic only: nothing
    # branches on it, and unlike first_seen an unusable value must never drop
    # the record (see from_dict). It exists so the export can be aged against
    # the Security Center console - "is this finding still real, or is Tenable
    # just still holding a stale row for a host it hasn't scanned in months" -
    # which first_seen alone cannot answer.
    last_seen: Optional[datetime] = None
    patch_date: Optional[datetime] = None
    cve: str = ""
    exploit_available: bool = False
    # Tenable's own scan-detected OS fingerprint - diagnostic only, never used
    # for classification or the A1 SCOPE GATE (AD's operatingSystem attribute
    # is authoritative there; see AssetRecord.tenable_operating_system).
    operating_system: str = ""

    # ---------------------------------------------------------------------
    # Tenable enrichment block - DIAGNOSTIC / EXPORT-ONLY.
    #
    # Tenable.sc's vulndetails tool returns ~69 fields per finding; from_dict
    # used to read 17 and silently discard the rest, so the export could say a
    # host was overdue but not how severe the finding actually was. These
    # restore the set _legacy/VulnRecord.ps1 parsed and armor-refactor.md
    # specifies. The fetch already receives them - TenableService passes no
    # `fields=` kwarg - and AssetInventory.export_to_json is asdict() with no
    # allow-list, so every field here reaches the export automatically.
    #
    # NOTHING HERE GATES ELIGIBILITY. In particular has_been_mitigated,
    # accept_risk and recast_risk are recorded but EligibilityEngine never
    # reads them: a finding the security team has dispositioned in Tenable
    # still ages and still drives Quarantine exactly as before. That is a
    # deliberate decision, not an oversight - treating them as a suppression
    # would silently shrink the quarantine population. Changing it is its own
    # reviewed change (new suppression_reason, new counters, snapshot churn).
    #
    # Empty conventions differ by type on purpose: strings keep "" (Tenable's
    # own absent-marker, matching the 17 fields above), scores and dates use
    # None, because 0.0 and 1970 are both legitimate values that would be
    # indistinguishable from "Tenable never supplied this".
    # ---------------------------------------------------------------------

    # --- Scoring ---
    vpr_score: Optional[float] = None
    # Carried verbatim: this is JSON inside a string (a list of VPR key-driver
    # objects). Not decoded, because unlike keyDrivers it yields no named
    # scalar columns a human reads - only a nested structure with no consumer.
    vpr_context: str = ""
    base_score: Optional[float] = None            # CVSSv2 base
    temporal_score: Optional[float] = None        # CVSSv2 temporal
    cvss_vector: str = ""                         # CVSSv2 vector
    cvssv3_base_score: Optional[float] = None
    cvssv3_temporal_score: Optional[float] = None
    cvssv3_vector: str = ""
    # cvssv4_base_score and epss_score POST-DATE both armor-refactor.md and
    # _legacy/VulnRecord.ps1 - do not look for them there. Only the v4 base
    # score is kept (the one forward-comparable number); cvssV4Vector,
    # cvssV4ThreatScore, cvssV4ThreatVector and cvssV4Supplemental are v4
    # analysis machinery with near-zero coverage and no consumer.
    cvssv4_base_score: Optional[float] = None
    # NOTE: Tenable sends EPSS as a PERCENT (0-100), e.g. '7.26', not the 0-1
    # probability the EPSS specification defines. Stored as received so it
    # matches what the Tenable console displays; do not rescale.
    epss_score: Optional[float] = None
    acr_score: Optional[float] = None             # Asset Criticality Rating
    asset_exposure_score: Optional[float] = None
    # The three keyDrivers sub-values, exploded exactly as legacy did. str, not
    # bool, for internet_exposure: the wire sends 'external' and legacy declared
    # [string] - armor-refactor.md's `internet_exposure: bool` is simply wrong.
    internet_exposure: str = ""
    device_capability: str = ""
    device_type: str = ""

    # --- Risk / mitigation status (recorded, never acted on - see above) ---
    risk_factor: str = ""
    stig_severity: str = ""
    has_been_mitigated: bool = False
    accept_risk: bool = False
    recast_risk: bool = False
    accept_risk_rule_comment: str = ""
    recast_risk_rule_comment: str = ""

    # --- Exploit ---
    exploit_ease: str = ""
    exploit_frameworks: str = ""

    # --- References ---
    see_also: str = ""
    cpe: str = ""
    bid: str = ""
    xref: str = ""

    # --- Location ---
    # Tenable's port/protocol for THIS finding, carried verbatim as strings.
    # '0' is Tenable's "not port-specific" marker (71/344 in the reference
    # capture, i.e. host-level plugins), NOT port zero - int() would erase that
    # distinction, and nothing does arithmetic on these.
    #
    # INCOMPLETE BY CONSTRUCTION. Read `port` as "a port this plugin was found
    # on", never "the ports this plugin was found on". Tenable's own finding
    # identity (vulnUniqueness) is repositoryID,ip,port,protocol,pluginID, but
    # AssetRecord.add_vulnerability dedupes on f"{uuid}:{plugin_id}" alone. One
    # plugin detected on two ports therefore collapses to ONE VulnRecord, and
    # this field holds whichever of the two happened to be ingested first; the
    # other is discarded along with its port. The dedupe key is deliberately
    # NOT widened to match Tenable's: every count, age threshold, snapshot
    # bucket and approval identity in ARMOR is per (host, plugin) - the
    # ApprovalStore contract is literally (dns_name, plugin_id) - so adding
    # port would change the finding population, every reconciliation count and
    # the persisted approval identity all at once.
    port: str = ""
    protocol: str = ""

    # --- Plugin metadata ---
    family: str = ""          # family.name
    repository: str = ""      # repository.name
    repository_id: str = ""   # repository.id
    version: str = ""
    check_type: str = ""
    plugin_text: str = ""     # the plugin's raw output for this host
    plugin_info: str = ""

    # --- Dates (all tolerant; none may drop the record) ---
    vuln_pub_date: Optional[datetime] = None
    plugin_pub_date: Optional[datetime] = None
    plugin_mod_date: Optional[datetime] = None
    seol_date: Optional[datetime] = None

    # Processing Metadata
    lifecycle_phase: LifecyclePhase = LifecyclePhase.PRE_QUARANTINE
    age_in_days: int = 0
    # (now - last_seen).days. None when Tenable reported no usable lastSeen.
    days_since_last_seen: Optional[int] = None
    patch_age_days: Optional[int] = None
    days_until_quarantine: int = 9999 # Default high value
    
    # Flags
    is_q_eligible: bool = False
    is_approved: bool = False
    # True iff this specific finding is one of the quarantine drivers listed
    # for its asset in the snapshot's pending_approval bucket. An approval is
    # granted per (dns_name, plugin_id), so this is the finding-level record of
    # exactly WHICH vulnerabilities an authorizer is being asked to sign off -
    # the asset-level AssetRecord.in_snapshot alone can't say that, and the
    # export needs it to answer "what was this host quarantined for".
    in_snapshot: bool = False

    # True iff this is the one finding EligibilityEngine._explain_phase picked
    # as the driver behind its asset's lifecycle_phase (see
    # AssetRecord.phase_reason). At most one per asset, and none at all when no
    # single finding decided the outcome. Reset on every evaluate_asset() pass
    # alongside in_snapshot, for the same reason: it must be a pure function of
    # this run, not a leftover verdict from the previous pass.
    is_phase_driver: bool = False

    # Which rule zeroed this finding out, if any - "ETP Exemption" (V1),
    # "Global Plugin Exemption" (V2) or "Mass-Action Safety Cap" (X1); "" when
    # the finding was decided normally by the V3 severity/age thresholds.
    # Recorded rather than only logged, because the three are indistinguishable
    # from final state otherwise: V1 and V2 both leave lifecycle_phase=COMPLIANT
    # with is_q_eligible=False - identical to a finding that is simply too young -
    # and X1 leaves lifecycle_phase=QUARANTINE with is_q_eligible revoked,
    # identical to a finding nothing ever suppressed. ExecutionReport tallies
    # these per run (vuln_suppression_counts) and the export carries them per
    # finding.
    suppression_reason: str = ""

    def __post_init__(self):
        """Calculate derived fields after initialization"""
        now = datetime.now(timezone.utc)
        
        # Calculate age if not explicitly set (default is 0)
        if self.age_in_days == 0 and self.first_seen:
            age = (now - self.first_seen).days
            self.age_in_days = max(0, age)
            
        # Calculate patch age if applicable
        if self.patch_age_days is None and self.patch_date:
            self.patch_age_days = (now - self.patch_date).days

        if self.days_since_last_seen is None and self.last_seen:
            self.days_since_last_seen = max(0, (now - self.last_seen).days)

    @property
    def key(self) -> str:
        """Unique key for this vulnerability instance"""
        return f"{self.uuid}:{self.plugin_id}"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> 'VulnRecord':
        """Initialize from Tenable raw data dictionary"""
        
        # Parse timestamp (Tenable typically uses Unix timestamp strings).
        # An unusable value raises - this record has no lifecycle without it.
        # first_seen alone drives the entire quarantine clock (age_in_days ->
        # V3 severity/age thresholds), and the two old fallbacks were silently
        # wrong in OPPOSITE directions: a MISSING firstSeen fell back to 0, i.e.
        # 1970, making the vuln ~20,000 days old and instantly Quarantine-
        # eligible, while a MALFORMED one fell back to now, making age 0 so it
        # could never age in - not on this run nor any future one, since every
        # run re-derives from Tenable. Neither logged anything.
        # TenableService counts, names and reports these without aborting the
        # fetch (see get_vulnerabilities).
        #
        # This is the ONE date that raises. Every other date on the record is
        # diagnostic and goes through _opt_epoch, which cannot raise.
        raw_first_seen = data.get('firstSeen')
        try:
            fs_ts = int(raw_first_seen)
        except (ValueError, TypeError):
            raise ValueError(f"unusable firstSeen {raw_first_seen!r}") from None
        if fs_ts <= 0:
            # 0 is what a missing key used to become; as a real value it would
            # mean "first seen in 1970", which is never a true scan result.
            raise ValueError(f"unusable firstSeen {raw_first_seen!r} (non-positive epoch)")
        try:
            first_seen = datetime.fromtimestamp(fs_ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise ValueError(f"firstSeen {raw_first_seen!r} is out of range") from None

        # Diagnostic dates. None of these may drop the record: losing one costs
        # a column, whereas dropping the record costs a real finding. patchPubDate
        # used to be parsed inline and got this wrong twice - it caught neither
        # OverflowError/OSError (so an out-of-range epoch escaped and DID drop
        # the record) nor a non-positive epoch (so '0' became 1970 and
        # patch_age_days ~20,000).
        last_seen = _opt_epoch(data.get('lastSeen'))
        patch_date = _opt_epoch(data.get('patchPubDate'))

        # Parse Severity case-insensitively (handle dict or string)
        sev_raw = data.get('severity', 'Info')
        if isinstance(sev_raw, dict):
            sev_str = sev_raw.get('name', 'Info')
        else:
            sev_str = str(sev_raw)
            
        try:
            severity = Severity(sev_str.capitalize())
        except ValueError:
            # Unlike an unusable firstSeen, this does NOT drop the record: Info
            # is the safe direction (never Quarantine-eligible) and the likely
            # cause is an upstream rename, which would otherwise discard an
            # entire fetch. It must not be silent though - "everything is Info"
            # and "nothing is overdue" produce identical output. Warned once per
            # distinct value, so a wholesale rename doesn't emit one line per record.
            if sev_str not in _WARNED_SEVERITIES:
                _WARNED_SEVERITIES.add(sev_str)
                logger.warning(
                    "Unrecognized Tenable severity %r - treating as Info, which is never "
                    "Quarantine-eligible. Check for an upstream severity rename.", sev_str,
                )
            severity = Severity.INFO

        key_drivers = _key_drivers(data.get('keyDrivers'))

        return cls(
            plugin_id=str(data.get('pluginID', '')),
            severity=severity,
            first_seen=first_seen,
            plugin_name=data.get('pluginName', ''),
            description=data.get('description', ''),
            synopsis=data.get('synopsis', ''),
            solution=data.get('solution', ''),
            dns_name=data.get('dnsName', ''),
            netbios_name=data.get('netbiosName', ''),
            ip_address=data.get('ip', ''),
            mac_address=data.get('macAddress', ''),
            uuid=data.get('uuid', ''),  # Asset UUID
            patch_date=patch_date,
            last_seen=last_seen,
            cve=data.get('cve', ''),
            # Tenable.sc sends 'Yes'/'No' here, NOT 'true'/'false' - comparing
            # against the literal 'true' made this False on 100% of real records.
            exploit_available=_sc_bool(data.get('exploitAvailable')),
            operating_system=data.get('operatingSystem', '') or '',

            # --- Scoring ---
            vpr_score=_opt_float(data.get('vprScore')),
            vpr_context=data.get('vprContext', '') or '',
            base_score=_opt_float(data.get('baseScore')),
            temporal_score=_opt_float(data.get('temporalScore')),
            cvss_vector=data.get('cvssVector', '') or '',
            cvssv3_base_score=_opt_float(data.get('cvssV3BaseScore')),
            cvssv3_temporal_score=_opt_float(data.get('cvssV3TemporalScore')),
            cvssv3_vector=data.get('cvssV3Vector', '') or '',
            cvssv4_base_score=_opt_float(data.get('cvssV4BaseScore')),
            epss_score=_opt_float(data.get('epssScore')),
            acr_score=_opt_float(data.get('acrScore')),
            asset_exposure_score=_opt_float(data.get('assetExposureScore')),
            internet_exposure=key_drivers.get('internet exposure', ''),
            device_capability=key_drivers.get('device capability', ''),
            device_type=key_drivers.get('device type', ''),

            # --- Risk / mitigation status ---
            risk_factor=data.get('riskFactor', '') or '',
            stig_severity=data.get('stigSeverity', '') or '',
            has_been_mitigated=_sc_bool(data.get('hasBeenMitigated')),
            accept_risk=_sc_bool(data.get('acceptRisk')),
            recast_risk=_sc_bool(data.get('recastRisk')),
            accept_risk_rule_comment=data.get('acceptRiskRuleComment', '') or '',
            recast_risk_rule_comment=data.get('recastRiskRuleComment', '') or '',

            # --- Exploit ---
            exploit_ease=data.get('exploitEase', '') or '',
            exploit_frameworks=data.get('exploitFrameworks', '') or '',

            # --- References ---
            see_also=data.get('seeAlso', '') or '',
            cpe=data.get('cpe', '') or '',
            bid=data.get('bid', '') or '',
            xref=data.get('xref', '') or '',

            # --- Location (INCOMPLETE - see the field comments) ---
            port=data.get('port', '') or '',
            protocol=data.get('protocol', '') or '',

            # --- Plugin metadata ---
            family=_nested(data.get('family'), 'name'),
            repository=_nested(data.get('repository'), 'name'),
            repository_id=_nested(data.get('repository'), 'id'),
            version=data.get('version', '') or '',
            check_type=data.get('checkType', '') or '',
            plugin_text=data.get('pluginText', '') or '',
            plugin_info=data.get('pluginInfo', '') or '',

            # --- Dates (all tolerant; none may drop the record) ---
            vuln_pub_date=_opt_epoch(data.get('vulnPubDate')),
            plugin_pub_date=_opt_epoch(data.get('pluginPubDate')),
            plugin_mod_date=_opt_epoch(data.get('pluginModDate')),
            seol_date=_opt_epoch(data.get('seolDate')),
        )
