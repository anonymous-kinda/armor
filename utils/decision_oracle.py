"""
An independent re-implementation of ARMOR-III's decision rules, written from the
documented specification (CLAUDE.md "Exemption & eligibility precedence" and
the EligibilityEngine docstring) rather than from the engine's code.

Why a second implementation instead of just calling EligibilityEngine: calling
the engine to check the engine proves only that it is deterministic. This
module is deliberately a separate expression of the same rules, so a
disagreement means one of the two is wrong and both get read side by side. It
imports nothing from ``src`` on purpose.

Inputs are the artifacts a finished run leaves behind - the export NDJSON,
settings.toml, the ETP CSV and the approvals section of the state file - so it
can re-derive a run's decisions long after the run, on any machine, with no
Tenable or AD access.

What it cannot derive, and does not try to: ``is_vip`` and the AD-sourced
fields (``ad_distinguished_name``, ``ad_operating_system``, ``ad_created_date``,
``ad_member_of``) are directory facts, not rules. They are taken from the
export as given, and ``verify_ad_parity.py`` is what proves those against live
AD. This module proves that the *rules applied to those facts* produce the
recorded outcome.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

COMPLIANT = "Compliant"
PRE_QUARANTINE = "PreQuarantine"
QUARANTINE = "Quarantine"

DEFAULT_INFINITE_DAYS = 9999

# VulnRecord.suppression_reason values (src/core/eligibility_engine.py's
# SUPPRESSION_* constants). Mirrored rather than imported, for the same reason
# nothing else here imports src: a value copied by reference cannot disagree.
SUPPRESSION_ETP = "ETP Exemption"
SUPPRESSION_GLOBAL_PLUGIN = "Global Plugin Exemption"
SUPPRESSION_SAFETY_CAP = "Mass-Action Safety Cap"
# X1's asset-level tag - EligibilityEngine.EXEMPTION_SAFETY_CAP. Mirrored here
# rather than imported, so this oracle stays an INDEPENDENT re-implementation:
# importing the engine's constants would make it agree with the engine by
# construction on exactly the spellings it exists to check.
EXEMPTION_SAFETY_CAP = "Max Systems Per Plugin"


# ---------------------------------------------------------------------------
# Config (settings.toml, read directly - not through ConfigProvider)
# ---------------------------------------------------------------------------

@dataclass
class OracleConfig:
    severity_thresholds: Dict[str, Dict[str, int]] = field(default_factory=dict)
    plugins_never_q: List[str] = field(default_factory=list)
    excluded_ous: List[str] = field(default_factory=list)
    vip_groups: List[str] = field(default_factory=list)
    min_system_age: int = 3
    max_systems_per_plugin: int = 50
    max_sys_q_overrides: List[str] = field(default_factory=list)
    infinite_days: int = DEFAULT_INFINITE_DAYS

    @classmethod
    def from_settings(cls, settings: Dict[str, Any]) -> "OracleConfig":
        q = settings.get("quarantine", {}) or {}
        ex = q.get("exemptions", {}) or {}
        return cls(
            severity_thresholds=q.get("severity_thresholds", {}) or {},
            plugins_never_q=[str(p) for p in (ex.get("plugins_never_q") or [])],
            excluded_ous=[str(o) for o in (ex.get("ous") or [])],
            vip_groups=[str(g) for g in (ex.get("vip_groups") or [])],
            min_system_age=int(q.get("min_system_age", 3)),
            max_systems_per_plugin=int(q.get("max_systems_per_plugin", 50)),
            max_sys_q_overrides=[str(p) for p in (ex.get("max_sys_q_overrides") or [])],
            infinite_days=int(q.get("infinite_days", DEFAULT_INFINITE_DAYS)),
        )


# ---------------------------------------------------------------------------
# ETP exemptions (data/etp_exemptions.csv, parsed directly)
# ---------------------------------------------------------------------------

@dataclass
class EtpRules:
    rows: List[Dict[str, str]] = field(default_factory=list)
    by_host: Dict[str, List[Dict[str, str]]] = field(default_factory=dict)
    bad_rows: int = 0

    @classmethod
    def load(cls, path: Path) -> "EtpRules":
        rules = cls()
        if not path.exists():
            return rules
        with open(path, "r", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if "Hostname" in row and "PluginID" in row:
                    rules.rows.append(row)
                    rules.by_host.setdefault(base_host(row.get("Hostname", "")), []).append(row)
                else:
                    rules.bad_rows += 1
        return rules

    def match(self, hostname: str, plugin_id: str, as_of: datetime) -> Optional[Dict[str, str]]:
        """The ETP row exempting this (host, plugin) right now, or None.

        Expiration is compared the way the pipeline compares it - strictly
        `as_of < expiration`, expiration parsed at midnight - so a row expiring
        today is already expired, in both implementations.
        """
        if not hostname or not plugin_id:
            return None
        want = str(plugin_id).strip()
        naive_now = as_of.astimezone(timezone.utc).replace(tzinfo=None)
        for row in self.by_host.get(base_host(hostname), []):
            plugins = [p.strip() for p in (row.get("PluginID") or "").split(",")]
            if "ALL" not in plugins and want not in plugins:
                continue
            raw = (row.get("Expiration Date") or row.get("ExpirationDate") or "").strip()
            if not raw:
                continue
            for fmt in ("%m/%d/%Y", "%Y-%m-%d"):
                try:
                    expires = datetime.strptime(raw, fmt)
                except ValueError:
                    continue
                if naive_now < expires:
                    return row
                break
        return None


def base_host(hostname: str) -> str:
    """ETP's host key: everything before the first '.' or '@', lowercased."""
    if not hostname:
        return ""
    return hostname.split(".")[0].split("@")[0].strip().lower()


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------

@dataclass
class VulnDecision:
    plugin_id: str
    severity: str
    age_in_days: int
    lifecycle_phase: str
    is_q_eligible: bool
    days_until_quarantine: int
    is_approved: bool
    stage: str                      # V1 / V2 / V3 (+ X1 when the cap fired)
    reason: str
    capped_by_safety: bool = False
    trace: List[str] = field(default_factory=list)


def expected_suppression(vuln: "VulnDecision") -> str:
    """Which rule zeroed this finding out, in the engine's own vocabulary.

    "" means V3 decided it normally - the value the engine records when no
    rule suppressed the finding, which is NOT the same as "not eligible".
    """
    if vuln.stage.startswith("V1"):
        return SUPPRESSION_ETP
    if vuln.stage.startswith("V2"):
        return SUPPRESSION_GLOBAL_PLUGIN
    if vuln.capped_by_safety:
        return SUPPRESSION_SAFETY_CAP
    return ""


@dataclass
class AssetDecision:
    key: str
    dns_name: str
    in_scope: bool
    scope_exclusion_reason: str
    lifecycle_phase: str
    is_q_eligible: bool
    is_excluded: bool
    days_until_quarantine: int
    pre_quarantine_reason: str
    exemption_categories: List[str]
    exemption_reason: str
    is_server: bool
    is_workstation: bool
    # True only when a PROTECTIVE exemption ACTUALLY blocked a Quarantine.
    # exemption_categories being non-empty means "shielded"; this means "the
    # shield was struck" - the categories are matched for every in-scope asset.
    exemption_downgrade_applied: bool = False
    vulns: List[VulnDecision] = field(default_factory=list)
    trace: List[str] = field(default_factory=list)

    @property
    def asset_type(self) -> str:
        return "server" if self.is_server else "workstation" if self.is_workstation else "unknown"


@dataclass
class OracleResult:
    assets: Dict[str, AssetDecision]
    plugin_eligible_counts: Dict[str, int]
    capped_plugins: Dict[str, int]

    def get(self, key: str) -> Optional[AssetDecision]:
        return self.assets.get(key)


def asset_key(record: Dict[str, Any]) -> str:
    """Stable identity for an exported asset: Tenable UUID, else dns name."""
    return str(record.get("uuid") or record.get("dns_name") or record.get("name") or "")


# -- V1..V3 -----------------------------------------------------------------

def evaluate_vuln(vuln: Dict[str, Any], dns_name: str, cfg: OracleConfig, etp: EtpRules,
                  approvals: Dict[str, Any], as_of: datetime,
                  age_source: str = "recorded") -> VulnDecision:
    plugin_id = str(vuln.get("plugin_id", ""))
    severity = str(vuln.get("severity", ""))
    age = _vuln_age(vuln, as_of, age_source)
    approved = is_approved(approvals, dns_name, plugin_id)
    trace: List[str] = [f"age={age}d severity={severity} plugin={plugin_id}"]

    # V1 ETP [ABSOLUTE]
    row = etp.match(dns_name, plugin_id, as_of)
    if row:
        trace.append(f"V1 ETP match: host={row.get('Hostname')} plugins={row.get('PluginID')} "
                     f"expires={row.get('Expiration Date') or row.get('ExpirationDate')} -> COMPLIANT")
        return VulnDecision(plugin_id, severity, age, COMPLIANT, False, cfg.infinite_days,
                            approved, "V1", "ETP exemption", trace=trace)

    # V2 global plugin exemption [ABSOLUTE]
    if plugin_id in cfg.plugins_never_q:
        trace.append("V2 plugin in [quarantine.exemptions].plugins_never_q -> COMPLIANT")
        return VulnDecision(plugin_id, severity, age, COMPLIANT, False, cfg.infinite_days,
                            approved, "V2", "Global Plugin Exemption", trace=trace)

    # V3 severity/age thresholds [COMPUTED]
    thresholds = cfg.severity_thresholds.get(severity)
    if not thresholds:
        thresholds = {"min": cfg.infinite_days, "quarantine_days": cfg.infinite_days}
        trace.append(f"V3 no thresholds configured for severity {severity!r} -> infinite")
    min_days = int(thresholds.get("min", cfg.infinite_days))
    q_days = int(thresholds.get("quarantine_days", cfg.infinite_days))
    # Mirrors EligibilityEngine: the infinite case is assigned the sentinel
    # directly, never counted down from it. max(0, infinite - age) on an aged
    # finding yields something like 9899, which reads as a real countdown and
    # is not one - "never" has to stay exactly one value on both sides or this
    # oracle reports a divergence that is really its own arithmetic.
    days_until_q = cfg.infinite_days if q_days >= cfg.infinite_days else max(0, q_days - age)

    if age < min_days:
        trace.append(f"V3 age {age} < min {min_days} -> COMPLIANT (too young)")
        return VulnDecision(plugin_id, severity, age, COMPLIANT, False, days_until_q,
                            approved, "V3", f"age {age} < min {min_days}", trace=trace)
    if age < q_days:
        trace.append(f"V3 min {min_days} <= age {age} < quarantine_days {q_days} "
                     f"-> PRE_QUARANTINE ({days_until_q}d to Q)")
        return VulnDecision(plugin_id, severity, age, PRE_QUARANTINE, False, days_until_q,
                            approved, "V3", f"aging: {days_until_q}d until Quarantine", trace=trace)
    trace.append(f"V3 age {age} >= quarantine_days {q_days} -> QUARANTINE (eligible)")
    return VulnDecision(plugin_id, severity, age, QUARANTINE, True, days_until_q,
                        approved, "V3", f"overdue by {age - q_days}d", trace=trace)


def _vuln_age(vuln: Dict[str, Any], as_of: datetime, age_source: str) -> int:
    if age_source == "recorded":
        return int(vuln.get("age_in_days") or 0)
    first_seen = _parse_dt(vuln.get("first_seen"))
    if not first_seen:
        return int(vuln.get("age_in_days") or 0)
    return max(0, (as_of - first_seen).days)


def _parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# The only lifecycle phase an approval may be granted against
# (mirrors approval_store.APPROVABLE_PHASE).
APPROVABLE_PHASE = QUARANTINE


def approval_key(dns_name: str, plugin_id: str) -> str:
    """short_name(dns_name):plugin_id - the key an approval is stored under.

    Tenable's dns_name is not a stable format for one host across runs (FQDN vs
    short name, varying suffixes and casing), so the store normalizes; a
    raw-string lookup stops matching the moment the format drifts.
    """
    return f"{(dns_name or '').lower().split('.')[0]}:{plugin_id}"


def is_approved(approvals: Dict[str, Any], dns_name: str, plugin_id: str) -> bool:
    """Two conditions, both required: a record under the normalized key, AND
    provenance saying it was granted against a finding that had actually
    reached Quarantine. A record without that provenance is inert - it cannot
    authorize a quarantine, and the run prunes it.
    """
    record = approvals.get(approval_key(dns_name, plugin_id))
    if record is None:
        return False
    return (record.get("approved_phase") or "") == APPROVABLE_PHASE


# -- A1..A3 -----------------------------------------------------------------

def evaluate_asset(record: Dict[str, Any], vulns: Sequence[VulnDecision],
                   cfg: OracleConfig, as_of: datetime) -> AssetDecision:
    dns_name = record.get("dns_name") or ""
    dn = record.get("ad_distinguished_name") or ""
    ad_os = record.get("ad_operating_system") or ""
    is_vip = bool(record.get("is_vip"))
    trace: List[str] = []

    is_server, is_workstation = classify(ad_os)

    decision = AssetDecision(
        key=asset_key(record), dns_name=dns_name, in_scope=True, scope_exclusion_reason="",
        lifecycle_phase=COMPLIANT, is_q_eligible=any(v.is_q_eligible for v in vulns),
        is_excluded=False, days_until_quarantine=cfg.infinite_days, pre_quarantine_reason="",
        exemption_categories=[], exemption_reason="", is_server=is_server,
        is_workstation=is_workstation, vulns=list(vulns), trace=trace,
    )
    trace.append(f"asset.is_q_eligible = any(vuln.is_q_eligible) = {decision.is_q_eligible} "
                 f"(computed before A1, so it covers out-of-scope hosts too)")

    # A1 SCOPE GATE
    if not dn:
        return _gate(decision, "Not in AD", cfg, "A1 no ad_distinguished_name")
    if ad_os and "windows" not in ad_os.lower():
        return _gate(decision, "Non-Windows OS", cfg, f"A1 ad_operating_system={ad_os!r}")
    if not ad_os:
        return _gate(decision, "Unknown OS", cfg, "A1 in AD but operatingSystem is empty")

    # A2 AGGREGATE PHASE
    has_approved_q = any(v.lifecycle_phase == QUARANTINE and v.is_approved and v.is_q_eligible
                         for v in vulns)
    has_pre_q = any(v.lifecycle_phase == PRE_QUARANTINE for v in vulns)
    has_unapproved_q = any(v.lifecycle_phase == QUARANTINE and not v.is_approved and v.is_q_eligible
                           for v in vulns)
    # X1 fallout. The cap only clears is_q_eligible - lifecycle_phase stays
    # QUARANTINE - so a capped vuln drives neither of the two terms above, and
    # without this the asset fell through to COMPLIANT. That is what the engine
    # did before 2026-09-09 and this oracle never caught up, so every capped
    # host produced four separate false FAILs (phase, pre_q_reason,
    # exemption_categories, exemption_downgrade_applied).
    has_safety_capped = any(v.capped_by_safety for v in vulns)

    # Mirrors the engine: filtered on suppression, NOT on lifecycle_phase, so a
    # finding that is merely too young to be visible yet (age < min: COMPLIANT,
    # but carrying a real V3 countdown) still counts toward the forecast.
    relevant = [v.days_until_quarantine for v in vulns if not expected_suppression(v)]
    decision.days_until_quarantine = min(relevant) if relevant else cfg.infinite_days

    if has_approved_q:
        phase = QUARANTINE
        drivers = [v.plugin_id for v in vulns if v.lifecycle_phase == QUARANTINE and v.is_approved]
        trace.append(f"A2 -> QUARANTINE (eligible AND approved). drivers={drivers}")
    elif has_pre_q or has_unapproved_q or has_safety_capped:
        phase = PRE_QUARANTINE
        # Order mirrors EligibilityEngine A2: the actionable cause first, then
        # the safety cap, then plain aging.
        if has_unapproved_q:
            decision.pre_quarantine_reason = "Unapproved Q Vuln (Fallback)"
        elif has_safety_capped:
            decision.pre_quarantine_reason = EXEMPTION_SAFETY_CAP
        else:
            decision.pre_quarantine_reason = "Pre-Q Vuln"
        trace.append(f"A2 -> PRE_QUARANTINE ({decision.pre_quarantine_reason})")
    else:
        phase = COMPLIANT
        trace.append("A2 -> COMPLIANT (no active triggers)")

    # A3 PROTECTIVE EXEMPTIONS - MATCHING is unconditional (every in-scope
    # asset); only the DOWNGRADE is conditional on A2 landing on QUARANTINE.
    # Mirrors EligibilityEngine._match_protective_exemptions: the facts have to
    # exist for the unapproved population too, or SnapshotManager cannot tell an
    # exempt host from a normal one.
    if True:
        categories: List[str] = []
        details: List[str] = []

        matched_ou = next((ou for ou in cfg.excluded_ous if ou.lower() in dn.lower()), None)
        if matched_ou:
            categories.append("OU Exclusion")
            details.append(f"OU Exclusion ({matched_ou})")
            decision.is_excluded = True

        created = _parse_dt(record.get("ad_created_date"))
        if created:
            age_days = (as_of - created).days
            if age_days < cfg.min_system_age:
                categories.append("Minimum System Age")
                details.append(f"Minimum System Age ({age_days}d < {cfg.min_system_age}d min)")
                decision.is_excluded = True
        elif record.get("ad_created_date"):
            trace.append(f"A3 ad_created_date {record.get('ad_created_date')!r} unparseable "
                         "- min-system-age check skipped (not excluded)")

        if is_vip:
            categories.append("VIP Fallback")
            details.append("VIP Fallback")

        decision.exemption_categories = categories
        decision.exemption_reason = "; ".join(details)

        if categories and phase == QUARANTINE:
            phase = PRE_QUARANTINE
            decision.exemption_downgrade_applied = True
            decision.pre_quarantine_reason = ", ".join(categories)
            trace.append(f"A3 -> PRE_QUARANTINE, downgraded by {categories}")
        elif categories:
            trace.append(f"A3 matched {categories} (no downgrade needed, phase={phase})")

    # X1 tagging, mirroring evaluate_asset: kept OUT of the A3 categories block
    # above because the cap is scoped to the capped plugin, not the whole host,
    # so it must never pull a different, non-capped, approved vuln back out of
    # Quarantine.
    if has_safety_capped:
        if EXEMPTION_SAFETY_CAP not in decision.exemption_categories:
            decision.exemption_categories = decision.exemption_categories + [EXEMPTION_SAFETY_CAP]
        if phase == PRE_QUARANTINE:
            decision.exemption_downgrade_applied = True
            if not decision.pre_quarantine_reason:
                decision.pre_quarantine_reason = EXEMPTION_SAFETY_CAP
        trace.append(f"X1 tagged {EXEMPTION_SAFETY_CAP} (phase={phase})")

    decision.lifecycle_phase = phase
    return decision


def _gate(decision: AssetDecision, reason: str, cfg: OracleConfig, why: str) -> AssetDecision:
    decision.in_scope = False
    decision.scope_exclusion_reason = reason
    decision.lifecycle_phase = COMPLIANT
    decision.days_until_quarantine = cfg.infinite_days
    decision.trace.append(f"{why} -> SCOPE GATE '{reason}': COMPLIANT, no AD action possible")
    return decision


def classify(ad_os: str) -> Tuple[bool, bool]:
    """
    (is_server, is_workstation) from AD's operatingSystem. Both False = unknown.

    POSITIVE IDENTIFICATION, mirroring AssetRecord.classify_type: "windows"
    must appear at all before a host is typed, and only then does "server"
    split the two. This used to type anything non-empty as a workstation and
    additionally carried the legacy PowerShell `'red hat' -> Server` special
    case, so a realm-joined RHEL box came back as a Windows SERVER - which made
    this oracle report a false FAIL against an engine that had already been
    corrected to call it unknown.
    """
    low = (ad_os or "").lower()
    if "windows" not in low:
        return False, False
    is_server = "server" in low
    return is_server, not is_server


# -- full run ---------------------------------------------------------------

def evaluate_run(export: Sequence[Dict[str, Any]], cfg: OracleConfig, etp: EtpRules,
                 approvals: Dict[str, Any], as_of: datetime,
                 age_source: str = "recorded") -> OracleResult:
    """Re-derive every decision in a run, in the pipeline's own order.

    Phase 3's shape is reproduced exactly: evaluate every vuln, evaluate every
    asset, apply the cross-asset safety cap, then evaluate every asset again -
    it is that *second* pass whose output drives reconciliation, which is why
    the first one is run at all rather than skipped.
    """
    per_asset_vulns: Dict[str, List[VulnDecision]] = {}
    records: Dict[str, Dict[str, Any]] = {}

    for record in export:
        key = asset_key(record)
        records[key] = record
        dns_name = record.get("dns_name") or ""
        per_asset_vulns[key] = [
            evaluate_vuln(v, dns_name, cfg, etp, approvals, as_of, age_source)
            for v in (record.get("vulnerabilities") or [])
        ]

    # first evaluate_asset pass (its results are superseded below, exactly as
    # in the pipeline - kept so the sequence being verified is the real one)
    for key, vulns in per_asset_vulns.items():
        evaluate_asset(records[key], vulns, cfg, as_of)

    # X1 mass-action safety cap. Plugins in cfg.max_sys_q_overrides are excluded
    # from the count, mirroring src/core/eligibility_engine.py's
    # apply_safety_thresholds - never counted means never capped below.
    bypassed = set(cfg.max_sys_q_overrides)
    plugin_counts: Dict[str, int] = {}
    for vulns in per_asset_vulns.values():
        for v in vulns:
            if v.is_q_eligible and v.plugin_id not in bypassed:
                plugin_counts[v.plugin_id] = plugin_counts.get(v.plugin_id, 0) + 1
    capped = {p: n for p, n in plugin_counts.items() if n >= cfg.max_systems_per_plugin}
    for vulns in per_asset_vulns.values():
        for v in vulns:
            if v.is_q_eligible and v.plugin_id in capped:
                v.is_q_eligible = False
                v.capped_by_safety = True
                v.stage = f"{v.stage}+X1"
                v.reason = (f"eligibility revoked by mass-action cap "
                            f"({capped[v.plugin_id]} >= {cfg.max_systems_per_plugin} hosts)")
                v.trace.append(f"X1 plugin {v.plugin_id} hits cap "
                               f"({capped[v.plugin_id]} >= {cfg.max_systems_per_plugin}) "
                               "-> is_q_eligible revoked")

    # second (authoritative) evaluate_asset pass
    assets = {key: evaluate_asset(records[key], vulns, cfg, as_of)
              for key, vulns in per_asset_vulns.items()}

    return OracleResult(assets=assets, plugin_eligible_counts=plugin_counts, capped_plugins=capped)
