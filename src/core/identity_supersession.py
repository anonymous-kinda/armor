"""
Identity supersession: recognising a re-imaged machine that Tenable lists twice.

A re-image gives the Tenable agent a new UUID. Tenable keeps returning the old
UUID's findings - frozen at their last scan, and never able to be re-scanned or
mitigated again - beside the new UUID's. AssetInventory keys on UUID, so one
machine becomes two AssetRecords with a single AD join key, and
Pipeline._build_reconciliation_inputs keeps the MORE SEVERE of them: the stale
one. The host stays quarantined for as long as Tenable retains the old rows.

Merging the two is not a fix. A finding's identity is (uuid, plugin_id), so the
stale copy of a plugin would survive beside the fresh one and keep its old
age. The stale identity has to go away entirely, and this module decides when
that is safe. An older identity is superseded only when ALL of these hold:

  1. same AD join key (AssetRecord.name) - the thing Phase 6 actually acts on;
  2. no conflicting hostname evidence: two fully-qualified dns_names that
     differ, or two NetBIOS names that differ, mean two machines;
  3. at least one corroborator agrees: FQDN, NetBIOS, MAC or IP;
  4. it stopped reporting BEFORE the newest identity first appeared - the
     latest last_seen across its findings is strictly earlier than the earliest
     first_seen across the newest identity's. Two identities reporting at once
     are two live agents, not a replacement.

Anything short of that is DECLINED, not guessed: it falls through to the
existing short-name collision rule exactly as before, so the only way this
module can change a run is by being sure.

Pure and stateless. It reads this run's AssetRecords and nothing else, so there
is no UUID history to persist, age out or get wrong: once Tenable stops
returning the old UUID there is simply nothing left to supersede. Each older
identity is judged against the NEWEST one only, so every supersession is
justified directly against the record that survives it.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from src.models.asset_record import AssetRecord, SupersededIdentity

# Why an older identity was left alone. Stable strings: they are logged as a
# structured field and counted by whoever reads the log.
DECLINE_CONFLICT = "Conflicting hostname identifiers"
DECLINE_NO_CORROBORATION = "No corroborating identifier"
DECLINE_LAST_SEEN_UNKNOWN = "Last seen unknown"
DECLINE_OVERLAP = "Observation windows overlap"


@dataclass(frozen=True)
class Supersession:
    """`stale` is to be removed; `survivor` is the newer identity that stays;
    `identity` is what the survivor should record about the one removed."""

    stale: AssetRecord
    survivor: AssetRecord
    identity: SupersededIdentity


@dataclass(frozen=True)
class Declined:
    """A pair that shares an AD join key but was NOT judged a re-image."""

    stale: AssetRecord
    survivor: AssetRecord
    reason: str


@dataclass
class Resolution:
    supersessions: List[Supersession] = field(default_factory=list)
    declined: List[Declined] = field(default_factory=list)


def resolve(agent_assets: Iterable[AssetRecord]) -> Resolution:
    """
    Decide which Tenable-agent AssetRecords are stale earlier images of another
    record in the same set. `agent_assets` must be only the records keyed by a
    Tenable-reported UUID: a record keyed by DNS, NetBIOS or IP comes from an
    agentless scan that runs ALONGSIDE an agent rather than replacing it, and a
    virtual host's key is already its DNS name.

    Pure - nothing is removed or written; the caller applies the result.
    Output order is deterministic whatever the input order.
    """
    resolution = Resolution()
    for group in _group_by_short_name(agent_assets):
        survivor = group[-1]  # newest: groups are sorted oldest-first
        for stale in group[:-1]:
            matched_on, reason = _verdict(stale, survivor)
            if reason:
                resolution.declined.append(Declined(stale, survivor, reason))
            else:
                resolution.supersessions.append(
                    Supersession(stale, survivor, _identity_of(stale, matched_on))
                )
    return resolution


def _group_by_short_name(assets: Iterable[AssetRecord]) -> List[List[AssetRecord]]:
    """Groups of two or more candidates sharing an AD join key, each sorted
    oldest-first (earliest first observation, then UUID, so a tie is broken the
    same way on every run). An asset with no name has no join key - Phase 6
    skips it too - and one with no findings has no observation window to judge."""
    by_name: Dict[str, List[AssetRecord]] = {}
    for asset in assets:
        if asset.name and asset.vulnerabilities:
            by_name.setdefault(asset.name, []).append(asset)
    return [
        sorted(group, key=lambda a: (first_observed(a), a.uuid))
        for _, group in sorted(by_name.items())
        if len(group) > 1
    ]


def _verdict(stale: AssetRecord, survivor: AssetRecord) -> Tuple[List[str], str]:
    """(identifiers that agreed, decline reason). An empty reason means the
    older identity is superseded. Checked in order of how fundamental the
    failure is: identity evidence first, because if these are not the same
    machine their observation windows are irrelevant."""
    if _conflicts(stale, survivor):
        return [], DECLINE_CONFLICT
    matched_on = _matched_on(stale, survivor)
    if not matched_on:
        return matched_on, DECLINE_NO_CORROBORATION
    stale_last_seen = last_observed(stale)
    if stale_last_seen is None:
        return matched_on, DECLINE_LAST_SEEN_UNKNOWN
    if stale_last_seen >= first_observed(survivor):
        return matched_on, DECLINE_OVERLAP
    return matched_on, ""


def _identity_of(stale: AssetRecord, matched_on: List[str]) -> SupersededIdentity:
    return SupersededIdentity(
        uuid=stale.uuid,
        first_seen=first_observed(stale),
        last_seen=last_observed(stale),
        finding_count=len(stale.vulnerabilities),
        plugin_ids=sorted({v.plugin_id for v in stale.vulnerabilities}),
        matched_on=matched_on,
    )


# ---------------------------------------------------------------------------
# Observation window
# ---------------------------------------------------------------------------


def first_observed(asset: AssetRecord) -> datetime:
    """When this identity first appeared: its earliest first_seen. first_seen is
    required on every VulnRecord, and _group_by_short_name only admits assets
    that hold at least one."""
    return min(v.first_seen for v in asset.vulnerabilities)


def last_observed(asset: AssetRecord) -> Optional[datetime]:
    """When this identity last reported: its latest last_seen - or None if ANY
    finding has none. A maximum over only the known values could understate how
    recently the identity was seen, and "stale" must never be assumed."""
    seen = [v.last_seen for v in asset.vulnerabilities]
    if any(value is None for value in seen):
        return None
    return max(value for value in seen if value is not None)


# ---------------------------------------------------------------------------
# Identity evidence
# ---------------------------------------------------------------------------


def _qualified(dns_name: str) -> bool:
    """A fully-qualified name. "host1" is a short name - not evidence of a
    different machine from host1.corp.example.com."""
    return "." in dns_name


def _conflicts(a: AssetRecord, b: AssetRecord) -> bool:
    a_dns, b_dns = a.dns_name.lower(), b.dns_name.lower()
    if _qualified(a_dns) and _qualified(b_dns) and a_dns != b_dns:
        return True
    a_netbios, b_netbios = a.netbios_name.lower(), b.netbios_name.lower()
    return bool(a_netbios and b_netbios and a_netbios != b_netbios)


def _matched_on(a: AssetRecord, b: AssetRecord) -> List[str]:
    """Which identifiers agree, in a fixed order. MAC and IP are compared across
    EVERY finding on each record, not just the identity seed: a multi-homed host
    reports a different address on different findings."""
    matched: List[str] = []
    if _qualified(a.dns_name) and a.dns_name.lower() == b.dns_name.lower():
        matched.append("fqdn")
    if a.netbios_name and a.netbios_name.lower() == b.netbios_name.lower():
        matched.append("netbios")
    if _values(a, "mac_address", _normalise_mac) & _values(
        b, "mac_address", _normalise_mac
    ):
        matched.append("mac")
    if _values(a, "ip_address") & _values(b, "ip_address"):
        matched.append("ip")
    return matched


def _values(
    asset: AssetRecord,
    attribute: str,
    normalise: Callable[[str], str] = lambda value: value,
) -> Set[str]:
    """Every non-empty value `attribute` takes on this record: the identity seed
    plus each finding's own."""
    raw = [getattr(asset, attribute)] + [
        getattr(v, attribute) for v in asset.vulnerabilities
    ]
    return {normalise(value.strip()) for value in raw if value and value.strip()}


def _normalise_mac(mac: str) -> str:
    return mac.lower().replace("-", ":")
