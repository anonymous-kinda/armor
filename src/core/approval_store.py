from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Dict, List
import logging

from src.core.state_file import QuarantineStateFile
from src.models.enums import LifecyclePhase
from src.utils.host_identity import short_name

logger = logging.getLogger(__name__)

# The only lifecycle phase an approval may be granted against. An approval is a
# human saying "yes, quarantine this host for THIS finding" - which is only a
# meaningful thing to say about a finding that has actually reached Quarantine.
APPROVABLE_PHASE = LifecyclePhase.QUARANTINE.value


def approval_key(dns_name: str, plugin_id: str) -> str:
    """The (host, plugin) identity an approval is stored under.

    Normalized with short_name() rather than the raw dns_name. Approvals are
    written from whatever dns_name Tenable reported in the run that produced the
    snapshot, and that format is not stable for the same host across runs (FQDN
    vs short name, varying domain suffixes and casing). Keying on the raw string
    meant an approval silently stopped matching the moment the format drifted,
    so the host reappeared as "pending approval" forever and no amount of
    re-approving would stick. remove_all_for_host() already normalized this way;
    the lookup path did not, and the asymmetry was the bug.
    """
    return f"{short_name(dns_name)}:{plugin_id}"


@dataclass
class Approval:
    dns_name: str
    plugin_id: str
    approved_at: datetime
    approved_by: str
    severity: str
    uuid_at_approval: str = ""
    # Provenance. An approval is only honored if it was granted against a
    # finding that had actually reached Quarantine, on an asset that was listed
    # in a snapshot. Recorded on the record itself - not merely guaranteed by
    # the code path that writes it - so that "this host was signed off for this
    # specific overdue finding" is durably auditable in the state file, and so a
    # future change that re-widens promotion cannot quietly resurrect the old
    # behavior where a still-aging vuln was pre-approved and then auto-
    # quarantined the day it crossed its threshold with no second human look.
    #
    # Empty means "written before provenance was recorded, or by something other
    # than a snapshot promotion" - treated as NOT approved, and pruned.
    approved_phase: str = ""
    approved_from_snapshot: str = ""  # timestamp of the snapshot it was promoted from

    @property
    def key(self) -> str:
        return approval_key(self.dns_name, self.plugin_id)

    @property
    def is_valid(self) -> bool:
        """Whether this record may authorize a Quarantine (see approved_phase)."""
        return self.approved_phase == APPROVABLE_PHASE

class ApprovalStore:
    def __init__(self, state_file: QuarantineStateFile):
        self.state_file = state_file
        self.approvals: Dict[str, Approval] = {}

    def load(self) -> None:
        """Load approvals from the merged state file's 'approvals' section"""
        data = self.state_file.load()
        raw_approvals = data.get('approvals', {})
        if not raw_approvals:
            logger.info(f"No approvals found at {self.state_file.path}, starting empty")

        unprovenanced = 0
        for key, item in raw_approvals.items():
            try:
                # Parse timestamp
                approved_at = datetime.fromisoformat(item['approved_at'])

                approval = Approval(
                    # Prefer the stored dns_name: it is the form the approval was
                    # actually granted under. The key is only a fallback for
                    # records written before dns_name was persisted separately.
                    dns_name=item.get('dns_name') or key.split(':')[0],
                    plugin_id=item.get('plugin_id', key.split(':')[1]),
                    approved_at=approved_at,
                    approved_by=item['approved_by'],
                    severity=item['severity'],
                    uuid_at_approval=item.get('uuid_at_approval', ""),
                    approved_phase=item.get('approved_phase', ""),
                    approved_from_snapshot=item.get('approved_from_snapshot', ""),
                )
                if not approval.is_valid:
                    unprovenanced += 1
                # Re-key through approval_key() rather than trusting the stored
                # key, so a state file written with exact-FQDN keys collapses to
                # the normalized form on first read - no migration step needed.
                self.approvals[approval.key] = approval
            except (ValueError, KeyError, IndexError) as e:
                logger.error(f"Failed to parse approval record {key}: {e}", exc_info=True)

        if unprovenanced:
            logger.warning(
                "%d of %d loaded approval(s) carry no valid approved_phase and will NOT "
                "authorize a Quarantine (they are pruned at the end of this run). An "
                "approval is only honored if it was granted against a finding that had "
                "actually reached Quarantine - see Approval.approved_phase.",
                unprovenanced, len(raw_approvals),
            )

    def save(self) -> None:
        """Persist approvals into the merged state file's 'approvals' section"""
        section = {}

        for key, approval in self.approvals.items():
            # Serialize approval object
            record = asdict(approval)
            # Serialize datetime
            record['approved_at'] = approval.approved_at.isoformat()
            # Explicitly store PluginID if not in asdict or for clarity
            record['plugin_id'] = approval.plugin_id # redundant but safe

            section[key] = record

        try:
            self.state_file.save_section("approvals", section)
            logger.debug(f"Saved {len(self.approvals)} approvals to {self.state_file.path}")
        except Exception as e:
            logger.error(f"Failed to save approval store to {self.state_file.path}: {e}", exc_info=True)
            raise
    
    def is_approved(self, dns_name: str, plugin_id: str) -> bool:
        """Whether this (host, plugin) is approved for Quarantine.

        Two conditions, both required. The record must exist under the
        normalized key (see approval_key), and it must carry valid provenance -
        i.e. it was granted against a finding that had actually reached
        Quarantine, via a snapshot an authorizer saw. A record without that
        provenance is inert: it cannot quarantine anything.
        """
        approval = self.approvals.get(approval_key(dns_name, plugin_id))
        return approval is not None and approval.is_valid
    
    def add_approval(self, approval: Approval) -> None:
        """Add a new approval"""
        self.approvals[approval.key] = approval
    
    def remove_all_for_host(self, dns_name: str) -> int:
        """Remove every approval for a host, regardless of plugin_id.

        Used when a host is released from Quarantine or Pre-Quarantine - including
        ghost hosts with no current AssetRecord (fully remediated, dropped out of
        Tenable's results), for which there's no other way to enumerate which
        plugin_ids they used to have. Returns the number of approvals removed.

        Matches on short_name(), not the exact stored dns_name string. The
        approval was originally written under whatever dns_name Tenable reported
        at the time (add_approval() is only ever called from
        promote_to_approvals(), keyed off asset.dns_name) - a format that isn't
        consistent even for the same host across scan runs. A ghost host is
        released using a dns_name resolved fresh from AD instead (Pipeline Phase
        6's real_dns_name), which can legitimately be a different FQDN form, or
        fall back to a bare short name if that AD lookup doesn't return a
        DNSHostName. Exact-string matching would silently leave that host's
        approvals behind forever, since nothing revisits a host once it's off
        every AD quarantine group. short_name() is the one format both sides are
        guaranteed to agree on - the same join key the reconciler already uses to
        diff Tenable data against AD group membership.
        """
        target = short_name(dns_name)
        keys_to_remove = [k for k in self.approvals if k.split(":", 1)[0] == target]
        for key in keys_to_remove:
            del self.approvals[key]
        if keys_to_remove:
            logger.info(f"Removed {len(keys_to_remove)} approval(s) for {dns_name} upon release")
        return len(keys_to_remove)

    def prune_stale(self, assets: List) -> int:
        """Drop approvals that this run's evaluation no longer justifies.

        An approval means "quarantine this host for this specific overdue
        finding". Once that is no longer true the record is not merely useless,
        it is dangerous: it sits in the state file forever (nothing else revisits
        a host once it is off every AD quarantine group) and silently re-arms if
        the same plugin ever comes back. Pruning keeps the store to approvals
        that are still earned, so an approval is a statement about the present
        rather than a permanent grant.

        Three things are pruned, for hosts PRESENT in this run's inventory:
          - records with no valid provenance (see Approval.approved_phase),
            including everything written before provenance existed;
          - records for a host the A1 scope gate put out of ARMOR's remit - it
            has no AD object to act on, so the approval can never be used and
            nothing else would ever clean it up;
          - records whose plugin is no longer at lifecycle_phase QUARANTINE on
            that host - remediated, ETP'd, newly under a plugin exemption, or
            simply no longer reported.

        Keyed on lifecycle_phase alone, deliberately NOT on is_q_eligible: the
        X1 mass-action cap revokes eligibility transiently, as a property of how
        many hosts share a plugin this run, and is not a judgement that the
        finding stopped being overdue. Pruning on it would force pointless
        re-approval every time the cap lifted.

        Hosts ABSENT from the inventory are left alone. Their cleanup belongs to
        Pipeline Phase 6's release GC, which is deliberately gated on a
        successful AD removal; duplicating that trigger here with a weaker gate
        would strip approvals from hosts still sitting in a Quarantine group.
        """
        if not self.approvals:
            return 0

        justified = set()
        present_hosts = set()
        for asset in assets:
            host = short_name(asset.dns_name)
            present_hosts.add(host)
            if not asset.in_scope:
                # Present but ungovernable - justify nothing, so every approval
                # for it is pruned below.
                continue
            for vuln in asset.vulnerabilities:
                if vuln.lifecycle_phase == LifecyclePhase.QUARANTINE:
                    justified.add(f"{host}:{vuln.plugin_id}")

        stale = [
            key for key, approval in self.approvals.items()
            if key.split(":", 1)[0] in present_hosts
            and (key not in justified or not approval.is_valid)
        ]
        if not stale:
            return 0

        for key in stale:
            logger.debug("Approval GC: pruning %s (no longer justified by this run)", key)
            del self.approvals[key]

        logger.info(
            "Approval GC: pruned %d approval(s) no longer justified by this run's evaluation",
            len(stale),
        )
        self.save()
        return len(stale)
