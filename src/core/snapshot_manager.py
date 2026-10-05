import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from src.models.asset_record import AssetRecord
from src.models.enums import LifecyclePhase
from src.core.approval_store import ApprovalStore, Approval
from src.core.eligibility_engine import EligibilityEngine, SUPPRESSION_SAFETY_CAP
from src.core.state_file import QuarantineStateFile
from src.utils.host_identity import short_name

logger = logging.getLogger(__name__)

class SnapshotManager:
    """
    Manages the generation and processing of the vulnerability snapshot,
    regenerated fresh every pipeline run (no schedule gate).
    Identifies assets that require management approval for Quarantine or Pre-Quarantine.
    """

    def __init__(self, state_file: QuarantineStateFile):
        self.state_file = state_file

    def generate_snapshot(self, assets: List[AssetRecord]) -> Dict[str, Any]:
        """
        Analyze current assets and generate a structured snapshot of systems
        requiring approval or attention.
        """
        logger.info(f"Generating snapshot for {len(assets)} assets...")

        snapshot = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": {
                "pending_approval": [],
                "exempted": [],
                "approved": []
            }
        }

        count_pending = 0
        count_exempt = 0
        count_approved = 0
        # DISTINCT assets that ended up in at least one bucket. The three
        # counts above can legitimately sum to more than this - a shielded host
        # whose drivers are already approved holds one record in "approved" and
        # one in "exempted" on purpose - so publishing only those three makes
        # the queue look double-counted and reconcilable against nothing.
        count_snapshot_assets = 0
        # In-scope assets carrying at least one finding that actually reached
        # QUARANTINE phase: precisely the population this loop routes into
        # buckets, and therefore the other side of ExecutionReport's snapshot
        # coverage identity. Counted here, from the same pass that does the
        # routing, so the two cannot drift apart.
        count_overdue_in_scope = 0
        # In-scope assets with a vuln still aging through its pre-quarantine
        # window and nothing yet overdue. Counted but never listed: there is
        # nothing to approve yet, so putting them on the authorizer's list only
        # makes it impossible to tell what the list means. Full per-host detail
        # for this population is in the risk-exposure export.
        count_aging = 0
        # Tally of the exempted bucket by exemption_categories - a host with
        # more than one applicable category (e.g. VIP + OU Exclusion) counts
        # toward each independently, so these can sum to more than count_exempt.
        exempt_by_category: Dict[str, int] = {}

        # Assets gated out by EligibilityEngine's A1 SCOPE GATE (not in AD,
        # non-Windows, or unknown OS). They are counted but never listed in a
        # bucket - see the in_scope check in the loop below.
        count_out_of_scope = 0
        out_of_scope_by_reason: Dict[str, int] = {}

        # Two distinct numbers, deliberately not conflated: how many
        # VULNERABILITIES are individually Quarantine-eligible by severity/age
        # (vuln.is_q_eligible) vs how many ASSETS carry at least one such vuln
        # (asset.is_q_eligible) - independent of approval or any exemption.
        # An asset with 3 eligible vulns still only counts once here.
        #
        # Reported over two populations, because one number alone is
        # ambiguous: the plain totals cover EVERY asset (real vulnerability
        # exposure, including hosts ARMOR cannot act on), while the _in_scope
        # pair covers only assets that survived the A1 scope gate (the
        # actionable subset). Their difference is exactly "vulnerable, but
        # outside ARMOR's remit" - which used to masquerade as a discrepancy
        # between the vuln-level and asset-level counts.
        vuln_q_eligible_count = sum(1 for a in assets for v in a.vulnerabilities if v.is_q_eligible)
        asset_q_eligible_count = sum(1 for a in assets if a.is_q_eligible)
        vuln_q_eligible_in_scope = sum(
            1 for a in assets if a.in_scope for v in a.vulnerabilities if v.is_q_eligible
        )
        asset_q_eligible_in_scope = sum(1 for a in assets if a.in_scope and a.is_q_eligible)
        # How many Quarantines a PROTECTIVE exemption actually prevented this
        # run. Distinct from exempted/exempted_by_category, which count assets
        # a category MATCHED - the common case is a match that blocked nothing
        # because the asset was not headed for Quarantine anyway.
        count_downgrades = sum(1 for a in assets if a.exemption_downgrade_applied)

        for asset in assets:
            # A1 SCOPE GATE: not AD-managed Windows, so no AD group action is
            # possible and this host can never be quarantined - listing it as
            # "pending approval" asks a reviewer to authorize something that
            # cannot happen. This loop reads vuln.lifecycle_phase, which is
            # computed per (host, plugin) BEFORE the asset-level gate runs, so
            # without this check a router, switch or Linux host still surfaced
            # here with its vulns in QUARANTINE phase - and a bulk approval
            # then wrote permanent ApprovalStore records for it that nothing
            # ever cleans up (cleanup only fires on a successful AD removal,
            # which never happens for a host that was never added).
            if not asset.in_scope:
                count_out_of_scope += 1
                reason = asset.scope_exclusion_reason or "Unknown"
                out_of_scope_by_reason[reason] = out_of_scope_by_reason.get(reason, 0) + 1
                logger.debug("Snapshot: %s -> out of scope (%s), not listed", asset.dns_name, reason)
                continue

            # Skip assets with no actionable vulnerabilities
            # We only care if they have vulns in QUARANTINE or PRE_QUARANTINE phase
            # (COMPLIANT means they are safe or ignored)

            # We need to look at specific vulnerabilities to see if they are approved
            # Asset-level lifecycle_phase is already calculated by EligibilityEngine,
            # but that reflects CURRENT state (likely Pre-Q if unapproved).
            # We want to see if there are Unapproved vulns that drive Q/PreQ.

            eligible_vulns = []
            approved_vulns = []
            # Vulns the X1 mass-action cap suppressed this run. Kept separate
            # from eligible_vulns rather than merged in: X1 is scoped to one
            # plugin, not the whole host, so a host that ALSO has a genuinely
            # different, unrelated, unapproved overdue vuln must still put
            # that one in front of an authorizer - merging the two lists would
            # let an unrelated capped plugin silently exempt it too.
            capped_vulns = []

            for vuln in asset.vulnerabilities:
                # QUARANTINE DRIVERS ONLY. The snapshot is the list handed to an
                # authorizer, and flipping approve_pending is a blanket yes to
                # everything on it - so membership has to mean one thing: this
                # finding has actually reached Quarantine and the only thing left
                # is a human signature.
                #
                # A PRE_QUARANTINE vuln is deliberately NOT a driver. Listing one
                # meant a Critical at day 8 (min=7, quarantine_days=15) was put in
                # front of an authorizer, promoted into a permanent
                # (dns_name, plugin_id) approval, and then auto-quarantined on
                # day 15 with no second look - a device reaching Quarantine
                # without ever having been shown as a Quarantine candidate. The
                # aging population is still visible, in counts below and in the
                # risk-exposure export (lifecycle_phase / days_until_quarantine);
                # it is just not an approval question yet.
                #
                # A vuln the X1 mass-action cap suppressed this run (is_q_eligible
                # revoked, suppression_reason==Mass-Action Safety Cap) is the one
                # exception: it IS still listed, in the "exempted" bucket below,
                # tagged "Max Systems Per Plugin" - never promoted, since a
                # reviewer approving it would authorize a Quarantine the cap
                # already blocked.
                is_capped = vuln.suppression_reason == SUPPRESSION_SAFETY_CAP
                if not (vuln.lifecycle_phase == LifecyclePhase.QUARANTINE and (vuln.is_q_eligible or is_capped)):
                    continue
                if is_capped:
                    capped_vulns.append(vuln)
                elif vuln.is_approved:
                    approved_vulns.append(vuln)
                else:
                    eligible_vulns.append(vuln)

            # Nothing overdue on this host: count it if it is aging, then skip.
            if not eligible_vulns and not approved_vulns and not capped_vulns:
                if any(v.lifecycle_phase == LifecyclePhase.PRE_QUARANTINE
                       for v in asset.vulnerabilities):
                    count_aging += 1
                continue

            # Construct display record
            def make_record(v_list):
                 return {
                    "dns_name": asset.dns_name,
                    "uuid": asset.uuid,
                    "is_vip": asset.is_vip,
                    "os": asset.ad_operating_system or "",
                    # Tenable's own scan-detected OS (diagnostic only - see
                    # AssetRecord.tenable_operating_system). Most useful when
                    # "os" above is empty and scope_exclusion_reason is "Unknown
                    # OS"/"Non-Windows OS": lets a reviewer tell a genuinely
                    # unclassifiable device apart from an AD data-quality
                    # problem on a host Tenable already fingerprinted as
                    # Windows, without a separate trip to the Tenable console.
                    "tenable_os": asset.tenable_operating_system or "",
                    # Whether this host's identity came from the virtual-host
                    # rule rather than Tenable's UUID (diagnostic only - see
                    # AssetRecord.is_virtual). Worth a reviewer's attention
                    # here because a virtual desktop and the physical host it
                    # is named after are easy to confuse on a list where every
                    # other field looks alike.
                    "is_virtual": asset.is_virtual,
                    # Scope and classification, so a reviewer can tell what a
                    # record actually IS without cross-referencing the export.
                    # lifecycle_phase is this run's final asset-level outcome -
                    # note it is NOT the same as the per-vuln "phase" values in
                    # "vulnerabilities" below, which are pre-approval and
                    # pre-exemption. asset_type is "server"/"workstation", or
                    # "unknown" when AD reports no operatingSystem.
                    "lifecycle_phase": asset.lifecycle_phase.value,
                    # Read off the record rather than re-derived from the two
                    # booleans - classify_type() is the single place that
                    # decides this (see AssetRecord.asset_type).
                    "asset_type": asset.asset_type,
                    # WHY the asset is in the lifecycle_phase above, naming the
                    # finding that drove it with its first-seen date and age.
                    # pre_quarantine_reason below is the countable category;
                    # this is the readable answer, and unlike that field it is
                    # populated for Quarantine and Compliant records too.
                    #
                    # Deliberately NOT carrying is_online / ad_current_groups:
                    # the snapshot is generated in Phase 4 and those are not
                    # observed until Phase 6, so they would be nothing but
                    # their defaults here. They are in the export instead.
                    "phase_reason": asset.phase_reason,
                    "in_scope": asset.in_scope,
                    # "" when in AD; otherwise why the host is out of ARMOR's
                    # remit. Empty ad_distinguished_name is itself the "not in
                    # AD" signal, and is carried so it can be seen directly.
                    "scope_exclusion_reason": asset.scope_exclusion_reason,
                    "ad_distinguished_name": asset.ad_distinguished_name or "",
                    "is_q_eligible": asset.is_q_eligible,
                    # Distinguishes "still aging through Pre-Q, nothing to do yet",
                    # "fully overdue for Quarantine, blocked only on a missing approval",
                    # and "would have reached Quarantine, downgraded by exemption_categories" -
                    # see EligibilityEngine's A2/A3 stages. "" for already-approved records.
                    "pre_quarantine_reason": asset.pre_quarantine_reason,
                    "exemption_categories": asset.exemption_categories,
                    "exemption_downgrade_applied": asset.exemption_downgrade_applied,
                    # True only on pending_approval records. Present on every
                    # record so a reviewer scanning the file can filter for the
                    # actionable list without knowing which bucket they are in.
                    "in_snapshot": asset.in_snapshot,
                    "vulnerabilities": [
                        {
                            "plugin_id": v.plugin_id,
                            "plugin_name": v.plugin_name,
                            "severity": v.severity.value,
                            "phase": v.lifecycle_phase.name,
                            "days_until_quarantine": v.days_until_quarantine,
                            "age": v.age_in_days,
                            "first_seen": (
                                v.first_seen.isoformat() if v.first_seen else ""
                            ),
                            "last_seen": v.last_seen.isoformat() if v.last_seen else "",
                            "is_approved": v.is_approved,
                            "suppression_reason": v.suppression_reason,
                            # Triage aids for the authorizer, not inputs to any
                            # decision - promote_to_approvals never reads them.
                            # `severity` alone is Tenable's four-way bin, so a
                            # list of twenty Criticals is undifferentiated;
                            # these are the numbers that rank WITHIN a bin (VPR
                            # being Tenable's exploitability-weighted re-score,
                            # which is the question a reviewer is actually
                            # asking). Deliberately just these three - the full
                            # enrichment set is already in the export under the
                            # same (dns_name, plugin_id) identity, and this file
                            # is read-modify-written every run.
                            "risk_factor": v.risk_factor,
                            "cvssv3_base_score": v.cvssv3_base_score,
                            "vpr_score": v.vpr_score,
                        }
                        for v in v_list
                    ]
                }

            count_overdue_in_scope += 1
            buckets_before = len(asset.snapshot_buckets)

            # 1. Handle Already Approved. Built LAST among this asset's records
            # even though it is appended first, because make_record() copies
            # asset.in_snapshot - which the pending_approval branch below is
            # what sets. Deferring the copy keeps every record of one asset
            # agreeing about it; building it here used to stamp
            # "in_snapshot": false on the approved record of an asset that then
            # landed in pending_approval too, contradicting the promise that
            # the key is present on every record so it can be filtered on.
            approved_record = None
            if approved_vulns:
                approved_record = make_record(approved_vulns)
                snapshot["status"]["approved"].append(approved_record)
                asset.snapshot_buckets.append("approved")
                count_approved += 1

            # 2. Handle Pending / Exempt. An asset contributes AT MOST ONE
            # record to each bucket: count_exempt and count_pending count
            # ASSETS, and exempt_by_category counts each category once per
            # host, so a second append here silently inflates all three.
            #
            # HOST-WIDE shields only (OU/Min-Age/VIP). is_vip / is_excluded are
            # checked as a fallback purely defensively: exemption_categories is
            # authoritative and is populated for every match now, but is_vip is
            # set back in Phase 2 independently of the engine, and a VIP must
            # never reach an authorizer's list because some path skipped A3.
            #
            # EXEMPTION_SAFETY_CAP is deliberately excluded from this list:
            # unlike the other three it is scoped to the capped plugin, so it
            # must not route a genuinely different, non-capped vuln on the same
            # host to "exempted" - those stay an approval question.
            host_wide_tags = [
                c for c in asset.exemption_categories
                if c != EligibilityEngine.EXEMPTION_SAFETY_CAP
            ] or (
                ["VIP (Uncategorized)"] if asset.is_vip
                else ["Excluded (Uncategorized)"] if asset.is_excluded
                else []
            )

            if host_wide_tags:
                # Overdue, but a PROTECTIVE exemption shields the WHOLE host
                # from full Quarantine - capped vulns included, since the
                # shield covers everything this asset carries. Listed so a
                # reviewer can see "these WOULD have been quarantined but for
                # X" - never promoted, because approving one authorizes an
                # action that A3 will refuse to perform anyway, leaving a
                # permanent approval record that nothing ever cleans up.
                #
                # ALREADY-APPROVED drivers are included deliberately, so a
                # shielded host is listed here even when every driver is
                # approved (it also keeps its "approved" record - one asset,
                # one record per bucket, two buckets). The shield outranks the
                # approval: while it matches, A3 downgrades the asset and that
                # approval can never be consumed. Listing such a host under
                # "approved" alone reads as "this will be quarantined" when it
                # will not, and hides it from a reviewer scanning exempted for
                # VIPs - precisely the host where the exemption is doing the
                # most work.
                exempt_vulns = approved_vulns + eligible_vulns + capped_vulns
                if exempt_vulns:
                    record = make_record(exempt_vulns)
                    # exemption_reason is populated for every match now that A3
                    # matching is unconditional, so the vip_reason fallback only
                    # applies if the detail string is somehow empty. The cap is
                    # appended rather than derived from it: the engine records
                    # X1 on exemption_categories only, never exemption_reason.
                    reason = (
                        asset.exemption_reason
                        or asset.vip_reason
                        or ("VIP" if asset.is_vip else "Excluded")
                    )
                    if capped_vulns:
                        reason = f"{reason}; {EligibilityEngine.EXEMPTION_SAFETY_CAP}"
                    record["reason"] = reason
                    snapshot["status"]["exempted"].append(record)
                    asset.snapshot_buckets.append("exempted")
                    count_exempt += 1
                    tallied = list(host_wide_tags)
                    if capped_vulns:
                        tallied.append(EligibilityEngine.EXEMPTION_SAFETY_CAP)
                    for category in tallied:
                        exempt_by_category[category] = exempt_by_category.get(category, 0) + 1
                    logger.debug("Snapshot: %s -> exempted (%s)", asset.dns_name, record['reason'])
            else:
                # No host-wide shield. The two groups are answerable
                # separately, and land in DIFFERENT buckets - one record each,
                # so neither count double-counts this asset.
                if eligible_vulns:
                    # THE AUTHORIZER'S LIST. Every asset here is in scope, has at
                    # least one vulnerability that has actually reached
                    # Quarantine and is still eligible, and matches no exemption.
                    # The only thing standing between it and Quarantine is a
                    # human signature - which is exactly what approve_pending
                    # supplies.
                    record = make_record(eligible_vulns)
                    snapshot["status"]["pending_approval"].append(record)
                    asset.snapshot_buckets.append("pending_approval")
                    # Stamped here rather than derived a second time in the
                    # engine: this branch IS the definition of in_snapshot, and
                    # two independent derivations of the same predicate is the
                    # bug this whole change exists to remove.
                    asset.in_snapshot = True
                    record["in_snapshot"] = True
                    for vuln in eligible_vulns:
                        vuln.in_snapshot = True
                    count_pending += 1
                    logger.debug("Snapshot: %s -> pending_approval (%d overdue driver(s))", asset.dns_name, len(eligible_vulns))

                if capped_vulns:
                    # X1 alone: only the capped plugin's findings are shielded.
                    record = make_record(capped_vulns)
                    record["reason"] = EligibilityEngine.EXEMPTION_SAFETY_CAP
                    snapshot["status"]["exempted"].append(record)
                    asset.snapshot_buckets.append("exempted")
                    count_exempt += 1
                    exempt_by_category[EligibilityEngine.EXEMPTION_SAFETY_CAP] = (
                        exempt_by_category.get(EligibilityEngine.EXEMPTION_SAFETY_CAP, 0) + 1
                    )
                    logger.debug("Snapshot: %s -> exempted (%s, %d capped vuln(s))", asset.dns_name, record["reason"], len(capped_vulns))

            # in_snapshot is only known once the pending_approval branch above
            # has run, so the approved record - appended before it - gets its
            # copy corrected here rather than shipping a stale false.
            if approved_record is not None:
                approved_record["in_snapshot"] = asset.in_snapshot

            if len(asset.snapshot_buckets) > buckets_before:
                count_snapshot_assets += 1

            if approved_vulns:
                logger.debug("Snapshot: %s -> approved (%d vuln(s))", asset.dns_name, len(approved_vulns))

        snapshot["counts"] = {
            "total_assets": len(assets),
            "vuln_q_eligible": vuln_q_eligible_count,
            "asset_q_eligible": asset_q_eligible_count,
            "vuln_q_eligible_in_scope": vuln_q_eligible_in_scope,
            "asset_q_eligible_in_scope": asset_q_eligible_in_scope,
            "out_of_scope": count_out_of_scope,
            "out_of_scope_by_reason": out_of_scope_by_reason,
            # in_snapshot is the authorizer-facing number and is identical to
            # pending_approval by construction - both names are kept because the
            # export field is called in_snapshot and the bucket is called
            # pending_approval, and a reader should not have to know they are
            # the same thing.
            "in_snapshot": count_pending,
            "pending_approval": count_pending,
            # See count_snapshot_assets / count_overdue_in_scope above. These
            # two are what make the queue reconcilable: the three bucket counts
            # can sum higher than snapshot_assets by design, and overdue_in_scope
            # is the independent total they must cover.
            "snapshot_assets": count_snapshot_assets,
            "overdue_in_scope": count_overdue_in_scope,
            "aging": count_aging,
            "exempted": count_exempt,
            "exempted_by_category": exempt_by_category,
            "exemption_downgrades_applied": count_downgrades,
            "approved": count_approved,
        }

        logger.info(
            "Snapshot generated: %d Vuln-Eligible / %d Asset-Eligible (in scope: %d / %d); "
            "%d Out of Scope %s; %d IN SNAPSHOT (pending approval), %d Aging (not listed), "
            "%d Exempt %s (%d downgrade(s) applied), %d Approved",
            vuln_q_eligible_count, asset_q_eligible_count, vuln_q_eligible_in_scope,
            asset_q_eligible_in_scope, count_out_of_scope, out_of_scope_by_reason,
            count_pending, count_aging, count_exempt, exempt_by_category,
            count_downgrades, count_approved,
            extra={"snapshot_counts": snapshot["counts"]},
        )
        return snapshot

    def save_snapshot(self, snapshot_data: Dict[str, Any]) -> None:
        """Save snapshot into the merged state file's 'snapshot' section."""
        try:
            self.state_file.save_section("snapshot", snapshot_data)
            logger.info(f"Snapshot saved to {self.state_file.path}")
        except Exception as e:
            logger.error(f"Failed to save snapshot: {e}", exc_info=True)
            raise

    def load_snapshot(self) -> Optional[Dict[str, Any]]:
        """Load the latest snapshot from the merged state file."""
        data = self.state_file.load()
        snapshot = data.get("snapshot")
        if not snapshot:
            return None
        return snapshot

    def remove_all_for_host(self, dns_name: str) -> bool:
        """
        Remove every persisted snapshot entry for a host, regardless of plugin_id.
        Used when a host is released from Quarantine or Pre-Quarantine. Returns
        True if anything was removed.
        """
        return self.remove_all_for_hosts([dns_name]) > 0

    def remove_all_for_hosts(self, dns_names: List[str]) -> int:
        """
        Batch version of remove_all_for_host(): loads the snapshot once, purges
        every given host from all three buckets, and saves once - instead of a
        full read-modify-write of the merged state file per host. Phase 6 can
        release many hosts in a single run, and remove_all_for_host's own
        load+save per call turns that into N full JSON parse/serialize cycles
        of a document sized by total pending/exempted/approved assets, not by N.

        Matches on short_name(), not the exact stored dns_name string - see
        ApprovalStore.remove_all_for_host for why: a snapshot record was written
        under whatever dns_name Tenable reported that run, which isn't a
        consistent format even for the same host across runs, while a released
        ghost host's dns_name is resolved fresh from AD (or falls back to a bare
        short name). Exact-string matching would silently strand that host's
        rows in the snapshot forever.

        Returns the number of hosts that had at least one entry removed.
        """
        targets = {short_name(d) for d in dns_names if d}
        if not targets:
            return 0

        snapshot = self.load_snapshot()
        if not snapshot:
            return 0

        removed_hosts = set()
        status = snapshot.get("status", {})
        for bucket_name in ("pending_approval", "exempted", "approved"):
            bucket = status.get(bucket_name, [])
            new_bucket = []
            for record in bucket:
                name = record.get("dns_name", "")
                if short_name(name) in targets:
                    removed_hosts.add(name.lower())
                    logger.debug(f"Snapshot GC: removed {name} from '{bucket_name}' bucket")
                else:
                    new_bucket.append(record)
            status[bucket_name] = new_bucket

        if removed_hosts:
            snapshot["status"] = status
            self.state_file.save_section("snapshot", snapshot)
            logger.info(f"GC: removed all entries for {len(removed_hosts)} host(s) from persisted snapshot")

        return len(removed_hosts)

    def promote_to_approvals(self, approval_store: ApprovalStore) -> int:
        """
        Promote the pending_approval bucket of the persisted snapshot into the
        permanent approval store. Returns the number of new approvals added.

        pending_approval ONLY - never exempted. Approving an exempted host
        authorizes a Quarantine that the A3 protective downgrade will refuse to
        carry out, so the record can never be consumed and never be cleaned up
        (release GC only fires on a successful AD removal, which never happens
        for a host that was never added). It also misrepresents what the
        authorizer agreed to.

        Because a pending_approval record now lists only vulnerabilities that
        have actually reached Quarantine, the per-vuln fan-out below writes
        exactly the (asset, vulnerability) pairs that were on the list the
        authorizer saw - nothing that was merely aging toward it.
        """
        snapshot = self.load_snapshot()
        if not snapshot:
            logger.warning("No snapshot found to promote.")
            return 0

        status = snapshot.get("status", {})
        items_to_approve = status.get("pending_approval", [])
        skipped_exempt = len(status.get("exempted", []))
        if skipped_exempt:
            logger.info(
                "Bulk approval: skipping %d exempted asset(s) - a protective exemption "
                "blocks Quarantine regardless of approval, so approving them would only "
                "write approval records that can never be used.",
                skipped_exempt,
            )

        snapshot_timestamp = snapshot.get("timestamp", "")
        new_approvals_count = 0
        skipped_not_overdue = 0
        timestamp = datetime.now(timezone.utc)
        approver_id = "Configuration_Auto_Approve"

        for item in items_to_approve:
            dns_name = item["dns_name"]

            for vuln in item["vulnerabilities"]:
                plugin_id = vuln["plugin_id"]
                severity = vuln["severity"]

                # Defence in depth against a snapshot written by an older build
                # (or hand-edited): only a finding recorded at Quarantine phase
                # is an approvable thing. Anything else would be pre-approving a
                # vuln that is still aging.
                if vuln.get("phase") != LifecyclePhase.QUARANTINE.name:
                    skipped_not_overdue += 1
                    logger.warning(
                        "Bulk approval: skipping %s:%s - snapshot records it at phase %s, "
                        "not %s. Only a finding that has actually reached Quarantine can "
                        "be approved for one.",
                        dns_name, plugin_id, vuln.get("phase"), LifecyclePhase.QUARANTINE.name,
                    )
                    continue

                # Check if already approved to avoid churn/logs
                if not approval_store.is_approved(dns_name, plugin_id):
                    approval = Approval(
                        dns_name=dns_name,
                        plugin_id=plugin_id,
                        approved_at=timestamp,
                        approved_by=approver_id,
                        severity=severity,
                        uuid_at_approval=item.get("uuid", ""),
                        approved_phase=LifecyclePhase.QUARANTINE.value,
                        approved_from_snapshot=snapshot_timestamp,
                    )
                    approval_store.add_approval(approval)
                    new_approvals_count += 1
                    logger.debug("Promoted approval: %s:%s (severity=%s)", dns_name, plugin_id, severity)

        if skipped_not_overdue:
            logger.warning(
                "Bulk approval: skipped %d snapshot vuln(s) not recorded at Quarantine phase.",
                skipped_not_overdue,
            )

        if new_approvals_count > 0:
            approval_store.save()
            logger.info(f"Promoted {new_approvals_count} approvals to permanent store.")
        else:
            logger.info("No new items to approve in snapshot.")

        return new_approvals_count
