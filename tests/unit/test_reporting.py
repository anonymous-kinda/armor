"""
Unit tests for ExecutionReport's action-outcome counts.

record_action() files executed changes, failures, and offline skips into one
list, so len(report.actions) is "attempted", not "taken" - reporting it as the
latter made a run where every AD write failed read exactly like a clean one.
"""
from datetime import datetime, timedelta, timezone

from src.core.eligibility_engine import (
    EligibilityEngine,
    SUPPRESSION_ETP,
    SUPPRESSION_GLOBAL_PLUGIN,
    SUPPRESSION_SAFETY_CAP,
)
from src.core.reporting import ExecutionReport, DROP_NO_IDENTIFIER, DROP_PARSE_FAILURE
from src.models.asset_record import AssetRecord
from src.models.enums import LifecyclePhase, Severity
from src.models.vuln_record import VulnRecord


def _report_with_mixed_outcomes():
    report = ExecutionReport("CON")
    report.record_action("host1", "ADD", "Q_GRP", "Executed")
    report.record_action("host2", "REMOVE", "Q_GRP", "Executed")
    report.record_action("host3", "FAILED", "Q_GRP", "AD Operation Unsuccessful")
    report.record_action("host4", "SKIP_OFFLINE", "Q_GRP", "System Offline")
    return report


class TestActionCounts:
    def test_counts_are_separated_by_outcome(self):
        report = _report_with_mixed_outcomes()

        assert len(report.actions) == 4          # attempted
        assert report.executed_action_count == 2
        assert report.failed_action_count == 1
        assert report.skipped_offline_count == 1

    def test_empty_report(self):
        report = ExecutionReport("CON")

        assert report.executed_action_count == 0
        assert report.failed_action_count == 0
        assert report.skipped_offline_count == 0

    def test_summary_breaks_out_every_outcome(self):
        summary = _report_with_mixed_outcomes().generate_summary()

        assert "Actions Attempted: 4" in summary
        assert "Executed: 2" in summary
        assert "Failed: 1" in summary
        assert "Skipped (Offline): 1" in summary


def test_scope_exclusions_are_tallied_and_summarized():
    """A1-gated assets appear in none of the quarantine/pre-quarantine lists,
    so without an explicit tally a region whose AD lookups are silently failing
    reads exactly like a region that is genuinely clean."""
    report = ExecutionReport("CON")

    report.record_scope_exclusion("Not in AD")
    report.record_scope_exclusion("Not in AD")
    report.record_scope_exclusion("Unknown OS")
    report.record_scope_exclusion("")  # defensive: never silently dropped

    assert report.scope_exclusion_counts == {"Not in AD": 2, "Unknown OS": 1, "Unspecified": 1}
    assert report.out_of_scope_count == 4

    summary = report.generate_summary()
    assert "Out of Scope (A1 Scope Gate): 4" in summary
    assert "[Out of Scope Breakdown]" in summary
    assert "Not in AD" in summary


def test_scope_exclusion_section_omitted_when_everything_in_scope():
    report = ExecutionReport("CON")
    assert report.out_of_scope_count == 0
    assert "[Out of Scope Breakdown]" not in report.generate_summary()


def test_short_name_collisions_are_tallied_and_summarized():
    """Pipeline._build_reconciliation_inputs resolves a collision silently at
    the data-structure level; the report is what makes it visible to a human -
    without it, a stale duplicate Tenable record quietly losing to a live
    Quarantine target for the same host leaves no trace anywhere."""
    report = ExecutionReport("CON")

    report.record_short_name_collision("host1", ["host1.old.corp", "host1.new.corp"], "host1.new.corp")

    assert len(report.short_name_collisions) == 1
    entry = report.short_name_collisions[0]
    assert entry["short_name"] == "host1"
    assert entry["winner_dns_name"] == "host1.new.corp"
    assert "host1.old.corp" in entry["dns_names"]

    summary = report.generate_summary()
    assert "Short-Name Collisions: 1" in summary
    assert "[Short-Name Collisions]" in summary
    assert "host1.new.corp" in summary


def test_short_name_collision_section_omitted_when_none_found():
    report = ExecutionReport("CON")
    assert report.short_name_collisions == []
    assert "[Short-Name Collisions]" not in report.generate_summary()


class TestTimestampDisplayOffset:
    """ExecutionReport.timestamp is stored as UTC; display_utc_offset_hours only
    shifts how it's rendered in generate_summary() - it must never affect what's
    stored, since nothing else (logs, audit, snapshots) reads this field."""

    def test_default_offset_renders_utc(self):
        report = ExecutionReport("CON")
        assert report.timestamp.tzinfo is not None

        summary = report.generate_summary()
        expected = report.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        assert f"Timestamp: {expected} (UTC+0)" in summary

    def test_negative_offset_shifts_display_only(self):
        report = ExecutionReport("CON", display_utc_offset_hours=-10)

        summary = report.generate_summary()
        shifted = report.timestamp - timedelta(hours=10)
        expected = shifted.strftime("%Y-%m-%d %H:%M:%S")
        assert f"Timestamp: {expected} (UTC-10)" in summary

        # The underlying timestamp itself is untouched by the display offset.
        assert report.timestamp.utcoffset().total_seconds() == 0


# ---------------------------------------------------------------------------
# Run analytics (record_asset_analytics)
# ---------------------------------------------------------------------------

def _vuln(plugin_id, phase, is_q_eligible=False, suppression_reason=""):
    vuln = VulnRecord(
        plugin_id=plugin_id,
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc) - timedelta(days=90),
        plugin_name=f"Plugin {plugin_id}",
    )
    vuln.lifecycle_phase = phase
    vuln.is_q_eligible = is_q_eligible
    vuln.suppression_reason = suppression_reason
    return vuln


def _asset(dns_name, **overrides):
    asset = AssetRecord(
        uuid=dns_name, ip_address="", dns_name=dns_name, netbios_name="", mac_address=""
    )
    for key, value in overrides.items():
        setattr(asset, key, value)
    return asset


class TestAssetAnalytics:
    def test_phase_and_type_distributions_cover_every_asset(self):
        """The quarantine_*/pre_quarantine_* lists only cover server or
        workstation assets in those two phases - a COMPLIANT asset, or one that
        classified as neither type, was previously in no count at all."""
        report = ExecutionReport("CON")

        report.record_asset_analytics(
            _asset("srv1", is_server=True, lifecycle_phase=LifecyclePhase.QUARANTINE)
        )
        report.record_asset_analytics(
            _asset("ws1", is_workstation=True, lifecycle_phase=LifecyclePhase.COMPLIANT)
        )
        # Neither is_server nor is_workstation: AD returned no operatingSystem.
        report.record_asset_analytics(
            _asset("cno1", lifecycle_phase=LifecyclePhase.COMPLIANT)
        )

        assert report.asset_phase_counts == {"Quarantine": 1, "Compliant": 2}
        assert report.asset_type_counts == {"server": 1, "workstation": 1, "unknown": 1}

    def test_vuln_phases_and_suppressions_are_tallied(self):
        report = ExecutionReport("CON")
        report.record_asset_analytics(
            _asset(
                "host1",
                is_workstation=True,
                lifecycle_phase=LifecyclePhase.COMPLIANT,
                vulnerabilities=[
                    _vuln("1", LifecyclePhase.COMPLIANT, suppression_reason=SUPPRESSION_ETP),
                    _vuln("2", LifecyclePhase.COMPLIANT, suppression_reason=SUPPRESSION_GLOBAL_PLUGIN),
                    _vuln("3", LifecyclePhase.PRE_QUARANTINE),
                ],
            )
        )

        assert report.vuln_phase_counts == {"Compliant": 2, "PreQuarantine": 1}
        assert report.vuln_suppression_counts == {
            SUPPRESSION_ETP: 1,
            SUPPRESSION_GLOBAL_PLUGIN: 1,
        }

    def test_overdue_asset_count_survives_the_safety_cap(self):
        """asset.is_q_eligible is read after apply_safety_thresholds() revokes
        it, so a capped host drops out of asset_q_eligible_count entirely. A
        vuln's lifecycle_phase is untouched by the cap, which is why the overdue
        population is derived from that instead.

        lifecycle_phase is PRE_QUARANTINE (not COMPLIANT) here because
        evaluate_asset() downgrades a safety-capped asset the same way it does
        an OU/Min-Age/VIP match - still visible, tagged exempt, never silently
        dropped to Compliant."""
        report = ExecutionReport("CON")
        capped = _asset(
            "capped1",
            is_workstation=True,
            lifecycle_phase=LifecyclePhase.PRE_QUARANTINE,
            is_q_eligible=False,  # revoked by X1
            vulnerabilities=[
                _vuln("9999", LifecyclePhase.QUARANTINE, suppression_reason=SUPPRESSION_SAFETY_CAP)
            ],
        )

        report.record_asset_analytics(capped)

        assert report.overdue_asset_count == 1
        assert report.q_eligible_blocked_counts == {"Mass-Action Safety Cap": 1}

    def test_capped_plugin_does_not_claim_credit_for_an_unrelated_blocker(self):
        """X1's tag is scoped to the plugin it capped, not the host, so it must
        not answer "what blocked this asset" when a DIFFERENT plugin is the real
        reason.

        This host has one capped plugin plus a genuinely overdue, still-eligible,
        unapproved one - approving that second plugin would quarantine it, so the
        blocker is the missing approval. Reading exemption_categories as a
        host-wide shield filed it under "Max Systems Per Plugin" instead, which
        both blamed an unrelated plugin and contradicted the engine's own
        pre_quarantine_reason. Third instance of the same host-vs-plugin scope
        confusion already fixed in _commit_phase and SnapshotManager."""
        report = ExecutionReport("CON")
        mixed = _asset(
            "mixed1",
            is_server=True,
            lifecycle_phase=LifecyclePhase.PRE_QUARANTINE,
            exemption_categories=[EligibilityEngine.EXEMPTION_SAFETY_CAP],
            pre_quarantine_reason="Unapproved Q Vuln (Fallback)",
            vulnerabilities=[
                _vuln("WIDE", LifecyclePhase.QUARANTINE, suppression_reason=SUPPRESSION_SAFETY_CAP),
                _vuln("NARROW", LifecyclePhase.QUARANTINE, is_q_eligible=True),
            ],
        )

        report.record_asset_analytics(mixed)

        assert report.q_eligible_blocked_counts == {"Unapproved Q Vuln (Fallback)": 1}

    def test_host_wide_exemption_still_outranks_a_missing_approval(self):
        """Guard for the filter above: stripping the cap tag must not also strip
        a real OU/Min-Age/VIP shield, which legitimately outranks the approval."""
        report = ExecutionReport("CON")
        shielded = _asset(
            "vip1",
            is_server=True,
            lifecycle_phase=LifecyclePhase.PRE_QUARANTINE,
            exemption_categories=["VIP Fallback", EligibilityEngine.EXEMPTION_SAFETY_CAP],
            pre_quarantine_reason="Unapproved Q Vuln (Fallback)",
            vulnerabilities=[
                _vuln("WIDE", LifecyclePhase.QUARANTINE, suppression_reason=SUPPRESSION_SAFETY_CAP),
                _vuln("NARROW", LifecyclePhase.QUARANTINE, is_q_eligible=True),
            ],
        )

        report.record_asset_analytics(shielded)

        assert report.q_eligible_blocked_counts == {"VIP Fallback": 1}

    def test_blocked_reason_is_one_per_asset_by_precedence(self):
        """A host that is both out of scope AND VIP is reported under the check
        that actually decided its fate, not under both - so the blocked counts
        sum to the number of blocked assets."""
        report = ExecutionReport("CON")

        report.record_asset_analytics(
            _asset(
                "vip-oos",
                in_scope=False,
                scope_exclusion_reason="Non-Windows OS",
                is_vip=True,
                exemption_categories=["VIP Fallback"],
                lifecycle_phase=LifecyclePhase.COMPLIANT,
                vulnerabilities=[_vuln("1001", LifecyclePhase.QUARANTINE, True)],
            )
        )
        report.record_asset_analytics(
            _asset(
                "backlog1",
                is_server=True,
                lifecycle_phase=LifecyclePhase.PRE_QUARANTINE,
                pre_quarantine_reason="Unapproved Q Vuln (Fallback)",
                vulnerabilities=[_vuln("1001", LifecyclePhase.QUARANTINE, True)],
            )
        )

        assert report.overdue_asset_count == 2
        assert sum(report.q_eligible_blocked_counts.values()) == 2
        assert report.q_eligible_blocked_counts == {
            "Out of Scope: Non-Windows OS": 1,
            "Unapproved Q Vuln (Fallback)": 1,
        }

    def test_quarantined_asset_is_overdue_but_not_blocked(self):
        report = ExecutionReport("CON")
        report.record_asset_analytics(
            _asset(
                "q1",
                is_server=True,
                lifecycle_phase=LifecyclePhase.QUARANTINE,
                vulnerabilities=[_vuln("1001", LifecyclePhase.QUARANTINE, True)],
            )
        )

        assert report.overdue_asset_count == 1
        assert report.q_eligible_blocked_counts == {}

    def test_out_of_scope_drops_count_findings_not_hosts(self):
        """scope_exclusion_counts answers "how many hosts"; this answers "how
        much exposure went with them"."""
        report = ExecutionReport("CON")
        report.record_asset_analytics(
            _asset(
                "linux1",
                in_scope=False,
                scope_exclusion_reason="Non-Windows OS",
                lifecycle_phase=LifecyclePhase.COMPLIANT,
                vulnerabilities=[
                    _vuln("1", LifecyclePhase.QUARANTINE, True),
                    _vuln("2", LifecyclePhase.PRE_QUARANTINE),
                    _vuln("3", LifecyclePhase.COMPLIANT),
                ],
            )
        )
        report.record_dropped_vulns("No Usable Identifier", 2)
        report.record_dropped_vulns("Tenable Record Parse Failure", 0)  # never a 0 entry

        assert report.dropped_vuln_counts == {
            "Out of Scope: Non-Windows OS": 3,
            "No Usable Identifier": 2,
        }
        assert report.dropped_vuln_count == 5

    def test_plugin_drivers_count_assets_once_each(self):
        report = ExecutionReport("CON")
        for host in ("h1", "h2"):
            report.record_asset_analytics(
                _asset(
                    host,
                    is_server=True,
                    lifecycle_phase=LifecyclePhase.QUARANTINE,
                    vulnerabilities=[
                        # Same plugin twice on one host still counts that host once.
                        _vuln("1001", LifecyclePhase.QUARANTINE, True),
                        _vuln("1001", LifecyclePhase.QUARANTINE, True),
                        _vuln("2002", LifecyclePhase.QUARANTINE, True),
                    ],
                )
            )

        assert report.plugin_driver_counts == {"1001": 2, "2002": 2}
        assert report.top_driver_plugins == [("1001", 2), ("2002", 2)]

    def test_summary_includes_every_analytics_section(self):
        report = ExecutionReport("CON")
        report.record_asset_analytics(
            _asset(
                "host1",
                is_server=True,
                lifecycle_phase=LifecyclePhase.PRE_QUARANTINE,
                exemption_categories=["VIP Fallback"],
                vulnerabilities=[
                    _vuln("1001", LifecyclePhase.QUARANTINE, True),
                    _vuln("2002", LifecyclePhase.COMPLIANT, suppression_reason=SUPPRESSION_ETP),
                ],
            )
        )
        summary = report.generate_summary()

        assert "Assets With an Overdue Vuln: 1" in summary
        assert "[Assets by Lifecycle Phase]" in summary
        assert "[Assets by Type]" in summary
        assert "[Vulnerabilities by Lifecycle Phase]" in summary
        assert "[Overdue Assets Not Quarantined] 1 of 1" in summary
        assert "[Vuln Suppressions (V1 ETP / V2 Never-Q / X1 Safety Cap)]" in summary
        assert "[Top Plugins Driving Overdue Assets]" in summary

    def test_analytics_sections_omitted_on_an_empty_run(self):
        summary = ExecutionReport("CON").generate_summary()

        assert "[Assets by Lifecycle Phase]" not in summary
        assert "[Overdue Assets Not Quarantined]" not in summary
        assert "[Vulns Not Actionable, by Cause]" not in summary
        assert "Vulns Not Actionable: 0" in summary


# ---------------------------------------------------------------------------
# Reconciliation identities
# ---------------------------------------------------------------------------

def _balanced_report():
    """A small run whose counters all account for each other."""
    report = ExecutionReport("CON")
    report.record_asset_analytics(
        _asset(
            "srv1",
            is_server=True,
            lifecycle_phase=LifecyclePhase.QUARANTINE,
            vulnerabilities=[_vuln("1001", LifecyclePhase.QUARANTINE, True)],
        )
    )
    report.add_to_summary_list("quarantine_server", "srv1")
    report.record_dropped_vulns(DROP_PARSE_FAILURE, 2)
    report.record_dropped_vulns(DROP_NO_IDENTIFIER, 1)
    report.record_inventory_totals(fetched=4, parsed=2, in_inventory=1, assets=1)
    # srv1 is in scope and overdue, so SnapshotManager routes it into exactly
    # one bucket - exercising the snapshot-coverage identity for real rather
    # than balancing 0 against 0.
    report.record_snapshot_counts({
        "in_snapshot": 0, "exempted": 0, "approved": 1, "aging": 0,
        "exemption_downgrades_applied": 0,
        "snapshot_assets": 1, "overdue_in_scope": 1,
    })
    # One planned action, one attempted: the ADD that quarantined srv1.
    report.planned_action_count = 1
    report.record_action("srv1", "ADD", "CON_Quarantined_SVR_Systems", "Executed")
    return report


class TestReconciliation:
    def test_a_consistent_run_balances_every_identity(self):
        report = _balanced_report()

        assert report.reconciliation_failures == []
        summary = report.generate_summary()
        assert "[Reconciliation] 10/10 balanced" in summary
        assert "MISMATCH" not in summary

    def test_a_finding_lost_between_fetch_and_inventory_is_caught(self):
        """The identity that matters most: a fetch or inventory build that
        silently drops findings produces a smaller report that is otherwise
        entirely self-consistent."""
        report = _balanced_report()
        # One finding vanished with nothing recording why.
        report.record_inventory_totals(fetched=4, parsed=2, in_inventory=0, assets=1)

        # Breaks two identities, not one - the loss shows up both at the point
        # it happened and downstream, which is what localizes it.
        labels = [label for label, _, _ in report.reconciliation_failures]
        assert "Findings reached inventory" in labels
        assert "Findings have a phase" in labels
        assert "*** MISMATCH - a counter is wrong ***" in report.generate_summary()

    def test_an_uncounted_asset_is_caught(self):
        report = _balanced_report()
        report.record_inventory_totals(fetched=4, parsed=2, in_inventory=1, assets=2)

        labels = [label for label, _, _ in report.reconciliation_failures]
        assert "Assets have a phase" in labels
        assert "Assets have a type" in labels

    def test_an_unclassifiable_asset_reaching_quarantine_is_caught(self):
        """A1 gates out every host with no AD operatingSystem, so a Quarantine
        asset is always server or workstation - one that is neither means the
        scope gate let something through into a real AD group."""
        report = ExecutionReport("CON")
        report.record_asset_analytics(
            _asset(
                "mystery1",  # neither is_server nor is_workstation
                lifecycle_phase=LifecyclePhase.QUARANTINE,
                vulnerabilities=[_vuln("1001", LifecyclePhase.QUARANTINE, True)],
            )
        )
        report.record_inventory_totals(fetched=1, parsed=1, in_inventory=1, assets=1)

        labels = [label for label, _, _ in report.reconciliation_failures]
        assert "Quarantine lists match phase count" in labels

    def test_pre_inventory_drops_are_not_summed_with_scope_gated_findings(self):
        """The two populations are different - a scope-gated finding IS in the
        inventory and counted by phase, a parse failure never existed - so
        mixing them into the input identity would make a clean run look broken."""
        report = ExecutionReport("CON")
        report.record_asset_analytics(
            _asset(
                "linux1",
                in_scope=False,
                scope_exclusion_reason="Non-Windows OS",
                lifecycle_phase=LifecyclePhase.COMPLIANT,
                vulnerabilities=[_vuln("1", LifecyclePhase.COMPLIANT)],
            )
        )
        report.record_scope_exclusion("Non-Windows OS")
        report.record_inventory_totals(fetched=1, parsed=1, in_inventory=1, assets=1)

        # dropped_vuln_count includes the scope-gated finding...
        assert report.dropped_vuln_count == 1
        # ...but the input identities still balance, because it was in the inventory.
        assert report.reconciliation_failures == []


def test_exemption_outranks_missing_approval_in_the_blocked_view():
    """A3 matching is unconditional, so an overdue, unapproved, VIP host carries
    BOTH a pre_quarantine_reason of "Unapproved Q Vuln (Fallback)" and a VIP
    category. The blocked view deliberately reports the exemption: approving
    that host would change nothing, because A3 would downgrade it right back.
    This is why [Overdue Assets Not Quarantined] can name a different reason for
    the same host than [Pre-Quarantine Breakdown] - locked in here so it reads
    as a decision rather than a discrepancy.
    """
    report = ExecutionReport("CON")
    asset = _asset(
        "vip1",
        is_workstation=True,
        lifecycle_phase=LifecyclePhase.PRE_QUARANTINE,
        is_vip=True,
        exemption_categories=["VIP Fallback"],
        exemption_downgrade_applied=False,  # nothing was blocked - it was never approved
        pre_quarantine_reason="Unapproved Q Vuln (Fallback)",
        vulnerabilities=[_vuln("1001", LifecyclePhase.QUARANTINE, True)],
    )
    report.record_asset_analytics(asset)
    report.record_pre_quarantine_reason(asset.pre_quarantine_reason)

    assert report.q_eligible_blocked_counts == {"VIP Fallback": 1}
    assert report.pre_quarantine_breakdown == {"Unapproved Q Vuln (Fallback)": 1}
    assert "an exemption outranks a missing approval" in report.generate_summary()


def test_collapsed_duplicates_keep_the_input_identity_closed():
    """Regression: the identity omitted duplicates, so a run where Tenable
    repeated a finding reported a loss that had not happened."""
    report = ExecutionReport("CON")
    report.record_inventory_totals(
        fetched=10, parsed=10, in_inventory=6, assets=2, duplicates_collapsed=4,
    )
    report.record_asset_analytics(
        _asset("h1", is_workstation=True, lifecycle_phase=LifecyclePhase.COMPLIANT,
               vulnerabilities=[_vuln(str(i), LifecyclePhase.COMPLIANT) for i in range(6)])
    )
    report.record_asset_analytics(
        _asset("h2", is_workstation=True, lifecycle_phase=LifecyclePhase.COMPLIANT)
    )

    assert report.reconciliation_failures == []
    assert "Duplicate Findings Collapsed: 4" in report.generate_summary()


def test_an_unaccounted_duplicate_still_fails_the_identity():
    """The check must not have been loosened into always passing."""
    report = ExecutionReport("CON")
    report.record_inventory_totals(
        fetched=10, parsed=10, in_inventory=6, assets=0, duplicates_collapsed=0,
    )

    labels = [label for label, _, _ in report.reconciliation_failures]
    assert "Findings reached inventory" in labels


def test_virtual_assets_are_counted_and_summarized():
    """is_virtual drives no decision, so a per-asset count and the summary line
    are the only places it can surface at all. It is reported without --debug
    because the pattern behind it is configurable and unanchored: a mistuned
    one overwrites real Tenable UUIDs fleet-wide, and a jump in this number
    against the previous run is the first symptom."""
    report = ExecutionReport("CON")

    report.record_asset_analytics(_asset("shafvw01234.corp.local", is_virtual=True))
    report.record_asset_analytics(_asset("shafvd0007.corp.local", is_virtual=True))
    report.record_asset_analytics(_asset("physical01.corp.local"))

    assert report.virtual_asset_count == 2
    assert "Identified as Virtual: 2" in report.generate_summary()


def test_virtual_count_does_not_disturb_the_reconciliation_identities():
    """The count is descriptive only - it must not appear in, or perturb, the
    conservation identities. Adding it as one would be algebra dressed as a
    check (both sides would read the same is_virtual flags), the exact defect
    that got 'Scope exclusions accounted for' removed."""
    report = ExecutionReport("CON")
    report.record_inventory_totals(
        fetched=2, parsed=2, in_inventory=2, assets=2, duplicates_collapsed=0,
    )
    report.record_asset_analytics(_asset("shafvw01234.corp.local", is_virtual=True))
    report.record_asset_analytics(_asset("physical01.corp.local"))

    labels = [label for label, _, _ in report.reconciliation_failures]
    assert "virtual" not in " ".join(labels).lower()


class TestAlreadyAbsentAndDomainController:
    def test_already_absent_counted_within_executed(self):
        """An already-absent removal is a REMOVE that succeeded, so it stays in
        executed_action_count; already_absent_count is a subset of it."""
        report = ExecutionReport("CON")
        report.record_action("ws1", "REMOVE", "CON_PreQuarantined_WS_Systems", "Released")
        report.record_action(
            "ws2", "REMOVE", "CON_PreQuarantined_WS_Systems",
            "Already Absent", already_absent=True,
        )
        report.record_action("ws3", "ADD", "CON_Quarantined_WS_Systems", "Executed")

        assert report.executed_action_count == 3
        assert report.already_absent_count == 1
        assert [a.already_absent for a in report.actions] == [False, True, False]
        assert all(a.action_type in ("ADD", "REMOVE") for a in report.actions)

    def test_already_absent_defaults_to_false(self):
        report = ExecutionReport("CON")
        report.record_action("ws1", "REMOVE", "CON_PreQuarantined_WS_Systems", "Released")

        assert report.already_absent_count == 0

    def test_summary_shows_already_absent_line(self):
        report = ExecutionReport("CON")
        lines = report.generate_summary().splitlines()
        assert "    Already Absent (verified): 0" in lines

        report.record_action(
            "ws2", "REMOVE", "CON_PreQuarantined_WS_Systems",
            "Already Absent", already_absent=True,
        )
        lines = report.generate_summary().splitlines()
        executed_at = lines.index("  Executed: 1")
        assert lines[executed_at + 1] == "    Already Absent (verified): 1"

    def test_summary_shows_domain_controller_or_serverless(self):
        report = ExecutionReport("CON")
        assert report.domain_controller == ""
        lines = report.generate_summary().splitlines()
        assert lines[2] == "Domain Controller: (serverless)"
        assert lines[1].startswith("Timestamp:")

        report.domain_controller = "dc01.corp.example.com"
        lines = report.generate_summary().splitlines()
        assert lines[2] == "Domain Controller: dc01.corp.example.com"

    def test_planned_actions_identity_balances_with_already_absent(self):
        """already_absent records live inside len(actions), so the planned-vs-
        attempted identity is untouched by them."""
        report = _balanced_report()
        report.planned_action_count = 4  # ADD + 2 REMOVEs attempted, 1 dropped
        report.dropped_action_count = 1
        report.record_action(
            "ws2", "REMOVE", "CON_PreQuarantined_WS_Systems",
            "Already Absent", already_absent=True,
        )
        report.record_action("ws3", "REMOVE", "CON_PreQuarantined_WS_Systems", "Released")

        labels = [label for label, _, _ in report.reconciliation_failures]
        assert "Planned actions accounted for" not in labels
        assert (
            report.planned_action_count
            == len(report.actions) + report.dropped_action_count
        )
        attempted = (
            report.executed_action_count
            + report.failed_action_count
            + report.skipped_offline_count
        )
        assert attempted == len(report.actions)
