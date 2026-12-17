import logging

import pytest

from src.core.reconciler import QuarantineReconciler
from src.models.enums import LifecyclePhase

SECURITY_GROUPS = {
    "server": "CON_Quarantined_SVR_Systems",
    "workstation": "CON_Quarantined_WS_Systems",
    "pre_q_server": "CON_PreQ_SVR_Systems",
    "pre_q_workstation": "CON_PreQ_WS_Systems",
}


@pytest.fixture
def reconciler():
    return QuarantineReconciler()


def empty_ad_members():
    return {"server": set(), "workstation": set(), "pre_q_server": set(), "pre_q_workstation": set()}


def test_empty_state_produces_empty_plan(reconciler):
    plan = reconciler.reconcile({}, empty_ad_members(), SECURITY_GROUPS, set())
    assert plan.total_actions == 0


def test_quarantine_add_workstation(reconciler):
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.QUARANTINE},
        ad_members=empty_ad_members(),
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.quarantine_adds) == 1
    action = plan.quarantine_adds[0]
    assert action.dns_name == "host1"
    assert action.group_name == "CON_Quarantined_WS_Systems"
    assert action.require_online is False


def test_quarantine_add_server(reconciler):
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.QUARANTINE},
        ad_members=empty_ad_members(),
        security_groups=SECURITY_GROUPS,
        server_hosts={"host1"},
    )
    action = plan.quarantine_adds[0]
    assert action.group_name == "CON_Quarantined_SVR_Systems"


def test_quarantine_remove_when_target_no_longer_quarantine(reconciler):
    ad_members = empty_ad_members()
    ad_members["workstation"] = {"host1"}
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.COMPLIANT},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.quarantine_removals) == 1
    action = plan.quarantine_removals[0]
    assert action.group_name == "CON_Quarantined_WS_Systems"
    assert action.require_online is True


def test_pre_quarantine_removal_never_requires_online(reconciler):
    ad_members = empty_ad_members()
    ad_members["pre_q_workstation"] = {"host1"}
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.COMPLIANT},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.pre_quarantine_removals) == 1
    assert plan.pre_quarantine_removals[0].require_online is False


def test_pre_q_to_quarantine_transition(reconciler):
    """Escalation: host currently in Pre-Q, now target QUARANTINE."""
    ad_members = empty_ad_members()
    ad_members["pre_q_workstation"] = {"host1"}
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.QUARANTINE},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.pre_quarantine_removals) == 1
    assert len(plan.quarantine_adds) == 1


def test_ghost_host_release_from_quarantine_classified_as_server(reconciler):
    """
    Host fully absent from Tenable's results this run (remediated) and from
    server_hosts, but still sitting in the AD server-Quarantine group. Must be
    released, and correctly classified as a server via the AD roster itself
    rather than guessed as a workstation.
    """
    ad_members = empty_ad_members()
    ad_members["server"] = {"ghost-host"}
    plan = reconciler.reconcile(
        target_phases={},  # nothing reported by Tenable this run
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.quarantine_removals) == 1
    action = plan.quarantine_removals[0]
    assert action.dns_name == "ghost-host"
    assert action.is_server is True
    assert action.group_name == "CON_Quarantined_SVR_Systems"


def test_ghost_host_release_from_pre_quarantine(reconciler):
    """The motivating bug: a Pre-Q host (no approval record required) that gets
    fully remediated and drops out of Tenable's results must still be released."""
    ad_members = empty_ad_members()
    ad_members["pre_q_workstation"] = {"ghost-host"}
    plan = reconciler.reconcile(
        target_phases={},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.pre_quarantine_removals) == 1
    assert plan.pre_quarantine_removals[0].dns_name == "ghost-host"
    assert plan.pre_quarantine_removals[0].require_online is False


def test_fqdn_and_short_name_keys_are_reconciled(reconciler):
    """target_phases/server_hosts may be keyed by FQDN; ad_members is always short-name."""
    ad_members = empty_ad_members()
    ad_members["server"] = {"host1"}
    plan = reconciler.reconcile(
        target_phases={"host1.corp.example.com": LifecyclePhase.QUARANTINE},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts={"host1.corp.example.com"},
    )
    # Already in the server Q group and still targeted for it -> no action needed.
    assert plan.total_actions == 0


def test_ad_member_name_case_does_not_produce_a_redundant_add(reconciler):
    """Regression: ADGroupService.get_group_members() returns AD's `name`
    attribute verbatim, in whatever case the computer object was created with
    - it is NOT lowercased. target_phases/server_hosts, by contrast, are always
    lowercased via _short_name. A host already in the Quarantine group under a
    mixed-case AD name must still be recognized as already present, not
    re-issued as an ADD (which AD then rejects - already a member)."""
    ad_members = empty_ad_members()
    ad_members["workstation"] = {"WebServer01"}
    plan = reconciler.reconcile(
        target_phases={"webserver01.corp.example.com": LifecyclePhase.QUARANTINE},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert plan.total_actions == 0


def test_ad_member_name_case_does_not_block_a_real_removal(reconciler):
    """Same case-mismatch, remove side: a mixed-case AD name no longer targeted
    for Quarantine must still be recognized as a removal candidate."""
    ad_members = empty_ad_members()
    ad_members["workstation"] = {"WebServer01"}
    plan = reconciler.reconcile(
        target_phases={"webserver01.corp.example.com": LifecyclePhase.COMPLIANT},
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert len(plan.quarantine_removals) == 1
    assert plan.quarantine_removals[0].dns_name == "webserver01"


def test_no_action_group_name_is_never_blank(reconciler):
    """Regression test: every resolved action must have a real group name (the
    pasted design's original _build_action looked up 'q_server'/'q_workstation'
    keys that don't exist in ConfigProvider.get_security_groups(), silently
    producing group_name="" for every Quarantine action)."""
    ad_members = empty_ad_members()
    ad_members["server"] = {"srv1"}
    ad_members["workstation"] = {"ws1"}
    ad_members["pre_q_server"] = {"srv2"}
    ad_members["pre_q_workstation"] = {"ws2"}
    plan = reconciler.reconcile(
        target_phases={
            "srv1": LifecyclePhase.COMPLIANT,
            "ws1": LifecyclePhase.COMPLIANT,
            "srv2": LifecyclePhase.COMPLIANT,
            "ws2": LifecyclePhase.COMPLIANT,
            "srv3": LifecyclePhase.QUARANTINE,
            "ws3": LifecyclePhase.QUARANTINE,
            "srv4": LifecyclePhase.PRE_QUARANTINE,
            "ws4": LifecyclePhase.PRE_QUARANTINE,
        },
        ad_members=ad_members,
        security_groups=SECURITY_GROUPS,
        server_hosts={"srv1", "srv2", "srv3", "srv4"},
    )
    assert plan.total_actions > 0
    for action in plan.all_actions():
        assert action.group_name != ""


# --- Roster-driven REMOVE -------------------------------------------------------
# A REMOVE must target the group(s) that actually hold the host. Aiming it at the
# group its classification implies makes AD answer 0x80072035 every run for a host
# that is filed in the other group, and strands the real membership.


def _members(**rosters):
    members = empty_ad_members()
    for key, hosts in rosters.items():
        members[key] = set(hosts)
    return members


def _removal_groups(plan):
    return [(a.group_type, a.group_name) for a in plan.all_actions() if a.action == "REMOVE"]


def test_remove_targets_roster_group_not_classification(reconciler):
    """A server filed in the PreQ WS group: the REMOVE must name the WS group."""
    plan = reconciler.reconcile(
        target_phases={"srv1": LifecyclePhase.COMPLIANT},
        ad_members=_members(pre_q_workstation={"srv1"}),
        security_groups=SECURITY_GROUPS,
        server_hosts={"srv1"},
    )
    assert len(plan.pre_quarantine_removals) == 1
    action = plan.pre_quarantine_removals[0]
    assert action.group_name == "CON_PreQ_WS_Systems"
    assert action.is_server is False
    assert action.require_online is False


def test_host_in_both_tier_groups_gets_one_remove_per_group(reconciler):
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.COMPLIANT},
        ad_members=_members(pre_q_server={"host1"}, pre_q_workstation={"host1"}),
        security_groups=SECURITY_GROUPS,
        server_hosts=set(),
    )
    assert [(a.group_name, a.is_server) for a in plan.pre_quarantine_removals] == [
        ("CON_PreQ_SVR_Systems", True),
        ("CON_PreQ_WS_Systems", False),
    ]
    assert all(a.action == "REMOVE" and a.dns_name == "host1" for a in plan.pre_quarantine_removals)


def test_cross_tier_contamination_removes_from_actual_groups(reconciler):
    """Host in Q server + PreQ WS: each REMOVE names the group that holds it, and
    only the Quarantine one is online-gated (S-02)."""
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.COMPLIANT},
        ad_members=_members(server={"host1"}, pre_q_workstation={"host1"}),
        security_groups=SECURITY_GROUPS,
        server_hosts={"host1"},
    )
    (q,) = plan.quarantine_removals
    (pre,) = plan.pre_quarantine_removals
    assert (q.group_name, q.require_online, q.is_server) == ("CON_Quarantined_SVR_Systems", True, True)
    assert (pre.group_name, pre.require_online, pre.is_server) == ("CON_PreQ_WS_Systems", False, False)


def test_shared_group_name_yields_single_remove(reconciler):
    shared = dict(SECURITY_GROUPS, pre_q_server="Shared_PreQ", pre_q_workstation="Shared_PreQ")
    plan = reconciler.reconcile(
        target_phases={"host1": LifecyclePhase.COMPLIANT},
        ad_members=_members(pre_q_server={"host1"}, pre_q_workstation={"host1"}),
        security_groups=shared,
        server_hosts=set(),
    )
    assert [a.group_name for a in plan.pre_quarantine_removals] == ["Shared_PreQ"]


def test_misfiled_host_with_unchanged_target_is_untouched(reconciler):
    """A server in the PreQ WS group whose target is still PRE_QUARANTINE: the tier
    set difference is empty, so no action (re-filing is a policy decision, not ours)."""
    plan = reconciler.reconcile(
        target_phases={"srv1": LifecyclePhase.PRE_QUARANTINE},
        ad_members=_members(pre_q_workstation={"srv1"}),
        security_groups=SECURITY_GROUPS,
        server_hosts={"srv1"},
    )
    assert plan.total_actions == 0


def test_adds_remain_classification_based(reconciler):
    plan = reconciler.reconcile(
        target_phases={
            "srv1": LifecyclePhase.QUARANTINE,
            "ws1": LifecyclePhase.QUARANTINE,
            "srv2": LifecyclePhase.PRE_QUARANTINE,
            "ws2": LifecyclePhase.PRE_QUARANTINE,
        },
        ad_members=empty_ad_members(),
        security_groups=SECURITY_GROUPS,
        server_hosts={"srv1", "srv2"},
    )
    assert {a.dns_name: a.group_name for a in plan.quarantine_adds} == {
        "srv1": "CON_Quarantined_SVR_Systems",
        "ws1": "CON_Quarantined_WS_Systems",
    }
    assert {a.dns_name: a.group_name for a in plan.pre_quarantine_adds} == {
        "srv2": "CON_PreQ_SVR_Systems",
        "ws2": "CON_PreQ_WS_Systems",
    }


def test_both_groups_warning_structured(reconciler, caplog):
    with caplog.at_level(logging.WARNING, logger="src.core.reconciler"):
        reconciler.reconcile(
            target_phases={"host1": LifecyclePhase.COMPLIANT},
            ad_members=_members(pre_q_server={"host1"}, pre_q_workstation={"host1"}),
            security_groups=SECURITY_GROUPS,
            server_hosts=set(),
        )
    records = [r for r in caplog.records if r.getMessage() == "Host is a member of both groups of one tier"]
    assert len(records) == 1
    record = records[0]
    assert record.levelno == logging.WARNING
    assert record.host == "host1"
    assert record.group_type == "PRE_QUARANTINE"
    assert record.groups == ["CON_PreQ_SVR_Systems", "CON_PreQ_WS_Systems"]
