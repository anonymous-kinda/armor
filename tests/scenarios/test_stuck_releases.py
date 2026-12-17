"""
Scenario suite: why hosts are not released from quarantine.

Each test builds a small fake world (Active Directory behind the COM layer,
Tenable.sc behind pyTenable), runs the real pipeline once, and asserts what a
correct run must do. Run it on the unmodified production base to see which fail
(red), and on the hardened branch to see which are fixed (green):

    python3 -m pytest tests/scenarios -m scenario -p no:cacheprovider

Naming: tests tagged [control] must pass everywhere. They show the fake is not
rigged, and that a "fix" has not just made every failure look like success.
"""
import pytest

from tests.scenarios import harness
from tests.scenarios.harness import GROUPS, finding, new_domain, run

pytestmark = pytest.mark.scenario

APPROVED_PLUGIN = 10001
YOUNG = 2          # days old: below the Critical minimum (7), so not a finding that holds a host
OVERDUE = 40       # days old: past the Critical quarantine age (15)


# ---------------------------------------------------------------------------
# 1. Domain controllers: the roster is read on one DC, the remove lands on another
# ---------------------------------------------------------------------------

def _released_host_world(policy="split"):
    """A remediated host (no findings left) that AD still lists on the read DC only."""
    domain = new_domain(policy)
    domain.add_computer("rel01")
    domain.put_member("ENT_Quarantined_WS_Systems", "rel01")
    # The write DC already processed the release; the read DC has not heard yet.
    domain.drop_member("ENT_Quarantined_WS_Systems", "rel01", on=[domain.write_dc], replicate_later=True)
    return domain


def test_control_one_domain_controller_release_works(tmp_path, monkeypatch):
    """[control] With every call landing on one DC, today's code releases the host."""
    domain = _released_host_world(policy="sticky")
    domain.put_member("ENT_Quarantined_WS_Systems", "rel01")   # all DCs agree
    domain.dcs[domain.write_dc].pending.clear()
    out = run(tmp_path, monkeypatch, domain, approved=[("rel01.corp.example.com", APPROVED_PLUGIN)])
    assert out.success, out.reason()
    assert not out.in_any_quarantine_group("rel01")


def test_release_when_roster_is_read_on_a_lagging_dc(tmp_path, monkeypatch):
    """The roster (read DC) lists the host; the write DC no longer has it, so the
    remove is refused with 0x80072035. A correct run must not end failed and must
    leave the host in no quarantine group once replication catches up. (The last
    check cannot fail by itself, replication converges; the refused-write and
    success checks are the real ones.)"""
    domain = _released_host_world()
    out = run(tmp_path, monkeypatch, domain, approved=[("rel01.corp.example.com", APPROVED_PLUGIN)])
    domain.replicate()
    failed = [w for w in domain.writes("remove") if not w["ok"]]
    assert not failed, f"{len(failed)} remove(s) refused by a DC that did not hold the member: {failed}"
    assert out.success, out.reason()
    assert not out.in_any_quarantine_group("rel01")


def test_every_ad_call_of_a_run_goes_to_one_domain_controller(tmp_path, monkeypatch):
    """Roster reads, binds and writes of one run must all land on the same DC."""
    domain = _released_host_world()
    out = run(tmp_path, monkeypatch, domain, approved=[("rel01.corp.example.com", APPROVED_PLUGIN)])
    assert any(e.get("roster") for e in domain.events), "precondition: the run never read a roster"
    touched = {e["dc"] for e in domain.events if e["kind"] in ("search", "write") or
               (e["kind"] == "bind" and e["path"] != "RootDSE")}
    assert len(touched) == 1, f"one run used {len(touched)} domain controllers: {sorted(touched)}"
    assert out.success, out.reason()


# ---------------------------------------------------------------------------
# 2. A failed remove must look like what it is
# ---------------------------------------------------------------------------

def test_remove_of_a_member_already_gone_is_a_success(tmp_path, monkeypatch):
    """Someone else removes the host between the roster read and our write. The
    directory is then in the state we wanted; the run must not report failure,
    and the release bookkeeping (approvals) must be cleared."""
    domain = new_domain("sticky")
    domain.add_computer("gone01")
    domain.put_member("ENT_Quarantined_WS_Systems", "gone01")
    domain.after_roster_read = (
        "ENT_Quarantined_WS_Systems", lambda d: d.drop_member("ENT_Quarantined_WS_Systems", "gone01"))
    out = run(tmp_path, monkeypatch, domain, approved=[("gone01.corp.example.com", APPROVED_PLUGIN)])
    assert out.success, out.reason()
    assert not out.in_any_quarantine_group("gone01")
    assert not any(k.startswith("gone01:") for k in out.approvals_after), \
        f"approval of a released host kept: {sorted(out.approvals_after)}"


def test_control_nested_membership_is_not_called_success(tmp_path, monkeypatch):
    """[control] The roster is recursive: a host only nested in a child group shows
    up in it, and a remove from the parent is refused. That is a real failure and
    must stay one (the host is still held); it must not be read as 'already gone'."""
    domain = new_domain("sticky")
    domain.add_computer("nest01")
    domain.add_group("ENT_Child_Group")
    domain.put_member("ENT_Child_Group", "nest01")
    domain.put_member("ENT_Quarantined_WS_Systems", "ENT_Child_Group")
    out = run(tmp_path, monkeypatch, domain, approved=[("nest01.corp.example.com", APPROVED_PLUGIN)])
    refused = [w for w in domain.writes("remove") if not w["ok"]]
    assert refused, "precondition: the remove of the nested member must have been attempted and refused"
    assert out.error is None and not out.success, "a host held by nested membership was reported released"
    assert any(k.startswith("nest01:") for k in out.approvals_after), "approval purged for a host still held"


# ---------------------------------------------------------------------------
# 3. Which group does the remove aim at?
# ---------------------------------------------------------------------------

def test_server_filed_in_the_workstation_group_is_released_from_that_group(tmp_path, monkeypatch):
    """The host classifies as a server but sits in the workstation group. The remove
    must go to the group that holds it."""
    domain = new_domain("sticky")
    domain.add_computer("srv01", os_name="Windows Server 2022 Standard", ou="OU=Servers")
    domain.put_member("ENT_Quarantined_WS_Systems", "srv01")
    out = run(tmp_path, monkeypatch, domain,
              findings=[finding("srv01.corp.example.com", 20001, YOUNG)])
    assert out.success, out.reason()
    assert not out.in_any_quarantine_group("srv01"), "still held in the workstation group"


def test_host_in_both_quarantine_groups_is_released_from_both(tmp_path, monkeypatch):
    domain = new_domain("sticky")
    domain.add_computer("both01")
    domain.put_member("ENT_Quarantined_WS_Systems", "both01")
    domain.put_member("ENT_Quarantined_SVR_Systems", "both01")
    out = run(tmp_path, monkeypatch, domain,
              findings=[finding("both01.corp.example.com", 20002, YOUNG)])
    assert out.success, out.reason()
    assert not out.in_any_quarantine_group("both01"), "still held in one of the two groups"


# ---------------------------------------------------------------------------
# 4. Approvals must outlive a release that did not finish
# ---------------------------------------------------------------------------

def test_approval_survives_when_only_the_pre_quarantine_remove_ran(tmp_path, monkeypatch):
    """The host is in a Quarantine and a Pre-Quarantine group and offline. The
    Pre-Quarantine remove is not online-gated and succeeds; the Quarantine remove
    is deferred. The host is still quarantined, so its approval must stay."""
    domain = new_domain("sticky")
    domain.add_computer("dual01")
    domain.put_member("ENT_Quarantined_WS_Systems", "dual01")
    domain.put_member("ENT_PreQ_WS_Systems", "dual01")
    out = run(tmp_path, monkeypatch, domain, offline=["dual01"],
              approved=[("dual01.corp.example.com", APPROVED_PLUGIN)])
    assert out.success, out.reason()   # an offline skip is designed-for, not a failure
    assert out.in_group("workstation", "dual01"), "offline host must keep its quarantine (S-02)"
    assert any(k.startswith("dual01:") for k in out.approvals_after), \
        f"approval purged while the host is still quarantined: {sorted(out.approvals_after)}"


# ---------------------------------------------------------------------------
# 5. A re-imaged host: the old Tenable agent id keeps it quarantined
# ---------------------------------------------------------------------------

def _reimaged(domain, host, *, old_last_seen_days, old_first_seen=OVERDUE):
    dns = f"{host}.corp.example.com"
    old = finding(dns, APPROVED_PLUGIN, old_first_seen, agent=host + "-old-agent",
                  last_seen_days=old_last_seen_days, ip="10.9.9.9", mac="00:aa:bb:cc:dd:ee")
    new = finding(dns, 20003, YOUNG, agent=host + "-new-agent", ip="10.9.9.9", mac="00:aa:bb:cc:dd:ee")
    return [old, new]


ENABLE_SUPERSESSION = "supersede_stale_agents = true"


def test_old_agent_id_does_not_keep_a_reimaged_host_quarantined(tmp_path, monkeypatch):
    """After a re-image the old agent's findings stay in Tenable frozen at their last
    scan. They can never be rescanned, so they must not hold the host. (Supersession is
    a switch on the hardened branch, shipped off; this runs with it on.)"""
    domain = new_domain("sticky")
    domain.add_computer("reimg01")
    domain.put_member("ENT_Quarantined_WS_Systems", "reimg01")
    out = run(tmp_path, monkeypatch, domain,
              findings=_reimaged(domain, "reimg01", old_last_seen_days=OVERDUE - 5),
              approved=[("reimg01.corp.example.com", APPROVED_PLUGIN)],
              quarantine_extra=ENABLE_SUPERSESSION)
    assert out.success, out.reason()
    assert not out.in_any_quarantine_group("reimg01"), "held in quarantine by the retired agent identity"


def test_shipped_default_keeps_the_old_behaviour_until_supersession_is_enabled(tmp_path, monkeypatch):
    """[control] Documents the default: with the switch off the retired identity still
    holds the host. If the default is ever flipped, change this test on purpose."""
    domain = new_domain("sticky")
    domain.add_computer("reimg02")
    domain.put_member("ENT_Quarantined_WS_Systems", "reimg02")
    out = run(tmp_path, monkeypatch, domain,
              findings=_reimaged(domain, "reimg02", old_last_seen_days=OVERDUE - 5),
              approved=[("reimg02.corp.example.com", APPROVED_PLUGIN)])
    assert out.success, out.reason()
    assert out.in_group("workstation", "reimg02")


def test_control_two_live_agents_keep_the_host_quarantined(tmp_path, monkeypatch):
    """[control] If the older identity was seen after the newer one first appeared
    there are two live agents, not a replacement: the overdue finding stands."""
    domain = new_domain("sticky")
    domain.add_computer("live01")
    domain.put_member("ENT_Quarantined_WS_Systems", "live01")
    out = run(tmp_path, monkeypatch, domain,
              findings=_reimaged(domain, "live01", old_last_seen_days=0),
              approved=[("live01.corp.example.com", APPROVED_PLUGIN)],
              quarantine_extra=ENABLE_SUPERSESSION)
    assert out.success, out.reason()
    assert out.in_group("workstation", "live01"), "an overdue approved finding on a live agent was released"


# ---------------------------------------------------------------------------
# 6. Two Tenable repositories (production reads 2 and 9)
# ---------------------------------------------------------------------------

def _two_repo_world():
    domain = new_domain("sticky")
    for host in ("a01", "b01"):
        domain.add_computer(host)
    domain.put_member("ENT_Quarantined_WS_Systems", "b01")
    rows = [finding("a01.corp.example.com", 30001, YOUNG, repo="2"),
            finding("b01.corp.example.com", APPROVED_PLUGIN, OVERDUE, repo="9")]
    return domain, rows


def test_both_repositories_are_read(tmp_path, monkeypatch):
    """repository_id = "2,9" must fetch the findings of repository 2 and of 9."""
    domain, rows = _two_repo_world()
    out = run(tmp_path, monkeypatch, domain, findings=rows, repos="2,9",
              approved=[("b01.corp.example.com", APPROVED_PLUGIN)])
    assert out.success, out.reason()
    asked = {r for request in out.sc.requests for r in request}
    assert asked == {"2", "9"}, f"asked Tenable for repositories {sorted(asked)}"
    assert out.in_group("workstation", "b01"), "b01's overdue finding (repository 9) did not count"


def test_a_silent_repository_stops_the_run_before_anything_is_released(tmp_path, monkeypatch):
    """Repository 9 answers with nothing. Every host only it reports would read as
    remediated and be released, so the run must refuse, name the repository, and
    change nothing in AD."""
    domain, rows = _two_repo_world()
    out = run(tmp_path, monkeypatch, domain, findings=rows, repos="2,9", silent_repos=["9"],
              approved=[("b01.corp.example.com", APPROVED_PLUGIN)])
    asked = {r for request in out.sc.requests for r in request}
    assert asked == {"2", "9"}, f"precondition: the run must ask for both repositories, asked {sorted(asked)}"
    assert not out.success, "run finished clean with a silent repository"
    assert "9" in out.reason() and "repositor" in out.reason().lower(), \
        f"failure does not name the silent repository: {out.reason()}"
    assert not domain.writes(), f"AD was changed despite the silent repository: {domain.writes()}"
    assert out.in_group("workstation", "b01"), "b01 was released because repository 9 said nothing"
