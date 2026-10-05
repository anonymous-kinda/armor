import json
from datetime import datetime, timedelta, timezone

import pytest
from unittest.mock import patch

from src.core.squire_export import (
    BUCKET_PRE_QUARANTINE,
    BUCKET_QUARANTINE,
    BUCKET_SERVERS,
    build_squire_payload,
    export_squire_json,
)
from src.models.asset_record import AssetRecord
from src.models.enums import LifecyclePhase, Severity
from src.models.vuln_record import VulnRecord
from src.utils.run_status import CATEGORY_SQUIRE_EXPORT, get_run_status

SECURITY_GROUPS = {
    "workstation": "CON_Quarantined_WS_Systems",
    "server": "CON_Quarantined_SVR_Systems",
    "pre_q_workstation": "CON_PreQ_WS_Systems",
    "pre_q_server": "CON_PreQ_SVR_Systems",
}

RUN_TIME = datetime(2026, 9, 15, 12, 0, 0, tzinfo=timezone.utc)


def _vuln(plugin_id, phase, suppression_reason=""):
    return VulnRecord(
        plugin_id=plugin_id,
        severity=Severity.CRITICAL,
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        plugin_name=f"Plugin {plugin_id}",
        lifecycle_phase=phase,
        suppression_reason=suppression_reason,
    )


def _asset(dns_name, groups, vulns=(), ip_address="10.0.0.1"):
    asset = AssetRecord(
        uuid=f"uuid-{dns_name}",
        ip_address=ip_address,
        dns_name=dns_name,
        netbios_name="",
        mac_address="",
    )
    asset.ad_current_groups = list(groups)
    for vuln in vulns:
        asset.vulnerabilities.append(vuln)
    return asset


def _all_online(hostnames):
    """Stand-in for network_utils.check_hosts_online: everything answers.

    Every test that is not ABOUT reachability passes this, so none of them
    shells out to a real ping - and so a regression that stops filtering shows
    up in the reachability tests below rather than being masked everywhere."""
    return {host: True for host in hostnames}


def _online_except(*offline):
    """A checker where the named scan targets do not answer."""
    silent = {host.casefold() for host in offline}
    return lambda hostnames: {h: h.casefold() not in silent for h in hostnames}


def _build(assets, security_groups=None, online_check=_all_online):
    return build_squire_payload(
        assets, security_groups if security_groups is not None else SECURITY_GROUPS,
        "CON", RUN_TIME, online_check=online_check,
    )


# ---------------------------------------------------------------------------
# Schema. SQUIRE reads three fixed keys off the JSON and ignores anything it
# does not recognise, so a renamed bucket does not fail loudly - it silently
# scans nothing. These assertions are the contract with that parser.
# ---------------------------------------------------------------------------

def test_payload_carries_exactly_the_three_keys_squire_reads():
    payload = _build([])

    assert payload["region"] == "CON"
    for bucket in ("quarantine", "pre-quarantine", "servers"):
        assert payload[bucket] == {"assets": [], "plugins": []}


def test_last_updated_is_utc_with_a_z_suffix():
    """SQUIRE runs 3.11, where datetime.fromisoformat parses a 'Z' suffix, and
    'Z' is what its own sample inputs carry. The instant must round-trip."""
    payload = _build([])

    assert payload["last_updated"].endswith("Z")
    assert "+00:00" not in payload["last_updated"]
    assert datetime.fromisoformat(payload["last_updated"]) == RUN_TIME


def test_last_updated_converts_a_non_utc_offset_rather_than_relabelling_it():
    """The 'Z' is a swap of a genuine +00:00, never a suffix pasted onto a
    local-time offset - that would move the instant by the offset."""
    eastern = timezone(timedelta(hours=-4))
    payload = build_squire_payload(
        [], SECURITY_GROUPS, "CON",
        RUN_TIME.astimezone(eastern), online_check=_all_online,
    )

    assert payload["last_updated"] == "2026-09-15T12:00:00Z"


# ---------------------------------------------------------------------------
# Routing. Membership comes from where AD actually has the host, never from
# this run's intent.
# ---------------------------------------------------------------------------

def test_each_group_routes_to_its_bucket():
    assets = [
        _asset("qws", ["CON_Quarantined_WS_Systems"], ip_address="10.0.0.1"),
        _asset("pqws", ["CON_PreQ_WS_Systems"], ip_address="10.0.0.2"),
        _asset("qsvr", ["CON_Quarantined_SVR_Systems"], ip_address="10.0.0.3"),
        _asset("pqsvr", ["CON_PreQ_SVR_Systems"], ip_address="10.0.0.4"),
    ]

    payload = _build(assets)

    assert payload[BUCKET_QUARANTINE]["assets"] == ["10.0.0.1"]
    assert payload[BUCKET_PRE_QUARANTINE]["assets"] == ["10.0.0.2"]
    # SQUIRE has one server scan mode, so both server groups merge here.
    assert sorted(payload[BUCKET_SERVERS]["assets"]) == ["10.0.0.3", "10.0.0.4"]


def test_membership_ignores_lifecycle_phase():
    """ad_group_state is ground truth and lifecycle_phase is intent. A host
    ARMOR decided to quarantine but whose AD add FAILED is not quarantined, and
    scanning it as though it were reports on a containment that never happened."""
    planned_but_not_in_ad = _asset("ghost", [], [_vuln("101", LifecyclePhase.QUARANTINE)])
    planned_but_not_in_ad.lifecycle_phase = LifecyclePhase.QUARANTINE
    planned_but_not_in_ad.is_quarantined = True

    payload = _build([planned_but_not_in_ad])

    assert payload[BUCKET_QUARANTINE]["assets"] == []
    assert payload[BUCKET_QUARANTINE]["plugins"] == []


def test_host_in_both_tiers_appears_in_both_buckets():
    """ad_group_state 'both' is a real mid-transition state. Dropping such a
    host from both buckets would leave the machine most likely to be stuck as
    the one nothing re-scans."""
    asset = _asset(
        "drifting", ["CON_Quarantined_WS_Systems", "CON_PreQ_WS_Systems"],
        [_vuln("101", LifecyclePhase.QUARANTINE), _vuln("202", LifecyclePhase.PRE_QUARANTINE)],
    )

    payload = _build([asset])

    assert payload[BUCKET_QUARANTINE]["assets"] == ["10.0.0.1"]
    assert payload[BUCKET_PRE_QUARANTINE]["assets"] == ["10.0.0.1"]
    assert payload[BUCKET_QUARANTINE]["plugins"] == [101]
    assert payload[BUCKET_PRE_QUARANTINE]["plugins"] == [202]


def test_group_names_match_case_insensitively():
    """AD returns group names in whatever case the object was created with, and
    settings.toml is hand-edited - the same trap _stamp_ad_membership and the
    reconciler document for their own name matching."""
    asset = _asset("host", ["con_QUARANTINED_ws_systems"])

    assert _build([asset])[BUCKET_QUARANTINE]["assets"] == ["10.0.0.1"]


def test_host_in_an_unrelated_group_is_not_routed():
    asset = _asset("host", ["CON_Domain_Admins"])

    payload = _build([asset])

    assert all(payload[b]["assets"] == [] for b in (BUCKET_QUARANTINE, BUCKET_PRE_QUARANTINE, BUCKET_SERVERS))


def test_server_in_both_server_groups_is_listed_once():
    asset = _asset("svr", ["CON_Quarantined_SVR_Systems", "CON_PreQ_SVR_Systems"])

    assert _build([asset])[BUCKET_SERVERS]["assets"] == ["10.0.0.1"]


# ---------------------------------------------------------------------------
# Plugin drivers
# ---------------------------------------------------------------------------

def test_pre_quarantine_bucket_is_not_filtered_on_is_q_eligible():
    """The engine sets is_q_eligible=False on EVERY PreQuarantine finding, so
    the obvious spelling of "drivers" empties this bucket entirely and SQUIRE
    scans those hosts against a policy with no plugins in it."""
    vuln = _vuln("505", LifecyclePhase.PRE_QUARANTINE)
    assert vuln.is_q_eligible is False

    payload = _build([_asset("aging", ["CON_PreQ_WS_Systems"], [vuln])])

    assert payload[BUCKET_PRE_QUARANTINE]["plugins"] == [505]


def test_only_findings_at_the_bucket_phase_drive_it():
    asset = _asset(
        "host", ["CON_Quarantined_WS_Systems"],
        [
            _vuln("101", LifecyclePhase.QUARANTINE),
            _vuln("202", LifecyclePhase.PRE_QUARANTINE),
            _vuln("303", LifecyclePhase.COMPLIANT),
        ],
    )

    assert _build([asset])[BUCKET_QUARANTINE]["plugins"] == [101]


@pytest.mark.parametrize(
    "reason", ["Mass-Action Safety Cap", "ETP Exemption", "Global Plugin Exemption"]
)
def test_suppressed_findings_never_drive_a_bucket(reason):
    """A suppressed finding is one ARMOR declined to act on, so it is not what
    put the host in the group and confirming it tells nobody anything. X1 is
    the case that matters: it leaves the finding at QUARANTINE phase and only
    revokes is_q_eligible, so a phase-only filter would ship it."""
    asset = _asset(
        "host", ["CON_Quarantined_WS_Systems"],
        [
            _vuln("101", LifecyclePhase.QUARANTINE),
            _vuln("999", LifecyclePhase.QUARANTINE, suppression_reason=reason),
        ],
    )

    assert _build([asset])[BUCKET_QUARANTINE]["plugins"] == [101]


def test_plugins_are_a_sorted_deduplicated_int_set():
    """SQUIRE writes these straight into a scan policy and types them as int;
    ARMOR carries plugin_id as str because it is also an approval-key part."""
    assets = [
        _asset("a", ["CON_Quarantined_WS_Systems"], [_vuln("300", LifecyclePhase.QUARANTINE)], "10.0.0.1"),
        _asset("b", ["CON_Quarantined_WS_Systems"], [_vuln("100", LifecyclePhase.QUARANTINE)], "10.0.0.2"),
        _asset("c", ["CON_Quarantined_WS_Systems"], [_vuln("300", LifecyclePhase.QUARANTINE)], "10.0.0.3"),
    ]

    plugins = _build(assets)[BUCKET_QUARANTINE]["plugins"]

    assert plugins == [100, 300]
    assert all(isinstance(p, int) for p in plugins)


def test_non_numeric_plugin_id_is_dropped_not_stringified():
    asset = _asset(
        "host", ["CON_Quarantined_WS_Systems"],
        [_vuln("101", LifecyclePhase.QUARANTINE), _vuln("not-a-plugin", LifecyclePhase.QUARANTINE)],
    )

    assert _build([asset])[BUCKET_QUARANTINE]["plugins"] == [101]


# ---------------------------------------------------------------------------
# Scan targets
# ---------------------------------------------------------------------------

def test_target_prefers_ip_and_falls_back_to_dns():
    assets = [
        _asset("has-ip.corp.local", ["CON_Quarantined_WS_Systems"], ip_address="10.0.0.9"),
        _asset("no-ip.corp.local", ["CON_Quarantined_WS_Systems"], ip_address=""),
    ]

    assert _build(assets)[BUCKET_QUARANTINE]["assets"] == ["10.0.0.9", "no-ip.corp.local"]


def test_host_with_no_identifier_is_counted_not_emitted_blank():
    """An empty string in the target list is a scan configuration SQUIRE would
    accept and then fail on, so it is dropped - but silently dropping it would
    make the host invisible to both systems at once."""
    asset = _asset("", ["CON_Quarantined_WS_Systems"], ip_address="")

    payload = _build([asset])

    assert payload[BUCKET_QUARANTINE]["assets"] == []
    assert payload["dropped_no_target"] == 1


def test_dropped_counter_is_absent_when_nothing_was_dropped():
    assert "dropped_no_target" not in _build([_asset("ok", ["CON_Quarantined_WS_Systems"])])


# ---------------------------------------------------------------------------
# Reachability. A scan aimed at a host that is not answering confirms nothing -
# it burns a scan window and comes back empty, which SQUIRE cannot tell apart
# from "the findings are gone".
# ---------------------------------------------------------------------------

def test_offline_host_is_omitted_from_every_bucket():
    assets = [
        _asset("up", ["CON_Quarantined_WS_Systems"], ip_address="10.0.0.1"),
        _asset("down", ["CON_Quarantined_WS_Systems"], ip_address="10.0.0.2"),
    ]

    payload = _build(assets, online_check=_online_except("10.0.0.2"))

    assert payload[BUCKET_QUARANTINE]["assets"] == ["10.0.0.1"]
    assert payload["dropped_offline"] == 1


def test_an_offline_hosts_plugins_do_not_reach_the_bucket():
    """The plugin list is a per-bucket union, so a host nothing is scanning
    must not put plugins in the policy on everyone else's behalf."""
    assets = [
        _asset("up", ["CON_Quarantined_WS_Systems"],
               [_vuln("101", LifecyclePhase.QUARANTINE)], "10.0.0.1"),
        _asset("down", ["CON_Quarantined_WS_Systems"],
               [_vuln("999", LifecyclePhase.QUARANTINE)], "10.0.0.2"),
    ]

    payload = _build(assets, online_check=_online_except("10.0.0.2"))

    assert payload[BUCKET_QUARANTINE]["plugins"] == [101]


def test_offline_host_is_dropped_from_the_pre_quarantine_bucket_too():
    """Aging hosts are scanned on the same premise as quarantined ones - a
    silent one has nothing to report either."""
    asset = _asset("aging", ["CON_PreQ_WS_Systems"],
                   [_vuln("505", LifecyclePhase.PRE_QUARANTINE)])

    payload = _build([asset], online_check=_online_except("10.0.0.1"))

    assert payload[BUCKET_PRE_QUARANTINE] == {"assets": [], "plugins": []}


def test_an_unanswered_check_is_treated_as_offline():
    """check_hosts_online returns only the hosts it actually checked. A missing
    answer is not evidence the host is up, and erring the other way puts a dead
    target in a scan policy."""
    asset = _asset("host", ["CON_Quarantined_WS_Systems"])

    payload = _build([asset], online_check=lambda hostnames: {})

    assert payload[BUCKET_QUARANTINE]["assets"] == []
    assert payload["dropped_offline"] == 1


def test_only_routed_hosts_are_ever_pinged():
    """The candidate set is the hosts AD already has in a quarantine group -
    this is not, and must not become, a ping of the whole fleet."""
    checked = []

    def recording_check(hostnames):
        checked.extend(hostnames)
        return {host: True for host in hostnames}

    assets = [
        _asset("quarantined", ["CON_Quarantined_WS_Systems"], ip_address="10.0.0.1"),
        _asset("healthy", [], ip_address="10.0.0.2"),
        _asset("unrelated-group", ["CON_Domain_Admins"], ip_address="10.0.0.3"),
        # No IP and no DNS name: dropped before the check, so it is not pinged
        # as an empty string either.
        _asset("", ["CON_Quarantined_WS_Systems"], ip_address=""),
    ]

    _build(assets, online_check=recording_check)

    assert checked == ["10.0.0.1"]


def test_offline_counter_is_absent_when_everything_answered():
    assert "dropped_offline" not in _build([_asset("ok", ["CON_Quarantined_WS_Systems"])])


def test_no_candidates_means_no_check_at_all():
    def explode(hostnames):
        raise AssertionError("pinged with nothing to ping")

    assert _build([], online_check=explode)[BUCKET_QUARANTINE]["assets"] == []


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def test_export_writes_parseable_json_and_leaves_no_temp_file(tmp_path):
    path = tmp_path / "squire" / "CON_SQUIRE_Data.json"
    asset = _asset("host", ["CON_Quarantined_WS_Systems"], [_vuln("101", LifecyclePhase.QUARANTINE)])

    assert export_squire_json(
        path, [asset], SECURITY_GROUPS, "CON", RUN_TIME, online_check=_all_online
    ) is True

    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["quarantine"] == {"assets": ["10.0.0.1"], "plugins": [101]}
    assert list(tmp_path.glob("**/*.tmp")) == []
    assert get_run_status().is_degraded is False


def test_export_without_security_groups_degrades_and_keeps_the_previous_file(tmp_path):
    """Phase 6 skips every membership stamp when a region has no groups
    configured, so every bucket would come out empty for a reason that has
    nothing to do with the fleet. SQUIRE cannot tell that apart from "nothing
    is quarantined" and would stop re-scanning the region entirely."""
    path = tmp_path / "CON_SQUIRE_Data.json"
    path.write_text('{"quarantine": {"assets": ["10.0.0.1"], "plugins": [101]}}', encoding="utf-8")

    assert export_squire_json(path, [], {}, "CON", RUN_TIME, online_check=_all_online) is False

    assert json.loads(path.read_text(encoding="utf-8"))["quarantine"]["assets"] == ["10.0.0.1"]
    assert get_run_status().counts().get(CATEGORY_SQUIRE_EXPORT) == 1


def test_export_failure_degrades_rather_than_raising(tmp_path):
    """The AD writes are already done and correct by Phase 7 - an unwritable
    SQUIRE destination makes the run incomplete, not wrong, so it must not
    throw away a finished region's work. It still exits non-zero."""
    unwritable = tmp_path / "a-file-not-a-directory"
    unwritable.write_text("", encoding="utf-8")

    assert export_squire_json(
        unwritable / "CON_SQUIRE_Data.json", [], SECURITY_GROUPS, "CON", RUN_TIME,
        online_check=_all_online,
    ) is False
    assert get_run_status().counts().get(CATEGORY_SQUIRE_EXPORT) == 1


def test_previous_file_survives_a_failure_during_the_final_move(tmp_path):
    """The docstring promises both failure paths leave the previous file
    untouched, and that promise is what keeps SQUIRE from seeing an absent or
    truncated target list as "nothing is quarantined".

    Deleting the destination and THEN moving the temp over it breaks that: the
    two calls are separate, and a share that drops between them (or an AV hold
    on the temp file) leaves the destination already gone. The move must be a
    single atomic replace so the old file is only ever swapped, never removed
    first.

    Patches both move primitives so the test pins the behaviour rather than
    whichever call the implementation happens to use.
    """
    path = tmp_path / "CON_SQUIRE_Data.json"
    previous = '{"quarantine": {"assets": ["10.0.0.9"], "plugins": [999]}}'
    path.write_text(previous, encoding="utf-8")

    asset = _asset("host", ["CON_Quarantined_WS_Systems"], [_vuln("101", LifecyclePhase.QUARANTINE)])

    def boom(*args, **kwargs):
        raise OSError("share went away mid-move")

    with patch("os.replace", side_effect=boom), patch("os.rename", side_effect=boom):
        assert export_squire_json(
            path, [asset], SECURITY_GROUPS, "CON", RUN_TIME, online_check=_all_online
        ) is False

    # The previous target list is still there for SQUIRE to fall back on.
    assert path.exists(), "the previous SQUIRE file was destroyed by a failed write"
    assert json.loads(path.read_text(encoding="utf-8"))["quarantine"]["assets"] == ["10.0.0.9"]
    assert get_run_status().counts().get(CATEGORY_SQUIRE_EXPORT) == 1
    assert list(tmp_path.glob("**/*.tmp")) == []
