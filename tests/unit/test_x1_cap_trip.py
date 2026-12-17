"""T1 spec 015 (backport): a tripped X1 cap is one loud event (engine record + ERROR line, report block, audit record)."""
import logging
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from src.config.provider import ConfigProvider
from src.core.eligibility_engine import EligibilityEngine
from src.core.reporting import ExecutionReport
from src.models.asset_record import AssetRecord
from src.models.enums import Severity
from src.models.vuln_record import VulnRecord

ENGINE_LOGGER = "src.core.eligibility_engine"


@pytest.fixture
def engine():
    cfg = MagicMock(spec=ConfigProvider)
    cfg.quarantine = MagicMock()
    cfg.quarantine.max_systems_per_plugin = 3
    cfg.get_max_sys_q_overrides.return_value = []
    return EligibilityEngine(cfg, MagicMock())


def _asset(i, plugins):
    a = AssetRecord(uuid=f"u{i}", ip_address="10.0.0.1", dns_name=f"host{i}.corp.example.com",
                    netbios_name="", mac_address="")
    for pid, name in plugins:
        v = VulnRecord(plugin_id=pid, severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc),
                       plugin_name=name)
        v.is_q_eligible = True
        a.vulnerabilities.append(v)
    return a


def _fleet(n_tripping, n_other=2):
    # plugin 111 reaches n_tripping hosts; plugins 222 and 333 stay under the limit of 3
    assets = [_asset(i, [("111", "Wave Plugin")]) for i in range(n_tripping)]
    assets += [_asset(100 + i, [("222", "Other A"), ("333", "Other B")]) for i in range(n_other)]
    return assets


def _errors(caplog):
    return [r for r in caplog.records if r.levelno == logging.ERROR and r.name == ENGINE_LOGGER]


def test_x1_trip_logs_one_error_per_plugin(engine, caplog):
    assets = _fleet(4)
    with caplog.at_level(logging.DEBUG, logger=ENGINE_LOGGER):
        engine.apply_safety_thresholds(assets)
    errors = _errors(caplog)
    assert len(errors) == 1
    rec = errors[0]
    assert rec.getMessage().startswith("X1 cap tripped for plugin")
    assert (rec.plugin_id, rec.plugin_name, rec.eligible_findings, rec.max_limit) == ("111", "Wave Plugin", 4, 3)
    assert len(engine.x1_trips) == 1
    trip = engine.x1_trips[0]
    assert (trip.plugin_id, trip.plugin_name, trip.count, trip.limit) == ("111", "Wave Plugin", 4, 3)
    assert sorted(trip.hosts) == sorted(a.dns_name for a in assets[:4])


def test_x1_no_trip_no_error(engine, caplog):
    with caplog.at_level(logging.DEBUG, logger=ENGINE_LOGGER):
        engine.apply_safety_thresholds(_fleet(2))
    assert _errors(caplog) == []
    assert engine.x1_trips == []


def test_bypassed_plugin_never_trips_or_logs(engine, caplog):
    engine.config.get_max_sys_q_overrides.return_value = ["111"]
    with caplog.at_level(logging.DEBUG, logger=ENGINE_LOGGER):
        engine.apply_safety_thresholds(_fleet(10))
    assert _errors(caplog) == []
    assert engine.x1_trips == []


def test_x1_per_host_warning_unchanged(engine, caplog):
    with caplog.at_level(logging.DEBUG, logger=ENGINE_LOGGER):
        engine.apply_safety_thresholds(_fleet(4))
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "Safety Threshold" in r.getMessage()]
    assert len(warnings) == 4


def test_a_second_pass_does_not_keep_stale_trips(engine):
    engine.apply_safety_thresholds(_fleet(4))
    assert len(engine.x1_trips) == 1
    engine.apply_safety_thresholds(_fleet(1))
    assert engine.x1_trips == []


def test_summary_has_x1_block_only_when_tripped():
    quiet = ExecutionReport("CON")
    assert "[X1 Cap Trips]" not in quiet.generate_summary()

    report = ExecutionReport("CON")
    report.record_x1_trip("70707", "Wave Plugin", count=320, limit=300, released=250, waiting=0)
    text = report.generate_summary()
    assert "[X1 Cap Trips]" in text
    block = text.split("[X1 Cap Trips]")[1].split("\n\n")[0]
    for needle in ("70707", "Wave Plugin", "320", "300", "released 250", "waiting 0"):
        assert needle in block


def test_x1_audit_record_written_and_a_failed_write_degrades(tmp_path):
    from src.core.pipeline import Pipeline
    from src.utils.audit_logger import AuditLogger
    from src.utils.run_status import get_run_status

    trips = [MagicMock(plugin_id="70707", plugin_name="Wave Plugin", count=320, limit=300, hosts=[])]
    pipe = Pipeline.__new__(Pipeline)
    pipe.engine = MagicMock(x1_trips=trips)
    pipe.repo = MagicMock(assets={})
    pipe.audit = AuditLogger(tmp_path / "audit.jsonl")
    report = ExecutionReport("CON")
    pipe._record_x1_trips(report, "CON", {})
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    import json
    rec = [json.loads(x) for x in lines if "x1_cap_tripped" in x]
    assert len(rec) == 1
    assert {k: rec[0][k] for k in ("plugin_id", "plugin_name", "count", "limit", "released", "waiting")} == {
        "plugin_id": "70707", "plugin_name": "Wave Plugin", "count": 320, "limit": 300,
        "released": 0, "waiting": 0}

    get_run_status().reset()
    (tmp_path / "afile").write_text("x")
    pipe.audit = AuditLogger(tmp_path / "afile" / "audit.jsonl")   # a file where a directory must be
    pipe._record_x1_trips(ExecutionReport("CON"), "CON", {})      # must not raise
    assert get_run_status().is_degraded
    get_run_status().reset()


# ---- review fixes M1, M2, L3 -------------------------------------------------------------------------------------
Q_KEY_GROUPS = {"server": "CON_Q_SRV", "workstation": "CON_Q_WS", "pre_q_server": "CON_PQ_SRV",
                "pre_q_workstation": "CON_PQ_WS"}


def _capped_host(name, plugin_ids, in_group="CON_Q_WS"):
    from src.models.enums import LifecyclePhase
    a = AssetRecord(uuid=f"u-{name}", ip_address="10.0.0.1", dns_name=f"{name}.corp.example.com",
                    netbios_name="", mac_address="")
    a.in_scope = True
    a.lifecycle_phase = LifecyclePhase.PRE_QUARANTINE
    for pid in plugin_ids:
        v = VulnRecord(plugin_id=pid, severity=Severity.CRITICAL, first_seen=datetime.now(timezone.utc),
                       plugin_name=f"P{pid}")
        v.lifecycle_phase = LifecyclePhase.QUARANTINE
        v.is_approved = True
        v.suppression_reason = "Mass-Action Safety Cap"
        a.vulnerabilities.append(v)
    a.ad_current_groups = [in_group] if in_group else []
    return a


def _pipe(tmp_path, assets, trips):
    from src.core.pipeline import Pipeline
    from src.utils.audit_logger import AuditLogger
    pipe = Pipeline.__new__(Pipeline)
    pipe.engine = MagicMock(x1_trips=trips)
    pipe.repo = MagicMock(assets={a.uuid: a for a in assets})
    pipe.audit = AuditLogger(tmp_path / "audit.jsonl")
    return pipe


def test_a_host_capped_by_two_plugins_is_counted_once_in_the_distinct_totals(tmp_path):
    both = _capped_host("both", ["111", "222"])            # waiting under both plugins
    only = _capped_host("only", ["111"], in_group=None)    # not in a group any more: not waiting
    trips = [MagicMock(plugin_id="111", plugin_name="A", count=5, limit=3, hosts=[]),
             MagicMock(plugin_id="222", plugin_name="B", count=5, limit=3, hosts=[])]
    pipe = _pipe(tmp_path, [both, only], trips)
    report = ExecutionReport("CON")
    pipe._record_x1_trips(report, "CON", Q_KEY_GROUPS)
    per_plugin = {t["plugin_id"]: t["waiting"] for t in report.x1_cap_trips}
    assert per_plugin == {"111": 1, "222": 1}
    assert report.x1_waiting_hosts == 1 and report.x1_released_hosts == 0
    text = report.generate_summary()
    assert "1 host(s) waiting" in text and "overlap" in text


def test_a_failing_tally_is_logged_and_does_not_stop_the_run(tmp_path, caplog):
    pipe = _pipe(tmp_path, [], [MagicMock(plugin_id="111", plugin_name="A", count=5, limit=3, hosts=[])])
    pipe.repo = MagicMock(assets={"bad": object()})        # not an AssetRecord: the tally raises
    with caplog.at_level(logging.ERROR):
        pipe._record_x1_trips_safely(ExecutionReport("CON"), "CON", Q_KEY_GROUPS)    # must not raise
    rec = [r for r in caplog.records if r.getMessage() == "X1 cap trip tally failed"]
    assert len(rec) == 1 and rec[0].exc_info
    from src.utils.run_status import get_run_status
    assert not get_run_status().is_degraded


def test_the_tally_is_given_the_phase_6_security_groups():
    import inspect
    from src.core.pipeline import Pipeline
    src = inspect.getsource(Pipeline.execute)
    assert "_record_x1_trips_safely(report, region, security_groups)" in src
    assert "_record_x1_trips(report, region, self.config" not in src


def test_released_and_waiting_are_attributed_per_plugin_from_report_actions(tmp_path):
    """Review M: pins released/waiting off report.actions (record_action API), per plugin and in distinct totals."""
    rel = _capped_host("rel", ["111"], in_group=None)            # executed Quarantine REMOVE, out of the group
    off = _capped_host("off", ["111"])                           # SKIP_OFFLINE, still in a Quarantine group
    fail = _capped_host("fail", ["111", "222"])                  # FAILED, still in a Quarantine group, two plugins
    pre = _capped_host("pre", ["222"], in_group=None)            # only a Pre-Quarantine REMOVE: not a release
    vip = _capped_host("vip", ["111"])                           # shielded: not a cap-only demotion, not counted
    vip.is_vip = True
    trips = [MagicMock(plugin_id="111", plugin_name="A", count=5, limit=3, hosts=[]),
             MagicMock(plugin_id="222", plugin_name="B", count=5, limit=3, hosts=[])]
    pipe = _pipe(tmp_path, [rel, off, fail, pre, vip], trips)
    report = ExecutionReport("CON")
    report.record_action("rel.corp.example.com", "REMOVE", "CON_Q_WS", "Executed")
    report.record_action("off.corp.example.com", "SKIP_OFFLINE", "CON_Q_WS", "System Offline")
    report.record_action("fail.corp.example.com", "FAILED", "CON_Q_WS", "AD Operation Unsuccessful")
    report.record_action("pre.corp.example.com", "REMOVE", "CON_PQ_WS", "Executed")
    pipe._record_x1_trips(report, "CON", Q_KEY_GROUPS)
    per = {t["plugin_id"]: (t["released"], t["waiting"]) for t in report.x1_cap_trips}
    assert per == {"111": (1, 2), "222": (0, 1)}
    assert (report.x1_released_hosts, report.x1_waiting_hosts) == (1, 2)   # fail is in both plugins, counted once
