"""Agent-identity supersession, backported behind [quarantine].supersede_stale_agents.

OFF (the default): the inventory is untouched; each record that WOULD be retired
is only reported. ON: the stale record is removed and recorded on the survivor.
"""
from datetime import datetime, timedelta, timezone

import pytest

from src.config.provider import ConfigProvider
from src.core.asset_inventory import AssetInventory
from src.core.reporting import ExecutionReport
from src.models.enums import Severity
from src.models.vuln_record import VulnRecord

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _vuln(uuid, plugin, first, last, dns="host1.corp.example", ip="10.0.0.5"):
    return VulnRecord(
        plugin_id=plugin, severity=Severity.CRITICAL, first_seen=first,
        last_seen=last, plugin_name="t", uuid=uuid, dns_name=dns, ip_address=ip,
    )


def _reimage_pair():
    """Old agent last reported on day 30; the new agent first appeared day 40."""
    return [
        _vuln("old-uuid", "100", T0, T0 + timedelta(days=30)),
        _vuln("old-uuid", "101", T0, T0 + timedelta(days=30)),
        _vuln("new-uuid", "100", T0 + timedelta(days=40), T0 + timedelta(days=50)),
    ]


def test_default_is_off_and_removes_nothing():
    inv = AssetInventory()
    inv.build_inventory(_reimage_pair())
    assert set(inv.assets) == {"old-uuid", "new-uuid"}
    assert inv.superseded_assets == 0 and inv.superseded_findings == 0


def test_off_reports_what_would_be_retired():
    inv = AssetInventory()
    inv.build_inventory(_reimage_pair())
    assert inv.would_supersede_assets == 1
    assert inv.would_supersede_findings == 2
    survivor = inv.assets["new-uuid"]
    assert [i.uuid for i in survivor.would_supersede_identities] == ["old-uuid"]
    assert survivor.superseded_identities == []


def test_off_logs_the_would_be_retirement(caplog):
    inv = AssetInventory()
    with caplog.at_level("INFO"):
        inv.build_inventory(_reimage_pair())
    assert any("would be superseded" in r.getMessage() for r in caplog.records)


def test_on_removes_stale_identity_and_records_it():
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(_reimage_pair())
    assert set(inv.assets) == {"new-uuid"}
    survivor = inv.assets["new-uuid"]
    assert [i.uuid for i in survivor.superseded_identities] == ["old-uuid"]
    assert survivor.would_supersede_identities == []
    assert inv.superseded_assets == 1 and inv.superseded_findings == 2
    assert inv.would_supersede_assets == 0


def test_overlapping_windows_are_declined_even_when_on():
    vulns = [
        _vuln("old-uuid", "100", T0, T0 + timedelta(days=45)),
        _vuln("new-uuid", "100", T0 + timedelta(days=40), T0 + timedelta(days=50)),
    ]
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(vulns)
    assert set(inv.assets) == {"old-uuid", "new-uuid"}
    assert inv.superseded_assets == 0


def test_unknown_last_seen_is_declined():
    vulns = [
        _vuln("old-uuid", "100", T0, None),
        _vuln("new-uuid", "100", T0 + timedelta(days=40), T0 + timedelta(days=50)),
    ]
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(vulns)
    assert len(inv.assets) == 2


def test_conflicting_fqdn_is_declined():
    vulns = [
        _vuln("old-uuid", "100", T0, T0 + timedelta(days=30), dns="host1.a.example"),
        _vuln("new-uuid", "100", T0 + timedelta(days=40), T0 + timedelta(days=50),
              dns="host1.b.example"),
    ]
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(vulns)
    assert len(inv.assets) == 2


def test_virtual_and_dns_keyed_records_are_never_candidates():
    vulns = [
        _vuln("", "100", T0, T0 + timedelta(days=30)),  # keyed dns:host1...
        _vuln("new-uuid", "100", T0 + timedelta(days=40), T0 + timedelta(days=50)),
    ]
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(vulns)
    assert len(inv.assets) == 2


def test_input_accounting_identity_closes_when_on():
    inv = AssetInventory(supersede_stale_agents=True)
    vulns = _reimage_pair()
    inv.build_inventory(vulns)
    report = ExecutionReport("CON")
    report.record_inventory_totals(
        fetched=len(vulns), parsed=len(vulns),
        in_inventory=sum(len(a.vulnerabilities) for a in inv.assets.values()),
        assets=len(inv.assets),
        duplicates_collapsed=inv.duplicates_collapsed,
        superseded_findings=inv.superseded_findings,
        superseded_assets=inv.superseded_assets,
        would_supersede_assets=inv.would_supersede_assets,
        would_supersede_findings=inv.would_supersede_findings,
    )
    checks = {label: ok for label, ok, _ in report.reconciliation_checks()}
    assert checks["Findings reached inventory"] is True


def test_summary_mentions_would_supersede_when_off():
    report = ExecutionReport("CON")
    report.record_inventory_totals(
        fetched=3, parsed=3, in_inventory=3, assets=2,
        would_supersede_assets=1, would_supersede_findings=2,
    )
    text = report.generate_summary()
    assert "Would Supersede" in text


# --- config ------------------------------------------------------------------

def _load(tmp_path, body):
    settings = tmp_path / "settings.toml"
    settings.write_text(body)
    return ConfigProvider(config_path=settings, base_path=tmp_path)


def test_shipped_setting_is_false():
    assert ConfigProvider().get_supersede_stale_agents() is False


def test_absent_setting_defaults_to_false(tmp_path):
    assert _load(tmp_path, "[quarantine]\nmax_systems_per_plugin = 10\n"
                 ).get_supersede_stale_agents() is False


def test_true_is_read(tmp_path):
    assert _load(tmp_path, "[quarantine]\nsupersede_stale_agents = true\n"
                 ).get_supersede_stale_agents() is True


@pytest.mark.parametrize("raw", ['"false"', "1", '"true"'])
def test_non_boolean_raises(tmp_path, raw):
    with pytest.raises(Exception):
        _load(tmp_path, f"[quarantine]\nsupersede_stale_agents = {raw}\n")


# --- Pipeline wiring ---------------------------------------------------------

@pytest.mark.parametrize("setting,expected", [(True, True), (False, False), ("yes", False)])
def test_pipeline_passes_setting_to_inventory(setting, expected):
    """The setting must reach AssetInventory, and only a real True turns it on
    (a MagicMock config answers truthy to everything)."""
    from unittest.mock import MagicMock, patch
    from src.core.pipeline import Pipeline

    config = MagicMock()
    config.get_supersede_stale_agents.return_value = setting
    with patch("src.core.pipeline.AssetInventory") as inv_cls:
        Pipeline(config, MagicMock(), MagicMock(), MagicMock(), MagicMock(),
                 MagicMock(), None, "1", region="CON")
    assert inv_cls.call_args.kwargs["supersede_stale_agents"] is expected


def test_three_identities_two_stale_both_removed_when_on():
    vulns = [
        _vuln("a", "100", T0, T0 + timedelta(days=10)),
        _vuln("b", "100", T0 + timedelta(days=20), T0 + timedelta(days=30)),
        _vuln("c", "100", T0 + timedelta(days=40), T0 + timedelta(days=50)),
    ]
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(vulns)
    assert set(inv.assets) == {"c"}
    assert inv.superseded_assets == 2


def test_middle_identity_overlapping_newest_is_left_alone():
    vulns = [
        _vuln("a", "100", T0, T0 + timedelta(days=10)),
        _vuln("b", "100", T0 + timedelta(days=20), T0 + timedelta(days=45)),
        _vuln("c", "100", T0 + timedelta(days=40), T0 + timedelta(days=50)),
    ]
    inv = AssetInventory(supersede_stale_agents=True)
    inv.build_inventory(vulns)
    assert set(inv.assets) == {"b", "c"}
