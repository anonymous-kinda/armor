"""utils/count_funnel.py: superseded agent-identity findings are a measured funnel step."""
import sys
from pathlib import Path

import pytest

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import count_funnel  # noqa: E402
import selftest  # noqa: E402


@pytest.fixture(scope="module")
def clean_root(tmp_path_factory):
    root = tmp_path_factory.mktemp("funnel")
    selftest.build_fixture(root)
    return root


def _plant_supersession(root, *, keep_inventory_total):
    """Make the run's report say 3 parsed findings were removed by supersession.

    vulns_parsed grows by 3 and superseded_findings explains exactly those 3, as
    Phase 1 records them; the export is untouched (superseded findings never
    reach it). Dropping vulns_in_inventory forces the older fallback residual.
    """
    def plant(records):
        for record in records:
            data = record.get("data") or {}
            if data.get("report_text") is not None:
                data["vulns_parsed"] = int(data["vulns_parsed"]) + 3
                data["superseded_findings"] = 3
                data["superseded_assets"] = 1
                data["would_supersede_findings"] = 0
                data["would_supersede_assets"] = 0
                if not keep_inventory_total:
                    data.pop("vulns_in_inventory", None)
        return records
    selftest._rewrite_log(root, plant)


def _run(root):
    return count_funnel.build_report(
        selftest._args(root, tenable=False, ad=False, repository_id=None))


def _copy(src, tmp_path):
    import shutil
    dst = tmp_path / "root"
    shutil.copytree(src, dst)
    return dst


def test_superseded_findings_are_not_an_unexplained_residual(clean_root, tmp_path):
    root = _copy(clean_root, tmp_path)
    _plant_supersession(root, keep_inventory_total=False)
    report = _run(root)
    residuals = [f for f in report.findings if f.check == "funnel.record_accounting"]
    assert residuals == [], [f.render() for f in residuals]


def test_superseded_findings_get_their_own_row(clean_root, tmp_path):
    root = _copy(clean_root, tmp_path)
    _plant_supersession(root, keep_inventory_total=True)
    table = "\n".join(_run(root).notes)
    assert "superseded agent identit" in table
    assert "-3" in next(line for line in table.splitlines() if "superseded agent identit" in line)


def test_would_supersede_is_shown_but_subtracts_nothing(clean_root, tmp_path):
    root = _copy(clean_root, tmp_path)

    def plant(records):
        for record in records:
            data = record.get("data") or {}
            if data.get("report_text") is not None:
                data["would_supersede_findings"] = 4
                data["would_supersede_assets"] = 2
                data.pop("vulns_in_inventory", None)
        return records
    selftest._rewrite_log(root, plant)
    report = _run(root)
    table = "\n".join(report.notes)
    assert "would be superseded" in table
    assert [f for f in report.findings if f.check == "funnel.record_accounting"] == []


def test_clean_fixture_has_no_supersession_row(clean_root):
    table = "\n".join(_run(clean_root).notes)
    assert "superseded agent identit" not in table


def test_report_text_line_is_read_when_structured_fields_are_absent():
    totals = {"report_text": "...\nSuperseded Agent Identities: 2 (7 findings dropped)\n..."}
    assert count_funnel._superseded(totals) == (7, 2)
    assert count_funnel._superseded({"report_text": "nothing"}) == (0, 0)
    assert count_funnel._superseded({"superseded_findings": 5, "superseded_assets": 1,
                                     "report_text": "Superseded Agent Identities: 2 (7 findings dropped)"}) == (5, 1)
