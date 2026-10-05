"""
Unit tests for RunStatus - the process-wide "this run didn't fully do its job"
marker that turns non-fatal failures into a non-zero exit code.
"""
from src.utils.run_status import (
    CATEGORY_AD_ACTION,
    CATEGORY_TENABLE_PARSE,
    MAX_DETAILS_PER_CATEGORY,
    RunStatus,
    get_run_status,
)


class TestRunStatus:
    def test_clean_run_is_not_degraded(self):
        assert RunStatus().is_degraded is False
        assert RunStatus().summary() == ""

    def test_single_degradation(self):
        status = RunStatus()
        status.degrade(CATEGORY_AD_ACTION, "host1: add failed")

        assert status.is_degraded is True
        assert status.counts() == {CATEGORY_AD_ACTION: 1}
        assert "host1: add failed" in status.summary()

    def test_occurrences_aggregate_per_category(self):
        status = RunStatus()
        status.degrade(CATEGORY_AD_ACTION, "host1: add failed")
        status.degrade(CATEGORY_AD_ACTION, "host2: add failed")
        status.degrade(CATEGORY_TENABLE_PARSE, "plugin 1 on host3: unusable firstSeen None")

        assert status.counts() == {CATEGORY_AD_ACTION: 2, CATEGORY_TENABLE_PARSE: 1}

    def test_examples_are_capped_but_the_count_stays_exact(self):
        """An all-records-failed run must summarize in one line, not 50,000."""
        status = RunStatus()
        for i in range(50_000):
            status.degrade(CATEGORY_TENABLE_PARSE, f"record {i}")

        assert status.counts() == {CATEGORY_TENABLE_PARSE: 50_000}
        summary = status.summary()
        assert "x50000" in summary
        assert f"(+{50_000 - MAX_DETAILS_PER_CATEGORY} more)" in summary
        assert "record 6" not in summary  # beyond the example cap

    def test_bulk_count_in_one_call(self):
        status = RunStatus()
        status.degrade(CATEGORY_TENABLE_PARSE, "37 records dropped", count=37)
        assert status.counts() == {CATEGORY_TENABLE_PARSE: 37}

    def test_reset_clears_everything(self):
        status = RunStatus()
        status.degrade(CATEGORY_AD_ACTION, "host1: add failed")
        status.reset()

        assert status.is_degraded is False
        assert status.counts() == {}

    def test_get_run_status_is_the_same_object_process_wide(self):
        """The point of the module-level accessor: an audit write deep inside the
        executor and main.py's exit-code check must see the same state."""
        assert get_run_status() is get_run_status()
