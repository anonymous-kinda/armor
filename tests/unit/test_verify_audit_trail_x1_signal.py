"""utils/verify_audit_trail.py must not read spec 015's own signal lines as a problem (review L4)."""
import sys
from pathlib import Path

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import _common as C  # noqa: E402
import verify_audit_trail as V  # noqa: E402

RID = "r1"


def rec(level, message, **data):
    return {"level": level, "message": message, "run_id": RID, "location": "f:1", "phase": "Phase 3", "data": data}


TRIPPED = rec("ERROR", "X1 cap tripped for plugin 111 (P)", exemption_stage="X1", event="x1_cap_tripped",
              plugin_id="111", hosts_over_cap=4, max_limit=3)
EFFECT = rec("WARNING", "X1 cap effect for plugin 111 (P)", exemption_stage="X1", event="x1_cap_effect",
             plugin_id="111", released=1, waiting=2)
PER_HOST = rec("WARNING", "Safety Threshold: Plugin 111 reaches/exceeds limit", exemption_stage="X1",
               plugin_id="111", dns_name="h1")


def health(records):
    report = C.CheckReport(name="t", description="t", region="CON")
    V._check_run_health(report, records, RID, [])
    return report


def checks(report, name):
    return [f for f in report.findings if f.check == name]


def test_trip_signal_lines_are_not_errors_or_safety_cap_findings():
    report = health([TRIPPED, EFFECT])
    assert checks(report, "log.errors") == []
    assert checks(report, "log.safety_cap") == []


def test_the_per_host_cap_line_is_still_reported_and_counted_alone():
    report = health([TRIPPED, EFFECT, PER_HOST])
    assert checks(report, "log.errors") == []
    cap = checks(report, "log.safety_cap")
    assert len(cap) == 1 and cap[0].actual == 1
