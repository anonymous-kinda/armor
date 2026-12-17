"""ARMOR-III_Config_GUI.ps1: repository_id validation must match ConfigProvider.split_repository_ids.

PowerShell is not available to the test suite, so this is a static check on the
script's source: the GUI must refuse a repeated id ("2, 2", "2, 02") before it
writes settings.toml, because the provider rejects it at run time and the region
would then fail every run until someone edits the file by hand.
"""
import re
from pathlib import Path

GUI = Path(__file__).resolve().parents[2] / "ARMOR-III_Config_GUI.ps1"


def _validate_block() -> str:
    src = GUI.read_text(encoding="utf-8")
    start = src.index('$repo = Get-ControlText "region.$r.repository_id"')
    end = src.index("$regionValues[$r] = @{", start)
    return src[start:end]


def test_gui_refuses_a_repeated_repository_id():
    block = _validate_block()
    assert re.search(r"more than once", block), "no duplicate-id check in the repository_id validation"
    # Normalised as the provider does (int value), so "02" repeats "2".
    assert "TrimStart('0')" in block


def test_gui_comment_does_not_claim_the_value_goes_straight_to_tenable():
    assert "straight to the Tenable client" not in GUI.read_text(encoding="utf-8")
