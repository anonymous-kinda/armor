"""
Containment tests for utils/preview_run.py's sandbox.

preview_run has no dry-run mode to lean on - it runs the REAL pipeline and
relies on every write landing inside a throwaway directory. Every path but one
is derived from the install root, so ConfigProvider(base_path=sandbox) contains
it. The exception is [paths].squire_export_dir, which ConfigProvider uses as-is
when it is absolute/drive-letter/UNC (the production shape - it points at
SQUIRE's own input directory). Without the rewrite these tests guard, a preview
on a production host would overwrite SQUIRE's live <REGION>_SQUIRE_Data.json
with the NEXT run's scan targets, and SQUIRE would re-scan against it.

The repo's default settings.toml carries a relative value, which resolves under
the sandbox on its own - so a regression here would pass unnoticed in every
local run and only surface in production. Hence the explicitly UNC/absolute
cases below.
"""
import sys
import tomllib
from pathlib import Path

import pytest

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

from preview_run import SANDBOX_SQUIRE_DIR, _redirect_squire_dir  # noqa: E402

from src.config.provider import ConfigProvider  # noqa: E402

REAL_SETTINGS = Path(__file__).resolve().parents[2] / "src" / "config" / "settings.toml"


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "settings.toml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize("value", [
    "'data/squire'",                    # repo default (relative)
    r"'\\fileserver\squire\input'",     # production UNC
    "'D:\\\\squire\\\\input'",          # production drive letter
    '"/srv/squire/input"',              # posix absolute
])
def test_redirect_squire_dir_replaces_any_destination(tmp_path, value):
    text = REAL_SETTINGS.read_text(encoding="utf-8").replace(
        "squire_export_dir = 'data/squire'", f"squire_export_dir = {value}"
    )
    path = _write(tmp_path, text)

    _redirect_squire_dir(path)

    config = tomllib.loads(path.read_text(encoding="utf-8"))
    assert config["paths"]["squire_export_dir"] == SANDBOX_SQUIRE_DIR


def test_redirected_value_resolves_inside_the_sandbox(tmp_path):
    """The rewrite is only worth anything if the value is RELATIVE: that is what
    ConfigProvider resolves against base_path."""
    sandbox = tmp_path / "sandbox"
    (sandbox / "src" / "config").mkdir(parents=True)
    settings = sandbox / "src" / "config" / "settings.toml"
    settings.write_text(
        REAL_SETTINGS.read_text(encoding="utf-8").replace(
            "squire_export_dir = 'data/squire'",
            r"squire_export_dir = '\\fileserver\squire\input'",
        ),
        encoding="utf-8",
    )

    _redirect_squire_dir(settings)

    config = ConfigProvider(config_path=settings, base_path=sandbox)
    squire_path = config.get_squire_export_path("CON")
    assert sandbox in squire_path.parents
    # ...and it has not accidentally captured the export instead.
    assert squire_path != config.get_export_path("CON")


def test_settings_without_the_key_gain_it_under_the_existing_table(tmp_path):
    """A settings file predating [paths].squire_export_dir must still be
    contained - and must not get a SECOND [paths] table, which tomllib rejects
    outright (ConfigProvider.load raises, failing the whole preview)."""
    path = _write(tmp_path, "[paths]\n\n[system]\nlog_level = \"INFO\"\n")

    _redirect_squire_dir(path)

    text = path.read_text(encoding="utf-8")
    assert text.count("[paths]") == 1
    assert tomllib.loads(text)["paths"]["squire_export_dir"] == SANDBOX_SQUIRE_DIR


def test_settings_without_a_paths_table_gain_one(tmp_path):
    path = _write(tmp_path, '[system]\nlog_level = "INFO"')   # no trailing newline

    _redirect_squire_dir(path)

    config = tomllib.loads(path.read_text(encoding="utf-8"))
    assert config["paths"]["squire_export_dir"] == SANDBOX_SQUIRE_DIR
    assert config["system"]["log_level"] == "INFO"            # nothing else disturbed


def test_only_the_one_key_is_rewritten(tmp_path):
    """The operator's real settings are what the preview reports and logs, so
    the edit must not reflow anything else in the file."""
    original = REAL_SETTINGS.read_text(encoding="utf-8")
    path = _write(tmp_path, original)

    _redirect_squire_dir(path)

    before = [ln for ln in original.splitlines() if not ln.startswith("squire_export_dir")]
    after = [ln for ln in path.read_text(encoding="utf-8").splitlines()
             if not ln.startswith("squire_export_dir")]
    assert before == after
