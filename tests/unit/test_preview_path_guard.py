"""preview_run must refuse to start when the sandbox copy of settings.toml still
names a path outside the sandbox. The squire_export_dir rewrite covers the one
key it knows; this guard covers every other key, known or not."""
import sys
from pathlib import Path

import pytest

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import preview_run  # noqa: E402
from preview_run import find_escaping_paths  # noqa: E402

REAL_SETTINGS = Path(__file__).resolve().parents[2] / "src" / "config" / "settings.toml"


def _settings(tmp_path: Path, extra: str = "", paths: str = "squire_export_dir = 'data/squire_preview'") -> Path:
    base = REAL_SETTINGS.read_text(encoding="utf-8")
    base = "\n".join(l for l in base.splitlines() if not l.lstrip().startswith("squire_export_dir"))
    base = base.replace("[paths]", "[paths]\n" + paths, 1)
    path = tmp_path / "settings.toml"
    path.write_text(base + "\n" + extra + "\n", encoding="utf-8")
    return path


def test_shipped_settings_after_redirect_are_clean(tmp_path):
    assert find_escaping_paths(_settings(tmp_path)) == []


@pytest.mark.parametrize("value", [
    r"'\\fileserver\share\input'",   # UNC
    "'//fileserver/share/input'",    # UNC, forward slashes
    "'D:\\\\squire\\\\input'",       # drive letter
    "'/srv/squire/input'",           # posix absolute
    "'data/../../elsewhere'",        # relative escape
])
def test_paths_table_value_outside_sandbox_is_reported(tmp_path, value):
    found = find_escaping_paths(_settings(tmp_path, paths=f"squire_export_dir = {value}"))
    assert any("squire_export_dir" in f for f in found)


def test_unknown_key_in_paths_table_is_reported(tmp_path):
    found = find_escaping_paths(_settings(tmp_path, paths="squire_export_dir = 'data/x'\nextra_out = 'C:\\\\out'"))
    assert any("extra_out" in f for f in found)


def test_path_named_key_in_another_table_is_reported(tmp_path):
    extra = "[squire.exports.second]\ndirectory = '\\\\\\\\host\\\\share'\nfilename = '{region}_x.json'"
    found = find_escaping_paths(_settings(tmp_path, extra=extra))
    assert any("directory" in f for f in found)


def test_regex_with_backslashes_is_not_a_path(tmp_path):
    extra = "[quarantine_probe]\nvirtual_host_pattern = '\\\\\\\\d+/x'"
    assert find_escaping_paths(_settings(tmp_path, extra=extra)) == []


def test_build_sandbox_refuses_before_anything_runs(tmp_path):
    from _common import Artifacts
    base = tmp_path / "install"
    (base / "src" / "config").mkdir(parents=True)
    (base / "data").mkdir()
    (base / "src" / "config" / "settings.toml").write_text(
        _settings(tmp_path, extra="[squire.exports.s]\ndirectory = '/srv/out'").read_text(encoding="utf-8"),
        encoding="utf-8")
    art = Artifacts(base=base, region="ENT")
    with pytest.raises(SystemExit) as exc:
        preview_run._build_sandbox(art, tmp_path / "sb")
    assert "outside the sandbox" in str(exc.value)


def test_sandbox_equal_to_install_root_is_refused(tmp_path):
    from _common import Artifacts
    base = tmp_path / "install"
    (base / "data").mkdir(parents=True)
    art = Artifacts(base=base, region="ENT")
    with pytest.raises(SystemExit):
        preview_run._refuse_unsafe_sandbox(art, base)
    with pytest.raises(SystemExit):
        preview_run._refuse_unsafe_sandbox(art, base / "data")
    preview_run._refuse_unsafe_sandbox(art, tmp_path / "elsewhere")
