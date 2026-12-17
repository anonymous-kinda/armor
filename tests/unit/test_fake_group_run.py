"""utils/fake_group_run.py: the pre-flight that stands between a test run and the live groups."""
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "utils"))
import fake_group_run as F  # noqa: E402

SETTINGS = """[paths]
squire_export_dir = '\\\\share\\squire'

[regions.CON]
tenable_url = "https://x"
repository_id = "2"

[regions.CON.security_groups]
workstation = "REAL_WS"
server = "REAL_SVR"
pre_q_workstation = "REAL_PWS"
pre_q_server = "REAL_PSVR"

[regions.EUR.security_groups]
workstation = "REAL_EWS"
"""
FAKES = """[groups]
workstation = "FAKE_WS"
server = "FAKE_SVR"
pre_q_workstation = "FAKE_PWS"
pre_q_server = "FAKE_PSVR"
"""


@pytest.fixture
def install(tmp_path):
    src = tmp_path / "install"
    (src / "src" / "config").mkdir(parents=True)
    (src / "src" / "main.py").write_text("print('hi')\n")
    (src / "src" / "config" / "settings.toml").write_text(SETTINGS)
    (src / "data").mkdir()
    (src / "data" / "quarantine_state_CON.json").write_text("{}")
    fakes = tmp_path / "fakes.toml"
    fakes.write_text(FAKES)
    return src, fakes, tmp_path / "sandbox"


def groups(settings, region="CON"):
    return tomllib.loads(Path(settings).read_text())["regions"][region]["security_groups"]


def test_build_points_only_the_region_at_fakes_and_moves_squire(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    assert groups(s)["workstation"] == "FAKE_WS"
    assert groups(s, "EUR")["workstation"] == "REAL_EWS"
    squire = tomllib.loads(s.read_text())["paths"]["squire_export_dir"]
    assert Path(squire).resolve() == (sb / "squire").resolve()
    assert (sb / "data" / "quarantine_state_CON.json").exists()
    # the source install is untouched
    assert groups(src / "src" / "config" / "settings.toml")["workstation"] == "REAL_WS"


def test_build_refuses_existing_sandbox_and_source_as_sandbox(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    with pytest.raises(F.PreflightError):
        F.build_sandbox(src, sb, "CON", fakes)
    with pytest.raises(F.PreflightError):
        F.build_sandbox(src, src, "CON", fakes)


def test_preflight_passes_on_built_sandbox(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    assert F.preflight(sb, "CON", fakes, src) == []


def test_preflight_refuses_a_real_group_even_if_one_fake_remains(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace("FAKE_SVR", "REAL_SVR"))
    problems = F.preflight(sb, "CON", fakes, src)
    assert any("server" in p and "not on the fake list" in p for p in problems)
    assert any("production" in p for p in problems)


def test_preflight_refuses_missing_group_key_and_empty_list(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace('pre_q_server = "FAKE_PSVR"\n', ""))
    assert any("pre_q_server" in p for p in F.preflight(sb, "CON", fakes, src))
    empty = sb.parent / "empty.toml"
    empty.write_text("[groups]\n")
    with pytest.raises(F.PreflightError):
        F.load_fake_list(empty)


def test_preflight_refuses_fake_list_that_overlaps_production(install):
    src, fakes, sb = install
    bad = sb.parent / "bad.toml"
    bad.write_text(FAKES.replace("FAKE_WS", "real_ws"))
    with pytest.raises(F.PreflightError):
        F.build_sandbox(src, sb, "CON", bad)


def test_preflight_refuses_squire_dir_outside_sandbox(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    text = tomllib.loads(s.read_text())["paths"]["squire_export_dir"]
    s.write_text(s.read_text().replace(text, "\\\\\\\\share\\\\squire"))
    assert any("squire" in p for p in F.preflight(sb, "CON", fakes, src))


def test_run_does_not_launch_when_preflight_fails(install, monkeypatch):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace("FAKE_WS", "REAL_WS"))
    called = []
    monkeypatch.setattr(F.subprocess, "call", lambda *a, **k: called.append(a) or 0)
    assert F.run(sb, "CON", fakes, src) == 3
    assert not called


def test_allowed_prints_normalised_names(install, capsys):
    _, fakes, _ = install
    assert F.main(["allowed", str(fakes)]) == 0
    assert '"fake_ws"' in capsys.readouterr().out


def test_cli_check_exit_code(install):
    src, fakes, sb = install
    assert F.main(["build", "--region", "CON", "--fake-groups", str(fakes), "--sandbox", str(sb), "--source", str(src)]) == 0
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace("FAKE_WS", "REAL_WS"))
    assert F.main(["check", "--region", "CON", "--fake-groups", str(fakes), "--sandbox", str(sb), "--source", str(src)]) == 3
