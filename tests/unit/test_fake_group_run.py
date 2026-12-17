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
    assert groups(s, "EUR")["workstation"] == ""  # other regions cannot be switched to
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
    src, fakes, _ = install
    assert F.main(["allowed", str(fakes), "--source", str(src)]) == 0
    assert '"fake_ws"' in capsys.readouterr().out


def test_cli_check_exit_code(install):
    src, fakes, sb = install
    assert F.main(["build", "--region", "CON", "--fake-groups", str(fakes), "--sandbox", str(sb), "--source", str(src)]) == 0
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace("FAKE_WS", "REAL_WS"))
    assert F.main(["check", "--region", "CON", "--fake-groups", str(fakes), "--sandbox", str(sb), "--source", str(src)]) == 3


def test_allowed_refuses_overlap_with_production(install):
    src, fakes, sb = install
    bad = sb.parent / "bad2.toml"
    bad.write_text(FAKES.replace("FAKE_WS", "Real_WS"))
    assert F.main(["allowed", str(bad), "--source", str(src)]) == 3


def test_fake_list_rejects_unknown_group_key_and_ldap_chars(install):
    _, _, sb = install
    for body in (FAKES + 'spare = "X"\n', FAKES.replace("FAKE_WS", "FAKE*")):
        f = sb.parent / "x.toml"
        f.write_text(body)
        with pytest.raises(F.PreflightError):
            F.load_fake_list(f)


def test_preflight_refuses_placeholder_production_source(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = src / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace("REAL_", "<REAL>_"))
    assert any("no real group names" in p for p in F.preflight(sb, "CON", fakes, src))


def test_preflight_refuses_approve_pending_true(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text() + "\n[authorization.CON]\napprove_pending = true\n")
    assert any("approve_pending" in p for p in F.preflight(sb, "CON", fakes, src))


@pytest.mark.parametrize("value", ['true', '"true"', '1'])
def test_preflight_refuses_any_truthy_approve_pending(install, value):
    # The provider's own reading is not what matters here: anything but a plain
    # false/absent might be honoured by some code path, so the sandbox refuses it.
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text() + f"\n[authorization.CON]\napprove_pending = {value}\n")
    assert any("approve_pending" in p for p in F.preflight(sb, "CON", fakes, src))


@pytest.mark.parametrize("tail", ["\n[authorization.CON]\napprove_pending = false\n", "\n[authorization.CON]\n", ""])
def test_preflight_accepts_false_or_absent_approve_pending(install, tail):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text() + tail)
    assert not any("approve_pending" in p for p in F.preflight(sb, "CON", fakes, src))


@pytest.mark.parametrize("name", ["armor'fake", "it's"])
def test_build_refuses_sandbox_path_with_quote_before_creating_anything(install, name):
    src, fakes, sb = install
    target = sb.parent / name / "sb"
    with pytest.raises(F.PreflightError, match="'"):
        F.build_sandbox(src, target, "CON", fakes)
    assert not (sb.parent / name).exists()


@pytest.mark.parametrize("unc", ["\\\\fileserver.example.test\\share\\sb", "//fileserver.example.test/share/sb"])
def test_build_refuses_unc_sandbox_before_creating_anything(install, unc, monkeypatch):
    src, fakes, _ = install
    made = []
    # Recorded, never performed: off Windows "\\\\host\\share" is a relative path and
    # "//host" is the filesystem root, so a regression must not create either.
    monkeypatch.setattr(F.shutil, "copytree", lambda *a, **k: made.append(a))
    monkeypatch.setattr(Path, "mkdir", lambda self, *a, **k: made.append(self))
    with pytest.raises(F.PreflightError, match="UNC"):
        F.build_sandbox(src, Path(unc), "CON", fakes)
    assert made == []


def test_probe_refuses_when_provider_resolves_elsewhere(install, tmp_path, monkeypatch):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    # no real provider in the toy sandbox: the probe cannot prove anything, so it must refuse
    assert F.probe_import(sb)


def test_probe_passes_on_a_real_sandbox_and_ignores_pythonpath(tmp_path, monkeypatch):
    repo = Path(__file__).resolve().parents[2]
    sb = tmp_path / "sb"
    import shutil
    shutil.copytree(repo / "src", sb / "src", ignore=shutil.ignore_patterns("__pycache__"))
    other = tmp_path / "other"
    shutil.copytree(repo / "src", other / "src", ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setenv("PYTHONPATH", str(other))
    assert F.probe_import(sb) == []


def test_extra_double_dash_is_dropped(install, monkeypatch):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    seen = []
    monkeypatch.setattr(F, "probe_import", lambda s: [])
    monkeypatch.setattr(F, "check_groups_in_ad", lambda *a: [])
    monkeypatch.setattr(F.subprocess, "call", lambda cmd, **k: seen.append(cmd) or 0)
    assert F.run(sb, "CON", fakes, src, ["--", "--debug"]) == 0
    assert seen[0][-1] == "--debug" and "--" not in seen[0]


@pytest.mark.parametrize("extra", [["--region", "EUR"], ["--reg", "EUR"], ["--regio=EUR"], ["--debug", "--mock-data"], ["--mock-data", "--region"]])
def test_extras_that_could_switch_region_are_refused(install, monkeypatch, extra):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    called = []
    monkeypatch.setattr(F, "probe_import", lambda s: [])
    monkeypatch.setattr(F.subprocess, "call", lambda *a, **k: called.append(a) or 0)
    assert F.run(sb, "CON", fakes, src, extra) == 3 and not called


def test_extras_allow_debug_and_mock_data(install, monkeypatch):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    monkeypatch.setattr(F, "probe_import", lambda s: [])
    monkeypatch.setattr(F, "check_groups_in_ad", lambda *a: [])
    monkeypatch.setattr(F.subprocess, "call", lambda *a, **k: 0)
    assert F.run(sb, "CON", fakes, src, ["--debug", "--mock-data", "m.json"]) == 0


def test_preflight_refuses_groups_left_on_another_region(install):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    s = sb / "src" / "config" / "settings.toml"
    s.write_text(s.read_text().replace('workstation = ""', 'workstation = "FAKE_WS"', 1))
    assert any("region EUR" in p for p in F.preflight(sb, "CON", fakes, src))


# --- AD check: a fake group nested in another group, or one that cannot be checked, refuses the run ---

GROUPS = ["FAKE_WS", "FAKE_SVR"]


def _ok(name):
    return [{"distinguishedName": f"CN={name},OU=Test,DC=example,DC=test", "memberOf": [], "parents": []}]


def test_ad_verdict_passes_when_each_group_is_one_unnested_object():
    assert F.ad_group_problems({n: _ok(n) for n in GROUPS}, GROUPS) == []


def test_ad_verdict_refuses_a_nested_group():
    rows = {n: _ok(n) for n in GROUPS}
    rows["FAKE_SVR"][0]["memberOf"] = ["CN=Parent,OU=Groups,DC=example,DC=test"]
    problems = F.ad_group_problems(rows, GROUPS)
    assert len(problems) == 1 and "FAKE_SVR" in problems[0] and "member of" in problems[0]


@pytest.mark.parametrize("member_of", ["CN=Parent,DC=example,DC=test", ("CN=Parent,DC=example,DC=test",)])
def test_ad_verdict_refuses_nesting_however_the_value_is_shaped(member_of):
    rows = {n: _ok(n) for n in GROUPS}
    rows["FAKE_WS"][0]["memberOf"] = member_of
    assert F.ad_group_problems(rows, GROUPS)


@pytest.mark.parametrize("found", [[], _ok("FAKE_WS") + _ok("FAKE_WS")])
def test_ad_verdict_refuses_a_group_that_is_not_exactly_one_object(found):
    rows = {n: _ok(n) for n in GROUPS}
    rows["FAKE_WS"] = found
    problems = F.ad_group_problems(rows, GROUPS)
    assert len(problems) == 1 and "FAKE_WS" in problems[0]


def test_ad_verdict_refuses_a_group_with_no_answer():
    problems = F.ad_group_problems({"FAKE_WS": _ok("FAKE_WS")}, GROUPS)
    assert len(problems) == 1 and "FAKE_SVR" in problems[0]


def test_ad_verdict_refuses_a_row_without_a_dn():
    rows = {n: _ok(n) for n in GROUPS}
    rows["FAKE_WS"] = [{"memberOf": []}]
    assert F.ad_group_problems(rows, GROUPS)


class _Done:
    def __init__(self, rc, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def test_ad_check_that_cannot_run_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(F.subprocess, "run", lambda *a, **k: _Done(1, "", "ModuleNotFoundError: win32com"))
    problems = F.check_groups_in_ad(tmp_path, "CON", GROUPS)
    assert len(problems) == 1 and "cannot check" in problems[0]


@pytest.mark.parametrize("out", ["", "not json", "[]", '{"FAKE_WS": "x"}'])
def test_ad_check_with_unreadable_output_refuses(tmp_path, monkeypatch, out):
    monkeypatch.setattr(F.subprocess, "run", lambda *a, **k: _Done(0, out))
    assert F.check_groups_in_ad(tmp_path, "CON", GROUPS)


def test_ad_check_runs_isolated_in_the_sandbox_and_reads_its_answer(tmp_path, monkeypatch):
    import json
    seen = {}

    def fake_run(cmd, **k):
        seen["cmd"], seen["k"] = cmd, k
        return _Done(0, json.dumps({n: _ok(n) for n in GROUPS}))
    monkeypatch.setattr(F.subprocess, "run", fake_run)
    assert F.check_groups_in_ad(tmp_path, "CON", GROUPS) == []
    assert seen["cmd"][1] == "-I" and seen["cmd"][-3:] == ["CON"] + GROUPS
    assert seen["k"]["cwd"] == str(tmp_path.resolve()) and "PYTHONPATH" not in seen["k"]["env"]


def test_ad_probe_queries_groups_read_only():
    probe = F._AD_PROBE
    assert "execute_query" in probe and "escape_filter_value" in probe
    for write in ("add_to_group", "remove_from_group", "SetInfo", "Put(", ".Add(", ".Remove("):
        assert write not in probe


def test_run_refuses_when_ad_check_reports_a_problem(install, monkeypatch):
    src, fakes, sb = install
    F.build_sandbox(src, sb, "CON", fakes)
    asked, called = [], []
    monkeypatch.setattr(F, "probe_import", lambda s: [])
    monkeypatch.setattr(F, "check_groups_in_ad", lambda s, r, names: asked.append(sorted(names)) or ["FAKE_WS is nested"])
    monkeypatch.setattr(F.subprocess, "call", lambda *a, **k: called.append(a) or 0)
    assert F.run(sb, "CON", fakes, src, []) == F.EXIT_PREFLIGHT and not called
    assert asked == [sorted(["FAKE_WS", "FAKE_SVR", "FAKE_PWS", "FAKE_PSVR"])]


def test_ad_verdict_refuses_a_group_another_group_lists_as_member():
    # memberOf can read as empty when the field read fails; the reverse member= search must agree.
    rows = {n: _ok(n) for n in GROUPS}
    rows["FAKE_WS"][0]["parents"] = ["CN=Parent,DC=example,DC=test"]
    problems = F.ad_group_problems(rows, GROUPS)
    assert len(problems) == 1 and "FAKE_WS" in problems[0]


@pytest.mark.parametrize("parents", [None, "CN=Parent,DC=example,DC=test"])
def test_ad_verdict_refuses_when_the_reverse_search_has_no_usable_answer(parents):
    rows = {n: _ok(n) for n in GROUPS}
    if parents is None:
        del rows["FAKE_WS"][0]["parents"]
    else:
        rows["FAKE_WS"][0]["parents"] = parents
    assert F.ad_group_problems(rows, GROUPS)


def test_ad_probe_cross_checks_with_a_member_search():
    assert "(member=" in F._AD_PROBE


@pytest.mark.parametrize("exc", [OSError("no interpreter"), F.subprocess.TimeoutExpired("python", 1)])
def test_ad_check_that_errors_or_hangs_refuses_with_a_problem(tmp_path, monkeypatch, exc):
    def boom(*a, **k):
        assert k.get("timeout")
        raise exc
    monkeypatch.setattr(F.subprocess, "run", boom)
    problems = F.check_groups_in_ad(tmp_path, "CON", GROUPS)
    assert len(problems) == 1 and "cannot check" in problems[0]
