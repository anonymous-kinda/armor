"""
utils/ise_compare.py: read-only comparison of a production export against what ISE holds.

The tool has no write path at all, so the proofs here are (1) a fake ISE that implements writes records only GETs
after a full run, (2) the module source contains no write verb, and (3) the comparison buckets are right.
"""
import json
import re
import sys
from pathlib import Path

import pytest

UTILS = Path(__file__).resolve().parents[2] / "utils"
if str(UTILS) not in sys.path:
    sys.path.insert(0, str(UTILS))

import ise_compare  # noqa: E402
import ise_readonly  # noqa: E402
from tests.ise_fake.fake_ise import FakeIse  # noqa: E402

POL = {"quarantine_server": "ARMOR_Q_SERVER", "quarantine_workstation": "ARMOR_Q_WORKSTATION",
       "pre_quarantine_server": "ARMOR_PQ_SERVER", "pre_quarantine_workstation": "ARMOR_PQ_WORKSTATION"}


def asset(name, phase, kind="workstation", macs=(), in_scope=True):
    return {"name": name, "dns_name": f"{name}.corp.example", "lifecycle_phase": phase, "asset_type": kind,
            "in_scope": in_scope, "mac_address": macs[0] if macs else "",
            "vulnerabilities": [{"mac_address": m} for m in macs[1:]]}


def write_export(tmp_path, rows):
    p = tmp_path / "export.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    return p


@pytest.fixture
def ise():
    with FakeIse() as f:
        yield f


def client_for(ise, monkeypatch):
    monkeypatch.setenv("ARMOR_ISE_PASSWORD", "pw")
    return ise_readonly.ReadOnlyIseClient(ise.url, "reader", "pw")


def run(ise, rows, tmp_path, monkeypatch):
    export = write_export(tmp_path, rows)
    c = client_for(ise, monkeypatch)
    return ise_compare.compare(ise_compare.load_export(export), c.list_anc(), c.list_policies(), POL)


def test_buckets(ise, tmp_path, monkeypatch):
    s = ise.state
    s.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"      # applied, matches
    s.anc["aa:aa:aa:aa:aa:02"] = "ARMOR_PQ_WORKSTATION"     # other policy than target
    s.anc["aa:aa:aa:aa:aa:03"] = "ARMOR_Q_WORKSTATION"      # one of two NICs only
    s.anc["aa:aa:aa:aa:aa:05"] = "ARMOR_Q_WORKSTATION"      # held, host no longer a target
    s.anc["aa:aa:aa:aa:aa:99"] = "ARMOR_Q_WORKSTATION"      # nobody's
    s.anc["aa:aa:aa:aa:aa:77"] = "SOME_OTHER_TEAM_POLICY"   # foreign
    rows = [asset("applied", "Quarantine", macs=["AA-AA-AA-AA-AA-01"]),
            asset("other", "Quarantine", macs=["aa:aa:aa:aa:aa:02"]),
            asset("partial", "Quarantine", macs=["aa:aa:aa:aa:aa:03", "aa:aa:aa:aa:aa:04"]),
            asset("fresh", "PreQuarantine", macs=["aa:aa:aa:aa:aa:06"]),
            asset("nomac", "Quarantine", macs=[]),
            asset("released", "Compliant", macs=["aa:aa:aa:aa:aa:05"]),
            asset("outofscope", "Compliant", macs=["aa:aa:aa:aa:aa:08"], in_scope=False)]
    r = run(ise, rows, tmp_path, monkeypatch)
    assert r["targets"]["applied"]["status"] == "already_applied"
    assert r["targets"]["other"]["status"] == "other_policy"
    assert r["targets"]["partial"]["status"] == "partial"
    assert r["targets"]["fresh"]["status"] == "would_apply"
    assert r["targets"]["fresh"]["expected_policy"] == "ARMOR_PQ_WORKSTATION"
    assert r["targets"]["nomac"]["status"] == "unmappable"
    assert r["would_release"] == ["released"]
    assert r["unmatched_ise_entries"] == {"count": 1, "policies": {"ARMOR_Q_WORKSTATION": 1}}
    assert r["foreign_policy_entries"] == 1
    assert r["counts"]["targets"] == 5
    assert r["counts"]["by_status"] == {"already_applied": 1, "other_policy": 1, "partial": 1, "would_apply": 1,
                                        "unmappable": 1}


def test_server_gets_server_policy(ise, tmp_path, monkeypatch):
    r = run(ise, [asset("srv", "Quarantine", kind="server", macs=["aa:aa:aa:aa:aa:10"])], tmp_path, monkeypatch)
    assert r["targets"]["srv"]["expected_policy"] == "ARMOR_Q_SERVER"


def test_mac_shared_by_two_hosts_is_ambiguous_not_matched(ise, tmp_path, monkeypatch):
    ise.state.anc["aa:aa:aa:aa:aa:20"] = "ARMOR_Q_WORKSTATION"
    rows = [asset("one", "Quarantine", macs=["aa:aa:aa:aa:aa:20"]), asset("two", "Compliant", macs=["aa:aa:aa:aa:aa:20"])]
    r = run(ise, rows, tmp_path, monkeypatch)
    assert r["targets"]["one"]["status"] == "ambiguous_mac"
    assert "two" not in r["would_release"]
    assert r["ambiguous_macs"] == 1


def test_only_reads_reach_ise(ise, tmp_path, monkeypatch):
    ise.state.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"
    export = write_export(tmp_path, [asset("a", "Quarantine", macs=["aa:aa:aa:aa:aa:01"])])
    monkeypatch.setenv("ARMOR_ISE_PASSWORD", "pw")
    out = tmp_path / "report.json"
    code = ise_compare.main(["--export", str(export), "--ise-url", ise.url, "--ise-user", "reader",
                             "--policy", "quarantine_workstation=ARMOR_Q_WORKSTATION",
                             "--policy", "quarantine_server=ARMOR_Q_SERVER",
                             "--policy", "pre_quarantine_workstation=ARMOR_PQ_WORKSTATION",
                             "--policy", "pre_quarantine_server=ARMOR_PQ_SERVER",
                             "--json-out", str(out), "--allow-insecure-http"])
    assert code == 0
    assert ise.state.calls and {m for m, _, _ in ise.state.calls} == {"GET"}
    assert json.loads(out.read_text())["targets"]["a"]["status"] == "already_applied"
    assert ise.state.anc == {"aa:aa:aa:aa:aa:01": "ARMOR_Q_WORKSTATION"}


def test_works_with_an_operator_account_and_fails_on_bad_credentials(ise, monkeypatch):
    c = client_for(ise, monkeypatch)
    assert c.list_policies()
    bad = ise_readonly.ReadOnlyIseClient(ise.url, "reader", "wrong", retries=0)
    with pytest.raises(ise_readonly.IseUnreachable):
        bad.list_anc()


def test_partial_list_is_an_error_not_a_roster(ise, monkeypatch):
    ise.state.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"
    ise.state.truncate_lists = True
    with pytest.raises(ise_readonly.IseUnreachable):
        client_for(ise, monkeypatch).list_anc()


def test_unknown_policy_name_is_reported(ise, tmp_path, monkeypatch):
    bad = dict(POL, quarantine_server="NOT_ON_THIS_ISE")
    export = write_export(tmp_path, [asset("s", "Quarantine", kind="server", macs=["aa:aa:aa:aa:aa:30"])])
    c = client_for(ise, monkeypatch)
    r = ise_compare.compare(ise_compare.load_export(export), c.list_anc(), c.list_policies(), bad)
    assert r["policies_missing_on_ise"] == ["quarantine_server"]


def test_http_refused_without_flag(ise, tmp_path, monkeypatch):
    monkeypatch.setenv("ARMOR_ISE_PASSWORD", "pw")
    export = write_export(tmp_path, [asset("a", "Quarantine", macs=["aa:aa:aa:aa:aa:01"])])
    with pytest.raises(SystemExit):
        ise_compare.main(["--export", str(export), "--ise-url", ise.url, "--ise-user", "reader"])
    assert ise.state.calls == []


def test_counts_only_hides_host_names(ise, tmp_path, monkeypatch):
    ise.state.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"
    r = run(ise, [asset("secrethost", "Quarantine", macs=["aa:aa:aa:aa:aa:01"])], tmp_path, monkeypatch)
    assert "secrethost" not in json.dumps(ise_compare.counts_only(r))
    assert ise_compare.counts_only(r)["counts"]["targets"] == 1


@pytest.mark.parametrize("module", ["ise_readonly.py", "ise_compare.py"])
def test_no_write_path_in_source(module):
    src = (UTILS / module).read_text()
    code = "\n".join(l for l in src.splitlines() if not l.strip().startswith("#"))
    for verb in ("PUT", "POST", "DELETE", "PATCH"):
        assert not re.search(rf"[\"']{verb}[\"']", code), verb
    for word in ("apply", "clear", "bulk", "ancendpoint/apply", "data=", "add_to_group", "remove_from_group"):
        assert not re.search(rf"\b{re.escape(word)}\b", code), word
