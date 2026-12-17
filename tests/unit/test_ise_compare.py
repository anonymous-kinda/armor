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
    return ise_readonly.ReadOnlyIseClient(ise.url, "reader", "pw", allow_http=True)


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
    bad = ise_readonly.ReadOnlyIseClient(ise.url, "reader", "wrong", retries=0, allow_http=True)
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


# ---- review round 1 ----------------------------------------------------------------------------------------------

def test_every_request_is_a_bodyless_get_even_with_an_admin_account(ise, tmp_path, monkeypatch):
    """An ERS Admin account would succeed at a write, so this is the test that can fail if one ever appears."""
    import urllib.request
    seen = []
    real = urllib.request.OpenerDirector.open

    def spy(self, req, *a, **k):
        seen.append((req.get_method(), req.data))
        return real(self, req, *a, **k)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", spy)
    ise.state.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"
    before = dict(ise.state.anc)
    monkeypatch.setenv("ARMOR_ISE_PASSWORD", "pw")
    c = ise_readonly.ReadOnlyIseClient(ise.url, "armor", "pw", allow_http=True)
    c.list_anc()
    c.list_policies()
    assert seen and all(m == "GET" and d is None for m, d in seen)
    assert ise.state.anc == before and not ise.state.bulk


def test_mac_formats_from_ise_are_normalised(ise, tmp_path, monkeypatch):
    ise.state.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"
    rows = [asset("a", "Quarantine", macs=["aaaa.aaaa.aa01"])]
    r = run(ise, rows, tmp_path, monkeypatch)
    assert r["targets"]["a"]["status"] == "already_applied"
    assert ise_readonly.normalize_mac("AA-BB-CC-DD-EE-0F") == "aa:bb:cc:dd:ee:0f"


def test_ise_rows_normalising_to_one_mac_raise(monkeypatch):
    c = ise_readonly.ReadOnlyIseClient("https://x.invalid", "u", "p")
    monkeypatch.setattr(c, "_list", lambda path: [{"macAddress": "AA:AA:AA:AA:AA:01", "policyName": "P"},
                                                  {"macAddress": "aa-aa-aa-aa-aa-01", "policyName": "Q"}])
    with pytest.raises(ise_readonly.IseUnreachable):
        c.list_anc()


def test_several_macs_in_one_field_are_all_kept(tmp_path):
    p = write_export(tmp_path, [asset("multi", "Quarantine", macs=["aa:aa:aa:aa:aa:01\nbb:bb:bb:bb:bb:02, cc:cc:cc:cc:cc:03"])])
    assert ise_compare.load_export(p)["multi"]["macs"] == {"aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02", "cc:cc:cc:cc:cc:03"}


def test_placeholder_macs_are_discarded(tmp_path):
    p = write_export(tmp_path, [asset("x", "Quarantine", macs=["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"])])
    assert ise_compare.load_export(p)["x"]["macs"] == set()


def test_collision_uses_winner_macs_and_reconciler_tiebreak(tmp_path):
    a = asset("dup", "Quarantine", kind="workstation", macs=["aa:aa:aa:aa:aa:01"])
    b = asset("dup", "Quarantine", kind="server", macs=["bb:bb:bb:bb:bb:02"])
    a["dns_name"], b["dns_name"] = "dup.a.example", "dup.b.example"
    hosts = ise_compare.load_export(write_export(tmp_path, [a, b]))
    assert hosts["dup"]["macs"] == {"bb:bb:bb:bb:bb:02"}      # same (in_scope, dns_name) max as pipeline
    assert hosts["dup"]["kind"] == "server" and hosts["dup"]["collision"] is True


def test_unconfigured_tier_is_its_own_status(ise, tmp_path, monkeypatch):
    export = write_export(tmp_path, [asset("s", "Quarantine", kind="server", macs=["aa:aa:aa:aa:aa:30"])])
    c = client_for(ise, monkeypatch)
    r = ise_compare.compare(ise_compare.load_export(export), c.list_anc(), c.list_policies(), {})
    assert r["targets"]["s"]["status"] == "policy_not_configured"


def test_client_refuses_http_unless_told(ise):
    with pytest.raises(ValueError):
        ise_readonly.ReadOnlyIseClient(ise.url, "reader", "pw")


def test_malformed_answer_is_a_clean_failure(ise, tmp_path, monkeypatch, capsys):
    export = write_export(tmp_path, [asset("a", "Quarantine", macs=["aa:aa:aa:aa:aa:01"])])
    monkeypatch.setenv("ARMOR_ISE_PASSWORD", "pw")
    monkeypatch.setattr(ise_readonly.ReadOnlyIseClient, "_get", lambda self, path: None)
    code = ise_compare.main(["--export", str(export), "--ise-url", ise.url, "--ise-user", "reader",
                             "--allow-insecure-http"])
    assert code == 1 and "FAILED" in capsys.readouterr().err


def test_tls_self_signed_is_refused():
    with FakeIse(tls=True) as f:
        c = ise_readonly.ReadOnlyIseClient(f.url, "reader", "pw", retries=0)
        with pytest.raises(ise_readonly.IseUnreachable, match="CERTIFICATE_VERIFY_FAILED"):
            c.list_policies()


def test_environment_proxy_is_ignored(ise, monkeypatch):
    for k in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(k, raising=False)
    for k in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(k, "http://127.0.0.1:9")       # nothing listens there
    c = ise_readonly.ReadOnlyIseClient(ise.url, "reader", "pw", retries=0, allow_http=True)
    assert c.list_policies()


def test_redirect_is_refused_and_never_followed():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    hits = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(self.path)
            if self.path.startswith("/ers/"):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/elsewhere")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        c = ise_readonly.ReadOnlyIseClient(f"http://127.0.0.1:{srv.server_address[1]}", "u", "p", retries=2,
                                           allow_http=True, sleep=lambda s: None)
        with pytest.raises(ise_readonly.IseUnreachable, match="redirect"):
            c.list_policies()
    finally:
        srv.shutdown()
        srv.server_close()
    assert "/elsewhere" not in hits and len(hits) == 1          # not followed, and not retried


@pytest.fixture(autouse=True)
def only_get_leaves_the_process(monkeypatch):
    """Whatever the code does, no request that is not a bodyless GET may reach http.client (covers every way of
    sending one, not only urllib's opener)."""
    import http.client
    real_put, real_end = http.client.HTTPConnection.putrequest, http.client.HTTPConnection.endheaders

    bad = []        # recorded as well as raised: code under test may swallow the exception, the teardown may not

    def putrequest(self, method, *a, **k):
        if method != "GET":
            bad.append(f"non-GET request attempted: {method}")
            raise AssertionError(bad[-1])
        return real_put(self, method, *a, **k)

    def endheaders(self, message_body=None, **k):
        if message_body is not None:
            bad.append("a request body was attempted")
            raise AssertionError(bad[-1])
        return real_end(self, message_body, **k)

    monkeypatch.setattr(http.client.HTTPConnection, "putrequest", putrequest)
    monkeypatch.setattr(http.client.HTTPConnection, "endheaders", endheaders)
    yield
    assert not bad, bad


def test_counts_only_text_has_no_names(ise, tmp_path, monkeypatch):
    ise.state.anc["aa:aa:aa:aa:aa:01"] = "ARMOR_Q_WORKSTATION"
    r = run(ise, [asset("secrethost", "Quarantine", macs=["aa:aa:aa:aa:aa:01"]),
                  asset("othersecret", "Quarantine", macs=[])], tmp_path, monkeypatch)
    assert "secret" not in ise_compare.render(r, True)
