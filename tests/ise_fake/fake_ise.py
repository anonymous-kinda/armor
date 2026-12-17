# Copied unchanged from armor-iii sandbox/ise_sim/fake_ise.py (design/system-data-flow-plan). Test double only:
# it implements writes so a test can prove the read-only tool never calls them. Do not import from src/ or utils/.
"""A fake Cisco ISE: ERS ANC endpoints over HTTP, an endpoint/session table, simulated CoA.

Verified against Cisco docs (see the investigation, section 3): PUT .../ancendpoint/apply and
/clear, GET .../ancendpoint, PUT .../bulk/submit (202) + GET .../bulk/{id}, ERS off
by default, ERS Admin writes / ERS Operator reads, single-endpoint apply that silently keeps
the LAST macAddress if two are sent, an ANC policy that does nothing unless an authorization
rule matches it.  Everything else is an ASSUMPTION (see ASSUMPTIONS.md) with a switch below.

Time is a simulated clock (tick()) so CoA delay needs no sleeping.
"""
import base64
import collections
import itertools
import json
import os
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

NORMAL = "normal"
DENY_ALL = "deny_all"
# ISE 3.2's own error titles for the two ordinary ANC errors; it sends both as HTTP 500 (lab, 2026-12-11).
POLICY_NOT_CONFIGURED = "Policy is not configured"
MAC_NOT_ASSOCIATED = "mac address is not associated with a policy"


def profile_for_policy(policy: str) -> str:
    """The authorization rule the ISE team would write: ANC policy -> access profile."""
    if policy.startswith("ARMOR_Q_"):
        return "dacl_quarantine"
    if policy.startswith("ARMOR_PQ_"):
        return "dacl_prequarantine"
    return NORMAL


class IseState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.clock = 0
        self.policies: set = set()
        self.anc: Dict[str, str] = {}          # mac -> ANC policy name
        # mac -> {host, active, effective, coa}. ASSUMPTION A3: ISE's endpoint/session data
        # carries the machine name for 802.1X computer authentication.
        self.endpoints: Dict[str, dict] = {}
        self.pending_coa: List[tuple] = []     # (due_clock, mac)
        self.bulk: Dict[str, dict] = {}
        self._bulk_ids = itertools.count(1)
        self.calls: List[tuple] = []           # ISE-side log: (method, path, user)
        # Per-route request counter: "GET /ers/config/ancendpoint/<id>", query string dropped and every by-id path
        # collapsed, so a test can assert a call budget without caring which ids were read.
        self.call_counts: collections.Counter = collections.Counter()
        self.accounts = {"armor": ("pw", "ERS Admin"), "reader": ("pw", "ERS Operator")}
        # ---- switches (each maps to an entry in ASSUMPTIONS.md or a failure case) ----
        self.ers_enabled = True                # verified: off by default, resets after upgrade
        self.down = False                      # ISE unreachable
        self.silent_drop = False               # apply answers 2xx but persists nothing
        self.authz_rule_present = True         # verified: ANC does nothing without a matching rule
        self.coa_mode = "ok"                   # ok | nak | delay      (A1)
        self.coa_delay = 0
        self.single_policy_per_endpoint = True  # A2
        self.page_cap = 20                     # ERS default page size when the caller sends none; max 100
        self.fail_next = 0                     # answer the next N requests with fail_status (503 unless set)
        self.fail_status = 503
        self.throttle_next = 0                 # answer the next N requests with 429 + Retry-After
        self.bulk_polls_to_complete = 0        # a bulk job reads RUNNING this many times first
        self.truncate_lists = False            # lists claim a total larger than the rows they return
        self.names_machines = True             # A3: False = ISE lists MACs and sessions but no machine name
        self.network_fail_mode = "open"        # open | closed: what a re-auth gets while ISE is down (A6)
        self.reissue_anc_ids = False           # real ISE may give a NEW ANC id whenever an association is applied/cleared
        self.mnt_paths = ("/admin/API/mnt/Session/ActiveList", "/admin/API/mnt/Session/ActiveSessionsList")  # which MnT paths answer
        self.mnt_reads = 0                     # ActiveList reads served so far
        self.mnt_skew_from_read = None         # from this read number on, noOfActiveSession is off by one (churn between reads)
        self.by_id_404 = False                 # a by-id ANC read answers 404 for every id (node behind a VIP, read off)
        self._anc_id_of: Dict[str, str] = {}   # mac -> current ANC id
        self._anc_mac_of: Dict[str, str] = {}  # ANC id -> mac
        self._id_gen = itertools.count(1)

    def _sync_anc_ids(self) -> None:
        """Ids exist for exactly the MACs in `anc`; a test may edit `anc` directly, so this runs at every read."""
        for mac in [m for m in self._anc_id_of if m not in self.anc]:
            self._anc_mac_of.pop(self._anc_id_of.pop(mac), None)
        for mac in self.anc:
            if mac not in self._anc_id_of:
                i = f"anc-g{next(self._id_gen)}-{mac}" if self.reissue_anc_ids else f"anc-{mac}"
                self._anc_id_of[mac] = i
                self._anc_mac_of[i] = mac

    def anc_id(self, mac: str) -> str:
        self._sync_anc_ids()
        return self._anc_id_of[mac]

    def mac_of_anc_id(self, anc_id: str) -> Optional[str]:
        self._sync_anc_ids()
        return self._anc_mac_of.get(anc_id)

    def _reissue(self, mac: str) -> None:
        """Called after a write: with the switch on, the MAC's association gets a new id (the old one is gone)."""
        if self.reissue_anc_ids and mac in self._anc_id_of:
            self._anc_mac_of.pop(self._anc_id_of.pop(mac), None)

    def reset_call_counts(self) -> None:
        self.calls.clear()
        self.call_counts.clear()

    def seed_scale(self, sessions: int, anc_entries: int, anc_policy: str = "ARMOR_Q_WORKSTATION",
                   host_fmt: str = "pc{:05d}") -> None:
        """Production-sized state in milliseconds: `sessions` live endpoints (one made-up MAC and machine name each,
        02:00:... so none can be a real address), the first `anc_entries` of which hold `anc_policy`."""
        with self.lock:
            for i in range(sessions):
                mac = f"02:00:{(i >> 24) & 255:02x}:{(i >> 16) & 255:02x}:{(i >> 8) & 255:02x}:{i & 255:02x}"
                self.endpoints[mac] = {"host": host_fmt.format(i), "active": True, "effective": NORMAL, "coa": ""}
                if i < anc_entries:
                    self.anc[mac] = anc_policy
                    self.endpoints[mac]["effective"] = self.effective_for(mac)

    # ---- enforcement model -------------------------------------------------
    def effective_for(self, mac: str) -> str:
        policy = self.anc.get(mac)
        if policy and self.authz_rule_present:
            return profile_for_policy(policy)
        return NORMAL

    def _send_coa(self, mac: str) -> None:
        ep = self.endpoints.get(mac)
        if not ep or not ep["active"]:
            return  # no live session: takes effect at the next authentication
        if self.coa_mode == "nak":
            ep["coa"] = "NAK"
            return
        due = self.clock + (self.coa_delay if self.coa_mode == "delay" else 0)
        self.pending_coa.append((due, mac))
        ep["coa"] = "PENDING"
        self._settle()

    def _settle(self) -> None:
        still = []
        for due, mac in self.pending_coa:
            if due <= self.clock and mac in self.endpoints:
                self.endpoints[mac]["effective"] = self.effective_for(mac)
                self.endpoints[mac]["coa"] = "ACK"
            else:
                still.append((due, mac))
        self.pending_coa = still

    def tick(self, n: int = 1) -> None:
        with self.lock:
            self.clock += n
            self._settle()

    # ---- test-side controls (the "network") -------------------------------
    def connect(self, mac: str, host: str) -> None:
        with self.lock:
            self.endpoints[mac] = {"host": host, "active": True,
                                   "effective": self.effective_for(mac), "coa": ""}

    def disconnect(self, mac: str) -> None:
        with self.lock:
            if mac in self.endpoints:
                self.endpoints[mac]["active"] = False

    def reauthenticate(self, mac: str) -> str:
        """The endpoint authenticates again (reboot, port flap, 802.1X timer)."""
        with self.lock:
            ep = self.endpoints[mac]
            ep["active"] = True
            if self.down:
                ep["effective"] = NORMAL if self.network_fail_mode == "open" else DENY_ALL
            else:
                ep["effective"] = self.effective_for(mac)
            return ep["effective"]

    # ---- ANC operations ----------------------------------------------------
    def apply(self, mac: str, policy: str) -> Optional[str]:
        """Returns an error string, or None on success."""
        if policy not in self.policies:
            return POLICY_NOT_CONFIGURED
        if not self.silent_drop:
            if self.single_policy_per_endpoint or self.anc.get(mac) is None:
                self.anc[mac] = policy
                self._reissue(mac)
            elif self.anc.get(mac) != policy:
                return "endpoint already has an ANC policy"
            self._send_coa(mac)
        return None

    def clear(self, mac: str) -> Optional[str]:
        if mac not in self.anc:
            return MAC_NOT_ASSOCIATED            # A4: error, not silent success
        if not self.silent_drop:
            del self.anc[mac]
            self._reissue(mac)
            self._send_coa(mac)
        return None


def _additional(body: dict) -> Dict[str, str]:
    """ERS apply/clear body. A repeated name keeps the LAST value, silently (verified quirk)."""
    out: Dict[str, str] = {}
    for item in body.get("OperationAdditionalData", {}).get("additionalData", []):
        out[item["name"]] = item["value"]
    return out


class _Handler(BaseHTTPRequestHandler):
    state: IseState

    def log_message(self, *a):  # silence
        pass

    def _send(self, status: int, payload=None):
        data = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _err(self, status: int, msg: str):
        self._send(status, {"ERSResponse": {"messages": [{"title": msg, "type": "ERROR"}]}})

    def _auth(self, write: bool) -> bool:
        raw = self.headers.get("Authorization", "")
        try:
            user, pw = base64.b64decode(raw.split(" ", 1)[1]).decode().split(":", 1)
        except Exception:
            self._err(401, "unauthenticated")
            return False
        acct = self.state.accounts.get(user)
        if not acct or acct[0] != pw:
            self._err(401, "bad credentials")
            return False
        # A8: the real ERS answers 415 to a GET that sends a Content-Type, and to any call whose Accept is not JSON
        # (seen on a Cisco DevNet sandbox, ISE 3.2).
        if self.path.startswith("/ers/") and "json" not in self.headers.get("Accept", ""):
            self._err(415, "Illegal Request Header: one or more of accept / content-type / ers-media-type headers is not supported")
            return False
        if self.command == "GET" and self.headers.get("Content-Type"):
            self._err(415, "Illegal Request Header: one or more of accept / content-type / ers-media-type headers is not supported")
            return False
        if write and acct[1] != "ERS Admin":
            self._err(403, "ERS Operator is read-only")
            return False
        self.state.calls.append((self.command, self.path, user))
        route = urlparse(self.path).path
        for prefix in ("/ers/config/ancendpoint/anc-", "/ers/config/endpoint/id-", "/ers/config/ancendpoint/bulk/"):
            if route.startswith(prefix):
                route = prefix + "<id>"
        self.state.call_counts[f"{self.command} {route}"] += 1
        return True

    def _gate(self) -> bool:
        if self.state.throttle_next > 0:
            self.state.throttle_next -= 1
            data = json.dumps({"ERSResponse": {"messages": [{"title": "Too many requests"}]}}).encode()
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return False
        if self.state.fail_next > 0:
            self.state.fail_next -= 1
            self._err(self.state.fail_status, "ISE busy")
            return False
        if self.state.down:
            self._err(503, "ISE unavailable")
            return False
        if not self.state.ers_enabled:
            self._err(404, "ERS is disabled")   # A7: how a disabled ERS presents
            return False
        return True

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    @property
    def base(self) -> str:
        scheme = "https" if isinstance(self.server.socket, ssl.SSLSocket) else "http"
        return f"{scheme}://127.0.0.1:{self.server.server_address[1]}"

    def _xml(self, text: str):
        data = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_page(self, u, rows):
        q = parse_qs(u.query)
        size = min(int((q.get("size") or [self.state.page_cap])[0]), 100)
        page = int((q.get("page") or [1])[0])
        chunk = rows[(page - 1) * size: page * size]
        sr = {"total": len(rows) + (5 if self.state.truncate_lists else 0), "resources": chunk}
        if page * size < len(rows):
            sr["nextPage"] = {"href": f"{u.path}?size={size}&page={page + 1}"}
        self._send(200, {"SearchResult": sr})

    def do_GET(self):
        u = urlparse(self.path)
        st = self.state
        with st.lock:
            if not self._gate():
                return
            if u.path == "/ers/config/ancendpoint":
                if not self._auth(False):
                    return
                # A9: a real ISE 3.2 lists summary records (id, name, link); the MAC and policy need a GET by id
                self._send_page(u, [{"id": st.anc_id(m), "name": st.anc_id(m),
                                     "link": {"href": f"{self.base}/ers/config/ancendpoint/{st.anc_id(m)}"}}
                                    for m in sorted(st.anc)])
            elif u.path.startswith("/ers/config/ancendpoint/anc-"):
                if not self._auth(False):
                    return
                anc_id = u.path.rsplit("/", 1)[1]
                mac = None if st.by_id_404 else st.mac_of_anc_id(anc_id)
                if mac is None:
                    self._err(404, "not found")
                else:
                    # a real ISE reports the MAC in upper case whatever case it was applied with
                    self._send(200, {"ErsAncEndpoint": {"id": anc_id, "macAddress": mac.upper(),
                                                        "policyName": st.anc[mac]}})
            elif u.path == "/ers/config/ancendpoint/versioninfo":
                if not self._auth(False):
                    return
                self._send(200, {"VersionInfo": {"currentServerVersion": "1.0", "supportedVersions": "1.0"}})
            elif u.path == "/ers/config/endpoint":
                if not self._auth(False):
                    return
                self._send_page(u, [{"id": f"id-{m}", "name": m.upper(), "link": {"href": f"{self.base}/ers/config/endpoint/id-{m}"}}
                                    for m in sorted(st.endpoints)])
            elif u.path.startswith("/ers/config/endpoint/id-"):
                if not self._auth(False):
                    return
                mac = u.path.rsplit("id-", 1)[1]
                if mac not in st.endpoints:
                    return self._err(404, "not found")
                # A real 3.2 record (probe 2026-12-12): this exact field set, `name` is the MAC, and no computer name.
                self._send(200, {"ERSEndPoint": {
                    "id": f"id-{mac}", "name": mac.upper(), "mac": mac.upper(),
                    "profileId": "", "staticProfileAssignment": False, "staticProfileAssignmentDefined": False,
                    "groupId": "g", "staticGroupAssignment": False, "staticGroupAssignmentDefined": False,
                    "portalUser": "", "identityStore": "", "identityStoreId": "", "customAttributes": {},
                    "link": {"rel": "self", "href": f"{self.base}/ers/config/endpoint/id-{mac}", "type": "application/json"}}})
            elif u.path == "/admin/API/mnt/Version":
                if not self._auth(False):
                    return
                self._xml("<product><version>3.x-sim</version></product>")
            elif u.path in st.mnt_paths:
                if not self._auth(False):
                    return
                st.mnt_reads += 1
                live = [(m, e) for m, e in sorted(st.endpoints.items()) if e["active"]]
                rows = "".join(
                    f"<activeSession><user_name>{('host/' + e['host'] + '.corp.example') if (e['host'] and st.names_machines) else ''}</user_name>"
                    f"<calling_station_id>{m}</calling_station_id><framed_ip_address>10.0.0.1</framed_ip_address></activeSession>"
                    for m, e in live)
                # noOfActiveSession is the real row count (it was hard-coded "1", which a strict reader must reject)
                skew = 1 if (st.mnt_skew_from_read is not None and st.mnt_reads >= st.mnt_skew_from_read) else 0
                self._xml(f"<activeList noOfActiveSession=\"{len(live) + skew}\">{rows}</activeList>")
            elif u.path == "/ers/config/ancpolicy":
                if not self._auth(False):
                    return
                self._send_page(u, [{"name": p} for p in sorted(st.policies)])
            elif u.path.startswith("/ers/config/ancendpoint/bulk/"):
                if not self._auth(False):
                    return
                b = st.bulk.get(u.path.rsplit("/", 1)[1])
                if not b:
                    return self._err(404, "unknown bulk id")
                if b["polls"] < st.bulk_polls_to_complete:
                    b["polls"] += 1
                    return self._send(200, {"bulkId": b["bulkId"], "status": "RUNNING"})
                self._send(200, {k: v for k, v in b.items() if k != "polls"})
            elif u.path == "/sim/endpoints":   # A3: stand-in for pxGrid session directory / MnT / ERS endpoint
                if not self._auth(False):
                    return
                q = parse_qs(u.query)
                host = (q.get("host") or [None])[0]
                rows = [{"mac": m, **e, **({} if st.names_machines else {"host": ""})}
                        for m, e in sorted(st.endpoints.items())
                        if host is None or (st.names_machines and (e["host"] or "").lower() == host.lower())]
                self._send(200, {"endpoints": rows})
            else:
                self._err(404, "not found")

    def do_PUT(self):
        u = urlparse(self.path)
        st = self.state
        with st.lock:
            if not self._gate() or not self._auth(True):
                return
            body = self._body()
            if u.path in ("/ers/config/ancendpoint/apply", "/ers/config/ancendpoint/clear"):
                add = _additional(body)
                mac = add.get("macAddress")
                if not mac:
                    return self._err(400, "macAddress is required")
                if u.path.endswith("/apply"):
                    err = st.apply(mac, add.get("policyName", ""))
                else:
                    err = st.clear(mac)
                if not err:
                    self._send(204)
                elif err in (POLICY_NOT_CONFIGURED, MAC_NOT_ASSOCIATED):
                    self._err(500, err)          # a real ISE 3.2 answers these two ordinary errors with 500 (lab, 2026-12-11)
                else:
                    self._err(400, err)
            elif u.path == "/ers/config/ancendpoint/bulk/submit":
                bid = f"bulk-{next(st._bulk_ids)}"
                results = []
                for item in body.get("items", []):
                    err = st.apply(item["macAddress"], item["policyName"])
                    results.append({"macAddress": item["macAddress"], "status": "FAILED" if err else "SUCCESS",
                                    "error": err or ""})
                st.bulk[bid] = {"bulkId": bid, "status": "COMPLETED", "results": results, "polls": 0}
                self._send(202, {"bulkId": bid})
            else:
                self._err(404, "not found")


def _self_signed_cert(directory: str) -> tuple:
    """A throwaway self-signed certificate for 127.0.0.1, like a lab ISE nobody put a CA-signed one on."""
    cert, key = os.path.join(directory, "c.pem"), os.path.join(directory, "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=fake-ise",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


class FakeIse:
    """Context manager: starts the server on 127.0.0.1. `port=0` picks a free one (a real ISE serves ERS on 443 in
    the DevNet sandbox and 9060 in Cisco's docs, so the port is a setting, never assumed). `tls=True` serves HTTPS
    with a self-signed certificate, which a verifying client must refuse (or with `cert_key=(cert_path, key_path)`)."""

    def __init__(self, policies=("ARMOR_Q_SERVER", "ARMOR_Q_WORKSTATION", "ARMOR_PQ_SERVER", "ARMOR_PQ_WORKSTATION"),
                 port: int = 0, tls: bool = False, cert_key=None):
        self.state = IseState()
        self.state.policies = set(policies)
        handler = type("H", (_Handler,), {"state": self.state})
        self._server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self._tls = tls
        if tls:
            self._tmp = tempfile.TemporaryDirectory()
            try:
                cert, key = cert_key if cert_key else _self_signed_cert(self._tmp.name)   # cert_key: a (cert, key) pair signed by a test CA
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
            except Exception:
                self._server.server_close()
                self._tmp.cleanup()
                raise
            self._tmp.cleanup()     # the key is loaded; nothing needs the files any more
            self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True, do_handshake_on_connect=False)
            self._server.timeout = None
            # the handshake then runs in the request thread (first read), and a silent client times out there
            base_setup = _Handler.setup
            handler.setup = lambda h: (h.request.settimeout(5), base_setup(h))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def url(self) -> str:
        return f"{'https' if self._tls else 'http'}://127.0.0.1:{self.port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
