"""
Read-only client for the Cisco ISE ERS ANC listings. Standalone: stdlib only, imports nothing from src/.

There is no write path in this file. The only HTTP method the class can build is GET, it never sends a request
body, and it has no method that changes anything on ISE. Adapted from the read half of armor-iii's
src/services/ise_client.py and ise_transport.py (design/system-data-flow-plan); the changing calls were left behind.

Behaviour kept from that client because each cost a lab day:
  * ISE 3.2 lists ANC rows as summaries (id, name, link) with no MAC, so each row is read by id.
  * Every list is fetched page by page and checked against the reported total; a partial list raises. An
    unreadable roster is never an empty one.
  * TLS is verified (ca_bundle REPLACES the system store), no environment proxy, no redirects, every call has a
    timeout, and a 5xx/429/connection error is retried a little and then raises.
"""
import base64
import http.client
import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Optional, Sequence


class IseUnreachable(RuntimeError):
    """ISE did not answer usefully (down, 5xx, ERS disabled, bad credentials, partial list)."""


class IseApiError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message


def normalize_mac(mac: str) -> str:
    """aa:bb:cc:dd:ee:ff from any common spelling (colons, dashes, dots, none); "" when it is not exactly 12 hex digits."""
    hexes = "".join(c for c in (mac or "") if c in "0123456789abcdefABCDEF")
    if len(hexes) != 12:
        return ""
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2)).lower()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(f"ISE answered with a redirect (HTTP {code}); redirects are refused")


def _opener(ca_bundle: Optional[str]) -> urllib.request.OpenerDirector:
    try:
        ctx = ssl.create_default_context(cafile=ca_bundle or None)
    except (OSError, ssl.SSLError) as e:
        raise ValueError(f"ca_bundle {ca_bundle!r} cannot be loaded: {e}") from e
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                       _NoRedirect())


class ReadOnlyIseClient:
    PAGE_SIZE = 100            # ERS maximum
    MAX_PAGES = 1000           # runaway guard

    def __init__(self, base_url: str, user: str, password: str, timeout: float = 10.0, retries: int = 2,
                 backoff: Sequence[float] = (0.5, 1.5), max_calls_per_second: float = 20.0,
                 ca_bundle: Optional[str] = None, allow_http: bool = False, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        if not base_url.lower().startswith("https://") and not allow_http:
            raise ValueError("ISE URL must be https:// (the credentials travel in every request)")
        self._base = base_url.rstrip("/")
        self._auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self._timeout, self._retries, self._backoff = timeout, retries, tuple(backoff)
        self._min_gap = 1.0 / max_calls_per_second if max_calls_per_second else 0.0
        self._sleep, self._clock, self._last = sleep, clock, None
        self._opener = _opener(ca_bundle)
        self.calls = 0

    def _get(self, path: str):
        for attempt in range(1 + self._retries):
            if self._min_gap and self._last is not None:
                wait = self._min_gap - (self._clock() - self._last)
                if wait > 0:
                    self._sleep(wait)
            self._last = self._clock()
            try:
                self.calls += 1
                return self._get_once(path)
            except IseUnreachable as e:
                if attempt == self._retries or not getattr(e, "transient", True):
                    raise
                self._sleep(self._backoff[min(attempt, len(self._backoff) - 1)] if self._backoff else 0)
        raise AssertionError("unreachable")

    def _get_once(self, path: str):
        # ERS answers 415 to a call without Accept: application/json and to a GET that carries a Content-Type.
        req = urllib.request.Request(self._base + path, method="GET",
                                     headers={"Authorization": self._auth, "Accept": "application/json"})
        try:
            with self._opener.open(req, timeout=self._timeout) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                msg = json.loads(raw)["ERSResponse"]["messages"][0]["title"]
            except Exception:
                msg = raw.decode(errors="replace")
            if e.code == 429 or e.code >= 500 or e.code in (401, 403) or msg == "ERS is disabled":
                err = IseUnreachable(f"{e.code} {msg}")
                err.transient = e.code == 429 or e.code >= 500
                raise err from e
            raise IseApiError(e.code, msg) from e
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            err = IseUnreachable(str(e))
            err.transient = "redirect" not in str(e).lower()     # a refused redirect will not fix itself
            raise err from e

    def _list(self, path: str) -> List[dict]:
        rows: List[dict] = []
        total = None
        for page in range(1, self.MAX_PAGES + 1):
            answer = self._get(f"{path}?size={self.PAGE_SIZE}&page={page}")
            if not isinstance(answer, dict) or not isinstance(answer.get("SearchResult"), dict):
                raise IseUnreachable(f"{path}: unexpected answer (no SearchResult)")
            sr = answer["SearchResult"]
            total = sr.get("total", total)
            got = sr.get("resources", [])
            rows.extend(got)
            if not got or not sr.get("nextPage"):
                break
        else:
            raise IseUnreachable(f"{path}: more than {self.MAX_PAGES} pages")
        if total is None:
            raise IseUnreachable(f"{path}: ISE reported no total; a list that cannot be checked is not a roster")
        if len(rows) != total:
            raise IseUnreachable(f"{path}: received {len(rows)} of {total} rows; a partial list is not a roster")
        return rows

    def list_anc(self) -> Dict[str, str]:
        """MAC (lower case) -> ANC policy name, for every endpoint that holds one."""
        out: Dict[str, str] = {}
        for r in self._list("/ers/config/ancendpoint"):
            if "macAddress" in r and "policyName" in r:       # older ISE and simple simulators list both inline
                rec = r
            else:
                try:
                    answer = self._get(f"/ers/config/ancendpoint/{r['id']}")
                except IseApiError as e:
                    raise IseUnreachable(f"ANC id listed but not readable ({e.status}); the roster cannot be trusted") from e
                if not isinstance(answer, dict) or not isinstance(answer.get("ErsAncEndpoint"), dict):
                    raise IseUnreachable("ANC record without ErsAncEndpoint; the roster cannot be trusted")
                rec = answer["ErsAncEndpoint"]
            mac = normalize_mac(rec.get("macAddress", ""))
            if not mac or not rec.get("policyName"):
                raise IseUnreachable("ANC record with an unreadable MAC or no policy; the roster cannot be trusted")
            if mac in out:
                raise IseUnreachable("two ANC rows name the same MAC; the roster cannot be trusted")
            out[mac] = rec["policyName"]
        return out

    def list_policies(self) -> List[str]:
        return [r["name"] for r in self._list("/ers/config/ancpolicy")]
