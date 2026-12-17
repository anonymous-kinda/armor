"""
A fake Active Directory behind the *COM layer* (win32com / pythoncom).

The production code under test (ADService, LdapQueryExecutor, ADGroupService,
and on the hardened branch the domain-controller selector) is the REAL code. Only
the Windows COM objects it calls are replaced, so a defect in how the code
chooses a domain controller, binds, reads a roster or removes a member shows up
exactly as it would against a real directory.

What it models, and what it deliberately does not:

* Several domain controllers. Computer and group objects are shared (they
  replicate fast); **group membership is per DC** and replicates only when a
  test calls ``Domain.replicate()``. That is the assumption the stuck-release
  scenarios rest on: replication to one DC lags for longer than a run. The
  suite proves the code cannot cope with that, not that it is the cause in
  production - the audit log's 0x80072035 lines are what confirm the cause.
* Where a *serverless* ``LDAP://`` path lands. ``policy="split"`` sends ADODB
  searches to ``read_dc`` and ADSI binds (``GetObject``) to ``write_dc``, which is
  the unpinned behaviour the hardening notes describe. ``policy="sticky"`` sends
  everything to ``read_dc`` (the control: one DC, nothing can disagree).
  A path that names a DC (``LDAP://dc.fqdn/...``) always goes to that DC.
* ``IADsGroup.Remove`` of a DN that is not a *direct* member on the bound DC
  raises 0x80072035; ``Add`` of an existing member raises 0x80071392. These are
  the two codes the notes cite.
* Group-in-group membership, so a roster (recursive) can list a host that is not
  a direct member.

Not modelled: authentication, paging limits, RODC referral (``rodc`` DCs only
advertise the capability OID), schema.
"""
from __future__ import annotations

import re
import types
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

CHAIN_OID = "1.2.840.113556.1.4.1941"
RODC_OID = "1.2.840.113556.1.4.1920"

HR_WILL_NOT_PERFORM = 0x80072035
HR_ALREADY_EXISTS = 0x80071392


def _signed(code: int) -> int:
    return code - (1 << 32) if code >= (1 << 31) else code


class ComError(Exception):
    """Shaped like pywin32's com_error: the useful code sits in excepinfo[5]."""

    def __init__(self, hresult: int, text: str = "Exception occurred"):
        super().__init__(-2147352567, text, (0, None, text, None, 0, _signed(hresult)), None)
        self.hresult = hresult


class DomainController:
    def __init__(self, fqdn: str, rodc: bool = False):
        self.fqdn = fqdn
        self.rodc = rodc
        self.direct: Dict[str, Set[str]] = {}      # group DN -> member DNs (lower-cased)
        self.pending: List[tuple] = []              # (op, group_dn, member_dn) not yet replicated


class Domain:
    BASE = "DC=corp,DC=example,DC=com"

    def __init__(self, dcs: Iterable[str] = ("dc-read.corp.example.com", "dc-write.corp.example.com"),
                 read_dc: Optional[str] = None, write_dc: Optional[str] = None, policy: str = "split"):
        self.dcs: Dict[str, DomainController] = {d.lower(): DomainController(d) for d in dcs}
        names = list(self.dcs)
        self.read_dc = (read_dc or names[0]).lower()
        self.write_dc = (write_dc or names[-1]).lower()
        self.policy = policy
        self.computers: Dict[str, Dict[str, Any]] = {}   # dn(lower) -> attrs
        self.groups: Dict[str, Dict[str, Any]] = {}      # dn(lower) -> attrs
        self.events: List[Dict[str, Any]] = []           # every bind/search/write, for assertions
        self.after_roster_read = None                    # (group name, hook(domain)): run once, right after that group's roster is read

    # ----- building the directory ------------------------------------------
    def add_group(self, name: str, ou: str = "OU=Groups") -> str:
        dn = f"CN={name},{ou},{self.BASE}"
        self.groups[dn.lower()] = {"name": name, "distinguishedName": dn, "objectClass": "group"}
        for dc in self.dcs.values():
            dc.direct.setdefault(dn.lower(), set())
        return dn

    def add_computer(self, name: str, os_name: str = "Windows 11 Enterprise",
                     ou: str = "OU=Workstations") -> str:
        dn = f"CN={name},{ou},{self.BASE}"
        self.computers[dn.lower()] = {
            "name": name, "dNSHostName": f"{name}.corp.example.com", "sAMAccountName": name + "$",
            "distinguishedName": dn, "userAccountControl": 4096, "operatingSystem": os_name,
            "operatingSystemVersion": "10.0",
            "whenCreated": datetime(2020, 1, 1, tzinfo=timezone.utc),
            "whenChanged": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "lastLogonTimestamp": None, "objectClass": "computer",
        }
        return dn

    def group_dn(self, name: str) -> str:
        for dn, attrs in self.groups.items():
            if attrs["name"].lower() == name.lower():
                return attrs["distinguishedName"]
        raise KeyError(name)

    def computer_dn(self, name: str) -> str:
        for dn, attrs in self.computers.items():
            if attrs["name"].lower() == name.lower():
                return attrs["distinguishedName"]
        raise KeyError(name)

    def put_member(self, group: str, member: str, on: Optional[Iterable[str]] = None) -> None:
        """Place a computer (or group, by name) directly in a group on the given DCs (default all)."""
        gdn = self.group_dn(group).lower()
        try:
            mdn = self.computer_dn(member).lower()
        except KeyError:
            mdn = self.group_dn(member).lower()
        for fqdn in (on or self.dcs):
            self.dcs[fqdn.lower()].direct[gdn].add(mdn)

    def drop_member(self, group: str, member: str, on: Optional[Iterable[str]] = None,
                    replicate_later: bool = False) -> None:
        """Remove a direct member on the given DCs. With replicate_later the other DCs
        learn of it only at the next ``replicate()`` - i.e. they are lagging."""
        gdn = self.group_dn(group).lower()
        mdn = self.computer_dn(member).lower()
        for fqdn in (on or self.dcs):
            dc = self.dcs[fqdn.lower()]
            dc.direct[gdn].discard(mdn)
            if replicate_later:
                dc.pending.append(("remove", gdn, mdn))

    def replicate(self) -> None:
        for dc in self.dcs.values():
            for op, gdn, mdn in dc.pending:
                for other in self.dcs.values():
                    if other is dc:
                        continue
                    (other.direct[gdn].add if op == "add" else other.direct[gdn].discard)(mdn)
            dc.pending.clear()

    # ----- reading the result -----------------------------------------------
    def members_on(self, dc: str, group: str) -> Set[str]:
        """Names of direct computer members of a group as the given DC sees them."""
        gdn = self.group_dn(group).lower()
        return {self.computers[m]["name"].lower() for m in self.dcs[dc.lower()].direct[gdn]
                if m in self.computers}

    def writes(self, op: Optional[str] = None) -> List[Dict[str, Any]]:
        return [e for e in self.events if e["kind"] == "write" and (op is None or e["op"] == op)]

    # ----- routing ----------------------------------------------------------
    def resolve(self, named: Optional[str], kind: str) -> DomainController:
        if named:
            key = named.lower()
            if key not in self.dcs:
                raise ComError(0x8007203A, "The server is not operational")
            return self.dcs[key]
        if self.policy == "sticky":
            return self.dcs[self.read_dc]
        return self.dcs[self.read_dc if kind == "search" else self.write_dc]

    # ----- LDAP filter evaluation ---------------------------------------------
    def _chain_groups(self, dc: DomainController, member_dn: str) -> Set[str]:
        out: Set[str] = set()
        frontier = {member_dn}
        while frontier:
            nxt = set()
            for g, members in dc.direct.items():
                if members & frontier and g not in out:
                    out.add(g)
                    nxt.add(g)
            frontier = nxt
        return out

    def _attr(self, dc: DomainController, obj: Dict[str, Any], attr: str) -> Any:
        low = attr.lower()
        if low == "memberof":
            dn = obj["distinguishedName"].lower()
            return [self.groups[g]["distinguishedName"] for g, m in dc.direct.items() if dn in m] or None
        for k, v in obj.items():
            if k.lower() == low:
                return v
        raise KeyError(attr)

    def _match(self, dc: DomainController, obj: Dict[str, Any], node) -> bool:
        op = node[0]
        if op == "&":
            return all(self._match(dc, obj, n) for n in node[1])
        if op == "|":
            return any(self._match(dc, obj, n) for n in node[1])
        if op == "!":
            return not self._match(dc, obj, node[1][0])
        _, attr, rule, value = node
        if rule == CHAIN_OID:
            return value.lower() in self._chain_groups(dc, obj["distinguishedName"].lower()) \
                if obj["objectClass"] == "computer" else False
        try:
            have = self._attr(dc, obj, attr)
        except KeyError:
            return False
        if value == "*":
            return have not in (None, "", [])
        values = have if isinstance(have, list) else [have]
        return any(str(v).lower() == value.lower() for v in values if v is not None)

    @staticmethod
    def parse_filter(text: str):
        pos = 0

        def parse():
            nonlocal pos
            assert text[pos] == "(", text
            pos += 1
            if text[pos] in "&|!":
                op = text[pos]
                pos += 1
                kids = []
                while text[pos] == "(":
                    kids.append(parse())
                assert text[pos] == ")"
                pos += 1
                return (op, kids)
            end = text.index(")", pos)
            body = text[pos:end]
            pos = end + 1
            m = re.match(r"^([^:=]+)(?::([\d.]+))?:?=(.*)$", body)
            return ("=", m.group(1), m.group(2), m.group(3))

        return parse()

    def search(self, dc: DomainController, ldap_filter: str, attributes: List[str]) -> List[Dict[str, Any]]:
        tree = self.parse_filter(ldap_filter)
        rows = []
        for obj in list(self.computers.values()) + list(self.groups.values()):
            if self._match(dc, obj, tree):
                row = {}
                for a in attributes:
                    try:
                        row[a] = self._attr(dc, obj, a)
                    except KeyError:
                        row[a] = None
                rows.append(row)
        return rows


# ---------------------------------------------------------------------------
# COM objects
# ---------------------------------------------------------------------------

_PATH = re.compile(r"^LDAP://(?:(?P<dc>[^/]+)/)?(?P<dn>.*)$", re.IGNORECASE)


def _split(path: str):
    m = _PATH.match(path)
    return m.group("dc"), m.group("dn").replace("\\/", "/")


class _Value:
    def __init__(self, value=None):
        self.Value = value


class _RootDSE:
    def __init__(self, domain: Domain, dc: DomainController):
        self._d, self._dc = domain, dc

    def Get(self, name: str):
        if name == "dnsHostName":
            return self._dc.fqdn
        if name == "defaultNamingContext":
            return self._d.BASE
        raise ComError(0x8000FFFF, name)

    def GetEx(self, name: str):
        if name == "supportedCapabilities":
            return ["1.2.840.113556.1.4.800"] + ([RODC_OID] if self._dc.rodc else [])
        raise ComError(0x8000FFFF, name)


class _GroupObject:
    def __init__(self, domain: Domain, dc: DomainController, dn: str):
        self._d, self._dc, self._dn = domain, dc, dn.lower()

    def _member(self, path: str) -> str:
        return _split(path)[1].lower()

    def Add(self, path: str):
        member = self._member(path)
        event = {"kind": "write", "op": "add", "dc": self._dc.fqdn, "group": self._dn, "member": member, "ok": True}
        self._d.events.append(event)
        if member in self._dc.direct[self._dn]:
            event["ok"] = False
            raise ComError(HR_ALREADY_EXISTS, "The object already exists")
        self._dc.direct[self._dn].add(member)
        self._dc.pending.append(("add", self._dn, member))

    def Remove(self, path: str):
        member = self._member(path)
        event = {"kind": "write", "op": "remove", "dc": self._dc.fqdn, "group": self._dn, "member": member, "ok": True}
        self._d.events.append(event)
        if member not in self._dc.direct[self._dn]:
            event["ok"] = False
            raise ComError(HR_WILL_NOT_PERFORM, "The server is unwilling to process the request")
        self._dc.direct[self._dn].discard(member)
        self._dc.pending.append(("remove", self._dn, member))


class _Recordset:
    def __init__(self, rows: List[Dict[str, Any]]):
        self._rows, self._i = rows, 0

    @property
    def EOF(self):
        return self._i >= len(self._rows)

    def Fields(self, attr: str):
        row = self._rows[self._i]
        if attr not in row:
            raise ComError(0x80020003, "Member not found")
        return _Value(row[attr])

    def MoveNext(self):
        self._i += 1

    def Close(self):
        pass


class _Command:
    def __init__(self, domain: Domain):
        self._d = domain
        self.ActiveConnection = None
        self.CommandText = ""
        self._props: Dict[str, _Value] = {}

    def Properties(self, name: str):
        return self._props.setdefault(name, _Value())

    def Execute(self):
        m = re.match(r"^<LDAP://(?:(?P<dc>[^/>]+)/)?(?P<base>[^>]*)>;(?P<filter>.*?);(?P<attrs>[^;]*);subtree$",
                     self.CommandText)
        assert m, f"unparseable query: {self.CommandText}"
        dc = self._d.resolve(m.group("dc"), "search")
        attrs = m.group("attrs").split(",")
        rows = self._d.search(dc, m.group("filter"), attrs)
        self._d.events.append({"kind": "search", "dc": dc.fqdn, "filter": m.group("filter")})
        if CHAIN_OID in m.group("filter"):
            self._d.events[-1]["roster"] = True
            armed = self._d.after_roster_read
            if armed and self._d.group_dn(armed[0]).lower() in m.group("filter").lower():
                self._d.after_roster_read = None
                armed[1](self._d)
        return (_Recordset(rows), -1)


class _Connection:
    Provider = ""

    def Open(self, *_a):
        pass

    def Close(self):
        pass


def install(domain: Domain):
    """Return (win32com_module, pythoncom_module) backed by the domain."""

    def get_object(path: str):
        dc_name, dn = _split(path)
        if dn.lower() == "rootdse":
            dc = domain.resolve(dc_name, "bind")
            domain.events.append({"kind": "bind", "dc": dc.fqdn, "path": "RootDSE"})
            return _RootDSE(domain, dc)
        dc = domain.resolve(dc_name, "bind")
        domain.events.append({"kind": "bind", "dc": dc.fqdn, "path": dn})
        if dn.lower() not in domain.groups:
            raise ComError(0x80072030, "There is no such object on the server")
        return _GroupObject(domain, dc, dn)

    def dispatch(prog_id: str):
        if prog_id == "ADODB.Connection":
            return _Connection()
        if prog_id == "ADODB.Command":
            return _Command(domain)
        raise ComError(0x80040154, prog_id)

    client = types.SimpleNamespace(GetObject=get_object, Dispatch=dispatch)
    win32com = types.SimpleNamespace(client=client)
    pythoncom = types.SimpleNamespace(CoInitialize=lambda: None, CoUninitialize=lambda: None)
    return win32com, pythoncom
