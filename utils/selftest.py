#!/usr/bin/env python3
"""
Prove the verification tools actually verify something.

    python utils/selftest.py            # ~10 seconds, no Tenable, no AD, no Windows
    python utils/selftest.py --keep /tmp/armor-selftest

A verification suite that prints PASS is worthless until you have seen it print
FAIL for a fault you planted yourself. This builds a complete synthetic run -
the REAL pipeline, real EligibilityEngine, real SnapshotManager, real
reconciler, against a stand-in Tenable feed and a stand-in directory - covering
every branch that matters (aging, approval, VIP, OU exclusion, minimum system
age, ETP, expired ETP, plugin exemption, non-Windows, unknown OS, not in AD,
the mass-action cap, a short-name collision, a ghost host, an offline release).

Then it checks two things:

  1. every tool passes on that clean run (no FAIL findings), and
  2. for each planted defect, the tool that is supposed to notice does notice.

Run this after changing anything in utils/, and run it once on the production
host to show that the tooling works there before trusting its verdict on real
data.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import uuid as uuidmod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import _common as C
from _common import CheckReport

NOW = datetime.now(timezone.utc)

SETTINGS = """
[system]
log_level = "DEBUG"
display_utc_offset_hours = 0

[quarantine]
max_systems_per_plugin = 8
min_system_age = 3
circuit_breaker_threshold = 50
infinite_days = 9999

[quarantine.severity_thresholds]
Critical = { min = 7, max = 14, quarantine_days = 15, poam = 9999 }
High     = { min = 23, max = 30, quarantine_days = 31, poam = 9999 }
Medium   = { min = 173, max = 180, quarantine_days = 181, poam = 9999 }
Low      = { min = 173, max = 180, quarantine_days = 181, poam = 9999 }

[ad]
vip_extension_attribute = "extensionAttribute7"

[quarantine.exemptions]
ous = ["PROTECTED", "RESTRICTED"]
plugins_never_q = ["99999"]
max_sys_q_overrides = ["80808"]
vip_types = ["EXEC"]
vip_groups = ["VIP_Executives"]

[authorization.CON]
approve_pending = false

[regions.CON]
tenable_url = "https://tenable-con.invalid"
repository_id = "2"

[regions.CON.security_groups]
workstation = "CON_Quarantined_WS_Systems"
server = "CON_Quarantined_SVR_Systems"
pre_q_workstation = "CON_PreQ_WS_Systems"
pre_q_server = "CON_PreQ_SVR_Systems"
"""

ETP_CSV = ("Hostname,PluginID,Justification,Expiration Date\n"
           "etphost01.corp.example.com,11111,Mission system,2030-01-01\n"
           "etphost02,ALL,Whole-host waiver,2030-06-30\n"
           "expired01,11111,Lapsed waiver,2020-01-01\n")

WS = {"os": "Windows 11 Enterprise", "ou": "OU=Workstations,DC=corp,DC=example,DC=com"}
SRV = {"os": "Windows Server 2022 Standard", "ou": "OU=Servers,DC=corp,DC=example,DC=com"}
PROTECTED = {"os": "Windows 11 Enterprise", "ou": "OU=PROTECTED,DC=corp,DC=example,DC=com"}
LINUX = {"os": "Red Hat Enterprise Linux 9", "ou": "OU=Linux,DC=corp,DC=example,DC=com"}
BLANK = {"os": "", "ou": "OU=Staged,DC=corp,DC=example,DC=com"}

GHOST = "ghost01"
STALE = "staleq01"


def _console_off() -> None:
    """Drop the console handler, keep the JSONL file handler.

    setup_logging() attaches both. The tools being tested read the file; a
    DEBUG-level run of the whole pipeline on the console would bury this
    script's actual output in thousands of lines.
    """
    import logging
    root = logging.getLogger()
    root.handlers = [h for h in root.handlers
                     if isinstance(h, logging.FileHandler)
                     or not isinstance(h, logging.StreamHandler)]


# ---------------------------------------------------------------------------
# Stand-in services
# ---------------------------------------------------------------------------

class _VIPUser:
    display_name = "Jane Executive"


class StubAD:
    """Enough of ADService to drive the pipeline, backed by dictionaries."""

    def __init__(self, computers: Dict[str, Any], groups: Dict[str, set], vip_hosts: set):
        self.computers = computers
        self.groups = groups
        self.vip_hosts = vip_hosts
        self.writes: List[Tuple[str, str, str]] = []

    @staticmethod
    def _key(name: str) -> str:
        return (name or "").split(".")[0].lower()

    def get_computers_batch(self, names):
        found = {n: self.computers[self._key(n)] for n in names if self._key(n) in self.computers}
        return {"Found": found, "NotFound": [n for n in names if self._key(n) not in self.computers]}

    def get_computer_info(self, name):
        return self.computers.get(self._key(name))

    def is_vip_computer(self, name):
        return self._key(name) in self.vip_hosts

    def get_vip_user(self, name):
        return _VIPUser()

    def get_group_members(self, group):
        return sorted(self.groups.get(group, set()))

    def get_group_dn(self, group):
        return f"CN={group},OU=Groups,DC=corp,DC=example,DC=com" if group in self.groups else None

    def add_to_group(self, computer_dn, group_dn):
        self.writes.append(("add", computer_dn, group_dn))
        self._apply("add", computer_dn, group_dn)
        return True

    def remove_from_group(self, computer_dn, group_dn, member_name=None):
        self.writes.append(("remove", computer_dn, group_dn))
        self._apply("remove", computer_dn, group_dn)
        return True

    def _apply(self, action, computer_dn, group_dn):
        """Actually mutate the stand-in directory, so 'AD after the run' is real."""
        group = group_dn.split(",")[0].replace("CN=", "")
        host = computer_dn.split(",")[0].replace("CN=", "").lower()
        members = self.groups.setdefault(group, set())
        members.add(host) if action == "add" else members.discard(host)

    def snapshot(self) -> Dict[str, Any]:
        return {"computers": self.computers, "groups": {k: sorted(v) for k, v in self.groups.items()}}


class StubTenable:
    def __init__(self, rows):
        self.rows = rows

    def get_vulnerabilities(self, repository_ids=None):
        from src.models.vuln_record import VulnRecord
        return [VulnRecord.from_dict(r) for r in self.rows]


# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------

def build_fixture(root: Path, supersede: bool = False) -> StubAD:
    """Run the real pipeline over a scenario covering every decision branch.

    supersede=True runs the same scenario with [quarantine].supersede_stale_agents
    on, so the stale reimg01 identity is removed rather than only reported.
    """
    for sub in ("data", "logs", "src/config"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    settings = SETTINGS.strip() + "\n"
    if supersede:
        settings = settings.replace("infinite_days = 9999\n",
                                    "infinite_days = 9999\nsupersede_stale_agents = true\n", 1)
        assert "supersede_stale_agents = true" in settings
    (root / "src" / "config" / "settings.toml").write_text(settings)
    (root / "data" / "etp_exemptions.csv").write_text(ETP_CSV)

    hosts: List[Tuple[str, Optional[dict]]] = []
    rows: List[Dict[str, Any]] = []

    def add(dns: str, profile: Optional[dict], findings, uuid: Optional[str] = None,
            last_seen_days: int = 0):
        hosts.append((dns, profile))
        host_uuid = uuid or str(uuidmod.uuid5(uuidmod.NAMESPACE_DNS, dns))
        for plugin, severity, age in findings:
            rows.append({
                "pluginID": str(plugin), "severity": {"id": "4", "name": severity},
                "ip": f"10.0.0.{len(rows) % 250 + 1}", "uuid": host_uuid, "dnsName": dns,
                "netbiosName": "CORP\\" + dns.split(".")[0].upper(),
                "macAddress": "00:11:22:33:44:%02x" % (len(rows) % 255),
                "pluginName": f"Synthetic finding {plugin}",
                "firstSeen": str(int((NOW - timedelta(days=age, hours=3)).timestamp())),
                "lastSeen": str(int((NOW - timedelta(days=last_seen_days)).timestamp())),
                "patchPubDate": "-1",
                "cve": "CVE-2025-0001", "exploitAvailable": "Yes",
                "operatingSystem": "Microsoft Windows 11 Enterprise Build 22631",
                "description": "d", "synopsis": "s", "solution": "sol",
            })

    add("compliant01.corp.example.com", WS, [(10001, "Critical", 2)])
    add("aging01.corp.example.com", WS, [(10002, "Critical", 9)])
    add("overdue01.corp.example.com", WS, [(10003, "Critical", 40)])
    add("approved01.corp.example.com", WS, [(10004, "Critical", 40)])
    add("approvedsrv01.corp.example.com", SRV, [(10005, "Critical", 60)])
    add("vip01.corp.example.com", WS, [(10006, "Critical", 40)])
    add("vipuser01.corp.example.com", WS, [(10007, "Critical", 40)])
    add("protected01.corp.example.com", PROTECTED, [(10008, "Critical", 40)])
    add("newbox01.corp.example.com", dict(WS, created_days=1), [(10009, "Critical", 40)])
    add("linux01.corp.example.com", LINUX, [(10010, "Critical", 40)])
    add("blankos01.corp.example.com", BLANK, [(10011, "Critical", 40)])
    add("notinad01.corp.example.com", None, [(10012, "Critical", 40)])
    add("etphost01.corp.example.com", WS, [(11111, "Critical", 90)])
    add("etphost02.corp.example.com", WS, [(22222, "Critical", 90)])
    add("expired01.corp.example.com", WS, [(11111, "Critical", 90)])
    add("neverq01.corp.example.com", WS, [(99999, "Critical", 90)])
    add("multi01.corp.example.com", PROTECTED, [(10013, "Critical", 40), (10014, "High", 25),
                                           (10015, "Medium", 10)])
    add("highsev01.corp.example.com", WS, [(10016, "High", 40)])
    add("lowsev01.corp.example.com", WS, [(10018, "Low", 200)])
    add("bothexempt01.corp.example.com", PROTECTED, [(10019, "Critical", 40)])
    for i in range(12):                                   # trips the mass-action cap (limit 8)
        add(f"masshost{i:02d}.corp.example.com", WS, [(70707, "Critical", 40)])
    for i in range(12):          # over the cap too, but plugin is in max_sys_q_overrides
        add(f"bypasshost{i:02d}.corp.example.com", WS, [(80808, "Critical", 40)])
    add("dupe01.corp.example.com", WS, [(10020, "Critical", 40)])      # short-name collision
    add("dupe01.other.example.com", WS, [(10021, "Critical", 2)])
    # Re-imaged machine: Tenable still holds the OLD agent UUID's finding (last
    # seen 20 days ago) beside the NEW agent's. Same FQDN and NetBIOS name, so it
    # is a provable supersession. The fixture runs with supersede_stale_agents at
    # its shipped default (off), so nothing is removed: both identities stay in
    # the export and the survivor lists the old one in would_supersede_identities.
    add("reimg01.corp.example.com", WS, [(10023, "Critical", 40)],
        uuid="reimg-old-uuid", last_seen_days=20)
    add("reimg01.corp.example.com", WS, [(10024, "Critical", 3)], uuid="reimg-new-uuid")
    # Virtual host: dns_name matches [quarantine].virtual_host_pattern, so
    # build_inventory keys it "vw:<dns>" and overwrites the uuid above. Present
    # so the clean run actually exercises is_virtual / tenable_reported_uuid -
    # without it every fixture host takes the plain-UUID rung and the export
    # invariant over them is never evaluated on real pipeline output.
    add("shafvw01234.corp.example.com", WS, [(10022, "Critical", 40)])

    computers: Dict[str, Any] = {}
    for dns, profile in hosts:
        if profile is None:
            continue
        short = dns.split(".")[0]
        computers[short] = {
            "Name": short, "DNSHostName": dns, "SamAccountName": short + "$",
            "DistinguishedName": f"CN={short},{profile['ou']}", "Enabled": True,
            "OperatingSystem": profile["os"], "OperatingSystemVersion": "10.0",
            "Created": (NOW - timedelta(days=profile.get("created_days", 400))).isoformat(),
            "Modified": NOW.isoformat(), "LastLogonDate": (NOW - timedelta(days=1)).isoformat(),
            "MemberOf": ["Domain Computers"],
        }
    computers["vip01"]["MemberOf"] = ["Domain Computers", "VIP_Executives"]
    computers["bothexempt01"]["MemberOf"] = ["Domain Computers", "VIP_Executives"]
    for name in (GHOST, STALE):
        computers[name] = {
            "Name": name, "DNSHostName": f"{name}.corp.example.com", "SamAccountName": name + "$",
            "DistinguishedName": f"CN={name},OU=Workstations,DC=corp,DC=example,DC=com",
            "Enabled": True, "OperatingSystem": "Windows 11 Enterprise",
            "OperatingSystemVersion": "10.0",
            "Created": (NOW - timedelta(days=500)).isoformat(), "Modified": NOW.isoformat(),
            "LastLogonDate": NOW.isoformat(), "MemberOf": ["CON_Quarantined_WS_Systems"],
        }
    # Pre-run membership: two hosts already placed, plus a ghost and an
    # offline host that both need releasing.
    groups = {
        "CON_Quarantined_WS_Systems": {GHOST, STALE, "approved01"},
        "CON_Quarantined_SVR_Systems": set(),
        "CON_PreQ_WS_Systems": {"aging01"},
        "CON_PreQ_SVR_Systems": set(),
    }
    for host in ("approved01", "aging01"):
        group = "CON_Quarantined_WS_Systems" if host == "approved01" else "CON_PreQ_WS_Systems"
        computers[host]["MemberOf"] = ["Domain Computers", group]

    ad = StubAD(computers, groups, vip_hosts={"vipuser01"})

    from src.config.provider import ConfigProvider
    from src.core.approval_store import Approval, ApprovalStore
    from src.core.circuit_breaker import CircuitBreaker
    from src.core.pipeline import Pipeline
    from src.core.state_file import QuarantineStateFile
    from src.utils import network_utils
    from src.utils.audit_logger import AuditLogger
    from src.utils.logging_setup import setup_logging
    from src.utils.logging_utils import set_region_context, set_run_id

    state_path = root / "data" / "quarantine_state_CON.json"
    seed = ApprovalStore(QuarantineStateFile(state_path))
    for dns, plugin in [("approved01.corp.example.com", "10004"),
                        ("approvedsrv01.corp.example.com", "10005"),
                        ("vip01.corp.example.com", "10006"),
                        ("protected01.corp.example.com", "10008"),
                        ("bothexempt01.corp.example.com", "10019"),
                        ("gone-forever.corp.example.com", "10099")]:   # orphan on purpose
        # approved_phase is the provenance ApprovalStore requires: an approval
        # only counts if it was granted against a finding that had actually
        # reached Quarantine. Without it the record loads but is inert.
        seed.add_approval(Approval(dns_name=dns, plugin_id=plugin, approved_at=NOW,
                                   approved_by="selftest", severity="Critical",
                                   approved_phase="Quarantine",
                                   approved_from_snapshot=NOW.isoformat()))
    seed.save()

    setup_logging(root / "logs", region="CON", level="DEBUG")
    _console_off()
    set_region_context("CON")
    set_run_id("selftst1")

    config = ConfigProvider(config_path=root / "src" / "config" / "settings.toml", base_path=root)
    approvals = ApprovalStore(QuarantineStateFile(state_path))
    approvals.load()

    original = network_utils.is_system_online
    network_utils.is_system_online = lambda host, timeout=1000: STALE not in host
    try:
        Pipeline(config=config, tenable=StubTenable(rows), ad=ad, approvals=approvals,
                 audit=AuditLogger(config.audit_path("CON")),
                 circuit_breaker=CircuitBreaker(max_actions=50),
                 export_path=config.get_export_path("CON"),
                 repository_ids=["2"], region="CON").execute("CON")
    finally:
        network_utils.is_system_online = original

    (root / "ad_state.json").write_text(json.dumps(ad.snapshot(), indent=2, default=str))
    return ad


# ---------------------------------------------------------------------------
# Mutations: each plants one defect and names the check that must catch it
# ---------------------------------------------------------------------------

def _rewrite_export(root: Path, fn: Callable[[Dict[str, Any]], None]) -> None:
    path = root / "data" / "risk_exposure_CON.jsonl"
    assets = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    for asset in assets:
        fn(asset)
    path.write_text("\n".join(json.dumps(a) for a in assets) + "\n")


def _rewrite_state(root: Path, fn: Callable[[Dict[str, Any]], None]) -> None:
    path = root / "data" / "quarantine_state_CON.json"
    state = json.loads(path.read_text())
    fn(state)
    path.write_text(json.dumps(state, indent=2))


def _rewrite_audit(root: Path, fn: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]]) -> None:
    path = next(iter(sorted((root / "logs").glob("audit_CON_*.jsonl"))))
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    path.write_text("\n".join(json.dumps(r) for r in fn(records)) + "\n")


def _rewrite_log(root: Path, fn: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]]) -> None:
    """Rewrite the main JSONL log. The run's own reported counts live here, and
    nothing verified them until state.reported_counts grew to cover the run
    analytics - so a defect planted here is the only way to prove that check is
    live rather than silently skipping."""
    path = next(iter(sorted((root / "logs").glob("armor_iii_CON_*.jsonl"))))
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    path.write_text("\n".join(json.dumps(r) for r in fn(records)) + "\n")


def _tamper_reported_count(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Make the execution report claim an asset-phase tally the export refutes."""
    for record in records:
        data = record.get("data") or {}
        if data.get("report_text") is not None and data.get("asset_phase_counts"):
            data["asset_phase_counts"] = dict(data["asset_phase_counts"], Quarantine=999)
    return records


def _drop_export_findings(asset: Dict[str, Any]) -> None:
    """Delete a host's findings without adjusting any count that explains it -
    an unattributed loss between the inventory and the export."""
    if (asset.get("dns_name") or "").startswith("compliant01"):
        asset["vulnerabilities"] = []


def _rewrite_ad(root: Path, fn: Callable[[Dict[str, Any]], None]) -> None:
    path = root / "ad_state.json"
    state = json.loads(path.read_text())
    fn(state)
    path.write_text(json.dumps(state, indent=2))


def _flip_phase(asset):
    if asset["dns_name"].startswith("overdue01"):
        asset["lifecycle_phase"] = "Quarantine"
        asset["is_quarantined"], asset["is_pre_quarantined"] = True, False


def _drop_exemption(asset):
    if asset["dns_name"].startswith("protected01"):
        asset["exemption_categories"] = []


def _ignore_cap(asset):
    if asset["dns_name"].startswith("masshost00"):
        asset["vulnerabilities"][0]["is_q_eligible"] = True


def _ignore_bypass(asset):
    """Simulate the X1 bypass being ignored: a plugin listed in
    max_sys_q_overrides gets capped anyway. The oracle independently reads the
    same settings.toml key, so it still expects is_q_eligible True here and
    flags the mismatch."""
    if asset["dns_name"].startswith("bypasshost00"):
        asset["vulnerabilities"][0]["is_q_eligible"] = False
        asset["vulnerabilities"][0]["suppression_reason"] = "Mass-Action Safety Cap"


def _forget_would_supersede(asset):
    """The report-only half stops running: the stale identity is still exported
    beside its replacement (correct with the setting off) but nothing says so."""
    if asset["dns_name"].startswith("reimg01"):
        asset["would_supersede_identities"] = []


def _would_supersede_a_live_identity(asset):
    """Report a supersession whose identity was still reporting when the surviving
    one appeared - a live agent that switching the setting on would drop."""
    if asset["dns_name"].startswith("reimg01"):
        for identity in asset.get("would_supersede_identities") or []:
            identity["last_seen"] = asset["vulnerabilities"][0]["last_seen"]


def _supersede_but_keep_exporting(asset):
    """Setting-on shape with the removal missing: the identity is recorded as
    superseded, yet the stale asset is still exported on its own line."""
    if asset["dns_name"].startswith("reimg01") and asset.get("would_supersede_identities"):
        asset["superseded_identities"] = asset["would_supersede_identities"]
        asset["would_supersede_identities"] = []


def _resurrect_superseded(root: Path) -> None:
    """Setting-on run whose export still carries the identity it superseded:
    the survivor's line is copied back under the stale identity's uuid."""
    path = root / "data" / "risk_exposure_CON.jsonl"
    assets = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    survivor = next((a for a in assets if a.get("superseded_identities")), None)
    if survivor is None:
        return  # nothing was superseded; the "stale identity removed" row already fails
    stale = json.loads(json.dumps(survivor))
    stale["uuid"] = survivor["superseded_identities"][0]["uuid"]
    stale["superseded_identities"] = []
    for v in stale.get("vulnerabilities") or []:
        v["uuid"] = stale["uuid"]
    path.write_text("\n".join(json.dumps(a) for a in assets + [stale]) + "\n")


def _bad_age(asset):
    if asset["dns_name"].startswith("aging01"):
        asset["vulnerabilities"][0]["age_in_days"] = 3


SCENARIOS: List[Tuple[str, str, str, Callable[[Path], None]]] = [
    ("stale agent identity exported and not reported", "verify_state_consistency",
     "state.supersession_missed", lambda root: _rewrite_export(root, _forget_would_supersede)),
    ("a live agent identity reported as would-supersede", "verify_state_consistency",
     "state.supersession", lambda root: _rewrite_export(root, _would_supersede_a_live_identity)),
    ("a superseded identity still exported as an asset", "verify_state_consistency",
     "state.supersession", lambda root: _rewrite_export(root, _supersede_but_keep_exporting)),
    ("asset phase changed behind the engine's back", "verify_decisions",
     "decisions.asset_phase", lambda root: _rewrite_export(root, _flip_phase)),
    ("A3 OU exclusion silently not applied", "verify_decisions",
     "decisions.asset_exemptions", lambda root: _rewrite_export(root, _drop_exemption)),
    ("mass-action safety cap not honoured", "verify_decisions",
     "decisions.vuln_eligibility", lambda root: _rewrite_export(root, _ignore_cap)),
    ("max_sys_q_overrides bypass not honoured", "verify_decisions",
     "decisions.vuln_eligibility", lambda root: _rewrite_export(root, _ignore_bypass)),
    ("age_in_days no longer follows from first_seen", "verify_decisions",
     "decisions.age_arithmetic", lambda root: _rewrite_export(root, _bad_age)),
    ("snapshot count no longer matches the export", "verify_state_consistency",
     "state.counts",
     lambda root: _rewrite_state(root, lambda s: s["snapshot"]["counts"].__setitem__(
         "pending_approval", 999))),
    ("out-of-scope host listed for approval", "verify_state_consistency",
     "state.scope_gate_leak",
     lambda root: _rewrite_state(root, lambda s: s["snapshot"]["status"]["pending_approval"].append(
         {"dns_name": "linux01.corp.example.com", "vulnerabilities": []}))),
    ("an AD change happened that nothing called for", "verify_audit_trail",
     "audit.unexpected_actions",
     lambda root: _rewrite_audit(root, lambda rs: rs + [{
         "timestamp": rs[-1]["timestamp"], "action": "quarantined",
         "dns_name": "compliant01.corp.example.com", "region": "CON",
         "reason": "Add to CON_Quarantined_WS_Systems Executed"}])),
    ("a required AD change never happened", "verify_audit_trail",
     "audit.expected_actions",
     lambda root: _rewrite_audit(root, lambda rs: [
         r for r in rs if not (r.get("action") == "quarantined"
                               and str(r.get("dns_name", "")).startswith("approvedsrv01"))])),
    ("an AD action is recorded as failed", "verify_audit_trail",
     "audit.action_outcome",
     lambda root: _rewrite_audit(root, lambda rs: [
         dict(r, action="pre_quarantined_failed", reason="AD Operation Unsuccessful")
         if str(r.get("dns_name", "")).startswith("protected01") else r for r in rs])),
    ("run reported a count the export refutes", "verify_state_consistency",
     "state.reported_counts", lambda root: _rewrite_log(root, _tamper_reported_count)),
    ("findings vanished between inventory and export", "count_funnel",
     "funnel.record_accounting", lambda root: _rewrite_export(root, _drop_export_findings)),
    ("host missing from the group it should be in", "verify_ad_parity",
     "ad.group_convergence",
     lambda root: _rewrite_ad(root, lambda s: s["groups"]["CON_PreQ_WS_Systems"].remove("protected01"))),
    ("a stranger appears in a quarantine group", "verify_ad_parity",
     "ad.group_convergence",
     lambda root: _rewrite_ad(root, lambda s: s["groups"]["CON_Quarantined_WS_Systems"].append(
         "intruder01"))),
    ("AD says server, the run said workstation", "verify_ad_parity",
     "ad.classification",
     lambda root: _rewrite_ad(root, lambda s: s["computers"]["highsev01"].__setitem__(
         "OperatingSystem", "Windows Server 2019 Standard"))),
    ("VIP group membership disappeared", "verify_ad_parity", "ad.vip",
     lambda root: _rewrite_ad(root, lambda s: s["computers"]["vip01"].__setitem__(
         "MemberOf", ["Domain Computers"]))),
]


# ---------------------------------------------------------------------------

def _args(root: Path, **extra) -> argparse.Namespace:
    base = {"region": "CON", "base_path": root, "limit": 5, "show": C.WARN, "json": None,
            "fail_on": "fail"}
    base.update(extra)
    return argparse.Namespace(**base)


def _run_tool(name: str, root: Path) -> CheckReport:
    import verify_ad_parity
    import verify_audit_trail
    import verify_decisions
    import verify_state_consistency

    if name == "verify_decisions":
        return verify_decisions.build_report(
            _args(root, host=None, age_source="recorded", age_tolerance=1))
    if name == "verify_state_consistency":
        return verify_state_consistency.build_report(_args(root))
    if name == "verify_audit_trail":
        return verify_audit_trail.build_report(_args(root, run_id=None))
    if name == "verify_ad_parity":
        return verify_ad_parity.build_report(
            _args(root, host=None, sample=None, skip_vip=False, skip_member_of=False),
            ad=_fake_ad(root))
    if name == "count_funnel":
        import count_funnel
        return count_funnel.build_report(
            _args(root, tenable=False, ad=False, repository_id=None))
    raise ValueError(name)


def _fake_ad(root: Path) -> StubAD:
    state = json.loads((root / "ad_state.json").read_text())
    return StubAD({k.lower(): v for k, v in state["computers"].items()},
                  {k: set(v) for k, v in state["groups"].items()},
                  vip_hosts={"vipuser01"})


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--keep", help="Build the fixtures here and keep them")
    p.add_argument("--verbose", action="store_true", help="Print each tool's full report")
    args = p.parse_args(argv)

    workdir = Path(args.keep) if args.keep else Path(tempfile.mkdtemp(prefix="armor-selftest-"))
    clean = workdir / "clean"
    shutil.rmtree(clean, ignore_errors=True)
    clean.mkdir(parents=True)

    clean_on = workdir / "clean_supersede_on"
    shutil.rmtree(clean_on, ignore_errors=True)
    clean_on.mkdir(parents=True)

    print("Building a synthetic run with the real pipeline ...")
    build_fixture(clean)
    print("Building the same run with supersede_stale_agents on ...")
    build_fixture(clean_on, supersede=True)

    failures = 0
    rows: List[Tuple[str, str, str, str]] = []

    # 1. the clean runs must pass everywhere, with the switch off and on
    for label, root, tool in [(lbl, r, t) for lbl, r in (("clean run", clean),
                                                          ("clean run, supersession on", clean_on))
                              for t in ("verify_decisions", "verify_state_consistency",
                                        "verify_audit_trail", "verify_ad_parity", "count_funnel")]:
        report = _run_tool(tool, root)
        if args.verbose:
            print(report.render(limit=10, show=C.INFO))
        # count_funnel is a report, not a comparison: it is expected to make no
        # per-subject comparisons of its own, only to add up.
        ok = report.count(C.FAIL) == 0 and (sum(report.compared.values()) > 0
                                            or tool == "count_funnel")
        failures += 0 if ok else 1
        rows.append((label, tool, "no FAIL findings",
                     "ok" if ok else f"UNEXPECTED: {report.count(C.FAIL)} FAIL, "
                                     f"{sum(report.compared.values())} compared"))

    # 2. each planted defect must be caught by the right check
    for label, tool, expected_check, mutate in SCENARIOS:
        case = workdir / ("case_" + expected_check.replace(".", "_") + "_" +
                          str(abs(hash(label)) % 10000))
        shutil.rmtree(case, ignore_errors=True)
        shutil.copytree(clean, case)
        mutate(case)
        report = _run_tool(tool, case)
        caught = [f for f in report.findings
                  if f.check == expected_check and f.severity in (C.FAIL, C.WARN)]
        failures += 0 if caught else 1
        rows.append((label, tool, expected_check,
                     f"caught ({caught[0].severity})" if caught else "MISSED"))

    # The switch-on clean checks mean nothing unless the stale identity was really
    # removed: the export must hold exactly one reimg01 line, naming it superseded.
    on_assets = [json.loads(line) for line in
                 (clean_on / "data" / "risk_exposure_CON.jsonl").read_text().splitlines() if line.strip()]
    reimg = [a for a in on_assets if a["dns_name"].startswith("reimg01")]
    removed = (len(reimg) == 1 and [i["uuid"] for i in reimg[0].get("superseded_identities") or []]
               == ["reimg-old-uuid"])
    failures += 0 if removed else 1
    rows.append(("clean run, supersession on", "(fixture)", "stale identity removed",
                 "ok" if removed else f"UNEXPECTED: {len(reimg)} reimg01 lines"))

    # 3. a planted defect on the switch-on run
    case = workdir / "case_supersession_on_resurrected"
    shutil.rmtree(case, ignore_errors=True)
    shutil.copytree(clean_on, case)
    _resurrect_superseded(case)
    report = _run_tool("verify_state_consistency", case)
    caught = [f for f in report.findings
              if f.check == "state.supersession" and f.severity in (C.FAIL, C.WARN)]
    failures += 0 if caught else 1
    rows.append(("supersession on: a superseded identity still exported",
                 "verify_state_consistency", "state.supersession",
                 f"caught ({caught[0].severity})" if caught else "MISSED"))

    print("\n" + C.table(["planted defect", "tool", "expected check", "result"], rows))
    total = len(rows)
    print(f"\n{total - failures}/{total} expectations met.")
    if failures:
        print("SELFTEST FAILED - the tooling did not behave as documented above.")
    else:
        print("SELFTEST PASSED - clean run verifies clean, and every planted defect was caught.")
    if args.keep:
        print(f"Fixtures kept in {workdir}")
    else:
        shutil.rmtree(workdir, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
