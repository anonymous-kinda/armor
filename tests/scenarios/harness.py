"""
Runs the REAL ARMOR-III pipeline against the fake AD (COM layer) and the fake
Tenable.sc (pyTenable layer), the way ``src/main.py`` wires it, and hands back
what a scenario needs to judge the outcome.

The harness adapts to the code under test, so the same scenarios run on the
unmodified production base and on the hardened branch: it passes ``region`` to
``ADService`` and uses ``get_repository_ids`` / ``repository_ids`` only where
they exist.
"""
from __future__ import annotations

import inspect
import uuid as uuidmod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from tests.scenarios import fake_ad_com
from tests.scenarios.fake_ad_com import Domain
from tests.scenarios.fake_tenable import FakeSecurityCenter

NOW = datetime.now(timezone.utc)
REGION = "ENT"
GROUPS = {
    "workstation": "ENT_Quarantined_WS_Systems",
    "server": "ENT_Quarantined_SVR_Systems",
    "pre_q_workstation": "ENT_PreQ_WS_Systems",
    "pre_q_server": "ENT_PreQ_SVR_Systems",
}

SETTINGS = """
[system]
log_level = "INFO"
display_utc_offset_hours = 0

[paths]
squire_export_dir = 'data/squire'

[quarantine]
max_systems_per_plugin = 300
min_system_age = 3
circuit_breaker_threshold = 50
infinite_days = 9999
{quarantine_extra}

[quarantine.severity_thresholds]
Critical = {{ min = 7, max = 14, quarantine_days = 15, poam = 9999 }}
High     = {{ min = 23, max = 30, quarantine_days = 31, poam = 9999 }}
Medium   = {{ min = 173, max = 180, quarantine_days = 181, poam = 9999 }}
Low      = {{ min = 173, max = 180, quarantine_days = 181, poam = 9999 }}

[ad]
vip_extension_attribute = "extensionAttribute7"

[quarantine.exemptions]
ous = []
plugins_never_q = []
max_sys_q_overrides = []
vip_types = ["EXEC"]
vip_groups = []

[authorization.ENT]
approve_pending = false

[regions.ENT]
tenable_url = "https://tenable-ent.invalid"
repository_id = "{repos}"

[regions.ENT.security_groups]
workstation = "ENT_Quarantined_WS_Systems"
server = "ENT_Quarantined_SVR_Systems"
pre_q_workstation = "ENT_PreQ_WS_Systems"
pre_q_server = "ENT_PreQ_SVR_Systems"
"""


def new_domain(policy: str = "split") -> Domain:
    """A domain with the four ENT security groups and a lagging read DC."""
    domain = Domain(policy=policy)
    for name in GROUPS.values():
        domain.add_group(name)
    return domain


def finding(dns: str, plugin: int, age_days: float, *, agent: Optional[str] = None, repo: str = "2",
            last_seen_days: float = 0, ip: Optional[str] = None, mac: Optional[str] = None,
            severity: str = "Critical") -> Dict[str, Any]:
    """One raw Tenable.sc finding, shaped like analysis.vulns(tool='vulndetails')."""
    short = dns.split(".")[0]
    seed = agent or dns
    host_uuid = str(uuidmod.uuid5(uuidmod.NAMESPACE_DNS, seed))
    n = int(uuidmod.uuid5(uuidmod.NAMESPACE_DNS, "net:" + short).int % 200) + 10
    return {
        "pluginID": str(plugin), "severity": {"id": "4", "name": severity},
        "ip": ip or f"10.0.0.{n}", "uuid": host_uuid, "dnsName": dns,
        "netbiosName": "CORP\\" + short.upper(), "macAddress": mac or f"00:11:22:33:44:{n:02x}",
        "pluginName": f"Synthetic finding {plugin}",
        "firstSeen": str(int((NOW - timedelta(days=age_days, hours=3)).timestamp())),
        "lastSeen": str(int((NOW - timedelta(days=last_seen_days)).timestamp())),
        "patchPubDate": "-1", "cve": "CVE-2025-0001", "exploitAvailable": "Yes",
        "operatingSystem": "Microsoft Windows 11 Enterprise",
        "description": "d", "synopsis": "s", "solution": "sol",
        "repository": {"id": repo, "name": f"Repo {repo}"},
    }


@dataclass
class Outcome:
    domain: Domain
    result: Any = None
    error: Optional[BaseException] = None
    approvals_after: Set[str] = field(default_factory=set)
    sc: Optional[FakeSecurityCenter] = None
    run_status: Dict[str, int] = field(default_factory=dict)
    workdir: Optional[Path] = None

    @property
    def success(self) -> bool:
        return self.error is None and bool(getattr(self.result, "success", False))

    def reason(self) -> str:
        if self.error is not None:
            return f"raised {type(self.error).__name__}: {self.error}"
        return str(getattr(self.result, "reason", ""))

    def in_group(self, group_key: str, host: str, *, on: Optional[str] = None) -> bool:
        """Is the host a direct member of the group on a DC (default: after replication, any DC)?"""
        group = GROUPS[group_key]
        dcs = [on] if on else list(self.domain.dcs)
        return any(host.lower() in self.domain.members_on(dc, group) for dc in dcs)

    def in_any_quarantine_group(self, host: str) -> bool:
        return self.in_group("workstation", host) or self.in_group("server", host)


def run(tmp_path: Path, monkeypatch, domain: Domain, findings: Iterable[Dict[str, Any]] = (), *,
        approved: Iterable[tuple] = (), offline: Iterable[str] = (), repos: str = "2",
        known_repos: Iterable[str] = ("2", "9"), silent_repos: Iterable[str] = (),
        quarantine_extra: str = "",
        sc_rows: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> Outcome:
    """Run one region the way main.py does, once, and return the outcome."""
    from src.config.provider import ConfigProvider
    from src.core.approval_store import Approval, ApprovalStore
    from src.core.circuit_breaker import CircuitBreaker
    from src.core.pipeline import Pipeline
    from src.core.state_file import QuarantineStateFile
    from src.services import ad_group_service, ldap_query_executor, tenable_service
    from src.services.ad_service import ADService
    from src.services.tenable_service import TenableService
    from src.utils import network_utils
    from src.utils.audit_logger import AuditLogger
    from src.utils.logging_setup import setup_logging
    from src.utils.logging_utils import set_region_context, set_run_id
    from src.utils.run_status import get_run_status

    root = tmp_path / "armor"
    for sub in ("data", "logs", "src/config"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    (root / "src/config/settings.toml").write_text(SETTINGS.format(repos=repos, quarantine_extra=quarantine_extra).strip() + "\n")
    (root / "data/etp_exemptions.csv").write_text("Hostname,PluginID,Justification,Expiration Date\n")

    # --- the fake directory, behind the COM layer ----------------------------
    win32com, pythoncom = fake_ad_com.install(domain)
    for module in (ad_group_service, ldap_query_executor):
        monkeypatch.setattr(module, "win32com", win32com, raising=False)
    monkeypatch.setattr(ldap_query_executor, "pythoncom", pythoncom, raising=False)

    # --- the fake Tenable.sc, behind pyTenable --------------------------------
    rows_by_repo: Dict[str, List[Dict[str, Any]]] = {r: [] for r in known_repos}
    if sc_rows is not None:
        rows_by_repo.update(sc_rows)
    for row in findings:
        rows_by_repo.setdefault(row["repository"]["id"], []).append(row)
    # A repository with no findings at all is indistinguishable from a repository that
    # stopped answering, and the hardened branch refuses to run on it. Real
    # repositories always hold findings for hosts nobody is acting on, so give each
    # answering configured repository one young bystander finding.
    for repo in [r.strip() for r in repos.split(",")]:
        if repo not in set(silent_repos) and not rows_by_repo.setdefault(repo, []):
            name = f"bystander{repo}"
            if not any(a["name"] == name for a in domain.computers.values()):
                domain.add_computer(name)
            rows_by_repo[repo].append(finding(f"{name}.corp.example.com", 99000 + int(repo), 1, repo=repo))
    sc = FakeSecurityCenter(rows_by_repo, set(silent_repos))
    monkeypatch.setattr(tenable_service, "TenableSC", sc.client)

    offline_set = {h.lower() for h in offline}
    monkeypatch.setattr(network_utils, "is_system_online",
                        lambda host, timeout=1000: host.split(".")[0].lower() not in offline_set)

    state_path = root / "data" / f"quarantine_state_{REGION}.json"
    seed = ApprovalStore(QuarantineStateFile(state_path))
    for dns, plugin in approved:
        seed.add_approval(Approval(dns_name=dns, plugin_id=str(plugin), approved_at=NOW,
                                   approved_by="scenario", severity="Critical",
                                   approved_phase="Quarantine", approved_from_snapshot=NOW.isoformat()))
    seed.save()

    setup_logging(root / "logs", region=REGION, level="INFO")
    import logging
    root_logger = logging.getLogger()
    root_logger.handlers = [h for h in root_logger.handlers if isinstance(h, logging.FileHandler)
                            or not isinstance(h, logging.StreamHandler)]
    set_region_context(REGION)
    set_run_id("scenario")
    get_run_status().reset()

    config = ConfigProvider(config_path=root / "src/config/settings.toml", base_path=root)
    approvals = ApprovalStore(QuarantineStateFile(state_path))
    approvals.load()

    ad_kwargs: Dict[str, Any] = {"config_provider": config}
    if "region" in inspect.signature(ADService.__init__).parameters:
        ad_kwargs["region"] = REGION
    pipe_params = inspect.signature(Pipeline.__init__).parameters
    if "repository_ids" in pipe_params:
        repo_kwargs = {"repository_ids": config.get_repository_ids(REGION)}
    else:
        repo_kwargs = {"repository_id": config.get_repository_id(REGION)}

    outcome = Outcome(domain=domain, sc=sc, workdir=root)
    try:
        pipeline = Pipeline(
            config=config,
            tenable=TenableService("https://tenable-ent.invalid", "ak", "sk"),
            ad=ADService(**ad_kwargs), approvals=approvals,
            audit=AuditLogger(config.audit_path(REGION)),
            circuit_breaker=CircuitBreaker(max_actions=500),
            export_path=config.get_export_path(REGION), region=REGION, **repo_kwargs)
        outcome.result = pipeline.execute(REGION)
    except BaseException as exc:  # a raise is an outcome a scenario may assert on
        outcome.error = exc
    outcome.run_status = dict(get_run_status().counts())
    domain.replicate()   # judge the directory once lagging DCs have caught up
    after = ApprovalStore(QuarantineStateFile(state_path))
    after.load()
    outcome.approvals_after = set(getattr(after, "approvals", {}) or {})
    return outcome
