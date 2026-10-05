import logging
from dataclasses import dataclass, field
from typing import Dict, List, Set

from src.models.enums import LifecyclePhase
from src.utils.host_identity import short_name as _short_name

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ActionItem:
    """A single planned Active Directory group modification."""
    dns_name: str  # short name (the reconciler's join key - see QuarantineReconciler docstring)
    action: str          # "ADD" or "REMOVE"
    group_type: str      # "QUARANTINE" or "PRE_QUARANTINE"
    group_name: str      # Resolved AD group name (from ConfigProvider.get_security_groups())
    is_server: bool
    require_online: bool
    reason: str


@dataclass
class ReconciliationPlan:
    """Structured container for all planned AD actions."""
    quarantine_adds: List[ActionItem] = field(default_factory=list)
    quarantine_removals: List[ActionItem] = field(default_factory=list)
    pre_quarantine_adds: List[ActionItem] = field(default_factory=list)
    pre_quarantine_removals: List[ActionItem] = field(default_factory=list)

    @property
    def total_actions(self) -> int:
        return (
            len(self.quarantine_adds)
            + len(self.quarantine_removals)
            + len(self.pre_quarantine_adds)
            + len(self.pre_quarantine_removals)
        )

    def all_actions(self) -> List[ActionItem]:
        """Returns all actions in safe execution order (removals before adds)."""
        return (
            self.pre_quarantine_removals
            + self.quarantine_removals
            + self.pre_quarantine_adds
            + self.quarantine_adds
        )


from src.utils.logging_utils import debug_trace

class QuarantineReconciler:
    """
    Pure set-algebra reconciliation engine: treats Active Directory security-group
    membership as ground truth, diffs it against the target lifecycle phases computed
    from this run's Tenable scan, and produces an explicit add/remove ActionItem plan.

    Replaces the old per-asset substring-match decision matrix. Because it diffs against
    full AD group rosters rather than only hosts Tenable reported this run, it correctly
    handles hosts that disappear from Tenable's results entirely (fully remediated) even
    when they have no ApprovalStore entry - e.g. a Pre-Quarantine host, which never
    required approval to enter, that gets remediated and drops out of scan results.

    Join key: AD computer short names (as returned by ADService.get_group_members(),
    which queries the LDAP `name` attribute) are not FQDNs. `target_phases` and
    `server_hosts` may be keyed by either FQDN or short name - both are normalized
    to short name internally. This assumes AD computer short names are unique across
    the domain (no cross-domain/forest short-name collisions).
    """

    @debug_trace
    def reconcile(
        self,
        target_phases: Dict[str, LifecyclePhase],
        ad_members: Dict[str, Set[str]],
        security_groups: Dict[str, str],
        server_hosts: Set[str],
    ) -> ReconciliationPlan:
        """
        Args:
            target_phases: dns_name (FQDN or short name) -> desired LifecyclePhase, for
                every host in this run's Tenable-derived inventory.
            ad_members: AD group membership rosters, keyed by the same vocabulary as
                security_groups ("server", "workstation", "pre_q_server",
                "pre_q_workstation"), each value a set of short names.
            security_groups: ConfigProvider.get_security_groups(region)'s dict, passed
                through unchanged - same key vocabulary as ad_members.
            server_hosts: short or FQDN names of hosts classified as servers this run
                (from AssetRecord.is_server). Hosts absent from this run's inventory
                (ghost hosts) are classified by which AD group roster contains them
                instead of guessed.

        Returns:
            ReconciliationPlan with explicit ActionItem lists.
        """
        target_phases = {_short_name(k): v for k, v in target_phases.items()}
        server_hosts = {_short_name(h) for h in server_hosts}

        # ad_members comes straight from ADGroupService.get_group_members(), which
        # returns AD's `name` attribute values verbatim (whatever case the computer
        # object was created with - AD does not normalize it, and it's frequently
        # not lowercase). target_phases/server_hosts are always lowercased via
        # _short_name above, so without normalizing ad_members too, an
        # already-quarantined host with a mixed-case AD name would never
        # string-match its lowercased target entry: the set diff below would
        # treat it as "not currently a member" and re-issue a redundant ADD for
        # a host already in the group (AD then rejects it - ERROR_OBJECT_ALREADY_EXISTS
        # / LDAP constraint violation), or a redundant REMOVE for a host that was
        # actually already removed on a previous run.
        current_q_srv = {_short_name(n) for n in ad_members.get("server", set())}
        current_q_ws = {_short_name(n) for n in ad_members.get("workstation", set())}
        current_q_all = current_q_srv | current_q_ws

        current_pre_q_srv = {_short_name(n) for n in ad_members.get("pre_q_server", set())}
        current_pre_q_ws = {_short_name(n) for n in ad_members.get("pre_q_workstation", set())}
        current_pre_q_all = current_pre_q_srv | current_pre_q_ws

        target_q = {h for h, phase in target_phases.items() if phase == LifecyclePhase.QUARANTINE}
        target_pre_q = {h for h, phase in target_phases.items() if phase == LifecyclePhase.PRE_QUARANTINE}

        logger.debug(
            "Reconcile inputs: target_q=%d target_pre_q=%d current_q=%d (srv=%d ws=%d) current_pre_q=%d (srv=%d ws=%d) server_hosts=%d",
            len(target_q), len(target_pre_q), len(current_q_all), len(current_q_srv), len(current_q_ws),
            len(current_pre_q_all), len(current_pre_q_srv), len(current_pre_q_ws), len(server_hosts),
        )
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("target_q=%s target_pre_q=%s", sorted(target_q), sorted(target_pre_q))
            logger.debug("current_q=%s current_pre_q=%s", sorted(current_q_all), sorted(current_pre_q_all))

        q_to_add = target_q - current_q_all
        q_to_remove = current_q_all - target_q
        pre_q_to_add = target_pre_q - current_pre_q_all
        pre_q_to_remove = current_pre_q_all - target_pre_q

        def _is_server(host: str) -> bool:
            if host in server_hosts:
                return True
            # Ghost host (no AssetRecord this run) - classify by which AD roster
            # actually contains it, rather than guessing.
            return host in current_q_srv or host in current_pre_q_srv

        def _build_action(host: str, action: str, group_type: str) -> ActionItem:
            is_server = _is_server(host)
            if group_type == "QUARANTINE":
                g_key = "server" if is_server else "workstation"
                # Only releasing a system requires it to answer online first (S-02);
                # adding it to Quarantine is a directory-only change and must proceed
                # even if the host is offline/unreachable.
                require_online = (action == "REMOVE")
            else:
                g_key = "pre_q_server" if is_server else "pre_q_workstation"
                require_online = False

            g_name = security_groups.get(g_key, "")
            reason = f"Target Phase: {target_phases.get(host, LifecyclePhase.COMPLIANT).name}"

            logger.debug(
                "Action item: %s %s %s -> group=%s (server=%s, require_online=%s, reason=%s)",
                host, action, group_type, g_name, is_server, require_online, reason,
            )

            return ActionItem(
                dns_name=host,
                action=action,
                group_type=group_type,
                group_name=g_name,
                is_server=is_server,
                require_online=require_online,
                reason=reason,
            )

        plan = ReconciliationPlan()
        for host in q_to_add:
            plan.quarantine_adds.append(_build_action(host, "ADD", "QUARANTINE"))
        for host in q_to_remove:
            plan.quarantine_removals.append(_build_action(host, "REMOVE", "QUARANTINE"))
        for host in pre_q_to_add:
            plan.pre_quarantine_adds.append(_build_action(host, "ADD", "PRE_QUARANTINE"))
        for host in pre_q_to_remove:
            plan.pre_quarantine_removals.append(_build_action(host, "REMOVE", "PRE_QUARANTINE"))

        logger.info(
            "Reconciliation plan: %d actions (%d Q add, %d Q remove, %d PreQ add, %d PreQ remove)",
            plan.total_actions,
            len(plan.quarantine_adds),
            len(plan.quarantine_removals),
            len(plan.pre_quarantine_adds),
            len(plan.pre_quarantine_removals),
        )

        return plan
