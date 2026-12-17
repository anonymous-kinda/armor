"""
Executes a single "add/remove a computer from an AD security group" action
safely - resolving identity (including ghost hosts with no AssetRecord this
run), checking online status, and recording audit/report side effects.

Single responsibility, small dependency surface (an AD group directory, an
audit logger, a region label, and an online-checker), so it's usable entirely
on its own:

    executor = QuarantineActionExecutor(ad_service, audit_logger, "CON")
    executor.execute("workstation01", "CON_Quarantined_WS_Systems", "add", "quarantined")
"""
import logging
from typing import Dict, Iterable, Optional, Protocol, Union

from src.models.asset_record import AssetRecord
from src.models.group_membership import (
    REMOVE_FAILURE_IDENTITY_MISMATCH,
    REMOVE_FAILURE_NESTED_MEMBERSHIP,
    REMOVE_FAILURE_VERIFICATION_FAILED,
    RemoveOutcome,
    RemoveResult,
)
from src.utils import network_utils
from src.utils.run_status import get_run_status, CATEGORY_AD_ACTION

logger = logging.getLogger(__name__)


# Report reason for a failed REMOVE, by the directory's diagnosis. Anything not
# listed (a generic AD error, or a bare False from a stub) keeps the original
# "AD Operation Unsuccessful" text.
_REMOVE_FAILURE_REPORT_REASONS = {
    REMOVE_FAILURE_IDENTITY_MISMATCH: "Identity Mismatch",
    REMOVE_FAILURE_NESTED_MEMBERSHIP: "Nested Membership",
    REMOVE_FAILURE_VERIFICATION_FAILED: "Verification Failed",
}
_DEFAULT_FAILURE_REPORT_REASON = "AD Operation Unsuccessful"


class GroupDirectory(Protocol):
    """The AD group-membership contract QuarantineActionExecutor depends on."""

    def get_group_dn(self, group_name: str) -> Optional[str]: ...
    def add_to_group(self, computer_dn: str, group_dn: str) -> bool: ...
    def remove_from_group(
        self, computer_dn: str, group_dn: str, member_name: Optional[str] = None
    ) -> RemoveResult: ...
    def get_computer_info(self, computer_name: str): ...


class QuarantineActionExecutor:
    """Safely executes a single AD group add/remove action, with online-check and audit logging."""

    def __init__(self, ad: GroupDirectory, audit, region: str, online_checker=None):
        self._ad = ad
        self._audit = audit
        self._region = region
        # None means "use network_utils.is_system_online, looked up fresh on every
        # execute() call" - this makes patching src.utils.network_utils.is_system_online
        # in tests work regardless of when the executor was constructed relative to
        # the patch. Pass an explicit online_checker to override permanently instead.
        self._online_checker = online_checker

    def _resolve_asset_identity(self, asset_or_dns: Union[AssetRecord, str], member_name: Optional[str] = None):
        """
        Returns (dns_name, uuid, distinguished_name) for either a real AssetRecord
        (this run's inventory) or a bare short/dns name (a ghost host - fully absent
        from this run's Tenable data - which has no AssetRecord to read a DN from).
        For a ghost host, does a single targeted AD lookup to obtain its DN, by
        member_name (the roster CN) when given: the first label of a DNSHostName
        can belong to a different AD object than the one in the group.
        """
        if isinstance(asset_or_dns, AssetRecord):
            return asset_or_dns.dns_name, asset_or_dns.uuid, asset_or_dns.ad_distinguished_name

        dns_name = asset_or_dns
        info = self._ad.get_computer_info(member_name or dns_name)
        dn = info.get('DistinguishedName', "") if info else ""
        return dns_name, "", dn

    def precheck_online(self, hostnames: Iterable[str]) -> Dict[str, bool]:
        """
        Concurrently pre-check online status for a batch of hosts, honoring
        whatever online checker this executor was constructed with (falls back
        to network_utils.is_system_online, looked up fresh, same as execute()'s
        own default). Feed the result into execute()'s online_override so a
        caller iterating many actions (Pipeline Phase 6) doesn't block on one
        ping at a time inside that loop.
        """
        checker = self._online_checker or network_utils.is_system_online
        return network_utils.check_hosts_online(hostnames, checker=checker)

    def execute(
        self,
        asset_or_dns: Union[AssetRecord, str],
        group_name: str,
        action: str,
        audit_ref: str,
        report=None,
        require_online: bool = True,
        online_override: Optional[bool] = None,
        disposition_note: Optional[str] = None,
        member_name: Optional[str] = None,
    ) -> bool:
        """Add or remove a single computer from a single AD group.

        online_override lets a caller supply a pre-checked online status (see
        precheck_online()) instead of triggering a fresh live check here.
        Defaults to None, which preserves the original standalone behavior -
        a live per-call check - unchanged.

        disposition_note, when given, is appended to the success audit reason.
        Use it when the caller knows more about what this action actually
        means than the bare action/group can say on their own - e.g. Pipeline
        Phase 6 knows a REMOVE from Quarantine paired with an ADD to
        Pre-Quarantine in the same run is a tier change, not a release, even
        though the audit_ref for that REMOVE is still "released" (a stable,
        potentially externally-consumed action-type string this doesn't
        rename). Defaults to None, which preserves the original reason text
        unchanged.
        """
        action_verb = "Add to" if action == "add" else "Remove from"
        if member_name is None and isinstance(asset_or_dns, AssetRecord):
            member_name = asset_or_dns.name
        dns_name, uuid, dn = self._resolve_asset_identity(asset_or_dns, member_name)

        logger.info(f"Action Required: {action_verb} {group_name} for {dns_name}")
        logger.debug(f"Executing AD Action on DN: {dn}")

        # Check Online - short-circuited: the checker (live or overridden) is
        # never even consulted when require_online is False.
        if require_online:
            if online_override is not None:
                is_online = online_override
            else:
                online_checker = self._online_checker or network_utils.is_system_online
                is_online = online_checker(dns_name)
        else:
            is_online = True
        if require_online and not is_online:
            # Deliberately NOT a degradation: an offline host is an expected,
            # designed-for outcome (S-02) that a future run picks up, not a
            # failure of this run. It returns False like the failure paths
            # below, which is why they mark the run and this doesn't.
            logger.warning(f"Asset {dns_name} is OFFLINE. Skipping {action_verb} {group_name}.")
            self._audit.log_action(f"{audit_ref}_skipped_offline", uuid=uuid, dns_name=dns_name, region=self._region, reason="System Offline")
            if report and action == "remove":
                # Legacy behavior: a host that should be released but is offline when
                # checked is recorded as skipped, not removed - left for a future run.
                report.record_action(dns_name, "SKIP_OFFLINE", group_name, "System Offline")
            return False

        # Execute
        group_dn = self._ad.get_group_dn(group_name)
        if not group_dn:
            logger.error(f"Could not resolve DN for group {group_name}")
            self._audit.log_action(f"{audit_ref}_failed", uuid=uuid, dns_name=dns_name, region=self._region, reason=f"Could not resolve DN for group {group_name}", group_name=group_name)
            if report:
                report.record_action(dns_name, "FAILED", group_name, "Group DN Not Found")
            get_run_status().degrade(
                CATEGORY_AD_ACTION, f"{dns_name}: could not resolve DN for group {group_name}")
            return False

        if not dn:
            logger.error(f"Asset {dns_name} missing DN.")
            self._audit.log_action(f"{audit_ref}_failed", uuid=uuid, dns_name=dns_name, region=self._region, reason="Asset missing DN", group_name=group_name)
            if report:
                report.record_action(dns_name, "FAILED", group_name, "Asset Missing DN")
            get_run_status().degrade(
                CATEGORY_AD_ACTION, f"{dns_name}: no distinguished name, cannot {action} {group_name}")
            return False

        if action == "add":
            if self._ad.add_to_group(dn, group_dn):
                return self._record_success(audit_ref, uuid, dns_name, action, action_verb, group_name, report, disposition_note)
            return self._record_add_failure(audit_ref, uuid, dns_name, action_verb, group_name, dn, group_dn, report)

        # member_name is the roster CN the reconciler diffed on. It is what the
        # remove verification asks AD about: the DN being removed can name a
        # different object (via DNSHostName) than the member the group holds.
        result = RemoveResult.coerce(self._ad.remove_from_group(dn, group_dn, member_name=member_name))
        if result.outcome is RemoveOutcome.ALREADY_ABSENT:
            return self._record_already_absent(
                result, audit_ref, uuid, dns_name, action_verb, group_name, dn, group_dn, report, disposition_note)
        if result.succeeded:
            return self._record_success(audit_ref, uuid, dns_name, action, action_verb, group_name, report, disposition_note)
        return self._record_remove_failure(
            result, audit_ref, uuid, dns_name, action_verb, group_name, dn, group_dn, report)

    def _record_success(self, audit_ref, uuid, dns_name, action, action_verb, group_name, report, disposition_note) -> bool:
        reason = f"{action_verb} {group_name} Executed"
        if disposition_note:
            reason = f"{reason} ({disposition_note})"
        self._audit.log_action(audit_ref, uuid=uuid, dns_name=dns_name, region=self._region, reason=reason)
        if report:
            report.record_action(dns_name, action.upper(), group_name, "Executed")
        return True

    def _record_already_absent(
        self, result, audit_ref, uuid, dns_name, action_verb, group_name, dn, group_dn, report, disposition_note
    ) -> bool:
        """The computer was not a direct member when the write landed, verified by
        name on the same DC: the release already happened. A success (nothing to
        retry, so no degradation), but recorded as its own outcome - not as an
        "Executed" removal this run performed - under the same audit_ref so
        audit consumers keyed on it still find the record."""
        logger.info(
            "Computer already absent from group",
            extra={"host": dns_name, "group_name": group_name, "domain_controller": result.domain_controller},
        )
        reason = f"{action_verb} {group_name} Already Absent (verified on {result.domain_controller or 'serverless bind'})"
        if disposition_note:
            reason = f"{reason} ({disposition_note})"
        self._audit.log_action(
            audit_ref, uuid=uuid, dns_name=dns_name, region=self._region, reason=reason,
            outcome="already_absent", computer_dn=dn, group_dn=group_dn, group_name=group_name,
            hresult=result.hresult, extended_error=result.extended_error,
            domain_controller=result.domain_controller,
        )
        if report:
            report.record_action(dns_name, "REMOVE", group_name, "Already Absent", already_absent=True)
        return True

    def _record_add_failure(self, audit_ref, uuid, dns_name, action_verb, group_name, dn, group_dn, report) -> bool:
        # AD-layer failure (exception during add) - already logged with a
        # traceback by ADGroupService; still needs an audit record since this is
        # the one place the pipeline knows a quarantine action was attempted and
        # failed, not just skipped.
        self._audit.log_action(
            f"{audit_ref}_failed", uuid=uuid, dns_name=dns_name, region=self._region,
            reason=f"{action_verb} {group_name} Failed (AD operation unsuccessful)",
            group_name=group_name, computer_dn=dn, group_dn=group_dn,
        )
        if report:
            report.record_action(dns_name, "FAILED", group_name, _DEFAULT_FAILURE_REPORT_REASON)
        get_run_status().degrade(
            CATEGORY_AD_ACTION, f"{dns_name}: add {group_name} failed at the AD layer")
        return False

    def _record_remove_failure(self, result, audit_ref, uuid, dns_name, action_verb, group_name, dn, group_dn, report) -> bool:
        # As for an add failure, plus whatever the directory could diagnose.
        self._audit.log_action(
            f"{audit_ref}_failed", uuid=uuid, dns_name=dns_name, region=self._region,
            reason=f"{action_verb} {group_name} Failed (AD operation unsuccessful)",
            group_name=group_name, computer_dn=dn, group_dn=group_dn,
            hresult=result.hresult, extended_error=result.extended_error,
            domain_controller=result.domain_controller, failure_reason=result.failure_reason,
            member_dns=list(result.member_dns),
        )
        if report:
            report.record_action(
                dns_name, "FAILED", group_name,
                _REMOVE_FAILURE_REPORT_REASONS.get(result.failure_reason, _DEFAULT_FAILURE_REPORT_REASON))
        detail = f"{dns_name}: remove {group_name} failed at the AD layer"
        if result.failure_reason:
            detail = f"{detail} ({result.failure_reason})"
        get_run_status().degrade(CATEGORY_AD_ACTION, detail)
        return False
