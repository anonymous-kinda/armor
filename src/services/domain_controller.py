"""
Domain controller selection for a pipeline run.

Single responsibility: decide which one domain controller every AD read and
write of a run is pinned to. Pure logic over an injected RootDSE reader - no COM
- so the policy is unit-testable without Active Directory.

Why pin at all: serverless ADSI binds (``LDAP://<dn>``) let every call land on
whichever DC the locator returns, so a roster read from DC-A and a write sent
to DC-B can disagree about membership until replication catches up.
"""

import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

# LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID (MS-ADTS 3.1.1.3.4.3). A DC lists
# it in RootDSE supportedCapabilities exactly when it is an RODC. Pinning writes
# to an RODC would get them referred to some other writable DC, silently undoing
# the pin.
RODC_CAPABILITY_OID = "1.2.840.113556.1.4.1920"

SOURCE_CONFIGURED = "configured"
SOURCE_DISCOVERED = "discovered"

SKIP_UNREACHABLE = "unreachable"
SKIP_NO_DNS_HOST_NAME = "no_dns_host_name"
SKIP_CAPABILITIES_UNREADABLE = "capabilities_unreadable"
SKIP_READ_ONLY = "read_only"
SKIP_DIFFERENT_DOMAIN = "different_domain"

# Reads one DC's RootDSE (None = serverless) and returns
# {"dnsHostName": str, "defaultNamingContext": str, "supportedCapabilities": list | None}.
RootDseReader = Callable[[Optional[str]], Mapping[str, Any]]


@dataclass(frozen=True)
class PinnedDomainController:
    dns_host_name: str
    default_naming_context: str
    is_read_only: bool
    source: str  # SOURCE_CONFIGURED or SOURCE_DISCOVERED
    configured_as: str = ""


class NoUsableDomainControllerError(RuntimeError):
    """Every configured domain controller was skipped; nothing safe to pin to."""


class DomainControllerSelector:
    """Chooses the single DC a run is pinned to; see select()."""

    def __init__(
        self, candidates: Sequence[str] = (), *, require_writable: bool = True
    ):
        self._candidates: Tuple[str, ...] = tuple(candidates)
        self._require_writable = require_writable

    @property
    def candidates(self) -> Tuple[str, ...]:
        return self._candidates

    def select(self, read_root_dse: RootDseReader) -> Optional[PinnedDomainController]:
        """
        Pin to the first usable configured DC, in order, or discover one.

        Returns None only when no list is configured and the DC discovery landed
        on is unusable for writes: the caller then binds serverless exactly as
        before this feature existed, so deploying with empty lists can never
        stop a region. A configured list that yields nothing raises instead -
        the operator asked for specific DCs, and quietly using others is the
        behaviour they configured against.

        The serverless read of the reference RootDSE is allowed to raise: without
        it the domain is unknown and there is nothing to guard candidates with.
        """
        reference = read_root_dse(None)
        if not self._candidates:
            return self._discover(reference)
        return self._pin_first_usable(read_root_dse, reference)

    def _discover(
        self, reference: Mapping[str, Any]
    ) -> Optional[PinnedDomainController]:
        skip_reason = self._unusable_reason(reference)
        if skip_reason:
            logger.warning(
                "Auto-discovered domain controller is not usable for writes; "
                "falling back to serverless binding",
                extra={
                    "domain_controller": reference.get("dnsHostName") or "",
                    "dc_read_only": self._is_read_only(reference),
                    "skip_reason": skip_reason,
                },
            )
            return None
        return self._pin(reference, SOURCE_DISCOVERED, "", [])

    def _pin_first_usable(
        self, read_root_dse: RootDseReader, reference: Mapping[str, Any]
    ) -> PinnedDomainController:
        skipped: List[Dict[str, str]] = []
        reference_domain = str(reference.get("defaultNamingContext") or "").casefold()

        for candidate in self._candidates:
            try:
                root_dse = read_root_dse(candidate)
            except Exception as exc:
                self._skip(skipped, candidate, SKIP_UNREACHABLE, str(exc))
                continue

            skip_reason = self._unusable_reason(root_dse)
            if skip_reason is None and (
                str(root_dse.get("defaultNamingContext") or "").casefold()
                != reference_domain
            ):
                # A DC from another domain would answer every lookup with "not
                # in AD", and the scope gate would then release the region.
                skip_reason = SKIP_DIFFERENT_DOMAIN
            if skip_reason:
                self._skip(skipped, candidate, skip_reason)
                continue

            return self._pin(root_dse, SOURCE_CONFIGURED, candidate, skipped)

        logger.error(
            "No usable domain controller",
            extra={
                "configured_domain_controllers": list(self._candidates),
                "skipped_domain_controllers": skipped,
            },
        )
        raise NoUsableDomainControllerError(
            f"None of the configured domain controllers is usable: {list(self._candidates)}"
        )

    def _unusable_reason(self, root_dse: Mapping[str, Any]) -> Optional[str]:
        """Why this DC cannot be pinned, or None. Read-only checks apply only
        when writability is required (the diagnostic tool pins RODCs to read)."""
        if not root_dse.get("dnsHostName"):
            return SKIP_NO_DNS_HOST_NAME
        if self._require_writable:
            if root_dse.get("supportedCapabilities") is None:
                # Never assume a DC is writable because we could not tell.
                return SKIP_CAPABILITIES_UNREADABLE
            if self._is_read_only(root_dse):
                return SKIP_READ_ONLY
        return None

    @staticmethod
    def _is_read_only(root_dse: Mapping[str, Any]) -> bool:
        return RODC_CAPABILITY_OID in (root_dse.get("supportedCapabilities") or ())

    @staticmethod
    def _skip(
        skipped: List[Dict[str, str]], candidate: str, reason: str, error: str = ""
    ) -> None:
        skipped.append({"candidate": candidate, "skip_reason": reason})
        logger.warning(
            "Domain controller candidate skipped",
            extra={"candidate": candidate, "skip_reason": reason, "error": error},
        )

    def _pin(
        self,
        root_dse: Mapping[str, Any],
        source: str,
        configured_as: str,
        skipped: List[Dict[str, str]],
    ) -> PinnedDomainController:
        # Pinned to the DC's own dnsHostName rather than the configured string:
        # an FQDN keeps Kerberos working, and a short or domain name in config
        # could otherwise resolve back to "any DC", i.e. silently serverless.
        pinned = PinnedDomainController(
            dns_host_name=str(root_dse["dnsHostName"]),
            default_naming_context=str(root_dse.get("defaultNamingContext") or ""),
            is_read_only=self._is_read_only(root_dse),
            source=source,
            configured_as=configured_as,
        )
        logger.info(
            "Domain controller pinned",
            extra={
                "domain_controller": pinned.dns_host_name,
                "dc_source": source,
                "configured_as": configured_as,
                "configured_domain_controllers": list(self._candidates),
                "skipped_domain_controllers": skipped,
                "default_naming_context": pinned.default_naming_context,
                "dc_read_only": pinned.is_read_only,
            },
        )
        return pinned
