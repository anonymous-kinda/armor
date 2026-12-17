"""
AD Service using pywin32 ADSI for automatic gMSA authentication.
Matches legacy PowerShell ADService behavior - no explicit credentials needed.

This is a thin facade composing three single-responsibility collaborators:
- LdapQueryExecutor: raw LDAP/COM query execution
- ADComputerDirectory: computer + VIP-user lookups (with caching)
- ADGroupService: security group membership (with caching)

Each collaborator is independently constructible and testable. Reach for them
directly (e.g. `ADGroupService(LdapQueryExecutor())`) when you only need group
operations - constructing the full ADService is not required.
"""
import logging
from typing import Optional, Dict, List, Any
from src.utils.logging_utils import debug_trace

from src.models.group_membership import RemoveResult
from src.services.domain_controller import DomainControllerSelector
from src.services.ldap_query_executor import LdapQueryExecutor
from src.services.ad_directory_service import ADComputerDirectory, VIPUserData
from src.services.ad_group_service import ADGroupService

logger = logging.getLogger(__name__)


class ADService:
    """
    AD Service using pywin32 ADSI for automatic gMSA authentication.

    This service uses Windows ADSI (via pywin32) which automatically:
    - Discovers domain controllers via DNS SRV records (or, given a region whose
      settings.toml lists domain_controllers, pins every read and write to one
      of those - see DomainControllerSelector)
    - Uses Integrated Windows Authentication (Kerberos/NTLM)
    - Works with gMSA accounts without explicit credentials

    Matches the behavior of the legacy PowerShell ADService.
    """

    def __init__(self, config_provider=None, region: Optional[str] = None):
        """
        Initialize ADService.

        Args:
            config_provider: Optional configuration provider for group names, etc.
            region: Region whose configured domain controllers to pin to. Needs
                config_provider too; without both the service binds serverless.
        """
        self.config = config_provider
        self._executor = LdapQueryExecutor(dc_selector=self._build_dc_selector(config_provider, region))
        self._computers = ADComputerDirectory(self._executor, config_provider)
        self._groups = ADGroupService(self._executor)

    @staticmethod
    def _build_dc_selector(config_provider, region: Optional[str]) -> Optional[DomainControllerSelector]:
        if config_provider is None:
            return None
        if not region:
            logger.warning("AD service constructed without a region - domain controller not pinned")
            return None
        return DomainControllerSelector(config_provider.get_domain_controllers(region))

    @property
    def domain_controller(self) -> str:
        """The domain controller this service is pinned to, or "" (not pinned yet / serverless)."""
        return self._executor.domain_controller

    # -------------------------------------------------------------------------
    # Computer Operations (delegated to ADComputerDirectory)
    # -------------------------------------------------------------------------

    @property
    def COMPUTER_ATTRIBUTES(self) -> List[str]:
        return self._computers.COMPUTER_ATTRIBUTES

    @property
    def VIP_USER_ATTRIBUTES(self) -> List[str]:
        return self._computers.VIP_USER_ATTRIBUTES

    @debug_trace
    def get_computer_info(self, computer_name: str) -> Optional[Dict[str, Any]]:
        return self._computers.get_computer_info(computer_name)

    def get_computers_batch(self, computer_names: List[str]) -> Dict[str, Any]:
        return self._computers.get_computers_batch(computer_names)

    # -------------------------------------------------------------------------
    # VIP User Operations (delegated to ADComputerDirectory)
    # -------------------------------------------------------------------------

    def refresh_vip_cache(self) -> None:
        return self._computers.refresh_vip_cache()

    @debug_trace
    def is_vip_computer(self, computer_name: str) -> bool:
        return self._computers.is_vip_computer(computer_name)

    def get_vip_user(self, computer_name: str) -> Optional[VIPUserData]:
        return self._computers.get_vip_user(computer_name)

    def is_user_vip(self, sam_account_name: str) -> bool:
        return self._computers.is_user_vip(sam_account_name)

    # -------------------------------------------------------------------------
    # Group Operations (delegated to ADGroupService)
    # -------------------------------------------------------------------------

    @debug_trace
    def get_group_members(self, group_name: str) -> List[str]:
        return self._groups.get_group_members(group_name)

    def get_group_dn(self, group_name: str) -> Optional[str]:
        return self._groups.get_group_dn(group_name)

    def add_to_group(self, computer_dn: str, group_dn: str) -> bool:
        return self._groups.add_to_group(computer_dn, group_dn)

    def remove_from_group(self, computer_dn: str, group_dn: str,
                          member_name: Optional[str] = None) -> RemoveResult:
        return self._groups.remove_from_group(computer_dn, group_dn, member_name=member_name)

    # -------------------------------------------------------------------------
    # Cache Management
    # -------------------------------------------------------------------------

    def clear_cache(self) -> None:
        """Clear all caches (computer, VIP, and group membership)."""
        self._computers.clear_cache()
        self._groups.clear_cache()
        logger.info('AD service caches cleared')
