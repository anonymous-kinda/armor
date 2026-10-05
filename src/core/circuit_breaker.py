import logging
from src.core.asset_inventory import AssetInventory
from src.utils.logging_utils import debug_trace

logger = logging.getLogger(__name__)

class CircuitBreaker:
    """
    Safety mechanism to prevent mass automated actions if a threshold is exceeded.
    """
    def __init__(self, max_actions: int):
        self.max_actions = max_actions
        self.reason = ""

    @debug_trace
    def check(self, repo: AssetInventory) -> bool:
        """
        Check if the number of proposed quarantine actions exceeds the safety threshold.
        Returns True if safe to proceed, False if breached.
        """
        # Count assets marked for *new* quarantine (Phase changes to QUARANTINED)
        # Note: logic depends on how we flag pending actions in the repo.
        # Assuming we check a 'proposed_action' or calculate diff.
        
        # For now, let's assume we implement a method in repo or iterate assets
        # to find those that are eligible, approved, and NOT yet quarantined.
        
        action_count = 0
        for asset in repo.assets.values():
            if asset.days_until_quarantine <= 0 and not asset.is_quarantined and not asset.is_excluded and not asset.is_vip:
                # This is a candidate for NEW quarantine
                 logger.debug(f"Circuit Breaker Count: Asset {asset.dns_name} counting towards threshold")
                 action_count += 1
        
        logger.info(f"Circuit Breaker Check: {action_count} potential quarantine actions (Threshold: {self.max_actions})")
        
        if action_count > self.max_actions:
            self.reason = f"Proposed actions ({action_count}) exceed safety threshold ({self.max_actions})"
            logger.critical(self.reason)
            return False
            
        return True
