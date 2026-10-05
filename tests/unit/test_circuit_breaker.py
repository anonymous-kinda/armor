from src.core.circuit_breaker import CircuitBreaker
from src.core.asset_inventory import AssetInventory
from src.models.asset_record import AssetRecord

def test_circuit_breaker_safe():
    cb = CircuitBreaker(max_actions=10)
    repo = AssetInventory()
    
    # Add fewer assets than threshold
    for i in range(5):
        asset = AssetRecord(
            uuid=f"uuid-{i}", 
            dns_name=f"host{i}",
            ip_address="1.2.3.4",
            netbios_name="",
            mac_address=""
        )
        asset.days_until_quarantine = -1 # Eligible
        asset.is_quarantined = False
        repo.assets[asset.uuid] = asset
        
    assert cb.check(repo) is True

def test_circuit_breaker_trip():
    cb = CircuitBreaker(max_actions=5)
    repo = AssetInventory()
    
    # Add more assets than threshold
    for i in range(10):
        asset = AssetRecord(
            uuid=f"uuid-{i}", 
            dns_name=f"host{i}",
            ip_address="1.2.3.4",
            netbios_name="",
            mac_address=""
        )
        asset.days_until_quarantine = -1 # Eligible
        # Not already quarantined, not VIP, not excluded = Action Pending
        repo.assets[asset.uuid] = asset
        
    assert cb.check(repo) is False
    assert "exceed safety threshold" in cb.reason
