"""
Network Utilities
"""
import subprocess
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, Iterable, Optional

logger = logging.getLogger(__name__)

def is_system_online(hostname: str, timeout: int = 1000) -> bool:
    """
    Check if a system is online via ICMP Ping.
    
    Args:
        hostname: Hostname or IP address
        timeout: Timeout in milliseconds (default 1000ms)
        
    Returns:
        True if online, False otherwise
    """
    if not hostname:
        return False
        
    # Windows-specific ping command
    # -n 1: Send 1 request
    # -w timeout: Timeout in milliseconds
    
    command = ['ping', '-n', '1', '-w', str(timeout), hostname]
    
    try:
        # Use subprocess.run for better control and safety
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        )
        
        is_online = result.returncode == 0
        logger.debug("Ping check for %s: %s (Return Code: %d)", hostname, "ONLINE" if is_online else "OFFLINE", result.returncode)
        return is_online
        
    except Exception as e:
        logger.error("Ping check failed for %s: %s", hostname, str(e), exc_info=True)
        return False


def check_hosts_online(
    hostnames: Iterable[str],
    checker: Optional[Callable[[str, int], bool]] = None,
    timeout: int = 1000,
    max_workers: int = 16,
) -> Dict[str, bool]:
    """
    Check online status for multiple hosts concurrently.

    Each check is a blocking `ping` subprocess with its own timeout - pure,
    independent I/O wait with no shared state between hosts - so checking them
    one at a time serially (as Phase 6 reconciliation used to, once per
    quarantine/release action) wastes wall-clock time for no benefit. This
    fans the checks out across a small thread pool instead.

    De-duplicates hostnames and skips empty/falsy ones. Returns a
    hostname -> is_online map covering only the hosts actually checked; a
    checker exception for a given host maps that host to False (treated the
    same as "didn't answer").
    """
    check = checker or is_system_online
    hosts = list(dict.fromkeys(h for h in hostnames if h))
    if not hosts:
        return {}

    results: Dict[str, bool] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(hosts))) as pool:
        future_to_host = {pool.submit(check, host, timeout): host for host in hosts}
        for future in as_completed(future_to_host):
            host = future_to_host[future]
            try:
                results[host] = future.result()
            except Exception as e:
                logger.error("Online check failed for %s: %s", host, str(e), exc_info=True)
                results[host] = False
    return results
