import csv
import logging
from typing import List, Dict
from pathlib import Path
from datetime import datetime

logger = logging.getLogger(__name__)

class EtpManager:
    """
    Manages Exception to Policy (ETP) exemptions loaded from CSV.
    """
    
    def __init__(self, csv_path: Path):
        self.csv_path = csv_path
        self.exemptions: List[Dict[str, str]] = []
        # Indexed by base hostname (see _get_base_hostname) so is_exempt() -
        # called once per (host, plugin) pair evaluated, i.e. once per
        # vulnerability - doesn't have to linear-scan every exemption row on
        # every call. Built alongside self.exemptions in load().
        self._by_hostname: Dict[str, List[Dict[str, str]]] = {}
        self.load()

    def load(self):
        """Load exemptions from CSV file."""
        if not self.csv_path.exists():
            logger.warning("ETP CSV file not found at %s. No ETP exemptions will be applied.", self.csv_path)
            return

        try:
            with open(self.csv_path, 'r', encoding='utf-8-sig') as f:
                reader = csv.DictReader(f)
                exemptions: List[Dict[str, str]] = []
                by_hostname: Dict[str, List[Dict[str, str]]] = {}
                count = 0
                skipped = 0
                for row in reader:
                    # Basic validation
                    # Headers: Hostname, PluginID, Justification, Expiration Date
                    if 'Hostname' in row and 'PluginID' in row:
                        record = dict(row)
                        exemptions.append(record)
                        base_host = self._get_base_hostname(record.get('Hostname', ''))
                        by_hostname.setdefault(base_host, []).append(record)
                        count += 1
                    else:
                        skipped += 1

                self.exemptions = exemptions
                self._by_hostname = by_hostname

            if skipped:
                # Rows without the required headers are dropped silently otherwise.
                # If the header row itself got renamed (Excel, or the WinForms GUI's
                # regex-based editing - see CLAUDE.md), EVERY row lands here and the
                # file reads as "0 exemptions" - which looks identical to an empty
                # policy list while quietly quarantining every host that was exempt.
                logger.error(
                    "%d of %d ETP row(s) in %s lack the required Hostname/PluginID headers and were "
                    "ignored - check the header row",
                    skipped, skipped + count, self.csv_path,
                )
            logger.info("Loaded %d ETP exemptions from %s", count, self.csv_path)

        except Exception as e:
            # Re-raised: ETP is the highest-precedence (ABSOLUTE) exemption in the
            # chain. Swallowing this leaves self.exemptions empty, which is
            # indistinguishable from "nobody has an exemption" - so a corrupt or
            # locked CSV silently quarantines every host the policy exempts.
            logger.error("Failed to load ETP CSV %s: %s", self.csv_path, str(e), exc_info=True)
            raise

    def _get_base_hostname(self, hostname: str) -> str:
        """
        Extract base hostname (before first . or @).
        """
        if not hostname:
            return ""
        # Split by . and @
        base = hostname.split('.')[0].split('@')[0]
        return base.strip().lower()

    def is_exempt(self, hostname: str, plugin_id: str) -> bool:
        """
        Check if a specific host and plugin are exempt.
        Checks expiration date.
        """
        if not hostname or not plugin_id:
            return False
            
        now = datetime.now()
        input_base_host = self._get_base_hostname(hostname)
        input_plugin_id = str(plugin_id).strip()

        # O(1) lookup of just this host's exemption rows, instead of scanning
        # every row in the CSV (both cost the same for a small file, but the
        # difference is real once the ETP list grows into the hundreds/
        # thousands of rows and this is called once per vulnerability).
        for exemption in self._by_hostname.get(input_base_host, []):
            # Check Plugin ID (Comma separated or "ALL")
            ex_plugins_str = exemption.get('PluginID', '')
            ex_plugins = [p.strip() for p in ex_plugins_str.split(',')]

            if "ALL" in ex_plugins or input_plugin_id in ex_plugins:

                # Check Expiration
                expiration_str = exemption.get('Expiration Date', '')
                if not expiration_str:
                     # Backward compatibility or typo? Try old header if needed?
                     # But requirements say "Expiration Date". If missing, assume no expiration?
                     # Or invalid? Let's assume strict header for now, maybe fallback.
                     expiration_str = exemption.get('ExpirationDate', '')

                if expiration_str:
                    try:
                        # Try standard formats: MM/DD/YYYY or YYYY-MM-DD
                        exp_date = None
                        for fmt in ["%m/%d/%Y", "%Y-%m-%d"]:
                            try:
                                exp_date = datetime.strptime(expiration_str, fmt)
                                break
                            except ValueError:
                                continue

                        if exp_date:
                            if now < exp_date:
                                logger.debug(f"ETP Match: {hostname} exempted from {plugin_id} (Expires: {expiration_str})")
                                return True # Valid exemption
                            else:
                                logger.debug(f"ETP Expired: {hostname} exemption for {plugin_id} expired on {expiration_str}")
                        else:
                            logger.warning(f"Invalid ETP expiration date format: {expiration_str} for {hostname}")
                    except Exception:
                         logger.warning(f"Error parsing ETP expiration date: {expiration_str} for {hostname}")

        return False
