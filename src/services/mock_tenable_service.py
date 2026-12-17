import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from src.models.vuln_record import VulnRecord
from src.utils.run_status import get_run_status, CATEGORY_TENABLE_PARSE

logger = logging.getLogger(__name__)

class MockTenableService:
    """
    Mock service that simulates Tenable API by loading data from a JSON file.
    Used for testing and "What-If" scenarios without live connectivity.
    """
    def __init__(self, mock_file_path: Path):
        self.mock_file_path = mock_file_path
        if not self.mock_file_path.exists():
            raise FileNotFoundError(f"Mock file not found: {mock_file_path}")

    def get_vulnerabilities(self, repository_ids: Optional[List[str]] = None) -> List[VulnRecord]:
        """
        Load vulnerabilities from the configured JSON file.
        """
        logger.info(f"Loading mock data from {self.mock_file_path}")
        try:
            with open(self.mock_file_path, 'r', encoding='utf-8-sig') as f:
                data = json.load(f)
                
            records = []
            for item in data:
                record = self._parse_vulnerability(item)
                if record:
                    records.append(record)
            
            logger.info(f"Loaded {len(records)} records from mock file.")
            return records
            
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse mock JSON: {e}", exc_info=True)
            raise
        except Exception as e:
            logger.error(f"Error loading mock data: {e}", exc_info=True)
            raise

    def _parse_vulnerability(self, item: Dict[str, Any]) -> VulnRecord:
        """
        Parse a single dictionary item from fuzzed.json into a VulnRecord.
        Delegates to VulnRecord.from_dict for consistency.
        """
        try:
            return VulnRecord.from_dict(item)
        except Exception as e:
            # Degrades the run for the same reason the live service does, even
            # though the data is mock: --mock-data only replaces Tenable, so the
            # run still performs real AD writes, and a silently shrunk inventory
            # still turns hosts into release candidates.
            logger.warning(f"Skipping malformed mock record: {e} - Item: {str(item)[:100]}...")
            get_run_status().degrade(CATEGORY_TENABLE_PARSE, f"mock record: {e}")
            return None
