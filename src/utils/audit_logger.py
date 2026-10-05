import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import logging

from src.utils.run_status import get_run_status, CATEGORY_AUDIT_WRITE

logger = logging.getLogger(__name__)

class AuditLogger:
    def __init__(self, path: Path):
        self.path = path
        
    def log_action(self, action: str, **details: Any) -> None:
        """
        Append an action record to the audit log.
        
        Args:
            action: The type of action (e.g., 'quarantine_add', 'approval_added')
            **details: Arbitrary additional fields to log
        """
        try:
            # Ensure details are serializable (basic conversion)
            safe_details = {k: str(v) if isinstance(v, (datetime, Path)) else v for k, v in details.items()}
            
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                **safe_details
            }
            
            # Ensure parent directory exists (which is now logs/ directory)
            if not self.path.parent.exists():
                self.path.parent.mkdir(parents=True, exist_ok=True)
                
            # Append to file
            with open(self.path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(record, default=str) + '\n')
                
        except Exception as e:
            # Fallback to system logger if audit log fails
            # Note: This will go to main log, which is acceptable for errors about logging itself.
            logger.error(f"Failed to write to audit log {self.path}: {e}", exc_info=True)
            # ...and mark the run degraded. Raising here would abort the pipeline
            # between two AD group changes, which is worse than a missing line -
            # but the audit log is the compliance record of every change this
            # system makes, so a run with holes in it must not exit 0 and pass
            # for a clean one. main.py turns this into a non-zero exit.
            get_run_status().degrade(CATEGORY_AUDIT_WRITE, f"{action} -> {self.path.name}: {e}")
