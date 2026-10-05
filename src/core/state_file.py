import json
import logging
from pathlib import Path
from typing import Any, Dict

logger = logging.getLogger(__name__)


class QuarantineStateFile:
    """
    Owns atomic read/write of the merged per-region quarantine state JSON
    (approvals + snapshot). Callers (ApprovalStore, SnapshotManager) each
    read-modify-write their own top-level key so they don't clobber
    each other's section.
    """

    def __init__(self, path: Path):
        self.path = path

    def load(self) -> Dict[str, Any]:
        """
        Load the full state document. Returns {} only when the file genuinely
        doesn't exist yet (first run for a region).

        A corrupt/unreadable file raises instead of degrading to {}: save_section
        below is a read-modify-write over this result, so an empty document here
        doesn't just lose the section being read - the next save writes {} plus
        one section and *permanently deletes the other one*. A single unreadable
        read would silently destroy every human approval in the file, and the run
        that did it would look completely normal.
        """
        if not self.path.exists():
            return {}
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load quarantine state from {self.path}: {e}", exc_info=True)
            raise

    def save_section(self, key: str, section_data: Dict[str, Any]) -> None:
        """Read-modify-write: update one top-level key, preserving the rest of the document."""
        from datetime import datetime, timezone

        data = self.load()
        data[key] = section_data
        data.setdefault("version", "2.0")
        data["last_updated"] = datetime.now(timezone.utc).isoformat()

        temp_path = self.path.with_suffix(".tmp")
        try:
            if not self.path.parent.exists():
                self.path.parent.mkdir(parents=True, exist_ok=True)

            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            temp_path.replace(self.path)
            logger.debug(f"Saved '{key}' section to {self.path}")
        except Exception as e:
            logger.error(f"Failed to save quarantine state to {self.path}: {e}", exc_info=True)
            temp_path.unlink(missing_ok=True)
            raise
