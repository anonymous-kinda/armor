import pytest
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from src.utils.audit_logger import AuditLogger
from src.utils.run_status import get_run_status, CATEGORY_AUDIT_WRITE

class TestAuditLogger:
    @pytest.fixture
    def log_file(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.jsonl') as f:
            path = Path(f.name)
        yield path
        if path.exists():
            path.unlink()

    def test_log_action(self, log_file):
        """Test logging an action appends valid JSONL"""
        logger = AuditLogger(log_file)
        
        logger.log_action("quarantine_add", hostname="workstation01", group="Q_GROUP")
        logger.log_action("quarantine_remove", hostname="workstation02", reason="released")
        
        # Verify content
        with open(log_file, 'r') as f:
            lines = f.readlines()
            
        assert len(lines) == 2
        
        record1 = json.loads(lines[0])
        assert record1['action'] == "quarantine_add"
        assert record1['hostname'] == "workstation01"
        assert 'timestamp' in record1
        
        record2 = json.loads(lines[1])
        assert record2['action'] == "quarantine_remove"
        assert record2['reason'] == "released"

    def test_file_creation(self, log_file):
        """Test it creates the file if it doesn't exist"""
        if log_file.exists():
            log_file.unlink()
            
        logger = AuditLogger(log_file)
        logger.log_action("init")
        
        assert log_file.exists()

    def test_write_failure_degrades_the_run(self, log_file):
        """The audit log is the compliance record of every change this system
        makes. Raising here would abort the pipeline between two AD group
        changes, so the write failure is absorbed - but the run must not then
        exit 0 and pass for a clean one."""
        logger = AuditLogger(log_file)

        with patch("builtins.open", side_effect=PermissionError("file locked")):
            logger.log_action("quarantine_add", hostname="workstation01")

        assert get_run_status().counts() == {CATEGORY_AUDIT_WRITE: 1}

    def test_successful_write_does_not_degrade_the_run(self, log_file):
        AuditLogger(log_file).log_action("quarantine_add", hostname="workstation01")
        assert get_run_status().is_degraded is False
