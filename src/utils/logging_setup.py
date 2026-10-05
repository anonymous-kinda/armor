import logging
import sys
import json
from pathlib import Path
from datetime import datetime, timezone

from src.utils.logging_utils import PipelineContextFilter
from src.utils.log_archiver import archive_old_logs


# Attribute names present on every vanilla LogRecord, used to detect caller-supplied
# `extra={...}` fields below. region/run_id/phase are handled explicitly (they're
# injected by PipelineContextFilter on every record) so they're excluded here too.
_BASE_RECORD_ATTRS = frozenset(vars(logging.makeLogRecord({})).keys()) | {
    "message", "asctime", "region", "run_id", "phase"
}


class JsonFormatter(logging.Formatter):
    """
    Formatter that outputs JSON strings for log aggregation.
    Safely captures traceback info.
    """
    def format(self, record: logging.LogRecord) -> str:
        # Base log entry
        log_entry = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "name": record.name,
            "message": record.getMessage(),
            "region": getattr(record, "region", "N/A"),
            "run_id": getattr(record, "run_id", "N/A"),
            "phase": getattr(record, "phase", "N/A"),
            "location": f"{record.funcName}:{record.lineno}"
        }

        # Capture traceback safely if it exists
        if record.exc_info:
            log_entry["exc_info"] = self.formatException(record.exc_info)

        # Merge any caller-supplied extra={...} fields (e.g. logger.info(msg, extra={...}))
        # as a nested structured "data" object, so consumers get queryable fields
        # instead of having to parse them back out of the free-text message.
        extra_data = {k: v for k, v in record.__dict__.items() if k not in _BASE_RECORD_ATTRS}
        if extra_data:
            log_entry["data"] = extra_data

        return json.dumps(log_entry, default=str)


def setup_logging(
    log_dir: Path,
    region: str,
    level: str = "INFO",
) -> logging.Logger:
    """
    Configure system-wide logging with structured JSON format.

    Plain append-only FileHandler, deliberately not a RotatingFileHandler: the
    filename already carries <REGION>_<date>, so a file only ever accumulates one
    region's output for one day, and log_archiver.py already handles retention by
    moving prior weeks into logs/archive/. Size rotation on top of that was a
    second, uncoordinated retention policy that never fired in production (INFO
    runs are ~100-200 KB against a 25 MB threshold) and could only fire under
    --debug at full scan scale - i.e. exactly when the whole run is worth keeping -
    where backupCount would then silently discard the *oldest* segment, the Phase
    0-3 eligibility decisions, while keeping the tail. This also matches
    AuditLogger, which has always been an uncapped append.

    Args:
        log_dir: Directory to store log files
        region: Region this process is handling - one log file per region, so
            two region processes never write to the same file.
        level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
    """
    log_dir.mkdir(parents=True, exist_ok=True)

    # Generate log filename with timestamp
    timestamp = datetime.now().strftime("%Y%m%d")
    log_file = log_dir / f"armor_iii_{region}_{timestamp}.jsonl"

    # Create root logger
    logger = logging.getLogger()
    logger.setLevel(level.upper())
    
    # Clear existing handlers
    logger.handlers.clear()
    
    # Add pipeline context filter (region / run_id / phase)
    context_filter = PipelineContextFilter()
    logger.addFilter(context_filter)

    formatter = JsonFormatter()

    # File Handler (append; see docstring for why this is not rotated by size)
    file_handler = logging.FileHandler(
        log_file,
        mode='a',
        encoding='utf-8'
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(context_filter)
    logger.addHandler(file_handler)

    # Console Handler (JSON output for easy grep/piping, or log_viewer)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.addFilter(context_filter)
    logger.addHandler(console_handler)

    # Archive any dated log files (armor_iii_*.jsonl, audit_*.jsonl) left over from a
    # prior week, now that handlers exist to record what got moved. Runs on every
    # invocation - see log_archiver for the retention policy - so there's no separate
    # scheduled archive job to keep in sync.
    archive_old_logs(log_dir)

    return logger
