import re
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# Matches this app's dated log families: armor_iii_<REGION>_<date>.jsonl (main log) and
# audit_<REGION>_<date>.jsonl. Two segments are optional purely for backward
# compatibility with files already on disk: the region (from before logs were split
# per-region) and a trailing .N (from when the main log used a RotatingFileHandler -
# nothing writes those any more, see logging_setup.setup_logging). Ported from the
# legacy PowerShell system's Initialize-Logging/Invoke-AuditLogArchive naming scheme.
_DATED_LOG_PATTERN = re.compile(r"^(?:armor_iii|audit)_(?:[A-Z]+_)?(\d{8})\.jsonl(?:\.\d+)?$")


def _week_start(d: datetime) -> datetime:
    """Midnight Monday of the week containing d."""
    return (d - timedelta(days=d.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)


def archive_old_logs(logs_path: Path, reference_date: Optional[datetime] = None) -> None:
    """
    Move dated log files (armor_iii_*.jsonl, audit_*.jsonl) that belong to a prior
    week into logs/archive/<Mon_YYYY>/, mirroring the legacy PowerShell system's
    weekly-to-monthly-folder archiving. Called once per process from setup_logging,
    so each invocation decides for itself whether anything needs archiving - there's
    no separate scheduled archive job.
    """
    if not logs_path.exists():
        return

    today = reference_date or datetime.now()
    current_week_start = _week_start(today)

    for entry in logs_path.iterdir():
        if not entry.is_file():
            continue

        match = _DATED_LOG_PATTERN.match(entry.name)
        if not match:
            continue

        try:
            file_date = datetime.strptime(match.group(1), "%Y%m%d")
        except ValueError:
            continue

        # Anything in the current week stays put, which necessarily includes today's
        # active file: same calendar day means same Monday, so _week_start(file_date)
        # == current_week_start. An explicit `file_date.date() == today.date()` guard
        # used to sit in front of this and was pure dead code - it could never fire
        # without this check already being true, so it read as a second safety net
        # that did nothing. Don't re-add it.
        if _week_start(file_date) >= current_week_start:
            continue

        archive_dir = logs_path / "archive" / file_date.strftime("%b_%Y")

        try:
            archive_dir.mkdir(parents=True, exist_ok=True)

            target = archive_dir / entry.name
            if target.exists():
                # Already archived under this name (e.g. re-run after a crash) - suffix rather than clobber.
                counter = 1
                stem, suffix = entry.stem, entry.suffix
                while (archive_dir / f"{stem}_{counter}{suffix}").exists():
                    counter += 1
                target = archive_dir / f"{stem}_{counter}{suffix}"

            entry.rename(target)
        except OSError as e:
            # Per file, so one unmovable log can't stop the others from being
            # archived - and, more importantly, can't stop the RUN. This is
            # housekeeping with no bearing on any quarantine decision, but it
            # executes from setup_logging() before any real work begins, so an
            # uncooperative file here (locked by AV, an editor tailing it, a
            # stale handle from a crashed run - all routine on Windows) used to
            # abort the whole invocation before Phase 0. A later run retries it.
            logger.warning("Could not archive log file %s: %s", entry.name, e)
            continue

        logger.info(f"Archived old log file {entry.name} -> {target.relative_to(logs_path)}")
