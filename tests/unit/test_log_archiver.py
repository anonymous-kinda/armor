import logging

import pytest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from src.utils.log_archiver import archive_old_logs


def _touch(path, name):
    f = path / name
    f.write_text("{}\n")
    return f


class TestArchiveOldLogs:
    def test_current_week_file_left_in_place(self, tmp_path):
        """A file dated within the reference week is not archived."""
        reference = datetime(2026, 8, 29)  # Saturday, week of Mon 2026-08-24
        _touch(tmp_path, "armor_iii_20260824.jsonl")  # Monday of that same week

        archive_old_logs(tmp_path, reference_date=reference)

        assert (tmp_path / "armor_iii_20260824.jsonl").exists()
        assert not (tmp_path / "archive").exists()

    def test_todays_active_file_left_in_place(self, tmp_path):
        """Today's file is never archived - it's the one being written to.

        This holds via the current-week check alone: today is by definition in the
        current week. The previous version of this test was named "...even_if_week_
        boundary_is_wrong" and claimed to guard a separate `file_date.date() ==
        today.date()` clause in archive_old_logs, but that clause was unreachable
        as anything distinct (same calendar day => same Monday => the week check has
        already returned True), so the test could not fail and the clause has since
        been removed. Kept as a behavioural assertion on the real invariant.
        """
        reference = datetime(2026, 8, 29)
        _touch(tmp_path, "audit_20260829.jsonl")

        archive_old_logs(tmp_path, reference_date=reference)

        assert (tmp_path / "audit_20260829.jsonl").exists()
        assert not (tmp_path / "archive").exists()

    def test_prior_week_file_archived_into_month_folder(self, tmp_path):
        reference = datetime(2026, 8, 29)  # week of Mon 2026-08-24
        _touch(tmp_path, "armor_iii_20260820.jsonl")  # prior week (Thu 2026-08-20)

        archive_old_logs(tmp_path, reference_date=reference)

        archived = tmp_path / "archive" / "Aug_2026" / "armor_iii_20260820.jsonl"
        assert archived.exists()
        assert not (tmp_path / "armor_iii_20260820.jsonl").exists()

    def test_audit_log_archived_same_as_main_log(self, tmp_path):
        reference = datetime(2026, 8, 29)
        _touch(tmp_path, "audit_20260810.jsonl")

        archive_old_logs(tmp_path, reference_date=reference)

        assert (tmp_path / "archive" / "Aug_2026" / "audit_20260810.jsonl").exists()

    def test_rotated_backup_suffix_is_matched(self, tmp_path):
        reference = datetime(2026, 8, 29)
        _touch(tmp_path, "armor_iii_20260810.jsonl.1")

        archive_old_logs(tmp_path, reference_date=reference)

        assert (tmp_path / "archive" / "Aug_2026" / "armor_iii_20260810.jsonl.1").exists()

    def test_per_region_filename_is_matched(self, tmp_path):
        """New armor_iii_<REGION>_<date>.jsonl / audit_<REGION>_<date>.jsonl naming archives correctly."""
        reference = datetime(2026, 8, 29)
        _touch(tmp_path, "armor_iii_ENT_20260810.jsonl")
        _touch(tmp_path, "audit_ENT_20260810.jsonl")

        archive_old_logs(tmp_path, reference_date=reference)

        assert (tmp_path / "archive" / "Aug_2026" / "armor_iii_ENT_20260810.jsonl").exists()
        assert (tmp_path / "archive" / "Aug_2026" / "audit_ENT_20260810.jsonl").exists()
        assert not (tmp_path / "armor_iii_ENT_20260810.jsonl").exists()

    def test_existing_archive_target_does_not_clobber(self, tmp_path):
        reference = datetime(2026, 8, 29)
        archive_dir = tmp_path / "archive" / "Aug_2026"
        archive_dir.mkdir(parents=True)
        (archive_dir / "armor_iii_20260810.jsonl").write_text("existing\n")
        _touch(tmp_path, "armor_iii_20260810.jsonl")

        archive_old_logs(tmp_path, reference_date=reference)

        assert (archive_dir / "armor_iii_20260810.jsonl").read_text() == "existing\n"
        assert (archive_dir / "armor_iii_20260810_1.jsonl").exists()

    def test_unrelated_files_ignored(self, tmp_path):
        reference = datetime(2026, 8, 29)
        _touch(tmp_path, "notes.txt")

        archive_old_logs(tmp_path, reference_date=reference)

        assert (tmp_path / "notes.txt").exists()
        assert not (tmp_path / "archive").exists()

    def test_missing_logs_dir_is_a_noop(self, tmp_path):
        archive_old_logs(tmp_path / "does_not_exist")

    def test_unmovable_file_is_skipped_without_killing_the_run(self, tmp_path, caplog):
        """Archiving runs from setup_logging() BEFORE any pipeline work starts, so
        a file that won't move (locked by AV, an editor tailing it, a stale handle
        from a crashed run - all routine on Windows) used to abort the whole
        invocation before Phase 0. It must warn and carry on."""
        reference = datetime(2026, 8, 29)
        locked = _touch(tmp_path, "armor_iii_CON_20260817.jsonl")  # prior week
        movable = _touch(tmp_path, "audit_CON_20260817.jsonl")

        real_rename = Path.rename

        def flaky_rename(self, target):
            if self.name == locked.name:
                raise PermissionError("The process cannot access the file")
            return real_rename(self, target)

        with patch.object(Path, "rename", flaky_rename):
            with caplog.at_level(logging.WARNING, logger="src.utils.log_archiver"):
                archive_old_logs(tmp_path, reference_date=reference)

        assert locked.exists(), "the unmovable file stays put for a later run to retry"
        assert not movable.exists(), "one bad file must not stop the others being archived"
        assert (tmp_path / "archive" / "Aug_2026" / movable.name).exists()
        assert "Could not archive" in caplog.text
