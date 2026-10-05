import logging
from logging.handlers import RotatingFileHandler

from src.utils.logging_setup import setup_logging

def test_logging_setup(tmp_path):
    """Test that logging setup creates file and configures logger"""
    log_dir = tmp_path / "logs"
    
    logger = setup_logging(log_dir=log_dir, region="ENT", level="DEBUG")
    
    # Check logger configuration
    # assert logger.name == "armor_iii" # Old
    assert logger.name == "root"
    assert logger.level == logging.DEBUG
    assert len(logger.handlers) == 2  # File + Console
    
    # Check file creation. FileHandler opens the file immediately (delay=False),
    # but log something anyway to force the write through.
    logger.info("Test log message")
    
    log_files = list(log_dir.glob("armor_iii_*.jsonl"))
    assert len(log_files) == 1
    
    # Verify content
    with open(log_files[0], 'r', encoding='utf-8') as f:
        content = f.read()
        assert "Test log message" in content


def test_file_handler_is_not_size_rotated(tmp_path):
    """The main log is a plain append-only FileHandler, never a RotatingFileHandler.

    The <REGION>_<date> filename plus log_archiver's weekly sweep are the only
    retention policy; size rotation was a second, uncoordinated one whose
    backupCount silently discarded the oldest part of a --debug run. Asserting the
    exact type (RotatingFileHandler subclasses FileHandler, so isinstance passes
    for both) so this can't regress by someone reaching for rotation again.
    """
    logger = setup_logging(log_dir=tmp_path / "logs", region="ENT", level="DEBUG")

    file_handlers = [h for h in logger.handlers if isinstance(h, logging.FileHandler)]
    assert len(file_handlers) == 1
    assert type(file_handlers[0]) is logging.FileHandler
    assert not isinstance(file_handlers[0], RotatingFileHandler)
