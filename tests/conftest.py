import pytest
import json
from pathlib import Path

from src.utils.run_status import get_run_status


@pytest.fixture(autouse=True)
def reset_run_status():
    """RunStatus is process-global (see src/utils/run_status.py), so without this
    a test that degrades the run leaks into every test collected after it - e.g.
    a failed-AD-action test would silently turn a later pipeline test's
    result.success into False, order-dependently."""
    get_run_status().reset()
    yield
    get_run_status().reset()

@pytest.fixture
def sample_data_path():
    return Path(__file__).parent / "fixtures" / "sample_data.json"

@pytest.fixture
def sample_vuln_data(sample_data_path):
    with open(sample_data_path) as f:
        return json.load(f)
