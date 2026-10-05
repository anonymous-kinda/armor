# Testing Guide

> **Role of this document**: **how to run and write the tests.** For a contributor changing the
> code, before it merges. Everything here is mocked at the I/O boundary and runs anywhere.
>
> It is deliberately not [`production_verification.md`](production_verification.md), which is about
> proving a *real* run against *live* Tenable and AD did the right thing, after the fact. Tests
> prove the code is correct; verification proves a run was.

How to set up and run the test suite for the first time, and how to write tests
that fit the conventions already in `tests/`.

## 1. First-time setup

```bash
# From the repo root, in a virtualenv (recommended: python -m venv .venv && source .venv/bin/activate)
pip install -e ".[dev]"
```

This installs the package in editable mode plus the `dev` extras defined in
`pyproject.toml`: `pytest`, `pytest-cov`, `black`, `mypy`. You do **not** need
Windows or `pywin32` to run the normal test suite — `src/services/ad_service.py`
imports `pywin32` behind a `try/except ImportError`, and the default test run
never touches real AD (see §5).

Verify the install:

```bash
pytest
```

You should see everything pass/skip with no collection errors. If you get
`ModuleNotFoundError: No module named 'src'`, you skipped `pip install -e .` —
the tests import via `from src.core... import ...`, which relies on the
editable install putting the repo root on `sys.path`.

## 2. Running tests

```bash
pytest                                            # full suite (live_ad tests excluded, see §5)
pytest tests/unit                                 # unit tests only
pytest tests/integration                          # integration tests only (still all mocked, except test_ad_live.py)
pytest tests/unit/test_eligibility_engine.py       # one file
pytest tests/unit/test_eligibility_engine.py::test_specific_case -v   # one test, verbose
pytest -k "quarantine"                            # any test whose name matches "quarantine"
pytest -x                                         # stop at first failure
pytest --lf                                       # re-run only what failed last time
```

`pyproject.toml`'s `[tool.pytest.ini_options]` sets `addopts = "-ra -q -m 'not live_ad'"`,
so plain `pytest` already runs quietly, prints a short summary of
skips/failures (`-ra`), and excludes the `live_ad` marker by default — you
don't need to pass any of that yourself.

### Coverage

`pytest-cov` is a dev dependency but not wired into `addopts`, so coverage is
opt-in:

```bash
pytest --cov=src --cov-report=term-missing
pytest --cov=src --cov-report=html   # writes htmlcov/index.html
```

## 3. Layout

```
tests/
  conftest.py              # fixtures shared by every test (unit + integration)
  fixtures/sample_data.json
  unit/                    # one file per src/ module, all I/O mocked
  integration/             # multiple components wired together, still mocked
                            # (except test_ad_live.py, see §5)
```

Discovery is configured in `pyproject.toml`: files must match `test_*.py`,
classes `Test*`, functions `test_*`. `testpaths = ["tests"]` means bare
`pytest` only looks under `tests/`.

Put a new test in `tests/unit/` if it exercises one module in isolation
(mirroring `src/`'s structure — e.g. a new `src/core/foo.py` gets
`tests/unit/test_foo.py`). Put it in `tests/integration/` if it exercises the
interaction between several real objects (e.g. `Pipeline` + a real
`EligibilityEngine` + a real `AssetInventory`, with only the outer I/O
services mocked) — see `tests/integration/test_pipeline.py`.

## 4. Writing tests here

The suite mixes two styles freely — pick whichever fits what you're testing:

**Plain pytest functions** for simple, stateless cases (`tests/unit/test_config_provider.py`):

```python
def test_config_defaults():
    provider = ConfigProvider()
    assert provider.quarantine.max_systems_per_plugin == 300
```

**`unittest.TestCase` classes** when a test needs shared, mutable setup across
several cases (`tests/unit/test_pipeline_execution.py`), using `setUp` plus
`unittest.mock.MagicMock`/`patch`:

```python
class TestPipelineExecution(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock()
        self.ad = MagicMock()
        self.ad.get_group_members.return_value = []  # see gotcha below
        ...

    @patch('src.core.pipeline.SnapshotManager')
    @patch('src.core.pipeline.EligibilityEngine')
    def test_execution_quarantine_success(self, mock_engine_cls, mock_snapshot_cls):
        ...
```

### Why everything gets mocked

Per `CLAUDE.md`: `src/core/` is pure business logic with no direct I/O — it
only talks to Tenable/AD through objects passed into `Pipeline`. That's what
makes it unit-testable at all. Unit tests should construct real `src/core/`
and `src/models/` objects and mock only the boundary: `TenableService`,
`ADService`/`ADComputerDirectory`/`ADGroupService`, `ConfigProvider` (when its
values matter, otherwise a real `ConfigProvider()` with defaults is fine —
see `test_config_provider.py`), and `AuditLogger`.

### A gotcha you will hit

`MagicMock()` auto-generates a `MagicMock` for any attribute or call you
haven't configured, and that fake object is truthy and (for call results)
**not iterable** by default. Code like `Pipeline` does
`for host in self.ad.get_group_members(group)` — if you forget to set
`self.ad.get_group_members.return_value = []` (or a real list), that line
raises `TypeError: object of type MagicMock is not iterable` instead of the
error you're actually trying to test. `test_pipeline_execution.py`'s `setUp`
sets sane default return values for exactly this reason — copy that pattern
when you add a new mock collaborator.

`side_effect` with a lambda is the standard way to make a mock return
different things based on its argument, e.g. mocking two different AD groups:

```python
self.ad.get_group_members.side_effect = lambda g: ["test-pc"] if g == "Q_GRP" else []
```

### Fixtures (`tests/conftest.py`)

Two fixtures are available to every test in the suite without an import:

- `sample_data_path` — `Path` to `tests/fixtures/sample_data.json`
- `sample_vuln_data` — that file already parsed as JSON (raw Tenable-shaped
  vuln records)

Add new shared fixtures to `tests/conftest.py`; keep fixtures that only one
test file needs local to that file instead.

## 5. The `live_ad` marker

`tests/integration/test_ad_live.py` is the one file in the suite that talks
to a **real** Active Directory — it needs a domain-joined Windows machine,
gMSA/AD credentials, and network access to a DC. It's excluded by default via
`addopts = "... -m 'not live_ad'"`, so plain `pytest` never touches it.

To run it, you must be on such a machine, edit the `REPLACE_WITH_*` constants
at the top of each test class to real values in your environment, then:

```bash
pytest tests/integration/test_ad_live.py -v -m live_ad
```

Don't add new tests to this file unless they genuinely need a live directory
— everything else, including AD-shaped logic, should be tested against a
mocked `ADService` in `tests/unit/` or `tests/integration/`.

## 6. Before committing

```bash
pytest            # tests pass
black src tests    # formatting
mypy src           # type checking
```

None of these are wired into a CI workflow in this repo yet (no
`.github/workflows/`), so run them locally before opening a PR.
