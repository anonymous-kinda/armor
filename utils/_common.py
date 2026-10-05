"""
Shared plumbing for the ARMOR-III production verification tools (``utils/``).

Everything in this folder is READ-ONLY against production by design: the tools
here re-derive, cross-check and explain what a pipeline run did, they never
write to Active Directory, the state file, or the export. The one exception is
``preview_run.py``, which runs the real pipeline against a *copied* state
directory with AD writes intercepted - see its module docstring.

Vocabulary used throughout:

  check     one named verification (e.g. "tenable.field_parity")
  finding   one thing that did not line up, at severity FAIL / WARN / INFO
  subject   what the finding is about - usually "<host>" or "<host>:<plugin>"
  evidence  the raw values behind the finding, so a reviewer can go look them
            up in Tenable / AD themselves without re-running anything
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    # So `from src... import ...` works when these are run as plain scripts
    # (`python utils/verify_decisions.py`) rather than as an installed package.
    sys.path.insert(0, str(REPO_ROOT))

REGIONS = ("CON", "EUR", "PAC", "ENT")

FAIL = "FAIL"
WARN = "WARN"
INFO = "INFO"
_SEVERITY_ORDER = {FAIL: 0, WARN: 1, INFO: 2}


# ---------------------------------------------------------------------------
# Findings / reports
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check: str
    severity: str
    subject: str
    message: str
    expected: Any = None
    actual: Any = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "check": self.check,
            "severity": self.severity,
            "subject": self.subject,
            "message": self.message,
        }
        if self.expected is not None or self.actual is not None:
            out["expected"] = self.expected
            out["actual"] = self.actual
        if self.evidence:
            out["evidence"] = self.evidence
        return out

    def render(self) -> str:
        head = f"  [{self.severity}] {self.subject}: {self.message}"
        if self.expected is not None or self.actual is not None:
            head += f"\n         expected={self.expected!r}  actual={self.actual!r}"
        if self.evidence:
            ev = "  ".join(f"{k}={v!r}" for k, v in self.evidence.items())
            head += f"\n         {ev}"
        return head


@dataclass
class CheckReport:
    """One tool's worth of results: named checks, their stats, and findings."""

    name: str
    description: str
    region: str
    findings: List[Finding] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    # Checks that could not run at all (no credentials, not on Windows, ...).
    skipped: List[str] = field(default_factory=list)
    compared: Dict[str, int] = field(default_factory=dict)

    # -- recording -----------------------------------------------------------
    # check/severity/subject/message are positional-only, and expected/actual
    # keyword-only, so that **evidence can carry field names of its own
    # ("severity", "check", ...) without colliding with the parameters - which
    # matters because evidence keys are the names of the fields being compared.
    def add(self, check: str, severity: str, subject: str, message: str, /, *,
            expected: Any = None, actual: Any = None, **evidence: Any) -> None:
        self.findings.append(Finding(check, severity, subject, message,
                                     expected, actual, evidence))

    def fail(self, check: str, subject: str, message: str, /, *, expected: Any = None,
             actual: Any = None, **evidence: Any) -> None:
        self.add(check, FAIL, subject, message, expected=expected, actual=actual, **evidence)

    def warn(self, check: str, subject: str, message: str, /, *, expected: Any = None,
             actual: Any = None, **evidence: Any) -> None:
        self.add(check, WARN, subject, message, expected=expected, actual=actual, **evidence)

    def info(self, check: str, subject: str, message: str, /, *, expected: Any = None,
             actual: Any = None, **evidence: Any) -> None:
        self.add(check, INFO, subject, message, expected=expected, actual=actual, **evidence)

    def note(self, text: str) -> None:
        self.notes.append(text)

    def skip(self, check: str, why: str) -> None:
        self.skipped.append(f"{check}: {why}")

    def counted(self, check: str, n: int = 1) -> None:
        """Record that `n` subjects were actually compared by `check`.

        A check with zero comparisons and zero findings is NOT a pass - it is a
        check that never ran on anything, which is exactly how a verification
        suite ends up green while proving nothing.
        """
        self.compared[check] = self.compared.get(check, 0) + n

    # -- summarising ---------------------------------------------------------
    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    @property
    def ok(self) -> bool:
        return self.count(FAIL) == 0

    def verdict(self) -> str:
        if self.count(FAIL):
            return FAIL
        if self.count(WARN):
            return WARN
        if not self.compared and not self.stats:
            return "EMPTY"
        return "PASS"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "region": self.region,
            "verdict": self.verdict(),
            "compared": self.compared,
            "stats": self.stats,
            "notes": self.notes,
            "skipped": self.skipped,
            "counts": {s: self.count(s) for s in (FAIL, WARN, INFO)},
            "findings": [f.to_dict() for f in self.findings],
        }

    def render(self, limit: int = 25, show: str = WARN) -> str:
        lines: List[str] = []
        lines.append("")
        lines.append("=" * 78)
        lines.append(f"{self.name}  [{self.verdict()}]  region={self.region}")
        lines.append(self.description)
        lines.append("=" * 78)

        if self.stats:
            lines.append("")
            lines.append("Stats")
            for k, v in self.stats.items():
                lines.append(f"  {k:<44} {v}")

        if self.compared:
            lines.append("")
            lines.append("Subjects compared per check")
            for k, v in sorted(self.compared.items()):
                bad = sum(1 for f in self.findings if f.check == k and f.severity in (FAIL, WARN))
                flag = "" if not bad else f"   <-- {bad} finding(s)"
                lines.append(f"  {k:<44} {v}{flag}")

        for note in self.notes:
            # A note that starts with a newline is a rendered block (a table);
            # print it as-is instead of burying it behind a "note:" prefix.
            lines.append(note if note.startswith("\n") else f"  note: {note}")
        for sk in self.skipped:
            lines.append(f"  SKIPPED {sk}")

        threshold = _SEVERITY_ORDER.get(show, 1)
        shown = [f for f in self.findings if _SEVERITY_ORDER[f.severity] <= threshold]
        if shown:
            lines.append("")
            lines.append(f"Findings ({self.count(FAIL)} FAIL / {self.count(WARN)} WARN / "
                         f"{self.count(INFO)} INFO; showing up to {limit} at {show}+)")
            by_check: Dict[str, List[Finding]] = {}
            for f in shown:
                by_check.setdefault(f.check, []).append(f)
            for check, items in by_check.items():
                items.sort(key=lambda f: _SEVERITY_ORDER[f.severity])
                lines.append("")
                lines.append(f"- {check}  ({len(items)})")
                for f in items[:limit]:
                    lines.append(f.render())
                if len(items) > limit:
                    lines.append(f"  ... {len(items) - limit} more (raise --limit or use --json)")
        else:
            lines.append("")
            lines.append(f"No findings at {show} or above.")
        return "\n".join(lines)


def overall_verdict(reports: Sequence[CheckReport]) -> str:
    if any(r.count(FAIL) for r in reports):
        return FAIL
    if any(r.count(WARN) for r in reports):
        return WARN
    if all(r.verdict() == "EMPTY" for r in reports):
        return "EMPTY"
    return "PASS"


def render_summary(reports: Sequence[CheckReport]) -> str:
    width = max([len(r.name) for r in reports] + [12])
    lines = ["", "=" * 78, "VERIFICATION SUMMARY", "=" * 78,
             f"{'tool':<{width}}  {'verdict':<8} {'FAIL':>5} {'WARN':>5} {'INFO':>5} {'compared':>9}"]
    for r in reports:
        lines.append(f"{r.name:<{width}}  {r.verdict():<8} {r.count(FAIL):>5} "
                     f"{r.count(WARN):>5} {r.count(INFO):>5} {sum(r.compared.values()):>9}")
    lines.append("-" * 78)
    lines.append(f"OVERALL: {overall_verdict(reports)}")
    return "\n".join(lines)


def exit_code(reports: Sequence[CheckReport], fail_on: str) -> int:
    if fail_on == "none":
        return 0
    if any(r.count(FAIL) for r in reports):
        return 1
    if fail_on == "warn" and any(r.count(WARN) for r in reports):
        return 1
    return 0


def finish(reports: Sequence[CheckReport], args: argparse.Namespace) -> int:
    """Render, optionally write JSON, and return the process exit code."""
    for r in reports:
        print(r.render(limit=args.limit, show=args.show))
    if len(reports) > 1:
        print(render_summary(reports))
    if getattr(args, "json", None):
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "overall": overall_verdict(reports),
            "reports": [r.to_dict() for r in reports],
        }
        Path(args.json).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        print(f"\nJSON written to {args.json}")
    return exit_code(reports, args.fail_on)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def base_parser(description: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--region", required=True, choices=REGIONS,
                   help="Region to verify (matches src/main.py --region)")
    p.add_argument("--base-path", default=str(REPO_ROOT), type=Path,
                   help="ARMOR-III install root holding data/ and logs/ (default: this repo)")
    p.add_argument("--limit", type=int, default=25, help="Max findings printed per check")
    p.add_argument("--show", choices=[FAIL, WARN, INFO], default=WARN,
                   help="Lowest finding severity to print (default WARN)")
    p.add_argument("--json", help="Also write the full machine-readable result to this path")
    p.add_argument("--fail-on", choices=["fail", "warn", "none"], default="fail",
                   help="Exit non-zero on FAIL only (default), on WARN too, or never")
    return p


# ---------------------------------------------------------------------------
# Artifact locations + loaders
# ---------------------------------------------------------------------------

@dataclass
class Artifacts:
    """Where a region's run artifacts live, and lazy loaders for each."""

    base: Path
    region: str

    @property
    def data(self) -> Path:
        return self.base / "data"

    @property
    def logs(self) -> Path:
        return self.base / "logs"

    @property
    def export_path(self) -> Path:
        return self.data / f"risk_exposure_{self.region}.jsonl"

    @property
    def state_path(self) -> Path:
        return self.data / f"quarantine_state_{self.region}.json"

    @property
    def etp_path(self) -> Path:
        return self.data / "etp_exemptions.csv"

    @property
    def settings_path(self) -> Path:
        return self.base / "src" / "config" / "settings.toml"

    def audit_paths(self) -> List[Path]:
        return _dated_logs(self.logs, "audit", self.region)

    def log_paths(self) -> List[Path]:
        return _dated_logs(self.logs, "armor_iii", self.region)

    # -- loaders -------------------------------------------------------------
    def load_export(self) -> List[Dict[str, Any]]:
        return load_ndjson(self.export_path)

    def load_state(self) -> Dict[str, Any]:
        if not self.state_path.exists():
            raise FileNotFoundError(f"state file not found: {self.state_path}")
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def load_settings(self) -> Dict[str, Any]:
        import tomllib
        with open(self.settings_path, "rb") as f:
            return tomllib.load(f)

    def load_audit(self, since: Optional[datetime] = None) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        for path in self.audit_paths():
            records.extend(load_ndjson(path))
        if since:
            records = [r for r in records if _rec_time(r) and _rec_time(r) >= since]
        return records

    def load_log(self, run_id: Optional[str] = None) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        for path in self.log_paths():
            records.extend(load_ndjson(path))
        if run_id:
            records = [r for r in records if r.get("run_id") == run_id]
        return records


def _dated_logs(logs_dir: Path, prefix: str, region: str) -> List[Path]:
    """Dated log files for a region, newest first, archive included.

    Matches `<prefix>_<REGION>_<YYYYMMDD>.jsonl` plus the two legacy shapes the
    archiver still tolerates (no region segment, trailing `.N`).
    """
    if not logs_dir.exists():
        return []
    pattern = re.compile(
        rf"^{re.escape(prefix)}(?:_{re.escape(region)})?_(\d{{8}})\.jsonl(?:\.\d+)?$",
        re.IGNORECASE,
    )
    hits: List[tuple] = []
    for path in list(logs_dir.glob("*.jsonl*")) + list(logs_dir.glob("archive/*/*.jsonl*")):
        m = pattern.match(path.name)
        if m:
            hits.append((m.group(1), path))
    return [p for _, p in sorted(hits, reverse=True)]


def load_ndjson(path: Path) -> List[Dict[str, Any]]:
    """Read newline-delimited JSON. A malformed line is surfaced, not skipped."""
    if not path.exists():
        raise FileNotFoundError(f"not found: {path}")
    out: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{lineno} is not valid JSON: {e}") from None
    return out


def _rec_time(record: Dict[str, Any]) -> Optional[datetime]:
    return parse_ts(record.get("timestamp"))


# ---------------------------------------------------------------------------
# Small shared conversions
# ---------------------------------------------------------------------------

def short(name: Optional[str]) -> str:
    """Lowercase, domain-suffix-stripped short name.

    Deliberately re-implemented here rather than imported from
    src.utils.host_identity: these tools are meant to be able to disagree with
    src/, and a join key shared by reference cannot disagree with itself. It is
    also what lets the local-only checks run without importing src at all.
    """
    return name.lower().split(".")[0] if name else ""


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse the timestamp shapes these artifacts actually contain.

    ISO-8601 (`isoformat()`, with or without a `T`), `str(datetime)` from the
    older export writer, and bare Unix epoch seconds as int or string.
    """
    if value in (None, "", "null"):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if text.isdigit():
        try:
            return datetime.fromtimestamp(int(text), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def days_between(later: datetime, earlier: datetime) -> int:
    return (later - earlier).days


def run_timestamp(export: Sequence[Dict[str, Any]], state: Optional[Dict[str, Any]],
                  artifacts: Optional[Artifacts] = None) -> datetime:
    """Best available "when did the run this export came from happen".

    Age-derived decisions (`age_in_days`, minimum system age) are computed at
    run time, so re-deriving them against *now* drifts by a day every midnight
    and produces mismatches that are the verifier's fault, not the pipeline's.
    Preference order: the snapshot's own timestamp (written in the same run,
    Phase 4), then the export file's mtime, then now.
    """
    if state:
        ts = parse_ts((state.get("snapshot") or {}).get("timestamp"))
        if ts:
            return ts
        ts = parse_ts(state.get("last_updated"))
        if ts:
            return ts
    if artifacts and artifacts.export_path.exists():
        return datetime.fromtimestamp(artifacts.export_path.stat().st_mtime, tz=timezone.utc)
    return datetime.now(timezone.utc)


def group_names(settings: Dict[str, Any], region: str) -> Dict[str, str]:
    return (settings.get("regions", {}).get(region, {}) or {}).get("security_groups", {}) or {}


def index_export(export: Sequence[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Short name -> every exported asset record normalising to it.

    A list, not a single record: two Tenable UUIDs for the same host both
    normalise to one AD join key (Pipeline._build_reconciliation_inputs calls
    these short-name collisions), and flattening them here would hide exactly
    the case those tools exist to surface.
    """
    out: Dict[str, List[Dict[str, Any]]] = {}
    for asset in export:
        key = asset.get("name") or short(asset.get("dns_name"))
        if key:
            out.setdefault(key, []).append(asset)
    return out


def pick_winner(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The record Pipeline._build_reconciliation_inputs would act on.

    Same rule, re-stated: most severe phase, then in_scope, then dns_name.
    """
    severity = {"Quarantine": 4, "PreQuarantine": 3, "POAM": 2, "Error": 1,
                "Compliant": 0, "Resolved": 0}
    return max(records, key=lambda a: (severity.get(a.get("lifecycle_phase"), 0),
                                       bool(a.get("in_scope", True)),
                                       a.get("dns_name") or ""))


def table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    cols = len(headers)
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for i in range(cols):
            widths[i] = max(widths[i], len(str(row[i])))
    out = ["  ".join(str(h).ljust(widths[i]) for i, h in enumerate(headers)),
           "  ".join("-" * widths[i] for i in range(cols))]
    for row in rows:
        out.append("  ".join(str(row[i]).ljust(widths[i]) for i in range(cols)))
    return "\n".join(out)


def iter_vulns(asset: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    for v in asset.get("vulnerabilities") or []:
        yield v
