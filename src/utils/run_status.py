"""
Process-wide tracking of failures that must not abort the run where they happen.

Some failures shouldn't stop a run mid-flight - one malformed Tenable record out
of 50,000, or a single audit line that couldn't be written - but they must still
make the run *fail*. A scheduled task that exits 0 is invisible: nobody goes
digging through JSONL for an ERROR line on a run that reported success, which is
how a partially-broken run gets mistaken for a healthy one for weeks.

Anything that degrades a run marks it here; main.py turns that into a non-zero
exit code plus a one-line summary of what went wrong. This is process-global
state, like the region/run_id/phase context in logging_utils, and for the same
reason: the places that need it (an audit write deep inside the action executor,
a parse loop inside the Tenable client) have no return path back to main, and a
process only ever handles one region.

Use it for "this run did not fully do its job". Failures that make the run's
conclusions *wrong* rather than incomplete - a group roster that couldn't be
read, a config that wouldn't parse - should raise instead, so nothing acts on
them at all.
"""
import logging
import threading
from dataclasses import dataclass, field
from typing import Dict, List

logger = logging.getLogger(__name__)

# Stable category tags. Kept as constants so they're greppable in the JSONL logs
# and can't drift into near-duplicate spellings at the call sites.
CATEGORY_TENABLE_PARSE = "tenable_record_parse"
# The combined page fetch came up short of the totalRecords Tenable.sc reported
# up front (e.g. a page silently capped below its requested limit server-side).
# In practice this is a small fraction of the total (observed: a handful of
# records out of tens of thousands, ~0.01%) - not evidence of a broken fetch,
# so it degrades the run rather than aborting it outright. See
# TenableService.get_vulnerabilities.
CATEGORY_TENABLE_FETCH = "tenable_short_fetch"
CATEGORY_AUDIT_WRITE = "audit_log_write"
CATEGORY_AD_ACTION = "ad_action"
# EligibilityEngine's final Quarantine guard refused a phase assignment that
# violated a precondition (out of scope, a matching protective exemption, or no
# approved eligible driver). The asset is demoted to Pre-Quarantine - the
# fail-safe direction, since it is still reviewed and still lands in a real AD
# group - so the run finishes rather than abandoning every other asset, but it
# exits non-zero because reaching that guard at all means an upstream rule is
# wrong and the run's conclusions can't be trusted.
CATEGORY_QUARANTINE_GUARD = "quarantine_guard"
# The SQUIRE scan-targeting export could not be written (unreachable share,
# permissions, or a region with no security groups configured, where membership
# was never read and every bucket would come out spuriously empty). ARMOR's own
# AD work is already done and correct at that point, so this degrades rather
# than raising - but it still exits non-zero, because SQUIRE will go on
# re-scanning against a stale target list and nothing else would say so.
CATEGORY_SQUIRE_EXPORT = "squire_export"

# Per category: how many example details to keep for the summary line. The count
# is always exact; only the examples are capped, so an all-records-failed run
# summarizes in one line instead of 50,000.
MAX_DETAILS_PER_CATEGORY = 5


@dataclass
class Degradation:
    """One category of degradation, with an exact count and a few examples."""
    category: str
    count: int = 0
    details: List[str] = field(default_factory=list)


class RunStatus:
    """Collects degradations for the current run. Thread-safe: the Tenable
    client and the online-status check both use thread pools."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._degradations: Dict[str, Degradation] = {}

    def degrade(self, category: str, detail: str, count: int = 1) -> None:
        """
        Mark the run degraded. `category` is one of the CATEGORY_* constants,
        `detail` a short human-readable specifics string (host, plugin, error),
        `count` how many occurrences this call represents.
        """
        with self._lock:
            entry = self._degradations.setdefault(category, Degradation(category))
            entry.count += count
            if len(entry.details) < MAX_DETAILS_PER_CATEGORY:
                entry.details.append(detail)

    @property
    def is_degraded(self) -> bool:
        with self._lock:
            return bool(self._degradations)

    def counts(self) -> Dict[str, int]:
        """category -> occurrence count, for structured `extra={...}` logging."""
        with self._lock:
            return {category: d.count for category, d in self._degradations.items()}

    def summary(self) -> str:
        """One line naming every category, its count, and a few examples."""
        with self._lock:
            if not self._degradations:
                return ""
            parts = []
            for d in self._degradations.values():
                examples = "; ".join(d.details)
                elided = d.count - len(d.details)
                more = f" (+{elided} more)" if elided > 0 else ""
                parts.append(f"{d.category} x{d.count}: {examples}{more}")
            return " | ".join(parts)

    def reset(self) -> None:
        """Clear all recorded degradations (used by tests to isolate runs)."""
        with self._lock:
            self._degradations.clear()


_RUN_STATUS = RunStatus()


def get_run_status() -> RunStatus:
    """The current process's RunStatus."""
    return _RUN_STATUS
