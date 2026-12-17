import logging
import time
import concurrent.futures
from collections import Counter
from typing import Dict, List, Sequence
from tenable.sc import TenableSC
from src.models.vuln_record import VulnRecord
from src.utils.run_status import get_run_status, CATEGORY_TENABLE_PARSE, CATEGORY_TENABLE_FETCH

logger = logging.getLogger(__name__)

PROGRESS_LOG_INTERVAL = 5000

# How many individual parse failures to name in the summary log line.
MAX_LOGGED_PARSE_FAILURES = 5

# Page size for each individual HTTP call (matches the batch size the legacy
# PowerShell system used successfully via the raw REST endpoint - see
# armor_iii_tenable_pagination memory). Also acts as the parallelism
# threshold: a repo with <= PAGE_SIZE records never leaves the single first
# call, so small runs stay a single request with no thread-pool overhead.
PAGE_SIZE = 3000

# Matches the legacy PowerShell's -ThrottleLimit 5.
MAX_WORKERS = 5

# How much of a gap between totalRecords and what the pages actually returned
# is treated as a data blip rather than a broken fetch.
#
# There has to be a bound, because the two outcomes need opposite responses and
# only the SIZE of the gap tells them apart. A handful of missing records
# (~0.01% observed in production) costs a little exposure visibility, and
# aborting a whole region over it would be worse than finishing. Losing a large
# share of the fetch is a different event entirely: the inventory is the sole
# source of the reconciler's target sets, and removals are a straight
# `current - target` diff against real AD group membership, so a host whose
# findings never arrived is indistinguishable from one that was fully
# remediated - and gets RELEASED from quarantine. That is CLAUDE.md's raise
# case (a degraded answer that cannot be told apart from a legitimate one), the
# same reasoning as the "every record failed to parse" guard below.
#
# 1% is ~100x the observed rate, so it stays clear of normal blips while still
# catching anything that could move the quarantine population.
MAX_SHORT_FETCH_RATIO = 0.01


def _describe_item(item) -> str:
    """
    Identify a raw Tenable record for a log line. A bare parse error
    ("unusable firstSeen None") is unactionable without knowing which record
    produced it - and which host therefore lost a finding this run.
    """
    if not isinstance(item, dict):
        return f"<non-dict record: {type(item).__name__}>"
    host = item.get('dnsName') or item.get('ip') or '?'
    return f"plugin {item.get('pluginID', '?')} on {host}"


def _require_every_repository_answered(
    repository_ids: Sequence[str], records: List[VulnRecord]
) -> Dict[str, int]:
    """
    Raise if a configured repository contributed no usable findings; return the
    per-repository record counts.

    Several repositories go to Tenable.sc as one query, so a repository that
    returns nothing does not fail the fetch - the others still fill the page
    and totalRecords still matches. That is the dangerous case: a remote
    repository whose sync broke, or whose access was revoked, "successfully"
    returns no findings, and every host ONLY that repository reports then looks
    remediated and is released from quarantine. A degraded answer that cannot be
    told apart from a legitimate one is CLAUDE.md's raise case. The same
    reasoning covers a repository whose findings all failed to parse (they are
    gone from the inventory just the same) and a fetch that returned nothing at
    all, which for a single repository used to flow on as an empty inventory.

    The counts come from VulnRecord.repository_id, the one place that field is
    parsed. If findings arrived but NONE names its repository the payload simply
    does not carry the field, so there is nothing to verify against and refusing
    would turn a harmless upstream change into an outage; the run continues as
    it did before this check existed, with a warning.
    """
    counts = Counter(record.repository_id for record in records if record.repository_id)
    if not counts and records:
        logger.warning(
            "Tenable findings name no repository - cannot verify every repository answered",
            extra={"repository_ids": list(repository_ids), "fetched_records": len(records)},
        )
        return {}

    silent = [repository_id for repository_id in repository_ids if not counts.get(repository_id)]
    if silent:
        answered = ", ".join(repo for repo in repository_ids if counts.get(repo)) or "none"
        raise RuntimeError(
            f"Tenable.sc returned no usable findings for repository {', '.join(silent)} "
            f"(answered: {answered}). Refusing to continue: every host that only "
            f"{'that repository' if len(silent) == 1 else 'those repositories'} reports "
            f"would be read as remediated and released from quarantine. If it is "
            f"intentionally empty, remove it from repository_id in settings.toml."
        )
    return dict(counts)


def _fetch_page(sc: TenableSC, query_filters: list, offset: int, limit: int) -> dict:
    """
    Fetch exactly one bounded page via json_result=True.

    This bypasses pyTenable's AnalysisResultsIterator entirely: the iterator
    computes its own startOffset/endOffset from internal state seeded only by
    the offset=/limit= kwargs (it silently ignores startOffset=/endOffset=
    kwargs), lazily populates .total/.count only after the first page is
    consumed, and keeps auto-paginating past a single page unless bounded
    with pages=1. json_result=True sidesteps all of that: one POST, exactly
    the offset/limit window asked for, response dict back immediately with
    'results' and 'totalRecords'. See armor_iii_tenable_pagination memory for
    the prior attempt that hit all three of those pitfalls.
    """
    return sc.analysis.vulns(
        *query_filters,
        tool='vulndetails',
        sourceType='cumulative',
        json_result=True,
        offset=offset,
        limit=limit,
    )


def _fetch_batch(url: str, access_key: str, secret_key: str, query_filters: list, offset: int, limit: int) -> list:
    """
    Runs in a worker thread. Uses its own Tenable.sc session rather than
    sharing the caller's - concurrent request safety of a shared TenableSC
    session/connection wasn't verified, and the legacy PowerShell system
    (separate parallel runspaces) and the prior Python attempt (separate
    TenableSC instances per thread) both avoided sharing one.
    """
    sc = TenableSC(url, access_key=access_key, secret_key=secret_key)
    try:
        return _fetch_page(sc, query_filters, offset, limit).get('results', [])
    finally:
        try:
            sc.logout()
        except Exception:
            logger.debug("Failed to log out worker Tenable.sc session", exc_info=True)


class TenableService:
    def __init__(self, url: str, access_key: str, secret_key: str):
        """
        Initialize connection to Tenable.sc
        """
        self.url = url
        self.access_key = access_key
        self.secret_key = secret_key
        self.sc = TenableSC(url, access_key=access_key, secret_key=secret_key)

    def get_vulnerabilities(self, repository_ids: Sequence[str]) -> List[VulnRecord]:
        """
        Fetch all vulnerabilities for one or more repositories from Tenable.sc.

        Every repository goes into ONE filter, so the paging, totalRecords and
        short-fetch checks below cover the combined result unchanged. (Not one
        filter per repository: Tenable.sc, via pyTenable, keeps a single filter
        per name and a second ('repository', ...) tuple silently replaces the
        first.) A repository that comes back empty raises - see
        _require_every_repository_answered.

        The first page (offset=0) carries totalRecords alongside its results,
        so every remaining page's offset is known up front and those pages
        are fetched in parallel (one Tenable.sc session per worker thread)
        instead of one page at a time. If the API omits totalRecords -
        pyTenable's own source notes it isn't always present - offsets can't
        be pre-computed, so this falls back to sequential paging (same
        short-page-means-done heuristic the old iterator used) rather than
        guessing a total.

        Args:
            repository_ids: IDs of the repositories to query, as a list.
        """
        # A bare string would iterate into characters - "29" becoming the
        # repositories "2" and "9" - and fetch plausible-looking wrong data, so
        # a caller still passing the old single id fails loudly instead.
        if isinstance(repository_ids, str):
            raise TypeError(
                f"repository_ids must be a list of repository ids, not the string {repository_ids!r}"
            )
        repository_ids = list(repository_ids)
        if not repository_ids:
            raise ValueError("get_vulnerabilities needs at least one repository id")

        logger.info("Fetching vulnerabilities", extra={"repository_ids": repository_ids})

        query_filters = [
            ('repository', '=', [{'id': repository_id} for repository_id in repository_ids]),
            ('severity', '=', '1,2,3,4')
        ]

        start_time = time.perf_counter()
        try:
            first_page = _fetch_page(self.sc, query_filters, offset=0, limit=PAGE_SIZE)
            raw_items = list(first_page.get('results', []))
            total_raw = first_page.get('totalRecords')

            if total_raw:
                total = int(total_raw)
                remaining_offsets = list(range(PAGE_SIZE, total, PAGE_SIZE))
                if remaining_offsets:
                    logger.info(
                        f"{total} total records; fetching {len(remaining_offsets)} "
                        f"additional page(s) across up to {min(MAX_WORKERS, len(remaining_offsets))} threads"
                    )
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(MAX_WORKERS, len(remaining_offsets))
                    ) as executor:
                        futures = {
                            executor.submit(
                                _fetch_batch, self.url, self.access_key, self.secret_key,
                                query_filters, offset, min(PAGE_SIZE, total - offset)
                            ): offset
                            for offset in remaining_offsets
                        }
                        for future in concurrent.futures.as_completed(futures):
                            try:
                                raw_items.extend(future.result())
                            except Exception:
                                # Fail fast rather than returning an
                                # under-counted result: a partial vuln fetch
                                # in a quarantine pipeline is a silent false
                                # negative, not a degraded-but-safe result.
                                for pending in futures:
                                    pending.cancel()
                                raise

                if len(raw_items) != total:
                    # A page returned fewer records than its requested limit
                    # (e.g. a server-side cap below PAGE_SIZE) - offsets were
                    # computed assuming every page fills its window, so a
                    # short page here means a gap against what Tenable.sc
                    # reported existed.
                    #
                    # How big the gap is decides the response (see
                    # MAX_SHORT_FETCH_RATIO): a small one degrades - loud, and
                    # still exits non-zero - because aborting a whole region
                    # over a handful of records would be worse than finishing.
                    # A large one raises, because an inventory missing most of
                    # the fleet makes the reconciler release most of the
                    # region rather than merely under-report it.
                    shortfall = abs(total - len(raw_items))
                    detail = (
                        f"Tenable.sc reported {total} total records but only "
                        f"{len(raw_items)} were retrieved across all pages - "
                        f"a page likely returned fewer records than its requested limit."
                    )
                    if total and shortfall / total > MAX_SHORT_FETCH_RATIO:
                        raise RuntimeError(
                            f"{detail} That is {shortfall / total:.1%} of the repository, over the "
                            f"{MAX_SHORT_FETCH_RATIO:.0%} tolerated - refusing to continue, because "
                            f"the missing hosts would be read as remediated and released from "
                            f"quarantine."
                        )
                    logger.error(detail)
                    get_run_status().degrade(CATEGORY_TENABLE_FETCH, detail, count=shortfall)
            else:
                logger.warning(
                    "Tenable.sc did not return totalRecords; falling back to sequential paging"
                )
                offset = PAGE_SIZE
                last_page_size = len(raw_items)
                while last_page_size == PAGE_SIZE:
                    page = _fetch_page(self.sc, query_filters, offset=offset, limit=PAGE_SIZE)
                    page_items = page.get('results', [])
                    raw_items.extend(page_items)
                    last_page_size = len(page_items)
                    offset += PAGE_SIZE

            records = []
            parse_failures: List[str] = []
            for count, item in enumerate(raw_items, start=1):
                try:
                    records.append(VulnRecord.from_dict(item))
                    if count % PROGRESS_LOG_INTERVAL == 0:
                        logger.debug(f"Fetch progress: {count} records retrieved so far...")
                except Exception as e:
                    detail = f"{_describe_item(item)}: {e}"
                    parse_failures.append(detail)
                    get_run_status().degrade(CATEGORY_TENABLE_PARSE, detail)

            if parse_failures:
                if not records:
                    # Nothing survived. That is not a data-quality blip, it's a
                    # broken contract (a renamed or removed field upstream), and
                    # continuing would be actively dangerous: an empty inventory
                    # makes every target set empty, and the reconciler then removes
                    # every host from all four groups - a full release of the
                    # entire region on a parsing bug.
                    raise RuntimeError(
                        f"All {len(raw_items)} Tenable record(s) failed to parse - refusing to "
                        f"continue with an empty inventory. First failures: "
                        f"{'; '.join(parse_failures[:MAX_LOGGED_PARSE_FAILURES])}"
                    )
                # Loud but not fatal: one bad row must not block a whole region.
                # The run is already marked degraded per failure above, so main.py
                # exits non-zero - this can never pass for a clean run.
                logger.error(
                    "%d of %d Tenable record(s) could not be parsed and were DROPPED. Each dropped "
                    "record is a finding this run cannot act on, and a host whose findings were all "
                    "dropped looks remediated - so it becomes a release candidate. First %d: %s",
                    len(parse_failures), len(raw_items),
                    min(len(parse_failures), MAX_LOGGED_PARSE_FAILURES),
                    "; ".join(parse_failures[:MAX_LOGGED_PARSE_FAILURES]),
                    extra={"dropped_records": len(parse_failures), "fetched_records": len(raw_items)},
                )

            records_by_repository = _require_every_repository_answered(repository_ids, records)
            logger.info(
                "Records fetched per repository",
                extra={"records_by_repository": records_by_repository, "repository_ids": repository_ids},
            )

            elapsed = time.perf_counter() - start_time
            logger.info(f"Successfully fetched {len(records)} records in {elapsed:.2f}s")
            return records

        except Exception as e:
            logger.error(f"Error fetching vulnerabilities: {e}", exc_info=True)
            raise
