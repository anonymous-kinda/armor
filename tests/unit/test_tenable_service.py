import logging

import pytest
from unittest.mock import patch
from src.services.tenable_service import TenableService, PAGE_SIZE
from src.models.vuln_record import VulnRecord
from src.utils.run_status import get_run_status, CATEGORY_TENABLE_PARSE, CATEGORY_TENABLE_FETCH

@pytest.fixture
def mock_sc_class():
    with patch('src.services.tenable_service.TenableSC') as MockClass:
        yield MockClass

@pytest.fixture
def tenable_service(mock_sc_class):
    return TenableService("https://sc.test.local", "access", "secret")


def _page_response(offset, limit, total):
    items = [
        {'pluginID': str(i), 'severity': {'id': '1'}, 'dnsName': f'host{i}.corp',
         'firstSeen': '1600000000'}
        for i in range(offset, min(offset + limit, total))
    ]
    return {'results': items, 'totalRecords': str(total)}


def test_init_connects_to_sc(mock_sc_class):
    """Test that validating the service initializes TenableSC with correct credentials"""
    TenableService("https://url", "key1", "key2")
    mock_sc_class.assert_called_with("https://url", access_key="key1", secret_key="key2")


def test_get_vulnerabilities_returns_records(tenable_service, mock_sc_class):
    """A small result set (fits in one page) is fetched with a single call."""
    mock_sc_instance = mock_sc_class.return_value

    sample_data = [
        {
            'pluginID': '19506',
            'severity': {'id': '0', 'name': 'Info'},
            'dnsName': 'host1.corp',
            'ip': '1.2.3.4',
            'uuid': 'uuid-1',
            'firstSeen': '1600000000',
            'pluginName': 'Scan Info'
        },
        {
            'pluginID': '20000',
            'severity': {'id': '4', 'name': 'Critical'},
            'dnsName': 'host2.corp',
            'ip': '5.6.7.8',
            'uuid': 'uuid-2',
            'firstSeen': '1600000000',
            'pluginName': 'Bad Thing'
        }
    ]

    mock_sc_instance.analysis.vulns.return_value = {
        'results': sample_data,
        'totalRecords': '2',
    }

    results = tenable_service.get_vulnerabilities(repository_ids=["1"])

    assert len(results) == 2
    assert isinstance(results[0], VulnRecord)
    assert results[0].plugin_id == '19506'
    assert results[1].severity == 'Critical'

    # A dataset that fits in one page issues exactly one call - no thread pool,
    # no second TenableSC session.
    mock_sc_instance.analysis.vulns.assert_called_once()
    call_kwargs = mock_sc_instance.analysis.vulns.call_args.kwargs
    assert call_kwargs['tool'] == 'vulndetails'
    assert call_kwargs['sourceType'] == 'cumulative'
    assert call_kwargs['json_result'] is True
    assert call_kwargs['offset'] == 0
    assert call_kwargs['limit'] == PAGE_SIZE
    assert mock_sc_class.call_count == 1  # only the main session, no workers


def test_get_vulnerabilities_parallel_fetch(tenable_service, mock_sc_class):
    """
    A result set spanning multiple pages fetches page 0 to learn the total,
    then fetches the remaining pages in parallel - each via its own
    TenableSC session - and combines them all.
    """
    total = PAGE_SIZE * 2 + 500  # 3 pages: full, full, partial
    mock_sc_instance = mock_sc_class.return_value
    mock_sc_instance.analysis.vulns.side_effect = (
        lambda *filters, **kw: _page_response(kw['offset'], kw['limit'], total)
    )

    results = tenable_service.get_vulnerabilities(repository_ids=["1"])

    assert len(results) == total
    assert mock_sc_instance.analysis.vulns.call_count == 3
    # One TenableSC for the main session + one fresh session per worker page.
    assert mock_sc_class.call_count == 3
    # Each worker logs its own session out; the main session is left open
    # (owned by the service for its lifetime).
    assert mock_sc_instance.logout.call_count == 2

    offsets_seen = {c.kwargs['offset'] for c in mock_sc_instance.analysis.vulns.call_args_list}
    assert offsets_seen == {0, PAGE_SIZE, PAGE_SIZE * 2}
    limits_by_offset = {c.kwargs['offset']: c.kwargs['limit'] for c in mock_sc_instance.analysis.vulns.call_args_list}
    assert limits_by_offset[PAGE_SIZE * 2] == 500  # last page sized to what's left


def test_get_vulnerabilities_missing_total_falls_back_to_serial(tenable_service, mock_sc_class):
    """
    If totalRecords is absent, offsets can't be pre-computed for threading -
    fetch sequentially page by page until a short page signals the end.
    """
    total = PAGE_SIZE * 2 + 500  # 3 pages: full, full, partial
    mock_sc_instance = mock_sc_class.return_value

    def side_effect(*filters, **kw):
        page = _page_response(kw['offset'], kw['limit'], total)
        del page['totalRecords']
        return page

    mock_sc_instance.analysis.vulns.side_effect = side_effect

    with patch('src.services.tenable_service.concurrent.futures.ThreadPoolExecutor') as mock_tpe:
        results = tenable_service.get_vulnerabilities(repository_ids=["1"])
        mock_tpe.assert_not_called()

    assert len(results) == total
    assert mock_sc_instance.analysis.vulns.call_count == 3
    assert mock_sc_class.call_count == 1  # no worker sessions, all via self.sc


def test_get_vulnerabilities_small_shortfall_degrades_not_raises(tenable_service, mock_sc_class, caplog):
    """
    A page returning slightly fewer records than its requested limit (e.g. a
    server-side cap) leaves offsets computed from totalRecords misaligned. At
    the magnitude actually observed in production - a handful of records out
    of tens of thousands - this is a data blip, not a broken fetch, so it must
    be loud (degrades the run, non-zero exit) without aborting the region.
    """
    total = PAGE_SIZE * 2 + 500
    missing = 5  # ~0.08% - the order of magnitude seen in real runs
    mock_sc_instance = mock_sc_class.return_value

    def side_effect(*filters, **kw):
        page = _page_response(kw['offset'], kw['limit'], total)
        if kw['offset'] == PAGE_SIZE * 2:
            page['results'] = page['results'][:-missing]  # last page comes up a few short
        return page

    mock_sc_instance.analysis.vulns.side_effect = side_effect

    with caplog.at_level(logging.ERROR, logger='src.services.tenable_service'):
        results = tenable_service.get_vulnerabilities(repository_ids=["1"])

    # The run proceeds with whatever was actually retrieved, not aborted.
    assert len(results) == total - missing

    # ...but the gap is loud and the run is marked degraded.
    assert get_run_status().counts() == {CATEGORY_TENABLE_FETCH: missing}
    assert "total records" in caplog.text


def test_get_vulnerabilities_catastrophic_shortfall_raises(tenable_service, mock_sc_class):
    """
    A shortfall large enough to change the run's conclusions must RAISE, not
    degrade.

    The inventory is the sole source of the reconciler's target sets, and
    removals are a straight `current - target` diff against real AD group
    membership. A host whose findings never arrived is simply absent from
    target, which is indistinguishable from "fully remediated" - so continuing
    on a fetch that lost most of the fleet releases most of the region from
    quarantine. That is CLAUDE.md's raise case exactly: a degraded answer that
    cannot be told apart from a legitimate one. Mirrors the guard below for
    "every record failed to parse", which raises for the same reason.
    """
    total = PAGE_SIZE * 2 + 500
    mock_sc_instance = mock_sc_class.return_value
    server_cap = 1000  # server silently truncates every page, regardless of requested limit

    def side_effect(*filters, **kw):
        capped_limit = min(kw['limit'], server_cap)
        return _page_response(kw['offset'], capped_limit, total)

    mock_sc_instance.analysis.vulns.side_effect = side_effect

    with pytest.raises(RuntimeError, match="total records"):
        tenable_service.get_vulnerabilities(repository_ids=["1"])


def test_get_vulnerabilities_batch_failure_propagates(tenable_service, mock_sc_class):
    """
    A failed page fetch must fail the whole run, not silently return an
    under-counted result - a partial vuln fetch here is a false negative in
    a quarantine pipeline, not a degraded-but-safe outcome.
    """
    total = PAGE_SIZE * 2 + 500
    mock_sc_instance = mock_sc_class.return_value

    def side_effect(*filters, **kw):
        if kw['offset'] == PAGE_SIZE:
            raise Exception("Batch fetch failed")
        return _page_response(kw['offset'], kw['limit'], total)

    mock_sc_instance.analysis.vulns.side_effect = side_effect

    with pytest.raises(Exception):
        tenable_service.get_vulnerabilities(repository_ids=["1"])


def test_get_vulnerabilities_handles_error(tenable_service, mock_sc_class):
    """Test error handling when the first fetch fails"""
    mock_sc_instance = mock_sc_class.return_value
    mock_sc_instance.analysis.vulns.side_effect = Exception("Connection failed")

    with pytest.raises(Exception):
        tenable_service.get_vulnerabilities(repository_ids=["1"])


def test_unparseable_records_are_dropped_loudly_not_silently(tenable_service, mock_sc_class, caplog):
    """A dropped record is a finding this run can't act on - and a host whose
    findings all dropped looks remediated, so it becomes a release candidate.
    One bad row shouldn't block a region, but it must fail the run."""
    mock_sc_class.return_value.analysis.vulns.return_value = {
        'results': [
            {'pluginID': '1', 'dnsName': 'good.corp', 'firstSeen': '1600000000'},
            {'pluginID': '2', 'dnsName': 'bad.corp', 'firstSeen': 'not-a-timestamp'},
            {'pluginID': '3', 'dnsName': 'alsobad.corp'},  # firstSeen missing entirely
        ],
        'totalRecords': '3',
    }

    with caplog.at_level(logging.ERROR, logger='src.services.tenable_service'):
        results = tenable_service.get_vulnerabilities(repository_ids=["1"])

    # The good record still comes back - the fetch is not aborted
    assert len(results) == 1
    assert results[0].plugin_id == '1'

    # ...but the run is marked degraded, so main.py exits non-zero
    assert get_run_status().counts() == {CATEGORY_TENABLE_PARSE: 2}
    # ...and the log names which records were lost, not just how many
    assert "2 of 3" in caplog.text
    assert "bad.corp" in caplog.text


def test_all_records_unparseable_raises(tenable_service, mock_sc_class):
    """Total loss is a broken contract, not a data-quality blip. Continuing with
    an empty inventory would empty every target set, and the reconciler would
    then remove every host from all four groups - a full release of the region."""
    mock_sc_class.return_value.analysis.vulns.return_value = {
        'results': [
            {'pluginID': '1', 'dnsName': 'a.corp'},
            {'pluginID': '2', 'dnsName': 'b.corp'},
        ],
        'totalRecords': '2',
    }

    with pytest.raises(RuntimeError, match="refusing to continue with an empty inventory"):
        tenable_service.get_vulnerabilities(repository_ids=["1"])


def test_clean_fetch_leaves_the_run_undegraded(tenable_service, mock_sc_class):
    mock_sc_class.return_value.analysis.vulns.return_value = _page_response(0, PAGE_SIZE, 3)

    tenable_service.get_vulnerabilities(repository_ids=["1"])

    assert get_run_status().is_degraded is False


# --- several repositories per region -----------------------------------------

def _repo_item(plugin_id, repo_id):
    return {'pluginID': str(plugin_id), 'severity': {'id': '1'},
            'dnsName': f'host{plugin_id}.corp', 'firstSeen': '1600000000',
            'repository': {'id': str(repo_id), 'name': f'repo{repo_id}'}}


def _one_page(mock_sc_class, items):
    mock_sc_class.return_value.analysis.vulns.return_value = {
        'results': items, 'totalRecords': str(len(items))}


def test_several_repositories_go_in_one_filter(tenable_service, mock_sc_class):
    """pyTenable keeps one filter per name: a second 'repository' tuple would
    silently replace the first and fetch only one repository."""
    _one_page(mock_sc_class, [_repo_item(1, 2), _repo_item(2, 9)])

    tenable_service.get_vulnerabilities(repository_ids=["2", "9"])

    filters = mock_sc_class.return_value.analysis.vulns.call_args.args
    repo_filters = [f for f in filters if f[0] == 'repository']
    assert repo_filters == [('repository', '=', [{'id': '2'}, {'id': '9'}])]


def test_a_silent_repository_raises(tenable_service, mock_sc_class):
    """Repository 9 returns nothing while 2 fills the page: its hosts would
    read as remediated and be released, so the run must refuse."""
    _one_page(mock_sc_class, [_repo_item(1, 2), _repo_item(2, 2)])

    with pytest.raises(RuntimeError, match="repository 9"):
        tenable_service.get_vulnerabilities(repository_ids=["2", "9"])


def test_a_single_repository_returning_nothing_raises(tenable_service, mock_sc_class):
    _one_page(mock_sc_class, [])

    with pytest.raises(RuntimeError, match="repository 2"):
        tenable_service.get_vulnerabilities(repository_ids=["2"])


def test_every_repository_answering_is_accepted(tenable_service, mock_sc_class):
    _one_page(mock_sc_class, [_repo_item(1, 2), _repo_item(2, 9)])

    assert len(tenable_service.get_vulnerabilities(repository_ids=["2", "9"])) == 2


def test_findings_that_name_no_repository_warn_and_continue(tenable_service, mock_sc_class, caplog):
    """If the payload carries no repository field there is nothing to verify."""
    _one_page(mock_sc_class, [{'pluginID': '1', 'severity': {'id': '1'},
                               'dnsName': 'h.corp', 'firstSeen': '1600000000'}])

    with caplog.at_level(logging.WARNING):
        assert len(tenable_service.get_vulnerabilities(repository_ids=["2", "9"])) == 1
    assert "cannot verify every repository answered" in caplog.text


def test_a_bare_string_of_repositories_is_refused(tenable_service):
    """"29" would iterate into repositories 2 and 9."""
    with pytest.raises(TypeError):
        tenable_service.get_vulnerabilities(repository_ids="29")


def test_no_repositories_is_refused(tenable_service):
    with pytest.raises(ValueError):
        tenable_service.get_vulnerabilities(repository_ids=[])


def test_a_repository_whose_findings_all_fail_to_parse_raises(tenable_service, mock_sc_class):
    bad = _repo_item(9, 9)
    del bad['firstSeen']  # first_seen drives the clock, so a missing one drops the record
    _one_page(mock_sc_class, [_repo_item(1, 2), bad])

    with pytest.raises(RuntimeError, match="repository 9"):
        tenable_service.get_vulnerabilities(repository_ids=["2", "9"])


def test_records_without_a_repository_do_not_hide_a_silent_one(tenable_service, mock_sc_class):
    nameless = {'pluginID': '5', 'severity': {'id': '1'}, 'dnsName': 'h5.corp',
                'firstSeen': '1600000000'}
    _one_page(mock_sc_class, [_repo_item(1, 2), nameless])

    with pytest.raises(RuntimeError, match="repository 9"):
        tenable_service.get_vulnerabilities(repository_ids=["2", "9"])
