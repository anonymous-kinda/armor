"""
Unit tests for the group-membership outcome types.

The load-bearing property is that a FAILED RemoveResult is falsy: callers that
still write `if not ad.remove_from_group(...)` must keep treating a failure as a
failure, and a verified ALREADY_ABSENT as success.
"""

from unittest.mock import MagicMock

from src.models.group_membership import (
    REMOVE_FAILURE_AD_ERROR,
    RemoveOutcome,
    RemoveResult,
)


def test_failed_result_is_falsy_and_others_truthy():
    assert not RemoveResult(RemoveOutcome.FAILED)
    assert RemoveResult(RemoveOutcome.REMOVED)
    assert RemoveResult(RemoveOutcome.ALREADY_ABSENT)
    assert RemoveResult(RemoveOutcome.REMOVED).succeeded
    assert RemoveResult(RemoveOutcome.ALREADY_ABSENT).succeeded
    assert not RemoveResult(RemoveOutcome.FAILED).succeeded


def test_coerce_passes_result_through():
    result = RemoveResult(RemoveOutcome.ALREADY_ABSENT, domain_controller="dc01")
    assert RemoveResult.coerce(result) is result


def test_coerce_maps_legacy_bools():
    assert RemoveResult.coerce(True).outcome is RemoveOutcome.REMOVED

    failed = RemoveResult.coerce(False)
    assert failed.outcome is RemoveOutcome.FAILED
    assert failed.failure_reason == REMOVE_FAILURE_AD_ERROR


def test_coerce_treats_truthy_mock_as_removed():
    """Existing tests hand the executor a bare MagicMock as the directory, so its
    remove_from_group() returns a truthy MagicMock rather than a bool."""
    assert RemoveResult.coerce(MagicMock()).outcome is RemoveOutcome.REMOVED
