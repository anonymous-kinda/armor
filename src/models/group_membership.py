"""
Outcome of removing a computer from an AD security group.

Lives in ``models/`` so that ``services/`` (which produces it) and ``core/``
(which acts on it) can share one type without either importing the other.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional, Tuple


class RemoveOutcome(Enum):
    REMOVED = "removed"
    # The computer was not a direct member when the write landed, verified by
    # name on the same domain controller - the release already happened.
    ALREADY_ABSENT = "already_absent"
    FAILED = "failed"


# Why a FAILED removal failed. Stable tokens: they feed audit records and logs.
REMOVE_FAILURE_AD_ERROR = "ad_error"
REMOVE_FAILURE_STILL_MEMBER = "still_member"
REMOVE_FAILURE_IDENTITY_MISMATCH = "identity_mismatch"
REMOVE_FAILURE_NESTED_MEMBERSHIP = "nested_membership"
REMOVE_FAILURE_VERIFICATION_FAILED = "verification_failed"
REMOVE_FAILURE_MISSING_DN = "missing_dn"


@dataclass(frozen=True)
class RemoveResult:
    outcome: RemoveOutcome
    domain_controller: str = ""
    hresult: str = ""
    extended_error: str = ""
    extended_error_code: Optional[int] = None
    failure_reason: str = ""
    member_dns: Tuple[str, ...] = ()

    @property
    def succeeded(self) -> bool:
        return self.outcome is not RemoveOutcome.FAILED

    def __bool__(self) -> bool:
        # A FAILED result must never be truthy: callers written against the old
        # bool return (`if not ad.remove_from_group(...)`) must keep reading a
        # failure as a failure. Without this every RemoveResult, including a
        # failed one, would be truthy as a plain dataclass instance.
        return self.succeeded

    @classmethod
    def coerce(cls, value: Any) -> "RemoveResult":
        """
        Normalize whatever a directory's remove_from_group returned.

        Directory stubs (test doubles, the selftest's StubAD, the preview
        sandbox's intercepting AD) still return a plain bool, and bare mocks
        return a truthy MagicMock; neither carries a diagnosis, so a truthy
        value is a plain REMOVED and a falsy one a generic AD error.
        """
        if isinstance(value, RemoveResult):
            return value
        if value:
            return cls(RemoveOutcome.REMOVED)
        return cls(RemoveOutcome.FAILED, failure_reason=REMOVE_FAILURE_AD_ERROR)
