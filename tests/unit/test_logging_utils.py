import inspect
import logging
from unittest.mock import patch

import pytest

from src.utils.logging_utils import debug_trace


class Sample:
    @debug_trace
    def method(self, a, b=2):
        return a + b

    @debug_trace
    def boom(self):
        raise ValueError("kaboom")


def test_debug_trace_logs_call_and_return_at_debug_level(caplog):
    caplog.set_level(logging.DEBUG)
    result = Sample().method(1, b=3)

    assert result == 4
    messages = [r.message for r in caplog.records]
    assert any("[CALL] Sample.method(a=1, b=3)" in m for m in messages)
    assert any(m.startswith("[RETURN] Sample.method -> 4") for m in messages)


def test_debug_trace_skips_self_argument(caplog):
    caplog.set_level(logging.DEBUG)
    Sample().method(1)

    messages = [r.message for r in caplog.records]
    call_line = next(m for m in messages if m.startswith("[CALL]"))
    assert "self=" not in call_line


def test_debug_trace_no_logging_overhead_when_disabled(caplog):
    caplog.set_level(logging.INFO)
    result = Sample().method(1, b=3)

    assert result == 4
    assert caplog.records == []


def test_debug_trace_logs_exception_and_reraises(caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(ValueError, match="kaboom"):
        Sample().boom()

    messages = [r.message for r in caplog.records]
    assert any("[EXCEPTION] Sample.boom raised ValueError: kaboom" in m for m in messages)


def test_debug_trace_computes_signature_once_at_decoration_time_not_per_call():
    """inspect.signature() introspects the function's code object, defaults,
    and annotations - real work, not a cheap lookup. debug_trace previously
    recomputed it on every single call to a decorated function; evaluate_
    vulnerability/evaluate_asset are called once per vuln/asset, so in DEBUG
    mode (the mode this pipeline actually gets run in for real diagnostics)
    that's real, avoidable per-call overhead multiplied by a full Tenable
    scan's worth of vulnerabilities."""
    def sample_func(a, b=2):
        return a + b

    with patch("src.utils.logging_utils.inspect.signature", wraps=inspect.signature) as mock_sig:
        wrapped = debug_trace(sample_func)
        assert mock_sig.call_count == 1, "signature should be computed once, at decoration time"

        logger = logging.getLogger(sample_func.__module__)
        logger.setLevel(logging.DEBUG)
        for i in range(10):
            wrapped(i, b=i + 1)

        assert mock_sig.call_count == 1, "signature must not be recomputed on every call"
