"""
Unit tests for DomainControllerSelector: pure selection logic, no COM.

The reader is a fake RootDSE reader keyed by server name (None = the serverless
reference read), so each test spells out exactly what each DC "says".
"""

import logging

import pytest

from src.services.domain_controller import (
    RODC_CAPABILITY_OID,
    DomainControllerSelector,
    NoUsableDomainControllerError,
)

NC = "DC=corp,DC=example,DC=com"
WRITABLE_CAPS = ["1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670"]
RODC_CAPS = WRITABLE_CAPS + [RODC_CAPABILITY_OID]


def root_dse(host="dc01.corp.example.com", nc=NC, caps=WRITABLE_CAPS):
    return {
        "dnsHostName": host,
        "defaultNamingContext": nc,
        "supportedCapabilities": caps,
    }


class FakeReader:
    """Callable RootDSE reader; an Exception value is raised, not returned."""

    def __init__(self, by_server):
        self.by_server = by_server
        self.calls = []

    def __call__(self, server):
        self.calls.append(server)
        value = self.by_server[server]
        if isinstance(value, Exception):
            raise value
        return value


def records(caplog, message):
    return [r for r in caplog.records if r.getMessage() == message]


def test_pins_first_reachable_writable_candidate_to_its_dns_host_name(caplog):
    reader = FakeReader(
        {
            None: root_dse("dc09.corp.example.com"),
            "dc01": OSError("rpc unavailable"),
            "dc02": root_dse("DC02.corp.example.com"),
            "dc03": root_dse("dc03.corp.example.com"),
        }
    )
    selector = DomainControllerSelector(["dc01", "dc02", "dc03"])

    with caplog.at_level(logging.INFO):
        pinned = selector.select(reader)

    assert pinned.dns_host_name == "DC02.corp.example.com"
    assert pinned.configured_as == "dc02"
    assert pinned.source == "configured"
    assert pinned.is_read_only is False
    assert pinned.default_naming_context == NC
    assert "dc03" not in reader.calls  # stops at the first survivor
    skipped = records(caplog, "Domain controller candidate skipped")
    assert skipped[0].candidate == "dc01"
    assert skipped[0].skip_reason == "unreachable"
    assert "rpc unavailable" in skipped[0].error


def test_candidates_property_exposes_configured_order():
    assert DomainControllerSelector(["b", "a"]).candidates == ("b", "a")
    assert DomainControllerSelector().candidates == ()


def test_rodc_candidate_skipped():
    reader = FakeReader(
        {
            None: root_dse(),
            "rodc": root_dse("rodc.corp.example.com", caps=RODC_CAPS),
            "dc02": root_dse("dc02.corp.example.com"),
        }
    )
    pinned = DomainControllerSelector(["rodc", "dc02"]).select(reader)
    assert pinned.dns_host_name == "dc02.corp.example.com"


def test_candidate_from_other_domain_skipped(caplog):
    reader = FakeReader(
        {
            None: root_dse(),
            "other": root_dse("dc.other.example.com", nc="DC=OTHER,DC=example,DC=com"),
            "dc02": root_dse(
                "dc02.corp.example.com", nc=NC.lower()
            ),  # case-insensitive match
        }
    )
    with caplog.at_level(logging.WARNING):
        pinned = DomainControllerSelector(["other", "dc02"]).select(reader)

    assert pinned.dns_host_name == "dc02.corp.example.com"
    skipped = records(caplog, "Domain controller candidate skipped")
    assert [(r.candidate, r.skip_reason) for r in skipped] == [
        ("other", "different_domain")
    ]


def test_unreadable_capabilities_skipped_not_assumed_writable(caplog):
    reader = FakeReader(
        {
            None: root_dse(),
            "dc01": root_dse("dc01.corp.example.com", caps=None),
            "dc02": root_dse("dc02.corp.example.com"),
        }
    )
    with caplog.at_level(logging.WARNING):
        pinned = DomainControllerSelector(["dc01", "dc02"]).select(reader)

    assert pinned.dns_host_name == "dc02.corp.example.com"
    skipped = records(caplog, "Domain controller candidate skipped")
    assert skipped[0].skip_reason == "capabilities_unreadable"


def test_no_dns_host_name_skipped(caplog):
    reader = FakeReader(
        {
            None: root_dse(),
            "dc01": root_dse(host=""),
            "dc02": root_dse("dc02.corp.example.com"),
        }
    )
    with caplog.at_level(logging.WARNING):
        pinned = DomainControllerSelector(["dc01", "dc02"]).select(reader)

    assert pinned.dns_host_name == "dc02.corp.example.com"
    skipped = records(caplog, "Domain controller candidate skipped")
    assert skipped[0].skip_reason == "no_dns_host_name"


def test_all_candidates_unusable_raises(caplog):
    reader = FakeReader(
        {
            None: root_dse(),
            "dc01": OSError("down"),
            "rodc": root_dse("rodc.corp.example.com", caps=RODC_CAPS),
        }
    )
    with caplog.at_level(logging.ERROR):
        with pytest.raises(NoUsableDomainControllerError):
            DomainControllerSelector(["dc01", "rodc"]).select(reader)

    [err] = records(caplog, "No usable domain controller")
    assert err.configured_domain_controllers == ["dc01", "rodc"]
    assert err.skipped_domain_controllers == [
        {"candidate": "dc01", "skip_reason": "unreachable"},
        {"candidate": "rodc", "skip_reason": "read_only"},
    ]


def test_reference_root_dse_failure_raises():
    """Without the reference domain there is nothing to guard candidates against."""
    reader = FakeReader({None: OSError("no domain reachable")})
    with pytest.raises(OSError, match="no domain reachable"):
        DomainControllerSelector(["dc01"]).select(reader)
    assert reader.calls == [None]


def test_empty_list_discovers_and_pins_serverless_dc():
    reader = FakeReader({None: root_dse("dc07.corp.example.com")})

    pinned = DomainControllerSelector().select(reader)

    assert pinned.dns_host_name == "dc07.corp.example.com"
    assert pinned.source == "discovered"
    assert pinned.configured_as == ""
    assert reader.calls == [None]


def test_discovered_rodc_falls_back_to_serverless_with_warning(caplog):
    """Deploying with empty lists must never stop a region, so an RODC that
    the serverless bind happened to land on means 'keep today's behaviour'."""
    reader = FakeReader({None: root_dse("rodc.corp.example.com", caps=RODC_CAPS)})

    with caplog.at_level(logging.WARNING):
        pinned = DomainControllerSelector().select(reader)

    assert pinned is None
    [warning] = records(
        caplog,
        "Auto-discovered domain controller is not usable for writes; "
        "falling back to serverless binding",
    )
    assert warning.levelno == logging.WARNING
    assert warning.dc_read_only is True
    assert warning.skip_reason == "read_only"


def test_discovered_unreadable_capabilities_falls_back_to_serverless():
    reader = FakeReader({None: root_dse(caps=None)})
    assert DomainControllerSelector().select(reader) is None


def test_discovered_without_dns_host_name_falls_back_to_serverless():
    reader = FakeReader({None: root_dse(host="")})
    assert DomainControllerSelector().select(reader) is None


def test_require_writable_false_pins_rodc_and_flags_read_only():
    reader = FakeReader(
        {
            None: root_dse(),
            "rodc": root_dse("rodc.corp.example.com", caps=RODC_CAPS),
        }
    )

    pinned = DomainControllerSelector(["rodc"], require_writable=False).select(reader)

    assert pinned.dns_host_name == "rodc.corp.example.com"
    assert pinned.is_read_only is True


def test_pin_log_is_stable_message_with_structured_fields(caplog):
    reader = FakeReader(
        {
            None: root_dse(),
            "dc01": OSError("down"),
            "dc02": root_dse("dc02.corp.example.com"),
        }
    )
    with caplog.at_level(logging.INFO):
        DomainControllerSelector(["dc01", "dc02"]).select(reader)

    [record] = records(caplog, "Domain controller pinned")
    assert record.levelno == logging.INFO
    assert record.getMessage() == "Domain controller pinned"
    assert record.domain_controller == "dc02.corp.example.com"
    assert record.dc_source == "configured"
    assert record.configured_as == "dc02"
    assert record.configured_domain_controllers == ["dc01", "dc02"]
    assert record.skipped_domain_controllers == [
        {"candidate": "dc01", "skip_reason": "unreachable"}
    ]
    assert record.default_naming_context == NC
    assert record.dc_read_only is False
