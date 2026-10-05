import logging

import pytest

from dataclasses import asdict
from datetime import datetime, timezone
from src.models import vuln_record
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity

def test_vuln_record_initialization(sample_vuln_data):
    """Test initializing VulnRecord from raw dictionary"""
    raw_data = sample_vuln_data[0]
    vuln = VulnRecord.from_dict(raw_data)
    
    assert vuln.plugin_id == "269904"
    assert vuln.severity == Severity.CRITICAL
    assert vuln.ip_address == "198.51.100.16"
    assert vuln.uuid == "f312f17a-d20b-48ce-8ffb-13f6a9b6cff5"
    assert isinstance(vuln.first_seen, datetime)
    assert vuln.first_seen.tzinfo == timezone.utc

def test_vuln_record_severity_parsing_high(sample_vuln_data):
    """Test parsing High severity from nested dict"""
    raw_data = sample_vuln_data[1]
    vuln = VulnRecord.from_dict(raw_data)
    
    assert vuln.severity == Severity.HIGH

def test_from_dict_parses_basic_fields():
    """Test standard field parsing from Tenable dict"""
    data = {
        'pluginID': '12345',
        'severity': {'id': '4', 'name': 'Critical'},
        'firstSeen': '1600000000', # 2020-09-13
        'pluginName': 'Test Plugin',
        'dnsName': 'host.corp'
    }
    
    record = VulnRecord.from_dict(data)
    
    assert record.plugin_id == '12345'
    assert record.severity == Severity.CRITICAL
    assert record.plugin_name == 'Test Plugin'
    assert record.dns_name == 'host.corp'
    assert record.days_until_quarantine == 9999

def test_vuln_record_age_calculation():
    """Test age calculation logic"""
    # Create valid timestamp for 10 days ago
    now_ts = int(datetime.now(timezone.utc).timestamp())
    ten_days_ago = now_ts - (10 * 86400)
    
    data = {
        'pluginID': '123', 
        'severity': {'name': 'Medium'},
        'firstSeen': str(ten_days_ago)
    }
    
    vuln = VulnRecord.from_dict(data)
    assert vuln.age_in_days == 10

def test_malformed_first_seen_raises():
    """first_seen drives the whole quarantine clock, so an unusable one must not
    be invented. This used to default to now -> age 0 -> the vuln could never age
    into Pre-Quarantine or Quarantine, on this run or any future one."""
    with pytest.raises(ValueError, match="unusable firstSeen"):
        VulnRecord.from_dict({'pluginID': '123', 'firstSeen': 'invalid_date'})


def test_missing_first_seen_raises():
    """The opposite silent failure, same field: a missing key used to become
    int(0) -> 1970 -> ~20,000 days old -> instantly Quarantine-eligible."""
    with pytest.raises(ValueError, match="unusable firstSeen"):
        VulnRecord.from_dict({'pluginID': '123'})


def test_zero_epoch_first_seen_raises():
    """0 is what the missing key used to become; as a literal value it would mean
    'first seen in 1970', which is never a real scan result."""
    with pytest.raises(ValueError, match="non-positive epoch"):
        VulnRecord.from_dict({'pluginID': '123', 'firstSeen': '0'})


def test_unrecognized_severity_warns_but_keeps_the_record(caplog):
    """Unlike a bad date, an unknown severity does NOT drop the record - Info is
    the safe direction and the likely cause is an upstream rename, which would
    otherwise discard an entire fetch. It just can't be silent."""
    vuln_record._WARNED_SEVERITIES.discard('Extreme')

    with caplog.at_level(logging.WARNING, logger='src.models.vuln_record'):
        record = VulnRecord.from_dict(
            {'pluginID': '123', 'firstSeen': '1600000000', 'severity': 'Extreme'})

    assert record.severity == Severity.INFO
    assert 'Extreme' in caplog.text


def test_unrecognized_severity_warns_once_per_value(caplog):
    """An upstream rename would otherwise emit one warning per record - 50,000 of them."""
    vuln_record._WARNED_SEVERITIES.discard('Sideways')
    data = {'pluginID': '123', 'firstSeen': '1600000000', 'severity': 'Sideways'}

    with caplog.at_level(logging.WARNING, logger='src.models.vuln_record'):
        VulnRecord.from_dict(data)
        VulnRecord.from_dict(data)
        VulnRecord.from_dict(data)

    assert caplog.text.count('Sideways') == 1


def test_from_dict_parses_operating_system():
    """Tenable's own scan-detected OS - confirmed present in real Tenable
    payloads (fuzzed.json), previously read off the wire and discarded
    entirely by from_dict. Diagnostic only (see AssetRecord.tenable_operating_system) -
    never used for classification or the A1 SCOPE GATE, which stay AD-only."""
    data = {
        'pluginID': '12345', 'severity': 'Critical', 'firstSeen': '1600000000',
        'pluginName': 'Test Plugin', 'dnsName': 'host.corp',
        'operatingSystem': 'Microsoft Windows 11 Enterprise Build 22631',
    }

    record = VulnRecord.from_dict(data)

    assert record.operating_system == 'Microsoft Windows 11 Enterprise Build 22631'


def test_from_dict_operating_system_defaults_empty():
    data = {
        'pluginID': '12345', 'severity': 'Critical', 'firstSeen': '1600000000',
        'pluginName': 'Test Plugin', 'dnsName': 'host.corp',
    }

    record = VulnRecord.from_dict(data)

    assert record.operating_system == ""


# ---------------------------------------------------------------------------
# Tenable enrichment block.
#
# Tenable.sc's vulndetails tool returns ~69 fields per finding; from_dict read
# 17 and discarded the rest. These cover the restored set - and, critically,
# the coercion rules, since Tenable sends EVERY scalar as a string, uses '' for
# absent and '-1' as a date sentinel.
# ---------------------------------------------------------------------------

def _base(**overrides):
    """A minimal valid Tenable record, plus whatever the test is exercising."""
    data = {
        'pluginID': '12345',
        'severity': {'id': '4', 'name': 'Critical'},
        'firstSeen': '1600000000',
        'pluginName': 'Test Plugin',
    }
    data.update(overrides)
    return data


def test_empty_score_is_none_not_zero():
    """The whole reason the scores are Optional[float]. Tenable sends '' for
    "never scored" and '0' for "scored zero" - assetExposureScore is literally
    the string '0' on 40 of the 344 records in the reference capture. A
    `float = 0.0` default would collapse the two into one value, and no
    consumer could ever tell "this host has no exposure score" from "this host
    scored zero"."""
    record = VulnRecord.from_dict(_base(vprScore='', assetExposureScore='0'))

    assert record.vpr_score is None
    assert record.asset_exposure_score == 0.0


def test_all_scores_parse():
    """Every score Tenable sends, read off the wire as the strings they are."""
    record = VulnRecord.from_dict(_base(
        baseScore='7.5', temporalScore='5.5',
        cvssV3BaseScore='9.8', cvssV3TemporalScore='8.5',
        cvssV4BaseScore='9.3', epssScore='7.26',
        vprScore='7.4', acrScore='8.0', assetExposureScore='125',
        cvssVector='AV:N/AC:L/Au:N/C:P/I:P/A:P',
        cvssV3Vector='AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    ))

    assert record.base_score == 7.5
    assert record.temporal_score == 5.5
    assert record.cvssv3_base_score == 9.8
    assert record.cvssv3_temporal_score == 8.5
    assert record.cvssv4_base_score == 9.3
    # Tenable sends EPSS as a percent (0-100), not the 0-1 probability the EPSS
    # spec defines. Stored as received so it matches the Tenable console.
    assert record.epss_score == 7.26
    assert record.vpr_score == 7.4
    assert record.acr_score == 8.0
    assert record.asset_exposure_score == 125.0
    assert record.cvss_vector == 'AV:N/AC:L/Au:N/C:P/I:P/A:P'
    assert record.cvssv3_vector == 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def test_minus_one_date_sentinel_is_none():
    """'-1' is Tenable's explicit "no such date" marker, not an epoch. seolDate
    is '-1' on 338/344 records in the reference capture; parsed as an integer it
    would render as 1969-12-31."""
    record = VulnRecord.from_dict(_base(seolDate='-1', vulnPubDate='-1'))

    assert record.seol_date is None
    assert record.vuln_pub_date is None


def test_zero_epoch_date_is_none():
    """Regression: the old inline patchPubDate block had no `> 0` guard (the
    lastSeen block four lines above it did), so '0' became 1970-01-01 and
    __post_init__ derived a ~20,000-day patch_age_days from it."""
    record = VulnRecord.from_dict(_base(patchPubDate='0'))

    assert record.patch_date is None
    assert record.patch_age_days is None


def test_out_of_range_patch_date_does_not_drop_record():
    """Regression: the old inline patchPubDate block caught only
    (ValueError, TypeError), but datetime.fromtimestamp raises OverflowError
    once the epoch exceeds the platform's time_t, and OSError on Windows - and
    neither is a ValueError subclass. So it escaped from_dict and DROPPED the
    whole finding, over a field nothing branches on. Diagnostic dates cost a
    column, never a record.

    The value matters: a merely absurd epoch like 99999999999999 raises
    ValueError ('year is out of range'), which the old block DID catch. It
    takes a value past time_t to reach the uncaught branch."""
    record = VulnRecord.from_dict(_base(patchPubDate='9999999999999999999999'))

    assert record.patch_date is None
    assert record.plugin_id == '12345'


def test_exploit_available_accepts_yes_no():
    """Regression: this compared against the literal 'true', but Tenable.sc
    sends 'Yes'/'No' - so exploit_available was False on 100% of real records,
    including the 80/344 whose exploitEase reads 'Exploits are available'."""
    assert VulnRecord.from_dict(_base(exploitAvailable='Yes')).exploit_available is True
    assert VulnRecord.from_dict(_base(exploitAvailable='No')).exploit_available is False


def test_sc_bool_accepts_zero_one():
    """Tenable.sc disagrees with itself: exploitAvailable is 'Yes'/'No' while
    hasBeenMitigated/acceptRisk/recastRisk are '0'/'1'. Both spellings have to
    work, or a flag silently reads False for the entire fleet."""
    record = VulnRecord.from_dict(
        _base(hasBeenMitigated='1', acceptRisk='0', recastRisk=''))

    assert record.has_been_mitigated is True
    assert record.accept_risk is False
    assert record.recast_risk is False


def test_nested_family_and_repository_extracted():
    """severity, family and repository are the only non-string values Tenable
    sends. Only the named scalars are kept, and this pins WHY: in the reference
    capture repository.description is a 9,000+ character blob of IP
    declarations and change-log text, and the export is asdict() with no
    allow-list - storing the object would copy that blob onto every finding."""
    blob = 'Network declarations: 10.0.0.0/8 ... ' + ('x' * 9000)
    record = VulnRecord.from_dict(_base(
        family={'id': '20', 'name': 'Windows', 'type': 'active'},
        repository={'id': '1', 'name': 'CONUS', 'description': blob,
                    'dataFormat': 'IPv4'},
    ))

    assert record.family == 'Windows'
    assert record.repository == 'CONUS'
    assert record.repository_id == '1'
    assert not any(blob[:80] in str(value) for value in asdict(record).values())


def test_nested_objects_tolerate_wrong_shape():
    """A string where Tenable normally sends an object must not raise."""
    record = VulnRecord.from_dict(_base(family='Windows', repository=None))

    assert record.family == ''
    assert record.repository == ''
    assert record.repository_id == ''


def test_key_drivers_explodes_into_three_fields():
    """keyDrivers arrives as JSON *inside a string*, and its sub-keys contain
    SPACES - 'internet exposure', not 'internet_exposure'. Those are Tenable's
    spellings; guessing ours would silently yield '' on every record forever.
    _legacy/VulnRecord.ps1:244-246 exploded the same three."""
    record = VulnRecord.from_dict(_base(keyDrivers=(
        '{"internet exposure":"external","device capability":"",'
        '"device type":"general_purpose"}')))

    assert record.internet_exposure == 'external'
    assert record.device_capability == ''
    assert record.device_type == 'general_purpose'


def test_malformed_key_drivers_does_not_raise():
    """A malformed blob costs three columns, not the record. Covers both invalid
    JSON and valid JSON of the wrong type."""
    for bad in ('{not json', '[]', '', None):
        record = VulnRecord.from_dict(_base(keyDrivers=bad))
        assert record.internet_exposure == ''
        assert record.device_type == ''
        assert record.plugin_id == '12345'


def test_port_zero_preserved_as_string():
    """'0' is Tenable's "not port-specific" marker for host-level plugins
    (71/344 in the reference capture), not port zero. int() would erase that
    distinction and invite arithmetic that means nothing."""
    record = VulnRecord.from_dict(_base(port='0', protocol='TCP'))

    assert record.port == '0'
    assert record.protocol == 'TCP'


def test_absent_enrichment_fields_default_cleanly():
    """A sparse payload (--mock-data, a trimmed fixture) must construct without
    any of the enrichment keys, with empties that are distinguishable by type:
    '' for strings, None for scores and dates, False for flags."""
    record = VulnRecord.from_dict(
        {'pluginID': '1', 'severity': 'Critical', 'firstSeen': '1600000000'})

    assert record.risk_factor == '' and record.cpe == '' and record.port == ''
    assert record.cvssv3_base_score is None and record.vpr_score is None
    assert record.vuln_pub_date is None and record.seol_date is None
    assert record.has_been_mitigated is False and record.accept_risk is False


def test_full_tenable_record_parses_end_to_end(sample_vuln_data):
    """sample_vuln_data[2] is a real 69-key Tenable.sc vulndetails record rather
    than a hand-written approximation. The suite had no such record, which is
    why the 'Yes'/'No' exploitAvailable bug survived: every fixture spelled the
    handful of fields the code already read."""
    record = VulnRecord.from_dict(sample_vuln_data[2])

    assert record.severity == Severity.CRITICAL
    assert record.risk_factor == 'High'
    assert record.cvssv3_base_score == 9.8
    assert record.vpr_score == 7.4
    assert record.stig_severity == 'I'
    assert record.exploit_available is False
    assert record.exploit_ease == 'No known exploits are available'
    assert record.port == '445' and record.protocol == 'TCP'
    assert record.family == 'Windows'
    assert record.repository == 'CONUS' and record.repository_id == '1'
    assert record.cpe == 'cpe:/a:microsoft:edge'
    assert record.xref == 'IAVA #2025-A-0754'
    assert record.bid == ''
    assert record.internet_exposure == 'external'
    assert record.device_type == 'general_purpose'
    assert record.check_type == 'local'
    assert record.seol_date is None          # '-1' sentinel
    assert record.epss_score is None         # '' - never scored
    assert record.cvssv4_base_score is None  # '' - plugin has no v4 score
    assert record.vuln_pub_date is not None and record.plugin_mod_date is not None
