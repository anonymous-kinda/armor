import json
import pytest
from src.core.asset_inventory import AssetInventory
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity, LifecyclePhase
from datetime import datetime, timezone

@pytest.fixture
def repo():
    return AssetInventory()

def test_build_inventory_basic(repo):
    """Test building inventory from a list of vulns"""
    vulns = [
        VulnRecord(
            plugin_id="101", 
            severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc),
            plugin_name="Test Plugin 1",
            uuid="uuid-1",
            dns_name="host1.test",
            ip_address="192.168.1.1"
        ),
         VulnRecord(
            plugin_id="102", 
            severity=Severity.HIGH,
            first_seen=datetime.now(timezone.utc),
            plugin_name="Test Plugin 2",
            uuid="uuid-1", # Same asset
            dns_name="host1.test",
            ip_address="192.168.1.1"
        )
    ]
    
    repo.build_inventory(vulns)
    
    assert len(repo.assets) == 1
    asset = repo.assets["uuid-1"]
    assert len(asset.vulnerabilities) == 2
    assert asset.dns_name == "host1.test"

def test_build_inventory_vw_logic(repo):
    """Test VW fallback logic (DNS overrides UUID) - dot-bounded legacy form"""
    vulns = [
        VulnRecord(
            plugin_id="201",
            severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc),
            plugin_name="Test VW Plugin",
            uuid="uuid-variable-1",
            dns_name="vm-001.vw.corp", # Matches VW regex
            ip_address="10.0.0.1"
        )
    ]

    repo.build_inventory(vulns)

    # Should use synthetic key
    expected_key = "vw:vm-001.vw.corp"
    assert expected_key in repo.assets
    assert repo.assets[expected_key].uuid == expected_key
    # The override is RECORDED, not just performed: the "vw:" prefix is an
    # implementation detail every consumer would otherwise have to sniff for.
    assert repo.assets[expected_key].is_virtual is True
    assert repo.assets[expected_key].tenable_reported_uuid == "uuid-variable-1"

def test_build_inventory_vw_logic_embedded_form(repo):
    """Real-world naming convention: vw/vd immediately followed by digits,
    embedded in the hostname label with no surrounding dots (e.g.
    shafvw01234.corp.local), rather than the dot-bounded ".vw." label."""
    vulns = [
        VulnRecord(
            plugin_id="202",
            severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc),
            plugin_name="Test VW Plugin",
            uuid="uuid-variable-2",
            dns_name="shafvw01234.corp.local", # Matches embedded VW pattern
            ip_address="10.0.0.2"
        )
    ]

    repo.build_inventory(vulns)

    expected_key = "vw:shafvw01234.corp.local"
    assert expected_key in repo.assets
    assert repo.assets[expected_key].uuid == expected_key
    assert repo.assets[expected_key].is_virtual is True
    assert repo.assets[expected_key].tenable_reported_uuid == "uuid-variable-2"

def test_build_inventory_vw_logic_no_false_positive(repo):
    """A hostname that merely contains the letters "vw" or "vd" without a
    digit immediately following should NOT be treated as a virtual
    workstation - guards against overly broad substring matching."""
    vulns = [
        VulnRecord(
            plugin_id="203",
            severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc),
            plugin_name="Test Non-VW Plugin",
            uuid="uuid-real-1",
            dns_name="servward01.corp.local", # Contains "vw" but no digit adjacency
            ip_address="10.0.0.3"
        )
    ]

    repo.build_inventory(vulns)

    assert "uuid-real-1" in repo.assets
    assert not any(k.startswith("vw:") for k in repo.assets)
    # A non-virtual asset keeps its real UUID and records nothing: an empty
    # tenable_reported_uuid is what makes "nothing was overwritten" checkable.
    assert repo.assets["uuid-real-1"].is_virtual is False
    assert repo.assets["uuid-real-1"].tenable_reported_uuid == ""

def test_build_inventory_no_identifier(repo):
    """Test skipping vulns with no identifier (if fallback fails)"""
    # Note: New logic falls back to IP, so we need a record with NOTHING
    vulns = [
        VulnRecord(
            plugin_id="301",
            severity=Severity.INFO,
            first_seen=datetime.now(timezone.utc),
            plugin_name="Bad Plugin",
            uuid="",
            dns_name="",
            netbios_name="",
            ip_address="" # No Identifier
        )
    ]
    
    repo.build_inventory(vulns)
    assert len(repo.assets) == 0

def test_export_to_json_elastic_friendly(repo, tmp_path):
    """The exported NDJSON feeds Elastic/SIEM directly, so datetimes must be
    ISO-8601 with a 'T' separator (str(datetime) uses a space, which
    Elasticsearch's dynamic date detection won't recognize) and enums must
    serialize as their plain string value, not repr-like 'Severity.CRITICAL'."""
    first_seen = datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
    vulns = [
        VulnRecord(
            plugin_id="101",
            severity=Severity.CRITICAL,
            first_seen=first_seen,
            plugin_name="Test Plugin 1",
            uuid="uuid-1",
            dns_name="host1.test",
            ip_address="192.168.1.1"
        )
    ]
    repo.build_inventory(vulns)

    export_path = tmp_path / "export.jsonl"
    repo.export_to_json(export_path)

    lines = export_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])

    exported_first_seen = record["vulnerabilities"][0]["first_seen"]
    assert exported_first_seen == first_seen.isoformat()
    assert "T" in exported_first_seen
    # Round-trips cleanly through the exact parser Elastic/Python use
    assert datetime.fromisoformat(exported_first_seen) == first_seen

    assert record["vulnerabilities"][0]["severity"] == "Critical"
    assert record["lifecycle_phase"] == LifecyclePhase.PRE_QUARANTINE.value
    assert record["plugin_ids"] == ["101"]


def test_tenable_operating_system_seeded_from_first_vuln(repo):
    """AssetRecord.tenable_operating_system is diagnostic only - it must never
    feed classification/scope, but must be captured so a reviewer looking at
    an AD 'Unknown OS'/'Non-Windows OS' gate hit can see what Tenable's own
    scan already detected, without a separate trip to the Tenable console."""
    vulns = [
        VulnRecord(
            plugin_id="101", severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc), plugin_name="Test Plugin 1",
            uuid="uuid-1", dns_name="host1.test", ip_address="192.168.1.1",
            operating_system="Microsoft Windows 11 Enterprise Build 22631",
        ),
    ]
    repo.build_inventory(vulns)

    asset = repo.assets["uuid-1"]
    assert asset.tenable_operating_system == "Microsoft Windows 11 Enterprise Build 22631"


def test_tenable_operating_system_defaults_empty_when_absent(repo):
    vulns = [
        VulnRecord(
            plugin_id="101", severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc), plugin_name="Test Plugin 1",
            uuid="uuid-1", dns_name="host1.test", ip_address="192.168.1.1",
        ),
    ]
    repo.build_inventory(vulns)

    assert repo.assets["uuid-1"].tenable_operating_system == ""


def test_tenable_operating_system_not_updated_from_later_vulns(repo):
    """Matches the existing precedent for dns_name/netbios_name/ip_address/
    mac_address: only the vuln that SEEDS the asset record sets this field -
    a later finding for the same asset with a different value does not
    override it. (In practice Tenable's OS fingerprint is asset-level and
    stable across findings, so this is a documentation-of-precedent guard,
    not a real-world hazard.)"""
    vulns = [
        VulnRecord(
            plugin_id="101", severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc), plugin_name="Test Plugin 1",
            uuid="uuid-1", dns_name="host1.test", ip_address="192.168.1.1",
            operating_system="Windows 10",
        ),
        VulnRecord(
            plugin_id="102", severity=Severity.HIGH,
            first_seen=datetime.now(timezone.utc), plugin_name="Test Plugin 2",
            uuid="uuid-1", dns_name="host1.test", ip_address="192.168.1.1",
            operating_system="Windows Server 2019",
        ),
    ]
    repo.build_inventory(vulns)

    assert repo.assets["uuid-1"].tenable_operating_system == "Windows 10"


def test_identifier_less_vulns_are_counted_not_just_warned(repo):
    """Each dropped finding is a real Tenable result this run cannot act on; at
    INFO verbosity the per-record warnings are the only trace they existed."""
    usable = VulnRecord(
        plugin_id="101",
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc),
        plugin_name="Usable",
        uuid="uuid-1",
        dns_name="host1.test",
    )
    unusable = [
        VulnRecord(
            plugin_id=str(pid),
            severity=Severity.HIGH,
            first_seen=datetime.now(timezone.utc),
            plugin_name="No identity",
        )
        for pid in (201, 202)
    ]

    repo.build_inventory([usable] + unusable)

    assert len(repo.assets) == 1
    assert repo.dropped_no_identifier == 2


def test_drop_count_describes_only_the_latest_build(repo):
    """build_inventory() rebuilds self.assets from scratch, so its drop count
    must not accumulate across builds."""
    orphan = VulnRecord(
        plugin_id="201",
        severity=Severity.HIGH,
        first_seen=datetime.now(timezone.utc),
        plugin_name="No identity",
    )
    repo.build_inventory([orphan])
    assert repo.dropped_no_identifier == 1

    repo.build_inventory([])

    assert repo.dropped_no_identifier == 0


def test_duplicate_findings_are_counted_not_silently_absorbed(repo):
    """add_vulnerability() drops a repeat of a (uuid, plugin_id) it already
    holds and says nothing. Uncounted, those findings look like they vanished
    between "parsed" and "in inventory" - which is exactly what broke the
    ExecutionReport input identity, because the fixtures had no duplicates."""
    def v(plugin_id):
        return VulnRecord(
            plugin_id=plugin_id,
            severity=Severity.CRITICAL,
            first_seen=datetime.now(timezone.utc),
            plugin_name="dup",
            uuid="uuid-1",
            dns_name="host1.test",
        )

    parsed = [v("101"), v("101"), v("102"), v("101")]  # 2 unique, 2 collapsed
    repo.build_inventory(parsed)

    asset = repo.assets["uuid-1"]
    assert len(asset.vulnerabilities) == 2
    assert repo.duplicates_collapsed == 2

    # The exact partition the [Reconciliation] identity relies on.
    in_inventory = sum(len(a.vulnerabilities) for a in repo.assets.values())
    assert len(parsed) == in_inventory + repo.dropped_no_identifier + repo.duplicates_collapsed


def test_duplicate_count_describes_only_the_latest_build(repo):
    """The counter must not accumulate across builds. Note self.assets is NOT
    cleared by build_inventory - the second build below therefore uses a plugin
    the asset does not already hold, so nothing legitimately collapses."""
    def v(plugin_id):
        return VulnRecord(plugin_id=plugin_id, severity=Severity.CRITICAL,
                          first_seen=datetime.now(timezone.utc), plugin_name="dup",
                          uuid="uuid-1", dns_name="host1.test")

    repo.build_inventory([v("101"), v("101")])
    assert repo.duplicates_collapsed == 1

    repo.build_inventory([v("999")])

    assert repo.duplicates_collapsed == 0


# ---------------------------------------------------------------------------
# Virtual-host identification (is_virtual / tenable_reported_uuid)
#
# Virtual desktops cloned from one master image all report that image's Tenable
# UUID. The virtual-host rule exists to SPLIT them by dns_name; keying on the
# shared UUID would merge dozens of distinct machines into one AssetRecord.
# Both the flag and the overwritten UUID are recorded because the override is
# destructive and otherwise unrecoverable.
# ---------------------------------------------------------------------------

def _vuln(dns_name, uuid, plugin_id="900"):
    return VulnRecord(
        plugin_id=plugin_id,
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc),
        plugin_name="Test",
        uuid=uuid,
        dns_name=dns_name,
    )


def test_cloned_vms_sharing_one_master_uuid_stay_separate_assets(repo):
    """The whole reason the rule exists. Without it both findings key on
    'master-image-uuid' and two distinct machines collapse into one asset."""
    repo.build_inventory([
        _vuln("shafvw01234.corp.local", "master-image-uuid"),
        _vuln("shafvw05678.corp.local", "master-image-uuid"),
    ])

    assert len(repo.assets) == 2
    assert set(repo.assets) == {"vw:shafvw01234.corp.local", "vw:shafvw05678.corp.local"}
    # Both retain the shared master UUID - that shared value is precisely the
    # evidence that the split was justified.
    assert all(a.tenable_reported_uuid == "master-image-uuid" for a in repo.assets.values())
    assert all(a.is_virtual for a in repo.assets.values())


def test_reported_uuid_is_recorded_on_the_finding_too(repo):
    """vuln.uuid is the value actually overwritten, so the finding has to carry
    its own record of what it was - an exported finding reading
    uuid='vw:host' with no provenance is unauditable."""
    repo.build_inventory([_vuln("shafvd0001.corp.local", "master-uuid")])

    asset = repo.assets["vw:shafvd0001.corp.local"]
    assert asset.vulnerabilities[0].uuid == "vw:shafvd0001.corp.local"
    assert asset.vulnerabilities[0].tenable_reported_uuid == "master-uuid"


def test_virtual_asset_counter_reflects_the_inventory(repo):
    repo.build_inventory([
        _vuln("shafvw01234.corp.local", "u1"),
        _vuln("physical01.corp.local", "u2"),
        _vuln("shafvd0007.corp.local", "u3"),
    ])

    assert repo.virtual_assets == 2
    assert len(repo.assets) == 3


def test_virtual_count_covers_the_inventory_not_just_the_latest_build(repo):
    """build_inventory() deliberately does NOT clear self.assets, so the count
    must be recomputed over the dict rather than incremented per creation -
    otherwise it describes only the last build while every other consumer
    (the export, ExecutionReport's per-asset pass) reports on the whole thing."""
    repo.build_inventory([_vuln("shafvw01234.corp.local", "u1")])
    assert repo.virtual_assets == 1

    repo.build_inventory([_vuln("shafvw09999.corp.local", "u2")])

    assert len(repo.assets) == 2
    assert repo.virtual_assets == 2


def test_dns_fallback_rung_records_no_reported_uuid(repo):
    """The dns:/netbios:/ip: rungs synthesize a key because Tenable reported NO
    uuid - nothing is overwritten, so there is nothing to record. Only the
    virtual rung destroys a populated value."""
    repo.build_inventory([_vuln("plainhost.corp.local", "")])

    asset = repo.assets["dns:plainhost.corp.local"]
    assert asset.is_virtual is False
    assert asset.tenable_reported_uuid == ""
    assert repo.virtual_assets == 0


def test_virtual_host_pattern_is_configurable():
    """The pattern moved to [quarantine].virtual_host_pattern so it can be
    retuned without a code change (the default is unanchored and can false-
    positive on names like 'srvd01')."""
    import re
    repo = AssetInventory(re.compile(r"^citrix-", re.IGNORECASE))

    repo.build_inventory([
        _vuln("citrix-pool01.corp.local", "master-uuid"),
        _vuln("shafvw01234.corp.local", "real-uuid"),  # default pattern would match
    ])

    assert repo.assets["vw:citrix-pool01.corp.local"].is_virtual is True
    # Not matched by THIS pattern, so it keeps its real Tenable UUID.
    assert "real-uuid" in repo.assets
    assert repo.assets["real-uuid"].is_virtual is False
    assert repo.virtual_assets == 1


def test_default_pattern_used_when_none_injected(repo):
    """AssetInventory() stays constructible standalone; omitting the pattern
    must not silently disable virtual-host detection, which would re-collapse
    every clone onto its master-image UUID."""
    repo.build_inventory([_vuln("shafvw01234.corp.local", "u1")])

    assert repo.assets["vw:shafvw01234.corp.local"].is_virtual is True
