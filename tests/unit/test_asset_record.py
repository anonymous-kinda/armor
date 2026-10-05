import time
from datetime import datetime, timezone
from src.models.asset_record import AssetRecord
from src.models.vuln_record import VulnRecord
from src.models.enums import Severity


def _asset_from(vuln: VulnRecord) -> AssetRecord:
    """Seed an AssetRecord from one vulnerability, the way AssetInventory does."""
    asset = AssetRecord(
        uuid=vuln.uuid,
        ip_address=vuln.ip_address,
        dns_name=vuln.dns_name,
        netbios_name=vuln.netbios_name,
        mac_address=vuln.mac_address,
        tenable_operating_system=vuln.operating_system or "",
    )
    asset.add_vulnerability(vuln)
    return asset

def test_asset_creation_from_vuln(sample_vuln_data):
    """Test creating an asset from a seeding vulnerability"""
    raw_data = sample_vuln_data[0]
    vuln = VulnRecord.from_dict(raw_data)
    
    asset = _asset_from(vuln)
    
    assert asset.uuid == vuln.uuid
    assert asset.ip_address == vuln.ip_address
    assert asset.dns_name == vuln.dns_name
    assert len(asset.vulnerabilities) == 1
    assert vuln.plugin_id in asset.plugin_ids

def test_add_multiple_vulns(sample_vuln_data):
    """Test adding multiple vulnerabilities to an asset"""
    raw_data_1 = sample_vuln_data[0]
    
    # Create a second fake vuln for the same asset
    raw_data_2 = raw_data_1.copy()
    raw_data_2['pluginID'] = '999999'
    raw_data_2['pluginName'] = 'Another Vuln'
    
    vuln1 = VulnRecord.from_dict(raw_data_1)
    vuln2 = VulnRecord.from_dict(raw_data_2)
    
    asset = _asset_from(vuln1)
    asset.add_vulnerability(vuln2)
    
    assert len(asset.vulnerabilities) == 2
    assert "269904" in asset.plugin_ids
    assert "999999" in asset.plugin_ids

def test_duplicate_vuln_prevention(sample_vuln_data):
    """Test that adding the same vuln object/key twice works safely"""
    raw_data = sample_vuln_data[0]
    vuln = VulnRecord.from_dict(raw_data)
    
    asset = _asset_from(vuln)
    asset.add_vulnerability(vuln) # Try adding again

    assert len(asset.vulnerabilities) == 1


def _make_vuln(uuid, plugin_id):
    return VulnRecord(
        plugin_id=plugin_id,
        severity=Severity.CRITICAL,
        first_seen=datetime.now(timezone.utc),
        plugin_name="Test",
        uuid=uuid,
    )


def test_add_vulnerability_scales_linearly_not_quadratically():
    """add_vulnerability's duplicate check must be O(1) amortized (a key set),
    not O(n) per call (rebuilding [v.key for v in self.vulnerabilities] on
    every add) - the latter makes ingesting a single heavily-vulnerable host
    (thousands of findings) O(n^2), a real contributor to multi-hour Phase 1
    "Build Inventory" runs on production-sized Tenable scans."""
    asset = AssetRecord(uuid="host-1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")

    n = 10000
    start = time.perf_counter()
    for i in range(n):
        asset.add_vulnerability(_make_vuln("host-1", str(i)))
    elapsed = time.perf_counter() - start

    assert len(asset.vulnerabilities) == n
    # Measured on this codebase: the O(n) key-set implementation does 10k adds
    # in well under a second; the old O(n^2) list-rebuild implementation takes
    # ~5s at this n (and ~10s at 14k) - this threshold cleanly separates the
    # two without being flaky on slow CI hardware.
    assert elapsed < 2.0, f"add_vulnerability took {elapsed:.2f}s for {n} adds - looks quadratic again"


def test_add_vulnerability_dedup_still_correct_after_many_adds():
    """Duplicate prevention must still work correctly once the dedup check is
    backed by a key set instead of a linear scan - re-adding an existing key
    (even after many other distinct vulns were added) must not duplicate it."""
    asset = AssetRecord(uuid="host-1", ip_address="1.2.3.4", dns_name="host1", netbios_name="", mac_address="")

    first = _make_vuln("host-1", "0")
    asset.add_vulnerability(first)
    for i in range(1, 500):
        asset.add_vulnerability(_make_vuln("host-1", str(i)))

    # Re-add the very first vuln (same uuid:plugin_id key) - must be a no-op.
    asset.add_vulnerability(_make_vuln("host-1", "0"))

    assert len(asset.vulnerabilities) == 500
    assert sum(1 for v in asset.vulnerabilities if v.key == "host-1:0") == 1


class TestAdJoinKeyNormalization:
    """`name` is the join key QuarantineReconciler matches against AD group
    membership, so it must be lowercased and domain-suffix-stripped.

    This is the other half of the fix that added
    test_ad_member_name_case_does_not_produce_a_redundant_add to
    test_reconciler.py. That pair guards reconciler._short_name(), which
    normalizes the *AD* side. Nothing guarded this side - dropping .lower() here
    reproduces exactly the same defect (a mixed-case host never string-matches
    its target entry, so the set diff re-issues an ADD for a host already in the
    group, or a REMOVE for one already gone) and passed the entire suite
    silently, because no other test builds an AssetRecord with a mixed-case
    dns_name.
    """

    def test_name_is_lowercased(self):
        asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="WebServer01",
                            netbios_name="", mac_address="")
        assert asset.name == "webserver01"

    def test_name_strips_domain_suffix(self):
        asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="WebServer01.CORP.example.com",
                            netbios_name="", mac_address="")
        assert asset.name == "webserver01"

    def test_explicit_name_is_respected(self):
        """__post_init__ only derives `name` when one wasn't supplied."""
        asset = AssetRecord(uuid="u1", ip_address="1.2.3.4", dns_name="WebServer01",
                            netbios_name="", mac_address="", name="preset")
        assert asset.name == "preset"

    def test_matches_what_the_reconciler_derives(self):
        """The two halves of the join key must agree on every input, or the set
        diff in QuarantineReconciler.reconcile silently stops matching."""
        from src.core.reconciler import _short_name

        for raw in ["WebServer01", "webserver01", "WEBSERVER01.corp.example.com",
                    "Mixed-Case_Host.sub.corp.example.com", "host1"]:
            asset = AssetRecord(uuid="u", ip_address="1.2.3.4", dns_name=raw,
                                netbios_name="", mac_address="")
            assert asset.name == _short_name(raw), f"join key mismatch for {raw!r}"


def _asset(os_string: str) -> AssetRecord:
    a = AssetRecord(uuid="u1", ip_address="1.1.1.1", dns_name="h1.corp",
                    netbios_name="", mac_address="")
    a.ad_operating_system = os_string
    return a


def test_classify_type_unknown_when_os_missing():
    """A blank AD operatingSystem is UNKNOWN, not workstation.

    AD leaves the attribute empty on never-joined/pre-staged computer accounts,
    cluster name objects and Samba-joined appliances. Defaulting those to
    workstation made them eligible for the Windows workstation Quarantine group.
    """
    for blank in ("", None):
        asset = _asset(blank)
        asset.classify_type()
        assert asset.is_server is False
        assert asset.is_workstation is False, f"blank OS {blank!r} must not classify as workstation"


def test_classify_type_still_splits_server_and_workstation():
    """Regression guard: a real OS string classifies exactly as before."""
    server = _asset("Windows Server 2019 Standard")
    server.classify_type()
    assert server.is_server is True and server.is_workstation is False

    workstation = _asset("Windows 10 Enterprise")
    workstation.classify_type()
    assert workstation.is_workstation is True and workstation.is_server is False


def test_classify_type_non_windows_os_is_unknown_not_workstation():
    """A non-empty but non-Windows OS string is UNKNOWN, not workstation.

    Any non-empty OS used to fall through to Workstation, so every
    realm/Samba-joined Linux box or network appliance that AD had an
    operatingSystem string for ("Ubuntu 22.04.3 LTS", "Cisco IOS", "VMware
    ESXi 7.0.3", "Mac OS X") was counted (and exported) as a Windows
    workstation, inflating workstation totals for hosts A1's SCOPE GATE
    already excludes from any AD action.
    """
    for os_string in (
        "Ubuntu 22.04.3 LTS",
        "Cisco IOS",
        "VMware ESXi 7.0.3",
        "Mac OS X 14.5",
        "Red Hat Enterprise Linux Server 8.9",  # legacy 'red hat' -> Server special case, also gone
    ):
        asset = _asset(os_string)
        asset.classify_type()
        assert asset.is_server is False, f"{os_string!r} must not classify as server"
        assert asset.is_workstation is False, f"{os_string!r} must not classify as workstation"


def test_classify_type_requires_windows_substring_for_server_too():
    """The Server/Workstation split only applies within the Windows
    namespace - a 'server'-like non-Windows string still isn't a Server."""
    asset = _asset("FileServer Appliance OS 3.1")
    asset.classify_type()
    assert asset.is_server is False
    assert asset.is_workstation is False


def test_evaluate_vip_status_records_vip_reason():
    """vip_reason must survive EligibilityEngine.evaluate_asset()'s reset of
    exemption_reason, so a VIP host that never reaches the A3 downgrade still
    records WHICH VIP group matched."""
    asset = _asset("Windows 10 Enterprise")
    asset.ad_member_of = ["Executives"]

    assert asset.evaluate_vip_status(["Executives"]) is True
    assert asset.vip_reason == "VIP GROUP: Executives"
    assert asset.exemption_reason == "VIP GROUP: Executives"

    # What evaluate_asset() does on every call: only exemption_reason is cleared.
    asset.exemption_reason = ""
    assert asset.vip_reason == "VIP GROUP: Executives"


def test_classify_type_ignores_tenable_operating_system():
    """tenable_operating_system is diagnostic only. AD's ad_operating_system
    stays the sole authority for classification, even when Tenable's own
    fingerprint disagrees - matching legacy PowerShell (AssetRecord.ps1
    classified off ADOperatingSystem only)."""
    asset = AssetRecord(uuid="u1", ip_address="1.1.1.1", dns_name="h1.corp",
                        netbios_name="", mac_address="")
    asset.ad_operating_system = ""  # AD says nothing (Unknown OS gate case)
    asset.tenable_operating_system = "Microsoft Windows 11 Enterprise Build 22631"

    asset.classify_type()

    assert asset.is_server is False
    assert asset.is_workstation is False, "a populated Tenable OS must not rescue classification"
