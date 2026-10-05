import pytest
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from src.core.approval_store import ApprovalStore, Approval, APPROVABLE_PHASE
from src.core.state_file import QuarantineStateFile


def _approval(dns_name, plugin_id, severity="High", **kw):
    """An approval as promote_to_approvals() writes them.

    approved_phase is stamped by default because an approval without it is
    inert by design - it records that the signature was given against a finding
    that had actually reached Quarantine. Tests that care about the un-stamped
    (legacy) case pass approved_phase="" explicitly.
    """
    kw.setdefault("approved_phase", APPROVABLE_PHASE)
    kw.setdefault("approved_by", "test")
    kw.setdefault("approved_at", datetime.now(timezone.utc))
    return Approval(dns_name=dns_name, plugin_id=plugin_id, severity=severity, **kw)

class TestApprovalStore:
    @pytest.fixture
    def temp_file(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.json') as f:
            path = Path(f.name)
        path.unlink() # Fix: start from a non-existent path so QuarantineStateFile.load() sees a fresh store
        yield path
        if path.exists():
            path.unlink()

    @pytest.fixture
    def store(self, temp_file):
        return ApprovalStore(QuarantineStateFile(temp_file))

    def test_add_and_retrieve_approval(self, store):
        """Test adding an approval and checking it exists (key generation check)"""
        approval = _approval("WORKSTATION01", "123456", approved_by="admin")
        
        store.add_approval(approval)
        
        # Test case-insensitive lookup
        assert store.is_approved("WORKSTATION01", "123456")
        assert store.is_approved("workstation01", "123456")
        assert not store.is_approved("WORKSTATION01", "000000")

    def test_persistence(self, store, temp_file):
        """Test save and load capabilities"""
        approval = _approval("server01.corp", "999", severity="Critical", approved_by="admin")
        
        store.add_approval(approval)
        store.save()
        
        # Create new store from same file
        new_store = ApprovalStore(QuarantineStateFile(temp_file))
        new_store.load()
        
        assert new_store.is_approved("server01.corp", "999")
        
    def test_remove_all_for_host(self, store):
        """Test bulk removal of every approval for a host, regardless of plugin_id."""
        store.add_approval(_approval("host1.corp", "100", severity="Low"))
        store.add_approval(_approval("host1.corp", "200", severity="High"))
        store.add_approval(_approval("host2.corp", "100", severity="Low"))

        removed = store.remove_all_for_host("HOST1.corp")

        assert removed == 2
        assert not store.is_approved("host1.corp", "100")
        assert not store.is_approved("host1.corp", "200")
        assert store.is_approved("host2.corp", "100")  # untouched

    def test_remove_all_for_host_no_match(self, store):
        assert store.remove_all_for_host("nonexistent.corp") == 0

    def test_remove_all_for_host_matches_short_name_across_fqdn_formats(self, store):
        """A ghost host's release-time dns_name (resolved fresh from AD, or
        falling back to a bare short name) can be a different FQDN form than
        whatever Tenable reported when the approval was originally written -
        Tenable's dns_name format isn't consistent, even for the same host
        across scan runs. Purging must key on the short name, not an exact
        string match, or these approvals would be silently stranded forever."""
        store.add_approval(_approval("host1.old-tenable-suffix.corp", "100", severity="Low"))

        # Released this run under AD's DNSHostName, a different (but still
        # short-name-matching) FQDN form than the one it was approved under.
        removed = store.remove_all_for_host("host1.ad.corp.local")
        assert removed == 1
        assert not store.is_approved("host1.old-tenable-suffix.corp", "100")

    def test_remove_all_for_host_matches_bare_short_name_fallback(self, store):
        """Covers the AD-lookup-miss fallback in Pipeline Phase 6, where a
        ghost host's real_dns_name falls back to the bare short name with no
        domain suffix at all."""
        store.add_approval(_approval("ghost-pc.corp.local", "200", severity="High"))

        removed = store.remove_all_for_host("ghost-pc")
        assert removed == 1
        assert not store.is_approved("ghost-pc.corp.local", "200")

    def test_empty_load(self, store):
        """Test loading from non-existent file handles gracefully"""
        # Should not raise exception
        store.load() 
        assert len(store.approvals) == 0


class TestStateFileCorruption:
    """A failed READ of the merged state file is not an empty state file.

    save_section() is a read-modify-write over load()'s result, so degrading a
    corrupt/unreadable file to {} doesn't just lose the section being read - the
    next save writes {} plus one section and permanently deletes the other one.
    A single bad read would wipe every human approval, silently.
    """

    def test_load_raises_on_corrupt_file(self, tmp_path):
        path = tmp_path / "quarantine_state_CON.json"
        path.write_text("{ this is not valid json", encoding="utf-8")

        with pytest.raises(Exception):
            QuarantineStateFile(path).load()

    def test_load_returns_empty_when_file_absent(self, tmp_path):
        """The legitimate empty case - first run for a region - is unchanged."""
        assert QuarantineStateFile(tmp_path / "nope.json").load() == {}

    def test_corrupt_file_is_not_overwritten_with_a_half_document(self, tmp_path):
        """The failure mode this guards: saving the snapshot section over a
        state file whose approvals section couldn't be read."""
        path = tmp_path / "quarantine_state_CON.json"
        path.write_text('{"approvals": {"host1:1001": {}}, "snapshot": {} ', encoding="utf-8")  # truncated
        state_file = QuarantineStateFile(path)

        with pytest.raises(Exception):
            state_file.save_section("snapshot", {"pending_approval": []})

        # The original bytes are still on disk - nothing was clobbered
        assert '"approvals"' in path.read_text(encoding="utf-8")


class TestApprovalProvenance:
    """An approval must be traceable to a snapshot an authorizer actually saw.

    QUARANTINE is only reachable via an approval, so if every approval is
    provably granted against a finding that had already reached Quarantine, then
    no device can reach Quarantine without having been on the list. Recording
    that on the record itself - not merely guaranteeing it in the code path that
    writes it - is what makes the property auditable and survives a refactor.
    """

    @pytest.fixture
    def store(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.json') as f:
            path = Path(f.name)
        path.unlink()
        yield ApprovalStore(QuarantineStateFile(path))
        if path.exists():
            path.unlink()

    def test_approval_without_provenance_is_inert(self, store):
        """The day-8/day-15 hole: under the old rules a still-aging vuln could be
        pre-approved and then auto-quarantine the moment it crossed its
        threshold. Such a record carries no approved_phase and cannot authorize
        anything."""
        store.add_approval(_approval("host1", "100", approved_phase=""))

        assert store.is_approved("host1", "100") is False

    def test_approval_granted_at_wrong_phase_is_inert(self, store):
        store.add_approval(_approval("host1", "100", approved_phase="PreQuarantine"))

        assert store.is_approved("host1", "100") is False

    def test_legacy_state_file_loads_but_authorizes_nothing(self, store):
        """A file written before provenance existed migrates on read - the
        records are preserved for audit but none of them can quarantine."""
        store.state_file.save_section("approvals", {
            "host1.corp.com:100": {
                "plugin_id": "100", "approved_at": datetime.now(timezone.utc).isoformat(),
                "approved_by": "admin", "severity": "Critical",
            }
        })
        fresh = ApprovalStore(store.state_file)
        fresh.load()

        assert len(fresh.approvals) == 1
        assert fresh.is_approved("host1.corp.com", "100") is False


class TestApprovalKeyNormalization:
    """is_approved() matched the exact lowercased dns_name while
    remove_all_for_host() normalized via short_name(). Tenable's dns_name format
    is not stable for the same host across runs, so an approval silently stopped
    matching the moment the format drifted - the host then sat in
    pending_approval forever and no amount of re-approving would stick."""

    @pytest.fixture
    def store(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.json') as f:
            path = Path(f.name)
        path.unlink()
        yield ApprovalStore(QuarantineStateFile(path))
        if path.exists():
            path.unlink()

    @pytest.mark.parametrize("lookup", [
        "host1", "host1.corp.com", "HOST1.CORP.COM", "host1.other-suffix.local",
    ])
    def test_approval_matches_across_dns_name_formats(self, store, lookup):
        store.add_approval(_approval("host1.corp.com", "100"))

        assert store.is_approved(lookup, "100") is True

    def test_legacy_exact_fqdn_keys_are_rekeyed_on_load(self, store):
        store.state_file.save_section("approvals", {
            "host1.corp.com:100": {
                "dns_name": "host1.corp.com", "plugin_id": "100",
                "approved_at": datetime.now(timezone.utc).isoformat(),
                "approved_by": "admin", "severity": "Critical",
                "approved_phase": APPROVABLE_PHASE,
            }
        })
        fresh = ApprovalStore(store.state_file)
        fresh.load()

        assert fresh.is_approved("host1", "100") is True
        assert "host1:100" in fresh.approvals


class TestPruneStale:
    """An approval is a statement about the present: "quarantine this host for
    this specific overdue finding". Once that stops being true the record is not
    merely useless - it sits in the state file forever (nothing revisits a host
    once it is off every AD quarantine group) and silently re-arms if the plugin
    ever comes back."""

    @pytest.fixture
    def store(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix='.json') as f:
            path = Path(f.name)
        path.unlink()
        yield ApprovalStore(QuarantineStateFile(path))
        if path.exists():
            path.unlink()

    @staticmethod
    def _asset(dns_name, phases, in_scope=True):
        from src.models.asset_record import AssetRecord
        from src.models.vuln_record import VulnRecord
        from src.models.enums import Severity, LifecyclePhase as LP
        a = AssetRecord(uuid="u", ip_address="1.1.1.1", dns_name=dns_name,
                        netbios_name="", mac_address="")
        a.in_scope = in_scope
        for plugin_id, phase in phases.items():
            v = VulnRecord(plugin_id=plugin_id, severity=Severity.CRITICAL,
                           first_seen=datetime.now(timezone.utc), plugin_name="t")
            v.lifecycle_phase = phase
            a.vulnerabilities.append(v)
        return a

    def test_prunes_approval_whose_vuln_is_no_longer_overdue(self, store):
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("host1", "100"))
        asset = self._asset("host1", {"100": LP.COMPLIANT})

        assert store.prune_stale([asset]) == 1
        assert store.approvals == {}

    def test_keeps_approval_still_backed_by_an_overdue_vuln(self, store):
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("host1", "100"))
        asset = self._asset("host1", {"100": LP.QUARANTINE})

        assert store.prune_stale([asset]) == 0
        assert store.is_approved("host1", "100") is True

    def test_keeps_safety_capped_approval(self, store):
        """X1 revokes is_q_eligible transiently, as a property of how many hosts
        share a plugin this run - not a judgement that the finding stopped being
        overdue. Pruning on it would force pointless re-approval once the cap
        lifted, so the prune keys on lifecycle_phase alone."""
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("host1", "100"))
        asset = self._asset("host1", {"100": LP.QUARANTINE})
        asset.vulnerabilities[0].is_q_eligible = False  # capped

        assert store.prune_stale([asset]) == 0
        assert store.is_approved("host1", "100") is True

    def test_prunes_everything_for_an_out_of_scope_host(self, store):
        """A gated host has no AD object to act on, so its approvals can never be
        used and the release GC (which fires on a successful AD removal) will
        never reach them."""
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("core-switch01", "100"))
        asset = self._asset("core-switch01", {"100": LP.QUARANTINE}, in_scope=False)

        assert store.prune_stale([asset]) == 1

    def test_prunes_unprovenanced_records(self, store):
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("host1", "100", approved_phase=""))
        asset = self._asset("host1", {"100": LP.QUARANTINE})

        assert store.prune_stale([asset]) == 1

    def test_leaves_hosts_absent_from_this_run_alone(self, store):
        """Their cleanup belongs to Phase 6's release GC, which is deliberately
        gated on a SUCCESSFUL AD removal. Duplicating that trigger here with a
        weaker gate would strip approvals from a host still sitting in a
        Quarantine group because it was offline."""
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("ghost-host", "100"))
        other = self._asset("host1", {"100": LP.QUARANTINE})

        assert store.prune_stale([other]) == 0
        assert store.is_approved("ghost-host", "100") is True

    def test_matches_across_dns_name_formats(self, store):
        from src.models.enums import LifecyclePhase as LP
        store.add_approval(_approval("host1.corp.com", "100"))
        asset = self._asset("HOST1.other.local", {"100": LP.COMPLIANT})

        assert store.prune_stale([asset]) == 1
