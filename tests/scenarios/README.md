# Stuck-release scenario suite

End-to-end proof, in a sandbox, of why hosts are not released from quarantine, and
of whether each fix works. The REAL pipeline runs; only the two outside systems are fake:

* **Active Directory**, replaced one layer down at the Windows COM calls
  (`fake_ad_com.py`), so `ADService`, the LDAP executor, the group service and (on the hardened
  branch) the domain-controller selector all run unmodified. Several DCs, per-DC group
  membership that replicates only on demand, nested groups, and the 0x80072035 / 0x80071392
  answers of a real DC.
* **Tenable.sc**, replaced at the pyTenable boundary (`fake_tenable.py`), so `TenableService`
  runs unmodified, including its repository filter and paging.

Run (not part of the default `pytest`, because on the production base most of it is red on purpose; `pytest tests/scenarios` without `-m scenario` silently deselects everything):

    python3 -m pytest tests/scenarios -m scenario -p no:cacheprovider -rA --tb=short

Tests named `control` must pass everywhere: they show the fake is not rigged and that a fix has
not turned every failure into a success.

| Scenario | Failure it reproduces |
|---|---|
| lagging DC / one DC per run | roster read on one DC, remove sent to another: 0x80072035, host stays |
| remove of a member already gone | treated as a failed run instead of the success it is; approvals kept |
| nested membership (control) | must stay a failure, and must not purge approvals |
| server filed in the workstation group, host in both groups | remove aimed by host type, not by where it is |
| offline host in Quarantine and Pre-Quarantine | approval purged though the host is still quarantined |
| re-imaged host (old agent id) | frozen findings of a retired agent keep the host quarantined |
| two live agents (control) | an overdue finding on a live agent must still hold the host |
| repositories 2 and 9 | both must be read; a silent one must stop the run before any AD change |

## What this does and does not prove

* The suite shows the code cannot cope with the modelled conditions, not that they are the cause in
  production. The cause is confirmed (or not) by `0x80072035` in production's audit and log lines.
* The modelled DC lag outlasts a run. Real replication may heal within minutes.
* The hand edit on production's repository filter is not reproduced (it is not in the repository).
  On the base, "2,9" in `repository_id` is sent as one id, which the fake refuses like Security Center
  would; so the two repository scenarios are red there because the base cannot read two repositories
  at all, not because of the hand edit's shape.
* `harness.py` adapts to the code under test (`region=` for `ADService`, `repository_ids`), so the
  same file runs on the base and on the hardened branch.
