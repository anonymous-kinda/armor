# Phase 1 hardening: what changes for an operator

This is everything on `phase1/prod-hardening` that is not on `main`, written for whoever deploys
and runs ARMOR. The details are in [operations.md](operations.md) and [CLAUDE.md](../CLAUDE.md).

## Changes to how a run behaves

| Change | What you will see | PR |
|---|---|---|
| **Several Tenable repositories per region.** `repository_id` takes `"2"` or `"2, 9"`. They are fetched in one query. | A log line `Records fetched per repository`. The run **stops** if a configured repository returns no usable finding, because its hosts would otherwise look remediated and be released. (If no finding names its repository at all, the check cannot run: it warns and continues.) | #2 |
| **One domain controller per run.** Every AD read and write goes to one DC, chosen at the first AD call. Optional `[regions.<R>].domain_controllers` lists DCs in priority order. Empty means pick one automatically; if that DC is read-only or unusable, the run falls back to the old behaviour (any DC) with a WARNING. | A `Domain Controller:` line in the report. The run stops with `NoUsableDomainControllerError` if none of the listed DCs answers, is writable and is in the right domain. | #5 |
| **Verified removes.** A remove that AD refuses with "not a member" is checked again on that DC. | Verified absent counts as released (`Already Absent (verified)`). Still a member, a different object of the same name, or **membership only through a nested group** is a failure and the run exits 1. A nested-only member now fails on every run until the nesting is fixed in AD. | #5 |
| **Removes follow the actual group.** A host is removed from each group of the tier that really holds it, not from the group its type implies. | A server filed in the workstation group (or a host in both groups) is now released instead of failing with `0x80072035` every run. A WARNING names a host that is in both groups of one tier. | #4 |
| **Approvals are kept until the whole release completes.** | A host whose Pre-Quarantine removal succeeded but whose Quarantine removal was skipped as offline keeps its approvals. | #4 |
| **Ghost hosts are looked up by their group-roster name.** | Fewer "not found" lookups for hosts that left Tenable. | #10 |
| **Re-imaged machines (report only).** New setting `[quarantine].supersede_stale_agents`, shipped `false`. | Nothing changes in AD. The export lists old agent identities on the current one's `would_supersede_identities`, and the report shows `Would Supersede (setting off, nothing removed): N identities (M findings)`. Set it to `true` only after reading that list for a few runs. | #3 |

## New read-only tools

| Tool | Use it for | PR |
|---|---|---|
| `utils/release_blockers.py` | After `preview_run.py`, the reason each grouped host would or would not be released. | #7 |
| `utils/fake_group_run.py`, `utils/seed_fake_groups.ps1`, [fake_group_test_run.md](fake_group_test_run.md) | A full run against four fake AD groups, before touching the real ones. `run` refuses to start when a fake group is ambiguous in AD, nested in another group, or cannot be checked (so it only runs on Windows with pywin32). | #6 |
| `utils/ise_compare.py` | Compare ARMOR's groups with ISE, using GET requests only. | #9 |
| `tests/scenarios/` | The stuck-release cases, run against a fake AD and a fake Tenable. Run with `pytest -m scenario`. | #8 |

`preview_run.py` now refuses to start if any output path is outside its sandbox (#7).

## Settings to check before deploying

- `repository_id`: one id or several, separated by commas. A repeated id or a non-number stops that region. The Config GUI checks this before saving.
- `domain_controllers`: optional. If you set it, list writable DCs in the region's domain, as FQDNs.
- `supersede_stale_agents`: leave `false` for now. It must be a real `true` or `false`, not in quotes.

## Verification

`python utils/selftest.py` must print **31/31** (it was 21/21). The ten new cases are for re-imaged
machines: three planted defects with supersession off, and the same run with supersession on, which must
really remove the stale identity, verify clean in all five tools and catch a superseded identity that is still exported. `verify_state_consistency.py` now checks the supersession lists against the export.
