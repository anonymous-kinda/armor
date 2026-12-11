# ARMOR automatic approvals and refactor plan

> **Source:** exported from the Claude Doc [ARMOR automatic approvals and refactor plan](https://claude.ai/artifact/JEB8n5CvPMdB7sFq32Dbr8) on 2026-12-11. The Doc is the live version; this copy is for reference from the repo and may drift.

Dec 11, 2026 · @Yoon

Replace the one-shot `approve_pending` flag with a scheduled promotion controlled by one setting, `[approval].interval_days` (7 today, 1 later). The pipeline already has the hard part: `SnapshotManager.promote_to_approvals` does the mass approval, and Phase 0 already runs it. What changes is the trigger. Instead of a human flipping a flag in `settings.toml` (synced through the GUI and SharePoint), each run checks the date of its last promotion in the region's state file and promotes when the interval has passed.

That change deletes more than it adds: the pipeline stops writing its own config file, the GUI's authorization tab goes away, and the stale-flag bug from the earlier SharePoint thread disappears with it.

Two things must come with it, because they were previously covered by a human looking at the list:

- **A size brake on promotion.** If the pending list is unusually large, hold the promotion and fail the run loudly instead of approving it.
- **A fix to the MaxSysQ cap** ("Maxis queue" is the `MaxSysQ` / `max_systems_per_plugin` cap, stage `X1`). It is all-or-nothing today, so crossing the threshold in either direction moves hundreds of hosts in one run. Today an approver can catch that. With automatic approvals nobody will.

The refactor audit found three oversized methods (`Pipeline.execute` at 599 lines, `SnapshotManager.generate_snapshot` at 420, `EligibilityEngine.evaluate_asset` at 259) and one structural cause of most of the confusion: the engine's verdict is spread across about a dozen mutable fields on `AssetRecord` that several readers reinterpret. A ranked list and a PR order are below.

## Automatic approvals

### How approval works today

1. Each run writes a snapshot of hosts whose overdue findings need a signature (`pending_approval` in `data/quarantine_state_<region>.json`).
2. An approver opens `ARMOR-III_Config_GUI.ps1`, ticks `approve_pending` for a region, and saves. The GUI writes `settings.toml` locally and uploads it to SharePoint.
3. On the server, the copy is pulled back from SharePoint (the MD5 compare-and-overwrite step you described is **not in this repo**; I assume it is a separate scheduled script on the ARMOR host).
4. The next run's Phase 0 (`src/core/pipeline.py:305`) sees the flag, rewrites `settings.toml` to clear it (`ConfigProvider.reset_approval_flag`, `src/config/provider.py:313`), then promotes every `pending_approval` item into the approval store.

The flag is a single-use switch stored in a file that three parties write: the GUI, the sync job, and the pipeline. That is the source of the stale-flag bug found in the earlier SharePoint thread.

### Proposed config

```toml
[approval]
# "scheduled" promotes pending_approval automatically every interval_days.
# "off" never promotes; nothing new reaches Quarantine (the kill switch).
mode = "scheduled"
# 7 = weekly, 1 = daily. Counted in UTC calendar days since the last promotion.
interval_days = 7
# Brake: hold the promotion and fail the run if more hosts than this are pending.
max_hosts_per_promotion = 150
```

Optional per-region override, e.g. `[approval.CON] interval_days = 1`, so one region can go daily first. Moving from weekly to daily is a one-number edit.

### How a run decides it is due

- Store `last_promoted_at` and `last_promoted_snapshot` in a new `approval_schedule` section of the region's state file, through the existing `QuarantineStateFile` helper. The pipeline never writes `settings.toml` again.
- Due when `today_utc - last_promoted_date >= interval_days`. Calendar days, not hours, so a task that runs at 06:00 one day and 06:07 the next does not slip a week.
- First run with no record: due. Write the record **before** promoting, same fail-closed order Phase 0 uses today, so a crash cannot promote twice.
- The interval only works if the task runs at least that often. Daily approval needs a daily scheduled task.

### What it approves

Unchanged: the previous run's `pending_approval` list, through `promote_to_approvals`. Keeping the one-run lag means every quarantined host was on a published list at least once before it was quarantined, so the snapshot stays a real record of what was about to happen. Change `approved_by` from `Configuration_Auto_Approve` to `Scheduled_Auto_Approve` and add `interval_days` to the audit line so the audit trail shows which rule approved it.

### Alternative: grace window instead of batch

Instead of approving everything on a weekly beat, approve each (host, plugin) once it has sat in `pending_approval` for N days (`grace_days = 7`, later `1`). Each host gets exactly N days of visibility; under the weekly batch, a host listed the day after a promotion waits 13 days and one listed the day before waits 1. It needs a `first_listed_at` per item in the snapshot, which `generate_snapshot` does not keep today. Batch is closer to what you described and smaller to build; grace window is fairer. At `1` the two behave the same.

### What gets deleted

| Item | Where |
| --- | --- |
| `[authorization.*] approve_pending` | `src/config/settings.toml` |
| `should_approve_pending`, `reset_approval_flag` (regex splice + rewrite of `settings.toml`) | `src/config/provider.py:308-366` |
| Flag-reset branch of Phase 0 | `src/core/pipeline.py:303-340` |
| Authorization tab, `approve_pending` read/write, the flag's SharePoint round trip | `ARMOR-III_Config_GUI.ps1` (around lines 893, 1089, 1486) |
| External MD5 sync job for approvals | outside this repo |
| Flag-reset checks | `utils/verify_audit_trail.py:459-470`, `tools/check_workflow.py:233`, `utils/selftest.py:74` |
| Approval steps in the runbook | `docs/operations.md:322`, `CLAUDE.md`, `docs/workflow*.md` |

The GUI and SharePoint sync still carry thresholds, exemptions and the ETP CSV. If you also want those off SharePoint, that is the earlier thread's plan and can be done separately.

## Safety brakes once no human signs

The current safety design assumes a person reads the list before approving. `CLAUDE.md` says the circuit breaker was disabled *because* Quarantine now needs a human approval. Automatic approval removes that premise, so the brakes need revisiting.

| Brake | What it does | Recommendation |
| --- | --- | --- |
| Promotion size cap (`max_hosts_per_promotion`) | Skips the promotion, logs ERROR, degrades the run (exit 1) when the pending list is larger than the cap. Nothing already approved is affected. | Add. This is the dormant `CircuitBreaker` repurposed for the one step that lost its human. Holding approvals is the fail-safe direction: hosts stay visible in Pre-Quarantine. |
| Kill switch (`mode = "off"`) | Stops new approvals; existing ones still apply. | Add. One-line edit to stop the system. |
| ETP exemptions and `plugins_never_q` | Per-host and per-plugin opt-outs. | Keep. These become the only way for a person to stop a specific host. |
| MaxSysQ per-plugin cap (`X1`) | Limits how many hosts one plugin can quarantine. | Keep, but fix the cliff (next section). |
| Final Quarantine guard (`_commit_phase`) | Demotes any Quarantine that breaks an invariant. | Keep as is. |

With automatic approvals the snapshot is no longer a question, it is a notice. Worth keeping it exactly as it is, and pointing whoever used to approve at the `pending_approval` count in the run summary so they can still see what is about to happen.

## The MaxSysQ cap

"Maxis queue" is `MaxSysQ`: the per-plugin mass-action cap, `[quarantine].max_systems_per_plugin = 300`, stage `X1`, implemented in `EligibilityEngine.apply_safety_thresholds` (`src/core/eligibility_engine.py:985`). If one plugin makes 300 or more findings Quarantine-eligible in a run, every one of them loses eligibility for that run and its hosts are held at Pre-Quarantine.

### Why it is hard to follow

1. **It is a cliff, and it moves hosts in both directions.** At 299 hosts, all 299 can be quarantined. At 300, none can, and hosts already quarantined for that plugin are released, because a capped finding no longer counts toward Quarantine and the reconciler diffs against the AD group. When remediation brings the count back to 299, all of them go back into Quarantine in one run, since their approvals survive (`prune_stale` keys on phase, not eligibility). The step back down is exactly the mass action the cap exists to stop.
2. **It counts hosts ARMOR cannot act on.** `is_q_eligible` is set per finding before the scope gate, and the cap loops over every asset (`src/core/pipeline.py`, Phase 3.1). Linux boxes, hosts not in AD, OU-excluded and VIP hosts, and duplicate Tenable records all count toward 300. A plugin on 250 Linux servers and 60 Windows hosts caps the 60 Windows hosts.
3. **One number for every region**, whatever its size.
4. **It borrows a field it does not fit.** The cap is plugin-scoped but is stored in `exemption_categories`, which every other reader treats as host-wide. Three readers have to filter it back out (`_commit_phase`, snapshot routing, `q_eligible_blocked_counts`), and the two-pass `evaluate_asset` exists only to apply it.
5. **Five names for one thing:** MaxSysQ, X1, Max Systems Per Plugin, Mass-Action Safety Cap, `max_sys_q_overrides`.

### Redesign options

| Option | Change | Fixes | Trade-off |
| --- | --- | --- | --- |
| A. Clean up only | Count in-scope hosts only; store the result in its own `capped_plugins` field instead of `exemption_categories`; one name everywhere. | 2, 4, 5 | The cliff stays. Smallest change, mostly deletions. |
| B. Hold, don't release | A, plus: a cap never removes a host that is already in the Quarantine group. | 1 (upward) | Stepping back below the cap still quarantines everything at once. |
| C. Throttle new quarantines (recommended) | A, plus: at most N new Quarantine adds per plugin per run, most overdue first. Hosts already quarantined stay. Held hosts go to Pre-Quarantine and are reported as throttled. Applied to the reconciler's add list, so the engine evaluates once and the second pass goes away. | 1, 2, 4, 5 | A big plugin rolls out over several runs instead of never or all at once. If the cap's job is to catch a bad plugin or scanner glitch, throttling still quarantines N false positives per run, so pair it with a hard stop (no adds for that plugin, run fails) above a share of the region's in-scope hosts, e.g. 20%. |
| D. Hysteresis | Trip at 300, clear at e.g. 250, sticky in state. | Flapping near the threshold | Still a cliff; adds persisted state to a stateless design. |

The choice depends on what the cap is for: stopping a *bad plugin* (keep a hard stop) or pacing a *real but widespread* finding (throttle). C with a hard stop covers both.

## Refactor audit

Most of the difficulty comes from one pattern: the engine records its verdict by mutating about a dozen fields on `AssetRecord` (48 fields in total), resets them on each of two passes, and then the snapshot, the report and the SQUIRE export each reinterpret them. The comments then explain the history of each reinterpretation. Ranked by value for effort:

| # | Refactor | Where | Value | Risk |
| --- | --- | --- | --- | --- |
| 1 | Split `Pipeline.execute` (599 lines) into one method per phase. Each `with phase(...)` block becomes `_phase0_approve()`, `_phase1_inventory()` and so on. | `src/core/pipeline.py` | High: the approval change lands here anyway | Low, mechanical |
| 2 | Split `evaluate_asset` (259 lines) into scope gate, aggregate, protective, cap steps. With MaxSysQ option C the cap step and the second pass disappear. | `src/core/eligibility_engine.py` | High | Medium |
| 3 | Return an immutable `AssetDecision` (phase, reason, drivers, categories, scope) from the engine instead of resetting and mutating flags. Flatten it into the same export field names so Elastic does not change. | engine, `asset_record.py`, snapshot, reporting | Highest long term: removes the reset block and most cross-reader filters | Medium-high |
| 4 | Split `generate_snapshot` (420 lines) into bucket routing, record building and counts. | `src/core/snapshot_manager.py` | Medium | Low |
| 5 | Move change history out of comments. About a quarter of `eligibility_engine.py` (242 of 1,032 lines) is comments, much of it "this used to...". Keep invariants, move history to commit messages and `CLAUDE.md`. | `src/core/` | Medium for readability | None |
| 6 | Group `ExecutionReport`'s counters (`__init__` is 177 lines) into a few small dataclasses: inputs, phases, actions. | `src/core/reporting.py` | Medium | Low |
| 7 | Delete dead code: `LifecyclePhase.POAM`, `RESOLVED` and `ERROR` are never assigned (only ranked in `pipeline.py:47`); `CircuitBreaker` is dormant unless revived as the promotion brake; the unread `max`/`poam` threshold fields can go once the GUI stops validating them. | `enums.py`, `circuit_breaker.py`, `settings.toml` | Low-medium | Low |
| 8 | Later: if approvals stay fully automatic, the approval store, its provenance fields and `prune_stale` become a derivable fact ("listed for N days"). Decide after running daily for a while. | `approval_store.py` | High simplification | High, not reversible to manual |

One standing cost: `utils/decision_oracle.py` re-implements the rules on purpose, so every rule change (the approval schedule, any MaxSysQ option) also needs an oracle change and a new `utils/selftest.py` scenario, or verification reports false failures.

## Sequencing

Small PRs, each behaviour-preserving except where noted, so the oracle and `selftest.py` can confirm each step:

1. **Split `Pipeline.execute` into phase methods.** No behaviour change.
2. **Scheduled approvals.** `[approval]` config, `approval_schedule` state section, promotion size brake, kill switch; delete `approve_pending` and `reset_approval_flag`; update GUI, `utils/`, docs. Ship with `interval_days = 7`.
3. **MaxSysQ cleanup (option A).** In-scope counting, own field, one name. Behaviour change: fewer hosts count toward the cap.
4. **MaxSysQ throttle (option C) plus hard stop**, if you pick it. Removes the second evaluation pass.
5. **Split `evaluate_asset` and `generate_snapshot`; trim history comments; delete dead enum values.**
6. **`AssetDecision` result object**, once 1 to 5 have settled.
7. Switch to `interval_days = 1`: a config edit, plus a daily scheduled task if it is weekly today.

Steps 2 and 3 are the ones to land before going daily; the rest can follow at any pace.

## Open questions

- Where does the MD5 compare-and-overwrite sync live? It is not in this repo, so it needs retiring separately.
- How often does each region's scheduled task run today? Daily approval needs daily runs.
- What is MaxSysQ meant to catch: a bad plugin or scanner glitch (hard stop), or a real but widespread finding (throttle)?
- Batch on a weekly beat, or a per-host grace window?
- Is a reasonable `max_hosts_per_promotion` known from recent `pending_approval` counts per region?
