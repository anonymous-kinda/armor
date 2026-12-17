# ARMOR-III Architecture Document

> **Role of this document**: **how the system is built.** Design principles, the shape of the
> pipeline, the structures on disk, and the performance characteristics. Written for an engineer
> who is about to change the code.
>
> It is deliberately not the other docs. [`requirements.md`](requirements.md) says what it *must
> do*; [`operations.md`](operations.md) says what to do when it *breaks*; [`guide.md`](guide.md)
> defines every *field*; [`../README.md`](../README.md) explains why it can be *trusted*. For the
> reasoning behind individual decisions in more depth than fits here, see
> [`../CLAUDE.md`](../CLAUDE.md).
>
> **Version**: 3.0 · **Last Updated**: 2026-09-15

---

## Design Principles

1. **Stateless Core** — Each run rebuilds its view of the world from Tenable and Active Directory; there is no attempt to reconcile against a remembered prior state.
2. **Active Directory Is Ground Truth** — Whether a host is currently quarantined is answered by querying AD group membership directly, never by trusting a cached flag from a previous run.
3. **Minimal, Immediate Persistence** — The only state that must survive across runs is human approvals and the review snapshot, and every mutation to either is written to disk the instant it happens (no "batch until end of run" step).
4. **Approvals as Gatekeeper** — Approval state controls whether an eligible host actually gets quarantined; releasing a host removes its approvals so a recurring vulnerability needs fresh sign-off.
5. **Fail-safe** — Ambiguity always resolves toward less action. The mass-action safety cap (`EligibilityEngine.apply_safety_thresholds`) holds every affected host at Pre-Quarantine when a single plugin would quarantine too many at once; **Quarantine** releases require an online (ICMP) check so a system that's merely powered off is never assumed remediated. (Pre-Quarantine releases are deliberately *not* online-gated — releasing from the lesser tier while unreachable costs nothing.)
6. **Single Responsibility Per Process** — One process handles exactly one region, start to finish. Covering all regions means running the process four times, not building fan-out/parallelism into the pipeline itself.
7. **Windows-Only, On Purpose** — The system runs exclusively on Windows (pywin32/ADSI for AD, DPAPI for secrets). There is no cross-platform runtime logic to maintain; the only concession to non-Windows machines is that two modules catch `ImportError` at import time so the test suite can still run and mock them elsewhere.

---

## Technology Stack

| Component | Choice | Rationale |
|-----------|--------|-----------|
| **Language** | Python 3.11+ | Modern features, performance, type hints |
| **AD Access** | `pywin32` (ADSI) | Native Windows APIs, automatic gMSA authentication |
| **Tenable Access** | pyTenable | Official Python SDK for Tenable.sc |
| **Config** | `tomllib` (standard library) | Portable, human-editable configuration |
| **Secrets** | `cryptography` (Fernet) + `pywin32` (DPAPI) | Two-layer credential protection (`secure_manager.py`) |
| **Core logic** | `src/core` | Pure business logic, no external I/O |
| **Services** | `src/services` | The only I/O boundary — Tenable and AD adapters |
| **Persistence** | JSON (approvals + snapshot), JSONL (audit) | Minimal state, append-only history |
| **Export** | JSON | Full snapshot per region for Elastic/SIEM |
| **Testing** | pytest | Fixture-based, mocks the I/O boundary so `core/` needs no live Tenable/AD |
| **Scheduling** | External (Task Scheduler or equivalent) | The application has no internal scheduler; something external invokes it per region on whatever cadence is wanted |

---

## Directory Structure

```
armor-iii/
├── src/
│   ├── models/                   # Data classes
│   │   ├── vuln_record.py        # VulnRecord
│   │   ├── asset_record.py       # AssetRecord (+ VIP, hostname/name identity)
│   │   └── enums.py              # LifecyclePhase, Severity, etc.
│   │
│   ├── config/
│   │   ├── provider.py           # ConfigProvider - single source of settings
│   │   ├── secure_manager.py     # Encrypted Tenable credentials (Fernet + DPAPI)
│   │   └── settings.toml         # All tunables: thresholds, groups, regions
│   │
│   ├── core/
│   │   ├── asset_inventory.py    # Builds AssetRecords fresh from Tenable data each run
│   │   ├── eligibility_engine.py # Vuln/asset lifecycle-phase rules
│   │   ├── reconciler.py         # QuarantineReconciler - AD-ground-truth set-diff engine
│   │   ├── quarantine_action_executor.py  # Safely add/remove one host from one group
│   │   ├── approval_store.py     # Human approvals (one section of the state file)
│   │   ├── snapshot_manager.py   # Review snapshot (the other section of the state file)
│   │   ├── state_file.py         # QuarantineStateFile - shared read-modify-write helper
│   │   ├── circuit_breaker.py    # Safety cap on actions-per-run
│   │   ├── etp_manager.py        # Exception-to-Policy CSV exemptions
│   │   ├── reporting.py          # ExecutionReport - human-readable run summary
│   │   ├── squire_export.py      # SQUIRE scan-targeting handoff (Phase 7, schema is not ours)
│   │   └── pipeline.py           # Phase orchestration
│   │
│   ├── services/
│   │   ├── tenable_service.py    # Real Tenable.sc client (parallel-paginated, see Performance & Scale)
│   │   ├── mock_tenable_service.py
│   │   ├── ldap_query_executor.py    # LdapQueryExecutor - raw LDAP/COM query execution
│   │   ├── ad_directory_service.py   # ADComputerDirectory - computer + VIP lookup (cached)
│   │   ├── ad_group_service.py       # ADGroupService - group membership (cached)
│   │   └── ad_service.py             # ADService - thin facade composing the three above
│   │
│   ├── utils/
│   │   ├── logging_setup.py      # Formatter + handlers
│   │   ├── logging_utils.py      # region/run_id/phase context + the `phase()` helper
│   │   ├── audit_logger.py       # Append-only JSONL action log
│   │   └── network_utils.py      # is_system_online (ICMP)
│   │
│   └── main.py                   # Entry point (--region, --mock-data, --debug)
│
├── tests/
│   ├── unit/
│   └── integration/
│
├── data/                          # Runtime state (gitignored): quarantine_state_<region>.json,
│                                   # risk_exposure_<region>.jsonl, etp_exemptions.csv
├── logs/                          # audit.jsonl and application logs
│
├── utils/                         # Independent verification tooling - deliberately re-implements
│                                   # the rules rather than importing them (see utils/README.md)
│
├── docs/
│   ├── requirements.md            # What it must do
│   ├── architecture.md            # This file - how it is built
│   ├── operations.md              # Troubleshooting + maintenance runbook
│   ├── guide.md                   # Field-by-field reference for every artifact
│   ├── testing.md                 # Running and writing tests
│   └── production_verification.md # Verifying a real run against live Tenable/AD
│
├── tools/                         # Verifies the DOCUMENTS against the code; builds the deck
├── README.md                      # What it is and why it can be trusted
└── pyproject.toml
```

---

## Pipeline (`src/core/pipeline.py`)

`Pipeline` is constructed for exactly one region and `execute()`s a single stateless pass. Every run performs real AD writes — there is no dry-run mode.

```
Phase 0: Bulk approval promotion  (only if the region's approve_pending flag is set)
Phase 1: Build inventory           (fresh AssetRecords from this run's Tenable fetch)
Phase 2: AD enrichment             (DN, OS, group membership, VIP status)
Phase 3: Evaluation                (per-vuln + per-asset lifecycle phase, safety thresholds)
Phase 4: Snapshot regeneration     (every run - no schedule gate)
Phase 5: Circuit breaker check     (DORMANT - see below; no longer part of the live path)
Phase 6: Reconcile & execute       (QuarantineReconciler diff -> AD group adds/removes)
Phase 7: Export                    (risk-exposure NDJSON for Elastic/SIEM, + the SQUIRE handoff)
```

> **Phase 5 is disabled by design.** `CircuitBreaker` was built for a fully-automated workflow with
> no human approval step. Now that Quarantine requires an approval per `(dns_name, plugin_id)` pair,
> `apply_safety_thresholds` (Phase 3) is the operative mass-action safety net instead. Phase 5 no
> longer calls `CircuitBreaker.check()` and the pipeline can no longer return a halted result; the
> class, its `circuit_breaker_threshold` config and its constructor wiring are kept dormant in case
> it is needed again.

### Phase 0 — Bulk approval promotion

`ConfigProvider.should_approve_pending(region)` reads a single boolean flag (`[authorization.<region>].approve_pending` in `settings.toml`). When true, `SnapshotManager.promote_to_approvals` copies every item in the current snapshot's `pending_approval` bucket into `ApprovalStore` — **never the `exempted` bucket**, since a protective exemption blocks Quarantine regardless of approval, so such a record could never be consumed and nothing would ever clean it up — then the flag is reset to `false`. Each promoted approval is stamped with the phase it was granted against; `ApprovalStore.is_approved` honors only approvals stamped `Quarantine`, which is what makes "no device reaches Quarantine without having been on a list" an enforced property rather than a convention. This is deliberately all-or-nothing — there is no per-host or per-vulnerability selection UI. A reviewer approves by looking at the snapshot file and flipping the flag when ready; the system does not try to parse *which* items they meant to approve.

### Phase 2 — AD enrichment and VIP evaluation

`ADService.get_computer_info` returns PascalCase keys (`DistinguishedName`, `OperatingSystem`, `MemberOf`) — this is the real ADSI/LDAP attribute-naming convention, and the pipeline reads it as such.

VIP status (`AssetRecord.is_vip`) is evaluated via two independent methods, ported from the legacy PowerShell system:
- **Method 1 (group membership)** — `AssetRecord.evaluate_vip_status` checks whether the asset's AD group membership intersects `ConfigProvider.get_vip_groups()` (an executive/VIP security group list in `settings.toml`).
- **Method 2 (seeAlso)** — an AD *user* object's `seeAlso` attribute can point at a computer's DN (`ADService`'s VIP cache, refreshed periodically), and if that user's VIP-type extension attribute is in the approved list (`get_approved_vip_types()`), the computer is VIP.

Either method sets `is_vip = True`. Downstream, `EligibilityEngine` downgrades an otherwise-QUARANTINE VIP asset to PRE_QUARANTINE rather than excluding it outright — VIPs still get flagged for review, just not auto-quarantined.

### Phase 6 — Reconciliation (`src/core/reconciler.py`)

This is the mechanism that replaced an earlier per-asset "does this AD group name appear as a substring of any of this asset's `memberOf` values" check, and the reason there is no separate cleanup pass for hosts that quietly disappear from Tenable's results.

**The core idea**: treat the four AD security groups' *actual current membership* as ground truth, and treat this run's freshly evaluated lifecycle phases as the target. Reconciliation is then pure set algebra:

```
target_quarantine  = { host : lifecycle_phase[host] == QUARANTINE }
target_pre_q       = { host : lifecycle_phase[host] == PRE_QUARANTINE }
current_quarantine = AD.get_group_members(quarantine_workstation_group) ∪ AD.get_group_members(quarantine_server_group)
current_pre_q      = AD.get_group_members(pre_q_workstation_group) ∪ AD.get_group_members(pre_q_server_group)

quarantine_adds     = target_quarantine  − current_quarantine
quarantine_removals = current_quarantine − target_quarantine
pre_q_adds          = target_pre_q       − current_pre_q
pre_q_removals      = current_pre_q      − target_pre_q
```

Four `get_group_members` calls replace what would otherwise be a membership check per asset, and the four set-difference operations replace nested per-asset loops — roughly O(hosts scanned + hosts currently in the groups), not O(hosts × groups).

**Why this catches remediated hosts Tenable stops reporting entirely** ("ghost hosts"): a host that's fully patched and drops out of the Tenable scan payload simply has no entry in `target_quarantine`/`target_pre_q` at all. If it's still sitting in `current_quarantine` from a previous run, the set difference puts it straight into `quarantine_removals` — no separate GC/reconciliation phase is needed, because the diff is against *real AD state*, not against this run's Tenable-derived asset list. This also naturally covers a case the previous per-approval cleanup logic missed: a Pre-Quarantine host never required an approval record to get there, so a purely approval-driven cleanup pass could never have caught it disappearing either.

**Safety gate**: every **Quarantine** removal (real asset or ghost host) still requires `is_system_online()` to pass before `Pipeline` executes it — a host that's merely powered off stays in its quarantine group until it's back online and can be re-checked. Pre-Quarantine removals are deliberately not gated (`QuarantineReconciler._build_removes` sets `require_online=(group_type == "QUARANTINE")`): releasing a host from the lesser tier while it is unreachable costs nothing, whereas releasing it from Quarantine on no evidence does.

**Which group a REMOVE targets is read from the rosters, not from the host's type.** The removal set is computed over the union of a tier's server and workstation rosters, and the host gets one REMOVE for each group of that tier that actually holds it. Choosing the group by classification sent a misfiled host's REMOVE to a group it was not in, which AD refuses (`0x80072035`) while the real membership stays. ADDs have no roster to read and stay classification-based.

**Purge gate.** `ApprovalStore.remove_all_for_host` and `SnapshotManager.remove_all_for_hosts` purge everything persisted for a host in one call each, once per host at the end of Phase 6, and only when **every** REMOVE planned for it succeeded (or was verified already absent) **and** its target this run is `COMPLIANT`. Gating each REMOVE separately let a successful Pre-Quarantine removal purge the approvals of a host whose Quarantine removal was then skipped as offline.

Each planned `ActionItem` is actually carried out by `QuarantineActionExecutor` (`src/core/quarantine_action_executor.py`), a small class with exactly one job: resolve a host's identity (real asset or ghost), check it's online if required, call the AD group add/remove, and record the audit/report entries. Its only dependencies are an AD group directory, an audit logger, and a region label, so it's fully usable outside `Pipeline` — e.g. for a one-off manual quarantine action:

```python
executor = QuarantineActionExecutor(ad_service, audit_logger, "CON")
executor.execute("workstation01", "CON_Quarantined_WS_Systems", "add", "quarantined")
```

### AD service decomposition

`ADService` is a thin facade over three single-responsibility collaborators, each independently constructible and testable:

- **`LdapQueryExecutor`** — raw LDAP query execution and COM lifecycle management. No caching, no business logic.
- **`ADComputerDirectory`** — computer lookup and VIP-user resolution, with in-memory caching.
- **`ADGroupService`** — group DN resolution, membership rosters, and add/remove, with its own in-memory cache.

All three depend only on `LdapQueryExecutor`, never on each other, so `ADGroupService(LdapQueryExecutor())` alone is enough to add or remove a computer from a group without touching computer/VIP lookup at all. `ADService` exists so `Pipeline` (and anything else that wants "the whole AD surface") has one object to hold, but nothing requires going through it.

---

## Observability

Every log line carries three pieces of context, injected by `PipelineContextFilter` (`src/utils/logging_utils.py`) regardless of which module emitted it:

- **`region`** — set once per process (`set_region_context`).
- **`run_id`** — an 8-character id generated fresh per invocation (`set_run_id`, `src/main.py`), so concurrent or sequential runs in the same log file can be told apart.
- **`phase`** — which pipeline phase is currently executing, set automatically by the `phase()` context manager (`src/core/pipeline.py` wraps each of its phases in `with phase("Phase N: Name"):`). Entry/exit is logged automatically with elapsed time, and the phase tag applies to every log line emitted anywhere in the call stack during that block — no changes needed to leaf-level `logger.debug()` calls in `eligibility_engine.py`, `reconciler.py`, etc.

Output is **structured JSON**, one object per line, written to `logs/armor_iii_<region>_<date>.jsonl` (one file per region — regions are only ever processed one at a time). `JsonFormatter` (`logging_setup.py`) emits `timestamp`, `level`, `name`, `message`, `region`, `run_id`, `phase`, `location` (`funcName:lineno`), plus `exc_info` when an exception is attached — so any line can be traced to its exact source and consumed by log aggregation tooling without text parsing. Caller-supplied `logger.x(msg, extra={...})` fields are nested under a `data` key rather than dropped, which is how `eligibility_engine.py`'s per-decision stage tags (`data.exemption_stage`, `exemption_type`, `exemption_tier`) become queryable per line.

There is deliberately **no size-based rotation** — the `<region>_<date>` filename already bounds a file to one region-day, and `src/utils/log_archiver.py` (invoked from every `setup_logging` call) is the retention policy, moving prior weeks' dated files into `logs/archive/<Mon_YYYY>/`.

---

## Performance & Scale (~60k vulnerabilities, ~15k assets per run)

- **Tenable fetch** (`TenableService.get_vulnerabilities`) fetches page 0 (`offset=0`, `limit=PAGE_SIZE=3000`) via `analysis.vulns(..., json_result=True, offset=..., limit=...)`, which bypasses pyTenable's `AnalysisResultsIterator` and returns one bounded page as a plain dict (`results` + `totalRecords`) per call — no lazy count, no auto-continuation past the requested window. That first page's `totalRecords` gives every remaining page's offset up front, so those pages are fetched in parallel (`ThreadPoolExecutor(max_workers=5)`, matching the legacy PowerShell's `-ThrottleLimit 5`), each on its own `TenableSC` session (session concurrency safety was never verified, so sessions aren't shared across threads), then concatenated — any single page's failure cancels the rest and raises, rather than returning a silently under-counted result. If the API omits `totalRecords` — pyTenable's own source notes it isn't always present — offsets can't be pre-computed, so it falls back to sequential one-page-at-a-time fetching until a short page signals the end, the same heuristic the iterator itself uses.

  An earlier manual-batching attempt here was actively broken against the real SDK, not the API: it read the iterator's `.total`/`.count` before any HTTP call had fired (both are lazy, populated only inside `_get_page()`, so they were always default placeholders), and it passed `startOffset`/`endOffset` kwargs that `AnalysisAPI._analysis` never reads (only `offset`/`limit`/`pages` are recognized) while never passing `offset=` itself — so every "batch" thread actually re-fetched from offset 0, i.e. duplicate/overlapping windows, not disjoint slices. The current implementation avoids the iterator entirely (`json_result=True`) specifically to sidestep that whole class of bug. The legacy PowerShell (`_legacy/Invoke-Armor.ps1:450-593`) proves the underlying Tenable.sc REST endpoint itself supports arbitrary offset windows fine — it calls `/rest/analysis` directly with the same `startOffset`/`endOffset` fields and threads it via `ForEach-Object -Parallel`; the bug was purely in how the SDK's convenience iterator was being driven.
- **AD enrichment** (`ADComputerDirectory.get_computers_batch`) chunks lookups into `ceil(n / 100)` OR-filter LDAP queries, not one query per asset — for 15,000 assets that's ~150 queries, not 15,000.
- **Group-membership ground truth** (`QuarantineReconciler`'s inputs) is exactly 4 `get_group_members` calls per run, independent of asset count — the reconciliation math itself is O(assets + group members) set arithmetic, not O(assets × groups).
- **No cross-run caching.** `ADComputerDirectory`/`ADGroupService`'s in-memory caches live and die with the process (a fresh `ADService` is constructed every run). This is deliberate, not an oversight — persisting AD state across runs would reintroduce exactly the "trust stale AD state" problem `QuarantineReconciler` exists to eliminate (see Design Principle #2). If a run needs to be faster, look at wall-clock time via the INFO-level duration logs on the Tenable fetch and AD batch calls before reaching for caching.

---

## State Model

### `data/quarantine_state_<region>.json`

One file per region, two independently-persisted sections (`QuarantineStateFile` does a read-modify-write per section so one doesn't clobber the other):

```json
{
  "version": "2.0",
  "region": "CON",
  "last_updated": "2026-08-27T12:00:00Z",
  "approvals": {
    "workstation01:12345": {
      "approved_at": "2026-08-20T10:00:00Z",
      "approved_by": "Configuration_Auto_Approve",
      "severity": "Critical",
      "approved_phase": "Quarantine",
      "approved_from_snapshot": "2026-08-20T09:00:00Z"
    }
  },
  "snapshot": {
    "timestamp": "2026-08-27T09:00:00Z",
    "status": {
      "pending_approval": [ "..." ],
      "exempted": [ "..." ],
      "approved": [ "..." ]
    }
  }
}
```

The approval key is `short_name(dns_name):plugin_id` (`approval_key`), **not** the exact `dns_name` Tenable reported — that format is not stable for the same host across runs (FQDN vs. short name, varying domain suffixes and casing), so an exact-string key silently stopped matching the moment it drifted and left the host in `pending_approval` forever. `load()` re-keys through `approval_key`, so state files written with exact FQDNs migrate on first read with no migration step.

Every mutation to either section is written immediately — a bulk promotion, an approval removed on release, a snapshot regeneration. There is no point in the run where an in-memory change to either section exists without also being on disk, which means a crash mid-run never leaves the file internally inconsistent.

### `data/risk_exposure_<region>.jsonl`

NDJSON — one `AssetRecord` (with its nested `VulnRecord`s) per line, regenerated and overwritten in full every run, for Elastic/SIEM ingestion. One-doc-per-line lets shippers (Filebeat/Logstash) stream and bulk-index without parsing a multi-MB JSON array into memory at ~15k assets/region. This file is never read back in by ARMOR-III itself — it exists purely to hand data to something else.

### `<[paths].squire_export_dir>/<REGION>_SQUIRE_Data.json`

The second file Phase 7 writes: a scan-targeting handoff to **SQUIRE**, a separate service that re-scans quarantined hosts to confirm the findings that got them there are actually fixed. Also write-only and fully rewritten every run.

**The schema is not ours** — SQUIRE reads exactly three top-level keys (`quarantine`, `pre-quarantine`, `servers`) from a filename it constructs itself, and every mistake is a *silent* failure: an unrecognised key is ignored and a misnamed file is simply not found, so SQUIRE scans nothing rather than erroring. Bucket membership is read from where AD **actually** has each host at end of run, not from this run's intended `lifecycle_phase`, because the two diverge exactly where it matters (a failed add is not quarantined; an offline host that should have been released still is). Those candidates are then pinged once, batched and concurrent, and the ones that do not answer are dropped from both the asset and plugin lists — a scan against a silent host returns nothing, which is indistinguishable from "the findings are gone". That is not a fleet ping: the candidate set is only the hosts AD already has in a quarantine group. The write is atomic via a single `Path.replace`, and a region with no security groups configured is refused outright rather than written empty — an empty file is indistinguishable from "nothing is quarantined". Failures here degrade the run rather than raising: by Phase 7 the AD writes are already done and correct.

### `logs/audit_<region>_<date>.jsonl`

Append-only action log, **one file per region per day** (`ConfigProvider.audit_path(region)`) — regions are only ever processed one at a time, so there is no reason to share a file. Each entry still carries an explicit `region` field for consistency with the main log, and the files are dated so they roll forward and feed the same weekly archiver:

```json
{"timestamp": "2026-08-27T10:15:32Z", "action": "quarantined", "region": "CON", "dns_name": "WS001.corp.com", "reason": "..."}
{"timestamp": "2026-08-27T10:16:00Z", "action": "released", "region": "CON", "dns_name": "WS002.corp.com", "reason": "..."}
```

---

## Regional Operation

The system operates independently across four regions: CON, PAC, EUR, ENT. Each has its own Tenable repository/URL, its own pair of quarantine + pre-quarantine security groups (server and workstation), and its own `approve_pending` authorization flag — all in `settings.toml`. One process (`python src/main.py --region <X>`) handles exactly one region end-to-end; there is no multi-region mode. Covering all four means invoking the process four times, e.g. from four separate scheduled tasks.
