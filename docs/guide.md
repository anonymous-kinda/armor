# ARMOR-III Field & Counts Guide

> **Role of this document**: **what every field and number means.** The reference you open with an
> artifact in front of you, asking "what is this value, and is it right?" Look things up here; do
> not read it front to back.
>
> It is deliberately not the other docs. [`architecture.md`](architecture.md) says how the system
> is *built*; [`requirements.md`](requirements.md) says what it *must do*;
> [`operations.md`](operations.md) is the troubleshooting runbook — start there if something is
> actually wrong and you don't yet know which field to look at.

This document explains every field ARMOR-III writes to the three artifacts a
human or a dashboard actually reads — the risk-exposure export
(`data/risk_exposure_<region>.jsonl`), the state file
(`data/quarantine_state_<region>.json`) and the execution report — what each
means, how it is derived, and when it is *correctly* empty vs. when an empty
value would indicate a bug. §10 is the reconciliation section: which number
must equal which, and what a mismatch tells you. It closes with a FAQ
answering specific "what happens if..." scenarios.

**How this was verified.** Every claim below was checked against the actual
source in `src/` (not just against `CLAUDE.md`'s prose). The less obvious
behaviors were confirmed by running hand-built `AssetRecord`/`VulnRecord`
objects through the real `EligibilityEngine` + `SnapshotManager` +
`AssetInventory.export_to_json` code paths (no AD/Tenable needed) and
inspecting the actual output. Two of those real outputs are reproduced in the
Appendix.

**Written against the code as of 2026-09-15.** Changes landed since 2026-09-10
and reflected throughout:
- The **Tenable enrichment block** on each finding (2026-09-14): ~52 fields
  `from_dict` previously parsed and discarded — every CVSS score and vector,
  VPR, EPSS, ACR, `port`/`protocol`, the reference identifiers and four more
  date fields (§4). None of them gate eligibility.
- The **virtual-host identity rule** is now configurable
  (`[quarantine].virtual_host_pattern`) and records what it did:
  `is_virtual` and `tenable_reported_uuid` on the asset, and
  `tenable_reported_uuid` on each finding (§3, §4).
- **X1 has a bypass** — `[quarantine.exemptions].max_sys_q_overrides` (§5, §8).
- Phase 7 writes a **second file, for SQUIRE** — machine-facing, and the one run
  artifact this guide does not field-document (§1, §6).

Changes that landed 2026-09-10 and are reflected throughout:
- Every asset now carries **`phase_reason`** — an always-populated sentence
  explaining its `lifecycle_phase` for *every* phase, naming the finding that
  drove it with that finding's first-seen date and age, plus flattened
  `phase_driver_*` fields for faceting (§3). `pre_quarantine_reason` is
  unchanged; it remains the short, countable category for one phase only.
- Phase 6 now records what it **observed**, not just what it decided:
  `is_online`, `ad_current_groups`/`ad_group_state` (where AD actually has the
  host right now) and `reconciliation_actions` (§3, §9).
- **`last_seen`**/`days_since_last_seen` on each finding (§4), and
  `region`/`run_id`/`run_timestamp` on every export line (§1).
- **`days_until_quarantine`** no longer counts down from the infinite
  sentinel, and the A1 scope gate uses the configured `infinite_days` rather
  than a hardcoded `9999` (§3, §11).
- The **A2 safety-cap precedence** was corrected to match the engine's own
  documented order — the cap now outranks plain aging (§5).

Earlier changes still reflected throughout:
- The **X1 mass-action safety cap** holds an affected asset at
  Pre-Quarantine instead of dropping it to Compliant (§5, §8).
- The **X1 cap trip signal**: when a plugin reaches `max_systems_per_plugin` the log carries one ERROR
  (`X1 cap tripped for plugin`, plugin id and name, eligible-finding count, limit; contact Tenable support), the
  execution report an `[X1 Cap Trips]` block (per plugin: hosts over the limit, `released` from Quarantine this run,
  `waiting` still in a Quarantine group; the header gives distinct-host totals, and per-plugin rows can overlap when a
  host is capped by two plugins), and the audit log one `x1_cap_tripped` record per plugin. Absent when nothing
  tripped. Reporting only: no decision or exit code changes.
- **`classify_type()`** requires positive identification of Windows;
  a non-Windows OS string is Unknown, not Workstation (§3).

If code changes later, this doc can drift — `src/models/asset_record.py`,
`src/models/vuln_record.py`, and `src/core/eligibility_engine.py` are always
the final authority.

**Corrected 2026-09-09** (documentation only, no code change): re-verifying
this guide against the engine turned up two gaps, both fixed below —
"exclusion" and "exemption" were being used as if interchangeable across `A1`
(SCOPE GATE) and `A3`/`X1` (PROTECTIVE/SAFETY NET), which they are not (new
§2); and the `pre_quarantine_reason` field guide undercounted its own domain
by one value, missing the GUARD tier's fail-safe output (§3, §7).

**Corrected 2026-09-10** (documentation only): `days_until_quarantine`'s row
equated `9999` with `infinite_days` as if they were the same thing, which was
true only while the config sat at its default — three code paths hardcoded the
literal (now fixed, §11). `ad_last_logon` was described as diagnostic without
saying that *nothing* reads it. And short-name collisions — a real, warned-on,
separately-reported run outcome — appeared in no document at all (new §11).
`circuit_breaker.py` also reads `days_until_quarantine` alongside
`is_excluded`/`is_vip`, and therefore does not see the X1 cap tag; the class is
dormant (Pipeline step 5) so this changes nothing today, but the field's list
of consumers was incomplete.

---

## 1. What this file is, and where it comes from

- **Path**: `data/risk_exposure_<region>.jsonl` (`ConfigProvider.get_export_path`).
- **Format**: NDJSON — one JSON object per line, one line per `AssetRecord`.
- **Written**: Phase 7 of every pipeline run, unconditionally
  (`AssetInventory.export_to_json`). Fully overwritten every run — a snapshot
  of *this run's* view of the world, never read back in, never archived.
  Phase 7 writes one more file after it, for SQUIRE — not this one, not
  human-facing, and not field-documented here. See §6.
- **How it's produced**: literally `json.dumps(dataclasses.asdict(asset))` for
  every `AssetRecord` in memory. That means:
  - **Every dataclass field on `AssetRecord` is exported, with no filtering.**
    There is no allow-list — if a field exists on the dataclass, it's in the JSON.
  - Nested `vulnerabilities` (a `List[VulnRecord]`) is recursively expanded the
    same way — every `VulnRecord` field is exported too.
  - `plugin_ids` (a `Set[str]`) becomes a sorted JSON array (`_json_default`).
  - **Every** `datetime` field becomes an ISO-8601 string (or `null`)
    specifically so Elastic's dynamic date detection recognizes them — that is
    `first_seen`, `last_seen` and `patch_date`, plus the four enrichment dates
    (`vuln_pub_date`, `plugin_pub_date`, `plugin_mod_date`, `seol_date`).
  - `LifecyclePhase` and `Severity` are `str`-subclassed enums, so they
    serialize as plain strings (`"Quarantine"`, `"Critical"`) — not objects,
    not `LifecyclePhase.QUARANTINE`.
  - **Field values reflect state after Phase 3's *second* `evaluate_asset()`
    pass, what `SnapshotManager` stamped in Phase 4** (`in_snapshot`,
    `snapshot_buckets`), **and what Phase 6 observed** (`is_online`,
    `ad_current_groups`, `ad_group_state`, `reconciliation_actions`,
    `short_name_collision_with`).
  - **Three keys are not `AssetRecord` fields**: `region`, `run_id` and
    `run_timestamp` are merged into each line at write time. An asset is not
    run-aware and deliberately stays that way, but without these a line in
    Elastic cannot be attributed to a run at all — every other field on it
    would be unfilterable by run.

The export is **not** a separate reporting layer with its own logic — it is a
direct dump of the live objects the engine reasoned about. If a field looks
wrong here, the bug is in `EligibilityEngine`/`SnapshotManager`, not the export.

---

## 2. Terminology: Exclusion vs. Exemption (and the rest of the vocabulary)

This guide (and the code) uses several words — *exclusion*, *exemption*,
*excluded*, *exempt*, *scope gate*, *protective* — that sound interchangeable
but are not, and two `AssetRecord` fields collide almost exactly on spelling
(`scope_exclusion_reason` vs. `is_excluded`) while meaning different things.
This section is the map; every later section assumes it.

### The one-sentence version

**Exclusion** (`A1`, SCOPE GATE) removes an asset from view entirely — it was
never ARMOR's to manage in the first place. **Exemption** (`V1`/`V2`
ABSOLUTE, or `A3`/`X1` PROTECTIVE) means close to the opposite: the asset (or
one finding on it) *is* in ARMOR's remit and *is* vulnerable, but a rule says
not to act on it — or not fully — this run. An exempted asset stays visible
everywhere: in the export, in every count, and — for the PROTECTIVE tier —
in a real AD group under active review.

### The tiers, and which word applies to each

| Tier | Where | Vocabulary | Scope | Effect | Fields touched |
|---|---|---|---|---|---|
| **SCOPE GATE** | `A1` | **Exclusion** | Whole asset | Removes the asset from view entirely. `lifecycle_phase` forced to `Compliant`; never appears in the snapshot (`pending_approval`/`exempted`/`approved`) or in the overdue population — the *only* tier that does this. | `in_scope=False`, `scope_exclusion_reason` |
| **ABSOLUTE** | `V1`, `V2` | **Exemption** (vuln-level) | One `(host, plugin)` finding | Suppresses that one finding to `Compliant`/not-eligible. No effect on the asset's other findings, and no effect on scope. | `VulnRecord.suppression_reason` (`"ETP Exemption"` / `"Global Plugin Exemption"`), that finding's `lifecycle_phase`/`is_q_eligible` |
| **COMPUTED** | `V3`, `A2` | *(neither — this is just the ordinary determination)* | Per-finding / per-asset | Normal age/severity math, rolled up with approval state. | `lifecycle_phase`, `is_q_eligible`, `pre_quarantine_reason` |
| **PROTECTIVE** | `A3` | **Exemption** (asset-level, "protective") | Whole asset, host-wide | Caps the *worst* outcome — downgrades an otherwise-`Quarantine` asset to `PreQuarantine`. Never removes it from view; still lands in a real AD group and is still counted. | `exemption_categories` (`"OU Exclusion"`, `"Minimum System Age"`, `"VIP Fallback"`), `exemption_reason`, `exemption_downgrade_applied`, `is_excluded` (OU/Min-Age only) |
| **SAFETY NET** (`X1`, tagged like PROTECTIVE) | between the two `evaluate_asset()` passes | **Exemption**, by convention rather than by tier | One plugin, across many hosts | Same downgrade mechanics as PROTECTIVE, but scoped to the *capped plugin*, not the whole host — a different, non-capped, approved finding on the same asset still reaches Quarantine. A plugin ID listed in `max_sys_q_overrides` is fully bypassed instead: it's simply never counted toward this cap, so it carries none of this tier's tags and looks like an ordinary uncapped finding. | `exemption_categories` (`"Max Systems Per Plugin"`), `VulnRecord.suppression_reason` (`"Mass-Action Safety Cap"`) — both absent for a bypassed plugin |
| **GUARD** | `_commit_phase`, after `A3`/`X1` | n/a — a fail-safe, not a rule | Whole asset | Re-validates every `Quarantine` precondition against recorded facts; on violation, demotes to `PreQuarantine` and degrades the run. Should never fire in a correct run — see §5. | `pre_quarantine_reason` (`"Blocked by Quarantine Guard"`) |

### The naming trap: "OU Exclusion" is not a scope exclusion

The single most confusing spot in the whole system: one of the three
**PROTECTIVE exemption** categories is literally named **`"OU Exclusion"`**
(`EligibilityEngine.EXEMPTION_OU`). It is not an `A1` scope exclusion, has
nothing to do with `in_scope`/`scope_exclusion_reason`, and does not remove
the asset from view. An OU-excluded host behaves exactly like a VIP or
Minimum-Age host: capped at Pre-Quarantine, still lands in the real
Pre-Quarantine AD group, still shows up in the snapshot's `exempted` bucket.
Confirmed intentional 2026-08-31 — before that date OU Exclusion and Minimum
System Age *did* behave like `A1` (fully invisible), which was a bug; VIP's
PROTECTIVE behavior was the correct reference the other two were corrected
to match.

`AssetRecord.is_excluded` is the same trap in field form: it does **not**
mean "this asset was scope-excluded." It is `True` iff `exemption_categories`
contains `"OU Exclusion"` or `"Minimum System Age"` — deliberately excluding
VIP and the `X1` safety-cap tag. For actual scope exclusion, read
`in_scope`/`scope_exclusion_reason` instead; `is_excluded` only ever answers
a question about the PROTECTIVE tier.

### Quick disambiguation — which field answers which question

| Question | Field |
|---|---|
| "Is this host outside ARMOR's remit entirely (not AD-managed Windows)?" | `in_scope` / `scope_exclusion_reason` |
| "Did OU Exclusion or Minimum System Age match?" (not VIP, not the safety cap) | `is_excluded` |
| "Is this host a VIP?" | `is_vip` / `vip_reason` |
| "Which PROTECTIVE (or safety-cap) tags matched this run, whether or not they blocked anything?" | `exemption_categories` |
| "Did a match actually block a Quarantine this run?" | `exemption_downgrade_applied` |
| "Human-readable detail of what matched" | `exemption_reason` (never includes the `X1` tag — see §3) |
| "Was this one finding suppressed by ETP, a global plugin exemption, or the safety cap?" | `VulnRecord.suppression_reason` |

### One more overloaded word: the snapshot's `exempted` bucket

`SnapshotManager`'s `exempted` bucket (§6) is a *routing label*, not a tier
name, and three different things can land an asset in it: a genuine
PROTECTIVE match (OU/Min-Age/VIP), an `X1` safety-cap-only driver with no
other exemption, or — purely defensively — the `"VIP (Uncategorized)"` /
`"Excluded (Uncategorized)"` fallback tags, which fire only if
`is_vip`/`is_excluded` is `True` while `exemption_categories` is somehow
empty. That should never happen now that `A3` matching is unconditional;
seeing either string in a real run means "go investigate," not "working as
intended."

---

## 3. `AssetRecord` — top-level fields (one JSON object = one host)

Field order follows declaration order in `src/models/asset_record.py`, with one
deliberate exception: `is_virtual`/`tenable_reported_uuid` are declared after
`mac_address` but listed here next to `uuid`, which is the field they explain.

| Field | Type | Default | Meaning / derivation | Normally empty/default when... |
|---|---|---|---|---|
| `uuid` | str | — | Tenable asset UUID, or a synthetic key (`vw:`/`dns:`/`netbios:`/`ip:`) — see `AssetInventory.build_inventory`'s identifier ladder. The `dns:`/`netbios:`/`ip:` rungs fire when Tenable reported **no** UUID; the `vw:` rung fires on a hostname match and **overwrites** whatever UUID Tenable did report (see `is_virtual`). | Never empty for an asset in the inventory. |
| `is_virtual` | bool | `False` | This host was identified as a virtual machine by `[quarantine].virtual_host_pattern` matching its `dns_name`, so `uuid` above is a synthetic `vw:` key rather than Tenable's. The rule exists because VMs cloned from one master image all report **that image's** UUID — keying on it would merge dozens of distinct machines into a single asset. **Diagnostic only**: no eligibility, exemption, scope, snapshot-routing or AD decision reads it. | Recorded as a field rather than left as the `vw:` prefix on `uuid`, which every consumer would otherwise have to string-sniff — same reasoning as `asset_type`. |
| `tenable_reported_uuid` | str | `""` | The UUID Tenable reported **before** the virtual-host rule replaced it. Set only when `is_virtual` is true. | This is how the pattern gets tuned: a genuine clone shares this UUID with dozens of sibling VMs, while a false positive (a physical host like `srvd01` matching on the `vd0` substring) is the only host reporting its value. Group the export by this field to tell them apart. |
| `ip_address`, `dns_name`, `netbios_name`, `mac_address` | str | `""` | Seeded from whichever `VulnRecord` first created this asset. Not re-checked against later vulns on the same host. | Any can be `""` if Tenable never reported that field. |
| `hostname` | str | == `dns_name` | Raw value exactly as Tenable reported it. | Empty only if `dns_name` is empty. |
| `name` | str | derived | Normalized short name: lowercased, domain suffix stripped (`short_name()`). The reconciler's AD join key — **not** `dns_name`. | Empty only if `hostname` is empty. |
| `vulnerabilities` | `List[VulnRecord]` | `[]` | This asset's findings. See §4. | Always ≥1 (the asset exists *because* a finding needed a home). |
| `plugin_ids` | `Set[str]` → sorted list | `[]` | Populated only via `add_vulnerability()`. `build_inventory` always uses it, so it's reliable in a real run. | Only empty if something appended to `.vulnerabilities` directly (test/scratch code). |
| `ad_distinguished_name` | str | `""` | AD's `DistinguishedName`, Phase 2. | **`""` *is* the "Not in AD" scope-gate signal** (§2, §5). |
| `ad_last_logon` | str | `""` | AD's `LastLogonDate`, populated in Phase 2 (`pipeline.py`, from `ADService`'s `LastLogonDate`). **Written, then read by nothing** — no rule, report or count consumes it; it is carried so the export has it. | Empty if AD returned no value. |
| `ad_created_date` | str | `""` | AD's `whenCreated`, ISO-8601 UTC. Feeds the A3 Minimum System Age check. | Empty if AD gave no parseable value — the age check is then **skipped**, not failed closed. |
| `ad_operating_system` | str | `""` | AD's `operatingSystem`. **The sole authority** for `classify_type()` and the A1 scope gate. | Empty = "not in AD" (caught earlier) or "in AD, no OS value" → Unknown OS gate. |
| `tenable_operating_system` | str | `""` | Tenable's own scan-detected OS (seeded from the first finding). **Diagnostic only** — never read by `classify_type()` or the scope gate. Exists so a reviewer seeing an "Unknown OS"/"Non-Windows OS" gate hit can tell a genuinely unclassifiable device from an AD data-quality problem. | Empty if Tenable reported no OS string. |
| `is_vip` | bool | `False` | Phase 2: `evaluate_vip_status()` (Method 1, AD group membership) or `ADService.is_vip_computer()` (Method 2, `seeAlso`-linked user with an approved VIP-type attribute). | — |
| `ad_member_of` | `List[str]` | `[]` | AD's `MemberOf` (group DNs). Used only to test against `vip_groups`. | — |
| `is_server` / `is_workstation` | bool | `False` / `False` | **Positive identification, as of 2026-09-09**: `"windows"` must appear in `ad_operating_system` at all; only then does `"server"` split Server from Workstation. Both `False` = **Unknown**, a real third outcome meaning "not a Windows machine we can act on". | Both `False` for a blank OS *and* for any non-Windows OS ("Ubuntu 22.04", "Cisco IOS", "VMware ESXi", "Mac OS X"). Previously both of those fell through to Workstation, inflating workstation totals with hosts no Quarantine action was ever possible on. The legacy `'red hat' → Server` special case is also gone. |
| `asset_type` | str | `"unknown"` | The same classification as one string — `"server"` / `"workstation"` / `"unknown"` — set by `classify_type()` from the two booleans above, so it can never disagree with them. **Prefer this for dashboards**: "unknown" used to be expressible only as the absence of both booleans, so a chart grouping on `is_server` silently merged unknown hosts into the workstation bucket. | `"unknown"` is a real answer, not a missing one — see `scope_exclusion_reason`, which will be `"Unknown OS"` or `"Non-Windows OS"` for the same host. |
| `in_scope` | bool | `True` | The A1 SCOPE GATE verdict — the only place scope is decided. `False` = outside ARMOR's remit, no AD action possible. | — |
| `scope_exclusion_reason` | str | `""` | `""` \| `"Not in AD"` \| `"Non-Windows OS"` \| `"Unknown OS"`. | `""` whenever `in_scope` is `True`. |
| `vip_reason` | str | `""` | Which VIP method matched, with detail: `"VIP GROUP: <name>"` / `"VIP USER: <name>"`. Set once in Phase 2, **never reset**. | Empty only if `is_vip` is `False`. **The only place the specific VIP detail survives** — see `exemption_reason` and §7. |
| `lifecycle_phase` | `LifecyclePhase` → str | `PreQuarantine` | This run's final **asset-level** outcome: `Compliant` \| `PreQuarantine` \| `Quarantine`. Only assigned by `_commit_phase()`. **Not the same** as the per-vuln `lifecycle_phase` values in `vulnerabilities` (those are pre-approval, pre-exemption). | — |
| `is_quarantined` / `is_pre_quarantined` | bool | `False` | Mirrors of `lifecycle_phase`. | — |
| `is_q_eligible` | bool | `False` | Asset-level rollup: `any(v.is_q_eligible ...)`. Independent of approval, exemption, **and scope** — computed *before* the A1 gate, so it covers the same population as the vuln-level count. Not "will be quarantined"; "is at least one vuln overdue enough to warrant it". | `False` if every vuln is too young or was suppressed (V1/V2/X1). |
| `is_excluded` | bool | `False` | `True` iff `exemption_categories` contains **OU Exclusion or Minimum System Age**. Deliberately excludes VIP — and also excludes the X1 cap tag, since it's computed before X1 tagging. **Not** the same thing as scope exclusion — see §2. | Check `is_vip` separately for VIP; check `exemption_categories` for the cap. |
| `exemption_reason` | str | `""` | Human-readable detail, `"; "`-joined from the A3 categories that **matched** — e.g. `"OU Exclusion (PROTECTED); VIP Fallback"`. Reset at the top of every `evaluate_asset()` call. **The X1 cap is never recorded here** — it appears only in `exemption_categories`. | **`""` is correct** whenever no A3 category matched (§7). **Gotcha:** for VIP this is always the generic `"VIP Fallback"`, never the specific method — that's `vip_reason`. |
| `exemption_categories` | `List[str]` | `[]` | Every protective tag matching this run: `"OU Exclusion"`, `"Minimum System Age"`, `"VIP Fallback"` (A3, **host-wide**), plus `"Max Systems Per Plugin"` (X1, **scoped to the capped plugin**). More than one can be present. A3 matching is unconditional — computed for every in-scope asset every pass. A plugin listed in `max_sys_q_overrides` never contributes this tag, however many hosts it touches — the bypass is silent. | `[]` = no protective tag applies at all. |
| `exemption_downgrade_applied` | bool | `False` | `True` only when a tag above **actually blocked a Quarantine** this run — an A3 downgrade, or the X1 cap holding the asset at Pre-Quarantine. Non-empty `exemption_categories` ≠ this being `True`: a merely-aging VIP host matches but blocks nothing. | `False` for Compliant/Quarantine assets and for matched-but-inert exemptions. |
| `in_snapshot` | bool | `False` | `True` **iff** the asset is in the `pending_approval` bucket. Cleared by `evaluate_asset()`; set by `SnapshotManager` (Phase 4), which *is* the definition. | `False` for `approved`, `exempted`, aging, out-of-scope and Compliant assets. |
| `snapshot_buckets` | `List[str]` | `[]` | Which of `"pending_approval"` / `"exempted"` / `"approved"` this asset landed in. **Can hold more than one** — an asset with one approved and one unapproved overdue plugin is in both `approved` and `pending_approval`; a shielded asset whose drivers are approved is in both `approved` and `exempted` (§6). At most one entry per bucket. | `[]` for aging-only, out-of-scope, Compliant assets. |
| `pre_quarantine_reason` | str | `""` | *Why* this asset is at Pre-Quarantine, as a short **countable category** — this is the field `ExecutionReport.pre_quarantine_breakdown` groups on, so it deliberately stays coarse. **Five** possible values: `"Pre-Q Vuln"`, `"Unapproved Q Vuln (Fallback)"`, `"Max Systems Per Plugin"`, a comma-joined `exemption_categories` string (A3 downgrade), or `"Blocked by Quarantine Guard"` (§2, §5 — the GUARD tier's fail-safe demotion; should never fire in a correct run). | **`""` is correct** whenever `lifecycle_phase` isn't `PreQuarantine` — including for a host sitting in a Pre-Quarantine AD group from a *previous* run whose phase is now Compliant, Quarantine, or out of scope. **That is the case `phase_reason` below exists for**: this field cannot explain a host whose current phase isn't Pre-Quarantine, and blank was the only answer it had. |
| `phase_reason` | str | `""` | **The always-populated explanation of `lifecycle_phase`, for every phase**, naming the single finding that drove it with that finding's first-seen date, age, and how that compares to its threshold — e.g. `"PreQuarantine: overdue and blocked only on a missing approval - plugin 158794 \"MS17-010\" (Critical, first seen 2026-08-01, age 40d, 25d past its 15d threshold)"`. Written by `EligibilityEngine._explain_phase()`, which is called from the tail of both methods that assign `lifecycle_phase`, so it can never be stale. It **re-derives no rule** — every branch reformats state the engine already committed, so it cannot disagree with the outcome it describes, and its branch order mirrors A2's so it always names the **same cause** `pre_quarantine_reason` recorded. A protective exemption that merely *matched* without being the thing holding the asset back is appended as `[also shielded by ...]` rather than blamed. | **Never empty on an evaluated asset.** An empty `phase_reason` in a real export means the asset reached Phase 7 without ever being evaluated — which is a bug, and is otherwise invisible (`lifecycle_phase` defaults to `PreQuarantine` while `is_pre_quarantined` defaults to `False`, so such a record looks like an inconsistent Pre-Quarantine host). |
| `phase_driver_plugin_id`, `phase_driver_plugin_name`, `phase_driver_severity`, `phase_driver_first_seen`, `phase_driver_age_days`, `phase_driver_days_until_quarantine` | str / str / str / str (ISO-8601) / int / int | `""` / `0` | The same driving finding as `phase_reason`, flattened so Elastic can facet on it without parsing the sentence. The finding itself is flagged `is_phase_driver` in `vulnerabilities[]` (§4). | All empty/zero when **no single finding decided the phase**: an out-of-scope host (its findings were never weighed), a host whose findings were all suppressed, or a host with no findings. `phase_reason` says which. |
| `short_name_collision_with` | `List[str]` | `[]` | Other Tenable assets that normalised to this asset's short name (`name`) this run — i.e. the AD join key is ambiguous. See §11. | `[]` for the overwhelming majority. Non-empty is always worth investigating. |
| `would_supersede_identities` | `List[SupersededIdentity]` | `[]` | With `[quarantine].supersede_stale_agents` **off** (the default): the stale Tenable agent identities of this machine that would be removed if it were on. Each entry: `uuid`, `first_seen`, `last_seen`, `finding_count`, `plugin_ids`, `matched_on` (which identifiers corroborated: FQDN, NetBIOS, MAC, IP). The stale identity is still exported as its own asset. Diagnostic only. | `[]` for nearly every host. Non-empty means a re-imaged machine whose old agent's frozen findings may be holding it in a group. |
| `superseded_identities` | `List[SupersededIdentity]` | `[]` | Same shape, with the setting **on**: the identities Phase 1 removed. Their findings are in no total; this machine's aging restarted at Tenable's first-seen date for the current identity. Diagnostic only. | Always `[]` while the setting is off. |
| `days_until_quarantine` | int | `9999` | **A forecast, not a summary of what's already visible.** `min()` over every vuln with an empty `suppression_reason` — including findings still too young to have entered their pre-quarantine window (`Compliant`, but counting down). Equals `[quarantine].infinite_days` — **not** a hardcoded `9999`, as of 2026-09-10 — exactly when nothing on the host is counting down. | A `Compliant` asset legitimately reports a real number: a brand-new Critical is 15 days out. See §11 for the four distinct causes of an `infinite_days` reading and how to tell them apart. Changed 2026-09-09: this filter previously keyed on `lifecycle_phase`, which reported "never" for the entire too-young population. |

### Phase 6 write-back — what the run *observed*, as opposed to what it *decided*

Every field above is a **target**: what this run concluded the host should be.
These four are **observations**, and the two diverge exactly when something
went wrong. All stay at their defaults when Phase 6 is skipped (no security
groups configured for the region) and for hosts absent from this run's Tenable
data entirely, which have no export line at all (§8).

| Field | Type | Default | Meaning / derivation | Normally empty/default when... |
|---|---|---|---|---|
| `is_online` | bool \| null | `null` | ICMP reachability as observed this run. **`null` means NOT CHECKED**, which is the normal case for almost every host: only a release (a `REMOVE` from a Quarantine group) is online-gated, per S-02, so ARMOR never pings the rest of the fleet and deliberately does not start — that would be thousands of subprocesses per run. | `null` for ~99% of a real run. **`false` is the whole diagnosis for "this host should have been released and wasn't"** — previously that was visible only as a `SKIP_OFFLINE` row in the execution report, with nothing on the host's own line. |
| `ad_current_groups` | `List[str]` | `[]` | The AD security groups AD **actually** has this host in **at the end of the run**: the rosters read at the top of Phase 6 (matched case-insensitively via `short_name()`), with this run's *successful* adds and removes folded in. | `[]` means genuinely in none of the four groups. **It should normally agree with `lifecycle_phase`** — see the two cases below where it legitimately does not. The pre-run state is recoverable: this list minus the `EXECUTED` entries in `reconciliation_actions`. |
| `ad_group_state` | str | `"none"` | The same fact as one facetable value: `"quarantine"` / `"pre_quarantine"` / `"both"` / `"none"`. | `"both"` is not necessarily a fault — a tier change adds to one group before the other removal completes, and an offline host stays in both until a later run finishes the release — but it should not persist across runs. |
| `reconciliation_actions` | `List[str]` | `[]` | What this run planned for the host and what became of it, e.g. `["REMOVE CON_Quarantined_SVR_Systems: SKIPPED_OFFLINE"]`. Outcomes: `EXECUTED`, `FAILED`, `SKIPPED_OFFLINE`, `NO GROUP CONFIGURED`. A tier change appends its disposition note. | `[]` means the host was already where it should be and nothing was planned — the common case. |

---

## 4. `vulnerabilities[]` — nested `VulnRecord` fields (one per finding)

| Field | Type | Meaning / derivation | Notes |
|---|---|---|---|
| `plugin_id` | str | Tenable plugin ID. | — |
| `severity` | `Severity` → str | `Critical`/`High`/`Medium`/`Low`/`Info`. Unrecognized severities coerce to `Info` (warned once per distinct value) rather than dropping the record. | `Info` is never Quarantine-eligible — the safe direction. |
| `first_seen` | datetime → ISO string | Tenable's `firstSeen`. **Drives the entire quarantine clock.** An unusable/non-positive value rejects the record at parse time rather than silently defaulting. | — |
| `last_seen` | datetime \| null | Tenable's `lastSeen` — when the finding was most recently **observed**, as against `first_seen` (when the clock started). Diagnostic only; nothing branches on it. | Unlike `first_seen`, an unusable value leaves this `null` and **never** drops the record: `first_seen` raising is deliberate because it drives the clock, whereas losing this costs a column. Use it to tell a live finding from a stale row Tenable is still holding for a host it has not scanned in months — `first_seen` alone cannot answer that. |
| `days_since_last_seen` | int \| null | `(now - last_seen).days`, floored at 0. | `null` whenever `last_seen` is. |
| `plugin_name`, `description`, `synopsis`, `solution`, `cve` | str | Tenable metadata, informational. | Frequently `""`. |
| `dns_name`, `netbios_name`, `ip_address`, `mac_address`, `uuid` | str | Per-finding identity as Tenable reported it for *this* record — can differ from the parent asset's copy, which was seeded from only the first finding. | — |
| `tenable_reported_uuid` | str | The UUID Tenable reported for this finding before the virtual-host rule overwrote `uuid` above. Empty unless the parent asset is `is_virtual`. | `uuid` is the value actually rewritten, so the finding carries its own provenance — an exported finding reading `uuid: "vw:host"` with no record of where that came from is unauditable. |
| `patch_date` | datetime \| null | Tenable's `patchPubDate`. | `null` whenever the value is absent, `""`, the `"-1"` sentinel, non-positive, or out of range — and it **never drops the record**, unlike `first_seen`. It previously did both wrong: `"0"` became 1970 (a ~20,000-day `patch_age_days`), and an out-of-range epoch raised `OverflowError`/`OSError`, which the parser did not catch, discarding the whole finding over a diagnostic field. |
| `exploit_available` | bool | Tenable's `exploitAvailable`. The wire values are **`"Yes"`/`"No"`** (`"1"`/`"true"` are also accepted). | This read `== "true"` until the enrichment restore, so it was `false` on **100%** of real records — including every finding whose `exploit_ease` says exploits exist. The old description here ("coerced") is what made that invisible; the wire spelling is now stated on purpose. |
| `operating_system` | str | Tenable's own OS fingerprint. Diagnostic only. | Seeds `AssetRecord.tenable_operating_system` from the first vuln. |
| `lifecycle_phase` | `LifecyclePhase` → str | Per-`(host, plugin)` phase from V1/V2/V3. **Pre-approval, pre-exemption, and it survives the X1 cap** — it can say `"Quarantine"` while the asset ended at `PreQuarantine` (missing approval, A3 downgrade, or cap). | The field to read for "was this finding ever overdue", independent of the host's outcome. |
| `age_in_days` | int | `(now - first_seen).days`, floored at 0. | — |
| `patch_age_days` | int \| null | `(now - patch_date).days` if a patch date exists. | — |
| `days_until_quarantine` | int | Per-vuln countdown `max(0, quarantine_days - age_in_days)`, computed **before** the phase is decided; `0` once overdue. V1/V2 overwrite it with `infinite_days` when they suppress the finding. | Set on `Compliant` findings too — a too-young vuln carries a real countdown, and `suppression_reason` (not `lifecycle_phase`) is what distinguishes that from a suppressed one. This is the field the asset-level rollup aggregates. |
| `is_q_eligible` | bool | `True` once `age_in_days >= quarantine_days` and not suppressed by V1/V2. **Can be revoked after the fact** by the X1 cap without `lifecycle_phase` changing back. | `lifecycle_phase == "Quarantine"` + `is_q_eligible == false` is the X1 signature. |
| `is_approved` | bool | Whether `ApprovalStore.is_approved(dns_name, plugin_id)` returned `True` this run. | Recomputed from scratch every run; the `VulnRecord` itself is rebuilt fresh from Tenable each time. |
| `in_snapshot` | bool | `True` iff this finding is one of the drivers listed for its asset in `pending_approval`. Approvals are per `(host, plugin)`, so this is the only field that says *which* findings an authorizer is signing off. | — |
| `is_phase_driver` | bool | `True` for the one finding `_explain_phase` picked as the reason behind its asset's `lifecycle_phase` — the finding named in `phase_reason` and copied into the `phase_driver_*` fields (§3). | **At most one per asset**, and none at all when no single finding decided the outcome. Reset on every `evaluate_asset()` pass, so it is always this run's answer. Distinct from `in_snapshot`: that marks *everything* an authorizer is being asked to sign off, this marks the *one* finding that best explains the phase. |
| `suppression_reason` | str | Which rule zeroed this finding out: `"ETP Exemption"` (V1), `"Global Plugin Exemption"` (V2), `"Mass-Action Safety Cap"` (X1), or `""` if V3 decided it normally. | **`""` doesn't mean "nothing happened"** — it means no *suppression* rule fired; the finding may be healthy-young or legitimately overdue, **or its plugin may be listed in `max_sys_q_overrides` and bypassed X1 entirely** — a bypassed finding is indistinguishable here from one that was never near the cap. Exists because V1/V2 both leave `Compliant`+`is_q_eligible=false` (identical to "too young") and X1 leaves `Quarantine`+`is_q_eligible=false` (identical to "nothing suppressed"). |

### The Tenable enrichment block

Tenable.sc's `vulndetails` tool returns ~69 fields per finding. `from_dict` read
17 of them and discarded the rest, so the export could say a host was overdue but
not how severe the finding actually was. These restore the set
`_legacy/VulnRecord.ps1` parsed and `armor-refactor.md` specifies.

**None of them gate eligibility.** They are diagnostic/export-only — in
particular `has_been_mitigated`, `accept_risk` and `recast_risk` are *recorded
but never read by `EligibilityEngine`*: a finding the security team has
dispositioned in Tenable still ages and still drives Quarantine exactly as
before. That is deliberate, not an oversight. Gating on them would silently
shrink the quarantine population and is its own reviewed change.

Empty means different things by type, on purpose: strings keep `""` (Tenable's
own absent-marker), while scores and dates use `null`.

| Field | Type | Meaning / derivation | Notes |
|---|---|---|---|
| `vpr_score`, `base_score`, `temporal_score`, `cvssv3_base_score`, `cvssv3_temporal_score`, `cvssv4_base_score`, `epss_score`, `acr_score`, `asset_exposure_score` | float \| null | Tenable's scores, parsed from the strings it sends. | **`null` means Tenable never scored this finding — it does not mean zero.** `0.0` is a legitimate score (`assetExposureScore` is the string `"0"` on 40/344 records in the reference capture), so a `0.0` default would make "unscored" and "scored zero" the same value. Coverage is partial by nature: `vpr_score` null on 83/344, `epss_score` on 151/344, `cvssv4_base_score` on 336/344. |
| `epss_score` | float \| null | EPSS exploitation-likelihood score. | **Percent (0–100), not the 0–1 probability the EPSS spec defines** — e.g. `7.26`. Stored exactly as Tenable sends it so it matches the Security Center console; deliberately not rescaled. |
| `cvss_vector`, `cvssv3_vector` | str | CVSSv2 / CVSSv3 vector strings. | `cvssv4_*` beyond the base score is not carried — near-zero coverage, no consumer. |
| `vpr_context` | str | Tenable's VPR key-driver detail. | Carried **verbatim**: this is JSON inside a string. Not decoded, because unlike `keyDrivers` it yields no named scalar columns — one `json.loads` by a consumer that wants it. |
| `internet_exposure`, `device_capability`, `device_type` | str | The three `keyDrivers` sub-values, exploded exactly as `_legacy/VulnRecord.ps1:244-246` did. | `keyDrivers` arrives as JSON *inside a string* whose sub-keys contain **spaces** (`"internet exposure"`). A malformed blob leaves all three `""` and never drops the record. `internet_exposure` is a `str` (`"external"`), not the `bool` `armor-refactor.md` declares — the doc is wrong, legacy and the wire agree. |
| `risk_factor`, `stig_severity` | str | Tenable's own risk label / STIG category. | `risk_factor` is plain-English (`Critical`/`High`/…) and is **not** `severity`; they can disagree. |
| `has_been_mitigated`, `accept_risk`, `recast_risk` | bool | Whether the finding has been dispositioned in Tenable. | **Recorded only — nothing reads these.** See above. Tenable sends `"0"`/`"1"` here while `exploitAvailable` is `"Yes"`/`"No"`; both spellings are accepted. |
| `accept_risk_rule_comment`, `recast_risk_rule_comment` | str | The justification text attached to that disposition. | — |
| `exploit_ease`, `exploit_frameworks` | str | How readily the finding is exploitable, and by which tooling. | `exploit_frameworks` is populated on only 2/344 records in the capture. |
| `see_also`, `cpe`, `bid`, `xref` | str | Reference identifiers and advisory links. | `bid` is `""` on every record in the capture — carried for parity, not because it is useful today. |
| `port`, `protocol` | str | Where the plugin found the finding. | **Incomplete by construction — read `port` as "a port this plugin was found on", never "the ports".** Tenable's finding identity (`vulnUniqueness`) is `repositoryID,ip,port,protocol,pluginID`, but `add_vulnerability` dedupes on `uuid:plugin_id` alone, so one plugin on two ports collapses to **one** record holding whichever arrived first. The key is deliberately not widened: every count, snapshot bucket and approval identity in ARMOR is per `(host, plugin)`. `"0"` is Tenable's "not port-specific" marker (71/344), not port zero — hence `str`. |
| `family`, `repository`, `repository_id`, `version`, `check_type`, `plugin_text`, `plugin_info` | str | Plugin and source-repository metadata. `plugin_text` is the plugin's raw output for this host. | `family` and `repository` arrive as nested objects; only the named scalar is kept. That is not tidiness — `repository.description` is a 9,000+ character blob of network declarations and change-log text, and the export is `asdict` with no allow-list, so storing the object would copy it onto **every** finding. |
| `vuln_pub_date`, `plugin_pub_date`, `plugin_mod_date`, `seol_date` | datetime \| null | Vulnerability/plugin publication dates and the security end-of-life date. | All parsed tolerantly — absent, `""`, the `"-1"` sentinel (`seol_date` is `"-1"` on 338/344), non-positive and out-of-range values all yield `null`, and **none of them can drop a record**. `first_seen` is the only date that raises, because it alone drives the clock. |

---

## 5. The eligibility chain, condensed

**Per `(host, plugin)`** (`evaluate_vulnerability`, writes only `VulnRecord` fields):
1. **V1 ETP** [ABSOLUTE] — `data/etp_exemptions.csv`, matched on base hostname + plugin ID (or `ALL`) + expiration date.
2. **V2 Global Plugin Exemption** [ABSOLUTE] — `settings.toml [quarantine.exemptions].plugins_never_q`.
3. **V3 Severity/Age Thresholds** [COMPUTED] — `settings.toml [quarantine.severity_thresholds]`.

**Per asset** (`evaluate_asset`, writes `AssetRecord` fields, runs *twice*):
1. **A1 Scope Gate** [SCOPE GATE] — `"Not in AD"` / `"Non-Windows OS"` / `"Unknown OS"`. The only tier that hides an asset entirely.
2. **A2 Aggregate Phase** [COMPUTED] — rolls up V1–V3 + `ApprovalStore`. Quarantine requires an approved, eligible, overdue vuln; otherwise Pre-Quarantine if anything is aging, overdue-but-unapproved, or safety-capped; otherwise Compliant. When more than one applies, `pre_quarantine_reason` records them in the order **missing approval → safety cap → plain aging**. *(Corrected 2026-09-10: the cap used to sit below aging, so a host with one aging Medium alongside a capped overdue Critical reported `"Pre-Q Vuln"` and the cap vanished from the field entirely — contradicting the engine's own docstring and making a capped host indistinguishable from an ordinary aging one in `[Pre-Quarantine Breakdown]`.)*
3. **A3 Protective Exemptions** [PROTECTIVE] — OU Exclusion, Minimum System Age, VIP. **Host-wide.** Caps Quarantine down to Pre-Quarantine; never hides the asset.

**Between the two passes**: **X1 Mass-Action Safety Cap** [SAFETY NET] — if one plugin makes `max_systems_per_plugin`+ hosts eligible this run, revoke `is_q_eligible` for every vuln driven by that plugin, approved or not. **Bypass**: a plugin ID listed in `settings.toml`'s `[quarantine.exemptions].max_sys_q_overrides` is fully exempt — never counted toward this cap, so it can never trip it however many hosts it touches. This is deliberately silent, not a fourth PROTECTIVE-style category: a bypassed finding gets no tag anywhere and is indistinguishable downstream from one that was simply never near the limit.

X1's outcome, **changed 2026-09-09**: a capped vuln keeps `lifecycle_phase == "Quarantine"` and loses only `is_q_eligible`, and the asset is now **held at Pre-Quarantine** (tagged `"Max Systems Per Plugin"`) rather than falling through to Compliant. It is **scoped to the capped plugin**, which is where it differs from the A3 categories it otherwise rides alongside. Three places read `exemption_categories` as a host-wide shield and all three filter the cap tag out: `_commit_phase`'s guard, `SnapshotManager`'s exempted-vs-pending routing, and `ExecutionReport`'s blocked-reason precedence. So a *different*, non-capped, approved vuln on the same host still reaches Quarantine, a different unapproved one still reaches an authorizer, and a host blocked by a missing approval is reported as such rather than blamed on the cap.

**Final guard** (`_commit_phase`) [GUARD, see §2] — re-validates every Quarantine precondition against recorded facts, reading **host-wide categories only**. On violation it demotes to Pre-Quarantine, stamps `pre_quarantine_reason = "Blocked by Quarantine Guard"` (only if that field isn't already set — see §3), logs ERROR, and degrades the run (non-zero exit). It should never fire; seeing that string in a real export means a bug upstream in `evaluate_asset`, not a designed-for outcome.

---

## 6. Three artifacts a human reads, not one — export vs. snapshot vs. approvals

| | `risk_exposure_<region>.jsonl` | `snapshot` section of `quarantine_state_<region>.json` | `approvals` section |
|---|---|---|---|
| Scope | **Every** asset in this run's inventory | Only assets with an overdue driver (`pending_approval`/`exempted`/`approved`) | Every currently-valid `(host, plugin)` sign-off |
| `vulnerabilities` list | **All** of the asset's findings | **Only** the subset relevant to that bucket record | N/A |
| OS field names | `ad_operating_system`, `tenable_operating_system` | `os`, `tenable_os` (**different key names, same values**) | N/A |
| Reason field | `exemption_reason`, `pre_quarantine_reason` (always present, `""` when N/A) | `reason` (**only on `exempted` records** — omitted entirely elsewhere) | N/A |
| Purpose | Full point-in-time state, for Elastic | The list an authorizer acts on (`approve_pending`) | What Quarantine actions are authorized |
| Documented in full | §3, §4 | §9 | §9 |
| Observed Phase 6 state (`is_online`, `ad_current_groups`) | **yes** | no — the snapshot is written in Phase 4, before those are observed | N/A |

**Bucket routing**, as of the 2026-09-09 restructure — an asset contributes **at most one record per bucket**, so `counts.exempted`/`pending_approval` count *assets*:
- Drivers are partitioned into **approved**, **eligible** (overdue, unapproved, uncapped) and **capped** (X1).
- Approved drivers always produce their own `approved` record.
- If a **host-wide** shield matches (OU / Min-Age / VIP), it covers the asset's entire overdue population: approved + eligible + capped merge into **one** `exempted` record. `reason` gets `"; Max Systems Per Plugin"` appended when capped drivers are in it.
- With **no** host-wide shield, the groups split into *different* buckets: eligible → `pending_approval`, capped → `exempted` (reason `"Max Systems Per Plugin"`). An approved host with no shield stays in `approved` alone.

**A shielded asset whose drivers are already approved is deliberately in two
buckets at once** (`snapshot_buckets: ["approved", "exempted"]`). The shield
outranks the approval — while it matches, that approval can never be consumed —
so listing it under `approved` alone would read as "on its way to Quarantine"
when the opposite is true. It is exactly the case where an exemption is doing
the most work, and it would otherwise be invisible to a reviewer scanning the
`exempted` array. Counts are unaffected: `counts.exempted` still counts assets,
and each category is still tallied once per host.

### The fourth file: the SQUIRE export

A run writes one more artifact, and it is deliberately outside this guide's
field-by-field remit: `<[paths].squire_export_dir>/<REGION>_SQUIRE_Data.json`
(`src/core/squire_export.py`, Phase 7, straight after the export above). It is
a machine handoff to SQUIRE — a separate service that re-scans quarantined
hosts to confirm the findings that got them there are actually fixed — and no
human or dashboard reads it.

**Its schema is not ours**, which is why the rest of this document does not
describe its keys as if they were: SQUIRE reads exactly three top-level keys
(`quarantine`, `pre-quarantine` — hyphenated — and `servers`, each
`{"assets": [...], "plugins": [...]}`) from a filename it builds itself, and
silently scans nothing if either is wrong. See CLAUDE.md, **SQUIRE export**, for
the full contract.

What matters here is where its contents come from, because both are fields §3
and §4 already document — and neither is the one you would expect:

- **Membership comes from `ad_current_groups`, not `lifecycle_phase`** — where
  AD *actually* has the host at end of run (§3's Phase 6 write-back), not what
  this run *intended*. The two diverge exactly where it matters: a host whose
  ADD failed must not be re-scanned as quarantined, while an offline host that
  should have been released still is quarantined and still needs confirming.
- **Drivers are `lifecycle_phase == <bucket phase> and not suppression_reason`,
  not `is_q_eligible`** — the findings whose remediation would release the
  host. `is_q_eligible` is `False` on *every* Pre-Quarantine finding (§4), so
  using it would ship an empty plugin list for the entire aging bucket.
- **Hosts are listed by `ip_address`**, falling back to `dns_name` when Tenable
  reported none — an IP needs no resolution on the scanner side. So a host is
  not findable in that file by the `name` the reconciler joins AD on.
- **Only hosts that answer a ping are listed** — a scan aimed at a machine that
  is off returns no findings, which SQUIRE cannot tell apart from "the findings
  are fixed". A host that is in a quarantine group but silent this run is
  omitted from *both* its bucket's lists and counted in the file's own
  `dropped_offline` key; it is picked up again by whichever later run catches
  it online. This is the reason a host can be in §3's `ad_current_groups` and
  still be absent from the SQUIRE file, and it is the same gate as the one on
  releases (§3's `is_online`), so a host too quiet to re-scan is also one too
  quiet to release.

So an asset's line in the export is enough to predict its SQUIRE bucket. Note
that no tool in `utils/` verifies that file — see `utils/README.md`.

---

## 7. "Why is this field empty?" — direct answers

None of these are bugs. If you see one blank in a context that *doesn't* match, that's worth investigating.

| Field is `""`/empty when... | Because... |
|---|---|
| `exemption_reason` on a `Quarantine` asset | No host-wide exemption applies. (A capped-but-quarantined asset is also blank here — X1 is never written to `exemption_reason`, only to `exemption_categories`.) |
| `exemption_reason` on a `Compliant` asset | No active quarantine driver at all. |
| `exemption_reason` on an out-of-scope asset | Reset unconditionally at the top of `evaluate_asset()`, *before* the A1 gate returns early — an out-of-scope host is never evaluated for A3. |
| `exemption_reason` says `"VIP Fallback"` instead of `"VIP GROUP: Executives"` | **By design.** A3 only ever appends the generic literal. The specific detail is recorded once, in Phase 2, into `vip_reason` — which `evaluate_asset()` never resets. **Read `vip_reason` for the specific VIP justification.** |
| `pre_quarantine_reason` on anything not at `PreQuarantine` | Only set in the branches that assign Pre-Quarantine. **This includes a host that is physically sitting in a Pre-Quarantine AD group right now** but whose phase this run is Compliant (remediated or newly ETP'd), Quarantine (moving up a tier), or out of scope. The field is about *this run's phase*, not about group membership. Read `phase_reason` for the explanation and `ad_group_state` for where it actually is. |
| **`phase_reason` is empty** | **This one IS a bug.** It is written for every phase by `_explain_phase`, from the tail of both methods that assign `lifecycle_phase`. An empty value means the asset reached the export without being evaluated at all — which nothing else would show you, since `lifecycle_phase` defaults to `PreQuarantine` while `is_pre_quarantined` defaults to `False`. |
| `phase_driver_plugin_id` is `""` on an asset with findings | No *single* finding decided the phase: the host is out of scope (its findings were never weighed), every finding was suppressed, or there are none. `phase_reason` says which. |
| `is_online` is `null` | **Not checked** — the normal case. Only a release from a Quarantine group is online-gated (S-02), so ARMOR never pings the rest of the fleet. `null` is not "unreachable"; `false` is. |
| `ad_current_groups` is `[]` on a `Quarantine` asset | The run intended to quarantine it and AD does not have it — so the write did not succeed. Check `reconciliation_actions` for `ADD ...: FAILED` (the AD write was rejected; that also degrades the run to a non-zero exit) or `NO GROUP CONFIGURED` (the region has no group name for that tier). A successful add *is* folded in, so this combination is never just a reporting lag. |
| `ad_group_state` disagrees with `is_quarantined`/`is_pre_quarantined` | Those two flags mirror `lifecycle_phase` — they are this run's **target**, never an observation. Two divergences are by design: an **offline release** (`is_quarantined: false`, `ad_group_state: "quarantine"`, `is_online: false`) is a deferral, not a failure, and a later run retries it; a **failed AD write** shows the same shape with `FAILED` in `reconciliation_actions` and does degrade the run. Anything else is worth investigating. |
| `pre_quarantine_reason` reads `"Blocked by Quarantine Guard"` | The GUARD tier fired (§2, §5): `_commit_phase` found an asset about to commit to `Quarantine` that violated a precondition (out of scope, a host-wide PROTECTIVE match, or no approved/eligible/overdue vuln). Should never happen in a correct run — it also logs ERROR and degrades the run. Seeing this string in a real export means an upstream bug in `evaluate_asset`, not a normal outcome — go find what let an inconsistent asset reach `_commit_phase`. |
| **There's no "why is this Quarantined" field** | Not a gap — Quarantine has exactly one cause. For *which* findings drove it, read `vulnerabilities[]` for `lifecycle_phase: "Quarantine"` + `is_approved: true`. |
| `is_excluded` is `False` on a VIP or safety-capped asset | It covers only OU Exclusion / Minimum System Age. Check `is_vip` and `exemption_categories` separately. |
| `exemption_categories` is `[]` on an apparently-exempt host | Check `in_scope` first — A3 never runs for an out-of-scope asset. If `in_scope` is `True` and it's still empty, that's worth investigating. |
| `days_until_quarantine` is `infinite_days` on a `PreQuarantine` asset | The signature of a **cap-only hold**: the asset is held by X1, and a capped plugin isn't counting down. Every other Pre-Quarantine host reports a real number. See §11. |
| `days_until_quarantine` is a real number on a `Compliant` asset | Expected. The field forecasts when the host *becomes* quarantine-eligible, so a finding still under its `min` threshold counts. `infinite_days` there means suppressed, gated, or no findings — not "healthy". See §11. |
| `ad_distinguished_name` is `""` | Genuinely "Not in AD" (`scope_exclusion_reason` confirms), normalized from AD's `None`. |

Two combinations worth calling out as *no longer possible*:
- `is_q_eligible: true` + `lifecycle_phase: "Compliant"` now means **out of scope only**. Before 2026-09-09 the X1 cap also produced it; it now yields `PreQuarantine`.
- An asset with any `Quarantine`-phase finding can no longer be `Compliant` unless it is out of scope — it is always Quarantine or Pre-Quarantine.

---

## 8. FAQ

### If system X is in the ETP CSV with some "Quarantine" setting, will it get quarantined even if it isn't vulnerable?

**No — and there is no such setting.** The ETP CSV schema is exactly
`Hostname, PluginID, Justification, Expiration Date`. Nothing in ETP *adds* a
host to Quarantine; it is exclusively a suppressor (V1, ABSOLUTE), forcing a
matching `(host, plugin)` finding to `Compliant`/`is_q_eligible=False`. A
force-quarantine list (`plugins_always_q`) once existed in `settings.toml` but
was **deleted** as unreachable config — it isn't in the code at all.

More fundamentally, Quarantine is only reachable via a real finding that ages
past its threshold and gets approved. If Tenable reports nothing for a host,
no `VulnRecord` and no `AssetRecord` exist for it this run, and ETP membership
is irrelevant — there's nothing to exempt.

### If a system is in ETP as exempt, but it isn't seen in Tenable at all this run, what happens?

Nothing ETP-related — V1 only runs for findings Tenable actually returned.

What matters is whether the host is still in one of the four AD groups from a
prior run. Phase 6 diffs **AD membership** against `target_phases`, built only
from this run's Tenable-derived assets. A host absent from Tenable has no
entry, so the reconciler treats its target as `Compliant` — the "ghost host"
cleanup path. In a Quarantine group → `REMOVE` (gated on an online check).
In a Pre-Quarantine group → removed too, no online check required. ETP never
enters into it.

### If a system is protectively exempt (VIP / OU / Min-Age) and is already in the real AD Quarantine group, does it get released?

**Yes, as a tier change to Pre-Quarantine, not a full release.** A3 downgrades
the target phase, so the reconciler emits **both** a `REMOVE` from Quarantine
and an `ADD` to Pre-Quarantine in the same run (audit-logged with
`"tier change, not a release"`). The Quarantine `REMOVE` requires the host
online; the Pre-Quarantine `ADD` does not — so an offline host can sit in
**both** groups until a later run completes the removal.

The approval is **not** discarded: `prune_stale` keys on the *vuln's*
`lifecycle_phase` staying `Quarantine`, which it does (A3 acts at asset level).
So the approval sits valid and unconsumed for as long as the exemption blocks
it — and if the exemption ever stops matching (VIP revoked, host ages past
`min_system_age`, OU changes), the next run honors that still-valid approval
and quarantines the host with **no new approval needed**. A VIP/OU/age-exempt
host can look "approved and Pre-Quarantine" for a long time, and that approval
is a live landmine, not an inert record.

### If a system is exempted via ETP or the global plugin exemption, and that was its only driver, does it get released?

Yes, and this one *is* a full release. V1/V2 suppress the finding to
`Compliant`, so with no other driver the asset computes `Compliant`, the
reconciler sees no target, and issues a `REMOVE` for each group that holds it.
Once every planned removal for the host has succeeded (or was verified already
absent), `ApprovalStore.remove_all_for_host` and
`SnapshotManager.remove_all_for_hosts` purge all persisted state for it. An
offline host's Quarantine removal is skipped, and then nothing is purged. If other overdue vulns remain, none of this
applies — only that one finding stops counting.

### What does the mass-action safety cap (`max_systems_per_plugin`) actually do to an already-quarantined host?

**As of 2026-09-09: it demotes it to Pre-Quarantine and keeps the approval.**
X1 revokes `is_q_eligible` on every vuln driven by the capped plugin,
regardless of approval, but leaves `lifecycle_phase` at `Quarantine`. The asset
is then held at Pre-Quarantine, tagged `"Max Systems Per Plugin"`, with
`exemption_downgrade_applied: true` and `days_until_quarantine: 9999`. In
reconciliation that's a tier change — `REMOVE` from the Quarantine group
(online check required) plus `ADD` to Pre-Quarantine — so the host stays in a
real AD group and under review, and because the target phase isn't `Compliant`,
Phase 6's release GC does **not** purge its approvals. When the plugin's
prevalence falls back under the cap, the still-valid approval re-arms and the
host quarantines again with no new signature.

This is a deliberate change. Previously the asset fell all the way to
`Compliant`, which released it from the Quarantine group outright *and* let the
release GC purge the approval that put it there — so a host that had already
been signed off needed a brand-new human approval once the cap lifted.

The cap is **scoped to the capped plugin, not the host**: if the same asset also
carries a different, non-capped, approved overdue finding, it still reaches
full Quarantine on that finding's account. (Getting this wrong is easy — an
earlier draft of the change tagged the host globally, which tripped
`_commit_phase`'s guard, blocked legitimate Quarantines and degraded the whole
region's run. The guard now reads host-wide categories only.)

### Can a specific plugin be exempted from the cap entirely?

Yes — list its plugin ID in `settings.toml`'s `[quarantine.exemptions].max_sys_q_overrides`.
Unlike the cap itself, this is a full bypass, not a raised threshold: a listed
plugin is simply never counted toward `max_systems_per_plugin`, so it can never
trip the cap no matter how many hosts share it. It's also silent — a bypassed
finding gets no tag (`exemption_categories` stays empty for X1's part,
`suppression_reason` stays `""`), identical to a finding that was simply never
near the limit. This mirrors the legacy PowerShell GUI's documented
`MaxSysQPerPlugin Over-Ride` field, which — it turns out — was never actually
wired up in the legacy system either (see CLAUDE.md); this is a new, working
implementation of that long-standing intent, not a restoration.

### If I approve a host in the snapshot's `exempted` bucket, does it get quarantined?

No. `promote_to_approvals` reads `pending_approval` only and explicitly skips
`exempted`. Even if an approval existed by other means, A3's downgrade is
unconditional on the categories matching and runs after A2, so it would cap the
result to Pre-Quarantine every time — the approval sits inert until the
exemption stops matching.

### What does `in_snapshot: true` actually guarantee?

That this asset (or finding) is part of the exact set `approve_pending: true`
would sign off right now — nothing more. It does not mean the host is currently
unquarantined, and it does not mean it will definitely be quarantined once
approved: a protective exemption matched afterward can still cap it.

### A host is in the Pre-Quarantine AD group but `pre_quarantine_reason` is blank. Is that a bug?

**No, and it is the case `phase_reason` was added for.** `pre_quarantine_reason`
describes *this run's phase*, not AD group membership. A host can be in the
group from a previous run while this run's phase is Compliant (it got
remediated, or an ETP row now covers its only driver), Quarantine (it is moving
*up* a tier), or out of scope — and in all three the field is correctly empty
because the asset is not at Pre-Quarantine.

Read `phase_reason` for the explanation, `ad_group_state` for where AD actually
has it, and `reconciliation_actions` for what this run tried to do about it. If
a host is in a Pre-Quarantine group and the run planned no action for it, the
target and the reality already agree.

The one case none of these can explain is a host **absent from this run's
Tenable results entirely** — a "ghost host". It has no `AssetRecord`, so it has
no export line at all; the reconciler still catches it by diffing AD membership
and releases it. Look for it in the execution report's `[Actions Detail]` and
in the audit log, not the export.

### A machine is stuck in Quarantine and never gets released. How do I tell why?

Read three fields on its export line, in order:

1. **`phase_reason`** — if it still names an approved overdue finding, the run
   *intends* it to be quarantined and there is nothing to release.
2. **`is_online`** — `false` means the release was planned and skipped because
   the host did not answer ICMP. That is a designed-for deferral (S-02), not a
   failure: the run still exits 0 and a later run will retry. This is the field
   that used to be unavailable, leaving the diagnosis to guesswork.
3. **`reconciliation_actions`** — `REMOVE <group>: SKIPPED_OFFLINE` confirms it;
   `FAILED` means the AD write itself was rejected (that one *does* degrade the
   run to a non-zero exit). A remove AD answers with "not a member" is verified
   on the run's domain controller first: verified absent reads `EXECUTED` and
   counts as `Already Absent (verified)` in the report; still a member, a
   different object of the same name, or a nested-only member is `FAILED`, and
   the `*_failed` audit record says which (`failure_reason`).
4. **`would_supersede_identities`** — non-empty means an older Tenable agent
   identity of the same machine is still exported beside it, and the more severe
   of the two drives the group. See §11.

If `is_online` is `null` and `reconciliation_actions` is empty, no release was
ever planned — go back to step 1, because the run still considers the host
quarantine-worthy.

### Why does a host show `lifecycle_phase: "PreQuarantine"` while its finding shows `"Quarantine"`?

Because they answer different questions. The per-vuln phase is the finding's own
age verdict (V1–V3) — "this finding is past its deadline". The asset-level phase
is the outcome after approval, exemptions and the safety cap. A finding at
`Quarantine` on a host at `PreQuarantine` means exactly one of: no approval yet
(`pre_quarantine_reason: "Unapproved Q Vuln (Fallback)"`), a protective
exemption (comma-joined categories), or the safety cap
(`"Max Systems Per Plugin"`). `pre_quarantine_reason` tells you which.

---

## 9. `quarantine_state_<region>.json` — the state file

One file per region, holding two independent sections merged by
`QuarantineStateFile`. This is the only significant persisted state; the export
is never read back in.

### `approvals` — what Quarantine actions are authorised

One entry per `(host, plugin)` sign-off, keyed `short_name(dns_name):plugin_id`
(`approval_key`). The short name is the key because Tenable's `dns_name` format
is **not stable for the same host across runs** (FQDN vs. short name, varying
domain suffixes and casing); an approval keyed on the exact string silently
stopped matching the moment it drifted, and the host then sat in
`pending_approval` forever. `load()` re-keys through `approval_key`, so an
existing exact-FQDN state file migrates on first read.

| Key | Meaning |
|---|---|
| `dns_name`, `plugin_id` | The pair authorised. |
| `approved_at`, `approved_by` | When and by whom (the bulk-approval flag's operator). |
| `severity` | The finding's severity at promotion time, copied from the snapshot record. Informational — nothing re-checks it — but it is a **required** key on load: `ApprovalStore.load` reads `item['severity']` directly, so an approval hand-edited without it raises rather than loading silently. |
| `uuid_at_approval` | The asset UUID at promotion time. Never matched against anything (approval identity is `short_name:plugin_id`); it is there so a re-imaged host that comes back under a new UUID can be recognised by eye. Optional on load, unlike `severity`. |
| `approved_phase` | The lifecycle phase the finding was at **when it was approved**. `is_approved()` honours **only** records where this is `Quarantine` — an approval that cannot be traced to a finding which had actually reached Quarantine is inert. |
| `approved_from_snapshot` | The snapshot timestamp the promotion read. |

An approval is removed by exactly two paths: Phase 3.3 `prune_stale` (this
run's evaluation no longer justifies it, for hosts present in this run's
inventory), and Phase 6's release GC (gated on a *successful* AD removal).
Nothing else ever revisits it.

### `snapshot` — the list an authorizer acts on

Regenerated every run. A top-level `timestamp` (the value an approval's
`approved_from_snapshot` records), three buckets under `status`, and a `counts`
block.

**Every record in all three buckets has the same base keys** (they share one
`make_record()` factory); only `reason` differs, and it appears on `exempted`
records only.

| Key | Notes |
|---|---|
| `dns_name`, `uuid` | Identity. |
| `is_vip` | |
| `os` | `AssetRecord.ad_operating_system` — **renamed** in this file. |
| `tenable_os` | `AssetRecord.tenable_operating_system` — diagnostic only. |
| `lifecycle_phase` | This run's final **asset-level** outcome. **Not** the same as the per-vuln `phase` values nested under `vulnerabilities` below, which are pre-approval and pre-exemption. |
| `asset_type` | `"server"` / `"workstation"` / `"unknown"`. |
| `is_virtual` | Whether this host's identity came from the virtual-host rule rather than Tenable's UUID (diagnostic only). Worth a reviewer's attention here because a virtual desktop and the physical host it is named after look alike on a list where every other field matches. |
| `phase_reason` | The §3 explanation, so a reviewer can read *why* without opening the export. |
| `in_scope`, `scope_exclusion_reason`, `ad_distinguished_name` | Scope verdict. |
| `is_q_eligible`, `pre_quarantine_reason`, `exemption_categories`, `exemption_downgrade_applied` | Eligibility and exemption state. |
| `in_snapshot` | `True` only on records for an asset in `pending_approval` — but present on **every** record so the actionable list can be filtered without knowing which bucket you are in. *(Fixed 2026-09-10: an asset in both `approved` and `pending_approval` used to ship a stale `false` on its approved record, because that record was built before the pending branch had run.)* |
| `reason` | **`exempted` records only**, omitted entirely elsewhere. The human-readable detail of what shielded the host, with `"; Max Systems Per Plugin"` appended when capped drivers are in it. |
| `vulnerabilities[]` | The subset of findings relevant to *that bucket* — not all of the asset's findings. Each carries `plugin_id`, `plugin_name`, `severity`, `phase`, `days_until_quarantine`, `age`, `first_seen`, `last_seen`, `is_approved`, `suppression_reason`, plus three triage aids from the enrichment block (§4): `risk_factor`, `cvssv3_base_score`, `vpr_score`. Those three and no more: `severity` alone is Tenable's four-way bin, so a list of twenty Criticals is undifferentiated, and these are the numbers that rank *within* a bin — but this file is read-modify-written every run, and the full enrichment set is already in the export under the same `(dns_name, plugin_id)` identity. They are inputs to a human's judgement, never to a rule: `promote_to_approvals` does not read them. |

**Deliberately absent from snapshot records: `is_online` and
`ad_current_groups`.** The snapshot is generated in Phase 4 and those are not
observed until Phase 6, so they would be nothing but their defaults here. They
are in the export instead.

### Bucket routing, and why the three counts overlap

- Drivers are partitioned into **approved**, **eligible** (overdue, unapproved,
  uncapped) and **capped** (X1). A capped finding is still a driver: it keeps
  `lifecycle_phase == "Quarantine"` and loses only `is_q_eligible`.
- Approved drivers always produce their own `approved` record.
- If a **host-wide** shield matches (OU / Min-Age / VIP — never the
  plugin-scoped cap tag), it covers the asset's entire overdue population:
  approved + eligible + capped merge into **one** `exempted` record.
- With **no** host-wide shield the groups answer separately and land in
  *different* buckets: eligible → `pending_approval`, capped → `exempted`.

So an asset holds **at most one record per bucket** but can legitimately hold
records in **two** — which is why `pending_approval + exempted + approved` can
exceed the number of assets involved. `counts.snapshot_assets` is the distinct
total that reconciles them (§10).

### The `counts` block

Every key `SnapshotManager` writes, in file order. These are the same numbers
as its one-line summary in the run log (`extra={"snapshot_counts": ...}`), so
either source answers the same question.

| Key | Population |
|---|---|
| `total_assets` | Every asset in this run's inventory — the same number the export has lines for. |
| `vuln_q_eligible` / `asset_q_eligible` | Findings, then assets, with `is_q_eligible` — **every** asset, in scope or not. |
| `vuln_q_eligible_in_scope` / `asset_q_eligible_in_scope` | The same two over assets that survived `A1`: the actionable subset. The difference between the pairs is exactly "vulnerable, but outside ARMOR's remit" (§10). |
| `out_of_scope` / `out_of_scope_by_reason` | `A1` gate hits, total and split by `"Not in AD"` / `"Non-Windows OS"` / `"Unknown OS"`. |
| `in_snapshot` / `pending_approval` | The authorizer-facing queue. **Identical by construction** — both names exist because the export field is `in_snapshot` and the bucket is `pending_approval`, and a reader should not have to know they are the same number. |
| `snapshot_assets` | **Distinct** assets in ≥1 bucket. The one that reconciles the three bucket counts, which can sum higher (above). |
| `overdue_in_scope` | In-scope assets with ≥1 `Quarantine`-phase finding — everything the snapshot *could* have listed. Identity 9's left side (§10). |
| `aging` | In-scope assets with **no** overdue driver but ≥1 finding at `PreQuarantine` phase: **counted, never listed**, because there is nothing to approve yet and listing them is what made the list's meaning unrecoverable. Per-host detail is in the export. |
| `exempted` / `exempted_by_category` | Assets routed into the `exempted` bucket, then the tags that put them there — every host-wide category the asset matched, plus `"Max Systems Per Plugin"` if capped drivers are in the record. A host matching two counts once in the first and twice in the second. |
| `exemption_downgrades_applied` | Assets whose `exemption_downgrade_applied` is set — a match that **actually blocked** a Quarantine. Counted over every asset, not just bucketed ones, and normally far below `exempted`: most matches block nothing because the asset was not headed for Quarantine anyway. |
| `approved` | Assets in the `approved` bucket. |

---

## 10. Counts, and which number must equal which

`ExecutionReport` prints a `[Reconciliation]` block of **ten conservation
identities**. They exist because a report can be internally consistent and
still wrong: a fetch that silently returned half the records, or a counter that
stopped being incremented after a refactor, both produce a *smaller* report
that looks perfectly healthy on its own.

Each identity's two sides come from **independent sources**, which is what
makes it a check rather than algebra — with identity 9 the one partial
exception, noted below. A mismatch is a defect in the
**counters**, not in the AD actions the run already took — so it is logged at
ERROR with a `reconciliation_failures` field and flagged in the summary, but it
deliberately does **not** degrade the run. A broken tally must not stop a region
from being quarantined.

| # | Identity | Left | Right |
|---|---|---|---|
| 1 | Tenable records accounted for | `tenable_records_fetched` (Phase 1) | `vulns_parsed` + parse failures (from `RunStatus`) |
| 2 | Findings reached inventory | `vulns_parsed` | `vulns_in_inventory` + identifier-less + `duplicates_collapsed` + `superseded_findings` (0 unless `supersede_stale_agents` is on) |
| 3 | Findings have a phase | `vulns_in_inventory` | `sum(vuln_phase_counts)` |
| 4 | Assets have a phase | `total_assets` | `sum(asset_phase_counts)` |
| 5 | Assets have a type | `total_assets` | `sum(asset_type_counts)` |
| 6 | Overdue assets split cleanly | `overdue_asset_count` | quarantined + `sum(q_eligible_blocked_counts)` |
| 7 | Quarantine lists match phase count | `len(quarantine_server) + len(quarantine_workstation)` | assets at `Quarantine` |
| 8 | Pre-Quarantine lists match phase count | the two Pre-Q lists | assets at `PreQuarantine` |
| 9 | **Snapshot covers the overdue population** | `counts.overdue_in_scope` — in-scope assets with ≥1 `Quarantine`-phase finding | `counts.snapshot_assets` — distinct assets in ≥1 snapshot bucket |
| 10 | **Planned actions accounted for** | `ReconciliationPlan.total_actions` | `len(report.actions)` + actions dropped for missing group config |

Identities 9 and 10 are new (2026-09-10). 9 is what makes the snapshot queue
reconcilable at all; 10 closes a real hole — an action dropped because the
region had no AD group name configured for it was a bare warning that reached
no counter, so `len(report.actions)` silently under-counted the plan.

**Identity 9 is the weaker of the ten, and worth knowing why.** Both sides are
`SnapshotManager`'s own counters, read off the `counts` block
(`ExecutionReport` copies them in; it does not recount). They are incremented
by different logic in the same per-asset loop — `overdue_in_scope` on the
overdue-and-in-scope test, `snapshot_assets` only once the asset has actually
landed in a bucket — so it does catch what it was added for: a routing branch
that stops firing, which otherwise just produces a shorter list that looks
healthy. What it cannot catch is anything that skips the loop iteration
entirely, since that drops both sides together. Read it as a check on the
routing, not on the population.

**One identity was removed rather than kept**: "Scope exclusions accounted
for" compared `out_of_scope_count` against `sum(scope_exclusion_counts)`, but
the former is *defined* as the latter — both sides were the same expression, so
it could never fail. It was algebra dressed as a check, and it made the
headline overstate coverage by one. That population is already covered by
identity 4.

### Report lines and log fields added by the phase 1 hardening

| Report text (execution report) | Phase 6 structured record field | Meaning |
|---|---|---|
| `Domain Controller: <dc>` (or `(serverless)`) | `domain_controller` | The one DC every AD read and write of the run went to. |
| `Already Absent (verified): N` | `actions_already_absent` | REMOVEs AD answered "not a member" and the run verified on that DC. A subset of executed actions, not a separate outcome. |
| `Superseded Agent Identities: N (M findings dropped)` | `superseded_assets`, `superseded_findings` | Stale agent identities removed in Phase 1. Always 0 while `supersede_stale_agents` is off. `M` is the fourth term of identity 2. |
| `Would Supersede (setting off, nothing removed): N identities (M findings)` | `would_supersede_assets`, `would_supersede_findings` | What the setting would remove if it were on. In no identity, since nothing was removed. |

The run log also carries `Records fetched per repository` (Phase 1) on every
run.

### The three numbers people expect to add up, and why they don't

**Snapshot buckets.** `pending_approval + exempted + approved` is **not** the
number of assets in the snapshot, and is not meant to be. Read
`counts.snapshot_assets` for that. The overlap is deliberate: a shielded host
whose drivers are already approved appears in both `approved` and `exempted`,
because listing it under `approved` alone would read as "this will be
quarantined" when the shield guarantees it will not.

**Eligibility totals.** Four numbers, two populations, deliberately not merged:

| | Every asset | In-scope only |
|---|---|---|
| **Findings** | `vuln_q_eligible` | `vuln_q_eligible_in_scope` |
| **Assets** | `asset_q_eligible` | `asset_q_eligible_in_scope` |

The plain pair is true vulnerability exposure, including hosts ARMOR cannot act
on. The `_in_scope` pair is the actionable subset. **Their difference is exactly
"vulnerable, but outside ARMOR's remit."** Vuln-level and asset-level are also
kept apart on purpose — an asset with three eligible findings counts once in one
and three times in the other, and merging them is what made the totals look
irreconcilable.

**Blocked reasons vs. exemption categories.** `q_eligible_blocked_counts`
records **one** reason per host (the most final: scope gate > safety cap > A3
exemption > missing approval), so it sums to exactly `overdue_asset_count`
minus quarantined assets. `exemption_category_counts` records **every** category
a host matched, so it can sum higher. They can name different reasons for the
same host, and that is not a bug: an overdue, unapproved, VIP host carries both
`"Unapproved Q Vuln (Fallback)"` (what `pre_quarantine_reason` keeps) and a VIP
category, and the exemption is the more final answer because approving that host
would change nothing.

**`overdue_asset_count` vs. `asset_q_eligible_count`.** Deliberately different
populations. The latter is read *after* X1 has revoked `is_q_eligible`, so a
safety-capped host silently drops out of it. A finding's `lifecycle_phase`
survives the cap, which makes `overdue_asset_count` the stable total and the
correct denominator for identity 6.

---

## 11. Two things that confuse people, in detail

### `days_until_quarantine` reads "never" — which of four causes is it?

The value equals `[quarantine].infinite_days` (default `9999`). Four distinct
causes, and the export can tell them apart:

| Cause | How to confirm | Notes |
|---|---|---|
| **Out of scope (A1)** | `in_scope: false`, and `scope_exclusion_reason` says which of the three gates | Usually the bulk of them. *Fixed 2026-09-10*: this path hardcoded `9999` instead of reading `infinite_days`, so a retuned config left out-of-scope hosts disagreeing with every other "never" path — and with `utils/decision_oracle.py`, which already read the config value. |
| **Every finding suppressed** | every entry in `vulnerabilities[]` has a non-empty `suppression_reason` (`ETP Exemption` / `Global Plugin Exemption` / `Mass-Action Safety Cap`) | `phase_reason` names the tally explicitly. |
| **A severity with no configured threshold** | the finding's `severity` has no row in `[quarantine.severity_thresholds]` | `Info` always lands here — `settings.toml` configures only Critical/High/Medium/Low — as does any Tenable severity rename, which `from_dict` coerces to `Info`. Live runs filter `severity = '1,2,3,4'` so `Info` is normally absent, but `--mock-data` and a rename both reach it. This now logs at **WARNING** (once per distinct severity), not DEBUG. |
| **No findings at all** | `vulnerabilities: []` | Not reachable in a real run — an asset exists *because* a finding needed a home. |

*Fixed 2026-09-10*: cause 3 used to compute `max(0, 9999 - age)`, so a
90-day-old `Info` finding reported **9909** — a plausible-looking number that
meant nothing, and that no consumer could recognise as "never". The infinite
case is now assigned the sentinel directly, so
`days_until_quarantine == infinite_days` is a reliable test.

### Short-name collisions — what one actually tells you

Two or more Tenable asset records normalised to the same AD join key
(`AssetRecord.name` — lowercased, domain suffix stripped). **AD holds exactly
one computer object per short name**, so only one of those records can drive an
AD action. `Pipeline._build_reconciliation_inputs` picks the winner by most
severe `lifecycle_phase` (ties broken by `in_scope`, then `dns_name`, so the
pick is deterministic rather than dependent on Tenable's pagination order), and
sources the target phase, the server/workstation flag and the AD identity all
from that same winning record — so the phase a host reconciles to and the
identity used to act on it can never come from two different Tenable records.

**The losing records' findings still count in every eligibility total and every
phase distribution, but drive no AD action.** That is the part worth
understanding: the numbers include them, the AD outcome does not.

Three causes, and they are not equally benign:

1. **The same physical host under two Tenable UUIDs** — a stale agent identity
   left behind by an agent reinstall or a re-image. By far the most common. Not
   harmless: the stale record's frozen findings never age out of eligibility and
   can hold the host in Quarantine for as long as Tenable keeps them. When the
   pair is provable (same AD name, a corroborating FQDN, NetBIOS, MAC or IP, the
   old identity last seen before the new one first appeared), the survivor lists
   the old one in `would_supersede_identities`; with
   `[quarantine].supersede_stale_agents = true` the old identity is removed in
   Phase 1 instead and there is no collision.
2. **A genuine cross-domain collision** — `host01.corp.local` and
   `host01.dmz.local` are **two different machines**, and ARMOR can only ever
   act on one of them. The other is silently unmanaged.
3. **Tenable holding both an FQDN record and a short-name record** for one host.

Where to look: `short_name_collision_with` on each affected asset in the export
(§3) — compare the two records' `uuid`, `first_seen` dates and findings to tell
cause 1 from cause 2 — plus the `[Short-Name Collisions]` section of the
execution report, a WARNING per collision in the run log, and the
`short_name_collision_detail` field on the Phase 6 structured log record.

Note that the reconciler makes the **opposite** assumption on the AD side: it
takes AD computer short names to be unique across the domain, and does not
verify it. Two AD rosters contributing the same short name from different
domains would merge with no signal.

---

## Appendix: real output from the actual engine

Abridged lines from `risk_exposure_<region>.jsonl`, produced by running
hand-built assets through the real engine + snapshot + export code.

**Overdue, unapproved Critical, no exemption** — the actionable backlog case:

```json
{
  "dns_name": "host02.corp.local",
  "vulnerabilities": [
    { "plugin_id": "101", "severity": "Critical", "lifecycle_phase": "Quarantine",
      "age_in_days": 20, "days_until_quarantine": 0, "is_q_eligible": true,
      "is_approved": false, "in_snapshot": true, "suppression_reason": "" }
  ],
  "ad_operating_system": "Windows Server 2019",
  "is_server": true, "in_scope": true,
  "lifecycle_phase": "PreQuarantine", "is_pre_quarantined": true,
  "is_q_eligible": true,
  "exemption_reason": "", "exemption_categories": [],
  "exemption_downgrade_applied": false,
  "in_snapshot": true, "snapshot_buckets": ["pending_approval"],
  "pre_quarantine_reason": "Unapproved Q Vuln (Fallback)",
  "days_until_quarantine": 0
}
```

**VIP host, same finding, already approved** — still downgraded, and note
`exemption_reason` is the generic tag while `vip_reason` carries the method:

```json
{
  "dns_name": "host04.corp.local",
  "vulnerabilities": [
    { "plugin_id": "103", "severity": "Critical", "lifecycle_phase": "Quarantine",
      "is_q_eligible": true, "is_approved": true, "in_snapshot": false,
      "suppression_reason": "" }
  ],
  "is_vip": true, "vip_reason": "VIP GROUP: Executives",
  "lifecycle_phase": "PreQuarantine", "is_pre_quarantined": true,
  "exemption_reason": "VIP Fallback",
  "exemption_categories": ["VIP Fallback"],
  "exemption_downgrade_applied": true,
  "in_snapshot": false, "snapshot_buckets": ["approved", "exempted"],
  "pre_quarantine_reason": "VIP Fallback",
  "days_until_quarantine": 0
}
```

**Safety-capped host** (plugin shared by `max_systems_per_plugin`+ hosts, its
only driver) — held at Pre-Quarantine, approval preserved:

```json
{
  "dns_name": "host01.corp.local",
  "vulnerabilities": [
    { "plugin_id": "999", "lifecycle_phase": "Quarantine", "is_q_eligible": false,
      "is_approved": true, "suppression_reason": "Mass-Action Safety Cap" }
  ],
  "lifecycle_phase": "PreQuarantine", "is_quarantined": false,
  "is_q_eligible": false, "is_excluded": false,
  "exemption_reason": "",
  "exemption_categories": ["Max Systems Per Plugin"],
  "exemption_downgrade_applied": true,
  "snapshot_buckets": ["exempted"],
  "pre_quarantine_reason": "Max Systems Per Plugin",
  "days_until_quarantine": 9999
}
```

**The same three hosts, showing only the 2026-09-10 fields** — this is what
makes each line self-explaining without a second trip to Tenable or AD:

```json
{ "dns_name": "host02.corp.local",
  "asset_type": "server",
  "phase_reason": "PreQuarantine: overdue and blocked only on a missing approval - plugin 101 \"MS17-010\" (Critical, first seen 2026-08-21, age 20d, 5d past its 15d threshold)",
  "phase_driver_plugin_id": "101", "phase_driver_severity": "Critical",
  "phase_driver_first_seen": "2026-08-21T00:00:00+00:00", "phase_driver_age_days": 20,
  "is_online": null,
  "ad_group_state": "pre_quarantine",
  "ad_current_groups": ["CON_PreQ_SVR_Systems"],
  "reconciliation_actions": ["ADD CON_PreQ_SVR_Systems: EXECUTED"],
  "region": "CON", "run_id": "a1b2c3d4", "run_timestamp": "2026-09-10T14:02:11+00:00" }

{ "dns_name": "host04.corp.local",
  "phase_reason": "PreQuarantine: would have quarantined, downgraded by VIP Fallback [VIP GROUP: Executives] - plugin 103 (Critical, first seen 2026-08-01, age 40d, 25d past its 15d threshold) (already approved - the approval sits valid and unconsumed, and will fire with no new signature the moment the exemption stops matching)" }

{ "dns_name": "host01.corp.local",
  "phase_reason": "PreQuarantine: held by the mass-action safety cap - at least 300 hosts share this plugin this run, so it cannot drive a Quarantine on its own - plugin 999 (Critical, first seen 2026-08-01, age 40d, 25d past its 15d threshold, suppressed by Mass-Action Safety Cap)" }
```

And the release case the `is_online` field exists for — a host AD still has in
Quarantine, which this run wanted to release and could not:

```json
{ "dns_name": "stuck01.corp.local",
  "lifecycle_phase": "Compliant",
  "phase_reason": "Compliant: every one of its 2 finding(s) was suppressed (2 x ETP Exemption) - vulnerable, but no rule counts it",
  "is_online": false,
  "ad_group_state": "quarantine",
  "ad_current_groups": ["CON_Quarantined_WS_Systems"],
  "reconciliation_actions": ["REMOVE CON_Quarantined_WS_Systems: SKIPPED_OFFLINE"] }
```

(Fields omitted for brevity — `uuid`, `ip_address`, `netbios_name`,
`mac_address`, `hostname`, `name`, `plugin_ids`, `ad_last_logon`,
`ad_created_date`, `tenable_operating_system`, `ad_member_of`,
`ad_distinguished_name`, `is_workstation`, `scope_exclusion_reason`,
`short_name_collision_with`, and the remaining per-vulnerability fields from
§4 — are all present and follow the rules above.)
