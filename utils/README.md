# Proving ARMOR-III works in production

> **Role of this document**: **the reference for each verification tool** - what it proves, what it
> compares against, and what it cannot tell you. One entry per tool.
>
> It is deliberately not the other docs. [`../docs/production_verification.md`](../docs/production_verification.md)
> is the short "what to run and when" version of this page. [`../docs/operations.md`](../docs/operations.md)
> is the troubleshooting runbook that sends you here with a specific symptom in hand.

These are read-only tools for demonstrating - with evidence, on live data - that
a pipeline run did the right thing, and for locating exactly where it did not.
Nothing here writes to Active Directory, the state file, or the export.

The spot-check you would do by hand - open a host in Security Center, compare
First Seen and severity against the export, decide whether the phase looks
right - is the correct instinct. These tools do that comparison for every host
and every finding at once, and then do the same for Active Directory, the
review snapshot, the approval store and the audit log.

```bash
python utils/selftest.py                          # first: prove the tools catch faults
python src/main.py --region CON                   # the run being verified
python utils/run_all.py --region CON --tenable --ad
```

## What "proving it works" means here

The system's output is the membership of four AD security groups. That output is
correct only if four independent things hold, and each tool proves exactly one
of them:

| Claim | Proven by | Against what |
|---|---|---|
| The data we read from Tenable is what Tenable holds | `verify_tenable_parity.py` | a fresh, independently-paged SC query |
| The rules were applied correctly to that data | `verify_decisions.py` | a second implementation of the rules (`decision_oracle.py`) |
| The AD facts we decided from are what AD holds, and AD ended up where we intended | `verify_ad_parity.py` | live LDAP reads |
| Every change is accounted for, and nothing else happened | `verify_audit_trail.py` | the audit log vs. pre-run rosters and targets |
| The artifacts humans read agree with each other | `verify_state_consistency.py` | export vs. snapshot vs. approvals vs. reported counts, plus per-asset invariants re-derived from the export's own strings |

Plus three tools that answer questions rather than assert:

| Tool | Question |
|---|---|
| `count_funnel.py` | "Why did 41,900 findings turn into 12 quarantined machines?" (every drop measured and attributed - parse failures, identifier-less rows and collapsed duplicates are each counted, so any residual is genuinely unexplained) |
| `trace_host.py` | "Why is *this* machine quarantined / not quarantined?" |
| `preview_run.py` | "What would the next run do?" and "did this run converge?" |
| `ise_compare.py` | "If ISE did the enforcing, what would it have applied?" Reads the export and two ISE lists with a read-only account; no write path exists in the code (`ise_readonly.py` builds GET only). Not part of `run_all.py`. Needs `ARMOR_ISE_PASSWORD`, an `https://` URL and `--policy KEY=NAME` for the four tiers; `--counts-only` removes host names. |
| `release_blockers.py` | "Why would each quarantined host be released - or not?" Reads a kept preview sandbox; read-only. |
| `approval_exceptions.py` | "Which pending approvals are clear, and which carry a reason to look first?" Reads a copy of `data/`; read-only; changes no decision. |

## The runbook

Run the checks straight after the pipeline, from the same host. Live data moves;
the longer you wait, the more of the delta is drift rather than defect.

```bash
# 1. Before trusting the tooling at all, on this machine
python utils/selftest.py

# 2. The run under test
python src/main.py --region CON --debug        # --debug is worth it: see below

# 3. Full verification
python utils/run_all.py --region CON --tenable --ad --json verify_CON.json

# 4. Convergence: a preview straight after a clean run must plan nothing
python utils/preview_run.py --region CON --expect-no-actions

# 5. Anything that came back FAIL, per host
python utils/trace_host.py --region CON --host <name> --tenable --ad
```

**Run the pipeline with `--debug` on the runs you intend to verify.** At INFO
the reconciler does not log the group rosters it diffed, so
`verify_audit_trail.py` has to fall back to each computer's `memberOf` as
recorded during enrichment - a second view of the same fact, which can be
incomplete. With `--debug` it compares against the exact sets the reconciler
used, and reports at FAIL instead of WARN.

Exit codes: `0` nothing failed, `1` at least one FAIL (or any WARN with
`--fail-on warn`), `2` the tool itself could not run. Every tool takes
`--json <path>` for a machine-readable copy of the same result.

## Reading the output

Findings come at three severities:

- **FAIL** - a real disagreement. Two sources of truth say different things, or
  an invariant that must always hold does not.
- **WARN** - something a human should look at, but not proof of a defect: an
  orphaned approval, a short-name collision, the mass-action cap firing, a host
  whose AD `operatingSystem` is blank.
- **INFO** - expected and explained: a release deferred because the host was
  offline (S-02), a finding first seen after the run, a ghost-host release.

Each finding names the subject (`host` or `host:plugin`), what was expected,
what was found, and the inputs behind it, so it can be taken to the Security
Center console or ADUC without re-running anything.

`Subjects compared per check` is deliberately printed alongside the findings. A
check with zero comparisons and zero findings is not a pass - it is a check that
never ran on anything, which is how a verification suite ends up green while
proving nothing.

## Not covered: the SQUIRE export

Nothing here verifies `<REGION>_SQUIRE_Data.json` (see CLAUDE.md, **SQUIRE
export**). It is the one run artifact with no independent recount, so treat a
green board as saying nothing about it.

The check worth adding is a real one rather than algebra: the file is derived
entirely from fields the export already carries (`ad_current_groups`, each
finding's `lifecycle_phase` and `suppression_reason`), so its three buckets can
be recomputed from `risk_exposure_<region>.jsonl` alone and compared to what is
on disk - the same shape as `recompute_snapshot`. It has not been added yet
because it costs what every tool here costs: a second implementation of the
bucketing rules that drifts the moment the engine changes, and a stale one
produces false FAILs on a clean run, which this file argues at length is worse
than no check at all. If you add it, plant the matching defect in
`selftest.py` in the same change.

Nothing here **writes** it either, `preview_run.py` included. That one runs the
real pipeline, so Phase 7 does try - and `[paths].squire_export_dir` is the one
path `ConfigProvider` does not resolve against the install root (absolute,
drive-letter and UNC values are used as-is, and in production it points at
SQUIRE's own input directory). A sandbox alone would therefore not have
contained it, so `preview_run` rewrites that key in the sandbox's `settings.toml`
copy (`_redirect_squire_dir`) and the preview's file lands beside the sandboxed
export. Without that rewrite a preview would overwrite SQUIRE's live
`<REGION>_SQUIRE_Data.json` with the *next* run's scan targets, and SQUIRE would
re-scan against it.

## Offline vs. live

`verify_decisions`, `verify_state_consistency`, `verify_audit_trail` and
`count_funnel` need nothing but `data/` and `logs/`. They run on any machine,
long after the run, from a copy of those directories - useful for reviewing a
run from a workstation without production access.

`verify_tenable_parity` needs SC credentials (the same env vars / encrypted
store the pipeline uses). `verify_ad_parity` needs a domain-joined Windows host
with pywin32 and read rights. Both are read-only; the AD tool never calls
add/remove, and the SC tool only issues analysis queries.

## The second implementation

`decision_oracle.py` re-derives every decision - V1-V3, A1-A3, X1 - from the
export, `settings.toml`, the ETP CSV and the approval store. It shares no code
with `src/core/eligibility_engine.py` and imports nothing from `src`, on
purpose: calling the engine to check the engine proves only that it is
deterministic. When the two agree on every asset and every finding, the
implementation and the specification say the same thing about real data. When
they disagree, both sides are printed with the inputs and one of them is wrong.

**This means the oracle has to be updated when the rules change.** That is the
cost of a differential check, and `selftest.py` is the tripwire: it runs the
real pipeline over a synthetic scenario covering every branch, so a rule change
that the oracle has not caught up with shows up immediately as a clean-run
disagreement. Update `decision_oracle.py` (and `recompute_snapshot` in
`verify_state_consistency.py`, which mirrors `SnapshotManager`'s bucketing)
until the selftest is green again.

The same idea in miniature, for a fact rather than a decision:
`verify_state_consistency.py`'s export invariants re-derive `is_virtual` from
the exported `uuid` string's `vw:` prefix instead of trusting the flag, and
fail when the two disagree. The pipeline records the fact and writes the key in
separate statements, so this is what catches one being done without the other -
and it is the only independent check on the virtual-host rule anywhere, since a
count of virtual assets would just be reading the same flags back. It costs no
maintenance as `[quarantine].virtual_host_pattern` is retuned: the pattern
selects which hosts, the `vw:` prefix is fixed.

The same tool re-derives agent-identity supersession from the export, in both
directions (`state.supersession`, `state.supersession_missed`), ported from
armor-iii and adapted to `[quarantine].supersede_stale_agents`: every identity
on a survivor's `superseded_identities` or `would_supersede_identities` must be
corroborated and provably stale; a superseded one must be gone from the export
and a would-supersede one still in it; and a provable stale pair that neither
list names is a FAIL. Snapshot records are matched to the export by `uuid`
first, because while the setting is off a re-imaged machine's two identities
share a `dns_name`. `count_funnel.py` shows superseded findings as their own
row, so they are not read as an unexplained residual, and
`verify_tenable_parity.py` ignores live rows of a superseded identity.

## Time, and why nothing here recomputes "now"

Ages and the minimum-system-age check are evaluated at run time, so re-deriving
them against the current clock drifts by a day every midnight. Everything here
anchors on the run's own timestamp (the snapshot's, falling back to the export's
mtime), and `age_in_days` is separately checked against `first_seen` with a
one-day tolerance - Phase 1 computes ages, Phase 4 writes the timestamp, and a
run that straddles midnight legitimately differs by one.

## What these tools cannot prove

Worth saying out loud when presenting the results:

- **That Security Center's data is right.** Parity means ARMOR read SC
  faithfully. A missed scan or a stale credentialed check is invisible here.
- **That the policy is right.** The oracle checks that the configured thresholds
  were applied, not that 15 days for a Critical is the correct number.
- **That an AD group membership actually blocks anything.** Whatever enforces
  quarantine off those groups (GPO, NAC, firewall) is outside this system.
- **Anything about a host Tenable never scanned.** A host absent from both SC
  and every AD quarantine group is invisible to every tool here.
- **That a *past* run was correct.** The offline tools verify whichever run
  produced the artifacts currently on disk; the export is overwritten each run.
  Keep a copy of `data/` and `logs/` per run if you need an audit trail over
  time.

## Files

| File | |
|---|---|
| `run_all.py` | Runs the suite, prints one verdict |
| `selftest.py` | Proves the tools catch planted faults |
| `verify_decisions.py` | Rules re-derived and diffed |
| `verify_state_consistency.py` | Export vs. snapshot vs. approvals vs. reported counts |
| `verify_audit_trail.py` | Required actions vs. audit log; run health |
| `verify_tenable_parity.py` | Export vs. live Security Center |
| `verify_ad_parity.py` | Recorded AD facts and final group membership vs. live AD |
| `count_funnel.py` | Every count from SC to AD, with each drop attributed |
| `trace_host.py` | One host, every source, with the derivation |
| `preview_run.py` | Real pipeline, AD writes intercepted, state sandboxed |
| `ise_compare.py`, `ise_readonly.py` | Production export vs. ISE ANC lists, reads only |
| `decision_oracle.py` | The second implementation of the rules |
| `_common.py` | Findings model, artifact loaders, rendering |


## `approval_exceptions.py` - clear versus exception approvals

```bash
python utils/approval_exceptions.py --region ENT --data /scratch/data-copy --summary-only
python utils/approval_exceptions.py --region ENT --data /scratch/data-copy --stale-days 30 --json out.json
```

Reads `quarantine_state_<region>.json` and `risk_exposure_<region>.jsonl` from a **copy** of `data/`
and classes every `(host, plugin)` key in the snapshot's `pending_approval` bucket whose finding is at
Quarantine phase as `clear` or `exception`. Exception reasons: `X-NO-RECORD` (no export record),
`X-COLLISION` (records from more than one domain), `X-DUPLICATE` (more than one live record),
`X-STALE-IDENTITY` (only a would-be-superseded identity holds the plugin), `X-AGE` (a holding record
not seen within `--stale-days` of the snapshot, or never), `X-OS` (Tenable says non-Windows, AD says
Windows), `X-NO-FINDING` (the host has records but none carries the plugin), `X-UNLISTED` (the export
carries the finding but did not mark it `in_snapshot`). Badges that never make
an exception: `B-FINDING-AGE`, `B-REPLACED`, `B-OS-AMBIGUOUS`. `X-DUPLICATE`, `X-STALE-IDENTITY`,
`X-NO-RECORD`, `X-NO-FINDING` and `X-UNLISTED` are report-only codes outside the design's catalog. It refuses (exit 2)
a state file with no snapshot, an input that does not parse, an empty export beside a non-empty list,
an export from a different run than the snapshot (by `run_timestamp`, and by the export listing none
of the pending keys `in_snapshot`),
and a `--json` path inside `--data`. It is a report only:
it writes nothing but `--json`, imports nothing from `src/`, and no run, approval or flag reads it.
`--summary-only` prints counts with no host names. Design: armor-iii
`docs/design/exception-based-approvals.md`. Not part of `run_all.py`.

## `release_blockers.py` - why releases are blocked

```bash
python utils/preview_run.py --region ENT --assume-online --sandbox /scratch/preview
python utils/release_blockers.py --region ENT --sandbox /scratch/preview --summary-only
python utils/release_blockers.py --region ENT --sandbox /scratch/preview --prior-audit logs/audit_ENT_<date>.jsonl --json out.json
```

Lists every host in a quarantine or pre-quarantine group when the preview started, with one reason
(`would_release`, `tier_change`, `blocked_offline`, `blocked_ad_error`, `unclear_group_filing`, `stays_open_findings`,
`stays_pending_approval`, `stays_unexplained`, ...), flags (`wrong_group_type`, `in_both_tiers`,
`duplicate_identity`, `prior_remove_failed`) and evidence for hosts held by findings: count, oldest age
and Tenable's last-seen age, classed `fresh` / `stale` / `unknown` against `--stale-days`. It does not
decide whether stale means remediated. Read-only: no Tenable or AD connection, writes only `--json`.
`--summary-only` prints counts with no host names. Not part of `run_all.py`: it answers a question
rather than asserting a claim. `preview_run.py` also refuses to start if the sandbox copy of
`settings.toml` names an absolute, UNC or `..` path, or if the sandbox is the live `data/` or `logs/`.
