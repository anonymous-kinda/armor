# Production Verification Guide

> **Role of this document**: **proving a real run did the right thing**, when nothing is known to
> be wrong. The short version — what to run, and when. Routine assurance, not debugging.
>
> It is deliberately not the other docs. [`testing.md`](testing.md) is pytest, all mocked, run
> pre-merge. [`operations.md`](operations.md) is for when something *is* wrong and you are chasing
> a symptom. [`../utils/README.md`](../utils/README.md) is the full reference for each tool.

How to prove a real pipeline run against live Tenable/AD did the right thing,
using the read-only tools in `utils/`. This is distinct from `testing.md`
(pytest, all mocked, run pre-merge) — this is for after a run in the live
environment, on real data.

Full reference for every tool, every check, and what each can and can't prove
lives in `utils/README.md`. This page is the short version: what to run and
when.

## Quick start

```bash
# Once per machine, before trusting any of this: prove the tools catch faults
python utils/selftest.py

# The run being verified
python src/main.py --region CON --debug

# Verify it (offline checks + live Tenable + live AD)
python utils/run_all.py --region CON --tenable --ad

# Prove the run converged (a preview right after should plan nothing)
python utils/preview_run.py --region CON --expect-no-actions
```

Use `--debug` on runs you intend to verify — without it, the reconciler
doesn't log the AD rosters it diffed, and `verify_audit_trail.py` falls back
to a weaker per-computer check.

Exit code `0` means nothing failed; `1` means at least one check disagreed.
Every tool also takes `--json <path>` for a machine-readable result.

## What each tool proves

- **`verify_decisions.py`** — re-derives every eligibility decision from a
  second, independent implementation of the rules and diffs it against what
  the run recorded. This is the automated version of "does the phase this
  host landed in match the age/severity/exemption rules."
- **`verify_tenable_parity.py`** — re-queries Security Center (a different way
  than the pipeline does) and compares First Seen, severity, and every other
  field the pipeline reads, per finding. This is the automated version of the
  manual spot-check you were already doing.
- **`verify_ad_parity.py`** — compares the AD facts the run decided from (OS,
  DN, group membership) and the group membership the run produced against
  live AD right now.
- **`verify_audit_trail.py`** — proves every AD change in the audit log was
  actually required, and every required change happened.
- **`verify_state_consistency.py`** — proves the export, the review snapshot,
  and the approval store agree with each other and with the counts the run
  reported.
- **`count_funnel.py`** — one report showing every count from Tenable's raw
  record total down to final AD group membership, with each drop attributed
  (dropped records, exemptions, the mass-action cap, etc.). Use this to answer
  "why did N findings turn into M quarantined machines."
- **`trace_host.py --host <name> --tenable --ad`** — everything about one host
  in one place, with the decision shown step by step. Use this to chase down
  any FAIL the other tools report.
- **`preview_run.py`** — runs the real pipeline against live Tenable/AD with
  every AD write intercepted instead of performed, so you can see the plan
  before it happens, or prove a completed run left nothing outstanding.

## Reading findings

Each finding is `FAIL` (a real disagreement), `WARN` (worth a look, not
necessarily wrong — an offline host, a short-name collision, the mass-action
cap firing), or `INFO` (expected and explained). Every finding names the host
(and plugin, where relevant), the expected vs. actual value, and the raw
inputs behind it, so it can be checked directly in Security Center or ADUC.

## Keeping the tools honest

`utils/decision_oracle.py` is a second implementation of the eligibility
rules, written independently of `src/core/eligibility_engine.py` so that
agreement between them means something. **When the rules change, the oracle
has to be updated to match** — `utils/selftest.py` is the tripwire: it runs
the real pipeline over a synthetic scenario and will start failing on a clean
run if the oracle has drifted from the engine. Run it after any change to
`eligibility_engine.py` or `snapshot_manager.py`.
