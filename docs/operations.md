# ARMOR-III Operations & Maintenance Guide

> **Role of this document**: you have just inherited ARMOR-III and have never seen the code. This
> is the doc that gets you from "it's mine now" to "I can diagnose it." It is organised by
> **symptom**, not by module.
>
> It is deliberately not the other docs. [`architecture.md`](architecture.md) explains how the
> system is *built*; [`guide.md`](guide.md) defines what every *field* means;
> [`production_verification.md`](production_verification.md) proves a run was *correct* when nothing
> is known to be wrong. **This one assumes something is wrong, or soon will be.**

---

## Part 0 — The five facts you cannot troubleshoot without

Read these before anything else. Nearly every confusing symptom in Part 4 makes sense once these
are internalised, and makes no sense at all otherwise.

1. **Every run rebuilds everything from scratch.** Nothing is remembered between runs except human
   approvals and the review snapshot. If you are looking for "the state that went wrong," there is
   almost certainly no such state — there is only this run's inputs.
2. **Active Directory is the truth, not our records.** Whether a machine is quarantined is answered
   by reading AD group membership. Our files describe what we *intended*, and the two can disagree.
   When they do, AD wins and that disagreement is usually the bug you're chasing.
3. **Removals are a set difference, so absence means release.** A host that stops appearing in
   Tenable's results gets *released*. This is correct behaviour for a patched machine and a
   catastrophe if the Tenable fetch silently returned less than it should have. Much of the system's
   defensive code exists for exactly this reason.
4. **Quarantine requires a human; Pre-Quarantine does not.** A machine will move into
   Pre-Quarantine on its own, forever, with no sign-off. It will never move into full Quarantine
   without an approval that traces back to a review list someone saw.
5. **One process handles one region.** `CON`, `EUR`, `PAC`, `ENT` are four separate invocations,
   four separate log files, four separate state files. They never run in parallel and never share
   anything. "It works for CON but not EUR" is a config question, not a race condition.

---

## Part 1 — What actually runs

| | |
|---|---|
| **Entry point** | `python src/main.py --region <CON\|EUR\|PAC\|ENT>` |
| **Trigger** | External only. One Windows Task Scheduler entry per region — the app has no scheduler. |
| **Platform** | Windows only, Python 3.11+. Not optional: it uses ADSI and DPAPI directly. |
| **AD identity** | The process identity (gMSA). No AD credentials are stored anywhere. |
| **Tenable creds** | Encrypted locally (Fernet + DPAPI), or environment variables. |

### What it reads

- **Tenable.sc** — one or more repositories per region (`[regions.<R>].repository_id`, e.g. `"2"`
  or `"2, 9"`), fetched in one query over the API.
- **Active Directory** — computer objects (OS, OU, creation date, group membership), group rosters,
  and VIP user objects.
- `src/config/settings.toml` — every tunable. Thresholds, group names, exemptions, region config.
- `data/etp_exemptions.csv` — per-host and per-plugin policy exceptions.
- `data/quarantine_state_<region>.json` — approvals and the last review snapshot.

### What it writes

- **Active Directory group membership** — the only thing it changes outside itself.
- `data/quarantine_state_<region>.json` — approvals and snapshot, written the instant they change.
- `data/risk_exposure_<region>.jsonl` — full export, overwritten every run.
- `<squire_export_dir>/<REGION>_SQUIRE_Data.json` — re-scan targeting for a separate service.
- `logs/armor_iii_<region>_<date>.jsonl` — structured application log.
- `logs/audit_<region>_<date>.jsonl` — append-only record of every group change.

### What must exist or the run fails

Four AD security groups per region (quarantine + pre-quarantine, each for servers and
workstations), at least one Tenable repository ID, valid credentials, and a parseable `settings.toml`. Any of
these missing is a hard failure, by design — see Part 3.

---

## Part 2 — Is it healthy right now?

### The 60-second check

```bash
# 1. Did the last run finish cleanly? (exit code is the headline)
#    In the log, the last line should be "ARMOR-III Pipeline Finished."

# 2. Run the whole verification suite for the region and get one verdict:
python utils/run_all.py --region CON

# 3. Would the next run do anything surprising? (reads live, writes nothing)
python utils/preview_run.py --region CON
```

**Before you trust any of that output, prove the tooling itself is honest:**

```bash
python utils/selftest.py        # must print 31/31 and SELFTEST PASSED
```

The verification tools in `utils/` deliberately re-implement the rules a second time rather than
importing them, so they can catch the engine being wrong. The cost is that an engine change the
tools haven't tracked shows up as a **false failure on a perfectly good run**. `selftest.py` is
what tells those apart. Anything less than 31/31 means *the tooling* is stale — fix that before
you believe a single FAIL it reports.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean run. Everything it set out to do, it did. |
| `1` | **Either** the run stopped early (something raised), **or** it finished with known gaps (degraded). |

Exit code `1` deliberately covers both, because a scheduled task only needs to know "look at this."
To tell which happened, read the end of the log: a raise logs `CRITICAL` with a traceback and the
pipeline never reaches its final phases; a degrade logs the reason and the run completes.

**There is no exit code meaning "fine but worth a look."** If it exits 1, something needs a human.

### What a healthy run looks like

The execution report ends with a `[Reconciliation]` block. It should read **`10/10 balanced`**.
These are ten arithmetic identities — "records fetched = records parsed + parse failures" and
similar — where each side is computed from an independent source. They are not decoration: they
are how you detect a counter that silently stopped incrementing, which otherwise just produces a
smaller report that looks entirely plausible.

Anything less than 10/10 is a **counter defect, not an AD defect**. The quarantine actions the run
took were still correct. Don't roll anything back over it.

---

## Part 3 — Why it fails the way it does

The system makes a deliberate choice between two responses, and knowing which applies to what
you're seeing saves a lot of time.

**It raises (stops immediately)** when continuing would make its conclusions *wrong* rather than
merely incomplete — specifically, whenever a failure is indistinguishable from a legitimate quiet
answer. A group roster that couldn't be read looks exactly like an empty group, which would mean
"release everybody." A computer lookup that failed looks like "not in AD," which means "out of
scope," which means "remove from quarantine." A config file that half-parsed looks like a config
with no exemptions.

These all stop the run: LDAP query execution, group roster reads, computer lookups, config load,
ETP load, state file load, a Tenable fetch where every record failed to parse, a configured
repository that contributed no finding (see "Far fewer assets than expected"), and a configured
`domain_controllers` list in which no DC is usable (`NoUsableDomainControllerError`).

> **If you are tempted to add a fallback return value to any of those, don't.** Each one is
> load-bearing precisely because the "safe-looking" default is the dangerous one. This is the single
> most likely way for a well-meaning maintainer to cause a mass release.

**It degrades (finishes, marks the run failed)** when the run did part of its job and stopping
where the failure happened would be worse — a few unparseable records, an audit line that couldn't
be written, one AD action that failed, the SQUIRE export file being unwritable.

The categories you'll see in logs: `tenable_record_parse`, `tenable_short_fetch`, `audit_log_write`,
`ad_action`, `quarantine_guard`, `squire_export`.

---

## Part 4 — Symptom → cause

Start here when something is wrong. Each entry: what you see, what it usually is, how to confirm.

### The run exits 1

Read the tail of `logs/armor_iii_<region>_<date>.jsonl`. `CRITICAL` with a traceback means it
raised — the message names the cause directly, and Part 3 explains why that particular thing
refuses to continue. No `CRITICAL` but a "did not complete cleanly" line means it degraded; the
reason string names the category.

### Nothing was quarantined at all

Almost always working as designed. In order of likelihood:

1. **Nothing is approved.** Quarantine requires a human signature. Check the `pending_approval`
   bucket in `data/quarantine_state_<region>.json` — if it has entries, the system is waiting for
   you, not broken. See Part 6.
2. **The mass-action cap fired.** If one plugin would have quarantined more than
   `max_systems_per_plugin` machines, every affected host is held at Pre-Quarantine instead. Look
   for `Max Systems Per Plugin` in the exemption counts.
3. **A whole severity has no threshold configured.** A severity with no row in
   `[quarantine.severity_thresholds]` can *never* quarantine. This logs a `WARNING` (not debug)
   exactly so you'd see it.

```bash
python utils/count_funnel.py --region CON    # shows where every finding went, stage by stage
```

### A specific machine wasn't quarantined (or was)

Don't reason about it — ask the tool. This is what it exists for:

```bash
python utils/trace_host.py --region CON --host workstation01
```

It re-derives the decision step by step from every source, so you read the outcome rather than
trusting it. Add `--tenable --ad` to compare against the live systems.

### A machine wasn't released after it was patched

First ask the read-only report, which names the reason for every host a release is stuck on:

```bash
python utils/preview_run.py --region CON --assume-online --sandbox <scratch dir>   # reads live, writes nothing
python utils/release_blockers.py --region CON --sandbox <scratch dir>
```

Check whether it was **online**. Releasing from full Quarantine requires the host to answer a
network check first, because a powered-off machine is indistinguishable from a fixed one, and
releasing on no evidence is the worse error. An offline host keeps its quarantine and is retried on
every future run — it will resolve itself once the machine comes back. Look for `SKIP_OFFLINE` in
the report, or `is_online: false` on the host's export line.

Note this gate applies to **Quarantine** removals only. Pre-Quarantine releases are not gated.

Other causes:

- **The remove failed.** A remove AD answers with "not a member" (`0x80072035` and similar) is
  checked again on the same domain controller. Verified absent counts as released
  (`Already Absent (verified)` in the report). Still a member, a different object of the same name
  (`identity_mismatch`) or membership only through a nested group (`nested_membership`) is a
  failure and the run exits 1. A nested-only member fails on every run until the nesting is fixed in
  AD. The `*_failed` audit record carries the reason, the DC and the AD error text.
- **A stale Tenable agent identity is holding it.** After a re-image, Tenable can keep returning the
  old agent UUID's frozen findings. See "A machine is added and removed on alternating runs".
- **Approvals are kept until the whole release completes.** A host's approvals and snapshot rows are
  removed only when every planned removal for it succeeded and its target this run is Compliant.
  A host that left Pre-Quarantine but is still waiting on an offline Quarantine removal keeps them.

### A machine is added and removed on alternating runs (flapping)

Two Tenable records normalising to the same AD name — typically one machine scanned twice after an
agent reinstall, so a stale record and a fresh one disagree. The system detects this, picks the
more severe outcome deterministically, and records it. Check `short_name_collision_with` on the
host's export line, or search the log for collision warnings.

The other possibility is genuinely two different machines in different domains with the same short
name — only one of which ARMOR can act on. The per-host field is what distinguishes these.

**Re-imaged machines.** A re-image gives the Tenable agent a new UUID while Tenable keeps returning
the old UUID's findings, frozen at their last scan, and the more severe of the two wins. The
setting `[quarantine].supersede_stale_agents` controls this:

- `false` (shipped default): nothing changes. Provable pairs (same AD name, a corroborating FQDN,
  NetBIOS, MAC or IP, and the old identity last seen before the new one first appeared) are only
  reported: on the survivor's `would_supersede_identities` in the export, as an INFO log line, and as
  the report line `Would Supersede (setting off, nothing removed): N identities (M findings)`.
- `true`: the old identity is removed before evaluation and recorded on the survivor's
  `superseded_identities`; the report line is `Superseded Agent Identities: N (M findings dropped)`.
  The host then evaluates on its current findings only, and its aging clock restarts at Tenable's
  first-seen date for the new identity.

Read the would-supersede list for a few runs before turning it on. `verify_state_consistency.py`
checks both lists against the export (`state.supersession`, `state.supersession_missed`).

### Far fewer assets than expected

This is the dangerous one, because a short fetch looks exactly like a smaller fleet, and a smaller
fleet means releases.

The system already defends this: if the record count comes back materially below what Tenable said
was available, it **raises** rather than proceeding. Only a very small shortfall (under 1%) is
allowed to degrade instead, because that is observed in normal operation.

With several repositories in one region, a repository that returns nothing does **not** shorten
the fetch (the others still fill it), yet every host only it reports would read as remediated. So
the run also **raises** if any configured repository contributed no usable finding. The log line
`Records fetched per repository` shows each repository's count. If findings arrived but none names
its repository, the check cannot run; it warns and continues.

If asset counts dropped without a raise, check `count_funnel.py` for an unexplained residual, and
confirm the region's repository IDs haven't changed.

### The log says `X1 cap tripped for plugin`

One plugin made at least `[quarantine].max_systems_per_plugin` hosts Quarantine-eligible, so the mass-action cap
revoked eligibility for every host driven by it. Either no patch exists yet or the plugin is misreading devices:
contact Tenable support. Hosts held only by that plugin leave Quarantine (they land in Pre-Quarantine). The run still
exits 0 on its own (except that a failed `x1_cap_tripped` audit write degrades the run, like any audit write).

Where to see the effect: the `[X1 Cap Trips]` block of the execution report (per plugin: hosts over the limit,
`released` from Quarantine this run, `waiting` still in a Quarantine group because they were offline, the removal
failed or it was not attempted; the header gives distinct-host totals, and a host capped by two plugins is counted under each), the
`x1_cap_tripped` record in the audit log, and the WARNING `X1 cap effect for plugin`. If the log instead says
`X1 cap trip tally failed`, only the tally broke (the AD actions were unaffected and the run is not degraded); the
cap's per-host WARNING lines still show what it did. `utils/verify_audit_trail.py` does not count these lines as
failures.

The tally runs inside Phase 6's groups-configured branch. A region with no security groups configured still gets
the ERROR line, but no `[X1 Cap Trips]` block, no `x1_cap_effect` WARNING and no audit record.

### `[Reconciliation]` shows fewer than 10/10

A counter is wrong, not the quarantine decisions. The detail line names which identity failed and
shows both sides. Most often this follows a refactor where a counter stopped being incremented.
The AD actions the run took were still correct — this does not warrant a rollback.

### SQUIRE is scanning a stale list, or scanning nothing

The SQUIRE handoff is written last, after all AD writes are done, and failures there degrade rather
than abort — the run's real work is already complete and correct.

Two things are silently fatal on the SQUIRE side and worth checking first: the filename must be
exactly `<REGION>_SQUIRE_Data.json`, and the top-level keys must be exactly `quarantine`,
`pre-quarantine` (hyphenated) and `servers`. SQUIRE does not error on either mistake — it finds
nothing and scans nothing.

A region with no security groups configured is refused outright rather than written empty, because
an empty file is indistinguishable from "nothing is quarantined."

**A host is in a quarantine group but missing from the file**: expected if it did not answer a ping
during Phase 7 — only reachable hosts are exported, since a scan against a machine that is off comes
back empty and reads as a false remediation. The run's log line for the export carries
`squire_dropped_offline`, and the file itself carries the same number under `dropped_offline`; a
count that is suddenly most of the region points at the ping path (name resolution, ICMP newly
blocked on a firewall or on the hosts themselves), not at the fleet.

### The run won't start — config errors

- **`settings.toml` rejected outright**: almost always a **byte-order mark**. The config GUI must
  write BOM-less UTF-8; PowerShell's `Set-Content -Encoding UTF8` adds a BOM, which Python's TOML
  parser refuses. This fails every run for that region.
- **Duplicate keys**: the GUI's TOML writer is regex-based, not a real parser. On a CRLF checkout a
  mis-anchored pattern can append duplicates instead of replacing. Also: keep values on one line —
  no multi-line arrays or nesting.
- **Bad `repository_id`**: one id or several separated by commas (`"2"`, `"2, 9"`). An empty
  entry, a non-number or a repeated id stops the run for that region. A blank value is allowed for a
  region that is never run.
- **Bad `domain_controllers`**: an optional single-line list of DC FQDNs in priority order, in the
  `[regions.<R>]` block. An `LDAP://` prefix, a port, a slash or whitespace is refused at load.
  Empty or absent means pick one DC automatically and use it for the whole run.
- **`supersede_stale_agents` is not true or false**: it must be a real TOML boolean; `"false"` in
  quotes is refused.
- **Bad `virtual_host_pattern`**: this regex is compiled at config load and an invalid one raises
  deliberately. Write it as a TOML *literal* string (single quotes), one line, with no `#` in it.

### ETP exemptions aren't applying

Check the CSV headers are exactly `Hostname,PluginID,Justification,Expiration Date`. Renaming the
expiration column is **silently fatal**: rows still load, the count still looks right, but no
expiration date parses and every exemption becomes inert. This is the highest-consequence typo in
the system.

### A host sits in `pending_approval` forever

The approval was recorded but isn't matching. Approvals are keyed on a normalised short name
precisely because Tenable's reported hostname format is *not* stable for the same machine across
runs. If you have hand-edited the state file with a full FQDN, it will not match.

### AD errors: `0x80072023` / size limit exceeded

A wide LDAP query ran unpaged. Every query must go through the paged command path; the failure
appears partway through iterating results, not at execution, which makes it look like a data
problem rather than a query-construction one. Narrow lookups keep working in the same process,
which is why this can look intermittent.

### AD errors: `0x80072035` on a release

AD refuses to remove a member that is not a direct member, and the answer looks the same whether the
host is already gone or something else is wrong. Every AD read and write of a run goes to one
domain controller (named on the report's `Domain Controller:` line), and the remove is verified on
that DC before it counts as done. A WARNING `Computer is not a member of group (verified) - treating
as success` is normal; a failed remove names its reason (`still_member`, `identity_mismatch`,
`nested_membership`, `verification_failed`, `ad_error`) in the log and in the audit record.

If no configured DC is usable (does not answer, is read-only, or is in another domain), the run
stops with `NoUsableDomainControllerError` before any AD write.

### AD errors: intermittent COM failures on later queries

A COM object reference was left outstanding when the COM session was torn down. Any code calling
`win32com` directly must rebind its local to `None` in a `finally` block *before* uninitialising —
closing the object is not enough, because the Python local holds a live pointer until the frame
unwinds, which happens after `finally`. There are tests guarding this.

---

## Part 5 — Investigating one host, end to end

```bash
python utils/trace_host.py --region CON --host workstation01 --tenable --ad
```

If you need the raw evidence instead, every log line is structured JSON carrying `region`, `run_id`
(unique per invocation), `phase`, and the decision's stage tag. So you can query rather than
grep-and-hope:

```bash
# every decision for one run, in one phase
grep '"run_id":"a1b2c3d4"' logs/armor_iii_CON_2026-09-15.jsonl | grep '"phase":"Phase 3: Evaluation"'
```

The host's line in `data/risk_exposure_<region>.jsonl` carries the full answer too — including
`phase_reason`, an always-populated sentence explaining its outcome. **An empty `phase_reason` means
the asset was never evaluated**, which is the only way to spot a record that reached the export
without going through the engine.

---

## Part 6 — Routine maintenance

### Approving quarantines

1. Read `data/quarantine_state_<region>.json`, `snapshot.status.pending_approval`.
2. Every host listed has at least one finding that has genuinely reached Quarantine, is in scope,
   and has no protective exemption. **The only thing between it and quarantine is your signature.**
3. To approve, set `approve_pending = true` for that region in `settings.toml`.
4. The next run promotes the whole list and resets the flag to `false`.

**This is all-or-nothing by design.** There is no per-host selection. The flag is a blanket yes to
everything currently on the list, which is why the list's membership rules are strict — and why you
should read it at the moment you flip the flag, not a week earlier.

Aging hosts are counted but not listed. There is nothing to approve about them yet.

### Adding or changing exemptions

- **Time-limited policy exceptions** → `data/etp_exemptions.csv` (per host, or per host+plugin).
- **A plugin that must never quarantine anything** → `plugins_never_q` in `settings.toml`.
- **A plugin exempt from the mass-action cap** → `max_sys_q_overrides`.
- **Whole OUs, VIP groups, minimum machine age** → the `[quarantine.exemptions]` block.

After any change, before it goes live:

```bash
python utils/preview_run.py --region CON     # exact add/remove list it would produce
```

### Credentials

```bash
python -m src.config.secure_manager setup --region CON --access-key <key> --secret-key <secret>
python -m src.config.secure_manager show --region CON
```

### Logs

Archiving is automatic — every run moves last week's dated logs into `logs/archive/<Mon_YYYY>/`.
There is no separate job and no size-based rotation, deliberately: the filename already bounds a
file to one region-day, and size rotation would discard the *earliest* part of a debug run, which
is the part containing the decisions.

---

## Part 7 — Recovery

### Manually releasing one host

The executor is usable standalone, with no pipeline involved:

```python
QuarantineActionExecutor(ad_service, audit_logger, "CON").execute(
    "workstation01", "CON_Quarantined_WS_Systems", "remove", "released")
```

Prefer fixing the cause and letting a normal run converge. A manual action is not recorded as a
decision, so the next run may simply undo it.

### The state file is corrupt

A state file that won't load **raises** rather than starting empty — if it started empty, the next
save would permanently delete the section it couldn't read. Restore from backup, or delete it and
accept that every pending approval must be re-granted. Nothing else is lost: everything other than
approvals is rebuilt from Tenable and AD each run.

### Something released far too many machines

1. **Stop the scheduled task for that region** before the next run.
2. The affected machines are in `logs/audit_<region>_<date>.jsonl` — every group change, append-only.
3. Find the cause before re-running. A mass release means the target set was wrong, which means the
   inventory was wrong, which usually means the Tenable fetch. `count_funnel.py` is the fastest path.
4. Do not "fix" it by re-adding hosts manually. Fix the input, then let a normal run converge, and
   confirm with `preview_run.py` first.

---

## Part 8 — Tripwires for anyone changing the code

Things that look like improvements and are not. Each has caused a real bug or exists to prevent one.

- **Don't add fallback return values to the functions that raise.** See Part 3. The safe-looking
  default is the dangerous one in every single case.
- **Don't widen the per-finding dedupe key.** It is one record per `(host, plugin)`. Every count,
  every snapshot bucket and every approval identity depends on that shape.
- **Don't treat the fleet-wide plugin cap as a host-wide exemption.** It is scoped to one plugin.
  Three separate places read exemption categories as host-wide and each had to be fixed
  individually; a fourth reader would need the same care.
- **Don't reintroduce size-based log rotation.** There's a test asserting its absence.
- **Don't let `utils/` import constants from `src/`.** The duplication is the entire point — it is
  what lets the tools disagree with the engine.
- **Record facts unconditionally; apply consequences conditionally.** The recurring bug class here
  is evaluating a check only when its consequence would fire, which leaves the *fact* unrecorded for
  everyone else who reads it. This has occurred at least four times.

Before committing:

```bash
pytest                          # 497 tests, mocked at the I/O boundary
black src tests
mypy src
python utils/selftest.py        # the verification tooling still agrees with the engine
python tools/check_workflow.py  # the documentation still describes the code
```

See [testing.md](testing.md). The last two matter more than they look: this repo keeps a second
implementation of the rules and a second description of the pipeline, and both are only worth
having while they are provably in step.

---

## Where to go next

| Question | Document |
|---|---|
| What is this and why should I trust it? | [../README.md](../README.md) |
| How does one run move a host from finding to AD group? | [workflow.md](workflow.md) |
| What does it do and who decides? *(non-technical)* | [workflow_exec.md](workflow_exec.md) |
| How is it built? | [architecture.md](architecture.md) |
| What must it do? | [requirements.md](requirements.md) |
| What does this field or number mean? | [guide.md](guide.md) |
| How do I run and write tests? | [testing.md](testing.md) |
| Did this specific run do the right thing? | [production_verification.md](production_verification.md) |
| What does each verification tool prove? | [../utils/README.md](../utils/README.md) |
| Are the documents themselves still true? | [../tools/README.md](../tools/README.md) |
| Why is this decision the way it is? | [../CLAUDE.md](../CLAUDE.md) |
