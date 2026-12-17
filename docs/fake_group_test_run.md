# Test run against fake security groups

Production ARMOR (`armor` main plus the one hand edit to the repository config) does **real AD adds and
removes**. This runbook runs it that way, but against throwaway security groups, on a sandbox copy of the
install. Everything else (approvals, snapshot, exports, logs, SQUIRE file) is a copy too.

What it can prove for real: which AD errors the run gets on real removes, offline skip, per-host purge, the add path (and, on code that has them, DC pinning and the verified remove). What it cannot prove: behaviour on the large live groups.

**Nothing in the repository holds a group name, hostname or account.** Two small files are typed in on the
machine where the run happens and are never committed: the *fake list* and the *plan*.

## 0. Before you start

- Names are compared as text. AD also resolves a group by `sAMAccountName`, so before the first run check by hand that none of the four fake groups shares a `sAMAccountName` or distinguished name with a live group.

- The account running this must have write rights **only** on the fake groups, if AD delegation allows. The
  pre-flight protects the settings; delegation protects against everything else.
- Tenable is read live (the run fetches real findings). SQUIRE's live input is not touched: its export goes to
  `<sandbox>\squire`.
- Run one region only.

## 1. Type in the two local files (keep them outside the checkout)

`fakes.toml` - the four fake groups; this is both what the sandbox is pointed at and the allow-list:

```toml
[groups]
workstation       = "<FAKE_QUARANTINE_WS_GROUP>"
server            = "<FAKE_QUARANTINE_SVR_GROUP>"
pre_q_workstation = "<FAKE_PREQ_WS_GROUP>"
pre_q_server      = "<FAKE_PREQ_SVR_GROUP>"
```

`plan.json` - the same four groups plus the test computer accounts to seed:

```json
{
  "groups": { "workstation": "<same as above>", "server": "...", "pre_q_workstation": "...", "pre_q_server": "..." },
  "computers": {
    "release":    "<an online computer that is not vulnerable (or not in Tenable)>",
    "offline":    "<a computer account that will not answer a ping>",
    "wrong_type": "<a SERVER account>",
    "both_tiers": "<any computer account>"
  }
}
```

## 2. Build the sandbox and run the pre-flight

```
python utils\fake_group_run.py build --region CON --fake-groups fakes.toml --sandbox D:\armor_fake_run --source D:\armor
```

`--source` is the **production install** (required), not a dev checkout: the repository ships example group names in its own `settings.toml`, which this tool cannot tell from real ones. Its settings must hold the real group names: they are what the fake list is proven disjoint from. Placeholders or empty names there make the pre-flight refuse.

This copies `src\`, `data\`, `enc\` and `.env` into the new directory (it refuses a directory that exists, or one
inside the install), points the region's four groups at the fake ones, and sets the SQUIRE directory to
`<sandbox>\squire`. The source install is not modified. It then runs the pre-flight, which **refuses** (exit 3) if:

- any of the region's four groups is missing or not on the fake list;
- any configured group is also a group in the source (production) settings;
- the SQUIRE directory is not inside the sandbox;
- the sandbox is the install itself;
- `approve_pending` is true for the region (a bulk approval would run);
- another region still has groups configured in the sandbox;
- (`run` only) the interpreter, started the way `run` starts it (isolated mode, `PYTHONPATH` dropped), would load `provider.py` or `settings.toml` from anywhere outside the sandbox. `run` also launches `main.py` that way.
- (`run` only) a fake group is not exactly one group in AD, is a member of any other group, or cannot be checked. `run` asks AD with the sandbox's own code (one read-only search per group, on the domain controller the run will pin), and refuses whenever the answer is missing or unreadable, so off Windows or without pywin32 `run` always refuses. It reads `memberOf` and also searches for groups listing the fake group as a member, and refuses if either finds one. Both answer only for what that domain controller holds: nesting into a domain-local group of another domain in the forest is not visible to it (the same limit as `seed_fake_groups.ps1`), so check that by hand if the forest has several domains.

`python utils\fake_group_run.py check ...` repeats the settings pre-flight alone. `run` repeats it, adds the import probe
and the AD check, and only then starts `main.py` (isolated mode, `PYTHONPATH` dropped); a failure means nothing starts. Only `--debug` and
`--mock-data FILE` may be passed through, so a second `--region` cannot redirect the run. `build` also blanks the
groups of every other region in the sandbox.

## 3. Record, then seed the groups

**Run `-Mode Report` before the first `run`, even if you seed nothing:** it records the rosters before the run, and resolves each fake group in AD and refuses one that is ambiguous or nested. `run` repeats that group check just before it starts `main.py`, but records nothing.

Empty rosters make the plan all ADDs and never exercise the release path.

```
utils\seed_fake_groups.ps1 -Mode Report -Plan plan.json -FakeGroups fakes.toml -Source D:\armor -Out before.csv
utils\seed_fake_groups.ps1 -Mode Seed   -Plan plan.json -FakeGroups fakes.toml -Source D:\armor -WhatIf
utils\seed_fake_groups.ps1 -Mode Seed   -Plan plan.json -FakeGroups fakes.toml -Source D:\armor
```

It checks the plan's groups against the fake list and the production settings itself, resolves each group to exactly one object, and refuses a group that is a member of another group (nesting would give the writes real effect; also check the fake groups are not used in any GPO or firewall filtering). Seeded state:

| Account | Where it is put | Expected on the run |
|---|---|---|
| release | fake Quarantine WS group | REMOVE succeeds (it is online and its target is COMPLIANT); approvals and snapshot rows purged |
| offline | fake Quarantine WS group | `SKIP_OFFLINE`; stays a member; approvals kept |
| wrong_type | fake Quarantine WS group (it is a server) | **depends on the code**, see below |
| both_tiers | fake Quarantine WS **and** SVR groups | **depends on the code**, see below |

**What the last two rows do depends on which code is in the install you point `--source` at.**

*On `phase1/prod-hardening` (release fixes merged):* removes are roster-driven, so each account is removed from the
group that actually holds it regardless of its type, and a "not a member" refusal (`0x80072035`) is verified on the pinned
domain controller before being treated as success.
- `wrong_type`: removed from the workstation group in one run.
- `both_tiers`: the `member of both groups of one tier` WARNING, then two REMOVEs, one per group, in one run.
- Expect `Already Absent` in the report only if something removed an account before the run; a host that is simply not a
  member is verified, not assumed.
- A DC is pinned once for the whole run (`Domain controller pinned` line); if `domain_controllers` is configured and none
  is usable the run raises, which is a finding about that list.

*On unmodified `armor` main:* a REMOVE is aimed by the host's classification when it is in this run's Tenable
inventory, and by which roster holds it when it is not. AD answers a removal of a non-member with `0x80072035`, which main
does not treat as "already done": that REMOVE is logged as a **failure**, writes a `*_failed` audit record and makes the
run exit 1.
- `wrong_type`: a server that **is in Tenable** gets a misaimed REMOVE that fails (exit 1, membership unchanged); one
  **not in Tenable** is removed correctly from the workstation group.
- `both_tiers`: an inventory server is removed from the server group on the first run, then every later REMOVE aimed at
  that group fails and the workstation membership is never removed. A host not in Tenable needs two runs.

On either, a host whose target is Quarantine gets no REMOVE, so do not use a vulnerable approved host for these rows,
and note each account's Tenable presence and type before seeding. An exit 1 from these rows on main is the expected
finding, not a harness fault.

Adds will also appear for real hosts whose phase is Pre-Quarantine; those land in the fake Pre-Q groups, which is
the point. Quarantine adds happen for every host that is both overdue and already approved in the copied `data\` state, whatever `approve_pending` says; the pre-flight refuses `approve_pending = true`, so no new bulk approval is made.

## 4. Run

```
python utils\fake_group_run.py run --region CON --fake-groups fakes.toml --sandbox D:\armor_fake_run --source D:\armor
```

Extra arguments such as `--debug` pass to `main.py`. Exit 0 is clean,
1 is a degraded run, 3 is the pre-flight refusing.

## 5. What to look at afterwards (all under the sandbox)

- `logs\armor_iii_CON_<date>.jsonl`: AD add/remove success and failure lines (any `0x80072035`); on the integration branch also `Domain controller pinned`, `(verified)` and the both-groups WARNING; and the execution report (Skipped Offline, Failed counts; the `[Reconciliation]` block should be all balanced).
- `logs\audit_CON_<date>.jsonl`: one `released`/`released_pre_q` record per successful REMOVE, `*_failed` records for failures.
- `utils\seed_fake_groups.ps1 -Mode Report -Plan plan.json -FakeGroups fakes.toml -Source D:\armor -Out after.csv` and diff with `before.csv`: the release account gone and the offline one still there; the other two per the table above.
- `data\quarantine_state_CON.json` in the sandbox: the released host's approvals gone; the offline host's kept.
- `data\risk_exposure_CON.jsonl`: `ad_current_groups`, `ad_group_state`, `reconciliation_actions` for the seeded hosts.
- `squire\CON_SQUIRE_Data.json`: written here, not live.
- A second `run` should plan nothing for hosts that were handled (offline excepted; on unmodified main also `both_tiers`, which needs two runs): convergence.

Run `utils` verifiers by pointing them at the sandbox only if their path options allow; otherwise read the files above.

Optional top-level `extra_allowed = ["..."]` in `fakes.toml` widens the allow-list (e.g. a spare fake group); `build` does not use it. A sandbox on a UNC path or a path containing `'` is refused by `build` before anything is created.

## 6. Undo

Everything is in the sandbox plus the fake groups' membership:

```
utils\seed_fake_groups.ps1 -Mode Empty -Plan plan.json -FakeGroups fakes.toml -Source D:\armor -WhatIf
utils\seed_fake_groups.ps1 -Mode Empty -Plan plan.json -FakeGroups fakes.toml -Source D:\armor
```

`Empty` removes the plan's computers from the four fake groups; add `-All` to remove every direct member (hosts the run itself added), still only in those groups. Then delete the sandbox directory
(it holds copies of `.env` and `enc\`). Production `data\`, logs and settings were never touched. To start over,
delete the sandbox and `build` again.
