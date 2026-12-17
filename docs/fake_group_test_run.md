# Test run against fake security groups

Production ARMOR (`armor` main plus the one hand edit to the repository config) does **real AD adds and
removes**. This runbook runs it that way, but against throwaway security groups, on a sandbox copy of the
install. Everything else (approvals, snapshot, exports, logs, SQUIRE file) is a copy too.

What it can prove for real: which AD errors the run gets on real removes, offline skip, per-host purge, the add path (and, on code that has them, DC pinning and the verified remove). What it cannot prove: behaviour on the large live groups.

**Nothing in the repository holds a group name, hostname or account.** Two small files are typed in on the
machine where the run happens and are never committed: the *fake list* and the *plan*.

## 0. Before you start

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

`--source` is the **production install** (required). Its settings must hold the real group names: they are what the fake list is proven disjoint from. Placeholders or empty names there make the pre-flight refuse.

This copies `src\`, `data\`, `enc\` and `.env` into the new directory (it refuses a directory that exists, or one
inside the install), points the region's four groups at the fake ones, and sets the SQUIRE directory to
`<sandbox>\squire`. The source install is not modified. It then runs the pre-flight, which **refuses** (exit 3) if:

- any of the region's four groups is missing or not on the fake list;
- any configured group is also a group in the source (production) settings;
- the SQUIRE directory is not inside the sandbox;
- the sandbox is the install itself;
- `approve_pending` is true for the region (a bulk approval would run);
- the interpreter, started the way `run` starts it (isolated mode, `PYTHONPATH` dropped), would load `provider.py` or `settings.toml` from anywhere outside the sandbox. `run` also launches `main.py` that way.

`python utils\fake_group_run.py check ...` repeats the pre-flight alone. `run` repeats it and only then starts
`main.py`; a failure means nothing starts.

## 3. Record, then seed the groups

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

**Which code is under test matters for the last two rows.** On `armor` main a REMOVE is aimed by the host's
classification, and a "not a member" refusal is logged as success without verification. So `wrong_type` gets a REMOVE
aimed at the *server* group it is not in (reported as success, membership unchanged), and `both_tiers` gets one REMOVE
(server group) and converges only over a second run. Roster-driven removes, the verified-remove path, the `0x80072035`
handling, DC pinning and the "member of both groups of one tier" WARNING exist only in the release fixes of `armor-iii`
(see phase1 plan section 6), not on main. Reading the after-state of these two rows against main is itself a result:
it shows the defect those fixes close. Look for the log lines the checked-out code actually emits.

Adds will also appear for real hosts whose phase is Pre-Quarantine; those land in the fake Pre-Q groups, which is
the point. Quarantine adds happen for every host that is both overdue and already approved in the copied `data\` state, whatever `approve_pending` says; the pre-flight refuses `approve_pending = true`, so no new bulk approval is made.

## 4. Run

```
python utils\fake_group_run.py run --region CON --fake-groups fakes.toml --sandbox D:\armor_fake_run --source D:\armor
```

Extra arguments such as `--debug` pass to `main.py`. Exit 0 is clean,
1 is a degraded run, 3 is the pre-flight refusing.

## 5. What to look at afterwards (all under the sandbox)

- `logs\armor_iii_CON_<date>.jsonl`: AD add/remove success and failure lines (any `0x80072035`), plus, only on code that has them, `Domain controller pinned`, `(verified)` and the both-groups WARNING; and the execution report (Skipped Offline, Failed counts; the `[Reconciliation]` block should be all balanced).
- `logs\audit_CON_<date>.jsonl`: one `released`/`released_pre_q` record per successful REMOVE, `*_failed` records for failures.
- `utils\seed_fake_groups.ps1 -Mode Report -Out after.csv` and diff with `before.csv`: the release account gone and the offline one still there; the other two per the table above.
- `data\quarantine_state_CON.json` in the sandbox: the released host's approvals gone; the offline host's kept.
- `data\risk_exposure_CON.jsonl`: `ad_current_groups`, `ad_group_state`, `reconciliation_actions` for the seeded hosts.
- `squire\CON_SQUIRE_Data.json`: written here, not live.
- A second `run` should plan nothing for hosts that were handled (offline excepted): convergence.

Run `utils` verifiers by pointing them at the sandbox only if their path options allow; otherwise read the files above.

## 6. Undo

Everything is in the sandbox plus the fake groups' membership:

```
utils\seed_fake_groups.ps1 -Mode Empty -Plan plan.json -FakeGroups fakes.toml -Source D:\armor -WhatIf
utils\seed_fake_groups.ps1 -Mode Empty -Plan plan.json -FakeGroups fakes.toml -Source D:\armor
```

`Empty` removes the plan's computers from the four fake groups; add `-All` to remove every direct member (hosts the run itself added), still only in those groups. Then delete the sandbox directory
(it holds copies of `.env` and `enc\`). Production `data\`, logs and settings were never touched. To start over,
delete the sandbox and `build` again.
