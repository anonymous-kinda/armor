# Test run against fake security groups

Production ARMOR (`armor` main plus the one hand edit to the repository config) does **real AD adds and
removes**. This runbook runs it that way, but against throwaway security groups, on a sandbox copy of the
install. Everything else (approvals, snapshot, exports, logs, SQUIRE file) is a copy too.

What it can prove for real: domain-controller behaviour, the verified-remove path, offline skip, per-host
purge, the add path. What it cannot prove: behaviour on the large live groups.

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
python utils\fake_group_run.py build --region CON --fake-groups fakes.toml --sandbox D:\armor_fake_run
```

This copies `src\`, `data\`, `enc\` and `.env` into the new directory (it refuses a directory that exists, or one
inside the install), points the region's four groups at the fake ones, and sets the SQUIRE directory to
`<sandbox>\squire`. The source install is not modified. It then runs the pre-flight, which **refuses** (exit 3) if:

- any of the region's four groups is missing or not on the fake list;
- any configured group is also a group in the source (production) settings;
- the SQUIRE directory is not inside the sandbox;
- the sandbox is the install itself.

`python utils\fake_group_run.py check ...` repeats the pre-flight alone. `run` repeats it and only then starts
`main.py`; a failure means nothing starts.

## 3. Record, then seed the groups

Empty rosters make the plan all ADDs and never exercise the release path.

```
utils\seed_fake_groups.ps1 -Mode Report -Plan plan.json -FakeGroups fakes.toml -Out before.csv
utils\seed_fake_groups.ps1 -Mode Seed   -Plan plan.json -FakeGroups fakes.toml -WhatIf
utils\seed_fake_groups.ps1 -Mode Seed   -Plan plan.json -FakeGroups fakes.toml
```

It checks the plan's groups against the fake list itself and refuses otherwise. Seeded state:

| Account | Where it is put | Expected on the run |
|---|---|---|
| release | fake Quarantine WS group | verified REMOVE; its approvals and snapshot rows purged |
| offline | fake Quarantine WS group | `SKIP_OFFLINE`; stays a member; approvals kept |
| wrong_type | fake Quarantine WS group (it is a server) | REMOVE aimed at the group it is actually in |
| both_tiers | fake Quarantine WS **and** SVR groups | WARNING `member of both groups of one tier`, two REMOVEs |

Adds will also appear for real hosts whose phase is Pre-Quarantine; those land in the fake Pre-Q groups, which is
the point. Quarantine adds need an approval, so with `approve_pending = false` expect none.

## 4. Run

```
python utils\fake_group_run.py run --region CON --fake-groups fakes.toml --sandbox D:\armor_fake_run
```

Add `-- --debug` style flags after the options if wanted (extra arguments pass to `main.py`). Exit 0 is clean,
1 is a degraded run, 3 is the pre-flight refusing.

## 5. What to look at afterwards (all under the sandbox)

- `logs\armor_iii_CON_<date>.jsonl`: the `Domain controller pinned` line, `Computer is not a member of group (verified)`,
  any `0x80072035`, the WARNING for both groups of one tier, and the execution report (Already Absent, Skipped Offline,
  Failed counts; `[Reconciliation]` block should be all balanced).
- `logs\audit_CON_<date>.jsonl`: one `released`/`released_pre_q` record per successful REMOVE (with `outcome: already_absent`
  where verified absent), `*_failed` records for failures.
- `utils\seed_fake_groups.ps1 -Mode Report -Out after.csv` and diff with `before.csv`: the release and wrong-type
  accounts gone, the offline one still there, both-tier one gone from both.
- `data\quarantine_state_CON.json` in the sandbox: the released host's approvals gone; the offline host's kept.
- `data\risk_exposure_CON.jsonl`: `ad_current_groups`, `ad_group_state`, `reconciliation_actions` for the seeded hosts.
- `squire\CON_SQUIRE_Data.json`: written here, not live.
- A second `run` should plan nothing for hosts that were handled (offline excepted): convergence.

Run `utils` verifiers by pointing them at the sandbox only if their path options allow; otherwise read the files above.

## 6. Undo

Everything is in the sandbox plus the fake groups' membership:

```
utils\seed_fake_groups.ps1 -Mode Empty -Plan plan.json -FakeGroups fakes.toml -WhatIf
utils\seed_fake_groups.ps1 -Mode Empty -Plan plan.json -FakeGroups fakes.toml
```

`Empty` removes every direct member of the four fake groups, nothing else. Then delete the sandbox directory
(it holds copies of `.env` and `enc\`). Production `data\`, logs and settings were never touched. To start over,
delete the sandbox and `build` again.
