# ARMOR-III

**Automated Risk Management and Operational Response**

ARMOR-III reads vulnerability findings from Tenable.sc, decides which machines are too dangerous
to leave on the network, and moves their computer accounts into Active Directory quarantine groups.

Every run performs real Active Directory writes. There is no dry-run mode.

Cutting a machine off the network is usually a bigger event than the vulnerability that triggered
it. So most of this codebase is about the cases where it must *not* act — and about proving,
afterwards, that it acted for the reason it claimed.

---

## The problem

A scanner will tell you that ~15,000 machines have ~60,000 findings between them. It will not tell
you which ones to disconnect, and it cannot disconnect them. Doing that by hand does not scale.
Doing it automatically is how you cause an outage.

Both failure directions are real, and neither is acceptable:

- **Acting wrongly** isolates a working machine — a self-inflicted outage, and an expensive one.
- **Not acting** leaves a known-exploitable host reachable for as long as nobody gets to it.

Everything below is a consequence of refusing to pick one of those to be bad at. ARMOR-III replaces
a PowerShell system, kept in [`_legacy/`](_legacy/) for reference; this is a ground-up rewrite.

## How a run works

```mermaid
flowchart TD
    TEN[Tenable.sc] -->|findings| INV[Build inventory]
    AD[(Active Directory)] -->|OS · OU · groups · age| INV
    INV --> EVAL[Evaluate<br/>age · severity · exemptions]

    EVAL -->|overdue, unapproved| SNAP[Review queue<br/>written to disk]
    SNAP -.->|a human reads it and<br/>authorises the region| APPR[(Approvals)]
    APPR -->|consumed on a later run| EVAL

    EVAL -->|approved| Q[Quarantine]
    EVAL -->|aging, exempt, or capped| PQ[Pre-Quarantine]

    Q --> REC[Reconcile against<br/>real AD group membership]
    PQ --> REC
    REC --> ACT[Add / remove<br/>computer accounts]
    ACT --> EXP[Export<br/>SIEM · re-scan handoff]

    classDef gate fill:#fff3cd,stroke:#b8860b,stroke-width:2px,color:#000
    class SNAP,APPR gate
```

Each run is **stateless**: it rebuilds its entire picture from Tenable and Active Directory rather
than trusting anything it concluded last time. The dotted edge is the only route into Quarantine —
Pre-Quarantine is reached automatically, full Quarantine never is. One process handles exactly one
region end to end; there are four (`CON`, `EUR`, `PAC`, `ENT`), so covering them all means four
invocations, not one.

The full eight-phase flow is diagrammed in [`docs/workflow.md`](docs/workflow.md) — and those
diagrams are *checked*: `tools/check_workflow.py` compares every phase name, stage tag and config
key in them against the source, and fails if they have drifted.

## How a host's fate is decided

Six tiers of rule feed the outcome, at three different scopes. This table is the whole decision
model:

| Tier | Scope | What it can do | Example |
|---|---|---|---|
| **Scope gate** | asset | Removes the host from ARMOR's remit entirely | Not in AD; non-Windows; unknown OS |
| **Absolute** | one finding | That finding stops counting; others on the host are unaffected | Exception-to-Policy record |
| **Computed** | one finding | The ordinary age-and-severity determination | A Critical overdue past its window |
| **Protective** | asset | Caps the host at Pre-Quarantine — still reviewed, still counted | VIP, excluded OU, brand-new machine |
| **Safety net** | one plugin, fleet-wide | Caps *every* affected host at Pre-Quarantine | One plugin would quarantine hundreds at once |
| **Guard** | asset | Refuses a Quarantine it cannot re-justify, and fails the run | Should never fire |

**Exclusion is not exemption.** *Excluded* means the host was never ARMOR's to manage and leaves
the picture entirely. *Exempt* means it is in remit and genuinely vulnerable, but something says
don't go all the way this run — it stays visible and stays counted. The names are inherited from
the legacy system, and the trap is that an "OU Exclusion" is an **exemption**. The table above is
the authority.

Every decision is logged with its stage tag as structured JSON, so any individual host's outcome
can be queried out of the logs rather than reconstructed by reading code.

## What it guarantees

**Every ambiguity resolves toward less action.** This is the design rule, not a slogan, and it is
applied independently in four unrelated places: a VIP host is downgraded to review rather than
silently excluded; a host must answer a network check before it is *released*, so a merely
powered-off machine keeps its quarantine instead of being assumed fixed; an unrecognised severity
coerces to `Info`, which is never eligible for anything; and a host must be *positively* identified
as Windows, so an unrecognised OS becomes Unknown rather than defaulting to Workstation.

**Nothing reaches Quarantine without a human signature.** Approvals are granted per
`(host, plugin)` pair, stamped with the phase and snapshot they were granted against, and honoured
only when that stamp says Quarantine. An approval that cannot be traced to a finding which had
actually reached Quarantine is inert.

**Nothing reaches Quarantine that was never on a list.** The only path is snapshot → promotion →
approval, and it is enforced structurally rather than by statement ordering: the promoter reads
only the pending bucket, and the phase assigner re-checks every precondition before committing.

**One bad plugin cannot quarantine the fleet.** If a single plugin would make too many machines
eligible at once, every one of them is held at Pre-Quarantine regardless of approval state. The cap
is scoped to the plugin rather than the host, so it never hides an unrelated real finding.

**Remediated hosts release themselves.** Active Directory group membership is treated as ground
truth and reconciliation is a set difference against it, so a host that is fully patched and stops
appearing in Tenable's results altogether is still correctly released. There is no cleanup pass,
because there is nothing to clean up.

**Failure is a first-class outcome.** A failure that would make the run *wrong* raises; one that
merely makes it *incomplete* degrades and finishes. Either way the process exits non-zero — a
degraded run that exits 0 is indistinguishable from a clean one to whatever scheduled it.

## Running it

Python 3.11+, Windows only. AD access is via the process identity (gMSA); no AD credentials are
stored anywhere.

```bash
pip install -e ".[dev]"

python src/main.py --region CON                        # one region, real AD writes
python src/main.py --region CON --mock-data mock.json  # offline, no AD writes
python src/main.py --region CON --debug                # per-decision logging
```

In production each region is a separate scheduled task invoking the command above. Tenable
credentials come from encrypted local storage (Fernet + Windows DPAPI) or environment variables — see
[`.env.example`](.env.example). Everything tunable lives in `src/config/settings.toml`.

## What it produces

| Artifact | Consumer | Contents |
|---|---|---|
| `quarantine_state_<region>.json` | a human | The review queue and the approvals. This is the file someone signs off. |
| `risk_exposure_<region>.jsonl` | Elastic / SIEM | One line per asset with every finding and every reason. Never read back. |
| Execution report | a human | The run summary, its counters, and its self-audit. |
| `<REGION>_SQUIRE_Data.json` | a scanner service | Which hosts to re-scan, and which plugins would release them. |
| `audit_<region>_<date>.jsonl` | an auditor | Append-only record of every group membership change. |

## How it is verified

The rules are implemented **twice**. The tools in [`utils/`](utils/README.md) re-derive the
eligibility and reconciliation logic independently, deliberately spelling out constants rather than
importing them from `src/`, precisely so the two cannot agree by construction. `utils/selftest.py`
plants known defects and checks each is caught; it must report **21/21**.

Every run also emits **ten conservation identities** — arithmetic like *records fetched = records
parsed + parse failures*, where the two sides come from genuinely independent sources, so a counter
that silently stops incrementing is detectable rather than merely producing a smaller, plausible
report. A mismatch is reported loudly but does not stop the run: a broken tally must not prevent a
region from being quarantined.

Plus **497 unit and integration tests** (`pytest`), which mock only at the I/O boundary — the whole
decision engine is tested against no live Tenable or AD at all.

## Further reading

Every document answers exactly one question, and says so at the top. Find yours:

**Understand it**

| Question | Document |
|---|---|
| How does one run move a host from a finding to an AD group? | [docs/workflow.md](docs/workflow.md) — the shape of the system, in checked diagrams. |
| What does it do, and who decides? *(non-technical)* | [docs/workflow_exec.md](docs/workflow_exec.md) — decision altitude, for people outside engineering. Also the source for the leadership deck. |
| How is it built? | [docs/architecture.md](docs/architecture.md) — design principles, the eight phases, the structures on disk. |
| What must it do? | [docs/requirements.md](docs/requirements.md) — numbered requirements and business rules. |
| Why is this decision the way it is? | [CLAUDE.md](CLAUDE.md) — the densest account of the reasoning, and which apparent improvements are regressions. |

**Operate it**

| Question | Document |
|---|---|
| **It's mine now — or it's broken. What do I do?** | [docs/operations.md](docs/operations.md) — the maintenance and troubleshooting runbook, organised by symptom. **Start here if you are taking the system over.** |
| What does this field or number mean? | [docs/guide.md](docs/guide.md) — field-by-field reference for every artifact, and which count must equal which. Long; look things up rather than reading it. |

**Verify it**

| Question | Document |
|---|---|
| Did this specific run do the right thing? | [docs/production_verification.md](docs/production_verification.md) — what to run, and when. |
| What does each verification tool prove? | [utils/README.md](utils/README.md) — one entry per tool, including what none of them can tell you. |
| How do I run and write tests? | [docs/testing.md](docs/testing.md) — the pytest suite, mocked at the I/O boundary. |
| Are the documents themselves still true? | [tools/README.md](tools/README.md) — `check_workflow.py` compares the docs against the code and fails if they have drifted. |

## Design notes

Choices that look like defects until you know why:

- **Windows-only, deliberately.** ADSI and DPAPI are used directly. There is no cross-platform
  runtime path to maintain; two modules tolerate a missing `pywin32` purely so tests run elsewhere.
- **No dry-run mode.** A simulated run would be a second code path whose agreement with the real
  one nobody could guarantee. The safety comes from the approval gate, not from a rehearsal.
- **No scheduler.** Something external invokes it per region, on whatever cadence is wanted.
- **The circuit breaker is dormant.** It was built for a fully-automated workflow; the human
  approval gate and the per-plugin cap replaced it. The class is kept, unwired.
- **A finding dispositioned in Tenable still quarantines.** `accept_risk` and `has_been_mitigated`
  are recorded and exported but never read by the engine, because honouring them would silently
  shrink the quarantine population without anybody deciding to.

## License

None yet. Until one is added, all rights are reserved.
