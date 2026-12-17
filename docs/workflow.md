# ARMOR-III Process Workflow (technical)

> **Role of this document**: **the shape of one run**, in diagrams — how a host travels from a
> Tenable finding to an Active Directory group. Read it to build the mental picture.
>
> It is deliberately not the other docs. [`architecture.md`](architecture.md) is the design
> *rationale* and the structures on disk; [`guide.md`](guide.md) is the field-by-field reference
> for what it *writes*; [`operations.md`](operations.md) is what to do when it *breaks*;
> [`workflow_exec.md`](workflow_exec.md) is this same system at decision altitude for a
> non-technical audience.

How one run moves a host from a Tenable finding to an Active Directory group.
This is the **shape** of the system; `docs/guide.md` is the field-by-field
reference for what it writes, and `docs/architecture.md` is the design
rationale.

> **Rendering.** These are [Mermaid](https://mermaid.js.org) diagrams in fenced
> code blocks. VS Code renders them in the Markdown preview with the
> *Markdown Preview Mermaid Support* extension (recommended in
> `.vscode/extensions.json` — VS Code offers to install it when you open this
> repo). Without it you still get readable source. GitHub/GitLab render them
> natively.
>
> **Keeping it true.** `python tools/check_workflow.py` compares every phase
> name, stage tag and category string below against the code and fails if they
> have diverged. Run it after changing the pipeline, the engine, or this file.
> A diagram nothing checks is worse than no diagram — see the opening argument
> in `utils/README.md`.

The executive-altitude version of the same system is `docs/workflow_exec.md`.

---

## 1. The run

One process handles exactly one region end to end. Every run rebuilds its
picture of the world from Tenable and Active Directory; the only thing carried
forward is the state file — human approvals, and the snapshot they were granted
against.

```mermaid
flowchart TB
    subgraph src["External systems (read)"]
        direction TB
        TEN["Tenable.sc<br/><small>page 0, then N pages in parallel</small>"]
        AD["Active Directory<br/><small>process identity, gMSA</small>"]
    end

    P0["<b>Phase 0: Authorization</b><br/>promote the pending list"]
    P1["<b>Phase 1: Build Inventory</b><br/>5-rung identifier ladder"]
    P2["<b>Phase 2: AD Enrichment</b><br/>server / workstation / unknown, VIP"]
    P3["<b>Phase 3: Evaluation</b><br/>pass 1, X1 cap, pass 2 — see §2"]
    P4["<b>Phase 4: Snapshot</b><br/>the list an authorizer signs — see §3"]
    P5["Phase 5: Circuit Breaker<br/><small>dormant; X1 is the live net</small>"]
    P6["<b>Phase 6: Reconcile & Execute</b><br/>set diff vs real membership — see §5"]
    P7["<b>Phase 7: Export</b><br/>two files, both fully rewritten"]

    STATE[("quarantine_state_&lt;region&gt;.json<br/><small>approvals + snapshot</small>")]
    EXPORT["risk_exposure_&lt;region&gt;.jsonl<br/><small>to Elastic</small>"]
    SQ["&lt;REGION&gt;_SQUIRE_Data.json<br/><small>to SQUIRE, for re-scan</small>"]
    AUDIT["audit log<br/><small>append-only JSONL</small>"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6 --> P7

    TEN -->|vulnerabilities| P1
    AD -->|computer objects, batched 100| P2
    AD -->|group rosters = ground truth| P6
    P6 -->|add / remove, one host at a time| AD

    STATE -.->|reads snapshot| P0
    P0 -.->|writes approvals| STATE
    STATE -.->|is_approved?| P3
    P4 -.->|rewrites snapshot| STATE
    P6 -.->|purges on release| STATE

    P6 --> AUDIT
    P7 --> EXPORT
    P7 --> SQ

    classDef dormant stroke-dasharray: 5 4,color:#777
    class P5 dormant
```

**Why stateless.** A run that reconciled against its own previous output would
compound every mistake it made. Rebuilding from Tenable and AD each time means a
bad decision lasts exactly one run — and a host that gets patched and vanishes
from Tenable entirely is still released, because Phase 6 diffs against AD rather
than iterating this run's assets.

---

## 2. The decision

Phase 3 judges each *finding* on its own (V1–V3), then each *host* on all of its
findings at once (A1–A3). Between the two asset passes sits X1, the only rule
that looks across hosts. Order is precedence.

```mermaid
flowchart TB
    START(["a finding on a host"])

    V1{"<b>V1</b> ETP exemption<br/><small>ABSOLUTE · data/etp_exemptions.csv</small>"}
    V2{"<b>V2</b> Global plugin exemption<br/><small>ABSOLUTE · plugins_never_q</small>"}
    V3["<b>V3</b> Severity &amp; age thresholds<br/><small>COMPUTED · sets this finding's phase</small>"]

    ALL(["all of this host's findings are now judged"])

    A1{"<b>A1</b> Scope gate<br/><small>SCOPE GATE · Not in AD / Non-Windows OS / Unknown OS</small>"}
    A2["<b>A2</b> Aggregate phase + approvals<br/><small>COMPUTED · Quarantine needs approved + eligible + overdue</small>"]
    X1{"<b>X1</b> Mass-action safety cap<br/><small>SAFETY NET · cross-asset, scoped to the capped plugin</small>"}
    A3{"<b>A3</b> Protective exemptions<br/><small>PROTECTIVE · OU Exclusion / Minimum System Age / VIP Fallback</small>"}
    GUARD{"<b>GUARD</b> _commit_phase<br/><small>re-validates every Quarantine precondition</small>"}

    C1(["<b>Compliant</b> — this finding only<br/><small>the host's others are untouched</small>"])
    C2(["<b>Out of ARMOR's remit</b><br/><small>Compliant, and absent from every list</small>"])
    PQ(["<b>Pre-Quarantine</b><br/><small>a real AD group, under review</small>"])
    Q(["<b>Quarantine</b><br/><small>needs a human signature on this plugin</small>"])

    START --> V1
    V1 -->|match| C1
    V1 -->|no| V2
    V2 -->|match| C1
    V2 -->|no| V3
    V3 --> ALL --> A1
    A1 -->|gated| C2
    A1 -->|in scope| A2
    A2 --> X1
    X1 -->|"plugin over the cap"| PQ
    X1 -->|"under, or bypassed by max_sys_q_overrides"| A3
    A3 -->|"a category matched an otherwise-Quarantine host"| PQ
    A3 -->|"nothing matched"| GUARD
    GUARD -->|"preconditions hold"| Q
    GUARD -->|"violation: demote and degrade the run"| PQ

    classDef absolute fill:#e8f2ef,stroke:#2C6E63
    classDef gate fill:#eceff2,stroke:#62717F
    classDef protect fill:#f6efe0,stroke:#8A5E11
    classDef guard fill:#f7e9e7,stroke:#A33529
    class V1,V2 absolute
    class A1 gate
    class X1,A3 protect
    class GUARD guard
```

**Tiers, in order of how final they are.** This is the distinction that costs
people the most time, because *exclusion* and *exemption* are near-opposites here:

| Tier | Stage | Scope | What it does |
|---|---|---|---|
| SCOPE GATE | `A1` | whole asset | Removes the host from view entirely — it was never ARMOR's to manage. **The only tier that does this.** |
| ABSOLUTE | `V1`, `V2` | one `(host, plugin)` | That finding stops counting. No effect on the host's other findings. |
| COMPUTED | `V3`, `A2` | finding / asset | The ordinary age, severity and approval determination. |
| PROTECTIVE | `A3` | whole asset, host-wide | Caps the *worst* outcome at Pre-Quarantine. Never hides the host; it still lands in a real AD group. |
| SAFETY NET | `X1` | **one plugin**, across hosts | Same downgrade, but scoped to the capped plugin — a different approved finding on the same host still reaches Quarantine. |
| GUARD | `_commit_phase` | whole asset | Fail-safe. Demotes and degrades the run. Should never fire. |

The trap: one of `A3`'s three categories is literally named **`OU Exclusion`**,
and it is an exemption, not a scope exclusion.

### What these decisions are called in the artifacts

A gate firing is only useful if you can find it afterwards. These are the exact
strings written into the state file and the export — grep for them, don't
paraphrase them. (`docs/guide.md` documents which field each one lands in.)

| Stage | Written as | Where it lands |
|---|---|---|
| `V1` | `ETP Exemption` | the finding's `suppression_reason` |
| `V2` | `Global Plugin Exemption` | the finding's `suppression_reason` |
| `X1` | `Mass-Action Safety Cap` | the finding's `suppression_reason` |
| `X1` | `Max Systems Per Plugin` | the asset's `exemption_categories` |
| `A3` | `OU Exclusion` / `Minimum System Age` / `VIP Fallback` | the asset's `exemption_categories` |
| `A2` | `Pre-Q Vuln` | `pre_quarantine_reason` — still aging, nothing to approve yet |
| `A2` | `Unapproved Q Vuln (Fallback)` | `pre_quarantine_reason` — overdue, blocked only on a signature |
| GUARD | `Blocked by Quarantine Guard` | `pre_quarantine_reason` — should never appear in a real run |

Note that `X1` writes into **both** columns, and that this is the one place the
two spellings differ: the per-finding reason and the per-asset category are
different strings for the same cap.

---

## 3. What the authorizer sees

Approving is all-or-nothing — one flag signs off everything on the list — so
membership carries exactly one meaning: *the only thing between this host and
Quarantine is your signature.* Hosts still aging are counted, never listed.

```mermaid
flowchart LR
    IN(["in scope, and ≥1 finding<br/>at Quarantine phase"])

    subgraph part["its overdue findings, partitioned"]
        direction TB
        APPR["approved"]
        ELIG["eligible<br/><small>overdue, unapproved, uncapped</small>"]
        CAP["capped<br/><small>X1 revoked eligibility</small>"]
    end

    SHIELD{"host-wide shield?<br/><small>OU Exclusion · Minimum System Age · VIP Fallback</small>"}

    EX1["<b>exempted</b><br/><small>one record, all of it</small>"]
    PEND["<b>pending_approval</b><br/><small>eligible only — the only promotable bucket</small>"]
    EX2["<b>exempted</b><br/><small>capped only</small>"]
    APB["<b>approved</b>"]

    IN --> APPR & ELIG & CAP --> SHIELD
    SHIELD -->|yes — all three merge| EX1
    SHIELD -->|no — they split| PEND
    SHIELD -->|no| EX2
    SHIELD -.->|either way| APB

    classDef promo fill:#e6eef3,stroke:#1F5673
    class PEND promo
```

An asset holds at most one record per bucket but can legitimately hold **two** —
which is why the three bucket counts sum higher than the number of assets
involved. A shielded host whose findings are already approved appears under
`exempted` as well as `approved`, because listing it only as approved would read
as "this is on its way to Quarantine" when the shield guarantees it is not.

---

## 4. The human step

Quarantine is the one outcome the system will not reach on its own. The approval
is granted in one run and consumed in the next, so it has to cross a process
boundary intact *and* be provably traceable to a list a human actually saw.

```mermaid
sequenceDiagram
    autonumber
    participant R1 as Run N
    participant F as state file
    participant H as Authorizer
    participant R2 as Run N+1
    participant AD as Active Directory

    R1->>R1: A2 — overdue, no approval → Pre-Quarantine
    R1->>F: snapshot: listed in pending_approval<br/>(with the exact plugins being signed)
    Note over R1,F: a shielded or capped host lands in<br/>exempted instead, and is never promoted
    F->>H: the review list
    H->>F: approve_pending = true (all-or-nothing)
    R2->>F: Phase 0 — promote, stamping approved_phase = Quarantine<br/>+ the snapshot it came from
    Note over R2: an approval with no provenance stamp<br/>is inert on read, and is pruned
    R2->>R2: Phase 3 — A2 finds an honoured approval
    R2->>AD: Phase 6 — add to the real Quarantine group
```

The stamp closes the old hole: a Critical at day 8 could once be listed,
approved, and then quarantine itself on day 15 with no second look. An approval
is now honoured only if it was granted against a finding that had **already**
reached Quarantine phase.

---

## 5. The write

Phase 6 does not ask "what did we decide about each host?" It fetches the real
membership of all four security groups and takes two set differences.

```mermaid
flowchart LR
    T[("<b>TARGET</b><br/>this run's phases")]
    C[("<b>CURRENT</b><br/>live AD membership")]

    ADD["<b>ADD</b><br/><small>target − current</small>"]
    NONE["<b>no action</b><br/><small>the intersection</small>"]
    REM["<b>REMOVE</b><br/><small>current − target</small>"]

    T --> ADD
    T --> NONE
    C --> NONE
    C --> REM

    ADD --> A1["Add to the group<br/><small>never online-gated — an off-network<br/>host still gets quarantined</small>"]
    REM --> R1["Remove from the group<br/><small>releasing from <b>Quarantine</b> needs the host<br/>to answer first; Pre-Quarantine removals are not gated</small>"]
    GHOST["the ghost host<br/><small>patched, gone from Tenable entirely,<br/>so it has no target — caught for free</small>"] -.-> REM
    R1 -->|"every planned REMOVE for the host<br/>succeeded, target Compliant"| PURGE["purge this host's approvals<br/>and snapshot rows"]
```

Because removals come from a diff against reality rather than from iterating this
run's assets, a remediated host needs no special handling. An offline host keeps
its quarantine and is retried next run — a deferral, not a failure. A release is
the one event that can retire a signature.

---

## 6. When it goes wrong

Every failure path is sorted by one question, and it is not about severity. It is
about whether continuing would let the run act on a false picture of the world.

```mermaid
flowchart TB
    Q{"Does this failure make the run's answer<br/><b>wrong</b>, or merely <b>incomplete</b>?"}

    RAISE["<b>WRONG → raise</b><br/>abort; no AD write happens at all"]
    DEG["<b>INCOMPLETE → degrade</b><br/>finish the work, then exit non-zero"]

    RW["<small>An unreadable group roster looks like an <i>empty group</i><br/>— so: add every host, release nobody.<br/><br/>A failed computer lookup looks like <i>not in AD</i><br/>— so: out of scope, Compliant, <b>released</b>.<br/><br/>A half-parsed config looks like one with no exemptions.</small>"]
    DW["<small>A handful of unparseable Tenable records.<br/><br/>One AD action that failed.<br/><br/>An audit line that could not be written.<br/><br/>An unwritable SQUIRE destination — the quarantine<br/>decisions were already carried out correctly.</small>"]

    EXIT["<b>both exit 1</b><br/><small>a degraded run that exited 0 would look green<br/>to whatever scheduled it</small>"]

    Q -->|the degraded answer is<br/>indistinguishable from a real one| RAISE --> RW
    Q -->|stopping here would be worse| DEG --> DW
    RW --> EXIT
    DW --> EXIT

    classDef bad fill:#f7e9e7,stroke:#A33529
    classDef warn fill:#f6efe0,stroke:#8A5E11
    class RAISE,RW bad
    class DEG,DW warn
```

"Log an error and carry on" is neither, and is what most of these paths used to
do. An offline skip is also neither: it is a designed-for deferral, counted
separately from failures so the report does not confuse the two.

---

## The three rules the rest follows from

1. **Record the fact, apply the consequence separately.** Exemption matching runs
   for every host; only the downgrade is conditional. Same for scope and
   eligibility. Merging the two is the bug this codebase has hit most often — it
   leaves an authorizer looking at a list whose reasons were never filled in.
2. **Nothing reaches Quarantine that was never on a list.** Approvals are stamped
   with the phase they were granted at and honoured only when that phase is
   Quarantine; the commit guard re-checks every precondition against recorded
   facts rather than trusting the path that got there.
3. **Ground truth is what the directory says.** Not the cached enrichment, not the
   previous run's output. Which is what makes remediated hosts release themselves,
   and what makes a failed roster read too dangerous to swallow.
