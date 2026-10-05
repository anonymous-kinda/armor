# ARMOR-III — What it does, and who decides

<!--
EXECUTIVE VIEW. Written at decision altitude: risk reduced, where the human
control sits, what stops it doing harm at scale, and what a failure looks like.
No stage tags, no field names - those are in docs/workflow.md.

This file is the SOURCE for the leadership deck:
    python tools/build_exec_deck.py            -> dist/ARMOR-III_Executive.pptx

Each "##" heading becomes one slide; its bullets become the slide's bullets; a
"> " blockquote becomes the takeaway line at the bottom. Mermaid blocks are
drawn as native, editable PowerPoint shapes - keep them to the simple linear
form (A --> B --> C) that the builder understands. Run
`python tools/check_workflow.py` after editing; it checks the claims here
against the code.
-->

> **Role of this document**: **what the system does and who decides**, at decision altitude, for
> people outside engineering. No stage tags, no field names. It is also the *source* for the
> leadership deck — each `##` heading becomes one slide.
>
> It is deliberately not the other docs. [`../README.md`](../README.md) is the repository's front
> door and covers running the code; [`workflow.md`](workflow.md) is this same system at technical
> altitude; [`operations.md`](operations.md) is the troubleshooting runbook.

**Audience:** leadership and stakeholders outside the engineering team.
**Companion:** `docs/workflow.md` is the same system at technical altitude.

---

## The problem, in one line

- Machines with known, unpatched, high-severity vulnerabilities stay on the
  network until somebody notices them.
- "Somebody notices" does not scale to a fleet, and does not produce a record
  of who decided what.
- ARMOR-III puts that on a clock, applies it uniformly across four regions, and
  requires a human signature before any machine loses network access.

> The system's entire output is the membership of four Active Directory security
> groups. Everything else exists to make that membership defensible.

---

## What happens to a vulnerable machine

```mermaid
flowchart LR
    A["Vulnerability<br/>found by the scanner"] --> B["Grace period<br/>runs, set by severity"]
    B --> C["Placed under review<br/>restricted tier, still working"]
    C --> D["A person approves<br/>the list"]
    D --> E["Network access<br/>restricted"]
```

- The clock starts when the scanner **first** sees the finding, not when anyone
  looks at a report.
- A machine reaches the review tier automatically. It reaches full restriction
  **only** after a person signs off.
- If the vulnerability is fixed at any point, the machine releases itself on the
  next run — no ticket, no cleanup task.

> Two tiers, not one. A machine is visible and under review before it is ever cut
> off, which is what makes the final step safe to automate.

---

## The control: nothing is cut off without a signature

- The system **cannot** restrict a machine on its own. Full quarantine is
  reachable only through a human approval recorded against that specific machine
  and that specific vulnerability.
- Approval is deliberate and all-or-nothing: a reviewer reads the list, then
  authorizes it as a batch. There is no per-host click path that invites
  rubber-stamping.
- Every approval is stamped with the review list it came from. An approval that
  cannot be traced back to a list a human actually saw is treated as invalid and
  discarded.
- Approvals expire on their own terms: when a machine is released, its approvals
  are destroyed with it.

> The audit question — "who authorized cutting this machine off, and against what
> evidence?" — is answerable per machine, from a file, without reconstructing
> anything.

---

## Four things that stop it doing harm at scale

- **Mass-action cap.** If a single vulnerability suddenly makes hundreds of
  machines eligible at once — a bad scan, a new plugin, a patch Tuesday — the
  system refuses to act on it and holds every affected machine at the review
  tier instead. Approved or not.
- **Protected populations.** Executive machines, designated organizational units,
  and machines too new to have been patched yet are capped at the review tier.
  They stay fully visible in the numbers; they are never silently dropped.
- **No release without evidence.** A machine that should be released but cannot
  be reached stays restricted, and is retried. The system never lifts a
  restriction on the assumption a machine is fine.
- **Out of remit is out of scope.** Non-Windows devices, network appliances and
  machines absent from Active Directory are removed from consideration entirely
  rather than acted on with incomplete information.

> Each of these is a deliberate refusal to act. They are the difference between
> automation that scales and automation that takes a region offline.

---

## If it gets something wrong

```mermaid
flowchart LR
    A["A run makes<br/>a bad decision"] --> B["It affects<br/>one run"]
    B --> C["The next run rebuilds<br/>from the scanner and AD"]
    C --> D["The error corrects<br/>itself"]
```

- Nothing is remembered between runs except human approvals. The system does not
  build on its own prior conclusions, so a mistake cannot compound.
- The worst case for a wrongly-restricted machine is the review tier, not a full
  cut-off, unless a person had already approved that specific machine.
- Every change is logged per machine, per action, with the reason — and the same
  record says what was *planned* and what actually *happened*, which is how a
  failed change is told apart from a deferred one.

> Recovery is "wait for the next run", not "restore from a backup".

---

## How failure behaves

- Two responses, chosen by one question: does the failure make the run's answer
  **wrong**, or merely **incomplete**?
- **Wrong** — the run aborts before touching Active Directory. A directory read
  that silently fails looks exactly like an empty group, and acting on it would
  mean restricting everything and releasing nothing.
- **Incomplete** — the run finishes the work it can do correctly, then reports
  failure.
- Either way the run exits with an error status. A run that did part of its job
  can never report success to the scheduler.

> There is no third option where it logs a problem and carries on quietly. That
> was the old behaviour, and it is what made failures invisible.

---

## How we know it is working

- An independent set of read-only tools re-derives every decision from the run's
  own output and compares — implemented separately from the engine on purpose,
  so agreement between them is evidence rather than a tautology.
- The same tooling compares what the system recorded against what Tenable and
  Active Directory actually hold, and against its own audit log.
- The tools are proven before they are trusted: a self-test plants known faults
  and confirms each one is caught.
- Ten internal consistency checks run on every execution, each comparing two
  independently-produced numbers, so a report that quietly got smaller is caught
  rather than read as good news.

> The claim is not "it ran without errors". The claim is "a second, independent
> reading of the same evidence reaches the same conclusions".

---

## What a reviewer actually receives

- A list of machines, each with the specific vulnerabilities being signed off,
  how long each has been open, and how far past its deadline it is.
- Machines still inside their grace period are **counted, not listed** — there is
  nothing to approve yet, and listing them would make the list's meaning
  ambiguous.
- Machines shielded by a protection above appear separately, marked with which
  protection applied, so a reviewer can see what the system declined to do and
  why.

> The list means exactly one thing: *the only thing between these machines and
> restricted access is your signature.*
