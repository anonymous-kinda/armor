# ARMOR-III System Requirements Specification

> **Role of this document**: **what the system must do.** Numbered, testable requirements and the
> business rules behind them. This is the specification — the reference for "is this behaviour
> intended?" and the basis for audit.
>
> It is deliberately not the other docs. [`architecture.md`](architecture.md) says how it is
> *built*; [`operations.md`](operations.md) says what to do when it *breaks*;
> [`guide.md`](guide.md) defines every *field*.
>
> **Version**: 3.0 · **Last Updated**: 2026-08-27

---

## 1. System Overview

### 1.1 Purpose

ARMOR-III is an automated vulnerability quarantine management system that integrates Tenable.sc vulnerability data with Active Directory to enforce security quarantine policies.

### 1.2 Operational Context

| Aspect | Specification |
|--------|---------------|
| **Execution** | Stateless; one process handles one region per invocation. Triggered externally (Task Scheduler or equivalent) — the application has no internal scheduler. |
| **Regions** | CON, PAC, EUR, ENT (independent operations; run the process once per region) |
| **Data Source** | Tenable.sc vulnerability scanner |
| **Target Systems** | Windows workstations and servers in Active Directory |
| **Quarantine Mechanism** | Active Directory security group membership |
| **Platform** | Windows only |

### 1.3 Execution Modes

There is a single execution mode: every invocation fetches live (or, for testing, mocked) Tenable data and performs real Active Directory writes. There is no dry-run/simulation mode.

---

## 2. Core Workflow Requirements

```mermaid
flowchart LR
    P1[Build Inventory] --> P2[AD Enrichment + VIP]
    P2 --> P3[Evaluate Eligibility]
    P3 --> P4[Snapshot]
    P4 --> P5["Circuit Breaker<br/><small>dormant — superseded by S-04</small>"]
    P5 --> P6[Reconcile & Execute]
    P6 --> P7[Export]
```

### 2.1 Build Inventory
| Step | Requirement |
|------|-------------|
| **Fetch** | Retrieve current vulnerability data from Tenable.sc API (or a mock file for testing) |
| **Build** | Create internal asset representation from Tenable data |
| **Identity** | Fallback strategy: virtual-host regex (`[quarantine].virtual_host_pattern`) → UUID → DNS name → NetBIOS name → IP → skip. The virtual rung is the only one that *overwrites* a UUID Tenable did report — cloned VMs all share their master image's UUID, so keying on it would merge distinct machines. |
| **Filter** | Exclude Info severity, scans not yet meeting minimum age, non-Windows OS |

### 2.2 AD Enrichment
| Step | Requirement |
|------|-------------|
| **AD Lookup** | Query Active Directory for each asset using `DNSHostName` |
| **Classification** | Determine Server/Workstation type from AD OS attribute |
| **VIP Evaluation** | Determine VIP status via group membership or seeAlso-linked user (see §4.4) |
| **ETP Check** | Check for active Exception-to-Policy waivers |

### 2.3 Evaluate Eligibility
| Step | Requirement |
|------|-------------|
| **Eligibility** | Apply business rules (age, severity, VIP, exclusions) to determine each vulnerability's and asset's lifecycle phase |
| **Approval Lookup** | Check the approval store for existing human approvals |
| **Safety Threshold** | Cap how many systems can be newly quarantined for a single plugin ID |

### 2.4 Snapshot
| Step | Requirement |
|------|-------------|
| **Regenerate** | Rebuild the pending/exempted/approved review snapshot every run, reflecting current eligibility. List an asset only if it is in scope, has at least one vulnerability that has actually reached `Quarantine` and is still eligible, and matches no protective exemption. Assets still aging toward Quarantine are counted, not listed |
| **Promote** | When authorization is granted for a region, promote every item in the current snapshot's `pending_approval` bucket to approved. Never the `exempted` bucket - a protective exemption blocks Quarantine regardless of approval - and never a finding not recorded at `Quarantine` phase |
| **Provenance** | Stamp each approval with the phase it was granted against, and honor only approvals granted against `Quarantine`. No device may reach Quarantine without an approval traceable to a snapshot it appeared in |
| **Prune** | Each run, drop approvals the current evaluation no longer justifies, for hosts present in the inventory |

### 2.5 Reconcile & Execute
| Step | Requirement |
|------|-------------|
| ~~**Circuit Breaker**~~ | ~~Halt before any AD write if total pending actions exceed a configured safety threshold~~ — **dormant**, superseded by S-04. See §4.3. |
| **Ground Truth** | Determine current quarantine state by querying actual AD group membership, not cached data |
| **Quarantine** | Add a computer object to the relevant AD security group when its target phase requires it |
| **Release** | Remove a computer from a group when its target phase no longer requires membership. A **Quarantine** release additionally requires the host to answer online (S-02); a Pre-Quarantine release does not. |
| **Cleanup** | On a successful release, remove all persisted approval and snapshot state for that host |

### 2.6 Export
| Step | Requirement |
|------|-------------|
| **Export** | Write a full, fresh snapshot of all assets/vulnerabilities per region, for SIEM/Elastic consumption |

---

## 3. Data Model Requirements

### 3.1 VulnRecord
**Purpose**: Represents a single vulnerability instance on a system.

| Property | Type | Description |
|----------|------|-------------|
| `plugin_id` | string | Tenable plugin identifier |
| `severity` | enum | Critical, High, Medium, Low, Info |
| `first_seen` | datetime | When the vulnerability was first detected |
| `age_in_days` | int | Calculated: days since `first_seen` |
| `lifecycle_phase` | enum | Compliant, Pre-Quarantine, Quarantine, POAM |
| `dns_name` / `netbios_name` / `ip_address` / `mac_address` | string | Host identifiers from Tenable |
| `uuid` | string | Tenable asset UUID, or the synthetic key assigned by the identity ladder |
| `tenable_reported_uuid` | string | The UUID Tenable reported before the virtual-host rule overwrote `uuid`; empty otherwise |
| `is_q_eligible` | bool | Final eligibility determination |
| `is_approved` | bool | Whether a human approval exists for this `(host, plugin_id)` pair |

### 3.2 AssetRecord
**Purpose**: Represents a system with its associated vulnerabilities.

| Property | Type | Description |
|----------|------|-------------|
| `dns_name` / `hostname` | string | Primary system identifier (FQDN, as Tenable reports it) |
| `name` | string | Normalized short name (lowercased, domain suffix stripped) — the AD group-membership join key |
| `uuid` | string | Tenable asset UUID, or the synthetic key assigned by the identity ladder |
| `is_virtual` | bool | Host matched `[quarantine].virtual_host_pattern`, so `uuid` is a synthetic `vw:` key. Diagnostic only — drives no decision |
| `tenable_reported_uuid` | string | The UUID Tenable reported before the virtual-host rule overwrote it; the evidence for tuning the pattern |
| `ad_distinguished_name` | string | AD distinguished name |
| `ad_operating_system` | string | OS from AD |
| `is_server` / `is_workstation` | bool | OS classification |
| `ad_member_of` | list | AD group memberships (from enrichment) |
| `is_vip` | bool | True if either VIP method matched (§4.4) |
| `lifecycle_phase` | enum | Aggregate target phase for this asset |
| `exemption_reason` | string | Why an asset was excluded or downgraded, if applicable |

---

## 4. Business Rules

### 4.1 Vulnerability Eligibility Rules
| Rule | Condition | Result |
|------|-----------|--------|
| **R-V-01** | `severity == Info` | Excluded |
| **R-V-02** | `age_in_days < min_threshold[severity]` | Excluded (too new) |
| **R-V-03** | `plugin_id` in never-quarantine list | Excluded |
| **R-V-04** | ~~`patch_age > max_patch_age`~~ | **Not implemented.** Never ported from the legacy system; the `max_patch_age` config key backing it was removed rather than left as dead config. `VulnRecord.patch_age_days` is still computed and exported for diagnostics, but no rule reads it. |
| **R-V-05** | Count of systems eligible for a given `plugin_id` exceeds the configured limit | Excluded (safety limit) |

### 4.2 Asset Eligibility Rules
| Rule | Condition | Result |
|------|-----------|--------|
| **R-A-01** | Not found in Active Directory | Excluded |
| **R-A-02** | OS is not Windows | Excluded |
| **R-A-03** | Distinguished name is inside a configured excluded OU | Excluded |
| **R-A-04** | ETP exemption active for this host (or this host + plugin) | Excluded |
| **R-A-05** | `is_vip == true` and target phase would be Quarantine | Downgraded to Pre-Quarantine (not excluded outright) |

### 4.3 Safety Rules
| Rule | Requirement |
|------|-------------|
| ~~**S-01**~~ | ~~**Circuit Breaker**: Halt the entire run (no AD writes) if the number of pending quarantine actions exceeds a configured threshold~~ — **SUPERSEDED by S-04.** The circuit breaker was specified for a fully-automated workflow with no human approval step. Once Quarantine required an approval per `(dns_name, plugin_id)`, a run-wide halt stopped being the right instrument: it would block a region entirely over a mass action that the approval gate had already prevented. `CircuitBreaker` and its `circuit_breaker_threshold` setting are kept in the codebase but are not wired into the live path. |
| **S-02** | **Online Check**: A system must answer an ICMP ping before it can be released from **Quarantine**; a merely-offline system is left alone until a future run. Pre-Quarantine releases are deliberately not gated — releasing from the lesser tier while unreachable costs nothing. |
| **S-03** | **VIP Safety**: VIPs are never silently excluded from review — they're downgraded to Pre-Quarantine so a human still sees them |
| **S-04** | **Mass-Action Cap**: If a single plugin ID would make `max_systems_per_plugin` or more systems Quarantine-eligible in one run, eligibility is revoked for every finding driven by that plugin regardless of approval state, and each affected asset is held at Pre-Quarantine tagged `"Max Systems Per Plugin"`. Scoped to the plugin, not the host: an unrelated approved finding on the same asset still reaches Quarantine. Plugin IDs listed in `max_sys_q_overrides` are exempt from the cap. |

### 4.4 VIP Determination

VIP status is determined by either of two independent methods (both check every run, ported from the legacy system):

1. **Group membership** — the asset's current AD group membership intersects a configured list of VIP/executive security groups.
2. **seeAlso-linked user** — an AD user object's `seeAlso` attribute references the computer's distinguished name, *and* that user's VIP-type extension attribute value is in a configured approved-types list.

---

## 5. AD Integration Requirements

### 5.1 Lookup Strategy
1. **Primary**: Query AD by `DNSHostName` (exact match).
2. **Fallback**: Query AD by `sAMAccountName` (hostname prefix match).
3. **Failure**: Log a warning if not found; the asset is excluded from quarantine consideration.

### 5.2 Quarantine Groups
| Type | Pattern |
|------|---------|
| Workstation Quarantine | `{REGION}_Quarantined_WS_Systems` |
| Server Quarantine | `{REGION}_Quarantined_SVR_Systems` |
| Workstation Pre-Quarantine | `{REGION}_PreQ_WS_Systems` |
| Server Pre-Quarantine | `{REGION}_PreQ_SVR_Systems` |

### 5.3 Ground Truth Requirement

The system must determine current quarantine/pre-quarantine membership by querying the actual AD groups each run, not by trusting a previously cached membership value — this is what allows a fully remediated host to be correctly released even if it stops appearing in Tenable's scan results entirely.

---

## 6. Persistence Requirements

### 6.1 Approval State
- **Key**: `dns_name:plugin_id` (case-insensitive)
- **Operations**: add when a bulk approval is promoted (§2.4); remove all of a host's approvals when that host is released from quarantine (§2.5)
- **Persistence**: Every mutation is written to disk immediately — approvals are never held in memory only, even transiently across phases of the same run

### 6.2 Review Snapshot
- Regenerated every run, reflecting current eligibility
- Persisted immediately alongside (but independently of) approval state, in the same per-region file

### 6.3 Audit Log
- **Format**: JSON Lines (append-only), one shared log across all regions, each entry tagged with its region
- **Events**: quarantine add, quarantine remove, pre-quarantine add/remove, approval promotion, offline-skip
- **Retention**: Indefinite (rotated by an external process if needed)

### 6.4 Export
- **Format**: Full JSON dump of all `AssetRecord`s and `VulnRecord`s for the region
- **Frequency**: Every run, fully overwritten (not archived)
- **Consumer**: Elastic Stack / SIEM
