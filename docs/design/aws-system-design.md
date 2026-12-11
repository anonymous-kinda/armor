# Armor on AWS: system design

> **Source:** exported from the Claude Doc [Armor on AWS: system design](https://claude.ai/artifact/WwrpkKAMwh4STEMu8B9Ywx) on 2026-12-11. The Doc is the live version; this copy is for reference from the repo and may drift. Its two diagrams are only in the Doc.

Dec 11, 2026 · @Yoon

## Summary

Run Armor on a **domain-joined Windows EC2 instance in a one-instance Auto Scaling group**, started by EventBridge Scheduler, with all state in S3 and DynamoDB and all control (brake, releases, config) outside the instance. That keeps the gMSA and the ADSI code exactly as they are, which is the only way to move without rewriting the part of Armor that writes to AD. Lambda is the wrong home for the pipeline but the right home for the small jobs around it: the brake, the ETP fetcher, the watchdog and fast releases.

The move itself is the smaller half of the work. The bigger half is guardrails, because the sibling plan ([ARMOR automatic approvals and refactor plan](https://claude.ai/artifact/JEB8n5CvPMdB7sFq32Dbr8)) removes the human who reads the list before Quarantine. Today's safety design assumes that person exists. This design replaces them with five layers that each fail toward "do nothing and tell someone": input checks, an independent protected-host check at the moment of the AD write, per-run blast-radius limits, an external brake with an observe-only mode, and a release path that takes minutes instead of a ticket.

**The design goal is a month-of-leave test.** Every failure must either be prevented, held automatically in the safe direction, or produce a coded alert that someone other than Yoon can act on from a runbook. If a failure needs Yoon in the office to diagnose, the design is not finished.

**One assumption shapes everything.** Earlier threads describe a classified (TS) environment with STIG constraints. If that holds, "AWS" means an AWS classified region with a reduced service list and no internet, and several services named below must be checked against that region's list. The open questions at the end list what I could not find in the repo.

## What Armor depends on today

Armor is one Python process per region, started by Windows Task Scheduler, that assumes it is the only thing running and that everything it needs is on the local disk or reachable through Windows. Each assumption below has to be replaced, not just the server.

| Dependency | How it works today | Where in the repo | What the move must replace |
| --- | --- | --- | --- |
| Scheduler | One Task Scheduler entry per region; the app has no scheduler | `docs/operations.md` Part 1 | A scheduler that also notices a missed run |
| AD reads | ADSI over COM (`ADsDSOObject`, paged `ADODB.Command`), serverless bind `LDAP://...` | `src/services/ldap_query_executor.py` | Nothing if Windows; a full rewrite if not |
| AD writes | `GetObject("LDAP://<group>").Add/Remove` as the process identity | `src/services/ad_group_service.py:176-242` | Same |
| AD identity | gMSA, no stored credentials | `docs/operations.md` Part 1 | Domain join, or a stored secret |
| Tenable creds | Fernet key wrapped with machine DPAPI, or env vars | `src/config/secure_manager.py` | A secret store; DPAPI is bound to one machine |
| Tenable data | `analysis.vulns` over HTTPS, 3,000 per page, 5 workers | `src/services/tenable_service.py` | Network path only |
| Config | Local `settings.toml`, edited by the GUI and synced from SharePoint | `src/config/provider.py`, `ARMOR-III_Config_GUI.ps1` | A versioned, validated config source |
| ETP | Local `data/etp_exemptions.csv`, copied from SharePoint by a job outside this repo | `src/core/etp_manager.py` | A validated, versioned copy with a last-known-good |
| State | `data/quarantine_state_<region>.json`, read-modify-write by section | `src/core/state_file.py` | Shared storage with conditional writes |
| Online check | `ping -n 1` subprocess to hosts being released and SQUIRE candidates | `src/utils/network_utils.py` | ICMP path from the new subnet |
| SQUIRE handoff | JSON written to a share (`[paths].squire_export_dir`) | `src/core/squire_export.py` | Wherever SQUIRE can read |
| Logs and audit | JSONL files in `logs/`, weekly archive, shipped to Elastic by an external shipper | `src/utils/logging_setup.py`, `audit_logger.py` | Direct shipping, retention by policy |
| "Only one run at a time" | True because there is one box and four sequential tasks | `docs/operations.md` Part 0, fact 5 | An explicit lock |

Two rows matter more than they look. The last row is a safety property nobody wrote down: today a region can never run twice at once because there is only one machine. On AWS that has to become a lock, or two runs can both promote approvals. The DPAPI row means the encrypted Tenable keys cannot follow the instance; they must be re-entered into a secret store, so `secure_manager.py` is retired rather than moved.

## Compute: where the pipeline runs

**Recommendation: a domain-joined Windows Server EC2 instance from a STIG-hardened golden AMI, in an Auto Scaling group of exactly one across two Availability Zones, with no inbound ports.** EventBridge Scheduler starts each region's run through SSM Run Command. The instance holds no state, so if it dies the group replaces it and the next run proceeds.

> **Diagram: Armor on AWS · pipeline, control jobs, stores and on-prem dependencies.** Not exportable to Markdown; view it in the [source doc](https://claude.ai/artifact/WwrpkKAMwh4STEMu8B9Ywx).

Only the pipeline instance writes to AD. The Lambda jobs can stop it, feed it the ETP list and notice when it fails, without depending on it being healthy.

| Option | AD code | gMSA | Run length | Online check (ICMP) | Verdict |
| --- | --- | --- | --- | --- | --- |
| Windows EC2, domain-joined | Unchanged (ADSI/COM works) | Yes, natively | No limit | Yes | **Recommended** |
| ECS on Windows EC2 with gMSA credspec | Unchanged | Yes, through a credential spec (domain-joined hosts, or "domainless" gMSA using a stored AD user to fetch the gMSA password) | No limit | Yes | Later option; adds a container platform for one batch job |
| ECS Fargate (Linux) | Rewrite to `ldap3` plus Kerberos keytab or LDAPS bind | No; a stored AD credential | No limit | Needs raw-socket capability; replace ping with a TCP probe | Only if Windows is ruled out |
| Lambda | Rewrite as above; no Windows runtime | No; a stored AD credential | 15 minutes hard cap | No raw sockets, so no ping | **Not for the pipeline** |

Why not Lambda for the pipeline, in order of weight:

1. **The AD layer is Windows COM.** `LdapQueryExecutor` and `ADGroupService` call ADSI through pywin32. Lambda has no Windows runtime, so the most safety-critical code in Armor (paging, COM lifetime, roster reads that must raise) would be rewritten and re-proven at the same time as the move. Two big changes at once is how a quiet mass release happens.
2. **gMSA would be replaced by a password.** Lambda cannot join a domain. It would bind with a stored service-account secret, which is weaker than gMSA and needs a rotation process that is itself a failure mode.
3. **The run does not fit the shape.** About 15,000 assets per region (`docs/architecture.md`), parallel Tenable paging, batched AD lookups and pings are a few minutes on a good day and unbounded on a bad one. A 15-minute hard kill mid-Phase 6 leaves AD half-written.
4. **No ICMP.** The release gate and the SQUIRE filter both ping. Lambda cannot.

Where Lambda is the right tool: small, stateless jobs that must keep working when the pipeline host is broken. The brake API, the ETP fetcher and validator, the watchdog that notices a missing run, the fast-release handler, and the volume-baseline check all fit in seconds and never touch COM. Keeping them off the pipeline host is the point: the thing that stops Armor should not depend on Armor's own machine being healthy.

The longer-term option, once Armor is stable on AWS, is a Linux container with an `ldap3` AD layer. It removes Windows patching and the golden AMI. It should be its own project, proven against the same `utils/` oracle and selftest, after the move rather than during it.

## Network: ports and reachability

**The instance needs outbound access to the domain controllers, Tenable.sc, SharePoint, Elastic, the SQUIRE share and ICMP to quarantined hosts, plus private endpoints for the AWS services. It needs no inbound ports at all.** Administration goes through SSM Session Manager, so RDP (3389) and WinRM (5985/5986) stay closed.

Everything on-prem is reached over the existing hybrid link (Direct Connect or site-to-site VPN; see open questions). The security group allows only these destinations, by CIDR or prefix list, never `0.0.0.0/0`.

| From the Armor instance to | Port and protocol | Why |
| --- | --- | --- |
| Domain controllers | 53 TCP/UDP | DNS: locating DCs through SRV records, resolving hosts to ping |
| Domain controllers | 88 TCP/UDP | Kerberos: gMSA and machine authentication |
| Domain controllers | 389 TCP/UDP | LDAP: every ADSI read and the group Add/Remove writes (signed and sealed by Kerberos) |
| Domain controllers | 636 TCP | LDAPS, if the domain requires it or for a future `ldap3` layer |
| Domain controllers | 3268, 3269 TCP | Global catalog, only if lookups cross domains in the forest |
| Domain controllers | 445 TCP | SMB: domain join, Group Policy (SYSVOL), Netlogon |
| Domain controllers | 135 TCP + 49152-65535 TCP | RPC endpoint mapper and dynamic RPC: domain join, Netlogon secure channel |
| Domain controllers | 464 TCP/UDP | Kerberos password change: the computer account rotates its own password every 30 days |
| Domain controllers or time source | 123 UDP | NTP: Kerberos fails beyond 5 minutes of clock skew |
| Tenable.sc, one per region | 443 TCP | `analysis.vulns` API |
| SharePoint on-prem | 443 TCP | ETP and approvals source (called by the ETP fetcher, not the pipeline, in this design) |
| Elastic | 443 or 9200 TCP (Elasticsearch), 8220 (Fleet Server), or 5044 (Logstash) | Log and export shipping; which one depends on how Elastic is deployed |
| SQUIRE input share | 445 TCP | Only if SQUIRE stays on-prem and keeps reading a share |
| Hosts in the four quarantine groups per region | ICMP echo | Release gate and SQUIRE online filter (`network_utils.py`) |

| AWS service endpoints (VPC interface or gateway endpoints, no internet) | Why |
| --- | --- |
| S3 (gateway) | State backup, ETP last-known-good, exports, run journal |
| DynamoDB (gateway) | Run lock, brake, release overrides |
| Secrets Manager, KMS | Tenable and Elastic keys |
| SSM, SSMMessages, EC2Messages | Run Command and Session Manager |
| CloudWatch Logs, CloudWatch Monitoring | Local log buffer and instance health |
| STS | Role credentials |
| SNS or EventBridge | Alerts and triggers |

Three network facts to confirm before building, because each one silently breaks a feature:

- **ICMP to quarantined hosts.** A host in a quarantine group may sit behind a GPO or firewall that only allows traffic from known management subnets. If the AWS subnet is not on that list, every ping fails, the release gate treats every host as offline, and nothing is ever released. This is the most likely surprise of the move.
- **AD sites.** The AWS subnet needs its own AD site mapped to the nearest writable DC. Without it, DC location can pick any DC in the forest, including one across an ocean, and reads and writes may land on different DCs (see Availability).
- **DNS.** The VPC must resolve the AD domain, usually through a Route 53 Resolver outbound endpoint that forwards the AD zone to the DCs.

## Identity and auth

**Armor ends up with two identities that never mix: the gMSA for Active Directory, exactly as today, and an IAM role for AWS.** Neither has a password anyone stores or rotates by hand. AD still works because a domain-joined EC2 instance is an ordinary domain member, and a gMSA works on any domain member that AD allows to retrieve its password.

### Active Directory: keep the gMSA

1. Domain-join the instance at launch (SSM `aws:domainJoin`, or a join script with a narrowly delegated join account), into a dedicated OU such as `OU=ArmorHosts`.
2. Put the instance's computer account in an AD group, say `ARMOR-Hosts`, and set the gMSA's `PrincipalsAllowedToRetrieveManagedPassword` to that group. A replacement instance joins the group and can use the gMSA with no change to the gMSA itself.
3. Run the scheduled job as the gMSA, as today. SSM Run Command runs as `SYSTEM`, so the command starts a Windows scheduled task that runs as the gMSA, or uses `Start-Process` with the gMSA; the code does not change either way.
4. Tighten what the gMSA can do while it is being touched anyway: write permission on the `member` attribute of the 16 Armor groups (4 regions times 4 groups) and read on computers and users. Nothing else. That caps the worst case of a compromised instance at "edits Armor's own groups".

The replacement instance's name changes every time. Use a launch hook that renames and joins it, and a cleanup step that removes the old computer object, or stale objects pile up in `OU=ArmorHosts`.

### AWS: an instance role, not keys

The instance profile gives the process temporary credentials through the instance metadata service (IMDSv2 only, hop limit 1). This is the "assumed role" in practice: EC2 assumes the role for the instance and rotates the credentials hourly. Scope it to:

| Permission | Resource |
| --- | --- |
| Read | `armor/tenable/<region>` and `armor/elastic` secrets in Secrets Manager; the KMS key that encrypts them |
| Read and conditional write | The DynamoDB tables for lock, brake and release overrides |
| Read | ETP last-known-good and config objects in S3 |
| Write (no delete) | Run journal, exports and state backups in S3, with versioning and Object Lock in governance mode |
| Write | Its CloudWatch log group; publish to the alert topic |

The instance role cannot change the brake to "run". It can read the brake, and it can set it to "hold" on itself (fail safe), but releasing a hold needs a human role.

### Secrets

Tenable access and secret keys per region move into Secrets Manager, encrypted with a customer-managed KMS key. That replaces `secure_manager.py` and DPAPI, which bind the secret to one machine and so cannot survive instance replacement. The Elastic API key moves the same way. SharePoint needs no secret: the ETP fetcher authenticates with Windows integrated auth as a gMSA (see ETP section) or, if it runs as Lambda, with a certificate-based app identity.

### People

Humans never get the instance role. Operators sign in through the organization's federation (IAM Identity Center or a SAML provider tied to PKI/CAC) into three roles: `ArmorObserver` (read logs, state, brake status), `ArmorOperator` (set the brake, approve releases), `ArmorAdmin` (infrastructure). The brake and the release path must be usable by `ArmorOperator`, so someone other than Yoon can stop Armor during leave.

### If Lambda or Linux is ever used for AD

Without domain join there is no gMSA. The choices are a regular service account with a long random password in Secrets Manager and a rotation Lambda, or a Kerberos keytab for that account. Both are stored secrets, both fail if rotation breaks, and both widen what a stolen secret can do from anywhere on the network. That is the main security cost of leaving Windows.

## Feature parity: what changes and what is lost

**On Windows EC2, every decision Armor makes stays identical; what changes is everything around the decision: where files live, how secrets are stored, how runs start, and how logs leave the box.** The eligibility engine, reconciler, snapshot and SQUIRE logic need no changes, which is what lets `utils/decision_oracle.py` and `utils/selftest.py` prove the move.

| Feature | After the move | Change |
| --- | --- | --- |
| Eligibility rules, V1 to X1, snapshot, reconciler | Identical | None |
| AD reads and writes (ADSI) | Identical | None, but pin to one DC (below) |
| gMSA | Identical | Retrieval group now holds the EC2 computer account |
| Online ping | Works if ICMP is allowed from the AWS subnet | Network change only |
| Tenable credentials | Secrets Manager | `secure_manager.py` CLI retired; keys re-entered once |
| Scheduling | EventBridge Scheduler to SSM Run Command | Adds retries and a missed-run alarm that Task Scheduler never had |
| `settings.toml` | Versioned config in S3 or AWS AppConfig, pulled at run start | GUI writes there instead of SharePoint; AppConfig adds schema validation and rollback before a bad config reaches a run |
| ETP CSV | Fetched and validated by a separate job, read from a last-known-good copy | New: freshness and size checks |
| State file | S3 object with versioning, written with a conditional put (ETag match), or a DynamoDB item | `QuarantineStateFile` gets a storage backend; read-modify-write becomes compare-and-swap |
| One run per region at a time | DynamoDB lease lock | New, explicit |
| Logs and audit | Shipped straight to Elastic; local disk is only a buffer | `log_archiver.py` retired; retention is Elastic's ILM policy |
| Risk export NDJSON | Shipped to Elastic, copy in S3 | Same content |
| SQUIRE export | S3, or the same share over SMB | Depends on where SQUIRE runs |
| `--debug` runs, `utils/` tools | Through SSM Session Manager | No RDP |
| Dry run | **New: observe mode** (computes everything, writes no AD changes) | Did not exist (`CLAUDE.md`: "There is no dry-run mode") |

### What is genuinely lost or worse

- **Latency to AD and Tenable.** Every LDAP call crosses the hybrid link. Group rosters and 100-name batches tolerate that; thousands of serial per-host calls would not. Measure Phase 2 and Phase 6 wall time in shadow mode before cutting over.
- **A new dependency on the hybrid link.** If the link drops, Armor cannot run at all. Today it only needs the local LAN. The design handles this by failing closed (no run, alert) rather than running on partial data, but it is a new way to miss runs.
- **Simplicity of "log in and look".** Today someone can RDP to one box and read the files. On AWS the files are in S3, DynamoDB and Elastic. Good dashboards and a runbook make this better than today; without them it is worse.
- **Accreditation work.** A new boundary (the VPC and its link to the enclave) is an ATO change, and each new AWS service has to be on the region's approved list.

### What gets better for free

The instance can be replaced in minutes from a hardened image, patches roll out by replacing the image rather than patching a pet server, every run is started and recorded by something outside the instance, and state survives the loss of the machine. Those are the availability and redundancy gains the move is for.

## Availability, redundancy, consistency

**Armor is a batch job, so availability means "every scheduled run either completes correctly or someone is told within one run interval", not "a server is up".** A missed run is cheap: AD keeps its current groups and the next run converges. A wrong run is expensive. So the design spends redundancy on making wrong runs impossible and missed runs visible, not on running two copies.

### Targets

| Measure | Target | How |
| --- | --- | --- |
| Missed run detected | Within 1 hour of the scheduled time | Watchdog Lambda checks for that run's summary document; alerts `ARM-RUN-001` |
| Instance lost | Replaced in about 15 minutes, no data lost | Auto Scaling group of 1 across 2 AZs; golden AMI; no local state |
| State lost | Never | S3 versioning plus Object Lock, or DynamoDB point-in-time recovery |
| Two runs at once | Never | Lease lock (below) |
| Wrong mass action | Held before the AD write | Guardrails section |

### Redundancy: one active, never two

Do not run two pipeline instances active-active. The reconciler diffs targets against AD membership; two runs racing on the same groups can each see the other's half-finished writes, and two Phase 0 promotions can both fire. Redundancy comes from fast replacement instead: the group keeps one instance, and if it fails a new one starts in the other AZ. Because the pipeline is stateless by design (`docs/operations.md` Part 0, fact 1), a new instance is fully ready the moment it boots.

### Exactly one run per region: the lease lock

Each run starts by writing a DynamoDB item `lock#<region>` with a conditional put: succeed only if no item exists or the existing lease has expired. The item holds `run_id`, instance ID, start time and an expiry (for example 2 hours), and the run renews it every few minutes. A second run that finds a live lease exits with `ARM-RUN-002` and does nothing. An instance that dies mid-run leaves a lease that expires on its own, so the next run is never blocked forever. On-prem and AWS must share this lock during migration, or the old Task Scheduler entry for a cut-over region must be deleted, not just disabled.

### Consistency

- **AD replication.** The code binds serverless (`LDAP://<dn>`), so a roster read and the following group write can land on different DCs. If the write's DC has not yet replicated an earlier change, the next run's roster can disagree with what was just written, which is one cause of flapping. Pin each run to one writable DC: discover it once at run start (DsGetDcName with the site, or the RootDSE `dnsHostName`), then use `LDAP://<dc>/<dn>` for every read and write in that run, and log the DC name on every line. Never use a read-only DC; writes fail there.
- **State file.** `QuarantineStateFile` does read-modify-write by section. On S3 that becomes read with ETag, then put with `If-Match` on that ETag; on mismatch, re-read and retry. With the lease lock this should never conflict, so a conflict is itself an alert.
- **Idempotent retries.** A retried run is safe because the reconciler only acts on differences. The one non-idempotent step is Phase 0 promotion, which the sibling plan already handles by writing the schedule record before promoting.
- **Write-ahead audit.** Before each AD write, append the intended action to the run journal in S3 (or the local buffer); after it, append the outcome. If the instance dies between the two, the next run's reconciler sees the true AD state and the journal shows the gap. Elastic shipping is asynchronous and never blocks an AD write; durable local or S3 journaling does.

### When a dependency is down

| Dependency down | Behaviour | Why |
| --- | --- | --- |
| Tenable | Raise, no AD changes (as today) | An empty inventory releases the region |
| AD | Raise, no changes (as today) | A missing roster looks like an empty group |
| Hybrid link | Run cannot start; `ARM-NET-001` | Same as both above |
| SharePoint (ETP source) | Run uses last-known-good ETP; adds held if it is too old | See ETP section |
| Elastic | Run completes; logs buffer locally and in CloudWatch, then drain | Logging must not stop quarantine or release |
| Brake table unreadable | Run in observe mode | Fail closed: if Armor cannot tell whether it is allowed to act, it does not act |
| Secrets Manager | Raise | Cannot reach Tenable |

## Guardrails

**Once approvals are automatic, nobody reads the list, so the guardrails have to do what that reader did: notice when something looks wrong, and stop before AD is touched.** The design adds seven layers around the engine. Each one is independent of the engine's own rules (an engine bug cannot switch them off), each fails toward "hold and tell", and each trip has its own error code and runbook entry. They should ship and run in shadow for weeks before the sibling plan's `interval_days = 1` goes live.

> **Diagram: Guardrail layers · three checks on the path to AD, a brake, verification and a release path.** Not exportable to Markdown; view it in the [source doc](https://claude.ai/artifact/WwrpkKAMwh4STEMu8B9Ywx).

The engine is untouched. Every new layer sits outside it, so an engine bug or refactor cannot remove a guardrail, and none of the layers can cause an AD write on its own except the release override, which only ever removes.

Two failure directions matter, and they need different brakes. A **wrong add** quarantines a VIP, an exempt OU or a mission server, one host at a time, and someone notices within hours. A **wrong release** comes from bad input (a short Tenable fetch reads as "everything remediated", `docs/operations.md` Part 0, fact 3), touches hundreds of hosts at once, and nobody notices because nothing breaks. Each layer below says which direction it holds.

### 1. Emergency brake

One item per region plus one global item in DynamoDB, readable by the pipeline and writable only by `ArmorOperator`.

| Mode | Evaluates and exports | AD adds | AD releases | Use |
| --- | --- | --- | --- | --- |
| `run` | Yes | Yes | Yes | Normal |
| `hold_adds` | Yes | No | Yes | Something might be quarantining wrongly; releases still flow |
| `hold_releases` | Yes | Yes | No | Input looks short; nothing is released on bad data |
| `observe` | Yes | No | No | Shadow mode, migration, investigation; the dry run Armor never had |
| `stop` | No | No | No | Do not even start |

- The run reads the brake at start **and again just before Phase 6**, so a brake set mid-run stops the writes.
- If the brake cannot be read, the run behaves as `observe` and alerts `ARM-GRD-001`.
- The pipeline can engage `hold_adds` or `hold_releases` on itself, with a reason, when a check below fails. Only a human can set it back to `run`. An automatic brake stays on until someone has looked.
- Global `stop` is one action for all four regions, for the day something is badly wrong and nobody yet knows what.
- Every change is recorded: who, when, from what mode, why. The current mode is on the main dashboard, in red when not `run`.

### 2. Input checks, before evaluation

Bad input is the most likely cause of a mass action, so it is checked before the engine sees it.

| Check | Trips when | Holds | Code |
| --- | --- | --- | --- |
| Tenable volume | Records fetched fall more than 15% (warn) or 35% (hold) below the median of the last 14 runs for that region, or rise more than 50% | Releases | `ARM-VOL-001`/`002` |
| Asset count | Same thresholds on asset count | Releases | `ARM-VOL-003` |
| "Unknown OS" or "Not in AD" spike | Out-of-scope count doubles against baseline | Releases (scope-gated hosts are released) | `ARM-VOL-004` |
| AD roster shrink | A quarantine group has more than 10% fewer members at start than this run's own journal says it left last time | Adds and releases | `ARM-AD-020` |
| ETP freshness and validity | See ETP section | Adds | `ARM-ETP-*` |
| Config | Schema invalid, or changed since last run | Run (invalid); one observe run first (changed) | `ARM-CFG-*` |

The existing short-fetch check (`MAX_SHORT_FETCH_RATIO`) compares records against Tenable's own `totalRecords` for the same call. It cannot see Tenable itself returning a smaller total, such as a purged repository or a scanner that stopped reporting. The baseline check is what catches the "40,000 expected, 20,000 received" case, and in that case the right response is to hold releases, because the missing 20,000 would otherwise read as remediated.

### 3. Protected hosts, checked again at the AD write

The engine already caps VIPs, excluded OUs and new systems at Pre-Quarantine (stage A3), and `_commit_phase` re-checks that. Both live inside the engine. This layer lives in `QuarantineActionExecutor`, re-reads the computer from AD at the moment of the write, and refuses any **Quarantine add** where:

- the DN is under an OU in `[quarantine.exemptions].ous`;
- the host is a VIP by either method (VIP group membership, or a VIP user's `seeAlso`);
- the host is on a **never-quarantine list** kept separately from ETP: domain controllers (also caught by `primaryGroupID` 516), hypervisors, PKI, and Armor's own dependencies (Tenable.sc, SharePoint, Elastic, the Armor instance, SQUIRE). Quarantining one of those blinds the system that would fix the mistake;
- the computer was created less than `min_system_age` days ago.

A refusal is `ARM-GRD-010` at CRITICAL and engages `hold_adds`, because it means the engine decided something it must never decide. Like `_commit_phase`, it should be dead weight. Its value is that a future refactor (the sibling plan's `AssetDecision` work touches exactly this logic) cannot quietly remove VIP protection.

### 4. Blast-radius limits, per run and per region

| Limit | Starting value (tune from shadow data) | On breach |
| --- | --- | --- |
| New Quarantine adds | 25 hosts or 1% of in-scope hosts, whichever is lower | Hold all adds this run, `hold_adds`, `ARM-GRD-020` |
| Releases from Quarantine | 100 hosts or 5% of current Quarantine membership | Hold all releases, `hold_releases`, `ARM-GRD-021` |
| New adds in one OU | 20% of that OU's computers | Hold adds in that OU, `ARM-GRD-022` |
| Per-plugin adds | Sibling plan option C throttle, with its hard stop | Throttled hosts stay Pre-Quarantine, `ARM-GRD-023` |
| Approvals promoted at once | Sibling plan `max_hosts_per_promotion` | Promotion held, `ARM-GRD-024` |

Global limits hold the whole batch rather than acting on the first N. Picking an arbitrary subset would hide the problem and quarantine some hosts for no principled reason. The per-plugin throttle is the exception because it orders by overdue age on purpose. The per-OU limit is there for the failure nobody plans for: one site's scanner credential breaks, a plugin misfires across that site, and every host in one OU looks overdue at once.

### 5. Independent verification after every run

`utils/run_all.py` (the oracle, state consistency and audit checks) runs automatically at the end of each run, as a second step of the same SSM command. A failure is `ARM-VER-001` and engages `hold_adds` for the next run. Today these tools exist but only run when someone remembers. This is the cheapest strong guardrail in the design: a second implementation of the rules, checking the first one every day. It depends on the oracle being kept in step (`utils/selftest.py` 21/21), so a selftest failure blocks deployment.

### 6. Fast release, without a ticket queue

Today a manual removal is undone by the next run (`docs/operations.md` Part 7), so fixing a wrong quarantine needs an engineer to add an ETP row and wait for a run. The design adds a **release override**:

1. Someone in an AD group such as `ARMOR-Releasers` (help desk, duty officer, a backup engineer) creates a release record: host, reason, expiry (default 7 days, maximum 30). The requester's identity is stamped by the system, not typed.
2. Within minutes, a release command runs on the Armor instance (it needs the gMSA and ADSI, so it cannot be a Lambda). It takes the region lock, removes the host from both Quarantine groups, and journals it.
3. Until it expires, the pipeline treats the override as an absolute host exemption, like an ETP `EXEMPT` row, so the next run does not re-add it. Pre-Quarantine still applies, so the host stays visible.
4. The owner gets a warning two days before expiry, and the dashboard lists every active override.

One host needs one person. More than 5 releases by one person in an hour needs a second approver, because that is a mass action, not a fix. Target: 15 minutes from request to AD removal. Note the host may need a Group Policy refresh or reboot before access returns, depending on how quarantine is enforced; the help desk script should say so.

**Undo a run.** Every run's journal lists the hosts it added. `undo --run <run_id>` (an SSM document, `ArmorOperator` only) releases all of them and creates 3-day overrides so the next run does not put them back while someone investigates. Paired with `hold_adds`, this turns "the last run was wrong" into a two-step recovery that does not need Yoon.

### 7. Early warning: what will happen next

Aging is deterministic, so Armor can say today what it will do later in the week if nothing is patched. Each run summary includes:

- hosts that will cross into Quarantine in the next 1, 3 and 7 days, by region and OU;
- ETP rows expiring in the next 7 days, and the hosts that become eligible when they do;
- protected hosts (VIP, exempt OU) with overdue findings, where the shield is doing the most work;
- plugins at 80% or more of the per-plugin cap;
- active release overrides and their expiry dates.

These go on a "next 7 days" dashboard panel and in a weekly digest, so a surprise on Monday was visible on the previous Tuesday.

## ETP source and fallback

**The pipeline should never read SharePoint directly. A separate fetcher copies the ETP list every 15 minutes, validates it, and publishes it as a versioned last-known-good (LKG) copy; the pipeline reads only the LKG, and holds new Quarantine adds when the LKG is too old.** That keeps Armor running through a SharePoint outage without ever quarantining a host because its exemption failed to arrive.

### What can go wrong today

`EtpManager.load` already raises on an unreadable file and logs an error when rows lack the `Hostname`/`PluginID` headers. What it cannot detect:

| Failure | What Armor sees today | Effect |
| --- | --- | --- |
| SharePoint down, sync job fails | The old file, with no sign it is old | New exemptions missing; hosts granted an ETP yesterday can be quarantined |
| File missing | Warning, zero exemptions (`etp_manager.py:27`) | Every ETP-exempt host becomes eligible |
| Someone deletes most rows by mistake | A valid, smaller file | Those hosts become eligible |
| Truncated download | A valid, smaller file | Same |
| Expiration column renamed | Rows load, but no date parses | Every exemption silently inert (`CLAUDE.md`, Config GUI note) |
| Sync job (outside this repo) stops | The old file | Same as SharePoint down, and nobody knows |

The missing-file case is the most dangerous line in that table: it is a warning, not an error, and it means "exempt nobody". It should raise.

### The fetcher and the LKG

1. **Fetch** every 15 minutes. As a Lambda (certificate-based app identity to SharePoint) or as a small scheduled task on the Armor instance using the gMSA with Windows auth; the second avoids a new identity and works with SharePoint on-prem. Long term, read a SharePoint list through REST rather than a CSV file.
2. **Validate** each copy before accepting it:
   - exact headers `Hostname,PluginID,Justification,Expiration Date`;
   - every expiration date parses; every plugin ID is numeric or `ALL`; no duplicate host and plugin pairs;
   - row count has not dropped more than 10% (or more than 20 rows) since the current LKG, unless an `ArmorOperator` confirms the drop;
   - the file is complete (row count matches what the source reports, or the list API returns its full count).
3. **Publish** an accepted copy to S3 as a new version with metadata: `fetched_at`, source modified time, row count, SHA-256, validator result. Move the `lkg` pointer to it. A rejected copy never moves the pointer; it raises `ARM-ETP-002` with the reason, and the rejected file is kept for diagnosis.
4. **Read**: the pipeline loads the LKG and logs its version, age and row count in the run summary, so every decision can be traced to the exact ETP version used.

### Staleness policy

A stale ETP can only cause wrong **adds** (an exemption that exists in SharePoint but not in the LKG). It cannot cause wrong releases. So staleness holds adds and nothing else:

| LKG age | Behaviour | Code |
| --- | --- | --- |
| Under 2 hours | Normal |  |
| 2 to 24 hours | Run normally, warn | `ARM-ETP-001` (warning) |
| Over 24 hours | Run, but hold new Quarantine adds; releases and Pre-Quarantine continue | `ARM-ETP-003` (error) |
| No LKG at all | Do not run | `ARM-ETP-004` (critical) |

Expiry still works on a stale copy, because `is_exempt()` compares each row's expiration date to the run date, not to the fetch date. An exemption that expired yesterday stops applying even if SharePoint has been down for a week.

### Expiry warnings

The early-warning panel lists ETP rows expiring within 7 days and the hosts that will become Quarantine-eligible when they do. That gives the exemption owner a week to renew, instead of finding out when the host is quarantined.

## Observability: Elastic schema, error codes, volume alerts

**Every log line gets a stable `event.code` from a fixed catalog, every run emits exactly one summary document, and Elastic alerts on three things: a bad code, a missing summary, and a summary whose numbers are far from that region's baseline.** That is enough to diagnose almost any failure from a dashboard without logging into the instance.

### Schema

Armor already writes structured JSON (`JsonFormatter`: `timestamp`, `level`, `name`, `message`, `region`, `run_id`, `phase`, `location`, and caller fields under `data`). Keep that shape and map it onto Elastic Common Schema (ECS) names, so Elastic's own tooling understands it:

| Today | Elastic field | Notes |
| --- | --- | --- |
| `timestamp` | `@timestamp` | UTC |
| `level` | `log.level` |  |
| `name`, `location` | `log.logger`, `log.origin.function` |  |
| `message` | `message` | Human sentence, never parsed |
| (new) | `event.code` | Stable code from the catalog, e.g. `ARM-VOL-002` |
| (new) | `event.dataset` | `armor.app`, `armor.audit`, `armor.run_summary`, `armor.export`, `armor.etp`, `armor.brake` |
| (new) | `event.outcome` | `success`, `failure`, `unknown` |
| `region` | `labels.region` |  |
| `run_id`, `phase` | `armor.run_id`, `armor.phase` |  |
| `data.*` | `armor.*` | Existing names kept beneath it, e.g. `armor.exemption_stage` |
| (new) | `host.name`, `cloud.instance.id`, `armor.dc` | Which instance and which domain controller |
| (new) | `armor.version`, `armor.config_version`, `armor.etp_version` | Which code, config and ETP decided this |

**Keeping dashboards working.** Before cutover, export the current Kibana saved objects and list every field they reference. In the new index template, keep each old field name as an Elastic `alias` field pointing at its new name, or have the ingest pipeline write both. Run shadow mode into a parallel data stream and open each dashboard against it. Remove the aliases only after every dashboard has been edited to the new names. If the risk export is consumed by its own dashboards, it keeps its field names unchanged; it is an `asdict` of the models and does not need ECS.

### Error code catalog

Codes are `ARM-<AREA>-<NNN>`, never reused or renumbered, and each has one row in `docs/error_codes.md` with meaning, severity, what Armor did, who can act, and the runbook step. `tools/check_workflow.py` should fail if code emits a code that the catalog lacks. They map onto the existing `run_status.CATEGORY_*` constants where those exist.

| Code | Severity | Meaning | Armor's response |
| --- | --- | --- | --- |
| `ARM-RUN-001` | Critical | Scheduled run did not report (watchdog) | Alert only |
| `ARM-RUN-002` | Warning | Run skipped: region lock held | Exit |
| `ARM-NET-001` | Critical | Cannot reach DCs or Tenable | Raise, no changes |
| `ARM-TEN-001` | Warning | Short fetch under 1% (`CATEGORY_TENABLE_FETCH`) | Degrade |
| `ARM-TEN-002` | Critical | Short fetch over 1%, or all records failed to parse | Raise |
| `ARM-TEN-003` | Warning | Some records failed to parse (`CATEGORY_TENABLE_PARSE`) | Degrade |
| `ARM-VOL-001` | Warning | Volume 15% to 35% off baseline | Continue |
| `ARM-VOL-002` | Critical | Volume more than 35% below or 50% above baseline | `hold_releases` |
| `ARM-VOL-004` | Error | Out-of-scope spike | `hold_releases` |
| `ARM-AD-001` | Critical | Roster or computer lookup failed | Raise |
| `ARM-AD-010` | Error | One AD action failed (`CATEGORY_AD_ACTION`) | Degrade |
| `ARM-AD-020` | Critical | Group shrank outside Armor | Hold both |
| `ARM-ETP-001`..`004` | Warning to critical | ETP stale, rejected, too old, missing | See ETP section |
| `ARM-CFG-001` | Critical | Config invalid | Raise |
| `ARM-GRD-001` | Error | Brake unreadable | Observe |
| `ARM-GRD-002` | Info | Brake changed (who, from, to, why) |  |
| `ARM-GRD-010` | Critical | Protected host reached an add | Refuse, `hold_adds` |
| `ARM-GRD-011` | Critical | Quarantine guard tripped (`CATEGORY_QUARANTINE_GUARD`) | Demote, degrade |
| `ARM-GRD-020`..`024` | Error | Blast-radius limit hit | Hold that action type |
| `ARM-VER-001` | Error | Post-run verification failed | `hold_adds` next run |
| `ARM-REC-001` | Error | Reconciliation identity failed | Degrade |
| `ARM-SQR-001` | Error | SQUIRE export failed (`CATEGORY_SQUIRE_EXPORT`) | Degrade |
| `ARM-AUD-001` | Error | Audit write failed (`CATEGORY_AUDIT_WRITE`) | Degrade |
| `ARM-REL-001` | Info | Release override created, applied or expired |  |

### One summary document per run

`ExecutionReport` already holds every counter that matters, and the run already logs them in `extra` on Phase 6. Emit them as one `armor.run_summary` document at the end of every run, success or failure: region, run ID, start and end, exit code, brake mode, versions, `tenable_records_fetched`, `vulns_parsed`, `total_assets`, in-scope and out-of-scope counts, phase counts, adds and releases planned, executed, failed, skipped offline and held, reconciliation failures, verification result, forecast counts, and the baseline each count was compared against. Every dashboard panel and every alert below reads this one document type.

### Volume and anomaly alerts

The check runs in two places on purpose:

- **In the pipeline**, before Phase 6, so it can act (hold releases). It compares against the median of the last 14 successful runs for that region, read from S3 or DynamoDB.
- **In Elastic**, as an alerting rule over `armor.run_summary`, so it still fires if the pipeline's own check is broken or skipped.

| Metric | Warn | Critical |
| --- | --- | --- |
| `tenable_records_fetched` | 15% below median | 35% below or 50% above |
| `total_assets`, in-scope assets | 10% below | 25% below |
| Out-of-scope "Unknown OS" | 1.5 times median | 2 times median |
| Adds or releases executed | Above the 95th percentile | At the blast-radius limit |
| Run duration | 2 times median | Lock expiry |
| ETP row count | Any drop over 5% | Rejected version |

With 40,000 records as the usual median, 34,000 warns and 20,000 is critical: the run holds releases, Elastic alerts, and the summary shows both numbers side by side. Medians adapt as the fleet grows, so thresholds do not need retuning every quarter; a sudden legitimate change (a new scan repository) is confirmed by an `ArmorOperator`, which resets the baseline.

### Heartbeat

An alert fires if no `armor.run_summary` arrives for a region within one schedule interval plus a margin. That catches the failures that produce no error at all: the scheduler stopped, the instance never booted, the link was down. It is the alert that matters most during a month away, because silence is otherwise indistinguishable from health.

## Operating remotely and the month of leave

**A month away works when three things are true: every alert names its own fix, at least two other people can pull the brake and release a host, and the system's default under doubt is to hold rather than act.** The layers above provide the third. This section is about the first two.

### Who can do what without Yoon

| Situation | Who acts | How | Needs an engineer? |
| --- | --- | --- | --- |
| A user says they were wrongly quarantined | Help desk (`ARMOR-Releasers`) | Release override | No |
| Several hosts wrongly quarantined in one run | Duty operator (`ArmorOperator`) | `hold_adds`, then `undo --run` | No; engineer follows up |
| Volume alert, releases held | Duty operator | Check the Tenable console for a scan or repository change; confirm baseline or leave held | Only if not explained |
| Missed run alert | Duty operator | Check the instance and link status on the dashboard; rerun from the SSM document | If the rerun fails |
| ETP rejected or stale | Exemption owner | Fix the SharePoint list; the next fetch accepts it | No |
| Verification failed, Quarantine guard, protected host reached an add | Engineer | Investigate with `utils/trace_host.py` and the run journal | Yes, but adds are already held |

Everything in the first five rows can be done from a browser on the enclave network, with no RDP and no code. Holding is always safe to leave in place for days: Pre-Quarantine continues, nothing is released on bad data, and the cost is only that new Quarantines wait.

### What the dashboards show

1. **Status board**, one row per region: last run time and result, brake mode, ETP age, held actions, active alerts. Green means nothing to do.
2. **Run detail**: the run summary next to its baselines, adds and releases with hosts, guardrail trips, and the DC and versions used.
3. **Next 7 days**: the forecast from the early-warning layer.
4. **Host lookup**: type a hostname, see its current groups, `phase_reason`, the findings driving it, any override or ETP row, and every action on it. Most "why was I quarantined" questions end here.

### Weekly digest

One message per week to the team: runs completed and missed, hosts added and released, guardrail trips, active overrides, ETP rows expiring next week, and the forecast. A quiet digest is the evidence that a quiet week was actually healthy.

### Before going on leave

- [ ] Two named backups hold `ArmorOperator`; one help desk lead holds `ARMOR-Releasers`.
- [ ] Each backup has done a practice run in shadow: set `hold_adds`, release one host, undo one run, clear the brake.
- [ ] Every error code in the catalog has a runbook row a non-author has read.
- [ ] Heartbeat, volume and guardrail alerts have each been triggered once on purpose and reached the right people.
- [ ] No region is within 7 days of a known large Quarantine wave (check the forecast).
- [ ] ETP owners know their rows' expiry dates for the month.

## Migration plan

**Guardrails first, then shadow, then one region at a time, then automatic approvals last.** Each step has a gate, and nothing moves forward on a date alone. Most of the guardrail work runs on the current Windows server too, so it pays off even before AWS is ready.

1. **Guardrails on today's server.** Add the brake (read from a local file until DynamoDB exists), observe mode, input baselines, the protected-host check in the executor, blast-radius limits, error codes and the run summary document. Ship the sibling plan's steps 1 to 3 (phase split, scheduled approvals at `interval_days = 7`, MaxSysQ cleanup).
   - Gate: selftest 21/21 plus new scenarios for each guardrail; two weeks of on-prem runs with no false holds.
2. **Accreditation and plumbing.** Confirm the AWS region and its service list, the hybrid link, the AD site and DNS for the new subnet, ICMP to quarantined hosts, and the ATO change. Build the VPC, endpoints, golden AMI, roles and tables as code.
   - Gate: a test instance joins the domain, retrieves the gMSA, reads a group roster, pings a quarantined host, and reaches Tenable.
3. **Shadow mode in AWS.** All four regions run in AWS in `observe`, on the same schedule as on-prem, writing to a parallel Elastic data stream. A daily job diffs AWS decisions against on-prem decisions per host.
   - Gate: two to four weeks with zero unexplained decision differences; run duration within the schedule; dashboards working against the new schema.
4. **Cut over the smallest region.** Delete (not disable) its on-prem scheduled task, set its AWS brake to `run`, keep on-prem in observe for that region as a comparison.
   - Gate: two weeks with no guardrail false positives and no missed runs.
5. **Cut over the remaining regions**, one per week.
6. **Fast release and undo** go live with the help desk, after a practice session.
7. **Automatic daily approvals** (sibling plan, `interval_days = 1`). Only now, with every layer above live and tuned.
8. **Retire the on-prem server** after 30 days as a cold standby with its tasks deleted.

Rollback at any step before 8 is "set the AWS brake to `stop` and restore the on-prem scheduled task", after copying that region's latest state file from S3 back to the data folder, because the on-prem code and AD groups are unchanged.

## Open questions for Yoon

The repo does not answer these, and several change the design. The first three decide whether the recommendation holds at all.

1. **Which AWS?** Commercial, GovCloud, or a classified (Secret or Top Secret) region? Is there an accredited landing zone Armor can join, or would this be a new boundary and a new ATO?
2. **How does AWS reach the enclave's AD?** Direct Connect or VPN to on-prem, domain controllers already running in AWS, or AWS Managed Microsoft AD with a trust? Is domain-joining an EC2 instance into the production domain allowed?
3. **Can the AWS subnet ping quarantined hosts?** How is quarantine enforced on the host (GPO firewall, NAC, VLAN)? If it blocks ICMP from new subnets, the release gate needs a different probe.
4. **Elastic.** Self-managed on-prem or in AWS, and which version? How do logs get there today (Filebeat, Elastic Agent, Logstash)? Which dashboards and saved searches exist, so their fields can be listed?
5. **What does "remote" mean here?** Another site on the same classified network, or off-network? The brake and release path assume a browser on the enclave network, not a phone.
6. **Alert channel.** Email, Teams, a pager, or Elastic's own alerts? Who is on the receiving end during your leave?
7. **Schedule and run time.** How often does each region run today, and how long does a run take? This sets the heartbeat window, the lock expiry, and whether Phase 2 latency over the link matters.
8. **SQUIRE.** Where does it run and read its input from, and would it move too?
9. **The ETP sync job.** Where does the current SharePoint-to-CSV copy (the MD5 job) run, and who owns it? Is the ETP list a CSV file in a library or a SharePoint list?
10. **Backups for the month.** Who besides you could hold `ArmorOperator`, and does the help desk have a group that could own releases?
11. **Blast-radius starting values.** What did a normal week look like in adds and releases per region? Recent run summaries would set the first limits better than the placeholders above.
