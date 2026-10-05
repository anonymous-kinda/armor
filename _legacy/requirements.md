# ARMOR-III Quarantine Management System - Requirements & Features Reference

This document captures all requirements, features, condition checks, and logic implemented in the current codebase. Use this as a reference during the refactoring process to ensure functionality is preserved.

---

## Table of Contents
1. [System Overview](#system-overview)
2. [Execution Modes](#execution-modes)
3. [Core Workflow Phases](#core-workflow-phases)
4. [Configuration System](#configuration-system)
5. [Data Models](#data-models)
6. [Vulnerability Processing Logic](#vulnerability-processing-logic)
7. [Asset Processing Logic](#asset-processing-logic)
8. [Active Directory Integration](#active-directory-integration)
9. [Quarantine Lifecycle](#quarantine-lifecycle)
10. [Reporting & Exports](#reporting--exports)
11. [Scheduling System](#scheduling-system)
12. [ETP (Exception-To-Policy) System](#etp-exception-to-policy-system)
13. [GUI Application](#gui-application)
14. [Error Handling & Logging](#error-handling--logging)

---

## System Overview

**Purpose**: Automated vulnerability quarantine management system that integrates Tenable.sc vulnerability data with Active Directory security group management to isolate compromised systems.

**Supported Regions**: CON, PAC, EUR (each operates independently with own schedules and security groups)

**Core Dependencies**:
- PowerShell 5.1+
- ActiveDirectory module
- Tenable.sc API access
- XML configuration files (QM4Conf.xml, QM4Auth.xml)

---

## Execution Modes

### Production Mode
- Downloads live vulnerability data from Tenable.sc via API
- Performs actual AD changes
- Uses production directory paths
- Full logging and audit trail

### Test Mode
- Loads vulnerability data from CSV file
- **Forced WhatIf**: `$script:AdWhatIf = $true` - all AD changes are simulated
- Uses test directory paths
- Copies XML configurations to test environment

### Simulation Mode (AdWhatIf)
- When `-AdWhatIf` switch is specified
- All AD group membership changes are logged but not executed

---

## Core Workflow Phases

### Phase 1: Core Maintenance (Always Executed)
**Purpose**: Process vulnerability data, evaluate eligibility, enrich with AD data

1. **Vulnerability Import**
   - `RiskExposureRepo.ImportVulnerabilities()` - imports raw Tenable data
   - `ResetAllAssetVulnSeenFlags()` - marks existing vulns as unseen
   - `FilterVulnerabilities()` - applies exclusion filters
   - `ProcessVulnerabilities()` - creates VulnRecord objects and matches to assets

2. **Cleanup Operations**
   - `RemoveUnseenVulnerabilities()` - removes vulns not in current dataset
   - `RemoveEmptyAssets()` - removes assets with no vulnerabilities

3. **Eligibility Evaluation**
   - `EvaluateMaxSysQPerPluginID()` - marks vulns exceeding per-plugin limits
   - `EvaluateVulnerabilityEligibility()` - evaluates all vuln-level flags
   - `EvaluateAssetEligibility()` - evaluates all asset-level flags

4. **AD Enrichment**
   - `ADService.GetComputersBatch()` - batch retrieval of AD computer objects
   - `AssetRecord.EnrichFromAD()` - populates AD properties
   - `AssetRecord.EvaluateVIPStatus()` - checks VIP exclusions

5. **Connectivity Testing**
   - `TestConnectionToAllSystems()` - parallel ping test for all systems

### Phase 2: Review Phase (Conditionally Executed - Schedule-Based)
**Purpose**: Create snapshot of vulnerabilities for leadership review

**Trigger Conditions**:
- `IsReportGenerationNeeded()` returns true based on schedule
- OR `ForceReportGeneration == "ConfirmResetReport"` in QM4Auth.xml

**Actions**:
1. `ProcessReviewState()` - captures current vulnerability state
2. `CaptureReviewState()` - creates VulnDigest snapshot
3. Export management review CSV with all eligible vulnerabilities
4. Export PowerBI review CSV

### Phase 3: Authorization Phase (Conditionally Executed - Approval-Based)
**Purpose**: Process approved quarantine decisions

**Trigger Condition**: `ApprovedForQuarantine == "true"` in QM4Auth.xml

**Actions**:
1. Validate snapshot exists
2. `ProcessAuthorization()` - processes management decisions
3. Reset `ApprovedForQuarantine` flag to `"false"`
4. `ReapplyApprovalSnapshot()` - marks vulnerabilities as approved

### Phase 3.5: Pre-Quarantine Management (Always Executed)
**Purpose**: Add/remove systems from pre-quarantine security groups

**Logic**:
- Get approved pre-quarantine hosts: `GetApprovedPreQuarantineHosts()`
- Compare with current AD group membership
- Add eligible systems not yet pre-quarantined
- Release systems no longer eligible

### Phase 4: Quarantine Management (Always Executed)
**Purpose**: Add/remove systems from quarantine security groups

**Logic**:
- Get approved quarantine hosts: `GetApprovedQuarantineHosts()`
- Compare with current AD group membership
- Add eligible systems not yet quarantined
- Release remediated systems (only if not offline)

### Phase 5: State Persistence (Always Executed)
**Purpose**: Save current state for next execution

**Actions**:
- Serialize RiskExposureRepo to JSON
- Save to `{scZone}_risk_data.json`

---

## Configuration System

### QM4Conf.xml Structure

```xml
<QM4Conf>
  <Storage>
    <Paths Name="ENT_SHARE_PATH">...</Paths>
  </Storage>
  <Quarantine>
    <QReportSchedule>
      <EUR><Day>Monday</Day><Hour>09</Hour><TimeZoneOffset>0</TimeZoneOffset></EUR>
      <CON>...</CON>
      <PAC>...</PAC>
    </QReportSchedule>
    <PluginIDs>
      <NeverQ>comma,separated,list</NeverQ>
      <AlwaysQ>comma,separated,list</AlwaysQ>
    </PluginIDs>
    <MaxSysQPerPluginID>300</MaxSysQPerPluginID>
    <MaxSysQPluginIDOverrides>...</MaxSysQPluginIDOverrides>
    <OUsToExclude>OU1,OU2,OU3</OUsToExclude>
    <MaxPatchAge>9999</MaxPatchAge>
    <MinSystemAge>3</MinSystemAge>
    <VIPTypes>...</VIPTypes>
    <VIPGroups>...</VIPGroups>
    <Severity>
      <Levels Name="Critical" PreMin="0" PreMax="0" Quarantine="0" Poam="0"/>
      <Levels Name="High" PreMin="X" PreMax="Y" Quarantine="Z" Poam="W"/>
      ...
    </Severity>
    <SecurityGroups>
      <EUR>
        <WorkstationGroup>...</WorkstationGroup>
        <ServerGroup>...</ServerGroup>
        <PreQWorkstationGroup>...</PreQWorkstationGroup>
        <PreQServerGroup>...</PreQServerGroup>
      </EUR>
      ...
    </SecurityGroups>
  </Quarantine>
</QM4Conf>
```

### QM4Auth.xml Structure

```xml
<Authorization>
  <Regions>
    <EUR>
      <ApprovedForQuarantine>false|true</ApprovedForQuarantine>
      <ForceReportGeneration></ForceReportGeneration>
    </EUR>
    <CON>...</CON>
    <PAC>...</PAC>
  </Regions>
</Authorization>
```

### ConfigurationProvider Methods

| Method | Purpose |
|--------|---------|
| `GetStoragePath()` | Retrieve named storage paths |
| `GetQuarantineDays()` | Get report generation days |
| `GetApprovedVIPTypes()` | Get VIP type exclusions |
| `GetVIPGroups()` | Get VIP group exclusions |
| `GetNeverQuarantinePlugins()` | PluginIDs that never quarantine |
| `GetAlwaysQuarantinePlugins()` | PluginIDs that always quarantine |
| `GetOUsToExclude()` | OUs to exclude from quarantine |
| `GetMaxSysQPerPluginIDLimit()` | Per-plugin system limit |
| `GetMaxPatchAge()` | Maximum patch age in days |
| `GetMinSystemAge()` | Minimum system age in days |
| `IsRegionApprovedForQuarantine()` | Check region approval status |
| `ForceReportGeneration()` | Get force report flag |
| `ValidateForceReportGeneration()` | Ensure not both approved AND forced |
| `GetWorkstationQuarantineGroup()` | Regional workstation Q group |
| `GetServerQuarantineGroup()` | Regional server Q group |
| `GetWorkstationPreQuarantineGroup()` | Regional workstation pre-Q group |
| `GetServerPreQuarantineGroup()` | Regional server pre-Q group |

---

## Data Models

### VulnRecord (Vulnerability)

**System Identifiers**:
- UUID, HostUUID, MACAddress, IPAddress, DNSName, NetBIOSName, OperatingSystem
- HostUniqueness, VulnUniqueness, VulnUUID, Uniqueness

**Plugin Information**:
- PluginID, PluginName, PluginText, PluginInfo, Family, Repository, Version, CheckType

**Vulnerability Details**:
- Severity (enum), Port, Protocol, Synopsis, Description, Solution, RiskFactor, STIGSeverity, CPE

**Dates**:
- FirstSeen, LastSeen, VulnPubDate, PatchPubDate, PluginPubDate, PluginModDate, SEOLDate
- AgeInDays (calculated)

**Scoring**:
- VPRScore, BaseScore, TemporalScore, CVSSV3BaseScore, CVSSV3TemporalScore
- ACRScore, AssetExposureScore

**References**:
- CVE, BID, XREF

**Exploit Info**:
- ExploitAvailable, ExploitEase, ExploitFrameworks

**Logic Flags**:
- `NoPatchFix` - true if no PatchPubDate
- `LifecyclePhase` - enum: PreQuarantine, Quarantine, POAM, Resolved, Error
- `AlwaysQuarantine` - from config
- `NeverQuarantine` - from config
- `MaxSysQPerPluginID` - exceeded limit
- `ExcludedByMaxPatchAge` - patch too old

**Processing Flags**:
- `SeenInCurrentData` - seen in current import
- `vulnIsQEligible` - eligible for quarantine
- `IsApprovedForQuarantine` - approved by management

### AssetRecord (System)

**System Identifiers**:
- Name, UUID, HostUUID, MACAddress, IPAddress, DNSName, NetBIOSName, OperatingSystem

**AD Properties**:
- ADDNSHostName, ADSamAccountName, ADDistinguishedName
- ADEnabled, ADOperatingSystem, ADOperatingSystemVersion
- ADCreationDate, ADModifiedDate, ADLastLogonDate, ADMemberOf, ADLastUpdateDate

**Derived Properties**:
- NotInAD, IsServer, IsWorkstation, VIPMatchResult, isOnline

**Quarantine Status**:
- `assetIsQEligible` - eligible for quarantine
- `IsExcluded` - excluded for any reason
- `InSnapshot` - included in review snapshot
- `IsExcludedVIP` - excluded due to VIP status
- `IsExcludedAge` - excluded due to age
- `IsQuarantined` - currently quarantined
- `IsPreQuarantined` - currently pre-quarantined
- `IsPreQReleased`, `IsReleased` - release flags
- `LastQuarantineDate`, `LastReleaseDate`
- `MinSystemAge`, `VIPGroups` - config values
- `ExclusionResult` - list of exclusion reasons

**Collections**:
- `Vulnerabilities` - List<VulnRecord>

### Enumerations

**Severity**:
- Critical, High, Medium, Low

**VulnLifecyclePhase**:
- PreQuarantine, Quarantine, POAM, Resolved, Error

**MatchConfidence**:
- None (0), VeryLow (1), Low (2), Medium (3), High (4), VeryHigh (5)

**MatchType**:
- None, Primary (UUID/HostUUID), MAC, WeakMulti, WeakSingle

---

## Vulnerability Processing Logic

### Filter Criteria (FilterVulnerabilities)

Vulnerabilities are **EXCLUDED** if:
1. Severity == 'Info'
2. PluginName matches `noCCE.*` (SCAP results)
3. OperatingSystem does NOT contain "Microsoft" or "Windows" (unless null/empty)
4. FirstSeen is null/invalid
5. Age in days < PreMin threshold for that severity
6. Citrix virtual host (DNS matches `....vw.*`) - UUID stripped

### Lifecycle Phase Determination

Based on vulnerability age and severity thresholds:

```
if (age >= poamThreshold):       LifecyclePhase = POAM
elif (age >= quarantineThreshold): LifecyclePhase = Quarantine
elif (age >= preMinThreshold):    LifecyclePhase = PreQuarantine
else:                             LifecyclePhase = Error
```

### Vulnerability Eligibility (EvaluateVulnerabilityEligibility)

A vulnerability is **ineligible** (`vulnIsQEligible = false`) if:
1. LifecyclePhase NOT IN (Quarantine, POAM)
2. NeverQuarantine flag is true
3. ExcludedByMaxPatchAge is true
4. MaxSysQPerPluginID is true
5. ETP exemption exists for this host+plugin

A vulnerability is **eligible** if:
- AlwaysQuarantine flag is true, OR
- Passes all above checks

Special ETP handling:
- If ETP contains "QUARANTINE": force eligible + approved
- If ETP contains specific PluginID: exempt that vuln

### MaxSysQPerPluginID Evaluation

1. Count occurrences of each PluginID across all systems
2. If count > `MaxSysQPerPluginID` limit, mark all instances with `MaxSysQPerPluginID = true`

---

## Asset Processing Logic

### Asset Eligibility (EvaluateAssetEligibility)

An asset is **ineligible** (`assetIsQEligible = false`) if:
1. `NotInAD == true` - not found in Active Directory
2. `ADOperatingSystem` does NOT contain "Windows"
3. `Vulnerabilities` collection is null
4. No eligible vulnerabilities (eligibleVulnCount == 0)
5. ETP exemption with "EXEMPT" for this host
6. OU matches exclusion pattern (`OU=ExcludedOU`)
7. `IsExcludedAge == true` - system younger than MinSystemAge
8. `IsExcludedVIP == true` - VIP system

Special ETP handling:
- If ETP contains "QUARANTINE" for host: force eligible + approved

### AD Enrichment (EnrichFromAD)

1. Map basic AD properties (DNSHostName, SamAccountName, DistinguishedName, etc.)
2. Parse group memberships from MemberOf
3. Detect quarantine status from group names:
   - `???_Quarantined_*_Systems` → IsQuarantined = true
   - `???_Pre_Quarantined_Systems` → IsPreQuarantined = true
4. Classify OS type:
   - Contains "server" or "Red Hat" → IsServer = true
   - Otherwise → IsWorkstation = true
5. Evaluate age exclusion:
   - If ADCreationDate is recent (< MinSystemAge days) → IsExcludedAge = true

### VIP Status Evaluation (EvaluateVIPStatus)

**Method 1: Group Membership**
- Check if ADMemberOf contains any VIPGroup

**Method 2: VIP User Assignment**
- Query ADService.IsVIPComputer()
- Get VIPUser via ADService.GetVIPUser()
- Check if VIPType is in approved VIP types list

---

## Active Directory Integration

### ADService Class

**Caching**:
- `_computerCache` - computer objects by name
- `_userCache` - user objects
- `_groupMembershipCache` - group members by group name
- `_vipUserCache` - VIP users by SamAccountName
- `_computerToVIPMap` - VIP users by computer name
- Cache expiration: 60 minutes

**VIP User Detection**:
- Query: `ExtensionAttributeRedacted -like '*' -and seeAlso -like '*'`
- Extract computer name from seeAlso DN
- Map computer to VIP user data

**Computer Batch Operations**:
- Process in batches of 100
- Query properties: DNSHostName, SamAccountName, DistinguishedName, Enabled, OperatingSystem, OperatingSystemVersion, Created, Modified, LastLogonDate, MemberOf

**Group Membership**:
- Get recursive membership including nested groups
- Filter to computer objects only

### Quarantine Operations

**AddSystemToQuarantine()** / **AddSystemToPreQuarantine()**:
1. Verify computer exists in AD (or cache)
2. Determine server vs workstation based on OS
3. Select appropriate security group
4. Check if already a member
5. Add to group (respects WhatIf)

**RemoveSystemFromQuarantine()** / **RemoveSystemFromPreQuarantine()**:
1. Verify computer exists
2. For quarantine removal: check if host is online (offline hosts not released)
3. Check both workstation and server groups
4. Remove from any matching group

---

## Quarantine Lifecycle

### States

1. **Not Quarantined**: No eligible vulnerabilities or excluded
2. **Pre-Quarantine**: Has vulnerabilities in PreQuarantine lifecycle phase
3. **Eligible for Quarantine**: Has approved vulnerabilities, not yet quarantined
4. **Quarantined**: Member of quarantine security group
5. **Released**: Remediated, removed from quarantine group

### Transitions

```
[No Vulns] → [New Vuln] → [Age >= PreMin] → PRE-QUARANTINE
                                    ↓
                            [Age >= Quarantine] → ELIGIBLE
                                    ↓
                            [Authorization Granted] → QUARANTINE
                                    ↓
                            [Vulns Remediated + Online] → RELEASED
```

### Approved Host Selection

**GetApprovedQuarantineHosts()**:
- Asset must be eligible AND not NotInAD
- At least one vulnerability must have IsApprovedForQuarantine = true

**GetApprovedPreQuarantineHosts()**:
- Asset is excluded (IsExcluded = true), OR
- At least one vulnerability is in PreQuarantine lifecycle phase

---

## Reporting & Exports

### Management Review CSV
- Generated during review phase
- Contains all eligible vulnerabilities
- Fields: Authorization status, Plugin details, Severity, IP, Asset info, CVSS scores, CVE, Dates, etc.

### PowerBI Export CSV
- Contains eligible + PreQuarantine vulnerabilities
- Generated for each region
- Combined into Enterprise report (PAC triggers combination)

### Audit Logs
- Exported to `{Zone}_Audit_{date}.log`
- Contains ASSET and VULN level entries
- Tracks inclusions and exclusions with reasons

### HTML Quarantine Report
- Generated when authorization is granted
- Lists systems added to quarantine

---

## Scheduling System

### RegionSchedule

**Properties**:
- Region, Day (DayOfWeek), Hour, TimeZoneOffset

**Methods**:
- `IsReportDue(currentTime, lastGenerated)`: Check if report is due
- `GetNextScheduledTime(lastGenerated)`: Calculate next scheduled time

### Schedule Logic

1. Convert current time to region local time using TimeZoneOffset
2. Check if current day matches scheduled day
3. Check if current hour >= scheduled hour
4. Check if more than 7 days since last generation
5. If all conditions met, report is due

### Force Report Generation

- Set `ForceReportGeneration = "ConfirmResetReport"` in QM4Auth.xml
- Cannot be set simultaneously with `ApprovedForQuarantine = true`
- Automatically cleared after use

---

## ETP (Exception-To-Policy) System

### CSV Format

| Column | Purpose |
|--------|---------|
| Hostname | Target system |
| PluginID | Single ID or comma-separated list |
| Justification | Required explanation |
| Expiration Date | Date when exemption expires |

### Validation Rules

1. Hostname required
2. At least one valid PluginID required
3. Justification required
4. Expiration Date required and must be valid format
5. Expiration Date must be in the future

### Exemption Types

- **Host-level EXEMPT**: `PluginID = "EXEMPT"` - excludes entire host
- **Plugin-specific**: Lists specific PluginIDs to exempt
- **Force QUARANTINE**: `PluginID = "QUARANTINE"` - forces quarantine

---

## GUI Application

### Tabs

1. **View Tab**: Display current XML configurations
2. **Auth Tab**: Modify QM4Auth.xml (ApprovedForQuarantine, ForceReportGeneration per region)
3. **Conf Tab**: Modify QM4Conf.xml (MaxSysQPerPluginID, PluginIDOverrides, OUsToExclude, MinSystemAge, NeverQ, AlwaysQ)
4. **ETP Tab**: View ETP exceptions from CSV

### Features

- DPI-aware scaling
- SharePoint integration for config files
- Audit logging of all changes
- Input validation

---

## Error Handling & Logging

### Logging Levels

- DEBUG: Detailed processing information
- INFO: Standard operational messages
- WARNING: Non-critical issues
- ERROR: Critical failures
- CRITICAL: System-stopping errors

### Log Files

- Main log: `ARMOR-III_{Zone}_{date}.log`
- Audit log: `{Zone}_Audit_{date}.log`

### Error Recovery

- Batch AD queries with retry logic (3 attempts)
- Non-critical errors logged but processing continues
- Critical errors throw and stop execution
- Authorization flag not reset on processing error

---

## Asset Matching Logic

### Matching Strategies (Priority Order)

1. **Primary Identifier Match**: UUID or HostUUID exact match
2. **MAC Address Match**: MACAddress exact match (with virtual MAC detection)
3. **Weak Identifier Match**: Scoring-based using DNS, NetBIOS, IP, OS

### Weak Match Scoring

| Identifier | Score |
|------------|-------|
| DNS Name | 3 |
| NetBIOS Name | 2 |
| Operating System | 2 |
| IP Address | 1 |

**Confidence Thresholds**:
- Score >= 7: Medium confidence
- Score >= 5: Low confidence
- Score < 5: VeryLow (rejected)

### Special Cases

- Virtual MAC prefixes (`00:50:56`, `00-15-5D`) are flagged as potential cloning
- Multiple matches with equal scores result in no match
- OS mismatches trigger warnings for possible reimage/upgrade

---

## Directory Structure

```
ARMOR-III/
├── conf/                    # Production configurations
├── conf/_machine/           # Machine-scoped credentials
├── data/                    # Current data files
├── data/archive/            # Archived data
├── diag/                    # Diagnostics
├── docs/                    # Documentation
├── logs/                    # Current logs
├── logs/archive/            # Archived logs
├── logs/audit/              # Audit logs
├── reports/                 # Current reports
├── reports/archive/         # Archived reports
├── reports/export/          # PowerBI exports
├── reports/export/enterprise/ # Enterprise-wide reports
├── test/                    # Test environment
│   ├── conf/
│   ├── data/
│   ├── logs/
│   └── reports/
└── modules/                 # PowerShell modules
    ├── Core/
    │   ├── Configuration/
    │   ├── Enums/
    │   ├── Matching/
    │   └── Repository/
    ├── DataModels/
    │   ├── Asset/
    │   ├── Review/
    │   └── Vulnerability/
    └── Services/
```

---

## Key Business Rules Summary

1. **Minimum Vulnerability Age**: Vulnerabilities must meet severity-based age thresholds before becoming eligible
2. **System Age**: Systems must be older than MinSystemAge days
3. **VIP Exclusion**: VIP systems are never quarantined
4. **OU Exclusion**: Systems in specified OUs are excluded
5. **Plugin Limits**: No more than MaxSysQPerPluginID systems quarantined for a single vulnerability
6. **Always/Never Lists**: Specific plugins can be forced or excluded
7. **Authorization Required**: Quarantine actions require explicit approval
8. **Online Check**: Systems must be online to be released from quarantine
9. **Windows Only**: Only Windows systems are eligible for quarantine
10. **ETP Override**: Exception-To-Policy can override normal eligibility rules

---

*Document generated for ARMOR-III codebase refactoring reference*
