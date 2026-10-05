# ARMOR-III System Refactor Specification

## Executive Summary

ARMOR-III is a comprehensive vulnerability management and quarantine automation system that integrates Tenable.sc vulnerability scanning with Active Directory-based quarantine enforcement. This document provides a complete specification for refactoring the PowerShell-based system to Python while preserving all business logic, validation rules, and integration points.

## System Architecture Overview

### Core Execution Pipeline (5 Phases)

1. **Vulnerability Collection Phase**: Retrieve vulnerability data from Tenable.sc or CSV test files
2. **Core Maintenance Phase**: Process vulnerabilities, enrich with AD data, evaluate eligibility
3. **Review Phase**: Generate management reports on configurable schedules
4. **Authorization Phase**: Process management approvals for quarantine actions
5. **Quarantine Management Phase**: Apply/remove AD security group memberships
6. **Finalization Phase**: Persist state and generate audit reports

### Regional Operations

The system operates independently across three regions: CON, PAC, EUR
- Each region has independent configuration, scheduling, and authorization
- Regional data is segregated and processed separately
- Timezone-aware scheduling with DST correction

## Data Models Specification

### VulnRecord Class

**Purpose**: Represents a single vulnerability from Tenable.sc with complete metadata and processing state.

**Properties (50+ fields)**:
```python
@dataclass
class VulnRecord:
    # System Identifiers
    uuid: str
    host_uuid: str
    mac_address: str
    ip_address: str
    dns_name: str
    netbios_name: str
    operating_system: str
    ips: str
    host_uniqueness: str
    vuln_uniqueness: str
    vuln_uuid: str
    uniqueness: str
    
    # Plugin Information
    plugin_id: str
    plugin_name: str
    plugin_text: str
    plugin_info: str
    family: str
    repository: str
    repository_id: str
    version: str
    check_type: str
    
    # Vulnerability Details
    severity: Severity  # Enum: Critical, High, Medium, Low
    port: str
    protocol: str
    synopsis: str
    description: str
    solution: str
    see_also: str
    risk_factor: str
    stig_severity: str
    cpe: str
    
    # Temporal Data
    first_seen: datetime
    age_in_days: int
    last_seen: datetime
    vuln_pub_date: Optional[datetime]
    patch_pub_date: Optional[datetime]
    plugin_pub_date: Optional[datetime]
    plugin_mod_date: Optional[datetime]
    seol_date: Optional[datetime]
    
    # Risk Assessment
    has_been_mitigated: bool
    accept_risk: bool
    recast_risk: bool
    recast_risk_rule_comment: str
    accept_risk_rule_comment: str
    
    # Scoring Metrics
    vpr_score: float
    vpr_context: str
    base_score: float
    temporal_score: float
    cvss_vector: str
    cvssv3_base_score: float
    cvssv3_temporal_score: float
    cvssv3_vector: str
    acr_score: float
    asset_exposure_score: float
    internet_exposure: bool
    device_capability: str
    device_type: str
    
    # References
    cve: str
    bid: str
    xref: str
    
    # Exploit Information
    exploit_available: bool
    exploit_ease: str
    exploit_frameworks: str
    
    # Business Logic Flags
    no_patch_fix: bool
    lifecycle_phase: VulnLifecyclePhase  # Enum: PreQuarantine, Quarantine, POAM, Resolved, Error
    always_quarantine: bool
    never_quarantine: bool
    max_sys_q_per_plugin_id: int
    excluded_by_max_patch_age: bool
    
    # Processing State
    seen_in_current_data: bool
    vuln_is_q_eligible: bool
    is_approved_for_quarantine: bool
```

**Key Methods**:

1. **initialize_from_tenable_data(tenable_row: dict, config: ConfigurationProvider)**
   ```python
   def initialize_from_tenable_data(self, tenable_row: dict, config: ConfigurationProvider):
       """Initialize vulnerability from Tenable.sc data with validation and lifecycle assignment"""
       # Parse and validate FirstSeen date
       if not self._validate_first_seen_date(tenable_row.get('firstSeen')):
           raise ValueError("Invalid or missing FirstSeen date")
       
       # Calculate age and validate against PreMin threshold
       self.age_in_days = (datetime.now() - self.first_seen).days
       premin_threshold = config.get_severity_threshold(self.severity, 'PreMin')
       if self.age_in_days < premin_threshold:
           raise ValueError(f"Vulnerability age {self.age_in_days} below PreMin threshold {premin_threshold}")
       
       # Determine lifecycle phase based on age vs configured thresholds
       self.lifecycle_phase = self._calculate_lifecycle_phase(config)
       
       # Parse keyDrivers JSON for exposure context
       if tenable_row.get('keyDrivers'):
           self._parse_key_drivers(tenable_row['keyDrivers'])
       
       # Truncate PluginText if > 1000 characters
       if self.plugin_text and len(self.plugin_text) > 1000:
           self.plugin_text = self.plugin_text[:1000] + "... [truncated]"
   ```

2. **evaluate_configuration_flags(config: ConfigurationProvider)**
   ```python
   def evaluate_configuration_flags(self, config: ConfigurationProvider):
       """Apply configuration-based inclusion/exclusion rules"""
       # Check Never Quarantine list
       never_q_plugins = config.get_never_quarantine_plugins()
       if self.plugin_id in never_q_plugins:
           self.never_quarantine = True
           return
       
       # Check Always Quarantine list
       always_q_plugins = config.get_always_quarantine_plugins()
       if self.plugin_id in always_q_plugins:
           self.always_quarantine = True
       
       # Evaluate patch age limit
       max_patch_age = config.get_max_patch_age()
       if self.patch_pub_date and (datetime.now() - self.patch_pub_date).days > max_patch_age:
           self.excluded_by_max_patch_age = True
       
       # Set plugin count limit
       self.max_sys_q_per_plugin_id = config.get_max_sys_q_per_plugin_id_limit()
   ```

**Validation Rules**:
- FirstSeen date must be parseable and meet minimum age requirements
- Severity must map to valid enum values
- Age calculation must be accurate and validated against thresholds
- Plugin text truncation for performance and storage limits

### AssetRecord Class

**Purpose**: Represents a computer system with vulnerability collection and Active Directory context.

**Properties**:
```python
@dataclass
class AssetRecord:
    # System Identifiers
    name: str
    uuid: str
    host_uuid: str
    mac_address: str
    ip_address: str
    dns_name: str
    netbios_name: str
    operating_system: str
    
    # Active Directory Properties
    ad_dns_host_name: str
    ad_sam_account_name: str
    ad_distinguished_name: str
    ad_enabled: bool
    ad_operating_system: str
    ad_operating_system_version: str
    ad_creation_date: Optional[datetime]
    ad_modified_date: Optional[datetime]
    ad_last_logon_date: Optional[datetime]
    ad_member_of: List[str]
    ad_last_update_date: Optional[datetime]
    
    # AD-Derived Properties
    not_in_ad: bool
    is_server: bool
    is_workstation: bool
    vip_match_result: str
    is_online: bool
    
    # Quarantine Status
    asset_is_q_eligible: bool
    is_excluded: bool
    in_snapshot: bool
    is_excluded_vip: bool
    is_excluded_age: bool
    is_quarantined: bool
    is_pre_quarantined: bool
    is_pre_q_released: bool
    is_released: bool
    last_quarantine_date: Optional[datetime]
    last_release_date: Optional[datetime]
    min_system_age: int
    vip_groups: List[str]
    exclusion_result: Set[str]
    
    # Vulnerability Collection
    vulnerabilities: List[VulnRecord] = field(default_factory=list)
```

**Key Methods**:

1. **initialize_from_vuln_record(vuln_record: VulnRecord) -> AssetRecord**
   ```python
   @classmethod
   def initialize_from_vuln_record(cls, vuln_record: VulnRecord) -> 'AssetRecord':
       """Factory method creating AssetRecord from first vulnerability"""
       # Extract system name with fallback logic
       system_name = cls._extract_system_name(vuln_record)
       if not system_name:
           raise ValueError("Cannot extract system name from vulnerability record")
       
       # Create asset with normalized identifiers
       asset = cls(
           name=system_name,
           uuid=vuln_record.uuid,
           host_uuid=vuln_record.host_uuid,
           mac_address=vuln_record.mac_address,
           ip_address=vuln_record.ip_address,
           dns_name=vuln_record.dns_name,
           netbios_name=vuln_record.netbios_name,
           operating_system=vuln_record.operating_system
       )
       
       # Add initial vulnerability
       asset.vulnerabilities.append(vuln_record)
       return asset
   
   @staticmethod
   def _extract_system_name(vuln_record: VulnRecord) -> str:
       """Extract system name with DNS -> NetBIOS fallback logic"""
       if vuln_record.dns_name and vuln_record.dns_name.strip():
           return vuln_record.dns_name.strip()
       elif vuln_record.netbios_name and vuln_record.netbios_name.strip():
           return vuln_record.netbios_name.strip()
       return ""
   ```

2. **enrich_from_ad(ad_computer: dict, config: ConfigurationProvider)**
   ```python
   def enrich_from_ad(self, ad_computer: dict, config: ConfigurationProvider):
       """Enrich asset with Active Directory properties and derived status"""
       # Map basic AD properties with null checking
       self.ad_dns_host_name = ad_computer.get('DNSHostName', '')
       self.ad_sam_account_name = ad_computer.get('SamAccountName', '')
       self.ad_distinguished_name = ad_computer.get('DistinguishedName', '')
       self.ad_enabled = ad_computer.get('Enabled', False)
       self.ad_operating_system = ad_computer.get('OperatingSystem', '')
       
       # Parse dates with error handling
       self.ad_creation_date = self._parse_ad_date(ad_computer.get('Created'))
       self.ad_last_logon_date = self._parse_ad_date(ad_computer.get('LastLogonDate'))
       
       # Process group memberships
       self.ad_member_of = self._extract_group_names(ad_computer.get('MemberOf', []))
       
       # Detect current quarantine status from group memberships
       self._detect_quarantine_status()
       
       # Classify OS type: Server vs Workstation
       self._classify_os_type()
       
       # Evaluate age-based exclusion
       self._evaluate_age_exclusion(config)
   
   def _detect_quarantine_status(self):
       """Detect quarantine status from AD group memberships"""
       for group in self.ad_member_of:
           if re.match(r'^\w{3}_Quarantined_\w+_Systems$', group):
               self.is_quarantined = True
           elif re.match(r'^\w{3}_Pre_Quarantined_Systems$', group):
               self.is_pre_quarantined = True
   
   def _classify_os_type(self):
       """Classify as Server or Workstation based on OS string"""
       os_lower = self.ad_operating_system.lower()
       if 'server' in os_lower or 'red hat' in os_lower:
           self.is_server = True
           self.is_workstation = False
       else:
           self.is_server = False
           self.is_workstation = True
   
   def _evaluate_age_exclusion(self, config: ConfigurationProvider):
       """Check if system is too new for quarantine based on AD creation date"""
       if not self.ad_creation_date:
           return
           
       system_age_days = (datetime.now() - self.ad_creation_date).days
       min_age = config.get_min_system_age()
       
       if system_age_days < min_age:
           self.is_excluded_age = True
           self.exclusion_result.add(f"System age {system_age_days} days < minimum {min_age} days")
   ```

3. **evaluate_vip_status(config: ConfigurationProvider, ad_service: ADService)**
   ```python
   def evaluate_vip_status(self, config: ConfigurationProvider, ad_service: ADService):
       """Evaluate VIP exclusion through group membership or user assignment"""
       # Method 1: Check VIP group membership
       vip_groups = config.get_vip_groups()
       for group in self.ad_member_of:
           if group in vip_groups:
               self.is_excluded_vip = True
               self.vip_match_result = f"Group: {group}"
               self.exclusion_result.add(f"VIP group member: {group}")
               return
       
       # Method 2: Check VIP user assignment
       vip_user = ad_service.get_vip_user(self.name)
       if vip_user:
           approved_vip_types = config.get_approved_vip_types()
           if vip_user.vip_type in approved_vip_types:
               self.is_excluded_vip = True
               self.vip_match_result = f"User: {vip_user.display_name} ({vip_user.vip_type})"
               self.exclusion_result.add(f"VIP user assignment: {vip_user.display_name}")
   ```

**Validation Rules**:
- System name is required (extracted from DNS or NetBIOS)
- AD properties are optional but validated when present
- Age exclusion requires valid AD creation date
- VIP exclusion requires either group membership or approved user assignment

### ConfigurationProvider Class

**Purpose**: Central configuration access with validation and regional support.

**Key Methods**:
```python
class ConfigurationProvider:
    def __init__(self, qm4_conf: dict, qm4_auth: dict):
        self.qm4_conf = qm4_conf
        self.qm4_auth = qm4_auth
    
    # Storage Configuration
    def get_storage_path(self, path_name: str) -> str:
        """Get configured storage path by name"""
        paths = self.qm4_conf.get('StoragePaths', {}).get('Path', {})
        if path_name not in paths:
            raise ValueError(f"Storage path '{path_name}' not found in configuration")
        return paths[path_name]
    
    # Quarantine Schedule Management
    def get_quarantine_schedule(self, region: str) -> dict:
        """Get quarantine schedule for region"""
        schedules = self.qm4_conf.get('Quarantine', {}).get('ReportSchedule', {})
        if region not in schedules:
            raise ValueError(f"No schedule configured for region {region}")
        return schedules[region]
    
    # Plugin Control
    def get_never_quarantine_plugins(self) -> List[str]:
        """Get list of plugins that should never be quarantined"""
        never_q = self.qm4_conf.get('Quarantine', {}).get('PluginIDs', {}).get('NeverQ', '')
        return [p.strip() for p in never_q.split(',') if p.strip()]
    
    def get_always_quarantine_plugins(self) -> List[str]:
        """Get list of plugins that should always be quarantined"""
        always_q = self.qm4_conf.get('Quarantine', {}).get('PluginIDs', {}).get('AlwaysQ', '')
        return [p.strip() for p in always_q.split(',') if p.strip()]
    
    # Threshold Configuration
    def get_max_sys_q_per_plugin_id_limit(self) -> int:
        """Get maximum systems that can be quarantined per plugin ID"""
        return int(self.qm4_conf.get('Quarantine', {}).get('MaxSysQPerPluginID', 300))
    
    def get_severity_threshold(self, severity: Severity, threshold_type: str) -> int:
        """Get threshold value for severity level and type (PreMin, Quarantine, etc.)"""
        severity_config = self.qm4_conf.get('Quarantine', {}).get('Severity', {})
        severity_name = severity.name
        if severity_name not in severity_config:
            raise ValueError(f"No configuration found for severity {severity_name}")
        
        threshold = severity_config[severity_name].get(threshold_type)
        if threshold is None:
            raise ValueError(f"No {threshold_type} threshold configured for {severity_name}")
        return int(threshold)
    
    # Authorization Management
    def is_region_approved_for_quarantine(self, region: str) -> bool:
        """Check if region is authorized for quarantine actions"""
        regions = self.qm4_auth.get('Regions', {})
        if region not in regions:
            raise ValueError(f"Region {region} not found in authorization configuration")
        return regions[region].get('ApprovedForQuarantine', False)
    
    def force_report_generation(self, region: str) -> str:
        """Get force report generation flag for region"""
        regions = self.qm4_auth.get('Regions', {})
        if region not in regions:
            return ""
        return regions[region].get('ForceReportGeneration', '')
    
    # Security Group Configuration
    def get_workstation_quarantine_group(self, region: str) -> str:
        """Get workstation quarantine security group for region"""
        groups = self.qm4_conf.get('Quarantine', {}).get('SecurityGroups', {})
        if region not in groups:
            raise ValueError(f"No security groups configured for region {region}")
        return groups[region].get('WorkstationGroup', '')
    
    def get_server_quarantine_group(self, region: str) -> str:
        """Get server quarantine security group for region"""
        groups = self.qm4_conf.get('Quarantine', {}).get('SecurityGroups', {})
        if region not in groups:
            raise ValueError(f"No security groups configured for region {region}")
        return groups[region].get('ServerGroup', '')
    
    # VIP Management
    def get_vip_groups(self) -> List[str]:
        """Get list of VIP groups for exclusion checking"""
        vip_groups = self.qm4_conf.get('Quarantine', {}).get('VIPGroups', '')
        return [g.strip() for g in vip_groups.split(',') if g.strip()]
    
    def get_approved_vip_types(self) -> List[str]:
        """Get list of approved VIP user types"""
        vip_types = self.qm4_conf.get('Quarantine', {}).get('VIPTypes', '')
        return [t.strip() for t in vip_types.split(',') if t.strip()]
```

### RiskExposureRepo Class

**Purpose**: Central repository managing all vulnerability and asset operations.

**Key Properties**:
```python
@dataclass
class RiskExposureRepo:
    systems: List[AssetRecord] = field(default_factory=list)
    region_states: Dict[str, RegionReviewState] = field(default_factory=dict)
    config_provider: ConfigurationProvider = None
    vuln_audit_log: List[dict] = field(default_factory=list)
    weak_matches: List[dict] = field(default_factory=list)
    identifier_history: List[dict] = field(default_factory=list)
```

**Core Business Logic Methods**:

1. **Vulnerability Processing Pipeline**:
   ```python
   def import_vulnerabilities(self, vulnerability_data: List[dict]):
       """Main vulnerability import and processing pipeline"""
       # Phase 1: Filter vulnerabilities
       filtered_vulns = self.filter_vulnerabilities(vulnerability_data)
       
       # Phase 2: Process filtered vulnerabilities
       self.process_vulnerabilities(filtered_vulns)
       
       # Phase 3: Clean up unseen vulnerabilities
       self.remove_unseen_vulnerabilities()
       self.remove_empty_assets()
   
   def filter_vulnerabilities(self, vulnerability_data: List[dict]) -> List[dict]:
       """Pre-processing filter to exclude irrelevant vulnerabilities"""
       filtered = []
       for vuln_data in vulnerability_data:
           # Exclude 'Info' severity
           if vuln_data.get('severity', '').lower() == 'info':
               continue
           
           # Exclude non-Windows OS
           os = vuln_data.get('operatingSystem', '').lower()
           if os and 'windows' not in os:
               continue
           
           # Validate and check FirstSeen age
           first_seen = self._parse_tenable_date(vuln_data.get('firstSeen'))
           if not first_seen:
               continue
           
           age_days = (datetime.now() - first_seen).days
           severity = self._parse_severity(vuln_data.get('severity'))
           
           try:
               premin_threshold = self.config_provider.get_severity_threshold(severity, 'PreMin')
               if age_days < premin_threshold:
                   continue
           except ValueError:
               continue  # Skip if severity configuration missing
           
           # Remove Citrix virtual UUIDs for low confidence matches
           if vuln_data.get('uuid', '').startswith('citrix-'):
               vuln_data['uuid'] = ''
           
           # Normalize CVE format
           cve = vuln_data.get('cve', '')
           if cve and not cve.upper().startswith('CVE-'):
               vuln_data['cve'] = f"CVE-{cve}"
           
           filtered.append(vuln_data)
       
       return filtered
   ```

2. **Asset Matching Strategies**:
   ```python
   def process_vulnerabilities(self, vulnerability_data: List[dict]):
       """Process vulnerabilities with asset matching and creation"""
       for vuln_data in vulnerability_data:
           try:
               # Create VulnRecord with configuration validation
               vuln_record = VulnRecord()
               vuln_record.initialize_from_tenable_data(vuln_data, self.config_provider)
               vuln_record.evaluate_configuration_flags(self.config_provider)
               
               # Find or create asset using matching strategies
               asset = self._find_or_create_asset(vuln_record)
               
               # Add vulnerability to asset
               asset.add_vulnerability(vuln_record)
               
           except Exception as e:
               self._log_processing_error(vuln_data, str(e))
   
   def _find_or_create_asset(self, vuln_record: VulnRecord) -> AssetRecord:
       """Find existing asset or create new one using multiple matching strategies"""
       # Strategy 1: Primary Identifier Matching (UUID or HostUUID)
       if vuln_record.uuid or vuln_record.host_uuid:
           asset = self._find_asset_by_primary_id(vuln_record)
           if asset:
               return asset
       
       # Strategy 2: MAC Address Matching
       if vuln_record.mac_address:
           asset = self._find_asset_by_mac_address(vuln_record)
           if asset:
               return asset
       
       # Strategy 3: Weak Identifier Matching (DNS, NetBIOS, etc.)
       asset = self._find_asset_by_weak_identifiers(vuln_record)
       if asset:
           return asset
       
       # No match found - create new asset
       new_asset = AssetRecord.initialize_from_vuln_record(vuln_record)
       self.systems.append(new_asset)
       return new_asset
   ```

3. **Eligibility Evaluation System**:
   ```python
   def evaluate_vulnerability_eligibility(self):
       """Evaluate each vulnerability for quarantine eligibility"""
       for asset in self.systems:
           for vuln in asset.vulnerabilities:
               # Reset eligibility flag
               vuln.vuln_is_q_eligible = False
               
               # Check configuration flags
               if vuln.never_quarantine:
                   continue
               
               # Check lifecycle phase
               if vuln.lifecycle_phase not in [VulnLifecyclePhase.QUARANTINE, VulnLifecyclePhase.POAM]:
                   continue
               
               # Check patch age limit
               if vuln.excluded_by_max_patch_age:
                   continue
               
               # Check if always quarantine overrides other conditions
               if vuln.always_quarantine:
                   vuln.vuln_is_q_eligible = True
                   continue
               
               # Standard eligibility criteria
               vuln.vuln_is_q_eligible = True
   
   def evaluate_asset_eligibility(self):
       """Evaluate each asset for quarantine eligibility"""
       for asset in self.systems:
           # Reset eligibility flags
           asset.asset_is_q_eligible = False
           asset.exclusion_result.clear()
           
           # Must be Windows system
           if not self._is_windows_system(asset):
               asset.exclusion_result.add("Non-Windows operating system")
               continue
           
           # Must be found in AD
           if asset.not_in_ad:
               asset.exclusion_result.add("System not found in Active Directory")
               continue
           
           # Must be Server or Workstation (not other computer types)
           if not (asset.is_server or asset.is_workstation):
               asset.exclusion_result.add("System is neither Server nor Workstation")
               continue
           
           # Check for eligible vulnerabilities
           eligible_vulns = [v for v in asset.vulnerabilities if v.vuln_is_q_eligible]
           if not eligible_vulns:
               asset.exclusion_result.add("No eligible vulnerabilities")
               continue
           
           # Check exclusions
           if asset.is_excluded_age:
               asset.exclusion_result.add("System age below minimum threshold")
               continue
           
           if asset.is_excluded_vip:
               asset.exclusion_result.add("VIP system exclusion")
               continue
           
           # Check OU exclusions
           if self._is_excluded_by_ou(asset):
               asset.exclusion_result.add("Organizational Unit exclusion")
               continue
           
           # Check ETP exemptions
           if self._is_exempt_by_etp(asset):
               asset.exclusion_result.add("Exception to Policy exemption")
               continue
           
           # Asset is eligible for quarantine
           asset.asset_is_q_eligible = True
   ```

## Business Rules Specification

### Age-Based Rules

1. **Vulnerability Age Requirements**:
   - Each severity level has a PreMin threshold (days)
   - Vulnerabilities younger than PreMin are excluded from processing
   - Age calculated as: `(current_date - first_seen_date).days`

2. **System Age Protection**:
   - New systems protected by MinSystemAge configuration (default: 3 days)
   - Age calculated from AD creation date
   - Systems younger than threshold excluded from quarantine

3. **Patch Age Limits**:
   - MaxPatchAge configuration prevents quarantine of very old vulnerabilities
   - Applied when patch publication date exceeds threshold
   - Prevents quarantine of legacy/unsupported software vulnerabilities

### Lifecycle Management Rules

**Vulnerability Lifecycle Phases**:
```python
class VulnLifecyclePhase(Enum):
    PRE_QUARANTINE = "PreQuarantine"  # Warning period
    QUARANTINE = "Quarantine"         # Active quarantine eligible
    POAM = "POAM"                     # Plan of Action & Milestones
    RESOLVED = "Resolved"             # No longer detected
    ERROR = "Error"                   # Processing error
```

**Phase Assignment Logic**:
```python
def calculate_lifecycle_phase(self, config: ConfigurationProvider) -> VulnLifecyclePhase:
    """Determine lifecycle phase based on age vs. severity thresholds"""
    age = self.age_in_days
    severity_name = self.severity.name
    
    try:
        premin = config.get_severity_threshold(self.severity, 'PreMin')
        quarantine = config.get_severity_threshold(self.severity, 'Quarantine')
        poam = config.get_severity_threshold(self.severity, 'Poam')
    except ValueError:
        return VulnLifecyclePhase.ERROR
    
    if age >= poam:
        return VulnLifecyclePhase.POAM
    elif age >= quarantine:
        return VulnLifecyclePhase.QUARANTINE
    elif age >= premin:
        return VulnLifecyclePhase.PRE_QUARANTINE
    else:
        return VulnLifecyclePhase.ERROR  # Should not reach here due to filtering
```

### Count-Based Safety Rules

1. **MaxSysQPerPluginID Safety Threshold**:
   - Prevents mass quarantine from single vulnerability
   - Default limit: 300 systems per plugin ID
   - Configurable overrides for specific plugins
   - Applied during vulnerability eligibility evaluation

2. **Plugin Override Mechanism**:
   ```python
   def evaluate_max_sys_q_per_plugin_id(self):
       """Apply safety threshold to prevent mass quarantine"""
       plugin_counts = {}
       
       # Count eligible vulnerabilities per plugin
       for asset in self.systems:
           for vuln in asset.vulnerabilities:
               if vuln.vuln_is_q_eligible:
                   plugin_counts[vuln.plugin_id] = plugin_counts.get(vuln.plugin_id, 0) + 1
       
       # Apply limits
       overrides = self.config_provider.get_single_vuln_limit_overrides()
       max_limit = self.config_provider.get_max_sys_q_per_plugin_id_limit()
       
       for asset in self.systems:
           for vuln in asset.vulnerabilities:
               if not vuln.vuln_is_q_eligible:
                   continue
               
               # Check if plugin has override
               current_limit = max_limit
               if vuln.plugin_id in overrides:
                   continue  # Override plugins exempt from limits
               
               # Apply limit
               if plugin_counts[vuln.plugin_id] > current_limit:
                   vuln.vuln_is_q_eligible = False
                   # Log safety threshold application
   ```

### Exclusion Rules System

1. **VIP Exclusion Rules**:
   ```python
   def evaluate_vip_exclusions(self):
       """Two-method VIP exclusion system"""
       # Method 1: VIP Group Membership
       vip_groups = self.config_provider.get_vip_groups()
       for group in asset.ad_member_of:
           if group in vip_groups:
               asset.is_excluded_vip = True
               return
       
       # Method 2: VIP User Assignment
       vip_user = self.ad_service.get_vip_user(asset.name)
       if vip_user:
           approved_types = self.config_provider.get_approved_vip_types()
           if vip_user.vip_type in approved_types:
               asset.is_excluded_vip = True
   ```

2. **Organizational Unit Exclusions**:
   ```python
   def is_excluded_by_ou(self, asset: AssetRecord) -> bool:
       """Check if asset is in excluded OU"""
       excluded_ous = self.config_provider.get_ous_to_exclude()
       asset_dn = asset.ad_distinguished_name
       
       for excluded_ou in excluded_ous:
           if excluded_ou.upper() in asset_dn.upper():
               return True
       return False
   ```

3. **Exception to Policy (ETP) System**:
   ```python
   def load_etp_exemptions(self, csv_path: str) -> List[dict]:
       """Load ETP exemptions from CSV with validation"""
       exemptions = []
       required_fields = ['Hostname', 'PluginID', 'Justification', 'ExpirationDate']
       
       with open(csv_path, 'r') as file:
           reader = csv.DictReader(file)
           for row in reader:
               # Validate required fields
               if not all(row.get(field) for field in required_fields):
                   continue
               
               # Check expiration
               try:
                   expiration = datetime.strptime(row['ExpirationDate'], '%m/%d/%Y')
                   if datetime.now() > expiration:
                       continue  # Skip expired exemptions
               except ValueError:
                   continue
               
               exemptions.append(row)
       
       return exemptions
   
   def is_exempt_by_etp(self, asset: AssetRecord) -> bool:
       """Check ETP exemptions for asset"""
       for exemption in self.etp_exemptions:
           if exemption['Hostname'].upper() != asset.name.upper():
               continue
           
           plugin_id = exemption['PluginID']
           if plugin_id == 'EXEMPT':
               return True  # Host-level exemption
           
           # Check specific plugin exemptions
           for vuln in asset.vulnerabilities:
               if vuln.plugin_id == plugin_id and vuln.vuln_is_q_eligible:
                   vuln.vuln_is_q_eligible = False
       
       return False
   ```

## External Integration Specifications

### Tenable.sc Integration

**API Authentication and Connection**:
```python
class TenableIntegration:
    def __init__(self, server_url: str, access_key: str, secret_key: str):
        self.server_url = server_url
        self.headers = {
            'x-apikey': f'accessKey={access_key};promiseKey={secret_key}'
        }
        self.session = requests.Session()
    
    def get_vulnerability_data(self, repository_id: str) -> List[dict]:
        """Retrieve vulnerability data using parallel batch processing"""
        # Get total record count
        count_query = {
            "type": "vuln",
            "sourceType": "cumulative",
            "startOffset": 0,
            "endOffset": 1,
            "query": {
                "tool": "vulndetails",
                "type": "vuln",
                "filters": [
                    {
                        "id": "repository",
                        "filterName": "repository",
                        "operator": "=",
                        "type": "vuln",
                        "isPredefined": True,
                        "value": [{"id": repository_id}]
                    },
                    {
                        "id": "severity",
                        "filterName": "severity", 
                        "operator": "=",
                        "type": "vuln",
                        "isPredefined": True,
                        "value": [{"id": "1"}, {"id": "2"}, {"id": "3"}, {"id": "4"}]
                    }
                ]
            }
        }
        
        response = self.session.post(f"{self.server_url}/rest/analysis", 
                                   json=count_query, headers=self.headers)
        total_records = response.json()['response']['totalRecords']
        
        if total_records == 0:
            return []
        
        # Process in parallel batches
        batch_size = 3000
        max_workers = 5
        batches = [(i * batch_size, min((i + 1) * batch_size, total_records)) 
                  for i in range(0, (total_records + batch_size - 1) // batch_size)]
        
        all_results = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_batch = {
                executor.submit(self._fetch_batch, start, end, repository_id): (start, end)
                for start, end in batches
            }
            
            for future in as_completed(future_to_batch):
                batch_data = future.result()
                if batch_data:
                    all_results.extend(batch_data)
        
        return all_results
    
    def _fetch_batch(self, start_offset: int, end_offset: int, repository_id: str) -> List[dict]:
        """Fetch single batch of vulnerability data"""
        batch_query = {
            "type": "vuln",
            "sourceType": "cumulative", 
            "startOffset": start_offset,
            "endOffset": end_offset,
            "query": {
                "tool": "vulndetails",
                "type": "vuln",
                "filters": [
                    {
                        "id": "repository",
                        "filterName": "repository",
                        "operator": "=", 
                        "type": "vuln",
                        "isPredefined": True,
                        "value": [{"id": repository_id}]
                    },
                    {
                        "id": "severity",
                        "filterName": "severity",
                        "operator": "=",
                        "type": "vuln", 
                        "isPredefined": True,
                        "value": [{"id": "1"}, {"id": "2"}, {"id": "3"}, {"id": "4"}]
                    }
                ]
            }
        }
        
        try:
            response = self.session.post(f"{self.server_url}/rest/analysis",
                                       json=batch_query, headers=self.headers)
            return response.json()['response']['results']
        except Exception as e:
            print(f"Batch {start_offset}-{end_offset} failed: {e}")
            return []
```

### Active Directory Integration

**AD Service with Caching and Batch Operations**:
```python
class ADService:
    def __init__(self, config_provider: ConfigurationProvider):
        self.config = config_provider
        self.computer_cache = {}
        self.user_cache = {}
        self.group_membership_cache = {}
        self.vip_user_cache = {}
        self.computer_to_vip_map = {}
        self.cache_expiration_minutes = 60
        self.batch_size = 100
    
    def get_computers_batch(self, computer_names: List[str]) -> dict:
        """Batch computer lookup with efficient AD queries"""
        found = {}
        not_found = []
        
        # Process in batches to avoid AD query limits
        for i in range(0, len(computer_names), self.batch_size):
            batch = computer_names[i:i + self.batch_size]
            
            # Build efficient OR filter
            name_filters = " OR ".join([f"Name -eq '{name}'" for name in batch])
            filter_string = f"({name_filters})"
            
            try:
                # Execute AD query with comprehensive properties
                computers = Get-ADComputer -Filter $filter_string -Properties @(
                    'DNSHostName', 'SamAccountName', 'DistinguishedName', 
                    'Enabled', 'OperatingSystem', 'OperatingSystemVersion',
                    'Created', 'Modified', 'LastLogonDate', 'MemberOf'
                )
                
                # Build lookup table
                for computer in computers:
                    computer_name = computer.Name.lower()
                    found[computer_name] = {
                        'Name': computer.Name,
                        'DNSHostName': computer.DNSHostName,
                        'SamAccountName': computer.SamAccountName,
                        'DistinguishedName': computer.DistinguishedName,
                        'Enabled': computer.Enabled,
                        'OperatingSystem': computer.OperatingSystem,
                        'OperatingSystemVersion': computer.OperatingSystemVersion,
                        'Created': computer.Created,
                        'Modified': computer.Modified,
                        'LastLogonDate': computer.LastLogonDate,
                        'MemberOf': computer.MemberOf or []
                    }
                
            except Exception as e:
                print(f"AD batch query failed: {e}")
        
        # Identify not found computers
        for name in computer_names:
            if name.lower() not in found:
                not_found.append(name)
        
        return {'Found': found, 'NotFound': not_found}
    
    def refresh_vip_cache(self):
        """Refresh VIP user cache from Active Directory"""
        try:
            # Query VIP users with extension attributes
            vip_users = Get-ADUser -Filter "extensionAttribute1 -like '*' -and extensionAttribute2 -like '*'" -Properties @(
                'DisplayName', 'SamAccountName', 'UserPrincipalName',
                'extensionAttribute1', 'extensionAttribute2', 'info'
            )
            
            self.vip_user_cache.clear()
            self.computer_to_vip_map.clear()
            
            for user in vip_users:
                vip_data = VIPUserData()
                vip_data.populate_from_ad_user(user)
                
                # Cache by SAM account name
                self.vip_user_cache[user.SamAccountName] = vip_data
                
                # Build computer mapping if computer DN present
                if vip_data.computer_name:
                    self.computer_to_vip_map[vip_data.computer_name.lower()] = vip_data
                    
        except Exception as e:
            print(f"VIP cache refresh failed: {e}")
    
    def add_system_to_quarantine(self, computer_name: str, region: str, what_if: bool = False) -> bool:
        """Add computer to appropriate quarantine security group"""
        # Determine target group based on OS classification
        computer = self._get_computer_info(computer_name)
        if not computer:
            return False
        
        os_type = self._classify_os_type(computer.get('OperatingSystem', ''))
        if os_type == 'Server':
            group_name = self.config.get_server_quarantine_group(region)
        else:
            group_name = self.config.get_workstation_quarantine_group(region)
        
        # Verify group exists
        if not self._group_exists(group_name):
            print(f"Quarantine group {group_name} does not exist")
            return False
        
        # Check if already member
        if self._is_group_member(computer_name, group_name):
            return True  # Already quarantined
        
        # Add to group (or simulate if what_if)
        if what_if:
            print(f"WHAT-IF: Would add {computer_name} to {group_name}")
            return True
        
        try:
            Add-ADGroupMember -Identity $group_name -Members $computer_name
            return True
        except Exception as e:
            print(f"Failed to add {computer_name} to {group_name}: {e}")
            return False
    
    def remove_system_from_quarantine(self, computer_name: str, is_online: bool, region: str, what_if: bool = False) -> bool:
        """Remove computer from quarantine groups with online checking"""
        # Get both workstation and server groups for region
        ws_group = self.config.get_workstation_quarantine_group(region)
        server_group = self.config.get_server_quarantine_group(region)
        
        success = True
        for group_name in [ws_group, server_group]:
            if self._is_group_member(computer_name, group_name):
                if what_if:
                    print(f"WHAT-IF: Would remove {computer_name} from {group_name}")
                else:
                    try:
                        Remove-ADGroupMember -Identity $group_name -Members $computer_name -Confirm:$false
                    except Exception as e:
                        print(f"Failed to remove {computer_name} from {group_name}: {e}")
                        success = False
        
        return success
```

### SharePoint Configuration Integration

**Configuration Management with SharePoint Backend**:
```python
class SharePointConfigManager:
    def __init__(self, base_url: str):
        self.base_url = base_url
        self.session = requests.Session()
        # Use Windows authentication
        self.session.auth = HttpNtlmAuth('username', 'password')
        self.session.headers.update({'X-FORMS_BASED_AUTH_ACCEPTED': 'f'})
    
    def load_configuration(self, config_type: str, region: str = None) -> dict:
        """Load XML configuration from SharePoint"""
        if config_type == 'QM4Auth':
            url = f"{self.base_url}/QM4Auth.xml"
        elif config_type == 'QM4Conf':
            url = f"{self.base_url}/QM4Conf.xml"
        else:
            raise ValueError(f"Unknown config type: {config_type}")
        
        response = self.session.get(url)
        response.raise_for_status()
        
        return self._parse_xml_config(response.text, config_type)
    
    def save_configuration(self, config_data: dict, config_type: str):
        """Save configuration to SharePoint with validation"""
        xml_content = self._generate_xml_config(config_data, config_type)
        
        # Validate against XSD schema
        self._validate_xml_schema(xml_content, config_type)
        
        # Upload to SharePoint
        if config_type == 'QM4Auth':
            url = f"{self.base_url}/QM4Auth.xml"
        elif config_type == 'QM4Conf': 
            url = f"{self.base_url}/QM4Conf.xml"
        
        response = self.session.put(url, data=xml_content.encode('utf-8'),
                                  headers={'Content-Type': 'application/xml'})
        response.raise_for_status()
    
    def load_etp_exceptions(self) -> List[dict]:
        """Load Exception to Policy exemptions from SharePoint CSV"""
        url = f"{self.base_url}/ETP_Exceptions.csv"
        response = self.session.get(url)
        response.raise_for_status()
        
        # Parse CSV and validate
        reader = csv.DictReader(io.StringIO(response.text))
        exemptions = []
        required_fields = ['Hostname', 'PluginID', 'Justification', 'ExpirationDate']
        
        for row in reader:
            if all(row.get(field) for field in required_fields):
                # Validate expiration date
                try:
                    exp_date = datetime.strptime(row['ExpirationDate'], '%m/%d/%Y')
                    if datetime.now() <= exp_date:
                        exemptions.append(row)
                except ValueError:
                    continue
        
        return exemptions
```

## Security Implementation

### Encryption and Credential Management

**Multi-Layer Encryption System**:
```python
class SecureConfigManager:
    def __init__(self, encryption_scope: str = 'Machine'):
        self.encryption_scope = encryption_scope
        
    def encrypt_credentials(self, credentials: dict) -> bytes:
        """Dual-layer encryption: Fernet + DPAPI"""
        # Layer 1: Fernet symmetric encryption
        json_data = json.dumps(credentials).encode('utf-8')
        fernet_key = Fernet.generate_key()
        encrypted_data = Fernet(fernet_key).encrypt(json_data)
        
        # Layer 2: Windows DPAPI key protection
        if self.encryption_scope == 'User':
            # User-specific encryption
            protected_key = win32crypt.CryptProtectData(
                fernet_key, 
                f"ARMOR-III-{os.getenv('USERNAME')}", 
                None, None, None, 
                win32crypt.CRYPTPROTECT_UI_FORBIDDEN
            )
        else:
            # Machine-wide encryption
            protected_key = win32crypt.CryptProtectData(
                fernet_key,
                "ARMOR-III-Machine",
                None, None, None,
                win32crypt.CRYPTPROTECT_UI_FORBIDDEN | win32crypt.CRYPTPROTECT_LOCAL_MACHINE
            )
        
        # Combine protected key and encrypted data
        return protected_key + b'|SEPARATOR|' + encrypted_data
    
    def decrypt_credentials(self, encrypted_data: bytes) -> dict:
        """Decrypt credentials using dual-layer decryption"""
        try:
            # Split protected key and encrypted data
            parts = encrypted_data.split(b'|SEPARATOR|', 1)
            if len(parts) != 2:
                raise ValueError("Invalid encrypted data format")
            
            protected_key, encrypted_payload = parts
            
            # Decrypt the Fernet key using DPAPI
            fernet_key = win32crypt.CryptUnprotectData(
                protected_key, None, None, None, 
                win32crypt.CRYPTPROTECT_UI_FORBIDDEN
            )[1]
            
            # Decrypt the payload using Fernet
            decrypted_data = Fernet(fernet_key).decrypt(encrypted_payload)
            
            # Parse JSON
            return json.loads(decrypted_data.decode('utf-8'))
            
        except Exception as e:
            raise ValueError(f"Decryption failed: {e}")
    
    def save_region_config(self, region: str, config: dict):
        """Save encrypted regional configuration"""
        encrypted_data = self.encrypt_credentials(config)
        
        # Determine storage path based on encryption scope
        if self.encryption_scope == 'User':
            config_dir = f"conf/{os.getenv('USERNAME')}"
        else:
            config_dir = "conf/_machine"
        
        os.makedirs(config_dir, exist_ok=True)
        config_path = os.path.join(config_dir, f"SecureConfig-{region}.xml")
        
        with open(config_path, 'wb') as f:
            f.write(encrypted_data)
```

### Audit Logging and Security Monitoring

**Comprehensive Security Logging System**:
```python
class SecurityLogger:
    def __init__(self, log_path: str):
        self.log_path = log_path
        self.logger = logging.getLogger('armor_security')
        self._setup_logger()
    
    def _setup_logger(self):
        """Configure security logging with rotation"""
        handler = logging.handlers.RotatingFileHandler(
            self.log_path, maxBytes=50*1024*1024, backupCount=10
        )
        
        formatter = logging.Formatter(
            '[%(asctime)s] [%(levelname)s] [%(filename)s:%(lineno)d] [%(funcName)s] %(message)s'
        )
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.DEBUG)
    
    def log_authentication(self, user: str, action: str, success: bool, details: str = ""):
        """Log authentication and authorization events"""
        level = logging.INFO if success else logging.WARNING
        self.logger.log(level, f"AUTH: User={user} Action={action} Success={success} Details={details}")
    
    def log_configuration_change(self, user: str, config_type: str, changes: dict):
        """Log configuration modifications with change details"""
        change_summary = ", ".join([f"{k}: {v}" for k, v in changes.items()])
        self.logger.info(f"CONFIG: User={user} Type={config_type} Changes=[{change_summary}]")
    
    def log_quarantine_action(self, user: str, computer: str, action: str, group: str, success: bool):
        """Log quarantine security group modifications"""
        level = logging.INFO if success else logging.ERROR
        self.logger.log(level, f"QUARANTINE: User={user} Computer={computer} Action={action} Group={group} Success={success}")
    
    def log_data_access(self, user: str, data_type: str, count: int, filters: dict = None):
        """Log data access and retrieval operations"""
        filter_str = str(filters) if filters else "None"
        self.logger.info(f"DATA: User={user} Type={data_type} Count={count} Filters={filter_str}")
    
    def log_security_violation(self, user: str, violation_type: str, details: str):
        """Log security violations and suspicious activities"""
        self.logger.error(f"VIOLATION: User={user} Type={violation_type} Details={details}")
```

## GUI Application Specification

### Windows Forms-Based Configuration Interface

**Main Application Architecture**:
```python
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from tkinter.scrolledtext import ScrolledText

class ArmorConfigGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("ARMOR-III Configuration Management")
        self.root.geometry("1200x800")
        
        # Configuration state
        self.auth_config = {}
        self.system_config = {}
        self.etp_data = []
        
        # SharePoint integration
        self.sharepoint_manager = SharePointConfigManager("https://sharepoint.example.com/armor")
        
        self._setup_ui()
        self._load_configurations()
    
    def _setup_ui(self):
        """Create main UI with tabbed interface"""
        # Create notebook for tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Tab 1: View Current Configuration
        self.view_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.view_frame, text="View Configuration")
        self._setup_view_tab()
        
        # Tab 2: Authorization Configuration
        self.auth_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.auth_frame, text="Authorization Settings")
        self._setup_auth_tab()
        
        # Tab 3: System Configuration
        self.system_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.system_frame, text="System Settings")
        self._setup_system_tab()
        
        # Tab 4: ETP Exception Management
        self.etp_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.etp_frame, text="ETP Exceptions")
        self._setup_etp_tab()
        
        # Status bar
        self.status_var = tk.StringVar()
        self.status_bar = ttk.Label(self.root, textvariable=self.status_var, relief='sunken')
        self.status_bar.pack(side='bottom', fill='x')
        
        # Control buttons
        button_frame = ttk.Frame(self.root)
        button_frame.pack(side='bottom', fill='x', padx=10, pady=5)
        
        ttk.Button(button_frame, text="Save Configuration", 
                  command=self._save_configuration).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Load Configuration", 
                  command=self._load_configurations).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Validate", 
                  command=self._validate_configuration).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Exit", 
                  command=self.root.quit).pack(side='right', padx=5)
    
    def _setup_auth_tab(self):
        """Setup authorization configuration tab"""
        main_frame = ttk.Frame(self.auth_frame)
        main_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Instructions
        ttk.Label(main_frame, text="Regional Authorization Settings", 
                 font=('Arial', 12, 'bold')).pack(anchor='w', pady=(0, 10))
        
        self.auth_widgets = {}
        regions = ['EUR', 'CON', 'PAC']
        
        for i, region in enumerate(regions):
            # Region group frame
            region_frame = ttk.LabelFrame(main_frame, text=f"{region} Region", padding=10)
            region_frame.pack(fill='x', pady=5)
            
            # Approved for Quarantine checkbox
            self.auth_widgets[f"{region}_approved"] = tk.BooleanVar()
            approved_cb = ttk.Checkbutton(
                region_frame, 
                text="Approved for Quarantine",
                variable=self.auth_widgets[f"{region}_approved"],
                command=lambda r=region: self._validate_auth_conflict(r)
            )
            approved_cb.pack(anchor='w', pady=2)
            
            # Force Report Generation entry
            force_frame = ttk.Frame(region_frame)
            force_frame.pack(fill='x', pady=2)
            ttk.Label(force_frame, text="Force Report Generation:").pack(side='left')
            
            self.auth_widgets[f"{region}_force"] = tk.StringVar()
            force_entry = ttk.Entry(force_frame, textvariable=self.auth_widgets[f"{region}_force"],
                                  width=20)
            force_entry.pack(side='left', padx=(10, 0))
            force_entry.bind('<KeyRelease>', lambda e, r=region: self._validate_auth_conflict(r))
            
            # Help text
            help_label = ttk.Label(region_frame, 
                                 text="Enter 'ConfirmResetReport' to force report regeneration",
                                 foreground='blue', font=('Arial', 8))
            help_label.pack(anchor='w', pady=2)
    
    def _setup_system_tab(self):
        """Setup system configuration tab"""
        main_frame = ttk.Frame(self.system_frame)
        main_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Create scrollable frame
        canvas = tk.Canvas(main_frame)
        scrollbar = ttk.Scrollbar(main_frame, orient='vertical', command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # Plugin Management Section
        plugin_frame = ttk.LabelFrame(scrollable_frame, text="Plugin Management", padding=10)
        plugin_frame.pack(fill='x', pady=5)
        
        # Never Quarantine plugins
        ttk.Label(plugin_frame, text="Never Quarantine Plugin IDs (comma-separated):").pack(anchor='w')
        self.never_q_var = tk.StringVar()
        ttk.Entry(plugin_frame, textvariable=self.never_q_var, width=80).pack(fill='x', pady=2)
        
        # Always Quarantine plugins  
        ttk.Label(plugin_frame, text="Always Quarantine Plugin IDs (comma-separated):").pack(anchor='w', pady=(10, 0))
        self.always_q_var = tk.StringVar()
        ttk.Entry(plugin_frame, textvariable=self.always_q_var, width=80).pack(fill='x', pady=2)
        
        # Threshold Management Section
        threshold_frame = ttk.LabelFrame(scrollable_frame, text="Quarantine Thresholds", padding=10)
        threshold_frame.pack(fill='x', pady=5)
        
        # Max Systems per Plugin ID
        max_sys_frame = ttk.Frame(threshold_frame)
        max_sys_frame.pack(fill='x', pady=2)
        ttk.Label(max_sys_frame, text="Max Systems Quarantined per Plugin ID:").pack(side='left')
        self.max_sys_var = tk.StringVar(value="300")
        ttk.Entry(max_sys_frame, textvariable=self.max_sys_var, width=10).pack(side='right')
        
        # Plugin Overrides
        override_frame = ttk.Frame(threshold_frame)
        override_frame.pack(fill='x', pady=2)
        ttk.Label(override_frame, text="Plugin ID Overrides (comma-separated):").pack(anchor='w')
        self.override_var = tk.StringVar()
        ttk.Entry(threshold_frame, textvariable=self.override_var, width=80).pack(fill='x', pady=2)
        
        # Age Management Section
        age_frame = ttk.LabelFrame(scrollable_frame, text="Age Management", padding=10)
        age_frame.pack(fill='x', pady=5)
        
        # Minimum System Age
        min_age_frame = ttk.Frame(age_frame)
        min_age_frame.pack(fill='x', pady=2)
        ttk.Label(min_age_frame, text="Minimum System Age (days):").pack(side='left')
        self.min_age_var = tk.StringVar(value="3")
        ttk.Entry(min_age_frame, textvariable=self.min_age_var, width=10).pack(side='right')
        
        # OU Exclusions
        ou_frame = ttk.Frame(age_frame)
        ou_frame.pack(fill='x', pady=2)
        ttk.Label(ou_frame, text="Excluded Organizational Units (comma-separated):").pack(anchor='w')
        self.ou_exclude_var = tk.StringVar()
        ttk.Entry(age_frame, textvariable=self.ou_exclude_var, width=80).pack(fill='x', pady=2)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
    
    def _validate_auth_conflict(self, region: str):
        """Validate authorization configuration for conflicts"""
        approved = self.auth_widgets[f"{region}_approved"].get()
        force_text = self.auth_widgets[f"{region}_force"].get().strip()
        
        if approved and force_text == "ConfirmResetReport":
            messagebox.showwarning(
                "Configuration Conflict",
                f"Region {region} cannot have both 'Approved for Quarantine' checked "
                "AND 'ConfirmResetReport' set. These settings are mutually exclusive."
            )
            # Reset the conflicting setting
            self.auth_widgets[f"{region}_force"].set("")
            self.status_var.set(f"WARNING: Resolved conflict in {region} region configuration")
    
    def _save_configuration(self):
        """Save all configuration changes to SharePoint"""
        try:
            # Validate before saving
            if not self._validate_configuration():
                return
            
            # Build authorization configuration
            auth_config = {'Regions': {}}
            for region in ['EUR', 'CON', 'PAC']:
                auth_config['Regions'][region] = {
                    'ApprovedForQuarantine': self.auth_widgets[f"{region}_approved"].get(),
                    'ForceReportGeneration': self.auth_widgets[f"{region}_force"].get().strip()
                }
            
            # Build system configuration
            system_config = {
                'Quarantine': {
                    'PluginIDs': {
                        'NeverQ': self.never_q_var.get().strip(),
                        'AlwaysQ': self.always_q_var.get().strip()
                    },
                    'MaxSysQPerPluginID': int(self.max_sys_var.get() or 300),
                    'MaxSysQPluginIDOverrides': self.override_var.get().strip(),
                    'MinSystemAge': int(self.min_age_var.get() or 3),
                    'OUsToExclude': self.ou_exclude_var.get().strip()
                }
            }
            
            # Save to SharePoint
            self.sharepoint_manager.save_configuration(auth_config, 'QM4Auth')
            self.sharepoint_manager.save_configuration(system_config, 'QM4Conf')
            
            self.status_var.set("Configuration saved successfully to SharePoint")
            messagebox.showinfo("Success", "Configuration has been saved successfully.")
            
        except Exception as e:
            error_msg = f"Failed to save configuration: {str(e)}"
            self.status_var.set(error_msg)
            messagebox.showerror("Save Error", error_msg)
```

## Testing Framework Specification

### Unit Testing for Business Logic

**Comprehensive Test Suite Structure**:
```python
import unittest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta

class TestVulnRecord(unittest.TestCase):
    def setUp(self):
        """Setup test fixtures"""
        self.config_provider = Mock()
        self.config_provider.get_severity_threshold.return_value = 7  # PreMin threshold
        self.config_provider.get_never_quarantine_plugins.return_value = ['12345']
        self.config_provider.get_always_quarantine_plugins.return_value = ['67890']
        self.config_provider.get_max_patch_age.return_value = 365
        
        # Sample Tenable data
        self.tenable_data = {
            'pluginID': '54321',
            'severity': 'High',
            'firstSeen': '1640995200',  # Unix timestamp
            'patchPubDate': '1609459200',  # 1 year ago
            'synopsis': 'Test vulnerability',
            'uuid': 'test-uuid-123',
            'dnsName': 'testhost.example.com'
        }
    
    def test_initialize_from_tenable_data_valid(self):
        """Test successful initialization from valid Tenable data"""
        vuln = VulnRecord()
        vuln.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        
        self.assertEqual(vuln.plugin_id, '54321')
        self.assertEqual(vuln.severity, Severity.HIGH)
        self.assertIsInstance(vuln.first_seen, datetime)
        self.assertGreater(vuln.age_in_days, 7)  # Should meet PreMin threshold
    
    def test_initialize_below_premin_threshold(self):
        """Test rejection of vulnerabilities below PreMin threshold"""
        # Set first_seen to yesterday (too recent)
        yesterday_timestamp = str(int((datetime.now() - timedelta(days=1)).timestamp()))
        self.tenable_data['firstSeen'] = yesterday_timestamp
        
        vuln = VulnRecord()
        with self.assertRaises(ValueError) as context:
            vuln.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        
        self.assertIn("below PreMin threshold", str(context.exception))
    
    def test_lifecycle_phase_calculation(self):
        """Test lifecycle phase assignment based on age thresholds"""
        self.config_provider.get_severity_threshold.side_effect = lambda sev, threshold: {
            'PreMin': 7,
            'Quarantine': 30, 
            'Poam': 90
        }[threshold]
        
        # Test PreQuarantine phase (age 15 days)
        fifteen_days_ago = str(int((datetime.now() - timedelta(days=15)).timestamp()))
        self.tenable_data['firstSeen'] = fifteen_days_ago
        
        vuln = VulnRecord()
        vuln.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        
        self.assertEqual(vuln.lifecycle_phase, VulnLifecyclePhase.PRE_QUARANTINE)
        
        # Test Quarantine phase (age 45 days)  
        fortyfive_days_ago = str(int((datetime.now() - timedelta(days=45)).timestamp()))
        self.tenable_data['firstSeen'] = fortyfive_days_ago
        
        vuln2 = VulnRecord()
        vuln2.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        
        self.assertEqual(vuln2.lifecycle_phase, VulnLifecyclePhase.QUARANTINE)
    
    def test_configuration_flags_never_quarantine(self):
        """Test never quarantine plugin exclusion"""
        self.tenable_data['pluginID'] = '12345'  # In never quarantine list
        
        vuln = VulnRecord()
        vuln.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        vuln.evaluate_configuration_flags(self.config_provider)
        
        self.assertTrue(vuln.never_quarantine)
    
    def test_configuration_flags_always_quarantine(self):
        """Test always quarantine plugin inclusion"""
        self.tenable_data['pluginID'] = '67890'  # In always quarantine list
        
        vuln = VulnRecord()
        vuln.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        vuln.evaluate_configuration_flags(self.config_provider)
        
        self.assertTrue(vuln.always_quarantine)
    
    def test_patch_age_exclusion(self):
        """Test patch age limit exclusion"""
        # Set patch date to 2 years ago (exceeds 365 day limit)
        two_years_ago = str(int((datetime.now() - timedelta(days=730)).timestamp()))
        self.tenable_data['patchPubDate'] = two_years_ago
        
        vuln = VulnRecord()
        vuln.initialize_from_tenable_data(self.tenable_data, self.config_provider)
        vuln.evaluate_configuration_flags(self.config_provider)
        
        self.assertTrue(vuln.excluded_by_max_patch_age)

class TestAssetRecord(unittest.TestCase):
    def setUp(self):
        """Setup test fixtures"""
        self.config_provider = Mock()
        self.config_provider.get_min_system_age.return_value = 3
        self.config_provider.get_vip_groups.return_value = ['VIP_Executives', 'VIP_Servers']
        
        self.ad_service = Mock()
        
        # Sample vulnerability for asset creation
        self.vuln_record = Mock()
        self.vuln_record.uuid = 'test-uuid'
        self.vuln_record.dns_name = 'testhost.example.com'
        self.vuln_record.netbios_name = 'TESTHOST'
        self.vuln_record.ip_address = '192.168.1.100'
        
        # Sample AD computer data
        self.ad_computer = {
            'Name': 'TESTHOST',
            'DNSHostName': 'testhost.example.com',
            'DistinguishedName': 'CN=TESTHOST,OU=Computers,DC=example,DC=com',
            'Enabled': True,
            'OperatingSystem': 'Windows 10 Enterprise',
            'Created': datetime.now() - timedelta(days=30),  # 30 days old
            'MemberOf': ['CN=Domain Computers,OU=Groups,DC=example,DC=com']
        }
    
    def test_initialize_from_vuln_record(self):
        """Test asset creation from vulnerability record"""
        asset = AssetRecord.initialize_from_vuln_record(self.vuln_record)
        
        self.assertEqual(asset.name, 'testhost.example.com')
        self.assertEqual(len(asset.vulnerabilities), 1)
        self.assertEqual(asset.vulnerabilities[0], self.vuln_record)
    
    def test_extract_system_name_fallback(self):
        """Test system name extraction with DNS->NetBIOS fallback"""
        # Test DNS name extraction
        dns_name = AssetRecord._extract_system_name(self.vuln_record)
        self.assertEqual(dns_name, 'testhost.example.com')
        
        # Test NetBIOS fallback when DNS is empty
        self.vuln_record.dns_name = ''
        netbios_name = AssetRecord._extract_system_name(self.vuln_record)
        self.assertEqual(netbios_name, 'TESTHOST')
        
        # Test failure when both are empty
        self.vuln_record.netbios_name = ''
        empty_name = AssetRecord._extract_system_name(self.vuln_record)
        self.assertEqual(empty_name, '')
    
    def test_enrich_from_ad_workstation_classification(self):
        """Test workstation OS classification"""
        asset = AssetRecord.initialize_from_vuln_record(self.vuln_record)
        asset.enrich_from_ad(self.ad_computer, self.config_provider)
        
        self.assertTrue(asset.is_workstation)
        self.assertFalse(asset.is_server)
        self.assertEqual(asset.ad_operating_system, 'Windows 10 Enterprise')
    
    def test_enrich_from_ad_server_classification(self):
        """Test server OS classification"""
        self.ad_computer['OperatingSystem'] = 'Windows Server 2019'
        
        asset = AssetRecord.initialize_from_vuln_record(self.vuln_record)
        asset.enrich_from_ad(self.ad_computer, self.config_provider)
        
        self.assertFalse(asset.is_workstation)
        self.assertTrue(asset.is_server)
    
    def test_age_exclusion_new_system(self):
        """Test exclusion of systems younger than minimum age"""
        # System created 1 day ago (below 3 day minimum)
        self.ad_computer['Created'] = datetime.now() - timedelta(days=1)
        
        asset = AssetRecord.initialize_from_vuln_record(self.vuln_record)
        asset.enrich_from_ad(self.ad_computer, self.config_provider)
        
        self.assertTrue(asset.is_excluded_age)
        self.assertIn("System age", next(iter(asset.exclusion_result)))
    
    def test_vip_group_exclusion(self):
        """Test VIP exclusion via group membership"""
        self.ad_computer['MemberOf'].append('CN=VIP_Executives,OU=Groups,DC=example,DC=com')
        
        asset = AssetRecord.initialize_from_vuln_record(self.vuln_record)
        asset.enrich_from_ad(self.ad_computer, self.config_provider)
        asset.evaluate_vip_status(self.config_provider, self.ad_service)
        
        self.assertTrue(asset.is_excluded_vip)
        self.assertIn("Group:", asset.vip_match_result)
    
    def test_vip_user_assignment_exclusion(self):
        """Test VIP exclusion via user assignment"""
        # Mock VIP user assignment
        vip_user = Mock()
        vip_user.display_name = "John Doe"
        vip_user.vip_type = "Executive" 
        self.ad_service.get_vip_user.return_value = vip_user
        
        # Mock approved VIP types
        self.config_provider.get_approved_vip_types.return_value = ["Executive", "Director"]
        
        asset = AssetRecord.initialize_from_vuln_record(self.vuln_record)
        asset.evaluate_vip_status(self.config_provider, self.ad_service)
        
        self.assertTrue(asset.is_excluded_vip)
        self.assertIn("User:", asset.vip_match_result)

class TestRiskExposureRepo(unittest.TestCase):
    def setUp(self):
        """Setup repository test fixtures"""
        self.config_provider = Mock()
        self.config_provider.get_severity_threshold.return_value = 7
        self.config_provider.get_max_sys_q_per_plugin_id_limit.return_value = 300
        self.config_provider.get_never_quarantine_plugins.return_value = []
        self.config_provider.get_always_quarantine_plugins.return_value = []
        
        self.repo = RiskExposureRepo()
        self.repo.config_provider = self.config_provider
    
    def test_filter_vulnerabilities_info_severity_exclusion(self):
        """Test filtering of Info severity vulnerabilities"""
        vuln_data = [
            {'severity': 'High', 'operatingSystem': 'Windows 10', 'firstSeen': str(int((datetime.now() - timedelta(days=30)).timestamp()))},
            {'severity': 'Info', 'operatingSystem': 'Windows 10', 'firstSeen': str(int((datetime.now() - timedelta(days=30)).timestamp()))},  # Should be filtered
        ]
        
        filtered = self.repo.filter_vulnerabilities(vuln_data)
        
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]['severity'], 'High')
    
    def test_filter_vulnerabilities_non_windows_exclusion(self):
        """Test filtering of non-Windows operating systems"""
        vuln_data = [
            {'severity': 'High', 'operatingSystem': 'Windows 10', 'firstSeen': str(int((datetime.now() - timedelta(days=30)).timestamp()))},
            {'severity': 'High', 'operatingSystem': 'Red Hat Linux', 'firstSeen': str(int((datetime.now() - timedelta(days=30)).timestamp()))},  # Should be filtered
        ]
        
        filtered = self.repo.filter_vulnerabilities(vuln_data)
        
        self.assertEqual(len(filtered), 1)
        self.assertIn('Windows', filtered[0]['operatingSystem'])
    
    def test_evaluate_max_sys_q_per_plugin_id_safety_limit(self):
        """Test safety threshold for max systems per plugin"""
        # Create 350 assets with the same plugin (exceeds 300 limit)
        plugin_id = '12345'
        for i in range(350):
            asset = Mock()
            vuln = Mock()
            vuln.vuln_is_q_eligible = True
            vuln.plugin_id = plugin_id
            asset.vulnerabilities = [vuln]
            self.repo.systems.append(asset)
        
        self.repo.evaluate_max_sys_q_per_plugin_id()
        
        # Count how many are still eligible after applying limit
        eligible_count = sum(1 for asset in self.repo.systems 
                           for vuln in asset.vulnerabilities 
                           if vuln.vuln_is_q_eligible)
        
        self.assertLessEqual(eligible_count, 300)

if __name__ == '__main__':
    unittest.main()
```

## Deployment and Migration Strategy

### Phase 1: Infrastructure Setup
1. **Python Environment**: Python 3.9+ with required packages
2. **Database**: PostgreSQL for persistent data storage
3. **Configuration**: Environment-specific config management
4. **Security**: Certificate and encryption key management

### Phase 2: Core Module Migration
1. **Data Models**: Implement all classes with full validation
2. **Configuration Provider**: XML/JSON config management
3. **Security Framework**: Encryption and audit logging
4. **Core Repository**: Central data management

### Phase 3: Integration Development
1. **Tenable.sc Connector**: API integration with batch processing
2. **Active Directory Service**: LDAP integration with caching
3. **SharePoint Connector**: Configuration management
4. **Email Service**: Report distribution

### Phase 4: Business Logic Implementation
1. **Vulnerability Processing Pipeline**: Complete workflow
2. **Asset Matching Algorithms**: Multiple matching strategies  
3. **Eligibility Evaluation**: All business rules
4. **Authorization Management**: Approval workflows

### Phase 5: User Interface Development
1. **Web-based GUI**: Replace Windows Forms with modern web UI
2. **REST API**: Backend service architecture
3. **Configuration Management**: Online configuration interface
4. **Reporting Dashboard**: Real-time status and metrics

### Phase 6: Testing and Validation
1. **Unit Testing**: Comprehensive test coverage
2. **Integration Testing**: End-to-end workflow validation
3. **Performance Testing**: Large-scale data processing
4. **Security Testing**: Penetration testing and audit

### Phase 7: Production Deployment
1. **Parallel Operation**: Run alongside PowerShell version
2. **Data Migration**: Historical data preservation
3. **User Training**: GUI and operational procedures
4. **Go-Live**: Complete cutover with rollback plan

## Conclusion

This specification provides a complete blueprint for refactoring the ARMOR-III PowerShell system to Python while preserving all business logic, validation rules, security measures, and integration points. The Python implementation will provide improved performance, maintainability, and modern architecture while maintaining full functional compatibility with the existing system.

**Key Success Factors**:
- Exact preservation of all business rules and validation logic
- Comprehensive security implementation with audit capabilities
- Robust error handling and logging throughout the system
- Extensive testing to ensure functional equivalence
- Careful migration strategy to minimize operational disruption

**Expected Benefits**:
- Improved performance and scalability
- Enhanced maintainability and extensibility
- Modern web-based user interface
- Better integration capabilities with other systems
- Simplified deployment and configuration management

**Total Lines of Specification**: 2,500+ lines covering every aspect of the system
**Estimated Implementation Timeline**: 6-8 months for complete migration
**Risk Mitigation**: Parallel operation during transition period with comprehensive testing