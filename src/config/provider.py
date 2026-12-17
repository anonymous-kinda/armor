import os
import re
import logging
import tomllib
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Pattern
from pathlib import Path

logger = logging.getLogger(__name__)

_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}

# A domain controller FQDN (or bare host name): letters, digits, dots, hyphens.
# Deliberately rejects "LDAP://", "/", "\\", ":port" and whitespace - the value is
# spliced straight into an ADsPath (LDAP://<dc>/<dn>).
_DC_HOST_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")

# Fallback for [quarantine].virtual_host_pattern, defined in src/utils/
# host_identity.py and re-exported here so `from src.config.provider import
# DEFAULT_VIRTUAL_HOST_PATTERN` keeps working. AssetInventory needs the same
# fallback for standalone construction, and a constant owned by this module
# would mean src/core/ importing a value out of src/config/ to get it - see
# host_identity for why the two must not be allowed to drift.
from src.utils.host_identity import DEFAULT_VIRTUAL_HOST_PATTERN

@dataclass
class SystemConfig:
    log_level: str = "INFO"
    display_utc_offset_hours: int = 0
    
@dataclass
class QuarantineConfig:
    max_systems_per_plugin: int = 50
    severity_thresholds: Dict[str, Dict[str, int]] = None # Map Severity -> {min, max, quarantine_days, poam}
    exemptions: Dict[str, List[str]] = None
    circuit_breaker_threshold: int = 50
    infinite_days: int = 9999
    min_system_age: int = 3 # Minimum age (days since AD whenCreated) before a system is eligible for quarantine
    # Regex (case-insensitive, searched against dns_name) identifying virtual
    # machines, whose Tenable UUID is replaced with a synthetic key. See
    # settings.toml for the rationale and the tuning note.
    virtual_host_pattern: str = DEFAULT_VIRTUAL_HOST_PATTERN
    # Retire a stale Tenable agent identity when a newer one for the same
    # machine appears. OFF = report only (see AssetInventory).
    supersede_stale_agents: bool = False


_REPOSITORY_ID_PATTERN = re.compile(r"[0-9]+")


class ConfigProvider:
    """
    Centralized configuration provider.
    Integrates Native TOML Settings and Secure Credentials.
    """
    def __init__(self, config_path: Optional[Path] = None, base_path: Path = None):
        self.base_path = base_path or Path(__file__).parent.parent.parent
        self.data_path = self.base_path / "data"
        self.logs_path = self.base_path / "logs"
        self.secure_config_path = self.base_path / "enc"
        self.settings_path = config_path or (self.base_path / "src" / "config" / "settings.toml")
        
        # Ensure directories exist
        self.data_path.mkdir(parents=True, exist_ok=True)
        self.logs_path.mkdir(parents=True, exist_ok=True)

        self._system_config = SystemConfig()
        self._quarantine_config = QuarantineConfig()
        self._domain_controllers: Dict[str, List[str]] = {}
        self._raw_config = {}
        # Compiled once here so the accessor never compiles per call and so a
        # missing settings.toml - where load() returns early - still leaves a
        # usable pattern rather than None.
        self._virtual_host_regex: Pattern[str] = re.compile(
            DEFAULT_VIRTUAL_HOST_PATTERN, re.IGNORECASE
        )
        
        # Load immediately
        self.load()
        
    def load(self):
        """Load configuration from TOML source"""
        if not self.settings_path.exists():
            logger.warning(f"Settings file not found at {self.settings_path}. Using defaults.")
            return

        try:
            with open(self.settings_path, "rb") as f:
                self._raw_config = tomllib.load(f)

            # 0. Parse System Config
            sys_conf = self._raw_config.get("system", {})
            configured_level = str(sys_conf.get("log_level", self._system_config.log_level)).upper()
            if configured_level in _VALID_LOG_LEVELS:
                self._system_config.log_level = configured_level
            else:
                logger.warning(
                    "Invalid [system].log_level %r in settings.toml (expected one of %s). Keeping current value %s.",
                    sys_conf.get("log_level"), sorted(_VALID_LOG_LEVELS), self._system_config.log_level,
                )

            configured_offset = sys_conf.get("display_utc_offset_hours", self._system_config.display_utc_offset_hours)
            try:
                offset_hours = int(configured_offset)
                if not -12 <= offset_hours <= 14:
                    raise ValueError(f"{offset_hours} out of range -12..14")
                self._system_config.display_utc_offset_hours = offset_hours
            except (TypeError, ValueError):
                logger.warning(
                    "Invalid [system].display_utc_offset_hours %r in settings.toml (expected an integer from -12 to 14). Keeping current value %s.",
                    configured_offset, self._system_config.display_utc_offset_hours,
                )

            # 1. Parse Quarantine Config
            q_conf = self._raw_config.get("quarantine", {})
            self._quarantine_config.max_systems_per_plugin = q_conf.get("max_systems_per_plugin", 50)
            
            # Severity Thresholds (Preserve nested structure)
            self._quarantine_config.severity_thresholds = q_conf.get("severity_thresholds", {})
            
            # Additional Quarantine Settings
            self._quarantine_config.circuit_breaker_threshold = q_conf.get("circuit_breaker_threshold", 50)
            self._quarantine_config.infinite_days = q_conf.get("infinite_days", 9999)
            self._quarantine_config.min_system_age = q_conf.get("min_system_age", 3)

            # Virtual-host pattern. Compiled HERE, inside the guarded block, so
            # an uncompilable regex raises like any other malformed setting
            # instead of silently disabling virtual-host detection - which would
            # not fail, it would just key every cloned VM on its shared
            # master-image UUID again and collapse them into one asset. That is
            # exactly the "degraded answer is indistinguishable from a
            # legitimate one" case the raise-vs-degrade rule reserves for a
            # raise.
            self._quarantine_config.virtual_host_pattern = str(
                q_conf.get("virtual_host_pattern", DEFAULT_VIRTUAL_HOST_PATTERN)
            )
            self._virtual_host_regex = re.compile(
                self._quarantine_config.virtual_host_pattern, re.IGNORECASE
            )
            
            # Strict bool: the string "false" would be truthy, and a decision
            # that changes what is quarantined must not hinge on a typo.
            supersede = q_conf.get("supersede_stale_agents", False)
            if not isinstance(supersede, bool):
                raise ValueError(
                    "[quarantine].supersede_stale_agents must be true or false, "
                    f"got {supersede!r}"
                )
            self._quarantine_config.supersede_stale_agents = supersede

            # Exemptions
            self._quarantine_config.exemptions = q_conf.get("exemptions", {})

            # Per-region domain controllers (validated, raises on malformed)
            self._domain_controllers = self._parse_domain_controllers(
                self._raw_config.get("regions", {})
            )
            
            logger.info("Loaded configuration from settings.toml")
            
        except Exception as e:
            # Re-raised rather than logged-and-continued. This block assigns
            # section by section, so a mid-parse failure leaves a PARTIALLY
            # applied config that looks loaded: exemptions fall back to {} (every
            # OU/VIP/plugin exemption gone), severity_thresholds to {} (which
            # eligibility_engine reads as "infinite" - nothing is ever
            # quarantine-eligible), and the run then performs real AD writes off
            # it. settings.toml is also edited by a regex-based GUI that can
            # mangle it (see CLAUDE.md), so this is a realistic failure, and it
            # must stop the run before Phase 6 rather than after.
            logger.error(f"Failed to parse settings.toml at {self.settings_path}: {e}", exc_info=True)
            raise

    @property
    def system(self) -> SystemConfig:
        return self._system_config
        
    @property
    def quarantine(self) -> QuarantineConfig:
        return self._quarantine_config

    def audit_path(self, region: str) -> Path:
        """
        Dated per day and per region (audit_<REGION>_<YYYYMMDD>.jsonl) so it rolls
        forward like the main armor_iii_<REGION>_<date>.jsonl log and is picked up by
        the same weekly archiver (see log_archiver.py). One file per region, since
        regions are only ever processed one at a time, never in parallel.
        """
        return self.logs_path / f"audit_{region}_{datetime.now().strftime('%Y%m%d')}.jsonl"

    def get_export_path(self, region: str) -> Path:
        """Elastic-export NDJSON path for a region. Fully overwritten every run (not archived)."""
        return self.data_path / f"risk_exposure_{region}.jsonl"

    def get_state_path(self, region: str) -> Path:
        """Merged snapshot+approval state file path for a region."""
        return self.data_path / f"quarantine_state_{region}.json"

    @staticmethod
    def _is_absolute_destination(value: str) -> bool:
        """
        Whether a configured path should be used as-is rather than resolved
        against the install root.

        Path.is_absolute() answers for the platform currently running, and this
        system is Windows-only in production but developed and tested on Linux -
        where both '\\\\fileserver\\squire' and 'D:\\squire' read as RELATIVE and
        would be silently appended to base_path. Checked explicitly so a
        configured destination means the same thing in a test as in production.
        """
        if not value:
            return False
        if value.startswith("\\\\") or value.startswith("//"):
            return True  # UNC share
        if re.match(r"^[A-Za-z]:[\\/]", value):
            return True  # drive-letter path
        return Path(value).is_absolute()

    def get_squire_export_path(self, region: str) -> Path:
        """
        Per-region SQUIRE scan-targeting export (see core/squire_export.py).

        The FILENAME is the consumer's to choose, not ours: SQUIRE builds it as
        f"{region}_SQUIRE_Data.json" and a file under any other name is simply
        never found - it logs a miss, returns empty input and scans nothing, so
        this is not a place to be creative. Only the DIRECTORY is configurable
        ([paths].squire_export_dir), because it normally points at SQUIRE's own
        input/ share rather than anywhere under this install.

        Deliberately NOT created in __init__ the way data/ and logs/ are: that
        would mean every ConfigProvider construction - including the ones in the
        credential CLI and the offline utils/ tooling - touching a remote share
        that may be unreachable. It is created at write time, where a failure
        can degrade the run instead of breaking construction.
        """
        configured = str(
            self._raw_config.get("paths", {}).get("squire_export_dir", "") or ""
        ).strip()
        if not configured:
            return self.data_path / "squire" / f"{region}_SQUIRE_Data.json"

        directory = Path(configured)
        if not self._is_absolute_destination(configured):
            directory = self.base_path / directory
        return directory / f"{region}_SQUIRE_Data.json"

    def get_tenable_creds(self, region: str) -> dict:
        """
        Retrieve credentials for a region.
        Tries Environment Variables first, then SecureConfigManager.
        """
        from src.config.secure_manager import SecureConfigManager
        
        # 1. Env Vars (Priority for CI/Dev overrides)
        t_access = os.getenv(f"TENABLE_ACCESS_KEY_{region}") or os.getenv("TENABLE_ACCESS_KEY")
        t_secret = os.getenv(f"TENABLE_SECRET_KEY_{region}") or os.getenv("TENABLE_SECRET_KEY")
        t_url = os.getenv(f"TENABLE_URL_{region}") or os.getenv("TENABLE_URL")
        
        if t_access and t_secret and t_url:
            return {"access_key": t_access, "secret_key": t_secret, "url": t_url}
            
        # 2. Secure Config
        manager = SecureConfigManager(self.secure_config_path)
        creds = manager.get_credential(region)
        if creds:
            # URL comes from settings.toml (via _get_region_url), Keys from Secure Config
            # We fail back to creds['url'] only if settings key is missing (backward compat)
            url = self._get_region_url(region) or creds.get("url")
            return {
                "access_key": creds.get("access_key"),
                "secret_key": creds.get("secret_key"), # Legacy uses 'promise_key'
                "url": url
            }
            
        return {}

    def get_vip_attribute(self) -> str:
        """Get the AD attribute used for VIP identification"""
        return self._raw_config.get("ad", {}).get("vip_extension_attribute", "extensionAttribute7")
    
    @staticmethod
    def split_repository_ids(raw: object, where: str) -> List[str]:
        """Parse the repository_id grammar: one id, or several separated by commas.

        "2" and "2, 9" are valid (whitespace around an id is ignored); a bare
        TOML int is accepted because it worked before several were allowed.
        Returns the ids as strings, normalised (so "02" is "2"), in the order
        written - that order is the order they are sent to Tenable.sc.

        RAISES ValueError naming `where` on anything else - an empty entry, a
        non-number, a repeat, or a non-string. A mistyped id is not a cosmetic
        problem: it asks Tenable.sc for a repository that does not exist, or
        quietly drops a real one from the fetch, and every host only that
        repository reports then reads as remediated and is released. Public
        because the utils/ tools take the same value on the command line and
        must not accept an override that settings.toml would reject.
        """
        # bool is an int subclass, so `repository_id = true` would otherwise read as 1.
        if isinstance(raw, bool) or not isinstance(raw, (str, int)):
            raise ValueError(
                f'{where} must be a repository id or a comma-separated string of ids '
                f'such as "2, 9", got {raw!r}'
            )
        ids: List[str] = []
        for token in str(raw).split(","):
            token = token.strip()
            if not _REPOSITORY_ID_PATTERN.fullmatch(token):
                raise ValueError(
                    f'{where} entry {token!r} is not a numeric repository id '
                    '(expected one id, or several separated by commas, e.g. "2, 9")'
                )
            repository_id = str(int(token))
            if repository_id in ids:
                raise ValueError(f"{where} lists repository {repository_id} more than once")
            ids.append(repository_id)
        return ids

    def get_repository_ids(self, region: str) -> List[str]:
        """Tenable repository IDs for a region, in the order configured.

        repository_id is one id or several, comma-separated ("2, 9"). Validated
        here, when the region is actually run, so a malformed value for another
        region cannot stop this one. Raises ValueError if the region has none.
        """
        region_conf = self._raw_config.get("regions", {}).get(region, {})
        raw = region_conf.get("repository_id")
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            raise ValueError(f"No repository_id configured for region {region}")
        return self.split_repository_ids(raw, f"[regions.{region}].repository_id")

    def _get_region_url(self, region: str) -> str:
        """[regions.<region>].tenable_url from settings.toml, or "" if unset."""
        region_conf = self._raw_config.get("regions", {}).get(region, {})
        return region_conf.get("tenable_url", "")

    def get_plugin_exemptions(self) -> List[str]:
        """Return list of exempted plugin IDs"""
        if self._quarantine_config.exemptions:
            return self._quarantine_config.exemptions.get("plugins_never_q", [])
        return []

    def get_max_sys_q_overrides(self) -> List[str]:
        """Return list of plugin IDs fully exempt from the X1 mass-action safety cap."""
        if self._quarantine_config.exemptions:
            return self._quarantine_config.exemptions.get("max_sys_q_overrides", [])
        return []

    def get_vip_groups(self) -> List[str]:
        """Return list of AD security groups whose members are automatically VIP (executive groups)."""
        if self._quarantine_config.exemptions:
            return self._quarantine_config.exemptions.get("vip_groups", [])
        return []

    def get_approved_vip_types(self) -> List[str]:
        """Return list of VIP-type values (from the seeAlso-linked user's extension attribute) approved for VIP exclusion."""
        if self._quarantine_config.exemptions:
            return self._quarantine_config.exemptions.get("vip_types", [])
        return []

    def get_supersede_stale_agents(self) -> bool:
        """True when a stale Tenable agent identity is removed; False (default)
        means it is only reported. Validated as a real bool at load()."""
        return self._quarantine_config.supersede_stale_agents

    def get_virtual_host_pattern(self) -> Pattern[str]:
        """Compiled, case-insensitive pattern identifying virtual machines by
        dns_name (see AssetInventory.build_inventory). Already validated at
        load() - an uncompilable pattern never reaches here."""
        return self._virtual_host_regex

    def get_ous_to_exclude(self) -> List[str]:
        """Return list of OUs to exclude"""
        if self._quarantine_config.exemptions:
            return self._quarantine_config.exemptions.get("ous", [])
        return []

    def get_security_groups(self, region: str) -> Dict[str, str]:
        """Get security group names for a region"""
        region_conf = self._raw_config.get("regions", {}).get(region, {})
        return region_conf.get("security_groups", {})

    @staticmethod
    def _parse_domain_controllers(regions_conf: dict) -> Dict[str, List[str]]:
        """Validate every [regions.<R>].domain_controllers and return stripped values.

        Absent means []. Anything malformed RAISES ValueError naming the region
        and the value: the entries are spliced into ADsPaths, so a bad one that
        was ignored would quietly turn into serverless binding - the very
        behaviour pinning exists to remove.
        """
        parsed: Dict[str, List[str]] = {}
        for region, region_conf in regions_conf.items():
            if not isinstance(region_conf, dict) or "domain_controllers" not in region_conf:
                continue
            raw = region_conf["domain_controllers"]
            if not isinstance(raw, list):
                raise ValueError(
                    f"[regions.{region}].domain_controllers must be a list of host names, got {raw!r}"
                )
            hosts: List[str] = []
            for entry in raw:
                host = entry.strip() if isinstance(entry, str) else None
                if not host or not _DC_HOST_PATTERN.match(host):
                    raise ValueError(
                        f"[regions.{region}].domain_controllers entry {entry!r} is not a bare "
                        "domain controller FQDN (no LDAP:// prefix, port, path or spaces)"
                    )
                hosts.append(host)
            parsed[region] = hosts
        return parsed

    def get_domain_controllers(self, region: str) -> List[str]:
        """Domain controller FQDNs for a region, in priority order ([] if none).

        Validated strictly at load (see _parse_domain_controllers) because each
        value is spliced into ADsPaths. A domain name given instead of a DC is
        not caught here; it is caught later when the selector pins to the
        RootDSE dnsHostName. Returns a copy so callers cannot mutate config.
        """
        return list(self._domain_controllers.get(region, []))

    def should_approve_pending(self, region: str) -> bool:
        """Check if approval is pending for the region."""
        auth_conf = self._raw_config.get("authorization", {}).get(region, {})
        return auth_conf.get("approve_pending", False)

    def reset_approval_flag(self, region: str) -> bool:
        """
        Resets the 'approve_pending' flag to false in settings.toml.
        Uses text replacement to preserve comments.
        """
        temp_path = None
        try:
            content = self.settings_path.read_text(encoding="utf-8")

            # Text-splice rather than round-trip through a TOML writer, so
            # untouched sections/comments are preserved byte-for-byte (the GUI's
            # regex-based settings.toml editor - see CLAUDE.md - depends on that).
            # Isolate the [authorization.<region>] block and only flip the flag
            # inside it, so a same-named key elsewhere in the file is untouched.
            section_header = f"[authorization.{region}]"

            start_idx = content.find(section_header)
            if start_idx == -1:
                logger.warning(f"Could not find section {section_header} in settings.toml")
                return False

            next_section_match = re.search(r"^\[", content[start_idx+len(section_header):], re.MULTILINE)
            end_idx = (start_idx + len(section_header) + next_section_match.start()) if next_section_match else len(content)

            section_content = content[start_idx:end_idx]

            new_section_content = re.sub(
                r"approve_pending\s*=\s*true", 
                "approve_pending = false", 
                section_content, 
                flags=re.IGNORECASE
            )
            
            if new_section_content != section_content:
                # Reassemble
                new_full_content = content[:start_idx] + new_section_content + content[end_idx:]
                
                # Atomic write
                temp_path = self.settings_path.with_suffix('.tmp')
                temp_path.write_text(new_full_content, encoding="utf-8")
                temp_path.replace(self.settings_path)
                
                logger.info(f"Reset approve_pending flag for {region} in settings.toml")
                
                # Reload config to reflect changes in memory
                self.load() 
                return True
            else:
                logger.debug(f"Flag approve_pending was not true for {region}, no change needed.")
                return False
                
        except Exception as e:
            logger.error(f"Failed to reset approval flag for {region}: {e}", exc_info=True)
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            return False
