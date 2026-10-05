from enum import Enum

class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

class LifecyclePhase(str, Enum):
    COMPLIANT = "Compliant"
    PRE_QUARANTINE = "PreQuarantine"
    QUARANTINE = "Quarantine"
    POAM = "POAM"
    RESOLVED = "Resolved"
    ERROR = "Error"


