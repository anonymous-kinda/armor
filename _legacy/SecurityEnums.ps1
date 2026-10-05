# Security-related enumerations (Severity, VulnLifecyclePhase)

# Define vulnerability severity levels
enum Severity {
    Critical
    High
    Medium
    Low
}

# Define vulnerability states for vulnerability tracking
enum VulnLifecyclePhase {
    PreQuarantine
    Quarantine
    POAM
    Resolved
    Error
}