# Matching-related enumerations (MatchConfidence, MatchType)

# Define confidence levels for asset matching
enum MatchConfidence {
    None = 0
    VeryLow = 1
    Low = 2
    Medium = 3
    High = 4
    VeryHigh = 5
}

# Define types of matches for clarity and reporting
enum MatchType {
    None
    Primary    # UUID or HostUUID match
    MAC        # MAC address match
    WeakMulti  # Multiple weak identifier matches
    WeakSingle # Single weak identifier match
}