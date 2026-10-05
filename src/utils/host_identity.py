def short_name(dns_name: str) -> str:
    """Lowercase, domain-suffix-stripped short name (e.g. 'HOST01.corp.local' -> 'host01').

    The one normalization used wherever two different sources' notion of "this
    host" have to be compared. Tenable's reported dns_name format is not
    consistent (FQDN vs. short name, varying domain suffixes/casing, and it can
    drift for the same host between scan runs), so it isn't safe to match on
    verbatim. AD - both security-group roster names and DNSHostName lookups -
    gives the one consistently-formatted identity available, which is why
    AssetRecord.name, QuarantineReconciler's AD-vs-Tenable diff, and
    release-time state cleanup (ApprovalStore.remove_all_for_host,
    SnapshotManager.remove_all_for_hosts) all key on the short name rather than
    an exact dns_name string.
    """
    return dns_name.lower().split('.')[0] if dns_name else ""


# Fallback for [quarantine].virtual_host_pattern - the regex that decides which
# hosts get a synthetic "vw:<dns_name>" asset key instead of the UUID Tenable
# reported. Matches a dot-bounded "vw"/"vd" label (host.vw.corp) or "vw"/"vd"
# followed by digits anywhere in the name (shafvw01234.corp.local), which is
# the production naming convention.
#
# Lives HERE, in the leaf module, because two independent places need a
# fallback for "no pattern was supplied" - ConfigProvider, when settings.toml
# omits the key, and AssetInventory, when it is constructed standalone - and
# they must be the same one. Owning it in either would make the other import a
# value across a layer to get it (core reaching into config for a constant),
# which is how the two quietly drift apart. A drift here is invisible in every
# artifact the run produces: a pattern that stops matching simply re-collapses
# every cloned VM onto its shared master-image UUID, which is indistinguishable
# from a legitimately smaller inventory.
#
# It sits beside short_name() because they answer the same question - what
# identity does this host have - from the two directions the system needs:
# short_name normalizes a name for comparison, this decides when a name, rather
# than Tenable's UUID, IS the identity.
DEFAULT_VIRTUAL_HOST_PATTERN = r"\.(vw|vd)\.|(vw|vd)\d"
