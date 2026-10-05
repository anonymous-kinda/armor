"""Guards over src/utils/host_identity.py - the leaf module that owns how a
host's identity is derived, shared by everything that has to agree on it."""

import re

from src.utils.host_identity import DEFAULT_VIRTUAL_HOST_PATTERN, short_name


def test_short_name_normalizes_dns_variants():
    assert short_name("HOST01.corp.local") == "host01"
    assert short_name("host01") == "host01"
    assert short_name("") == ""


def test_virtual_host_default_is_owned_by_the_shared_leaf_module():
    """AssetInventory and ConfigProvider each need a fallback for "no pattern
    was supplied", and they must be the SAME fallback.

    If either owned it, the other would import a value across a layer to get
    it - core reaching into config for a constant, which is how the two
    fallbacks quietly drift into disagreeing about what a virtual host is.
    That disagreement is not visible in any output: a pattern that stops
    matching just re-collapses every cloned VM onto its shared master-image
    UUID, which looks exactly like a legitimately smaller inventory.

    host_identity is the leaf both already depend on and the natural owner -
    it is the module that answers "what identity does this host have", which
    is precisely what the virtual-host rule decides.
    """
    from src.config.provider import DEFAULT_VIRTUAL_HOST_PATTERN as from_config
    from src.core.asset_inventory import DEFAULT_VIRTUAL_HOST_PATTERN as from_core

    assert from_config is DEFAULT_VIRTUAL_HOST_PATTERN
    assert from_core is DEFAULT_VIRTUAL_HOST_PATTERN


def test_default_virtual_host_pattern_matches_the_production_convention():
    """Pins the two forms the default is meant to cover, so a retune has to be
    deliberate rather than a side effect of editing the regex."""
    rx = re.compile(DEFAULT_VIRTUAL_HOST_PATTERN, re.IGNORECASE)

    assert rx.search("shafvw01234.corp.local")   # "vw" + digits, embedded
    assert rx.search("SHAFVD9.corp.local")       # case-insensitive
    assert rx.search("host.vw.corp")             # older dot-bounded label
    assert not rx.search("webserver01.corp.local")
