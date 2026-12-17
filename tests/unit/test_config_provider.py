import re

import pytest

from src.config.provider import (
    ConfigProvider,
    SystemConfig,
    QuarantineConfig,
    DEFAULT_VIRTUAL_HOST_PATTERN,
)

def test_config_defaults():
    """Test that ConfigProvider initializes with correct defaults"""
    provider = ConfigProvider()
    
    assert isinstance(provider.system, SystemConfig)
    assert isinstance(provider.quarantine, QuarantineConfig)
    
    # Check specific defaults
    assert provider.system.log_level == "INFO"
    assert provider.system.display_utc_offset_hours == 0
    assert provider.quarantine.max_systems_per_plugin == 300
    assert provider.quarantine.min_system_age == 3

def test_config_lists_empty_by_default():
    """Test that list getters return empty lists by default"""
    provider = ConfigProvider()
    
    assert provider.get_plugin_exemptions() == []
    assert provider.get_vip_groups() == []
    assert provider.get_approved_vip_types() == []


# ---------------------------------------------------------------------------
# [quarantine].virtual_host_pattern
#
# Moved out of AssetInventory so the hostname convention that identifies
# virtual machines can be retuned without a code change. The default is
# unanchored and can false-positive (e.g. "srvd01" matches on "vd0"), which is
# precisely why it needed to become configurable.
# ---------------------------------------------------------------------------

def test_virtual_host_pattern_loaded_and_compiled():
    provider = ConfigProvider()
    pattern = provider.get_virtual_host_pattern()

    # The shipped settings.toml value must stay behaviourally identical to the
    # constant it replaced - this refactor changed configuration, not matching.
    assert provider.quarantine.virtual_host_pattern == DEFAULT_VIRTUAL_HOST_PATTERN
    assert pattern.search("shafvw01234.corp.local")
    assert pattern.search("host.vw.corp")
    assert pattern.search("SHAFVW01234.CORP.LOCAL")  # case-insensitive
    assert not pattern.search("servward01.corp.local")


def test_invalid_virtual_host_pattern_raises(tmp_path):
    """An uncompilable pattern must fail the run at load, not silently disable
    virtual-host detection - that failure mode is invisible: every cloned VM
    would simply re-collapse onto its shared master-image UUID, which looks
    exactly like a legitimately smaller inventory."""
    settings = tmp_path / "settings.toml"
    settings.write_text("[quarantine]\nvirtual_host_pattern = '(unclosed'\n")

    with pytest.raises(re.error):
        ConfigProvider(config_path=settings, base_path=tmp_path)


def test_virtual_host_pattern_falls_back_when_absent(tmp_path):
    settings = tmp_path / "settings.toml"
    settings.write_text("[quarantine]\nmax_systems_per_plugin = 10\n")

    provider = ConfigProvider(config_path=settings, base_path=tmp_path)

    assert provider.quarantine.virtual_host_pattern == DEFAULT_VIRTUAL_HOST_PATTERN
    assert provider.get_virtual_host_pattern().search("shafvw01234.corp.local")


def test_virtual_host_pattern_usable_when_settings_file_missing(tmp_path):
    """load() returns early when settings.toml is absent, so the compiled
    pattern has to be established in __init__ rather than left None."""
    provider = ConfigProvider(config_path=tmp_path / "nope.toml", base_path=tmp_path)

    assert provider.get_virtual_host_pattern().search("shafvw01234.corp.local")


# ---------------------------------------------------------------------------
# [paths].squire_export_dir -> get_squire_export_path. The directory is ours to
# configure; the filename belongs to the consumer (see core/squire_export.py).
# ---------------------------------------------------------------------------

def test_squire_filename_matches_what_squire_looks_for(tmp_path):
    """SQUIRE builds this name itself as f"{region}_SQUIRE_Data.json" and never
    globs - a file under any other name is not found, and it logs a miss and
    scans nothing rather than failing, so this cannot be caught downstream."""
    settings = tmp_path / "settings.toml"
    settings.write_text("[paths]\nsquire_export_dir = 'out'\n")

    provider = ConfigProvider(config_path=settings, base_path=tmp_path)

    assert provider.get_squire_export_path("CON").name == "CON_SQUIRE_Data.json"
    assert provider.get_squire_export_path("EUR").name == "EUR_SQUIRE_Data.json"


def test_squire_relative_dir_resolves_against_install_root(tmp_path):
    settings = tmp_path / "settings.toml"
    settings.write_text("[paths]\nsquire_export_dir = 'squire/input'\n")

    provider = ConfigProvider(config_path=settings, base_path=tmp_path)

    assert provider.get_squire_export_path("CON") == tmp_path / "squire" / "input" / "CON_SQUIRE_Data.json"


def test_squire_dir_falls_back_to_data_when_unset(tmp_path):
    settings = tmp_path / "settings.toml"
    settings.write_text("[quarantine]\nmax_systems_per_plugin = 10\n")

    provider = ConfigProvider(config_path=settings, base_path=tmp_path)

    assert provider.get_squire_export_path("CON") == tmp_path / "data" / "squire" / "CON_SQUIRE_Data.json"


def test_squire_dir_is_not_created_at_construction(tmp_path):
    """data/ and logs/ are mkdir'd in __init__; this one must not be. It
    normally points at a remote share, and every ConfigProvider construction -
    including the credential CLI and the offline utils/ tooling - would then
    have to reach it."""
    settings = tmp_path / "settings.toml"
    settings.write_text("[paths]\nsquire_export_dir = 'share'\n")

    ConfigProvider(config_path=settings, base_path=tmp_path)

    assert not (tmp_path / "share").exists()


@pytest.mark.parametrize(
    "configured, expected_parent",
    [
        (r"'\\fileserver\squire\input'", r"\\fileserver\squire\input"),
        (r"'D:\squire\input'", r"D:\squire\input"),
    ],
)
def test_squire_windows_destinations_are_never_joined_to_base_path(
    tmp_path, configured, expected_parent
):
    """Path.is_absolute() answers for the platform running the code. This
    system is Windows-only in production but tested on Linux, where a UNC or
    drive-letter path reads as RELATIVE and would be silently appended to the
    install root - so the destination would mean two different things in a test
    and in production."""
    settings = tmp_path / "settings.toml"
    settings.write_text(f"[paths]\nsquire_export_dir = {configured}\n")

    provider = ConfigProvider(config_path=settings, base_path=tmp_path)
    path = provider.get_squire_export_path("CON")

    assert str(path.parent) == expected_parent
    assert tmp_path.as_posix() not in path.as_posix()


# ---------------------------------------------------------------------------
# [regions.<R>].domain_controllers
#
# The list is spliced into ADsPaths (LDAP://<dc>/<dn>), so a malformed entry
# must fail the run at load rather than silently bind somewhere unintended.
# ---------------------------------------------------------------------------

def _provider_with_region_toml(tmp_path, body: str) -> ConfigProvider:
    settings = tmp_path / "settings.toml"
    settings.write_text(body)
    return ConfigProvider(config_path=settings, base_path=tmp_path)


def test_domain_controllers_returned_in_order(tmp_path):
    provider = _provider_with_region_toml(
        tmp_path,
        '[regions.CON]\n'
        'repository_id = "2"\n'
        'domain_controllers = ["dc02.corp.local", "dc01.corp.local"]\n',
    )

    assert provider.get_domain_controllers("CON") == ["dc02.corp.local", "dc01.corp.local"]


def test_domain_controllers_absent_is_empty(tmp_path):
    provider = _provider_with_region_toml(tmp_path, '[regions.CON]\nrepository_id = "2"\n')

    assert provider.get_domain_controllers("CON") == []
    # A region with no section at all, and one that was never configured.
    assert provider.get_domain_controllers("EUR") == []
    assert provider.get_domain_controllers("NOPE") == []


def test_domain_controllers_unloaded_provider_is_empty(tmp_path):
    """A missing settings.toml makes load() return early; the accessor must
    still answer rather than raise."""
    provider = ConfigProvider(config_path=tmp_path / "missing.toml", base_path=tmp_path)

    assert provider.get_domain_controllers("CON") == []


def test_domain_controllers_accessor_returns_a_copy(tmp_path):
    provider = _provider_with_region_toml(
        tmp_path, '[regions.CON]\ndomain_controllers = ["dc01.corp.local"]\n'
    )

    provider.get_domain_controllers("CON").append("evil.example.com")

    assert provider.get_domain_controllers("CON") == ["dc01.corp.local"]


def test_domain_controllers_strips_whitespace(tmp_path):
    provider = _provider_with_region_toml(
        tmp_path, '[regions.CON]\ndomain_controllers = ["  dc01.corp.local ", "dc02"]\n'
    )

    assert provider.get_domain_controllers("CON") == ["dc01.corp.local", "dc02"]


@pytest.mark.parametrize(
    "toml_value",
    [
        '"dc01"',  # a string, not a list
        "[1]",
        '[""]',
        '["   "]',
        '["LDAP://dc01"]',
        '["dc01/x"]',
        '["dc01:389"]',
        '["dc 01"]',
    ],
)
def test_domain_controllers_rejects_bad_values_by_raising(tmp_path, toml_value):
    """A bad value is spliced into every ADsPath of the run. Falling back to
    'no DCs' would silently re-enable serverless binding, so it raises."""
    with pytest.raises(ValueError, match="CON"):
        _provider_with_region_toml(
            tmp_path, f"[regions.CON]\ndomain_controllers = {toml_value}\n"
        )

def _provider_with_repository_id(tmp_path, value_literal):
    settings = tmp_path / "settings.toml"
    settings.write_text(f'[regions.CON]\nrepository_id = {value_literal}\n', encoding="utf-8")
    return ConfigProvider(config_path=settings)


@pytest.mark.parametrize("literal, expected", [
    ('"2"', ["2"]),
    ('"2, 9"', ["2", "9"]),
    ('"2,9"', ["2", "9"]),
    ('"02, 9"', ["2", "9"]),
    ('2', ["2"]),
])
def test_repository_ids_accept_one_or_several(tmp_path, literal, expected):
    assert _provider_with_repository_id(tmp_path, literal).get_repository_ids("CON") == expected


@pytest.mark.parametrize("literal", ['""', '"2,,9"', '"2, x"', '"2, 2"', 'true', '[2, 9]'])
def test_malformed_repository_id_raises_for_the_region_run(tmp_path, literal):
    provider = _provider_with_repository_id(tmp_path, literal)
    with pytest.raises(ValueError):
        provider.get_repository_ids("CON")


def test_repository_ids_missing_region_raises(tmp_path):
    with pytest.raises(ValueError):
        _provider_with_repository_id(tmp_path, '"2"').get_repository_ids("EUR")
