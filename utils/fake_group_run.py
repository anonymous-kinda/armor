#!/usr/bin/env python3
"""
Test run of the real pipeline against FAKE security groups, on a sandbox copy.

The run does real AD adds and removes, so the only thing standing between it and
the live groups is which group names the settings carry. This tool makes that
impossible to get wrong by accident:

    python utils/fake_group_run.py build --region CON --fake-groups FILE --sandbox DIR --source INSTALL
    python utils/fake_group_run.py check --region CON --fake-groups FILE --sandbox DIR --source INSTALL
    python utils/fake_group_run.py run   --region CON --fake-groups FILE --sandbox DIR --source INSTALL
    python utils/fake_group_run.py allowed FILE --source PRODUCTION_INSTALL   # for seed_fake_groups.ps1

build  copies the install (src/, data/, enc/, .env) into DIR, rewrites that copy's
       settings.toml so the region's four groups are the fake ones and the SQUIRE
       export goes to DIR/squire, and never touches the source install.
check  the pre-flight alone. Exit 3 and a list of problems, or 0.
run    pre-flight, then a read-only AD check, then `python DIR/src/main.py --region R`
       with DIR as the working directory (so data/, logs/ and enc/ are the copies).
       The AD check runs the sandbox's own AD code and refuses when a fake group is
       not exactly one AD group, is a member of any other group, or cannot be
       checked. Neither step is optional: a failure means main.py is never started.

FILE is typed in on the machine where the run happens and is NEVER committed. It
holds the fake group names (see docs/fake_group_test_run.md), and is also the
allow-list the pre-flight checks the sandbox settings against:

    [groups]
    workstation       = "..."
    server            = "..."
    pre_q_workstation = "..."
    pre_q_server      = "..."

    # optional, top level (not under [groups]):
    # extra_allowed = ["..."]
    

No group name appears in this file or in the repository.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import List, Optional, Set

GROUP_KEYS = ("workstation", "server", "pre_q_workstation", "pre_q_server")
COPY_DIRS = ("src", "data", "enc")
COPY_FILES = (".env",)
SETTINGS_REL = Path("src") / "config" / "settings.toml"
EXIT_PREFLIGHT = 3
AD_CHECK_TIMEOUT_SECONDS = 600


_LDAP_SPECIAL = re.compile(r"[*()\\\x00/<>]")


class PreflightError(Exception):
    pass


def _norm(name: str) -> str:
    return str(name).strip().lower()


def load_fake_list(path: Path) -> dict:
    """The typed-in file -> {'groups': {key: name}, 'allowed': set of normalised names}."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8-sig"))
    groups = data.get("groups", {})
    if not isinstance(groups, dict) or not groups:
        raise PreflightError(f"{path}: no [groups] table - the fake list is empty")
    unknown = sorted(set(groups) - set(GROUP_KEYS))
    if unknown:
        raise PreflightError(f"{path}: unknown key(s) under [groups]: {unknown} (extra_allowed is a top-level key)")
    for k in GROUP_KEYS:
        v = groups.get(k)
        if not isinstance(v, str) or not v.strip():
            raise PreflightError(f"{path}: [groups].{k} is missing or blank")
    extra = data.get("extra_allowed", [])
    if not isinstance(extra, list) or not all(isinstance(x, str) for x in extra):
        raise PreflightError(f"{path}: extra_allowed must be a list of text")
    for name in list(groups.values()) + list(extra):
        if _LDAP_SPECIAL.search(name) or name != name.strip():
            raise PreflightError(f"{path}: a group name contains an LDAP special character or edge whitespace; refusing")
    allowed = {_norm(v) for v in groups.values()} | {_norm(x) for x in extra if x.strip()}
    return {"groups": {k: groups[k] for k in GROUP_KEYS}, "allowed": allowed}


def _settings(root: Path) -> dict:
    return tomllib.loads((root / SETTINGS_REL).read_text(encoding="utf-8-sig"))


def _region_groups(settings: dict, region: str) -> dict:
    return settings.get("regions", {}).get(region, {}).get("security_groups", {}) or {}


def _is_placeholder(name: str) -> bool:
    return bool(re.search(r"<[^>]*>", name))


def _all_region_groups(settings: dict) -> Set[str]:
    out: Set[str] = set()
    for body in settings.get("regions", {}).values():
        if isinstance(body, dict):
            out |= {_norm(v) for v in (body.get("security_groups") or {}).values() if isinstance(v, str)}
    return out


def _squire_inside(value: str, sandbox: Path) -> bool:
    if not value or value.startswith("\\\\") or value.startswith("//"):
        return False
    if len(value) > 1 and value[1] == ":" and not Path(value).is_absolute():
        return False  # drive letter checked on a non-Windows host: cannot be proven inside
    p = Path(value)
    p = p if p.is_absolute() else sandbox / p
    try:
        return p.resolve().is_relative_to(sandbox.resolve())
    except OSError:
        return False


def preflight(sandbox: Path, region: str, fake_file: Path, source: Optional[Path] = None) -> List[str]:
    """Every reason this sandbox must not be run. Empty list = safe to start."""
    sandbox = Path(sandbox)
    problems: List[str] = []
    try:
        fake = load_fake_list(fake_file)
    except (PreflightError, OSError, tomllib.TOMLDecodeError) as e:
        return [f"fake list unusable: {e}"]
    try:
        settings = _settings(sandbox)
    except (OSError, tomllib.TOMLDecodeError) as e:
        return [f"sandbox settings unreadable: {e}"]

    cfg = _region_groups(settings, region)
    for key in GROUP_KEYS:
        name = cfg.get(key)
        if not isinstance(name, str) or not name.strip():
            problems.append(f"{region}.{key}: no group configured (refusing a partial setup)")
        elif _norm(name) not in fake["allowed"]:
            problems.append(f"{region}.{key}: group is not on the fake list - refusing")
    if source is not None:
        try:
            prod = _all_region_groups(_settings(Path(source)))
        except (OSError, tomllib.TOMLDecodeError) as e:
            problems.append(f"source settings unreadable, cannot prove the groups differ from production: {e}")
            prod = set()
        try:
            src_cfg = _region_groups(_settings(Path(source)), region)
        except (OSError, tomllib.TOMLDecodeError):
            src_cfg = {}
        real = {n for n in src_cfg.values() if isinstance(n, str) and n.strip() and not _is_placeholder(n)}
        if not real:
            problems.append("source settings hold no real group names for this region (empty or placeholders) - point --source at the production install, or the overlap check proves nothing")
        for key, name in cfg.items():
            if isinstance(name, str) and _norm(name) in prod:
                problems.append(f"{region}.{key}: group is a production group in the source settings - refusing")
        if Path(source).resolve() == sandbox.resolve():
            problems.append("sandbox is the source install - refusing")
    squire = str(settings.get("paths", {}).get("squire_export_dir", "") or "").strip()
    if not _squire_inside(squire, sandbox):
        problems.append("paths.squire_export_dir is not inside the sandbox (live SQUIRE would read it) - refusing")
    for other, body in settings.get("regions", {}).items():
        if other != region and isinstance(body, dict) and any(
            isinstance(v, str) and v.strip() for v in (body.get("security_groups") or {}).values()
        ):
            problems.append(f"region {other} still has security groups configured in the sandbox - a region switch would reach live groups")
    if settings.get("authorization", {}).get(region, {}).get("approve_pending") not in (None, False):
        problems.append("authorization.%s.approve_pending is true in the sandbox - a bulk approval would run; set it false in the sandbox copy" % region)
    if not (sandbox / "src" / "main.py").exists():
        problems.append("sandbox has no src/main.py")
    return problems


def _rewrite_groups_and_squire(text: str, region: str, groups: dict, squire_dir: str) -> str:
    out, section = [], ""
    seen_squire = False
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s.strip("[]").strip()
        key = s.split("=", 1)[0].strip() if "=" in s and not s.startswith("#") else ""
        nl = "\r\n" if line.endswith("\r\n") else "\n"
        if section == f"regions.{region}.security_groups" and key in groups:
            line = f'{key} = "{groups[key]}"{nl}'
        elif re.fullmatch(r"regions\.[A-Za-z0-9_]+\.security_groups", section) and key in GROUP_KEYS:
            line = f'{key} = ""{nl}'
        elif section == "paths" and key == "squire_export_dir":
            line = f"squire_export_dir = '{squire_dir}'{nl}"
            seen_squire = True
        out.append(line)
    result = "".join(out)
    if not seen_squire:
        if re.search(r"^\s*\[paths\]", result, re.M):
            result = re.sub(r"^(\s*\[paths\][^\r\n]*\r?\n)", lambda m: m.group(1) + f"squire_export_dir = '{squire_dir}'\n", result, count=1, flags=re.M)
        else:
            result = f"[paths]\nsquire_export_dir = '{squire_dir}'\n\n" + result
    return result


def build_sandbox(source: Path, sandbox: Path, region: str, fake_file: Path) -> Path:
    raw = str(sandbox)
    source, sandbox = Path(source), Path(sandbox)
    # Refused here, before anything is created or copied. The squire_export_dir
    # written below is a TOML literal string ('...'), which cannot hold a quote,
    # and preflight refuses a UNC squire dir as outside the sandbox - so either
    # path used to fail only after the install had been copied into it.
    if raw.startswith(("\\\\", "//")) or str(sandbox.resolve()).startswith(("\\\\", "//")):
        raise PreflightError("sandbox must be on a local path, not a UNC path - refusing")
    if "'" in raw or "'" in str(sandbox.resolve()):
        raise PreflightError("sandbox path must not contain ' (it is written into settings.toml as a literal string) - refusing")
    if source.resolve() == sandbox.resolve() or sandbox.resolve().is_relative_to(source.resolve()):
        raise PreflightError("sandbox must be a separate directory outside the install")
    if sandbox.exists():
        raise PreflightError(f"{sandbox} already exists - choose a new directory (or delete the old one)")
    fake = load_fake_list(fake_file)
    prod = _all_region_groups(_settings(source))
    overlap = sorted(n for n in fake["allowed"] if n in prod)
    if overlap:
        raise PreflightError("the fake list names a group the production settings also use - refusing")
    sandbox.mkdir(parents=True)
    for d in COPY_DIRS:
        if (source / d).exists():
            shutil.copytree(source / d, sandbox / d, ignore=shutil.ignore_patterns("__pycache__"))
    for f in COPY_FILES:
        if (source / f).exists():
            shutil.copy2(source / f, sandbox / f)
    for d in ("logs", "squire"):
        (sandbox / d).mkdir(exist_ok=True)
    target = sandbox / SETTINGS_REL
    text = target.read_text(encoding="utf-8-sig")
    new = _rewrite_groups_and_squire(text, region, fake["groups"], str((sandbox / "squire").resolve()))
    target.write_bytes(new.encode("utf-8"))  # BOM-less, as tomllib and the GUI require
    return sandbox


def _clean_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE")}
    env["PYTHONNOUSERSITE"] = "1"
    return env


_PROBE = (
    "import sys,pathlib;r=sys.argv[1];sys.path.append(r);"
    "import src.config.provider as m;from src.config.provider import ConfigProvider as C;import importlib.util as u;"
    "assert all(pathlib.Path(u.find_spec(n).origin).resolve().is_relative_to(pathlib.Path(r).resolve()) for n in ('src.core.pipeline','src.services.ad_service')),'module outside sandbox';"
    "c=C();print(pathlib.Path(m.__file__).resolve());print(pathlib.Path(c.settings_path).resolve())"
)


def probe_import(sandbox: Path) -> List[str]:
    """Ask the interpreter run() will use which provider.py and settings.toml main.py would load."""
    sandbox = Path(sandbox).resolve()
    r = subprocess.run([sys.executable, "-I", "-c", _PROBE, str(sandbox)], cwd=str(sandbox),
                       env=_clean_env(), capture_output=True, text=True)
    lines = r.stdout.split("\n")
    if r.returncode != 0 or len([x for x in lines if x]) < 2:
        return [f"import probe failed (cannot prove the sandbox code and settings are the ones loaded): {r.stderr.strip()[-300:]}"]
    return [f"{what} resolves outside the sandbox: {p}" for what, p in zip(("provider.py", "settings.toml"), lines[:2])
            if not Path(p).resolve().is_relative_to(sandbox)]


# Read-only searches, nothing else: each fake group by name, then the groups that
# list it as a member. The second search is the cross-check on memberOf, because
# execute_query records a field it could not read as None, which would look like
# "member of nothing". Run like _PROBE, so the AD code, settings and domain
# controller pin are the sandbox's own.
_AD_PROBE = (
    "import sys,json;r=sys.argv[1];sys.path.append(r);"
    "from src.config.provider import ConfigProvider as C;from src.services.ad_service import ADService as A;"
    "from src.services.ldap_query_executor import escape_filter_value as e;"
    "x=A(config_provider=C(),region=sys.argv[2])._executor;out={}\n"
    "for n in sys.argv[3:]:\n"
    " v=e(n);rows=x.execute_query(f'(&(objectClass=group)(|(name={v})(sAMAccountName={v})))',['distinguishedName','memberOf'])\n"
    " out[n]=[{'distinguishedName':w.get('distinguishedName'),'memberOf':w.get('memberOf')} for w in rows]\n"
    " if len(rows)==1 and rows[0].get('distinguishedName'):\n"
    "  d=e(str(rows[0]['distinguishedName']));"
    "out[n][0]['parents']=[w.get('distinguishedName') for w in x.execute_query(f'(&(objectClass=group)(member={d}))',['distinguishedName'])]\n"
    "print(json.dumps(out,default=list))"
)


def _as_list(value) -> List[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def ad_group_problems(results: dict, names: List[str]) -> List[str]:
    """Each fake group must be exactly one AD group, and a member of no other group.

    A fake group nested in a real one would give the run's writes real effect.
    """
    problems = []
    for n in names:
        rows = results.get(n) if isinstance(results, dict) else None
        if not isinstance(rows, list):
            problems.append(f"{n}: AD gave no answer for this group (cannot check it is not nested)")
        elif len(rows) != 1:
            problems.append(f"{n}: AD has {len(rows)} groups with this name; exactly one is required")
        elif not isinstance(rows[0], dict) or not rows[0].get("distinguishedName"):
            problems.append(f"{n}: AD returned the group without a distinguishedName (cannot check it)")
        elif _as_list(rows[0].get("memberOf")):
            problems.append(f"{n}: is a member of {len(_as_list(rows[0]['memberOf']))} other group(s); "
                            "a nested fake group would give the run's writes real effect")
        elif not isinstance(rows[0].get("parents"), list):
            problems.append(f"{n}: AD gave no answer to the search for groups holding it (cannot check it is not nested)")
        elif rows[0]["parents"]:
            problems.append(f"{n}: {len(rows[0]['parents'])} other group(s) list it as a member; "
                            "a nested fake group would give the run's writes real effect")
    return problems


def check_groups_in_ad(sandbox: Path, region: str, names: List[str]) -> List[str]:
    """Ask AD, through the sandbox's own code, whether each fake group is safe. Any failure refuses."""
    import json
    sandbox = Path(sandbox).resolve()
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _AD_PROBE, str(sandbox), region, *names], cwd=str(sandbox),
                           env=_clean_env(), capture_output=True, text=True, timeout=AD_CHECK_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"AD check did not finish, so it cannot check the fake groups are not nested: {e}"]
    if r.returncode != 0:
        return [f"AD check failed, so it cannot check the fake groups are not nested: {r.stderr.strip()[-300:]}"]
    try:
        results = json.loads(r.stdout)
    except ValueError:
        return ["AD check gave unreadable output, so it cannot check the fake groups are not nested"]
    if not isinstance(results, dict):
        return ["AD check gave unreadable output, so it cannot check the fake groups are not nested"]
    return ad_group_problems(results, names)


def _extras_ok(extra: List[str]) -> bool:
    i = 0
    while i < len(extra):
        if extra[i] == "--debug":
            i += 1
        elif extra[i] == "--mock-data" and i + 1 < len(extra) and not extra[i + 1].startswith("-"):
            i += 2
        else:
            return False
    return True


def run(sandbox: Path, region: str, fake_file: Path, source: Optional[Path], extra: Optional[List[str]] = None) -> int:
    problems = preflight(sandbox, region, fake_file, source)
    if not problems:
        problems = probe_import(sandbox)
    if problems:
        print("PRE-FLIGHT FAILED - main.py was not started:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return EXIT_PREFLIGHT
    extra = [a for i, a in enumerate(extra or []) if not (i == 0 and a == "--")]
    if not _extras_ok(extra):
        print("PRE-FLIGHT FAILED - main.py was not started:\n  - only --debug and --mock-data FILE may be passed through "
              "(anything else, e.g. a second --region, could redirect the run)", file=sys.stderr)
        return EXIT_PREFLIGHT
    names = [v for v in _region_groups(_settings(Path(sandbox)), region).values() if isinstance(v, str)]
    problems = check_groups_in_ad(sandbox, region, names)
    if problems:
        print("PRE-FLIGHT FAILED (AD check) - main.py was not started:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return EXIT_PREFLIGHT
    cmd = [sys.executable, "-I", str(Path(sandbox) / "src" / "main.py"), "--region", region] + extra
    return subprocess.call(cmd, cwd=str(sandbox), env=_clean_env())


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["allowed"]:
        # Used by seed_fake_groups.ps1 so it checks the same typed-in list. Prints JSON.
        import json
        if len(argv) != 4 or argv[2] != "--source":
            print("usage: fake_group_run.py allowed FILE --source PRODUCTION_INSTALL", file=sys.stderr)
            return 2
        try:
            allowed = load_fake_list(Path(argv[1]))["allowed"]
            prod = _all_region_groups(_settings(Path(argv[3])))
            if not prod or any(_is_placeholder(n) for n in prod):
                raise PreflightError("source settings hold no real group names; cannot prove the fake list is disjoint")
            if allowed & prod:
                raise PreflightError("the fake list names a group the production settings also use")
            print(json.dumps(sorted(allowed)))
        except (PreflightError, OSError, tomllib.TOMLDecodeError) as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return EXIT_PREFLIGHT
        return 0
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("build", "check", "run"))
    ap.add_argument("--region", required=True, choices=("CON", "EUR", "PAC", "ENT"))
    ap.add_argument("--fake-groups", required=True, type=Path)
    ap.add_argument("--sandbox", required=True, type=Path)
    ap.add_argument("--source", type=Path, required=True,
                    help="the PRODUCTION install: copied from, and compared against so no fake group is a real one")
    args, rest = ap.parse_known_args(argv)
    try:
        if args.command == "build":
            build_sandbox(args.source, args.sandbox, args.region, args.fake_groups)
            problems = preflight(args.sandbox, args.region, args.fake_groups, args.source)
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return EXIT_PREFLIGHT
            print(f"sandbox ready at {args.sandbox}; pre-flight passed")
            return 0
        if args.command == "check":
            problems = preflight(args.sandbox, args.region, args.fake_groups, args.source)
            print("\n".join(problems) if problems else "pre-flight passed")
            return EXIT_PREFLIGHT if problems else 0
        return run(args.sandbox, args.region, args.fake_groups, args.source, rest)
    except PreflightError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return EXIT_PREFLIGHT


if __name__ == "__main__":
    sys.exit(main())
