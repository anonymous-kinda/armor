#!/usr/bin/env python3
"""
Prove the workflow documents still describe the code.

    python tools/check_workflow.py            # 0 = in step, 1 = drifted, 2 = could not run
    python tools/check_workflow.py --verbose  # also list what matched

docs/workflow.md and docs/workflow_exec.md are a second description of the
pipeline, and this repository's position on second descriptions is stated at the
top of utils/README.md: one that can drift silently is worse than not having it,
because it keeps reading as authoritative after it stops being true. The
verification tooling in utils/ takes that position about the RULES; this takes
it about the PICTURES.

What it does NOT do is re-render or re-derive anything. It extracts the strings
the code actually uses - the phase labels the pipeline logs, the stage tags the
engine stamps on its decisions, the exemption and suppression constants, the
snapshot bucket names, the region and security-group counts - and checks each
one against the prose. Both directions, which is the point:

  * code -> docs   catches a phase or a rule added without the diagram
  * docs -> code   catches a diagram naming something that no longer exists

The second direction is the one that matters most and the one a human reviewer
never does, because a plausible-looking name in a diagram is invisible until
somebody acts on it.

Deliberately string-based rather than importing src/: it is checking that the
words in the documents match the words in the source, and importing the engine
to ask it for its own constants would make half of these checks tautological.
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Sequence, Set

ROOT = Path(__file__).resolve().parents[1]

TECH_DOC = ROOT / "docs" / "workflow.md"
EXEC_DOC = ROOT / "docs" / "workflow_exec.md"
# README.md and docs/operations.md are not workflow documents, but they name the
# same settings keys and README carries the front-door diagram - so they are
# covered by the checks that are opt-in by mention (a doc is free not to name a
# key) rather than by the phase/stage/bucket checks, which are specific to the
# workflow documents' vocabulary.
README_DOC = ROOT / "README.md"
OPS_DOC = ROOT / "docs" / "operations.md"

PIPELINE = ROOT / "src" / "core" / "pipeline.py"
ENGINE = ROOT / "src" / "core" / "eligibility_engine.py"
SNAPSHOT = ROOT / "src" / "core" / "snapshot_manager.py"
SETTINGS = ROOT / "src" / "config" / "settings.toml"
COMMON = ROOT / "utils" / "_common.py"


# ---------------------------------------------------------------------------
# reporting


@dataclass
class Report:
    failures: List[str] = field(default_factory=list)
    matched: List[str] = field(default_factory=list)
    checks_run: int = 0

    def check(self, label: str, ok: bool, detail: str = "") -> None:
        self.checks_run += 1
        if ok:
            self.matched.append(label)
        else:
            self.failures.append(f"{label}\n      {detail}" if detail else label)


def _read(path: Path) -> str:
    if not path.exists():
        print(f"error: {path.relative_to(ROOT)} not found", file=sys.stderr)
        raise SystemExit(2)
    return path.read_text(encoding="utf-8")


def _strip_html_comments(text: str) -> str:
    """The docs carry an HTML comment block of maintenance instructions, which
    legitimately names strings the prose does not. Excluding it keeps the
    docs->code direction honest about what the document actually CLAIMS."""
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def _flatten(text: str) -> str:
    """Collapse the document to one long line for substring matching.

    Prose wraps. "four Active Directory security groups" written across a line
    break - with a "> " or "- " marker leading the second line - is the same
    claim, and a checker that says otherwise fires on every reflowed paragraph.
    False failures on a correct document are precisely what gets a check
    switched off, so the matching has to survive ordinary editing.
    """
    text = re.sub(r"\n\s*(?:[>*-]|\d+\.)\s+", "\n", text)   # line-lead markers
    return re.sub(r"\s+", " ", text)


# ---------------------------------------------------------------------------
# the checks


def check_phases(report: Report, tech: str) -> None:
    """Phase labels. The pipeline logs these verbatim through phase(), so they
    are also what a reader greps the JSONL logs for - a diagram naming a phase
    by a different word sends them looking for a string that is not there."""
    code_phases = re.findall(r'phase\("(Phase \d+: [^"]+)"\)', _read(PIPELINE))
    doc_phases = set(re.findall(r"Phase \d+: [A-Z][A-Za-z &]*", tech))

    if not code_phases:
        report.check("phase labels found in pipeline.py", False,
                     "no phase(\"Phase N: ...\") calls matched - has phase() been renamed?")
        return

    for label in code_phases:
        report.check(f'phase "{label}" is in the technical doc', label in tech,
                     f"pipeline.py logs it; docs/workflow.md never names it")

    known = set(code_phases)
    for label in sorted(doc_phases):
        # Tolerate the doc trimming a trailing word off in prose ("Phase 6" on
        # its own is fine); only flag a full "Phase N: Name" that does not exist.
        if ":" in label and label not in known:
            report.check(f'doc phase "{label}" exists in the code', False,
                         f"docs/workflow.md names it; pipeline.py has no such phase()")


def check_stage_tags(report: Report, tech: str) -> None:
    """The V1/A3/X1-style tags. These are stamped into the structured log
    records as exemption_stage, which is how a decision is traced in Elastic -
    so the doc's tag must be the log's tag."""
    engine = _read(ENGINE)
    code_tags = set(re.findall(r'exemption_stage"\s*:\s*"([A-Z0-9]+)"', engine))

    if not code_tags:
        report.check("stage tags found in eligibility_engine.py", False,
                     "no exemption_stage=... fields matched - has the log field been renamed?")
        return

    for tag in sorted(code_tags):
        # Bare "V1" would match too loosely; require the bolded form the doc uses.
        present = f"<b>{tag}</b>" in tech or f"`{tag}`" in tech or f"**{tag}**" in tech
        report.check(f"stage {tag} appears in the technical doc", present,
                     "the engine stamps this stage on decisions; the doc never names it")

    doc_tags = set(re.findall(r"<b>([AVX]\d|GUARD)</b>", tech))
    for tag in sorted(doc_tags - code_tags):
        report.check(f"doc stage {tag} exists in the engine", False,
                     "docs/workflow.md names this stage; no decision is stamped with it")


def check_constants(report: Report, tech: str) -> None:
    """Exemption categories, suppression reasons and pre-quarantine reasons.
    These are the user-visible strings that land in the state file and the
    export, so a doc using different wording sends a reviewer looking for a
    value that never appears in the artifact."""
    engine = _read(ENGINE)
    wanted: Dict[str, str] = {}
    for name, value in re.findall(
        r'^\s*(EXEMPTION_[A-Z_]+|SUPPRESSION_[A-Z_]+|PRE_Q_[A-Z_]+)\s*=\s*"([^"]+)"',
        engine, re.M,
    ):
        wanted[name] = value

    if not wanted:
        report.check("constants found in eligibility_engine.py", False,
                     "no EXEMPTION_/SUPPRESSION_/PRE_Q_ constants matched")
        return

    for name, value in sorted(wanted.items()):
        report.check(f'{name} = "{value}" appears in the technical doc', value in tech,
                     "the engine writes this string into the state file and export; "
                     "the doc never shows it")


def check_buckets(report: Report, tech: str, execd: str) -> None:
    """Snapshot bucket names. Both documents describe the routing; the
    executive one describes it in words, so only the technical one is required
    to use the literal keys."""
    snap = _read(SNAPSHOT)
    block = re.search(r'"status"\s*:\s*\{(.*?)\}', snap, re.S)
    if not block:
        report.check("snapshot buckets found in snapshot_manager.py", False,
                     'could not locate the "status" literal')
        return
    buckets = re.findall(r'"([a-z_]+)"\s*:\s*\[\]', block.group(1))
    report.check("three snapshot buckets", len(buckets) == 3,
                 f"expected 3, found {len(buckets)}: {buckets}")
    for b in buckets:
        report.check(f"bucket `{b}` appears in the technical doc", b in tech,
                     "snapshot_manager routes records into it; the doc never names it")


def check_counts(report: Report, execd: str) -> None:
    """Numbers the executive document states in words.

    These are exactly the claims that rot without anyone noticing: nothing in a
    sentence like "four regions" breaks when a fifth is configured, and an
    executive reading a stale count has no way to tell."""
    words = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six",
             7: "seven", 8: "eight", 9: "nine", 10: "ten"}

    regions = re.search(r"REGIONS\s*=\s*\(([^)]*)\)", _read(COMMON))
    if regions:
        n = len([r for r in regions.group(1).split(",") if r.strip()])
        claim = f"{words.get(n, n)} region"
        report.check(f'executive doc says "{claim}s" ({n} configured)',
                     claim in execd.lower(),
                     f"utils/_common.py configures {n} regions; the doc's wording disagrees")

    settings = _read(SETTINGS)
    first = re.search(r"\[regions\.[A-Z]+\.security_groups\](.*?)(?=\n\[|\Z)", settings, re.S)
    if first:
        keys = re.findall(r"^\s*([a-z_]+)\s*=", first.group(1), re.M)
        n = len(keys)
        claim = f"{words.get(n, n)} Active Directory security group"
        report.check(f'executive doc says "{claim}s" ({n} per region)',
                     claim.lower() in execd.lower(),
                     f"settings.toml defines {n} groups per region ({keys}); "
                     "the doc's wording disagrees")


def check_config_keys(report: Report, *docs: str) -> None:
    """Settings keys the documents name by their literal spelling. A renamed
    key leaves the prose pointing at something an operator cannot find."""
    settings = _read(SETTINGS)
    for key in ("plugins_never_q", "max_sys_q_overrides", "approve_pending",
                "max_systems_per_plugin", "squire_export_dir"):
        named_in = [i for i, d in enumerate(docs) if key in d]
        if not named_in:
            continue        # the docs are free not to mention a key
        report.check(f"settings key `{key}` still exists",
                     re.search(rf"^\s*{key}\s*=", settings, re.M) is not None,
                     f"a workflow doc names it; settings.toml has no such key")


def check_mermaid(report: Report, docs: Sequence[tuple]) -> None:
    """Structural sanity on the diagrams themselves: fences balanced, and every
    subgraph closed. A broken fence renders as a wall of source, which is the
    most common way one of these files silently stops being a diagram."""
    for name, text in docs:
        fences = re.findall(r"^```(\w*)\s*$", text, re.M)
        report.check(f"{name}: code fences balanced", len(fences) % 2 == 0,
                     f"{len(fences)} fence markers - an unclosed ``` swallows the rest of the file")

        blocks = re.findall(r"^```mermaid\s*$(.*?)^```\s*$", text, re.M | re.S)
        report.check(f"{name}: has at least one mermaid diagram", bool(blocks),
                     "no ```mermaid blocks found")
        for i, block in enumerate(blocks, 1):
            opens = len(re.findall(r"^\s*subgraph\b", block, re.M))
            ends = len(re.findall(r"^\s*end\s*$", block, re.M))
            report.check(f"{name}: diagram {i} subgraphs closed", opens <= ends,
                         f"{opens} subgraph(s), {ends} end(s)")


# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--verbose", "-v", action="store_true",
                   help="also list the checks that passed")
    args = p.parse_args(argv)

    tech_raw, exec_raw = _read(TECH_DOC), _read(EXEC_DOC)
    readme_raw, ops_raw = _read(README_DOC), _read(OPS_DOC)
    tech = _flatten(_strip_html_comments(tech_raw))
    execd = _flatten(_strip_html_comments(exec_raw))
    readme = _flatten(_strip_html_comments(readme_raw))
    ops = _flatten(_strip_html_comments(ops_raw))

    report = Report()
    check_phases(report, tech)
    check_stage_tags(report, tech)
    check_constants(report, tech)
    check_buckets(report, tech, execd)
    check_counts(report, execd)
    check_config_keys(report, tech, execd, readme, ops)
    check_mermaid(report, [("workflow.md", tech_raw), ("workflow_exec.md", exec_raw),
                           ("README.md", readme_raw)])

    print(f"ARMOR-III workflow documents vs. the code — {report.checks_run} checks\n")
    if args.verbose:
        for label in report.matched:
            print(f"  ok    {label}")
        print()

    if report.failures:
        print(f"  {len(report.failures)} DRIFTED:\n")
        for f in report.failures:
            print(f"    x  {f}")
        print("\nThe documents no longer describe the code. Fix whichever side is\n"
              "wrong - usually the document - and re-run.")
        return 1

    print(f"  all {report.checks_run} in step. The diagrams describe the code as written.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
