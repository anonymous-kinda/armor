# Keeping the workflow documents true

> **Role of this document**: **the tools that check the documentation itself**, and build it into
> other formats. One entry per tool.
>
> It is deliberately not [`../utils/README.md`](../utils/README.md), which covers the tools that
> verify a *pipeline run*. These verify the *documents*.

`utils/` proves a *run* did the right thing. This proves the *documents* still
describe the code, and turns them into the formats different audiences need.

```bash
python tools/check_workflow.py                 # do the docs still match the code?
python tools/build_exec_deck.py --outline      # what would the deck contain?
python tools/build_exec_deck.py                # -> dist/ARMOR-III_Executive.pptx
python tools/build_workflow_page.py            # -> dist/workflow.html
```

## One source, three surfaces

There are exactly two hand-maintained documents. Everything else is generated,
so nothing is ever maintained twice and no output can be the stale copy.

```
docs/workflow.md        ──┬──> read in VS Code (Markdown preview + Mermaid)
  technical altitude      └──> tools/build_workflow_page.py  -> a shareable page

docs/workflow_exec.md   ──┬──> read in VS Code
  decision altitude       ├──> tools/build_exec_deck.py      -> a PowerPoint deck
                          └──> tools/build_workflow_page.py --exec
```

**Edit the markdown. Rebuild. Hand over the output.** If you find yourself
editing a `.pptx` or an `.html` under `dist/`, the change is about to be lost —
`dist/` is gitignored precisely so nobody mistakes a build output for a source.

## Why Mermaid and not draw.io, or PowerPoint, or hand-drawn SVG

The first version of the workflow page was hand-authored SVG. It looked better
than anything here. It also cost a round of coordinate arithmetic every time a
label changed, and a diagram that is expensive to edit stops being edited — at
which point it is a confident-looking picture of how the system used to work.

The question a format has to answer in this repository is not "how good does it
look" but **"can anything tell me when it stopped being true?"**

| | diffable in git | Claude Code can edit it | can be checked against the code | layout upkeep |
|---|---|---|---|---|
| **Mermaid in Markdown** | line by line | yes, it is prose-shaped | yes, `check_workflow.py` | automatic |
| Hand-authored SVG | technically | poorly — coordinates | yes | every edit |
| draw.io `.drawio` | an XML blob | no | no | manual |
| PowerPoint `.pptx` | no | no | no | manual |

draw.io and PowerPoint fail the same way: nothing can tell you the picture has
diverged from the code. That is the failure this repository already argues about
at length in `utils/README.md` — a stale second description that still reads as
authoritative is worse than not having one.

Which is why the deck is **generated** rather than kept. PowerPoint is a fine
delivery format and a terrible source format.

## `check_workflow.py`

Extracts the strings the code actually uses — the phase labels the pipeline
logs, the stage tags the engine stamps on decisions, the exemption and
suppression constants, the snapshot bucket names, the region and security-group
counts — and checks each against the prose, **in both directions**:

- *code → docs* catches a phase or rule added without the diagram.
- *docs → code* catches a diagram naming something that no longer exists. This
  is the direction a human reviewer never checks, because a plausible name in a
  diagram is invisible until somebody acts on it.

It is string-based and imports nothing from `src/` on purpose: it is checking
that the words in the documents match the words in the source, and asking the
engine for its own constants would make half the checks tautological.

Matching is whitespace-insensitive, so reflowing a paragraph never fails a
check. That is not politeness — a checker that cries wolf on a correct document
gets switched off, and then it protects nothing.

Run it after changing the pipeline, the engine, or either document.

## `build_exec_deck.py`

Markdown → slides:

| In `docs/workflow_exec.md` | On the slide |
|---|---|
| `# Heading` | the title slide |
| `## Heading` | one slide, titled |
| `- bullet` | a bullet (a `**bold lead-in.**` stays bold) |
| `> quote` | the takeaway strip along the bottom |
| ` ```mermaid ` | native, editable PowerPoint shapes |

Diagrams become **shapes, not pictures**, so whoever presents can fix a word in
the room. The cost is that only the simple linear form is drawn
(`A["one"] --> B["two"]`), which is all an executive diagram should be — and
anything more complex is reported on stderr rather than silently dropped.

`parse_exec_doc()` is pure text → dataclasses and needs nothing installed, so
the mapping above is unit-tested (`tests/unit/test_exec_deck.py`). Only
`render()` touches `python-pptx`.

**`python-pptx` is an optional extra, not a dependency:**

```bash
pip install ".[docs]"
```

The pipeline never imports it. A host that runs quarantines should not have to
get a package approved in order to do so — so building the deck is something you
do on a workstation, and `--outline` reviews the content with no install at all.

## Rendering Mermaid in VS Code

`.vscode/extensions.json` recommends `bierner.markdown-mermaid`; VS Code offers
to install it when you open the repo. Without it the Markdown preview shows the
diagram source as a code block — readable, just not drawn.
