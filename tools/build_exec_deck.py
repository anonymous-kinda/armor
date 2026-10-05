#!/usr/bin/env python3
"""
Build the leadership deck from docs/workflow_exec.md.

    pip install ".[docs]"                       # one-time, brings in python-pptx
    python tools/build_exec_deck.py             # -> dist/ARMOR-III_Executive.pptx
    python tools/build_exec_deck.py --outline   # print the slide model, no pptx needed

The markdown is the source; the deck is a build output. Nothing is ever
maintained in both - edit docs/workflow_exec.md, rebuild, hand over the file.
Regenerating is cheap, so a deck is never the stale copy.

WHAT MAPS TO WHAT

    # Heading            the title slide
    ## Heading           one slide, titled
    - bullet             a bullet on that slide (one level of nesting)
    > quote              the takeaway strip across the bottom of that slide
    ```mermaid           drawn as native, editable PowerPoint shapes

Mermaid blocks are rendered as shapes rather than pictures on purpose: whoever
presents this has to be able to fix a word in the room, and an exported image is
exactly the thing that goes stale on a slide nobody can edit. The cost is that
only the simple linear form is understood -

    A["first"] --> B["second"] --> C["third"]

which is all an executive diagram should be. Anything more complex is reported
rather than silently dropped, and belongs in docs/workflow.md instead.

STRUCTURE

parse_exec_doc() is pure text -> a list of Slide objects and needs nothing
installed, so the mapping above is unit-tested (tests/unit/test_exec_deck.py).
Only render() touches python-pptx. That split is deliberate: the part with the
rules is testable in CI, and the part that needs a third-party library is thin
enough to read.
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "workflow_exec.md"
DEFAULT_OUT = ROOT / "dist" / "ARMOR-III_Executive.pptx"

# Palette, carried over from the workflow documents so the deck and the repo
# look like one system. Domain semantics, not decoration: restricted is oxide,
# under-review is ochre, healthy is verdigris.
INK = (0x14, 0x1A, 0x22)
MUTED = (0x62, 0x71, 0x7F)
STEEL = (0x1F, 0x56, 0x73)
OXIDE = (0xA3, 0x35, 0x29)
OCHRE = (0x8A, 0x5E, 0x11)
PAPER = (0xEF, 0xF2, 0xF5)
WHITE = (0xFF, 0xFF, 0xFF)


@dataclass
class Diagram:
    """A left-to-right chain of labelled steps."""
    steps: List[str] = field(default_factory=list)


@dataclass
class Bullet:
    """A bullet, split at its bold lead-in if it has one.

    "**Mass-action cap.** If a single vulnerability..." reads as a labelled
    point on a slide and as an undifferentiated sentence without the label, so
    the lead survives into the deck as its own bold run."""
    lead: str = ""
    text: str = ""


@dataclass
class Slide:
    title: str
    bullets: List[Bullet] = field(default_factory=list)
    takeaway: str = ""
    diagram: Optional[Diagram] = None


@dataclass
class Deck:
    title: str = ""
    subtitle: str = ""
    slides: List[Slide] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# parsing (no third-party imports below this line until render())


def _clean(text: str) -> str:
    """Markdown/HTML inline markup -> the words a slide should show."""
    text = re.sub(r"<br\s*/?>", " ", text)
    text = re.sub(r"</?small>|</?b>|</?i>", "", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"(?<!\w)\*(.+?)\*(?!\w)", r"\1", text)
    text = re.sub(r"`(.+?)`", r"\1", text)
    text = re.sub(r"\[(.+?)\]\([^)]*\)", r"\1", text)      # links -> their text
    text = text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return re.sub(r"\s+", " ", text).strip()


def parse_diagram(block: str) -> tuple[Optional[Diagram], Optional[str]]:
    """A mermaid block -> the chain of step labels, or a reason it was skipped.

    Only `flowchart LR/TB` with `-->` edges is understood, and only the linear
    case. Returning the reason rather than None-with-a-shrug is what keeps a
    silently empty slide from shipping.
    """
    body = block.strip()
    if not re.match(r"^flowchart\s+(LR|TB|RL|BT)\b", body):
        return None, "not a flowchart (only simple linear flowcharts are drawn)"
    if re.search(r"^\s*subgraph\b", body, re.M):
        return None, "contains subgraphs - too complex for a slide"
    if re.search(r"-\.->|==>|\|", body):
        return None, "has edge labels or dashed edges - too complex for a slide"

    # Node definitions, in first-seen order: A["label"] / A[label] / A(["label"])
    labels: dict[str, str] = {}
    for node_id, label in re.findall(r'(\w+)\(?\[\"?(.*?)\"?\]\)?', body, re.S):
        labels.setdefault(node_id, _clean(label))

    edges = re.findall(r"(\w+)\s*(?:\[[^\]]*\]|\([^)]*\))?\s*-->", body)
    ordered: List[str] = []
    for node_id in re.findall(r"(\w+)", re.sub(r"\[.*?\]", "", body, flags=re.S)):
        if node_id in labels and node_id not in ordered:
            ordered.append(node_id)

    steps = [labels[n] for n in ordered if labels.get(n)]
    if len(steps) < 2:
        return None, "fewer than two steps found"
    if not edges:
        return None, "no --> edges found"
    return Diagram(steps=steps), None


def parse_exec_doc(text: str) -> Deck:
    """The markdown -> the slide model. Pure text in, dataclasses out."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)          # maintenance notes
    deck = Deck()
    current: Optional[Slide] = None
    in_fence = False
    fence_lang = ""
    fence: List[str] = []
    preamble: List[str] = []
    raw_bullets: List[str] = []
    raw_quotes: List[str] = []

    def _finish(slide: Optional[Slide], bullets: List[str], quotes: List[str]) -> None:
        if slide is None:
            return
        for raw_bullet in bullets:
            lead, _, rest = raw_bullet.partition("**")
            if not lead.strip() and "**" in rest:
                label, _, body = rest.partition("**")
                slide.bullets.append(Bullet(lead=_clean(label), text=_clean(body)))
            else:
                slide.bullets.append(Bullet(text=_clean(raw_bullet)))
        if quotes:
            slide.takeaway = _clean(" ".join(quotes))
        bullets.clear()
        quotes.clear()

    for raw in text.splitlines():
        line = raw.rstrip()

        fence_open = re.match(r"^```(\w*)\s*$", line)
        if fence_open and not in_fence:
            in_fence, fence_lang, fence = True, fence_open.group(1), []
            continue
        if in_fence:
            if re.match(r"^```\s*$", line):
                in_fence = False
                if fence_lang == "mermaid" and current is not None:
                    diagram, why = parse_diagram("\n".join(fence))
                    if diagram and current.diagram is None:
                        current.diagram = diagram
                    elif why:
                        deck.warnings.append(f"{current.title!r}: diagram skipped - {why}")
                continue
            fence.append(line)
            continue

        if line.startswith("# "):
            _finish(current, raw_bullets, raw_quotes)
            deck.title = _clean(line[2:])
            continue
        if line.startswith("## "):
            _finish(current, raw_bullets, raw_quotes)
            current = Slide(title=_clean(line[3:]))
            deck.slides.append(current)
            continue
        if re.match(r"^-{3,}\s*$", line):
            continue

        if current is None:
            if line.strip() and not line.startswith("#"):
                preamble.append(_clean(line))
            continue

        # Raw text is accumulated and cleaned once per finished bullet or
        # quote, never per line: **bold** and *emphasis* routinely straddle a
        # wrap, and cleaning each line on its own leaves the orphaned asterisk
        # of a marker whose partner was on the next line.
        if line.startswith("> "):
            raw_quotes.append(line[2:])
        elif re.match(r"^[-*]\s+", line):
            raw_bullets.append(re.sub(r"^[-*]\s+", "", line))
        elif re.match(r"^\s{2,}\S", line) and raw_bullets:
            raw_bullets[-1] = f"{raw_bullets[-1]} {line.strip()}"

    _finish(current, raw_bullets, raw_quotes)
    deck.subtitle = " ".join(preamble)[:300]
    return deck


# ---------------------------------------------------------------------------
# rendering (python-pptx only from here)


def render(deck: Deck, out: Path) -> Path:
    try:
        from pptx import Presentation
        from pptx.dml.color import RGBColor
        from pptx.enum.shapes import MSO_SHAPE
        from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
        from pptx.util import Inches, Pt
    except ImportError:
        print(
            "error: python-pptx is not installed.\n"
            '       pip install ".[docs]"   (or: pip install python-pptx)\n'
            "       Use --outline to review the slide model without it.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    rgb = lambda t: RGBColor(*t)
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)   # 16:9
    blank = prs.slide_layouts[6]
    W = prs.slide_width

    def textbox(slide, l, t, w, h, text, size, *, bold=False, color=INK,
                align=PP_ALIGN.LEFT, spacing=1.0):
        box = slide.shapes.add_textbox(l, t, w, h)
        tf = box.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.alignment = align
        p.line_spacing = spacing
        run = p.add_run()
        run.text = text
        run.font.size, run.font.bold, run.font.color.rgb = Pt(size), bold, rgb(color)
        return box

    def rule(slide, top, color=MUTED):
        line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.9), top,
                                      W - Inches(1.8), Pt(1))
        line.fill.solid()
        line.fill.fore_color.rgb = rgb(color)
        line.line.fill.background()
        line.shadow.inherit = False

    # ---- title slide
    s = prs.slides.add_slide(blank)
    band = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(0.28), prs.slide_height)
    band.fill.solid()
    band.fill.fore_color.rgb = rgb(STEEL)
    band.line.fill.background()
    band.shadow.inherit = False
    textbox(s, Inches(1.1), Inches(2.4), W - Inches(2.6), Inches(1.4),
            deck.title, 40, bold=True)
    if deck.subtitle:
        textbox(s, Inches(1.1), Inches(3.9), W - Inches(3.4), Inches(1.4),
                deck.subtitle, 15, color=MUTED, spacing=1.3)
    textbox(s, Inches(1.1), Inches(6.4), W - Inches(2.6), Inches(0.5),
            "Generated from docs/workflow_exec.md — rebuild rather than edit in place",
            10, color=MUTED)

    # ---- content slides
    for item in deck.slides:
        s = prs.slides.add_slide(blank)
        textbox(s, Inches(0.9), Inches(0.5), W - Inches(1.8), Inches(0.9),
                item.title, 28, bold=True)
        rule(s, Inches(1.35))

        top = Inches(1.7)
        if item.diagram:
            n = len(item.diagram.steps)
            margin, gap = Inches(0.9), Inches(0.28)
            box_w = int((W - margin * 2 - gap * (n - 1)) / n)
            box_h = Inches(1.35)
            for i, step in enumerate(item.diagram.steps):
                left = margin + i * (box_w + gap)
                # The final step is the consequential one in every flow here.
                accent = OXIDE if i == n - 1 else STEEL
                shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE,
                                         left, top, box_w, box_h)
                shp.fill.solid()
                shp.fill.fore_color.rgb = rgb(WHITE)
                shp.line.color.rgb = rgb(accent)
                shp.line.width = Pt(1.5)
                shp.shadow.inherit = False
                tf = shp.text_frame
                tf.word_wrap = True
                tf.vertical_anchor = MSO_ANCHOR.MIDDLE
                p = tf.paragraphs[0]
                p.alignment = PP_ALIGN.CENTER
                run = p.add_run()
                run.text = step
                run.font.size, run.font.color.rgb = Pt(12), rgb(INK)
                run.font.bold = i == n - 1
                if i < n - 1:
                    arrow = s.shapes.add_shape(
                        MSO_SHAPE.RIGHT_ARROW, left + box_w, top + int(box_h / 2) - Inches(0.1),
                        gap, Inches(0.2))
                    arrow.fill.solid()
                    arrow.fill.fore_color.rgb = rgb(MUTED)
                    arrow.line.fill.background()
                    arrow.shadow.inherit = False
            top = top + box_h + Inches(0.5)

        if item.bullets:
            box = s.shapes.add_textbox(Inches(0.9), top, W - Inches(1.8),
                                       Inches(6.2) - top)
            tf = box.text_frame
            tf.word_wrap = True
            for i, bullet in enumerate(item.bullets):
                p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
                p.line_spacing = 1.25
                p.space_after = Pt(10)
                dot = p.add_run()
                dot.text = "— "
                dot.font.size, dot.font.color.rgb = Pt(15), rgb(STEEL)
                if bullet.lead:
                    lead = p.add_run()
                    lead.text = bullet.lead + " "
                    lead.font.size, lead.font.bold = Pt(15), True
                    lead.font.color.rgb = rgb(STEEL)
                run = p.add_run()
                run.text = bullet.text
                run.font.size, run.font.color.rgb = Pt(15), rgb(INK)

        if item.takeaway:
            strip_top = Inches(6.25)
            strip = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.9), strip_top,
                                       W - Inches(1.8), Inches(0.85))
            strip.fill.solid()
            strip.fill.fore_color.rgb = rgb(PAPER)
            strip.line.fill.background()
            strip.shadow.inherit = False
            tf = strip.text_frame
            tf.word_wrap = True
            tf.vertical_anchor = MSO_ANCHOR.MIDDLE
            tf.margin_left = tf.margin_right = Inches(0.25)
            p = tf.paragraphs[0]
            run = p.add_run()
            run.text = item.takeaway
            run.font.size, run.font.italic, run.font.color.rgb = Pt(13), True, rgb(OCHRE)

    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out))
    return out


# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--source", type=Path, default=SOURCE)
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p.add_argument("--outline", action="store_true",
                   help="print the slide model instead of writing a deck "
                        "(needs no third-party library)")
    args = p.parse_args(argv)

    if not args.source.exists():
        print(f"error: {args.source} not found", file=sys.stderr)
        return 2

    deck = parse_exec_doc(args.source.read_text(encoding="utf-8"))

    for w in deck.warnings:
        print(f"warning: {w}", file=sys.stderr)

    if args.outline:
        print(f"{deck.title}\n{'=' * len(deck.title)}")
        for i, s in enumerate(deck.slides, 1):
            print(f"\n[{i}] {s.title}")
            if s.diagram:
                print("     diagram: " + "  ->  ".join(s.diagram.steps))
            for b in s.bullets:
                body = f"{b.lead} {b.text}".strip() if b.lead else b.text
                print(f"     - {body[:96]}{'...' if len(body) > 96 else ''}")
            if s.takeaway:
                print(f"     > {s.takeaway[:96]}{'...' if len(s.takeaway) > 96 else ''}")
        print(f"\n{len(deck.slides)} content slides + title.")
        return 0

    out = render(deck, args.out)
    print(f"Wrote {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}"
          f" — {len(deck.slides)} content slides + title.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
