"""
Tests for the markdown -> slide model mapping in tools/build_exec_deck.py.

The deck is generated from docs/workflow_exec.md, so the mapping IS the
contract: if a heading stops becoming a slide or a quote stops becoming the
takeaway, the deck quietly loses content and the only signal is somebody
noticing a blank strip mid-briefing. Only parse_exec_doc is exercised here -
it is pure text in, dataclasses out, and needs nothing installed. render() is
the thin python-pptx layer and is not covered.
"""
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[2] / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from build_exec_deck import parse_diagram, parse_exec_doc  # noqa: E402

REAL_DOC = Path(__file__).resolve().parents[2] / "docs" / "workflow_exec.md"


def test_headings_become_title_and_slides():
    deck = parse_exec_doc("# The Deck\n\n## First\n\n- one\n\n## Second\n\n- two\n")
    assert deck.title == "The Deck"
    assert [s.title for s in deck.slides] == ["First", "Second"]
    assert deck.slides[0].bullets[0].text == "one"


def test_quote_becomes_the_takeaway_not_a_bullet():
    deck = parse_exec_doc("# D\n\n## S\n\n- a bullet\n\n> the point\n")
    slide = deck.slides[0]
    assert slide.takeaway == "the point"
    assert [b.text for b in slide.bullets] == ["a bullet"]


def test_a_quote_before_any_bullet_does_not_crash():
    """Regression: the quote accumulator indexed [-1] of an empty list."""
    deck = parse_exec_doc("# D\n\n## S\n\n> leads with the point\n\n- then a bullet\n")
    assert deck.slides[0].takeaway == "leads with the point"


def test_inline_markup_spanning_a_line_break_is_cleaned():
    """Prose wraps, and *emphasis* routinely straddles the wrap. Cleaning each
    line on its own leaves the orphaned asterisk of a split marker."""
    deck = parse_exec_doc(
        "# D\n\n## S\n\n> The list means one thing: *the only thing between\n"
        "> these machines and access is your signature.*\n"
    )
    assert "*" not in deck.slides[0].takeaway
    assert deck.slides[0].takeaway.startswith("The list means one thing:")


def test_bold_lead_in_is_split_from_the_body():
    deck = parse_exec_doc("# D\n\n## S\n\n- **Mass-action cap.** It refuses to act.\n")
    bullet = deck.slides[0].bullets[0]
    assert bullet.lead == "Mass-action cap."
    assert bullet.text == "It refuses to act."


def test_bold_mid_bullet_is_not_treated_as_a_lead_in():
    deck = parse_exec_doc("# D\n\n## S\n\n- The system **cannot** do that.\n")
    bullet = deck.slides[0].bullets[0]
    assert bullet.lead == ""
    assert bullet.text == "The system cannot do that."


def test_wrapped_bullet_continuation_joins_the_previous_bullet():
    deck = parse_exec_doc("# D\n\n## S\n\n- first line\n  continues here\n- second\n")
    assert [b.text for b in deck.slides[0].bullets] == ["first line continues here", "second"]


def test_maintenance_comments_never_reach_a_slide():
    deck = parse_exec_doc("# D\n\n<!-- ## Not A Slide\n- not a bullet -->\n\n## Real\n\n- yes\n")
    assert [s.title for s in deck.slides] == ["Real"]


def test_linear_mermaid_becomes_an_ordered_chain():
    diagram, why = parse_diagram('flowchart LR\n  A["one"] --> B["two"] --> C["three"]\n')
    assert why is None
    assert diagram.steps == ["one", "two", "three"]


def test_br_tags_inside_a_node_become_spaces():
    diagram, _ = parse_diagram('flowchart LR\n  A["top<br/>bottom"] --> B["end"]\n')
    assert diagram.steps[0] == "top bottom"


@pytest.mark.parametrize("block,fragment", [
    ('flowchart LR\n  subgraph g["x"]\n  A["a"] --> B["b"]\n  end\n', "subgraph"),
    ('flowchart LR\n  A["a"] -->|labelled| B["b"]\n', "edge labels"),
    ('sequenceDiagram\n  A->>B: hi\n', "not a flowchart"),
    ('flowchart LR\n  A["alone"]\n', "two steps"),
])
def test_diagrams_too_complex_for_a_slide_are_reported_not_dropped(block, fragment):
    """A skipped diagram must say why. Silently producing a slide with an empty
    space is the failure mode worth preventing - nobody reviews a deck against
    its source."""
    diagram, why = parse_diagram(block)
    assert diagram is None
    assert fragment in why


def test_the_real_document_still_produces_a_complete_deck():
    """Guards the actual deliverable, not just the parser: every slide must have
    something on it, and every diagram in the source must have been drawable."""
    deck = parse_exec_doc(REAL_DOC.read_text(encoding="utf-8"))

    assert deck.title.startswith("ARMOR-III")
    assert len(deck.slides) >= 6
    assert not deck.warnings, f"a diagram in the source was skipped: {deck.warnings}"

    for slide in deck.slides:
        assert slide.title, "a slide has no title"
        assert slide.bullets or slide.diagram, f"{slide.title!r} would render blank"
        for bullet in slide.bullets:
            assert "**" not in bullet.text and "<br" not in bullet.text
            assert len(bullet.text) < 400, f"{slide.title!r} has a bullet too long for a slide"
