#!/usr/bin/env python3
"""
Render docs/workflow.md as a standalone HTML page.

    python tools/build_workflow_page.py                  # -> dist/workflow.html
    python tools/build_workflow_page.py --exec           # -> dist/workflow_exec.html

For the case where someone outside the team needs a link rather than the repo.
The markdown stays the source; this is a build output, like the deck.

The diagrams are emitted as <pre class="mermaid"> blocks holding the SAME text
as the fenced blocks in the markdown - not as images, and not re-drawn by hand.
That is the entire point of the exercise: the first version of this page was
hand-authored SVG with absolute coordinates, which looked better and cost a
round of collision arithmetic every time a label changed. A diagram that is
expensive to edit stops being edited, and then it is just a confident-looking
picture of how the system used to work.

Markdown support is deliberately partial - headings, paragraphs, lists, tables,
blockquotes, fenced code, and inline emphasis/code/links. That is the subset the
workflow documents use. Anything else renders as plain text rather than being
silently swallowed.
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path
from typing import List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]

PAGE_CSS = """
:root{--paper:#EFF2F5;--surface:#FFF;--surface-2:#E5EAEF;--ink:#141A22;--ink-2:#3B4855;
--muted:#64737F;--line:#C6D0D9;--steel:#1F5673;--oxide:#A33529;--ochre:#8A5E11;
--f-display:"Archivo",system-ui,sans-serif;--f-body:"Source Serif 4",Georgia,serif;
--f-mono:"IBM Plex Mono",ui-monospace,Menlo,monospace;}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--paper:#0F141A;
--surface:#161D25;--surface-2:#1D2731;--ink:#E3E9EF;--ink-2:#B4C1CD;--muted:#8397A6;
--line:#2B3743;--steel:#79B2D2;--oxide:#E58A7C;--ochre:#D5A54C;}}
:root[data-theme="dark"]{--paper:#0F141A;--surface:#161D25;--surface-2:#1D2731;
--ink:#E3E9EF;--ink-2:#B4C1CD;--muted:#8397A6;--line:#2B3743;--steel:#79B2D2;
--oxide:#E58A7C;--ochre:#D5A54C;}
*{box-sizing:border-box}
body{background:var(--paper);color:var(--ink);font-family:var(--f-body);font-size:17px;
line-height:1.62;padding-inline:20px;padding-block:0 80px;-webkit-font-smoothing:antialiased}
main{max-width:1120px;margin-inline:auto}
h1,h2,h3{font-family:var(--f-display);letter-spacing:-.018em;text-wrap:balance}
h1{font-size:clamp(2rem,1.2rem+3vw,3.1rem);font-weight:700;line-height:1.04;
margin:56px 0 18px;padding-bottom:0}
h2{font-size:clamp(1.4rem,1.1rem+1.2vw,1.95rem);font-weight:600;margin:64px 0 16px;
padding-top:26px;border-top:1px solid var(--line)}
h3{font-size:1.06rem;font-weight:600;margin:34px 0 10px}
p,ul,ol{max-width:68ch}
p{margin:0 0 16px}
ul,ol{margin:0 0 18px;padding-left:1.2em}
li{margin-bottom:8px}
code{font-family:var(--f-mono);font-size:.84em;background:var(--surface-2);
padding:.1em .38em;border-radius:2px}
a{color:var(--steel)}
blockquote{margin:24px 0;padding:2px 0 2px 18px;border-left:2px solid var(--steel);
max-width:68ch;color:var(--ink-2)}
blockquote p:last-child{margin-bottom:0}
table{border-collapse:collapse;width:100%;margin:22px 0;font-size:.92rem;
font-variant-numeric:tabular-nums}
th,td{border:1px solid var(--line);padding:9px 12px;text-align:left;vertical-align:top}
th{background:var(--surface-2);font-family:var(--f-display);font-weight:600;font-size:.86rem}
tr:nth-child(even) td{background:var(--surface)}
.tablewrap{overflow-x:auto;margin:22px 0}
.tablewrap table{margin:0}
pre.mermaid{background:var(--surface);border:1px solid var(--line);border-radius:3px;
padding:20px;margin:26px 0;overflow-x:auto;text-align:center}
pre.src{background:var(--surface-2);border:1px solid var(--line);border-radius:3px;
padding:14px 16px;overflow-x:auto;font-family:var(--f-mono);font-size:.82rem;line-height:1.5}
hr{border:0;border-top:1px solid var(--line);margin:42px 0}
.built{font-family:var(--f-mono);font-size:12px;color:var(--muted);
border-top:1px solid var(--line);margin-top:56px;padding-top:18px;line-height:1.7}
"""

FONTS = ('<link rel="preconnect" href="https://fonts.googleapis.com">'
         '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
         '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?'
         'family=Archivo:wght@500;600;700&family=IBM+Plex+Mono:wght@400;500&'
         'family=Source+Serif+4:opsz,wght@8..60,400;8..60,600&display=swap">')


def _inline(text: str) -> str:
    """Inline markdown -> HTML. Escapes first, so the source cannot inject tags;
    the one exception is <br/> inside diagram labels, which never reaches here."""
    out = html.escape(text, quote=False)
    out = re.sub(r"`([^`]+)`", lambda m: f"<code>{m.group(1)}</code>", out)
    out = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(?<![\w*])\*([^*]+)\*(?![\w*])", r"<em>\1</em>", out)
    out = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', out)
    return out


def _table(rows: List[str]) -> str:
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    head, body = cells[0], cells[2:]          # cells[1] is the --- separator
    parts = ["<div class='tablewrap'><table><thead><tr>"]
    parts += [f"<th>{_inline(c)}</th>" for c in head]
    parts.append("</tr></thead><tbody>")
    for row in body:
        parts.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>")
    parts.append("</tbody></table></div>")
    return "".join(parts)


def markdown_to_html(md: str) -> str:
    md = re.sub(r"<!--.*?-->", "", md, flags=re.S)
    lines = md.splitlines()
    out: List[str] = []
    i, n = 0, len(lines)

    while i < n:
        line = lines[i]

        fence = re.match(r"^```(\w*)\s*$", line)
        if fence:
            lang, block, i = fence.group(1), [], i + 1
            while i < n and not re.match(r"^```\s*$", lines[i]):
                block.append(lines[i])
                i += 1
            i += 1
            body = "\n".join(block)
            if lang == "mermaid":
                # Escaped, but NOT inline-formatted: mermaid parses this text
                # itself and a stray <strong> would break the diagram.
                out.append(f'<pre class="mermaid">{html.escape(body, quote=False)}</pre>')
            else:
                out.append(f'<pre class="src">{html.escape(body, quote=False)}</pre>')
            continue

        if re.match(r"^\s*\|.*\|\s*$", line) and i + 1 < n and re.match(r"^\s*\|[-: |]+\|\s*$", lines[i + 1]):
            rows = []
            while i < n and re.match(r"^\s*\|.*\|\s*$", lines[i]):
                rows.append(lines[i])
                i += 1
            out.append(_table(rows))
            continue

        heading = re.match(r"^(#{1,4})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            i += 1
            continue

        if re.match(r"^-{3,}\s*$", line):
            out.append("<hr>")
            i += 1
            continue

        if line.startswith(">"):
            quote = []
            while i < n and lines[i].startswith(">"):
                quote.append(re.sub(r"^>\s?", "", lines[i]))
                i += 1
            out.append(f"<blockquote>{markdown_to_html(chr(10).join(quote))}</blockquote>")
            continue

        bullet = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", line)
        if bullet:
            ordered = bool(re.match(r"^\d+\.$", bullet.group(2)))
            tag = "ol" if ordered else "ul"
            items: List[str] = []
            while i < n:
                m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", lines[i])
                if m:
                    items.append(m.group(3))
                    i += 1
                elif lines[i].strip() and re.match(r"^\s{2,}\S", lines[i]) and items:
                    items[-1] += " " + lines[i].strip()      # wrapped continuation
                    i += 1
                else:
                    break
            out.append(f"<{tag}>" + "".join(f"<li>{_inline(x)}</li>" for x in items) + f"</{tag}>")
            continue

        if not line.strip():
            i += 1
            continue

        para = []
        while i < n and lines[i].strip() and not re.match(
            r"^(#{1,4}\s|```|>|\s*[-*]\s|\d+\.\s|-{3,}\s*$|\s*\|)", lines[i]
        ):
            para.append(lines[i].strip())
            i += 1
        if para:
            out.append(f"<p>{_inline(' '.join(para))}</p>")

    return "\n".join(out)


def build(source: Path, out: Path, title: Optional[str] = None) -> Path:
    md = source.read_text(encoding="utf-8")
    first = re.search(r"^#\s+(.*)$", md, re.M)
    page_title = title or (first.group(1) if first else source.stem)

    body = markdown_to_html(md)
    rel = source.relative_to(ROOT) if source.is_relative_to(ROOT) else source
    page = (
        f"<title>{html.escape(page_title)}</title>\n{FONTS}\n"
        f"<style>{PAGE_CSS}</style>\n"
        f"<main>\n{body}\n"
        f'<p class="built">Generated from <code>{rel}</code> by '
        f"<code>tools/build_workflow_page.py</code> — edit the markdown and rebuild; "
        f"this page is a build output.<br>"
        f"Run <code>python tools/check_workflow.py</code> to confirm the source still "
        f"describes the code.</p>\n</main>\n"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--exec", dest="is_exec", action="store_true",
                   help="render the executive document instead of the technical one")
    p.add_argument("--source", type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--title", help="page <title>; defaults to the document's first heading. "
                                   "Keep it stable across rebuilds - it names the tab and, "
                                   "if the page is published, the gallery card.")
    args = p.parse_args(argv)

    source = args.source or (ROOT / "docs" /
                             ("workflow_exec.md" if args.is_exec else "workflow.md"))
    out = args.out or (ROOT / "dist" /
                       ("workflow_exec.html" if args.is_exec else "workflow.html"))
    if not source.exists():
        print(f"error: {source} not found", file=sys.stderr)
        return 2

    written = build(source, out, args.title)
    diagrams = written.read_text(encoding="utf-8").count('<pre class="mermaid">')
    print(f"Wrote {written.relative_to(ROOT)} — {diagrams} diagram(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
