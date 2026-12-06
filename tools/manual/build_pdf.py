#!/usr/bin/env python3
"""Build the HomeLink manual PDF from docs/manual/*.md.

The Markdown is converted to styled HTML (a small converter for the subset
the manual uses), rendered with headless Chrome, and rendered a second time
once the real page number of every contents entry is known.

Usage: python3 tools/manual/build_pdf.py [--out PATH]
Needs: google-chrome (or chromium) and pdftotext (poppler). No Python packages.
"""

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANUAL = ROOT / "docs" / "manual"
CSS = Path(__file__).with_name("manual.css")
VERSION = re.search(r"^pkgver=(\S+)", (ROOT / "packaging" / "arch" / "PKGBUILD").read_text(), re.M).group(1)
DATE = "December 2026"

DOCS = [
    # (file, id prefix, CSS class, eyebrow)
    ("README.md", "m-", "manual", None),
    ("router-port-forwarding.md", "r-", "router", "Companion guide"),
]
LINK_TARGETS = {"README.md": "m-", "router-port-forwarding.md": "r-"}


# ---------------------------------------------------------------- inline


def slug(text):
    """GitHub-style heading anchor."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


class Inline:
    def __init__(self, prefix):
        self.prefix = prefix

    def link(self, href):
        if href.startswith(("http://", "https://", "mailto:")):
            return href
        m = re.match(r"^([\w.-]+\.md)?(?:#(.+))?$", href)
        if not m:
            return href
        doc, frag = m.group(1), m.group(2)
        prefix = LINK_TARGETS.get(doc, self.prefix) if doc else self.prefix
        return "#" + prefix + (frag if frag else "top")

    def __call__(self, text):
        slots = []

        def keep(s):
            slots.append(s)
            return f"\x00{len(slots) - 1}\x00"

        text = re.sub(r"`([^`]+)`", lambda m: keep("<code>" + html.escape(m.group(1), quote=False) + "</code>"), text)
        text = html.escape(text, quote=False)
        text = re.sub(
            r"!\[([^\]]*)\]\(([^)]+)\)",
            lambda m: keep(f'<img alt="{html.escape(m.group(1))}" src="{img_src(m.group(2))}">'),
            text,
        )
        text = re.sub(
            r"\[([^\]]+)\]\(([^)]+)\)",
            lambda m: f'<a href="{html.escape(self.link(m.group(2)))}">{m.group(1)}</a>',
            text,
        )
        text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"(?<![\w*])\*([^*\n]+?)\*(?![\w*])", r"<em>\1</em>", text)
        text = re.sub(r"\x00(\d+)\x00", lambda m: slots[int(m.group(1))], text)
        return text


def img_src(src):
    p = (MANUAL / src).resolve()
    if not p.exists():
        sys.exit(f"missing image: {src}")
    return p.as_uri()


# ---------------------------------------------------------------- blocks

LIST_RE = re.compile(r"^(\s*)([*-]|\d+\.)\s+")


def indent(line):
    return len(line) - len(line.lstrip(" "))


def starts_block(line):
    s = line.lstrip()
    return (
        line.startswith("```")
        or re.match(r"^#{1,6} ", line)
        or line.startswith(">")
        or line.startswith("|")
        or LIST_RE.match(line)
        or s.startswith("<")
        or line.strip() == "---"
    )


class Renderer:
    def __init__(self, prefix, toc):
        self.prefix = prefix
        self.inline = Inline(prefix)
        self.toc = toc  # list of (level, id, text)

    def heading(self, level, text):
        hid = self.prefix + slug(text)
        content = self.inline(text)
        if level == 2:
            m = re.match(r"^(Part [A-G]) — (.+)$", text)
            self.toc.append((1, hid, text))
            if m:
                return f'<h2 class="part" id="{hid}"><span class="kicker">{m.group(1)}</span><span class="name">{self.inline(m.group(2))}</span></h2>'
            return f'<h2 id="{hid}">{content}</h2>'
        if level == 3:
            self.toc.append((2, hid, text))
        return f'<h{level} id="{hid}">{content}</h{level}>'

    def code(self, lang, lines):
        body = "\n".join(lines)
        if lang == "mermaid":
            return FLOW
        if lang in ("sh", "bash"):
            out = []
            for ln in lines:
                esc = html.escape(ln, quote=False)
                if ln.lstrip().startswith("#"):
                    out.append(f'<span class="comment">{esc}</span>')
                elif ln.strip() == "" or ln.startswith((" ", "\t")):
                    out.append(esc)
                else:
                    # keep trailing comments dim
                    m = re.match(r"^(.*?)(\s+#\s.*)$", ln)
                    if m:
                        esc = html.escape(m.group(1), quote=False) + f'<span class="comment">{html.escape(m.group(2), quote=False)}</span>'
                    out.append(f'<span class="prompt">$ </span>{esc}')
            return f'<div class="code cmd"><div class="label">Command</div><pre>{chr(10).join(out)}</pre></div>'
        if lang == "routeros":  # router console command: no shell prompt
            return f'<div class="code cmd"><div class="label">Router command</div><pre>{html.escape(body, quote=False)}</pre></div>'
        label = "Expected output" if lang == "text" else "Text"
        wide = " wide" if max((len(l) for l in lines), default=0) > 96 else ""
        return f'<div class="code out{wide}"><div class="label">{label}</div><pre>{html.escape(body, quote=False)}</pre></div>'

    def table(self, rows):
        def cells(r):
            r = r.strip().strip("|").replace("\\|", "\x01")
            return [c.strip().replace("\x01", "|") for c in r.split("|")]

        head = cells(rows[0])
        body = [cells(r) for r in rows[2:]]
        th = "".join(f"<th>{self.inline(c)}</th>" for c in head)
        trs = "".join("<tr>" + "".join(f"<td>{self.inline(c)}</td>" for c in r) + "</tr>" for r in body)
        return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"

    def raw_html(self, lines):
        out = []
        for ln in lines:
            m = re.search(r'src="([^"]+)"', ln)
            if m and not m.group(1).startswith(("file:", "http")):
                ln = ln.replace(m.group(0), f'src="{img_src(m.group(1))}"')
                cls = "phone form" if "form" in m.group(1) else "phone"
                ln = ln.replace("<img ", f'<img class="{cls}" ', 1)
            out.append(ln.strip())
        return '<div class="shot">' + "\n".join(out) + "</div>"

    def paragraph(self, lines):
        text = self.inline(" ".join(l.strip() for l in lines))
        if text.startswith("<strong>Undo:</strong>"):
            return f'<p class="undo">{text}</p>'
        if text.startswith("<strong>What changed:</strong>"):
            return f'<p class="changed">{text}</p>'
        m = re.fullmatch(r'<img alt="([^"]*)" src="([^"]+)">', text)
        if m:
            return f'<figure><img alt="{m.group(1)}" src="{m.group(2)}"><figcaption>{m.group(1)}</figcaption></figure>'
        return f"<p>{text}</p>"

    def list_block(self, lines, i):
        m = LIST_RE.match(lines[i])
        base = len(m.group(1))
        ordered = m.group(2)[0].isdigit()
        items = []
        n = len(lines)
        while i < n:
            if not lines[i].strip():
                k = i
                while k < n and not lines[k].strip():
                    k += 1
                nm = LIST_RE.match(lines[k]) if k < n else None
                if nm and len(nm.group(1)) == base and nm.group(2)[0].isdigit() == ordered:
                    i = k
                    continue
                break
            m = LIST_RE.match(lines[i])
            if not m or len(m.group(1)) != base or m.group(2)[0].isdigit() != ordered:
                break
            content = len(m.group(0))
            item = [lines[i][content:]]
            i += 1
            while i < n:
                ln = lines[i]
                if not ln.strip():
                    k = i
                    while k < n and not lines[k].strip():
                        k += 1
                    if k < n and indent(lines[k]) >= content:
                        item.extend([""] * (k - i))
                        i = k
                        continue
                    break
                if indent(ln) >= content:
                    item.append(ln[content:])
                    i += 1
                elif indent(ln) > base:
                    item.append(ln.strip())
                    i += 1
                elif LIST_RE.match(ln) or starts_block(ln):
                    break
                else:
                    item.append(ln.strip())  # lazy continuation
                    i += 1
            items.append(item)
        html_items = []
        for item in items:
            inner = self.blocks(item)
            # tight single-paragraph items: drop the <p>
            if inner.count("<p") == 1 and inner.startswith("<p>") and inner.endswith("</p>"):
                inner = inner[3:-4]
            html_items.append(f"<li>{inner}</li>")
        tag = 'ol class="steps"' if ordered else "ul"
        return f"<{tag}>{''.join(html_items)}</{tag.split()[0]}>", i

    def blocks(self, lines):
        out = []
        i, n = 0, len(lines)
        while i < n:
            ln = lines[i]
            if not ln.strip() or ln.strip() == "---":
                i += 1
            elif ln.startswith("```"):
                lang = ln[3:].strip()
                j = i + 1
                body = []
                while j < n and not lines[j].strip().startswith("```"):
                    body.append(lines[j])
                    j += 1
                out.append(self.code(lang, body))
                i = j + 1
            elif re.match(r"^#{1,6} ", ln):
                level = len(ln) - len(ln.lstrip("#"))
                out.append(self.heading(level, ln[level:].strip()))
                i += 1
            elif ln.startswith(">"):
                body = []
                while i < n and lines[i].startswith(">"):
                    body.append(re.sub(r"^> ?", "", lines[i]))
                    i += 1
                inner = self.blocks(body)
                cls = "callout warn" if re.search(r"<strong>(If |Do not|Never|Menu names)", inner) else "callout"
                out.append(f'<div class="{cls}">{inner}</div>')
            elif ln.startswith("|"):
                rows = []
                while i < n and lines[i].startswith("|"):
                    rows.append(lines[i])
                    i += 1
                out.append(self.table(rows))
            elif LIST_RE.match(ln):
                block, i = self.list_block(lines, i)
                out.append(block)
            elif ln.lstrip().startswith("<"):
                body = []
                while i < n and lines[i].strip():
                    body.append(lines[i])
                    i += 1
                out.append(self.raw_html(body))
            else:
                body = [ln]
                i += 1
                while i < n and lines[i].strip() and not starts_block(lines[i]):
                    body.append(lines[i])
                    i += 1
                out.append(self.paragraph(body))
        return "\n".join(out)


# ---------------------------------------------------------------- document

FLOW = """
<div class="flow">
  <div class="row">
    <div class="node"><span class="icon">📱</span><b>Your device</b><span>mobile data, café Wi-Fi…</span></div>
    <div class="arrow"><i>→</i>encrypted<br>WireGuard<br>UDP 51820</div>
    <div class="node"><span class="icon">📶</span><b>Home router</b><span>forwards one port</span></div>
    <div class="arrow"><i>→</i>port<br>forward</div>
    <div class="node hl"><span class="icon">🏠</span><b>HomeLink gateway</b><span>checks your approval</span></div>
    <div class="arrow"><i>→</i>home<br>connection</div>
    <div class="node"><span class="icon">🌐</span><b>The internet</b><span>sees your home IP</span></div>
  </div>
  <div class="legend">Only devices you approved get through; everything else is blocked at the gateway.</div>
</div>
"""

LOGO = """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
  <rect width="48" height="48" rx="11" fill="#14b8a6"/>
  <path d="M12 23.5 24 13l12 10.5V35a1.5 1.5 0 0 1-1.5 1.5h-21A1.5 1.5 0 0 1 12 35Z" fill="none" stroke="#fff" stroke-width="3" stroke-linejoin="round"/>
  <circle cx="20" cy="28.5" r="2.6" fill="#fff"/><circle cx="28" cy="28.5" r="2.6" fill="#fff"/>
  <path d="M22.6 28.5h2.8" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/>
</svg>"""

COVER = f"""
<section class="cover" id="m-top">
  <div class="grid"></div>
  <div class="brand">{LOGO}<span>HomeLink</span></div>
  <div class="title-block">
    <div class="eyebrow">Installation &amp; User Manual</div>
    <h1>HomeLink<br>Gateway</h1>
    <div class="subtitle">Turn a computer at home into a private gateway, so the devices you approve can use your home internet from anywhere.</div>
  </div>
  <div class="meta">
    <div><b>Version</b><span>{VERSION}</span></div>
    <div><b>Platform</b><span>Arch Linux gateway</span></div>
    <div><b>Published</b><span>{DATE}</span></div>
  </div>
  <div class="features">
    <div class="feature"><b>Owner-approved access</b><span>Every device needs your signed approval. Revoke any device in seconds.</span></div>
    <div class="feature"><b>Encrypted tunnel</b><span>Modern WireGuard encryption from each device to your home.</span></div>
    <div class="feature"><b>Fully reversible</b><span>Every change is recorded and undone exactly on uninstall.</span></div>
  </div>
  <div class="foot">Includes the router port-forwarding guide for common router brands.</div>
</section>
"""


def load(name):
    text = (MANUAL / name).read_text(encoding="utf-8")
    lines = text.splitlines()
    # drop the document title (# ...) and an optional version line; the
    # PDF shows them on the cover / section banner instead
    title = None
    if lines and lines[0].startswith("# "):
        title = lines[0][2:].strip()
        lines = lines[1:]
    # drop the Markdown "Contents" section: the PDF has its own
    out, skip = [], False
    for ln in lines:
        if re.match(r"^## Contents\s*$", ln):
            skip = True
            continue
        if skip and (ln.startswith("## ") or ln.strip() == "---"):
            skip = False
            if ln.strip() == "---":
                continue
        if not skip:
            out.append(ln)
    return title, out


def build_html(pages):
    toc_entries = []  # (doc index, level, id, text)
    sections = []
    for idx, (name, prefix, cls, eyebrow) in enumerate(DOCS):
        title, lines = load(name)
        if name == "README.md":
            lines = [l for l in lines if not l.startswith("Version ")]
        toc = []
        r = Renderer(prefix, toc)
        body = r.blocks(lines)
        banner = ""
        if eyebrow:
            banner = f'<div class="doc-title" id="{prefix}top"><div class="eyebrow">{eyebrow}</div><h1>{html.escape(title)}</h1></div>'
            toc.insert(0, (1, prefix + "top", title))
        sections.append(f'<section class="{cls}">{banner}{body}</section>')
        toc_entries += [(idx, lvl, hid, text) for lvl, hid, text in toc]

    def entry(lvl, hid, text):
        pg = pages.get(hid, "")
        return f'<li class="l{lvl}"><a href="#{hid}"><span>{html.escape(text)}</span><span class="fill"></span><span class="pg">{pg}</span></a></li>'

    manual = [entry(l, h, t) for i, l, h, t in toc_entries if i == 0]
    guide = [(h, t) for i, l, h, t in toc_entries if i == 1]
    guide_title = entry(1, *guide[0])
    guide_items = "".join(entry(2, h, t) for h, t in guide[1:])
    toc_html = (
        '<section class="toc"><h2 id="contents">Contents</h2>'
        f'<div class="group">Manual</div><ol>{"".join(manual)}</ol>'
        f'<div class="guide-block"><div class="group">Companion guide</div><ol>{guide_title}</ol><ol class="cols">{guide_items}</ol></div></section>'
    )

    css = CSS.read_text(encoding="utf-8").replace("@VERSION@", VERSION)
    return (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>HomeLink Gateway — Installation and User Manual</title>'
        f'<meta name="author" content="HomeLink"><meta name="description" content="HomeLink Gateway {VERSION} installation and user manual">'
        f"<style>{css}</style></head><body>{COVER}{toc_html}{''.join(sections)}</body></html>",
        toc_entries,
    )


def find_chrome():
    for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        p = shutil.which(b)
        if p:
            return p
    sys.exit("Chrome or Chromium is required")


def render(chrome, html_path, pdf_path):
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [
                chrome, "--headless=new", "--disable-gpu", "--no-sandbox" if os.geteuid() == 0 else "--no-first-run",
                f"--user-data-dir={profile}", "--no-pdf-header-footer", "--generate-pdf-document-outline",
                "--run-all-compositor-stages-before-draw", "--virtual-time-budget=10000",
                f"--print-to-pdf={pdf_path}", html_path.as_uri(),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def page_numbers(pdf_path, toc_entries):
    """Find the page each contents entry starts on."""
    text = subprocess.run(["pdftotext", "-layout", str(pdf_path), "-"], check=True, capture_output=True, text=True).stdout
    pages = [re.sub(r"\s+", " ", p) for p in text.split("\f")]
    found, start = {}, 2  # skip cover and contents
    for _, _, hid, title in toc_entries:
        title = re.sub(r"^Part [A-G] — ", "", title)  # rendered as kicker + name
        needle = re.sub(r"\s+", " ", title.replace("**", "").replace("`", "")).strip()
        for p in range(start, len(pages)):
            if needle in pages[p]:
                found[hid] = p + 1
                start = p
                break
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "dist" / "manual" / f"HomeLink-Gateway-Manual-v{VERSION}.pdf"))
    args = ap.parse_args()
    if not shutil.which("pdftotext"):
        sys.exit("pdftotext (poppler) is required")
    chrome = find_chrome()
    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    html_path = out.with_suffix(".html")

    pages = {}
    for _ in range(3):  # contents page numbers settle after one or two passes
        doc, toc = build_html(pages)
        html_path.write_text(doc, encoding="utf-8")
        render(chrome, html_path, out)
        new = page_numbers(out, toc)
        missing = [t for _, _, h, t in toc if h not in new]
        if new == pages:
            break
        pages = new
    if missing:
        print("warning: page not found for:", ", ".join(missing), file=sys.stderr)
    print(out)


if __name__ == "__main__":
    main()
