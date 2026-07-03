from markdown_it import MarkdownIt
from bs4 import BeautifulSoup
import re


def make_parser():
    md = MarkdownIt("commonmark")
    md.options["html"] = True
    return md

def parse_html_inline_to_segments(html_fragment: str):
    soup = BeautifulSoup(html_fragment, "html.parser")
    out = []

    def walk(node):
        if getattr(node, "name", None) is None:
            txt = str(node)
            if txt:
                out.append({"type": "text", "text": txt})
            return
        for ch in node.children:
            walk(ch)

    for ch in soup.contents:
        walk(ch)
    return out


def parse_segments(md_text: str):
    md = make_parser()
    tokens = md.parse(md_text)
    segments = []

    def add(seg):
        if seg["type"] == "text" and segments and segments[-1]["type"] == "text":
            segments[-1]["text"] += seg["text"]
        else:
            segments.append(seg)

    for t in tokens:
        if t.type == "fence":
            add({
                "type": "code",
                "inline": False,
                "lang": (t.info or "").strip() or None,
                "text": t.content
            })
            continue

        if t.type == "code_block":
            add({
                "type": "code",
                "inline": False,
                "lang": None,
                "text": t.content
            })
            continue

        if t.type == "inline":
            for c in (t.children or []):
                if c.type == "text":
                    add({"type": "text", "text": c.content})
                elif c.type == "code_inline":
                    add({"type": "code", "inline": True, "lang": None, "text": c.content})
                elif c.type in ("softbreak", "hardbreak"):
                    add({"type": "text", "text": "\n"})
                elif c.type == "html_inline":
                    for seg in parse_html_inline_to_segments(c.content):
                        add(seg)

    return segments

def seperate_markdown_to_text_and_code(md_text: str):
    segments = parse_segments(md_text)
    texts = []
    codes = []
    for seg in segments:
        if seg["type"] == "text":
            texts.append(seg["text"])
        elif seg["type"] == "code":
            codes.append(seg["text"])
    return texts, codes
