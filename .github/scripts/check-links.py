#!/usr/bin/env python3
"""Fails when a relative link in a Markdown file points at a file that does not exist.
Checks README.md, the other top-level *.md files, and docs/, images/ and spike/."""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parents[2]
pages = [*root.glob("*.md"), *root.glob("docs/**/*.md"), *root.glob("images/*.md"), *root.glob("spike/*.md")]
link = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
broken = []
for page in pages:
    text = re.sub(r"```.*?```", "", page.read_text(), flags=re.S)
    for target in link.findall(text):
        if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            continue
        path = target.split("#")[0]
        if not (page.parent / path).exists():
            broken.append(f"{page.relative_to(root)}: {target}")
print("\n".join(broken) or f"{len(pages)} pages checked, every relative link resolves")
sys.exit(1 if broken else 0)
