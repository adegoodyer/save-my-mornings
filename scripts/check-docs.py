#!/usr/bin/env python3
"""Check the docs: links between them work, every requirement has an acceptance test
and the diagrams match the script that draws them."""

import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
problems = []


def prose(path):
    return re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)


def slug(heading):
    return re.sub(r"[^\w\- ]", "", re.sub(r"[`*]", "", heading).strip().lower()).replace(" ", "-")


files = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]
headings = {f: {slug(l.lstrip("#")) for l in prose(f).splitlines() if l.startswith("#")} for f in files}
for f in files:
    for link in re.findall(r"\]\(([^)]+)\)", prose(f)):
        if "://" in link:
            continue
        path, _, anchor = link.partition("#")
        target = (f.parent / path).resolve() if path else f
        if not target.exists() or (anchor and anchor not in headings.get(target, ())):
            problems.append(f"{f.relative_to(ROOT)}: broken link {link}")

code = r"[FILDTRN]\d+"
wanted = set(re.findall(rf"^\| ({code}) \|", (ROOT / "docs/01-requirements.md").read_text(encoding="utf-8"), flags=re.M))
tested = set()
for row in (ROOT / "docs/03-user-acceptance-tests.md").read_text(encoding="utf-8").splitlines():
    cells = [c.strip() for c in row.strip().strip("|").split("|")]
    if row.startswith("|") and len(cells) == 4:
        tested |= set(re.findall(rf"\b{code}\b", cells[3]))
problems += [f"requirement {r} has no acceptance test" for r in sorted(wanted - tested)]
problems += [f"acceptance tests name {r}, which isn't a requirement" for r in sorted(tested - wanted)]

images = ROOT / "docs/images"
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable, images / "src/diagrams.py", tmp], check=True)
    for drawn in pathlib.Path(tmp).glob("*.svg"):
        kept = images / drawn.name
        if not kept.exists() or kept.read_bytes() != drawn.read_bytes():
            problems.append(f"docs/images/{drawn.name} is out of date: run task diagrams")

print("\n".join(problems) or f"docs ok: {len(files)} files, {len(wanted)} requirements")
sys.exit(bool(problems))
