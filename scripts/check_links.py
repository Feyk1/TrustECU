#!/usr/bin/env python3
"""Check internal Markdown links in a set of files or directories.

Usage:
    python3 scripts/check_links.py README.md docs

Only relative links are checked. External URLs, mailto and pure anchors are
skipped. Exits 1 if any internal target is missing.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def markdown_files(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in targets:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.md")))
        elif path.is_file():
            files.append(path)
        else:
            print(f"warning: not found: {raw}", file=sys.stderr)
    return files


def check_file(path: Path) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    for line_no, line in enumerate(text.splitlines(), start=1):
        for match in LINK_RE.finditer(line):
            target = match.group(1).strip()
            if not target or target.startswith("#"):
                continue
            if SCHEME_RE.match(target) or target.startswith("//"):
                continue

            target = target.split("#", 1)[0]
            if not target:
                continue

            resolved = (path.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"{path}:{line_no}: broken link -> {target}")
    return errors


def main() -> int:
    targets = sys.argv[1:] or ["README.md", "docs"]
    files = markdown_files(targets)
    if not files:
        print("No Markdown files found.", file=sys.stderr)
        return 1

    errors: list[str] = []
    for path in files:
        errors.extend(check_file(path))

    if errors:
        print(f"Broken links: {len(errors)}")
        for error in errors:
            print(error)
        return 1

    print(f"Checked {len(files)} Markdown files: no broken internal links.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
