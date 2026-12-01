#!/usr/bin/env bash
# Replace the main placeholders in the template.
# Usage: ./scripts/init.sh "Project Name" ["project-slug"]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ $# -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: $0 \"Project Name\" [\"project-slug\"]" >&2
  exit 1
fi

NAME="$1"
SLUG="${2:-$(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')}"
AUTHOR="$(git config user.name 2>/dev/null || printf '%s' "${USER:-unknown}")"
DATE="$(date +%F)"

python3 - "$ROOT" "$NAME" "$SLUG" "$AUTHOR" "$DATE" <<'PY'
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
name, slug, author, date = sys.argv[2:6]
replacements = {
    "TrustECU": name,
    "trustecu": slug,
    "Francisco Torres": author,
    "2026-11-27": date,
}

skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "site", "_site", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
binary_ext = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".bin", ".zip", ".gz", ".ico"}

changed = 0
remaining = set()

for path in root.rglob("*"):
    if not path.is_file():
        continue
    if any(part in skip_dirs for part in path.parts):
        continue
    if path.suffix.lower() in binary_ext:
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        continue

    new_text = text
    for old, new in replacements.items():
        new_text = new_text.replace(old, new)

    if new_text != text:
        path.write_text(new_text, encoding="utf-8")
        changed += 1

    for marker in ("{{", "}}"):
        if marker in new_text:
            import re
            remaining.update(re.findall(r"\{\{[A-Z0-9_]+\}\}", new_text))

print(f"Updated files: {changed}")
print(f"Project: {name} ({slug})")
print(f"Author: {author}")
print(f"Date: {date}")
if remaining:
    print("\nRemaining placeholders (review each one):")
    for item in sorted(remaining):
        print(f"  {item}")
else:
    print("\nNo placeholders left.")
PY

echo
echo "Next: read docs/00-project-brief.md and fill in the project details."
