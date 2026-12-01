#!/usr/bin/env bash
# Create the next Architecture Decision Record.
# Usage: ./scripts/new-adr.sh "Short title in English"
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADR_DIR="$ROOT/docs/adr"

if [ $# -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: $0 \"Short title in English\"" >&2
  exit 1
fi

TITLE="$*"
TEMPLATE="$ADR_DIR/000-template.md"

if [ ! -f "$TEMPLATE" ]; then
  echo "Template not found: $TEMPLATE" >&2
  exit 1
fi

SLUG="$(printf '%s' "$TITLE" \
  | tr '[:upper:]' '[:lower:]' \
  | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//' \
  | cut -c1-60)"

if [ -z "$SLUG" ]; then
  echo "Could not derive a slug from: $TITLE" >&2
  exit 1
fi

LAST="$(find "$ADR_DIR" -maxdepth 1 -type f -name 'adr-*.md' \
  | sed -E 's/.*adr-([0-9]+)-.*/\1/' \
  | sort -n \
  | tail -1)"

if [ -z "$LAST" ]; then
  NEXT=1
else
  NEXT=$((10#$LAST + 1))
fi

NUM="$(printf '%03d' "$NEXT")"
FILE="$ADR_DIR/adr-$NUM-$SLUG.md"

if [ -e "$FILE" ]; then
  echo "Already exists: $FILE" >&2
  exit 1
fi

AUTHOR="$(git config user.name 2>/dev/null || printf '%s' "${USER:-unknown}")"
DATE="$(date +%F)"
SAFE_TITLE="$(printf '%s' "$TITLE" | sed -e 's/[\\&|]/\\&/g')"

sed \
  -e "s|^# ADR-000 — Template|# ADR-$NUM — $SAFE_TITLE|" \
  -e "s|^- \*\*Date:\*\* YYYY-MM-DD|- **Date:** $DATE|" \
  -e "s|^- \*\*Decision makers:\*\* Francisco Torres|- **Decision makers:** $AUTHOR|" \
  "$TEMPLATE" > "$FILE"

echo "Created: $FILE"
echo
echo "Next steps:"
echo "  1. Fill in context, decision, alternatives and consequences."
echo "  2. Add a row to docs/adr/README.md and docs/04-decisions.md."
echo "  3. Keep the status as Proposed until the human approves it."
