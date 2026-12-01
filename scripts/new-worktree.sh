#!/usr/bin/env bash
# Create an isolated worktree for a parallel workstream.
# Usage: ./scripts/new-worktree.sh <slug> [base-branch]
set -euo pipefail

if [ $# -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: $0 <workstream-slug> [base-branch]" >&2
  exit 1
fi

SLUG="$1"
BASE="${2:-main}"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "Not a git repository." >&2
  exit 1
fi

ROOT="$(git rev-parse --show-toplevel)"
BRANCH="feat/${SLUG}"
TARGET="$(dirname "$ROOT")/$(basename "$ROOT")-${SLUG}"

if git show-ref --verify --quiet "refs/heads/${BRANCH}"; then
  echo "Branch already exists: ${BRANCH}" >&2
  exit 1
fi

if [ -e "$TARGET" ]; then
  echo "Target already exists: ${TARGET}" >&2
  exit 1
fi

git worktree add -b "$BRANCH" "$TARGET" "$BASE" >/dev/null

echo "Worktree: ${TARGET}"
echo "Branch:   ${BRANCH} (from ${BASE})"
echo
echo "Next steps:"
echo "  cd ${TARGET}"
echo "  # run the setup and tests before implementing"
echo "  git log --oneline -3"
echo
echo "Cleanup when merged (only after the worktree has no changes):"
echo "  git worktree remove ${TARGET}"
