#!/usr/bin/env bash
# Build or serve the public documentation site.
# Usage: ./scripts/docs.sh [build|serve]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v mkdocs >/dev/null 2>&1; then
  echo "mkdocs not found. Install the docs dependencies:" >&2
  echo "  python3 -m pip install -r docs/requirements.txt" >&2
  exit 1
fi

case "${1:-build}" in
  build)
    mkdocs build --strict
    ;;
  serve)
    shift
    mkdocs serve "$@"
    ;;
  *)
    echo "Usage: $0 [build|serve]" >&2
    exit 1
    ;;
esac
