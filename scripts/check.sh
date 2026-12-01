#!/usr/bin/env bash
# Local quality gate for the template.
# Run from the repository root: ./scripts/check.sh
# It never commits, pushes or deploys.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

FAIL=0
SKIP=0

section() {
  printf '\n== %s ==\n' "$1"
}

pass() {
  printf 'PASS  %s\n' "$1"
}

fail() {
  printf 'FAIL  %s\n' "$1"
  FAIL=$((FAIL + 1))
}

skip() {
  printf 'SKIP  %s\n' "$1"
  SKIP=$((SKIP + 1))
}

have() {
  command -v "$1" >/dev/null 2>&1
}

section "Git hygiene"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git diff --check && git diff --cached --check; then
    pass "git diff --check (working tree and index)"
  else
    fail "git diff --check (whitespace errors)"
  fi

  staged_bad="$(git diff --cached --name-only | grep -E '(^|/)\.env($|\.)|\.pem$|\.key$|(^|/)secrets/' | grep -vE '(^|/)\.env\.example$' || true)"
  if [ -n "$staged_bad" ]; then
    printf '%s\n' "$staged_bad"
    fail "staged secrets or key files"
  else
    pass "no staged secrets or key files"
  fi
else
  skip "not a git repository"
fi

section "Project hook"
if [ -x scripts/project-check.sh ]; then
  if scripts/project-check.sh; then
    pass "scripts/project-check.sh"
  else
    fail "scripts/project-check.sh"
  fi
else
  skip "scripts/project-check.sh not found (add your stack-specific gate)"
fi

section "Python"
if [ -f pyproject.toml ] || [ -f setup.py ] || [ -f requirements.txt ]; then
  if have ruff; then
    if ruff check .; then pass "ruff"; else fail "ruff"; fi
  else
    skip "ruff not installed"
  fi

  if have mypy && { [ -f mypy.ini ] || [ -f pyproject.toml ] || [ -f setup.cfg ]; }; then
    if mypy .; then pass "mypy"; else fail "mypy"; fi
  else
    skip "mypy not installed or not configured"
  fi

  if have pytest && { [ -d tests ] || [ -d test ]; }; then
    if pytest -q; then pass "pytest"; else fail "pytest"; fi
  else
    skip "pytest not installed or no tests directory"
  fi
else
  skip "no Python project detected"
fi

section "Node"
if [ -f package.json ]; then
  if have npm; then
    if npm run lint --if-present; then pass "npm run lint"; else fail "npm run lint"; fi
    if npm test --if-present; then pass "npm test"; else fail "npm test"; fi
  else
    skip "npm not installed"
  fi
else
  skip "no package.json"
fi

section "Markdown"
if have markdownlint-cli2; then
  if markdownlint-cli2 "README.md" "CONTRIBUTING.md" "CHANGELOG.md" "docs/index.md" "docs/01-architecture.md" "docs/04-decisions.md" "docs/07-status.md" "docs/11-threat-model.md" "docs/12-demo-script.md" "docs/14-project-decisions.md" "docs/15-why-it-matters.md" "docs/adr/*.md"; then
    pass "markdownlint-cli2"
  else
    fail "markdownlint-cli2"
  fi
else
  skip "markdownlint-cli2 not installed (npx --yes markdownlint-cli2 ...)"
fi

section "Links"
if have python3 && [ -f scripts/check_links.py ]; then
  if python3 scripts/check_links.py README.md CONTRIBUTING.md CHANGELOG.md docs; then
    pass "internal links"
  else
    fail "internal links"
  fi
else
  skip "python3 or scripts/check_links.py not available"
fi

section "YAML"
if have yamllint; then
  if yamllint .github .yamllint.yml mkdocs.yml; then pass "yamllint"; else fail "yamllint"; fi
else
  skip "yamllint not installed"
fi

section "Shell"
if have shellcheck; then
  if shellcheck scripts/*.sh; then pass "shellcheck"; else fail "shellcheck"; fi
else
  skip "shellcheck not installed"
fi

printf '\n== Summary ==\n'
printf 'Failures: %d · Skips: %d\n' "$FAIL" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
  printf 'Gate: RED\n'
  exit 1
fi
printf 'Gate: GREEN (skips are not passes; record them)\n'
exit 0
