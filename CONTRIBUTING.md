# Contributing — TrustECU

This document defines how work happens in this repository: branches, commits,
pull requests, review and task closure. It applies to humans and agents.

---

## 1. Before you start

1. Read `docs/01-architecture.md`, `docs/07-status.md` and
   `docs/11-threat-model.md`. Maintainers also read the internal brief and the
   current block in the private development repository.
2. Review the relevant ADRs in `docs/adr/`.
3. Check that the environment boots and tests pass **before** your change:

   ```bash
   make deps
   make docker-image
   make build
   make test
   ```

4. If the change is ambiguous or large, open an issue or propose a plan before
   writing code.

---

## 2. Branches

Trunk-based development with short-lived branches. `main` must always be
deployable.

| Type | Pattern | Example |
| :--- | :--- | :--- |
| Feature | `feat/<slug>` | `feat/jwt-login` |
| Fix | `fix/<slug>` | `fix/race-on-reconnect` |
| Docs | `docs/<slug>` | `docs/adr-index` |
| Refactor | `refactor/<slug>` | `refactor/modbus-client` |
| Chore/infra | `chore/<slug>` | `chore/ci-cache` |
| Release | `release/<version>` | `release/1.2.0` |

Rules:

- One branch = one objective. If you mix two, split them.
- Short-lived: ideally less than 2 days; if it grows, split it.
- Sync with `main` using rebase while the branch is yours and not shared.
- Do not force-push `main` or shared branches.
- Protect `main`: PR + green CI + review (even if you review it yourself,
  leave evidence).

---

## 3. Commits

### 3.1 Format

Conventional Commits 1.0.0:

```text
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

- **Language:** English.
- **Description:** imperative, lowercase, no trailing period. "add", not "added"
  or "adds".
- **Length:** at most 72 characters on the first line.
- **Scope:** optional, noun for the area (`auth`, `api`, `ui`, `db`, `ci`).
- **Body:** explain **why**, do not repeat the diff. Lines at most 100
  characters.
- **Footer:** references, block, breaking changes.

### 3.2 Types

| Type | Use | SemVer |
| :--- | :--- | :--- |
| `feat` | New user-visible functionality | MINOR |
| `fix` | Bug fix | PATCH |
| `docs` | Documentation only | — |
| `style` | Formatting, whitespace, semicolons (no logic change) | — |
| `refactor` | Internal change without behavior change | — |
| `perf` | Performance improvement | PATCH |
| `test` | Add or fix tests | — |
| `build` | Build system or dependencies | — |
| `ci` | CI/CD configuration | — |
| `chore` | Maintenance that does not fit above | — |
| `revert` | Revert a previous commit | — |

Additional types are allowed if the team defines them: `security`, `a11y`,
`i18n`, `release`.

### 3.3 Examples

```text
feat(auth): add JWT login endpoint
```

```text
fix(ws): retry receive after EINTR

FreeRTOS's tick signal interrupts blocking socket calls. Retry with a
deadline instead of failing the handshake.

Refs: #42
Block: B07
```

```text
refactor(parser): extract token validation

No behavior change. Prepares the multi-line string support in B09.
```

```text
feat(api)!: require device tokens on telemetry

BREAKING CHANGE: `POST /telemetry/state` now returns 401 without a
`device_token`. Update firmware clients before deploying.
```

```text
docs: correct the local setup command
```

### 3.4 Blocks and milestones

The plan is divided into blocks (`B01`, `B02`, ...). To keep traceability
without polluting the first line:

- Add `Block: B07` in the footer.
- If the block has a milestone, create an annotated tag when closing it:

  ```bash
  git tag -a checkpoint-b07 -m "Block B07: WebSocket reconnect"
  ```

- Releases use `v<major>.<minor>.<patch>`.

Do not use the old `area 31a: ...` style unless the project requires it; if
migrating, do it in a `docs: standardize commit convention` commit.

### 3.5 Atomicity

A commit must be revertable without dragging unrelated changes.

| Bad | Good |
| :--- | :--- |
| `feat: add login and fix header and update docs` | `feat(auth): add login endpoint` + `fix(ui): align header` + `docs: document login` |
| `wip` | `feat(parser): parse arrays` |
| `fix stuff` | `fix(parser): reject empty arrays` |

Commit early and often **on your branch**; before opening the PR, reorder with
`git rebase -i` if needed.

### 3.6 What not to commit

- `.env`, `.env.*` (except `.env.example`), private keys, tokens.
- Build artifacts, generated binaries, coverage, `node_modules`, `.venv`.
- Local databases, `flash.bin`, unapproved OTA artifacts.
- Editor or operating-system files.
- Unrelated "while I was here" changes.

Before committing:

```bash
git status --short
git diff --check
git diff --cached
```

If a secret reached a commit, **do not delete it with another commit**:
consider the key compromised, rotate it and clean the history with the team's
help.

---

## 4. Pull requests

### 4.1 Size

- Ideal: at most 400 lines of logical diff.
- If larger, split by layer or by verifiable step.
- A PR must have one objective and a reviewable story.

### 4.2 Title and description

- Title uses the same format as a conventional commit.
- Description: what, why, how it was tested, risks and screenshots for UI.
- Use `.github/PULL_REQUEST_TEMPLATE.md`.

### 4.3 Author checklist

- [ ] The PR links to an issue or a plan block.
- [ ] `git diff --check` is clean.
- [ ] Build, tests, lint and type check pass locally.
- [ ] New or updated tests for new behavior or the fixed bug.
- [ ] Documentation updated (README, docs, ADR, changelog when applicable).
- [ ] Maintainers updated the internal progress log.
- [ ] No secrets or generated artifacts.
- [ ] No unrelated changes.
- [ ] Risks and rollback described.

### 4.4 Reviewer checklist

- [ ] Does it solve the stated problem without expanding scope?
- [ ] Are names and comments clear and in English?
- [ ] Are edge cases and errors covered?
- [ ] Do tests verify behavior, not implementation?
- [ ] Are there security, concurrency, data or compatibility risks?
- [ ] Does the documentation match the code?
- [ ] Can the commit/PR be reverted easily?

### 4.5 Review rules

- Comment with severity: `blocker`, `major`, `minor`, `nit`.
- A `nit` should not block merge; a `blocker` must.
- Do not rewrite the author's PR without permission; propose the change.
- Answer every comment or explain why it does not apply.
- Merge uses **squash** by default to keep `main` readable; keep the
  conventional title.

---

## 5. Definition of Done

A task is done when:

- [ ] It meets the block acceptance criteria.
- [ ] Tests pass and cover new behavior and errors.
- [ ] Build, lint and type check pass.
- [ ] Visible documentation is updated.
- [ ] Maintainers recorded the block entry in the internal progress log.
- [ ] The commit follows the convention and is in `main` (or in an approved PR).
- [ ] No secrets, artifacts or unrelated changes.
- [ ] Critical code was reviewed by a human.
- [ ] Verification evidence was recorded (command + result).

---

## 6. Closing a block

1. Run the gate:

   ```bash
   ./scripts/check.sh
   ```

2. Maintainers update the internal progress log using the project template.
3. Update README/docs if visible behavior changed.
4. Create an ADR if the decision is costly to reverse.
5. Commit and tag:

   ```bash
   git add -A
   git commit -m "feat(scope): close B07 with reconnect backoff"
   git tag -a checkpoint-b07 -m "Block B07: reconnect backoff"
   ```

6. **Do not push or deploy without confirmation.**

---

## 7. Releases

- **SemVer**: `MAJOR.MINOR.PATCH`.
- `CHANGELOG.md` follows Keep a Changelog and is updated in the release PR.
- Annotated tag: `git tag -a v1.2.0 -m "Release 1.2.0"`.
- A release is published only if CI is green and the changelog is complete.
- Document rollback before deploying.

---

## 8. Security

- Never share secrets in issues, PRs, logs or screenshots.
- Use `.env.example` to document variables, never real values.
- Review new dependencies: maintenance, license, size and attack surface.
- Report vulnerabilities privately to the maintainer, not in a public issue.
- If the project handles personal data, money or physical devices, add a threat
  model and a security ADR.

---

## 9. Communication

- Be specific: paths, commands, output and next step.
- If you cannot finish, leave the work in a coherent state and document the
  blocker.
- If you change direction, explain why and update the plan.
- If you find an unrelated bug, record it; do not fix it silently inside the
  same PR.
