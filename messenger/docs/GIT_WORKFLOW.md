# DNA Connect - Git Workflow

**Historical guide date:** 2026-04-24 | **Current-rule reconciliation:** 2026-11-13

Root `CLAUDE.md` governs Git authority and verification. DNA Connect and its Flutter app are frozen/EOL; the C library remains built for affected DNAC/shared work under `messenger/CLAUDE.md`. The historical example below is retained as an example of the former guide, not a current release procedure.

---

## Team Workflow

DNA Connect is developed by a **collaborative team**. Our workflow prioritizes:
- **Merge over rebase** - Preserve commit history for team visibility
- **Clear communication** - Document changes thoroughly
- **Authorised delivery** - Follow root `CLAUDE.md` ownership, permission and dual-repository delivery rules

---

## Branches

- `main` - Stable, production-ready code
- `feature/*` - New features (e.g., `feature/web-messenger`)
- `fix/*` - Bug fixes

**Integration Strategy:**
- **Prefer `git merge`** over `git rebase` to preserve team commit history
- Use merge commits to maintain context of feature development
- Only rebase local unpushed commits if needed for cleanup

---

## Commit Messages

**Format:**
```
type(scope): Short summary (vX.Y.Z) [BUILD]

Detailed description:
- What changed
- Why it changed
- Any breaking changes

Co-Authored-By: Claude <noreply@anthropic.com>
```

**Commit Types:** `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `debug`

**Tags and release scope:**
- `[BUILD]` applies only to changes touching the messenger/app build under root `CLAUDE.md`; the CI workflow also has an explicit GitLab web-trigger path.
- `[RELEASE]` / `[ENFORCED]` are legacy markers from the historical guide. `release` / `release enforced` commands are retired; these markers do not establish a supported release flow or permission to deploy.
- A push is not a release. Nodus version-title convention is `release(nodus): <version>`; root `CLAUDE.md` states that a Nodus release flow is future work.

**Version in Message:** Include version bump in parentheses: `feat: something (v0.11.5) [BUILD]`

**Historical example (preserved):**
```
feat: Add GEK group encryption (v0.9.50) [BUILD]

- Implement AES-256 shared keys for groups
- 200x performance improvement for large groups
- Kyber1024 key wrapping per member
- Dilithium5 owner signatures
- 57/57 unit tests passing

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
```

---

## Pre-Commit Checklist

1. Select builds and tests from the changed behaviour and its affected callers/dependencies under root `CLAUDE.md` TESTS. Run a full suite only when the affected scope justifies it.
2. Preserve the required consensus and memory-safety checks when the change affects those properties; Linux/Windows builds and Valgrind are not blanket requirements for every documentation or component change.
3. Update affected documentation and record the checks actually run and remaining gaps before committing within existing authority.

---

## Push to Both Repos (Authorised Deliveries)

For a delivery already authorised under root `CLAUDE.md` **PERMISSIONS AND BUDGET**, its authorised session pushes to **both** GitLab and GitHub, **GitLab FIRST** (CI runs there). Subagents never push. Existing permission remains valid within its stated scope; verify the outgoing commits belong to that delivery before pushing:

```bash
git push gitlab main    # GitLab FIRST (primary: CI/CD, builds)
git push origin main    # GitHub second (mirror: public, community)
```

**NEVER** push only to GitHub. GitLab is the primary repo where CI pipelines run.

**Or use the script:**
```bash
./push_both.sh
```

The script:
- Checks for uncommitted changes
- Verifies remotes are configured
- Pushes to both repos
- Color-coded output

---

## Remote Setup

If remotes are not configured:

```bash
git remote add gitlab ssh://git@gitlab.cpunk.io:10000/cpunk/dna.git
git remote add origin git@github.com:nocdem/dna.git
```

Verify:
```bash
git remote -v
```

---

## Version Bumping

Each component has its own independent version. Only bump the version of the component that changed:

| Component | Version File | Format |
|-----------|-------------|--------|
| C Library | `include/dna/version.h` | `MAJOR.MINOR.PATCH` |
| Flutter App (frozen/EOL; no new releases) | `dna_messenger_flutter/pubspec.yaml` | Historical `X.Y.Z+NNN` |
| Nodus | `../nodus/include/nodus/nodus_types.h` | `MAJOR.MINOR.PATCH` |
| DNAC | `../dnac/include/dnac/version.h` | `MAJOR.MINOR.PATCH` |

**Which number to bump:**
- **PATCH**: Bug fixes, small features, improvements
- **MINOR**: Major new features, significant API changes
- **MAJOR**: Breaking changes, production release

**Historical Flutter versionCode:** the `+NNN` suffix was required to increase for Play Store delivery. The app is now frozen with no new releases; this is not an instruction to resume delivery.

---

## Git Safety Protocol

**NEVER:**
- ❌ Update git config without permission
- ❌ Amend commits, force-push or run `git reset`; use corrective commits only
- ❌ Skip hooks (`--no-verify`, `--no-gpg-sign`)
- ❌ Force push to main/master
- ❌ Treat authorship as an exception to the no-amend rule

**ALWAYS:**
- ✅ Make corrective commits; root `CLAUDE.md` prohibits amend regardless of authorship
- ✅ Use heredoc for commit messages (proper formatting)
- ✅ Commit only within existing operator authority; root `CLAUDE.md` includes standing delivery permission for the specified extension/web-wallet scope

---

## Creating Pull Requests

Use `gh` CLI for GitHub operations:

```bash
# Create PR
gh pr create --title "Add feature X" --body "Description"

# View PR
gh pr view 123

# Check status
gh pr status
```

**PR Body Template:**
```markdown
## Summary
- Bullet points of changes

## Test Plan
- [ ] Manual testing steps
- [ ] Unit tests passing
- [ ] Cross-platform tested

🤖 Generated with [Claude Code](https://claude.com/claude-code)
```

---

## Common Git Commands

```bash
# Status
git status

# Diff
git diff
git diff --staged

# Log
git log --oneline -10
git log --graph --oneline --all

# Branch management
git checkout -b feature/new-feature
git branch -d old-feature

# Merge (preferred for team workflow)
git checkout main
git merge feature/new-feature  # Creates merge commit

# Stash
git stash
git stash pop
git stash list

# Pull with merge (preferred)
git pull --no-rebase  # Use merge strategy
```

---

**See also:**
- `messenger/CLAUDE.md` — development guidelines (code style, testing, i18n)
- [push_both.sh](../push_both.sh) - Automated dual-repo push script
