# Branch protection

`main` is protected with GitHub's classic branch protection (no rulesets).
This page records the settings as applied in the repository, checked
against the GitHub API on 2026-12-18, and the `gh` command that applies
them (CI-8). If you change the settings, update this page in the same
change, and the other way round.

The settings suit a project worked on by the maintainer alone or with an
AI coding agent: every change goes through a pull request and green CI,
but no approving review is required, because GitHub does not let an
author approve their own pull request.

## Required status checks

These are the exact check names produced by the workflows. Keep this list
in sync with job names in `.github/workflows/`.

| Workflow | Check name |
| --- | --- |
| ci | `lint` |
| ci | `test (ubuntu-latest, go 1.26.x)` |
| ci | `test (ubuntu-latest, go 1.27.x)` |
| ci | `test (macos-latest, go 1.26.x)` |
| ci | `test (macos-latest, go 1.27.x)` |
| ci | `test (windows-latest, go 1.26.x)` |
| ci | `test (windows-latest, go 1.27.x)` |
| ci | `e2e (ubuntu-latest)` |
| ci | `e2e (macos-latest)` |
| ci | `e2e (windows-latest)` |
| ci | `fuzz-smoke` |
| ci | `vuln` |
| ci | `license` |
| ci | `build` |
| ci | `docker-build` |
| ci | `mod-tidy` |
| ci | `docs` |
| codeql | `codeql` |
| dependency-review | `dependency-review` |

The `install (ubuntu-latest, docker)`, `install (ubuntu-latest, local)`
and `install (macos-latest, local)` jobs run on every pull request but
are **not** required: they were added after the protection was applied
(#11), and the rule was not changed. To make them required, add them to
the list above and to the command below, and re-run it.

The repository is public, so the `codeql` and `dependency-review` jobs
always run. On a private repository they are skipped unless the repository
variable `ENABLE_CODE_SCANNING` is `true` (they need GitHub Advanced
Security there; DECISIONS.md D-9.5). A skipped job still satisfies a
required check, so they can stay in the list.

When the minimum or latest Go version changes, the `test` check names
change too; update the protection rule at the same time.

## Settings for `main`

| Setting | Value |
| --- | --- |
| Require a pull request before merging | yes |
| Required approving reviews | 0 |
| Dismiss stale approvals when new commits are pushed | yes |
| Require review from code owners | no |
| Require approval of the most recent push | no |
| Require status checks to pass | yes, the checks above |
| Require branches to be up to date before merging | yes (`strict`) |
| Require conversation resolution before merging | yes |
| Require signed commits | no |
| Require linear history | yes |
| Allow force pushes | no |
| Allow deletions | no |
| Apply the rules to administrators | yes (`enforce_admins`) |
| Restrict who can push | no |
| Lock branch | no |

What this means in practice:

- Nobody, the maintainer included, can push to `main` directly. Every
  change is a branch and a pull request, and is merged once the required
  checks pass and every review conversation is resolved.
- A branch that has fallen behind `main` must be updated (merged or
  rebased) before it can be merged, and its checks run again.
- Linear history allows squash and rebase merges only. Pull requests are
  squash-merged; the commit title is the pull request title with its
  number, for example `Prepare release v0.2.4 (#31)`.
- When there are other regular contributors, require one approving review
  and review from code owners (`.github/CODEOWNERS`).

## Repository settings

| Setting | Value |
| --- | --- |
| Visibility | public |
| Merge methods allowed | merge commit, squash, rebase (linear history blocks merge commits on `main`) |
| Squash commit message | pull request title, commit messages as the body |
| Automatically delete head branches | no |
| Allow auto-merge | no |
| Private vulnerability reporting | enabled (used by `SECURITY.md`) |
| Dependabot alerts | enabled |
| Dependabot security updates | disabled (version updates run from `.github/dependabot.yml`) |
| Secret scanning and push protection | disabled |

## Applying with `gh`

Run:

```sh
gh api -X PUT repos/nedmchugh/transporter/branches/main/protection \
  -H "Accept: application/vnd.github+json" --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "checks": [
      {"context": "lint"},
      {"context": "test (ubuntu-latest, go 1.26.x)"},
      {"context": "test (ubuntu-latest, go 1.27.x)"},
      {"context": "test (macos-latest, go 1.26.x)"},
      {"context": "test (macos-latest, go 1.27.x)"},
      {"context": "test (windows-latest, go 1.26.x)"},
      {"context": "test (windows-latest, go 1.27.x)"},
      {"context": "e2e (ubuntu-latest)"},
      {"context": "e2e (macos-latest)"},
      {"context": "e2e (windows-latest)"},
      {"context": "fuzz-smoke"},
      {"context": "vuln"},
      {"context": "license"},
      {"context": "build"},
      {"context": "docker-build"},
      {"context": "mod-tidy"},
      {"context": "docs"},
      {"context": "codeql"},
      {"context": "dependency-review"}
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 0,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "require_last_push_approval": false
  },
  "restrictions": null,
  "required_linear_history": true,
  "required_conversation_resolution": true,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
```

Private vulnerability reporting is enabled with:

```sh
gh api -X PUT repos/nedmchugh/transporter/private-vulnerability-reporting
```

To check the live settings against this page:

```sh
gh api repos/nedmchugh/transporter/branches/main/protection
```
