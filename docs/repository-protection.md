# Repository protection: recommendations

These settings are **recommendations, not applied**. The 1.1.0 work had no authorization to
change the repository's administrative settings. An administrator applies them in GitHub
under Settings → Rules, or with `gh api`.

## Ruleset for `main`

| Setting | Value | Why |
|---|---|---|
| Restrict deletions and force pushes | on | Keeps history, and the hash-pinned evidence that refers to it |
| Require a pull request before merging | on, at least 1 approval, dismiss stale approvals, approval of the most recent push | No direct push to the release branch |
| Require review from code owners | on, with a `CODEOWNERS` entry for `crates/aegis-core/src/{vault,backup,session,policy,redact,devices}.rs`, `crates/aegis-gateway/`, `crates/aegis-mcp/`, `.github/` | Security-relevant paths always get a named reviewer |
| Require status checks to pass, branch up to date | `rust (ubuntu-24.04, aws)`, `rust (macos-15, default)`, `isolation (linux, separate OS users)`, `providers (…)`, `studio`, `studio (linux, UI flows + native WebDriver)`, `fuzz-smoke`, `supply-chain` | The certifications are the merge gate. No check may be marked optional to get a green build |
| Require signed commits | on | Ties commits to verified keys |
| Require linear history | on | Each release is a readable sequence of atomic commits |
| Block bypass | no bypass list, administrators included | |

## Repository and Actions settings

- **Actions → General:**
  - Workflow permissions: *Read repository contents*. The workflow already declares
    `permissions: contents: read`.
  - Turn off *Allow GitHub Actions to create and approve pull requests*.
  - Restrict actions to those pinned by SHA.
- **Fork pull request workflows:** require approval for first-time contributors. The workflow
  never uses `pull_request_target`; keep it that way.
- **Secret scanning and push protection:** on. This complements the `gitleaks` job. The one
  accepted finding is pinned by exact fingerprint in `.gitleaksignore`.
- **Dependabot alerts and security updates:** on. `cargo deny` and `npm audit` in CI remain the
  gate.
- **Private vulnerability reporting:** on, matching `SECURITY.md`.
- **Tag protection** for `v*`: only maintainers create release tags. A tag `vX.Y.Z` starts
  `.github/workflows/release.yml`, which publishes the release.

## Why they are not applied

They are the repository owner's decision: the development work did not include changing
`main`'s protections or other administrative configuration. Every item above
is reversible and takes an administrator a few minutes.
