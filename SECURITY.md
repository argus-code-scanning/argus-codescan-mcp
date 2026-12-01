# Security Policy

## Supported Versions

Security fixes go into the latest release of each package.

| Package | Supported |
|---------|-----------|
| `argus-scan` (PyPI) 0.13.x | ✅ |
| `argus-languages` (PyPI) 0.11.x | ✅ |
| `argus-codescan` (npm) 0.15.x | ✅ |
| Older versions | ❌ Please upgrade |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability in `argus-scan` itself (not in one of the third-party tools it wraps), please report it via one of these channels:

1. **GitHub Private Vulnerability Reporting** — use the "Report a vulnerability" button on the Security tab of this repository.
2. **Email** — send details to `security@gabrielokiri.dev` with the subject `[argus-mcp] Security Vulnerability`.

Please include:

- A description of the vulnerability
- Steps to reproduce
- Potential impact
- Any suggested mitigation

You will receive an acknowledgement within **48 hours** and a full response within **7 days**.

## Scope

Issues in scope:
- The Python MCP server (`packages/python/`)
- The npm wrapper (`packages/npm/`)
- The Go CLI (`packages/go/`)
- The VS Code extension (`extensions/vscode/`)
- The shell script installer (`packages/shell/`)

Issues out of scope (report to the upstream project):
- Vulnerabilities in Semgrep, Bandit, Trivy, OWASP ZAP, Gitleaks, etc.
- Vulnerabilities in MCP itself (report to Anthropic)

## How the project protects its releases

Argus runs on developers' machines and in CI, so a malicious change to it would be a
supply-chain attack on everyone who installs it. These checks are in place:

- **Every change is reviewed.** All code goes through a pull request and needs a review
  from a maintainer listed in [`.github/CODEOWNERS`](.github/CODEOWNERS).
- **Supply-chain guard on every pull request.** The
  [`supply-chain-guard`](.github/workflows/supply-chain-guard.yml) check runs main's copy of
  the guard against the pull request's files, without running any of them. It blocks npm
  install scripts, Python build hooks, dependencies from outside npm/PyPI, binaries,
  hidden Unicode (Trojan Source), long encoded blobs and code that Argus's own malware rules
  flag, and lists every change to workflows, manifests and build scripts for the reviewer.
- **Nothing runs at install time.** The npm package has no `preinstall`/`postinstall`
  scripts, and the Python packages build with plain hatchling (no `setup.py`, no hooks).
- **Pinned CI.** Every GitHub Action is pinned to a full commit SHA, and Dependabot proposes
  updates as reviewed pull requests. Workflows run with a read-only token by default.
- **Traceable releases.** The release workflows publish only from `v*` tags, using npm
  provenance and PyPI trusted publishing, so a package built by CI can be traced back to the
  exact commit and workflow run that built it. Moving every package to this path is
  tracked in #297.

If you think one of these can be bypassed, please report it privately as described above.

## Responsible Disclosure

We kindly ask that you:

- Give us reasonable time to fix the issue before public disclosure
- Not access or modify other users' data during testing
- Not perform denial-of-service attacks

We will publicly acknowledge your contribution in the release notes (unless you prefer to remain anonymous).
