# GitHub Release v0.17.0 — copy/paste

- **Tag:** `v0.17.0` (from `main`, after this bump is merged)
- **Title:** `v0.17.0: JUnit XML output, hardened Docker image`

---

### Argus v0.17.0

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.17.0 |
| `argus-languages` (PyPI) | 0.14.2 |
| `argus-codescan` (npm) | 0.19.0 |

- **New: JUnit XML output.** `--format junit` in the Python CLI and the npm CLI, so Jenkins, Azure Pipelines, CircleCI, GitLab, TeamCity and Bitbucket show findings in their test report tabs. Each finding is a test case: findings at or above `--fail-on` are failures (title and fix guidance), the rest are skipped. One test suite per tool, written as UTF-8, with personal data redacted as in SARIF. Thanks @The-darknova for the first contribution! (#386)
  ```bash
  argus scan all . --format junit -o argus-junit.xml --fail-on high
  npx argus-codescan scan all . --format junit --no-csv > argus-junit.xml
  ```
- **Fixed:** `malware-pastebin-payload` flagged any `raw.githubusercontent.com` URL with a `/shell` directory in it, such as `…/packages/shell/install.sh`. It now matches only files named `payload`, `shell` or `backdoor` (`…/shell.sh`, `…/payload`). (#392)
- **Fixed:** Terraform and Ansible scans no longer hang when the scanned folder has a `.terraform` directory. KICS deadlocks when it runs from the folder it scans, so Argus now runs it from a temp directory. (#396)
- **Security (Docker image):** (#392, #394)
  - No more `curl … | sh` from upstream `main` branches: every downloaded tool is a pinned release checked against the project's published sha256, and Nikto is pinned to a commit.
  - gitleaks and KICS are built from source with Go 1.27, clearing their Go standard-library CVEs.
  - KICS works in the image again: before, it failed with `unable to find queries`.
  - Debian 13 base with security updates, and Node 24 from the official image instead of Debian's Node 18. High and critical OS findings went from 253 to 74, and none of the 74 has a Debian fix yet.
  - Patched asteval (sandbox escape reachable through checkov), filelock and pip.
  - Terrascan (archived upstream) and tfsec (replaced by Trivy, which is in the image) are no longer bundled. Argus still uses either one if you install it yourself.
- **Security (PyPI):** the `argus-scan[all-tools]` extra now requires `asteval>=1.0.9` and `filelock>=4.3.0`, so installing the optional scanners doesn't pull in known-vulnerable versions.
- **Docs:** `--format junit` and `--no-network` in the API reference, getting started and npm README. (#391)
- **Changed (PyPI):** `argus-scan` 0.17.0 needs `argus-languages>=0.14.2`.

Upgrade: `pip install -U argus-scan`, `npx argus-codescan@latest`, `docker pull ghcr.io/argus-code-scanning/argus-codescan-mcp:latest`, or `brew upgrade argus-scan`.

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git fetch && git tag v0.17.0 origin/main && git push origin v0.17.0
```

The tag starts the npm, PyPI and Docker workflows. The `pypi` (twice) and `npm` environments wait for maintainer approval under Actions.
Homebrew picks up argus-scan 0.17.0 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
