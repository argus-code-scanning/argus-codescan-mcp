# GitHub Release v0.16.1 — copy/paste

- **Tag:** `v0.16.1` (from `main`, after this bump is merged)
- **Title:** `v0.16.1: patched dependencies`

---

### Argus v0.16.1

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.16.1 |
| `argus-languages` (PyPI) | 0.14.0 (unchanged) |
| `argus-codescan` (npm) | 0.18.0 (unchanged) |

- **Security (PyPI):** `argus-scan` now needs `mcp>=2.2` and `anyio>=4.14.2`, so pip no longer keeps or installs versions with known advisories: mcp GHSA-qx49-fqc8-xw99 (high) and four moderate ones, and anyio GHSA-82r6-8w77-94w6 (critical), GHSA-3w57-8xmc-8v26 (high) and GHSA-5p39-cfhj-2xmp. Argus uses only the MCP stdio transport and none of the affected anyio APIs, so exposure was low, but upgrading is recommended. (#383)
- **Security (repo):** the npm lockfile now has cross-spawn 7.1.2 (GHSA-ghv9-86vm-4v8m, critical on Windows) and the VS Code extension's lockfile has minimatch 11.0.11. Users installing `argus-codescan` from npm already got cross-spawn 7.1.2, so no new npm release is needed. (#383)

Upgrade: `pip install -U argus-scan` or `brew upgrade argus-scan`.

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git fetch && git tag v0.16.1 origin/main && git push origin v0.16.1
```

The tag starts the npm, PyPI and Docker workflows. The `pypi` and `npm` environments wait for maintainer approval under Actions. Only argus-scan is new: the jobs skip argus-languages 0.14.0 and argus-codescan 0.18.0 because they are already published.
Homebrew picks up argus-scan 0.16.1 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
