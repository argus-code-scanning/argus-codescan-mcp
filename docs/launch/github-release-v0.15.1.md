# GitHub Release v0.15.1 — copy/paste

- **Tag:** `v0.15.1` (from `main`, after this bump is merged)
- **Title:** `v0.15.1: quieter scans`

---

### Argus v0.15.1

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.15.1 |
| `argus-languages` (PyPI) | 0.13.1 |
| `argus-codescan` (npm) | 0.17.1 |

- **Fixed:** the pattern rules no longer run on minified and bundled JavaScript (`*.min.js`, `*.bundle.js`, `*.chunk.js`). These files are library or build output, so their `eval`, `innerHTML`, regex and MD5 matches were noise. Leaked provider keys, the Supabase `service_role` key and the malware rules are still checked in bundles, because a key in a bundle ships to every browser. (#346)
- **Fixed:** each vulnerable dependency version gets its own row, pointing at its own entry in the lock file. Before, every version of a package pointed at the same line and showed up as identical rows. Titles now include the version, for example `minimist 1.2.5: 2 known vulnerabilities`. (#346)
- **Fixed:** scans no longer print `SyntaxWarning: invalid escape sequence` lines when the scanned project's Python code has escapes like `"\:"`. (#346)
- **Changed (PyPI):** `argus-scan` 0.15.1 needs `argus-languages>=0.13.1`.

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git tag v0.15.1 && git push origin v0.15.1
```

The tag starts the npm, PyPI and Docker workflows. The `npm` and `pypi` environments wait for maintainer approval under Actions before publishing.
Homebrew picks up argus-scan 0.15.1 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
