# GitHub Release v0.16.2 — copy/paste

- **Tag:** `v0.16.2` (from `main`, after this bump is merged)
- **Title:** `v0.16.2: fewer SQL false positives, --no-network for SAST`

---

### Argus v0.16.2

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.16.2 |
| `argus-languages` (PyPI) | 0.14.1 |
| `argus-codescan` (npm) | 0.18.1 |

- **Fixed:** `db-sqlalchemy-text-fstring` no longer flags helpers whose names end in "text", such as `_sanitize_xml_text(f"...")` or `render_text(f"...")`. `text(`, `sa.text(` and `sqlalchemy.text(` with an f-string are still reported, and the finding now says how to fix it: bound parameters. Reported by @The-darknova. (#387)
- **Fixed (npm):** `--no-network` / `ARGUS_NO_NETWORK=1` now also skips the one-time Opengrep download for SAST, and `uvx semgrep` runs offline. Before, a scan with `--no-network` on a fresh machine could hang silently while downloading. (#387)
- **Changed (npm):** the Opengrep download prints one line before it starts, gives up after 2 minutes, and no longer leaves a broken binary in the cache when it fails. (#387)
- **Changed (PyPI):** `argus-scan` 0.16.2 needs `argus-languages>=0.14.1`.

Upgrade: `pip install -U argus-scan`, `npx argus-codescan@latest`, or `brew upgrade argus-scan`.

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git fetch && git tag v0.16.2 origin/main && git push origin v0.16.2
```

The tag starts the npm, PyPI and Docker workflows. The `pypi` (twice) and `npm` environments wait for maintainer approval under Actions.
Homebrew picks up argus-scan 0.16.2 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
