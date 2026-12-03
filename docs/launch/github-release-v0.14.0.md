# GitHub Release v0.14.0 — copy/paste

- **Tag:** `v0.14.0` (from `main`, after this bump is merged)
- **Title:** `v0.14.0: risky migration checks, Node 22+`

---

### Argus v0.14.0

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.14.0 |
| `argus-languages` (PyPI) | 0.12.0 |
| `argus-codescan` (npm) | 0.16.0 |

- **Breaking (npm):** `argus-codescan` now needs Node.js 22 or later. Node 20 reached end-of-life in April 2026. (#329)
- **New:** risky database migration checks. Migrations that hard-code a schema name, or that drop a unique index or CHECK constraint without recreating it, are flagged in TypeORM, Knex, Sequelize, Alembic, Rails, Flyway and goose migrations. Rules can now be limited to certain paths with a `paths:` regex. (#321, #322)
- **Fix:** `pci-pan-in-source` now needs card context and a valid card length for the network, so IDs and order numbers aren't reported as card numbers. (#306)
- **Fix:** PR scans now include changed files whose names aren't ASCII. (#310)
- **Security:** pull requests now go through a supply-chain guard that blocks install scripts, non-registry dependencies, hidden Unicode, binaries and malware findings. Actions are pinned to commit SHAs, and releases need maintainer approval. (#311)

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git tag v0.14.0 && git push origin v0.14.0
```

The tag starts the npm, PyPI and Docker workflows. The `npm` and `pypi` environments wait for maintainer approval under Actions before publishing.
Homebrew picks up argus-scan 0.14.0 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
