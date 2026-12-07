# GitHub Release v0.15.0 — copy/paste

- **Tag:** `v0.15.0` (from `main`, after this bump is merged)
- **Title:** `v0.15.0: argus fix rls, TLS checks, MCP SDK v2`

---

### Argus v0.15.0

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.15.0 |
| `argus-languages` (PyPI) | 0.13.0 |
| `argus-codescan` (npm) | 0.17.0 |

- **New:** `argus fix rls` writes the Supabase migration that turns Row Level Security on for every public table that doesn't have it. Tables with an owner column also get owner-only policies. It shows a preview by default, writes only with `--write`, and never overwrites a file. Available in both the Python and npm CLIs. (#337)
- **New:** checks for TLS certificate verification turned off (`verify=False`, `rejectUnauthorized: false`, trust-all certificate and hostname checks, and similar) in Python, JavaScript/TypeScript, Java/Kotlin, C#, PHP and Ruby. Thanks @OpeyemiAdeniji. (#331)
- **New:** after a scan in a terminal, Argus asks once a week for feedback. It never asks in CI or for JSON, SARIF or CSV output; set `ARGUS_NO_FEEDBACK=1` to turn it off. PR comments link to the feedback form, and the repo has a feedback issue template. (#336)
- **Changed (PyPI):** the MCP server now uses the `mcp` Python SDK v2 (`mcp>=2,<3`). Tool arguments are checked against each tool's input schema. Thanks @omarelshamy25x. (#320, #333)
- **CI:** the supply-chain guard now checks out fork PRs as data only, and the issue-assignment check can comment on PRs. (#334, #335)

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git tag v0.15.0 && git push origin v0.15.0
```

The tag starts the npm, PyPI and Docker workflows. The `npm` and `pypi` environments wait for maintainer approval under Actions before publishing.
Homebrew picks up argus-scan 0.15.0 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
