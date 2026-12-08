# GitHub Release v0.16.0 — copy/paste

- **Tag:** `v0.16.0` (from `main`, after this bump is merged)
- **Title:** `v0.16.0: open redirect rules, quieter scans of bought themes`

---

### Argus v0.16.0

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.16.0 |
| `argus-languages` (PyPI) | 0.14.0 |
| `argus-codescan` (npm) | 0.18.0 |

- **New:** open redirect checks for Express, Flask, Django, Spring/Servlet, ASP.NET, Rails and Go, including `Location` headers. Redirects to the app's own paths (`"/posts/" + id`) are not flagged; a bare `"/" + next` still is. When the file has a redirect check (a relative-path test, host comparison or allowlist), the finding drops to low confidence. Thanks @GammaLO77. (#308)
- **Fixed:** libraries copied into the repo count as library code, like bundles: `bower_components/`, `third_party/`, `vendor(s)/`, `plugins/` and `lib(s)/` under `public/`, `static/` or `assets/`, and any folder there with its own `package.json` or `bower.json`. The ordinary pattern rules skip them; leaked keys, the Supabase `service_role` key and malware rules still run. (#381)
- **Fixed (PyPI):** a project with both `yarn.lock` and `package-lock.json` no longer gets every npm advisory twice: OSV checks `yarn.lock` and leaves `package-lock.json` to npm audit. (#381)
- **Changed:** zero-width and private-use characters in libraries and translation files (`defaults-kh_KM.js`, `locales/`) are lowered one level. Bidi controls and hidden selectors keep full severity everywhere. (#381)
- **Fixed:** no more `SyntaxWarning: invalid escape sequence` lines from JavaScript and Java regex literals like `new RegExp("C\:")`. (#380)
- **Fixed (MCP):** `fail_on` and `format` are declared on every tool that reads them, so AI clients can pass them. A test keeps the schemas and the handlers in sync. Thanks @omarelshamy25x. (#351, #352)
- **Changed (PyPI):** `argus-scan` 0.16.0 needs `argus-languages>=0.14.0`.

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git tag v0.16.0 && git push origin v0.16.0
```

The tag starts the npm, PyPI and Docker workflows. The `npm` and `pypi` environments wait for maintainer approval under Actions before publishing.
Homebrew picks up argus-scan 0.16.0 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
