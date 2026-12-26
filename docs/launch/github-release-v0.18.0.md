# GitHub Release v0.18.0 — copy/paste

- **Tag:** `v0.18.0` (from `main`, after this bump is merged)
- **Title:** `v0.18.0: runtime guard, actively exploited CVEs, Zip Slip and web server checks`

---

### Argus v0.18.0

| Package | Version |
|---|---|
| `argus-scan` (PyPI, Homebrew) | 0.18.0 |
| `argus-languages` (PyPI) | 0.15.0 |
| `argus-codescan` (npm) | 0.20.0 |

- **New: runtime guard.** Three checks you call from your own app while it runs. They need no config and make no network calls. (#417)
  - `scanPrompt` finds prompt injection and jailbreaks: instruction overrides, DAN and developer-mode personas, system-prompt extraction, fake chat delimiters. It also catches the same attacks hidden in Base64, hex, leetspeak or invisible Unicode. It returns `safe`, `riskScore`, `threatType` and `reason`.
  - `scanDataLeakage` finds or masks API keys, database URLs, cards, SSNs, emails, phone numbers and system-prompt text repeated in replies, as `[REDACTED_TYPE]`.
  - `scanAndSanitizeImage` accepts only real JPEG, PNG and WebP files. It rejects an `.exe` named `.jpg`, SVG, polyglots, appended archives and decompression bombs, and removes EXIF and GPS data.
  - Middleware for Express, FastAPI/Starlette and Flask. Guide: [docs/runtime-guard.md](https://github.com/argus-code-scanning/argus-codescan-mcp/blob/main/docs/runtime-guard.md).
  ```ts
  import { scanPrompt, scanDataLeakage } from "argus-codescan/guard";
  if (!scanPrompt(userText).safe) throw new Error("prompt rejected");
  ```
  ```python
  from argus.guard import scan_prompt, scan_data_leakage   # pip install "argus-scan[image]" for image re-encoding
  ```
- **New: actively exploited CVEs.** A dependency finding whose CVE is in CISA's Known Exploited Vulnerabilities catalog is raised to critical, titled `Actively exploited: …`, and listed under `known_exploited` in JSON. The catalog is downloaded and matched locally, only when a scan finds a CVE. (#407)
- **New: Zip Slip** in Python, JS/TS, PHP and C#: archive entries extracted without checking the path. Safe forms such as `tarfile` with `filter="data"` are not reported. Thanks @The-darknova! (#408)
- **New: web server config checks** for IIS `web.config`, Tomcat `tomcat-users.xml` and manager apps, and Caddyfiles: detailed errors, debug compilation, directory browsing, default Tomcat passwords, an exposed manager app, and `file_server browse`. Thanks @ppcvote! (#412)
- **New: `--group-by rule`** prints one row per rule with its count and top files, for triaging big reports. JSON output stays compatible. Thanks @ppcvote! (#398)
- **New: Android and iOS checks.** `android:debuggable="true"` in release manifests (#400), plus Keychain items that are always accessible and tokens stored in `UserDefaults` (#405). Thanks @XY-code1!
- **Fixed:** detect-secrets found nothing when the scanned folder was outside the current Git repository. (#416)
- **Fixed:** with `--min-severity`, the closing total now matches the findings shown. (#409)
- **Fixed:** the MCP server returns an invalid-params error for unknown resource URIs instead of an internal error. (#414)
- **Fewer false positives:** public contact addresses such as `support@` and `mailto:` links in UI files are reported at a lower severity. Thanks @20vaidehiv-lgtm! (#353)
- **Fix guidance** added to the PCI and Dart rules. Thanks @salimkhandev! (#399)
- **Changed (PyPI):** `argus-scan` 0.18.0 needs `argus-languages>=0.15.0`.

Upgrade: `pip install -U argus-scan`, `npx argus-codescan@latest`, `docker pull ghcr.io/argus-code-scanning/argus-codescan-mcp:latest`, or `brew upgrade argus-scan`.

---

## Publish

```bash
git checkout main && git pull
python3 scripts/versions.py show
git fetch && git tag v0.18.0 origin/main && git push origin v0.18.0
```

The tag starts the npm, PyPI and Docker workflows. The `pypi` (twice) and `npm` environments wait for maintainer approval under Actions.
Homebrew picks up argus-scan 0.18.0 by itself: the tap's daily `update-argus-scan.yml` updates the formula once the release has been on PyPI for 24 hours.
