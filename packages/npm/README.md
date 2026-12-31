# argus-codescan

Security scanner for **React, Next.js, and Node.js** projects. Works on **Windows, macOS, and Linux** — no Python, no Homebrew, no manual installs.

```bash
npm install -D argus-codescan
npx argus-codescan scan all .
```

npm: https://www.npmjs.com/package/argus-codescan

> **SARIF export, `.argus.yml` policy, baseline diff, and DB security rules** are in the Python package: `pip install argus-scan` (v0.2+). See [features roadmap](https://github.com/argus-code-scanning/argus-codescan-mcp/blob/main/docs/features-roadmap.md).

---

## Install

```bash
# In your project
npm install -D argus-codescan

# Or run without adding to package.json
npx argus-codescan scan all .
```

Requires **Node.js 18+**.

---

## Quick start

```bash
npx argus-codescan scan sca .       # dependency vulnerabilities
npx argus-codescan scan sast .      # source code (JS/TS/JSX)
npx argus-codescan scan secrets .   # leaked API keys & tokens
npx argus-codescan scan all .       # everything above
npx argus-codescan scan vibe .      # launch check for apps built with AI tools: score + fix prompts
npx argus-codescan unit-test .      # is the app tested? testing score + prompts that write the tests
npx argus-codescan scan pii .       # personal data hardcoded in code, config and fixtures
npx argus-codescan scan privacy .   # GDPR/CCPA patterns: trackers, consent, deletion, retention
npx argus-codescan tools            # show what's bundled
```

Every scan **writes a CSV report** automatically to your working directory.

---

## Usage by scan type

### Local review (`review`)

Review whole changed files with the existing npm SAST and secrets scanners.

```bash
npx argus-codescan review .
npx argus-codescan review . --staged --no-csv
npx argus-codescan review . --base main --format json
```

The optional path locates the Git repository, and review covers changes throughout
that repository. By default, it scans tracked changes against `HEAD` plus untracked
files that Git does not ignore. `--staged` scans the contents stored in the Git
index, even when the working copy has later edits. `--base REF` includes changes
from `REF...HEAD`, uncommitted changes and untracked files. The two selection
options cannot be combined.

Deleted files, symlinks, submodules and generated dependency directories are skipped;
the skipped symlinks and submodules are listed in the report.
Selected files are copied into a temporary tree that is removed after the scanners
finish, including when a scanner fails. Findings retain repository-relative paths.
Existing scan output options apply, including automatic CSV output and `--no-csv`.
Exit codes follow scan: 1 when findings meet the --fail-on threshold (default never) or on a review error, otherwise 0.

Git must be installed and available on `PATH`. This command runs SAST and secrets
scanners only; use `argus review` from the Python package for malware scanning and
full tool coverage. The existing deep SAST engine may download Opengrep and obtain
rules through its normal scan behaviour.

### SCA — dependency scan (`scan sca`)

Check `package.json` dependencies for known CVEs (uses npm audit).

```bash
npx argus-codescan scan sca .
npx argus-codescan scan sca . --output ./reports/deps.csv
```

**Finds:** vulnerable packages (e.g. js-yaml, next, postcss, transitive deps).

---

### SAST — source code scan (`scan sast`)

Scan your JavaScript / TypeScript / JSX / TSX source files.

```bash
npx argus-codescan scan sast .
npx argus-codescan scan sast ./src --fail-on high
```

**Runs automatically (no extra install):**

| Scanner | What it checks |
|---------|----------------|
| **argus-native** | SQL injection patterns, XSS, eval/exec, weak crypto, hardcoded secrets, CORS |
| **eslint-security** | Unsafe regex, child_process, eval, prototype issues in JS/JSX |
| **opengrep** | Auto-downloads on first scan (Semgrep-compatible deep rules, no pip); `--no-network` skips it |

**File types:** `.js` `.jsx` `.ts` `.tsx` `.mjs` `.cjs`, plus `.py` `.java` `.kt` `.go` `.rs` `.php` `.rb` `.cs` and Spring config with the built-in rules (see [Java, Kotlin, Go, Rust…](#java-kotlin-go-rust-php-flutter-terraform-ansible))

---

### Apps built with AI tools (`scan vibe`)

A launch check for apps built with Cursor, Claude Code, Lovable, Bolt, v0 or Replit. It looks for:
- Supabase tables without RLS, and policies of `(true)`;
- open or test-mode Firebase rules;
- secret keys in `NEXT_PUBLIC_` / `VITE_` variables or browser code;
- routes and server actions that change data without an auth check;
- secrets and cookies.

You get a 0–100 safety score, a plain fix for each problem, and a prompt to paste into your AI tool. Secret values are masked in every prompt. Same checks, rule ids and score as `argus scan vibe` in the Python package. `--format json` returns the score and prompts as data, and `--fail-on high` blocks a deploy.

### Is the app tested? (`unit-test`)

`npx argus-codescan unit-test .` reads the project, runs nothing, and checks for:
- no test runner, or the placeholder `npm test`;
- routes and server actions that change data and have no test;
- tests that assert nothing;
- `.only` or `.skip` left in;
- CI that never runs the tests;
- no end-to-end test for login or checkout.

You get a 0–100 testing score and a prompt per item that writes the tests. `--fail-under 50` fails a CI job when the score is below 50, and `--format json` returns the score and prompts as data. Same checks, rule ids and score as `argus unit-test` in the Python package.

### Personal data and privacy (`scan pii`, `scan privacy`)

Same checks and rule ids as `argus scan pii` / `argus scan privacy` in the Python package (the rules are generated from the same YAML packs).

- **`scan pii`**: real-looking emails, phone numbers, US SSNs, UK NI numbers, names and street addresses in code and data files (JSON/YAML/CSV/.env/SQL), PII in logs, and Luhn-valid card numbers. Example domains, fake values and documentation `example:` lines are ignored; in tests only ID numbers are reported.
- **`scan privacy`**: trackers without a consent mechanism, user endpoints without data deletion or export, Prisma models with no retention field, fingerprinting, non-EU storage. Code patterns, not a legal assessment.

Every `scan sast` / `scan all` also checks insecure session-cookie flags and personal data written to logs.

### Secrets scan (`scan secrets`)

Find hardcoded credentials in your codebase.

```bash
npx argus-codescan scan secrets .
npx argus-codescan scan secrets . --output ./reports/secrets.csv
```

**Finds:** API keys, AWS keys, private keys, passwords, tokens in source files.

---

### Full scan (`scan all`)

Run SCA + SAST + secrets in one command.

```bash
npx argus-codescan scan all .
npx argus-codescan scan all . --fail-on high --output ./reports/full.csv
```

---

## React / Next.js project setup

Add to `package.json`:

```json
{
  "devDependencies": {
    "argus-codescan": "^0.4.4"
  },
  "scripts": {
    "security:scan": "argus-codescan scan sca . --output ./reports/deps.csv",
    "security:code": "argus-codescan scan sast . --output ./reports/code.csv",
    "security:secrets": "argus-codescan scan secrets . --output ./reports/secrets.csv",
    "security:all": "argus-codescan scan all . --output ./reports/full.csv"
  }
}
```

Run:

```bash
npm run security:scan      # dependencies only
npm run security:code      # source code only
npm run security:all       # full audit
```

Add `reports/` to `.gitignore` if you don't want CSV files committed.

---

## CLI options

| Option | Description |
|--------|-------------|
| `--output`, `-o FILE` | CSV output path (default: `argus-<type>-<timestamp>.csv`) |
| `--no-csv` | Skip writing CSV file |
| `--format json` | Print JSON to terminal instead of table |
| `--format csv` | Print CSV to terminal |
| `--format junit` | Print JUnit XML (Jenkins, Azure Pipelines, CircleCI, GitLab test reports); use with `--no-csv` |
| `--no-network` | No network calls: skips the OSV dependency lookup and the Opengrep download (also `ARGUS_NO_NETWORK=1`) |
| `--fail-on high` | Exit code 1 if high+ findings (for CI/CD) |
| `--fail-on-low-confidence` | Also let low-confidence rule matches trigger `--fail-on` |

Examples:

```bash
npx argus-codescan scan all . --format json
npx argus-codescan scan sast . --no-csv
npx argus-codescan scan sca . --fail-on moderate
npx argus-codescan scan all . --format junit --no-csv > argus-junit.xml
```

### Cutting false positives

- **Ignore one finding** with a comment on the line, or on the line above. A reason is required:

  ```js
  const password = "changeme"; // argus-ignore[hardcoded-password]: local dev default
  ```

  `argus-ignore: reason` (no rule list) covers every rule on that line. Suppressed findings are listed under `suppressed` in the JSON report. ESLint and Opengrep findings use their own `eslint-disable-next-line` and `nosemgrep` comments.
- **Tests, docs and bundles count less.** Findings under `tests/`, `__tests__/`, `fixtures/`, `docs/`, `examples/`, in `*.test.ts` / `*.spec.js` files and in `*.min.js` bundles are lowered one severity level and tagged `in test`, `in docs` or `in generated`.
- **Low-confidence rules** (such as the broad `command-injection` rule) are still reported but don't fail `--fail-on` unless you add `--fail-on-low-confidence`.

The CSV report has `confidence` and `context` columns.

---

## Runtime guard

Checks for your own app's traffic: prompt injection, leaked secrets and personal data, and unsafe image uploads.

```ts
import { scanPrompt, scanDataLeakage, scanAndSanitizeImage, promptGuard, redactResponses, imageGuard } from "argus-codescan/guard";

scanPrompt(userText);                                  // { safe, riskScore, threatType, reason, signals }
scanDataLeakage.redact(modelReply).redacted;           // "key [REDACTED_OPENAI_KEY]"
await scanAndSanitizeImage(buffer, { filename });      // { safe, format, threats, metadataRemoved, sanitized, ... }

app.use(express.json(), promptGuard(), redactResponses());
app.post("/avatar", upload.single("avatar"), imageGuard(), handler);
```

Install `sharp` as well if you want uploads re-encoded. Without it, metadata is still removed. See the [runtime guard guide](https://github.com/argus-code-scanning/argus-codescan-mcp/blob/main/docs/runtime-guard.md).

## CI/CD (GitHub Actions)

```yaml
- name: Security scan
  run: |
    npm install
    npx argus-codescan scan all . --fail-on high --output ./reports/security.csv
```

---

## MCP server (optional — for Cursor / Claude)

For AI-assisted scanning, use the Python MCP server:

```bash
pip install argus-scan
argus mcp
```

Or configure Cursor (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "argus": { "command": "uvx", "args": ["argus-scan", "mcp"] }
  }
}
```

The **npm package** is for direct CLI scanning in Node projects — no MCP required.

---

## Java, Kotlin, Go, Rust, PHP, Flutter, Terraform, Ansible?

**Java / Kotlin / Go / Rust** are covered here too, with the same rules (and rule ids) as the Python package, generated from its rule packs:

- **Java / Kotlin:** SQL built from strings, XXE (low confidence when DTDs are turned off), SpEL / OGNL / MVEL / script-engine injection, Jackson default typing, XStream and SnakeYAML deserialization, `Cipher.getInstance("AES")` (ECB) and fixed IVs, Zip Slip, LDAP injection, path traversal, JJWT tokens parsed without a signature, Spring Security `permitAll()` on everything, `web.ignoring()`, CSRF disabled, `@PermitAll`, `@CrossOrigin` for any origin, JSP web shells, Android WebView bridges and file access, `MODE_WORLD_READABLE`, and Spring Boot config (`application*.properties` / `*.yml`: plaintext passwords and secrets, Actuator exposing every endpoint, the H2 console enabled).
- **Go:** SQL built with `+` or `fmt.Sprintf` (database/sql, sqlx, GORM), `template.HTML` escaping bypass, path traversal and Zip Slip, SSRF from request input, CORS `*`, hardcoded JWT keys and secret fallbacks, servers without read timeouts, TLS below 1.2 (net/http, gin, echo, chi, gorilla/mux, fiber).
- **Rust** (`.rs`): SQL built with `format!` (sqlx, diesel, postgres, rusqlite), `sh -c` with a variable, JWT validation turned off, secret env fallbacks, permissive CORS (axum, actix-web), path traversal, Zip Slip, `mem::uninitialized` / `transmute`, old TLS versions.

For Maven/Gradle dependency CVEs, and for other languages, use the Python package:

```bash
pip install argus-languages
argus-languages scan /path/to/flutter-app
argus-languages scan /path/to/terraform
```

Full suite with MCP:

```bash
pip install argus-scan
argus scan code /path/to/project
```

---

## Optional enhancements (not required)

| Tool | Install | Adds |
|------|---------|------|
| **Gitleaks** | [gitleaks.io](https://github.com/gitleaks/gitleaks) | Deeper secret scanning |
| **semgrep** | `pip install semgrep` | Used instead of opengrep if on PATH |

Everything works without these — opengrep auto-downloads on first SAST scan (one line on stderr says so; `--no-network` or `ARGUS_NO_NETWORK=1` skips the download).

---

## Related packages

| Package | Install | Best for |
|---------|---------|----------|
| **argus-codescan** | `npm install argus-codescan` | React, Next.js, Node.js |
| **argus-languages** | `pip install argus-languages` | Java, PHP, Flutter, Terraform, Ansible |
| **argus-scan** | `pip install argus-scan` | Full CLI + MCP + DAST |

---

## License

MIT — see [GitHub](https://github.com/argus-code-scanning/argus-codescan-mcp).
