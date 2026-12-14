# Getting Started

## Do I Need an AI Token or Subscription?

**No.** The scanner tools are all open-source and run locally on your machine.

```
┌─────────────────────────────────────────────────────────────┐
│  Mode 1 — Standalone CLI  (no AI, no token, no internet)    │
│                                                             │
│  argus-scan scan sast /my/project                      │
│  argus-scan scan terraform /my/infra                   │
│  argus-scan tools                                      │
│                                                             │
│  Works for anyone who just wants to scan code.              │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│  Mode 2 — AI-assisted via MCP  (optional, needs client)     │
│                                                             │
│  argus-scan mcp   ← starts the server                 │
│  Then your IDE or AI client drives the scans via chat.      │
│  (Cursor, VS Code, Claude Desktop, JetBrains, etc.)         │
│                                                             │
│  Needs: AI client subscription if your IDE requires one     │
│  Does NOT need: any argus-scan token or licence        │
└─────────────────────────────────────────────────────────────┘
```

The only things that need installation are the **open-source scanner tools** themselves
(Semgrep, Trivy, Bandit, etc.) — all free, all local, all CLI tools.

---

## Prerequisites

- Python 3.10+ (for the core server)
- At least one of: pip, uv, npx, or a Go binary

## Step 1 — Install the Server

Pick any install method. They all run the same Python server.

### pip (recommended for developers)
```bash
pip install argus-scan
# With all Python-native scanners:
pip install "argus-scan[all-tools]"
```

### uvx (zero-install — works with uv)
```bash
# No install needed — uvx downloads and runs on demand
uvx argus-scan --help
```

### npx (zero-install — works with Node.js)
```bash
npx -y argus-scan --help
```

### Go binary
```bash
go install github.com/GabrielOkiri/argus-mcp/packages/go/cmd/argus-scan@latest
```

### Shell script (universal)
```bash
curl -sSfL https://raw.githubusercontent.com/GabrielOkiri/argus-mcp/main/packages/shell/install.sh | sh
# Installs to /usr/local/bin/argus-scan
```

### Docker
```bash
docker pull ghcr.io/GabrielOkiri/argus-mcp:latest
docker run --rm -v $(pwd):/workspace ghcr.io/GabrielOkiri/argus-mcp scan-sast /workspace
```

---

## Step 2 — Install Security Tools

Run the check tool to see what's missing:

```bash
argus-scan --check
```

Then install the scanners you want. See [tool-setup.md](./tool-setup.md) for full details.

**Quick minimum install (covers most use cases):**
```bash
pip install semgrep bandit safety pip-audit detect-secrets checkov
brew install trivy gitleaks          # macOS
# or: curl -sfL .../trivy/install.sh | sh   # Linux
```

---

## Step 3 — Configure Your IDE (MCP)

Pick your editor — all use the same `argus mcp` server and JSON config shape.

### Cursor

Add to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "argus": {
      "command": "argus-scan"
    }
  }
}
```

Or with uvx (no install needed):
```json
{
  "mcpServers": {
    "argus": {
      "command": "uvx",
      "args": ["argus-scan"]
    }
  }
}
```

### Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "argus": {
      "command": "argus-scan"
    }
  }
}
```

### VS Code

Install the **Argus** extension from the marketplace, then open the Command Palette and run **Security: Check Installed Tools**.

### Any MCP-compatible client

The server uses standard stdio transport. Start it with:
```bash
argus-scan        # or: uvx argus-scan / npx argus-scan
```

---

## Step 4 — Run Your First Scan

### Option A: Standalone CLI (no AI needed)

```bash
# SAST — static code analysis
argus-scan scan sast /path/to/project

# SCA — dependency vulnerabilities
argus-scan scan sca /path/to/project

# Secrets — leaked credentials
argus-scan scan secrets /path/to/repo

# IaC — misconfigurations
argus-scan scan iac /path/to/infra

# Terraform — dedicated Terraform scan
argus-scan scan terraform /path/to/tf

# Ansible — playbook security
argus-scan scan ansible /path/to/playbooks

# DAST — live web app (URL required)
argus-scan scan dast http://localhost:3000

# Container — image scan
argus-scan scan container nginx:latest

# Everything at once
argus-scan scan all /path/to/project

# Local code review — only git-changed files (secrets + SAST + malware)
argus-scan review .
argus-scan review . --staged
argus-scan review . --base main --fail-on high

# Check which tools are installed
argus-scan tools
```

**Output formats:**
```bash
argus-scan scan sast /myapp              # Markdown (default)
argus-scan scan sast /myapp -f table     # compact terminal table
argus-scan scan sast /myapp -f json      # raw JSON
argus-scan scan sast /myapp -f sarif -o argus.sarif      # GitHub Code Scanning
argus-scan scan sast /myapp -f junit -o argus-junit.xml  # JUnit XML for Jenkins, Azure, CircleCI
argus-scan scan sast /myapp -o report.md # save to file
argus-scan scan all /myapp --group-by rule   # one row per rule: severity, count, top files, fix
```

**Only show high+ findings and fail CI if any exist:**
```bash
argus-scan scan sast /myapp --min-severity high --fail-on high
echo $?   # 1 if high/critical findings found, 0 otherwise
```

**Local code review (not a CI bot):** install Argus, then run `argus review` on your
working tree before commit/push. It scans only changed files — faster than
`scan all`, and stays on your machine. MCP clients can call `review_code` the
same way.

### Option B: AI-assisted via MCP

Once your AI client is configured, try these prompts:

```
Scan /path/to/my/project for security vulnerabilities
```

```
Are there any hardcoded secrets in this repository?
```

```
Check my Python dependencies for known CVEs
```

```
Scan my Kubernetes manifests for security misconfigurations
```

```
Run a full security audit of my codebase and give me a prioritised fix list
```

```
Review only my git-changed files for secrets, SAST issues, and malware heuristics
```

More copy-paste prompts (secrets, malware, Terraform, SARIF, ML, baseline diff, local review, and more): [MCP Prompt Cookbook](mcp-prompt-cookbook.md).

---

## Minimal Working Example (Python SDK)

```python
import asyncio
from argus.tools.sast import run_semgrep
from argus.tools.sca import run_trivy_fs

async def main():
    sast = await run_semgrep("/path/to/project")
    sca = await run_trivy_fs("/path/to/project")

    for result in [sast, sca]:
        print(f"\n{result.tool}: {len(result.findings)} findings")
        for f in result.findings[:5]:
            print(f"  [{f.severity.value}] {f.title} — {f.file}:{f.line}")

asyncio.run(main())
```

---

## SARIF, policy & baseline diff (v0.2+)

```bash
# GitHub Code Scanning — export SARIF
argus scan code . --format sarif -o argus.sarif

# Pull request CI — scan only files changed since the base commit
argus ci pr-paths --base "$BASE_SHA" --limit 50 -o scan-paths.txt
argus scan sast . --paths-file scan-paths.txt --format sarif -o sast.sarif
argus scan secrets . --paths-file scan-paths.txt --format sarif -o secrets.sarif
argus ci pr-comment --sarif sast.sarif secrets.sarif -o argus-pr-comment.md

# Repo policy — copy .argus.yml.example to .argus.yml
argus scan all . --fail-on high

# PR diff — only fail on new findings
argus scan all . --baseline baseline.json
argus compare baseline.json current.json --fail-on-new

# Secret remediation steps in JSON output
argus scan secrets . --format json

# DB security rules (SQLi, GRANT ALL, connection strings)
argus scan code .
```

See [features-roadmap.md](features-roadmap.md) for full details.

---

## Troubleshooting

**Server doesn't start**
```bash
argus-scan --check   # check Python is reachable
python3 -m argus.server  # run directly to see errors
```

**Tool not found**
```bash
# The check_tools MCP tool shows install instructions
# Or run:
argus-scan --check
```

**Semgrep times out**
```bash
# Reduce scope with a specific config
{ "semgrep_config": "p/python", "timeout": 60 }
```

**OWASP ZAP not available**
```bash
# Install Docker and pull the ZAP image:
docker pull ghcr.io/zaproxy/zaproxy:stable
```
## Malware Scanning and Test Fixtures

Malware heuristics may flag suspicious sample strings intentionally included in unit tests, such as reverse-shell examples in `test_malware.py`. These findings may be expected in test code rather than evidence of an actual malware infection.

Configure `exclude_paths` in your `.argus.yml` policy to exclude test directories, test files, and fixture directories when appropriate. The example policy includes patterns for `**/tests/**`, `**/test_*.py`, and `**/fixtures/**`.

When running `argus scan malware` in CI, verify that the scanner applies the configured exclusions. Review exclusions carefully to avoid hiding genuine malware findings.
