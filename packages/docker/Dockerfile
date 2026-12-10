# argus-scan Docker image
#
# Bundles the Argus MCP server plus open-source security scanners
# so users get everything in a single pull with no local installs.
#
# Usage (MCP server via stdio):
#   docker run --rm -i -v $(pwd):/workspace ghcr.io/okirigabriel/argus-codescan-mcp
#
# Usage (one-shot CLI scan):
#   docker run --rm -v $(pwd):/workspace ghcr.io/okirigabriel/argus-codescan-mcp \
#     scan all /workspace

# ── govulncheck (pinned Go builder stage) ───────────────────────────────────

FROM golang:1.27.4-trixie AS govulncheck-builder

RUN go install golang.org/x/vuln/cmd/govulncheck@v1.10.0

# Node.js from the official image: Debian's nodejs/npm packages are Node 18 with
# bundled npm libraries (tar, undici, …) that Debian doesn't patch.
FROM node:24-trixie-slim AS node

# Debian 13 (trixie): bookworm's curl, krb5, libxml2 and sqlite have open CVEs it won't fix.
FROM python:3.12-slim-trixie AS base

ARG TARGETARCH

# ── Go toolchain and govulncheck from the builder stage ──────────────────────

COPY --from=govulncheck-builder /usr/local/go /usr/local/go
COPY --from=govulncheck-builder /go/bin/govulncheck /usr/local/bin/govulncheck
ENV PATH="/usr/local/go/bin:${PATH}"

# ── System packages ──────────────────────────────────────────────────────────

# upgrade: take Debian security fixes newer than the python base image.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
    git \
    curl \
    unzip \
    ca-certificates \
    perl \
    php-cli \
    libnet-ssleay-perl \
    liburi-perl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version

# ── Composer (pinned and checksum verified) ───────────────────────────────────

ARG COMPOSER_VERSION=2.11.3
ARG COMPOSER_SHA256=04f8b003da4e3a2459056591fbfebd02b4dc3e5adeb158616b90cf55a65113ec

RUN curl -fsSL \
      "https://getcomposer.org/download/${COMPOSER_VERSION}/composer.phar" \
      -o /usr/local/bin/composer \
    && echo "${COMPOSER_SHA256}  /usr/local/bin/composer" | sha256sum -c - \
    && chmod 755 /usr/local/bin/composer


# ── Downloaded tools: pinned versions, sha256-checked ───────────────────────
# Every binary below is a pinned release whose sha256 comes from the project's own
# release checksum file, so a changed or replaced download fails the build instead of
# shipping in the image. To upgrade a tool, change its version and both checksums.
# Never pipe an install script from a branch (curl … | sh): that runs whatever the
# branch holds at build time.

# fetch URL SHA256 OUT: download to OUT and fail the build if the checksum differs.
RUN printf '%s\n' '#!/bin/sh' 'set -eu' \
      'curl -sSfL "$1" -o "$3"' \
      'echo "$2  $3" | sha256sum -c - >/dev/null || { echo "checksum mismatch: $1" >&2; exit 1; }' \
      > /usr/local/bin/fetch-verified \
    && chmod 755 /usr/local/bin/fetch-verified

# ── Nikto (not in Debian repos; pinned commit) ──────────────────────────────

ARG NIKTO_COMMIT=312645d873478a77986627ab1fc8cffe595e85d4

RUN git init -q /opt/nikto \
    && git -C /opt/nikto fetch -q --depth 1 https://github.com/sullo/nikto "${NIKTO_COMMIT}" \
    && git -C /opt/nikto checkout -q FETCH_HEAD \
    && test "$(git -C /opt/nikto rev-parse HEAD)" = "${NIKTO_COMMIT}" \
    && rm -rf /opt/nikto/.git \
    && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && chmod +x /opt/nikto/program/nikto.pl

# ── Trivy ────────────────────────────────────────────────────────────────────

ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

RUN case "${TARGETARCH}" in \
         amd64) A=Linux-64bit; SUM="${TRIVY_SHA256_AMD64}" ;; \
         arm64) A=Linux-ARM64; SUM="${TRIVY_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${A}.tar.gz" "${SUM}" /tmp/trivy.tgz \
    && tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy \
    && rm /tmp/trivy.tgz

# ── Gitleaks ─────────────────────────────────────────────────────────────────

ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080

RUN case "${TARGETARCH}" in \
         amd64) A=x64; SUM="${GITLEAKS_SHA256_AMD64}" ;; \
         arm64) A=arm64; SUM="${GITLEAKS_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${A}.tar.gz" "${SUM}" /tmp/gitleaks.tgz \
    && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tgz

# ── TruffleHog ───────────────────────────────────────────────────────────────

ARG TRUFFLEHOG_VERSION=3.100.1
ARG TRUFFLEHOG_SHA256_AMD64=b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69
ARG TRUFFLEHOG_SHA256_ARM64=017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452

RUN case "${TARGETARCH}" in \
         amd64) SUM="${TRUFFLEHOG_SHA256_AMD64}" ;; \
         arm64) SUM="${TRUFFLEHOG_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${TARGETARCH}.tar.gz" "${SUM}" /tmp/trufflehog.tgz \
    && tar -xzf /tmp/trufflehog.tgz -C /usr/local/bin trufflehog \
    && rm /tmp/trufflehog.tgz

# ── tfsec ────────────────────────────────────────────────────────────────────

ARG TFSEC_VERSION=1.28.14
ARG TFSEC_SHA256_AMD64=329ae7f67f2f1813ebe08de498719ea7003c75d3ca24bb0b038369062508008e
ARG TFSEC_SHA256_ARM64=13dcbd3602027be49ce6cab7e1c24b0a8e833f0143fe327b0a13b87686541ce0

RUN case "${TARGETARCH}" in \
         amd64) SUM="${TFSEC_SHA256_AMD64}" ;; \
         arm64) SUM="${TFSEC_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://github.com/aquasecurity/tfsec/releases/download/v${TFSEC_VERSION}/tfsec_${TFSEC_VERSION}_linux_${TARGETARCH}.tar.gz" "${SUM}" /tmp/tfsec.tgz \
    && tar -xzf /tmp/tfsec.tgz -C /usr/local/bin tfsec \
    && rm /tmp/tfsec.tgz

# ── tflint ───────────────────────────────────────────────────────────────────

ARG TFLINT_VERSION=0.66.0
ARG TFLINT_SHA256_AMD64=22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e
ARG TFLINT_SHA256_ARM64=1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e

RUN case "${TARGETARCH}" in \
         amd64) SUM="${TFLINT_SHA256_AMD64}" ;; \
         arm64) SUM="${TFLINT_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_${TARGETARCH}.zip" "${SUM}" /tmp/tflint.zip \
    && unzip -q /tmp/tflint.zip -d /usr/local/bin \
    && rm /tmp/tflint.zip \
    && chmod +x /usr/local/bin/tflint

# ── KICS ─────────────────────────────────────────────────────────────────────
# Pin version: v2.1.21+ tags may ship without linux binaries.

ARG KICS_VERSION=2.1.20
ARG KICS_SHA256_AMD64=8a5aa375ccfdc0ddd1114eddf1f9638ad7f6122e98d12a592207509dbe6d81f8
ARG KICS_SHA256_ARM64=486d65b634316299deaa3620888609521c32437c09dbfcb49f8b6eb442b1244b

RUN case "${TARGETARCH}" in \
         amd64) SUM="${KICS_SHA256_AMD64}" ;; \
         arm64) SUM="${KICS_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://github.com/Checkmarx/kics/releases/download/v${KICS_VERSION}/kics_${KICS_VERSION}_linux_${TARGETARCH}.tar.gz" "${SUM}" /tmp/kics.tgz \
    && tar -xzf /tmp/kics.tgz -C /usr/local/bin kics \
    && rm /tmp/kics.tgz

# ── Terraform ────────────────────────────────────────────────────────────────

ARG TF_VERSION=1.17.2
ARG TF_SHA256_AMD64=e6f16b2f0b137ee5729caa8c4e79a3bae4ee261acd198a1fcfa8584a6296605b
ARG TF_SHA256_ARM64=858e08c181a76b6b223e8c767a8e983922eebe2d062db949a2de66ce040c368c

RUN case "${TARGETARCH}" in \
         amd64) SUM="${TF_SHA256_AMD64}" ;; \
         arm64) SUM="${TF_SHA256_ARM64}" ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && fetch-verified "https://releases.hashicorp.com/terraform/${TF_VERSION}/terraform_${TF_VERSION}_linux_${TARGETARCH}.zip" "${SUM}" /tmp/terraform.zip \
    && unzip -q /tmp/terraform.zip -d /usr/local/bin terraform \
    && rm /tmp/terraform.zip \
    && chmod +x /usr/local/bin/terraform

# ── Python packages (Argus + scanners) ───────────────────────────────────────
# The asteval and filelock floors keep known-vulnerable versions out of the image (same
# floors as the all-tools extra in packages/python/pyproject.toml). semgrep resolves to
# an older release on purpose: every current semgrep pins mcp==1.29.0, which has CVEs and
# conflicts with argus-scan's mcp>=2.2.

COPY packages/languages/ /tmp/argus-languages-src/
COPY packages/python/ /tmp/argus-scan-src/

RUN pip install --no-cache-dir --upgrade "pip>=26.2" "setuptools>=80" \
    && pip install --no-cache-dir \
    /tmp/argus-languages-src \
    /tmp/argus-scan-src \
    semgrep \
    bandit \
    flake8 \
    flake8-bandit \
    safety \
    pip-audit \
    detect-secrets \
    checkov \
    ansible-lint \
    "asteval>=1.0.9" \
    "filelock>=4.3.0" \
    && rm -rf /tmp/argus-languages-src /tmp/argus-scan-src

# ── Node.js tools ─────────────────────────────────────────────────────────────

RUN npm install -g --quiet eslint eslint-plugin-security \
    && npm cache clean --force

# ── Non-root user ─────────────────────────────────────────────────────────────

RUN useradd -m -s /bin/sh scanner
USER scanner
WORKDIR /workspace

# ── Entrypoint ────────────────────────────────────────────────────────────────

COPY --chmod=755 packages/docker/entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

# Metadata
LABEL org.opencontainers.image.title="argus-scan"
LABEL org.opencontainers.image.description="MCP server for code security testing (SAST, DAST, SCA, Secrets, IaC)"
LABEL org.opencontainers.image.source="https://github.com/argus-code-scanning/argus-codescan-mcp"
LABEL org.opencontainers.image.licenses="MIT"
