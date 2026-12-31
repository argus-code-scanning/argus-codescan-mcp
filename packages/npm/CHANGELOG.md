# Changelog

## Unreleased

### Added

- **`scan … --group-by rule`.** One row per rule instead of one per finding: severity,
  rule, count, the three files with the most findings (`+N more` for the rest) and the
  fix. Rules sort by severity, then count. Works with `--format table` and `json`
  (JSON adds a `ruleGroups` list and keeps `results`). `--fail-on` is unchanged (#385).
- **Skipped files are listed.** When the built-in scanners could not look at a file or
  folder (unreadable, too deep, symlink, not a regular file, too large), the table ends
  with one line that names it, and the JSON result has `metadata.skipped_files` and
  `skipped_count`. `review` lists changed symlinks and submodules too. Exit codes are
  unchanged (#420).

### Changed

- **Folders are scanned down to 16 levels**, as in the Python package (was 14 for the
  code and PII scans, 12 for the built-in secrets scan) (#420).
- **`scan sca` audits every npm project in a monorepo.** Every `package.json` with a
  `package-lock.json` or `npm-shrinkwrap.json` is audited (skipping `node_modules`);
  packages no lockfile covers are listed as notes. Findings are one per advisory
  (GHSA id as the rule, the advisory's own severity) instead of one per package, and
  each is marked `[runtime dependency]` or `[dev dependency]` using
  `npm audit --omit=dev` (#110).

## 0.6.0

### Changed

- **Exit codes now follow `--fail-on` (behaviour change).** The npm CLI respects
  the `--fail-on` severity threshold when deciding its exit code. With the default
  `never`, findings no longer cause an exit code of 1; findings below an explicitly
  selected threshold also return 0. This changes existing CI behavior: configure an
  explicit `--fail-on` threshold if the build should fail on findings (#107).

### Added

- `argus-codescan review`: SAST and secrets on Git-changed or staged files (#88).

### Fixed

- Native SAST and secrets scans no longer follow symlinks out of the scanned
  project, and accept a single file as the target (#102).
- Patched vulnerable transitive dependencies (`js-yaml`, `brace-expansion` and
  others); `npm audit --omit=dev` reports no vulnerabilities (#98).
