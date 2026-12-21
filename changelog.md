# Changelog

All notable changes to this project will be documented here.

## Unreleased

### Added
- Opt-in check history and baseline storage with local, mounted directory and S3 backends.
- Check trends via `ward history` and MCP, with searchable findings and baseline license changes.
- Compare historical check IDs and select named baselines.
- Offline `ward review` for current and baseline JSON, with project-aware findings,
  license changes, coverage gaps and fixed releases from matching OSV SemVer ranges.
- GitHub job summaries, numeric Action outputs, optional Markdown and CycloneDX files,
  example pull request and GitLab pipelines, a Rust benchmark runner and a read-only MCP server.

## 0.3.3 - 2026-12-16

### Fixed
- SARIF results of a directory or workspace scan pointed at the directory (`.`). They now point at
  the lockfile or manifest that declares the component, so GitHub code scanning can show the file.
  An absolute scan target is left out of that path.

### Changed
- JSON output carries `sbom.sources`, the file declaring each component, relative to its project.

## 0.3.2 - 2026-12-16

### Added
- Homebrew formula for macOS and Linux, updated by the release workflow.
- `.deb` packages for x86_64 and ARM64 in each release.
- Releases are submitted to winget when the `WINGET_TOKEN` repository secret is set.

### Changed
- Linux binaries are built on Ubuntu 22.04, so they run on glibc 2.35 and later.
- The Windows binary no longer needs the Visual C++ runtime.

### Fixed
- The `ward` crate metadata linked the documentation of an unrelated crate on docs.rs.

## 0.3.1 - 2026-12-16

### Fixed
- Workspace SBOM and VEX documents had no product version. They now take name and version from the
  manifest at the workspace root, and fall back to the folder name.
- `ward scan path/to/Cargo.lock` could name the product `Cargo.lock`. A lockfile next to a manifest
  that declares a version is now named after the project (manifest name, or folder name).

## 0.3.0 - 2026-12-16

### Fixed
- **The GitHub Action did not load.** An expression inside the description of `sbom-sign-key` made
  GitHub reject `action.yml` (`Unrecognized named-value: 'secrets'`), in every 0.2.x release.
- **The GitHub Action could not write files.** Its image ran as a non-root user, so `output` and
  `bundle` failed with `Permission denied` on GitHub runners. The Action now uses a dedicated
  `-action` image that runs as root, as GitHub requires; the image for `docker run` stays non-root.
- `@vX.Y.Z` now runs the image of that version instead of `:latest`.
- Workspace scans used the target as typed for the product name, so `ward scan /home/me/app` wrote
  the local path into SBOM, VEX and CSAF documents. They now use the folder name, as does the
  `target` of the bundle manifest.

### Added
- Detached Ed25519 signatures (`<file>.sig`) for OpenVEX and CSAF files and for the bundle manifest
  when a signing key is set; `ward sbom verify` checks them.
- `ward sbom lint` reads SPDX 2.3 and SPDX 3.0.1 JSON, besides CycloneDX.
- `!` negation in `.wardignore` and `--exclude`.
- Releases include Linux ARM64 and macOS Intel binaries, Ward's own SBOM and VEX, `SHA256SUMS` and
  a build provenance attestation.

### Changed
- The `.wardignore` patterns are applied before the `--exclude` flags, so the flags win.
- Replaced the `chrono` dependency, now unmaintained (RUSTSEC-2026-0543), with `jiff`. Timestamps in
  outputs are still RFC 3339 and UTC, written with `Z` instead of `+00:00`.
- The release workflow runs only for full version tags and moves the major tag (`v0`) itself.
- CI runs the GitHub Action on every commit.
- Reworded the Action description.

## 0.2.2 - 2026-12-16

No change to Ward's behaviour.

### Changed
- Reworded the GitHub Action description and the readme introduction so the Marketplace
  listing is easier to find; the introduction now shows how to use the Action.

## 0.2.1 - 2026-12-16

No change to Ward's behaviour.

### Changed
- Shortened the GitHub Action description to fit the Marketplace limit of 125 characters.
- CI and release workflows use `actions/checkout` v7, `actions/setup-python` v7 and
  `actions/download-artifact` v8.

## 0.2.0 - 2026-12-15

### Added
- **Scan scope, like a Docker build context.** `--dir PATH` sets the context root,
  `--exclude GLOB` (repeatable) and a `.wardignore` file skip directories, and `--project
  NAME|PATH` (repeatable) scans only selected projects of a monorepo. The GitHub Action gets
  matching `exclude` and `project` inputs.
- **`--enrich licenses` and `--license-deny`** (Action inputs `license-lookup`, `license-deny`):
  fills missing licenses from deps.dev (cached 14 days) and exits 1 when a component uses a denied
  license. Deny patterns are case-insensitive SPDX ids with an optional trailing `*`; for `OR`
  expressions every alternative must be denied.
- **`--enrich hashes`** (Action input `hash-download`): computes the SHA-512 BSI TR-03183-2
  requires by downloading crates.io and Go-proxy archives (cached, size-capped by
  `WARD_HASH_MAX_BYTES`, parallel). For crates.io the lockfile SHA-256 is cross-checked against the
  download and a mismatch is refused with a warning.
- **`--bundle DIR`** writes an evidence bundle from one scan: CycloneDX and SPDX 3.0.1 SBOMs,
  CycloneDX and CSAF VEX, and a `manifest.json` with SHA-256 hashes (CycloneDX files are signed
  when a key is set). Adds a direct `sha2` dependency (already in the lockfile transitively).
- **`--spec-version {1.6,1.7}`** declares CycloneDX 1.7 on `cyclonedx` and `vex` output
  (default stays 1.6); output validates against both official schemas and is applied before signing.
- **CVSS v4.0**: `CVSS:4.0/…` vectors from OSV are now scored (new `cvss_v4` field, shown in the
  table, SARIF and VEX). Severity and `--fail-on` use the higher of the v3 and v4 scores, so
  advisories that only carry a v4 vector are no longer reported with unknown severity.
- **OpenVEX** output (`--format openvex`, `.openvex.json`) and **`--vex`** input: findings an
  OpenVEX or CycloneDX VEX marks `not_affected` for the exact PURL are suppressed and logged.
- **`--fail-on kev-overdue`** fails only when a CISA KEV finding is past its remediation due date;
  the due date is now kept per finding (`kev_due_date`), shown in the table with an `OVERDUE`
  marker and exported as the `ward:kev-due-date` VEX property.
- **`ward sbom lint FILE`**: scores an existing CycloneDX SBOM against the compliance profiles
  (passed checks out of total per profile, with the failing reasons); `--strict` exits 1 on gaps.
- **SPDX 3.0.1** JSON-LD output (`--format spdx3`, `.spdx3.json`; Core, Software and
  SimpleLicensing profiles), the SPDX version BSI TR-03183-2 v2.1.0 accepts. Validated against the
  official JSON schema.
- **CSAF 2.0 VEX** output (`--format csaf-vex`, `.csaf.json`), validated against the official
  OASIS schema; BSI TR-03183-2 recommends CSAF for distributing vulnerability information.
- **BSI profile** now also checks for a SHA-512 hash per component (previously any hash) and
  warns when an input SBOM embeds vulnerability data, which TR-03183-2 forbids.
- **Installed packages in container images**: Python `*.dist-info/METADATA` and npm
  `node_modules/**/package.json` are reported alongside lockfile and OS-package data.
- **Parser quality gates**: golden-file conformance tests for 12 ecosystems
  (`WARD_UPDATE_GOLDEN=1` regenerates them), a deterministic fuzz suite that mutates every
  fixture and feeds pathological input to every parser, and a scaling benchmark
  (`cargo run --release -p ward-core --example bench_parsers`).
- **Resilient, parallel networking**: transient HTTP failures are retried with backoff; OSV batches,
  advisory lookups and EUVD enrichment run in parallel (`WARD_CONCURRENCY`, default 8); workspace
  scans read projects in parallel and query OSV once for all unique PURLs.
- **`ward` CLI commands**: `scan`, `doctor`, `kev refresh`, and `report --last`
  with `--format {table,json,cyclonedx,spdx,sarif,markdown}`, `--output` (with
  extension-based format inference and explicit rejection of `--format table` +
  `--output`), `--fail-on`, `--offline`, `--allow-partial`, `--workspace`,
  `--enrich {none,nvd}`, `--sync-cloud`, `--quiet`, and `--verbose`.
- **Self-contained native SBOM engine** (`crates/core/src/sbom/native/`), organized
  as one atomic module per language/ecosystem with zero external binaries:
  - Application lockfiles & manifests: `Cargo.lock`, `package-lock.json`,
    `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `uv.lock`,
    `go.mod` (+ `go.sum`), `composer.lock`, `pom.xml`, `gradle.lockfile`,
    `Gemfile.lock`, `packages.lock.json`, `pubspec.lock`, `Package.resolved`,
    `mix.lock`, `Podfile.lock`, `renv.lock`, `Manifest.toml`, `build.zig.zon`,
    `rebar.lock`, `shard.lock`, `cabal.project.freeze`, `cpanfile.snapshot`, and
    `.terraform.lock.hcl`.
  - C/C++ & Embedded / IoT / Arduino: `conan.lock`, `vcpkg.json`, `sketch.yaml`,
    `library.properties`, `platformio.ini`, `dependencies.lock` (ESP-IDF),
    `west.yml` (Zephyr RTOS), and `opkg` (OpenWrt/Yocto).
  - OS package databases: `dpkg` (Debian/Ubuntu), `apk` (Alpine), and `opkg`.
  - Compiled binaries: Go `BuildInfo` and Rust `cargo-auditable`.
  - Container images: Docker `save` tarballs (`.tar`/`.tar.gz`), OCI Image
    Layouts with `.wh.` whiteout semantics, and remote OCI Distribution Spec v2
    registries.
- **Multi-language monorepo scanning (`--workspace`)**: discovers subprojects
  from `Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, and nested
  lockfiles without double-counting components.
- **Composable `ScanPipeline` and provider traits** (`SbomProvider`,
  `AdvisoryProvider`, `ThreatIntelProvider`, `MatchEnricher`) in `ward-core`.
- **Vulnerability matching & caching**: OSV `querybatch` + `/v1/vulns/{id}`
  hydration, CISA KEV catalog matching, optional NVD 2.0 CVSS enrichment, and
  bundled WAL-mode SQLite caching.
- **SBOM completeness for EU CRA / BSI TR-03183-2**: CycloneDX 1.6 `dependencies`
  graph & `bom-ref` emission, cryptographic hashes (`Cargo.lock`, `go.sum`, SRI
  hex for npm/yarn/NuGet, `poetry.lock`/`uv.lock`, `composer.lock`), and SPDX 2.3
  `checksums`, multi-license expressions, and `DESCRIBES`/`DEPENDS_ON`
  relationships.
- **Distribution**: multi-stage `Dockerfile`, `.dockerignore`, and ready-to-use
  GitHub Action (`action.yml` + `scripts/action-entrypoint.sh`).
- **Documentation**: expanded `readme.md` with capability matrix, CLI reference,
  and FAQ.

### Changed
- **CLI redesign** (breaking; pre-release, no aliases kept):
  - `ward sbom lint FILE` and `ward sbom verify FILE` replace `lint-sbom` and `verify-sbom`;
    `ward update` replaces `ward kev refresh`; `ward report` no longer needs `--last`.
  - `--output` / `-o` is repeatable, so one scan writes several files (`-o sbom.cdx.json -o
    results.sarif`); `FORMAT=PATH` sets a format explicitly. `--format` now only selects stdout.
  - One `--enrich` list replaces three mechanisms: `nvd`, `epss`, `euvd`, `licenses`, `hashes`,
    `all` (replacing `--license-lookup` and `--hash-download`).
  - A directory containing several projects is scanned as a monorepo workspace automatically;
    `--workspace` is gone and `--no-workspace` forces a single-project scan.
  - Shorter flag names: `--author`, `--author-email`, `--supplier`, `--supplier-url`, `--sign-key`,
    `--profile`, `--spec-version`, `--vex` (the `sbom-` prefix and `--cdx-version`/`--vex-file` are
    removed). `--quiet` and `--verbose` are accepted by every command.
  - `ward scan --help` groups its flags (Scope, Input, Output, Signing, SBOM metadata, Enrichment, Policy).
  - The GitHub Action inputs are unchanged, except `workspace` now defaults to `auto` (`false`
    forces a single project).

### Fixed
- **Severity no longer understates a vulnerability.** When an advisory's label contradicted its
  CVSS score (e.g. label LOW, CVSS v3 5.3), the label won, so `--fail-on` and SARIF levels could
  miss it. Ward now keeps the more severe of the label and the score-derived band.
- **CycloneDX output was schema-invalid in two cases** (found by validating against the official
  schema): the generator entry in `metadata.tools` lacked the required `type`, and licenses such
  as Cargo's `MIT/Apache-2.0` were written as an invalid SPDX `id`. Dual licenses are now
  `expression`s (`MIT OR Apache-2.0`), known SPDX ids are canonicalized, and anything else becomes
  a free-form `name`. Malformed hashes (wrong length or non-hex) are now left out of the SBOM
  instead of invalidating it.
- **Go binaries** are now read through the structured `BuildInfo` block (inline Go 1.18+ format,
  with a sentinel-delimited fallback) instead of a raw byte scan. `replace` directives yield the
  module that was actually compiled in, `(devel)` modules stay visible without a PURL, and the
  Go standard library is reported as `pkg:golang/stdlib@<version>`. Binaries over 32 MiB (most
  real Go programs) are streamed instead of being skipped silently.
- **Rust `cargo-auditable`** data now excludes build-only crates and the root crate, no longer maps
  git/local crates onto crates.io PURLs, and records dependency edges.
- **`go.mod`** `replace` directives are applied; **`pom.xml`** `${property}` versions are resolved
  and unresolvable ones remain in the SBOM with a recorded reason instead of disappearing;
  **`pnpm-lock.yaml`** no longer lists a package twice; PyPI PURLs use dashes per the PURL spec.
- **False negatives on OSV errors and offline scans**: network/parse/hydration
  failures and never-cached offline components are now tracked in
  `unverified_components` and fail with exit code `2` unless `--allow-partial` is
  passed.
- **Offline cache staleness**: `--offline` now reuses expired OSV cache entries
  and emits an explicit age warning instead of treating them as clean.
- **CVSS vector scoring**: base scores are now computed directly from OSV CVSS
  v3.0/v3.1 vectors via the `cvss` crate, and GHSA `MODERATE` severity is mapped
  to `MEDIUM`.
