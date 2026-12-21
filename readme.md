# Ward · Know what you ship

[![CI](https://github.com/bernardoforcillo/ward/actions/workflows/ci.yml/badge.svg)](https://github.com/bernardoforcillo/ward/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/bernardoforcillo/ward)](https://github.com/bernardoforcillo/ward/releases)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-17695f)](license.md)

**Find known exploited vulnerabilities and generate a software bill of materials (SBOM) in one scan.**
Run Ward as a GitHub Action or a single Rust executable. No Ward account required.

[Quick start](#quick-start) · [Install](#install) · [Review changes](#review-changes) ·
[Integrations](examples/README.md)

## SBOM and vulnerability checks in 29 ms with a warm cache

Ward completed the combined CycloneDX SBOM and vulnerability check in **29 ms**
at the median across 25 open-source projects and two container images.
It ran faster than Trivy on all 27 samples with warm caches.

| Pipeline | Warm scan | First scan | Peak RSS |
|---|---:|---:|---:|
| **Ward (unreleased build)** | **29 ms** | 665 ms | **28 MiB** |
| Trivy 0.77.0 | 103 ms | **103 ms** | 114 MiB |
| Syft 1.58.0 + Grype 0.124.0 | 4,664 ms | 4,664 ms | 190 MiB |

Values are medians across the samples on Linux x86_64. Ward started the first
scan with an empty advisory cache and queried OSV. Trivy and Grype started with
local vulnerability databases already installed. Runner setup and image pulls
are outside the timings.

[Benchmark methodology](benchmarks/README.md#27-sample-benchmark) ·
[GitHub Actions cache example for public advisory data](examples/ward-cache.yml)

## Use it as a GitHub Action

Save this workflow as `.github/workflows/ward.yml` to scan pull requests and retain a CycloneDX inventory.

```yaml
name: Ward
on: [pull_request, workflow_dispatch]
permissions:
  contents: read
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          path: source
          persist-credentials: false
      - uses: bernardoforcillo/ward@v0
        with:
          target: source
          format: cyclonedx
          output: sbom.cdx.json
          fail-on: none
      - uses: actions/upload-artifact@v7
        if: always() && hashFiles('sbom.cdx.json') != ''
        with:
          name: ward-sbom
          path: sbom.cdx.json
          retention-days: 7
```

This example starts in advisory mode. Change `fail-on` to `kev` (the Action default)
to block known exploited findings. Incomplete verification still fails unless you
explicitly allow partial results. The Action runs on Linux x86_64.
For production, pin actions to reviewed commit SHAs and review the referenced image tag.

**Data flow.** Ward queries OSV using package identifiers and versions, retrieves
advisory details and downloads the KEV catalog. Optional enrichments contact their
respective providers. Inventories and reports may reveal private component names.
Check repository visibility and artifact access before sharing them. Keep signing keys
out of untrusted pull request jobs.

**Guides:** [how to generate an SBOM for the Cyber Resilience Act](https://bernardoforcillo.com/blog/security/generate-cra-sbom) ·
[SBOM in GitHub Actions](https://bernardoforcillo.com/blog/security/sbom-github-actions) ·
[project page](https://bernardoforcillo.com/projects/ward)

## What Ward does

Unlike multi-tool pipelines that glue together Syft, a vulnerability scanner,
Docker, and external libraries, Ward ships everything in **one self-contained
executable**:
- **SBOM generation & ingestion**: **CycloneDX 1.6 / 1.7** (with `dependencies` graph,
  cryptographic hashes, and `bsi:component:*` properties — recommended for **BSI
  TR-03183-2**), **SPDX 2.3** (with `relationships`, `checksums`, and
  multi-license expressions) and **SPDX 3.0.1**.
- **Vulnerability & exploitation intelligence**: **OSV** batch queries with full
  advisory hydration, **CISA KEV** active-exploitation matching, **ENISA EUVD**
  EU vulnerability & exploitation enrichment (`--enrich euvd`, SQLite-cached),
  **FIRST EPSS** scoring (`--enrich epss`), real **CVSS v3 and v4.0** vector scoring, and
  optional **NVD 2.0** enrichment (`--enrich nvd`).
- **Security & CI outputs**: Terminal tables, normalized JSON, **SARIF 2.1.0**
  (GitHub Code Scanning & GitLab Security), **Markdown** (PR/MR comments), and
  separate **VEX** documents (**CycloneDX VEX**, **OpenVEX**, **CSAF 2.0**) that
  keep vulnerability findings out of the SBOM inventory.
- **SBOM compliance checks**: atomic requirement checks composed into profiles for
  the **EU CRA**, **BSI TR-03183-2**, **NTIA**, the 2026 **CISA/ANSSI/BSI/CERT-In/ACN**
  minimum elements, **CERT-In**, and the **Italian ACN** procurement guideline
  (`--profile`, warnings only).
- **Optional signing**: Ed25519 **JSF** signatures for CycloneDX and VEX output
  (`--sign-key`) and `ward sbom verify`.
- **Zero false negatives on errors**: OSV network failures and hydration errors
  are tracked in `unverified_components` and fail CI with exit code `2` unless
  `--allow-partial` is explicitly passed.
- **Fast local SQLite caching**: Bundled WAL-mode SQLite cache (`~/.ward/cache.db`)
  caches OSV advisories (12h TTL), CISA KEV (24h TTL), and ENISA EUVD (24h TTL).
- **Parallel, resilient networking**: OSV batches, advisory lookups, EUVD lookups and
  workspace projects run in parallel (`WARD_CONCURRENCY`, default 8); transient HTTP
  failures are retried with exponential backoff.

> **EU CRA compliance note:** Ward prepares machine-readable SBOMs,
> vulnerability evidence, and exploited (CISA KEV / ENISA EUVD) candidate flags
> for EU CRA Article 14 triage. A match is a candidate, not legal awareness.
> Ward is an engineering tool, not legal advice or a compliance certification.

Source repository: [github.com/bernardoforcillo/ward](https://github.com/bernardoforcillo/ward)

## Capability overview

| Capability | Details |
|---|---|
| **SBOM formats** | CycloneDX 1.6 / 1.7 JSON (`bom-ref`, `dependencies`, hashes — recommended for BSI TR-03183-2), SPDX 2.3 JSON (`DESCRIBES`/`DEPENDS_ON` relationships, `checksums`, multi-license expressions), **SPDX 3.0.1 JSON-LD** (`--format spdx3`: Core, Software and SimpleLicensing profiles; the version BSI TR-03183-2 v2.1.0 accepts) |
| **Security reports** | Terminal table, JSON, **SARIF 2.1.0** (GitHub/GitLab), **Markdown** (PR/MR comments), **CycloneDX VEX** (vulnerabilities only, linked to the SBOM by serial number), **OpenVEX v0.2.0** (`--format openvex`, readable by Trivy, Grype and Docker Scout), **CSAF 2.0 `csaf_vex`** (`--format csaf-vex`, the advisory format BSI recommends) |
| **Compliance profiles** | `cra`, `bsi`, `ntia`, `cisa`, `certin`, `acn` via `--profile` (see [SBOM compliance profiles](#sbom-compliance-profiles)) |
| **Signing** | Optional Ed25519 signature (JSF for CycloneDX/VEX, detached `.sig` for OpenVEX, CSAF and the bundle manifest), verified with `ward sbom verify` |
| **Vulnerability feeds** | OSV (`querybatch` + `/v1/vulns/{id}` hydration), CISA KEV catalog, ENISA EUVD (`--enrich euvd`, SQLite-cached), FIRST EPSS (`--enrich epss`), CVSS v3 and v4.0 vector scoring, optional NVD 2.0 (`--enrich nvd`) |
| **Monorepo support** | Automatic multi-language workspace detection (`Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, nested lockfiles) without double-counting; `--no-workspace` forces a single project |
| **Scan scope** | Docker-style context: `--dir`, `--exclude` / `.wardignore`, `--project` (see [Scope](#scope-context-exclusions-and-projects)) |
| **Enrichment** | One `--enrich` list: `nvd`, `epss`, `euvd`, `licenses` (deps.dev), `hashes` (SHA-512 from registry archives) |
| **Outputs** | Repeatable `-o` writes several files from one scan; `--bundle` writes a signed evidence bundle |
| **Application ecosystems (25)** | Rust, JS/TS (npm/Yarn/pnpm), Python (pip/Poetry/uv), Go (+ `go.sum`), PHP, Java/Kotlin (Maven/Gradle), Ruby, .NET/NuGet, Dart/Flutter, Swift, Elixir, CocoaPods, R, Julia, Zig, Erlang, Crystal, Haskell, Perl, Terraform |
| **C/C++ & Embedded / IoT (8)** | Conan, vcpkg, Arduino (`sketch.yaml`, `library.properties`), PlatformIO, ESP-IDF, Zephyr RTOS (`west.yml`), OpenWrt/Yocto (`opkg`) |
| **OS & Container images** | `dpkg` (Debian/Ubuntu), `apk` (Alpine), `opkg`, installed Python (`*.dist-info`) and npm (`node_modules`) packages, Docker `save` tarballs, OCI Image Layouts (with `.wh.` whiteouts), remote OCI Distribution Spec v2 registries |
| **Compiled binaries** | Go `BuildInfo` (modules, `replace` directives, standard library; streamed so large binaries are covered) and Rust `cargo-auditable` (runtime crates only) |
| **Caching** | Bundled WAL-mode SQLite cache (`~/.ward/cache.db`) with explicit `--allow-partial` gating |
| **Runtime dependencies** | None (single executable; no Syft, no Docker daemon, no system SQLite or OpenSSL) |
| **License** | `AGPL-3.0-or-later` |

## Why Ward vs. multi-tool SBOM & SCA pipelines

| Dimension | Ward (single Rust binary) | Typical multi-tool pipeline (e.g. Syft + external scanner) |
|---|---|---|
| **Runtime dependencies** | None (bundled SQLite + pure-Rust `rustls`; no Docker daemon or OpenSSL) | Multiple CLIs, container runtime, or language runtimes to pin and update |
| **EU CRA & BSI TR-03183-2** | Built-in CycloneDX 1.6 `bsi:component:*` properties, creator/supplier flags, omitted unknown licenses with `stderr` gap warnings, CISA KEV + ENISA EUVD exploitation gating | Requires custom post-processing scripts and external enrichment glue |
| **Embedded & IoT ecosystems** | Native parsers for Arduino, PlatformIO, ESP-IDF, Zephyr (`west.yml`), Conan, vcpkg, and OpenWrt/Yocto (`opkg`) | Typically focused on cloud/server package managers |
| **Fail-closed partial scans** | Tracks `unverified_components` and exits with code `2` on OSV/hydration errors unless `--allow-partial` is passed | Often silently skips unreachable advisories or exits `0` |
| **Local SQLite caching** | Built-in WAL-mode SQLite cache (`OSV`, `CISA KEV`, `ENISA EUVD`) in a single binary | Requires external cache setup or repeated network calls |

## Install

macOS and Linux, with [Homebrew](https://brew.sh):

```sh
brew tap bernardoforcillo/ward https://github.com/bernardoforcillo/ward
brew install bernardoforcillo/ward/ward
```

Debian 12+ and Ubuntu 22.04+: each release from 0.3.2 on carries `ward_<version>_amd64.deb` and
`ward_<version>_arm64.deb` on the [releases page](https://github.com/bernardoforcillo/ward/releases/latest):

```sh
sudo apt install ./ward_<version>_amd64.deb
```

Windows (x86_64): download the `.zip` of the latest release and put `ward.exe` on your `PATH`. A
winget package is not available yet.

From source (requires Rust 1.89+), in a clone of this repository:

```sh
cargo install --path crates/cli
```

## Quick start

```sh
# Scan the current repository
ward scan .

# A directory with several projects is scanned as one monorepo workspace automatically
# (`--no-workspace` scans it as a single project instead)
ward scan ./monorepo

# Scope the scan like a Docker build context: a root, exclusions and a project selection
ward scan --dir ./monorepo --exclude fixtures --exclude 'apps/legacy'
ward scan --dir ./monorepo --project web --project services/api

# Generate a CycloneDX 1.6 SBOM (with dependency graph and hashes)
ward scan . --output sbom.cdx.json

# Generate SARIF 2.1.0 for GitHub Code Scanning / GitLab Security
ward scan . --output results.sarif

# Generate a Markdown summary for a PR / Merge Request comment
ward scan . --output report.md

# One scan, several files (format from the extension, or FORMAT=PATH)
ward scan . -o sbom.cdx.json -o vex=vex.json -o results.sarif

# Scan a Docker tarball, OCI layout, or remote OCI image
ward scan image.tar
ward scan alpine:3.20

# Check the SBOM against one or more compliance profiles (warnings on stderr)
ward scan . --output sbom.cdx.json --profile cra --profile bsi --profile cisa

# Add data the lockfiles lack (licenses from deps.dev, SHA-512 hashes) and gate on licenses
ward scan . --enrich licenses,hashes --license-deny 'GPL-*,AGPL-*' -o sbom.cdx.json

# Gate CI on exploited and high-severity findings, with EPSS and EUVD context
ward scan . --enrich epss,euvd --fail-on high

# Emit a signed SBOM and a matching VEX from the same scan, then verify
ward scan . --output sbom.cdx.json --sign-key key.pem
ward report --format vex --sign-key key.pem > vex.json
ward sbom verify sbom.cdx.json --public-key pub.pem
```

## Review changes

**Unreleased.** Build this checkout with `cargo build --release --locked -p ward`.
Use `target/release/ward` below. The published v0.3.3 Action image does not include
the new entrypoint or review command. See the [PR workflow template](examples/ward-pr.yml)
for use after publication of a matching image.

```sh
ward scan ./base --fail-on none --output json=base.json
ward scan ./current --fail-on none --output json=current.json --output cyclonedx=current.cdx.json
ward review current.json --baseline base.json
ward review current.json --baseline base.json --json > changes.json
```

Review reads Ward JSON offline. Omit the baseline for a single report.
Compare equivalent targets, scope and enrichment settings. Identity is project path,
versioned package URL and OSV ID (CVE fallback). A version change can therefore appear
as a removal and an addition. A missing finding is not proof of remediation.
The scan policy always covers the entire current scan. Review itself reports differences
and returns 2 on input or output errors. It does not apply a second gate.

The summary lists up to 25 findings, exploited first, and up to 10 new license
associations. JSON retains all changes. For an exact OSV package URL and a simple
stable SemVer interval, Ward shows the advisory's fixed release when available.
Check other advisories, compatibility and tests before upgrading. Existing cached
reports can lack range data until the OSV cache refreshes.

### Stored checks

Run these commands from the repository root. Add `--save-check` to store the
verified scan even when a vulnerability gate returns exit code 1.

```sh
ward scan . --save-check
ward set-baseline .ward/checks/history/<chosen-report>.json
ward review
ward mcp
```

By default, history is saved in `.ward/checks/history/` and the selected
baseline in `.ward/checks/base/baseline.json`. Git ignores `.ward/`.
Without a report argument, review and MCP load the latest check and use
the stored baseline when present. Explicit report arguments work as before.
Choose one store per project and keep the scan scope consistent with the baseline.

Set `WARD_CHECKS_DIR` to use another directory, including a mounted drive with
file replacement support. For an S3 backend, install AWS CLI v2 and configure
its normal credentials and region.

```sh
export WARD_CHECKS_S3=s3://security-reports/my-project/ward-checks
export AWS_PROFILE=security
ward scan . --save-check
ward review
```

Set `AWS_ENDPOINT_URL_S3` for a compatible custom endpoint. The bucket must
already exist. The profile needs permission to list the configured prefix,
read reports and write checks or update the baseline as appropriate. Ward
writes only when you request `--save-check` or `set-baseline`. The latter
replaces the selected baseline. Enable bucket versioning to retain prior
baseline versions. Use private storage for reports that include internal
dependency names.

Use `WARD_CHECK_BASELINE=release-1_4` to select a named baseline for a branch
or release. Use the same value with `set-baseline` and when loading the
stored baseline. New checks record the requested scan scope and the Git commit
and ref of the invoking directory when available. Run from the scanned
repository root to record its Git metadata.

Get check IDs from `ward history` and compare them with
`ward compare-checks BASELINE_ID CURRENT_ID`. Compare checks with equivalent
scope and advisory inputs.

Use the manual [S3 verification workflow](.github/workflows/check-s3.yml)
with a test prefix and an OIDC role. The workflow retains its isolated check
objects for inspection. Configure a lifecycle policy if they should expire.

### Local MCP server

Use the same Ward JSON report with your terminal or an MCP client.

```sh
ward review current.json --baseline base.json
ward mcp current.json --baseline base.json
```

Configure the second command as a stdio server with absolute paths. Omit
`--baseline` for one scan. The server exposes `ward_summary`, searchable `ward_findings`,
`ward_license_changes`, `ward_history` and `ward_compare_checks`. Snapshot tools load the selected
reports at startup. History reads the configured store on demand and is also
available through `ward history --limit 10`.

MCP serves existing checks read-only. Use the CLI to scan, save checks and update baselines.

[Ward skill for MCP and CLI workflows](examples/skills/ward/SKILL.md)

### Measure performance

See the [local comparison and reproduction steps](benchmarks/README.md).

Use a trusted directory and run `cargo run --release --locked --manifest-path benchmarks/Cargo.toml -- PATH --runs 5` with
Ward, Trivy, Syft and Grype on PATH. Select one pipeline with `--tools ward`,
`--tools trivy` or `--tools syft-grype`. Each must generate a CycloneDX inventory
and look up vulnerabilities. Trivy includes development dependencies. The first
run can download a database. The median covers subsequent runs. Record the input
revision, cache state, database timestamps and machine alongside results.
Counts reflect tool-specific advisory grouping. Compare package lists as well as counts.
The PURL hash decodes percent escapes for comparison. Equal counts alone do not
establish equal coverage or accuracy.

## CI/CD integration

### GitHub Actions (with Code Scanning SARIF upload)

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  ward:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: bernardoforcillo/ward@v0.3.3
        with:
          target: .
          format: sarif
          output: ward.sarif
          fail-on: kev
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ward.sarif
```

To sign `cyclonedx` or `vex` output, store an Ed25519 PKCS#8 PEM private key as a
secret and pass it with the `sbom-sign-key` input:

```yaml
      - uses: bernardoforcillo/ward@v0.3.3
        with:
          format: cyclonedx
          output: sbom.cdx.json
          sbom-sign-key: ${{ secrets.SBOM_SIGNING_KEY }}
```

Action inputs

| Input | Default | Flag |
|---|---|---|
| `baseline` | | Previous Ward JSON report (unreleased) |
| `summary` | `true` | Append a job summary (unreleased) |
| `review-output` | | Markdown review file in an existing directory (unreleased) |
| `sbom-output` | | Extra CycloneDX output from the same scan (unreleased) |
| `target` | `.` | `TARGET` |
| `workspace` | `auto` | `false` adds `--no-workspace` |
| `exclude` | | `--exclude` (comma-separated globs) |
| `project` | | `--project` (comma-separated names or paths) |
| `format` | `table` | `--format`; with `output` set, it becomes `--output FORMAT=PATH` |
| `output` | | `--output` |
| `bundle` | | `--bundle` |
| `cdx-version` | `1.6` | `--spec-version` |
| `enrich` | `none` | `--enrich` (comma-separated) |
| `license-lookup` | `false` | adds `licenses` to `--enrich` |
| `hash-download` | `false` | adds `hashes` to `--enrich` |
| `license-deny` | | `--license-deny` |
| `fail-on` | `kev` | `--fail-on` |
| `allow-partial` | `false` | `--allow-partial` |
| `sbom-sign-key` | | `WARD_SBOM_SIGN_KEY` (pass a secret) |
| `quiet` / `verbose` | `false` | `--quiet` / `--verbose` |

The unreleased Action exposes numeric outputs `components`, `findings`, `exploited`,
`skipped`, `unverified` and `scan-exit-code`. A baseline adds `new-findings` and
`removed-findings`. Read these with `${{ steps.ward.outputs.findings }}` after
assigning `id: ward`. Missing metrics indicate a failed review or missing scan.

### Container image (Docker / Podman)

```sh
docker build -t ward .
docker run --rm -v "$PWD:/work" -w /work ward scan .
```

## CLI reference

```text
ward scan [TARGET]                         (flags are grouped like in `ward scan --help`)
  Scope
    --dir PATH                             (context root; a relative TARGET is resolved inside it)
    --project NAME|PATH                    (repeatable; scan only these monorepo projects)
    --exclude GLOB                         (repeatable; also read from .wardignore at the root)
  Input
    --no-workspace                         (a directory with several projects is a workspace by default)
    --vex FILE                             (repeatable; OpenVEX or CycloneDX VEX)
  Output
    --format {table,json,cyclonedx,spdx,spdx3,vex,openvex,csaf-vex,sarif,markdown}   (stdout; default table)
    -o, --output [FORMAT=]PATH             (repeatable; format from the extension unless FORMAT= is given)
    --bundle DIR                           (evidence bundle: SBOM + VEX + manifest)
  Signing
    --sign-key PEM_FILE                    (or WARD_SBOM_SIGN_KEY = PEM contents)
    --spec-version {1.6,1.7}               (default: 1.6; cyclonedx and vex output)
  SBOM metadata
    --author NAME                          (or WARD_SBOM_AUTHOR)
    --author-email EMAIL                   (or WARD_SBOM_AUTHOR_EMAIL)
    --supplier NAME                        (or WARD_SBOM_SUPPLIER)
    --supplier-url URL                     (or WARD_SBOM_SUPPLIER_URL)
  Enrichment
    --enrich LIST                          (comma-separated or repeated: nvd, epss, euvd, licenses,
                                            hashes, all; `all` = everything except `hashes`)
  Policy
    --fail-on {none,kev,kev-overdue,critical,high}  (default: kev)
    --license-deny SPDX[,SPDX...]          (exit 1 on denied licenses, e.g. 'GPL-*,AGPL-*')
    --allow-partial
    --profile {cra,bsi,ntia,cisa,certin,acn}   (repeatable; warnings only)

ward doctor
ward update                                (refresh the CISA KEV cache)
ward report [--format ...] [--sign-key PEM_FILE] [--spec-version {1.6,1.7}]
ward sbom verify FILE [--public-key PUBLIC_KEY_PEM]
ward sbom lint FILE [--profile {cra,bsi,ntia,cisa,certin,acn}]... [--strict]

Global (every command): --quiet, --verbose
```

### Scope: context, exclusions and projects

`--dir PATH` is the context root, like a Docker build context: every scope rule is relative to it,
and nothing outside it is read. `ward scan --dir ./repo` scans the directory, and a relative `TARGET`
that exists inside it (`ward scan --dir ./repo backend`) is taken from there. Image references and
absolute paths stay as given.

- **`--exclude GLOB`** (repeatable) and a **`.wardignore`** file at the root (one pattern per line,
  `#` comments) skip directories. A leading `!` re-includes a directory an earlier pattern
  excluded (the last match wins, and `--exclude` flags win over the file); as in `.gitignore`,
  nothing below an excluded directory can be re-included. `*` and `?` stay inside a path
  segment and `**` crosses segments. A pattern without `/` (`fixtures`) matches at any depth; one
  with `/` (`apps/legacy`, `docs/**/examples`) is anchored at the root. Excluded directories are
  skipped by both workspace discovery and the lockfile walk.
- **`--project NAME|PATH`** (repeatable) scans only those projects of a monorepo. Several
  selections stay a workspace scan; a single selection is a plain single-project scan of that
  folder (anchored `--exclude` patterns are then relative to the project). A name that matches
  nothing exits `2` and lists the available projects. It cannot be combined with `--no-workspace`.

### Output files and format inference

`--output` is repeatable and each file gets its own format, so one scan can write an SBOM, a VEX and a
SARIF report. `--output PATH` infers the format from the extension:
- `.sarif`, `.sarif.json` → `sarif`
- `.md`, `.markdown` → `markdown`
- `.vex.json` → `vex`
- `.openvex.json` → `openvex`
- `.csaf.json` → `csaf-vex`
- `.cdx.json` → `cyclonedx`
- `.spdx3.json` → `spdx3`
- `.spdx.json` → `spdx`
- `.json` → `json`

`--output FORMAT=PATH` (for example `--output cyclonedx=bom.json`) sets the format explicitly.
`--format` only chooses what is printed to stdout: it defaults to the table, and nothing is printed
when only `--output` is given. An unrecognized extension, or `table=PATH`, exits with code `2` rather
than silently writing another format.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean scan or findings below `--fail-on` threshold |
| `1` | `--fail-on` threshold met |
| `2` | Configuration, target, cache, or partial/unverified scan error (override partial failure with `--allow-partial`) |

### Environment variables

- **`WARD_HOME`**: state directory (default: `~/.ward`).
- **`WARD_CACHE`**: SQLite cache path (default: `~/.ward/cache.db`, WAL mode; 12h OSV TTL, 24h CISA KEV & ENISA EUVD TTL).
- **`WARD_SBOM_AUTHOR`** & **`WARD_SBOM_AUTHOR_EMAIL`**: default BSI TR-03183-2 SBOM creator/author metadata.
- **`WARD_SBOM_SUPPLIER`** & **`WARD_SBOM_SUPPLIER_URL`**: default BSI TR-03183-2 product supplier/manufacturer metadata.
- **`WARD_SBOM_SIGN_KEY`**: Ed25519 PKCS#8 PEM private key (the PEM text itself, not a path) used to sign CycloneDX/VEX output.
- **`WARD_HASH_MAX_BYTES`**: per-archive size cap for `--enrich hashes` (default 64 MiB).
- **`WARD_CONCURRENCY`**: parallel network workers (default `8`, range `1`–`64`).
- **`NVD_API_KEY`**: optional NVD 2.0 API key for `--enrich nvd` or `--enrich all`.

## Supported ecosystems and targets

- **Application lockfiles & manifests:** `Cargo.lock`, `package-lock.json`,
  `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `uv.lock`,
  `go.mod` (+ `go.sum`), `composer.lock`, `pom.xml`, `gradle.lockfile`,
  `Gemfile.lock`, `packages.lock.json`, `pubspec.lock`, `Package.resolved`,
  `mix.lock`, `Podfile.lock`, `renv.lock`, `Manifest.toml` (Julia),
  `build.zig.zon`, `rebar.lock`, `shard.lock`, `cabal.project.freeze`,
  `cpanfile.snapshot`, `.terraform.lock.hcl`.
- **C/C++ & Embedded / IoT / Arduino:** `conan.lock`, `vcpkg.json`,
  `sketch.yaml`, `library.properties`, `platformio.ini`, `dependencies.lock`
  (ESP-IDF), `west.yml` (Zephyr RTOS), `opkg` (OpenWrt/Yocto).
- **OS package databases:** `dpkg` (`/var/lib/dpkg/status`), `apk`
  (`/lib/apk/db/installed`), `opkg` (`/usr/lib/opkg/status`).
- **Compiled binaries:**
  - *Go* (1.18+ inline `BuildInfo`): module dependencies, with `replace` directives
    resolved to the module that was actually compiled in, `(devel)` modules kept
    visible without a PURL, and the standard library as `pkg:golang/stdlib@x.y.z`.
    Binaries above 32 MiB are streamed with bounded memory instead of skipped.
  - *Rust* (`cargo-auditable`): runtime crates only. Build-only crates and the root
    crate are excluded, and git/local crates are listed without a crates.io PURL.
- **Container images:** Docker `save` tarballs (`.tar`/`.tar.gz`), OCI Image
  Layouts (`oci-layout` + `index.json`), and remote OCI Distribution Spec v2
  registries. Layers contribute OS packages, lockfiles, binaries, and installed
  Python (`*.dist-info/METADATA`) and npm (`node_modules/**/package.json`) packages.

### Known limitations

- **RPM** databases (RHEL, Amazon Linux, Fedora) are not read yet.
- **Scope:** after a single `--project` selection anchored `--exclude` patterns are relative to
  that project's folder.
- **GitHub Action:** the Action image is Linux x86_64 only.
- **Vendored or statically linked C/C++ libraries** inside binaries are not detected.
- **Go binaries built before Go 1.18** are only read when under 32 MiB; **Rust
  `cargo-auditable`** data is only searched in binaries under 32 MiB.
- Installed Python/npm packages are read from **container images**, not from arbitrary
  directories such as a local virtualenv.
- Scoped npm packages are emitted as `pkg:npm/@scope/name@x.y.z` (not percent-encoded);
  OSV matches them, but other tools may expect `%40scope`.
- Versions managed by a parent POM/BOM, and unresolvable `${property}` versions, stay in
  the SBOM without a PURL, with the reason recorded; they are skipped for vulnerability
  lookup, so they show up as gaps rather than as clean results.

## SBOM compliance profiles

Each requirement is an independent check; a profile is a named list of checks.
Select profiles with the repeatable `--profile`. Failed checks are printed as
`warn: <profile>: …` on stderr and **never change the exit code**. Without the flag,
only the legacy BSI license/supplier warnings are shown.

| Profile | Source | Checks |
|---|---|---|
| `cra` | EU Cyber Resilience Act, Annex I Part II | product name and version, top-level dependencies |
| `bsi` | BSI TR-03183-2 | license, supplier, **SHA-512 hash**, **no embedded vulnerabilities**, version, PURL, author, timestamp, product, transitive dependencies |
| `ntia` | NTIA minimum elements (2021) | supplier, version, PURL, top-level dependencies, author, timestamp |
| `cisa` | 2026 Minimum Elements (CISA, NSA, ANSSI, BSI, CERT-In, ACN, METI, ASD and others) | producer, version, PURL, hash, license, transitive dependencies, author, timestamp, tool, generation context, signature |
| `certin` | India CERT-In SBOM guidelines v2.0 (Table 5, 21 data fields) | 9 of the 21 fields: name, version, supplier, license, dependencies, hash, author, timestamp, unique identifier (PURL) |
| `acn` | Italy ACN procurement guideline (Law 90/2024, art. 14) | version, supplier, supplier URL, product |

Ward records the **generation context** as a CycloneDX `metadata.lifecycles` phase:
`pre-build` for lockfile and directory scans, `post-build` for container images.

Not covered because Ward has no field for them: producer country (ACN). Of the 21 CERT-In data
fields, `certin` scores the 9 listed above; vulnerabilities are delivered in the VEX documents, not
the SBOM; and 11 are not scored because Ward cannot fill them from lockfiles: description, origin,
patch status, release date, end-of-life date, criticality, usage restrictions, comments, and the
executable, archive and structured properties. CERT-In's identifier format
(`pkg:supplier/Org/Name@Version`) differs from the ecosystem PURLs Ward emits; the check accepts
any PURL. The ACN one-level depth rule
conflicts with the transitive coverage required elsewhere and is not modeled. Japan
(METI) is not included because its guide could not be verified.

### Licenses (`--enrich licenses`, `--license-deny`)

Many lockfiles carry no license data (npm v1, Go, `Cargo.lock`, pip). `--enrich licenses` asks the
public [deps.dev](https://deps.dev) API for components that declare none (cargo, npm, PyPI, NuGet,
Go, Maven) and records the answer, which also improves the BSI/CISA license checks. Answers are
cached for 14 days; an unreachable API leaves licenses unknown and adds a warning. deps.dev reports
`non-standard` for licenses it cannot map to SPDX: Ward treats those as unknown.

`--license-deny GPL-*,AGPL-3.0-only` exits 1 when a component's license is on the list. Ids are
compared case-insensitively, a trailing `*` matches a prefix, and `+` suffixes are ignored. For an
SPDX expression, every `OR` alternative must contain a denied license (a permissive alternative
keeps the component allowed), one denied term in an `AND` denies it, and a `WITH` exception does
not lift the denial. Unknown or empty licenses are never denied, so combine the flag with
`--enrich licenses` for useful coverage. This is a policy gate, not legal advice.

### SHA-512 hashes (`--enrich hashes`)

BSI TR-03183-2 requires a SHA-512 per component, but lockfiles mostly carry SHA-256 or nothing.
With `--enrich hashes`, Ward downloads the package archive and hashes it. Supported: **crates.io**
(`.crate`) and the **Go module proxy** (`.zip`); other ecosystems are left as they are (npm
lockfiles usually carry SHA-512 already). Each archive is downloaded once and cached
permanently in the local cache; downloads run in parallel and are capped by
`WARD_HASH_MAX_BYTES` (default 64 MiB). For crates.io the lockfile's SHA-256 is compared with the
download: a mismatch means the archive is not what the lockfile pinned, so Ward records no hash
and warns. The Go `go.sum` hash is a directory hash and cannot be cross-checked. The scanned
project's own root crate has no registry archive and stays without SHA-512. This is off by
default because it adds network traffic.

### Evidence bundle

`ward scan . --bundle ./evidence` writes, from one scan, `sbom.cdx.json`, `sbom.spdx3.json`,
`vex.cdx.json`, `vex.csaf.json` and a `manifest.json` listing each file's SHA-256, size, the
Ward version, the target and the generation time. Because every file comes from the same
scan, the VEX links match the SBOM serial number. CycloneDX files are signed when a signing
key is set. The bundle is a convenience for assembling the SBOM part of CRA technical
documentation: Ward writes the files locally and does not store, send or archive them, and
the manifest is not itself signed (store it with the files, or sign it with your own tooling).

### CycloneDX 1.7

`--spec-version 1.7` sets `specVersion` to `1.7` on `cyclonedx` and `vex` output (the default
stays `1.6`). Ward builds one document body for both versions, which validates against the
official 1.6 and 1.7 JSON schemas; it uses none of the 1.7-only additions (citations,
attribution, the cryptography registry), so the switch only changes the declared version.
The version is applied before signing, so signed output stays verifiable.

### SPDX 3.0.1

`--format spdx3` writes an SPDX 3.0.1 JSON-LD graph validated against the official schema.
It contains the creation info (author, tool, timestamp), an `SpdxDocument` with a CC0-1.0 data
license, one `software_Package` per component (PURL, version, SHA-hashes, supplier) plus the
described product, a `dependsOn` relationship per element with dependencies, and one
`hasDeclaredLicense` relationship per known license (each license is its own SPDX expression,
not joined). Limits: only the Core, Software and SimpleLicensing profiles are produced (no
Build, Security, AI or Dataset); the JSON-LD
output is checked in CI against both the SPDX 3.0.1 JSON schema and the official SHACL shapes
(no violations on a 732-element graph); and the vulnerability data stays in the VEX formats. `--sign-key` does not apply to SPDX output.

### Scoring an existing SBOM

`ward sbom lint FILE` evaluates any CycloneDX, SPDX 2.3 or SPDX 3.0.1 JSON SBOM (not only ones
Ward produced)
against every profile, or the ones you pass with `--profile`, and prints a per-profile
score (checks passed out of total) with the reason for each failure. It exits 0 unless you
pass `--strict`, which exits 1 when any evaluated check fails. The score counts checks, not
components: a profile with 8 checks and 2 failures scores 75% however many components are
affected. Ward's own scans typically fail the BSI SHA-512 check, because most lockfiles only
carry SHA-256 or weaker hashes and Ward does not download packages to compute SHA-512.

## VEX and signatures

**VEX.** `--format vex` writes a CycloneDX 1.6 VEX document containing only the
vulnerability findings (analysis state, severity, CVSS, KEV/EPSS properties). It points
to the SBOM through `externalReferences` (`urn:cdx:<serial>/<version>`), so the SBOM stays
an immutable inventory of one software version, as BSI TR-03183-2 expects. Each scan
produces its own serial number: render the SBOM and the VEX from the **same scan**
(for example `ward scan … && ward report --format vex`) so the link matches.

**OpenVEX.** `--format openvex` (or an `.openvex.json` output path) writes an OpenVEX
v0.2.0 document: one statement per vulnerability and status, with `under_investigation`,
`affected` (with an `action_statement`), `not_affected` (with an `impact_statement`) or
`fixed`. With `--sign-key`, a file written with `--output` gets a detached `.sig`.

**CSAF.** `--format csaf-vex` (or a `.csaf.json` path) writes a CSAF 2.0 `csaf_vex`
document that validates against the official OASIS JSON schema. Products are identified by
PURL, one vulnerability entry is emitted per CVE (or OSV/EUVD id when no CVE exists), and each
status maps to `known_affected` (with a remediation), `known_not_affected` (with an impact
threat), `fixed` or `under_investigation`. The `publisher` is taken from `--supplier` or
`--author`; without either it is `unspecified` with the namespace `urn:ward:unspecified`,
so set one before publishing. With `--sign-key` a CSAF file gets a detached Ed25519 `.sig`; this
is not the OpenPGP signature the CSAF provider rules ask for. Ward does not submit documents to any
platform, and it does not populate CVSS `scores` because
it keeps the base score, not the full vector.

**Consuming VEX.** `ward scan --vex FILE` (repeatable) reads an OpenVEX or CycloneDX
VEX file and removes findings it marks `not_affected` (or CycloneDX `false_positive`) for the
**exact component PURL**, ignoring qualifiers. `affected`, `fixed` and `under_investigation`
statements never suppress anything. Each suppression is added to the scan warnings and a
count is printed on stderr, so `--fail-on` and every output reflect the VEX while the
decision stays auditable. A statement for another version of the same package does not match.

**Signing.** `--sign-key` signs `cyclonedx` and `vex` output with an Ed25519 key,
using a JSF `signature` object over the RFC 8785 canonical form of the document. OpenVEX and CSAF
files and the `--bundle` manifest have no place for one, so their signature goes to a `<file>.sig`
companion over the exact file bytes (stdout output of those formats stays unsigned). Generate
a key with OpenSSL 3 (the LibreSSL shipped with macOS does not support Ed25519):

```sh
openssl genpkey -algorithm ed25519 -out key.pem
openssl pkey -in key.pem -pubout -out pub.pem
```

`ward sbom verify FILE` uses `FILE.sig` when it exists and the embedded signature otherwise. It
checks against the embedded key,
which proves **integrity only**. Pass `--public-key pub.pem` to also confirm **who**
signed it. Ward does not manage keys; protect `key.pem` or supply it through a secret.

## Frequently Asked Questions (FAQ)

### How does Ward support EU Cyber Resilience Act (CRA) and BSI TR-03183-2 workflows?
Ward generates CycloneDX 1.6 SBOMs with `bom-ref` identifiers, top-level and
transitive `dependencies`, and cryptographic hashes (`SHA-256`/`SHA-512`/`SHA-1`),
and flags vulnerabilities listed in CISA KEV as EU CRA Article 14 candidates.
For **BSI TR-03183-2 (Germany)**, write a CycloneDX 1.6 file (`--output sbom.cdx.json`), as
TR-03183-2 requires CycloneDX >= 1.4 or SPDX >= 3.0.1.

BSI TR-03183-2 field handling notes:
- **Unknown licenses**: When a lockfile does not declare a license, Ward omits
  the CycloneDX `licenses` field (rather than emitting `NOASSERTION`) and logs a
  missing-license warning on `stderr` so compliance checks can detect gaps.
- **Component supplier vs. creator**: BSI TR-03183-2 expects the component
  creator. When a manifest does not include author/creator metadata, Ward falls
  back to the package registry (e.g. `crates.io`, `npm`, `PyPI`), tags the
  component with `ward:supplier:source = registry-fallback`, and reports the
  fallback on `stderr`.
- **Container image version**: Container scans populate `metadata.component.version`
  from the image tag, OCI annotations, or manifest digest (falling back to
  `/etc/os-release` `VERSION_ID` when present).

### How do I check an SBOM against a country's requirements?
Run `ward scan . --output sbom.cdx.json --profile <profile>` (repeat the flag for several
profiles). See [SBOM compliance profiles](#sbom-compliance-profiles) for what each profile
checks and which fields Ward cannot yet express.

### How does Ward prevent false negatives when OSV is down?
If an OSV `querybatch` or advisory hydration request fails, affected components
are recorded in `unverified_components` and Ward exits with code `2` so CI
releases do not pass silently (pass `--allow-partial` to override).

### How does Ward handle ENISA EUVD, CISA KEV, and FIRST EPSS enrichment?
By default, Ward matches OSV advisories against the local **CISA KEV** catalog.
Pass `--enrich euvd`, `--enrich epss`, `--enrich euvd,epss`, or `--enrich all` to add **ENISA EUVD**
identifiers/exploitation flags and **FIRST EPSS** probabilities. Both CISA KEV
and ENISA EUVD exploited vulnerabilities are counted under `Exploited (KEV/EUVD)`
and trigger `--fail-on kev`. EUVD lookups are persisted in the local SQLite cache
(24h TTL, including negative hits).

### Does Ward require Syft, Docker, or external tools?
No. Ward includes a pure-Rust SBOM engine (one module per language/ecosystem),
bundled SQLite, pure-Rust TLS, and a native OCI/Docker layer and registry
scanner in a single binary.

### Can Ward scan multi-language monorepos and embedded/Arduino firmware?
Yes. `ward scan .` discovers subprojects across Rust, Node.js,
Python, Go, Java, PHP, C/C++, Arduino, PlatformIO, ESP-IDF, Zephyr, and other
ecosystems without double-counting components across parent and child folders.

## Architecture

- [`crates/cli`](crates/cli): `ward` executable, argument parsing, unified
  `scan` command, and terminal rendering.
- [`crates/core`](crates/core): composable `ScanPipeline`, provider traits
  (`SbomProvider`, `AdvisoryProvider`, `ThreatIntelProvider`, `MatchEnricher`),
  atomic one-file-per-language `LockfileParser` modules under
  `crates/core/src/sbom/native/`, OSV/KEV/NVD clients, SQLite cache, workspace
  discovery, and CycloneDX/SPDX/SARIF/Markdown formatters.

## Prebuilt releases

Pushing a full version tag such as `v0.3.3` builds archives for Linux (x86_64, ARM64), macOS
(Apple silicon, Intel) and Windows (x86_64), builds `.deb` packages, updates the Homebrew formula
and, when a `WINGET_TOKEN` secret is set, submits the release to winget. Download the matching archive from the
[GitHub Releases page](https://github.com/bernardoforcillo/ward/releases),
extract it, and put the `ward` executable on your `PATH`.

Each release also carries Ward's own CycloneDX SBOM and OpenVEX document (generated by the released
binary from `Cargo.lock`), a `SHA256SUMS` file and a build provenance attestation:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify ward-v0.3.3-x86_64-unknown-linux-gnu.tar.gz --repo bernardoforcillo/ward
```

## Development

Requires Rust 1.89 or newer (`rust-toolchain.toml` selects stable). Run the CI
checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Parser conformance uses golden files under `crates/core/tests/golden/<case>/`. After an
intentional parser change, regenerate them with
`WARD_UPDATE_GOLDEN=1 cargo test -p ward-core --test parsers` and review the diff: they pin
current behavior and are not an independent oracle. The same suite fuzzes every parser with
mutated and pathological input. To check throughput and scaling, run
`cargo run --release -p ward-core --example bench_parsers`.

See [contributing.md](contributing.md) for contribution guidelines,
[code_of_conduct.md](code_of_conduct.md) for community expectations,
[support.md](support.md) for help, and [security.md](security.md) for
vulnerability reporting.

## Repository layout

| Directory | Responsibility |
|---|---|
| `crates/core/` | Dependency discovery, advisory lookup, SBOM formats and report comparison |
| `crates/cli/` | The `ward` executable, terminal output and MCP stdio transport |
| `examples/` | Copyable CI workflows and agent instructions |
| `benchmarks/` | Standalone Rust benchmark runner and methodology. Generated reports stay under the ignored `reports/` directory. |
| `.github/workflows/` | Project CI and release automation |

## License

This project is licensed under the GNU Affero General Public License, version 3
or (at your option) any later version. See [license.md](license.md) for details.
