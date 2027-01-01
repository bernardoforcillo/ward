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
| **Ward (build before 0.4.0)** | **29 ms** | 665 ms | **28 MiB** |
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
- **Unread is not clean**: lockfiles that are damaged or cannot be read (invalid JSON, merge
  conflicts, Git LFS pointers) and directories that cannot be listed are recorded in
  `sbom.unread_inputs` and also exit with code `2` unless `--allow-partial` is passed.
- **Fast local SQLite caching**: Bundled WAL-mode SQLite cache (`~/.ward/cache.db`)
  caches OSV advisories (12h TTL), and CISA KEV, ENISA EUVD and NVD answers (24h TTL).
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
| **Security reports** | Terminal table, JSON, **SARIF 2.1.0** (GitHub/GitLab), **Markdown** (PR/MR comments), **CycloneDX VEX** (vulnerabilities only, linked to the SBOM by serial number), **OpenVEX v0.2.0** (`--format openvex`, readable by Trivy, Grype and Docker Scout; `ward vex add` records decisions), **CSAF 2.0 `csaf_vex`** (`--format csaf-vex`, the advisory format BSI recommends) |
| **Compliance profiles** | `cra`, `bsi`, `ntia`, `cisa`, `certin`, `acn` via `--profile` (see [SBOM compliance profiles](#sbom-compliance-profiles)) |
| **Signing** | Optional Ed25519 signature (JSF for CycloneDX/VEX, detached `.sig` for OpenVEX, CSAF and the bundle manifest), verified with `ward sbom verify`; `ward bundle verify` checks a whole bundle |
| **Vulnerability feeds** | OSV (`querybatch` + `/v1/vulns/{id}` hydration), CISA KEV catalog, ENISA EUVD (`--enrich euvd`, SQLite-cached), FIRST EPSS (`--enrich epss`), CVSS v3 and v4.0 vector scoring, optional NVD 2.0 (`--enrich nvd`) |
| **Monorepo support** | Automatic multi-language workspace detection (`Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, nested lockfiles) without double-counting; `--no-workspace` forces a single project |
| **Scan scope** | Docker-style context: `--dir`, `--exclude` / `.wardignore`, `--project` (see [Scope](#scope-context-exclusions-and-projects)) |
| **Enrichment** | One `--enrich` list: `nvd`, `epss`, `euvd`, `licenses` (deps.dev), `hashes` (SHA-512 from registry archives) |
| **Outputs** | Repeatable `-o` writes several files from one scan; `--bundle` writes a signed evidence bundle |
| **Application ecosystems** | Rust, JS/TS (npm/Yarn/pnpm/Bun/Deno), Python (pip/Poetry/uv/PDM/Pipenv), Go (+ `go.sum`), PHP, Java/Kotlin (Maven/Gradle), Ruby, .NET/NuGet, Dart/Flutter, Swift, Elixir, CocoaPods, R, Julia, Zig, Erlang, Crystal, Haskell, Perl, Terraform |
| **C/C++ & Embedded / IoT** | Conan, vcpkg, Arduino (`sketch.yaml`, `library.properties`), PlatformIO, ESP-IDF, Zephyr RTOS (`west.yml`), OpenWrt/Yocto (`opkg`) |
| **OS & Container images** | `dpkg` (Debian/Ubuntu), `apk` (Alpine, Wolfi, Chainguard), `rpm` (see [RPM packages](#rpm-packages) for the distributions that are looked up), `opkg`, installed Python (`*.dist-info`), npm (`node_modules`) and Composer (`vendor/composer/installed.json`) packages, Java archives, runtimes and servers without a package (Node.js, Python, Java, PHP, Ruby, nginx, httpd, PostgreSQL, memcached), Bitnami SPDX files, Docker `save` tarballs, OCI Image Layouts (with `.wh.` whiteouts), remote OCI Distribution Spec v2 registries |
| **Compiled binaries** | Go `BuildInfo` (main module, modules, `replace` directives, standard library; streamed so large binaries are covered) and Rust `cargo-auditable` (runtime crates only) |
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
| **Local SQLite caching** | Built-in WAL-mode SQLite cache (`OSV`, `CISA KEV`, `ENISA EUVD`, `NVD`) in a single binary | Requires external cache setup or repeated network calls |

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

# Only the SBOM: no vulnerability lookup, and no network access for a local target
ward scan . --sbom-only --output sbom.cdx.json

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
ward scan . -o sbom.cdx.json -o vex=vex.json --sign-key key.pem
ward sbom verify sbom.cdx.json --public-key pub.pem
```

## Review changes

`ward review` compares two scans, for example of a pull request and its base. For GitHub Actions, see the
[PR workflow template](examples/ward-pr.yml).

```sh
ward scan ./base --fail-on none --output json=base.json
ward scan ./current --fail-on none --output json=current.json --output cyclonedx=current.cdx.json
ward review current.json --baseline base.json
ward review current.json --baseline base.json --json > changes.json
```

Review reads Ward JSON offline. Omit the baseline for a single report.
Compare equivalent targets, scope and enrichment settings. Identity is project path,
versioned package URL and OSV ID (CVE fallback). A finding also counts as known when the other report
names all its CVEs for the same package under another advisory ID, or, without a CVE, when one
advisory names the other as an alias. A malicious package is new unless the other report
already had it as malicious. Different spellings of the same PyPI
name, such as `zope.interface` and `zope-interface`, count as the same package. A version change can
therefore appear
as a removal and an addition. A missing finding is not proof of remediation.
The scan policy always covers the entire current scan. Review itself reports differences
and returns 2 on input or output errors. It does not apply a second gate.

With a baseline, review lists findings that are **newly exploited**: in CISA KEV or ENISA EUVD now,
and absent or not exploited in the baseline. This includes findings you already knew. When an
advisory covers several CVEs, each one is compared: a CVE that became exploited is listed by name
even if another CVE of the same advisory was already exploited. The list is a trigger for triage,
not proof that your product is exploited. The comparison is with the baseline you select: with a
fixed release baseline the same finding is listed on every run, so move the baseline forward
(`ward set-baseline CHECK_ID`) after you have assessed it. Use the same `--enrich` providers for both
scans, because EUVD data is only present with `--enrich euvd`. When the baseline had no CISA KEV catalog or
an outdated one, review says that a listed finding may have been exploited before.

A number that a scan could not know is never shown as 0. It is `null` in JSON and MCP, empty in the
GitHub outputs, and named as unknown in text. This holds for a zero when:

- packages could not be verified or files not read, for all numbers of findings,
- there was no CISA KEV catalog, or only one over 7 days old, for the exploited findings,
- there is no baseline, for what is newly exploited or no longer observed.

A scan with [`--sbom-only`](#only-the-inventory---sbom-only) has no number of findings at all. A finding of
the baseline whose package was not checked this time is not listed as no longer observed; review counts it
as not checked again.

The summary lists up to 25 findings, exploited first, and up to 10 new license
associations. JSON retains all changes.

Review, the table, Markdown, SARIF, CycloneDX VEX and JSON show the fixed releases that the OSV
records state for the package and the installed version, and for a distribution only those for its
release. When the version does not show which branch applies, or the advisories differ, all
candidates are listed. The table, Markdown and SARIF say `fix unknown` when the records state no
fix or Ward cannot assign one to the installed package; this does not mean that no fix exists.
Check other advisories, compatibility and tests before upgrading. Existing cached
reports can lack range data until the OSV cache refreshes.

**One finding for each problem.** Several databases describe the same vulnerability, such as GHSA
and PYSEC, or `DEBIAN-CVE-...` and a DSA. Ward reports them as one finding when they are about the
same single CVE or, without a CVE, when one names the other as an alias. The finding keeps the
highest severity, and JSON lists the other advisories in `merged_advisories`. An advisory for
several CVEs joins the findings of these CVEs only when each CVE has one and all of them are
rated as high as the advisory; otherwise it stays a finding of its own. Reports of malicious packages
(`MAL-*`) are not merged with vulnerabilities. A VEX statement on one of the advisories counts for the
finding. If it names CVEs, it counts only for these, and a statement on an advisory for several CVEs
closes the findings of single CVEs only when it names them.

### Stored checks

Run these commands from the repository root. Add `--save-check` to store the
verified scan even when a vulnerability gate returns exit code 1.

```sh
ward scan . --save-check
ward set-baseline <CHECK_ID>        # printed by --save-check and listed by ward history
ward review
ward mcp
```

By default, history is saved in `.ward/checks/history/` and the selected
baseline in `.ward/checks/base/baseline.json`. Git ignores `.ward/`.
Without a report argument, review and MCP load the latest check and use
the stored baseline when present. Explicit report arguments work as before.
Choose one store per project and keep the scan scope consistent with the baseline.

`set-baseline` takes a check ID, which works for every backend including S3, or the path of a
Ward JSON report. Ward loads only checks with a name it generated and a time that is not in the
future; other JSON files in the history are ignored with a warning. The default store lies inside
the repository, so a repository you do not trust can ship its own `.ward/` directory: compare the
check ID, target and scan time shown by `ward review` and MCP with the check you saved, or set
`WARD_CHECKS_DIR` to a directory outside the checkout.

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
and branch of the invoking directory when available, also without the `git`
program. Run from the scanned repository root to record its Git metadata.

Get check IDs from `ward history` and compare them with
`ward compare-checks BASELINE_ID CURRENT_ID`. Compare checks with equivalent
scope and advisory inputs.

Use the manual [S3 verification workflow](.github/workflows/check-s3.yml)
with a test prefix and an OIDC role. The workflow retains its isolated check
objects for inspection. Configure a lifecycle policy if they should expire.

### Watch shipped releases

A vulnerability can become exploited long after a release. The
[release watch workflow](examples/ward-watch.yml) scans the stored SBOM of each release every day and
fails when a finding is newly exploited compared with the baseline a person has assessed. It also fails
when a release could not be checked completely. That includes components that were not looked up, until a
person has accepted that gap in a file. The [setup](examples/README.md#watch-shipped-releases) uses only
`ward scan`, `ward review` and `ward sbom diff`.

For native Google Cloud Storage, set `WARD_CHECKS_GCS=gs://bucket/project/ward-checks`.
Ward uses Application Default Credentials, including the service account
attached to Cloud Build. This backend uses neither AWS CLI nor HMAC keys.
See the [Cloud Build GCS test](examples/gcb/README.md#native-google-cloud-storage-with-a-service-account).

### Local MCP server

Use the same Ward JSON report with your terminal or an MCP client.

```sh
ward review current.json --baseline base.json
ward mcp current.json --baseline base.json
```

Configure the second command as a stdio server with absolute paths. Omit `--baseline` for one scan.
The server exposes `ward_summary`, searchable `ward_findings`, `ward_license_changes`,
`ward_history` and `ward_compare_checks`. `ward_findings` with `view: newly_exploited` lists
findings that became exploited since the baseline, and `view: triaged` those that an applied VEX
statement rules out. For an advisory that covers several CVEs,
`newly_exploited_cves` names the new ones. Snapshot tools load the selected reports at startup.
History reads the configured store on demand and is also available through
`ward history --limit 10`. `ward_summary` and `ward_findings` name the loaded reports with their target and scan time.
`newer_check_available` in `ward_summary` is `true` when a later check was stored since: restart the
server to load it.

MCP serves existing checks read-only. Use the CLI to scan, save checks and update baselines.

[Ward skill for MCP and CLI workflows](examples/skills/ward/SKILL.md)

### Measure performance

See the [local comparison and reproduction steps](benchmarks/README.md).

Use a trusted directory and run `cargo run --release --locked --manifest-path benchmarks/Cargo.toml -- PATH --runs 5` with
Ward, Trivy, Syft and Grype on PATH. Select one pipeline with `--tools ward`,
`--tools trivy` or `--tools syft-grype`. Each must generate a CycloneDX inventory
and look up vulnerabilities. Trivy and Ward include development dependencies. The first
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
      - uses: bernardoforcillo/ward@v0.4.0
        id: ward
        with:
          target: .
          format: sarif
          output: ward.sarif
          fail-on: kev
      - uses: github/codeql-action/upload-sarif@v4
        # Also when the policy failed, but only if Ward wrote the file.
        if: ${{ !cancelled() && hashFiles('ward.sarif') != '' }}
        with:
          sarif_file: ward.sarif
```

Code scanning closes every alert that is missing in the next upload, and it does not read the `invocations`
in which a SARIF file says that a scan failed. So after an incomplete scan without findings, or one
without any component to look up, Ward writes no SARIF file, and removes the one of an earlier scan. When an
incomplete scan did find something, the file is written with `executionSuccessful: false` and a
notification about what was not checked. Uploading it still closes the alerts it misses. To keep them, upload
complete scans only, with the output `scan-exit-code`:

```yaml
        if: >-
          !cancelled() && hashFiles('ward.sarif') != '' &&
          contains(fromJSON('["0", "1"]'), steps.ward.outputs.scan-exit-code)
```

With `allow-partial` an incomplete scan can also end with 0 or 1.

The SARIF file holds open findings only. GitHub code scanning does not read the `suppressions` of
SARIF, so Ward leaves out what a [VEX statement](#vex-and-signatures) rules out instead of marking it.
The table, Markdown, JSON and VEX formats keep these decisions.

To sign `cyclonedx` or `vex` output, store an Ed25519 PKCS#8 PEM private key as a
secret and pass it with the `sbom-sign-key` input:

```yaml
      - uses: bernardoforcillo/ward@v0.4.0
        with:
          format: cyclonedx
          output: sbom.cdx.json
          sbom-sign-key: ${{ secrets.SBOM_SIGNING_KEY }}
```

Action inputs

| Input | Default | Flag |
|---|---|---|
| `baseline` | | Previous Ward JSON report |
| `summary` | `true` | Append a job summary |
| `review-output` | | Markdown review file in an existing directory |
| `sbom-output` | | Extra CycloneDX output from the same scan |
| `target` | `.` | `TARGET` |
| `workspace` | `auto` | `false` adds `--no-workspace` |
| `exclude` | | `--exclude` (comma-separated globs) |
| `project` | | `--project` (comma-separated names or paths) |
| `github-actions` | `false` | `--github-actions` |
| `no-vex` | `false` | `--no-vex` |
| `sbom-only` | `false` | `--sbom-only`; `fail-on: kev` is then ignored |
| `format` | `table` | `--format`; with `output` set, it becomes `--output FORMAT=PATH` |
| `output` | | `--output` |
| `bundle` | | `--bundle` |
| `cdx-version` | `1.6` | `--spec-version` |
| `enrich` | `none` | `--enrich` (comma-separated) |
| `license-lookup` | `false` | adds `licenses` to `--enrich` |
| `hash-download` | `false` | adds `hashes` to `--enrich` |
| `license-deny` | | `--license-deny` |
| `fail-on` | `kev` | `--fail-on` |
| `fail-on-ignore-dev` | `false` | `--fail-on-ignore-dev` |
| `allow-partial` | `false` | `--allow-partial` |
| `sbom-sign-key` | | `WARD_SBOM_SIGN_KEY` (pass a secret) |
| `quiet` / `verbose` | `false` | `--quiet` / `--verbose` |

The Action exposes the outputs `components`, `findings`, `exploited`,
`skipped`, `unverified`, `looked-up` and `scan-exit-code`. A baseline adds `newly-exploited`,
`new-findings` and `removed-findings`. Read these with `${{ steps.ward.outputs.findings }}` after
assigning `id: ward`. With `sbom-only`, or when no component could be looked up or verified, `looked-up` is `false`. The
numbers of findings are empty instead of 0 when the scan was incomplete or had nothing to look up, and `exploited` and
`newly-exploited` also without a current CISA KEV catalog, so do not read an empty value as 0. Other missing
metrics indicate a failed review or missing scan.

**VEX decisions in pull requests.** The Action applies a `ward.openvex.json` at the root
of the scanned directory without any input. A pull request can add or change this file and so rule
out its own findings and pass `fail-on`. You can notice this in three places: the job log says
`ward: applied … from the scan root`, the job summary lists what the file rules out under
"Triaged by VEX", and the pull request shows the change of the file. Require a review for the file,
for example with `CODEOWNERS`, or set `no-vex: true` for pull requests you do not trust. See
[Project decisions](#vex-and-signatures).

### Examples: hand the SBOM to other tools

These are examples of passing on a file that Ward wrote. Ward does not upload or attest anything itself, and the other tools have their own options and limits. An SBOM can name internal packages: check who can read the destination first.

**Dependency-Track.** Upload the CycloneDX file with an API key that has the `BOM_UPLOAD` permission. `autoCreate` also needs `PROJECT_CREATION_UPLOAD` or `PORTFOLIO_MANAGEMENT`:

```sh
ward scan . --fail-on none --output sbom.cdx.json
curl --fail-with-body --silent --show-error "$DTRACK_URL/api/v1/bom" \
  --header "X-Api-Key: $DTRACK_API_KEY" \
  --form autoCreate=true \
  --form-string "projectName=my-product" \
  --form-string "projectVersion=$PRODUCT_VERSION" \
  --form "bom=@sbom.cdx.json"
```

The answer contains a token, because the server processes the file afterwards. A successful upload does not mean that it has been analyzed.

**cosign.** Sign the SBOM without a key of your own, for example in a GitHub Actions job with `id-token: write`:

```sh
cosign sign-blob --yes --bundle sbom.cdx.json.sigstore.json sbom.cdx.json
cosign verify-blob --bundle sbom.cdx.json.sigstore.json \
  --certificate-identity "https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/v1.4.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sbom.cdx.json
```

By default this uses the public Sigstore services: the signing identity, here the repository and workflow name, becomes part of a public log. The bundle is separate from the signature that `--sign-key` writes, and `ward sbom verify` does not read it.

**GitHub attestations.** Link the SBOM to the file you ship. The job needs these permissions:

```yaml
    permissions:
      contents: read
      id-token: write
      attestations: write
      artifact-metadata: write
    steps:
      # ... build dist/my-product.tar.gz and write sbom.cdx.json with Ward ...
      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2
        with:
          subject-path: dist/my-product.tar.gz
          sbom-path: sbom.cdx.json
```

```sh
gh attestation verify dist/my-product.tar.gz --repo OWNER/REPO \
  --predicate-type https://cyclonedx.org/bom
```

The Action takes CycloneDX or SPDX 2.3 JSON of at most 16 MB. A signature or attestation shows who produced the file and that it is unchanged, not that the SBOM is complete.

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
    --github-actions                       (also list and check the GitHub Actions that workflows use)
  Input
    --no-workspace                         (a directory with several projects is a workspace by default)
    --vex FILE                             (repeatable; OpenVEX or CycloneDX VEX)
    --no-vex                               (do not apply ward.openvex.json of the scanned directory)
    --sbom-only                            (only the inventory: no vulnerability lookup, no findings or gates)
  Output
    --format {table,json,cyclonedx,spdx,spdx3,vex,openvex,csaf-vex,sarif,markdown}   (stdout; default table)
    -o, --output [FORMAT=]PATH             (repeatable; format from the extension unless FORMAT= is given)
    --bundle DIR                           (evidence bundle: SBOM, VEX, result, applied VEX files, manifest)
    --save-check                           (store the verified scan in the check history; ID on stderr;
                                            an incomplete scan is not stored and says so)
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
    --fail-on-ignore-dev                   (--fail-on leaves out packages only for development or tests)
    --license-deny SPDX[,SPDX...]          (exit 1 on denied licenses, e.g. 'GPL-*,AGPL-*')
    --allow-partial
    --profile {cra,bsi,ntia,cisa,certin,acn}   (repeatable; warnings only)

ward doctor
ward update                                (refresh the CISA KEV cache)
ward report [--format ...] [--sign-key PEM_FILE] [--spec-version {1.6,1.7}]   (the whole last scan)
ward review [CURRENT] [--baseline REPORT] [--json] [--github-output FILE]     (default: stored checks)
ward set-baseline CHECK_ID|REPORT
ward compare-checks BASELINE_ID CURRENT_ID
ward history [--limit N]                   (1 to 50, default 10)
ward mcp [CURRENT] [--baseline REPORT]     (read-only MCP server on stdio)
ward sbom verify FILE [--public-key PUBLIC_KEY_PEM]
ward bundle verify DIR [--public-key PUBLIC_KEY_PEM]
ward vex add ID --status {not_affected,affected,fixed,under_investigation} [--justification CODE] [--impact TEXT]
             [--action TEXT] [--notes TEXT] [--product PURL]... [--author NAME] [--report FILE] [--dir PATH] [--force]
ward vex list [--report FILE] [--dir PATH]
ward sbom lint FILE [--profile {cra,bsi,ntia,cisa,certin,acn}]... [--strict]
ward sbom diff OLD NEW [--format {table,json,markdown}]   (default: table)

Global (every command): --quiet, --verbose
```

### Only the inventory (`--sbom-only`)

`ward scan . --sbom-only -o sbom.cdx.json` writes the SBOM without asking OSV, CISA or any other
vulnerability service. A local target needs no network access; a remote image is still downloaded. The
exit code is `0`, or `2` when an input could not be read.

The result says nothing about vulnerabilities, and says so: in the table, in JSON (`sbom.not_looked_up`), in
CycloneDX (metadata property `ward:vulnerability-lookup`) and in SPDX (comment). `ward report`, `ward
review`, `ward history` and the MCP server show it too. The formats `vex`, `openvex`, `csaf-vex`, `sarif` and
`markdown` are refused, as are `--vex`, `--enrich`, `--bundle`, `--save-check`, `--fail-on`,
`--fail-on-ignore-dev` and `--license-deny`. `ward set-baseline` and `ward vex add` refuse such a report. A
`ward.openvex.json` in the scanned directory is not applied.

A scanned CycloneDX file with a signature is written unchanged, and Ward warns when it then lacks the
statement, or when a later scan with a lookup leaves the statement in. With `--sign-key` the statement is
correct, and your signature replaces the earlier one.

### Development and test packages

Ward records whether a lockfile lists a package only for development or tests, in the property
`ward:dependency:scope` with the value `runtime`, `development` or `test`. It reads this from npm, pnpm,
Poetry, uv, Pipenv, PDM and Composer lockfiles, Maven scopes, Gradle configurations, `packages.config` and
`only:` in `mix.exs`. Lockfiles of Gradle build scripts and settings, and GitHub Actions, are `development`.
Runtime use anywhere wins: a package that a runtime dependency needs, or that another
project of a monorepo uses at runtime, is `runtime`. What a file does not state stays unknown and has no
property. `yarn.lock`, `Gemfile.lock`, `bun.lock`, `Cargo.lock` and `packages.lock.json` give no value, and
`pubspec.lock` only that of direct runtime packages.

Dependency groups of Poetry, uv and PDM count as development or test only when their name says so, such as
`dev`, `lint`, `docs`, `typing` or `test`. A package of any other group, such as `prod`, stays unknown,
because the group can be deployed.

The table and Markdown mark such findings with `development only` or `test only` and count them. JSON and
SARIF have `dependency_scope`, CycloneDX the property, and SPDX a package comment. CycloneDX
`scope: excluded` is set only for test packages: it says that a package is not reachable at runtime, and a
bundler can ship a development package.

Findings in these packages are listed and count for `--fail-on` like all others. With
`--fail-on-ignore-dev` they do not count, and Ward prints on stderr how many it left out and how many of
them would meet the threshold, also with `--quiet`. Unknown use always counts, and a known malicious package
always does, because it does its harm where it is installed.

### Scope: context, exclusions and projects

`--dir PATH` is the context root, like a Docker build context: every scope rule is relative to it,
and nothing outside it is read. `ward scan --dir ./repo` scans the directory, and a relative `TARGET`
that exists inside it (`ward scan --dir ./repo backend`) is taken from there. Image references and
absolute paths stay as given. A target that does not exist locally is read as a remote image only
if it is a valid image reference and is not named like a file; Ward says so on `stderr` before
pulling it. Write `./name` to mean a path only, or `oci://name` to force an image.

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
- **`--github-actions`** also lists the actions and reusable workflows that `.github/workflows/*.yml` and
  `action.yml` use, with the commit, tag or branch exactly as written. It is off by default: actions build
  the product and are not part of it, so they would change its SBOM and could fail a gate for something you
  do not ship. Without the option a warning names the workflows that were left out. Actions count as
  development packages, so `--fail-on-ignore-dev` leaves their findings out of the `--fail-on` decision. Only
  a full version tag (`v4.2.2`) is looked up. A commit, a branch or a short tag (`v4`) does not prove a version:
  Ward reports it as not looked up, and names the version in the comment behind a commit as unverified.
  Local actions (`./path`) are read from their own `action.yml`, also in folders that scans otherwise pass over,
  such as `.github/actions/build`. A warning names those that are not in the scanned directory, for example
  because the workflow checks them out first.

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
| `0` | No findings at or above the `--fail-on` threshold. Read the warnings: dependencies without a supported lockfile are not checked |
| `1` | `--fail-on` threshold met. A known malicious package (OSV `MAL-*`) meets every threshold except `none`, and the failure line names it |
| `2` | Configuration, target or cache error, output that cannot be written (for example on a full disk), a file target Ward does not recognize, an image that cannot be read completely, or a partial scan: unverified components, files that could not be read, or a CISA KEV catalog over 7 days old that cannot be refreshed (override a partial scan with `--allow-partial`). Without any CISA KEV catalog the code stays `2` also with `--allow-partial`; the requested files are written |

When the reader of the output leaves early, as in `ward scan . | head`, Ward finishes the scan and keeps its
exit code. In a shell pipeline you only see it with `set -o pipefail`.

### Environment variables

- **`WARD_HOME`**: state directory (default: `~/.ward`).
- **`WARD_CACHE`**: SQLite cache path (default: `~/.ward/cache.db`, WAL mode; 12h OSV TTL, 24h CISA KEV, ENISA EUVD & NVD TTL).
- **`WARD_SBOM_AUTHOR`** & **`WARD_SBOM_AUTHOR_EMAIL`**: default BSI TR-03183-2 SBOM creator/author metadata.
- **`WARD_SBOM_SUPPLIER`** & **`WARD_SBOM_SUPPLIER_URL`**: default BSI TR-03183-2 product supplier/manufacturer metadata.
- **`WARD_SBOM_SIGN_KEY`**: Ed25519 PKCS#8 PEM private key (the PEM text itself, not a path) used to sign CycloneDX/VEX output.
- **`WARD_HASH_MAX_BYTES`**: per-archive size cap for `--enrich hashes` (default 64 MiB).
- **`WARD_CONCURRENCY`**: parallel network workers (default `8`, range `1`–`64`).
- **`WARD_CHECKS_DIR`**: directory of the check store (default `.ward/checks`).
- **`WARD_CHECKS_S3`**: `s3://bucket/prefix` of the check store; cannot be combined with `WARD_CHECKS_DIR`.
- **`WARD_CHECK_BASELINE`**: name of the baseline (default `baseline`; letters, digits, `-` and `_`).
- **`NVD_API_KEY`**: optional NVD 2.0 API key for `--enrich nvd` or `--enrich all`.
- **`WARD_NVD_MAX_MINUTES`**: how long a scan asks NVD at most (default `10`, range `1`–`1440`).

## Supported ecosystems and targets

- **SBOM files:** CycloneDX, SPDX 2.3 and SPDX 3.0.1 JSON. When the document gives the
  one package it describes dependencies, or states that it has none or that some are missing from the
  list, that package is the product: it
  is not looked up, and a warning names it. If the document says nothing about its dependencies, it
  is checked like any other package, if it has a PURL. Several packages described by an SPDX document
  are all checked. A single described package of type `github`, `bitbucket`, `oci`, `docker` or
  `generic` is never looked up.
- **Application lockfiles & manifests:** `Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json`,
  `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `deno.lock`, `requirements*.txt`, `poetry.lock`, `uv.lock`,
  `pdm.lock`, `Pipfile.lock`, `pylock.toml` (PEP 751, also `pylock.<name>.toml`), `<script>.py.lock` (uv),
  `go.mod` (+ `go.sum`), `composer.lock`, `pom.xml`, `gradle.lockfile`,
  `buildscript-gradle.lockfile`, `settings-gradle.lockfile`, `gradle/dependency-locks/*.lockfile` (unless the
  single lockfile has the same configuration), `Gemfile.lock`, `gems.locked`, `packages.lock.json`,
  `packages.config` and `packages.<project>.config` (NuGet), `.csproj`/`.fsproj`/`.vbproj`
  (direct packages only, see [Known limitations](#known-limitations)), `pubspec.lock`, `Package.resolved`,
  `mix.lock`, `Podfile.lock`, `renv.lock`, `Manifest.toml` (Julia),
  `build.zig.zon`, `rebar.lock`, `shard.lock`, `cabal.project.freeze`,
  `cpanfile.snapshot`, `.terraform.lock.hcl`.
- **GitHub Actions** (only with `--github-actions`): `.github/workflows/*.yml` and `*.yaml`, `action.yml`,
  `action.yaml`.
- **Deprecated packages:** when `package-lock.json` or `npm-shrinkwrap.json` (lockfile version 2 or 3),
  `pnpm-lock.yaml` or `composer.lock` marks a package as deprecated or abandoned, Ward lists it in the table
  and in Markdown, and records it in the properties `ward:lifecycle:status` (`deprecated` or `abandoned`)
  and `ward:lifecycle:note` (the message or suggested replacement) in JSON and CycloneDX. This is
  information only: it is not a finding and does not change the exit code. Ward does not look it up, so a
  package that is not listed can be deprecated too. SPDX output does not contain it.
- **Java archives:** `.jar`, `.war` and `.ear` files, as the scan target (`ward scan app.jar`), in
  directories and in images, with the archives inside them (Spring Boot, WAR in EAR) up to three
  levels deep. `META-INF/maven/**/pom.properties` gives the exact PURL; a shaded JAR with several of
  them gives several components. An archive without one of its own is listed by file name without a
  PURL, with the reason, and counts as not looked up: Ward does not guess its group. The property
  `ward:archive_path` says where a component lies, e.g. `app.jar!/BOOT-INF/lib/x-1.0.jar`.
- **.NET deployments:** `*.deps.json`, with the packages, their dependencies and the runtime of
  self-contained applications. The file does not prove that the list is complete, so Ward does not
  say it is.
- **C/C++ & Embedded / IoT / Arduino:** `conan.lock`, `vcpkg.json`,
  `sketch.yaml`, `library.properties`, `platformio.ini`, `dependencies.lock`
  (ESP-IDF), `west.yml` (Zephyr RTOS), `opkg` (OpenWrt/Yocto).
- **OS package databases:** `dpkg` (`/var/lib/dpkg/status`), `apk`
  (`/lib/apk/db/installed`, in images also `/usr/lib/apk/db/installed`), `opkg` (`/usr/lib/opkg/status`) and `rpm`
  (see [RPM packages](#rpm-packages)). In Debian, Ubuntu and
  Alpine images Ward looks up advisories by source package and distribution release,
  as OSV files them, and reports them on the installed binary package. The PURL
  records both, e.g. `pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&distro=debian-12&upstream=openssl`.
  Packages of Wolfi and Chainguard images are `pkg:apk/wolfi/...` and `pkg:apk/chainguard/...`. OSV files
  some of their advisories under the installed package and many only under its source package, so Ward
  asks for both. An advisory for the source package can concern a part that is not installed.
  Debian and Ubuntu packages get their licenses from `/usr/share/doc/<package>/copyright` when the file
  is in the machine-readable format 1.0. Only the licenses stated for files count, and a choice such as
  `Expat or GPL-3+` stays a choice. Names without an SPDX identifier are kept in the property
  `ward:debian:unmapped_licenses`, with `unnamed` for files without a stated license.
- **Compiled binaries:**
  - *Go* (`BuildInfo`, also from before Go 1.18): module dependencies, with `replace` directives
    resolved to the module that was actually compiled in, `(devel)` modules kept
    visible without a PURL, and the standard library as `pkg:golang/stdlib@x.y.z`.
    The main module is listed as an `application` that depends on the others, and in images
    `ward:binary_path` names the files it was found in. It has a PURL only when its version can be a
    release: not for `(devel)`, `+dirty` or a version such as `v0.0.0-<date>-<commit>` or
    `v3.0.0-<date>-<commit>`, which Go also writes for a checkout without tags.
    Binaries above 32 MiB are streamed with bounded memory.
  - *Rust* (`cargo-auditable`): runtime crates only. Build-only crates and the root
    crate are excluded, and git/local crates are listed without a crates.io PURL.
- **Container images:** Docker `save` tarballs (`.tar`/`.tar.gz`), OCI Image
  Layouts (`oci-layout` + `index.json`), and remote OCI Distribution Spec v2
  registries. Layers may be uncompressed, gzip or zstd, and contribute OS packages,
  lockfiles, executables in every folder (recognized by content), Java archives, `*.deps.json` files, and
  installed Python (`*.dist-info/METADATA`), npm (`node_modules/**/package.json`) and Composer
  (`vendor/composer/installed.json`) packages.
  See also [Libraries of distribution packages](#libraries-of-distribution-packages). Manifests and layers
  are checked against their SHA-256/SHA-512 digests, and `docker save` layers against the image config. A
  layer that is missing, corrupt, in an unsupported format or altered stops the scan
  with exit code 2. A damaged lockfile, Java archive, package database or
  metadata file of an installed npm or Python package inside a layer is reported as not
  read and makes the scan incomplete (exit code 2), as in a directory scan. Other damaged
  files inside third-party packages (`node_modules`, `site-packages`, the Cargo and Go
  module caches) or test data only give a warning, and lockfiles Ward skips there are named
  in a warning. A Java archive there that exceeds a [limit](#known-limitations) counts as not read. Hard
  links inside a layer are followed. In a multi-platform index Ward scans `linux/amd64`, then any other
  Linux platform, then the first image, and a warning names the scanned platform and counts the others.
  In an OCI layout, images whose manifest is present are preferred and the missing platforms are named. A
  directory holding both an OCI layout and lockfiles reports both.
- **Applications in images:** the `package.json` of an application is listed when `node_modules` or a
  lockfile lies next to it. Only Ghost, Ghost-CLI and Yarn in the folders of their installers get a PURL,
  because any other project can have the name of an npm package by chance.
- **Runtimes without a package:** official images often install Node.js, Python, Java, PHP, Ruby, nginx, httpd,
  PostgreSQL or memcached without a package of the distribution. Ward recognizes the program by its file name
  and takes the version only from what the program or a file of its installation states. It gets a PURL such
  as `pkg:generic/node@22.24.0`, the paths in `ward:binary_path`, and the file that states the version in
  `ward:version_file`. OSV has no advisories for generic packages, so Ward compares the version with those that
  Bitnami publishes for releases of the same project, and a warning says that some may be missing. The same is
  done for these PURLs in an SBOM that Ward reads. BusyBox has no advisories there, and Redis, Valkey,
  HAProxy, MySQL, MariaDB and MongoDB do not state their version in a form that Ward reads: they are listed
  without a PURL, and a warning says that they were not looked up. A program that a package of the distribution
  or of Bitnami installed is listed only as that package. If the image has no list of the package's files,
  the name and the version must agree. A program whose version differs from that of its package, or whose
  content is not the one the package lists, is listed as well.
- **Bitnami images:** Ward reads the SPDX files in `/opt/bitnami` with the packages, licenses and what contains
  them. OSV has advisories for only some of these packages, which a warning says. Ward looks up the version
  with its build number and the release, and leaves out advisories whose ranges exclude the build.
- **Installed Python and npm packages** in images have the license, creator and repository that their metadata
  states, and depend on the packages that Python or Node.js would load for them. A license name that can
  mean several licenses, such as `BSD`, stays as it is, unless a Python classifier says which one is meant. If the
  stated license and the classifier contradict each other, both are listed. A Python requirement whose marker
  Ward cannot decide gives no dependency.
- **Lockfiles in images** also list packages that are not installed, such as development packages. Ward
  leaves out registry packages that are found nowhere in the image, but only when it is certain that the
  lockfile was installed next to it: `node_modules` has the record of npm 7 or later, pnpm, Yarn Classic or
  the `node-modules` linker of Yarn (`.package-lock.json`, `.modules.yaml`, `.yarn-integrity`,
  `.yarn-state.yml`), or Composer wrote `vendor/composer/installed.json`. Otherwise it keeps them with the
  property `ward:installed`. This is so for Bun, npm 6 and the `pnpm` linker of Yarn, which leave no such
  record, for a bundle, and when `node_modules` has a link that leads nowhere or a folder that does not say
  which package it is. With Yarn Plug'n'Play, all packages stay. A warning names the lockfiles and the
  number of packages in both cases. Python and Cargo lockfiles are listed whole.

### Libraries of distribution packages

In container images, a library that a distribution package installed, such as `urllib3` from
`python3-urllib3`, keeps its own component and names that package in the property
`ward:distribution:package`. This needs the file list of the rpm, dpkg or apk database to contain the
file with the same digest; a file that `pip` or `npm` replaced has no owner, nor has a library that more
than 16 packages installed. Java archives and compiled
binaries are matched for rpm only.

Distributions fix vulnerabilities without raising the upstream version. Ward therefore leaves a finding
for such a library to the distribution package when, for each of its CVEs, one of these is true:

- The distribution package has a finding for the CVE, with a severity that is not lower. This is decided
  after `--enrich`. When the severity of the library's finding is unknown or may be higher, it stays, unless
  that is also so for the distribution package or its finding is CRITICAL.
- The distribution's own advisories name a fix that the installed build has. A higher version alone is no
  proof, because the package can come from another release than the image. Ward accepts it for Debian, Ubuntu,
  Red Hat Enterprise Linux, AlmaLinux and Rocky Linux, when the build has the same upstream version as the
  fix and is a later build for the same release. For Debian, a version with the suffix of the release, such
  as `deb12u3`, is enough. The versions of Alpine and the other distributions do not show this, so findings
  for their libraries stay listed, also when the distribution has fixed them.

A warning gives the number of these findings, and the property `ward:distribution:answered` names their CVEs.
All other findings stay listed. Known malicious packages (`MAL-*`) are always listed.

### RPM packages

Ward reads the RPM database of container images and extracted root filesystems: `rpmdb.sqlite`,
`Packages.db` (NDB) and `Packages` (Berkeley DB) in `/var/lib/rpm`, `/usr/lib/sysimage/rpm` or
`/usr/share/rpm`, and the `container-manifest-2` of distroless Azure Linux images. A database also
gives the license, vendor and dependencies of a package. All packages are in the SBOM. Whether they
are checked for vulnerabilities depends on the distribution:

| Coverage | Distributions |
|---|---|
| **Looked up** for the release | AlmaLinux 8–10, Rocky Linux 8–10, Azure Linux 3 and 2 (CBL-Mariner 2.0), Mageia 7–10, openEuler 20.03, 22.03 and 24.03 LTS with service packs up to SP4, openSUSE Leap 15.0–15.6, 16.0 and 16.1, openSUSE Tumbleweed |
| **Incomplete** | Red Hat Enterprise Linux 5–10 (also UBI) and SUSE Linux Enterprise 12, 15 and 16. OSV files their advisories by product, which the package database does not name. Ward looks in the repositories of the base system, so advisories for other products can be missing |
| **Listed only** | Fedora, Amazon Linux, Oracle Linux, CentOS, Photon OS, and every distribution or release not named above, because Ward knows no advisories for them in OSV. In images and root filesystems also packages whose stated vendor is not the distribution, for example from EPEL |

Packages that are listed only or looked up incompletely are named in a warning and in
`skipped_components`. An incompletely checked package can still have findings. The table, Markdown
and `ward report` never call such a scan clean, but the exit code does not change: exit code 0 does
not mean that these packages have no known vulnerabilities.

- **Gates.** RPM packages count for `--fail-on` like all others. A scan of an RPM-based image can
  therefore report findings and fail, also with the default `kev`, where earlier versions of Ward
  passed because they did not read these packages.
- **Severity.** Many AlmaLinux and some Rocky Linux advisories have no score. Ward then uses the
  rating in their title (Critical, Important, Moderate or Low, read as CRITICAL, HIGH, MEDIUM and
  LOW) and marks it as the rating of the distributor. In December 2026 the OSV records of openSUSE,
  SUSE and Mageia state no severity, and neither do most of Azure Linux and some of Red Hat.
  For a finding with an advisory that states no severity, in any ecosystem, Ward also reads the OSV
  records of its CVEs. It takes the highest severity there if it is higher and names the record
  (`severity_source` in JSON). For Ubuntu it uses the Ubuntu priority when there is no score.
  `--fail-on critical` and `high` do not consider findings that are still without a severity and print
  a warning with their number. Add `--enrich nvd` to look up more scores. `--fail-on kev` does not need
  a severity.
- **Advisories that do not apply.** Ward leaves out a match when the OSV record itself shows that
  the installed package is not affected. For openSUSE and SUSE it compares the package with the
  fixed version that the record lists for this binary package, because the one version given for the
  source package is sometimes that of another package. For AlmaLinux and Rocky Linux it leaves out
  an advisory whose title names another stream of the module the package comes from, such as
  `php:8.4` for a package of `php:8.3`, and one that matched only because the epoch of the source
  package is not known, when the package has the version of the fix and no older release. A stream
  without support gets no advisories of its own any more, so check that yours is maintained. The
  module is the `rpmmod` qualifier of the PURL. Without it, as in an SBOM file that states neither
  `rpmmod` nor `modularitylabel`, and for Red Hat Enterprise Linux, advisories of newer streams are
  reported for older ones. Rule those out with a VEX file. For Red Hat Enterprise Linux, Ward leaves
  out an advisory whose entries for the package are all for another major release, when the `distro`
  qualifier names the release.
- **SBOM files.** RPM packages of a scanned SBOM file are always sent to OSV, by release when the
  `distro` qualifier of the PURL names one of the first two rows. Without a known release, and in
  addition for Red Hat and SUSE, Ward asks by package name, version and, for Red Hat, AlmaLinux and
  Rocky Linux, epoch alone. State the epoch in the `epoch` qualifier: without it, a package that has
  one looks older than every fix. OSV then answers with the advisories of all releases, so some may
  not apply. Advisories for extended support of the same major release of Red Hat Enterprise Linux
  stay too, so an SBOM can give more findings than a scan of the image itself. A PURL written by
  Syft names the source package without its epoch. Ward takes the epoch
  from another package of the same source in the SBOM.
- **Licenses.** Old Fedora license names are written as SPDX when every name in the expression is certain,
  and `ward:rpm:license` keeps the original text. Others, such as `LGPLv2+` (2.0 or 2.1) and `BSD`, stay as
  they are. CycloneDX and SPDX files that Ward writes both keep the original text.
- **Unread databases.** A database that is damaged, holds fewer entries than it states, has changes
  in a write-ahead log, takes SQLite more than 30 seconds or whose packages need more than about 256
  MiB of memory is reported as not read, and the scan exits with code 2 unless `--allow-partial` is
  passed. The `container-manifest-1` of Azure Linux images holds only names. For an image that has
  no other list, Ward prints a warning, names the file in `sbom.unread_rpm_databases` and does not
  call the scan clean, but keeps the exit code.

### Known limitations

- **RPM packages** of several distributions are not checked for vulnerabilities, or only in part. See
  [RPM packages](#rpm-packages).
- **Manifests without a lockfile** (`package.json`, `pyproject.toml` and similar), files of ecosystems that
  Ward does not read (`build.sbt`, `ivy.xml`, conda `environment.yml`, `Cartfile`, `MODULE.bazel`) and
  lockfiles in other formats (`pixi.lock`, the binary `bun.lockb` and similar) are not resolved. Ward
  names them in a warning and does not change the exit code. In container
  images only the unsupported lockfiles are named, not manifests without a lockfile.
- **.NET projects without `packages.lock.json`**: Ward reads the direct packages from `.csproj`, `.fsproj`
  and `.vbproj` files, with `Directory.Packages.props`, `Directory.Build.props`, `Directory.Build.targets`
  and the files they import inside the scanned directory. NuGet treats a version there as a minimum, so
  the restored version can be higher. Only exact versions are looked up. Ranges, floating versions and
  properties Ward cannot resolve are listed as skipped, with the reason. Conditions are not evaluated: when
  package entries give several exact versions, all are listed, and a version from a property that is set
  under a condition is skipped. The packages that the direct ones bring with them are
  unknown, and a warning says so. For the full list, set `RestorePackagesWithLockFile` to `true` and commit
  `packages.lock.json`. A project whose files hold more than 50,000 properties, packages and versions is
  reported as not read, and so is every further project when the .NET project files of a scan name more
  than 500,000 packages or take too much work or memory. Project files in container images are not read.
- **`deno.lock`**: npm packages are looked up. JSR packages and modules loaded from a URL are listed
  without a PURL and are not looked up.
- **`Pipfile.lock`** records no dependencies between packages and does not say which hash belongs to which
  file, so a package has a hash in the SBOM only when a single one is listed.
- **`packages.config`** lists every installed package, but not which ones the project asked for or what
  they depend on, so the SBOM states neither. Chocolatey uses the same file name for packages of its own.
  Ward therefore gives the packages a PURL only when a package has `targetFramework` or another attribute of
  NuGet, a project file lies next to the file, or its folder is `.nuget`. Otherwise it lists them with the
  reason and does not look them up. A file named
  `packages.<project>.config` gets PURLs only when a package has such an attribute, that project file lies next
  to it, or its folder is `.nuget`.
- **Maven**: `pom.xml` takes properties and the versions of `<dependencyManagement>` from its parent POMs
  when they lie inside the scanned directory. A parent elsewhere (such as `spring-boot-starter-parent`),
  imported BOMs and versions managed in profiles are not evaluated. Dependencies that only a parent
  declares are listed for the parent, not again for each module. Properties of the first profile that has
  any count when nothing else sets them. Scan the root of the project, not a single
  module, so that Ward finds the parents and knows which artifacts are modules of the same project: all
  POMs connected by `<parent>` or `<modules>`. A POM in the repository that is not connected with the
  others, such as a copy of a library, does not count: the artifact is looked up. The
  scope of an entry in `<dependencyManagement>` is not taken as the use of the package. When
  the POMs of a scan are more than 256 MiB or take too much work to connect, those with a parent or modules
  are reported as not read (exit code 2).
- **`vcpkg.json`**: only `overrides` give an exact version. Other dependencies, also those of features, are
  listed without a PURL and are not looked up, because their version comes from the vcpkg baseline or is
  only a minimum.
- **Swift packages** are looked up by the repository in `Package.resolved`. Packages from a Swift package
  registry, from a local repository, or pinned to a branch or revision are listed without a PURL. OSV
  distinguishes upper and lower case in repository names. For GitHub, Ward looks up the name as written and
  in lower case, so a location written in lower case is not found when OSV records the repository with
  capitals.
- **GitHub Actions** (`--github-actions`): PURLs have the owner and repository in lower case; the component
  name keeps the spelling of the workflow. OSV distinguishes upper and lower case in the names of actions.
  Ward looks up the name as written, in lower case, and in the spelling with capitals that OSV used in
  December 2026 for a few repositories, so an advisory under a new spelling with capitals can be missed.
  Workflows in JSON or flow form, with explicit keys (`? uses`), or with escapes or aliases in place of a `uses`
  key or its value are reported as not read (exit code 2). `docker://` images are listed without a PURL. Images
  in `container:` and `services:` are not listed. After a single `--project` selection the workflows at the root
  of the repository are not read, nor the local actions of a workflow file that is scanned on its own. Other
  `pkg:github` packages, such as PlatformIO libraries or those of a scanned SBOM, are likewise looked up only
  with a full version.
- **CocoaPods**: OSV has no advisories for CocoaPods, so a scan of `Podfile.lock` gives an inventory, not
  proof that the pods have no known vulnerabilities.
- **Truncated YAML and plain-text lockfiles** cannot always be told apart from complete ones.
- **Symbolic links** are not followed.
- **`dpkg` and `apk` packages of an unknown release** (Debian sid, Alpine edge, other distributions
  except Wolfi and Chainguard, or a root filesystem scanned as a plain directory) are looked up by binary
  package name. Advisories filed under the source package can be missed, and the scan prints a warning. In
  a plain directory, packages of Wolfi and Chainguard are taken for Alpine ones.
- **Image limits:** an image may hold up to 64 GiB of decompressed data, 5 million files
  and 1 GiB of package metadata, with lockfiles up to 64 MiB and RPM databases up to 256 MiB
  each. Larger images fail with exit code 2 instead of being scanned partially.
- **Requirements files in images:** a file named like `requirements*.txt` that consists mostly of sentences
  and has no version, option, URL or path is not read, because pip would refuse it. A warning names it.
- **Implied dependencies:** `platformio.ini`, `sketch.yaml` and `west.yml` do not say which library needs
  which platform or module revision, so Ward links them all. These links share a limit of 64 MiB per scan. A
  file over it keeps its packages, but is reported as not read completely (exit code 2).
- **Java archives:** in a directory, archives in build caches (`.m2`, `.gradle`, `.ivy2`, `.cache`) and
  test folders (`test`, `tests`, `testdata`, `fixtures` and similar) are not read, and a warning names
  them. Name such a folder as the target to read it, or select it alone with `--project` if it is a project
  of its own. Build output folders such as `target`, `build` and `dist` are skipped as for every other
  file, without a warning: scan the built archive itself, e.g. `ward scan target/app.jar`. Images are read everywhere.
  Archives nested deeper than three levels, over 512 MiB inside an image or another archive or over
  4 GiB on disk, and archives that exceed the limits for data (16 GiB for all archives of an image or
  project, compressed or unpacked, whichever is larger) or time (120 seconds each, 300 seconds for all
  archives of a scan) are reported as not read (exit code 2). `.aar`, `.rar`, `.hpi` and `.zip` files,
  classes unpacked without their archive, and licenses inside archives are not read. The wrapper archives
  of Gradle and Maven are listed, but do not count as dependency files.
- **Debian licenses** describe the source package, not only the installed files. Documentation folders
  that are symbolic links are not followed, so the license stays unknown. When the licenses of
  all packages need more than 64 MiB of memory, the rest is reported as not read (exit code 2).
- **Image archives:** only one image of a `docker save` archive (the first) or of an OCI
  layout, and only one platform of a multi-platform image, is scanned; Ward warns when there are others. An OCI layout packed in a tar without a Docker `manifest.json` must be extracted first.
- **Scope:** after a single `--project` selection anchored `--exclude` patterns are relative to
  that project's folder, and shared files outside it (`-r ../base.txt`, imported `.props`) are not read.
- **GitHub Action:** the Action image is Linux x86_64 only.
- **Vendored or statically linked C/C++ libraries** inside binaries are not detected.
- **Executables without build information**, such as Rust binaries built without `cargo-auditable`,
  Go binaries whose build information was removed (`strip` keeps it) or files packed with UPX, are not
  listed, and no warning names them. In images, the programs under "Runtimes without a package" in
  [Supported ecosystems and targets](#supported-ecosystems-and-targets) are the exception, if their file has its usual
  name. In directories they are not recognized either.
- **Large executables:** one over 2 GiB outside an image, `cargo-auditable` data over 4 MiB (over 1 MiB as
  stored in an executable over 32 MiB), and executables with far more compressed data than real ones have
  are reported as not read (exit code 2).
- **Packages in a bundle:** when a lockfile in an image was installed next to it, packages
  that were only built into a bundle (webpack, esbuild) are left out with the others that are not
  installed. The warning counts them. An entry stays when the package in the folder of that name states
  another name or version.
- Installed Python, npm and Composer packages are read from **container images**, not from arbitrary
  directories such as a local virtualenv.
- Findings are left to a [distribution package](#libraries-of-distribution-packages) only while Ward scans
  the image itself. A scan of an SBOM file that was made from the image lists them again. A version that
  `pip` or `npm` installed again with identical metadata files cannot be told apart from the
  distribution's copy.
- Scoped npm packages are emitted as `pkg:npm/@scope/name@x.y.z` (not percent-encoded);
  OSV matches them, but other tools may expect `%40scope`.
- Some dependencies cannot be matched to a published release from the scanned files alone: versions
  managed by an imported Maven BOM or by a parent POM outside the scanned directory, unresolvable
  `${property}` values, Maven version ranges,
  requirements without an exact `==` pin, requirements installed from a path or URL, and Java
  archives without a `pom.properties`.
  They stay in the SBOM without a PURL, with the reason recorded, and are skipped for
  vulnerability lookup, so they show up as gaps rather than as clean results. They do not
  fail the scan by themselves.
- **Local and Git packages** (workspace members, path and Git dependencies in `Cargo.lock`,
  `package-lock.json`, `pnpm-lock.yaml`, `bun.lock`, `deno.lock`, `uv.lock`, `poetry.lock`,
  `pdm.lock`, `Pipfile.lock`, `pylock.toml`, `Gemfile.lock`, `mix.lock`, `pubspec.lock` and
  `Podfile.lock`, and modules of the same Maven project) are listed the same way. Advisories
  for a registry package with the same name would not describe them, so check forks of published packages separately. Workspace
  members in `yarn.lock` and `bun.lock` are left out. Workspace members and path packages are code
  of the scanned project, so they are not counted as skipped; this includes a vendored copy of a
  published package that is used as a path dependency, so check such copies separately. Git, URL,
  local archive and unpinned dependencies are counted, and a warning names them by cause. An npm
  package pinned by a tarball URL of the public npm registry (`https://registry.npmjs.org/…` or
  `https://registry.yarnpkg.com/…`) is looked up like any other release, if the URL agrees with the
  package name and version in the lockfile. Packages from a private Hex, pub or CocoaPods repository,
  packages of the Flutter or Dart SDK, and pods from a podspec file or from an npm or Flutter package
  (`node_modules`, `.symlinks`) are listed without a PURL too, and are counted.
- **`-r` includes** in requirements files are followed only inside the scanned directory. An
  include that is outside it, remote or missing is listed as a skipped entry.
- **`pnpm-lock.yaml`** is read up to lockfile version 9 and in version 13, also when the file holds
  several documents. Other versions are reported as not read (exit code 2).
- **PlatformIO** libraries and platforms from Git, a URL or a local path are listed without a PURL and
  are not looked up.

## SBOM compliance profiles

Each requirement is an independent check; a profile is a named list of checks.
Select profiles with the repeatable `--profile`. Failed checks are printed as
`warn: <profile>: …` on stderr and **never change the exit code**. Without the flag,
only the legacy BSI license/supplier warnings are shown.

| Profile | Source | Checks |
|---|---|---|
| `cra` | EU Cyber Resilience Act, Annex I Part II | product name and version, top-level dependencies |
| `bsi` | BSI TR-03183-2 v2.1.0 | license, SPDX license ids, creator with email or URL, **valid SHA-512 hash**, **no embedded vulnerabilities**, version, file name, `bsi:component:*` properties, stated dependency completeness, transitive dependencies, author and product creator with email or URL, timestamp, product, format version (CycloneDX >= 1.6 or SPDX >= 3.0.1) |
| `ntia` | NTIA minimum elements (2021) | supplier, version, PURL, top-level dependencies, author, timestamp |
| `cisa` | 2026 Minimum Elements (CISA, NSA, ANSSI, BSI, CERT-In, ACN, METI, ASD and others) | producer, version, PURL, hash, license, transitive dependencies, author, timestamp, tool, generation context, signature |
| `certin` | India CERT-In SBOM guidelines v2.0 (Table 5, 21 data fields) | 9 of the 21 fields: name, version, supplier, license, dependencies, hash, author, timestamp, unique identifier (PURL) |
| `acn` | Italy ACN procurement guideline (Law 90/2024, art. 14) | version, supplier, supplier URL, product |

A check that the SBOM does not hold enough information for is reported as **not evaluated** and does
not count in the score. For example, `cra` and `ntia` cannot check the top-level dependencies when
the SBOM has no components, says that the list is unknown or incomplete, or calls it complete
without an entry for the product in the dependency graph. When the product names no dependencies,
the components it contains count as its list (SPDX `contains`, components nested in the CycloneDX
product), as BSI TR-03183-2 allows. Services and files are valid dependency targets, but files alone
do not show which packages the product or a component needs. A missing PURL is only a note in the
`bsi` profile.

Ward records the **generation context** as a CycloneDX `metadata.lifecycles` phase:
`pre-build` for lockfile and directory scans, `post-build` for container images and for a Java archive or executable as the scan target.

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
keeps the component allowed), one denied term in an `AND` denies it, parentheses are respected, and a
`WITH` exception does not lift the denial. Names that Fedora and Red Hat used before SPDX count as
written and as the licenses they stand for, so a deny list can have either: `GPLv3+` matches `GPLv3` and
`GPL-3.0-or-later`, and `LGPLv2+` matches both `LGPL-2.0-or-later` and `LGPL-2.1-or-later`. A name does not
work the other way round: `GPLv3` does not match a package that states `GPL-3.0-only`. Licenses that are not
SPDX expressions, such as `BSD` or `Public Domain`, may be missed; a warning counts them. Unknown or empty licenses are never denied, so combine the flag with
`--enrich licenses` for useful coverage. This is a policy gate, not legal advice.

### SHA-512 hashes (`--enrich hashes`)

BSI TR-03183-2 requires a SHA-512 per component, but lockfiles mostly carry SHA-256 or nothing. With
`--enrich hashes`, Ward downloads the package archive and hashes it. Supported: **crates.io**
(`.crate`) and the **Go module proxy** (`.zip`); other ecosystems are left as they are (npm
lockfiles usually carry SHA-512 already). Each archive is downloaded once and cached permanently in
the local cache; downloads run in parallel and are capped by `WARD_HASH_MAX_BYTES` (default 64 MiB).
For crates.io the lockfile's SHA-256 is compared with the download: a mismatch means the archive is
not what the lockfile pinned, so Ward records no hash and warns. The Go `go.sum` hash covers the
files of a module, not the archive, so it cannot be cross-checked. It is kept in the property
`go:h1`. The scanned project's own root crate has no registry archive and stays without SHA-512.
This is off by default because it adds network traffic.

### Evidence bundle

`ward scan . --bundle ./evidence` writes, from one scan:

- `sbom.cdx.json` and `sbom.spdx3.json`
- `vex.cdx.json`, left out after an incomplete scan without findings, and `vex.csaf.json` when there are
  open or triaged findings
- `result.json`, the Ward JSON result with warnings, VEX suppressions, skipped and unverified
  components, unread files and the date of the CISA KEV catalog
- `vex-input-1.json` and so on, copies of the applied VEX files: those given with `--vex`, then
  `ward.openvex.json`
- `manifest.json` with each file's SHA-256 and size, the Ward version, the target, the product name
  and version if known, the generation time, documents left out and why (`omitted`), and `git_head`,
  the commit checked out in the scanned directory. Uncommitted changes are not recorded. Ward reads
  the commit from the `.git` files, so it also works in the container image and the Action, and asks
  `git`, if installed, only for what it cannot read, such as the reftable format. The field is missing
  when the target is not in a Git repository or when the commit cannot be read, for example in a
  worktree whose main repository is not mounted. In the second case Ward says so on stderr.

Because every file comes from the same scan, the VEX links match the SBOM serial number. With a
signing key set, CycloneDX files are signed, and the CSAF file and the manifest get a detached
`.sig` file.

`ward bundle verify ./evidence --public-key pub.pem` checks that every listed file is present and
unchanged, that nothing was added and that the signatures are valid. It exits 1 when a check fails
and 2 when the bundle cannot be read. Without `--public-key` it does not confirm who signed, and an
unsigned bundle can be rewritten together with its manifest. A bundle in which Ward signed a file
but the manifest has no signature, or one by another key, fails. Copies of VEX files may carry
the signature of their author, and so may `sbom.cdx.json` when you scan a signed SBOM without a key
of your own; a note says so. Somebody who removes every signature can still make a bundle look
unsigned, so pass `--public-key` when you expect a signed one. Use a directory of its own for the
bundle, because other files in it are reported. `ward sbom verify` on the manifest checks only its
signature.

The scan target in `result.json` is the folder name instead of the local path, but the file still
contains the names of internal components and projects: read it before you hand the bundle on. The
bundle is a convenience for assembling the SBOM part of CRA technical documentation. Ward writes the
files locally and does not store, send or archive them.

### CycloneDX 1.7

`--spec-version 1.7` sets `specVersion` to `1.7` on `cyclonedx` and `vex` output (the default
stays `1.6`). Ward builds one document body for both versions, which validates against the
official 1.6 and 1.7 JSON schemas; it uses none of the 1.7-only additions (citations,
attribution, the cryptography registry), so the switch only changes the declared version.
The version is applied before signing, so signed output stays verifiable. When the version of a
scanned SBOM changes, the signature of its author is left out, because it no longer matches.

### SPDX 3.0.1

`--format spdx3` writes an SPDX 3.0.1 JSON-LD graph validated against the official schema. It
contains the creation info (author, tool, timestamp), an `SpdxDocument` with a CC0-1.0 data license,
one `software_Package` per component (PURL, version, SHA-hashes, creator and supplier if known) plus
the described product, one `software_File` per component whose file name is known, a `dependsOn`
relationship per element with its `completeness` (`complete`, `incomplete` or `noAssertion`; left
out when a converted SBOM does not state it), and one `hasDeclaredLicense` relationship per known
license (each license is its own SPDX expression, not joined). The `software_File` holds the file
name, the SHA-512 and the executable, archive and structured properties, as BSI TR-03183-2 maps
them. SPDX requires a name for a file, so without a known file name these properties are not in the
SPDX output. Limits: only the Core, Software and SimpleLicensing profiles are produced (no Build,
Security, AI or Dataset); the JSON-LD output is checked in CI against both the SPDX 3.0.1 JSON
schema and the official SHACL shapes (no violations); and the vulnerability data stays in the VEX
formats. `--sign-key` does not apply to SPDX output.

### Scoring an existing SBOM

`ward sbom lint FILE` evaluates any CycloneDX, SPDX 2.3 or SPDX 3.0.1 JSON SBOM (not only ones Ward
produced) against every profile, or the ones you pass with `--profile`, and prints a per-profile
score (checks passed out of total) with the reason for each failure. It exits 0 unless you pass
`--strict`, which exits 1 when any evaluated check fails. The score counts checks, not components: a
profile with 8 checks and 2 failures scores 75% however many components are affected. Ward's own
scans score lower than in earlier versions, because Ward no longer fills unknown fields with
placeholders and the profile checks more fields. They typically fail the BSI SHA-512 check, because
most lockfiles carry only SHA-256 or weaker hashes, or, for Go and NuGet, none of the published
file, and Ward does not download packages to compute SHA-512 unless `--enrich hashes` is used.

License strings in a file are checked as they stand: `MIT/Apache-2.0` is not an SPDX expression.

### Comparing two SBOMs

`ward sbom diff OLD NEW` lists the packages that were added, removed or changed between two CycloneDX,
SPDX 2.3 or SPDX 3.0.1 JSON files, also when the two have different formats. Use `--format markdown` for
release notes and `--format json` for scripts.

```sh
ward sbom diff release-1.3.cdx.json release-1.4.cdx.json --format markdown
```

Packages are matched by package URL without version (and with the `arch`, `classifier`, `platform` and
`type` qualifiers), or by CycloneDX group and name when they have no package URL. SPDX has no field for
the group, so such a package can be listed as removed and added when the two files have different formats.
The version in the package URL counts, because vulnerability lookups use it. When the version field states
another one, the output shows both. A change is another version, license or supplier name, or another hash
for the same version. The order of licenses, also within a license expression, is no change. When several
versions of a package differ, they are listed together, because the files do not say which one replaced
which. Dependencies, other package URL qualifiers and other fields are not compared. The output counts the
packages without a common hash algorithm, for which nothing shows whether the content is the same.

The exit code is 0 whether or not the files differ, and 2 when a file or a component entry in it cannot be
read, such as one with neither a name nor a package URL. An SBOM lists what its generator found: a package
that only one file lists was not necessarily missing from the other product.

## VEX and signatures

**VEX.** `--format vex` writes a CycloneDX 1.6 VEX document containing only the
vulnerability findings (analysis state, severity, CVSS, KEV/EPSS properties). It points
to the SBOM through `externalReferences` (`urn:cdx:<serial>/<version>`), so the SBOM stays
an immutable inventory of one software version, as BSI TR-03183-2 expects. Each scan
produces its own serial number: render the SBOM and the VEX from the **same scan**
so the link matches: `ward scan . -o sbom.cdx.json -o vex=vex.json`, or `ward report --format vex`
after the scan, which renders the whole last scan, including every project of a monorepo. A signed SBOM
without a serial number cannot be linked this way, and the reference is left out.

**OpenVEX.** `--format openvex` (or an `.openvex.json` output path) writes an OpenVEX v0.2.0
document: one statement per vulnerability, status and reason. A finding is `under_investigation`
unless an applied VEX file says `affected`, `not_affected` or `fixed`. Justification, impact
statement, action statement, notes and time of the applied statement are carried over. OpenVEX and
CSAF have an action only for affected products, so that of any other statement is written into the
notes as `Action: …`. If the applied file gives no reason for `not_affected`, the statement says so.
With `--sign-key`, a file written with `--output` gets a detached `.sig`.

In all three VEX formats an advisory that covers several CVEs gives one entry for each CVE. In the
CycloneDX format, severity and scores of such an entry are those of the whole advisory.

**No findings.** The OpenVEX and CSAF schemas require at least one statement. For a scan without
open or triaged findings Ward writes neither document, says so on stderr and keeps the exit code. A
regular file from an earlier scan at the same `--output` path, and its `.sig`, is removed so that it
is not mistaken for the current result. If the path is a link, Ward leaves it and the file behind it
in place and says on stderr that the content is not from this scan.

**CSAF.** `--format csaf-vex` (or a `.csaf.json` path) writes a CSAF 2.0 `csaf_vex` document that
validates against the official OASIS JSON schema, when there is at least one open or triaged
finding. Products are identified by PURL, one vulnerability entry is emitted per CVE (or OSV/EUVD id
when no CVE exists), and each status maps to `known_affected` (with a remediation),
`known_not_affected` (with a justification flag, an impact threat, or both), `fixed` or
`under_investigation`. The `publisher` is taken from `--supplier` or `--author`; without either it
is `unspecified` with the namespace `urn:ward:unspecified`, so set one before publishing. With
`--sign-key` a CSAF file gets a detached Ed25519 `.sig`; this is not the OpenPGP signature the CSAF
provider rules ask for. Ward does not submit documents to any platform, and it does not populate
CVSS `scores` because it keeps the base score, not the full vector.

**Incomplete scans.** When packages could not be verified, files not read, or the CISA KEV catalog was
missing or outdated, CycloneDX VEX says so in the metadata property `ward:scan:incomplete` and CSAF in a
document note. OpenVEX has no field for it. A CycloneDX VEX without findings is not written after a scan that
could not verify or read everything.

**Consuming VEX.** `ward scan --vex FILE` (repeatable) reads an OpenVEX or CycloneDX VEX file.
Findings it marks `not_affected` (or CycloneDX `false_positive`) for the **exact component PURL**,
ignoring qualifiers, become triaged: they no longer count for `--fail-on`, as open findings or as
new findings in `ward review`. The table, Markdown, JSON (`triaged`), `ward review` and MCP list
them apart with the reason, and the VEX formats publish the decision. SARIF leaves them out. JSON,
MCP and the VEX formats have one entry for each CVE of an advisory. The table, Markdown and `ward
review` show and count one row for an advisory and package, with the number of CVEs, when all of
them are ruled out with the same status and reason. Each finding is also added to the scan warnings,
and a count is printed on stderr. `affected`, `fixed` and `under_investigation` statements never
close a finding: it stays open and shows that status, and the VEX formats carry it. When the open
CVEs of an advisory do not all have the same statement, the finding shows the status by CVE, such as
`CVE-2024-0012 affected`. The table, Markdown and `ward review` name up to five of them, the
`vex_cves` of SARIF and MCP all. For `fixed` Ward warns that the advisory still covers the version.
A statement for another version of the same package does not match. When several statements cover
the same vulnerability and PURL, in one file or in several VEX files, the newest one decides, so a
later `affected` reopens a finding. The time is the statement's `timestamp`, or that of its document
(CycloneDX: `analysis.lastUpdated`, `analysis.firstIssued`, then `metadata.timestamp`). If the times
are equal, missing or unreadable, `affected` and `under_investigation` win over `not_affected` and
give the finding its status, and Ward prints a warning. A statement on a PURL without a version can
reopen a finding in every version, but never suppresses one. The order of the `--vex` arguments does
not matter. An `--output` file must not be one of the applied VEX files: Ward exits with code 2
before scanning, because writing the result would destroy your triage decisions. An advisory can
cover several CVEs, such as a DSA or USN, or a GitHub advisory that lists them as aliases. A
`not_affected` statement on one of them triages that CVE only: the finding stays open until statements
cover all its CVEs, or name the advisory itself. A finding with a single CVE is also closed by a statement
on one of its aliases, unless that statement names another CVE. Statements from several VEX files count together. Ward warns which CVEs are not
covered. Only those decide whether the finding counts as exploited, so `--fail-on kev` passes when
the exploited CVE is covered and the others are not exploited. Severity and scores stay those of the
whole advisory.

**Project decisions.** `ward scan` applies an OpenVEX file named `ward.openvex.json` in the scanned
directory itself (the `TARGET` or `--dir` you give) without `--vex`. It says `ward: applied … from
the scan root` on stderr, also with `--quiet`. A file with that name in a subfolder, in a project of
a monorepo or inside an image is not applied. A file that cannot be read as VEX ends the scan with
exit code 2. The file can rule out findings and so change the exit code, and everybody who can
change the repository, or open a pull request that you scan, can change it. Review changes to it
like code. `--no-vex` switches it off; files given with `--vex` still apply. To gate a pull request
with the decisions of its base branch, name the file of a separate checkout, or leave out `--vex`
when the base branch has none:

```sh
ward scan ./current --no-vex --vex ./base/ward.openvex.json
```

`ward vex add` records a decision in that file, and `ward vex list` shows all of them:

```sh
ward scan .
ward vex add CVE-2024-0011 --status not_affected --justification vulnerable_code_not_in_execute_path \
  --impact "The parser is never called." --author "Example Ltd"
ward vex list
```

The ID must be one of a finding in the last scan, or in the Ward JSON report named with `--report`. Without
`--product` the decision counts for every package that has the finding there, and Ward prints them, along
with every CVE and advisory that the decision counts for, the other CVEs of these advisories that it leaves
open, and the earlier decisions it replaces. Several `ward vex add` at the same time wait for each other.
`not_affected` needs a justification and `affected` an `--action`, as OpenVEX requires. Run the commands on
the directory that you scan, or name it with `--dir`: for a monorepo that is the root. A new decision is a
new statement with its own time. Earlier ones stay in the file, and the newest counts. If an earlier one is
dated later and would still count for one of the CVEs, nothing is written. `--force` writes the decision
anyway, and also accepts an ID or product that the report does not have. Ward does not change a file that is
not a valid OpenVEX document.

`ward vex list` says for each decision whether it matches a finding of that report, and whether it counts
for all of its CVEs. A decision is "not checked" when there is no report, the scan ran with `--sbom-only`, or
the scan could not look up the package. "Matches no finding" is only as complete as the scan was.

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
signed it. A CycloneDX document that repeats a JSON key is rejected, because parsers disagree on
which value counts. Ward does not manage keys; protect `key.pem` or supply it through a secret.

## Frequently Asked Questions (FAQ)

### How does Ward support EU Cyber Resilience Act (CRA) and BSI TR-03183-2 workflows?
Ward generates CycloneDX 1.6 SBOMs with `bom-ref` identifiers, top-level and
transitive `dependencies`, and cryptographic hashes (`SHA-256`/`SHA-512`/`SHA-1`),
and flags vulnerabilities listed in CISA KEV as EU CRA Article 14 candidates.
For **BSI TR-03183-2 (Germany)**, write a CycloneDX 1.6 file (`--output sbom.cdx.json`), as
TR-03183-2 v2.1.0 requires CycloneDX >= 1.6 or SPDX >= 3.0.1.

BSI TR-03183-2 field handling notes:
- **Unknown licenses**: When a lockfile does not declare a license, Ward omits
  the CycloneDX `licenses` field (rather than emitting `NOASSERTION`) and logs a
  missing-license warning on `stderr` so compliance checks can detect gaps.
- **Unknown fields**: Ward writes only what it knows. An unknown supplier, version, license or hash
  is left out and named in the property `ward:unknown`; Ward never names itself or a package registry
  as author or supplier. Set the author and product supplier with `--author`, `--author-email`,
  `--supplier` and `--supplier-url`.
- **Derived values**: `bsi:component:*` values derived from the package type or name are listed in
  `ward:bsi:inferred`. File names and hashes come from the lockfile where it has them. When a Python
  or Ruby lockfile lists several files for a version, Ward uses the source archive, the wheel for every
  platform or the plain gem. If there are only builds for several platforms, it is not known which one
  the product contains: file name, hash and download location are left out, and the files are listed in
  the property `ward:platform_files`. For other packages only `.crate`, `.gem` and `.nupkg` names are
  derived. SPDX 3 output names derived values in the comment of the `software_File`. Ward derives values
  only for components it found itself, not when it converts an SBOM file.
- **Hashes that are not file hashes**: the `h1:` hash in `go.sum` and the `contentHash` in
  `packages.lock.json` do not match the file a registry distributes. Ward writes them as the properties
  `go:h1` and `nuget:contentHash`, not as component hashes. Go modules and NuGet packages therefore have
  no hash; for Go modules `--enrich hashes` adds one.
- **Dependency completeness**: CycloneDX `compositions` state for the product and every component
  whether its dependencies are `complete`, `incomplete` or `unknown`. Files such as
  `requirements.txt` and `go.mod` do not record which package needs which, so those edges are
  `unknown`. So are those of packages found in container images. When a file could not be read or a
  manifest has no lockfile, the product's own list is not called complete. A converted SBOM states
  completeness only where the source does. A list is called incomplete when some of its entries cannot
  be written, such as services in SPDX. A dependency of the product that the source names but does not
  list stays a reference to a missing element. SPDX 2.3 has only `NONE` (no dependencies) and
  `NOASSERTION` (the list may lack something).
- **Download locations**: a `distribution` reference points to the archive on a public registry; URLs
  of private registries are not written, and user names and passwords are removed from every URL.
- **Container image version**: Container scans populate `metadata.component.version`
  from the image tag, OCI annotations, or manifest digest (falling back to
  `/etc/os-release` `VERSION_ID` when present).
- **Container image identity**: the described component of an image SBOM states what its manifest and config
  say: the manifest digest (as SHA-256 hash), platform, image ID, layer digests and labels as `ward:image:*`
  properties, and the operating system as an `operating-system` component. An image from a registry also gets a
  package URL such as `pkg:oci/busybox@sha256%3A…?arch=amd64&repository_url=docker.io/library/busybox&tag=latest`.
  The digest is that of the scanned platform, not of the multi-platform index. SPDX has the package URL and
  checksum as fields and the rest in the comment of the package. Labels are statements of the author of the
  image, often inherited from a base image; Ward does not check them and does not use them as supplier. A
  `docker save` archive states no manifest digest, so it gets no package URL.
- **Where a component was found**: components of a directory or file scan name the lockfiles or files they
  were found in, relative to the scanned directory: `evidence.occurrences` in CycloneDX, `sourceInfo` in SPDX
  2.3 and the package comment in SPDX 3. At most 50 files are named for each component; the CycloneDX property
  `ward:occurrences:incomplete`, or "and more" in SPDX, says that there are others. Packages inside container
  images have no such entry. Paths can name internal projects, so check them before you hand on the SBOM.

### How do I check an SBOM against a country's requirements?
Run `ward scan . --output sbom.cdx.json --profile <profile>` (repeat the flag for several
profiles). See [SBOM compliance profiles](#sbom-compliance-profiles) for what each profile
checks and which fields Ward cannot yet express.

### How does Ward prevent false negatives when OSV is down?
If an OSV `querybatch` or advisory hydration request fails, affected components
are recorded in `unverified_components` and Ward exits with code `2` so CI
releases do not pass silently (pass `--allow-partial` to override). The same applies when OSV
splits a large answer into pages and a later page cannot be read.
When OSV refuses a request because of one invalid package URL, Ward splits the request, so only that
package stays unverified. A warning names it, and the scan exits with code `2`.
When OSV cannot be reached after all retries, Ward does not ask it again in the same scan. Everything that
was not asked for is unverified.

### How does Ward handle ENISA EUVD, CISA KEV, and FIRST EPSS enrichment?
By default, Ward matches OSV advisories against the local **CISA KEV** catalog.
Pass `--enrich euvd`, `--enrich epss`, `--enrich euvd,epss`, or `--enrich all` to add **ENISA EUVD**
identifiers/exploitation flags and **FIRST EPSS** probabilities. Both CISA KEV
and ENISA EUVD exploited vulnerabilities are counted under `Exploited (KEV/EUVD)`
and trigger `--fail-on kev`. EUVD lookups are persisted in the local SQLite cache
(24h TTL, including negative hits). EUVD states since when a vulnerability is exploited; Ward shows that
date as stated (`euvd_exploited_since` in JSON). It can be the day on which a catalog listed the CVE, not
the day of the first attack. If the KEV catalog cannot be refreshed, Ward uses the cached
copy and prints a warning with its date. Once that copy is over 7 days old, the scan counts as
partial and exits with code `2` unless `--allow-partial` is passed. If there is no copy at all, Ward still
writes the requested files, says that the number of exploited findings is not known, and exits with code `2`
also with `--allow-partial`. Failed EUVD, EPSS and NVD
lookups are reported as warnings that name the CVEs (up to 100). They do not change
the exit code. When an advisory covers several CVEs, the finding gets the highest
CVSS and EPSS score among them, and the JSON finding lists the exploitation status of each in `cves`.
A CVSS score found by enrichment raises the severity of the advisory when it is higher, and never
lowers it. If a CVE has no known CVSS v3 or v4 score, or its lookup failed, and the severity may
therefore be higher, the JSON finding carries `score_incomplete: true`, and `--fail-on critical` or
`high` prints a warning. A CVSS v2 score is shown for a CVE without a v3 score (`cvss_v2`) and gives
HIGH at most, because that scale has no critical level.

`--enrich nvd` looks up the CVEs of findings with an advisory that has no CVSS v3 score, one after the
other. NVD allows 5 requests in 30 seconds without an API key and 50 with one, so 55 CVEs take about 5
minutes without a key. Ward says so before it starts, keeps to these limits, and stops after 10 minutes
(`WARD_NVD_MAX_MINUTES`). It then names CVEs it did not look up. Answers are cached for 24 hours, and
the next scan asks for the missing ones first. Set `NVD_API_KEY` to make it faster.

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

Pushing a full version tag such as `v0.4.0` first runs the CI checks. When they pass, it builds archives for Linux (x86_64, ARM64), macOS
(Apple silicon, Intel) and Windows (x86_64), builds `.deb` packages, updates the Homebrew formula
and, when a `WINGET_TOKEN` secret is set, submits the release to winget. Download the matching archive from the
[GitHub Releases page](https://github.com/bernardoforcillo/ward/releases),
extract it, and put the `ward` executable on your `PATH`.

Each release also carries Ward's own CycloneDX SBOM and, when there are findings, an OpenVEX document
(generated by the released binary from `Cargo.lock`), a `SHA256SUMS` file and a build provenance attestation:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify ward-v0.4.0-x86_64-unknown-linux-gnu.tar.gz --repo bernardoforcillo/ward
```

## Development

Requires Rust 1.89 or newer (`rust-toolchain.toml` selects stable; CI also checks the code with 1.89
and runs the tests on Linux, macOS and Windows). Run these checks before opening a pull request:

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
