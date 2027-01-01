# Changelog

All notable changes to this project will be documented here.

## Unreleased

- Store Ward checks directly in Google Cloud Storage with `WARD_CHECKS_GCS` and Application Default Credentials.

## 0.4.0 - 2026-12-23

### Upgrading from 0.3.3

These changes can alter the result of an existing gate or script. Workflows that use the Action as `@v0` get
them with the release, without a change of their own. The sections below have the details.

- **More can fail `--fail-on`, also the default `kev`.** Ward reads more packages (RPM, Java archives, runtimes
  without a package in images, and more lockfiles) and fills in missing severities. Known malicious packages fail every threshold except `none`.
  Assess new findings, and record what does not concern you with `ward vex add`.
- **More scans exit with 2:** an unread lockfile or package list, a CISA KEV catalog over 7 days old that cannot
  be refreshed, and a file target Ward does not recognize. `--allow-partial` accepts incomplete scans, but
  not an unknown target or a missing KEV catalog.
- **`ward.openvex.json` at the root of the scanned directory is applied automatically.** Pass `--no-vex` where you
  do not trust the directory, such as for pull requests of others.
- **Fewer files:** no OpenVEX or CSAF file without findings, and no SARIF or CycloneDX VEX file without findings
  after a scan that was incomplete or had nothing to look up. Check that the file exists before you upload it.
- **Numbers can be `null` in JSON** and empty in Action outputs when the scan could not know them. Do not read
  that as 0.
- **`Wrote ...` messages are on `stderr`**, no longer on `stdout`.
- **PURLs of some packages changed** (Debian, Ubuntu, Alpine, PyPI, Swift and Hex). The first comparison with an
  older baseline shows them as changed. Store a new baseline after the update.

### Added
- Container images list Node.js, Python, Java, PHP, Ruby, nginx, httpd, PostgreSQL and memcached that were
  installed without a package, with the version that the program or its installation states. They are compared
  with the advisories that Bitnami publishes in OSV for the same releases, and a warning says that some may be
  missing. BusyBox, Redis, Valkey, HAProxy, MySQL, MariaDB and MongoDB are listed without a PURL and named as not
  looked up. Such findings can fail an existing gate.
- The SPDX files of Bitnami images are read. Licenses they define themselves are written with their names.
- Python and npm packages installed in images have the license, creator and repository that their metadata
  states. Python classifiers and the old `licenses` list of npm are read too, also in directory scans. A Python
  license that contradicts the classifier is kept next to it, which can change the result of a deny list.
- Python and npm packages installed in images, and Debian packages of distroless images, have their dependencies
  on each other.
- `--github-actions` (Action input `github-actions`) lists the GitHub Actions and reusable workflows that
  workflows and `action.yml` files use, with the commit, tag or branch as written, and looks up those with a
  full version tag. Commits, branches and short tags are reported as not looked up. The option is off by
  default, because actions build the product and are not part of it; a warning then names the workflows.
  Local actions are read too, also in folders named `build` or `dist`; a warning names those that are not in
  the scanned directory.
- Gradle lockfiles of build scripts and settings and those in `gradle/dependency-locks` (unless the single
  lockfile of the project has the same configuration), uv lockfiles of scripts (`<script>.py.lock`),
  `packages.<project>.config` of NuGet and `gems.locked` are read. Their findings can fail an existing gate.
- The warning about manifests without a lockfile also covers `requirements.in`, `deno.json`, `gems.rb`,
  `conanfile.py`, `rebar.config`, `shard.yml`, `cpanfile`, `Project.toml` and `*.cabal`. Another names files Ward
  cannot read at all: `build.sbt`, `ivy.xml`, conda `environment.yml`, `Cartfile` and `MODULE.bazel`. Members of
  cabal, Deno and rebar projects count as covered by the lockfile of the root.
- Ward records whether a lockfile lists a package only for development or tests (npm, pnpm, Poetry, uv, Pipenv,
  PDM, Composer, Maven, Gradle, `packages.config` and Mix), in the property `ward:dependency:scope`. Runtime
  use anywhere wins, and what a file does not state stays unknown. Groups of Poetry, uv and PDM count only when
  their name says what they are for. The table, Markdown, JSON, SARIF, CycloneDX and SPDX show it.
- `--fail-on-ignore-dev` (Action input `fail-on-ignore-dev`) leaves findings in packages only for development or
  tests out of the `--fail-on` decision and always prints how many. Known malicious packages still fail the scan.
- `ward vex add` records a triage decision in `ward.openvex.json`, with the affected packages taken from the last
  scan or `--report`. Earlier decisions stay in the file. `ward vex list` shows the decisions and whether they
  match a finding, count for only some of its CVEs, or were not checked.
- `ward scan --sbom-only` writes the inventory without looking for vulnerabilities, and without network access
  for local targets. Every output says that nothing was looked up, and `ward report`, `ward review`,
  `ward history` and the MCP server show it. Formats, gates and options about findings are refused. The Action
  has the input `sbom-only` and the output `looked-up`.
- SBOMs of container images identify the image in CycloneDX, SPDX 2.3 and SPDX 3: a `pkg:oci` package URL (for
  images from a registry), the manifest digest as hash, platform, image ID, layer digests, operating system and
  labels. Name, version and `bom-ref` are unchanged.
- Components of directory and file scans name the files they were found in: `evidence.occurrences` in CycloneDX,
  `sourceInfo` in SPDX 2.3 and the package comment in SPDX 3, with paths relative to the scanned directory.
- `ward review --json`, `ward history` and the MCP tools `ward_summary` and `ward_findings` have the fields
  `not_looked_up` and `kev_unavailable`. A review also says when the baseline had no CISA KEV catalog.
- Packages that `package-lock.json` (version 2 and 3), `pnpm-lock.yaml` or `composer.lock` marks as
  deprecated or abandoned are listed in the table and Markdown, and recorded in the properties
  `ward:lifecycle:status` and `ward:lifecycle:note` in JSON and CycloneDX. This is information only and does
  not change the exit code.
- An incomplete scan is marked in SARIF (a failed invocation with a notification), CycloneDX VEX (the property
  `ward:scan:incomplete`) and CSAF (a document note).
- Reviews, `ward history` and MCP have the fields `nothing_answered`, `kev_outdated` and `kev_fetched_at`, and
  reviews also `not_checked_again`.
- `ward vex add` prints every CVE and advisory that the new decision counts for, and the CVEs it leaves open.
- Examples for uploading an SBOM to Dependency-Track and for signing or attesting it with cosign or GitHub
  attestations.
- Opt-in check history and baseline storage with local, mounted directory and S3 backends.
- Check trends via `ward history` and MCP, with searchable findings and baseline license changes.
- Compare historical check IDs and select named baselines.
- Offline `ward review` for current and baseline JSON, with project-aware findings,
  license changes, coverage gaps and fixed releases from the matching OSV ranges.
- GitHub job summaries, numeric Action outputs, optional Markdown and CycloneDX files,
  example pull request and GitLab pipelines, a Rust benchmark runner and a read-only MCP server.
- `ward set-baseline` accepts a check ID from `ward history`, also with the S3 backend. `--save-check` prints the ID of the saved check on `stderr` and records the Git commit, also without the `git` program.
- `ward review` and the MCP tools `ward_summary` and `ward_findings` name the loaded report and baseline with target and scan time. `ward_summary` returns `newer_check_available`.
- SPDX 2.3 and 3.0.1 JSON files can be scanned, like CycloneDX files.
- `npm-shrinkwrap.json` is read.
- Warnings for manifests without a supported lockfile and for lockfile formats Ward does not read,
  also in monorepo directories that belong to no project.
- `bun.lock` support (Bun's text lockfile), including aliases and nested versions.
- `Pipfile.lock`, `pdm.lock`, `pylock.toml` (PEP 751, also `pylock.<name>.toml`) and `deno.lock` are read,
  with hashes, dependency edges and direct dependencies as far as each format states them. JSR packages and
  modules loaded from a URL in `deno.lock` are listed but not looked up.
- `.csproj`, `.fsproj` and `.vbproj` files without `packages.lock.json` list their direct packages, also with
  central package management (`Directory.Packages.props`). Only exact versions are looked up; ranges,
  floating versions and unresolved properties are listed with the reason. Warnings say that the packages
  they depend on are unknown, and when an imported file was not read.
- `packages.config` of NuGet is read. A file that can also be one of Chocolatey is listed without PURLs.
- `pom.xml` files take properties and managed versions from their parent POMs inside the scanned directory.
- `mix.lock` and `Podfile.lock` give the dependencies between packages, and `Podfile.lock` the direct ones.
- Dependencies in `vcpkg.json` without an exact version, and those of features, are listed as not looked up.
- `-r` includes in requirements files are followed when they stay inside the scanned directory.
- Container layers compressed with zstd are scanned.
- Warnings when an archive, OCI layout or multi-platform image holds several images and only one is
  scanned, when an image contains a lockfile in an unsupported format, and when a lockfile inside a
  third-party package is skipped.
- `ward review`, the GitHub output `newly-exploited` and MCP report findings that became exploited
  (CISA KEV or ENISA EUVD) since the baseline, also when the finding itself is not new. Each CVE of an
  advisory is compared on its own, and `newly_exploited_cves` names the new ones when the advisory
  covers several.
- `ward bundle verify DIR` checks the hashes and signatures of an evidence bundle and reports missing,
  extra and changed files. A file that Ward signed in a bundle without a manifest signature, or signed
  with another key than the manifest, is reported too.
- The evidence bundle contains the Ward JSON result and copies of the applied VEX files. Its
  manifest names the product, the Git commit and the documents left out. The commit is read
  from the repository files, also without the `git` program, and Ward says when it cannot be read.
- The table, Markdown, SARIF and CycloneDX VEX output show the fixed version when Ward knows it.
- Direct dependencies are read from npm (v2/v3), pnpm, Yarn, Bun, Deno, Cargo, Go, Bundler, Composer, Poetry,
  uv, PDM, Pipenv, `pylock.toml`, NuGet, pub and Maven files. Yarn Classic, Composer, Poetry, PDM, Pipenv and
  `pylock.toml` also need the manifest next to the lockfile.
- SBOMs state how complete the dependencies are: CycloneDX `compositions`, SPDX 3 `completeness`, and
  `NONE` or `NOASSERTION` in SPDX 2.3. A converted SBOM states only what its source states.
- SPDX 3 output has a `software_File` with the file name, SHA-512 and BSI properties for each component
  whose file name is known, and names the creator in `originatedBy`, as BSI TR-03183-2 maps them.
- pnpm lockfiles give integrity hashes and dependency edges, Yarn lockfiles dependency edges.
- pnpm lockfile version 13.
- The `bsi` profile checks format version, SPDX license ids, contact of author, product creator and
  component creators, file name, BSI properties and stated completeness of BSI TR-03183-2 v2.1.0, and
  reads the fields where the TR maps them, in CycloneDX and SPDX 3. License strings in a file are
  checked as they stand.
- `ward sbom lint` prints notes for checks that could not be evaluated.
- RPM packages of container images and root filesystems are read from SQLite, NDB and Berkeley DB
  databases and from the `container-manifest-2` of distroless Azure Linux images, with license, vendor
  and dependencies. Advisories are looked up for AlmaLinux, Rocky Linux, Azure Linux, Mageia, openEuler
  and openSUSE, and in part for Red Hat Enterprise Linux and SUSE Linux Enterprise. Packages of other
  distributions, such as Fedora, Amazon Linux, Oracle Linux and CentOS, are listed but not checked.
- An RPM advisory is left out when its own record shows that the installed package is not affected: when
  an openSUSE or SUSE record lists a fixed version for the binary package that is not newer (Shellshock
  on openSUSE Tumbleweed), when the title of an AlmaLinux or Rocky Linux advisory names another stream
  of the module the package comes from, and when only the unknown epoch of the source package makes a
  fixed package look older. PURLs of module packages have the `rpmmod` qualifier.
- Findings that a VEX file rules out are kept as triaged findings with status, justification, impact
  statement, action and time. OpenVEX, CSAF and CycloneDX VEX publish these decisions, and the table,
  Markdown, JSON (`triaged`), `ward review` and MCP list them apart. The table, Markdown and `ward
  review` show one row for an advisory when one decision covers all its CVEs. SARIF still leaves these
  findings out, because GitHub code scanning would show them as open alerts.
- `affected`, `fixed` and `under_investigation` statements of a VEX file are shown on the open
  finding, by CVE when they cover only some CVEs of an advisory, and carried into the VEX formats.
  Ward warns when a statement says `fixed` but the advisory still covers the version.
- `ward scan` applies a `ward.openvex.json` in the scanned directory itself and says so on `stderr`,
  also with `--quiet`. A pull request can change this file and so rule out its own findings: `--no-vex`,
  or `no-vex: true` in the Action, switches it off.
- JAR, WAR and EAR files are read as scan target, in directories and in images, including archives
  inside them up to three levels deep. `pom.properties` gives the PURL. Archives without it are listed
  without a PURL, with the reason.
- .NET `*.deps.json` files are read, with dependencies, content hashes and the runtime of
  self-contained applications.
- Debian and Ubuntu packages in images and root filesystems carry the licenses of their
  machine-readable copyright file, as stated for the files of the package. A choice of licenses stays a
  choice.
- `ward sbom diff OLD NEW` compares the packages of two CycloneDX or SPDX files, also in different formats,
  and lists added, removed and changed packages (version, license, supplier name, and hash of the same
  version) as table, JSON or Markdown. Packages without a package URL are matched by CycloneDX group and
  name, and the order of licenses is no change. It exits 0 whether or not they differ, and 2 when a file or
  an entry in it cannot be read.
- Example workflow `examples/ward-watch.yml`, which checks the stored SBOMs of shipped releases every day for
  findings that became exploited since a person last assessed them. It also fails when components were not
  looked up, until a person has accepted that.
- `ward-core`: `sbom::{SbomFile, SbomDiff, diff_sboms}`, `sanitize::without_credentials`, and
  `looked_up` on `ScanResult` and `WorkspaceScanResult`.
- `--enrich euvd` keeps the date since when ENISA EUVD states that a CVE is exploited: `euvd_exploited_since`
  in JSON, SARIF and MCP, `ward:euvd-exploited-since` in CycloneDX VEX, and in the table and `ward review`.
- NVD answers are cached for 24 hours. `WARD_NVD_MAX_MINUTES` limits how long a scan asks NVD (default 10
  minutes).
- Libraries in container images name the rpm, dpkg or apk package that installed them in the property
  `ward:distribution:package`, when the file and its digest are in the package database.
- Known malicious packages are named with version and advisory in the table header, the summary and the
  `--fail-on` failure line, and counted in Markdown.
- Images: Go and `cargo-auditable` executables are found by content in every folder, not only in `bin`
  folders. Files over 32 MiB are also searched for `cargo-auditable` data and the module info of Go versions
  before 1.18.
- Images of Wolfi and Chainguard: packages have `pkg:apk/wolfi/` and `pkg:apk/chainguard/` PURLs and are
  looked up by their own name and that of their source package.
- The main module of a Go binary is listed, and names the product when the binary is the scan target. Images
  also list the `package.json` of the application itself. Without a known release they have no PURL. In
  images, `ward:binary_path` names the files of a main module.
- Images: installed Composer packages are read from `vendor/composer/installed.json`.
- `--license-deny` understands the license names that Fedora and Red Hat used before SPDX, as written and as
  SPDX, and a warning counts the declared licenses it cannot read.

### Changed
- `pkg:github` packages without a full version, such as PlatformIO libraries pinned to a branch or commit, are
  reported as not looked up. Before, they counted as checked although OSV cannot find them this way.
- A scan without any CISA KEV catalog writes the requested files instead of stopping before them. It still exits
  with code 2, also with `--allow-partial`.
- Numbers that a scan could not know are no longer 0, but `null` in JSON and MCP, empty in the Action outputs and
  named as unknown in text: exploited and newly exploited findings when there was no CISA KEV catalog, or an
  outdated one, and none is known; findings when none is known and packages could not be verified or files not
  read; what is newly exploited or removed without a baseline; and all numbers of findings after `--sbom-only`.
  In the JSON of a monorepo this concerns `summary.total_matches` and `summary.total_kev_hits`.
- After a scan without open findings that was incomplete, or had no component to look up, Ward writes no SARIF
  file, and without any findings no CycloneDX VEX, because both would read as clean and an uploaded empty SARIF
  file closes all alerts of code scanning. A file of an earlier scan is removed, and `ward report` exits with code 2.
- `in_kev` is `null` in SARIF and MCP for a finding that is not marked when there was no current CISA KEV
  catalog. The Action output `looked-up` is also `false` when no component could be verified.
- When the current scan has nothing to look up, for example for a wrong target, `ward review` counts the findings
  of the baseline as not checked again instead of no longer observed, and the numbers of findings are unknown.
- `ward review` lists findings by severity after the exploited ones. The Markdown says how many it does not
  show and how severe they are.
- When OSV cannot be reached after all retries, the scan stops asking it instead of waiting again for every batch
  and project. What was not asked for stays unverified.
- CycloneDX output sets `scope: excluded` for packages that the lockfiles list only for tests.
- `Wrote ...` messages of `--output` are printed on `stderr` instead of `stdout`.
- Markdown reports show names, versions, IDs, paths and warnings as code spans.
- The local cache keeps the last five scans instead of all of them and no longer stores components and matches in separate tables.
- `ward-core`: `Cache::last_scan` returns a `review::Report` (single target or workspace); new `Cache::save_workspace_scan`.
- Packages from Debian, Ubuntu and Alpine images carry `distro` and, when it differs, `upstream` (source package) qualifiers in their PURL. A comparison with an older baseline shows these packages as changed once.
- Scans of images with RPM packages can report findings and fail `--fail-on`, also the default `kev`,
  where they passed before, because these packages were not read.
- RPM packages without advisories in OSV, or with advisories that may be missing, are named in a warning
  and in `skipped_components`, and the table, Markdown and `ward report` do not call the scan clean. The
  exit code is unchanged. This also applies to RPM packages of a scanned SBOM file, which are looked up
  by release when their PURL names a supported one.
- An RPM database that cannot be read completely makes the scan exit with code 2, unless
  `--allow-partial` is passed.
- AlmaLinux and Rocky Linux advisories without a score get the severity of the rating in their title,
  for example HIGH for `Important`, so `--fail-on critical` or `high` now considers them. Reports mark
  it as the rating of the distributor (`distributor_rating` in JSON).
- JSON findings of advisories that cover several CVEs carry `cves`, with the CISA KEV and EUVD status
  of each.
- Known malicious packages (OSV `MAL-*`) fail every `--fail-on` threshold except `none`, and are CRITICAL in every output.
- A scan exits with code 2 when the CISA KEV catalog is over 7 days old and cannot be refreshed, unless `--allow-partial` is passed.
- JSON output carries `kev_catalog` (download date and whether it is outdated), and `upstream` and `malicious` on findings.
- The first run after the update drops cached OSV answers and queries them again.
- A file target Ward does not recognize is an error (exit 2) instead of an empty clean scan.
- A scan in which no component could be looked up says "Nothing was checked" and is no longer called clean.
  The exit code does not change.
- Scan warnings are printed on stderr when the table is not shown.
- JSON output carries `sbom.unread_inputs`, and workspace JSON `warnings` and `unread_inputs`, when
  there is something to report.
- Workspace members, path dependencies and Git dependencies in Cargo, npm, pnpm, uv, Poetry and
  Bundler lockfiles no longer get the PURL of a registry package with the same name. They stay
  in the SBOM with the reason. Git dependencies count as skipped; packages of the scanned project
  itself do not.
- The warning about skipped components names them by cause (Git, URL, local archive, not pinned)
  instead of "invalid or missing PURLs".
- Requirements without an exact version, or installed from a path or URL, are listed as skipped
  components instead of being left out. Maven version ranges and dependencies with an unresolved
  group are treated the same way.
- Workspace scans load and refresh the CISA KEV catalog once instead of once per project, and look up each CVE once per enrichment source. License, EUVD and NVD lookups reuse their connections.
- `ward-core`: `EpssEnricher` is created with `default()`, `KevIndex::entries` is an `Arc`, `VulnMatch` has the field `score_incomplete`, and `fetch_epss_batch_counted` is replaced by `fetch_epss_batch_reporting`, which returns the CVEs that failed.
- A scan without open or triaged findings writes no OpenVEX or CSAF document, and a regular file from an
  earlier scan at the same `--output` path is removed. A file behind a link stays, and Ward says so. The
  bundle then has no `vex.csaf.json`.
- `ward scan` exits with code 2 when an `--output` file is also an applied VEX file. Before, the triage
  file was overwritten.
- Markdown tables have a `Fix` column.
- Unknown author, supplier, product version and dependencies are left out of SBOMs instead of being
  filled with placeholders, and are listed in the property `ward:unknown`. CycloneDX VEX leaves out an
  unknown product version too. Placeholders in files of older versions read as missing,
  and the guessed direct dependencies in their SPDX files as unknown. Profile scores
  of Ward's own SBOMs drop.
- The top-level dependency check of `cra` and `ntia` can fail; it is not evaluated when the SBOM does
  not show which dependencies are direct. The components the product contains (SPDX `contains`, nested
  CycloneDX components) count as its list when it names no dependencies. Services and files are valid
  targets, but files alone are no list, neither here nor in the check for transitive dependencies.
- A missing PURL no longer fails the `bsi` profile. Hash checks require a well-formed digest.
- CycloneDX `distribution` references point to the package archive; registry pages are `website`
  references.
- File names in `bsi:component:filename` come from the lockfile, or are left out when they are not
  certain. This includes packages for which only builds for several platforms are locked. Derived BSI
  values are listed in `ward:bsi:inferred`.
- When a Poetry, uv or Bundler lockfile lists several files for a version, file name, hash and download
  location are those of the source archive, the universal wheel or the plain gem. If only builds for
  several platforms are locked, they are listed in `ward:platform_files` instead.
- Go and NuGet components no longer carry the `go.sum` and `contentHash` values as SHA-256 and SHA-512,
  because these do not match the published file. They are the properties `go:h1` and
  `nuget:contentHash`. Such components now fail the hash checks of `cisa` and `certin`, and NuGet
  packages the SHA-512 check of `bsi`, unless `--enrich hashes` adds a hash (Go only).
- PlatformIO libraries and platforms from Git or a URL are listed as skipped components instead of
  being left out.
- `ward-core`: `bundle::write_bundle` takes a `Bundle`; new `bundle::git_head`. `review::Finding` has the
  field `newly_exploited_cves`. `format_payload` and `format_workspace_payload`
  fail for OpenVEX and CSAF when there are no open or triaged findings.
- `ward-core`: new `Completeness`, `ParsedLockfile`, `LockfileParser::parse_graph`,
  `compliance::evaluate` and `Outcome`; `SbomDocument` has `root_completeness`,
  `dependency_completeness`, `other_refs` and `file_refs`, `ProfileReport` has `notes`.
  `parse_go_sum` returns the `h1:` value as written and leaves out `/go.mod` lines.
- OpenVEX, CSAF and CycloneDX VEX contain one statement for each CVE of an advisory that covers several.
- `ward review` does not list a finding as removed when a VEX statement rules it out.
- `ward-core`: `ScanResult` has `triaged`, `all_findings` and `unchecked_rpm`; `VulnMatch` has `triage`,
  `advisory_cves` and `distributor_rating`; `CveStatus` has `triage` and `vex_status`; `Review` has
  `triaged`; `SbomDocument` has `scanned_by_ward`. `partition_components` takes an `SbomDocument`.
- `ward-core`: `OsvBatchResult::advisories` holds `Arc<Value>` records, and `osv::hydrate_vulns` is removed.
- Projects with `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `deno.lock` or .NET project files can report
  findings and fail `--fail-on`, also the default `kev`, where they passed before, because the files were not
  read. A damaged one, or one with an unsupported lockfile version, makes the scan exit with code 2 unless
  `--allow-partial` is passed.
- The same applies to images and directories with Java archives or `*.deps.json` files.
- `--license-deny` can fail for images and root filesystems with Debian or Ubuntu packages that passed
  before, because their licenses are known now.
- Java archives in build caches and test folders of a scanned directory are not read and are named in
  a warning.
- PyPI package names are normalized as PEP 503 defines, so `ruamel.yaml` is `pkg:pypi/ruamel-yaml`.
  Comparisons with an older baseline treat both spellings as the same package, and VEX decisions with the
  old spelling still apply.
- Releases are built and published only after the CI checks have passed. CI now also runs the tests on
  macOS and Windows and checks the declared minimum Rust version. The Actions used in the workflows are
  pinned to commit SHAs.
- Scans with many findings need less memory and time, because packages that share an advisory share its
  record, in memory and in the local cache.
- Monorepos and compiled binaries are scanned faster: projects are discovered once instead of twice, and
  binaries are searched for Go and `cargo-auditable` data in blocks.
- When an advisory detail cannot be fetched, the summary and severity of an expired one describe the finding.
  Its CVEs and affected versions are not used, as they may be outdated. The package still counts as not
  verified.
- Advisories about the same problem of a package, such as GHSA and PYSEC or `DEBIAN-CVE-...` and a DSA, are one
  finding. The others are listed in `merged_advisories`. The number of findings can therefore drop. `ward
  review` recognizes findings of older reports under their other ID, and VEX decisions on them still apply. A
  decision on an advisory for several CVEs closes the finding of a single CVE only when it names that CVE.
- Findings with an advisory that states no severity take a higher one from the OSV record of their CVE, named in
  `severity_source`. `--fail-on high` and `critical` can therefore fail for Go standard library, openSUSE, SUSE
  and Drupal findings that passed before with a warning.
- Findings for a library that a distribution package installed, such as `urllib3` from `python3-urllib3`, are
  left to that package when it lists the same CVEs with a severity that is not lower, or when its version shows
  that the installed build has the distribution's fix (Debian, Ubuntu, Red Hat, AlmaLinux and Rocky Linux). A
  warning counts them and the property `ward:distribution:answered` names the CVEs. Scans of such images can
  report fewer findings than before.
- `--enrich nvd` keeps to the public request limits of NVD (5 requests in 30 seconds without an API key, 50
  with one), waits as long as NVD asks, and says beforehand how long the lookup takes. Scans with many CVEs
  without a CVSS v3 score take longer than before, but get their scores.
- Warnings about failed EUVD, EPSS and NVD lookups name the CVEs (up to 100).
- A CVE with only a CVSS v2 score is no longer shown as CVSS v3. The score is in `cvss_v2` and gives HIGH at
  most, and the finding carries `score_incomplete` when its severity comes from it.
- `ward review` has the column `Exploited since (EUVD)` in the list of newly exploited findings.
- `ward-core`: `NvdEnricher::new` takes the cache and a notice function, `EuvdRecord` has `scores` and
  `exploited_since` instead of `base_score`, `nvd::scores_from_nvd` and `nvd::NvdClient` replace
  `cvss_from_nvd`, `enrich_cve` and `enrich_cve_with`, `ScanOptions` has the field `notice`, `VulnMatch` has
  `merged_advisories`, `severity_source`, `cvss_v2`, `euvd_exploited_since`, `score_lookup_failed` and
  `score_missing`, `CveStatus` has `euvd_exploited_since`, and `AdvisoryProvider` has `rate_unscored` with a
  default.
- `pubspec.lock`, `Podfile.lock` and `mix.lock`: packages from Git, a path, an SDK, a podspec file or a
  private repository are listed with the reason and no longer with the PURL of a public package of the same
  name. `version>=` in `vcpkg.json` is no longer shown as the installed version. Modules of the same Maven
  project, which are the POMs connected by `<parent>` or `<modules>`, also of a profile, have no PURL when
  the project is scanned from its root. A
  comparison with an older baseline shows these packages, and renamed Hex and Swift packages, as changed once.
- Images: entries of npm, pnpm, Yarn and Composer lockfiles that are found nowhere in the image are left out
  when the record of the package manager shows that the lockfile was installed next to it. When that is not
  certain, as always for Bun, they stay, with the property `ward:installed`. Warnings name the lockfiles.
  Scans of such images can report fewer findings.
- Images: packages that the `pnpm` linker of Yarn installed in `node_modules/.store` are listed.
- Lockfiles that an installed npm, Python or Composer package brings along are not read as if their packages
  were installed. A warning names them.
- RPM packages: old Fedora license names are given as SPDX when they are certain, with the original text in
  `ward:rpm:license`, which SPDX files keep in a comment. A `--license-deny` list can now match packages that
  passed before.
- Executables over 2 GiB, with `cargo-auditable` data over 4 MiB, or with far more compressed data than real
  ones have are reported as not read (exit code 2) instead of being ignored or taking minutes.

### Fixed
- Packages with a Bitnami PURL, such as `pkg:bitnami/nginx@1.31.11-0`, are looked up with their own version and
  with the release. OSV took the build number for a version before 1.31.11, so it reported advisories that this
  version fixes and missed newer ones. Advisories whose ranges exclude the build are left out; what cannot be
  compared is still reported.
- Java 8 is looked up in both ways the advisories of Bitnami write it (`8.0.432` and `1.8.432`).
- `pkg:generic` PURLs of Node.js, Python, Java, PHP, Ruby, nginx, httpd, PostgreSQL, memcached, Redis and Valkey in
  an SBOM are looked up in the advisories of Bitnami. Before, they never had findings and no warning said so.
- VEX: `fixed` for an identifier that several CVEs share no longer marks all of them as fixed, and `ward vex add`
  asks for the CVE. A later `affected` or `under_investigation` for a distribution advisory such as `DSA-…`
  reopens a finding that an older statement ruled out.
- The cache example for GitHub Actions keeps the cached OSV answers instead of losing them on every run.
- The release workflow stops when the tag and the version in `Cargo.toml` differ.
- A VEX statement on one CVE closed the finding of another CVE when the advisories list both as aliases, such as
  CVE-2022-31042 and CVE-2022-31043 of guzzle. Each CVE is now decided on its own, and `ward vex add` leaves
  out an alias that also names another vulnerability of the package. For a finding with several CVEs, a
  `not_affected` statement has to name the CVEs or the advisory of the finding, no longer only an alias
  of it. Statements that keep a finding open still count through any alias.
- `ward review` listed findings as no longer observed when their packages could not be verified or read.
- `ward vex add` did not show an earlier decision that it replaces when that one has another ID.
- Several `ward vex add` at the same time lost decisions. They now wait for each other.
- A package with the scope `test` in a Maven `<dependencyManagement>` counted as only for tests, also when a
  module uses it at another scope.
- `ward scan . | head` and other commands panicked with exit code 101 when the reader closed the pipe. Ward
  now finishes and keeps its exit code, so a failed gate still exits with 1.
- Text files in images that are only named like a requirements file, such as a help page of Mercurial, were
  read as a list of packages. They are now named in a warning.
- Many `sketch.yaml`, `platformio.ini` or `west.yml` files could together use a lot of memory, because the
  limit for the dependencies they imply applied to each file. It now applies to the whole scan, and files
  over it are reported as not read.
- A supplier name with parentheses in SPDX 2.3, such as `Jane Doe (ACME) (a@b.c)`, was cut at the first
  one, and the rest was read as the email address.
- `ward report` after a monorepo scan rendered only the last project, so a VEX made this way missed findings and pointed at another SBOM. It now renders the whole scan. Run `ward scan` again after upgrading: a workspace scan cached by an earlier version still shows one project.
- `--format json` together with `--output` printed status lines before the JSON.
- A mistyped path was sent to a container registry and failed with HTTP 401. Paths and file names are now reported as missing, and Ward says when it reads a target as a remote image.
- Errors about unreadable or invalid reports name the file.
- Debian, Ubuntu and Alpine advisories were missed when the binary package has another name than its source package, for example `libssl3` and `openssl`.
- Distribution advisories were not matched against CISA KEV, because their CVEs are in the OSV `upstream` field.
- Further pages of a large OSV answer were ignored. Ward now follows them and marks a component unverified when a page cannot be read.
- A failed CISA KEV refresh was silent, and an empty download could replace a good catalog.
- Failed EPSS, EUVD and NVD lookups are reported as warnings, and `--fail-on critical` or `high` warns about findings without a severity.
- Lockfiles that could not be read or parsed, and directories that could not be listed, were skipped
  silently and the scan was reported as clean. They now exit with code 2 unless `--allow-partial` is
  passed.
- Files with a UTF-8 or UTF-16 byte order mark, and line-based files with a stray non-UTF-8 byte,
  are read instead of ignored.
- A malformed `members` list in `Cargo.toml` no longer crashes workspace discovery.
- Components nested inside other components of a CycloneDX file were ignored.
- npm packages pinned by a tarball URL of the public npm registry are looked up in
  `package-lock.json` v1, `pnpm-lock.yaml` and `bun.lock`, as in `yarn.lock`.
- npm aliases in `yarn.lock` and `package-lock.json` v1 were looked up under the alias name.
- pnpm v5 lockfiles gave wrong names and versions for packages with a peer dependency suffix.
- `requirements.txt` pins such as `===2.0` and `==1.19.0,<2` produced invalid versions, and a
  leading byte order mark became part of the first package name.
- `Gemfile.lock` platform suffixes (`1.16.0-x86_64-linux`) were kept in the version, so those gems
  matched no advisory.
- `pom.xml`: exclusions and commented-out dependencies are no longer read as dependencies, and a
  self-closing property no longer hides the properties after it.
- SPDX 2.3 output could contain duplicate ids and relationships. SPDX 2.3 and 3.0.1 output could
  contain invalid license expressions; free-text licenses are now recorded in a comment.
- Corrupt, truncated, missing or unsupported container layers were ignored and could be reported
  as a clean scan. They now stop the scan with exit code 2.
- An OCI layout placed in a project no longer hides the lockfiles next to it.
- gzip layers made of several members, such as eStargz, are read completely.
- Large layers have more time to download, based on their size.
- Damaged lockfiles and package databases inside container images (truncated, merge conflict, Git LFS pointer, not valid text) are reported as not read and the scan exits with code 2. They were scanned as clean before.
- Lockfiles with a byte order mark and `npm-shrinkwrap.json` are read inside container images.
- Hard-linked lockfiles, package metadata and executables inside an image layer are no longer skipped.
- An OCI index that lists a build attestation before the image can be scanned.
- Unread inputs and warnings of an OCI layout are kept when the same directory also holds lockfiles.
- SARIF messages escape links and neutralize control characters in package names, versions and advisory summaries.
- A VEX statement on one CVE no longer suppresses a distribution advisory that covers several CVEs. All of them, or the advisory itself, must be covered; statements from several `--vex` files count together.
- Scanning an SPDX or CycloneDX file checks the package the document describes when it says nothing
  definite about its dependencies. Otherwise that package is the product: it is not looked up, and a warning
  names it. Both were silent before.
- Development, optional and peer dependencies in SPDX files, as `npm sbom` writes them, are read as
  dependencies.
- An older `not_affected` VEX statement no longer suppresses a finding that a newer statement reopens.
  The newest statement decides, across all `--vex` files. When the timestamps give no order,
  `affected` or `under_investigation` wins, with a warning.
- When a VEX file covers only some CVEs of an advisory, only the others decide whether the finding is
  exploited and which CVE it is listed under.
- A CVSS score from `--enrich nvd` or `euvd` that is higher than the severity the advisory states now
  raises it, so `--fail-on critical` or `high` no longer misses the finding.
- Damaged metadata of an installed npm or Python package in an image is reported as not read and the
  scan exits with code 2.
- An OCI layout that lists several platforms but holds only some of them is scanned, and the missing
  platforms are named.
- `--enrich nvd`, `euvd` and `epss` use the highest score among the CVEs of an advisory instead of the score of the first one. Findings with a CVE that has no known score carry `score_incomplete` in JSON, and `--fail-on critical|high` warns about them.
- Table and Markdown reports no longer call a scan clean when the CISA KEV catalog is outdated.
- `--enrich euvd` could take the record of another CVE whose number starts with the same digits, such as
  CVE-2024-12345 for CVE-2024-1234, with its score and its exploited status. A record stored by an older
  version is used until it is 24 hours old, and longer offline.
- Large or hostile lockfiles, among them `packages.lock.json`, `Cargo.lock`, `Gemfile.lock` and
  `composer.lock`, could take many minutes because the time grew with the square of the number of
  entries. `west.yml`, `sketch.yaml`, `platformio.ini` and Zephyr `module.yml` files that imply too many
  dependencies are reported as not read (exit code 2).
- `--save-check` prints a warning when the check is not stored because the scan is incomplete, also with `--quiet`.
- Exported VEX documents never contained a triage decision: `not_affected` findings were missing, and
  `affected` and `fixed` ones were written as `under_investigation`.
- OpenVEX and CSAF documents of a scan without findings, also in the evidence bundle, did not match
  their schemas.
- Links to scoped npm packages were broken.
- An SBOM written by Ward passed profile checks that its own scan had failed.
- Unknown dependencies were written as "no dependencies".
- A direct dependency that is also a transitive one was missing from the root.
- npm workspace members without a `name` and uv projects without a version were dropped.
- `uv.lock`: dependencies listed after one with an extra were dropped.
- `pnpm-lock.yaml` with several documents: the packages of a version 13 document were not checked and
  its section names appeared as npm packages. Unsupported lockfile versions are now reported as not read
  (exit code 2).
- License, author and repository of an installed or vendored npm, Python or Cargo package were also
  written on other locked versions of it.
- Converting an SPDX file added derived BSI properties that the source does not state.
- `ward sbom lint` accepted a blank product name or version.
- `--spec-version 1.7`, and a missing serial number, broke the signature that a scanned CycloneDX SBOM
  carries. The output now drops the signature when the version changes and adds no serial number.
- In a workspace scan, `-r` includes in requirements files are followed anywhere inside the scanned
  directory, as with `--no-workspace`. Includes outside the project's own folder were listed as skipped
  before, so such a scan can now report more findings.
- `--license-deny` respects parentheses: `GPL-3.0-only AND (MIT OR Apache-2.0)` is denied when
  `GPL-3.0-only` is on the list. It passed before.
- CycloneDX: a component with several licenses, one of them an expression, is written as one combined
  expression. The former output was invalid against the CycloneDX 1.6 schema.
- Go modules with an upper-case letter in their path, such as `github.com/Masterminds/goutils`, were reported
  without findings although OSV has advisories for them. They are now also looked up by name.
- Fixed releases are shown for all ecosystems whose OSV records state them, including PyPI, Maven, Packagist,
  scoped npm packages, Go and RustSec records whose range starts with a pre-release, and the packages of
  distributions. When the branch cannot be decided, all candidates are listed, or none.
- SBOM files with packages of Red Hat Enterprise Linux no longer get findings from advisories that are only for
  another major release.
- Ubuntu advisories without a CVSS score use the Ubuntu priority.
- **CVEs that only ENISA EUVD marks as exploited passed `--fail-on kev`.** Ward read a field that the service
  does not send. Run scans with `--enrich euvd` or `all` again; cached EUVD answers of older versions are
  dropped. `ward review` may list such findings as newly exploited once.
- EPSS scores from EUVD were 100 times too high, because EUVD states percent. Scores from `--enrich epss` were
  right.
- An answer in which EUVD reports too many requests is no longer taken for "no record".
- `--enrich all` could show a lower severity than `--enrich nvd`, because a score from EUVD kept Ward from
  asking NVD.
- EUVD records without a score were stored as CVSS 0.0 with severity NONE.
- NVD scores: the highest score of a CVSS version counts instead of the first one listed, CVSS v4.0 scores are
  read, and v4.0 scores from EUVD are no longer shown as v3.
- Without an API key most NVD lookups of a larger scan failed at the request limit.
- A KEV finding counted as overdue on the due date itself. It is overdue from the next day (UTC).
- A server that accepts a request but never answers no longer blocks a scan.
- `ward report` and `ward scan` exited with 0 or the gate's code when the table could not be written, for example
  on a full disk. They now exit with 2, like the other formats. A closed pipe still keeps the exit code.
- Deprecation messages in `pnpm-lock.yaml` with escapes that JSON does not know, such as `\xNN`, `\_`, `\e` or an
  escaped line break, were shown undecoded.
- Swift packages were never checked: OSV refused their PURL. It now contains the repository, e.g.
  `pkg:swift/github.com/vapor/vapor@4.84.1`.
- One package URL that OSV refuses (HTTP 400) no longer leaves the up to 99 other packages of the same
  request unverified. A warning names the refused one.
- Packages in `mix.lock` whose name on Hex differs from the application (`chatterbox` is `ts_chatterbox`) were
  looked up under the wrong name. A damaged `mix.lock` is reported as not read.
- `pom.xml`: the `<properties>` of a developer or plugin hid those of the project.
- The SBOM of a whole workspace no longer joins packages without a PURL from different ecosystems that have
  the same name and version.
- Packages of Wolfi and Chainguard images were taken for Alpine packages, so none of their advisories were
  found.
- A finding no longer shows the version of a Go commit as a fix when another advisory names a release.
- CycloneDX: license text that is not a valid SPDX expression, such as `LGPLv2+ and GPLv3+`, is written as a
  license name instead of an invalid `expression`.

### Security
- Control characters are removed from the deprecation messages of lockfiles before they are recorded.
- Control characters in package names, paths, licenses and advisory text are replaced in terminal output, so a scanned repository can no longer send escape codes or forge CI log commands. Markdown reports no longer pass on HTML or links from such values.
- `ward sbom verify` accepted a signed SBOM altered with duplicate JSON keys. Such documents are now rejected.
- `ward review` and `ward mcp` ignore files in the check history that Ward did not name or that are dated in the future, so a planted file cannot outrank every real check.
- Credentials in Composer source URLs and in URLs of package metadata were written to SBOMs. User names
  and passwords are now removed from every URL.
- Manifests and layers of remote images and OCI layouts are verified against their digests and
  sizes, and `docker save` layers against the image config.
- Image digests are validated, so an OCI layout can no longer make Ward read files outside it or
  devices such as `/dev/zero`.
- Image archives and layers are streamed within fixed limits instead of being loaded into memory.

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
