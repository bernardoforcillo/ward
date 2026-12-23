# Local scanner comparison

This page has two separate runs with different builds and inputs, so their times cannot be compared with
each other. The [27-sample benchmark](#27-sample-benchmark) is the later one, with the cache and SQLite
changes, and the source of the numbers in the main readme. The first table below comes from a build before
these changes.

These measurements describe two small inputs on one Linux x86_64 machine.
Each pipeline generated CycloneDX and checked vulnerabilities. Times are medians
of five runs after a warm-up, excluding initial database downloads. They exclude
GitHub runner setup, Docker pulls, SARIF upload and PR comments.

| Pipeline | Cargo workspace | npm fixture | Cargo PURLs | npm PURLs |
|---|---:|---:|---:|---:|
| Ward (local build based on 0.3.3) | 287.4 ms | 27.9 ms | 218 | 4 |
| Trivy 0.77.0 | 85.0 ms | 73.5 ms | 218 | 4 |
| Syft 1.58.0 → Grype 0.124.0 | 3701.6 ms | 3522.9 ms | 216 | 4 |

All three reported zero matches for the Rust sample and the same four CVEs for
the npm sample after resolving GHSA aliases. These results cannot establish
overall detection accuracy. Trivy was fastest on this Cargo workspace and Ward
was fastest on the four-package npm fixture.

- All three inventories shared 216 distinct Rust PURLs after decoding percent
  escapes. Ward and Trivy also included the two local crates.
- The npm inventories shared three PURLs. Ward and Trivy included the scoped
  development dependency. Syft included the project root instead.
- Ward used cached OSV responses. Trivy and Grype used their own local databases.
  The tools have different refresh and startup costs. The Grype timings include
  Syft, process startup and normal database checks.

## Reproduce

From the repository root, with the three pipelines installed on PATH, use a
temporary copy of the manifests so no fixtures or build outputs enter the Rust scan.
The measured inputs came from revision `e3ae54b`. Results change with advisory
data, tool versions, CPU allocation, caching and network availability.

```sh
sample=$(mktemp -d)
mkdir -p "$sample/rust/crates/cli" "$sample/rust/crates/core" "$sample/npm"
cp Cargo.toml Cargo.lock "$sample/rust/"
cp crates/cli/Cargo.toml "$sample/rust/crates/cli/"
cp crates/core/Cargo.toml "$sample/rust/crates/core/"
cp crates/core/tests/golden/npm-v3/package-lock.json "$sample/npm/"
for tool in ward syft-grype trivy; do
  for source in rust npm; do
    cargo run --release --locked --manifest-path benchmarks/Cargo.toml -- "$sample/$source" --tools "$tool" --runs 5
  done
done
```

## 27-sample benchmark

The expanded run used 25 public projects and two Docker archives (Alpine and
BusyBox). The project inputs were Cargo.lock, go.mod plus go.sum, package-lock.json,
uv.lock and pom.xml. Every pipeline emitted CycloneDX and checked vulnerabilities.
Ward was built locally from a commit before 0.4.0 that already had its cache and SQLite changes.

Each sample ran four times per pipeline, starting new processes in a fixed order.
The warm value is the median of the last three runs. Peak RSS is the largest
value observed for that sample. For Syft and Grype it is the larger of the two
sequential processes. The README reports the median of those per-sample values.
Ward began with an empty advisory cache per sample. Trivy and Grype had their
databases installed before timing. Trivy ran with external resolution disabled
and included development dependencies in its filesystem scans.

The independent package reference covers 19 samples with explicit versions.
It counts 6,160 package-version entries across Cargo registry dependencies,
uv registry dependencies, npm versioned node_modules entries and Go require
directives. Ward matched 6,160 and Trivy matched 6,149. Java and container
samples lacked a complete reference inventory and were excluded from this
coverage calculation. Package coverage and CVE detection are distinct measures.

Generated reports are stored locally under `benchmarks/reports/<UTC timestamp>/` and excluded from Git.
