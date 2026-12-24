# Contributing

Contributions are welcome. For substantial changes, open an issue first to
discuss the proposed approach.

## Development setup

Install Rust using [rustup](https://rustup.rs/). The repository's
`rust-toolchain.toml` selects the stable toolchain and the required components.

## Adding a new language or lockfile parser

Each language/ecosystem has its own atomic module under
`crates/core/src/sbom/native/`:

1. Create `crates/core/src/sbom/native/<language>.rs` implementing
   `LockfileParser` (`ecosystem`, `matches`, `parse`).
2. Register the parser in `crates/core/src/sbom/native/mod.rs` and (if relevant
   for monorepos) in `crates/core/src/workspace/discover.rs`.
3. Add a focused unit test in `crates/core/tests/core_tests.rs`.

## Checks

Run these commands from the workspace root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CI also runs the tests on macOS and Windows and checks the code with the Rust version that
`Cargo.toml` declares. Actions in `.github/workflows` are pinned to a full commit SHA with the
version as a comment. A weekly job, which can also be started by hand, runs `scripts/test-live.sh`
against the live OSV and CISA KEV services. It needs `ward` on `PATH`, `jq` and network access.

## Adding a CLI flag or command

`ward scan` flags live in small groups in `crates/cli/src/cli.rs` (`ScopeArgs`, `OutputArgs`,
`SignArgs`, `MetadataArgs`, `EnrichmentArgs`, `PolicyArgs`), each with its own `--help` heading.
Add a flag to the group it belongs to rather than to `ScanArgs`, and reuse a group when another
command needs the same flags (`report` reuses `SignArgs`). New data sources belong in `--enrich`
as a value, not a new flag. Document the change in `readme.md` (CLI reference) and `changelog.md`.

## Validating generated documents

The CI `schemas` job exports the SBOM and VEX formats from a fixed scan result and validates them
against the official CycloneDX, SPDX 2.3, SPDX 3 (JSON schema and SHACL), CSAF and OpenVEX schemas.
It does the same for a scan without components or findings. To run it locally:

```sh
WARD_SCHEMA_EXPORT_DIR=/tmp/ward-export cargo test -p ward-core --test schema_export
python3 scripts/validate-schemas.py /tmp/ward-export
```

It needs `jsonschema`, `referencing`, `pyshacl` and `rdflib` (`pip install` them in a virtualenv).

Keep pull requests focused, describe user-visible changes, and add or update
tests when behavior changes. All contributions are distributed under the
project license, AGPL-3.0-or-later.
