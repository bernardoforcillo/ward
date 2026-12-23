//! What Ward writes into an SBOM must be what it knows: reading its own file back must give the
//! same compliance results as the scan, and nothing may be made up on the way.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use ward_core::models::{Completeness, SbomDocument, SbomEntity};
use ward_core::sbom::compliance::{Outcome, evaluate, run_check};
use ward_core::sbom::{
    Check, NativeSbomScanner, Profile, cyclonedx_to_spdx, parse_cyclonedx, parse_spdx,
    profile_reports, serialize_cyclonedx, serialize_spdx3,
};

fn tests_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")
}

fn scan(dir: &Path) -> SbomDocument {
    NativeSbomScanner::with_default_parsers()
        .scan_path(dir)
        .expect("scan")
}

/// Scan a project made of `files`.
fn scan_files(files: &[(&str, &str)]) -> SbomDocument {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, content) in files {
        fs::write(dir.path().join(name), content).expect("write");
    }
    scan(dir.path())
}

fn golden(case: &str) -> SbomDocument {
    scan(&tests_dir().join("golden").join(case))
}

fn reread_cdx(document: &SbomDocument) -> SbomDocument {
    parse_cyclonedx(serialize_cyclonedx(document).as_object().expect("object"))
}

fn bsi_fixture(name: &str) -> Value {
    let text = fs::read_to_string(tests_dir().join("fixtures/bsi").join(name)).expect("read");
    serde_json::from_str(&text).expect("json")
}

fn read_cdx(value: &Value) -> SbomDocument {
    parse_cyclonedx(value.as_object().expect("object"))
}

fn read_spdx(value: &Value) -> SbomDocument {
    parse_spdx(value.as_object().expect("object")).expect("spdx")
}

fn failures(document: &SbomDocument, profile: Profile) -> Vec<String> {
    profile_reports(document, &[profile])[0].failures.clone()
}

fn all_checks() -> Vec<Check> {
    let mut checks: Vec<Check> = Vec::new();
    for check in Profile::ALL.iter().flat_map(|p| p.checks()) {
        if !checks.contains(check) {
            checks.push(*check);
        }
    }
    checks
}

/// Every golden fixture, as scanned and with a known author, supplier and version.
fn golden_documents() -> Vec<(String, SbomDocument)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(tests_dir().join("golden")).expect("golden dir") {
        let path = entry.expect("entry").path();
        let document = scan(&path);
        assert!(!document.components.is_empty(), "{}", path.display());
        let mut described = document.clone();
        described.metadata.version = Some("1.2.3".into());
        described.metadata.author = Some(SbomEntity {
            name: "Acme".into(),
            email: Some("sbom@acme.example".into()),
            url: None,
        });
        described.metadata.supplier = Some(SbomEntity {
            name: "Acme".into(),
            email: None,
            url: Some("https://acme.example".into()),
        });
        out.push((path.display().to_string(), document));
        out.push((format!("{} with metadata", path.display()), described));
    }
    assert!(out.len() >= 32);
    out
}

#[test]
fn a_written_cyclonedx_file_has_the_results_of_the_scan() {
    for (name, live) in golden_documents() {
        let read = reread_cdx(&live);
        for check in all_checks() {
            assert_eq!(
                evaluate(check, &live),
                evaluate(check, &read),
                "{name}: {check:?}"
            );
        }
        assert_eq!(live.root_dependencies, read.root_dependencies, "{name}");
    }
}

#[test]
fn written_spdx_files_have_the_results_of_the_scan_where_the_format_allows() {
    // SPDX 3 has the lifecycle in the Build profile, which Ward does not write.
    let unsupported = [Check::DocumentLifecycle];
    // SPDX 2.3 has no word for a complete list, no BSI properties and no URL of a supplier.
    let unsupported_v2 = [
        Check::BsiProperties,
        Check::FormatVersion,
        Check::DependencyCompleteness,
        Check::ProductCreatorContact,
        Check::ComponentCreatorContact,
        Check::ComponentSupplierUrl,
    ];
    for (name, live) in golden_documents() {
        let v2 = parse_spdx(cyclonedx_to_spdx(&live).as_object().expect("object")).expect("2.3");
        let v3 = parse_spdx(serialize_spdx3(&live).as_object().expect("object")).expect("3.0.1");
        for check in all_checks() {
            if unsupported.contains(&check) {
                continue;
            }
            let expected = evaluate(check, &live);
            // The properties belong to the file, which SPDX 3 cannot describe without a name.
            let has_names = run_check(Check::ComponentFilename, &live).is_none();
            if check != Check::BsiProperties || has_names {
                assert_eq!(expected, evaluate(check, &v3), "{name}: SPDX 3 {check:?}");
            }
            if !unsupported_v2.contains(&check) {
                assert_eq!(expected, evaluate(check, &v2), "{name}: SPDX 2.3 {check:?}");
            }
        }
    }
}

#[test]
fn bsi_profile_tells_a_conformant_file_from_a_bad_one() {
    let load = |name: &str| read_cdx(&bsi_fixture(name));
    let good = &profile_reports(&load("good.cdx.json"), &[Profile::Bsi])[0];
    assert_eq!(good.failures, Vec::<String>::new());
    assert_eq!(
        (good.score(), good.total),
        (100, Profile::Bsi.checks().len())
    );

    let bad = load("bad.cdx.json");
    for check in [
        Check::ComponentLicense,
        Check::SpdxLicence,
        Check::ComponentCreatorContact,
        Check::ComponentSha512,
        Check::ComponentFilename,
        Check::BsiProperties,
        Check::DependencyCompleteness,
        Check::DocumentAuthorContact,
        Check::ProductCreatorContact,
        Check::FormatVersion,
    ] {
        assert!(run_check(check, &bad).is_some(), "{check:?} must fail");
    }
}

#[test]
fn top_level_check_needs_declared_dependencies() {
    let file = |dependencies: Value, compositions: Value| {
        let value = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1"}},
            "components": [{"bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}],
            "dependencies": dependencies, "compositions": compositions
        });
        evaluate(
            Check::TopLevelDependencies,
            &parse_cyclonedx(value.as_object().expect("object")),
        )
    };
    let stated = |aggregate: &str| json!([{"aggregate": aggregate, "dependencies": ["app"]}]);
    let edge = json!([{"ref": "app", "dependsOn": ["a"]}]);
    assert_eq!(file(edge.clone(), json!([])), Outcome::Passed);
    assert_eq!(file(edge.clone(), stated("complete")), Outcome::Passed);
    let none = json!([{"ref": "app", "dependsOn": []}]);
    assert_eq!(file(none, stated("complete")), Outcome::Passed);
    for (dependencies, compositions) in [
        (json!([]), json!([])),
        (json!([{"ref": "a", "dependsOn": []}]), json!([])),
        (json!([{"ref": "app", "dependsOn": ["gone"]}]), json!([])),
    ] {
        assert!(
            matches!(file(dependencies.clone(), compositions), Outcome::Failed(_)),
            "{dependencies}"
        );
    }
    for (dependencies, aggregate) in [
        (json!([]), "unknown"),
        (json!([]), "complete"),
        (edge, "incomplete"),
    ] {
        assert!(
            matches!(
                file(dependencies, stated(aggregate)),
                Outcome::NotEvaluated(_)
            ),
            "{aggregate}"
        );
    }

    let empty = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []});
    let empty = parse_cyclonedx(empty.as_object().expect("object"));
    for profile in [Profile::Cra, Profile::Ntia] {
        let report = &profile_reports(&empty, &[profile])[0];
        assert!(report.total < profile.checks().len(), "{profile:?}");
        assert!(!report.notes.is_empty(), "{profile:?}");
    }
}

#[test]
fn golden_lockfiles_state_what_they_prove_about_the_graph() {
    use Completeness::{Complete, Incomplete, Unknown};
    // Direct dependencies, how complete that list is, and how complete the edges of one component.
    let cases: [(&str, &[&str], Completeness, &str, Completeness); 9] = [
        (
            "pnpm-v9",
            &["pkg:npm/express@4.18.2"],
            Complete,
            "pkg:npm/express@4.18.2",
            Complete,
        ),
        (
            "go-mod",
            &[
                "pkg:golang/github.com/fork/gin@v1.9.2",
                "pkg:golang/github.com/stretchr/testify@v1.8.4",
            ],
            Complete,
            "pkg:golang/github.com/fork/gin@v1.9.2",
            Unknown,
        ),
        (
            "yarn-berry",
            &["pkg:npm/lodash@4.17.20", "pkg:npm/typescript@5.4.5"],
            Complete,
            "pkg:npm/lodash@4.17.20",
            Complete,
        ),
        // No package.json next to it: only what nothing depends on is proven to be direct.
        (
            "yarn-classic",
            &["pkg:npm/@babel/code-frame@7.12.13", "pkg:npm/accepts@1.3.8"],
            Incomplete,
            "pkg:npm/accepts@1.3.8",
            Incomplete,
        ),
        (
            "bun",
            &["pkg:npm/express@4.18.2", "pkg:npm/lodash@4.17.20"],
            Complete,
            "pkg:npm/debug@2.6.9",
            Complete,
        ),
        (
            "pubspec",
            &["pkg:pub/http@1.1.2"],
            Complete,
            "pkg:pub/http@1.1.2",
            Unknown,
        ),
        (
            "maven-pom",
            &[
                "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.3",
                "pkg:maven/junit/junit@4.13.2",
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
            ],
            Complete,
            "pkg:maven/junit/junit@4.13.2",
            Unknown,
        ),
        ("requirements", &[], Unknown, "", Unknown),
        ("npm-v1", &[], Unknown, "", Unknown),
    ];
    for (case, roots, root_completeness, component, completeness) in cases {
        let document = golden(case);
        let mut found = document.root_dependencies.clone();
        found.sort();
        assert_eq!(found, roots, "{case}");
        assert_eq!(
            document.root_completeness,
            Some(root_completeness),
            "{case}"
        );
        let stated = document.dependency_completeness.get(component).copied();
        assert_eq!(stated.unwrap_or_default(), completeness, "{case}");
    }
}

#[test]
fn unknown_dependencies_are_not_written_as_none() {
    let cdx = serialize_cyclonedx(&golden("requirements"));
    assert_eq!(cdx["dependencies"], json!([]));
    assert_eq!(cdx["compositions"][0]["aggregate"], "unknown");

    let cdx = serialize_cyclonedx(&golden("pnpm-v9"));
    let entry = |id: &str| {
        cdx["dependencies"]
            .as_array()
            .expect("array")
            .iter()
            .find(|d| d["ref"] == id)
            .cloned()
    };
    let leaf = entry("pkg:npm/accepts@1.3.8").expect("a known leaf");
    assert_eq!(leaf["dependsOn"], json!([]));
}

const NPM_LOCK: &str = r#"{
  "name": "demo", "version": "3.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "dependencies": {"express": "^4", "accepts": "^1", "@s/p": "^1"}},
    "node_modules/express": {"version": "4.0.0", "dependencies": {"accepts": "^2", "gone": "1"},
      "resolved": "https://registry.npmjs.org/express/-/express-4.0.0.tgz"},
    "node_modules/express/node_modules/accepts": {"version": "2.0.0",
      "resolved": "https://user:secret@npm.corp.example/accepts/-/accepts-2.0.0.tgz?token=secret"},
    "node_modules/accepts": {"version": "1.0.0",
      "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.0.0.tgz"},
    "packages/tool": {"version": "0.1.0", "dependencies": {"express": "^4"}},
    "node_modules/tool": {"resolved": "packages/tool", "link": true},
    "node_modules/@s/p": {"version": "1.0.0", "dependencies": {"accepts": "^1"},
      "resolved": "https://registry.npmjs.org/@s/p/-/p-1.0.0.tgz"}
  }
}"#;

#[test]
fn direct_dependencies_stay_direct_when_they_are_also_transitive() {
    let document = scan_files(&[("package-lock.json", NPM_LOCK)]);
    let mut roots = document.root_dependencies.clone();
    roots.sort();
    assert_eq!(
        roots,
        [
            "npm:tool@0.1.0",
            "pkg:npm/@s/p@1.0.0",
            "pkg:npm/accepts@1.0.0",
            "pkg:npm/express@4.0.0"
        ]
    );
    assert_eq!(document.root_completeness, Some(Completeness::Complete));
    assert_eq!(run_check(Check::TopLevelDependencies, &document), None);
    assert_eq!(document.metadata.version.as_deref(), Some("3.0.0"));
    let express = document
        .components
        .iter()
        .find(|c| c.name == "express")
        .expect("express");
    assert_eq!(express.dependencies, ["pkg:npm/accepts@2.0.0"]);
    // `gone` is not in the lockfile.
    assert_eq!(
        document.dependency_completeness["pkg:npm/express@4.0.0"],
        Completeness::Incomplete
    );
}

#[test]
fn references_name_the_archive_without_private_urls_or_credentials() {
    let document = scan_files(&[("package-lock.json", NPM_LOCK)]);
    let cdx = serialize_cyclonedx(&document);
    let references = |name: &str, version: &str| {
        cdx["components"]
            .as_array()
            .expect("components")
            .iter()
            .find(|c| c["name"] == name && c["version"] == version)
            .expect("component")["externalReferences"]
            .clone()
    };
    assert_eq!(
        references("@s/p", "1.0.0"),
        json!([
            {"type": "distribution", "url": "https://registry.npmjs.org/@s/p/-/p-1.0.0.tgz"},
            {"type": "website", "url": "https://www.npmjs.com/package/@s/p/v/1.0.0"}
        ])
    );
    assert_eq!(references("accepts", "2.0.0"), Value::Null);
    for text in [
        cdx.to_string(),
        cyclonedx_to_spdx(&document).to_string(),
        serialize_spdx3(&document).to_string(),
    ] {
        assert!(!text.contains("secret") && !text.contains("corp.example"));
        assert!(!text.contains("ward:download_url"));
    }
}

#[test]
fn unknown_metadata_is_left_out() {
    let document = scan_files(&[("requirements.txt", "a==1.0\n")]);
    let cdx = serialize_cyclonedx(&document);
    let metadata = &cdx["metadata"];
    for missing in ["authors", "supplier", "manufacturer"] {
        assert!(metadata.get(missing).is_none(), "{missing}");
    }
    assert!(metadata["component"].get("version").is_none());
    assert!(cdx["components"][0].get("supplier").is_none());
    assert_eq!(reread_cdx(&document).metadata.version, None);
}

#[test]
fn placeholders_of_older_versions_read_as_missing() {
    let old = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {
            "authors": [{"name": "Ward SBOM Generator"}],
            "supplier": {"name": "Ward SBOM Generator"},
            "tools": {"components": [{"type": "application", "name": "ward-native", "version": "0.3.3"}]},
            "component": {"type": "application", "bom-ref": "pkg:generic/app@0.0.0",
                          "name": "app", "version": "0.0.0"}
        },
        "components": [{
            "type": "library", "bom-ref": "pkg:npm/a@1.0.0", "name": "a", "version": "1.0.0",
            "purl": "pkg:npm/a@1.0.0", "supplier": {"name": "npm"},
            "properties": [{"name": "ward:supplier:source", "value": "registry-fallback"}]
        }],
        "dependencies": [{"ref": "pkg:generic/app@0.0.0", "dependsOn": ["pkg:npm/a@1.0.0"]}]
    });
    let document = parse_cyclonedx(old.as_object().expect("object"));
    assert_eq!(document.metadata.author, None);
    assert_eq!(document.metadata.supplier, None);
    assert_eq!(document.metadata.version, None);
    assert_eq!(document.components[0].supplier, None);
    assert!(matches!(
        evaluate(Check::TopLevelDependencies, &document),
        Outcome::NotEvaluated(_)
    ));

    // Another tool's 0.0.0 is what its author wrote.
    let mut other = old;
    other["metadata"]["tools"]["components"][0]["name"] = json!("syft");
    let document = parse_cyclonedx(other.as_object().expect("object"));
    assert_eq!(document.metadata.version.as_deref(), Some("0.0.0"));

    let spdx = json!({
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
        "creationInfo": {"creators": ["Tool: ward-0.3.3"]},
        "packages": [
            {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1", "supplier": "Organization: npm",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/a@1"}]}
        ]
    });
    let document = parse_spdx(spdx.as_object().expect("object")).expect("spdx");
    assert_eq!(document.components[0].supplier, None);
}

#[test]
fn documents_of_older_reports_still_load() {
    let document: SbomDocument = serde_json::from_value(json!({
        "components": [{"name": "a", "version": "1"}]
    }))
    .expect("loads");
    assert_eq!(document.root_completeness, None);
    assert!(matches!(
        evaluate(Check::TopLevelDependencies, &document),
        Outcome::NotEvaluated(_)
    ));
}

#[test]
fn edges_to_one_of_several_versions_are_not_guessed() {
    let package = |name: &str, version: &str, rest: &str| {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n{rest}\n"
        )
    };
    let lock = [
        package("a", "1", "dependencies = [\n  { name = \"n\", version = \"2\", source = { registry = \"x\" } },\n  { name = \"dotted.name\" },\n]\n"),
        package("b", "1", "dependencies = [{ name = \"n\" }]\n"),
        package("n", "1", ""),
        package("n", "2", ""),
        package("dotted-name", "1", ""),
    ]
    .concat();
    let document = scan_files(&[("uv.lock", &lock)]);
    let find = |name: &str| {
        document
            .components
            .iter()
            .find(|c| c.name == name)
            .expect(name)
    };
    assert_eq!(
        find("a").dependencies,
        ["pkg:pypi/n@2", "pkg:pypi/dotted-name@1"]
    );
    assert!(find("b").dependencies.is_empty());
    let stated = |id: &str| document.dependency_completeness[id];
    assert_eq!(stated("pkg:pypi/a@1"), Completeness::Complete);
    assert_eq!(stated("pkg:pypi/b@1"), Completeness::Incomplete);
}

#[test]
fn manifests_tell_the_direct_dependencies_of_other_lockfiles() {
    let yarn = "# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n  dependencies:\n    b \"^1\"\n\nb@^1:\n  version \"1.0.0\"\n";
    let poetry = "[[package]]\nname = \"a\"\nversion = \"1.0\"\n\n[package.dependencies]\nb = \"*\"\nextra = {version = \"*\", optional = true}\n\n[[package]]\nname = \"b\"\nversion = \"1.0\"\n";
    let uv = "[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\ndependencies = [\n    { name = \"a\" },\n]\n\n[package.dev-dependencies]\ndev = [\n    { name = \"b\" },\n]\n\n[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"b\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
    type Files<'a> = &'a [(&'a str, &'a str)];
    let cases: [(Files, &[&str]); 4] = [
        (
            &[
                ("yarn.lock", yarn),
                (
                    "package.json",
                    r#"{"name": "x", "dependencies": {"a": "^1"}, "devDependencies": {"b": "^1"}}"#,
                ),
            ],
            &["a", "b"],
        ),
        (
            &[
                ("poetry.lock", poetry),
                (
                    "pyproject.toml",
                    "[tool.poetry]\nname = \"x\"\n\n[tool.poetry.dependencies]\npython = \"^3.9\"\na = \"^1\"\n\n[tool.poetry.group.dev.dependencies]\nb = \"*\"\n",
                ),
            ],
            &["a", "b"],
        ),
        (
            &[
                ("poetry.lock", poetry),
                (
                    "pyproject.toml",
                    "[project]\nname = \"x\"\ndependencies = [\n  \"a[extra]>=1\", # note\n]\n",
                ),
            ],
            &["a"],
        ),
        (&[("uv.lock", uv)], &["a", "app", "b"]),
    ];
    for (files, expected) in cases {
        let document = scan_files(files);
        let mut names: Vec<&str> = document
            .components
            .iter()
            .filter(|c| {
                let id = c.bom_ref.as_deref().or(c.purl.as_deref());
                id.is_some_and(|id| document.root_dependencies.iter().any(|r| r == id))
                    || document
                        .root_dependencies
                        .iter()
                        .any(|r| *r == format!("{}@{}", c.name, c.version.as_deref().unwrap_or("")))
            })
            .map(|c| c.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names, expected,
            "{}: {:?}",
            files[0].0, document.root_dependencies
        );
        assert_eq!(
            document.root_completeness,
            Some(Completeness::Complete),
            "{}",
            files[0].0
        );
    }
}

#[test]
fn an_unsupported_pnpm_document_is_an_unread_input() {
    let first = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n  a@1.0.0: {}\n\nsnapshots:\n\n  a@1.0.0: {}\n\n---\n";
    let second = "{\n\t\"lockfileVersion\": \"99.0\",\n\t\"packages\": {\n\t\t\"lodash@4.17.20\": {},\n\t},\n}\n";
    let document = scan_files(&[("pnpm-lock.yaml", &format!("{first}{second}"))]);
    assert_eq!(document.components.len(), 1);
    assert_eq!(document.unread_inputs.len(), 1);
    assert!(document.unread_inputs[0].reason.contains("99.0"));
    assert_eq!(document.root_completeness, Some(Completeness::Incomplete));
}

#[test]
fn a_composition_does_not_replace_the_dependency_graph() {
    let refs = json!(["demo", "pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0"]);
    let good = bsi_fixture("good.cdx.json");
    let mut original = good.clone();
    original
        .as_object_mut()
        .expect("object")
        .remove("dependencies");
    let mut assemblies = original.clone();
    assemblies["compositions"] = json!([{"aggregate": "complete", "assemblies": refs}]);
    for file in [original, assemblies] {
        let document = read_cdx(&file);
        assert!(run_check(Check::TransitiveDependencies, &document).is_some());
        assert!(matches!(
            evaluate(Check::TopLevelDependencies, &document),
            Outcome::NotEvaluated(_)
        ));
        // The conversion must not turn it into a statement either.
        let spdx = serialize_spdx3(&document).to_string();
        assert!(!spdx.contains("Core/NoneElement"), "{spdx}");
    }

    // One package without dependencies says nothing about the other.
    let mut one_leaf = good.clone();
    one_leaf["dependencies"] = json!([
        {"ref": "demo", "dependsOn": ["pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0"]},
        {"ref": "pkg:npm/b@2.0.0", "dependsOn": []}
    ]);
    assert!(run_check(Check::TransitiveDependencies, &read_cdx(&one_leaf)).is_some());
    let mut leaves = one_leaf;
    let entry = json!({"ref": "pkg:npm/a@1.0.0"});
    leaves["dependencies"]
        .as_array_mut()
        .expect("list")
        .push(entry);
    let leaves = read_cdx(&leaves);
    assert_eq!(failures(&leaves, Profile::Bsi), Vec::<String>::new());
    let v2 = read_spdx(&cyclonedx_to_spdx(&leaves));
    assert_eq!(run_check(Check::TransitiveDependencies, &v2), None);
}

/// An SPDX 3 SBOM with exactly the fields of tables 8 to 10 of BSI TR-03183-2 v2.1.0.
fn tr_spdx3() -> Value {
    let mut graph = vec![
        json!({"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1",
            "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:acme"]}),
        json!({"type": "Organization", "spdxId": "urn:acme", "externalIdentifier": [
            {"type": "ExternalIdentifier", "externalIdentifierType": "other",
             "identifier": "https://acme.example"}]}),
        json!({"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:sbom"]}),
        json!({"type": "software_Sbom", "spdxId": "urn:sbom", "rootElement": ["urn:app"]}),
        json!({"type": "simplelicensing_LicenseExpression", "spdxId": "urn:mit",
            "simplelicensing_licenseExpression": "MIT"}),
    ];
    let none = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement";
    for (name, needs) in [("app", "urn:a"), ("a", "urn:b"), ("b", none)] {
        let id = format!("urn:{name}");
        let relation = |kind: &str, to: &str| {
            json!({"type": "Relationship", "from": id, "relationshipType": kind, "to": [to],
                "completeness": "complete"})
        };
        graph.extend([
            json!({"type": "software_Package", "spdxId": id, "name": name,
                "software_packageVersion": "1.0", "originatedBy": ["urn:acme"],
                "externalIdentifier": [{"type": "ExternalIdentifier",
                    "externalIdentifierType": "packageUrl",
                    "identifier": format!("pkg:npm/{name}@1.0")}]}),
            json!({"type": "software_File", "spdxId": format!("{id}-file"),
                "name": format!("{name}-1.0.tgz"),
                "software_additionalPurpose": ["archive", "container"],
                "verifiedUsing": [{"type": "Hash", "algorithm": "sha512",
                    "hashValue": "ab".repeat(64)}]}),
            relation("hasDistributionArtifact", &format!("{id}-file")),
            relation("hasConcludedLicense", "urn:mit"),
            relation("dependsOn", needs),
        ]);
    }
    json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph})
}

#[test]
fn an_spdx3_file_that_follows_the_bsi_mapping_passes() {
    let file = tr_spdx3();
    let document = read_spdx(&file);
    assert_eq!(document.metadata.name.as_deref(), Some("app"));
    let a = &document.components[0];
    assert_eq!(a.purl.as_deref(), Some("pkg:npm/a@1.0"));
    assert_eq!(a.properties["bsi:component:filename"], "a-1.0.tgz");
    assert_eq!(a.properties["bsi:component:executable"], "non-executable");
    let report = &profile_reports(&document, &[Profile::Bsi])[0];
    assert_eq!(report.failures, Vec::<String>::new());
    assert_eq!(report.total, Profile::Bsi.checks().len());
    assert_eq!(failures(&document, Profile::Cra), Vec::<String>::new());

    // The TR also accepts `contains`, and tools name the product with `describes`.
    let text = file.to_string().replace("dependsOn", "contains");
    let contains = read_spdx(&serde_json::from_str(&text).expect("json"));
    assert_eq!(failures(&contains, Profile::Bsi), Vec::<String>::new());
    let mut describes = file.clone();
    let graph = describes["@graph"].as_array_mut().expect("graph");
    graph[2]["rootElement"] = json!([]);
    graph.push(
        json!({"type": "Relationship", "relationshipType": "describes", "from": "urn:doc",
        "to": ["urn:app"]}),
    );
    assert_eq!(read_spdx(&describes).metadata.name.as_deref(), Some("app"));

    // Without `container` or `firmware`, nothing says that `executable` was left out on purpose.
    let text = file
        .to_string()
        .replace(r#"["archive","container"]"#, r#"["archive"]"#);
    let bare = read_spdx(&serde_json::from_str(&text).expect("json"));
    assert_eq!(
        bare.components[0].properties["bsi:component:archive"],
        "archive"
    );
    assert!(run_check(Check::BsiProperties, &bare).is_some());
}

#[test]
fn a_conformant_file_stays_conformant_as_spdx3() {
    let good = read_cdx(&bsi_fixture("good.cdx.json"));
    let converted = read_spdx(&serialize_spdx3(&good));
    assert_eq!(failures(&converted, Profile::Bsi), Vec::<String>::new());

    // Derived values stay marked, and unknown ones stay unknown.
    let scanned = golden("cargo-real");
    let spdx = read_spdx(&serialize_spdx3(&scanned));
    let inferred = |d: &SbomDocument| {
        let props = &d.components[0].properties;
        props.get("ward:bsi:inferred").cloned()
    };
    assert_eq!(inferred(&spdx), inferred(&reread_cdx(&scanned)));
    assert!(inferred(&spdx).is_some());
}

/// An image as Syft and Trivy write it: only `CONTAINS`, and no word about completeness.
fn image_spdx(relations: &[(&str, &str, &str)]) -> Value {
    let package = |id: &str| {
        json!({"SPDXID": id, "name": id, "versionInfo": "1",
            "supplier": "Organization: Debian (d@debian.example)", "externalRefs": [
                {"referenceType": "purl", "referenceLocator": format!("pkg:deb/debian/{id}@1")}]})
    };
    let mut relationships = vec![
        json!({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-image"}),
    ];
    relationships.extend(relations.iter().map(|(from, kind, to)| {
        json!({"spdxElementId": from, "relationshipType": kind, "relatedSpdxElement": to})
    }));
    json!({
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
        "documentNamespace": "https://example.com/image",
        "creationInfo": {"created": "2026-01-01T00:00:00Z",
            "creators": ["Tool: trivy", "Organization: Acme (a@acme.example)"]},
        "packages": [package("SPDXRef-image"), package("SPDXRef-a"), package("SPDXRef-b")],
        "files": [{"SPDXID": "SPDXRef-File-x", "fileName": "./x"}],
        "relationships": relationships
    })
}

#[test]
fn what_the_product_contains_counts_as_its_list() {
    let contains = [
        ("SPDXRef-image", "CONTAINS", "SPDXRef-a"),
        ("SPDXRef-b", "CONTAINED_BY", "SPDXRef-image"),
        ("SPDXRef-image", "CONTAINS", "SPDXRef-File-x"),
    ];
    let document = read_spdx(&image_spdx(&contains));
    assert_eq!(document.root_dependencies, ["SPDXRef-a", "SPDXRef-b"]);
    assert_eq!(document.root_completeness, None);
    for profile in [Profile::Cra, Profile::Ntia] {
        assert_eq!(failures(&document, profile), Vec::<String>::new());
    }
    // Stated dependencies win, an open end stays open, and files alone are no list.
    let mut both = contains.to_vec();
    both.push(("SPDXRef-image", "DEPENDS_ON", "SPDXRef-a"));
    assert_eq!(
        read_spdx(&image_spdx(&both)).root_dependencies,
        ["SPDXRef-a"]
    );
    let mut open = contains.to_vec();
    open.push(("SPDXRef-image", "CONTAINS", "NOASSERTION"));
    assert_eq!(
        read_spdx(&image_spdx(&open)).root_completeness,
        Some(Completeness::Incomplete)
    );
    let files = read_spdx(&image_spdx(&contains[2..]));
    assert!(run_check(Check::TopLevelDependencies, &files).is_some());

    let nested = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1",
            "components": [{"bom-ref": "a", "name": "a", "version": "1"}]}}
    });
    let nested = read_cdx(&nested);
    assert_eq!(nested.root_dependencies, ["a"]);
    assert_eq!(failures(&nested, Profile::Cra), Vec::<String>::new());
}

#[test]
fn converting_a_file_changes_no_result() {
    // The version of the format, and Ward as the tool that wrote the file.
    let differs = [Check::FormatVersion, Check::DocumentTool];
    let mut v3 = tr_spdx3();
    // Nothing is said about completeness, the file or any dependency of the product.
    v3["@graph"].as_array_mut().expect("graph").retain(|e| {
        e["relationshipType"] != "hasDistributionArtifact"
            && (e["relationshipType"] != "dependsOn" || e["from"] == "urn:a")
    });
    for element in v3["@graph"].as_array_mut().expect("graph") {
        element
            .as_object_mut()
            .expect("object")
            .remove("completeness");
    }
    let listed = [("SPDXRef-image", "CONTAINS", "SPDXRef-a")];
    for source in [image_spdx(&[]), image_spdx(&listed), v3] {
        let live = read_spdx(&source);
        assert_eq!(live.root_completeness, None);
        let written = serialize_cyclonedx(&live);
        assert_eq!(written["compositions"], json!([]));
        for converted in [read_cdx(&written), read_spdx(&serialize_spdx3(&live))] {
            for check in all_checks().iter().filter(|c| !differs.contains(c)) {
                let expected = evaluate(*check, &live);
                assert_eq!(expected, evaluate(*check, &converted), "{check:?}");
            }
        }
        let v2 = read_spdx(&cyclonedx_to_spdx(&live));
        let check = Check::TopLevelDependencies;
        assert_eq!(evaluate(check, &live), evaluate(check, &v2));
    }
}

#[test]
fn the_product_may_depend_on_services_and_files() {
    let mut file = bsi_fixture("good.cdx.json");
    file["services"] = json!([{"bom-ref": "gateway", "name": "gateway",
        "services": [{"bom-ref": "auth", "name": "auth"}]}]);
    file["dependencies"][0]["dependsOn"] = json!(["pkg:npm/a@1.0.0", "auth"]);
    let document = read_cdx(&file);
    assert_eq!(failures(&document, Profile::Cra), Vec::<String>::new());
    // SPDX output has no services, so its list is not complete.
    for converted in [cyclonedx_to_spdx(&document), serialize_spdx3(&document)] {
        assert_eq!(
            read_spdx(&converted).root_completeness,
            Some(Completeness::Incomplete)
        );
    }
    file["dependencies"][0]["dependsOn"] = json!(["pkg:npm/a@1.0.0", "gone"]);
    let dangling = read_cdx(&file);
    assert!(run_check(Check::TopLevelDependencies, &dangling).is_some());

    let document = read_spdx(&image_spdx(&[
        ("SPDXRef-image", "DEPENDS_ON", "SPDXRef-a"),
        ("SPDXRef-image", "DEPENDS_ON", "SPDXRef-File-x"),
    ]));
    assert_eq!(run_check(Check::TopLevelDependencies, &document), None);
    let converted = reread_cdx(&document);
    assert_eq!(converted.root_dependencies, ["SPDXRef-a"]);
    assert_eq!(converted.root_completeness, Some(Completeness::Incomplete));
}

#[test]
fn guessed_dependencies_in_older_spdx_files_are_not_facts() {
    let v2 = |supplier: Option<&str>| {
        let mut root = json!({"SPDXID": "SPDXRef-Root", "name": "app", "versionInfo": "1"});
        if let Some(supplier) = supplier {
            root["supplier"] = json!(supplier);
        }
        json!({
            "spdxVersion": "SPDX-2.3", "creationInfo": {"creators": ["Tool: ward-0.3.3"]},
            "packages": [root, {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1",
                "supplier": "Organization: PyPI"}],
            "relationships": [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                 "relatedSpdxElement": "SPDXRef-Root"},
                {"spdxElementId": "SPDXRef-Root", "relationshipType": "DEPENDS_ON",
                 "relatedSpdxElement": "SPDXRef-a"}]
        })
    };
    let v3 = |tool: &str| {
        json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "CreationInfo", "specVersion": "3.0.1", "createdUsing": ["urn:tool"]},
            {"type": "Tool", "spdxId": "urn:tool", "name": tool},
            {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": ["urn:app"]},
            {"type": "software_Package", "spdxId": "urn:app", "name": "app",
             "software_packageVersion": "1"},
            {"type": "software_Package", "spdxId": "urn:a", "name": "a"},
            {"type": "Relationship", "relationshipType": "dependsOn", "from": "urn:app",
             "to": ["urn:a"]}
        ]})
    };
    for old in [v2(None), v3("ward-0.3.3")] {
        assert!(matches!(
            evaluate(Check::TopLevelDependencies, &read_spdx(&old)),
            Outcome::NotEvaluated(_)
        ));
    }
    for other in [v2(Some("NOASSERTION")), v3("syft-1.0")] {
        assert_eq!(read_spdx(&other).root_completeness, None);
    }
}

#[test]
fn licenses_in_a_file_are_checked_as_they_stand() {
    let with = |license: &str| {
        let mut file = bsi_fixture("good.cdx.json");
        for component in file["components"].as_array_mut().expect("list") {
            component["licenses"] = json!([{"license": {"name": license}}]);
        }
        run_check(Check::SpdxLicence, &read_cdx(&file))
    };
    for valid in [
        "MIT OR Apache-2.0",
        "DocumentRef-x:LicenseRef-y",
        "MIT AND (DocumentRef-x.1:LicenseRef-y OR LicenseRef-z)",
    ] {
        assert_eq!(with(valid), None, "{valid}");
    }
    for invalid in [
        "MIT/Apache-2.0",
        "DocumentRef-x:MIT",
        "DocumentRef-:LicenseRef-y",
        "DocumentRef-x",
    ] {
        assert!(with(invalid).is_some(), "{invalid}");
    }
    // Ward writes this one as an expression.
    let mut scanned = golden("cargo-real");
    scanned.components[0].licenses = vec!["MIT/Apache-2.0".into()];
    assert_eq!(run_check(Check::SpdxLicence, &scanned), None);
    assert_eq!(run_check(Check::SpdxLicence, &reread_cdx(&scanned)), None);
}

#[test]
fn blank_values_are_missing() {
    for field in ["name", "version"] {
        let mut file = bsi_fixture("good.cdx.json");
        file["metadata"]["component"][field] = json!(" ");
        let document = read_cdx(&file);
        for profile in [Profile::Cra, Profile::Bsi, Profile::Acn] {
            assert!(
                failures(&document, profile)
                    .iter()
                    .any(|f| f.contains("product name or version")),
                "{field}"
            );
        }
    }
    let text = tr_spdx3().to_string();
    let text = text.replace("https://acme.example", " ");
    let agent = read_spdx(&serde_json::from_str(&text).expect("json"));
    assert_eq!(agent.metadata.author, None);
}

#[test]
fn the_files_in_a_package_are_no_list_of_its_dependencies() {
    let file = |of: &str| format!("urn:{of}-file");
    let relation = |from: &str, kind: &str, to: String| {
        json!({"type": "Relationship", "from": format!("urn:{from}"), "relationshipType": kind,
            "to": [to], "completeness": "complete"})
    };
    let with = |relations: Vec<Value>| {
        let mut sbom = tr_spdx3();
        let graph = sbom["@graph"].as_array_mut().expect("graph");
        graph.retain(|e| e["relationshipType"] != "dependsOn");
        graph.extend(relations);
        read_spdx(&sbom)
    };
    let contains_file = |name| relation(name, "contains", file(name));

    let files = with(["app", "a", "b"].map(contains_file).to_vec());
    assert_eq!(files.root_completeness, None);
    for profile in [Profile::Cra, Profile::Ntia, Profile::Bsi, Profile::CertIn] {
        assert_ne!(failures(&files, profile), Vec::<String>::new());
    }
    // Knowing the dependencies of the product says nothing about those of the packages.
    let top = with(vec![
        relation("app", "dependsOn", "urn:a".into()),
        contains_file("a"),
        contains_file("b"),
    ]);
    assert_eq!(failures(&top, Profile::Cra), Vec::<String>::new());
    assert!(run_check(Check::TransitiveDependencies, &top).is_some());
    assert!(run_check(Check::DependencyCompleteness, &top).is_some());
    // A file next to a package does not take the list away.
    let mut both = tr_spdx3();
    for relation in both["@graph"].as_array_mut().expect("graph") {
        if relation["relationshipType"] == "dependsOn" && relation["from"] != "urn:b" {
            relation["relationshipType"] = json!("contains");
            let own = json!(format!("{}-file", relation["from"].as_str().expect("id")));
            relation["to"].as_array_mut().expect("list").push(own);
        }
    }
    assert_eq!(
        failures(&read_spdx(&both), Profile::Bsi),
        Vec::<String>::new()
    );

    // The same for a dependency on nothing but a file.
    let root = read_spdx(&image_spdx(&[(
        "SPDXRef-image",
        "DEPENDS_ON",
        "SPDXRef-File-x",
    )]));
    assert!(run_check(Check::TopLevelDependencies, &root).is_some());
    let package = read_spdx(&image_spdx(&[(
        "SPDXRef-a",
        "DEPENDS_ON",
        "SPDXRef-File-x",
    )]));
    assert!(run_check(Check::TransitiveDependencies, &package).is_some());
}

#[test]
fn every_file_in_spdx3_output_has_a_name() {
    let mut without_name = 0;
    for (name, document) in golden_documents() {
        let spdx = serialize_spdx3(&document);
        let files = spdx["@graph"].as_array().expect("graph").iter();
        let files: Vec<&Value> = files.filter(|e| e["type"] == "software_File").collect();
        assert!(files.iter().all(|f| f["name"].is_string()), "{name}");
        without_name += document.components.len() - files.len();
    }
    assert!(without_name > 0);
}

#[test]
fn a_missing_dependency_of_the_product_stays_visible_after_a_conversion() {
    let mut file = bsi_fixture("good.cdx.json");
    file.as_object_mut().expect("object").remove("compositions");
    for needs in [json!(["zzz"]), json!(["pkg:npm/a@1.0.0", "zzz"])] {
        file["dependencies"][0]["dependsOn"] = needs;
        let source = read_cdx(&file);
        for written in [cyclonedx_to_spdx(&source), serialize_spdx3(&source)] {
            let converted = read_spdx(&written);
            assert_eq!(converted.root_completeness, None);
            for profile in [Profile::Cra, Profile::Ntia] {
                let failed = failures(&source, profile);
                assert!(failed.iter().any(|f| f.contains("not in the SBOM")));
                assert_eq!(failures(&converted, profile), failed);
            }
        }
    }
    // Nor does a missing dependency of a package become a statement.
    file["dependencies"] = json!([
        {"ref": "demo", "dependsOn": ["pkg:npm/a@1.0.0"]},
        {"ref": "pkg:npm/a@1.0.0", "dependsOn": ["zzz"]}
    ]);
    let source = read_cdx(&file);
    for written in [cyclonedx_to_spdx(&source), serialize_spdx3(&source)] {
        let converted = read_spdx(&written);
        for check in [Check::TransitiveDependencies, Check::DependencyCompleteness] {
            let failed = run_check(check, &source);
            assert!(failed.is_some());
            assert_eq!(run_check(check, &converted), failed);
        }
    }
}

#[test]
fn lockfile_of_a_uv_script_is_read_without_the_project_next_to_it() {
    // Shortened from `scripts/create-python-mirror.py.lock` of astral-sh/uv.
    let lock = r#"version = 1
requires-python = ">=3.12"

[manifest]
requirements = [
    { name = "httpx", specifier = "~=0.27" },
]

[[package]]
name = "httpx"
version = "0.27.2"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "idna" },
]

[[package]]
name = "idna"
version = "3.10"
source = { registry = "https://pypi.org/simple" }
"#;
    let project = "[project]\nname = \"x\"\ndependencies = [\"idna\"]\n";
    let document = scan_files(&[
        ("mirror.py.lock", lock),
        ("pyproject.toml", project),
        // A tool that locks a file while it uses it.
        ("busy.py.lock", "4711"),
    ]);
    let purls = document.components.iter().filter_map(|c| c.purl.as_deref());
    let purls: Vec<_> = purls.collect();
    assert_eq!(purls, ["pkg:pypi/httpx@0.27.2", "pkg:pypi/idna@3.10"]);
    assert_eq!(document.root_dependencies, ["pkg:pypi/httpx@0.27.2"]);
    assert!(document.unread_inputs.is_empty());
}
