//! What lockfiles state about the use of a package: for the product, for development or for tests.

use std::collections::BTreeMap;
use std::fs;

use serde_json::{Value, json};
use ward_core::models::{Component, DependencyScope, OutputFormat, ScanResult, VulnMatch};
use ward_core::providers::{NativeSbomProvider, SbomProvider};
use ward_core::report::format_payload;
use ward_core::sbom::NativeSbomScanner;

/// The scope of every package of a project with `files`, by name; `-` when it is not stated.
fn scopes(files: &[(&str, &str)]) -> BTreeMap<String, &'static str> {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, content) in files {
        fs::write(dir.path().join(name), content).expect("write");
    }
    let scanner = NativeSbomScanner::with_default_parsers();
    let document = scanner.scan_path(dir.path()).expect("scan");
    let scope = |c: &Component| c.dependency_scope().map_or("-", DependencyScope::as_str);
    let components = document.components.iter();
    components.map(|c| (c.name.clone(), scope(c))).collect()
}

#[track_caller]
fn assert_scopes(files: &[(&str, &str)], expected: &[(&str, &str)]) {
    let expected: BTreeMap<String, &str> = expected
        .iter()
        .map(|(name, scope)| (name.to_string(), *scope))
        .collect();
    assert_eq!(scopes(files), expected);
}

#[test]
fn npm_marks_what_only_development_needs() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"app": "1"}, "devDependencies": {"tool": "1"}},
        "node_modules/app": {"version": "1.0.0"},
        "node_modules/tool": {"version": "1.0.0", "dev": true, "dependencies": {"both": "1"}},
        "node_modules/both": {"version": "1.0.0", "devOptional": true},
        "node_modules/twice": {"version": "1.0.0", "dev": true},
        "node_modules/app/node_modules/twice": {"version": "1.0.0"},
        "node_modules/left": {"version": "1.0.0", "extraneous": true},
        "packages/ui": {"version": "1.0.0"}
    }}"#;
    assert_scopes(
        &[("package-lock.json", lock)],
        &[
            ("app", "runtime"),
            ("tool", "development"),
            ("both", "runtime"),
            ("twice", "runtime"),
            ("left", "-"),
            ("ui", "-"),
        ],
    );
    let v1 = r#"{"lockfileVersion": 1, "dependencies": {
        "app": {"version": "1.0.0"},
        "tool": {"version": "1.0.0", "dev": true, "dependencies": {
            "inner": {"version": "1.0.0", "dev": true}}}
    }}"#;
    assert_scopes(
        &[("package-lock.json", v1)],
        &[
            ("app", "runtime"),
            ("inner", "development"),
            ("tool", "development"),
        ],
    );
}

#[test]
fn a_file_that_does_not_say_it_makes_the_use_unknown() {
    let npm = r#"{"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/a": {"version": "1.0.0", "dev": true},
        "node_modules/b": {"version": "1.0.0"}}}"#;
    let yarn = "# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n\nb@^1:\n  version \"1.0.0\"\n\n\
        c@^1:\n  version \"1.0.0\"\n";
    assert_scopes(
        &[
            ("package-lock.json", npm),
            ("yarn.lock", yarn),
            ("package.json", r#"{"devDependencies": {"c": "^1"}}"#),
        ],
        &[("a", "-"), ("b", "runtime"), ("c", "-")],
    );
}

#[test]
fn what_a_runtime_package_needs_in_any_file_is_runtime() {
    // A lockfile that contradicts itself: the edge counts, not the mark.
    let npm = r#"{"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
        "node_modules/b": {"version": "1.0.0", "dev": true}}}"#;
    assert_scopes(
        &[("package-lock.json", npm)],
        &[("a", "runtime"), ("b", "runtime")],
    );
}

#[test]
fn pnpm_states_it_or_shows_it_by_its_importers() {
    let v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.0:\n    dev: false\n\n  \
        /b@1.0.0:\n    dev: true\n\n  /c@1.0.0:\n    engines: {node: '>=4'}\n";
    assert_scopes(
        &[("pnpm-lock.yaml", v6)],
        &[("a", "runtime"), ("b", "development"), ("c", "-")],
    );

    let v9 = |orphan: &str, shared: &str| {
        format!(
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      app:\n        \
             specifier: ^1\n        version: 1.0.0\n    devDependencies:\n      tool:\n        \
             specifier: ^1\n        version: 1.0.0\n\npackages:\n\n  app@1.0.0: {{}}\n\n  \
             tool@1.0.0: {{}}\n\n  shared@1.0.0: {{}}\n\n  deep@1.0.0: {{}}\n{orphan}\n\
             snapshots:\n\n  app@1.0.0:\n    dependencies:\n      shared: {shared}\n\n  \
             tool@1.0.0:\n    dependencies:\n      shared: 1.0.0\n      deep: 1.0.0\n\n  \
             shared@1.0.0: {{}}\n\n  deep@1.0.0: {{}}\n"
        )
    };
    assert_scopes(
        &[("pnpm-lock.yaml", &v9("", "1.0.0"))],
        &[
            ("app", "runtime"),
            ("tool", "development"),
            ("shared", "runtime"),
            ("deep", "development"),
        ],
    );
    // Nothing leads to `orphan`, and what `app` needs could be any package.
    assert_scopes(
        &[("pnpm-lock.yaml", &v9("\n  orphan@1.0.0: {}\n", "2.0.0"))],
        &[
            ("app", "runtime"),
            ("tool", "-"),
            ("shared", "-"),
            ("deep", "-"),
            ("orphan", "-"),
        ],
    );
    let v13 = r#"{"lockfileVersion": "13.0",
        "projects": {".": {"dependencies": {"app": "1.0.0"}, "devDependencies": {"tool": "1.0.0"}}},
        "packages": {"app@1.0.0": {}, "tool@1.0.0": {"dependencies": {"deep": "1.0.0"}},
            "deep@1.0.0": {}}}"#;
    assert_scopes(
        &[("pnpm-lock.yaml", v13)],
        &[
            ("app", "runtime"),
            ("tool", "development"),
            ("deep", "development"),
        ],
    );
}

#[test]
fn python_tools_name_their_groups() {
    let package = |name: &str, line: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0\"\n{line}\n\n")
    };
    let poetry = [
        package("a", "groups = [\"main\", \"dev\"]"),
        package("b", "groups = [\"dev\", \"docs\"]"),
        package("c", "category = \"dev\""),
        package("d", "category = \"main\""),
        package("e", "optional = false"),
        // An extra of the package, not a group of the project.
        package("f", "\n[package.extras]\ngroups = [\"dev\"]"),
    ];
    assert_scopes(
        &[("poetry.lock", &poetry.concat())],
        &[
            ("a", "runtime"),
            ("b", "development"),
            ("c", "development"),
            ("d", "runtime"),
            ("e", "-"),
            ("f", "-"),
        ],
    );

    let uv = |dependency: &str| {
        [
            "version = 1\n\n[[package]]\nname = \"me\"\nversion = \"0.1\"\nsource = { editable = \".\" }\n".to_string(),
            format!("dependencies = [\n    {{ name = \"{dependency}\" }},\n]\n\n"),
            "[package.optional-dependencies]\nx = [\n    { name = \"extra\" },\n]\n\n".to_string(),
            "[package.dev-dependencies]\ndev = [\n    { name = \"pytest\" },\n]\n\n".to_string(),
            package("app", "dependencies = [\n    { name = \"shared\" },\n]"),
            package("extra", ""),
            package("pytest", "dependencies = [\n    { name = \"shared\" },\n    { name = \"pluggy\" },\n]"),
            package("shared", ""),
            package("pluggy", ""),
            package("group-of-the-workspace", ""),
        ]
        .concat()
    };
    assert_scopes(
        &[("uv.lock", &uv("app"))],
        &[
            ("me", "-"),
            ("app", "runtime"),
            ("extra", "runtime"),
            ("pytest", "development"),
            ("shared", "runtime"),
            ("pluggy", "development"),
            ("group-of-the-workspace", "-"),
        ],
    );
    assert!(
        scopes(&[("uv.lock", &uv("gone"))])
            .values()
            .all(|s| *s == "-")
    );

    let pipfile = r#"{"_meta": {}, "default": {"a": {"version": "==1"}, "b": {"version": "==1"}},
        "develop": {"b": {"version": "==1"}, "c": {"version": "==1"}},
        "deploy": {"d": {"version": "==1"}}}"#;
    assert_scopes(
        &[("Pipfile.lock", pipfile)],
        &[
            ("a", "runtime"),
            ("b", "runtime"),
            ("c", "development"),
            ("d", "-"),
        ],
    );

    let pdm = format!(
        "[metadata]\nlock_version = \"4.5.0\"\n\n{}{}{}{}{}",
        package("a", "groups = [\"default\", \"test\"]"),
        package("b", "groups = [\"test\"]"),
        package("c", "groups = [\"web\", \"test\"]"),
        package("d", "groups = [\"lint\"]"),
        package("e", "summary = \"\""),
    );
    let project = "[project]\nname = \"me\"\ndependencies = [\"a\"]\n\n[project.optional-dependencies]\n\
        web = [\"c\"]\n\n[dependency-groups]\ntest = [\"b\"]\n\n[tool.pdm.dev-dependencies]\nlint = [\"d\"]\n";
    assert_scopes(
        &[("pdm.lock", &pdm), ("pyproject.toml", project)],
        &[
            ("a", "runtime"),
            ("b", "test"),
            ("c", "runtime"),
            ("d", "development"),
            ("e", "-"),
        ],
    );
    // Without the manifest, a group can be an extra of the product.
    assert_eq!(scopes(&[("pdm.lock", &pdm)])["b"], "-");
}

#[test]
fn a_python_group_is_for_development_only_when_its_name_says_so() {
    let package = |name: &str, line: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0\"\n{line}\n\n")
    };
    // Such a group can be deployed: `poetry install --with prod`.
    let poetry = [
        package("a", "groups = [\"prod\"]"),
        package("b", "groups = [\"dev\", \"prod\"]"),
        package("c", "groups = [\"main\", \"prod\"]"),
        package("d", "groups = [\"Tests\"]"),
        package("e", "groups = [\"test\", \"lint\"]"),
        package("f", "category = \"other\""),
    ];
    let expected = [
        ("a", "-"),
        ("b", "-"),
        ("c", "runtime"),
        ("d", "test"),
        ("e", "development"),
    ];
    assert_scopes(
        &[("poetry.lock", &poetry.concat())],
        &[&expected[..], &[("f", "-")]].concat(),
    );

    let groups = |name: &str| format!("groups = [{name}]");
    let pdm = format!(
        "[metadata]\nlock_version = \"4.5.0\"\n\n{}{}{}{}{}",
        package("a", &groups("\"prod\"")),
        package("b", &groups("\"dev\", \"prod\"")),
        package("c", &groups("\"default\", \"prod\"")),
        package("d", &groups("\"tests\"")),
        package("e", &groups("\"tests\", \"lint\"")),
    );
    let project = "[project]\nname = \"me\"\n\n[dependency-groups]\nprod = [\"a\"]\n\
        dev = [\"b\"]\ntests = [\"d\"]\nlint = [\"e\"]\n";
    assert_scopes(
        &[("pdm.lock", &pdm), ("pyproject.toml", project)],
        &expected,
    );

    // The groups of a uv project, and those of a workspace root that is no project.
    let uv = |manifest: &str| {
        [
            format!("version = 1\n\n[manifest]\nmembers = [\"me\"]\nconstraints = [{{ name = \"d\" }}]\n{manifest}\n"),
            "[[package]]\nname = \"me\"\nversion = \"0.1\"\nsource = { editable = \".\" }\n\
             dependencies = [{ name = \"c\" }]\n\n[package.dev-dependencies]\n\
             dev = [\n    { name = \"b\" },\n    { name = \"d\" },\n]\n\
             prod = [\n    { name = \"a\" },\n    { name = \"b\" },\n    { name = \"c\" },\n]\n\
             test = [{ name = \"e\" }]\n\n"
                .to_string(),
            package("a", ""),
            package("b", ""),
            package("c", ""),
            package("d", ""),
            package("e", "dependencies = [\n    { name = \"f\" },\n]"),
            package("f", ""),
        ]
        .concat()
    };
    let with = |d: &'static str| {
        [
            ("me", "-"),
            ("a", "-"),
            ("b", "-"),
            ("c", "runtime"),
            ("d", d),
            ("e", "test"),
            ("f", "test"),
        ]
    };
    assert_scopes(&[("uv.lock", &uv(""))], &with("development"));
    for manifest in [
        "\n[manifest.dependency-groups]\nprod = [{ name = \"d\", specifier = \"==1.0\" }]\n",
        "\n[manifest.dependency-groups]\ndev = [{ name = \"e\" }]\nprod = [\n    { name = \"d\" },\n]\n",
        "requirements = [{ name = \"d\" }]\n",
    ] {
        let found = scopes(&[("uv.lock", &uv(manifest))]);
        assert_eq!(found["d"], "-", "{manifest}");
        assert_eq!(found["c"], "runtime", "{manifest}");
    }
    let of_root = uv("\n[manifest.dependency-groups]\ndev = [{ name = \"d\" }]\n");
    assert_scopes(&[("uv.lock", &of_root)], &with("development"));
}

#[test]
fn composer_pubspec_and_bundler() {
    let composer = r#"{"packages": [{"name": "a/a", "version": "1.0"}],
        "packages-dev": [{"name": "b/b", "version": "1.0"}]}"#;
    assert_scopes(
        &[("composer.lock", composer)],
        &[("a/a", "runtime"), ("b/b", "development")],
    );
    // Whether something else needs a `direct dev` package is not in the file.
    let pubspec = "packages:\n  a:\n    dependency: \"direct main\"\n    source: hosted\n    \
        version: \"1.0.0\"\n  b:\n    dependency: \"direct dev\"\n    source: hosted\n    \
        version: \"1.0.0\"\n  c:\n    dependency: transitive\n    source: hosted\n    \
        version: \"1.0.0\"\n";
    assert_scopes(
        &[("pubspec.lock", pubspec)],
        &[("a", "runtime"), ("b", "-"), ("c", "-")],
    );
    let gemfile = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rspec (3.0.0)\n\n\
        DEPENDENCIES\n  rspec\n";
    assert_scopes(&[("Gemfile.lock", gemfile)], &[("rspec", "-")]);
}

#[test]
fn a_test_scope_that_a_maven_bom_manages_says_nothing_about_the_modules() {
    let dependency = |scope: &str| {
        format!(
            "<dependency><groupId>g</groupId><artifactId>shared</artifactId>\
             <version>1.0</version>{scope}</dependency>"
        )
    };
    let bom = format!(
        "<project><groupId>x</groupId><artifactId>bom</artifactId><version>1</version>\
         <packaging>pom</packaging><dependencyManagement><dependencies>{}</dependencies>\
         </dependencyManagement></project>",
        dependency("<scope>test</scope>")
    );
    let app = format!(
        "<project><groupId>x</groupId><artifactId>app</artifactId><version>1</version>\
         <dependencies>{}</dependencies></project>",
        dependency("<scope>compile</scope>")
    );
    assert_scopes(&[("pom.xml", &bom)], &[("g:shared", "-")]);
    assert_scopes(&[("pom.xml", &app)], &[("g:shared", "runtime")]);
}

#[test]
fn maven_and_gradle() {
    let dependency = |name: &str, scope: &str| {
        let scope = match scope {
            "" => String::new(),
            scope => format!("<scope>{scope}</scope>"),
        };
        format!(
            "<dependency><groupId>g</groupId><artifactId>{name}</artifactId>\
             <version>1.0</version>{scope}</dependency>"
        )
    };
    let pom = format!(
        "<project><groupId>x</groupId><artifactId>y</artifactId><version>1</version>\
         <dependencyManagement><dependencies>{}{}{}{}</dependencies></dependencyManagement>\
         <dependencies>{}{}{}{}{}</dependencies><build><plugins><plugin><dependencies>{}\
         </dependencies></plugin></plugins></build></project>",
        dependency("junit", ""),
        dependency("log", "test"),
        dependency("only-managed", ""),
        dependency("managed-for-tests", "test"),
        dependency("junit", "test"),
        dependency("log", "compile"),
        dependency("servlet", "provided"),
        dependency("default", ""),
        dependency("own", "${scope}"),
        dependency("plugin", ""),
    );
    assert_scopes(
        &[("pom.xml", &pom)],
        &[
            ("g:junit", "test"),
            ("g:log", "runtime"),
            ("g:only-managed", "-"),
            // A module elsewhere can use it at another scope.
            ("g:managed-for-tests", "-"),
            ("g:servlet", "-"),
            ("g:default", "-"),
            ("g:own", "-"),
            ("g:plugin", "development"),
        ],
    );
    let gradle = "g:app:1=compileClasspath,runtimeClasspath,testRuntimeClasspath\n\
        g:junit:1=testCompileClasspath,testRuntimeClasspath\n\
        g:android:1=debugUnitTestRuntimeClasspath\n\
        g:release:1=freeReleaseRuntimeClasspath\n\
        g:processor:1=annotationProcessor,testAnnotationProcessor\n\
        g:checkstyle:1=checkstyle\n\
        g:provided:1=compileClasspath,testRuntimeClasspath\n\
        g:own:1=integrationTestRuntimeClasspath\n\
        g:odd:1=\u{e9}untimeClasspath\n\
        g:none:1\nempty=\n";
    assert_scopes(
        &[("gradle.lockfile", gradle)],
        &[
            ("g:app", "runtime"),
            ("g:junit", "test"),
            ("g:android", "test"),
            ("g:release", "runtime"),
            ("g:processor", "development"),
            ("g:checkstyle", "development"),
            ("g:provided", "-"),
            ("g:own", "-"),
            ("g:odd", "-"),
            ("g:none", "-"),
        ],
    );
}

#[test]
fn mix_takes_the_use_from_a_plain_manifest_only() {
    let entry = |name: &str, needs: &str| {
        format!(
            "  \"{name}\": {{:hex, :{name}, \"1.0.0\", \"aa\", [:mix], [{needs}], \"hexpm\", \"bb\"}},\n"
        )
    };
    let need = |name: &str| format!("{{:{name}, \"~> 1.0\", [hex: :{name}, optional: false]}}");
    let lock = [
        "%{\n".to_string(),
        entry("app", &need("shared")),
        entry("credo", &format!("{}, {}", need("shared"), need("bunt"))),
        entry("mox", ""),
        entry("floki", ""),
        entry("esbuild", ""),
        entry("shared", ""),
        entry("bunt", ""),
        entry("unused", ""),
        "}\n".to_string(),
    ]
    .concat();
    let manifest = |deps: &str| {
        format!(
            "defmodule My.MixProject do\n  use Mix.Project\n\n  def project do\n    [app: :my, \
             deps: deps()]\n  end\n\n  defp deps do\n    [\n{deps}\n    ]\n  end\nend\n"
        )
    };
    let plain = "      {:app, \"~> 1.0\"}, # in use\n      {:credo, \"~> 1.0\", only: [:dev, :test], \
        runtime: false},\n      {:mox, \"~> 1.0\", only: :test},\n      {:floki, \">= 0.1.0\", only: \
        [:test, :staging]},\n      {:esbuild, \"~> 0.8\", runtime: Mix.env() == :dev}";
    assert_scopes(
        &[("mix.lock", &lock), ("mix.exs", &manifest(plain))],
        &[
            ("app", "runtime"),
            ("credo", "development"),
            ("mox", "test"),
            ("floki", "-"),
            ("esbuild", "runtime"),
            ("shared", "runtime"),
            ("bunt", "development"),
            ("unused", "-"),
        ],
    );
    for other in [
        // A folder with dependencies of its own, and code that decides at run time.
        "{:mox, \"~> 1.0\", only: :test}, {:ui, path: \"../ui\"}",
        "{:mox, \"~> 1.0\", only: :test} | more()",
        "{:mox, \"~> 1.0\", only: :test}, {:gone, \"~> 1.0\"}",
    ] {
        let found = scopes(&[("mix.lock", &lock), ("mix.exs", &manifest(other))]);
        assert!(found.values().all(|scope| *scope == "-"), "{other}");
    }
    assert!(scopes(&[("mix.lock", &lock)]).values().all(|s| *s == "-"));
}

/// A scan with one package for each use, and a finding in each.
fn scanned() -> ScanResult {
    let uses = [
        ("t", Some("test")),
        ("d", Some("development")),
        ("r", Some("runtime")),
        ("u", None),
    ];
    let purl = |name: &str| format!("pkg:npm/{name}@1.0.0");
    let components: Vec<_> = uses
        .iter()
        .map(|(name, scope)| {
            let mut component = json!({"type": "library", "name": name, "version": "1.0.0",
                "purl": purl(name), "licenses": ["Custom Internal License"]});
            if let Some(scope) = scope {
                component["properties"] = json!({"ward:dependency:scope": scope});
            }
            component
        })
        .collect();
    let matches: Vec<_> = uses
        .iter()
        .map(|(name, scope)| {
            let mut found = json!({"purl": purl(name), "component_name": name,
                "component_version": "1.0.0", "osv_id": format!("OSV-{name}"), "severity": "HIGH"});
            if let Some(scope) = scope {
                found["dependency_scope"] = json!(scope);
            }
            found
        })
        .collect();
    serde_json::from_value(json!({
        "target": "x", "scanned_at": "2026-01-01T00:00:00Z",
        "sbom": {"components": components, "occurrences": {
            purl("t"): {"files": ["a/package-lock.json", "b/package-lock.json"], "more": true},
            purl("r"): {"files": ["a/package-lock.json"]},
            purl("u"): {"files": ["a/package-lock.json"]}
        }}, "matches": matches
    }))
    .expect("scan")
}

#[test]
fn every_output_states_the_use_and_nothing_for_unknown_use() {
    let scan = scanned();
    let render = |format| format_payload(&scan, format).expect("renders");
    let parsed = |format| -> Value { serde_json::from_str(&render(format)).expect("JSON") };

    let markdown = render(OutputFormat::Markdown);
    assert_eq!(
        markdown.matches("(development only)").count(),
        1,
        "{markdown}"
    );
    assert_eq!(markdown.matches("(test only)").count(), 1, "{markdown}");
    assert!(
        markdown.contains("2 in packages that the lockfiles list only for development or tests"),
        "{markdown}"
    );

    let sarif = parsed(OutputFormat::Sarif);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    let mut scopes: Vec<_> = results
        .iter()
        .map(|r| r["properties"]["dependency_scope"].as_str())
        .collect();
    scopes.sort();
    assert_eq!(
        scopes,
        [None, Some("development"), Some("runtime"), Some("test")]
    );

    let json = parsed(OutputFormat::Json);
    assert_eq!(json["matches"][0]["dependency_scope"], "test");
    assert!(json["matches"][3].get("dependency_scope").is_none());

    let cdx = parsed(OutputFormat::Cyclonedx);
    let component = |name: &str| {
        let components = cdx["components"].as_array().expect("components");
        components
            .iter()
            .find(|c| c["name"] == name)
            .expect(name)
            .clone()
    };
    // `excluded` says that the package is not reachable at runtime. That is not known of a
    // development package, which a bundler can ship.
    assert_eq!(component("t")["scope"], "excluded");
    for name in ["d", "r", "u"] {
        assert!(component(name).get("scope").is_none(), "{name}");
    }
    assert!(
        component("d")["properties"]
            .to_string()
            .contains("ward:dependency:scope")
    );
    assert!(!component("u").to_string().contains("ward:dependency:scope"));
}

#[test]
fn the_use_survives_a_written_sbom() {
    let scan = scanned();
    for format in [
        OutputFormat::Cyclonedx,
        OutputFormat::Spdx,
        OutputFormat::Spdx3,
    ] {
        let text = format_payload(&scan, format).expect("renders");
        let dir = tempfile::tempdir().expect("tempdir");
        let name = match format {
            OutputFormat::Cyclonedx => "bom.cdx.json",
            _ => "bom.spdx.json",
        };
        let path = dir.path().join(name);
        std::fs::write(&path, text).expect("write");
        let provider = NativeSbomProvider::new();
        let sbom = provider
            .load_sbom(path.to_str().expect("path"))
            .expect("read back");
        for (before, scope) in
            scan.sbom
                .components
                .iter()
                .zip(["test", "development", "runtime", ""])
        {
            let after = sbom
                .components
                .iter()
                .find(|c| c.name == before.name)
                .expect("component");
            let read = after.dependency_scope().map(|s| s.as_str());
            assert_eq!(
                read,
                (!scope.is_empty()).then_some(scope),
                "{format:?} {}",
                before.name
            );
            // The files that Ward names next to it do not end up in another field.
            if format != OutputFormat::Spdx {
                assert_eq!(
                    after.licenses, before.licenses,
                    "{format:?} {}",
                    before.name
                );
            }
        }
    }
}

#[test]
fn reports_without_the_field_still_load() {
    let old: VulnMatch = serde_json::from_value(json!({"purl": "pkg:npm/a@1", "osv_id": "OSV-1"}))
        .expect("old report");
    assert_eq!(old.dependency_scope, None);
    assert!(!old.is_development_only());
}
