//! Pure-Rust parsers for Java Maven `pom.xml` and Gradle `gradle.lockfile`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::models::{Completeness, Component, DependencyScope};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::pom::{Model, PomFiles, dependency_kind, in_project};
use crate::sbom::native::util::make_skipped_component;
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};
use crate::sbom::purl::normalize_purl;

pub(super) fn make_maven_component(group: &str, artifact: &str, version: &str) -> Component {
    let purl = normalize_purl(Some(&format!("pkg:maven/{group}/{artifact}@{version}")));
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: format!("{group}:{artifact}"),
        version: Some(version.to_string()),
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    }
}

/// A declared dependency whose version cannot be determined from the scanned files.
///
/// It stays in the SBOM (so the gap is visible) but is skipped for vulnerability lookup.
fn unresolved_maven_component(group: &str, artifact: &str, reason: &str) -> Component {
    Component {
        component_type: "library".to_string(),
        bom_ref: None,
        name: format!("{group}:{artifact}"),
        version: None,
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason: Some(reason.to_string()),
    }
}

pub(super) fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    let val = block[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Every `open`...`close` span of `xml`, in order.
fn spans(xml: &str, open: &str, close: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(start) = xml[at..].find(open).map(|offset| at + offset) {
        let Some(len) = xml[start..].find(close) else {
            break;
        };
        at = start + len + close.len();
        found.push(start..at);
    }
    found
}

/// Remove every `open`...`close` span, such as comments or `<exclusions>`.
pub(super) fn strip_spans<'a>(xml: &'a str, open: &str, close: &str) -> Cow<'a, str> {
    let spans = spans(xml, open, close);
    if spans.is_empty() {
        return Cow::Borrowed(xml);
    }
    let mut out = String::new();
    let mut at = 0;
    for span in spans {
        out.push_str(&xml[at..span.start]);
        at = span.end;
    }
    out.push_str(&xml[at..]);
    Cow::Owned(out)
}

/// The version a Maven `<version>` pins: itself, or `1.0` for the exact range `[1.0]`. `None` for
/// real ranges and the floating `LATEST` / `RELEASE`, whose result this file does not record.
fn pinned_maven_version(raw: &str) -> Option<&str> {
    let version = match raw.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        Some(exact) => exact.trim(),
        None => raw,
    };
    let floating = version.is_empty()
        || version.contains(['[', ']', '(', ')', ','])
        || matches!(version, "LATEST" | "RELEASE");
    (!floating).then_some(version)
}

/// The entries of a `<properties>` with the content `rest`.
pub(super) fn pom_properties(mut rest: &str) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else {
            break;
        };
        let tag = &rest[open + 1..open + close];
        if tag.starts_with('/') || tag.ends_with('/') || tag.contains(' ') || tag.is_empty() {
            rest = &rest[open + close + 1..];
            continue;
        }
        let after = &rest[open + close + 1..];
        let Some(end) = after.find(&format!("</{tag}>")) else {
            break;
        };
        props.insert(tag.to_string(), after[..end].trim().to_string());
        rest = &after[end..];
    }
    props
}

/// The component for a `<dependency>`. `is_managed` says whether `<dependencyManagement>` applies to
/// it, which it does not for its own entries and for those of plugins.
fn maven_dependency(block: &str, model: &Model, is_managed: bool) -> Option<Component> {
    let raw_group = extract_xml_tag(block, "groupId")?;
    let raw_artifact = extract_xml_tag(block, "artifactId")?;
    let resolved = model
        .resolve(&raw_group)
        .and_then(|group| Ok((group, model.resolve(&raw_artifact)?)));
    let (group, artifact) = match resolved {
        Ok(coordinates) => coordinates,
        Err(name) => {
            let reason = format!("unresolved coordinate property `{name}`");
            return Some(unresolved_maven_component(
                &raw_group,
                &raw_artifact,
                &reason,
            ));
        }
    };
    let unresolved = |reason: &str| unresolved_maven_component(&group, &artifact, reason);
    let managed = || {
        let kind = is_managed.then(|| dependency_kind(block))?;
        let version = model.managed_version(&group, &artifact, &kind)?;
        Some(version.to_string())
    };
    let Some(raw) = extract_xml_tag(block, "version").or_else(managed) else {
        // The parent is not in the scanned directory, or the version comes from an imported BOM.
        return Some(unresolved("version managed by a parent POM or BOM"));
    };
    let version = match model.resolve(&raw) {
        Ok(version) => version,
        Err(name) => return Some(unresolved(&format!("unresolved version property `{name}`"))),
    };
    let Some(pinned) = pinned_maven_version(&version) else {
        return Some(unresolved(&format!("version not pinned (`{version}`)")));
    };
    if model.is_module(&group, &artifact, pinned) {
        let reason = "local package, a module of the same Maven project";
        let name = format!("{group}:{artifact}");
        return Some(make_skipped_component("maven", &name, Some(pinned), reason));
    }
    Some(make_maven_component(&group, &artifact, pinned))
}

/// Parses `<dependency>` entries from Maven `pom.xml` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct MavenPomParser;

impl LockfileParser for MavenPomParser {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pom.xml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let content = strip_spans(content, "<!--", "-->");
        parse_pom(&content, &Model::alone(&content))
    }
}

/// Parse the POM at `path`, with what it inherits from parents in the scanned `target`.
pub(crate) fn parse_pom_file(
    content: &str,
    target: &Path,
    path: &Path,
    files: &PomFiles,
) -> ParsedLockfile {
    let content = strip_spans(content, "<!--", "-->");
    parse_pom(&content, &files.model(target, path, &content))
}

/// Every `<dependency>` in `content`, a POM without comments, wherever it is.
fn parse_pom(content: &str, model: &Model) -> ParsedLockfile {
    // Of the project and of its profiles, in the order of the file.
    let [managed, plugins] = ["dependencyManagement", "build"].map(|block| {
        let mut spans = in_project(content, &[block]);
        spans.extend(in_project(content, &["profiles", "profile", block]));
        spans.sort_by_key(|span| span.start);
        spans
    });
    let profiles = in_project(content, &["profiles"]);
    let is_in = |spans: &[Range<usize>], at: usize| {
        let next = spans.partition_point(|span| span.end <= at);
        spans.get(next).is_some_and(|span| span.contains(&at))
    };
    let mut roots = Roots::default();
    let mut components: Vec<Component> = Vec::new();
    // Positions of the entries of `<dependencyManagement>`.
    let mut managed_at: Vec<usize> = Vec::new();
    for span in spans(content, "<dependency>", "</dependency>") {
        let is_managed = !is_in(&managed, span.start) && !is_in(&plugins, span.start);
        // An exclusion has its own <groupId> and <artifactId>.
        let block = strip_spans(&content[span.clone()], "<exclusions>", "</exclusions>");
        let Some(mut comp) = maven_dependency(&block, model, is_managed) else {
            continue;
        };
        comp.set_dependency_scope(match extract_xml_tag(&block, "scope").as_deref() {
            _ if is_in(&plugins, span.start) => Some(DependencyScope::Development),
            // Only defaults for whoever asks for the package. Another module may state its own scope, so
            // `test` here does not say that the package is only for tests.
            _ if is_in(&managed, span.start) => None,
            Some("test") => Some(DependencyScope::Test),
            Some("compile" | "runtime") => Some(DependencyScope::Runtime),
            // `provided` and `system` say nothing about the product, and without a scope a managed
            // entry, maybe of a parent that was not found, can state one.
            _ => None,
        });
        if is_in(&managed, span.start) {
            managed_at.push(components.len());
        }
        // Managed, plugin and profile dependencies are listed, but the project may not use them.
        if is_managed && !is_in(&profiles, span.start) {
            roots.add(Some(&component_ref(&comp)));
        }
        components.push(comp);
    }
    // An entry that only manages the version of a package is no use of it.
    let mut used: BTreeMap<String, Option<DependencyScope>> = BTreeMap::new();
    for (at, comp) in components.iter().enumerate() {
        if managed_at.binary_search(&at).is_err() {
            let scope = comp.dependency_scope();
            used.entry(component_ref(comp))
                .and_modify(|known| *known = DependencyScope::merge(*known, scope))
                .or_insert(scope);
        }
    }
    for at in managed_at {
        if let Some(scope) = used.get(&component_ref(&components[at])) {
            components[at].set_dependency_scope(*scope);
        }
    }
    // A parent, a module or a profile can add dependencies this file does not show.
    if ["<parent>", "<modules>", "<profiles>"]
        .iter()
        .any(|tag| content.contains(tag))
    {
        roots.add(None);
    }
    ParsedLockfile::new(
        components,
        Completeness::Unknown,
        BTreeSet::new(),
        Some(roots),
    )
}

/// What the packages of a Gradle configuration are used for, if it is one that Gradle, its own
/// plugins or those for Kotlin and Android create. A build can add others with any meaning.
fn gradle_scope(configuration: &str) -> Option<DependencyScope> {
    const TOOLS: [&str; 10] = [
        "checkstyle",
        "codenarc",
        "jacocoAgent",
        "jacocoAnt",
        "kotlinBuildToolsApiClasspath",
        "kotlinCompilerClasspath",
        "kotlinCompilerPluginClasspath",
        "kotlinKlibCommonizerClasspath",
        "pmd",
        "spotbugs",
    ];
    if TOOLS.contains(&configuration) {
        return Some(DependencyScope::Development);
    }
    let (source_set, is_processor) = [
        ("untimeClasspath", false),
        ("ompileClasspath", false),
        ("nnotationProcessor", true),
        ("nnotationProcessorClasspath", true),
    ]
    .into_iter()
    .find_map(|(end, is_processor)| {
        // The first letter is a capital one unless the source set is `main`, which is left out.
        let rest = configuration.strip_suffix(end)?;
        let source_set = rest.strip_suffix(['r', 'R', 'c', 'C', 'a', 'A'])?;
        Some((source_set, is_processor))
    })?;
    let is_test = source_set == "test"
        || source_set.ends_with("UnitTest")
        || source_set.ends_with("AndroidTest");
    let is_product = matches!(source_set, "" | "release" | "debug" | "production")
        || source_set.ends_with("Release");
    match (is_test, is_product) {
        (true, _) => Some(DependencyScope::Test),
        (_, true) if is_processor => Some(DependencyScope::Development),
        // What is only there to compile, such as `compileOnly`, can be part of the product's
        // surroundings.
        (_, true) if configuration.ends_with("untimeClasspath") => Some(DependencyScope::Runtime),
        _ => None,
    }
}

/// Parses Gradle `gradle.lockfile` (`group:artifact:version=configs`), and the files of older versions
/// in `gradle/dependency-locks`, which are named after their configuration and list only packages.
#[derive(Debug, Default, Clone, Copy)]
pub struct GradleLockParser;

impl LockfileParser for GradleLockParser {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn matches(&self, path: &Path) -> bool {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name == "gradle.lockfile"
            || (name.ends_with(".lockfile")
                && is_in_gradle_lock_folder(path)
                && !is_gradle_build_lock(path))
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
                continue;
            }
            let (coord, configurations) = line.split_once('=').unwrap_or((line, ""));
            let coord = coord.trim();
            let parts: Vec<&str> = coord.split(':').collect();
            if parts.len() == 3
                && !parts[0].is_empty()
                && !parts[1].is_empty()
                && !parts[2].is_empty()
            {
                let mut comp = make_maven_component(parts[0], parts[1], parts[2]);
                let scopes = configurations.split(',').map(|c| gradle_scope(c.trim()));
                comp.set_dependency_scope(scopes.reduce(DependencyScope::merge).flatten());
                out.push(comp);
            }
        }
        out
    }
}

/// Parses the lockfiles of the classpath that Gradle runs a build script or the settings with. These
/// packages build the product and are not part of it.
#[derive(Debug, Default, Clone, Copy)]
pub struct GradleBuildLockParser;

/// Whether `path` is in the folder where Gradle before version 7 keeps one lockfile per configuration.
pub(super) fn is_in_gradle_lock_folder(path: &Path) -> bool {
    path.parent()
        .is_some_and(|folder| folder.ends_with("gradle/dependency-locks"))
}

/// For a lockfile of one configuration: the path of the single lockfile that Gradle asks first, and the
/// name of the configuration.
pub(super) fn single_gradle_lock(path: &Path) -> Option<(PathBuf, &str)> {
    if !is_in_gradle_lock_folder(path) {
        return None;
    }
    let name = path.file_name()?.to_str()?.strip_suffix(".lockfile")?;
    let (file, configuration) = match name.strip_prefix("buildscript-") {
        Some(configuration) => ("buildscript-gradle.lockfile", configuration),
        None => ("gradle.lockfile", name),
    };
    Some((path.ancestors().nth(3)?.join(file), configuration))
}

/// The configurations that a `gradle.lockfile` locks, also those without packages (`empty=`).
pub(super) fn locked_configurations(content: &str) -> HashSet<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .flat_map(|(_, configurations)| configurations.split(','))
        .map(|configuration| configuration.trim().to_string())
        .collect()
}

/// Whether `path` is the lockfile of a build script or of the settings, not of what they build.
pub(super) fn is_gradle_build_lock(path: &Path) -> bool {
    match path.file_name().and_then(|n| n.to_str()) {
        Some("buildscript-gradle.lockfile" | "settings-gradle.lockfile") => true,
        Some(name) => {
            is_in_gradle_lock_folder(path)
                && name.starts_with("buildscript-")
                && name.ends_with(".lockfile")
        }
        None => false,
    }
}

impl LockfileParser for GradleBuildLockParser {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn matches(&self, path: &Path) -> bool {
        is_gradle_build_lock(path)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut found = GradleLockParser.parse(content);
        for comp in &mut found {
            comp.set_dependency_scope(Some(DependencyScope::Development));
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(dependencies: &str) -> Vec<Component> {
        MavenPomParser.parse(&format!(
            "<project><parent><groupId>org.acme</groupId></parent><artifactId>app</artifactId>\
             <version>1.0</version><dependencies>{dependencies}</dependencies></project>"
        ))
    }

    fn dependency(group: &str, version: &str) -> String {
        format!(
            "<dependency><exclusions><exclusion><groupId>x</groupId><artifactId>y</artifactId>\
             </exclusion></exclusions><groupId>{group}</groupId><artifactId>a</artifactId>\
             <version>{version}</version></dependency>"
        )
    }

    #[test]
    fn exclusions_and_comments_are_not_dependencies() {
        let real = dependency("g", "1.0");
        let comps = parse(&format!("<!-- {} -->{real}", dependency("old", "0.1")));
        assert_eq!(comps.len(), 1);
        assert_eq!(comps[0].purl.as_deref(), Some("pkg:maven/g/a@1.0"));
    }

    #[test]
    fn self_closing_properties_do_not_hide_later_ones() {
        let props = pom_properties("<args/><v>1.0</v>");
        assert_eq!(props.get("v").map(String::as_str), Some("1.0"));
    }

    #[test]
    fn ranges_and_unresolved_groups_stay_visible_without_a_purl() {
        for (group, version) in [
            ("g", "[1.0,2.0)"),
            ("g", "(,1.0]"),
            ("g", "LATEST"),
            ("${unknown.group}", "1.0"),
        ] {
            let comps = parse(&dependency(group, version));
            assert_eq!(comps.len(), 1, "{group} {version}");
            assert_eq!(comps[0].purl, None, "{group} {version}");
            assert!(comps[0].skipped_reason.is_some());
        }
        let exact = parse(&dependency("${project.groupId}", "[1.0]"));
        assert_eq!(exact[0].purl.as_deref(), Some("pkg:maven/org.acme/a@1.0"));
    }

    #[test]
    fn lockfiles_of_the_build_are_told_from_those_of_the_product() {
        // Entry of a `buildscript-gradle.lockfile` in flutter/packages.
        let text = "# This is a Gradle generated file\nandroidx.databinding:databinding-common:9.3.1=classpath\nempty=\n";
        let found = GradleBuildLockParser.parse(text);
        assert_eq!(
            found[0].purl.as_deref(),
            Some("pkg:maven/androidx.databinding/databinding-common@9.3.1")
        );
        assert_eq!(
            found[0].dependency_scope(),
            Some(DependencyScope::Development)
        );
        for (path, product, build) in [
            ("gradle.lockfile", true, false),
            ("a/buildscript-gradle.lockfile", false, true),
            ("settings-gradle.lockfile", false, true),
            (
                "gradle/dependency-locks/runtimeClasspath.lockfile",
                true,
                false,
            ),
            (
                "gradle/dependency-locks/buildscript-classpath.lockfile",
                false,
                true,
            ),
            ("other/runtimeClasspath.lockfile", false, false),
        ] {
            let path = Path::new(path);
            assert_eq!(GradleLockParser.matches(path), product, "{path:?}");
            assert_eq!(GradleBuildLockParser.matches(path), build, "{path:?}");
        }
        assert_eq!(GradleLockParser.parse("org.a:b:1.0\n").len(), 1);
    }

    #[test]
    fn the_single_gradle_lockfile_replaces_those_of_its_configurations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old = "gradle/dependency-locks";
        for (path, text) in [
            (
                "gradle.lockfile",
                "# a=commented\ng:a:2=runtimeClasspath,compileClasspath\nempty=pmd\n",
            ),
            ("buildscript-gradle.lockfile", "g:b:2=classpath\n"),
            (&format!("{old}/runtimeClasspath.lockfile"), "g:old:1\n"),
            (&format!("{old}/pmd.lockfile"), "g:old:2\n"),
            (
                &format!("{old}/buildscript-classpath.lockfile"),
                "g:old:3\n",
            ),
            // Neither of these is in the single lockfile.
            (&format!("{old}/commented.lockfile"), "g:kept:1\n"),
            (&format!("{old}/classpath.lockfile"), "g:kept:2\n"),
        ] {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, text).expect("write");
        }
        let versions = |target: &str| {
            let scanner = crate::sbom::native::NativeSbomScanner::with_default_parsers();
            let document = scanner.scan_path(&dir.path().join(target)).expect("scan");
            let mut found: Vec<String> = document
                .components
                .into_iter()
                .filter_map(|c| c.purl)
                .collect();
            found.sort();
            found
        };
        let expected = ["a@2", "b@2", "kept@1", "kept@2"].map(|p| format!("pkg:maven/g/{p}"));
        assert_eq!(versions(""), expected);
        // Without the single lockfile in the scan nothing replaces them.
        assert_eq!(versions("gradle").len(), 5);
        assert_eq!(versions(&format!("{old}/pmd.lockfile")).len(), 1);
    }
}
