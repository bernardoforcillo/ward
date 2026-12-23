//! Pure-Rust parsers for Java Maven `pom.xml` and Gradle `gradle.lockfile`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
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

/// A declared dependency whose version cannot be determined from this file alone.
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

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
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

/// Remove every `open`...`close` span, such as comments or `<exclusions>`.
fn strip_spans<'a>(xml: &'a str, open: &str, close: &str) -> Cow<'a, str> {
    let mut out = String::new();
    let mut rest = xml;
    while let Some(start) = rest.find(open) {
        let Some(len) = rest[start..].find(close) else {
            break;
        };
        out.push_str(&rest[..start]);
        rest = &rest[start + len + close.len()..];
    }
    if out.is_empty() && rest.len() == xml.len() {
        return Cow::Borrowed(xml);
    }
    out.push_str(rest);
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

/// The project's own `<groupId>`, inherited from `<parent>` when it declares none.
fn project_group_id(content: &str) -> Option<String> {
    let mut head = strip_spans(content, "<parent>", "</parent>").into_owned();
    for block in ["dependencies", "dependencyManagement", "build", "profiles"] {
        if let Some(at) = head.find(&format!("<{block}>")) {
            head.truncate(at);
        }
    }
    extract_xml_tag(&head, "groupId").or_else(|| {
        let start = content.find("<parent>")?;
        let end = start + content[start..].find("</parent>")?;
        extract_xml_tag(&content[start..end], "groupId")
    })
}

/// Collect `<properties>` entries plus the project's own version (`project.version`)
/// and group (`project.groupId`).
fn collect_pom_properties(content: &str) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    if let Some(start) = content.find("<properties>")
        && let Some(len) = content[start..].find("</properties>")
    {
        let mut rest = &content[start + "<properties>".len()..start + len];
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
    }
    // The project version is the first <version> outside <parent>/<dependencies>.
    let head_end = content
        .find("<dependencies>")
        .or_else(|| content.find("<dependency>"))
        .unwrap_or(content.len());
    let mut head = content[..head_end].to_string();
    if let (Some(a), Some(b)) = (head.find("<parent>"), head.find("</parent>"))
        && b > a
    {
        head.replace_range(a..b + "</parent>".len(), "");
    }
    if let Some(version) = extract_xml_tag(&head, "version") {
        props.insert("project.version".to_string(), version.clone());
        props.insert("pom.version".to_string(), version);
    }
    if let Some(group) = project_group_id(content) {
        props.insert("project.groupId".to_string(), group);
    }
    props
}

/// Expand `${name}` references using `props`; returns `Err(name)` for the first unresolved one.
fn resolve_pom_value(raw: &str, props: &BTreeMap<String, String>) -> Result<String, String> {
    let mut value = raw.to_string();
    for _ in 0..8 {
        let Some(start) = value.find("${") else {
            return Ok(value);
        };
        let Some(len) = value[start..].find('}') else {
            return Err(raw.to_string());
        };
        let name = value[start + 2..start + len].to_string();
        let Some(replacement) = props.get(&name) else {
            return Err(name);
        };
        value.replace_range(start..start + len + 1, replacement);
    }
    Err(raw.to_string())
}

fn maven_dependency(
    raw_group: &str,
    raw_artifact: &str,
    raw_version: Option<String>,
    props: &BTreeMap<String, String>,
) -> Component {
    let resolved = resolve_pom_value(raw_group, props)
        .and_then(|group| Ok((group, resolve_pom_value(raw_artifact, props)?)));
    let (group, artifact) = match resolved {
        Ok(coordinates) => coordinates,
        Err(name) => {
            let reason = format!("unresolved coordinate property `{name}`");
            return unresolved_maven_component(raw_group, raw_artifact, &reason);
        }
    };
    // Versions managed by a parent POM or BOM cannot be resolved from this file.
    let Some(raw) = raw_version else {
        let reason = "version managed by a parent POM or BOM";
        return unresolved_maven_component(&group, &artifact, reason);
    };
    match resolve_pom_value(&raw, props) {
        Ok(version) => match pinned_maven_version(&version) {
            Some(pinned) => make_maven_component(&group, &artifact, pinned),
            None => {
                let reason = format!("version not pinned (`{version}`)");
                unresolved_maven_component(&group, &artifact, &reason)
            }
        },
        Err(name) => {
            let reason = format!("unresolved version property `{name}`");
            unresolved_maven_component(&group, &artifact, &reason)
        }
    }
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
        let content = strip_spans(content, "<!--", "-->");
        pom_dependencies(&content, &collect_pom_properties(&content))
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let content = strip_spans(content, "<!--", "-->");
        let props = collect_pom_properties(&content);
        // Managed, plugin and profile dependencies are listed, but the project may not use them.
        let mut own = content.clone();
        for block in ["dependencyManagement", "build", "profiles"] {
            let stripped = strip_spans(&own, &format!("<{block}>"), &format!("</{block}>"));
            own = Cow::Owned(stripped.into_owned());
        }
        let mut roots = Roots::default();
        for comp in pom_dependencies(&own, &props) {
            roots.add(Some(&component_ref(&comp)));
        }
        // A parent, a module or a profile can add dependencies this file does not show.
        if ["<parent>", "<modules>", "<profiles>"]
            .iter()
            .any(|tag| content.contains(tag))
        {
            roots.add(None);
        }
        ParsedLockfile::new(
            pom_dependencies(&content, &props),
            Completeness::Unknown,
            BTreeSet::new(),
            Some(roots),
        )
    }
}

/// Every `<dependency>` in `content`, wherever it is.
fn pom_dependencies(content: &str, props: &BTreeMap<String, String>) -> Vec<Component> {
    let mut out = Vec::new();
    let mut rest = content;
    while let Some(start) = rest.find("<dependency>") {
        let after_open = &rest[start + "<dependency>".len()..];
        let Some(end) = after_open.find("</dependency>") else {
            break;
        };
        // An exclusion has its own <groupId> and <artifactId>.
        let block = strip_spans(&after_open[..end], "<exclusions>", "</exclusions>");
        if let (Some(group), Some(artifact)) = (
            extract_xml_tag(&block, "groupId"),
            extract_xml_tag(&block, "artifactId"),
        ) {
            out.push(maven_dependency(
                &group,
                &artifact,
                extract_xml_tag(&block, "version"),
                props,
            ));
        }
        rest = &after_open[end + "</dependency>".len()..];
    }
    out
}

/// Parses Gradle `gradle.lockfile` (`group:artifact:version=configs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GradleLockParser;

impl LockfileParser for GradleLockParser {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("gradle.lockfile")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
                continue;
            }
            let coord = line.split('=').next().unwrap_or("").trim();
            let parts: Vec<&str> = coord.split(':').collect();
            if parts.len() == 3
                && !parts[0].is_empty()
                && !parts[1].is_empty()
                && !parts[2].is_empty()
            {
                out.push(make_maven_component(parts[0], parts[1], parts[2]));
            }
        }
        out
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
        let props = collect_pom_properties("<properties><args/><v>1.0</v></properties>");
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
}
