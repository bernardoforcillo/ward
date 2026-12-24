//! Pure-Rust parser for OpenWrt / Yocto `opkg` status databases with `Depends:` graph resolution.

use std::collections::HashMap;
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{Known, make_library_component, parse_author_entity};

fn parse_dep_names(raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in raw.split(',') {
        for alt in part.split('|') {
            let name = alt.split('(').next().unwrap_or("").trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// Parses OpenWrt / Yocto embedded Linux `opkg` status databases (`/usr/lib/opkg/status`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OpkgStatusParser;

struct RawOpkgStanza {
    component: Component,
    depends: Vec<String>,
    provides: Vec<String>,
}

impl LockfileParser for OpkgStatusParser {
    fn ecosystem(&self) -> &'static str {
        "opkg"
    }

    fn matches(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        normalized.ends_with("/usr/lib/opkg/status") || normalized == "usr/lib/opkg/status"
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut stanzas: Vec<RawOpkgStanza> = Vec::new();
        let mut package: Option<String> = None;
        let mut version: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut maintainer: Option<String> = None;
        let mut license: Option<String> = None;
        let mut depends: Vec<String> = Vec::new();
        let mut provides: Vec<String> = Vec::new();

        let flush = |stanzas: &mut Vec<RawOpkgStanza>,
                     package: &mut Option<String>,
                     version: &mut Option<String>,
                     arch: &mut Option<String>,
                     maintainer: &mut Option<String>,
                     license: &mut Option<String>,
                     depends: &mut Vec<String>,
                     provides: &mut Vec<String>| {
            if let (Some(pkg), Some(ver)) = (package.take(), version.take()) {
                let raw_purl = match arch.take() {
                    Some(a) if !a.is_empty() => format!("pkg:generic/opkg/{pkg}@{ver}?arch={a}"),
                    _ => format!("pkg:generic/opkg/{pkg}@{ver}"),
                };
                let mut component = make_library_component(&pkg, &ver, &raw_purl);
                component.supplier = maintainer
                    .take()
                    .and_then(|m| parse_author_entity(&m, None));
                if let Some(lic) = license.take() {
                    component.licenses.push(lic);
                }
                stanzas.push(RawOpkgStanza {
                    component,
                    depends: std::mem::take(depends),
                    provides: std::mem::take(provides),
                });
            } else {
                *package = None;
                *version = None;
                *arch = None;
                *maintainer = None;
                *license = None;
                depends.clear();
                provides.clear();
            }
        };

        for raw_line in content.lines() {
            if raw_line.trim().is_empty() {
                flush(
                    &mut stanzas,
                    &mut package,
                    &mut version,
                    &mut arch,
                    &mut maintainer,
                    &mut license,
                    &mut depends,
                    &mut provides,
                );
                continue;
            }
            if let Some(v) = raw_line.strip_prefix("Package:") {
                package = Some(v.trim().to_string());
            } else if let Some(v) = raw_line.strip_prefix("Version:") {
                version = Some(v.trim().to_string());
            } else if let Some(v) = raw_line.strip_prefix("Architecture:") {
                arch = Some(v.trim().to_string());
            } else if let Some(v) = raw_line.strip_prefix("Maintainer:") {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    maintainer = Some(trimmed.to_string());
                }
            } else if let Some(v) = raw_line.strip_prefix("License:") {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    license = Some(trimmed.to_string());
                }
            } else if let Some(v) = raw_line.strip_prefix("Depends:") {
                depends.extend(parse_dep_names(v));
            } else if let Some(v) = raw_line.strip_prefix("Provides:") {
                provides.extend(parse_dep_names(v));
            }
        }
        flush(
            &mut stanzas,
            &mut package,
            &mut version,
            &mut arch,
            &mut maintainer,
            &mut license,
            &mut depends,
            &mut provides,
        );

        let mut name_to_ref: HashMap<String, String> = HashMap::new();
        for stanza in &stanzas {
            if let Some(ref_id) = stanza
                .component
                .bom_ref
                .clone()
                .or_else(|| stanza.component.purl.clone())
            {
                name_to_ref.insert(stanza.component.name.clone(), ref_id.clone());
                for alias in &stanza.provides {
                    name_to_ref
                        .entry(alias.clone())
                        .or_insert_with(|| ref_id.clone());
                }
            }
        }

        let mut out = Vec::with_capacity(stanzas.len());
        for mut stanza in stanzas {
            let self_ref = stanza
                .component
                .bom_ref
                .clone()
                .or_else(|| stanza.component.purl.clone());
            let mut known = Known::default();
            for dep in stanza.depends {
                if let Some(target_ref) = name_to_ref.get(&dep)
                    && self_ref.as_deref() != Some(target_ref.as_str())
                {
                    known.push(&mut stanza.component.dependencies, target_ref.clone());
                }
            }
            out.push(stanza.component);
        }
        out
    }
}
