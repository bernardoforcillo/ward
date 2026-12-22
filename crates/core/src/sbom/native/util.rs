//! Shared helpers for native lockfile parsers (component construction, dependency resolution, and hash decoding).

use std::collections::{BTreeMap, HashMap};

use crate::models::{Component, SbomEntity};
use crate::sbom::purl::normalize_purl;

/// Internal property key carrying a discovered VCS repository URL into CycloneDX `externalReferences`.
pub(crate) const VCS_URL_PROP: &str = "ward:vcs_url";

/// Normalize a VCS repository URL (strip `git+` / `scm:git:` prefixes and trailing `.git`).
pub(crate) fn normalize_vcs_url(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    for prefix in ["git+", "scm:git:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    if let Some(rest) = s.strip_prefix("git://") {
        return Some(format!("https://{}", rest.trim_end_matches(".git")));
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let cleaned = s.trim_end_matches(".git");
        return (!cleaned.is_empty()).then(|| cleaned.to_string());
    }
    None
}

/// Browsable form of a Git dependency URL: like [`normalize_vcs_url`], but without the revision
/// and without any credentials embedded in the lockfile.
pub(crate) fn public_vcs_url(raw: &str) -> Option<String> {
    let url = normalize_vcs_url(raw.split(['#', '?']).next()?)?;
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = rest.split_once('/')?;
    let host = authority.rsplit('@').next()?;
    let path = path.split('@').next()?.trim_end_matches(".git");
    (!host.is_empty() && !path.is_empty()).then(|| format!("{scheme}://{host}/{path}"))
}

/// Parse an author/maintainer string such as `"Name <email> (url)"`, `"Name <email>"`, or `"Name"`.
pub(crate) fn parse_author_entity(raw: &str, fallback_url: Option<String>) -> Option<SbomEntity> {
    let mut rest = raw.trim();
    if rest.is_empty() {
        return None;
    }

    let mut extracted_url: Option<String> = None;
    if let (Some(lp), Some(rp)) = (rest.rfind('('), rest.rfind(')'))
        && rp > lp
        && rp == rest.len() - 1
    {
        let candidate = rest[lp + 1..rp].trim();
        if candidate.starts_with("http://") || candidate.starts_with("https://") {
            extracted_url = Some(candidate.to_string());
            rest = rest[..lp].trim();
        }
    }

    let mut email: Option<String> = None;
    if let (Some(lt), Some(gt)) = (rest.find('<'), rest.rfind('>'))
        && gt > lt
    {
        let e = rest[lt + 1..gt].trim();
        if !e.is_empty() {
            email = Some(e.to_string());
        }
        rest = rest[..lt].trim();
    }

    let name = if rest.is_empty() {
        email.as_deref().unwrap_or("")
    } else {
        rest
    };
    if name.is_empty() {
        return None;
    }

    Some(SbomEntity {
        name: name.to_string(),
        email,
        url: extracted_url.or(fallback_url),
    })
}

/// Prefix used for cross-file dependency placeholders resolved after scanning all files.
pub(crate) const DEP_PLACEHOLDER_PREFIX: &str = "dep:";

/// Normalize a package/library identifier for case- and separator-insensitive matching.
pub(crate) fn normalize_dep_name(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .replace([' ', '_', ':'], "-")
}

/// Build a cross-file dependency placeholder (`dep:<ecosystem>:<normalized-name>`).
pub(crate) fn dep_placeholder(ecosystem: &str, name: &str) -> String {
    format!(
        "{DEP_PLACEHOLDER_PREFIX}{}:{}",
        ecosystem.to_ascii_lowercase(),
        normalize_dep_name(name)
    )
}

/// Push `value` into `list` only if it is not already present.
pub(crate) fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Deduplicate components while merging metadata (`dependencies`, `hashes`, `licenses`),
/// fold unversioned metadata stubs (e.g. `zephyr/module.yml`) into matching versioned components,
/// and resolve `dep:<ecosystem>:<name>` cross-file dependency placeholders into real `bom-ref`s.
pub(crate) fn resolve_and_deduplicate_components(raw_components: Vec<Component>) -> Vec<Component> {
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    let mut merged: Vec<Component> = Vec::new();
    let mut unversioned_stubs: Vec<Component> = Vec::new();

    for comp in raw_components {
        if comp.version.is_none()
            && comp.purl.is_none()
            && comp.skipped_reason.is_none()
            && !comp.dependencies.is_empty()
        {
            unversioned_stubs.push(comp);
            continue;
        }
        let key = comp.purl.clone().or_else(|| comp.bom_ref.clone());
        let key = key.unwrap_or_else(|| {
            format!(
                "{}@{}",
                comp.name,
                comp.version.as_deref().unwrap_or_default()
            )
        });
        if let Some(&idx) = index_by_key.get(&key) {
            let existing = &mut merged[idx];
            for dep in comp.dependencies {
                push_unique(&mut existing.dependencies, dep);
            }
            for (alg, val) in comp.hashes {
                existing.hashes.entry(alg).or_insert(val);
            }
            for lic in comp.licenses {
                push_unique(&mut existing.licenses, lic);
            }
            if existing.supplier.is_none() && comp.supplier.is_some() {
                existing.supplier = comp.supplier;
            }
            for (k, v) in comp.properties {
                existing.properties.entry(k).or_insert(v);
            }
        } else {
            index_by_key.insert(key, merged.len());
            merged.push(comp);
        }
    }

    // Fold unversioned metadata stubs (like `zephyr/module.yml`) into matching versioned components.
    for stub in unversioned_stubs {
        let stub_norm = normalize_dep_name(&stub.name);
        for comp in &mut merged {
            if normalize_dep_name(&comp.name) == stub_norm {
                for dep in &stub.dependencies {
                    push_unique(&mut comp.dependencies, dep.clone());
                }
            }
        }
    }

    // Build lookup maps for resolving `dep:<ecosystem>:<name>` placeholders.
    let mut by_eco_name: HashMap<(String, String), String> = HashMap::new();
    let mut by_name: HashMap<String, String> = HashMap::new();

    for comp in &merged {
        let Some(ref_id) = comp.bom_ref.clone().or_else(|| comp.purl.clone()) else {
            continue;
        };
        let norm_full = normalize_dep_name(&comp.name);
        let norm_short = comp
            .name
            .rsplit('/')
            .next()
            .map(normalize_dep_name)
            .unwrap_or_else(|| norm_full.clone());

        by_name
            .entry(norm_full.clone())
            .or_insert_with(|| ref_id.clone());
        by_name
            .entry(norm_short.clone())
            .or_insert_with(|| ref_id.clone());

        if let Some(purl) = &comp.purl
            && let Some(eco) = infer_placeholder_ecosystem(purl)
        {
            by_eco_name
                .entry((eco.clone(), norm_full))
                .or_insert_with(|| ref_id.clone());
            by_eco_name
                .entry((eco, norm_short))
                .or_insert_with(|| ref_id.clone());
        }
    }

    for comp in &mut merged {
        let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
        let mut resolved = Vec::with_capacity(comp.dependencies.len());
        for dep in std::mem::take(&mut comp.dependencies) {
            if let Some(rest) = dep.strip_prefix(DEP_PLACEHOLDER_PREFIX) {
                if let Some((eco, name)) = rest.split_once(':') {
                    let target = by_eco_name
                        .get(&(eco.to_string(), name.to_string()))
                        .or_else(|| by_name.get(name));
                    if let Some(target_ref) = target
                        && self_ref.as_deref() != Some(target_ref.as_str())
                    {
                        push_unique(&mut resolved, target_ref.clone());
                    }
                }
            } else if self_ref.as_deref() != Some(dep.as_str()) {
                push_unique(&mut resolved, dep);
            }
        }
        comp.dependencies = resolved;
    }

    merged
}

fn infer_placeholder_ecosystem(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let (ptype, after_type) = rest.split_once('/')?;
    if ptype == "generic"
        && let Some((ns, _)) = after_type.split_once('/')
    {
        return Some(ns.to_ascii_lowercase());
    }
    if ptype == "github" {
        return Some("platformio".to_string());
    }
    Some(ptype.to_ascii_lowercase())
}

/// Build a normalized library [`Component`] from a name, version, and candidate PURL.
pub(crate) fn make_library_component(name: &str, version: &str, raw_purl: &str) -> Component {
    let purl = normalize_purl(Some(raw_purl));
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: name.to_string(),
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

/// Build a [`Component`] that is not a known registry release (a local path, a Git checkout, an
/// unpinned requirement). It gets no PURL, because advisories for a registry package of the same
/// name would not describe it, and stays in the SBOM as a visible gap with `reason`.
pub(crate) fn make_skipped_component(
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
    reason: &str,
) -> Component {
    let version = version.filter(|v| !v.is_empty());
    let mut bom_ref = format!("{ecosystem}:{name}");
    if let Some(v) = version {
        bom_ref.push('@');
        bom_ref.push_str(v);
    }
    Component {
        component_type: "library".to_string(),
        bom_ref: Some(bom_ref),
        name: name.to_string(),
        version: version.map(ToString::to_string),
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason: Some(reason.to_string()),
    }
}

/// Whether a component without PURL is code of the scanned project itself (a workspace member or a
/// path dependency), which no advisory describes, rather than a dependency that is not checked.
/// Parsers mark it with a reason that starts like this; Git, URL and archive sources never do.
pub(crate) fn is_own_package(comp: &Component) -> bool {
    comp.purl.is_none()
        && comp
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("local package,") || r.starts_with("local gem,"))
}

/// Decode standard base64 bytes into raw bytes (ignoring whitespace and padding).
pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Encode raw bytes as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode an SRI integrity string (e.g. `sha512-<base64>` or `sha256-<base64>`)
/// into `(CycloneDX_algorithm, lowercase_hex)`.
pub(crate) fn decode_sri_to_hex(sri: &str) -> Option<(String, String)> {
    let (alg_raw, b64) = sri.trim().split_once('-')?;
    let alg = match alg_raw.to_ascii_lowercase().as_str() {
        "sha512" => "SHA-512",
        "sha384" => "SHA-384",
        "sha256" => "SHA-256",
        "sha1" => "SHA-1",
        _ => return None,
    };
    let bytes = decode_base64(b64)?;
    if bytes.is_empty() {
        return None;
    }
    Some((alg.to_string(), encode_hex(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_vcs_url_drops_credentials_and_revisions() {
        for raw in [
            "git+https://user:secret@github.com/a/b.git#abc",
            "git+https://github.com/a/b.git@feature/x#egg=b",
            "https://github.com/a/b?rev=main#abc",
        ] {
            assert_eq!(
                public_vcs_url(raw).as_deref(),
                Some("https://github.com/a/b"),
                "{raw}"
            );
        }
        assert_eq!(public_vcs_url("../local"), None);
    }

    #[test]
    fn skipped_components_with_dependencies_are_not_metadata_stubs() {
        let mut git = make_skipped_component("npm", "from-git", None, "from Git");
        git.dependencies.push("pkg:npm/ms@2.1.3".to_string());
        assert_eq!(resolve_and_deduplicate_components(vec![git]).len(), 1);
    }

    #[test]
    fn skipped_components_of_different_ecosystems_are_not_merged() {
        let merged = resolve_and_deduplicate_components(vec![
            make_skipped_component("pypi", "redis", None, "not pinned"),
            make_skipped_component("gem", "redis", None, "from Git"),
            make_skipped_component("pypi", "redis", None, "not pinned"),
        ]);
        assert_eq!(merged.len(), 2);
    }
}
