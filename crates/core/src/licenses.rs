//! License lookup (deps.dev) and deny-list evaluation.
//!
//! Lockfiles often omit licenses (npm v1, Go, Cargo.lock, pip). With `--enrich licenses`, Ward asks
//! the public deps.dev API for components that declare none and records the answer, so BSI/CISA
//! license checks and `--license-deny` see more of the tree. deps.dev answers `non-standard` for
//! licenses it cannot map to SPDX; those are treated as unknown, never as a violation.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;

use crate::cache::Cache;
use crate::http;
use crate::models::Component;

const API: &str = "https://api.deps.dev/v3/systems";
const TIMEOUT: Duration = Duration::from_secs(15);

/// Outcome of a lookup pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LookupReport {
    /// Components that gained at least one license.
    pub filled: usize,
    /// Of those, how many came from the local cache.
    pub from_cache: usize,
    /// Lookups that failed because the API was unreachable.
    pub unreachable: usize,
}

fn encode(segment: &str) -> String {
    let mut out = String::new();
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// deps.dev API URL for a PURL, if its ecosystem is supported.
pub fn depsdev_url(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?.split(['?', '#']).next()?;
    let (kind, path) = rest.split_once('/')?;
    let (name, version) = path.rsplit_once('@')?;
    let (name, version) = (decode(name), decode(version));
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let (system, name) = match kind {
        "cargo" => ("cargo", name),
        "npm" => ("npm", name),
        "pypi" => ("pypi", name),
        "nuget" => ("nuget", name),
        "golang" => ("go", name),
        // PURL `group/artifact` -> deps.dev `group:artifact`.
        "maven" => ("maven", name.replacen('/', ":", 1)),
        _ => return None,
    };
    Some(format!(
        "{API}/{system}/packages/{}/versions/{}",
        encode(&name),
        encode(&version)
    ))
}

/// `Ok(licenses)` (possibly empty when deps.dev has none) or `Err` when unreachable.
fn fetch(agent: &ureq::Agent, url: &str) -> Result<Vec<String>, ()> {
    match http::with_retry(|| agent.get(url).call()) {
        Ok(mut resp) => {
            let body: Value = resp.body_mut().read_json().map_err(|_| ())?;
            Ok(body
                .get("licenses")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .filter(|l| !l.eq_ignore_ascii_case("non-standard"))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default())
        }
        // Unknown package/version: a definitive "nothing known".
        Err(ureq::Error::StatusCode(404)) => Ok(Vec::new()),
        Err(_) => Err(()),
    }
}

/// Fill in licenses for components that declare none.
pub fn enrich_licenses(components: &mut [Component], cache: &Cache) -> LookupReport {
    let mut report = LookupReport::default();
    let mut known: HashMap<String, Vec<String>> = HashMap::new();
    let mut cached = std::collections::HashSet::new();
    let mut todo: Vec<(String, String)> = Vec::new();

    for c in components.iter().filter(|c| c.licenses.is_empty()) {
        let Some(purl) = c.purl.as_deref() else {
            continue;
        };
        if known.contains_key(purl) || todo.iter().any(|(p, _)| p == purl) {
            continue;
        }
        let Some(url) = depsdev_url(purl) else {
            continue;
        };
        match cache.get_licenses(purl) {
            Ok(Some(found)) => {
                cached.insert(purl.to_string());
                known.insert(purl.to_string(), found);
            }
            _ => todo.push((purl.to_string(), url)),
        }
    }

    let fetched = if todo.is_empty() {
        Vec::new()
    } else {
        let agent = http::build_agent(TIMEOUT);
        http::parallel_map(&todo, |(_, url)| fetch(&agent, url))
    };
    for ((purl, _), result) in todo.iter().zip(fetched) {
        match result {
            Ok(found) => {
                let _ = cache.save_licenses(purl, &found);
                known.insert(purl.clone(), found);
            }
            Err(()) => report.unreachable += 1,
        }
    }

    for c in components.iter_mut().filter(|c| c.licenses.is_empty()) {
        let Some(purl) = c.purl.as_deref() else {
            continue;
        };
        if let Some(found) = known.get(purl)
            && !found.is_empty()
        {
            c.licenses = found.clone();
            report.filled += 1;
            if cached.contains(purl) {
                report.from_cache += 1;
            }
        }
    }
    report
}

/// A component whose declared license is on the deny list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Component PURL (or name when it has none).
    pub component: String,
    /// The offending license entry as declared.
    pub license: String,
}

fn atom_denied(atom: &str, deny: &[String]) -> bool {
    let atom = atom.trim_end_matches('+').to_ascii_lowercase();
    if atom.is_empty() {
        return false;
    }
    deny.iter().any(|d| match d.strip_suffix('*') {
        Some(prefix) => atom.starts_with(prefix),
        None => atom == *d,
    })
}

/// Whether `expression` is denied: every `OR` alternative must contain a denied license.
/// `AND` terms are all required, so one denied term denies the alternative. A `WITH` exception
/// does not lift a denial. Unknown or empty expressions are never denied.
pub fn expression_denied(expression: &str, deny: &[String]) -> bool {
    let spaced = expression
        .replace('/', " OR ")
        .replace('(', " ( ")
        .replace(')', " ) ");
    // Whether all alternatives so far are denied, and whether a term of the current one is.
    let (mut all, mut current) = (true, false);
    // The same for the expressions around the open parentheses.
    let mut outer: Vec<(bool, bool)> = Vec::new();
    let mut wants_operand = true;
    // Parentheses behind a name are part of free text: `Apache License (2.0)`.
    let mut in_text = 0usize;
    for token in spaced.split_whitespace() {
        match token {
            "(" if wants_operand => {
                outer.push((all, current));
                (all, current) = (true, false);
            }
            "(" => in_text += 1,
            ")" if in_text > 0 => in_text -= 1,
            _ if in_text > 0 => {}
            ")" => {
                if let Some((outer_all, outer_current)) = outer.pop() {
                    (all, current) = (outer_all, outer_current || all && current);
                }
                wants_operand = false;
            }
            _ if token.eq_ignore_ascii_case("OR") => {
                all &= current;
                current = false;
                wants_operand = true;
            }
            _ if token.eq_ignore_ascii_case("AND") => wants_operand = true,
            _ if wants_operand => {
                current |= atom_denied(token, deny);
                wants_operand = false;
            }
            // `WITH` and its exception, or the rest of a free text.
            _ => {}
        }
    }
    // Parentheses that nothing closes end here.
    while let Some((outer_all, outer_current)) = outer.pop() {
        (all, current) = (outer_all, outer_current || all && current);
    }
    all && current
}

/// Components whose declared licenses hit the deny list. Patterns are SPDX ids compared
/// case-insensitively; a trailing `*` matches a prefix (`GPL-*`).
pub fn find_violations(components: &[Component], deny: &[String]) -> Vec<Violation> {
    let deny: Vec<String> = deny
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if deny.is_empty() {
        return Vec::new();
    }
    components
        .iter()
        .filter_map(|c| {
            let license = c.licenses.iter().find(|l| expression_denied(l, &deny))?;
            Some(Violation {
                component: c.purl.clone().unwrap_or_else(|| c.name.clone()),
                license: license.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deny(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_ascii_lowercase()).collect()
    }

    #[test]
    fn builds_depsdev_urls() {
        assert_eq!(
            depsdev_url("pkg:cargo/itoa@1.0.11").as_deref(),
            Some("https://api.deps.dev/v3/systems/cargo/packages/itoa/versions/1.0.11")
        );
        assert_eq!(
            depsdev_url("pkg:npm/%40babel/core@7.0.0").as_deref(),
            Some("https://api.deps.dev/v3/systems/npm/packages/%40babel%2Fcore/versions/7.0.0")
        );
        assert_eq!(
            depsdev_url("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1").as_deref(),
            Some(
                "https://api.deps.dev/v3/systems/maven/packages/org.apache.logging.log4j%3Alog4j-core/versions/2.14.1"
            )
        );
        assert!(depsdev_url("pkg:gem/rails@7.0.0").is_none());
    }

    #[test]
    fn or_alternatives_need_all_denied_and_terms_need_one() {
        let d = deny(&["GPL-3.0-only", "AGPL-*"]);
        assert!(expression_denied("GPL-3.0-only", &d));
        assert!(!expression_denied("MIT OR GPL-3.0-only", &d));
        assert!(expression_denied("GPL-3.0-only OR AGPL-3.0-or-later", &d));
        assert!(expression_denied("MIT AND GPL-3.0-only", &d));
        assert!(expression_denied(
            "GPL-3.0-only WITH Classpath-exception-2.0",
            &d
        ));
        assert!(!expression_denied("MIT/Apache-2.0", &d));
        assert!(!expression_denied("", &d));
        assert!(!expression_denied("LicenseRef-custom", &d));
    }

    #[test]
    fn parentheses_group_alternatives() {
        let d = deny(&["GPL-3.0-only", "AGPL-*"]);
        for (expression, denied) in [
            ("GPL-3.0-only AND (MIT OR Apache-2.0)", true),
            ("(MIT OR Apache-2.0) AND GPL-3.0-only", true),
            ("(MIT OR GPL-3.0-only) AND Zlib", false),
            ("Zlib and (GPL-3.0-only or (AGPL-3.0-only and MIT))", true),
            ("(MIT AND (Zlib OR GPL-3.0-only)) OR AGPL-3.0-only", false),
            ("((GPL-3.0-only))", true),
            ("MIT OR (GPL-3.0-only AND Zlib)", false),
            ("()", false),
            ("(GPL-3.0-only", true),
            (")", false),
            ("MIT) OR (GPL-3.0-only", false),
            ("Some License (GPL-3.0-only OR later) text", false),
        ] {
            assert_eq!(expression_denied(expression, &d), denied, "{expression}");
        }
        assert!(!expression_denied(&"(".repeat(1_000_000), &d));
    }

    #[test]
    fn violations_and_cached_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("c.db")).unwrap();
        cache
            .save_licenses("pkg:npm/x@1.0.0", &["AGPL-3.0-only".to_string()])
            .unwrap();
        let mk = |name: &str, licenses: Vec<&str>| -> Component {
            serde_json::from_value(serde_json::json!({
                "name": name, "version": "1.0.0", "purl": format!("pkg:npm/{name}@1.0.0"),
                "licenses": licenses
            }))
            .unwrap()
        };
        let mut comps = vec![mk("x", vec![]), mk("y", vec!["MIT"])];
        let report = enrich_licenses(&mut comps, &cache);
        assert_eq!((report.filled, report.from_cache), (1, 1));
        let v = find_violations(&comps, &["agpl-*".to_string()]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].component, "pkg:npm/x@1.0.0");
        assert!(find_violations(&comps, &[]).is_empty());
    }
}
