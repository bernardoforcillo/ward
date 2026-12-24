//! License names that Fedora, Red Hat and others used in RPM packages before SPDX identifiers.

use crate::sbom::cyclonedx::spdx_license_expression;

/// Old names with the SPDX licenses they can stand for. Names of a whole family, such as `BSD` or
/// `Artistic`, are left out.
const NAMES: [(&str, &[&str]); 32] = [
    ("AGPLv3", &["AGPL-3.0-only"]),
    ("AGPLv3+", &["AGPL-3.0-or-later"]),
    ("ASL 1.0", &["Apache-1.0"]),
    ("ASL 1.1", &["Apache-1.1"]),
    ("ASL 2.0", &["Apache-2.0"]),
    ("Artistic 2.0", &["Artistic-2.0"]),
    ("Boost", &["BSL-1.0"]),
    ("CC0", &["CC0-1.0"]),
    ("CPL", &["CPL-1.0"]),
    ("EUPL 1.1", &["EUPL-1.1"]),
    ("EUPL 1.2", &["EUPL-1.2"]),
    ("GPL+", &["GPL-1.0-or-later"]),
    ("GPLv1", &["GPL-1.0-only"]),
    ("GPLv2", &["GPL-2.0-only"]),
    ("GPLv2+", &["GPL-2.0-or-later"]),
    ("GPLv3", &["GPL-3.0-only"]),
    ("GPLv3+", &["GPL-3.0-or-later"]),
    ("LGPLv2", &["LGPL-2.0-only", "LGPL-2.1-only"]),
    ("LGPLv2+", &["LGPL-2.0-or-later", "LGPL-2.1-or-later"]),
    ("LGPLv2.1", &["LGPL-2.1-only"]),
    ("LGPLv2.1+", &["LGPL-2.1-or-later"]),
    ("LGPLv3", &["LGPL-3.0-only"]),
    ("LGPLv3+", &["LGPL-3.0-or-later"]),
    ("MPLv1.0", &["MPL-1.0"]),
    ("MPLv1.1", &["MPL-1.1"]),
    ("MPLv2.0", &["MPL-2.0"]),
    ("OSL 2.0", &["OSL-2.0"]),
    ("OSL 2.1", &["OSL-2.1"]),
    ("OSL 3.0", &["OSL-3.0"]),
    ("QPL", &["QPL-1.0"]),
    ("ZPLv2.0", &["ZPL-2.0"]),
    ("ZPLv2.1", &["ZPL-2.1"]),
];

/// Whether `token` stands between license names, not in one.
fn is_separator(token: &str) -> bool {
    matches!(token, "(" | ")") || ["and", "or"].iter().any(|o| token.eq_ignore_ascii_case(o))
}

/// The old name that `tokens` start with, for the comparison with a deny list, and the licenses it
/// can stand for. An exception does not count.
pub(crate) fn name_at_start(tokens: &[&str]) -> (String, &'static [&'static str]) {
    let end = tokens.iter().position(|token| is_separator(token));
    let name = tokens[..end.unwrap_or(tokens.len())].join(" ");
    let ids = licenses(name.strip_suffix(" with exceptions").unwrap_or(&name));
    (name, ids)
}

fn licenses(name: &str) -> &'static [&'static str] {
    let known = NAMES.iter().find(|(known, _)| *known == name);
    known.map_or(&[], |(_, ids)| ids)
}

/// Replace each name between operators and parentheses with what `replace` gives for it.
fn map_names(license: &str, mut replace: impl FnMut(&str) -> String) -> String {
    let spaced = license.replace('(', " ( ").replace(')', " ) ");
    let mut out: Vec<String> = Vec::new();
    let mut name: Vec<&str> = Vec::new();
    for token in spaced.split_whitespace() {
        if !is_separator(token) {
            name.push(token);
            continue;
        }
        if !name.is_empty() {
            out.push(replace(&std::mem::take(&mut name).join(" ")));
        }
        out.push(token.to_ascii_uppercase());
    }
    if !name.is_empty() {
        out.push(replace(&name.join(" ")));
    }
    out.join(" ")
}

/// Whether `AND` and `OR` stand next to each other without parentheses. Fedora did not say which one
/// binds tighter.
fn mixes_operators(expression: &str) -> bool {
    let mut levels: Vec<Option<&str>> = vec![None];
    for token in expression.split_whitespace() {
        match token {
            "(" => levels.push(None),
            ")" => {
                levels.pop();
            }
            "AND" | "OR" => match levels.last_mut() {
                Some(Some(known)) if *known != token => return true,
                Some(level) => *level = Some(token),
                None => return false,
            },
            _ => {}
        }
    }
    false
}

/// `license` as an SPDX expression, when it has old names and all of them are certain.
pub(crate) fn to_spdx(license: &str) -> Option<String> {
    let mut is_changed = false;
    let mapped = map_names(license, |name| match licenses(name) {
        [id] => {
            is_changed = true;
            (*id).to_string()
        }
        _ => name.to_string(),
    });
    if !is_changed || mixes_operators(&mapped) {
        return None;
    }
    spdx_license_expression(&mapped)
}

/// `license` with old names replaced by all the licenses they can stand for, as if all of them
/// applied, and without their exceptions.
pub(crate) fn with_all_meanings(license: &str) -> String {
    map_names(license, |name| {
        let plain = name.strip_suffix(" with exceptions").unwrap_or(name);
        match licenses(plain) {
            [] => name.to_string(),
            [id] => (*id).to_string(),
            several => format!("( {} )", several.join(" AND ")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certain_names_become_spdx_and_others_do_not() {
        // From the packages of the images redhat/ubi9-minimal and rockylinux:9.
        for (old, expected) in [
            ("GPLv3+", Some("GPL-3.0-or-later")),
            ("ASL 2.0", Some("Apache-2.0")),
            (
                "(LGPLv3+ or GPLv2+) and GPLv3+",
                Some("(LGPL-3.0-or-later OR GPL-2.0-or-later) AND GPL-3.0-or-later"),
            ),
            ("GPLv2 and MIT", Some("GPL-2.0-only AND MIT")),
            ("zlib and Boost", Some("Zlib AND BSL-1.0")),
            // Either version 2.0 or 2.1.
            ("LGPLv2+", None),
            ("BSD and GPLv2+", None),
            ("GPLv2+ with exceptions", None),
            ("Public Domain", None),
            ("GPLv2 or GPLv3 and MIT", None),
            // Nothing to change.
            ("MIT", None),
            ("", None),
        ] {
            assert_eq!(to_spdx(old).as_deref(), expected, "{old}");
        }
    }

    #[test]
    fn every_name_stands_for_spdx_identifiers() {
        for id in NAMES.iter().flat_map(|(_, ids)| *ids) {
            assert_eq!(spdx_license_expression(id).as_deref(), Some(*id));
        }
    }
}
