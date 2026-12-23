//! License names that Python and npm packages state in place of an SPDX identifier.
//!
//! Only names that stand for exactly one license are mapped. `BSD License` and `Apache Software
//! License` do not say which version or variant they mean, so they stay as they are.

use crate::sbom::cyclonedx::spdx_license_expression;

/// Names in lower case, with the identifiers they stand for.
const NAMES: [(&str, &[&str]); 10] = [
    (
        "MIT",
        &[
            "mit license",
            "the mit license",
            "the mit license (mit)",
            "mit license (mit)",
        ],
    ),
    (
        "Apache-2.0",
        &[
            "apache 2",
            "apache 2.0",
            "apache-2",
            "apache license 2.0",
            "apache license, version 2.0",
            "apache license version 2.0",
            "apache 2.0 license",
            "apache software license 2.0",
        ],
    ),
    (
        "BSD-3-Clause",
        &[
            "new bsd",
            "new bsd license",
            "modified bsd license",
            "bsd 3-clause",
            "bsd 3-clause license",
            "3-clause bsd",
            "3-clause bsd license",
            "bsd-3-clause license",
        ],
    ),
    (
        "BSD-2-Clause",
        &[
            "simplified bsd",
            "simplified bsd license",
            "bsd 2-clause",
            "bsd 2-clause license",
            "2-clause bsd",
            "2-clause bsd license",
            "bsd-2-clause license",
        ],
    ),
    ("ISC", &["isc license", "isc license (iscl)"]),
    (
        "MPL-2.0",
        &[
            "mpl 2.0",
            "mozilla public license 2.0",
            "mozilla public license 2.0 (mpl 2.0)",
        ],
    ),
    (
        "PSF-2.0",
        &[
            "python software foundation license",
            // In the SPDX files of Bitnami.
            "python-software-foundation-license",
        ],
    ),
    ("Unlicense", &["the unlicense", "the unlicense (unlicense)"]),
    ("Zlib", &["zlib license"]),
    ("0BSD", &["bsd zero clause license"]),
];

/// `name` as an SPDX expression, when it is one or is known to stand for one.
pub(super) fn to_spdx(name: &str) -> Option<String> {
    let name = name.trim();
    let lower = name.to_ascii_lowercase();
    let known = NAMES
        .iter()
        .find(|(_, names)| names.contains(&lower.as_str()));
    known
        .map(|(id, _)| (*id).to_string())
        .or_else(|| spdx_license_expression(name))
}

/// The license that the trove classifiers of a Python package state: only when there is a single one
/// and it names a license, not a family of them.
pub(super) fn of_classifiers(classifiers: &[&str]) -> Option<String> {
    let [only] = classifiers else {
        return None;
    };
    let name = only.strip_prefix("License :: OSI Approved :: ")?;
    // The other names of classifiers are not used outside them.
    match name {
        "GNU General Public License v2 (GPLv2)" => Some("GPL-2.0-only".to_string()),
        "GNU General Public License v2 or later (GPLv2+)" => Some("GPL-2.0-or-later".to_string()),
        "GNU General Public License v3 (GPLv3)" => Some("GPL-3.0-only".to_string()),
        "GNU General Public License v3 or later (GPLv3+)" => Some("GPL-3.0-or-later".to_string()),
        "GNU Lesser General Public License v3 (LGPLv3)" => Some("LGPL-3.0-only".to_string()),
        "GNU Lesser General Public License v3 or later (LGPLv3+)" => {
            Some("LGPL-3.0-or-later".to_string())
        }
        "GNU Affero General Public License v3" => Some("AGPL-3.0-only".to_string()),
        "GNU Affero General Public License v3 or later (AGPLv3+)" => {
            Some("AGPL-3.0-or-later".to_string())
        }
        _ => to_spdx(name),
    }
}

/// Words that identify the family of a license by the start of its identifier, and others in the name
/// of the family.
const FAMILIES: [(&str, &[&str], &[&str]); 12] = [
    ("AGPL-", &["agpl", "affero"], &["general", "public"]),
    (
        "LGPL-",
        &["lgpl", "lesser", "library"],
        &["general", "public", "gpl"],
    ),
    ("GPL-", &["gpl", "general"], &["public"]),
    ("MPL-", &["mpl", "mozilla"], &["public"]),
    ("Apache-", &["apache", "asl"], &[]),
    ("BSD-", &["bsd"], &[]),
    ("0BSD", &["bsd"], &[]),
    ("MIT", &["mit", "expat"], &[]),
    ("PSF-", &["psf", "python"], &[]),
    ("ISC", &["isc"], &[]),
    ("Zlib", &["zlib"], &[]),
    ("Unlicense", &["unlicense"], &[]),
];

/// The numbers in `text`, and its words in lower case. `GPLv3` has the word `gpl`.
fn split_words(text: &str) -> (Vec<&str>, Vec<String>) {
    let numbers = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect();
    let words = text
        .split(|c: char| !c.is_alphabetic())
        .map(str::to_ascii_lowercase)
        .map(|word| match word.strip_suffix('v') {
            Some(name) => name.to_string(),
            None => word,
        })
        .filter(|word| !word.is_empty())
        .collect();
    (numbers, words)
}

/// Whether the license `id` says the same as the text `stated`, only more exactly: `BSD-3-Clause` for
/// `BSD`. Also when the text names no license at all, such as `see LICENSE.txt`.
pub(super) fn refines(id: &str, stated: &str) -> bool {
    const NO_NAME: [&str; 19] = [
        "a", "and", "copying", "details", "file", "for", "in", "included", "licence", "license",
        "md", "of", "readme", "refer", "rst", "see", "the", "to", "txt",
    ];
    const FILLERS: [&str; 13] = [
        "a",
        "clause",
        "foundation",
        "gnu",
        "licence",
        "license",
        "licensed",
        "of",
        "software",
        "style",
        "the",
        "under",
        "version",
    ];
    let (numbers, words) = split_words(stated);
    if numbers.is_empty() && words.iter().all(|word| NO_NAME.contains(&word.as_str())) {
        return true;
    }
    let family = FAMILIES.iter().find(|(start, ..)| id.starts_with(start));
    let Some((_, own, others)) = family else {
        return false;
    };
    let is_later = stated.contains('+') || words.iter().any(|word| word == "later");
    let is_only = words.iter().any(|word| word == "only");
    let is_known = |word: &String| {
        let word = word.as_str();
        own.contains(&word)
            || others.contains(&word)
            || FILLERS.contains(&word)
            || matches!(word, "only" | "later" | "or")
    };
    words.iter().any(|word| own.contains(&word.as_str()))
        && words.iter().all(is_known)
        && split_words(id).0.starts_with(&numbers)
        && (!is_later || id.ends_with("-or-later"))
        && (!is_only || id.ends_with("-only"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_of_one_license_become_an_identifier() {
        for (name, id) in [
            ("New BSD", Some("BSD-3-Clause")),
            ("Apache 2.0", Some("Apache-2.0")),
            ("MIT/Apache-2.0", Some("MIT OR Apache-2.0")),
            ("mit", Some("MIT")),
            ("BSD", None),
            ("BSD License", None),
            ("Dual License", None),
            ("Apache", None),
        ] {
            assert_eq!(to_spdx(name).as_deref(), id, "{name}");
        }
        for id in NAMES.iter().map(|(id, _)| *id) {
            assert_eq!(spdx_license_expression(id).as_deref(), Some(id));
        }
    }

    #[test]
    fn classifiers_count_when_they_leave_no_choice() {
        let of = |names: &[&str]| {
            let full: Vec<String> = names
                .iter()
                .map(|name| format!("License :: OSI Approved :: {name}"))
                .collect();
            of_classifiers(&full.iter().map(String::as_str).collect::<Vec<_>>())
        };
        assert_eq!(of(&["MIT License"]).as_deref(), Some("MIT"));
        assert_eq!(
            of(&["Python Software Foundation License"]).as_deref(),
            Some("PSF-2.0")
        );
        assert_eq!(of(&["BSD License"]), None);
        assert_eq!(of(&["Apache Software License"]), None);
        // One can be a choice or all of them can apply.
        assert_eq!(of(&["MIT License", "ISC License (ISCL)"]), None);
        assert_eq!(of_classifiers(&["License :: Public Domain"]), None);
    }

    #[test]
    fn a_license_refines_only_a_text_that_it_does_not_contradict() {
        for (stated, id) in [
            ("BSD", "BSD-3-Clause"),
            ("BSD-style license", "BSD-2-Clause"),
            ("GPL", "GPL-3.0-or-later"),
            ("GPLv3", "GPL-3.0-only"),
            ("GNU GPL v3+", "GPL-3.0-or-later"),
            ("GNU General Public License", "GPL-2.0-only"),
            ("LGPL", "LGPL-3.0-only"),
            ("Apache", "Apache-2.0"),
            ("PSF", "PSF-2.0"),
            ("see file", "MIT"),
            ("LICENSE.txt", "MIT"),
        ] {
            assert!(refines(id, stated), "{stated} {id}");
        }
        for (stated, id) in [
            ("GPL", "MIT"),
            ("Proprietary", "MIT"),
            ("Dual License", "MIT"),
            ("MIT or GPL", "MIT"),
            ("GPL", "LGPL-3.0-only"),
            ("LGPL", "GPL-3.0-only"),
            ("GPLv2", "GPL-3.0-only"),
            ("GPLv2+", "GPL-2.0-only"),
            ("GPLv2 only", "GPL-2.0-or-later"),
            ("Modified MIT", "MIT"),
            ("\u{4e2d}", "MIT"),
        ] {
            assert!(!refines(id, stated), "{stated} {id}");
        }
    }
}
