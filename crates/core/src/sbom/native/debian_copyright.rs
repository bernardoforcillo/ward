//! Licenses of installed Debian packages, from `/usr/share/doc/<package>/copyright`.
//!
//! Only the machine-readable format 1.0 (once called DEP-5) is read, and only license names that
//! stand for an SPDX license. The names of the others are kept in a property, so that the licenses
//! found are not taken for all of them. The file describes the source package, so it may list
//! licenses of files that are not in the installed package. Only paragraphs about files count: a
//! paragraph of its own for a license holds the text of a name that others use.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::models::{Component, UnreadInput};
use crate::sbom::cyclonedx::spdx_license_expression;
use crate::sbom::native::util::without_userinfo;

/// Property with the license names of a Debian package that do not map to SPDX.
const UNMAPPED_PROP: &str = "ward:debian:unmapped_licenses";
/// Largest copyright file that is read; the longest ones have about one MiB.
const MAX_COPYRIGHT_BYTES: usize = 8 * 1024 * 1024;
/// Most names in [`UNMAPPED_PROP`], and the longest one: some files have the license text there.
const MAX_UNMAPPED: usize = 20;
const MAX_NAME_LEN: usize = 60;
/// Most licenses of one package, and the longest one. Real packages have a few dozen.
const MAX_LICENSES: usize = 500;
const MAX_LICENSE_LEN: usize = 1024;
/// Most memory for the licenses of all packages; an installed desktop system needs about one MiB.
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Package whose copyright file is at `path`, relative to the root of the filesystem.
pub(crate) fn package_of(path: &str) -> Option<&str> {
    let name = path
        .strip_prefix("usr/share/doc/")?
        .strip_suffix("/copyright")?;
    is_package_name(name).then_some(name)
}

/// Package names come from an untrusted file and become part of a path.
fn is_package_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Set the licenses of the Debian packages in `components` from the copyright file `read` returns
/// for a package name. It is asked once for each name, however many versions are listed. Returns
/// what was not read when the licenses take too much memory.
pub(crate) fn add_licenses(
    components: &mut [Component],
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<UnreadInput> {
    let mut by_name: HashMap<String, Option<PackageLicenses>> = HashMap::new();
    let mut left = MAX_TOTAL_BYTES;
    for component in components {
        let is_debian = component
            .purl
            .as_deref()
            .is_some_and(|purl| purl.starts_with("pkg:deb/"));
        if !is_debian || !component.licenses.is_empty() || !is_package_name(&component.name) {
            continue;
        }
        let found = by_name.entry(component.name.clone()).or_insert_with(|| {
            let bytes = read(&component.name).filter(|bytes| bytes.len() <= MAX_COPYRIGHT_BYTES)?;
            parse(&String::from_utf8_lossy(&bytes)).map(PackageLicenses::from)
        });
        let Some(found) = found else {
            continue;
        };
        let Some(rest) = left.checked_sub(found.size()) else {
            let limit = MAX_TOTAL_BYTES / 1024 / 1024;
            let reason =
                format!("the licenses of the Debian packages need more than {limit} MiB of memory");
            return Some(UnreadInput::new("usr/share/doc", &reason));
        };
        left = rest;
        component.licenses.extend(found.spdx.iter().cloned());
        if let Some(names) = &found.unmapped {
            let property = (UNMAPPED_PROP.to_string(), names.clone());
            component.properties.extend([property]);
        }
    }
    None
}

/// What a component gets from the copyright file of its package.
struct PackageLicenses {
    spdx: Vec<String>,
    /// Value of [`UNMAPPED_PROP`].
    unmapped: Option<String>,
}

impl PackageLicenses {
    fn size(&self) -> usize {
        let texts = self.spdx.iter().chain(&self.unmapped);
        // Each one also has its own allocation and an entry in a list.
        texts.map(|text| text.len() + 2 * size_of::<String>()).sum()
    }
}

impl From<Licenses> for PackageLicenses {
    fn from(found: Licenses) -> Self {
        let all = found.spdx.len();
        let short = |license: &String| license.len() <= MAX_LICENSE_LEN;
        let spdx: Vec<String> = found
            .spdx
            .into_iter()
            .filter(short)
            .take(MAX_LICENSES)
            .collect();
        let mut names: Vec<String> = found.unmapped.into_iter().collect();
        let more = names.len().saturating_sub(MAX_UNMAPPED) + (all - spdx.len());
        names.truncate(MAX_UNMAPPED);
        if more > 0 {
            names.push(format!("and {more} more"));
        }
        let unmapped = (!names.is_empty()).then(|| names.join("; "));
        Self { spdx, unmapped }
    }
}

/// Copyright file of `package` in the root filesystem at `root`. Links are not followed.
pub(crate) fn read_from_root(root: &Path, package: &str) -> Option<Vec<u8>> {
    let dir = root.join("usr/share/doc").join(package);
    let file = dir.join("copyright");
    let is = |path: &Path, wanted: fn(&fs::Metadata) -> bool| {
        fs::symlink_metadata(path).is_ok_and(|meta| wanted(&meta))
    };
    if !is(&dir, fs::Metadata::is_dir) || !is(&file, fs::Metadata::is_file) {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(file)
        .ok()?
        .take(MAX_COPYRIGHT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// License names of one copyright file.
#[derive(Debug, Default, PartialEq, Eq)]
struct Licenses {
    spdx: BTreeSet<String>,
    unmapped: BTreeSet<String>,
}

impl Licenses {
    fn add(&mut self, name: &str) {
        if let Some(expression) = to_spdx(name) {
            self.spdx.insert(expression);
            return;
        }
        let shown: String = without_userinfo(name)
            .chars()
            .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
            .take(MAX_NAME_LEN)
            .collect();
        let shown = if shown.is_empty() { "unnamed" } else { &shown };
        self.unmapped.insert(shown.to_string());
    }
}

/// License names in `text`; `None` when it is not in the machine-readable format.
fn parse(text: &str) -> Option<Licenses> {
    let mut lines = text
        .trim_start_matches('\u{FEFF}')
        .lines()
        .skip_while(|line| line.trim().is_empty())
        .chain([""])
        .peekable();
    let mut in_header = true;
    let mut is_dep5 = false;
    let mut is_about_files = false;
    let mut names: Vec<&str> = Vec::new();
    let mut found = Licenses::default();
    while let Some(line) = lines.next() {
        if line.trim().is_empty() {
            in_header = false;
            if std::mem::take(&mut is_about_files) {
                if names.is_empty() {
                    names.push("");
                }
                names.iter().for_each(|name| found.add(name));
            }
            names.clear();
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        if in_header && field.eq_ignore_ascii_case("Format") {
            let url = value.trim().trim_end_matches('/');
            is_dep5 = url.ends_with("/copyright-format/1.0");
        }
        is_about_files |= field.eq_ignore_ascii_case("Files");
        if !field.eq_ignore_ascii_case("License") {
            continue;
        }
        // The first line names the license, its text follows indented. Some files start it there.
        names.push(match (value.trim(), lines.peek()) {
            ("", Some(next)) if next.starts_with([' ', '\t']) => next.trim(),
            (name, _) => name,
        });
    }
    is_dep5.then_some(found)
}

/// SPDX expression for the license line `text` of a copyright file: names joined by `and` and `or`,
/// where a comma in front of them binds less than both.
fn to_spdx(text: &str) -> Option<String> {
    let mut out = String::new();
    let groups: Vec<&str> = text.split(',').map(str::trim).collect();
    for (i, group) in groups.iter().enumerate() {
        let mut words = group.split_whitespace().peekable();
        if i > 0 {
            out.push_str(match words.next()? {
                "and" => " AND ",
                "or" => " OR ",
                _ => return None,
            });
        }
        let mut names = Vec::new();
        while let Some(name) = words.next() {
            names.push(license_id(name)?);
            match words.next() {
                Some("and") if words.peek().is_some() => names.push("AND".to_string()),
                Some("or") if words.peek().is_some() => names.push("OR".to_string()),
                // `with ... exception`, or a sentence.
                Some(_) => return None,
                None => {}
            }
        }
        match groups.len() {
            1 => out.push_str(&names.join(" ")),
            _ => out.push_str(&format!("({})", names.join(" "))),
        }
    }
    spdx_license_expression(&out)
}

/// SPDX identifier for the short name of a license in a copyright file.
fn license_id(name: &str) -> Option<String> {
    let (plain, or_later) = match name.strip_suffix('+') {
        Some(plain) => (plain, true),
        None => (name, false),
    };
    let lower = plain.to_ascii_lowercase();
    let suffix = if or_later { "or-later" } else { "only" };
    // The version always counts here: a bare `GPL` leaves it open.
    let gnu = |family: &str, spdx: &str, versions: &[&str]| {
        let version = lower.strip_prefix(family)?.strip_prefix('-')?;
        let version = match version.contains('.') {
            true => version.to_string(),
            false => format!("{version}.0"),
        };
        versions
            .contains(&version.as_str())
            .then(|| format!("{spdx}-{version}"))
    };
    if let Some(id) = gnu("gpl", "GPL", &["1.0", "2.0", "3.0"])
        .or_else(|| gnu("lgpl", "LGPL", &["2.0", "2.1", "3.0"]))
        .or_else(|| gnu("agpl", "AGPL", &["3.0"]))
        .or_else(|| gnu("gfdl", "GFDL", &["1.1", "1.2", "1.3"]))
        .or_else(|| Some(gnu("gfdl-niv", "GFDL", &["1.1", "1.2", "1.3"])? + "-no-invariants"))
    {
        return Some(format!("{id}-{suffix}"));
    }
    if ["gpl", "lgpl", "agpl", "gfdl"]
        .iter()
        .any(|family| lower.starts_with(family))
    {
        // With SPDX's own suffix, or an exception in the name that must not get lost.
        let is_spdx = lower.ends_with("-only") || lower.ends_with("-or-later");
        return (is_spdx && !or_later).then(|| plain.to_string());
    }
    let id = match lower.as_str() {
        "expat" => "MIT".to_string(),
        "cc0" => "CC0-1.0".to_string(),
        // A custom reference means nothing outside of the file that defines it.
        _ if lower.contains("licenseref-") => return None,
        _ => plain.to_string(),
    };
    let plus = if or_later { "+" } else { "" };
    // `Apache-2` is `Apache-2.0`.
    [format!("{id}{plus}"), format!("{id}.0{plus}")]
        .into_iter()
        .find(|id| spdx_license_expression(id).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n";

    #[test]
    fn short_names_map_to_spdx_or_to_nothing() {
        for (name, spdx) in [
            ("GPL-2+", "GPL-2.0-or-later"),
            ("GPL-2", "GPL-2.0-only"),
            ("GPL-3.0+", "GPL-3.0-or-later"),
            ("LGPL-2.1", "LGPL-2.1-only"),
            ("GFDL-NIV-1.3+", "GFDL-1.3-no-invariants-or-later"),
            ("GPL-2.0-only", "GPL-2.0-only"),
            ("Expat", "MIT"),
            ("BSD-3-clause", "BSD-3-Clause"),
            ("Apache-2", "Apache-2.0"),
            ("MPL-1.1+", "MPL-1.1+"),
            ("CC0", "CC0-1.0"),
            ("LGPL-3+ or GPL-2+", "LGPL-3.0-or-later OR GPL-2.0-or-later"),
            (
                "GPL-2+ or Artistic-2.0, and BSD-3-clause",
                "(GPL-2.0-or-later OR Artistic-2.0) AND (BSD-3-Clause)",
            ),
        ] {
            assert_eq!(to_spdx(name).as_deref(), Some(spdx), "{name}");
        }
        for name in [
            "",
            "GPL",
            "LGPL+",
            "GPL-9",
            "Artistic",
            "GPL-1+ or Artistic",
            "GPL-2+ with OpenSSL exception",
            "GPL-2+-with-autoconf-exception",
            "GPL-3+-only",
            "public-domain",
            "Permission is hereby granted, free of charge",
            "Expat and",
            "Expat, BSD-3-clause",
            "LicenseRef-x",
            "Autoconf-exception-2.0",
        ] {
            assert_eq!(to_spdx(name), None, "{name}");
        }
    }

    #[test]
    fn licenses_come_from_every_files_paragraph_of_the_machine_readable_format_only() {
        let body = "Files: *\nCopyright: A\nLicense: Expat\n text: License: GPL-2\n\n\
                    Files: debian/*\nLicense:\n GPL-2+\n\nLicense: BSD-unknown\nFiles: x\n";
        let found = parse(&format!("{HEADER}{body}")).expect("format 1.0");
        let names = |set: BTreeSet<String>| set.into_iter().collect::<Vec<_>>();
        assert_eq!(names(found.spdx), ["GPL-2.0-or-later", "MIT"]);
        assert_eq!(names(found.unmapped), ["BSD-unknown"]);
        assert_eq!(parse(body), None);
        assert_eq!(parse(&format!("This is A.\n\n{HEADER}{body}")), None);
    }

    #[test]
    fn a_choice_of_licenses_stays_one_although_the_text_of_each_follows() {
        let text = format!(
            "{}License: LGPL-3\n\nFiles: *\nLicense: Expat or GPL-3+\n\n\
             License: Expat\n text\n\nLicense: GPL-3+\n text\n\nLicense: own\n text\n",
            HEADER.trim_end_matches('\n').to_string() + "\n"
        );
        let found = parse(&text).expect("format 1.0");
        let choice = "MIT OR GPL-3.0-or-later".to_string();
        assert_eq!(found.spdx, BTreeSet::from([choice.clone()]));
        assert_eq!(found.unmapped, BTreeSet::new());
        // Files without a license leave the list incomplete, which has to be visible.
        let found = parse(&format!("{text}\nFiles: y\nCopyright: B\n")).expect("format 1.0");
        assert_eq!(found.spdx, BTreeSet::from([choice]));
        assert_eq!(found.unmapped, BTreeSet::from(["unnamed".to_string()]));
    }

    #[test]
    fn package_names_cannot_leave_the_documentation_folder() {
        assert_eq!(
            package_of("usr/share/doc/libstdc++6/copyright"),
            Some("libstdc++6")
        );
        for path in [
            "usr/share/doc/../copyright",
            "usr/share/doc/a/b/copyright",
            "usr/share/doc//copyright",
            "opt/usr/share/doc/a/copyright",
        ] {
            assert_eq!(package_of(path), None, "{path}");
        }
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("usr/share/doc/a")).expect("mkdir");
        fs::write(dir.path().join("usr/share/doc/a/copyright"), b"x").expect("write");
        assert_eq!(read_from_root(dir.path(), "a").as_deref(), Some(&b"x"[..]));
        assert_eq!(read_from_root(dir.path(), "b"), None);
    }

    #[test]
    fn a_copyright_file_is_read_once_for_all_versions_and_its_licenses_are_limited() {
        let package = |i: usize| Component {
            name: "a".to_string(),
            purl: Some(format!("pkg:deb/debian/a@{i}")),
            ..serde_json::from_str(r#"{"name": "a"}"#).expect("component")
        };
        // Choices between the same few licenses, all of them different.
        let ids = ["MIT", "ISC", "Zlib", "NTP", "X11"];
        let choice = |i: usize| {
            let digits = (0..5).map(|at| ids[i / ids.len().pow(at) % ids.len()]);
            digits.collect::<Vec<_>>().join(" or ")
        };
        let text = |licenses: usize| -> Vec<u8> {
            let files = (0..licenses).map(|i| format!("Files: *\nLicense: {}\n\n", choice(i)));
            format!("{HEADER}{}", files.collect::<String>()).into_bytes()
        };
        let reads = std::cell::Cell::new(0);
        let read = |bytes: &[u8]| {
            reads.set(reads.get() + 1);
            Some(bytes.to_vec())
        };

        let mut components: Vec<Component> = (0..1000).map(package).collect();
        let (few, many) = (text(3), text(MAX_LICENSES + 7));
        assert_eq!(add_licenses(&mut components, |_| read(&few)), None);
        assert_eq!(reads.get(), 1);
        assert!(components.iter().all(|c| c.licenses.len() == 3));
        assert!(components.iter().all(|c| c.properties.is_empty()));

        let mut components: Vec<Component> = (0..3000).map(package).collect();
        let unread = add_licenses(&mut components, |_| read(&many)).expect("limit");
        assert_eq!(reads.get(), 2);
        assert_eq!(unread.path, "usr/share/doc");
        assert!(unread.reason.contains("64 MiB"), "{}", unread.reason);
        assert_eq!(components[0].licenses.len(), MAX_LICENSES);
        assert_eq!(components[0].properties[UNMAPPED_PROP], "and 7 more");
        assert!(components[2999].licenses.is_empty());
    }
}
