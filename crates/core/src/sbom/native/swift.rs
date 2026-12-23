//! Pure-Rust parser for Swift Package Manager `Package.resolved`.

use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    make_library_component, make_skipped_component, with_repository, without_userinfo,
};
use crate::sbom::purl::percent_encode;

/// Parses Swift Package Manager `Package.resolved` (v1 to v3 JSON).
#[derive(Debug, Default, Clone, Copy)]
pub struct SwiftResolvedParser;

/// Host and path of a repository, as in the PURL of a Swift package: `github.com/apple/swift-nio`
/// for `https://github.com/apple/swift-nio.git` and `git@github.com:apple/swift-nio.git`. `None` when
/// `location` does not name a host and a path on it.
fn repository_path(location: &str) -> Option<String> {
    let location = without_userinfo(location.trim());
    let (host, path) = match location.split_once("://") {
        Some(("https" | "http" | "ssh" | "git" | "git+ssh" | "git+https", rest)) => {
            rest.split_once('/')?
        }
        Some(_) => return None,
        None => {
            let (host, path) = location.split_once(':')?;
            (host.rsplit('@').next().unwrap_or(host), path)
        }
    };
    let host = host.to_ascii_lowercase();
    let host = [":443", ":22"]
        .iter()
        .find_map(|port| host.strip_suffix(port))
        .unwrap_or(&host);
    // A drive letter is no host.
    if host.len() < 2 || host.contains(['/', '\\']) || host.starts_with(['.', ':']) {
        return None;
    }
    let host = match host {
        "www.github.com" => "github.com",
        host => host,
    };
    let path = path.split(['?', '#']).next()?.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut out = percent_encode(host);
    for part in path.split('/').filter(|part| !part.is_empty()) {
        if matches!(part, "." | "..") {
            return None;
        }
        out.push('/');
        out.push_str(&percent_encode(part));
    }
    out.contains('/').then_some(out)
}

fn pin_component(pin: &Value) -> Option<Component> {
    let text = |value: &Value, key: &str| -> Option<String> {
        let text = value.get(key)?.as_str()?.trim();
        (!text.is_empty()).then(|| text.to_string())
    };
    let location = text(pin, "location")
        .or_else(|| text(pin, "repositoryURL"))
        .unwrap_or_default();
    let name = text(pin, "identity")
        .or_else(|| text(pin, "package"))
        .or_else(|| (!location.is_empty()).then(|| location.clone()))?;
    let state = pin.get("state").unwrap_or(&Value::Null);
    let kind = pin.get("kind").and_then(Value::as_str);
    let skipped = |version: Option<&str>, reason: &str| {
        let comp = make_skipped_component("swift", &name, version, reason);
        with_repository(comp, &location)
    };
    let Some(version) = text(state, "version") else {
        // A branch says less than the revision that is checked out.
        let revision = text(state, "revision");
        let reason = "pinned to a Git revision, not to a release";
        return Some(match (revision, text(state, "branch")) {
            (Some(revision), _) => skipped(Some(&revision), reason),
            (None, Some(branch)) => skipped(None, &format!("version not pinned (`{branch}`)")),
            (None, None) => skipped(None, "no version in the lockfile"),
        });
    };
    let repository = match kind {
        Some("registry") => {
            let reason = "from a Swift package registry, which names no repository";
            return Some(skipped(Some(&version), reason));
        }
        Some("localSourceControl") => None,
        _ => repository_path(&location),
    };
    Some(match repository {
        Some(path) => {
            let purl = format!("pkg:swift/{path}@{version}");
            with_repository(make_library_component(&name, &version, &purl), &location)
        }
        None if location.is_empty() => skipped(Some(&version), "no repository in the lockfile"),
        None => skipped(Some(&version), "from a repository that is not on a server"),
    })
}

impl LockfileParser for SwiftResolvedParser {
    fn ecosystem(&self) -> &'static str {
        "swift"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Package.resolved")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(root) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let pins = root
            .get("pins")
            .or_else(|| root.get("object")?.get("pins"))
            .and_then(Value::as_array);
        pins.into_iter()
            .flatten()
            .filter_map(pin_component)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::util::VCS_URL_PROP;

    #[test]
    fn repositories_become_the_namespace_of_the_purl() {
        for (location, path) in [
            (
                "https://github.com/weichsel/ZIPFoundation.git",
                Some("github.com/weichsel/ZIPFoundation"),
            ),
            (
                "https://github.com/vapor/vapor/",
                Some("github.com/vapor/vapor"),
            ),
            (
                "git@github.com:apple/swift-nio.git",
                Some("github.com/apple/swift-nio"),
            ),
            (
                "ssh://git@GitHub.com:22/apple/swift-nio.git",
                Some("github.com/apple/swift-nio"),
            ),
            (
                "https://u:SECRET@git.example:8443/a/b/c.git?t=SECRET",
                Some("git.example%3A8443/a/b/c"),
            ),
            ("https://github.com", None),
            ("https://github.com/", None),
            ("https://github.com/a/../b", None),
            ("file:///srv/a", None),
            ("/srv/git/a", None),
            ("../a", None),
            ("C:\\src\\a", None),
            ("", None),
        ] {
            assert_eq!(repository_path(location).as_deref(), path, "{location}");
        }
    }

    /// Entries of `Package.resolved` of realm/SwiftLint, and ones changed to the other kinds.
    #[test]
    fn every_pin_is_listed_and_only_releases_of_a_repository_get_a_purl() {
        let v2 = r#"{ "pins" : [
            { "identity" : "cryptoswift", "kind" : "remoteSourceControl",
              "location" : "https://github.com/krzyzanowskim/CryptoSwift.git",
              "state" : { "revision" : "f2a627b84c1ff96f21ac2fcb623ab36142dd5512", "version" : "1.10.0" } },
            { "identity" : "swift-log", "kind" : "remoteSourceControl",
              "location" : "https://github.com/apple/swift-log.git",
              "state" : { "branch" : "main", "revision" : "b823735d" } },
            { "identity" : "local", "kind" : "localSourceControl", "location" : "/srv/local",
              "state" : { "revision" : "ab", "version" : "1.0.0" } },
            { "identity" : "mona.LinkedList", "kind" : "registry", "location" : "",
              "state" : { "version" : "1.2.0" } } ], "version" : 2 }"#;
        let comps = SwiftResolvedParser.parse(v2);
        let versions: Vec<_> = comps
            .iter()
            .map(|c| c.version.as_deref().unwrap_or(""))
            .collect();
        assert_eq!(versions, ["1.10.0", "b823735d", "1.0.0", "1.2.0"]);
        let purls: Vec<_> = comps.iter().filter_map(|c| c.purl.as_deref()).collect();
        assert_eq!(
            purls,
            ["pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.10.0"]
        );
        assert_eq!(
            comps[1].properties[VCS_URL_PROP],
            "https://github.com/apple/swift-log"
        );
        assert!(comps[1..].iter().all(|c| c.skipped_reason.is_some()));

        let v1 = r#"{ "object": { "pins": [ { "package": "vapor",
            "repositoryURL": "https://github.com/vapor/vapor.git",
            "state": { "branch": null, "revision": "ab", "version": "4.84.1" } } ] }, "version": 1 }"#;
        assert_eq!(
            SwiftResolvedParser.parse(v1)[0].purl.as_deref(),
            Some("pkg:swift/github.com/vapor/vapor@4.84.1")
        );
    }
}
