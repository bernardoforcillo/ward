//! What identifies the container image an SBOM describes.
//!
//! Everything here is read from the image: its manifest, its config and its `os-release` file. What
//! an image does not state stays empty and is not written.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::sbom::native::container::ImageReference;
use crate::sbom::purl::percent_encode;

/// Most labels that are recorded. Any image author can add as many as fit in 16 MiB.
const MAX_LABELS: usize = 100;
/// Most bytes of a recorded value. A longer label is counted, not cut: it would no longer be what
/// the image states.
const MAX_TEXT: usize = 2048;

/// Property prefix of what is written about an image.
const PREFIX: &str = "ward:image:";
/// `bom-ref` of the operating system of an image. It is no package, so nothing is looked up for it.
const OS_REF: &str = "ward:operating-system";

/// The scanned container image, as its own documents state it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImageIdentity {
    /// Repository the image was pulled from, such as `docker.io/library/busybox`. Only known for an
    /// image from a registry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository_url: Option<String>,
    /// Tag the image was pulled by. It can point to another image later.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// Digest of the scanned manifest, which is that of one platform. A `docker save` archive has no
    /// manifest with a digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// Digest of the image config, which Docker shows as the image ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// Operating system the image runs on, such as `linux`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Processor architecture, such as `amd64`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Variant of the architecture, such as `v8`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Digests of the layers as the manifest lists them, the base layer first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
    /// Digests of the uncompressed layers, for an archive without a manifest that lists digests.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diff_ids: Vec<String>,
    /// `ID` of the `os-release` file, such as `alpine`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    /// `VERSION_ID` of the `os-release` file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution_version: Option<String>,
    /// `PRETTY_NAME` of the `os-release` file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution_name: Option<String>,
    /// Labels of the image config. The author of the image states them, and base images pass theirs
    /// on; nobody checked them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// How many labels are not in [`Self::labels`], because there are too many or they are too long.
    #[serde(skip_serializing_if = "is_zero")]
    pub labels_left_out: usize,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// A stated value fit for a report: not empty, not oversized, and without control characters.
fn stated(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= MAX_TEXT)
        .then(|| value.replace(char::is_control, "\u{FFFD}"))
}

impl ImageIdentity {
    /// Record the distribution that an `os-release` file names.
    pub(crate) fn set_distribution(
        &mut self,
        id: Option<&str>,
        version: Option<&str>,
        name: Option<&str>,
    ) {
        self.distribution = id.and_then(stated);
        self.distribution_version = version.and_then(stated);
        self.distribution_name = name.and_then(stated);
    }

    /// Record the registry the image was pulled from. The tag is that of the reference, if it has one.
    pub(crate) fn set_reference(&mut self, image: &ImageReference) {
        // The API of Docker Hub has another host than its image names.
        let registry = match image.registry.as_str() {
            "registry-1.docker.io" => "docker.io",
            other => other,
        };
        self.repository_url = Some(format!("{registry}/{}", image.repository));
        self.tag = (!image.reference.contains(':')).then(|| image.reference.clone());
    }

    /// Record platform and labels from the image config.
    pub(crate) fn read_config(&mut self, config: &Value) {
        let text = |key: &str| config.get(key).and_then(Value::as_str).and_then(stated);
        self.os = text("os");
        self.architecture = text("architecture");
        self.variant = text("variant");
        let labels = config.get("config").and_then(|c| c.get("Labels"));
        for (key, value) in labels.and_then(Value::as_object).into_iter().flatten() {
            match (stated(key), value.as_str()) {
                // An empty value says nothing.
                (_, Some(value)) if value.trim().is_empty() => {}
                (Some(key), Some(value)) if self.labels.len() < MAX_LABELS => match stated(value) {
                    Some(value) => {
                        self.labels.insert(key, value);
                    }
                    None => self.labels_left_out += 1,
                },
                _ => self.labels_left_out += 1,
            }
        }
    }

    /// `linux/amd64` or `linux/arm64/v8`. `None` unless the image states system and architecture.
    pub fn platform(&self) -> Option<String> {
        let mut platform = format!("{}/{}", self.os.as_ref()?, self.architecture.as_ref()?);
        if let Some(variant) = &self.variant {
            platform.push('/');
            platform.push_str(variant);
        }
        Some(platform)
    }

    /// Package URL of the image. `None` without a repository or a manifest digest, which the `oci`
    /// type needs for its name and version.
    pub fn purl(&self) -> Option<String> {
        let repository = self.repository_url.as_deref()?;
        let digest = self.manifest_digest.as_deref()?;
        let name = repository.rsplit('/').next()?.to_lowercase();
        let path: Vec<String> = repository.split('/').map(percent_encode).collect();
        let mut purl = format!(
            "pkg:oci/{}@{}?",
            percent_encode(&name),
            percent_encode(digest)
        );
        // Qualifiers are sorted by name.
        if let Some(arch) = &self.architecture {
            purl.push_str(&format!("arch={}&", percent_encode(arch)));
        }
        purl.push_str(&format!("repository_url={}", path.join("/")));
        if let Some(tag) = &self.tag {
            purl.push_str(&format!("&tag={}", percent_encode(tag)));
        }
        Some(purl)
    }

    /// CycloneDX name of the hash algorithm of the manifest digest, and its value.
    pub(crate) fn manifest_hash(&self) -> Option<(&'static str, &str)> {
        let (algorithm, value) = self.manifest_digest.as_deref()?.split_once(':')?;
        match algorithm {
            "sha256" => Some(("SHA-256", value)),
            "sha512" => Some(("SHA-512", value)),
            _ => None,
        }
    }

    /// What is written besides PURL and hash, by name and in a fixed order. A name can repeat.
    fn facts(&self) -> Vec<(String, String)> {
        let mut facts: Vec<(String, String)> = Vec::new();
        let platform = self.platform();
        for (name, value) in [
            ("manifest-digest", &self.manifest_digest),
            ("repository", &self.repository_url),
            ("tag", &self.tag),
            ("platform", &platform),
            ("id", &self.image_id),
        ] {
            facts.extend(value.clone().map(|value| (name.to_string(), value)));
        }
        let layers = self.layers.iter().map(|digest| ("layer", digest));
        let diff_ids = self.diff_ids.iter().map(|digest| ("diff-id", digest));
        facts.extend(
            layers
                .chain(diff_ids)
                .map(|(name, digest)| (name.to_string(), digest.clone())),
        );
        let labels = self.labels.iter();
        facts.extend(labels.map(|(key, value)| (format!("label:{key}"), value.clone())));
        if self.labels_left_out > 0 {
            facts.push((
                "labels-left-out".to_string(),
                self.labels_left_out.to_string(),
            ));
        }
        facts
    }

    /// CycloneDX properties of the described image.
    pub(crate) fn cyclonedx_properties(&self) -> Vec<Value> {
        self.facts()
            .into_iter()
            .map(|(name, value)| json!({ "name": format!("{PREFIX}{name}"), "value": value }))
            .collect()
    }

    /// The operating system as a CycloneDX component.
    pub(crate) fn cyclonedx_os(&self) -> Option<Value> {
        let id = self.distribution.as_ref()?;
        let mut os = json!({ "type": "operating-system", "bom-ref": OS_REF, "name": id });
        if let Some(version) = &self.distribution_version {
            os["version"] = json!(version);
        }
        if let Some(name) = &self.distribution_name {
            os["description"] = json!(name);
        }
        Some(os)
    }

    /// The same facts as text, for SPDX, which has no fields for them.
    pub(crate) fn comment(&self) -> String {
        let mut lines = vec!["Container image, as its manifest and config state it.".to_string()];
        if let Some(id) = &self.distribution {
            let mut os = format!("operating-system: {id}");
            if let Some(version) = &self.distribution_version {
                os.push_str(&format!(" {version}"));
            }
            if let Some(name) = &self.distribution_name {
                os.push_str(&format!(" ({name})"));
            }
            lines.push(os);
        }
        let facts = self.facts().into_iter();
        lines.extend(facts.map(|(name, value)| format!("{name}: {value}")));
        lines.join("\n")
    }
}

/// Whether a CycloneDX component is the operating system that Ward itself wrote for an image. It is
/// no package, so a scan of that SBOM neither lists nor looks it up.
pub(crate) fn is_image_os(component: &Map<String, Value>) -> bool {
    let is = |key: &str, value: &str| component.get(key).and_then(Value::as_str) == Some(value);
    is("type", "operating-system") && is("bom-ref", OS_REF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pulled(reference: &str) -> ImageIdentity {
        let mut image = ImageIdentity {
            manifest_digest: Some(format!("sha256:{}", "a".repeat(64))),
            ..ImageIdentity::default()
        };
        let parsed = crate::sbom::native::container::parse_image_reference(reference);
        image.set_reference(&parsed.expect("reference"));
        image
    }

    #[test]
    fn the_purl_names_digest_repository_architecture_and_tag() {
        let digest = "a".repeat(64);
        let mut image = pulled("busybox:latest");
        image.architecture = Some("amd64".to_string());
        assert_eq!(
            image.purl().expect("purl"),
            format!(
                "pkg:oci/busybox@sha256%3A{digest}?arch=amd64&repository_url=docker.io/library/busybox&tag=latest"
            )
        );
        // A reference by digest has no tag, and a port must not end the value.
        let image = pulled(&format!(
            "localhost:5000/team/app@sha256:{}",
            "b".repeat(64)
        ));
        assert_eq!(
            image.purl().expect("purl"),
            format!("pkg:oci/app@sha256%3A{digest}?repository_url=localhost%3A5000/team/app")
        );
        // Without a digest or a repository there is nothing to name the image by.
        assert_eq!(ImageIdentity::default().purl(), None);
        let mut image = pulled("busybox");
        image.manifest_digest = None;
        assert_eq!(image.purl(), None);
    }

    #[test]
    fn labels_are_bounded_and_never_cut() {
        let mut labels = Map::new();
        labels.insert("a-long".to_string(), json!("x".repeat(MAX_TEXT + 1)));
        labels.insert("a-bad\u{1b}[2J".to_string(), json!("line\nbreak"));
        labels.insert("a-empty".to_string(), json!(""));
        labels.insert("a-number".to_string(), json!(3));
        for n in 0..MAX_LABELS {
            labels.insert(format!("b{n:04}"), json!("v"));
        }
        let mut image = ImageIdentity::default();
        image.read_config(&json!({ "os": "linux", "config": { "Labels": labels } }));
        assert_eq!(image.labels.len(), MAX_LABELS);
        // Too long, no text, and one over the limit.
        assert_eq!(image.labels_left_out, 3);
        assert_eq!(image.labels["a-bad\u{FFFD}[2J"], "line\u{FFFD}break");
        // No architecture is stated, so none is made up.
        assert_eq!(image.platform(), None);
        for config in [json!(null), json!([]), json!({"config": {"Labels": null}})] {
            let mut image = ImageIdentity::default();
            image.read_config(&config);
            assert_eq!(image, ImageIdentity::default());
        }
    }
}
