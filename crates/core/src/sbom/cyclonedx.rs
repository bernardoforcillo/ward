//! CycloneDX 1.4–1.6 parsing and serialization with full `dependencies` graph support.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::models::{Component, SbomDocument, SbomEntity, SbomMetadata, SbomTool};
use crate::sbom::native::util::VCS_URL_PROP;
use crate::sbom::purl::{normalize_purl, synthesize_purl};

pub(crate) fn is_unknown_license(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NOASSERTION")
}

/// Whether `content` is a well-formed hex digest for `alg` (a malformed one would make the whole
/// SBOM schema-invalid, so it is dropped instead of written).
pub(crate) fn is_valid_hash(alg: &str, content: &str) -> bool {
    let expected = match alg.to_ascii_uppercase().replace('-', "").as_str() {
        "MD5" => Some(32),
        "SHA1" => Some(40),
        "SHA256" | "SHA3256" => Some(64),
        "SHA384" | "SHA3384" => Some(96),
        "SHA512" | "SHA3512" => Some(128),
        _ => None,
    };
    content.bytes().all(|b| b.is_ascii_hexdigit())
        && match expected {
            Some(len) => content.len() == len,
            None => matches!(content.len(), 32 | 40 | 64 | 96 | 128),
        }
}

/// SPDX license identifiers (and exception ids) accepted by the CycloneDX schema.
static SPDX_IDS: &str = include_str!("spdx_license_ids.txt");

/// Canonical (correctly cased) SPDX id for `candidate`, if it is a known identifier.
fn canonical_spdx_id(candidate: &str) -> Option<&'static str> {
    static INDEX: std::sync::OnceLock<HashMap<String, &'static str>> = std::sync::OnceLock::new();
    INDEX
        .get_or_init(|| {
            SPDX_IDS
                .lines()
                .map(|id| (id.to_ascii_lowercase(), id))
                .collect()
        })
        .get(&candidate.to_ascii_lowercase())
        .copied()
}

/// Normalize a declared license string into an SPDX-style expression.
///
/// Cargo writes dual licenses as `MIT/Apache-2.0`; SPDX expects `MIT OR Apache-2.0`.
pub(crate) fn normalize_license_expression(license: &str) -> String {
    let license = license.trim();
    if license.contains('/') && !license.contains(char::is_whitespace) {
        license.replace('/', " OR ")
    } else {
        license.to_string()
    }
}

/// Whether a [`canonical_spdx_id`] names a license exception, valid only after `WITH`.
fn is_license_exception(id: &str) -> bool {
    matches!(
        id,
        "GPL-CC-1.0" | "Linux-syscall-note" | "LLGPL" | "SHL-2.0" | "SHL-2.1"
    ) || id.contains("exception") && !id.contains("-with-")
}

/// Operand of a license expression: a listed id, an id with the `+` operator, or a `LicenseRef-`.
fn spdx_license_operand(token: &str) -> Option<String> {
    if let Some(custom) = token.strip_prefix("LicenseRef-") {
        let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
        return (!custom.is_empty() && custom.bytes().all(valid)).then(|| token.to_string());
    }
    let license = |id: &str| canonical_spdx_id(id).filter(|id| !is_license_exception(id));
    if let Some(id) = license(token) {
        return Some(id.to_string());
    }
    license(token.strip_suffix('+')?).map(|id| format!("{id}+"))
}

/// `license` as a valid SPDX license expression with canonical identifiers, or `None` when it is
/// free text (`SEE LICENSE IN LICENSE`), which SPDX validators reject.
pub(crate) fn spdx_license_expression(license: &str) -> Option<String> {
    let spaced = normalize_license_expression(license)
        .replace('(', " ( ")
        .replace(')', " ) ");
    let mut out = String::new();
    let mut depth = 0usize;
    // `true` where the grammar wants a license or `(`, `false` where it wants an operator or `)`.
    let mut wants_operand = true;
    let mut tokens = spaced.split_whitespace();
    while let Some(token) = tokens.next() {
        match (wants_operand, token.to_ascii_uppercase().as_str()) {
            (true, "(") => {
                depth += 1;
                out.push('(');
            }
            (true, _) => {
                out.push_str(&spdx_license_operand(token)?);
                wants_operand = false;
            }
            (false, ")") => {
                depth = depth.checked_sub(1)?;
                out.push(')');
            }
            (false, "WITH") => {
                let exception = canonical_spdx_id(tokens.next()?)?;
                if out.ends_with(')') || !is_license_exception(exception) {
                    return None;
                }
                out.push_str(" WITH ");
                out.push_str(exception);
            }
            (false, operator @ ("AND" | "OR")) => {
                out.push_str(&format!(" {operator} "));
                wants_operand = true;
            }
            (false, _) => return None,
        }
    }
    (!wants_operand && depth == 0).then_some(out)
}

/// CycloneDX license entry: an `expression` for compound licenses, an `id` only for a known
/// SPDX identifier, and a free-form `name` otherwise (an unknown `id` is schema-invalid).
fn license_to_cdx(license: &str) -> Value {
    let normalized = normalize_license_expression(license);
    let compound = [" AND ", " OR ", " WITH "]
        .iter()
        .any(|op| normalized.contains(op))
        || normalized.starts_with('(');
    if compound {
        json!({ "expression": normalized })
    } else if let Some(id) = canonical_spdx_id(&normalized) {
        json!({ "license": { "id": id } })
    } else {
        json!({ "license": { "name": normalized } })
    }
}

fn licenses_from_cdx(raw: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(items) = raw.and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        if let Some(s) = item.as_str() {
            if !is_unknown_license(s) {
                out.push(s.to_string());
            }
            continue;
        }
        let Some(obj) = item.as_object() else {
            continue;
        };
        let license_obj = obj.get("license").and_then(Value::as_object).unwrap_or(obj);
        if let Some(ident) = license_obj
            .get("id")
            .or_else(|| license_obj.get("name"))
            .and_then(Value::as_str)
            && !is_unknown_license(ident)
        {
            out.push(ident.to_string());
        }
        if let Some(expr) = obj.get("expression").and_then(Value::as_str)
            && !is_unknown_license(expr)
        {
            out.push(expr.to_string());
        }
    }
    out
}

fn hashes_from_cdx(raw: Option<&Value>) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    let Some(items) = raw.and_then(Value::as_array) else {
        return hashes;
    };
    for item in items {
        if let Some(obj) = item.as_object()
            && let (Some(alg), Some(content)) = (
                obj.get("alg").and_then(Value::as_str),
                obj.get("content").and_then(Value::as_str),
            )
            && !alg.is_empty()
            && !content.is_empty()
        {
            hashes.insert(alg.to_string(), content.to_string());
        }
    }
    hashes
}

fn properties_from_cdx(raw: Option<&Value>) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    let Some(items) = raw.and_then(Value::as_array) else {
        return props;
    };
    for item in items {
        if let Some(obj) = item.as_object()
            && let (Some(name), Some(val)) = (
                obj.get("name").and_then(Value::as_str),
                obj.get("value").and_then(Value::as_str),
            )
            && !name.is_empty()
        {
            props.insert(name.to_string(), val.to_string());
        }
    }
    props
}

fn entity_from_cdx(raw: Option<&Value>) -> Option<SbomEntity> {
    let obj = raw?.as_object()?;
    let name = obj.get("name").and_then(Value::as_str)?.trim();
    if name.is_empty() {
        return None;
    }
    let email = obj
        .get("email")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("contact")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("email"))
                .and_then(Value::as_str)
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let url = obj
        .get("url")
        .and_then(|u| {
            u.as_str()
                .or_else(|| u.as_array().and_then(|a| a.first()).and_then(Value::as_str))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Some(SbomEntity {
        name: name.to_string(),
        email,
        url,
    })
}

fn entity_to_cdx_supplier(entity: &SbomEntity) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(entity.name));
    if let Some(url) = &entity.url {
        obj.insert("url".to_string(), json!([url]));
    }
    if let Some(email) = &entity.email {
        obj.insert("contact".to_string(), json!([{ "email": email }]));
    }
    Value::Object(obj)
}

fn entity_to_cdx_author(entity: &SbomEntity) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(entity.name));
    if let Some(email) = &entity.email {
        obj.insert("email".to_string(), json!(email));
    }
    Value::Object(obj)
}

/// Infer a default BSI TR-03183-2 component supplier + registry URL from its PURL when absent.
pub(crate) fn infer_component_supplier(component: &Component) -> SbomEntity {
    if let Some(sup) = &component.supplier {
        return sup.clone();
    }
    let Some(purl) = component.purl.as_deref() else {
        return SbomEntity {
            name: "Unknown".to_string(),
            email: None,
            url: None,
        };
    };
    let rest = purl.strip_prefix("pkg:").unwrap_or("");
    let (ptype, after) = rest.split_once('/').unwrap_or((rest, ""));
    let path_only = after.split('@').next().unwrap_or(after);
    match ptype {
        "cargo" => SbomEntity {
            name: "crates.io".to_string(),
            email: None,
            url: Some(format!("https://crates.io/crates/{}", component.name)),
        },
        "npm" => SbomEntity {
            name: "npm".to_string(),
            email: None,
            url: Some(format!("https://www.npmjs.com/package/{}", component.name)),
        },
        "pypi" => SbomEntity {
            name: "PyPI".to_string(),
            email: None,
            url: Some(format!("https://pypi.org/project/{}/", component.name)),
        },
        "golang" => SbomEntity {
            name: "Go Module Proxy".to_string(),
            email: None,
            url: Some(format!("https://pkg.go.dev/{path_only}")),
        },
        "maven" => SbomEntity {
            name: "Maven Central".to_string(),
            email: None,
            url: Some("https://central.sonatype.com/".to_string()),
        },
        "nuget" => SbomEntity {
            name: "NuGet".to_string(),
            email: None,
            url: Some(format!("https://www.nuget.org/packages/{}", component.name)),
        },
        "composer" => SbomEntity {
            name: "Packagist".to_string(),
            email: None,
            url: Some(format!("https://packagist.org/packages/{}", component.name)),
        },
        "gem" => SbomEntity {
            name: "RubyGems".to_string(),
            email: None,
            url: Some(format!("https://rubygems.org/gems/{}", component.name)),
        },
        "conan" => SbomEntity {
            name: "ConanCenter".to_string(),
            email: None,
            url: Some(format!(
                "https://conan.io/center/recipes/{}",
                component.name
            )),
        },
        "github" => {
            let owner = path_only.split('/').next().unwrap_or("GitHub");
            SbomEntity {
                name: owner.to_string(),
                email: None,
                url: Some(format!("https://github.com/{path_only}")),
            }
        }
        "deb" => SbomEntity {
            name: "Debian / Ubuntu".to_string(),
            email: None,
            url: Some("https://packages.debian.org/".to_string()),
        },
        "apk" => SbomEntity {
            name: "Alpine Linux".to_string(),
            email: None,
            url: Some("https://pkgs.alpinelinux.org/".to_string()),
        },
        "generic" => {
            let ns = path_only.split('/').next().unwrap_or("");
            match ns {
                "arduino" => SbomEntity {
                    name: "Arduino".to_string(),
                    email: None,
                    url: Some("https://www.arduino.cc/reference/en/libraries/".to_string()),
                },
                "platformio" => SbomEntity {
                    name: "PlatformIO Registry".to_string(),
                    email: None,
                    url: Some("https://registry.platformio.org/".to_string()),
                },
                "zephyr" => SbomEntity {
                    name: "Zephyr Project".to_string(),
                    email: None,
                    url: Some("https://zephyrproject.org/".to_string()),
                },
                "espidf" => SbomEntity {
                    name: "ESP-IDF Component Registry".to_string(),
                    email: None,
                    url: Some("https://components.espressif.com/".to_string()),
                },
                "opkg" => SbomEntity {
                    name: "OpenWrt / opkg".to_string(),
                    email: None,
                    url: Some("https://openwrt.org/packages/start".to_string()),
                },
                "vcpkg" => SbomEntity {
                    name: "vcpkg".to_string(),
                    email: None,
                    url: Some("https://vcpkg.io/".to_string()),
                },
                _ => SbomEntity {
                    name: if ns.is_empty() {
                        "Unknown".to_string()
                    } else {
                        ns.to_string()
                    },
                    email: None,
                    url: None,
                },
            }
        }
        _ => SbomEntity {
            name: ptype.to_string(),
            email: None,
            url: None,
        },
    }
}

/// Build CycloneDX 1.6 `externalReferences` (`distribution` and `vcs` URIs) for BSI TR-03183-2.
fn infer_external_references(component: &Component) -> Vec<Value> {
    let mut refs: Vec<Value> = Vec::new();
    let mut dist_url: Option<String> = None;
    let mut vcs_url: Option<String> = component
        .properties
        .get(VCS_URL_PROP)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(purl) = component.purl.as_deref() {
        let rest = purl.strip_prefix("pkg:").unwrap_or("");
        let (ptype, after) = rest.split_once('/').unwrap_or((rest, ""));
        let path_only = after
            .split('@')
            .next()
            .unwrap_or(after)
            .split('?')
            .next()
            .unwrap_or(after);
        let ver = component.version.as_deref();

        dist_url = match ptype {
            "cargo" => Some(match ver {
                Some(v) => format!("https://crates.io/crates/{}/{v}", component.name),
                None => format!("https://crates.io/crates/{}", component.name),
            }),
            "npm" => Some(match ver {
                Some(v) => format!("https://www.npmjs.com/package/{path_only}/v/{v}"),
                None => format!("https://www.npmjs.com/package/{path_only}"),
            }),
            "pypi" => Some(match ver {
                Some(v) => format!("https://pypi.org/project/{}/{v}/", component.name),
                None => format!("https://pypi.org/project/{}/", component.name),
            }),
            "golang" => Some(match ver {
                Some(v) => format!("https://pkg.go.dev/{path_only}@{v}"),
                None => format!("https://pkg.go.dev/{path_only}"),
            }),
            "maven" => Some(format!("https://central.sonatype.com/artifact/{path_only}")),
            "nuget" => Some(match ver {
                Some(v) => format!("https://www.nuget.org/packages/{}/{v}", component.name),
                None => format!("https://www.nuget.org/packages/{}", component.name),
            }),
            "composer" => Some(format!("https://packagist.org/packages/{path_only}")),
            "gem" => Some(match ver {
                Some(v) => format!("https://rubygems.org/gems/{}/versions/{v}", component.name),
                None => format!("https://rubygems.org/gems/{}", component.name),
            }),
            "conan" => Some(format!(
                "https://conan.io/center/recipes/{}",
                component.name
            )),
            "github" => Some(format!("https://github.com/{path_only}")),
            _ => None,
        };

        if vcs_url.is_none() {
            if ptype == "github" && !path_only.is_empty() {
                vcs_url = Some(format!("https://github.com/{path_only}"));
            } else if ptype == "golang"
                && (path_only.starts_with("github.com/") || path_only.starts_with("gitlab.com/"))
            {
                let mut segs = path_only.split('/');
                if let (Some(host), Some(owner), Some(repo)) =
                    (segs.next(), segs.next(), segs.next())
                {
                    vcs_url = Some(format!("https://{host}/{owner}/{repo}"));
                }
            }
        }
    }

    if let Some(url) = dist_url {
        refs.push(json!({ "type": "distribution", "url": url }));
    }
    if let Some(url) = vcs_url {
        refs.push(json!({ "type": "vcs", "url": url }));
    }
    refs
}

/// Build BSI TR-03183-2 component properties (`bsi:component:*`), preserving any explicit overrides.
fn effective_bsi_properties(component: &Component) -> BTreeMap<String, String> {
    let mut props = component.properties.clone();
    props.remove(VCS_URL_PROP);
    let ver = component.version.as_deref().unwrap_or("unknown");
    let purl = component.purl.as_deref().unwrap_or("");
    let is_archive = purl.starts_with("pkg:cargo/")
        || purl.starts_with("pkg:npm/")
        || purl.starts_with("pkg:pypi/")
        || purl.starts_with("pkg:maven/")
        || purl.starts_with("pkg:nuget/")
        || purl.starts_with("pkg:gem/")
        || purl.starts_with("pkg:deb/")
        || purl.starts_with("pkg:apk/")
        || purl.starts_with("pkg:generic/opkg/")
        || purl.starts_with("pkg:conan/");
    let ext = if purl.starts_with("pkg:cargo/") {
        ".crate"
    } else if purl.starts_with("pkg:npm/") {
        ".tgz"
    } else if purl.starts_with("pkg:pypi/") {
        ".whl"
    } else if purl.starts_with("pkg:maven/") {
        ".jar"
    } else if purl.starts_with("pkg:nuget/") {
        ".nupkg"
    } else if purl.starts_with("pkg:gem/") {
        ".gem"
    } else if purl.starts_with("pkg:deb/") {
        ".deb"
    } else if purl.starts_with("pkg:apk/") {
        ".apk"
    } else if purl.starts_with("pkg:generic/opkg/") {
        ".ipk"
    } else {
        ""
    };
    let safe_name = component.name.rsplit('/').next().unwrap_or(&component.name);
    props
        .entry("bsi:component:filename".to_string())
        .or_insert_with(|| format!("{safe_name}-{ver}{ext}"));
    props
        .entry("bsi:component:executable".to_string())
        .or_insert_with(|| {
            if component.component_type == "application" {
                "executable".to_string()
            } else {
                "non-executable".to_string()
            }
        });
    props
        .entry("bsi:component:archive".to_string())
        .or_insert_with(|| {
            if is_archive {
                "archive".to_string()
            } else {
                "no archive".to_string()
            }
        });
    props
        .entry("bsi:component:structured".to_string())
        .or_insert_with(|| "structured".to_string());
    if component.supplier.is_none() {
        props
            .entry("ward:supplier:source".to_string())
            .or_insert_with(|| "registry-fallback".to_string());
    }
    props
}

/// Report BSI TR-03183-2 field completeness gaps on an [`SbomDocument`].
///
/// Flags components with missing license metadata (which are omitted from CycloneDX `licenses`
/// rather than written as `NOASSERTION`) and components whose `supplier` fell back to the
/// package registry instead of an explicit component creator/author.
pub fn bsi_compliance_warnings(document: &SbomDocument) -> Vec<String> {
    use crate::sbom::compliance::{Check, Profile, run_check};
    [Check::ComponentLicense, Check::ComponentSupplier]
        .into_iter()
        .filter_map(|check| run_check(check, document))
        .map(|msg| format!("{}: {msg}", Profile::Bsi.label()))
        .collect()
}

/// Load a CycloneDX JSON file directly if `path` is a readable file with `"bomFormat": "CycloneDX"`.
pub fn load_cyclonedx_file(path: &Path) -> Option<Map<String, Value>> {
    if !path.is_file() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let Value::Object(map) = serde_json::from_str::<Value>(&text).ok()? else {
        return None;
    };
    let is_cdx = map
        .get("bomFormat")
        .and_then(Value::as_str)
        .map(|s| s.eq_ignore_ascii_case("cyclonedx"))
        .unwrap_or(false);
    if is_cdx { Some(map) } else { None }
}

/// Normalize a single raw CycloneDX component object.
pub fn normalize_component(raw: &Map<String, Value>) -> Option<Component> {
    let name = raw.get("name").and_then(Value::as_str)?;
    if name.is_empty() {
        return None;
    }
    let purl =
        normalize_purl(raw.get("purl").and_then(Value::as_str)).or_else(|| synthesize_purl(raw));
    let bom_ref = raw
        .get("bom-ref")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| purl.clone());
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    let version = raw.get("version").and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    Some(Component {
        component_type: raw
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("library")
            .to_string(),
        bom_ref,
        name: name.to_string(),
        version,
        purl,
        supplier: entity_from_cdx(raw.get("supplier")),
        licenses: licenses_from_cdx(raw.get("licenses")),
        hashes: hashes_from_cdx(raw.get("hashes")),
        dependencies: Vec::new(),
        properties: properties_from_cdx(raw.get("properties")),
        skipped_reason,
    })
}

/// Every component in `list`, including those nested in another component's `components`.
///
/// Nesting means assembly, not dependency, so it adds no dependency edge. The walk keeps its own
/// stack, so depth is limited only by the JSON parser and nothing is dropped.
fn flatten_components<'a>(list: Option<&'a Value>, out: &mut Vec<Component>) {
    let children = |list: Option<&'a Value>| list.and_then(Value::as_array).into_iter().flatten();
    let mut stack: Vec<&Value> = children(list).rev().collect();
    while let Some(raw) = stack.pop() {
        if let Some(obj) = raw.as_object() {
            out.extend(normalize_component(obj));
            stack.extend(children(obj.get("components")).rev());
        }
    }
}

/// Like [`parse_cyclonedx`], for a scan: also returns the described component when it has a PURL.
pub(crate) fn parse_cyclonedx_target(
    payload: &Map<String, Value>,
) -> (SbomDocument, Option<Component>) {
    let document = parse_cyclonedx(payload);
    let root = payload
        .get("metadata")
        .and_then(|m| m.get("component"))
        .and_then(Value::as_object)
        .filter(|c| {
            let purl = c.get("purl").and_then(Value::as_str);
            purl.is_some_and(|purl| !purl.trim().is_empty())
        })
        .and_then(normalize_component)
        .map(|root| Component {
            dependencies: document.root_dependencies.clone(),
            ..root
        });
    (document, root)
}

/// Parse a CycloneDX JSON object into a normalized [`SbomDocument`], preserving `dependencies`.
///
/// Components nested in other components, or in the root component, are listed like top-level ones.
pub fn parse_cyclonedx(payload: &Map<String, Value>) -> SbomDocument {
    let metadata_raw = payload.get("metadata").and_then(Value::as_object);
    let component_raw = metadata_raw
        .and_then(|m| m.get("component"))
        .and_then(Value::as_object);

    let mut tools = Vec::new();
    if let Some(tools_raw) = metadata_raw.and_then(|m| m.get("tools")) {
        let items: Option<&Vec<Value>> = if let Some(obj) = tools_raw.as_object() {
            obj.get("components")
                .or_else(|| obj.get("services"))
                .and_then(Value::as_array)
        } else {
            tools_raw.as_array()
        };
        if let Some(list) = items {
            for item in list {
                if let Some(obj) = item.as_object()
                    && let Some(name) = obj.get("name").and_then(Value::as_str)
                    && !name.is_empty()
                {
                    tools.push(SbomTool {
                        name: name.to_string(),
                        version: obj
                            .get("version")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                    });
                }
            }
        }
    }

    let parsed_ts = metadata_raw
        .and_then(|m| m.get("timestamp"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Timestamp>().ok());

    let mut components = Vec::new();
    flatten_components(payload.get("components"), &mut components);
    flatten_components(
        component_raw.and_then(|c| c.get("components")),
        &mut components,
    );

    let root_ref = component_raw
        .and_then(|c| c.get("bom-ref").or_else(|| c.get("purl")))
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let mut dep_map: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(deps_arr) = payload.get("dependencies").and_then(Value::as_array) {
        for item in deps_arr {
            if let Some(ref_id) = item.get("ref").and_then(Value::as_str) {
                let depends_on: Vec<String> = item
                    .get("dependsOn")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                dep_map.insert(ref_id.to_string(), depends_on);
            }
        }
    }

    let root_dependencies = root_ref
        .as_deref()
        .and_then(|r| dep_map.get(r).cloned())
        .unwrap_or_default();

    for comp in &mut components {
        if let Some(deps) = comp
            .bom_ref
            .as_deref()
            .and_then(|r| dep_map.get(r))
            .or_else(|| comp.purl.as_deref().and_then(|p| dep_map.get(p)))
        {
            comp.dependencies = deps.clone();
        }
    }

    let serial_number = payload
        .get("serialNumber")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("urn:uuid:{}", Uuid::new_v4()));

    let version = payload
        .get("version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);

    SbomDocument {
        bom_format: payload
            .get("bomFormat")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("CycloneDX")
            .to_string(),
        spec_version: payload
            .get("specVersion")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("1.6")
            .to_string(),
        serial_number,
        version,
        metadata: SbomMetadata {
            timestamp: Some(parsed_ts.unwrap_or_else(Timestamp::now)),
            name: component_raw
                .and_then(|c| c.get("name"))
                .and_then(Value::as_str)
                .map(ToString::to_string),
            version: component_raw
                .and_then(|c| c.get("version"))
                .and_then(Value::as_str)
                .map(ToString::to_string),
            component_type: component_raw
                .and_then(|c| c.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("application")
                .to_string(),
            author: metadata_raw
                .and_then(|m| m.get("authors"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|v| entity_from_cdx(Some(v))),
            supplier: entity_from_cdx(metadata_raw.and_then(|m| m.get("supplier"))),
            tools,
            lifecycle: metadata_raw
                .and_then(|m| m.get("lifecycles"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|l| l.get("phase"))
                .and_then(Value::as_str)
                .map(ToString::to_string),
        },
        components,
        root_dependencies,
        raw: payload.clone(),
        ..SbomDocument::default()
    }
}

pub(crate) fn component_ref(component: &Component) -> String {
    component
        .bom_ref
        .clone()
        .or_else(|| component.purl.clone())
        .unwrap_or_else(|| {
            format!(
                "{}@{}",
                component.name,
                component.version.as_deref().unwrap_or("unknown")
            )
        })
}

/// Infer top-level root dependencies when not explicitly provided:
/// components not referenced as a transitive dependency of any other component,
/// falling back to all component refs if every component is part of a cycle.
pub(crate) fn effective_root_dependencies(document: &SbomDocument) -> Vec<String> {
    if !document.root_dependencies.is_empty() {
        return document.root_dependencies.clone();
    }
    let transitive: HashSet<&str> = document
        .components
        .iter()
        .flat_map(|c| c.dependencies.iter().map(String::as_str))
        .collect();

    let top_level: Vec<String> = document
        .components
        .iter()
        .map(component_ref)
        .filter(|r| !transitive.contains(r.as_str()))
        .collect();

    if top_level.is_empty() {
        document.components.iter().map(component_ref).collect()
    } else {
        top_level
    }
}

/// Rebuild a CycloneDX 1.6 JSON value from a normalized [`SbomDocument`], including `dependencies`.
pub fn serialize_cyclonedx(document: &SbomDocument) -> Value {
    if !document.raw.is_empty() {
        let mut out = document.raw.clone();
        out.entry("bomFormat".to_string())
            .or_insert_with(|| Value::String("CycloneDX".to_string()));
        out.entry("specVersion".to_string())
            .or_insert_with(|| Value::String(document.spec_version.clone()));
        out.entry("serialNumber".to_string())
            .or_insert_with(|| Value::String(document.serial_number.clone()));
        return Value::Object(out);
    }

    let root_name = document.metadata.name.as_deref().unwrap_or("unknown");
    let root_version = document.metadata.version.as_deref().unwrap_or("0.0.0");
    let root_ref = format!("pkg:generic/{root_name}@{root_version}");

    let components: Vec<Value> = document
        .components
        .iter()
        .map(|component| {
            let mut item = Map::new();
            item.insert("type".to_string(), json!(component.component_type));
            item.insert("bom-ref".to_string(), json!(component_ref(component)));
            item.insert("name".to_string(), json!(component.name));
            if let Some(version) = &component.version {
                item.insert("version".to_string(), json!(version));
            }
            if let Some(purl) = &component.purl {
                item.insert("purl".to_string(), json!(purl));
            }
            let supplier = infer_component_supplier(component);
            item.insert("supplier".to_string(), entity_to_cdx_supplier(&supplier));
            let lics: Vec<Value> = component
                .licenses
                .iter()
                .filter(|lic| !is_unknown_license(lic))
                .map(|lic| license_to_cdx(lic))
                .collect();
            if !lics.is_empty() {
                item.insert("licenses".to_string(), Value::Array(lics));
            }
            let hashes: Vec<Value> = component
                .hashes
                .iter()
                .filter(|(alg, content)| is_valid_hash(alg, content))
                .map(|(alg, content)| json!({ "alg": alg, "content": content }))
                .collect();
            if !hashes.is_empty() {
                item.insert("hashes".to_string(), Value::Array(hashes));
            }
            let ext_refs = infer_external_references(component);
            if !ext_refs.is_empty() {
                item.insert("externalReferences".to_string(), Value::Array(ext_refs));
            }
            let bsi_props = effective_bsi_properties(component);
            let props_json: Vec<Value> = bsi_props
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            item.insert("properties".to_string(), Value::Array(props_json));
            Value::Object(item)
        })
        .collect();

    let mut dependencies: Vec<Value> = Vec::with_capacity(document.components.len() + 1);
    dependencies.push(json!({
        "ref": root_ref,
        "dependsOn": effective_root_dependencies(document),
    }));
    for component in &document.components {
        dependencies.push(json!({
            "ref": component_ref(component),
            "dependsOn": component.dependencies,
        }));
    }

    let ts = document.metadata.timestamp.unwrap_or_else(Timestamp::now);
    let tools: Vec<Value> = document
        .metadata
        .tools
        .iter()
        .map(|t| {
            let mut m = Map::new();
            m.insert("type".to_string(), json!("application"));
            m.insert("name".to_string(), json!(t.name));
            if let Some(v) = &t.version {
                m.insert("version".to_string(), json!(v));
            }
            Value::Object(m)
        })
        .collect();

    let default_author = SbomEntity {
        name: "Ward SBOM Generator".to_string(),
        email: None,
        url: Some("https://github.com/bernardoforcillo/ward".to_string()),
    };
    let author = document.metadata.author.as_ref().unwrap_or(&default_author);
    let supplier = document.metadata.supplier.as_ref().unwrap_or(author);

    let mut metadata_obj = Map::new();
    metadata_obj.insert("timestamp".to_string(), json!(ts.to_string()));
    metadata_obj.insert(
        "authors".to_string(),
        Value::Array(vec![entity_to_cdx_author(author)]),
    );
    metadata_obj.insert("supplier".to_string(), entity_to_cdx_supplier(supplier));
    metadata_obj.insert(
        "component".to_string(),
        json!({
            "type": document.metadata.component_type,
            "bom-ref": root_ref,
            "name": root_name,
            "version": root_version,
        }),
    );
    metadata_obj.insert("tools".to_string(), json!({ "components": tools }));
    if let Some(phase) = &document.metadata.lifecycle {
        metadata_obj.insert("lifecycles".to_string(), json!([{ "phase": phase }]));
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": document.spec_version,
        "serialNumber": document.serial_number,
        "version": document.version,
        "metadata": Value::Object(metadata_obj),
        "components": components,
        "dependencies": dependencies,
    })
}

#[cfg(test)]
mod license_serialization_tests {
    use super::*;

    #[test]
    fn malformed_hashes_are_rejected() {
        assert!(is_valid_hash("SHA-256", &"a".repeat(64)));
        assert!(is_valid_hash("SHA-512", &"F".repeat(128)));
        assert!(!is_valid_hash("SHA-512", "000000"));
        assert!(!is_valid_hash("SHA-512", &"a".repeat(130)));
        assert!(!is_valid_hash("SHA-256", &"g".repeat(64)));
        assert!(!is_valid_hash("SHA-256", &"a".repeat(128))); // right charset, wrong algorithm
    }

    #[test]
    fn spdx_expressions_are_validated_and_canonicalized() {
        for (raw, expected) in [
            ("mit", Some("MIT")),
            ("MIT/X11", Some("MIT OR X11")),
            (
                "(MIT or Apache-2.0) AND BSD-3-Clause",
                Some("(MIT OR Apache-2.0) AND BSD-3-Clause"),
            ),
            (
                "Apache-2.0 WITH LLVM-exception",
                Some("Apache-2.0 WITH LLVM-exception"),
            ),
            ("Apache-2.0+", Some("Apache-2.0+")),
            ("LicenseRef-Acme-1", Some("LicenseRef-Acme-1")),
            ("SEE LICENSE IN LICENSE", None),
            ("Custom OR MIT", None),
            ("MIT OR", None),
            ("(MIT", None),
            ("MIT)", None),
            ("()", None),
            ("MIT WITH Apache-2.0", None),
            ("LLVM-exception", None),
            ("", None),
        ] {
            assert_eq!(spdx_license_expression(raw).as_deref(), expected, "{raw}");
        }
    }

    #[test]
    fn nested_components_are_listed_without_dependency_edges() {
        let payload = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": { "component": {
                "name": "root", "bom-ref": "root", "type": "application",
                "components": [{ "name": "in-root", "purl": "pkg:npm/in-root@1.0.0" }],
            }},
            "components": [
                { "name": "app", "bom-ref": "app", "purl": "pkg:npm/app@1.0.0", "components": [
                    { "components": [{ "name": "deep", "purl": "pkg:npm/deep@1.0.0" }] },
                    { "name": "lodash", "bom-ref": "app|lodash", "purl": "pkg:npm/lodash@4.17.20" },
                ]},
                { "name": "ms", "bom-ref": "ms", "purl": "pkg:npm/ms@2.0.0" },
            ],
            "dependencies": [{ "ref": "app|lodash", "dependsOn": ["ms"] }],
        });
        let doc = parse_cyclonedx(payload.as_object().expect("object"));
        let names: Vec<&str> = doc.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["app", "deep", "lodash", "ms", "in-root"]);
        assert!(doc.components[0].dependencies.is_empty());
        assert_eq!(doc.components[2].dependencies, ["ms"]);
    }

    #[test]
    fn license_forms_follow_the_cyclonedx_schema() {
        // Known SPDX id (case is canonicalized).
        assert_eq!(license_to_cdx("mit"), json!({ "license": { "id": "MIT" } }));
        // Cargo's slash notation becomes an OR expression.
        assert_eq!(
            license_to_cdx("MIT/Apache-2.0"),
            json!({ "expression": "MIT OR Apache-2.0" })
        );
        // Compound expressions stay expressions.
        assert_eq!(
            license_to_cdx("(MIT OR Apache-2.0) AND BSD-3-Clause"),
            json!({ "expression": "(MIT OR Apache-2.0) AND BSD-3-Clause" })
        );
        // Not a SPDX id: a free-form name, never an invalid `id`.
        assert_eq!(
            license_to_cdx("Custom Corp EULA"),
            json!({ "license": { "name": "Custom Corp EULA" } })
        );
    }
}
