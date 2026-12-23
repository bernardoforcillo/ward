//! Pure-Rust compiled binary dependency analyzer (Go `BuildInfo` and Rust `cargo-auditable`).

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use flate2::bufread::ZlibDecoder;
use flate2::{Decompress, FlushDecompress};
use serde_json::Value;

use crate::models::Component;
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{Known, without_userinfo};
use crate::sbom::purl::normalize_purl;

/// Starts of compressed data that may be decoded in one scan, and how many bytes of an executable
/// allow one more. Real ones have one in about 12 KiB, and at most one in 2 KiB.
const AUDIT_STARTS: i64 = 100_000;
const BYTES_PER_START: usize = 2048;
/// Most bytes of `cargo-auditable` data that are decoded in one scan.
const AUDIT_DECODED: i64 = 1024 * 1024 * 1024;
/// Most bytes of `cargo-auditable` data in one executable.
const MAX_AUDIT_BYTES: u64 = 4 * 1024 * 1024;

/// What the search for `cargo-auditable` data may still use. Clones share it, so that a limit holds
/// for all executables of a scan together.
#[derive(Debug, Clone)]
pub(crate) struct AuditBudget(Arc<[AtomicI64; 2]>);

impl Default for AuditBudget {
    fn default() -> Self {
        Self::new(AUDIT_STARTS, AUDIT_DECODED)
    }
}

impl AuditBudget {
    pub(crate) fn new(starts: i64, decoded: i64) -> Self {
        Self(Arc::new([starts, decoded].map(AtomicI64::new)))
    }

    /// Whether `amount` was left.
    fn spend(counter: &AtomicI64, amount: usize) -> bool {
        let amount = i64::try_from(amount).unwrap_or(i64::MAX);
        let has_enough = counter.load(Ordering::Relaxed) >= amount;
        if has_enough {
            counter.fetch_sub(amount, Ordering::Relaxed);
        }
        has_enough
    }
}

/// What was found in an executable.
#[derive(Debug, Default)]
pub(crate) struct Inspected {
    pub(crate) components: Vec<Component>,
    /// Why the executable was not read in full.
    pub(crate) problem: Option<&'static str>,
}

/// Return `true` if `bytes` begins with ELF, PE, or Mach-O executable magic bytes.
pub fn is_executable_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let head = &bytes[..4];
    head == b"\x7fELF"
        || &bytes[..2] == b"MZ"
        || head == [0xFE, 0xED, 0xFA, 0xCE]
        || head == [0xFE, 0xED, 0xFA, 0xCF]
        || head == [0xCE, 0xFA, 0xED, 0xFE]
        || head == [0xCF, 0xFA, 0xED, 0xFE]
        || head == [0xCA, 0xFE, 0xBA, 0xBE]
}

fn valid_go_module_path(module: &str) -> bool {
    !module.is_empty()
        && module.contains('.')
        && module.contains('/')
        && module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'-' | b'_' | b'~'))
}

fn valid_go_version(ver: &str) -> bool {
    ver.starts_with('v')
        && ver.len() >= 2
        && ver.as_bytes()[1].is_ascii_digit()
        && ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// Component type of the main module of a Go binary.
pub(crate) const MAIN_MODULE_TYPE: &str = "application";

const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";
const GO_BUILDINFO_HEADER: usize = 32;
const GO_MODINFO_START: [u8; 16] = [
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const GO_MODINFO_END: [u8; 16] = [
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];

/// Positions in `bytes` whose byte, together with the one `distance` after it, satisfies `fits`.
///
/// Whole blocks without such a pair are passed over in a loop without branches, which the compiler
/// turns into vector instructions. Nearly all of an executable is ruled out that way.
fn pairs(
    bytes: &[u8],
    distance: usize,
    fits: impl Fn(u8, u8) -> bool + Copy,
) -> impl Iterator<Item = usize> {
    const BLOCK: usize = 256;
    let first = &bytes[..bytes.len().saturating_sub(distance)];
    let second = bytes.get(distance..).unwrap_or_default();
    let blocks = first.chunks(BLOCK).zip(second.chunks(BLOCK)).enumerate();
    blocks
        .filter(move |(_, (a, b))| {
            let pairs = a.iter().zip(*b);
            pairs.fold(false, |any, (a, b)| any | fits(*a, *b))
        })
        .flat_map(move |(index, (a, b))| {
            let pairs = a.iter().zip(b).enumerate();
            pairs
                .filter(move |(_, (a, b))| fits(**a, **b))
                .map(move |(at, _)| index * BLOCK + at)
        })
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let (first, last) = (*needle.first()?, *needle.last()?);
    let haystack = haystack.get(from..)?;
    pairs(haystack, needle.len() - 1, |a, b| {
        (a == first) & (b == last)
    })
    .find(|at| haystack[*at..].starts_with(needle))
    .map(|at| at + from)
}

/// Read a uvarint-length-prefixed string at `pos`, returning `(bytes, next_pos)`.
fn read_varint_string(bytes: &[u8], mut pos: usize) -> Option<(&[u8], usize)> {
    let mut len: usize = 0;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(pos)?;
        pos += 1;
        len |= usize::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    let end = pos.checked_add(len)?;
    Some((bytes.get(pos..end)?, end))
}

fn strip_modinfo_sentinels(info: &[u8]) -> &[u8] {
    if info.len() >= 32 && info.starts_with(&GO_MODINFO_START) && info.ends_with(&GO_MODINFO_END) {
        &info[16..info.len() - 16]
    } else {
        info
    }
}

/// The inline `BuildInfo` (Go 1.18+) whose header starts at `start`: Go version and module info.
fn inline_buildinfo(bytes: &[u8], start: usize) -> Option<(String, Vec<u8>)> {
    if bytes.get(start + 15)? & 0x2 == 0 {
        return None;
    }
    let (version, next) = read_varint_string(bytes, start + GO_BUILDINFO_HEADER)?;
    let (modinfo, _) = read_varint_string(bytes, next)?;
    let version = String::from_utf8_lossy(version).into_owned();
    Some((version, strip_modinfo_sentinels(modinfo).to_vec()))
}

/// Positions of the `BuildInfo` magic from `from` on. Tools that read `BuildInfo` themselves also
/// hold it as a constant, so the first one is not always the header.
fn buildinfo_headers(bytes: &[u8]) -> impl Iterator<Item = usize> {
    let mut from = 0;
    std::iter::from_fn(move || {
        let at = find_subslice(bytes, GO_BUILDINFO_MAGIC, from)?;
        from = at + 1;
        Some(at)
    })
}

/// Module info between the marks of toolchains before Go 1.18.
fn marked_modinfo(bytes: &[u8]) -> Option<Vec<u8>> {
    let begin = find_subslice(bytes, &GO_MODINFO_START, 0)? + GO_MODINFO_START.len();
    let end = find_subslice(bytes, &GO_MODINFO_END, begin)?;
    Some(bytes[begin..end].to_vec())
}

/// Locate `(go_version, module_info)` in a Go binary: the inline `BuildInfo` header
/// (Go 1.18+), or the sentinel-delimited module info block used by older toolchains.
fn locate_go_buildinfo(bytes: &[u8]) -> Option<(Option<String>, Vec<u8>)> {
    let inline = buildinfo_headers(bytes).find_map(|at| inline_buildinfo(bytes, at));
    match inline {
        Some((version, modinfo)) => Some((Some(version), modinfo)),
        None => Some((None, marked_modinfo(bytes)?)),
    }
}

fn go_component(module: &str, version: &str, replaced_from: Option<String>) -> Component {
    let purl = normalize_purl(Some(&format!("pkg:golang/{module}@{version}")));
    let mut properties = BTreeMap::new();
    if let Some(from) = replaced_from {
        properties.insert("go:replaced-from".to_string(), from);
    }
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: module.to_string(),
        version: Some(version.to_string()),
        skipped_reason: if purl.is_some() {
            None
        } else {
            Some("invalid or missing PURL".to_string())
        },
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties,
    }
}

/// A module compiled from source (`(devel)`), which has no version to match against advisories.
fn go_devel_component(module: &str) -> Component {
    let mut comp = go_component(module, "(devel)", None);
    comp.version = None;
    comp.purl = None;
    comp.bom_ref = None;
    comp.skipped_reason = Some("module built from source (version `(devel)`)".to_string());
    comp
}

/// Whether `version` is the one Go gives a commit without a tag before it: `v0.0.0-<date>-<commit>`,
/// or `v3.0.0-...` for a module path that ends in `/v3`. A checkout without the tags of the
/// repository, which many builds use, gets it too.
fn is_untagged(version: &str) -> bool {
    let Some((major, rest)) = version.split_once(".0.0-") else {
        return false;
    };
    let rest = rest.split('+').next().unwrap_or(rest);
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    major == "v0"
        || major.strip_prefix('v').is_some_and(is_number)
            && rest.split_once('-').is_some_and(|(time, commit)| {
                time.len() == 14
                    && is_number(time)
                    && commit.len() == 12
                    && commit.bytes().all(|b| b.is_ascii_hexdigit())
            })
}

/// Why the main module with `version` is no release that advisories can be compared with.
fn unpublished_main_version(module: &str, version: &str) -> Option<String> {
    if !valid_go_module_path(module) {
        Some("Go module path without a host".to_string())
    } else if version.contains("+dirty") {
        Some(format!("built from modified source (version `{version}`)"))
    } else if is_untagged(version) {
        Some(format!(
            "built from a commit without a known release (version `{version}`)"
        ))
    } else {
        None
    }
}

/// The main module of a binary: the program itself, or what a library was built from.
fn go_main_component(module: &str, version: &str) -> Component {
    let mut comp = if valid_go_version(version) {
        go_component(module, version, None)
    } else {
        go_devel_component(module)
    };
    if comp.purl.is_some()
        && let Some(reason) = unpublished_main_version(module, version)
    {
        comp.purl = None;
        comp.bom_ref = None;
        comp.skipped_reason = Some(reason);
    }
    comp.component_type = MAIN_MODULE_TYPE.to_string();
    comp
}

/// Go standard library component for a toolchain version such as `go1.22.3`.
///
/// OSV tracks standard-library advisories under `pkg:golang/stdlib@<major.minor.patch>`.
/// Pre-release or experiment builds are skipped because they cannot be matched reliably.
fn go_stdlib_component(go_version: &str) -> Option<Component> {
    let token = go_version.split_whitespace().next()?;
    let raw = token.strip_prefix("go")?;
    let mut parts = raw.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next().unwrap_or("0");
    if parts.next().is_some()
        || ![major, minor, patch]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let mut comp = go_component("stdlib", &format!("{major}.{minor}.{patch}"), None);
    comp.properties
        .insert("go:toolchain".to_string(), token.to_string());
    Some(comp)
}

/// Parse the `mod` / `dep` / `=>` lines of a Go module info block. The main module comes first.
///
/// A `=>` line replaces the preceding `dep`: the replacement is what was actually compiled in.
fn parse_go_modinfo(info: &str) -> Vec<Component> {
    let mut out: Vec<Component> = Vec::new();
    let mut last_dep: Option<(String, String)> = None;
    for line in info.lines() {
        let mut fields = line.split('\t');
        match fields.next() {
            Some("mod") if out.is_empty() => {
                if let Some(module) = fields.next().filter(|m| !m.trim().is_empty()) {
                    out.push(go_main_component(module, fields.next().unwrap_or_default()));
                }
            }
            Some("dep") => {
                match (fields.next(), fields.next()) {
                    (Some(module), Some(version))
                        if valid_go_module_path(module) && valid_go_version(version) =>
                    {
                        last_dep = Some((module.to_string(), version.to_string()));
                        out.push(go_component(module, version, None));
                    }
                    // Built from source (for example Kubernetes staging modules): no version
                    // exists to look up, but the dependency must stay visible in the SBOM.
                    (Some(module), Some("(devel)")) if valid_go_module_path(module) => {
                        last_dep = Some((module.to_string(), "(devel)".to_string()));
                        out.push(go_devel_component(module));
                    }
                    _ => last_dep = None,
                }
            }
            Some("=>") => {
                let Some((old_module, old_version)) = last_dep.take() else {
                    continue;
                };
                let (Some(module), version) = (fields.next(), fields.next()) else {
                    continue;
                };
                let origin = format!("{old_module}@{old_version}");
                if let Some(slot) = out.last_mut() {
                    *slot = match version {
                        Some(v) if !v.is_empty() && valid_go_module_path(module) => {
                            go_component(module, v, Some(origin))
                        }
                        // Local-path replacement: not a published module version.
                        _ => {
                            let mut local = go_component(&old_module, &old_version, Some(origin));
                            local.purl = None;
                            local.bom_ref = None;
                            local.skipped_reason =
                                Some(format!("replaced by local path `{module}`"));
                            local
                        }
                    };
                }
            }
            _ => {}
        }
    }
    out
}

/// Inspect an executable of any size with a few MiB of memory: Go `BuildInfo`, else Rust
/// `cargo-auditable` data of up to 1 MiB as it is stored.
///
/// # Errors
///
/// Returns an error when `reader` fails, or when a limit was reached before all was read.
pub fn inspect_binary_reader<R: Read>(reader: R) -> std::io::Result<Vec<Component>> {
    let found = inspect_reader(reader, &AuditBudget::default())?;
    match found.problem {
        Some(problem) => Err(std::io::Error::other(problem)),
        None => Ok(found.components),
    }
}

/// Like [`inspect_binary_reader`], for one of the executables that share `budget`.
pub(crate) fn inspect_reader<R: Read>(
    mut reader: R,
    budget: &AuditBudget,
) -> std::io::Result<Inspected> {
    const CHUNK: u64 = 4 * 1024 * 1024;
    const TAIL: u64 = 8 * 1024 * 1024;
    const OVERLAP: usize = 1024 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    // Module info of an old toolchain. A newer one has the same marks before its header.
    let mut marked: Option<Vec<u8>> = None;
    let mut rust = Inspected::default();
    loop {
        if reader.by_ref().take(CHUNK).read_to_end(&mut buf)? == 0 {
            break;
        }
        let has_marks = marked.is_none() && find_subslice(&buf, &GO_MODINFO_START, 0).is_some();
        if has_marks || find_subslice(&buf, GO_BUILDINFO_MAGIC, 0).is_some() {
            // What starts here may go on behind this chunk.
            reader.by_ref().take(TAIL).read_to_end(&mut buf)?;
            let inline = buildinfo_headers(&buf).find_map(|at| inline_buildinfo(&buf, at));
            if let Some((version, modinfo)) = inline {
                return Ok(Inspected {
                    components: go_components(Some(&version), &modinfo),
                    problem: None,
                });
            }
            marked = marked.or_else(|| marked_modinfo(&buf));
        }
        let kept = buf.len().saturating_sub(OVERLAP);
        if rust.components.is_empty() {
            let found = find_auditable(&buf, kept, budget);
            rust.problem = rust.problem.or(found.problem);
            if !found.components.is_empty() {
                rust = found;
            }
        }
        buf.drain(..kept);
    }
    let mut components = marked.map_or_else(Vec::new, |modinfo| go_components(None, &modinfo));
    components.extend(rust.components);
    Ok(Inspected {
        components,
        problem: rust.problem,
    })
}

/// Inspect an executable file of any size.
///
/// Files up to `full_scan_limit` bytes are read at once, larger ones with [`inspect_reader`].
pub(crate) fn inspect_file(
    path: &std::path::Path,
    size: u64,
    full_scan_limit: u64,
    budget: &AuditBudget,
) -> std::io::Result<Inspected> {
    if size <= full_scan_limit {
        return Ok(inspect_bytes(&std::fs::read(path)?, budget));
    }
    inspect_reader(std::fs::File::open(path)?, budget)
}

/// Legacy heuristic: scan raw bytes for `dep\t<module>\t<version>` lines.
fn scan_go_dep_lines(bytes: &[u8]) -> Vec<Component> {
    let needle = b"dep\t";
    let mut text = String::new();
    let mut pos = 0;
    while let Some(start) = find_subslice(bytes, needle, pos) {
        let end = bytes[start..]
            .iter()
            .position(|&b| b == b'\n' || b == 0)
            .map_or_else(|| (start + 256).min(bytes.len()), |e| start + e);
        if let Ok(line) = std::str::from_utf8(&bytes[start..end]) {
            text.push_str(line);
            text.push('\n');
        }
        pos = end.saturating_add(1);
    }
    parse_go_modinfo(&text)
}

/// Extract Go dependencies embedded in compiled Go binaries (`runtime/debug.BuildInfo`).
///
/// Returns the main module, which depends on all others, the module dependencies (honoring
/// `replace` directives) and the Go standard library for the toolchain that built the binary. Falls
/// back to a line scan when the structured `BuildInfo` block cannot be located.
pub fn extract_go_buildinfo(bytes: &[u8]) -> Vec<Component> {
    match locate_go_buildinfo(bytes) {
        Some((version, modinfo)) => go_components(version.as_deref(), &modinfo),
        None => scan_go_dep_lines(bytes),
    }
}

fn go_components(go_version: Option<&str>, modinfo: &[u8]) -> Vec<Component> {
    let mut out = parse_go_modinfo(&String::from_utf8_lossy(modinfo));
    out.extend(go_version.and_then(go_stdlib_component));
    if let Some((main, others)) = out.split_first_mut()
        && main.component_type == MAIN_MODULE_TYPE
    {
        // The module info does not say which module needs which.
        let mut known = Known::default();
        for id in others.iter().map(component_ref) {
            known.push(&mut main.dependencies, id);
        }
    }
    out
}

/// Parse a `cargo-auditable` payload.
///
/// Packages marked `kind: "build"` are compile-time tools that are not linked into the binary,
/// and the `root` package is the binary itself; both are excluded. Crates from a git, local or
/// other non-registry source stay in the SBOM but get no registry PURL, since looking them up on
/// crates.io would match the wrong package.
fn parse_auditable_json(json_bytes: &[u8]) -> Vec<Component> {
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(json_bytes) else {
        return Vec::new();
    };
    let Some(packages) = root.get("packages").and_then(Value::as_array) else {
        return Vec::new();
    };

    struct Entry {
        component: Component,
        deps: Vec<usize>,
    }
    let mut entries: BTreeMap<usize, Entry> = BTreeMap::new();
    for (idx, pkg) in packages.iter().enumerate() {
        let (Some(name), Some(version)) = (
            pkg.get("name").and_then(Value::as_str),
            pkg.get("version").and_then(Value::as_str),
        ) else {
            continue;
        };
        if name.is_empty()
            || version.is_empty()
            || pkg.get("root").and_then(Value::as_bool) == Some(true)
            || pkg.get("kind").and_then(Value::as_str) == Some("build")
        {
            continue;
        }
        let source = pkg
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("crates.io");
        let source = without_userinfo(source);
        let registry = matches!(source.as_str(), "crates.io" | "registry");
        let purl = if registry {
            normalize_purl(Some(&format!("pkg:cargo/{name}@{version}")))
        } else {
            None
        };
        let skipped_reason = if registry {
            if purl.is_some() {
                None
            } else {
                Some("invalid or missing PURL".to_string())
            }
        } else {
            Some(format!("non-registry crate source `{source}`"))
        };
        let mut properties = BTreeMap::new();
        properties.insert("cargo:source".to_string(), source);
        let deps = pkg
            .get("dependencies")
            .and_then(Value::as_array)
            .map(|d| {
                d.iter()
                    .filter_map(Value::as_u64)
                    .map(|i| i as usize)
                    .collect()
            })
            .unwrap_or_default();
        entries.insert(
            idx,
            Entry {
                component: Component {
                    component_type: "library".to_string(),
                    bom_ref: purl.clone(),
                    name: name.to_string(),
                    version: Some(version.to_string()),
                    purl,
                    supplier: None,
                    licenses: Vec::new(),
                    hashes: BTreeMap::new(),
                    dependencies: Vec::new(),
                    properties,
                    skipped_reason,
                },
                deps,
            },
        );
    }

    // Resolve index-based edges to PURLs, dropping edges to excluded or non-registry packages.
    let purl_of: BTreeMap<usize, String> = entries
        .iter()
        .filter_map(|(i, e)| e.component.purl.clone().map(|p| (*i, p)))
        .collect();
    entries
        .into_values()
        .map(|mut e| {
            e.component.dependencies = e
                .deps
                .iter()
                .filter_map(|d| purl_of.get(d).cloned())
                .collect();
            e.component
        })
        .collect()
}

/// Extract Rust crate dependencies from `cargo-auditable` JSON or zlib-compressed audit payloads.
pub fn extract_rust_auditable(bytes: &[u8]) -> Vec<Component> {
    find_auditable(bytes, bytes.len(), &AuditBudget::default()).components
}

/// Like [`extract_rust_auditable`], for a part of an executable. Of data that starts before `kept`,
/// the caller does not have more; what starts later is searched again with the next part.
fn find_auditable(bytes: &[u8], kept: usize, budget: &AuditBudget) -> Inspected {
    const CUT: &str = "the cargo-auditable data is larger than 1 MiB as it is stored";
    let mut problem = None;
    let found = |components| Inspected {
        components,
        problem: None,
    };
    let is_cut = |start: usize| start < kept && kept < bytes.len();

    // 1. Direct uncompressed `{"packages":[...` payload (e.g. fixtures or uncompressed sections).
    let marker = b"{\"packages\":[";
    if let Some(start) = find_subslice(bytes, marker, 0) {
        let slice = &bytes[start..];
        let mut de = serde_json::Deserializer::from_slice(slice).into_iter::<Value>();
        match de.next() {
            Some(Ok(val)) => {
                if let Ok(raw) = serde_json::to_vec(&val) {
                    let parsed = parse_auditable_json(&raw);
                    if !parsed.is_empty() {
                        return found(parsed);
                    }
                }
            }
            Some(Err(e)) if e.is_eof() && is_cut(start) => problem = Some(CUT),
            _ => {}
        }
    }

    // 2. Zlib-compressed `.dep-v0` section (standard `cargo-auditable` encoding).
    // Zlib headers typically start with 0x78 0x9C, 0x78 0xDA, or 0x78 0x01.
    // A match of these two bytes is mostly a coincidence, so the start is decoded before the rest.
    let [starts, decoded_bytes] = &*budget.0;
    let more = i64::try_from(bytes.len() / BYTES_PER_START).unwrap_or(0);
    starts.fetch_add(more, Ordering::Relaxed);
    let mut decoder = Decompress::new(true);
    let headers = pairs(bytes, 1, |a, b| {
        (a == 0x78) & ((b == 0x9C) | (b == 0xDA) | (b == 0x01))
    });
    for idx in headers.take_while(|idx| idx + 8 < bytes.len()) {
        if !AuditBudget::spend(starts, 1) {
            let limit = "scan limit reached: too much compressed data in executables";
            return Inspected {
                components: Vec::new(),
                problem: Some(limit),
            };
        }
        decoder.reset(true);
        let mut start = [0; 13];
        // With `Finish`, no more is decoded than there is room for.
        let result = decoder.decompress(&bytes[idx..], &mut start, FlushDecompress::Finish);
        if result.is_err() || start != *marker {
            continue;
        }
        // One more byte than allowed shows that there is more.
        let mut decoded = Vec::new();
        let mut rest = ZlibDecoder::new(&bytes[idx..]).take(MAX_AUDIT_BYTES + 1);
        let result = rest.read_to_end(&mut decoded);
        if !AuditBudget::spend(decoded_bytes, decoded.len()) {
            let limit = "scan limit reached: more than 1 GiB of cargo-auditable data";
            return Inspected {
                components: Vec::new(),
                problem: Some(limit),
            };
        }
        if decoded.len() as u64 > MAX_AUDIT_BYTES {
            problem = Some("the cargo-auditable data is larger than 4 MiB");
        } else if result.is_ok() {
            let parsed = parse_auditable_json(&decoded);
            if !parsed.is_empty() {
                return found(parsed);
            }
        } else if result.is_err_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof)
            && is_cut(idx)
        {
            problem = Some(CUT);
        }
    }

    Inspected {
        components: Vec::new(),
        problem,
    }
}

/// Inspect a compiled binary (Go or Rust `cargo-auditable`) and return extracted components.
pub fn inspect_binary_bytes(bytes: &[u8]) -> Vec<Component> {
    inspect_bytes(bytes, &AuditBudget::default()).components
}

/// Like [`inspect_binary_bytes`], for one of the executables that share `budget`.
pub(crate) fn inspect_bytes(bytes: &[u8], budget: &AuditBudget) -> Inspected {
    let mut components = extract_go_buildinfo(bytes);
    let rust = find_auditable(bytes, bytes.len(), budget);
    components.extend(rust.components);
    Inspected {
        components,
        problem: rust.problem,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn the_block_search_finds_what_a_search_byte_by_byte_finds() {
        // Two different bytes, so that nearly all positions are candidates.
        let mut state = 1u32;
        let mut next = || {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            b'a' + (state >> 16) as u8 % 2
        };
        for len in [0, 1, 2, 11, 12, 255, 256, 257, 511, 513, 1500] {
            let text: Vec<u8> = (0..len).map(|_| next()).collect();
            for needle_len in [1, 2, 5, 12] {
                let needle: Vec<u8> = (0..needle_len).map(|_| next()).collect();
                for from in [0, 1, 250, len, len + 1] {
                    let expected = text.get(from..).and_then(|rest| {
                        let mut windows = rest.windows(needle_len);
                        windows.position(|w| w == needle).map(|at| at + from)
                    });
                    assert_eq!(find_subslice(&text, &needle, from), expected);
                }
            }
        }
    }

    #[test]
    fn auditable_data_is_found_anywhere_and_behind_other_compressed_data() {
        let zlib = |data: &[u8]| {
            let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
            encoder.write_all(data).expect("write");
            encoder.finish().expect("finish")
        };
        let audit =
            zlib(br#"{"packages":[{"name":"serde","version":"1.0.0","source":"registry"}]}"#);
        let mut before = zlib(&[b'x'; 5000]);
        before.extend(zlib(b"short"));
        // The start of the marker, cut off, and headers without valid data.
        before.extend(&audit[..12]);
        before.extend(b"\x78\x9c\x78\xda\x78\x01");
        for padding in 0..600 {
            let mut binary = vec![0u8; padding];
            binary.extend(&before);
            binary.extend(&audit);
            let found = extract_rust_auditable(&binary);
            assert_eq!(found.len(), 1, "{padding}");
            assert_eq!(found[0].purl.as_deref(), Some("pkg:cargo/serde@1.0.0"));
        }
    }

    #[test]
    fn the_work_on_compressed_data_has_a_limit_for_all_executables() {
        let zlib = |data: &[u8]| {
            let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
            encoder.write_all(data).expect("write");
            encoder.finish().expect("finish")
        };
        let audit =
            zlib(br#"{"packages":[{"name":"serde","version":"1.0.0","source":"registry"}]}"#);
        let mut many = b"\x7fELF".to_vec();
        many.extend(b"\x78\x9c0123456789ab".repeat(1000));
        many.extend(&audit);
        // Those of one file, then of a second that shares the limit.
        let budget = AuditBudget::new(1500, 1000);
        let found = inspect_bytes(&many, &budget);
        assert_eq!((found.components.len(), found.problem), (1, None));
        for found in [
            inspect_bytes(&many, &budget),
            inspect_reader(&many[..], &budget).expect("read"),
        ] {
            assert!(found.components.is_empty());
            let problem = found.problem.expect("problem");
            assert!(problem.contains("scan limit reached"), "{problem}");
        }

        let mut spaces = b"{\"packages\":[".to_vec();
        spaces.resize(1000, b' ');
        let spaces = zlib(&spaces).repeat(10);
        let problem = |budget: &AuditBudget| inspect_bytes(&spaces, budget).problem;
        assert_eq!(problem(&AuditBudget::new(1000, 10_000)), None);
        let limit = problem(&AuditBudget::new(1000, 9_999)).expect("problem");
        assert!(limit.contains("1 GiB"), "{limit}");
    }

    #[test]
    fn auditable_data_that_is_too_large_is_not_ignored() {
        let mut data = b"{\"packages\":[{\"name\":\"serde\",\"version\":\"1.0.0\"}".to_vec();
        data.resize(5 * 1024 * 1024, b' ');
        data.extend(b"]}");
        let zlib = |level: u32| {
            let level = flate2::Compression::new(level);
            let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), level);
            encoder.write_all(&data).expect("write");
            encoder.finish().expect("finish")
        };
        let found = inspect_bytes(&zlib(9), &AuditBudget::default());
        assert!(found.problem.is_some_and(|p| p.contains("4 MiB")));
        assert!(inspect_binary_reader(&zlib(9)[..]).is_err());
        // Stored in 3 MiB, of which the first part of the file has the start.
        data.truncate(3 * 1024 * 1024);
        data.extend(b"]}");
        let zlib = {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
            encoder.write_all(&data).expect("write");
            encoder.finish().expect("finish")
        };
        let mut binary = vec![0; 2 * 1024 * 1024];
        binary.extend(zlib);
        let budget = AuditBudget::default();
        assert_eq!(inspect_bytes(&binary, &budget).components.len(), 1);
        let found = inspect_reader(&binary[..], &budget).expect("read");
        assert!(found.problem.is_some_and(|p| p.contains("1 MiB")));
    }

    #[test]
    fn a_main_module_built_without_tags_has_no_release() {
        let purl = |module: &str, version: &str| go_main_component(module, version).purl;
        for (module, version) in [
            (
                "github.com/coredns/coredns",
                "v0.0.0-20261223084213-d79eb2e9799b",
            ),
            (
                "github.com/caddyserver/caddy/v2",
                "v2.0.0-20261223084216-431a8b597c40",
            ),
            (
                "github.com/traefik/traefik/v3",
                "v3.0.0-20261223084213-d79eb2e9799b",
            ),
            ("gopkg.in/x/y.v12", "v12.0.0-20261223084213-d79eb2e9799b"),
        ] {
            assert_eq!(purl(module, version), None, "{version}");
            let reason = go_main_component(module, version).skipped_reason;
            assert!(reason.is_some_and(|r| r.contains("without a known release")));
        }
        // These have a tag before them, or are one.
        for version in [
            "v3.0.1-0.20261223084213-d79eb2e9799b",
            "v3.0.0-rc.1.0.20261223084213-d79eb2e9799b",
            "v3.0.0",
            "v3.0.0-rc1",
            "v3.0.0-20261223",
        ] {
            let module = "github.com/traefik/traefik/v3";
            assert!(purl(module, version).is_some(), "{version}");
        }
    }
}
