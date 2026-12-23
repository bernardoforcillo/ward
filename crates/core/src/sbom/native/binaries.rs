//! Pure-Rust compiled binary dependency analyzer (Go `BuildInfo` and Rust `cargo-auditable`).

use std::collections::BTreeMap;
use std::io::Read;

use flate2::bufread::ZlibDecoder;
use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::util::without_userinfo;
use crate::sbom::purl::normalize_purl;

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

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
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

/// Locate `(go_version, module_info)` in a Go binary: the inline `BuildInfo` header
/// (Go 1.18+), or the sentinel-delimited module info block used by older toolchains.
fn locate_go_buildinfo(bytes: &[u8]) -> Option<(Option<String>, Vec<u8>)> {
    if let Some(start) = find_subslice(bytes, GO_BUILDINFO_MAGIC, 0) {
        let flags = *bytes.get(start + 15)?;
        if flags & 0x2 != 0
            && let Some((version, next)) = read_varint_string(bytes, start + GO_BUILDINFO_HEADER)
            && let Some((modinfo, _)) = read_varint_string(bytes, next)
        {
            let version = String::from_utf8_lossy(version).into_owned();
            return Some((Some(version), strip_modinfo_sentinels(modinfo).to_vec()));
        }
    }
    let begin = find_subslice(bytes, &GO_MODINFO_START, 0)? + GO_MODINFO_START.len();
    let end = find_subslice(bytes, &GO_MODINFO_END, begin)?;
    Some((None, bytes[begin..end].to_vec()))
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

/// Parse the `dep` / `=>` lines of a Go module info block.
///
/// A `=>` line replaces the preceding `dep`: the replacement is what was actually compiled in.
fn parse_go_modinfo(info: &str) -> Vec<Component> {
    let mut out: Vec<Component> = Vec::new();
    let mut last_dep: Option<(String, String)> = None;
    for line in info.lines() {
        let mut fields = line.split('\t');
        match fields.next() {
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

fn push_varint(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Build a small stand-in executable image holding only a Go `BuildInfo` header, version
/// and module info, so large binaries can be summarized without keeping them in memory.
fn encode_go_buildinfo_blob(version: &str, modinfo: &[u8]) -> Vec<u8> {
    let mut out = b"\x7fELF".to_vec();
    let mut header = GO_BUILDINFO_MAGIC.to_vec();
    header.extend_from_slice(&[8, 0x2]);
    header.resize(GO_BUILDINFO_HEADER, 0);
    out.extend(header);
    push_varint(&mut out, version.len());
    out.extend_from_slice(version.as_bytes());
    push_varint(&mut out, modinfo.len());
    out.extend_from_slice(modinfo);
    out
}

/// Stream through `reader` looking for a Go `BuildInfo` block without buffering the whole file.
///
/// Returns a compact stand-in image (see [`inspect_binary_bytes`]) or `None` when the stream
/// is not a Go binary with an inline `BuildInfo` (Go 1.18+). Memory use is bounded to a few MiB
/// regardless of the binary size.
pub fn go_buildinfo_blob_from_reader<R: Read>(mut reader: R) -> std::io::Result<Option<Vec<u8>>> {
    const CHUNK: usize = 4 * 1024 * 1024;
    const TAIL: u64 = 8 * 1024 * 1024;
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + GO_BUILDINFO_MAGIC.len());
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(start) = find_subslice(&buf, GO_BUILDINFO_MAGIC, 0) {
            let mut rest = buf.split_off(start);
            reader.by_ref().take(TAIL).read_to_end(&mut rest)?;
            return Ok(locate_go_buildinfo(&rest).and_then(|(version, modinfo)| {
                version.map(|v| encode_go_buildinfo_blob(&v, &modinfo))
            }));
        }
        let keep = (GO_BUILDINFO_MAGIC.len() - 1).min(buf.len());
        buf.drain(..buf.len() - keep);
    }
}

/// Inspect an executable file of any size.
///
/// Files up to `full_scan_limit` bytes are analyzed completely (Go and Rust `cargo-auditable`).
/// Larger files are streamed for the Go `BuildInfo` only, because Go binaries routinely exceed
/// tens of megabytes; Rust `cargo-auditable` data in such files is not searched.
pub fn inspect_binary_file(
    path: &std::path::Path,
    size: u64,
    full_scan_limit: u64,
) -> Vec<Component> {
    if size <= full_scan_limit {
        return std::fs::read(path)
            .map(|bytes| inspect_binary_bytes(&bytes))
            .unwrap_or_default();
    }
    std::fs::File::open(path)
        .and_then(go_buildinfo_blob_from_reader)
        .ok()
        .flatten()
        .map(|blob| inspect_binary_bytes(&blob))
        .unwrap_or_default()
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
/// Returns the module dependencies (honoring `replace` directives) plus the Go standard
/// library for the toolchain that built the binary. Falls back to a line scan when the
/// structured `BuildInfo` block cannot be located.
pub fn extract_go_buildinfo(bytes: &[u8]) -> Vec<Component> {
    if let Some((go_version, modinfo)) = locate_go_buildinfo(bytes) {
        let mut out = Vec::new();
        out.extend(go_version.as_deref().and_then(go_stdlib_component));
        out.extend(parse_go_modinfo(&String::from_utf8_lossy(&modinfo)));
        return out;
    }
    scan_go_dep_lines(bytes)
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
    // 1. Direct uncompressed `{"packages":[...` payload (e.g. fixtures or uncompressed sections).
    let marker = b"{\"packages\":[";
    if let Some(start) = find_subslice(bytes, marker, 0) {
        let slice = &bytes[start..];
        let mut de = serde_json::Deserializer::from_slice(slice).into_iter::<Value>();
        if let Some(Ok(val)) = de.next()
            && let Ok(raw) = serde_json::to_vec(&val)
        {
            let parsed = parse_auditable_json(&raw);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }

    // 2. Zlib-compressed `.dep-v0` section (standard `cargo-auditable` encoding).
    // Zlib headers typically start with 0x78 0x9C, 0x78 0xDA, or 0x78 0x01.
    // A match of these two bytes is mostly a coincidence, so the start is decoded before the rest.
    let mut decoder = ZlibDecoder::new(&[][..]);
    let headers = pairs(bytes, 1, |a, b| {
        (a == 0x78) & ((b == 0x9C) | (b == 0xDA) | (b == 0x01))
    });
    for idx in headers.take_while(|idx| idx + 8 < bytes.len()) {
        decoder.reset(&bytes[idx..]);
        let mut decoded = vec![0; marker.len()];
        if decoder.read_exact(&mut decoded).is_err() || decoded != marker {
            continue;
        }
        // Cap decompression to 4 MiB to prevent zip-bomb abuse on untrusted binaries.
        let rest = 4 * 1024 * 1024 - marker.len() as u64;
        if decoder
            .by_ref()
            .take(rest)
            .read_to_end(&mut decoded)
            .is_ok()
        {
            let parsed = parse_auditable_json(&decoded);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }

    Vec::new()
}

/// Inspect a compiled binary (Go or Rust `cargo-auditable`) and return extracted components.
pub fn inspect_binary_bytes(bytes: &[u8]) -> Vec<Component> {
    let mut out = extract_go_buildinfo(bytes);
    out.extend(extract_rust_auditable(bytes));
    out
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
}
