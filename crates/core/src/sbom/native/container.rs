//! Pure-Rust OCI / Docker container image scanner.
//!
//! Supports:
//! - Docker `save` tarballs (`.tar`, `.tar.gz`, `.tgz`)
//! - OCI Image Layout directories (`oci-layout` + `index.json` + `blobs/sha256/*`)
//! - Remote OCI Distribution Spec v2 registries (e.g. `alpine:3.20`, `ghcr.io/org/img:tag`, `oci://...`)
//!
//! Reconstructs relevant files across image layers with full `.wh.` whiteout semantics
//! and runs all native lockfile, OS package (`dpkg`/`apk`/`rpm`), Java archive, and binary (`Go`/`Rust`)
//! analyzers.
//!
//! Images are untrusted input and are read fail-closed: a layer that is missing, corrupt, in an
//! unsupported format, different from its digest, or beyond the limits below is an error, never an
//! image with fewer components. Damaged dependency files inside a layer are reported as
//! [`SbomDocument::unread_inputs`], as in a directory scan. Layers are streamed, so memory use does not depend on their size.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufReader, Read};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use jiff::Timestamp;
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use serde_json::Value;
use sha2::{Digest as _, Sha256, Sha512};

use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};
use crate::models::{
    Component, DISTRIBUTION_PACKAGE_PROP, SbomDocument, SbomMetadata, SbomTool, UnreadInput,
};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::image::ImageIdentity;
use crate::sbom::native::binaries::{
    AuditBudget, MAIN_MODULE_TYPE, inspect_bytes, inspect_reader, is_executable_magic,
};
use crate::sbom::native::bitnami;
use crate::sbom::native::composer::{is_installed_list, parse_installed_list};
use crate::sbom::native::coverage::{UNSUPPORTED_LOCKFILES, list_files};
use crate::sbom::native::debian_copyright;
use crate::sbom::native::dotnet::is_deps_json;
use crate::sbom::native::inputs::{check_input, find_undecodable};
use crate::sbom::native::installed::{
    Identity, InstalledKind, installed_kind, npm_identity, parse_application,
    parse_with_requirements,
};
use crate::sbom::native::installed_edges::InstalledPackages;
use crate::sbom::native::jar::{
    ArchiveBudget, JavaArchive, MAX_ARCHIVE_BYTES, is_java_archive, read_archive,
};
use crate::sbom::native::locked::{self, Installed, Lockfile};
use crate::sbom::native::os_packages::{
    detect_os_distro, os_release_value, parse_apk_installed_for_release,
    parse_dpkg_status_for_release,
};
use crate::sbom::native::owners::{self, Content, FileDigest, Owners, WantedFiles};
use crate::sbom::native::python::{RequirementsTxtParser, is_prose};
use crate::sbom::native::rpm;
use crate::sbom::native::runtimes::{self, Program, ProgramReader};
use crate::sbom::native::util::{EdgeBudget, encode_hex, label_stubs, resolve_components};
use crate::sbom::native::zip::ScanTime;
use crate::sbom::native::{LockfileParser, matching_parsers};

/// Minimum time allowed to download one layer; [`layer_timeout`] adds more for large layers.
const LAYER_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// Slowest average layer download accepted before the request times out.
const MIN_LAYER_BYTES_PER_SEC: u64 = 1024 * 1024;
/// Largest index, manifest or config document (registries usually stop at 4 MiB).
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// Most bytes one image may hold after decompression, and the most one layer may hold before it.
const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Most tar entries in one image.
const MAX_IMAGE_ENTRIES: u64 = 5_000_000;
/// Most layers in one image (Docker itself stops at 127).
const MAX_LAYERS: usize = 4096;
/// Most bytes of lockfiles, package metadata and paths kept in memory for one image.
const MAX_RETAINED_BYTES: u64 = 1024 * 1024 * 1024;
/// Largest lockfile or text package database in a layer.
const MAX_TEXT_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Binaries above this size are streamed instead of kept in memory.
const MAX_BINARY_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Most bytes of tar headers (long names, PAX records) allowed between two entries, because the
/// tar reader keeps those in memory.
const MAX_ENTRY_HEADER_BYTES: u64 = 4 * 1024 * 1024;
/// Bookkeeping cost charged for each retained path.
const RETAINED_ENTRY_OVERHEAD: u64 = 64;
/// Memory for the hash of a path, in a table that is up to half empty.
const RETAINED_HASH_BYTES: u64 = 16;
/// Most links followed from a layer name to the file holding it in a `docker save` archive.
const MAX_LINK_HOPS: usize = 16;

/// Layer media types that hold a tar, optionally followed by a known compression suffix.
const LAYER_MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.nondistributable.v1.tar",
    "application/vnd.docker.image.rootfs.diff.tar",
    "application/vnd.docker.image.rootfs.foreign.diff.tar",
];

/// Content digest limited to the algorithms Ward can verify, in canonical lowercase form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BlobDigest {
    algorithm: &'static str,
    hex: String,
}

impl BlobDigest {
    fn parse(raw: &str) -> Result<Self> {
        let parsed = raw.split_once(':').and_then(|(algorithm, hex)| {
            let (algorithm, len) = match algorithm {
                "sha256" => ("sha256", 64),
                "sha512" => ("sha512", 128),
                _ => return None,
            };
            let valid = hex.len() == len
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            valid.then(|| Self {
                algorithm,
                hex: hex.to_string(),
            })
        });
        parsed.ok_or_else(|| {
            WardError::Config(format!(
                "Invalid image digest {raw:?}: expected sha256:<64 hex> or sha512:<128 hex>"
            ))
        })
    }
}

impl std::fmt::Display for BlobDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.algorithm, self.hex)
    }
}

/// Digest and optional size of a blob, as declared by the document that references it.
struct Descriptor {
    digest: BlobDigest,
    size: Option<u64>,
}

impl Descriptor {
    fn from_json(value: &Value) -> Result<Self> {
        let digest = value
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| WardError::Config("Image descriptor has no digest.".to_string()))?;
        let digest = BlobDigest::parse(digest)?;
        let size = match value.get("size") {
            None => None,
            Some(size) => Some(size.as_u64().ok_or_else(|| {
                WardError::Config(format!("Invalid size {size} for image blob {digest}"))
            })?),
        };
        Ok(Self { digest, size })
    }
}

enum Hasher {
    Sha256(Sha256),
    Sha512(Sha512),
}

/// Reader that hashes a blob while it is consumed, so it never has to fit in memory.
struct VerifyingReader<R> {
    inner: R,
    hasher: Hasher,
    expected: Descriptor,
    limit: u64,
    read: u64,
}

impl<R: Read> VerifyingReader<R> {
    fn new(inner: R, expected: Descriptor, max_bytes: u64) -> Self {
        let hasher = if expected.digest.algorithm == "sha512" {
            Hasher::Sha512(Sha512::new())
        } else {
            Hasher::Sha256(Sha256::new())
        };
        Self {
            inner,
            hasher,
            limit: expected.size.unwrap_or(max_bytes).min(max_bytes),
            expected,
            read: 0,
        }
    }

    /// Read what is left of the blob, then compare its size and digest with the descriptor.
    fn verify(mut self) -> Result<()> {
        let digest = self.expected.digest.clone();
        io::copy(&mut self, &mut io::sink())
            .map_err(|e| WardError::Config(format!("Cannot read image blob {digest}: {e}")))?;
        if let Some(size) = self.expected.size
            && size != self.read
        {
            return Err(WardError::Config(format!(
                "Image blob {digest} has {} bytes instead of the declared {size}",
                self.read
            )));
        }
        let actual = match self.hasher {
            Hasher::Sha256(h) => encode_hex(&h.finalize()),
            Hasher::Sha512(h) => encode_hex(&h.finalize()),
        };
        if actual != digest.hex {
            return Err(WardError::Config(format!(
                "Image blob does not match its digest: expected {digest}, got {}:{actual}",
                digest.algorithm
            )));
        }
        Ok(())
    }
}

impl<R: Read> Read for VerifyingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.limit {
            return Err(io::Error::other(format!(
                "blob is longer than the {} bytes declared or allowed",
                self.limit
            )));
        }
        match &mut self.hasher {
            Hasher::Sha256(h) => h.update(&buf[..n]),
            Hasher::Sha512(h) => h.update(&buf[..n]),
        }
        Ok(n)
    }
}

/// Read a small document, failing when it exceeds [`MAX_MANIFEST_BYTES`].
fn read_document(reader: impl Read, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| WardError::Config(format!("Cannot read {what}: {e}")))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(WardError::Config(format!(
            "{what} is larger than {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Resources one image may still use, shared by all its layers.
struct Budget {
    bytes: Cell<u64>,
    entries: Cell<u64>,
    retained: Cell<u64>,
    archives: ArchiveBudget,
    audit: AuditBudget,
}

impl Budget {
    fn new() -> Self {
        Self::within(ScanTime::default())
    }

    /// Budget of an image in a scan that has `time` left for archives.
    fn within(time: ScanTime) -> Self {
        Self {
            bytes: Cell::new(MAX_IMAGE_BYTES),
            entries: Cell::new(MAX_IMAGE_ENTRIES),
            retained: Cell::new(MAX_RETAINED_BYTES),
            archives: ArchiveBudget::new(time),
            audit: AuditBudget::default(),
        }
    }

    fn spend(counter: &Cell<u64>, amount: u64, limit: &str) -> io::Result<()> {
        let left = counter
            .get()
            .checked_sub(amount)
            .ok_or_else(|| io::Error::other(format!("image exceeds the scan limit of {limit}")))?;
        counter.set(left);
        Ok(())
    }

    /// Budget for reading layers a second time: their size counts anew, retained data does not.
    fn for_second_pass(&self) -> Self {
        Self {
            retained: self.retained.clone(),
            audit: self.audit.clone(),
            ..Self::within(self.archives.time())
        }
    }

    /// Account for a path and `len` bytes that stay in memory until the image is analyzed.
    fn retain(&self, path: &str, len: u64) -> io::Result<()> {
        self.retain_bytes(
            len.saturating_add(path.len() as u64)
                .saturating_add(RETAINED_ENTRY_OVERHEAD),
        )
    }

    fn retain_bytes(&self, amount: u64) -> io::Result<()> {
        Self::spend(&self.retained, amount, "1 GiB of package metadata")
    }
}

/// Decompressed tar stream that enforces the image [`Budget`].
struct TarStream<'a> {
    inner: &'a mut dyn Read,
    budget: &'a Budget,
    pos: u64,
    /// Position by which the next entry must have started.
    header_limit: &'a Cell<u64>,
    hasher: Option<Sha256>,
}

impl Read for TarStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        Budget::spend(&self.budget.bytes, n as u64, "64 GiB of decompressed data")?;
        self.pos += n as u64;
        if self.pos > self.header_limit.get() {
            return Err(io::Error::other("tar entry header is too large"));
        }
        if let Some(hasher) = &mut self.hasher {
            hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Zstandard reader for streams of several frames (`pzstd`, `zstd:chunked`), which also checks
/// the optional frame checksums.
struct ZstdReader<R> {
    source: R,
    decoder: FrameDecoder,
    in_frame: bool,
}

impl<R: Read> ZstdReader<R> {
    fn new(source: R) -> Self {
        Self {
            source,
            decoder: FrameDecoder::new(),
            in_frame: false,
        }
    }

    /// Start the next data frame, skipping skippable ones. Returns `false` at the end of input.
    fn next_frame(&mut self) -> io::Result<bool> {
        loop {
            let (magic, len) = read_magic(&mut self.source)?;
            if len == 0 {
                return Ok(false);
            }
            if len < magic.len() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if is_zstd_skippable(&magic) {
                let mut size = [0u8; 4];
                self.source.read_exact(&mut size)?;
                let size = u64::from(u32::from_le_bytes(size));
                if io::copy(&mut self.source.by_ref().take(size), &mut io::sink())? != size {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                continue;
            }
            self.decoder
                .init(magic.as_slice().chain(&mut self.source))
                .map_err(io::Error::other)?;
            self.in_frame = true;
            return Ok(true);
        }
    }
}

impl<R: Read> Read for ZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.in_frame && !self.next_frame()? {
                return Ok(0);
            }
            if self.decoder.can_collect() > 0 {
                return self.decoder.read(buf);
            }
            if self.decoder.is_finished() {
                if let Some(expected) = self.decoder.get_checksum_from_data()
                    && self.decoder.get_calculated_checksum() != Some(expected)
                {
                    return Err(io::Error::other("zstd frame checksum mismatch"));
                }
                self.in_frame = false;
                continue;
            }
            self.decoder
                .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                .map_err(io::Error::other)?;
        }
    }
}

/// Read up to four bytes and return them with the number actually read.
fn read_magic(reader: &mut impl Read) -> io::Result<([u8; 4], usize)> {
    let mut magic = [0u8; 4];
    let mut len = 0;
    while len < magic.len() {
        match reader.read(&mut magic[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((magic, len))
}

fn is_zstd_skippable(magic: &[u8; 4]) -> bool {
    magic[0] & 0xF0 == 0x50 && magic[1..] == [0x2A, 0x4D, 0x18]
}

/// Decompress `reader` according to its magic bytes: gzip, zstd, or a plain tar.
fn decompress<'a>(reader: &'a mut dyn Read) -> io::Result<Box<dyn Read + 'a>> {
    let mut reader = BufReader::with_capacity(64 * 1024, reader);
    let (magic, len) = read_magic(&mut reader)?;
    let stream = io::Cursor::new(magic).take(len as u64).chain(reader);
    Ok(if magic.starts_with(&[0x1F, 0x8B]) {
        Box::new(MultiGzDecoder::new(stream))
    } else if magic == [0x28, 0xB5, 0x2F, 0xFD] || is_zstd_skippable(&magic) {
        Box::new(ZstdReader::new(stream))
    } else {
        Box::new(stream)
    })
}

/// Call `visit` for every entry of a possibly compressed tar, with its normalized path.
///
/// The stream is read to its end, so a truncated or corrupt archive is always an error. Returns
/// the SHA-256 of the uncompressed tar (the layer's `diff_id`) when `hash` is set.
fn for_each_tar_entry(
    reader: &mut dyn Read,
    budget: &Budget,
    hash: bool,
    mut visit: impl FnMut(&str, &mut tar::Entry<'_, TarStream<'_>>) -> Result<()>,
) -> Result<Option<String>> {
    let unreadable = |e: io::Error| {
        WardError::Config(format!(
            "not a readable tar, tar+gzip or tar+zstd archive: {e}"
        ))
    };
    let mut decompressed = decompress(reader).map_err(unreadable)?;
    let header_limit = Cell::new(MAX_ENTRY_HEADER_BYTES);
    let mut archive = tar::Archive::new(TarStream {
        inner: &mut *decompressed,
        budget,
        pos: 0,
        header_limit: &header_limit,
        hasher: hash.then(Sha256::new),
    });

    for entry in archive.entries().map_err(unreadable)? {
        let mut entry = entry.map_err(unreadable)?;
        Budget::spend(&budget.entries, 1, "5000000 files").map_err(unreadable)?;
        // The logical size of a sparse file is not what it occupies in the archive.
        let stored = if entry.header().entry_type().is_gnu_sparse() {
            entry.header().entry_size().map_err(unreadable)?
        } else {
            entry.size()
        };
        header_limit.set(
            entry
                .raw_file_position()
                .saturating_add(stored)
                .saturating_add(MAX_ENTRY_HEADER_BYTES),
        );
        let path = normalize_tar_path(&String::from_utf8_lossy(&entry.path_bytes()));
        if !path.is_empty() {
            visit(&path, &mut entry)?;
        }
    }

    let mut stream = archive.into_inner();
    header_limit.set(u64::MAX);
    io::copy(&mut stream, &mut io::sink()).map_err(unreadable)?;
    if stream.pos == 0 {
        return Err(unreadable(io::Error::other("the archive is empty")));
    }
    Ok(stream.hasher.map(|h| encode_hex(&h.finalize())))
}

/// Forward slashes, no leading `/`, and `.`/`..` segments resolved inside the archive root.
fn normalize_tar_path(raw: &str) -> String {
    let raw = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

fn is_interesting_os_file(path: &str) -> bool {
    path == "etc/os-release"
        || path == "usr/lib/os-release"
        || path == "var/lib/dpkg/status"
        || path.starts_with("var/lib/dpkg/status.d/")
        || is_apk_database(path)
        || matches!(path, owners::APK_REPOSITORIES | owners::APK_WORLD)
        || owners::md5sums_package(path).is_some()
        || owners::is_installer(path)
}

/// Wolfi and Chainguard keep the database in `usr/lib`, and `lib` is a link to it.
fn is_apk_database(path: &str) -> bool {
    matches!(path, "lib/apk/db/installed" | "usr/lib/apk/db/installed")
}

/// Package names that distroless Azure Linux images list next to the complete `container-manifest-2`.
/// Ward does not read this file.
const RPM_NAMES_ONLY: &str = "var/lib/rpmmanifest/container-manifest-1";
const RPM_MANIFEST: &str = "var/lib/rpmmanifest/container-manifest-2";

/// Whether `path` belongs to an installed or downloaded third-party package. Lockfiles in there
/// are often test data and say nothing about what the image runs.
fn is_in_third_party_package(path: &str) -> bool {
    let (dirs, _) = path.rsplit_once('/').unwrap_or_default();
    dirs.split('/')
        .any(|dir| matches!(dir, "node_modules" | "site-packages" | "dist-packages"))
        || is_in_source_cache(path)
}

/// Whether `path` is inside a package unpacked by Cargo (`registry/src/<host>-<hash>/<crate>/`) or
/// Go (`pkg/mod/<module>@v<version>/`). A project may use the outer folder names itself.
fn is_in_source_cache(path: &str) -> bool {
    let (dirs, _) = path.rsplit_once('/').unwrap_or_default();
    let dirs: Vec<&str> = dirs.split('/').collect();
    let is_registry = |dir: &str| {
        dir.rsplit_once('-').is_some_and(|(host, hash)| {
            !host.is_empty() && hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        })
    };
    let is_module = |dir: &&str| {
        dir.split_once("@v")
            .is_some_and(|(_, version)| version.starts_with(|c: char| c.is_ascii_digit()))
    };
    let in_module = dirs
        .windows(2)
        .position(|pair| pair == ["pkg", "mod"])
        .is_some_and(|i| dirs[i + 2..].iter().any(is_module));
    in_module
        || dirs
            .windows(4)
            .any(|w| w[..2] == ["registry", "src"] && is_registry(w[2]))
}

/// Folders in `node_modules` where pnpm, Bun, Deno, Yarn and npm keep each package, or the package
/// with its dependencies, in a folder of its own.
const NPM_STORES: [&str; 4] = [".pnpm", ".bun", ".deno", ".store"];

/// Where a path lies among the npm packages of an image.
struct NpmPlace<'a> {
    /// Folder that holds the outermost `node_modules`.
    root: &'a str,
    /// Folder of the innermost package around the path, or of the package that the path is. Empty
    /// for what is in no package.
    folder: &'a str,
    /// How many packages the path is in. One in another is a dependency of its own or bundled.
    depth: usize,
    /// What follows `folder`, or `root` without one.
    rest: &'a str,
}

/// Follow `path` through the `node_modules` folders that Node.js loads packages from. `None` when it
/// is in none, or in test data of a project or in a source cache.
///
/// Packages are in `node_modules/<name>`, `node_modules/.pnpm/<id>/node_modules/<name>` and the like,
/// or in `node_modules/.store/<slug>/package`.
fn npm_place(path: &str) -> Option<NpmPlace<'_>> {
    let mut at = 0;
    for dir in path.split('/') {
        if dir == "node_modules" {
            break;
        }
        // nvm, for example, ships an empty `test/.../node_modules/foo/package.json`.
        if is_test_data(&dir) {
            return None;
        }
        at += dir.len() + 1;
    }
    if at >= path.len() || is_in_source_cache(path) {
        return None;
    }
    let mut place = NpmPlace {
        root: path[..at].trim_end_matches('/'),
        folder: "",
        depth: 0,
        rest: &path[at..],
    };
    while let Some(tail) = place.rest.strip_prefix("node_modules/") {
        let mut parts = tail.split('/');
        let first = parts.next().unwrap_or_default();
        let (count, is_package) = match (first, parts.next(), parts.next()) {
            (".store", Some(_), Some("package")) => (3, true),
            // The packages all others may load.
            (store, Some("node_modules"), _) if NPM_STORES.contains(&store) => (1, false),
            (store, _, _) if NPM_STORES.contains(&store) => (2, false),
            (scope, _, _) if scope.starts_with('@') => (2, true),
            (other, _, _) if other.starts_with('.') => break,
            _ => (1, true),
        };
        let Some(len) = tail
            .split('/')
            .take(count)
            .map(|part| part.len() + 1)
            .reduce(|a, b| a + b)
        else {
            break;
        };
        let is_whole = tail.split('/').take(count).count() == count;
        let end = path.len() - tail.len() + len - 1;
        if !is_whole || end == path.len() && !is_package {
            break;
        }
        if is_package {
            place.folder = &path[..end];
            place.depth += 1;
        }
        place.rest = path[end..].trim_start_matches('/');
    }
    Some(place)
}

impl NpmPlace<'_> {
    /// Whether a symbolic link here stands for a package, its `package.json` or several packages.
    /// Links to commands and within packages do not matter.
    fn holds_packages(&self) -> bool {
        match self.rest.strip_prefix("node_modules/") {
            Some(tail) => {
                let first = tail.split('/').next().unwrap_or_default();
                NPM_STORES.contains(&first)
                    || !tail.contains('/') && !matches!(tail, ".bin" | ".cache")
            }
            None => match self.rest {
                "" | "package.json" => !self.folder.is_empty(),
                rest => rest == "node_modules",
            },
        }
    }
}

/// The folder of the package that the file at `path` is in, with `/` at the end.
fn npm_package_folder(path: &str) -> Option<&str> {
    let place = npm_place(path)?;
    let has_file = !place.rest.is_empty() && !place.rest.starts_with("node_modules/");
    let is_inside = !place.folder.is_empty() && has_file;
    is_inside.then(|| &path[..=place.folder.len()])
}

/// Whether installed-package metadata at `path` describes a package the image can load, and not
/// test data of a project or another package.
fn is_installed_package(kind: InstalledKind, path: &str) -> bool {
    match kind {
        InstalledKind::PythonMetadata => {
            !is_in_source_cache(path) && !path.split('/').any(|dir| dir == "node_modules")
        }
        InstalledKind::NpmPackageJson => npm_place(path)
            .is_some_and(|place| !place.folder.is_empty() && place.rest == "package.json"),
    }
}

fn is_test_data(dir: &&str) -> bool {
    matches!(
        *dir,
        "test" | "tests" | "__tests__" | "fixtures" | "mocks" | "__mocks__"
    )
}

/// Whether `path` can be the `package.json` of an application, which is not installed as a package.
fn is_application_manifest(path: &str) -> bool {
    file_name(path) == "package.json"
        && !is_in_third_party_package(path)
        && !parent_dir(path).split('/').any(|dir| is_test_data(&dir))
}

/// Whether the packages an image has of `ecosystem` are visible around the lockfile at `path`,
/// because it belongs to one of them.
fn is_in_installed_package(path: &str, ecosystem: &str) -> bool {
    parent_dir(path).split('/').any(|dir| match dir {
        "node_modules" => ecosystem == "npm",
        "site-packages" | "dist-packages" => ecosystem == "pypi",
        _ => false,
    })
}

/// Whether npm packages are installed in the `node_modules` next to the file at `path`.
fn has_installed_npm(files: &BTreeMap<&str, &LayerFile>, path: &str) -> bool {
    let modules = beside(path, "node_modules/");
    files
        .range::<str, _>((Bound::Included(modules.as_str()), Bound::Unbounded))
        .map(|(path, _)| *path)
        .take_while(|path| path.starts_with(&modules))
        .any(|path| installed_kind(path) == Some(InstalledKind::NpmPackageJson))
}

/// Whether the lockfile at `path` came with a package that Composer installed.
fn is_in_composer_package(files: &BTreeMap<&str, &LayerFile>, path: &str) -> bool {
    file_name(path) == "composer.lock"
        && std::iter::successors(Some(path), |path| {
            path.contains('/').then(|| parent_dir(path))
        })
        .any(|dir| files.contains_key(format!("{dir}/composer/installed.json").as_str()))
}

/// Whether the symbolic link at `path` to `target` stands for a package that is in the image and says
/// what it is. Links to several packages at once are not followed. `read` keeps what was found out
/// about each file, which many links can share.
fn leads_to_package(
    files: &BTreeMap<&str, &LayerFile>,
    read: &mut HashMap<String, bool>,
    path: &str,
    target: &str,
) -> bool {
    let is_package = |place: NpmPlace<'_>| match place.rest {
        PACKAGE_JSON => Some(true),
        "" => Some(false),
        _ => None,
    };
    let Some(is_file) = npm_place(path).and_then(is_package) else {
        return false;
    };
    let mut target = target.to_string();
    for _ in 0..MAX_LINK_HOPS {
        let file = match is_file {
            true => target.clone(),
            false => format!("{target}/{PACKAGE_JSON}"),
        };
        // Others are not read as one.
        if file_name(&file) != PACKAGE_JSON {
            return false;
        }
        let next = files.get(file.as_str()).or(files.get(target.as_str()));
        match next {
            Some(LayerFile::Manifest(identity)) => return *identity != Identity::Damaged,
            Some(LayerFile::Text(bytes)) => {
                return *read.entry(file).or_insert_with(|| {
                    npm_identity(&check_input(PACKAGE_JSON, bytes).text) != Identity::Damaged
                });
            }
            Some(LayerFile::Symlink(next)) => target.clone_from(next),
            _ => return false,
        }
    }
    false
}

/// Name of the npm package in the folder `dir`, or what else follows its `node_modules`.
fn npm_folder(dir: &str) -> &str {
    let name = |dir: &str| dir.rfind("node_modules/").map(|at| at + 13);
    &dir[name(dir).unwrap_or(0)..]
}

/// The path of `name` in the folder of the file at `path`.
fn beside(path: &str, name: &str) -> String {
    match parent_dir(path) {
        "" => name.to_string(),
        dir => format!("{dir}/{name}"),
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// Parsers for a lockfile in an image. One that a package was published with is none, such as the
/// `yarn.lock` in `node_modules/a`: the `node_modules` directories show what is installed.
fn image_parsers<'a>(
    parsers: &'a [Box<dyn LockfileParser>],
    path: &str,
) -> Vec<&'a dyn LockfileParser> {
    if file_name(path) == "npm-shrinkwrap.json" && is_in_third_party_package(path) {
        return Vec::new();
    }
    let mut matching = matching_parsers(parsers, Path::new(path));
    matching.retain(|parser| !is_in_installed_package(path, parser.ecosystem()));
    matching
}

/// How a relevant file of a layer is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Text,
    Binary,
    /// JAR, WAR or EAR.
    Archive,
    Unsupported,
    /// Only its presence matters.
    Marker,
    /// A `package.json` that is not where packages are installed. A lockfile entry can be there.
    Manifest,
}

/// How to read the file at `path`. One whose name says nothing may be an executable.
fn file_kind(path: &str, parsers: &[Box<dyn LockfileParser>]) -> FileKind {
    if is_interesting_os_file(path)
        || rpm::is_write_ahead_log(path)
        || installed_kind(path).is_some()
        || debian_copyright::package_of(path).is_some()
        || !image_parsers(parsers, path).is_empty()
        || is_application_manifest(path)
        || is_installed_list(path)
        || runtimes::is_statement(path)
        || bitnami::is_spdx_file(path)
    {
        return FileKind::Text;
    }
    if is_java_archive(path) {
        return FileKind::Archive;
    }
    let name = file_name(path);
    let is_record = NPM_RECORDS.contains(&name) && file_name(parent_dir(path)) == "node_modules";
    if PNP_FILES.contains(&name) || is_record {
        return FileKind::Marker;
    }
    if name == "package.json" {
        return FileKind::Manifest;
    }
    let unsupported = UNSUPPORTED_LOCKFILES
        .iter()
        .any(|(known, _)| *known == name);
    if path == RPM_NAMES_ONLY
        || unsupported
        || name == "npm-shrinkwrap.json"
        || !matching_parsers(parsers, Path::new(path)).is_empty()
    {
        return FileKind::Unsupported;
    }
    FileKind::Binary
}

const PACKAGE_JSON: &str = "package.json";

/// With one of these next to `yarn.lock`, Yarn runs packages from archives, without `node_modules`.
const PNP_FILES: [&str; 2] = [".pnp.cjs", ".pnp.js"];

/// What npm 7, pnpm, Yarn Classic and the `node-modules` linker of Yarn 2 write into `node_modules`
/// when they install a lockfile. Bun, npm 6 and the `pnpm` linker of Yarn leave no such record. It is
/// also missing when only some packages were copied into the image, next to a bundle.
const NPM_RECORDS: [&str; 4] = [
    ".modules.yaml",
    ".package-lock.json",
    ".yarn-integrity",
    ".yarn-state.yml",
];

/// Property with the paths of the executables that a Go main module was found in.
pub(super) const BINARY_PATH_PROP: &str = "ward:binary_path";

/// Lockfiles whose packages are installed in the `node_modules` next to them. Deno has its own cache.
const NPM_LOCKFILES: [&str; 5] = [
    "bun.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];

/// A path removed from the lower layers.
struct Whiteout {
    path: String,
    /// Keep `path` itself and remove only what it contains.
    opaque: bool,
}

/// Parse a `.wh.` marker entry.
fn parse_whiteout(path: &str) -> Option<Whiteout> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let target = name.strip_prefix(".wh.").filter(|t| !t.is_empty())?;
    if target == ".wh..opq" {
        return Some(Whiteout {
            path: dir.to_string(),
            opaque: true,
        });
    }
    Some(Whiteout {
        path: if dir.is_empty() {
            target.to_string()
        } else {
            format!("{dir}/{target}")
        },
        opaque: false,
    })
}

/// Property with the SHA-256 of the executable or archive that a list of components was found in, on
/// the first of them. It does not leave this module.
const FILE_DIGEST_PROP: &str = "ward:file:sha256";

/// Property that marks a component as the program that an executable is, with the MD5 and the SHA-1 of
/// the file. It does not leave this module.
const PROGRAM_PROP: &str = "ward:file:program";

fn record_file_digest(components: &mut [Component], digest: impl AsRef<[u8]>) {
    if let Some(first) = components.first_mut() {
        let digest = encode_hex(digest.as_ref());
        first.properties.insert(FILE_DIGEST_PROP.into(), digest);
    }
}

/// Reader that hashes what is read through it.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Content of a layer file that matters for the SBOM.
enum LayerFile {
    /// Lockfile, package database or installed package metadata.
    Text(Vec<u8>),
    /// Components found in an executable, which is not kept itself, and why it was not read in full.
    Binary(Vec<Component>, Option<&'static str>),
    /// Whose `package.json` it is, at a place where no packages are installed.
    Manifest(Identity),
    /// Symbolic link that stands for npm packages, with its target.
    Symlink(String),
    /// What a Java archive holds, which is not kept itself.
    Archive(JavaArchive),
    /// Package data Ward does not read, because of its format or its place.
    Unsupported,
    /// A file whose presence matters, not its content. With `/` at the end of the path: a folder of
    /// an npm package that has files.
    Marker,
    /// Hard link to a file whose content was not kept when the link was read.
    Link { target: String, kind: FileKind },
}

/// A set of paths that keeps only a hash of each: an image can have millions. Nobody can choose
/// paths with the same hash, because the hash is seeded at random.
#[derive(Default)]
struct PathSet(HashSet<u64>);

impl PathSet {
    /// Hash of `path`, the same in every set.
    fn hash(path: &str) -> u64 {
        static SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        SEED.hash_one(path)
    }

    fn insert(&mut self, path: &str) {
        self.0.insert(Self::hash(path));
    }

    fn remove(&mut self, path: &str) {
        if !self.0.is_empty() {
            self.0.remove(&Self::hash(path));
        }
    }

    fn contains(&self, path: &str) -> bool {
        !self.0.is_empty() && self.0.contains(&Self::hash(path))
    }
}

/// Changes one layer makes to the image filesystem.
#[derive(Default)]
struct LayerDelta {
    whiteouts: Vec<Whiteout>,
    /// Files without content that matters. They replace those of the lower layers.
    irrelevant: PathSet,
    /// `None` marks a hard link to irrelevant content, which replaces a file of a lower layer too.
    files: BTreeMap<String, Option<LayerFile>>,
}

impl LayerDelta {
    fn has_open_links(&self) -> bool {
        self.files
            .values()
            .any(|file| matches!(file, Some(LayerFile::Link { .. })))
    }

    /// Read the layer again for the targets of hard links that were not kept the first time.
    ///
    /// Links whose target is not in front of them in this layer stay as they are.
    fn resolve_links(&mut self, reader: &mut dyn Read, budget: &Budget) -> Result<()> {
        // How to read each target: as an archive if a name of one points to it, else with the size
        // limit when a lockfile, and not only an executable, does. The program is the one that the
        // name of a link stands for.
        type HowToRead = (bool, Option<u64>, Option<Program>);
        let mut wanted: HashMap<String, HowToRead> = HashMap::new();
        for (path, file) in &self.files {
            if let Some(LayerFile::Link { target, kind }) = file {
                let (is_archive, limit, program) = wanted.entry(target.clone()).or_default();
                *program = program.or_else(|| runtimes::program(path));
                *is_archive |= *kind == FileKind::Archive;
                *limit = (*limit).max(text_limit(path, *kind));
            }
        }
        // `None` marks a symbolic link, device or pipe.
        let mut targets: HashMap<String, Option<Option<LayerFile>>> = HashMap::new();
        let mut inspected = InspectedText::default();
        for_each_tar_entry(reader, budget, false, |path, entry| {
            if let Some(linked) = hard_link_target(entry) {
                let Some(slot) = self.files.get_mut(path) else {
                    return Ok(());
                };
                let kind = match slot {
                    Some(LayerFile::Link { target, kind }) if *target == linked => *kind,
                    _ => return Ok(()),
                };
                match targets.get(&linked) {
                    Some(Some(content)) => {
                        if let Some(content) =
                            linked_content(&linked, content, kind, &mut inspected, budget)?
                        {
                            *slot = content;
                        }
                    }
                    // A second name of a symbolic link, device or pipe.
                    Some(None) if npm_place(path).is_some_and(|p| p.holds_packages()) => {
                        *slot = Some(LayerFile::Symlink(String::new()));
                    }
                    // Ignored like the first one.
                    Some(None) => {
                        self.files.remove(path);
                    }
                    None => {}
                }
            } else if let Some(&(is_archive, text_limit, program)) = wanted.get(path) {
                let entry_type = entry.header().entry_type();
                let content = if is_regular_file(entry_type) && is_archive {
                    Some(Some(read_layer_archive(path, entry, budget)?))
                } else if is_regular_file(entry_type) {
                    Some(read_layer_file(path, entry, text_limit, program, budget)?)
                } else if entry_type.is_dir() {
                    return Ok(());
                } else {
                    None
                };
                inspected.remove(path);
                targets.insert(path.to_string(), content);
            }
            Ok(())
        })?;
        Ok(())
    }
}

fn is_regular_file(kind: tar::EntryType) -> bool {
    kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse()
}

/// Path that the symbolic link at `path` points to.
fn symlink_target(path: &str, entry: &tar::Entry<'_, TarStream<'_>>) -> String {
    let target = entry.link_name_bytes().unwrap_or_default();
    let target = String::from_utf8_lossy(&target);
    match target.starts_with('/') {
        true => normalize_tar_path(&target),
        false => normalize_tar_path(&format!("{}/{target}", parent_dir(path))),
    }
}

fn hard_link_target(entry: &tar::Entry<'_, TarStream<'_>>) -> Option<String> {
    if !entry.header().entry_type().is_hard_link() {
        return None;
    }
    let target = entry.link_name_bytes()?;
    Some(normalize_tar_path(&String::from_utf8_lossy(&target)))
}

/// Components of text files that executables are linked to, by path; `None` for no executable.
type InspectedText = HashMap<String, Option<(Vec<Component>, Option<&'static str>)>>;

/// What a hard link of `kind` to `target` with `content` holds; `None` when `content` was not read
/// in a way that answers it.
fn linked_content(
    target: &str,
    content: &Option<LayerFile>,
    kind: FileKind,
    inspected: &mut InspectedText,
    budget: &Budget,
) -> io::Result<Option<Option<LayerFile>>> {
    Ok(match (content, kind) {
        (Some(LayerFile::Text(bytes)), FileKind::Text) => {
            budget.retain("", bytes.len() as u64)?;
            Some(Some(LayerFile::Text(bytes.clone())))
        }
        (Some(LayerFile::Text(bytes)), FileKind::Manifest) => {
            // It is read again for each link.
            budget.retain("", bytes.len() as u64)?;
            Some(Some(read_manifest(bytes, budget)?))
        }
        (Some(LayerFile::Manifest(identity)), FileKind::Manifest) => {
            budget.retain("", identity.size())?;
            Some(Some(LayerFile::Manifest(identity.clone())))
        }
        (Some(LayerFile::Text(bytes)), FileKind::Binary) => {
            if !inspected.contains_key(target) {
                let found = is_executable_magic(bytes).then(|| inspect_bytes(bytes, &budget.audit));
                let found = found
                    .map(|found| (found.components, found.problem))
                    .filter(|(found, problem)| !found.is_empty() || problem.is_some());
                let size = found
                    .as_ref()
                    .map_or(0, |(found, _)| components_size(found));
                budget.retain(target, size)?;
                inspected.insert(target.to_string(), found);
            }
            let found = inspected.get(target).and_then(Option::as_ref);
            budget.retain("", found.map_or(0, |(found, _)| components_size(found)))?;
            Some(found.map(|(found, problem)| LayerFile::Binary(found.clone(), *problem)))
        }
        (Some(LayerFile::Binary(components, problem)), FileKind::Binary) => {
            budget.retain("", components_size(components))?;
            Some(Some(LayerFile::Binary(components.clone(), *problem)))
        }
        (Some(LayerFile::Archive(archive)), FileKind::Archive) => {
            budget.retain("", archive_size(archive))?;
            Some(Some(LayerFile::Archive(archive.clone())))
        }
        // None of these is an executable.
        (
            None
            | Some(
                LayerFile::Archive(_)
                | LayerFile::Manifest(_)
                | LayerFile::Symlink(_)
                | LayerFile::Unsupported
                | LayerFile::Marker,
            ),
            FileKind::Binary,
        ) => Some(None),
        _ => None,
    })
}

/// Approximate memory held by `components`, including their strings.
fn components_size(components: &[Component]) -> u64 {
    const ALLOCATION: usize = 16;
    // A map allocates nodes with room for 11 entries, however few it holds.
    const MAP_NODE: usize = 11 * 2 * size_of::<String>();
    let text = |s: &String| s.len() + ALLOCATION;
    let optional = |s: &Option<String>| s.as_ref().map_or(0, text);
    let list = |l: &[String]| {
        l.iter()
            .map(|s| size_of::<String>() + text(s))
            .sum::<usize>()
    };
    let map = |m: &BTreeMap<String, String>| {
        m.len().div_ceil(11) * MAP_NODE + m.iter().map(|(k, v)| text(k) + text(v)).sum::<usize>()
    };
    let heap: usize = components
        .iter()
        .map(|c| {
            text(&c.component_type)
                + text(&c.name)
                + [&c.bom_ref, &c.version, &c.purl, &c.skipped_reason]
                    .into_iter()
                    .map(optional)
                    .sum::<usize>()
                + list(&c.licenses)
                + list(&c.dependencies)
                + map(&c.hashes)
                + map(&c.properties)
        })
        .sum();
    (size_of_val(components) + heap) as u64
}

fn archive_size(archive: &JavaArchive) -> u64 {
    let unread = archive.unread.iter();
    let unread: usize = unread
        .map(|u| size_of::<UnreadInput>() + u.path.len() + u.reason.len())
        .sum();
    let damaged = archive.damaged.iter();
    let damaged: usize = damaged.map(|path| size_of::<String>() + path.len()).sum();
    components_size(&archive.components) + (unread + damaged) as u64
}

fn read_manifest(bytes: &[u8], budget: &Budget) -> io::Result<LayerFile> {
    let identity = npm_identity(&check_input(PACKAGE_JSON, bytes).text);
    budget.retain("", identity.size())?;
    Ok(LayerFile::Manifest(identity))
}

/// Read a Java archive in a layer. One that is damaged or too large is noted, like a damaged
/// lockfile, and does not stop the scan.
fn read_layer_archive(
    path: &str,
    entry: &mut tar::Entry<'_, TarStream<'_>>,
    budget: &Budget,
) -> io::Result<LayerFile> {
    let archive = if entry.size() > MAX_ARCHIVE_BYTES {
        let reason = format!("the archive is larger than {MAX_ARCHIVE_BYTES} bytes");
        JavaArchive::unreadable(path, &reason)
    } else {
        // The file list of a ZIP archive is at its end.
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        let digest = Sha256::digest(&bytes);
        let mut archive = read_archive(&mut io::Cursor::new(bytes), path, &budget.archives);
        record_file_digest(&mut archive.components, digest);
        archive
    };
    budget.retain("", archive_size(&archive))?;
    Ok(LayerFile::Archive(archive))
}

/// Read the relevant files of one layer from its (possibly compressed) tar.
///
/// Returns the layer with its uncompressed SHA-256 when `hash` is set.
fn read_layer(
    reader: &mut dyn Read,
    parsers: &[Box<dyn LockfileParser>],
    budget: &Budget,
    hash: bool,
) -> Result<(LayerDelta, Option<String>)> {
    let mut layer = LayerDelta::default();
    let mut inspected = InspectedText::default();
    let diff_id = for_each_tar_entry(reader, budget, hash, |path, entry| {
        if let Some(whiteout) = parse_whiteout(path) {
            budget.retain(path, 0)?;
            layer.whiteouts.push(whiteout);
            return Ok(());
        }
        let link = hard_link_target(entry);
        if link.is_none() && !is_regular_file(entry.header().entry_type()) {
            if entry.header().entry_type().is_symlink()
                && npm_place(path).is_some_and(|place| place.holds_packages())
            {
                let target = symlink_target(path, entry);
                budget.retain(path, target.len() as u64)?;
                layer.irrelevant.remove(path);
                let link = Some(LayerFile::Symlink(target));
                layer.files.insert(path.to_string(), link);
            }
            return Ok(());
        }
        if let Some(folder) = npm_package_folder(path)
            && !layer.files.contains_key(folder)
        {
            budget.retain(folder, 0)?;
            let marker = Some(LayerFile::Marker);
            layer.files.insert(folder.to_string(), marker);
        }
        let mut kind = file_kind(path, parsers);
        // Too large, it is something else with the same name.
        let is_small = link.is_none() && entry.size() <= runtimes::MAX_STATEMENT_BYTES;
        if runtimes::is_statement(path) && !is_small {
            kind = FileKind::Binary;
        }
        let program = runtimes::program(path);
        let content = if kind == FileKind::Marker {
            Some(LayerFile::Marker)
        } else if kind == FileKind::Unsupported {
            (link.is_some() || entry.size() > 0).then_some(LayerFile::Unsupported)
        } else if let Some(target) = link {
            // A link such as `bin/busybox` to `bin/ash`, whose name did not say what it is.
            let is_new = kind == FileKind::Binary
                && program.is_some()
                && runtimes::program(&target) != program;
            let known = match layer.files.get(&target) {
                _ if is_new => None,
                Some(content) => linked_content(&target, content, kind, &mut inspected, budget)?,
                None if kind == FileKind::Binary && layer.irrelevant.contains(&target) => {
                    Some(None)
                }
                None => None,
            };
            known.unwrap_or(Some(LayerFile::Link { target, kind }))
        } else if kind == FileKind::Manifest {
            let mut bytes = Vec::new();
            entry.take(MAX_TEXT_FILE_BYTES).read_to_end(&mut bytes)?;
            // Cut off, it is damaged.
            Some(read_manifest(&bytes, budget)?)
        } else if kind == FileKind::Archive {
            let archive = read_layer_archive(path, entry, budget);
            Some(archive.map_err(|e| WardError::Config(format!("cannot read {path}: {e}")))?)
        } else {
            read_layer_file(path, entry, text_limit(path, kind), program, budget).map_err(|e| {
                match e {
                    WardError::Io(e) => WardError::Config(format!("cannot read {path}: {e}")),
                    other => other,
                }
            })?
        };
        inspected.remove(path);
        if content.is_some() {
            budget.retain(path, 0)?;
            layer.irrelevant.remove(path);
            layer.files.insert(path.to_string(), content);
        } else {
            budget.retain_bytes(RETAINED_HASH_BYTES)?;
            layer.files.remove(path);
            layer.irrelevant.insert(path);
        }
        Ok(())
    })?;
    Ok((layer, diff_id))
}

/// Most bytes of the text or package database at `path`; `None` for an executable.
fn text_limit(path: &str, kind: FileKind) -> Option<u64> {
    matches!(kind, FileKind::Text | FileKind::Manifest).then(|| match rpm::database_root(path) {
        Some(_) => rpm::MAX_RPM_DATABASE_BYTES,
        None => MAX_TEXT_FILE_BYTES,
    })
}

fn read_layer_file(
    path: &str,
    entry: &mut tar::Entry<'_, TarStream<'_>>,
    text_limit: Option<u64>,
    program: Option<Program>,
    budget: &Budget,
) -> Result<Option<LayerFile>> {
    let size = entry.size();
    if let Some(limit) = text_limit {
        if size > limit {
            return Err(WardError::Config(format!(
                "{path} is larger than {limit} bytes"
            )));
        }
        budget.retain("", size)?;
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        return Ok(Some(LayerFile::Text(bytes)));
    }

    let (head, len) = read_magic(entry)?;
    if len < head.len() || !is_executable_magic(&head) {
        return Ok(None);
    }
    // Java classes start like Mach-O files for several architectures, of which there are few.
    let (next, _) = read_magic(entry)?;
    if head == [0xCA, 0xFE, 0xBA, 0xBE] && u32::from_be_bytes(next) >= 45 {
        return Ok(None);
    }
    if size > MAX_IMAGE_BYTES {
        return Err(WardError::Config(format!(
            "{path} is larger than {MAX_IMAGE_BYTES} bytes"
        )));
    }
    let mut reader = head.as_slice().chain(next.as_slice()).chain(entry);
    let mut found;
    if size <= MAX_BINARY_FILE_BYTES {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        found = inspect_bytes(&bytes, &budget.audit);
        let program = ProgramReader::new(bytes.as_slice(), program).finish()?;
        add_program(&mut found.components, program);
        if !found.components.is_empty() {
            record_file_digest(&mut found.components, Sha256::digest(&bytes));
        }
    } else {
        let mut reader = HashingReader {
            inner: ProgramReader::new(reader, program),
            hasher: Sha256::new(),
        };
        found = inspect_reader(&mut reader, &budget.audit)?;
        if !found.components.is_empty() || program.is_some() {
            io::copy(&mut reader, &mut io::sink())?;
            let program = reader.inner.finish()?;
            add_program(&mut found.components, program);
            record_file_digest(&mut found.components, reader.hasher.finalize());
        }
    }
    if found.components.is_empty() && found.problem.is_none() {
        return Ok(None);
    }
    budget.retain("", components_size(&found.components))?;
    Ok(Some(LayerFile::Binary(found.components, found.problem)))
}

/// Add the `program` that an executable is to what was `found` in it, marked as not being part of it
/// and with the digests of the file. A Go program that only has the name of another one is left out:
/// its build information says what it is.
fn add_program(found: &mut Vec<Component>, program: Option<(Component, String)>) {
    let Some((mut component, digests)) = program else {
        return;
    };
    let is_go = found.iter().any(|c| {
        c.component_type == MAIN_MODULE_TYPE
            || c.purl
                .as_ref()
                .is_some_and(|purl| purl.starts_with("pkg:golang/"))
    });
    if is_go && component.version.is_none() {
        return;
    }
    component
        .properties
        .insert(PROGRAM_PROP.to_string(), digests);
    found.push(component);
}

/// Stack layers from the lowest to the highest and return the visible files.
///
/// The content of a lower file is analyzed again for each link to it, so each one counts against
/// `budget`.
///
/// An image can have thousands of layers, also the same one several times, so the work for each one
/// must not grow with what the others hold.
fn merge_layers<'a>(
    layers: impl IntoIterator<Item = &'a LayerDelta> + Clone,
    budget: &Budget,
) -> io::Result<BTreeMap<&'a str, &'a LayerFile>> {
    let mut files: BTreeMap<&str, &LayerFile> = BTreeMap::new();
    // The path of every file so far.
    let mut paths: HashMap<u64, &str> = HashMap::new();
    // Targets of the links to executables, and those that were irrelevant in a layer so far.
    let mut targets = HashSet::new();
    for file in layers.clone().into_iter().flat_map(|l| l.files.values()) {
        if let Some(LayerFile::Link { target, kind }) = file
            && *kind == FileKind::Binary
        {
            targets.insert(PathSet::hash(target));
        }
    }
    let mut irrelevant_targets: HashSet<u64> = HashSet::new();
    for layer in layers {
        for whiteout in &layer.whiteouts {
            let prefix = if whiteout.path.is_empty() {
                String::new()
            } else {
                format!("{}/", whiteout.path)
            };
            let hidden: Vec<&str> = files
                .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
                .map(|(path, _)| *path)
                .take_while(|path| path.starts_with(&prefix))
                .collect();
            for path in hidden {
                files.remove(path);
            }
            if !whiteout.opaque {
                files.remove(whiteout.path.as_str());
            }
        }
        if layer.irrelevant.0.len() <= files.len() {
            for path in layer.irrelevant.0.iter().filter_map(|h| paths.get(h)) {
                files.remove(path);
            }
        } else {
            files.retain(|path, _| !layer.irrelevant.contains(path));
        }
        for (path, file) in &layer.files {
            let file = match file {
                Some(LayerFile::Link { target, kind }) => {
                    // The target may come from a lower layer.
                    match (files.get(target.as_str()).copied(), kind) {
                        (Some(lower @ LayerFile::Text(bytes)), FileKind::Text) => {
                            budget.retain("", bytes.len() as u64)?;
                            Some(lower)
                        }
                        (Some(lower @ LayerFile::Manifest(_)), FileKind::Manifest) => Some(lower),
                        (Some(lower @ LayerFile::Binary(components, _)), FileKind::Binary) => {
                            budget.retain("", components_size(components))?;
                            Some(lower)
                        }
                        (Some(lower @ LayerFile::Archive(archive)), FileKind::Archive) => {
                            budget.retain("", archive_size(archive))?;
                            Some(lower)
                        }
                        // The target is there, but no executable with something to list.
                        (Some(lower), FileKind::Binary)
                            if !matches!(lower, LayerFile::Link { .. }) =>
                        {
                            None
                        }
                        (None, FileKind::Binary)
                            if irrelevant_targets.contains(&PathSet::hash(target)) =>
                        {
                            None
                        }
                        _ => file.as_ref(),
                    }
                }
                other => other.as_ref(),
            };
            match file {
                Some(file) => {
                    paths.insert(PathSet::hash(path), path);
                    files.insert(path, file);
                }
                None => {
                    files.remove(path.as_str());
                }
            }
        }
        irrelevant_targets.extend(targets.intersection(&layer.irrelevant.0));
    }
    Ok(files)
}

fn detect_os_version(os_release: &str) -> Option<String> {
    os_release_value(os_release, "VERSION_ID")
}

/// Split an image reference such as `alpine:3.20` or `oci://ghcr.io/org/app:v1.2.3`
/// into `(name, Option<version>)`.
pub fn split_image_name_version(raw: &str) -> (String, Option<String>) {
    let trimmed = raw
        .trim()
        .strip_prefix("oci://")
        .or_else(|| raw.trim().strip_prefix("docker://"))
        .unwrap_or(raw.trim());
    if let Some((before_at, digest)) = trimmed.split_once('@') {
        let name = match before_at.rsplit_once(':') {
            Some((n, tag)) if !tag.contains('/') => n,
            _ => before_at,
        };
        let ver = digest.trim();
        return (name.to_string(), (!ver.is_empty()).then(|| ver.to_string()));
    }
    if let Some((name, tag)) = trimmed.rsplit_once(':')
        && !tag.contains('/')
        && !tag.is_empty()
    {
        return (name.to_string(), Some(tag.to_string()));
    }
    (trimmed.to_string(), None)
}

/// Finds the distribution packages that installed the language packages of an image.
struct Ownership<'a> {
    wanted: WantedFiles<'a>,
    owners: Owners,
    /// Where the components of each file start in the list of all.
    starts: Vec<(&'a str, usize)>,
    /// Whether every package of `apk` is one of Alpine Linux.
    is_plain_alpine: bool,
}

impl<'a> Ownership<'a> {
    fn of_files(files: &BTreeMap<&'a str, &'a LayerFile>, release: Option<&str>) -> Self {
        let mut wanted = WantedFiles::default();
        for (path, file) in files {
            let holds_packages = match file {
                LayerFile::Text(_) => installed_kind(path).is_some() || owners::is_installer(path),
                LayerFile::Binary(components, _) => !components.is_empty(),
                LayerFile::Archive(archive) => !archive.components.is_empty(),
                _ => false,
            };
            if holds_packages {
                wanted.add(path);
                // Debian lists files in `/bin`, which is a link to `/usr/bin`.
                if runtimes::program(path).is_some()
                    && let Some(old) = path.strip_prefix("usr/")
                {
                    wanted.add(old);
                }
            }
        }
        let text = |path: &str| match files.get(path) {
            Some(LayerFile::Text(bytes)) => std::str::from_utf8(bytes).ok(),
            _ => None,
        };
        let (repositories, world) = (text(owners::APK_REPOSITORIES), text(owners::APK_WORLD));
        Self {
            wanted,
            owners: Owners::default(),
            starts: Vec::new(),
            is_plain_alpine: release
                .is_some_and(|release| owners::is_plain_alpine(release, repositories, world)),
        }
    }

    /// Whether the file at `path` only matters here.
    fn reads(path: &str) -> bool {
        matches!(path, owners::APK_REPOSITORIES | owners::APK_WORLD)
            || owners::md5sums_package(path).is_some()
            || owners::is_installer(path)
    }

    fn start(&mut self, path: &'a str, at: usize) {
        self.starts.push((path, at));
    }

    /// Record on the components found in a file of a distribution package which one that is. Returns
    /// the packages by file.
    fn assign(
        mut self,
        files: &BTreeMap<&str, &LayerFile>,
        components: &mut [Component],
    ) -> Owners {
        for component in components.iter_mut() {
            component.properties.remove(FILE_DIGEST_PROP);
        }
        if self.wanted.is_empty() {
            return self.owners;
        }
        let mut packages: HashMap<&str, Vec<&str>> = HashMap::new();
        for component in components.iter() {
            if let Some(purl) = component.purl.as_deref()
                && (purl.starts_with("pkg:deb/") || purl.starts_with("pkg:apk/"))
            {
                packages.entry(&component.name).or_default().push(purl);
            }
        }
        for (path, file) in files {
            let LayerFile::Text(bytes) = file else {
                continue;
            };
            let text = || String::from_utf8_lossy(bytes);
            if let Some(name) = owners::md5sums_package(path) {
                self.owners
                    .add_md5sums(name, &text(), &packages, &self.wanted);
            } else if is_apk_database(path) {
                self.owners.add_apk(&text(), &packages, &self.wanted);
            }
        }
        let owner_of = |path: &str| {
            let owner = match files.get(path)? {
                LayerFile::Text(bytes) => self.owners.of(path, Content::Bytes(bytes)),
                LayerFile::Binary(found, _) => self.owner_by_digest(path, found),
                LayerFile::Archive(archive) => self.owner_by_digest(path, &archive.components),
                _ => None,
            };
            owner.filter(|purl| self.is_plain_alpine || !purl.starts_with("pkg:apk/"))
        };
        let mut found = Vec::new();
        for (i, (path, start)) in self.starts.iter().enumerate() {
            let end = self
                .starts
                .get(i + 1)
                .map_or(components.len(), |next| next.1);
            let Some(owner) = owner_of(path) else {
                continue;
            };
            let installer = owners::installer_of(path).filter(|p| files.contains_key(p.as_str()));
            if installer.is_none_or(|file| owner_of(&file) == Some(owner)) {
                found.push((*start..end, owner.to_string()));
            }
        }
        if found.is_empty() {
            return self.owners;
        }
        for (range, owner) in found {
            for component in &mut components[range] {
                let property = DISTRIBUTION_PACKAGE_PROP.to_string();
                component.properties.insert(property, owner.clone());
            }
        }
        owners::keep_certain(components);
        self.owners
    }

    fn owner_by_digest(&self, path: &str, components: &[Component]) -> Option<&str> {
        let digest = components.first()?.properties.get(FILE_DIGEST_PROP)?;
        let digest = FileDigest::from_hex(digest.as_bytes())?;
        self.owners.of(path, Content::Digest(digest))
    }
}

/// Most packages that are compared with each program of the same name. An image has a few.
const MAX_ORIGINS: usize = 64;

/// The packages that can have brought the programs of an image.
struct Origins<'a> {
    files: &'a BTreeMap<&'a str, &'a LayerFile>,
    owners: &'a Owners,
    /// Versions of the packages of Bitnami by program.
    bitnami: HashMap<&'static str, Vec<String>>,
    /// The same for the packages of the distribution, and whether the image has the lists of their
    /// files.
    distribution: HashMap<&'static str, Vec<(String, bool)>>,
}

impl<'a> Origins<'a> {
    fn new(
        files: &'a BTreeMap<&'a str, &'a LayerFile>,
        owners: &'a Owners,
        components: &[Component],
    ) -> Self {
        // Debian packages whose files are listed.
        let listed: HashSet<&str> = files
            .keys()
            .filter_map(|path| owners::md5sums_package(path))
            .map(|name| name.split_once(':').map_or(name, |(name, _)| name))
            .collect();
        let mut origins = Self {
            files,
            owners,
            bitnami: HashMap::new(),
            distribution: HashMap::new(),
        };
        for component in components {
            if let Some((name, version)) = bitnami::name_and_version(component) {
                for program in runtimes::programs_of(&name, true) {
                    let known = origins.bitnami.entry(program).or_default();
                    if known.len() < MAX_ORIGINS {
                        known.push(version.clone());
                    }
                }
                continue;
            }
            let purl = component.purl.as_deref().unwrap_or_default();
            let has_list = if purl.starts_with("pkg:deb/") {
                listed.contains(component.name.as_str())
            } else if purl.starts_with("pkg:rpm/") {
                !files.contains_key(RPM_MANIFEST)
            } else if purl.starts_with("pkg:apk/") {
                true
            } else {
                continue;
            };
            for program in runtimes::programs_of(&component.name, false) {
                let known = origins.distribution.entry(program).or_default();
                if known.len() < MAX_ORIGINS {
                    let version = component.version.clone().unwrap_or_default();
                    known.push((version, has_list));
                }
            }
        }
        origins
    }

    /// Whether a package of the distribution or of Bitnami brought the program called `name` at
    /// `path`, so that it is already listed.
    fn is_packaged(&self, path: &str, name: &str, version: Option<&str>) -> bool {
        let is_same = |own: &str| runtimes::is_same_release(name, version, own);
        let own = self
            .bitnami
            .get(name)
            .filter(|_| path.starts_with(bitnami::FOLDER));
        if own.into_iter().flatten().any(|own| is_same(own)) {
            return true;
        }
        // Debian lists files in `/bin`, which is a link to `/usr/bin`.
        let old = path.strip_prefix("usr/").unwrap_or(path);
        let owner = [path, old]
            .into_iter()
            .find_map(|path| Some((path, self.owners.lists(path)?)));
        let mut by_name = self.distribution.get(name).into_iter().flatten();
        match owner {
            // Several packages list it, or one that is not known.
            Some((_, "")) => by_name.any(|(own, _)| is_same(own)),
            Some((listed, _)) if version.is_none() => {
                !self.owners.was_replaced(listed, self.digests(path))
            }
            Some((_, owner)) => {
                let version = owner.split('?').next().and_then(|p| p.rsplit_once('@'));
                is_same(version.map_or("", |(_, version)| version))
            }
            // The lists can be gone, but only a package that has none can still be the one. None
            // installs into the folders for other software.
            None => {
                let is_system = !path.starts_with("usr/local/")
                    && ["usr/", "bin/", "sbin/"]
                        .iter()
                        .any(|dir| path.starts_with(dir));
                version.is_some()
                    && is_system
                    && by_name.any(|(own, has_list)| !has_list && is_same(own))
            }
        }
    }

    /// Digests of the program at `path`, in hexadecimal.
    fn digests(&self, path: &str) -> impl Iterator<Item = &'a str> {
        let found = match self.files.get(path) {
            Some(LayerFile::Binary(found, _)) => found.as_slice(),
            _ => &[],
        };
        found
            .iter()
            .flat_map(|c| [FILE_DIGEST_PROP, PROGRAM_PROP].map(|key| c.properties.get(key)))
            .flatten()
            .flat_map(|digests| digests.split(' '))
    }
}

/// Folder in which distroless images have a file for each Debian package.
const DISTROLESS_STATUS: &str = "var/lib/dpkg/status.d/";

/// What the files in [`DISTROLESS_STATUS`] hold, as the one file that `dpkg` has.
fn distroless_status(files: &BTreeMap<&str, &LayerFile>) -> String {
    let mut all = String::new();
    for (path, file) in
        files.range::<str, _>((Bound::Included(DISTROLESS_STATUS), Bound::Unbounded))
    {
        if !path.starts_with(DISTROLESS_STATUS) {
            break;
        }
        if let LayerFile::Text(bytes) = file
            && !Ownership::reads(path)
        {
            all.push_str(&check_input(file_name(path), bytes).text);
            all.push_str("\n\n");
        }
    }
    all
}

fn analyze_layer_files(
    image_name: &str,
    image_version: Option<&str>,
    files: &BTreeMap<&str, &LayerFile>,
    parsers: &[Box<dyn LockfileParser>],
    edges: &EdgeBudget,
) -> SbomDocument {
    let os_release_text = ["etc/os-release", "usr/lib/os-release"]
        .iter()
        .find_map(|path| match files.get(path) {
            Some(LayerFile::Text(bytes)) => std::str::from_utf8(bytes).ok(),
            _ => None,
        });
    let distro = os_release_text.and_then(detect_os_distro);
    // A release only means something for a named distribution.
    let release = distro
        .as_ref()
        .and(os_release_text)
        .and_then(detect_os_version);
    let resolved_version = image_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| os_release_text.and_then(detect_os_version));

    let mut raw_components: Vec<Component> = Vec::new();
    let mut unread_inputs: Vec<UnreadInput> = Vec::new();
    let mut unsupported: Vec<&str> = Vec::new();
    let mut rpm_databases: Vec<String> = Vec::new();
    let mut damaged_packages: Vec<String> = Vec::new();
    let mut prose: Vec<String> = Vec::new();
    // Ecosystems locked by a file directly inside each directory.
    let mut locked: HashSet<(&str, &str)> = HashSet::new();
    let mut ownership = Ownership::of_files(files, release.as_deref());
    let mut installed = Installed::default();
    let mut lockfiles: Vec<Lockfile<'_>> = Vec::new();
    let mut nested_lockfiles: Vec<String> = Vec::new();
    // Folders with the packages Composer installed.
    let mut composer_dirs: HashMap<&str, HashSet<String>> = HashMap::new();
    // Packages that npm and the like installed right in the `node_modules` of each folder.
    let mut npm_dirs: HashMap<&str, HashSet<String>> = HashMap::new();
    // Paths, in order, with the names of packages that are there, but not known.
    let mut unclear: Vec<(&str, &str)> = Vec::new();
    // Paths, in order, with the PURL that the package there states.
    let mut stated: Vec<(&str, String)> = Vec::new();
    let mut linked: HashMap<String, bool> = HashMap::new();
    // Paths of the executables by main module.
    let mut binaries: HashMap<String, Vec<&str>> = HashMap::new();
    let mut packages = InstalledPackages::default();
    let mut programs: Vec<runtimes::Found<'_>> = Vec::new();
    let mut statements: BTreeMap<&str, String> = BTreeMap::new();
    let mut separate_packages = Some(distroless_status(files));

    for (path, file) in files {
        ownership.start(path, raw_components.len());
        let bytes = match file {
            LayerFile::Binary(components, problem) => {
                if let Some(reason) = problem {
                    unread_inputs.push(UnreadInput::new(path, reason));
                }
                for main in components
                    .iter()
                    .filter(|c| c.component_type == MAIN_MODULE_TYPE)
                    .filter(|c| !c.properties.contains_key(PROGRAM_PROP))
                {
                    binaries.entry(component_ref(main)).or_default().push(path);
                }
                for component in components {
                    let mut component = component.clone();
                    if component.properties.remove(PROGRAM_PROP).is_some() {
                        component.properties.remove(FILE_DIGEST_PROP);
                        programs.push((path, component));
                    } else {
                        raw_components.push(component);
                    }
                }
                continue;
            }
            LayerFile::Archive(archive) => {
                raw_components.extend(archive.components.iter().cloned());
                // Libraries come with broken archives for their tests. One that is only too much
                // for Ward may hold what the application runs, as those of PySpark do.
                let is_third_party = is_in_third_party_package(path);
                for unread in &archive.unread {
                    if is_third_party && archive.damaged.contains(&unread.path) {
                        damaged_packages.push(unread.path.clone());
                    } else {
                        unread_inputs.push(unread.clone());
                    }
                }
                continue;
            }
            LayerFile::Unsupported if *path == RPM_NAMES_ONLY => {
                if !files.contains_key(RPM_MANIFEST) {
                    rpm_databases.push((*path).to_string());
                }
                continue;
            }
            LayerFile::Unsupported => {
                unsupported.push(path);
                continue;
            }
            LayerFile::Marker => {
                if let Some(folder) = path.strip_suffix('/')
                    && !files.contains_key(format!("{path}{PACKAGE_JSON}").as_str())
                {
                    unclear.push((path, npm_folder(folder)));
                }
                continue;
            }
            LayerFile::Manifest(identity) => {
                if let Identity::Purl(purl) = identity {
                    installed.purls.insert(purl.clone());
                    stated.push((path, purl.clone()));
                }
                continue;
            }
            LayerFile::Symlink(target) => {
                if !leads_to_package(files, &mut linked, path, target) {
                    let dir = path.strip_suffix("/package.json").unwrap_or(path);
                    unclear.push((path, npm_folder(dir)));
                }
                continue;
            }
            LayerFile::Link { kind, .. } if *kind == FileKind::Manifest => {
                unclear.push((path, npm_folder(parent_dir(path))));
                continue;
            }
            LayerFile::Link { target, .. } => {
                let reason = format!("hard link to {target}, which is missing from its layer");
                unread_inputs.push(UnreadInput::new(path, &reason));
                if installed_kind(path) == Some(InstalledKind::NpmPackageJson) {
                    unclear.push((path, npm_folder(parent_dir(path))));
                }
                continue;
            }
            LayerFile::Text(bytes) => bytes,
        };
        // Read below, for the packages that are installed.
        if debian_copyright::package_of(path).is_some() || Ownership::reads(path) {
            continue;
        }
        if runtimes::is_statement(path) {
            statements.insert(path, String::from_utf8_lossy(bytes).into_owned());
            continue;
        }
        if rpm::is_write_ahead_log(path) {
            if let Some(reason) = rpm::write_ahead_log_problem(bytes) {
                unread_inputs.push(UnreadInput::new(path, &reason));
            }
            continue;
        }
        if let Some(root) = rpm::database_root(path) {
            if !bytes.is_empty() {
                let os_release = os_release_text.filter(|_| root.is_empty());
                let (found, problem) = if root.is_empty() {
                    let (wanted, owners) = (&ownership.wanted, &mut ownership.owners);
                    rpm::read_database_with_files(path, bytes, os_release, wanted, owners)
                } else {
                    rpm::read_database(path, bytes, os_release)
                };
                if let Some(reason) = problem.or_else(|| find_undecodable(&found)) {
                    unread_inputs.push(UnreadInput::new(path, &reason));
                }
                raw_components.extend(found);
            }
            continue;
        }
        // Package metadata is not always valid UTF-8, and one bad byte must not hide it.
        let mut input = check_input(file_name(path), bytes);
        if let Some(kind) = installed_kind(path) {
            let found = parse_with_requirements(kind, &input.text);
            let (found, requires) = found.unzip();
            if found.is_some() {
                let (at, folder) = (raw_components.len(), parent_dir(path));
                match kind {
                    InstalledKind::PythonMetadata => {
                        packages.add_python(parent_dir(folder), at, requires.unwrap_or_default());
                    }
                    InstalledKind::NpmPackageJson => packages.add_npm(folder, at, &input.text),
                }
            }
            // Not every such file is a package, so only damaged ones are worth a word.
            let problem = match &found {
                Some(component) => find_undecodable(std::slice::from_ref(component)),
                None => input.problem,
            };
            match problem {
                Some(reason) if is_installed_package(kind, path) => {
                    unread_inputs.push(UnreadInput::new(path, &reason));
                }
                Some(_) => damaged_packages.push((*path).to_string()),
                None => {}
            }
            if kind == InstalledKind::NpmPackageJson {
                if let Identity::Purl(purl) = npm_identity(&input.text) {
                    if let Some(place) = npm_place(path).filter(|p| p.depth == 1) {
                        let own = npm_dirs.entry(place.root).or_default();
                        own.insert(purl.clone());
                    }
                    stated.push((path, purl.clone()));
                    installed.purls.insert(purl);
                } else {
                    let name = npm_folder(parent_dir(path));
                    installed.unidentified.insert(name.to_string());
                    if is_installed_package(kind, path) {
                        unclear.push((path, name));
                    }
                }
            }
            raw_components.extend(found);
            continue;
        }
        if is_application_manifest(path) {
            if let Identity::Purl(purl) = npm_identity(&input.text) {
                installed.purls.insert(purl);
            }
            let is_project = has_installed_npm(files, path)
                || NPM_LOCKFILES
                    .iter()
                    .any(|name| files.contains_key(beside(path, name).as_str()));
            raw_components.extend(parse_application(path, &input.text, is_project));
            if is_project && let Some(reason) = input.problem {
                unread_inputs.push(UnreadInput::new(path, &reason));
            }
            continue;
        }

        let start = raw_components.len();
        let dpkg = |text: &str| {
            let distro = distro.as_deref().unwrap_or("debian");
            parse_dpkg_status_for_release(text, distro, release.as_deref())
        };
        if *path == "var/lib/dpkg/status" {
            raw_components.extend(dpkg(&input.text));
        } else if path.starts_with(DISTROLESS_STATUS) {
            // Each file is checked on its own, but the packages need those of the others.
            input.problem = input
                .problem
                .or_else(|| find_undecodable(&dpkg(&input.text)));
            if let Some(all) = separate_packages.take() {
                raw_components.extend(dpkg(&all));
            }
            if let Some(reason) = input.problem {
                unread_inputs.push(UnreadInput::new(path, &reason));
            }
            continue;
        } else if bitnami::is_spdx_file(path) {
            match bitnami::parse(&input.text, edges) {
                Some((mut found, problem)) => {
                    input.problem = input.problem.or(problem);
                    raw_components.append(&mut found);
                }
                None => input.problem = input.problem.or(Some("invalid content".to_string())),
            }
        } else if is_apk_database(path) {
            raw_components.extend(parse_apk_installed_for_release(
                &input.text,
                distro.as_deref().unwrap_or("alpine"),
                release.as_deref(),
            ));
        } else if is_installed_list(path) {
            match parse_installed_list(&input.text) {
                Some(found) => {
                    let purls: HashSet<String> =
                        found.iter().filter_map(|c| c.purl.clone()).collect();
                    installed.purls.extend(purls.iter().cloned());
                    composer_dirs.insert(parent_dir(parent_dir(path)), purls);
                    raw_components.extend(found);
                }
                None => input.problem = input.problem.or(Some("invalid content".to_string())),
            }
        } else {
            let matching = image_parsers(parsers, path);
            if matching.is_empty() {
                continue;
            }
            if is_in_composer_package(files, path) {
                nested_lockfiles.push((*path).to_string());
                continue;
            }
            if RequirementsTxtParser.matches(Path::new(path)) && is_prose(&input.text) {
                prose.push((*path).to_string());
                continue;
            }
            for parser in matching {
                // A `.deps.json` does not prove that it lists everything a lockfile does.
                if !is_deps_json(file_name(path)) {
                    locked.insert((parent_dir(path), parser.ecosystem()));
                }
                raw_components.extend(parser.parse(&input.text));
            }
            let parsed = &mut raw_components[start..];
            label_stubs(parsed, path);
            let left_out = edges.keep(file_name(path), parsed);
            input.problem = input.problem.or(left_out);
            let is_npm = NPM_LOCKFILES.contains(&file_name(path));
            let is_pnp = PNP_FILES
                .iter()
                .any(|name| files.contains_key(beside(path, name).as_str()));
            if is_npm && !is_pnp || file_name(path) == "composer.lock" {
                lockfiles.push(Lockfile {
                    path,
                    components: start..raw_components.len(),
                    installed: None,
                    contradicted: HashSet::new(),
                });
            }
        }
        if let Some(reason) = input
            .problem
            .or_else(|| find_undecodable(&raw_components[start..]))
        {
            if is_in_third_party_package(path) {
                damaged_packages.push((*path).to_string());
            } else {
                unread_inputs.push(UnreadInput::new(path, &reason));
            }
        }
    }

    let (ignored, unsupported): (Vec<String>, Vec<String>) = unsupported
        .into_iter()
        // Next to a supported lockfile it is only a second copy of the same tree.
        .filter(|path| {
            !UNSUPPORTED_LOCKFILES.iter().any(|(name, ecosystem)| {
                *name == file_name(path) && locked.contains(&(parent_dir(path), *ecosystem))
            })
        })
        .map(ToString::to_string)
        .partition(|path| is_in_third_party_package(path));
    // The `node_modules` next to a lockfile shows what is installed.
    let ignored: Vec<String> = ignored
        .into_iter()
        .filter(|path| {
            let modules = format!("{}/node_modules/", parent_dir(path));
            files
                .range::<str, _>((Bound::Included(modules.as_str()), Bound::Unbounded))
                .next()
                .is_none_or(|(next, _)| !next.starts_with(&modules))
        })
        .chain(nested_lockfiles)
        .collect();
    let mut warnings = Vec::new();
    for (files, what) in [
        (
            &rpm_databases,
            "RPM packages not checked, Ward cannot read this list of them",
        ),
        (
            &unsupported,
            "Dependencies not checked, lockfile format not supported",
        ),
        (&ignored, "Lockfiles inside third-party packages not read"),
        (
            &damaged_packages,
            "Damaged files inside third-party packages not read",
        ),
        (
            &prose,
            "Text named like a requirements file, which pip would refuse, not read",
        ),
    ] {
        if !files.is_empty() {
            warnings.push(format!("{what}: {}.", list_files(files)));
        }
    }

    let owners = ownership.assign(files, &mut raw_components);
    let link = |path: &str| match files.get(path) {
        Some(LayerFile::Symlink(target)) => Some(target.as_str()),
        _ => None,
    };
    unread_inputs.extend(packages.link(&mut raw_components, link, edges));
    let found = {
        let origins = Origins::new(files, &owners, &raw_components);
        runtimes::settle(programs, &statements, |path, name, version| {
            origins.is_packaged(path, name, version)
        })
    };
    raw_components.extend(found);
    // What is installed comes behind the lockfile.
    let names = unclear.iter().map(|(_, name)| name.to_string());
    installed.unidentified.extend(names);
    for lockfile in &mut lockfiles {
        if file_name(lockfile.path) == "composer.lock" {
            lockfile.installed = composer_dirs.remove(beside(lockfile.path, "vendor").as_str());
            continue;
        }
        let has_record = NPM_RECORDS.iter().any(|name| {
            let record = beside(lockfile.path, &format!("node_modules/{name}"));
            files.contains_key(record.as_str())
        });
        let own = npm_dirs.get(parent_dir(lockfile.path));
        let Some(own) = own.filter(|_| has_record) else {
            continue;
        };
        // A package that the lockfile does not know by the name of its folder can be any of its
        // entries.
        let entries = &raw_components[lockfile.components.clone()];
        let known: HashSet<&str> = entries.iter().map(|c| c.name.as_str()).collect();
        let prefix = beside(lockfile.path, "");
        let first = unclear.partition_point(|(path, _)| *path < prefix.as_str());
        let mut below = unclear[first..]
            .iter()
            .take_while(|(path, _)| path.starts_with(&prefix));
        if !below.all(|(_, name)| known.contains(name)) {
            continue;
        }
        let locked: HashSet<&str> = entries.iter().filter_map(|c| c.purl.as_deref()).collect();
        let first = stated.partition_point(|(path, _)| *path < prefix.as_str());
        let others = stated[first..]
            .iter()
            .take_while(|(path, _)| path.starts_with(&prefix))
            // Not the example of a package.
            .filter(|(path, _)| is_installed_package(InstalledKind::NpmPackageJson, path))
            .filter(|(_, purl)| !locked.contains(purl.as_str()));
        let mut is_alias = false;
        for (path, purl) in others {
            let folder = npm_folder(parent_dir(path));
            // Under an unknown name, only a package with another one in this `node_modules` can be an
            // alias. Others are local ones, or part of a package that brings its own copy.
            is_alias |= !known.contains(folder)
                && npm_place(path)
                    .is_some_and(|p| p.depth == 1 && p.root == parent_dir(lockfile.path))
                && !purl.starts_with(&format!("pkg:npm/{folder}@"));
            lockfile.contradicted.insert(folder.to_string());
        }
        if is_alias {
            continue;
        }
        lockfile.installed = Some(own.clone());
    }
    let report = locked::reconcile(&mut raw_components, &lockfiles, &installed);
    for (lockfiles, what) in [
        (
            &report.left_out,
            "Lockfile entries left out, not among the installed packages. A bundle can still have \
             parts of them",
        ),
        (
            &report.marked,
            "Lockfile entries listed, but not found installed. They may be development packages \
             or part of a bundle",
        ),
    ] {
        if !lockfiles.is_empty() {
            warnings.push(format!("{what}: {}.", list_files(lockfiles)));
        }
    }
    let (mut components, unread_stubs) = resolve_components(raw_components, edges);
    unread_inputs.extend(unread_stubs);
    for component in &mut components {
        if let Some(paths) = binaries.get(&component_ref(component)) {
            let property = BINARY_PATH_PROP.to_string();
            component.properties.insert(property, paths.join("; "));
        }
    }
    let mut image = ImageIdentity::default();
    let pretty_name = os_release_text.and_then(|text| os_release_value(text, "PRETTY_NAME"));
    image.set_distribution(
        distro.as_deref(),
        release.as_deref(),
        pretty_name.as_deref().filter(|_| distro.is_some()),
    );
    let problem = debian_copyright::add_licenses(&mut components, |package| {
        match files.get(format!("usr/share/doc/{package}/copyright").as_str()) {
            Some(LayerFile::Text(bytes)) => Some(bytes.clone()),
            _ => None,
        }
    });
    unread_inputs.extend(problem);

    SbomDocument {
        metadata: SbomMetadata {
            timestamp: Some(Timestamp::now()),
            name: Some(image_name.to_string()),
            version: resolved_version,
            component_type: "container".to_string(),
            author: None,
            supplier: None,
            tools: vec![SbomTool {
                name: "ward-native".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }],
            // An image is a built artifact.
            lifecycle: Some("post-build".to_string()),
            image: Some(image),
        },
        components,
        unread_inputs,
        unread_rpm_databases: rpm_databases,
        scanned_by_ward: true,
        warnings,
        ..SbomDocument::default()
    }
}

/// Return `true` if `path` is a `.tar`, `.tar.gz`, or `.tgz` file.
pub fn is_tar_archive_path(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

/// Return `true` if `path` is an OCI Image Layout directory (`oci-layout` + `index.json`).
pub fn is_oci_layout_dir(path: &Path) -> bool {
    path.is_dir() && path.join("oci-layout").is_file() && path.join("index.json").is_file()
}

/// What the first pass over a `docker save` archive finds.
#[derive(Default)]
struct DockerArchiveIndex {
    manifest: Option<Vec<u8>>,
    /// Link entries, with the path they point to. Docker and Podman link repeated layers.
    links: HashMap<String, String>,
    has_oci_layout: bool,
    has_oci_index: bool,
}

impl DockerArchiveIndex {
    fn read(path: &Path) -> Result<Self> {
        let budget = Budget::new();
        let mut index = Self::default();
        for_each_tar_entry(&mut fs::File::open(path)?, &budget, false, |path, entry| {
            let kind = entry.header().entry_type();
            if kind.is_file() {
                index.links.remove(path);
                match path {
                    "manifest.json" => {
                        index.manifest = Some(read_document(entry, "manifest.json")?);
                    }
                    "oci-layout" => index.has_oci_layout = true,
                    "index.json" => index.has_oci_index = true,
                    _ => {}
                }
            } else if (kind.is_symlink() || kind.is_hard_link())
                && let Some(target) = entry.link_name_bytes()
            {
                let target = String::from_utf8_lossy(&target);
                let target = match path.rsplit_once('/') {
                    Some((dir, _)) if kind.is_symlink() && !target.starts_with('/') => {
                        normalize_tar_path(&format!("{dir}/{target}"))
                    }
                    _ => normalize_tar_path(&target),
                };
                budget.retain(path, target.len() as u64)?;
                index.links.insert(path.to_string(), target);
            }
            Ok(())
        })?;
        Ok(index)
    }

    /// Path of the regular file that `name`, as written in `manifest.json`, refers to.
    fn resolve(&self, name: &str) -> Result<String> {
        let mut path = normalize_tar_path(name);
        for _ in 0..MAX_LINK_HOPS {
            match self.links.get(&path) {
                Some(target) => path.clone_from(target),
                None => return Ok(path),
            }
        }
        Err(WardError::Config(format!(
            "Image archive has too many links behind {name}"
        )))
    }
}

/// Check the uncompressed layers of a `docker save` archive against the `diff_ids` of its config.
fn verify_diff_ids(config: &[u8], names: &[&str], actual: &[Option<&str>]) -> Result<()> {
    let config: Value = serde_json::from_slice(config)?;
    let expected = config
        .get("rootfs")
        .and_then(|r| r.get("diff_ids"))
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    if expected.len() != names.len() {
        return Err(WardError::Config(format!(
            "Image archive lists {} layers but its config declares {}",
            names.len(),
            expected.len()
        )));
    }
    for ((name, expected), actual) in names.iter().zip(expected).zip(actual) {
        let expected = BlobDigest::parse(expected.as_str().unwrap_or_default())?;
        if expected.algorithm != "sha256" || Some(expected.hex.as_str()) != *actual {
            return Err(WardError::Config(format!(
                "Container layer {name} does not match the digest {expected} in the image config"
            )));
        }
    }
    Ok(())
}

fn layer_error(name: &dyn std::fmt::Display, err: &WardError) -> WardError {
    WardError::Config(format!("Cannot read container layer {name}: {err}"))
}

/// Scan a Docker `save` archive (`.tar` / `.tar.gz`) into an [`SbomDocument`].
///
/// A tar without a Docker `manifest.json` is scanned as a single root filesystem. The archive is
/// streamed twice, first for the manifest and then for the layers it names; anything else in it is
/// skipped. When the manifest names an image config, layers must match its `diff_ids`.
///
/// # Errors
///
/// Returns an error when the archive or any layer is missing, corrupt, in an unsupported format,
/// or larger than the scan limits (64 GiB decompressed, 5 million files, 1 GiB of package
/// metadata).
pub fn scan_docker_tar(path: &Path, parsers: &[Box<dyn LockfileParser>]) -> Result<SbomDocument> {
    let archive_error = |e: WardError| {
        WardError::Config(format!("Cannot read image archive {}: {e}", path.display()))
    };
    let index = DockerArchiveIndex::read(path).map_err(archive_error)?;
    let manifest: Option<Value> = index
        .manifest
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()?
        // Any project may have a `manifest.json`; Docker's is an array.
        .filter(Value::is_array);

    let budget = Budget::new();
    let mut layers: Vec<LayerDelta> = Vec::new();
    let mut order: Vec<usize> = Vec::new();
    let mut image_name: Option<String> = None;
    let mut image_version: Option<String> = None;
    let mut warnings: Vec<String> = Vec::new();
    let mut image_config: Option<Vec<u8>> = None;

    if let Some(manifest) = &manifest {
        let first = manifest.get(0);
        let content = |item: &Value| (item.get("Config").cloned(), item.get("Layers").cloned());
        let images = manifest.as_array().map_or(&[][..], Vec::as_slice);
        let others = images
            .iter()
            .filter(|item| first.is_some_and(|f| content(f) != content(item)))
            .count();
        if others > 0 {
            warnings.push(format!(
                "The archive holds several images: only the first was scanned, {others} other(s) were not."
            ));
        }
        if let Some(repo_tag) = first
            .and_then(|item| item.get("RepoTags"))
            .and_then(Value::as_array)
            .and_then(|tags| tags.first())
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty() && *t != "<none>:<none>")
        {
            let (parsed_name, parsed_ver) = split_image_name_version(repo_tag);
            if !parsed_name.is_empty() {
                image_name = Some(parsed_name);
            }
            image_version = parsed_ver;
        }
        if image_version.is_none()
            && let Some(cfg) = first
                .and_then(|item| item.get("Config"))
                .and_then(Value::as_str)
        {
            let stem = cfg
                .rsplit('/')
                .next()
                .unwrap_or(cfg)
                .trim_end_matches(".json");
            if !stem.is_empty() {
                image_version = Some(if stem.starts_with("sha256:") {
                    stem.to_string()
                } else {
                    format!("sha256:{stem}")
                });
            }
        }
        let names: Vec<&str> = match first.and_then(|item| item.get("Layers")) {
            // Docker writes `null` for an image without layers.
            Some(Value::Null) => Some(Vec::new()),
            Some(Value::Array(names)) => names.iter().map(Value::as_str).collect(),
            _ => None,
        }
        .filter(|names| names.len() <= MAX_LAYERS)
        .ok_or_else(|| {
            WardError::Config("Image archive manifest.json has no valid layer list.".to_string())
        })?;
        let config_name = first
            .and_then(|item| item.get("Config"))
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty());

        let paths = names
            .iter()
            .map(|name| index.resolve(name))
            .collect::<Result<Vec<_>>>()?;
        let wanted: HashSet<&str> = paths.iter().map(String::as_str).collect();
        let config_path = config_name.map(|name| index.resolve(name)).transpose()?;
        let mut config: Option<Vec<u8>> = None;
        let mut found: HashMap<String, (LayerDelta, Option<String>)> = HashMap::new();
        for_each_tar_entry(
            &mut fs::File::open(path)?,
            &Budget::new(),
            false,
            |path, entry| {
                if !entry.header().entry_type().is_file() {
                    return Ok(());
                }
                if config_path.as_deref() == Some(path) {
                    config = Some(read_document(&mut *entry, "the image config")?);
                } else if wanted.contains(path) {
                    let layer = read_layer(entry, parsers, &budget, config_path.is_some())
                        .map_err(|e| layer_error(&path, &e))?;
                    found.insert(path.to_string(), layer);
                }
                Ok(())
            },
        )
        .map_err(archive_error)?;

        if found.values().any(|(layer, _)| layer.has_open_links()) {
            let budget = budget.for_second_pass();
            for_each_tar_entry(
                &mut fs::File::open(path)?,
                &Budget::new(),
                false,
                |path, entry| {
                    if entry.header().entry_type().is_file()
                        && let Some((layer, _)) = found.get_mut(path)
                        && layer.has_open_links()
                    {
                        layer
                            .resolve_links(entry, &budget)
                            .map_err(|e| layer_error(&path, &e))?;
                    }
                    Ok(())
                },
            )
            .map_err(archive_error)?;
        }

        for (name, path) in names.iter().zip(&paths) {
            if !found.contains_key(path) {
                return Err(WardError::Config(format!(
                    "Container layer {name} is listed in manifest.json but {path} is missing from the archive"
                )));
            }
        }
        if let Some(name) = config_name {
            let config = config.ok_or_else(|| {
                WardError::Config(format!("Image config {name} is missing from the archive"))
            })?;
            let diff_ids: Vec<Option<&str>> = paths
                .iter()
                .map(|p| found.get(p).and_then(|(_, id)| id.as_deref()))
                .collect();
            verify_diff_ids(&config, &names, &diff_ids)?;
            image_config = Some(config);
        }
        let mut positions: HashMap<&str, usize> = HashMap::new();
        for path in &paths {
            if let Some((layer, _)) = found.remove(path) {
                positions.insert(path, layers.len());
                layers.push(layer);
            }
            order.extend(positions.get(path.as_str()));
        }
    } else if index.has_oci_layout && index.has_oci_index {
        return Err(WardError::Config(format!(
            "{} is an archived OCI image layout: extract it and scan the directory",
            path.display()
        )));
    } else {
        // Fallback: treat the tarball itself as a single rootfs layer.
        let (mut layer, _) = read_layer(&mut fs::File::open(path)?, parsers, &budget, false)
            .map_err(archive_error)?;
        if layer.has_open_links() {
            layer
                .resolve_links(&mut fs::File::open(path)?, &budget.for_second_pass())
                .map_err(archive_error)?;
        }
        layers.push(layer);
        order.push(0);
    }

    let fallback_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("container.tar")
        .to_string();
    let final_name = image_name.unwrap_or(fallback_name);
    let mut document = analyze_layer_files(
        &final_name,
        image_version.as_deref(),
        &merge_layers(order.iter().map(|&i| &layers[i]), &budget)?,
        parsers,
        &EdgeBudget::default(),
    );
    document.warnings.extend(warnings);
    if let (Some(config), Some(image)) = (image_config, &mut document.metadata.image) {
        image.image_id = Some(digest_of(&config));
        let config: Value = serde_json::from_slice(&config)?;
        image.read_config(&config);
        // Every layer was compared with these.
        let diff_ids = config.pointer("/rootfs/diff_ids").and_then(Value::as_array);
        let diff_ids = diff_ids.into_iter().flatten().filter_map(Value::as_str);
        image.diff_ids = diff_ids.map(ToString::to_string).collect();
    }
    Ok(document)
}

/// Where the documents and layers of an OCI image are read from.
trait BlobSource {
    /// Open an index or manifest by digest or, in a registry, by tag.
    fn open_manifest(&mut self, reference: &str) -> Result<Box<dyn Read>>;
    /// Whether the index or manifest is there. Only a local copy may lack one its index lists.
    fn has_manifest(&self, _digest: &str) -> bool {
        true
    }
    /// Open a layer blob.
    fn open_layer(&mut self, layer: &Descriptor) -> Result<Box<dyn Read>>;
}

/// Blobs of an OCI Image Layout directory.
struct LayoutBlobs<'a> {
    dir: &'a Path,
}

impl LayoutBlobs<'_> {
    fn path(&self, digest: &BlobDigest) -> PathBuf {
        self.dir
            .join("blobs")
            .join(digest.algorithm)
            .join(&digest.hex)
    }

    fn open(&self, digest: &BlobDigest) -> Result<Box<dyn Read>> {
        open_regular_file(self.path(digest))
    }
}

impl BlobSource for LayoutBlobs<'_> {
    fn open_manifest(&mut self, reference: &str) -> Result<Box<dyn Read>> {
        self.open(&BlobDigest::parse(reference)?)
    }

    fn has_manifest(&self, digest: &str) -> bool {
        // Anything but a missing file is left to `open_manifest`, which says what is wrong.
        BlobDigest::parse(digest).map_or(true, |d| self.path(&d).try_exists().unwrap_or(true))
    }

    fn open_layer(&mut self, layer: &Descriptor) -> Result<Box<dyn Read>> {
        self.open(&layer.digest)
    }
}

/// Open a file, refusing devices and pipes that could block or never end.
fn open_regular_file(path: PathBuf) -> Result<Box<dyn Read>> {
    let open = || {
        if !fs::metadata(&path)?.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        fs::File::open(&path)
    };
    match open() {
        Ok(file) => Ok(Box::new(file)),
        Err(e) => Err(WardError::Config(format!(
            "Cannot read {}: {e}",
            path.display()
        ))),
    }
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", encode_hex(&Sha256::digest(bytes)))
}

/// Fetch an index or manifest, checking it against `reference` when that is a digest. Returns it with
/// its digest.
fn load_manifest(
    source: &mut dyn BlobSource,
    reference: &str,
    size: Option<u64>,
) -> Result<(String, Value)> {
    // Tags cannot contain `:`.
    let digest = reference
        .contains(':')
        .then(|| BlobDigest::parse(reference))
        .transpose()?;
    let mut raw = source.open_manifest(reference)?;
    let what = format!("image manifest {reference}");
    let is_digest = digest.is_some();
    let bytes = match digest {
        Some(digest) => {
            let expected = Descriptor { digest, size };
            let mut blob = VerifyingReader::new(raw, expected, MAX_MANIFEST_BYTES);
            let bytes = read_document(&mut blob, &what)?;
            blob.verify()?;
            bytes
        }
        None => read_document(&mut raw, &what)?,
    };
    let digest = match is_digest {
        true => reference.to_string(),
        false => digest_of(&bytes),
    };
    serde_json::from_slice(&bytes)
        .map(|manifest| (digest, manifest))
        .map_err(|e| WardError::Config(format!("Invalid JSON in {what}: {e}")))
}

/// Load the manifest behind `reference`, following one nested index. Returns it with its own
/// digest and a warning about other platforms in that index.
fn resolve_manifest(
    source: &mut dyn BlobSource,
    reference: &str,
    size: Option<u64>,
) -> Result<(String, Value, Option<String>)> {
    let (digest, manifest) = load_manifest(source, reference, size)?;
    if manifest.get("layers").is_none()
        && let Some(entry) = select_manifest_entry(&manifest, source)
    {
        let warning = left_out_warning("The image has several platforms", &manifest, entry, source);
        let nested = Descriptor::from_json(entry)?;
        let (digest, manifest) = load_manifest(source, &nested.digest.to_string(), nested.size)?;
        return Ok((digest, manifest, warning));
    }
    if manifest.get("layers").is_none() && manifest.get("manifests").is_some() {
        return Err(WardError::Config(format!(
            "Image index {reference} lists no image manifest."
        )));
    }
    Ok((digest, manifest, None))
}

/// Fetch the image config that `manifest` names, checking it against its digest. An error says why
/// it cannot be used; a manifest without a config is none.
fn load_config(source: &mut dyn BlobSource, manifest: &Value) -> Result<Option<(String, Value)>> {
    let Some(config) = manifest.get("config").filter(|c| !c.is_null()) else {
        return Ok(None);
    };
    let descriptor = Descriptor::from_json(config)?;
    let digest = descriptor.digest.to_string();
    let raw = source.open_layer(&descriptor)?;
    let mut blob = VerifyingReader::new(raw, descriptor, MAX_MANIFEST_BYTES);
    let bytes = read_document(&mut blob, "the image config")?;
    blob.verify()?;
    Ok(Some((digest, serde_json::from_slice(&bytes)?)))
}

/// Record what identifies the image with `manifest`. Without a readable config, a warning says what is
/// missing: the packages come from the layers and are complete.
fn identify_image(
    source: &mut dyn BlobSource,
    digest: &str,
    manifest: &Value,
    document: &mut SbomDocument,
) {
    let config = load_config(source, manifest);
    let Some(image) = &mut document.metadata.image else {
        return;
    };
    image.manifest_digest = Some(digest.to_string());
    let layers = manifest.get("layers").and_then(Value::as_array);
    let layers = layers.into_iter().flatten().filter_map(entry_digest);
    image.layers = layers.map(ToString::to_string).collect();
    match config {
        Ok(Some((digest, config))) => {
            image.image_id = Some(digest);
            image.read_config(&config);
        }
        Ok(None) => {}
        Err(err) => document.warnings.push(format!(
            "The image config could not be read, so the SBOM does not state image ID, platform and labels: {err}"
        )),
    }
}

fn check_layer_media_type(layer: &Value) -> Result<()> {
    let Some(media_type) = layer.get("mediaType").filter(|m| !m.is_null()) else {
        return Ok(());
    };
    let supported = media_type.as_str().is_some_and(|media_type| {
        LAYER_MEDIA_TYPES.iter().any(|base| {
            matches!(
                media_type.strip_prefix(base),
                Some("" | "+gzip" | "+zstd" | ".gzip" | ".zstd")
            )
        })
    });
    if supported {
        Ok(())
    } else {
        Err(WardError::Config(format!(
            "Unsupported container layer media type {media_type}"
        )))
    }
}

/// Read and verify every layer of `manifest`, then analyze the resulting filesystem.
fn scan_manifest_layers(
    source: &mut dyn BlobSource,
    manifest: &Value,
    image_name: &str,
    image_version: Option<&str>,
    parsers: &[Box<dyn LockfileParser>],
    time: ScanTime,
    edges: &EdgeBudget,
) -> Result<SbomDocument> {
    let descriptors = manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| WardError::Config("OCI manifest contains no layers.".to_string()))?;
    if descriptors.len() > MAX_LAYERS {
        return Err(WardError::Config(format!(
            "OCI manifest lists more than {MAX_LAYERS} layers."
        )));
    }

    let budget = Budget::within(time);
    let mut layers: Vec<LayerDelta> = Vec::new();
    let mut order: Vec<usize> = Vec::new();
    let mut open_links: Vec<(usize, &Value)> = Vec::new();
    let mut positions: HashMap<BlobDigest, usize> = HashMap::new();
    for value in descriptors {
        check_layer_media_type(value)?;
        let descriptor = Descriptor::from_json(value)?;
        let digest = descriptor.digest.clone();
        if let Some(&position) = positions.get(&digest) {
            order.push(position);
            continue;
        }
        let raw = source.open_layer(&descriptor)?;
        let mut blob = VerifyingReader::new(raw, descriptor, MAX_IMAGE_BYTES);
        let (layer, _) =
            read_layer(&mut blob, parsers, &budget, false).map_err(|e| layer_error(&digest, &e))?;
        blob.verify()?;
        positions.insert(digest, layers.len());
        order.push(layers.len());
        if layer.has_open_links() {
            open_links.push((layers.len(), value));
        }
        layers.push(layer);
    }
    let budget = budget.for_second_pass();
    for (position, value) in open_links {
        let descriptor = Descriptor::from_json(value)?;
        let digest = descriptor.digest.clone();
        let raw = source.open_layer(&descriptor)?;
        let mut blob = VerifyingReader::new(raw, descriptor, MAX_IMAGE_BYTES);
        layers[position]
            .resolve_links(&mut blob, &budget)
            .map_err(|e| layer_error(&digest, &e))?;
        blob.verify()?;
    }
    Ok(analyze_layer_files(
        image_name,
        image_version,
        &merge_layers(order.iter().map(|&i| &layers[i]), &budget)?,
        parsers,
        edges,
    ))
}

/// Entries of an index that describe images, not `BuildKit` attestations about them.
fn image_entries(index: &Value) -> Vec<&Value> {
    let entries = index.get("manifests").and_then(Value::as_array);
    entries
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter(|entry| {
            let is = |pointer, value| entry.pointer(pointer).and_then(Value::as_str) == Some(value);
            !is(
                "/annotations/vnd.docker.reference.type",
                "attestation-manifest",
            ) && !is("/platform/os", "unknown")
        })
        .collect()
}

fn is_present(entry: &Value, source: &dyn BlobSource) -> bool {
    entry_digest(entry).is_none_or(|digest| source.has_manifest(digest))
}

/// Pick the image to scan: linux/amd64, then any other Linux platform, then the first one. Images
/// that `source` does not have are only picked when it has none.
fn select_manifest_entry<'a>(index: &'a Value, source: &dyn BlobSource) -> Option<&'a Value> {
    let mut entries = image_entries(index);
    if entries.iter().any(|entry| is_present(entry, source)) {
        entries.retain(|entry| is_present(entry, source));
    }
    let is = |entry: &Value, pointer, value| {
        entry.pointer(pointer).and_then(Value::as_str) == Some(value)
    };
    let linux = |entry: &&&Value| is(entry, "/platform/os", "linux");
    entries
        .iter()
        .find(|e| linux(e) && is(e, "/platform/architecture", "amd64"))
        .or_else(|| entries.iter().find(linux))
        .or_else(|| entries.first())
        .copied()
}

/// Digest of an index entry.
fn entry_digest(entry: &Value) -> Option<&str> {
    entry.get("digest").and_then(Value::as_str)
}

/// `os/architecture[/variant]` of an index entry, or its digest without a platform.
fn entry_label(entry: &Value) -> String {
    let platform: Vec<&str> = ["os", "architecture", "variant"]
        .iter()
        .filter_map(|key| entry.get("platform")?.get(key)?.as_str())
        .collect();
    if platform.is_empty() {
        return entry_digest(entry)
            .unwrap_or("an image without a digest")
            .to_string();
    }
    platform.join("/")
}

/// Warning that `index` lists images other than the `selected` one.
fn left_out_warning(
    what: &str,
    index: &Value,
    selected: &Value,
    source: &dyn BlobSource,
) -> Option<String> {
    // Several tags of one image share its digest.
    let mut seen = HashSet::from([entry_digest(selected)]);
    let others: Vec<&Value> = image_entries(index)
        .into_iter()
        .filter(|entry| seen.insert(entry_digest(entry)))
        .collect();
    if others.is_empty() {
        return None;
    }
    let mut scanned = entry_label(selected);
    if let Some(digest) = entry_digest(selected).filter(|digest| *digest != scanned) {
        scanned = format!("{scanned} ({digest})");
    }
    let mut warning = format!(
        "{what}: only {scanned} was scanned, {} other(s) were not.",
        others.len()
    );
    let missing: Vec<String> = others
        .into_iter()
        .filter(|entry| !is_present(entry, source))
        .map(entry_label)
        .collect();
    if !missing.is_empty() {
        warning.push_str(&format!(
            " Listed but not in the layout: {}.",
            list_files(&missing)
        ));
    }
    Some(warning)
}

/// Scan an OCI Image Layout directory (`oci-layout` + `index.json` + `blobs/`).
///
/// # Errors
///
/// Returns an error when a referenced blob is missing, is not a regular file, does not match its
/// digest or size, is not a supported layer, or exceeds the scan limits of [`scan_docker_tar`].
pub fn scan_oci_layout(
    layout_dir: &Path,
    parsers: &[Box<dyn LockfileParser>],
) -> Result<SbomDocument> {
    scan_oci_layout_within(
        layout_dir,
        parsers,
        ScanTime::default(),
        &EdgeBudget::default(),
    )
}

/// [`scan_oci_layout`] in a scan that has `time` left for archives and `edges` for implied
/// dependencies.
pub(crate) fn scan_oci_layout_within(
    layout_dir: &Path,
    parsers: &[Box<dyn LockfileParser>],
    time: ScanTime,
    edges: &EdgeBudget,
) -> Result<SbomDocument> {
    let index_file = open_regular_file(layout_dir.join("index.json"))?;
    let index_bytes = read_document(index_file, "OCI index.json")?;
    let index: Value = serde_json::from_slice(&index_bytes)?;
    let mut source = LayoutBlobs { dir: layout_dir };
    let selected_entry = select_manifest_entry(&index, &source)
        .ok_or_else(|| WardError::Config("OCI index.json lists no image manifest.".to_string()))?;
    let selected = Descriptor::from_json(selected_entry)?;
    let others = left_out_warning(
        "The OCI layout holds several images",
        &index,
        selected_entry,
        &source,
    );

    let mut image_name: Option<String> = None;
    let mut image_version: Option<String> = selected_entry
        .get("annotations")
        .and_then(|a| a.get("org.opencontainers.image.version"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(ref_name) = selected_entry
        .get("annotations")
        .and_then(|a| a.get("org.opencontainers.image.ref.name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let (parsed_name, parsed_ver) = split_image_name_version(ref_name);
        if parsed_ver.is_some() {
            if !parsed_name.is_empty() {
                image_name = Some(parsed_name);
            }
            if image_version.is_none() {
                image_version = parsed_ver;
            }
        } else if image_version.is_none() {
            image_version = Some(ref_name.to_string());
        }
    }

    let (manifest_digest, manifest, platforms) =
        resolve_manifest(&mut source, &selected.digest.to_string(), selected.size)?;

    if image_version.is_none() {
        image_version = manifest
            .get("annotations")
            .and_then(|a| a.get("org.opencontainers.image.version"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(Some(manifest_digest.clone()));
    }

    let fallback_name = layout_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("oci-image")
        .to_string();
    let final_name = image_name.unwrap_or(fallback_name);
    let mut document = scan_manifest_layers(
        &mut source,
        &manifest,
        &final_name,
        image_version.as_deref(),
        parsers,
        time,
        edges,
    )?;
    identify_image(&mut source, &manifest_digest, &manifest, &mut document);
    document
        .warnings
        .extend(others.into_iter().chain(platforms));
    Ok(document)
}

/// Parsed OCI image reference `(registry, repository, reference)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    /// Registry hostname (e.g. `"registry-1.docker.io"`, `"ghcr.io"`).
    pub registry: String,
    /// Repository path (e.g. `"library/alpine"`).
    pub repository: String,
    /// Tag or digest (e.g. `"3.20"` or `"sha256:..."`).
    pub reference: String,
}

/// Whether `name` is a repository path of the OCI distribution spec: `/`-separated components of
/// lowercase alphanumeric runs joined by `.`, `_`, `__` or dashes.
fn is_repository_name(name: &str) -> bool {
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    name.split('/').all(|component| {
        component.starts_with(alnum)
            && component.ends_with(alnum)
            && component
                .split(alnum)
                .all(|sep| matches!(sep, "" | "." | "_" | "__") || sep.chars().all(|c| c == '-'))
    })
}

/// Whether `registry` is a hostname with an optional port (not `.`, `..` or an empty string).
fn is_registry_host(registry: &str) -> bool {
    let (host, port) = registry
        .split_once(':')
        .map_or((registry, None), |(host, port)| (host, Some(port)));
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) && port.is_none_or(|p| p.parse::<u16>().is_ok())
}

fn is_tag(tag: &str) -> bool {
    tag.len() <= 128
        && tag.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn is_digest(digest: &str) -> bool {
    digest.split_once(':').is_some_and(|(algorithm, hex)| {
        !algorithm.is_empty()
            && !hex.is_empty()
            && algorithm.chars().all(|c| c.is_ascii_alphanumeric())
            && hex.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

/// Parse an OCI image reference such as `alpine:3.20`, `oci://ghcr.io/org/app:v1`, or `ubuntu`.
///
/// Returns `None` for anything outside the OCI reference grammar, such as filesystem paths
/// (`./app`, `../app`, `/srv/app`, `~/app`) or names with uppercase letters.
pub fn parse_image_reference(raw: &str) -> Option<ImageReference> {
    let trimmed = raw
        .trim()
        .strip_prefix("oci://")
        .or_else(|| raw.trim().strip_prefix("docker://"))
        .unwrap_or(raw.trim());

    let (name_part, reference) = if let Some((n, d)) = trimmed.split_once('@') {
        if !is_digest(d) {
            return None;
        }
        // With a digest, the tag of `name:tag@digest` is only informative.
        let name = match n.rsplit_once(':') {
            Some((name, tag)) if is_tag(tag) => name,
            _ => n,
        };
        (name, d.to_string())
    } else if let Some((n, tag)) = trimmed.rsplit_once(':') {
        // Ensure ':' is a tag separator and not a registry port like `localhost:5000/app`.
        if tag.contains('/') {
            (trimmed, "latest".to_string())
        } else if is_tag(tag) {
            (n, tag.to_string())
        } else {
            return None;
        }
    } else {
        (trimmed, "latest".to_string())
    };

    let (registry, repository) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_string(), rest.to_string())
        }
        Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
        None => (
            "registry-1.docker.io".to_string(),
            format!("library/{name_part}"),
        ),
    };

    if !is_registry_host(&registry) || !is_repository_name(&repository) {
        return None;
    }

    Some(ImageReference {
        registry,
        repository,
        reference,
    })
}

fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| header.trim().strip_prefix("bearer "))?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    for part in rest.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').to_string();
        match k.trim() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    Some((realm?, service, scope))
}

fn fetch_registry_token(agent: &ureq::Agent, www_auth: &str) -> Result<String> {
    let (realm, service, scope) = parse_bearer_challenge(www_auth).ok_or_else(|| {
        WardError::Http(format!("Unsupported registry auth challenge: {www_auth}"))
    })?;
    let mut req = agent.get(&realm);
    if let Some(svc) = service {
        req = req.query("service", &svc);
    }
    if let Some(scp) = scope {
        req = req.query("scope", &scp);
    }
    let body: Value = req
        .call()
        .map_err(|e| WardError::Http(format!("Registry token request failed: {e}")))?
        .body_mut()
        .read_json()
        .map_err(|e| WardError::Http(format!("Invalid registry token JSON: {e}")))?;

    body.get("token")
        .or_else(|| body.get("access_token"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| WardError::Http("Registry token response missing token.".to_string()))
}

fn oci_get_with_auth(
    agent: &ureq::Agent,
    url: &str,
    accept: Option<&str>,
    timeout: Duration,
    token: &mut Option<String>,
) -> Result<ureq::http::Response<ureq::Body>> {
    let send = |tok: Option<&str>, status_as_error: bool| {
        let mut req = agent
            .get(url)
            .config()
            .http_status_as_error(status_as_error)
            .timeout_recv_body(Some(timeout))
            .build();
        if let Some(a) = accept {
            req = req.header("Accept", a);
        }
        if let Some(t) = tok {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        req.call()
    };

    let resp = send(token.as_deref(), false)
        .map_err(|e| WardError::Http(format!("Registry request to {url} failed: {e}")))?;

    if resp.status().as_u16() == 401 {
        let www_auth = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                WardError::Http("Registry returned 401 without WWW-Authenticate.".to_string())
            })?
            .to_string();
        let new_token = fetch_registry_token(agent, &www_auth)?;
        *token = Some(new_token);
        return send(token.as_deref(), true)
            .map_err(|e| WardError::Http(format!("Registry request failed after auth: {e}")));
    }

    if !resp.status().is_success() {
        return Err(WardError::Http(format!(
            "Registry request to {url} returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    Ok(resp)
}

/// Time allowed to download a layer of `size` bytes.
fn layer_timeout(size: Option<u64>) -> Duration {
    let size = size.unwrap_or(MAX_IMAGE_BYTES).min(MAX_IMAGE_BYTES);
    LAYER_DOWNLOAD_TIMEOUT + Duration::from_secs(size / MIN_LAYER_BYTES_PER_SEC)
}

/// Blobs of a repository in a remote OCI registry.
struct RegistryBlobs {
    agent: ureq::Agent,
    image: ImageReference,
    token: Option<String>,
}

impl RegistryBlobs {
    fn open(
        &mut self,
        kind: &str,
        reference: &str,
        accept: Option<&str>,
        timeout: Duration,
    ) -> Result<Box<dyn Read>> {
        let url = format!(
            "https://{}/v2/{}/{kind}/{reference}",
            self.image.registry, self.image.repository
        );
        let response = oci_get_with_auth(&self.agent, &url, accept, timeout, &mut self.token)?;
        Ok(Box::new(response.into_body().into_reader()))
    }
}

impl BlobSource for RegistryBlobs {
    fn open_manifest(&mut self, reference: &str) -> Result<Box<dyn Read>> {
        let accept = "application/vnd.oci.image.index.v1+json, \
                      application/vnd.docker.distribution.manifest.list.v2+json, \
                      application/vnd.oci.image.manifest.v1+json, \
                      application/vnd.docker.distribution.manifest.v2+json";
        self.open("manifests", reference, Some(accept), HTTP_TIMEOUT)
    }

    fn open_layer(&mut self, layer: &Descriptor) -> Result<Box<dyn Read>> {
        let timeout = layer_timeout(layer.size);
        self.open("blobs", &layer.digest.to_string(), None, timeout)
    }
}

/// Pull and scan a remote container image directly via the OCI Distribution Spec v2 HTTP API.
///
/// Manifests requested by digest and all layers are verified while they are downloaded.
///
/// # Errors
///
/// Returns an error when a request fails, content does not match its digest or size, a layer is not
/// supported, or the image exceeds the scan limits of [`scan_docker_tar`].
pub fn scan_remote_oci_image(
    raw_ref: &str,
    parsers: &[Box<dyn LockfileParser>],
) -> Result<SbomDocument> {
    let img = parse_image_reference(raw_ref).ok_or_else(|| {
        WardError::Config(format!("Invalid container image reference: {raw_ref}"))
    })?;
    let reference = img.reference.clone();
    let mut source = RegistryBlobs {
        agent: http::build_agent(HTTP_TIMEOUT),
        image: img,
        token: None,
    };
    let (digest, manifest, platforms) = resolve_manifest(&mut source, &reference, None)?;

    let (image_name, parsed_ver) = split_image_name_version(raw_ref);
    let image_version = parsed_ver.unwrap_or(reference);
    let mut document = scan_manifest_layers(
        &mut source,
        &manifest,
        &image_name,
        Some(&image_version),
        parsers,
        ScanTime::default(),
        &EdgeBudget::default(),
    )?;
    identify_image(&mut source, &digest, &manifest, &mut document);
    if let Some(image) = &mut document.metadata.image {
        image.set_reference(&source.image);
    }
    document.warnings.extend(platforms);
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::NativeSbomScanner;
    use serde_json::json;
    use std::io::Write;

    const LOCK: &[u8] = b"[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    const RING: &str = "pkg:cargo/ring@0.17.8";

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            append(&mut builder, path, data);
        }
        builder.into_inner().expect("tar")
    }

    fn append(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        builder.append_data(&mut header, path, data).expect("entry");
    }

    fn append_symlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        builder
            .append_link(&mut header, path, target)
            .expect("link");
    }

    fn append_hard_link(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        builder
            .append_link(&mut header, path, target)
            .expect("link");
    }

    const NODE: &[u8] =
        b"\x7fELFhttps://nodejs.org/download/release/v22.24.0/node-v22.24.0.tar.gz\0";

    /// Name, version and PURL of the programs that were found without a package.
    fn programs(doc: &SbomDocument) -> Vec<String> {
        let is_program = |c: &&Component| c.properties.contains_key(BINARY_PATH_PROP);
        let found = doc.components.iter().filter(is_program);
        found
            .map(|c| match (&c.purl, &c.skipped_reason) {
                (Some(purl), None) => purl.clone(),
                (None, Some(_)) => format!("{} {:?}", c.name, c.version),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn programs_without_a_package_are_listed_by_what_they_state() {
        const ELF: &[u8] = b"\x7fELFx";
        let header = "usr/local/include/python3.13/patchlevel.h";
        let python: &[u8] = b"#define PY_VERSION_HEX 1\n#define PY_VERSION      \t\"3.13.18\"\n";
        let config = "usr/local/lib/ruby/3.4.0/x86_64-linux/rbconfig.rb";
        let ruby: &[u8] = b"  CONFIG[\"MAJOR\"] = \"3\"\n  CONFIG[\"MINOR\"] = \"4\"\n  CONFIG[\"TEENY\"] = \"13\"\n";
        let java: &[u8] = b"IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"1.8.0_432\"\n";
        for (files, expected) in [
            (
                &[("usr/local/bin/node", NODE)][..],
                &["pkg:generic/node@22.24.0"][..],
            ),
            // The same text in another file, or in one that is no program.
            (
                &[("usr/local/bin/tool", NODE), ("srv/node", b"#!/bin/sh\n")],
                &[],
            ),
            (
                &[("usr/local/bin/python3.13", ELF), (header, python)],
                &["pkg:generic/python@3.13.18"],
            ),
            // What `node-gyp` and the like keep has no program.
            (
                &[(header, python), (config, ruby), ("opt/java/release", java)],
                &[],
            ),
            (
                &[("opt/bin/python3.13", ELF), (header, python)],
                &["python None"],
            ),
            (
                &[("usr/local/bin/ruby", ELF), (config, ruby)],
                &["pkg:generic/ruby@3.4.13"],
            ),
            (
                &[("opt/java/bin/java", ELF), ("opt/java/release", java)],
                &["pkg:generic/java@1.8.0_432"],
            ),
            (
                &[("opt/java/jre/bin/java", ELF), ("opt/java/release", java)],
                &["pkg:generic/java@1.8.0_432"],
            ),
            (
                &[
                    ("opt/java/bin/java", ELF),
                    ("opt/java/release", b"\xff\xfe"),
                ],
                &["java None"],
            ),
            (
                &[("bin/busybox", b"\x7fELFBusyBox v1.38.0 (2026)")],
                &["busybox Some(\"1.38.0\")"],
            ),
            (
                &[("usr/local/bin/redis-server", ELF)],
                &["redis-server None"],
            ),
        ] {
            let doc = scan_docker(&tar_of(files)).expect("scan");
            assert_eq!(programs(&doc), expected, "{files:?}");
            assert!(unread(&doc).is_empty());
            for component in &doc.components {
                assert_eq!(component.component_type, "application");
                assert!(!component.properties.contains_key(PROGRAM_PROP));
                assert!(!component.properties.contains_key(FILE_DIGEST_PROP));
            }
        }

        let files = [("opt/java/bin/java", ELF), ("opt/java/release", java)];
        let doc = scan_docker(&tar_of(&files)).expect("scan");
        let java = named(&doc, "java");
        let creator = java.supplier.as_ref().map(|s| s.name.as_str());
        assert_eq!(creator, Some("Eclipse Adoptium"));
        assert_eq!(java.properties[BINARY_PATH_PROP], "opt/java/bin/java");
        assert_eq!(
            java.properties[runtimes::VERSION_FILE_PROP],
            "opt/java/release"
        );

        // Only a small file states a version.
        let large = [python, &[b' '; 70_000]].concat();
        let files = [
            ("usr/local/bin/python3.13", ELF),
            (header, large.as_slice()),
        ];
        let doc = scan_docker(&tar_of(&files)).expect("scan");
        assert_eq!(programs(&doc), ["python None"]);
    }

    #[test]
    fn a_program_is_found_through_its_links_and_removed_with_its_file() {
        let mut layer = tar::Builder::new(Vec::new());
        append(&mut layer, "bin/ash", b"\x7fELFBusyBox v1.38.0 (2026)");
        append_hard_link(&mut layer, "bin/busybox", "bin/ash");
        append_hard_link(&mut layer, "bin/httpd", "bin/ash");
        let layer = layer.into_inner().expect("tar");
        let doc = scan_layers(std::slice::from_ref(&layer));
        assert_eq!(programs(&doc), ["busybox Some(\"1.38.0\")"]);
        assert_eq!(
            named(&doc, "busybox").properties[BINARY_PATH_PROP],
            "bin/busybox"
        );

        let node = tar_of(&[("usr/bin/node", NODE)]);
        let doc = scan_layers(&[node.clone(), tar_of(&[("usr/bin/.wh.node", b"")])]);
        assert!(doc.components.is_empty());
        let doc = scan_layers(&[node, tar_of(&[("usr/bin/node", b"#!/bin/sh\n")])]);
        assert!(doc.components.is_empty());
    }

    /// An image of Debian with these packages, lists of their files and other files.
    fn debian(
        packages: &[(&str, &str, &str)],
        sums: &[(&str, &str)],
        files: &[(&str, &[u8])],
    ) -> SbomDocument {
        let status: String = packages
            .iter()
            .map(|(name, arch, version)| {
                format!(
                    "Package: {name}\nStatus: install ok installed\nArchitecture: {arch}\n\
                     Version: {version}\n\n"
                )
            })
            .collect();
        let sums: Vec<(String, &[u8])> = sums
            .iter()
            .map(|(name, text)| {
                let path = format!("var/lib/dpkg/info/{name}.md5sums");
                (path, text.as_bytes())
            })
            .collect();
        let mut all: Vec<(&str, &[u8])> = vec![
            ("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
            ("var/lib/dpkg/status", status.as_bytes()),
        ];
        all.extend(sums.iter().map(|(path, text)| (path.as_str(), *text)));
        all.extend(files);
        scan_docker(&tar_of(&all)).expect("scan")
    }

    #[test]
    fn without_lists_of_files_a_package_is_known_by_name_and_version() {
        let nginx: &[u8] = b"\x7fELFnginx version: nginx/1.22.1\n\0";
        let package = ("nginx", "amd64", "1.22.1-9+deb12u3");
        let program = ("usr/sbin/nginx", nginx);
        assert!(programs(&debian(&[package], &[], &[program])).is_empty());
        let listed = ["pkg:generic/nginx@1.22.1"];
        // Another version, another package, a folder of no package, and a list without the file.
        for doc in [
            debian(&[("nginx", "amd64", "1.24.0-1")], &[], &[program]),
            debian(&[("curl", "amd64", "1.22.1-9")], &[], &[program]),
            debian(&[package], &[], &[("usr/local/sbin/nginx", nginx)]),
            debian(&[package], &[("nginx", "")], &[program]),
        ] {
            assert_eq!(programs(&doc), listed);
        }
        // Nothing shows that the file is the one of the package.
        let redis: &[(&str, &[u8])] = &[("usr/bin/redis-server", b"\x7fELFx")];
        let doc = debian(&[("redis-server", "amd64", "5:7.0.15-1")], &[], redis);
        assert_eq!(programs(&doc), ["redis-server None"]);
        // The list of a distroless RPM image has no files.
        let line =
            "nodejs\t22.24.0-1.el9\t1\t1\tx\t(none)\t1\tx86_64\t0\tnodejs-22.24.0-1.el9.src.rpm\n";
        let doc = scan_docker(&tar_of(&[
            ("etc/os-release", b"ID=rhel\nVERSION_ID=9.4\n"),
            (RPM_MANIFEST, line.as_bytes()),
            ("usr/bin/node", NODE),
        ]))
        .expect("scan");
        assert_eq!(purls(&doc).len(), 1, "{:?}", purls(&doc));
        assert!(programs(&doc).is_empty());
    }

    #[test]
    fn a_program_is_listed_when_its_unclear_owner_does_not_explain_it() {
        let node: &[(&str, &[u8])] = &[("usr/bin/node", NODE)];
        let sums = "b3933bba4cd9d53d19cad1c9fca54a35  usr/bin/node\n";
        let listed = ["pkg:generic/node@22.24.0"];
        // The package with the list is not installed.
        let doc = debian(&[("bash", "amd64", "5.2.15-2")], &[("nodejs", sums)], node);
        assert_eq!(programs(&doc), listed);
        // Two packages list it.
        let both = |version: &str| {
            let packages = [
                ("nodejs", "amd64", version),
                ("nodejs-bin", "amd64", version),
            ];
            let lists = [("nodejs", sums), ("nodejs-bin", sums)];
            programs(&debian(&packages, &lists, node))
        };
        assert_eq!(both("22.0.0-1"), listed);
        assert!(both("22.24.0-1").is_empty());

        // Only the digest tells that a program without a version was replaced.
        let redis: &[(&str, &[u8])] = &[("usr/bin/redis-server", b"\x7fELFredis")];
        let package = ("redis-server", "amd64", "5:7.0.15-1");
        let scan = |digest: &str| {
            let sums = format!("{digest}  usr/bin/redis-server\n");
            programs(&debian(&[package], &[("redis-server", &sums)], redis))
        };
        assert!(scan("01791edfe7327a436960f45d3175f9e4").is_empty());
        assert_eq!(
            scan("b3933bba4cd9d53d19cad1c9fca54a35"),
            ["redis-server None"]
        );
    }

    #[test]
    fn a_go_program_with_the_name_of_another_one_is_what_its_build_information_says() {
        let info = b"path\texample.com/node\nmod\texample.com/node\tv1.2.0\th1:x\n";
        let mut go = b"\x7fELF\xff Go buildinf:\x08\x02".to_vec();
        go.extend([0; 16]);
        go.extend(b"\x08go1.26.4");
        go.push(info.len() as u8);
        go.extend(info);
        for path in ["usr/local/bin/node", "usr/bin/mongod", "opt/java/bin/java"] {
            let release: &[u8] = b"JAVA_VERSION=\"21.0.8\"\n";
            let files = [(path, go.as_slice()), ("opt/java/release", release)];
            let doc = scan_docker(&tar_of(&files)).expect("scan");
            let names: Vec<&str> = doc.components.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, ["example.com/node", "stdlib"], "{path}");
        }
    }

    #[test]
    fn a_program_of_a_package_is_listed_once_unless_it_was_replaced() {
        let scan = |version: &str, listed: &str, path: &str| {
            let status = format!(
                "Package: nodejs\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\n"
            );
            let sums = format!("b3933bba4cd9d53d19cad1c9fca54a35  {listed}\n");
            let doc = scan_docker(&tar_of(&[
                ("etc/os-release", b"ID=debian\nVERSION_ID=13\n"),
                ("var/lib/dpkg/status", status.as_bytes()),
                ("var/lib/dpkg/info/nodejs.md5sums", sums.as_bytes()),
                (path, NODE),
            ]));
            programs(&doc.expect("scan"))
        };
        let node = ["pkg:generic/node@22.24.0"];
        assert!(scan("22.24.0+dfsg-1", "usr/bin/node", "usr/bin/node").is_empty());
        assert!(scan("22.24.0-1", "bin/node", "usr/bin/node").is_empty());
        assert_eq!(scan("20.19.0-1", "usr/bin/node", "usr/bin/node"), node);
        assert_eq!(
            scan("22.24.0-1", "usr/bin/node", "usr/local/bin/node"),
            node
        );

        // Also where the packages are not those of Alpine Linux.
        let apk = b"P:nodejs-22\nV:22.24.0-r1\nA:x86_64\nF:usr/bin\nR:node\nZ:Q1mqOIvgUnSgKk1J6Pn9/rq5a8Xfc=\n";
        let doc = scan_docker(&tar_of(&[
            ("etc/os-release", b"ID=wolfi\nVERSION_ID=20230201\n"),
            ("usr/lib/apk/db/installed", apk),
            ("usr/bin/node", NODE),
        ]));
        assert!(programs(&doc.expect("scan")).is_empty());
    }

    #[test]
    fn packages_of_bitnami_are_read_from_their_spdx_file() {
        let path = "opt/bitnami/node/.spdx-node.spdx";
        let spdx = json!({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "node",
            "packages": [{"SPDXID": "SPDXRef-node", "name": "node", "versionInfo": "22.24.0-0",
                "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                    "referenceLocator": "pkg:bitnami/node@22.24.0-0?arch=amd64"}]}],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-node"}],
        })
        .to_string();
        let program = ("opt/bitnami/node/bin/node", NODE);
        let doc = scan_docker(&tar_of(&[(path, spdx.as_bytes()), program])).expect("scan");
        assert_eq!(purls(&doc), ["pkg:bitnami/node@22.24.0-0?arch=amd64"]);
        let doc = scan_docker(&tar_of(&[(path, b"{"), program])).expect("scan");
        assert_eq!(purls(&doc), ["pkg:generic/node@22.24.0"]);
        assert_eq!(unread(&doc), [path]);

        // In some images the other name is that of the file. Both hold the same.
        let json = "opt/bitnami/node/.spdx-node.json";
        for files in [
            vec![(json, spdx.as_bytes()), program],
            vec![(json, spdx.as_bytes()), (path, spdx.as_bytes()), program],
        ] {
            let doc = scan_docker(&tar_of(&files)).expect("scan");
            assert_eq!(purls(&doc), ["pkg:bitnami/node@22.24.0-0?arch=amd64"]);
        }
    }

    #[test]
    fn programs_and_packages_of_bitnami_are_listed_once() {
        const ELF: &[u8] = b"\x7fELFx";
        let scan = |purl: &str, files: &[(&str, &[u8])]| {
            let spdx = json!({
                "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x",
                "packages": [{"SPDXID": "SPDXRef-x", "name": "x", "versionInfo": "1",
                    "licenseConcluded": "LicenseRef-1",
                    "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl", "referenceLocator": purl}]}],
                "hasExtractedLicensingInfos": [
                    {"licenseId": "LicenseRef-1", "name": "BlueOak-1.0.0"}],
            })
            .to_string();
            let mut all = vec![("opt/bitnami/x/.spdx-x.spdx", spdx.as_bytes())];
            all.extend(files);
            scan_docker(&tar_of(&all)).expect("scan")
        };
        for (purl, path) in [
            ("pkg:bitnami/redis@8.0.3-1", "redis/bin/redis-server"),
            ("pkg:bitnami/valkey@8.1.3-1", "valkey/bin/valkey-server"),
            (
                "pkg:bitnami/redis-sentinel@8.0.2-1",
                "redis-sentinel/bin/redis-server",
            ),
            ("pkg:bitnami/mariadb@12.0.2-0", "mariadb/sbin/mariadbd"),
            ("pkg:bitnami/mysql@9.4.0-1", "mysql/bin/mysqld"),
            ("pkg:bitnami/mongodb@8.0.13-0", "mongodb/bin/mongod"),
        ] {
            let path = format!("opt/bitnami/{path}");
            assert_eq!(purls(&scan(purl, &[(&path, ELF)])), [purl]);
            let doc = scan(purl, &[(&path, ELF)]);
            assert_eq!(doc.components.len(), 1, "{purl}");
        }
        let java = |purl: &str, version: &str| {
            let release = format!("JAVA_VERSION=\"{version}\"\n");
            let files = [
                ("opt/bitnami/java/bin/java", ELF),
                ("opt/bitnami/java/release", release.as_bytes()),
            ];
            programs(&scan(purl, &files))
        };
        assert!(java("pkg:bitnami/jre@21.0.8-12-0", "21.0.8").is_empty());
        assert!(java("pkg:bitnami/java@1.8.432-7-1", "1.8.0_432").is_empty());
        assert_eq!(
            java("pkg:bitnami/java@1.8.432-7-1", "1.8.0_442"),
            ["pkg:generic/java@1.8.0_442"]
        );

        let manifest: &[u8] =
            br#"{"name": "@isaacs/cliui", "version": "8.0.2", "license": "BlueOak-1.0.0"}"#;
        let path = "opt/bitnami/node/lib/node_modules/npm/node_modules/@isaacs/cliui/package.json";
        let doc = scan("pkg:npm/%40isaacs/cliui@8.0.2", &[(path, manifest)]);
        assert_eq!(purls(&doc), ["pkg:npm/@isaacs/cliui@8.0.2"]);
        assert_eq!(doc.components.len(), 1);
        assert_eq!(doc.components[0].name, "@isaacs/cliui");
        assert_eq!(doc.components[0].licenses, ["BlueOak-1.0.0"]);
    }

    #[test]
    fn packages_in_separate_files_depend_on_each_other() {
        let deb = |name: &str, depends: &str| {
            format!("Package: {name}\nVersion: 1\nArchitecture: amd64\nDepends: {depends}\n")
        };
        let (a, b) = (deb("a", "b (>= 1), missing"), deb("b", ""));
        let site = "usr/lib/python3.13/site-packages";
        let python = |name: &str, requires: &str| {
            let text = format!("Name: {name}\nVersion: 1\nRequires-Dist: {requires}\n\n");
            (format!("{site}/{name}-1.dist-info/METADATA"), text)
        };
        let (celery, vine) = (
            python("celery", "Vine<6 ; python_version > '3.8'"),
            python("vine", "gone"),
        );
        // Nothing in another environment is loaded.
        let other = "opt/venv/lib/python3.13/site-packages/celery-2.dist-info/METADATA";
        let npm = |name: &str, version: &str, depends: &str| {
            json!({"name": name, "version": version, "dependencies": {depends: "*"}}).to_string()
        };
        let (x, y1, y2, z) = (
            npm("x", "1.0.0", "y"),
            npm("y", "1.0.0", "z"),
            npm("y", "2.0.0", "z"),
            npm("z", "1.0.0", "x"),
        );
        let doc = scan_docker(&tar_of(&[
            ("etc/os-release", b"ID=debian\nVERSION_ID=13\n"),
            ("var/lib/dpkg/status.d/a", a.as_bytes()),
            ("var/lib/dpkg/status.d/b", b.as_bytes()),
            (&celery.0, celery.1.as_bytes()),
            (&vine.0, vine.1.as_bytes()),
            (other, b"Name: celery\nVersion: 2\nRequires-Dist: vine\n\n"),
            ("srv/node_modules/x/package.json", x.as_bytes()),
            (
                "srv/node_modules/x/node_modules/y/package.json",
                y2.as_bytes(),
            ),
            ("srv/node_modules/y/package.json", y1.as_bytes()),
            ("srv/node_modules/z/package.json", z.as_bytes()),
        ]))
        .expect("scan");
        let of = |purl: &str| -> &[String] {
            let mut found = doc.components.iter();
            let found = found.find(|c| c.purl.as_deref() == Some(purl));
            &found.expect(purl).dependencies
        };
        let deb = |name: &str| format!("pkg:deb/debian/{name}@1?arch=amd64&distro=debian-13");
        assert_eq!(of(&deb("a")), [deb("b")]);
        assert_eq!(of("pkg:pypi/celery@1"), ["pkg:pypi/vine@1"]);
        assert!(of("pkg:pypi/celery@2").is_empty() && of("pkg:pypi/vine@1").is_empty());
        assert_eq!(of("pkg:npm/x@1.0.0"), ["pkg:npm/y@2.0.0"]);
        assert_eq!(of("pkg:npm/y@2.0.0"), ["pkg:npm/z@1.0.0"]);
        assert_eq!(of("pkg:npm/z@1.0.0"), ["pkg:npm/x@1.0.0"]);
        assert!(unread(&doc).is_empty());
    }

    #[test]
    fn npm_dependencies_are_found_behind_links() {
        let store = "srv/node_modules/.pnpm";
        let x = json!({"name": "x", "version": "1.0.0", "peerDependencies": {"y": "*", "l": "*"}});
        let y = json!({"name": "y", "version": "1.0.0"});
        let mut layer = tar::Builder::new(Vec::new());
        for (package, manifest) in [("x", x), ("y", y)] {
            let path = format!("{store}/{package}@1.0.0/node_modules/{package}/package.json");
            append(&mut layer, &path, manifest.to_string().as_bytes());
        }
        append_symlink(
            &mut layer,
            "srv/node_modules/x",
            ".pnpm/x@1.0.0/node_modules/x",
        );
        append_symlink(
            &mut layer,
            &format!("{store}/x@1.0.0/node_modules/y"),
            "../../y@1.0.0/node_modules/y",
        );
        // A link to itself.
        append_symlink(&mut layer, &format!("{store}/x@1.0.0/node_modules/l"), "l");
        let doc = scan_layers(&[layer.into_inner().expect("tar")]);
        assert_eq!(named(&doc, "x").dependencies, ["pkg:npm/y@1.0.0"]);
    }

    #[test]
    fn a_locked_package_that_cannot_be_read_stays() {
        let lock = br#"{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},
            "node_modules/ms":{"version":"2.0.0"},"node_modules/minimist":{"version":"0.0.8"},
            "node_modules/@s/linked":{"version":"1.0.0"},"node_modules/gone":{"version":"1.0.0"}}}"#;
        let mut upper = tar::Builder::new(Vec::new());
        append(&mut upper, "app/package-lock.json", lock);
        let ms = br#"{"name":"ms","version":"2.0.0"}"#;
        append(&mut upper, "app/node_modules/ms/package.json", ms);
        append(&mut upper, "app/node_modules/.package-lock.json", b"{}");
        for name in ["minimist", "@s/linked"] {
            let path = format!("app/node_modules/{name}/package.json");
            append_hard_link(&mut upper, &path, "store/ab");
        }
        let lower = tar_of(&[("store/ab", br#"{"name":"minimist","version":"0.0.8"}"#)]);
        let doc = scan_layers(&[lower, upper.into_inner().expect("tar")]);
        assert_eq!(doc.unread_inputs.len(), 2);
        let mut found = purls(&doc);
        found.sort_unstable();
        assert_eq!(
            found,
            [
                "pkg:npm/@s/linked@1.0.0",
                "pkg:npm/minimist@0.0.8",
                "pkg:npm/ms@2.0.0"
            ]
        );
    }

    #[test]
    fn many_small_layers_on_many_files_take_no_time() {
        let mut lower = LayerDelta::default();
        for i in 0..50_000 {
            let marker = Some(LayerFile::Marker);
            lower.files.insert(format!("{i}/package.json"), marker);
        }
        let uppers = (0..4000).map(|i| {
            let mut layer = LayerDelta::default();
            // Every second one replaces a file.
            layer.irrelevant.insert(&format!("{}/package.json", i * 25));
            layer
        });
        let mut layers = vec![lower];
        layers.extend(uppers);
        let started = std::time::Instant::now();
        let files = merge_layers(&layers, &Budget::new()).expect("merge");
        assert_eq!(files.len(), 48_000);
        assert!(!files.contains_key("25/package.json") && files.contains_key("26/package.json"));
        // Going through all files for each layer takes far longer, also on a fast machine.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn a_file_can_come_back_after_an_irrelevant_one() {
        let with = |path: &str| {
            let mut layer = LayerDelta::default();
            let marker = Some(LayerFile::Marker);
            layer.files.insert(path.to_string(), marker);
            layer
        };
        let without = |paths: &[&str]| {
            let mut layer = LayerDelta::default();
            for path in paths {
                layer.irrelevant.insert(path);
            }
            layer
        };
        // Fewer and more irrelevant files than there are others.
        for paths in [&["a"][..], &["a", "x", "y", "z"]] {
            let layers = [with("a"), with("b"), without(paths), with("c")];
            let names = |order: &[usize]| {
                let order = order.iter().map(|&at| &layers[at]);
                let files = merge_layers(order, &Budget::new()).expect("merge");
                files
                    .into_keys()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            };
            assert_eq!(names(&[0, 1, 2, 3]), ["b", "c"]);
            assert_eq!(names(&[0, 1, 2, 0]), ["a", "b"]);
            assert_eq!(names(&[0, 1, 2, 0, 2]), ["b"]);
        }
    }

    /// Docker archive with one layer.
    fn docker_archive_of(layer: &[u8]) -> Vec<u8> {
        tar_of(&[
            ("l.tar", layer),
            ("manifest.json", br#"[{"Layers":["l.tar"]}]"#),
        ])
    }

    fn unread(doc: &SbomDocument) -> Vec<&str> {
        doc.unread_inputs.iter().map(|u| u.path.as_str()).collect()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(data).expect("gzip");
        enc.finish().expect("gzip")
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    fn sha256(data: &[u8]) -> String {
        format!("sha256:{}", encode_hex(&Sha256::digest(data)))
    }

    /// In-memory registry that returns whatever it was given, like a hostile mirror would.
    #[derive(Default)]
    struct FakeRegistry(HashMap<String, Vec<u8>>);

    impl FakeRegistry {
        fn put(&mut self, data: Vec<u8>) -> Value {
            let descriptor = json!({ "digest": sha256(&data), "size": data.len() });
            self.0.insert(sha256(&data), data);
            descriptor
        }

        fn get(&self, reference: &str) -> Result<Box<dyn Read>> {
            let data = self.0.get(reference).cloned();
            data.map(|d| Box::new(io::Cursor::new(d)) as Box<dyn Read>)
                .ok_or_else(|| WardError::Http(format!("404 for {reference}")))
        }

        fn scan(&mut self, reference: &str) -> Result<SbomDocument> {
            let scanner = NativeSbomScanner::with_default_parsers();
            let (digest, manifest, platforms) = resolve_manifest(self, reference, None)?;
            let mut doc = scan_manifest_layers(
                self,
                &manifest,
                "app",
                None,
                scanner.parsers(),
                ScanTime::default(),
                &EdgeBudget::default(),
            )?;
            identify_image(self, &digest, &manifest, &mut doc);
            doc.warnings.extend(platforms);
            Ok(doc)
        }

        /// Scan an image with a single layer and optional media type.
        fn scan_layer(&mut self, layer: Vec<u8>, media_type: Option<&str>) -> Result<SbomDocument> {
            let mut layer = self.put(layer);
            if let Some(media_type) = media_type {
                layer["mediaType"] = media_type.into();
            }
            let manifest = self.put(json!({ "layers": [layer] }).to_string().into_bytes());
            self.scan(manifest["digest"].as_str().expect("digest"))
        }
    }

    impl BlobSource for FakeRegistry {
        fn open_manifest(&mut self, reference: &str) -> Result<Box<dyn Read>> {
            self.get(reference)
        }

        fn open_layer(&mut self, layer: &Descriptor) -> Result<Box<dyn Read>> {
            self.get(&layer.digest.to_string())
        }
    }

    fn purls(doc: &SbomDocument) -> Vec<&str> {
        doc.components
            .iter()
            .filter_map(|c| c.purl.as_deref())
            .collect()
    }

    fn message(result: Result<SbomDocument>) -> String {
        match result {
            Ok(doc) => panic!("expected an error, got {:?}", purls(&doc)),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn an_image_is_identified_by_its_own_documents() {
        let os = "ID=alpine\nVERSION_ID=3.20.1\nPRETTY_NAME=\"Alpine Linux v3.20\"\n";
        let mut registry = FakeRegistry::default();
        let layer = registry.put(tar_of(&[("etc/os-release", os.as_bytes())]));
        let config = registry.put(
            json!({
                "os": "linux", "architecture": "arm64", "variant": "v8",
                "config": { "Labels": { "org.opencontainers.image.vendor": "Example" } },
            })
            .to_string()
            .into_bytes(),
        );
        let manifest = json!({ "config": config, "layers": [layer] }).to_string();
        // By tag, the digest is that of the manifest which was received.
        let digest = sha256(manifest.as_bytes());
        registry
            .0
            .insert("latest".to_string(), manifest.clone().into_bytes());
        let doc = registry.scan("latest").expect("scan");
        let mut image = doc.metadata.image.clone().expect("image");
        assert_eq!(image.manifest_digest.as_deref(), Some(digest.as_str()));
        assert_eq!(image.image_id.as_deref(), config["digest"].as_str());
        assert_eq!(image.platform().as_deref(), Some("linux/arm64/v8"));
        assert_eq!(image.layers, [layer["digest"].as_str().expect("digest")]);
        assert_eq!(image.labels["org.opencontainers.image.vendor"], "Example");
        // A label is a statement of the author of the image, not of the product.
        assert!(doc.metadata.supplier.is_none());

        image.set_reference(&parse_image_reference("busybox:latest").expect("reference"));
        let mut doc = doc;
        doc.metadata.image = Some(image);
        let hex = &digest["sha256:".len()..];
        let purl = format!(
            "pkg:oci/busybox@sha256%3A{hex}?arch=arm64&repository_url=docker.io/library/busybox&tag=latest"
        );
        let cdx = crate::sbom::serialize_cyclonedx(&doc);
        let root = &cdx["metadata"]["component"];
        assert_eq!(root["purl"], json!(purl));
        // Baselines and VEX statements refer to this, so it stays the same.
        assert_eq!(root["bom-ref"], json!("pkg:generic/app@3.20.1"));
        assert_eq!(
            root["hashes"],
            json!([{ "alg": "SHA-256", "content": hex }])
        );
        let properties = root["properties"].as_array().expect("properties");
        for (name, value) in [
            ("ward:image:platform", "linux/arm64/v8"),
            (
                "ward:image:label:org.opencontainers.image.vendor",
                "Example",
            ),
        ] {
            let property = json!({ "name": name, "value": value });
            assert!(properties.contains(&property), "{name}: {properties:?}");
        }
        let components = cdx["components"].as_array().expect("components");
        let os = components.iter().find(|c| c["type"] == "operating-system");
        let os = os.expect("operating system");
        assert_eq!(
            (&os["name"], &os["version"]),
            (&json!("alpine"), &json!("3.20.1"))
        );
        // Read back, it is no package that Ward could not look up.
        let read = crate::sbom::parse_cyclonedx(cdx.as_object().expect("object"));
        assert_eq!(read.components.len(), doc.components.len());

        let spdx = crate::sbom::cyclonedx_to_spdx(&doc);
        let root = &spdx["packages"][0];
        assert_eq!(root["externalRefs"][0]["referenceLocator"], json!(purl));
        assert_eq!(root["checksums"][0]["checksumValue"], json!(hex));
        let comment = root["comment"].as_str().expect("comment");
        assert!(comment.contains("operating-system: alpine 3.20.1 (Alpine Linux v3.20)"));
        let spdx3 = crate::sbom::serialize_spdx3(&doc);
        let graph = spdx3["@graph"].as_array().expect("graph");
        let root = graph
            .iter()
            .find(|e| e["software_packageUrl"] == json!(purl));
        let root = root.expect("root package");
        assert_eq!(root["verifiedUsing"][0]["hashValue"], json!(hex));
        assert_eq!(root["comment"], json!(comment));
    }

    #[test]
    fn what_an_image_does_not_prove_is_not_stated() {
        let mut registry = FakeRegistry::default();
        // Without a config, only the digests are known.
        let doc = registry
            .scan_layer(tar_of(&[("app/x", b"x")]), None)
            .expect("scan");
        let image = doc.metadata.image.expect("image");
        assert!(image.manifest_digest.is_some());
        assert_eq!((image.image_id.clone(), image.platform()), (None, None));
        assert!(doc.warnings.is_empty(), "{:?}", doc.warnings);

        // A config that is not the one the manifest names is not used.
        let layer = registry.put(tar_of(&[("app/x", b"x")]));
        let config = registry.put(br#"{"os":"linux","architecture":"amd64"}"#.to_vec());
        let named = config["digest"].as_str().expect("digest").to_string();
        let forged = br#"{"os":"linux","architecture":"arm64"}"#.to_vec();
        registry.0.insert(named, forged);
        let manifest = json!({ "config": config, "layers": [layer] }).to_string();
        let manifest = registry.put(manifest.into_bytes());
        let doc = registry
            .scan(manifest["digest"].as_str().expect("digest"))
            .expect("the layers can still be read");
        let image = doc.metadata.image.expect("image");
        assert_eq!((image.image_id.clone(), image.platform()), (None, None));
        assert!(
            doc.warnings.iter().any(|w| w.contains("image config")),
            "{:?}",
            doc.warnings
        );
    }

    fn write_layout(dir: &Path, manifest_digest: &str, blobs: &[(&str, &[u8])]) {
        fs::create_dir_all(dir.join("blobs/sha256")).expect("mkdir");
        fs::write(dir.join("oci-layout"), "{}").expect("oci-layout");
        let index = json!({ "manifests": [{ "digest": manifest_digest }] });
        fs::write(dir.join("index.json"), index.to_string()).expect("index.json");
        for (digest, data) in blobs {
            let hex = digest.trim_start_matches("sha256:");
            fs::write(dir.join("blobs/sha256").join(hex), data).expect("blob");
        }
    }

    fn scan_docker(archive: &[u8]) -> Result<SbomDocument> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("image.tar");
        fs::write(&path, archive).expect("write");
        NativeSbomScanner::with_default_parsers().scan_path(&path)
    }

    #[test]
    fn reads_plain_gzip_and_zstd_layers() {
        let tar = tar_of(&[("app/Cargo.lock", LOCK)]);
        let (first, second) = tar.split_at(700);
        // Skippable frame, as written by `zstd:chunked`, between two data frames.
        let mut frames = zstd(first);
        frames.extend([0x50, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 1, 2, 3]);
        frames.extend(zstd(second));
        // eStargz layers are one gzip member per chunk.
        let members = [gzip(first), gzip(second)].concat();

        let oci = "application/vnd.oci.image.layer.v1.tar";
        let docker = "application/vnd.docker.image.rootfs.diff.tar";
        for (layer, media_type) in [
            (tar.clone(), None),
            (tar.clone(), Some(oci.to_string())),
            (gzip(&tar), Some(format!("{docker}.gzip"))),
            (members, Some(format!("{oci}+gzip"))),
            (zstd(&tar), Some(format!("{oci}+zstd"))),
            (frames, Some(format!("{oci}+zstd"))),
        ] {
            let doc = FakeRegistry::default()
                .scan_layer(layer, media_type.as_deref())
                .unwrap_or_else(|e| panic!("{media_type:?}: {e}"));
            assert_eq!(purls(&doc), [RING], "{media_type:?}");
        }
    }

    #[test]
    fn unreadable_layers_are_errors() {
        // Random-looking padding keeps the lockfile out of the part that survives truncation.
        let noise: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let tar = tar_of(&[("data/noise", &noise), ("app/Cargo.lock", LOCK)]);
        let cut = |data: Vec<u8>| data[..data.len() / 3].to_vec();
        let mut bad_crc = gzip(&tar);
        let crc = bad_crc.len() - 8;
        bad_crc[crc] ^= 0xFF;
        for (name, layer) in [
            ("truncated tar", cut(tar.clone())),
            ("truncated gzip", cut(gzip(&tar))),
            ("truncated zstd", cut(zstd(&tar))),
            ("gzip checksum", bad_crc),
            ("bzip2", b"BZh91AY&SY".repeat(200)),
            ("empty", Vec::new()),
        ] {
            let err = message(FakeRegistry::default().scan_layer(layer, None));
            assert!(err.contains("Cannot read container layer"), "{name}: {err}");
        }

        for media_type in [
            "application/vnd.oci.image.layer.v1.tar+gzip+encrypted",
            "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
        ] {
            let layer = tar_of(&[("app/Cargo.lock", LOCK)]);
            let err = message(FakeRegistry::default().scan_layer(layer, Some(media_type)));
            assert!(err.contains("Unsupported"), "{err}");
        }
    }

    #[test]
    fn corrupt_zstd_checksum_is_an_error() {
        let mut data = zstd(LOCK);
        *data.last_mut().expect("data") ^= 0xFF;
        let mut out = Vec::new();
        let err = ZstdReader::new(data.as_slice())
            .read_to_end(&mut out)
            .expect_err("checksum");
        assert!(err.to_string().contains("checksum"), "{err}");
    }

    #[test]
    fn remote_content_must_match_its_digest() {
        let mut registry = FakeRegistry::default();
        let layer = registry.put(tar_of(&[("app/Cargo.lock", LOCK)]));
        let manifest = registry.put(json!({ "layers": [layer] }).to_string().into_bytes());
        let pinned = manifest["digest"].as_str().expect("digest").to_string();
        assert_eq!(purls(&registry.scan(&pinned).expect("valid")), [RING]);

        // Manifest reached through a tag and an index.
        let index = json!({ "manifests": [manifest] }).to_string().into_bytes();
        registry.0.insert("latest".to_string(), index);
        assert_eq!(purls(&registry.scan("latest").expect("tag")), [RING]);

        let clean = tar_of(&[("etc/hostname", b"x")]);
        let digest = layer["digest"].as_str().expect("digest").to_string();
        registry.0.insert(digest.clone(), clean.clone());
        message(registry.scan(&pinned));

        // Same size, different bytes.
        let mut same_size = tar_of(&[("app/Cargo.lock", LOCK)]);
        same_size[600] ^= 1;
        registry.0.insert(digest, same_size);
        assert!(message(registry.scan(&pinned)).contains("does not match its digest"));

        // Unrelated manifest served for a pinned digest.
        let layer = registry.put(clean);
        let other = json!({ "layers": [layer] }).to_string().into_bytes();
        let zero = format!("sha256:{}", "0".repeat(64));
        registry.0.insert(zero.clone(), other);
        assert!(message(registry.scan(&zero)).contains("does not match its digest"));
    }

    #[test]
    fn declared_size_is_enforced() {
        for delta in [-1i64, 1] {
            let mut registry = FakeRegistry::default();
            let mut layer = registry.put(tar_of(&[("app/Cargo.lock", LOCK)]));
            layer["size"] = (layer["size"].as_i64().expect("size") + delta).into();
            let manifest = registry.put(json!({ "layers": [layer] }).to_string().into_bytes());
            message(registry.scan(manifest["digest"].as_str().expect("digest")));
        }
    }

    #[test]
    fn digests_are_validated() {
        let hex = "a".repeat(64);
        assert!(BlobDigest::parse(&format!("sha256:{hex}")).is_ok());
        assert!(BlobDigest::parse(&format!("sha512:{hex}{hex}")).is_ok());
        for bad in [
            "/dev:zero".to_string(),
            "sha256:../../../etc/passwd".to_string(),
            "sha256".to_string(),
            format!("sha512:{hex}"),
            format!("md5:{hex}"),
            format!("sha256:{}", "A".repeat(64)),
            format!("x:{hex}"),
        ] {
            assert!(BlobDigest::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn layout_blobs_cannot_escape_or_be_forged() {
        let scanner = NativeSbomScanner::with_default_parsers();
        let dir = tempfile::tempdir().expect("tempdir");
        let layer = tar_of(&[("app/Cargo.lock", LOCK)]);
        let outside = dir.path().join("outside.tar");
        fs::write(&outside, &layer).expect("outside");

        let escape = json!({ "layers": [{ "digest": format!("x:{}", outside.display()) }] });
        let escape = escape.to_string().into_bytes();
        let layout = dir.path().join("escape");
        write_layout(&layout, &sha256(&escape), &[(&sha256(&escape), &escape)]);
        assert!(message(scanner.scan_path(&layout)).contains("Invalid image digest"));

        let layout = dir.path().join("device");
        write_layout(&layout, "/dev:zero", &[]);
        assert!(message(scanner.scan_path(&layout)).contains("Invalid image digest"));

        let manifest = json!({ "layers": [{ "digest": sha256(&layer) }] });
        let manifest = manifest.to_string().into_bytes();
        let forged = tar_of(&[("etc/hostname", b"x")]);
        let layout = dir.path().join("forged");
        write_layout(
            &layout,
            &sha256(&manifest),
            &[(&sha256(&manifest), &manifest), (&sha256(&layer), &forged)],
        );
        assert!(message(scanner.scan_path(&layout)).contains("does not match its digest"));

        let layout = dir.path().join("directory-blob");
        write_layout(
            &layout,
            &sha256(&manifest),
            &[(&sha256(&manifest), &manifest)],
        );
        fs::create_dir(layout.join("blobs/sha256").join(&sha256(&layer)[7..])).expect("mkdir");
        assert!(message(scanner.scan_path(&layout)).contains("not a regular file"));
    }

    #[test]
    fn layout_files_do_not_hide_lockfiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layer = tar_of(&[("lib/apk/db/installed", b"P:musl\nV:1.2.5-r0\n\n")]);
        let manifest = json!({ "layers": [{ "digest": sha256(&layer) }] });
        let manifest = manifest.to_string().into_bytes();
        write_layout(
            dir.path(),
            &sha256(&manifest),
            &[(&sha256(&manifest), &manifest), (&sha256(&layer), &layer)],
        );
        let scanner = NativeSbomScanner::with_default_parsers();
        let image = scanner.scan_path(dir.path()).expect("image");
        assert_eq!(image.metadata.component_type, "container");

        fs::write(dir.path().join("Cargo.lock"), LOCK).expect("lockfile");
        let both = scanner.scan_path(dir.path()).expect("both");
        assert_eq!(both.metadata.component_type, "application");
        assert_eq!(purls(&both).len(), 2, "{:?}", purls(&both));
        assert!(purls(&both).contains(&RING));
        assert_eq!(
            both.sources.get(RING).map(String::as_str),
            Some("Cargo.lock")
        );
    }

    #[test]
    fn docker_archive_follows_linked_and_repeated_layers() {
        let base = tar_of(&[("app/Cargo.lock", LOCK)]);
        let top = tar_of(&[("app/requirements.txt", b"flask==3.0.0\n")]);
        let ids = [&base, &top, &base].map(|l| sha256(l));
        let config = json!({ "rootfs": { "diff_ids": ids } }).to_string();
        let manifest = json!([{
            "Config": "config.json",
            "Layers": ["a/layer.tar", "b/layer.tar", "c/layer.tar"]
        }]);
        let mut archive = tar::Builder::new(Vec::new());
        append_symlink(&mut archive, "a/layer.tar", "../blobs/base");
        append(&mut archive, "b/layer.tar", &gzip(&top));
        append_symlink(&mut archive, "c/layer.tar", "../a/layer.tar");
        append(&mut archive, "blobs/base", &base);
        append(&mut archive, "config.json", config.as_bytes());
        append(
            &mut archive,
            "manifest.json",
            manifest.to_string().as_bytes(),
        );
        let archive = archive.into_inner().expect("archive");

        for archive in [archive.clone(), gzip(&archive)] {
            let doc = scan_docker(&archive).expect("scan");
            assert_eq!(purls(&doc), [RING, "pkg:pypi/flask@3.0.0"]);
        }
        message(scan_docker(&gzip(&archive)[..200]));
    }

    #[test]
    fn docker_archive_problems_are_errors() {
        let layer = tar_of(&[("app/Cargo.lock", LOCK)]);
        let wrong = json!({ "rootfs": { "diff_ids": [sha256(b"other")] } }).to_string();
        let none = json!({ "rootfs": { "diff_ids": [] } }).to_string();
        let item = r#"[{"Config":"c.json","Layers":["l.tar"]}]"#;
        let mut looped = tar::Builder::new(Vec::new());
        append_symlink(&mut looped, "l.tar", "l.tar");
        append(&mut looped, "manifest.json", br#"[{"Layers":["l.tar"]}]"#);

        for (archive, expected) in [
            (
                tar_of(&[("manifest.json", br#"[{"Layers":["l.tar"]}]"#)]),
                "missing",
            ),
            (tar_of(&[("manifest.json", b"[{}]")]), "no valid layer list"),
            (tar_of(&[("manifest.json", b"[]")]), "no valid layer list"),
            (
                tar_of(&[("manifest.json", item.as_bytes()), ("l.tar", &layer)]),
                "missing",
            ),
            (
                tar_of(&[
                    ("manifest.json", item.as_bytes()),
                    ("l.tar", &layer),
                    ("c.json", wrong.as_bytes()),
                ]),
                "does not match",
            ),
            (
                tar_of(&[
                    ("manifest.json", item.as_bytes()),
                    ("l.tar", &layer),
                    ("c.json", none.as_bytes()),
                ]),
                "declares 0",
            ),
            (looped.into_inner().expect("tar"), "too many links"),
            (
                tar_of(&[("oci-layout", b"{}"), ("index.json", b"{}")]),
                "extract it",
            ),
        ] {
            let err = message(scan_docker(&archive));
            assert!(err.contains(expected), "{expected}: {err}");
        }

        // A project's own manifest.json is not Docker's, and the tar is still a root filesystem.
        let archive = tar_of(&[("manifest.json", b"{}"), ("Cargo.lock", LOCK)]);
        assert_eq!(purls(&scan_docker(&archive).expect("rootfs")), [RING]);
    }

    #[test]
    fn budgets_stop_oversized_images() {
        let scanner = NativeSbomScanner::with_default_parsers();
        let layer = gzip(&tar_of(&[
            ("junk.bin", &vec![0; 1024 * 1024]),
            ("app/Cargo.lock", LOCK),
        ]));
        let scan = |budget: &Budget| {
            read_layer(&mut layer.as_slice(), scanner.parsers(), budget, false)
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        assert_eq!(scan(&Budget::new()), Ok(()));
        for (field, value, expected) in [
            (0, 512 * 1024, "decompressed data"),
            (1, 1, "files"),
            (2, 64, "package metadata"),
        ] {
            let budget = Budget::new();
            [&budget.bytes, &budget.entries, &budget.retained][field].set(value);
            let err = scan(&budget).expect_err(expected);
            assert!(err.contains(expected), "{err}");
        }

        // A multi-megabyte entry name would be held in memory by the tar reader.
        let name = vec![b'a'; MAX_ENTRY_HEADER_BYTES as usize + 1024];
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNULongName);
        header.set_size(name.len() as u64);
        header.set_cksum();
        builder.append(&header, name.as_slice()).expect("long name");
        append(&mut builder, "x", b"");
        let tar = builder.into_inner().expect("tar");
        let result = read_layer(&mut tar.as_slice(), &[], &Budget::new(), false);
        let err = result.map(|_| ()).expect_err("long name").to_string();
        assert!(err.contains("header is too large"), "{err}");
    }

    #[test]
    fn whiteouts_only_affect_lower_layers() {
        let mut registry = FakeRegistry::default();
        let requirements: &[u8] = b"flask==3.0.0\n";
        let layers = [
            tar_of(&[
                ("app/requirements.txt", requirements),
                ("srv/Cargo.lock", LOCK),
            ]),
            // The opaque marker may follow the files its own layer adds.
            tar_of(&[("app/Cargo.lock", LOCK), ("app/.wh..wh..opq", b"")]),
            tar_of(&[(".wh.srv", b""), (".wh.", b"")]),
        ]
        .map(|l| registry.put(l));
        let manifest = registry.put(json!({ "layers": layers }).to_string().into_bytes());
        let doc = registry
            .scan(manifest["digest"].as_str().expect("digest"))
            .expect("scan");
        assert_eq!(purls(&doc), [RING]);
    }

    #[test]
    fn large_layers_get_more_time_to_download() {
        assert_eq!(layer_timeout(Some(0)), LAYER_DOWNLOAD_TIMEOUT);
        assert!(layer_timeout(Some(4 << 30)) > Duration::from_secs(3600));
    }

    const NPM_LOCK: &[u8] = br#"{"lockfileVersion":3,"packages":{"node_modules/lodash":
        {"version":"4.17.20"}}}"#;
    const LODASH: &str = "pkg:npm/lodash@4.17.20";

    fn named<'a>(doc: &'a SbomDocument, name: &str) -> &'a Component {
        let mut found = doc.components.iter().filter(|c| c.name == name);
        let component = found.next().unwrap_or_else(|| panic!("no {name}"));
        assert!(found.next().is_none(), "{name} twice");
        component
    }

    fn scan_layers(layers: &[Vec<u8>]) -> SbomDocument {
        let names: Vec<String> = (0..layers.len()).map(|i| format!("{i}.tar")).collect();
        let manifest = json!([{ "Layers": names }]).to_string();
        let mut archive = tar::Builder::new(Vec::new());
        for (name, layer) in names.iter().zip(layers) {
            append(&mut archive, name, layer);
        }
        append(&mut archive, "manifest.json", manifest.as_bytes());
        scan_docker(&archive.into_inner().expect("tar")).expect("scan")
    }

    const GO_BINARY: &[u8] = b"\x7fELFmod\tgithub.com/tianon/gosu\t(devel)\n\
        dep\tgithub.com/moby/sys/user\tv0.1.0\n";
    const SYS_USER: &str = "pkg:golang/github.com/moby/sys/user@v0.1.0";

    #[test]
    fn executables_are_found_by_content_in_every_folder() {
        for path in ["coredns", "opt/tool/libexec/run.exe", "srv/data.json"] {
            let doc = scan_docker(&tar_of(&[(path, GO_BINARY)])).expect("scan");
            assert_eq!(purls(&doc), [SYS_USER], "{path}");
        }
        // A Java class starts like a Mach-O file for several architectures.
        let class = [b"\xCA\xFE\xBA\xBE\0\0\0\x34", GO_BINARY].concat();
        let mach_o = [b"\xCA\xFE\xBA\xBE\0\0\0\x02", GO_BINARY].concat();
        let doc = scan_docker(&tar_of(&[("a/A.class", &class), ("b/b", &mach_o)])).expect("scan");
        assert_eq!(purls(&doc), [SYS_USER]);
    }

    #[test]
    fn a_later_file_replaces_an_executable_whatever_it_holds() {
        let lower = tar_of(&[("srv/a", GO_BINARY), ("srv/text", b"text")]);
        for content in [b"#!/bin/sh\n".as_slice(), b"", b"\x7fELF without data"] {
            let doc = scan_layers(&[lower.clone(), tar_of(&[("srv/a", content)])]);
            assert!(purls(&doc).is_empty(), "{:?}", purls(&doc));
        }
        let twice = tar_of(&[("srv/a", GO_BINARY), ("srv/a", b"text")]);
        assert!(purls(&scan_layers(&[twice])).is_empty());
        let back = [lower.clone(), tar_of(&[("srv/a", b"")]), lower.clone()];
        assert_eq!(purls(&scan_layers(&back)), [SYS_USER]);

        // Links to a file that is no executable, in the same layer or a lower one, say nothing.
        let mut links = tar::Builder::new(Vec::new());
        append(&mut links, "opt/other", b"text");
        append_hard_link(&mut links, "opt/x", "opt/other");
        append_hard_link(&mut links, "opt/y", "srv/text");
        append_hard_link(&mut links, "opt/z", "srv/a");
        let doc = scan_layers(&[lower, links.into_inner().expect("tar")]);
        assert_eq!(purls(&doc), [SYS_USER]);
        assert!(doc.unread_inputs.is_empty(), "{:?}", doc.unread_inputs);
    }

    #[test]
    fn the_main_module_names_every_executable_it_is_in() {
        // Module info between the marks of Go.
        let binary = [
            b"\x7fELF\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6".as_slice(),
            &GO_BINARY[4..],
            b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2",
        ]
        .concat();
        let doc = scan_docker(&tar_of(&[("b/gosu", &binary), ("a/gosu", &binary)]));
        let doc = doc.expect("scan");
        let main = named(&doc, "github.com/tianon/gosu");
        assert!(main.purl.is_none() && main.skipped_reason.is_some());
        assert_eq!(main.properties[BINARY_PATH_PROP], "a/gosu; b/gosu");
        assert_eq!(main.dependencies, [SYS_USER]);
    }

    #[test]
    fn wolfi_and_chainguard_packages_keep_their_distribution() {
        // From cgr.dev/chainguard/wolfi-base, with a package that has another source.
        let database = b"P:busybox\nV:1.38.0-r4\nA:x86_64\nL:GPL-2.0-only\no:busybox\nm:wolfi\n\n\
            P:ca-certificates-bundle\nV:20261118-r0\nA:x86_64\nL:MPL-2.0 AND MIT\n\
            o:ca-certificates\nm:wolfi\n\n";
        for id in ["wolfi", "chainguard"] {
            let release = format!("ID={id}\nNAME=\"Wolfi\"\nVERSION_ID=\"20230201\"\n");
            let doc = scan_docker(&tar_of(&[
                ("etc/os-release", release.as_bytes()),
                ("usr/lib/apk/db/installed", database),
            ]))
            .expect("scan");
            assert_eq!(
                purls(&doc),
                [
                    format!("pkg:apk/{id}/busybox@1.38.0-r4?arch=x86_64&distro={id}-20230201"),
                    format!(
                        "pkg:apk/{id}/ca-certificates-bundle@20261118-r0\
                         ?arch=x86_64&distro={id}-20230201&upstream=ca-certificates"
                    ),
                ]
            );
        }
    }

    #[test]
    fn the_application_itself_is_listed_with_a_purl_only_when_it_is_known() {
        // Excerpts of the files in the images of Ghost and phpMyAdmin.
        let ghost = br#"{"name":"ghost","version":"6.85.0","license":"MIT",
            "repository":{"type":"git","url":"git://github.com/TryGhost/Ghost.git"}}"#;
        let phpmyadmin = br#"{"name":"phpmyadmin","version":"5.2.3","private":true,
            "repository":"https://github.com/phpmyadmin/phpmyadmin.git"}"#;
        let doc = scan_docker(&tar_of(&[
            ("var/lib/ghost/versions/6.85.0/package.json", ghost),
            ("var/www/html/package.json", phpmyadmin),
            ("var/www/html/yarn.lock", b"# yarn lockfile v1\n"),
            (
                "srv/lodash/package.json",
                br#"{"name":"lodash","version":"1.0.0"}"#,
            ),
            (
                "srv/lodash/node_modules/a/package.json",
                br#"{"name":"a","version":"1.0.0"}"#,
            ),
            // Neither packages nor a lockfile next to it, and test data.
            (
                "srv/theme/package.json",
                br#"{"name":"theme","version":"1.0.0"}"#,
            ),
            (
                "srv/test/x/package.json",
                br#"{"name":"x","version":"1.0.0"}"#,
            ),
            ("srv/test/x/node_modules/b/package.json", b"{}"),
        ]))
        .expect("scan");
        assert_eq!(purls(&doc), ["pkg:npm/a@1.0.0", "pkg:npm/ghost@6.85.0"]);
        let reason = |name: &str| named(&doc, name).skipped_reason.clone().expect("reason");
        assert_eq!(
            reason("phpmyadmin"),
            "application that is not published to npm"
        );
        assert!(reason("lodash").contains("not known"));
        assert_eq!(doc.components.len(), 4);

        // The same file in a checkout of the source.
        let layer = tar_of(&[
            ("app/package.json", ghost.as_slice()),
            ("app/node_modules/a/package.json", b"{}"),
        ]);
        let doc = scan_docker(&layer).expect("scan");
        assert!(named(&doc, "ghost").purl.is_none());
    }

    #[test]
    fn locked_packages_that_are_not_installed_are_left_out_and_named() {
        let lock = br#"{"lockfileVersion":3,"packages":{
            "":{"name":"app","version":"1.0.0"},
            "node_modules/lodash":{"version":"4.17.20","dependencies":{"mocha":"1","moved":"1"}},
            "node_modules/moved":{"version":"1.0.0"},
            "node_modules/broken":{"version":"1.0.0"},
            "node_modules/@s/broken":{"version":"1.0.0"},
            "node_modules/forked":{"version":"1.0.0","resolved":"git+ssh://git@github.com/a/b.git#0"},
            "node_modules/mocha":{"version":"10.0.0","dev":true}}}"#;
        let lodash = br#"{"name":"lodash","version":"4.17.20"}"#.as_slice();
        let files = [
            ("app/package-lock.json", lock.as_slice()),
            ("app/node_modules/lodash/package.json", lodash),
            // Installed elsewhere in the image.
            (
                "opt/node_modules/moved/package.json",
                br#"{"name":"moved","version":"1.0.0"}"#,
            ),
            // Whatever these are, they are installed.
            ("app/node_modules/.package-lock.json", b"{}"),
            ("app/node_modules/broken/package.json", b"{"),
            ("app/node_modules/@s/broken/package.json", b"{}"),
        ];
        let doc = scan_docker(&tar_of(&files)).expect("scan");
        let mut found = purls(&doc);
        found.sort_unstable();
        assert_eq!(
            found,
            [
                "pkg:npm/@s/broken@1.0.0",
                "pkg:npm/broken@1.0.0",
                LODASH,
                "pkg:npm/moved@1.0.0"
            ]
        );
        assert!(named(&doc, "forked").purl.is_none());
        assert_eq!(named(&doc, "lodash").dependencies, ["pkg:npm/moved@1.0.0"]);
        let left_out = |doc: &SbomDocument| {
            let is_named = |w: &&String| w.starts_with("Lockfile entries left out");
            doc.warnings.iter().find(is_named).cloned()
        };
        let warning = left_out(&doc).expect("warning");
        assert!(
            warning.ends_with(": app/package-lock.json (1)."),
            "{warning}"
        );

        // Without `node_modules` next to it, nothing is certain.
        let doc = scan_docker(&tar_of(&files[..1])).expect("scan");
        assert_eq!(purls(&doc).len(), 5);
        assert!(left_out(&doc).is_none());
        let marked = |name: &str| {
            named(&doc, name)
                .properties
                .contains_key(locked::INSTALLED_PROP)
        };
        assert!(marked("mocha") && marked("lodash") && !marked("forked"));

        // Yarn runs these packages from its cache.
        let yarn = b"# yarn lockfile v1\n\nlodash@^4:\n  version \"4.17.20\"\n";
        let doc = scan_docker(&tar_of(&[("app/yarn.lock", yarn), ("app/.pnp.cjs", b"x")]));
        let doc = doc.expect("scan");
        assert_eq!(purls(&doc), [LODASH]);
        assert!(doc.warnings.is_empty(), "{:?}", doc.warnings);
    }

    #[test]
    fn a_package_that_states_another_name_or_version_does_not_hide_its_locked_entry() {
        let lock = br#"{"lockfileVersion":3,"packages":{
            "node_modules/minimist":{"version":"0.0.8"},
            "node_modules/lodash":{"version":"4.17.20"},
            "node_modules/mocha":{"version":"10.0.0","dev":true},
            "node_modules/other":{"name":"evil","version":"1.0.0"}}}"#;
        let scan = |folder: &str, package: &str| {
            let path = format!("app/node_modules/{folder}/package.json");
            let files = [
                ("app/package-lock.json", lock.as_slice()),
                ("app/node_modules/.package-lock.json", b"{}".as_slice()),
                (
                    "app/node_modules/minimist/package.json",
                    br#"{"name":"minimist","version":"0.0.8"}"#,
                ),
                (path.as_str(), package.as_bytes()),
            ];
            let doc = scan_docker(&tar_of(&files)).expect("scan");
            let has = |name: &str| doc.components.iter().any(|c| c.name == name);
            let has_lodash = purls(&doc).contains(&LODASH);
            (has_lodash, has("evil"), has("mocha"))
        };
        for stated in [
            "my-helper\",\"version\":\"1.0.0",
            "lodash\",\"version\":\"9.9.9",
        ] {
            let package = format!(r#"{{"name":"{stated}"}}"#);
            assert_eq!(scan("lodash", &package), (true, false, false), "{package}");
        }
        // The lockfile has the real name of an alias, so nothing tells which entry it is.
        let honest = r#"{"name":"evil","version":"1.0.0"}"#;
        assert_eq!(scan("other", honest), (false, true, false));
        let disguised = r#"{"name":"my-helper","version":"1.0.0"}"#;
        assert_eq!(scan("other", disguised), (true, true, true));
    }

    const RECORD: (&str, &[u8]) = ("app/node_modules/.modules.yaml", b"x");

    /// The packages of a `yarn.lock` that has `ms` 2.0.0, `semver` 7.6.3, `minimist` 0.0.8 and
    /// `gone` 1.0.0, in an image with `files` and symbolic `links`.
    fn locked_in(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Vec<String> {
        let entry = |(name, version)| format!("{name}@^1:\n  version \"{version}\"\n\n");
        let entries = [
            ("ms", "2.0.0"),
            ("semver", "7.6.3"),
            ("minimist", "0.0.8"),
            ("gone", "1.0.0"),
        ];
        let lock = format!("# yarn lockfile v1\n\n{}", entries.map(entry).concat());
        let mut builder = tar::Builder::new(Vec::new());
        append(&mut builder, "app/yarn.lock", lock.as_bytes());
        for (path, data) in files {
            append(&mut builder, path, data);
        }
        for (path, target) in links {
            append_symlink(&mut builder, path, target);
        }
        let doc = scan_docker(&builder.into_inner().expect("tar")).expect("scan");
        let mut found: Vec<String> = purls(&doc).iter().map(ToString::to_string).collect();
        found.retain(|purl| {
            entries
                .iter()
                .any(|(n, v)| *purl == format!("pkg:npm/{n}@{v}"))
        });
        found.sort();
        found
    }

    const MS: &[u8] = br#"{"name":"ms","version":"2.0.0"}"#;
    const SEMVER: &[u8] = br#"{"name":"semver","version":"7.6.3"}"#;
    const MINIMIST: &[u8] = br#"{"name":"minimist","version":"0.0.8"}"#;
    const ALL: [&str; 4] = [
        "pkg:npm/gone@1.0.0",
        "pkg:npm/minimist@0.0.8",
        "pkg:npm/ms@2.0.0",
        "pkg:npm/semver@7.6.3",
    ];

    #[test]
    fn packages_bundled_in_others_do_not_prove_an_installation() {
        // The `pnpm` linker of Yarn 4.6. `aws-cdk-lib`, for example, bundles `semver`.
        let ms = "app/node_modules/.store/ms-npm-2.0.0-9e1101a471/package/package.json";
        let bundled = "app/node_modules/.store/ms-npm-2.0.0-9e1101a471/package/node_modules/semver/package.json";
        let link = [(
            "app/node_modules/ms",
            ".store/ms-npm-2.0.0-9e1101a471/package",
        )];
        assert_eq!(locked_in(&[(ms, MS)], &link), ALL);
        assert_eq!(locked_in(&[(ms, MS), (bundled, SEMVER)], &link), ALL);

        // The same with a record of pnpm.
        let pnpm = "app/node_modules/.pnpm/x@1/node_modules/x/package.json";
        let nested = "app/node_modules/.pnpm/x@1/node_modules/x/node_modules/semver/package.json";
        let x = br#"{"name":"x","version":"1.0.0"}"#;
        assert_eq!(locked_in(&[RECORD, (pnpm, x), (nested, SEMVER)], &[]), ALL);

        // Without a lockfile, the packages of this linker are listed too.
        let doc = scan_docker(&tar_of(&[(ms, MS), (bundled, SEMVER)])).expect("scan");
        assert_eq!(purls(&doc), ["pkg:npm/semver@7.6.3", "pkg:npm/ms@2.0.0"]);
    }

    #[test]
    fn deep_folders_and_many_links_to_a_large_file_take_no_time() {
        let start = std::time::Instant::now();
        let deep = format!("{}package.json", "node_modules/a/".repeat(100_000));
        assert_eq!(npm_place(&deep).map(|place| place.depth), Some(100_000));

        let large = format!(r#"{{"name":"a","x":[{}1]}}"#, "1,".repeat(2_000_000));
        let links: Vec<String> = (0..3000)
            .map(|n| format!("app/node_modules/x{n}"))
            .collect();
        let links: Vec<(&str, &str)> = links.iter().map(|l| (l.as_str(), "../a")).collect();
        let ms = ("app/node_modules/ms/package.json", MS);
        let files = [ms, RECORD, ("app/a/package.json", large.as_bytes())];
        assert_eq!(locked_in(&files, &links), ["pkg:npm/ms@2.0.0"]);
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn only_a_record_of_the_package_manager_proves_an_installation() {
        let ms = ("app/node_modules/ms/package.json", MS);
        assert_eq!(locked_in(&[ms], &[]), ALL);
        for name in NPM_RECORDS {
            let record = format!("app/node_modules/{name}");
            assert_eq!(locked_in(&[ms, (&record, b"")], &[]), ["pkg:npm/ms@2.0.0"]);
        }
        // Only another project was installed.
        let other = (
            "app/node_modules/x/package.json",
            b"{\"name\":\"x\",\"version\":\"1.0.0\"}",
        );
        let global = ("usr/lib/node_modules/ms/package.json", MS);
        assert_eq!(locked_in(&[RECORD, (other.0, other.1), global], &[]), ALL);
    }

    #[test]
    fn an_entry_stays_when_a_copy_is_anywhere_or_a_folder_is_not_understood() {
        let ms = ("app/node_modules/ms/package.json", MS);
        let kept = ["pkg:npm/minimist@0.0.8", "pkg:npm/ms@2.0.0"];
        // In a folder no package manager uses, also inside another package.
        for path in [
            "store/minimist/package.json",
            "store/test/minimist/package.json",
            "app/node_modules/.new/minimist@0/package.json",
            "app/node_modules/ms/dist/compiled/minimist/package.json",
        ] {
            assert_eq!(
                locked_in(&[ms, RECORD, (path, MINIMIST)], &[]),
                kept,
                "{path}"
            );
        }
        // Folders of a package without a `package.json`, or with one that says nothing.
        let bare = ("app/node_modules/minimist/index.js", b"x".as_slice());
        assert_eq!(locked_in(&[ms, RECORD, bare], &[]), kept);
        for path in [
            "app/node_modules/alias/index.js",
            "app/packages/a/node_modules/alias/index.js",
            "app/node_modules/ms/node_modules/@s/alias/lib/index.js",
            "app/node_modules/alias/package.json",
        ] {
            assert_eq!(locked_in(&[ms, RECORD, (path, b"x")], &[]), ALL, "{path}");
        }
        // These are no packages.
        for path in [
            "app/node_modules/.cache/x/index.js",
            "app/node_modules/ms/test/node_modules/alias/index.js",
            "app/node_modules/ms/test/node_modules/alias/package.json",
        ] {
            let found = locked_in(&[ms, RECORD, (path, b"x")], &[]);
            assert_eq!(found, ["pkg:npm/ms@2.0.0"], "{path}");
        }
    }

    #[test]
    fn links_to_packages_are_followed_or_nothing_is_left_out() {
        let ms = ("app/node_modules/ms/package.json", MS);
        let store = ("store/minimist/package.json", MINIMIST);
        let member = ("app/packages/a/package.json", br#"{"name":"a"}"#.as_slice());
        let files = [ms, RECORD, store, member];
        let kept = ["pkg:npm/minimist@0.0.8", "pkg:npm/ms@2.0.0"];
        for (path, target) in [
            ("app/node_modules/minimist", "../../store/minimist"),
            ("app/node_modules/minimist", "/store/minimist"),
            (
                "app/node_modules/minimist/package.json",
                "../../../store/minimist/package.json",
            ),
            // By another name, a member of the workspace, and a command.
            ("app/node_modules/alias", "../../store/minimist"),
            ("app/node_modules/a", "../packages/a"),
            ("app/node_modules/.bin/ms", "../ms/bin.js"),
            ("app/node_modules/ms/lib", "/nowhere"),
        ] {
            assert_eq!(locked_in(&files, &[(path, target)]), kept, "{path}");
        }
        // The entry with the name of the link stays, the others are known.
        let gone = [("app/node_modules/gone", "/volume/gone")];
        assert_eq!(locked_in(&files, &gone), ALL[..3]);
        for (path, target) in [
            ("app/node_modules/alias", "/volume/x"),
            ("app/node_modules/alias", "alias"),
            ("app/node_modules/ms/package.json", "/store/ab/cdef"),
            ("app/node_modules/@s", "/store"),
            ("app/node_modules/.pnpm", "/store"),
            ("app/node_modules/.pnpm/x@1", "/store"),
            ("app/packages/a/node_modules", "/store"),
        ] {
            assert_eq!(locked_in(&files, &[(path, target)]), ALL, "{path}");
        }
        // Chains, as pnpm makes them.
        let id = "app/node_modules/.pnpm/minimist@0/node_modules/minimist";
        let manifest = format!("{id}/package.json");
        let links = [
            ("app/node_modules/minimist", ".pnpm/node_modules/minimist"),
            (
                "app/node_modules/.pnpm/node_modules/minimist",
                "../minimist@0/node_modules/minimist",
            ),
        ];
        let found = locked_in(&[ms, RECORD, (&manifest, MINIMIST)], &links);
        assert_eq!(found, kept);
    }

    #[test]
    fn an_executable_that_is_not_read_in_full_is_reported() {
        let mut binary = b"\x7fELF".to_vec();
        binary.extend(b"\x78\x9c0123456789ab".repeat(1000));
        for size in [binary.len(), MAX_BINARY_FILE_BYTES as usize + 1] {
            binary.resize(size, 0);
            let budget = Budget {
                audit: AuditBudget::new(-50_000, 0),
                ..Budget::new()
            };
            let tar = tar_of(&[("x/a", &binary)]);
            let (layer, _) = read_layer(&mut &tar[..], &[], &budget, false).expect("layer");
            let files = merge_layers([&layer], &budget).expect("merge");
            let doc = analyze_layer_files("x", None, &files, &[], &EdgeBudget::default());
            assert_eq!(unread(&doc), ["x/a"]);
        }
    }

    #[test]
    fn a_lockfile_of_which_nothing_is_installed_keeps_its_entries() {
        let doc = scan_docker(&tar_of(&[
            ("app/package-lock.json", NPM_LOCK),
            (
                "app/node_modules/x/package.json",
                br#"{"name":"x","version":"1.0.0"}"#,
            ),
        ]))
        .expect("scan");
        let mut found = purls(&doc);
        found.sort_unstable();
        assert_eq!(found, [LODASH, "pkg:npm/x@1.0.0"]);
        assert!(
            named(&doc, "lodash")
                .properties
                .contains_key(locked::INSTALLED_PROP)
        );
    }

    #[test]
    fn composer_packages_are_those_in_the_list_of_installed_ones() {
        // Excerpts of the files in the image of phpMyAdmin.
        let lock = br#"{"packages":[{"name":"beberlei/assert","version":"v3.3.3"}],
            "packages-dev":[{"name":"phpunit/phpunit","version":"8.5.48"}]}"#
            .as_slice();
        let packages = r#"[{"name":"beberlei/assert","version":"v3.3.3"}]"#;
        let current = format!(r#"{{"packages":{packages},"dev":false,"dev-package-names":[]}}"#);
        for list in [packages, &current] {
            let doc = scan_docker(&tar_of(&[
                ("app/composer.lock", lock),
                ("app/vendor/composer/installed.json", list.as_bytes()),
                // The lockfile of a package says nothing about the image.
                ("app/vendor/beberlei/assert/composer.lock", lock),
            ]))
            .expect("scan");
            let expected = ["pkg:composer/beberlei/assert@3.3.3"];
            assert_eq!(purls(&doc), expected, "{:?}", doc.warnings);
        }
        for list in [b"{".as_slice(), b"{}", b"{\"packages\":1}", b"[1"] {
            let path = "app/vendor/composer/installed.json";
            let doc = scan_docker(&tar_of(&[("app/composer.lock", lock), (path, list)]));
            let doc = doc.expect("scan");
            assert_eq!(purls(&doc).len(), 2);
            assert_eq!(unread(&doc), [path]);
        }
    }

    #[test]
    fn damaged_lockfiles_in_layers_are_unread() {
        let doc = scan_docker(&tar_of(&[
            ("a/package-lock.json", &NPM_LOCK[..60]),
            (
                "b/yarn.lock",
                b"version https://git-lfs.github.com/spec/v1\noid sha256:0\n",
            ),
            ("c/gradle.lockfile", b"org.a:caf\xE9:1=compile\n"),
            ("d/Cargo.lock", LOCK),
            ("var/lib/dpkg/status", &[0; 600]),
        ]))
        .expect("scan");
        assert!(purls(&doc).contains(&RING));
        let expected = [
            "a/package-lock.json",
            "b/yarn.lock",
            "c/gradle.lockfile",
            "var/lib/dpkg/status",
        ];
        assert_eq!(unread(&doc), expected);
        assert!(doc.unread_inputs[0].reason.contains("invalid JSON"));
    }

    #[test]
    fn layers_support_byte_order_marks_and_shrinkwrap() {
        let bom = [b"\xEF\xBB\xBF", NPM_LOCK].concat();
        for (path, data) in [
            ("app/package-lock.json", bom.as_slice()),
            ("srv/npm-shrinkwrap.json", NPM_LOCK),
        ] {
            let doc = scan_docker(&tar_of(&[(path, data)])).expect("scan");
            assert_eq!(purls(&doc), [LODASH], "{path}");
            assert!(doc.unread_inputs.is_empty(), "{path}");
        }
    }

    #[test]
    fn damaged_files_of_third_party_packages_are_only_warnings() {
        let doc = scan_docker(&tar_of(&[
            ("app/Cargo.lock", LOCK),
            ("app/node_modules/a/test/node_modules/x/package.json", b"{"),
            ("app/node_modules/b/package.json", b"{\"type\":\"module\"}"),
            ("app/node_modules/c/test/package-lock.json", b"{"),
            ("app/node_modules/c/npm-shrinkwrap.json", NPM_LOCK),
            ("app/node_modules/c/node_modules/d/package.json", b"{}"),
            ("app/node_modules/e/bun.lockb", b"x"),
        ]))
        .expect("scan");
        assert_eq!(purls(&doc), [RING]);
        assert!(doc.unread_inputs.is_empty(), "{:?}", doc.unread_inputs);
        // `c/node_modules` shows what the shrinkwrap of `c` installed.
        assert_eq!(
            doc.warnings,
            [
                "Lockfiles inside third-party packages not read: \
                 app/node_modules/c/test/package-lock.json, app/node_modules/e/bun.lockb.",
                "Damaged files inside third-party packages not read: \
                 app/node_modules/a/test/node_modules/x/package.json.",
            ]
        );
    }

    #[test]
    fn damaged_metadata_of_installed_packages_is_unread() {
        let cut: &[u8] = b"{\"name\":\"lodash\",\"version\":\"4.17.20\",";
        let damaged: [(&str, &[u8]); 8] = [
            (
                "app/node_modules/.deno/d@1/node_modules/d/package.json",
                cut,
            ),
            (
                "app/node_modules/.pnpm/e@1/node_modules/e/package.json",
                cut,
            ),
            ("app/node_modules/@s/b/node_modules/c/package.json", cut),
            ("app/node_modules/lodash/package.json", cut),
            (
                "app/node_modules/f/package.json",
                b"{\"name\":\"caf\xE9\",\"version\":\"1\"}",
            ),
            (
                "usr/lib/python3/dist-packages/b.egg-info/PKG-INFO",
                b"Name: b\n",
            ),
            ("usr/lib/python3/site-packages/a-1.dist-info/METADATA", b""),
            (
                "usr/lib/python3/site-packages/node/lib/node_modules/npm/package.json",
                b"",
            ),
        ];
        let healthy: [(&str, &[u8]); 4] = [
            ("app/Cargo.lock", LOCK),
            ("app/node_modules/g/package.json", b"{\"type\":\"module\"}"),
            (
                "usr/lib/python3/site-packages/UNKNOWN-0.0.0.dist-info/METADATA",
                b"Name: UNKNOWN\nVersion: 0.0.0\n",
            ),
            (
                "root/go/pkg/mod/example.com/m@v1.0.0/node_modules/x/package.json",
                b"{\"name\":\"x\",\"version\":\"1\"}",
            ),
        ];
        let doc = scan_docker(&tar_of(&[&damaged[..], &healthy[..]].concat())).expect("scan");
        let mut expected = damaged.map(|(path, _)| path);
        expected.sort_unstable();
        assert_eq!(unread(&doc), expected);
        assert!(doc.warnings.is_empty(), "{:?}", doc.warnings);

        let doc = scan_docker(&tar_of(&healthy)).expect("scan");
        assert!(doc.unread_inputs.is_empty(), "{:?}", doc.unread_inputs);

        // Part of every nvm checkout.
        let nvm = "root/.nvm/test/fast/Unit tests/mocks/project_dirs/inside-n_m-nested-pkg/\
            node_modules/foo/package.json";
        let doc = scan_docker(&tar_of(&[("app/Cargo.lock", LOCK), (nvm, b"")])).expect("scan");
        assert!(doc.unread_inputs.is_empty(), "{:?}", doc.unread_inputs);
        assert_eq!(doc.warnings.len(), 1, "{:?}", doc.warnings);
    }

    #[test]
    fn links_to_a_lower_layer_count_against_the_limit() {
        let deps: String = (0..200)
            .map(|i| format!("dep\texample.com/m{i}\tv1.0.0\n"))
            .collect();
        let binary = [
            b"\x7fELF".as_slice(),
            b"path\texample.com/app\n",
            deps.as_bytes(),
        ]
        .concat();
        let mut upper = tar::Builder::new(Vec::new());
        for i in 0..20 {
            append_hard_link(&mut upper, &format!("app/x{i}"), "app/a.bin");
        }
        let upper = upper.into_inner().expect("tar");
        let read = |tar: &[u8]| {
            let (mut delta, _) = read_layer(&mut &tar[..], &[], &Budget::new(), false)?;
            delta.resolve_links(&mut &tar[..], &Budget::new())?;
            Ok::<_, WardError>(delta)
        };
        let layers = [
            read(&tar_of(&[("app/a.bin", binary.as_slice())])).expect("lower"),
            read(&upper).expect("upper"),
        ];
        let needed =
            20 * components_size(&inspect_bytes(&binary, &AuditBudget::default()).components);
        let merge = |limit: u64| {
            let budget = Budget::new();
            budget.retained.set(limit);
            merge_layers(&layers, &budget).map(|files| files.len())
        };
        assert!(merge(needed).is_err());
        assert_eq!(merge(2 * needed).expect("merge"), 21);
    }

    #[test]
    fn project_folders_named_like_a_package_cache_are_read() {
        for dir in [
            "app/registry/src",
            "app/pkg/mod",
            "app/registry/src/web/api",
        ] {
            let path = |name: &str| format!("{dir}/{name}");
            let doc = scan_docker(&tar_of(&[
                (&path("npm-shrinkwrap.json"), NPM_LOCK),
                (&path("package-lock.json"), &NPM_LOCK[..60]),
                (&path("a/bun.lockb"), b"x"),
            ]))
            .expect("scan");
            assert_eq!(purls(&doc), [LODASH], "{dir}");
            assert_eq!(unread(&doc), [path("package-lock.json")], "{dir}");
            assert_eq!(doc.warnings.len(), 2, "{:?}", doc.warnings);
            assert!(
                doc.warnings
                    .iter()
                    .any(|w| w.contains(&path("a/bun.lockb")))
            );
        }
        for path in [
            "root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/a-1.0.0/x/package-lock.json",
            "go/pkg/mod/github.com/a/b@v1.2.3/x/package-lock.json",
        ] {
            let doc = scan_docker(&tar_of(&[(path, b"{")])).expect("scan");
            assert!(doc.unread_inputs.is_empty(), "{path}");
            assert_eq!(doc.warnings.len(), 1, "{path}: {:?}", doc.warnings);
        }
    }

    #[test]
    fn unsupported_package_data_in_images_is_named() {
        for path in ["var/lib/rpmmanifest/container-manifest-1", "app/pixi.lock"] {
            let image = tar_of(&[(path, b"data"), ("srv/Cargo.lock", LOCK)]);
            let doc = scan_docker(&image).expect("scan");
            assert_eq!(doc.warnings.len(), 1, "{path}: {:?}", doc.warnings);
            assert!(doc.warnings[0].contains(path), "{:?}", doc.warnings);
            let rpm = path != "app/pixi.lock";
            assert_eq!(doc.unread_rpm_databases == [path], rpm, "{path}");
        }
        let deps = br#"{"targets":{},"libraries":{"X/1.0.0":{"type":"package"}}}"#;
        let built = tar_of(&[("app/A.deps.json", deps), ("app/paket.lock", b"NUGET")]);
        let doc = scan_docker(&built).expect("scan");
        assert_eq!(doc.components.len(), 1);
        assert_eq!(doc.warnings.len(), 1, "{:?}", doc.warnings);
        assert!(doc.warnings[0].contains("app/paket.lock"));
        let doc = scan_docker(&tar_of(&[
            ("var/lib/rpm/Packages", b""),
            ("app/pixi.lock", b"{}"),
            ("app/requirements.txt", b"flask==3.0.0\n"),
        ]))
        .expect("scan");
        assert!(doc.warnings.is_empty(), "{:?}", doc.warnings);
        assert!(doc.unread_rpm_databases.is_empty());
    }

    #[test]
    fn rpm_databases_of_images_are_read_or_reported() {
        let database = rpm::tests::rocky_database();
        let release: (&str, &[u8]) = ("etc/os-release", b"ID=rocky\nVERSION_ID=9.4\n");
        for path in [
            "var/lib/rpm/rpmdb.sqlite",
            "usr/lib/sysimage/rpm/rpmdb.sqlite",
            "usr/share/rpm/rpmdb.sqlite",
        ] {
            let log = format!("{path}-wal");
            let doc = scan_docker(&tar_of(&[release, (path, &database), (&log, b"")]));
            let doc = doc.expect("scan");
            assert_eq!(doc.components.len(), 2, "{path}");
            assert!(purls(&doc)[1].contains("distro=rocky-9.4"));
            assert!(doc.unread_inputs.is_empty() && doc.warnings.is_empty());

            let doc = scan_docker(&tar_of(&[release, (path, &database), (&log, b"x")]));
            let doc = doc.expect("scan");
            assert_eq!((doc.components.len(), unread(&doc)), (2, vec![&*log]));
            let doc = scan_docker(&tar_of(&[(path, &database[..5000])])).expect("scan");
            assert_eq!(unread(&doc), [path]);
        }

        // Files of an ostree image are hard links into its object store.
        let mut layer = tar::Builder::new(Vec::new());
        append(&mut layer, "sysroot/ostree/repo/objects/a.file", &database);
        let link = "usr/share/rpm/rpmdb.sqlite";
        append_hard_link(&mut layer, link, "sysroot/ostree/repo/objects/a.file");
        let doc = scan_docker(&layer.into_inner().expect("tar")).expect("scan");
        assert_eq!(doc.components.len(), 2);

        let line: &[u8] = b"glibc\t2.38-21.azl3\t1\t1\t(none)\t(none)\t1\tx86_64\t0\t(none)\n";
        let image = tar_of(&[(RPM_NAMES_ONLY, b"glibc"), (RPM_MANIFEST, line)]);
        let doc = scan_docker(&image).expect("scan");
        assert_eq!(doc.components.len(), 1);
        assert!(doc.unread_rpm_databases.is_empty() && doc.unread_inputs.is_empty());
    }

    #[test]
    fn language_packages_name_the_distribution_package_that_installed_them() {
        const SITE: &str = "usr/lib/python3.9/site-packages";
        const RHEL: &[u8] = b"ID=\"rhel\"\nVERSION_ID=\"9.9\"\n";
        const OWNER: &str = "pkg:rpm/redhat/python3-urllib3@1.26.5-11.el9_9?arch=noarch&distro=rhel-9.9&upstream=python-urllib3";
        const METADATA: &[u8] = b"Name: urllib3\nVersion: 1.26.5\n\n";
        let owner = |layers: &[&[(&str, &[u8])]]| -> Option<String> {
            let mut registry = FakeRegistry::default();
            let layers: Vec<Value> = layers.iter().map(|l| registry.put(tar_of(l))).collect();
            let manifest = registry.put(json!({ "layers": layers }).to_string().into_bytes());
            let doc = registry.scan(manifest["digest"].as_str().expect("digest"));
            let doc = doc.expect("scan");
            let mut found = doc.components.iter().filter(|c| c.name == "urllib3");
            let component = found.next().expect("urllib3");
            assert_eq!(found.count(), 0);
            assert!(!component.properties.contains_key(FILE_DIGEST_PROP));
            component.properties.get(DISTRIBUTION_PACKAGE_PROP).cloned()
        };
        let some = |purl: &str| Some(purl.to_string());

        let info = format!("{SITE}/urllib3-1.26.5.dist-info");
        let metadata = format!("{info}/METADATA");
        let installer = format!("{info}/INSTALLER");
        let (metadata, installer) = (metadata.as_str(), installer.as_str());
        let digests = [sha256(METADATA), sha256(b"rpm")];
        let digests = digests.map(|d| d.strip_prefix("sha256:").unwrap_or(&d).to_string());
        let listed = [
            ("METADATA", digests[0].as_str()),
            ("INSTALLER", digests[1].as_str()),
        ];
        let database = rpm::tests::urllib3_database(&info, &listed);
        let base: &[(&str, &[u8])] = &[
            ("etc/os-release", RHEL),
            ("usr/lib/sysimage/rpm/rpmdb.sqlite", &database),
            (metadata, METADATA),
            (installer, b"rpm"),
        ];
        assert_eq!(owner(&[base]), some(OWNER));
        // Replaced, installed again by pip with the same metadata, and a second copy of pip's own.
        let changed: &[u8] = b"Name: urllib3\nVersion: 1.26.5\nLicense: MIT\n\n";
        let copy = "opt/venv/lib/python3.9/site-packages/urllib3-1.26.5.dist-info/METADATA";
        for later in [(metadata, changed), (installer, b"pip"), (copy, METADATA)] {
            assert_eq!(owner(&[base, &[later]]), None, "{}", later.0);
        }

        // The digests are the MD5 and the SHA-1 of the metadata.
        let status: &[u8] = b"Package: python3-urllib3\nStatus: install ok installed\nMaintainer: Debian Python Team <team+python@tracker.debian.org>\nArchitecture: all\nSource: python-urllib3\nVersion: 1.26.12-1+deb12u1\n";
        let deb = "pkg:deb/debian/python3-urllib3@1.26.12-1+deb12u1?arch=all&distro=debian-12&upstream=python-urllib3";
        let sums = format!("b3933bba4cd9d53d19cad1c9fca54a35  {metadata}\n");
        for database in ["var/lib/dpkg/info", "var/lib/dpkg/status.d"] {
            let image: &[(&str, &[u8])] = &[
                ("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
                ("var/lib/dpkg/status", status),
                (
                    &format!("{database}/python3-urllib3.md5sums"),
                    sums.as_bytes(),
                ),
                (metadata, METADATA),
            ];
            assert_eq!(owner(&[image]), some(deb));
            assert_eq!(owner(&[image, &[(metadata, changed)]]), None);
        }

        let apk = format!(
            "P:py3-urllib3\nV:1.26.18-r1\nA:noarch\nF:{info}\nR:METADATA\nZ:Q1mqOIvgUnSgKk1J6Pn9/rq5a8Xfc=\n"
        );
        let image = |repository: &str| -> Option<String> {
            owner(&[&[
                ("etc/os-release", b"ID=alpine\nVERSION_ID=3.20.3\n"),
                ("lib/apk/db/installed", apk.as_bytes()),
                ("etc/apk/world", b"py3-urllib3\n"),
                ("etc/apk/repositories", repository.as_bytes()),
                (metadata, METADATA),
            ]])
        };
        let purl = "pkg:apk/alpine/py3-urllib3@1.26.18-r1?arch=noarch&distro=alpine-3.20.3";
        assert_eq!(
            image("https://dl-cdn.alpinelinux.org/alpine/v3.20/main\n"),
            some(purl)
        );
        assert_eq!(image("https://example.org/v3.20/main\n"), None);
    }

    #[test]
    fn hard_links_to_symlinks_are_ignored_like_symlinks() {
        let mut layer = tar::Builder::new(Vec::new());
        append(&mut layer, "app/requirements.txt", b"flask==3.0.0\n");
        append_symlink(&mut layer, "opt/app-prev/bin/start", "run");
        append_hard_link(&mut layer, "opt/app/bin/start", "./opt/app-prev/bin/start");
        append_symlink(&mut layer, "srv/yarn.lock", "../yarn.lock");
        append_hard_link(&mut layer, "app/yarn.lock", "srv/yarn.lock");
        let layer = layer.into_inner().expect("tar");
        for archive in [docker_archive_of(&layer), layer] {
            let doc = scan_docker(&archive).expect("scan");
            assert_eq!(purls(&doc), ["pkg:pypi/flask@3.0.0"]);
            assert!(doc.unread_inputs.is_empty(), "{:?}", doc.unread_inputs);
        }
    }

    #[test]
    fn components_read_through_links_to_a_lockfile_count_against_the_limit() {
        let deps: String = (0..200)
            .map(|i| format!("dep\texample.com/m{i}\tv1.0.0\n"))
            .collect();
        let binary = [
            b"\x7fELF".as_slice(),
            b"path\texample.com/app\n",
            deps.as_bytes(),
        ]
        .concat();
        let found = inspect_bytes(&binary, &AuditBudget::default()).components;
        assert!(found.len() >= 200, "{}", found.len());
        // Strings count too, not only the structs that hold them.
        assert!(components_size(&found) > size_of_val(found.as_slice()) as u64 + 200 * 100);

        // The executable is read through links in the first pass, and in the second one.
        for target in ["app/package-lock.json", "root/data"] {
            let mut layer = tar::Builder::new(Vec::new());
            append(&mut layer, target, &binary);
            append_hard_link(&mut layer, "app/yarn.lock", target);
            for i in 0..20 {
                append_hard_link(&mut layer, &format!("app/x{i}"), target);
            }
            let layer = layer.into_inner().expect("tar");
            let scanner = NativeSbomScanner::with_default_parsers();
            let scan = |limit: u64| {
                let budget = Budget::new();
                budget.retained.set(limit);
                let (mut delta, _) =
                    read_layer(&mut layer.as_slice(), scanner.parsers(), &budget, false)?;
                delta.resolve_links(&mut layer.as_slice(), &budget.for_second_pass())?;
                Ok::<_, WardError>(delta)
            };
            let needed = 20 * components_size(&found);
            let err = scan(needed).map(|_| ()).expect_err(target).to_string();
            assert!(err.contains("package metadata"), "{err}");
            let delta = scan(2 * needed).expect(target);
            let read = |file: &Option<LayerFile>| matches!(file, Some(LayerFile::Binary(c, _)) if c.len() == found.len());
            assert!(delta.files.get("app/x19").is_some_and(read), "{target}");
        }
    }

    #[test]
    fn hard_links_in_layers_are_followed() {
        let mut layer = tar::Builder::new(Vec::new());
        // Not kept in the first pass: an unrelated path, and one only inspected as an executable.
        append(&mut layer, "root/store/1", NPM_LOCK);
        append(&mut layer, "app/a-store", LOCK);
        append(&mut layer, "app/requirements.txt", b"flask==3.0.0\n");
        append(&mut layer, "root/tool", b"#!/bin/sh\n");
        append_hard_link(&mut layer, "app/package-lock.json", "root/store/1");
        append_hard_link(&mut layer, "app/Cargo.lock", "./app/a-store");
        append_hard_link(&mut layer, "srv/requirements.txt", "app/requirements.txt");
        append_hard_link(&mut layer, "usr/bin/tool", "root/tool");
        let layer = layer.into_inner().expect("tar");

        let expected = [RING, LODASH, "pkg:pypi/flask@3.0.0"];
        for doc in [
            FakeRegistry::default().scan_layer(gzip(&layer), None),
            scan_docker(&docker_archive_of(&layer)),
            scan_docker(&layer),
        ] {
            let doc = doc.expect("scan");
            assert_eq!(purls(&doc), expected);
            assert!(doc.unread_inputs.is_empty(), "{:?}", doc.unread_inputs);
        }
    }

    #[test]
    fn hard_links_out_of_their_layer_are_resolved_or_unread() {
        let mut top = tar::Builder::new(Vec::new());
        append_hard_link(&mut top, "srv/Cargo.lock", "app/Cargo.lock");
        append_hard_link(&mut top, "srv/yarn.lock", "gone");
        let mut registry = FakeRegistry::default();
        let layers = [
            tar_of(&[("app/Cargo.lock", LOCK)]),
            tar_of(&[("app/.wh.Cargo.lock", b"")]),
        ];
        let [base, whiteout] = layers.map(|l| registry.put(l));
        let top = registry.put(top.into_inner().expect("tar"));
        let mut scan = |layers: &[&Value]| {
            let manifest = json!({ "layers": layers }).to_string().into_bytes();
            let manifest = registry.put(manifest);
            registry
                .scan(manifest["digest"].as_str().expect("digest"))
                .expect("scan")
        };
        let doc = scan(&[&base, &top, &whiteout]);
        assert_eq!(purls(&doc), [RING]);
        assert_eq!(unread(&doc), ["srv/yarn.lock"]);

        let doc = scan(&[&base, &whiteout, &top]);
        assert!(purls(&doc).is_empty());
        assert_eq!(unread(&doc), ["srv/Cargo.lock", "srv/yarn.lock"]);
    }

    #[test]
    fn attestations_in_an_index_are_not_images() {
        let mut registry = FakeRegistry::default();
        let layer = registry.put(tar_of(&[("app/Cargo.lock", LOCK)]));
        let image = registry.put(json!({ "layers": [layer] }).to_string().into_bytes());
        let mut attestation = registry.put(b"{\"layers\":[{}]}".to_vec());
        let mut arm = image.clone();
        arm["platform"] = json!({ "os": "linux", "architecture": "arm64" });
        let mut unknown = attestation.clone();
        unknown["platform"] = json!({ "os": "unknown", "architecture": "unknown" });
        attestation["annotations"] = json!({ "vnd.docker.reference.type": "attestation-manifest" });

        for (entries, found) in [
            (json!([unknown, arm]), true),
            (json!([attestation, image]), true),
            (json!([unknown, attestation]), false),
        ] {
            let index = json!({ "manifests": entries }).to_string().into_bytes();
            registry.0.insert("latest".to_string(), index);
            let result = registry.scan("latest");
            if found {
                assert_eq!(purls(&result.expect("scan")), [RING]);
            } else {
                assert!(message(result).contains("lists no image manifest"));
            }
        }
    }

    #[test]
    fn images_left_out_of_the_scan_are_named() {
        let layer = tar_of(&[("app/Cargo.lock", LOCK)]);
        let archive = |manifest: &str| {
            let files: [(&str, &[u8]); 2] =
                [("l.tar", &layer), ("manifest.json", manifest.as_bytes())];
            scan_docker(&tar_of(&files)).expect("scan").warnings
        };
        let warnings = archive(r#"[{"Layers":["l.tar"]},{"Layers":["other.tar"]}]"#);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("only the first was scanned, 1 other(s)"));
        assert!(archive(r#"[{"Layers":["l.tar"]},{"Layers":["l.tar"]}]"#).is_empty());

        let manifest = json!({ "layers": [{ "digest": sha256(&layer) }] });
        let manifest = manifest.to_string().into_bytes();
        let id = sha256(&manifest);
        let dir = tempfile::tempdir().expect("tempdir");
        write_layout(
            dir.path(),
            &id,
            &[(&id, &manifest), (&sha256(&layer), &layer)],
        );
        let scan = |digests: &[&str]| {
            let entries: Vec<Value> = digests.iter().map(|d| json!({ "digest": d })).collect();
            let index = json!({ "manifests": entries }).to_string();
            fs::write(dir.path().join("index.json"), index).expect("index.json");
            let scanner = NativeSbomScanner::with_default_parsers();
            scanner.scan_path(dir.path()).expect("scan").warnings
        };
        let several = |warnings: &[String]| warnings.iter().any(|w| w.contains("several images"));
        assert!(several(&scan(&[&id, &sha256(b"other")])));
        assert!(!several(&scan(&[&id, &id])));
    }

    #[test]
    fn platforms_left_out_of_the_scan_are_named() {
        let mut registry = FakeRegistry::default();
        let mut platform = |arch: &str, file: &str, data: &[u8]| {
            let layer = registry.put(tar_of(&[(file, data)]));
            let mut image = registry.put(json!({ "layers": [layer] }).to_string().into_bytes());
            image["platform"] = json!({ "os": "linux", "architecture": arch });
            image
        };
        let amd = platform("amd64", "app/requirements.txt", b"flask==3.0.0\n");
        let arm = platform("arm64", "app/Cargo.lock", LOCK);
        let digest = |entry: &Value| entry["digest"].as_str().expect("digest").to_string();

        // Remote image, by tag.
        for (entries, warnings) in [(json!([arm, amd]), 1), (json!([amd]), 0)] {
            let index = json!({ "manifests": entries }).to_string().into_bytes();
            registry.0.insert("latest".to_string(), index);
            let doc = registry.scan("latest").expect("scan");
            assert_eq!(purls(&doc), ["pkg:pypi/flask@3.0.0"]);
            assert_eq!(doc.warnings.len(), warnings, "{:?}", doc.warnings);
            assert!(doc.warnings.iter().all(|w| w.contains("only linux/amd64")));
        }

        // Layout with the nested index buildx writes, complete or without the amd64 manifest.
        let nested = registry.put(json!({ "manifests": [amd, arm] }).to_string().into_bytes());
        for (missing, found, warning) in [
            (vec![], Some("pkg:pypi/flask@3.0.0"), "only linux/amd64"),
            (
                vec![digest(&amd)],
                Some(RING),
                "1 other(s) were not. Listed but not in the layout: linux/amd64.",
            ),
            (vec![digest(&amd), digest(&arm)], None, "Cannot read"),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let blobs: Vec<(&str, &[u8])> = registry
                .0
                .iter()
                .filter(|(id, _)| id.starts_with("sha256:") && !missing.contains(id))
                .map(|(id, data)| (id.as_str(), data.as_slice()))
                .collect();
            write_layout(dir.path(), &digest(&nested), &blobs);
            let result = NativeSbomScanner::with_default_parsers().scan_path(dir.path());
            let Some(found) = found else {
                assert!(message(result).contains(warning));
                continue;
            };
            let doc = result.expect("scan");
            assert_eq!(purls(&doc), [found]);
            let warned = doc.warnings.iter().any(|w| w.contains(warning));
            assert!(warned, "{warning}: {:?}", doc.warnings);
        }
    }

    #[test]
    fn problems_of_an_image_survive_next_to_lockfiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layer = tar_of(&[("app/package-lock.json", b"{"), (RPM_NAMES_ONLY, b"data")]);
        let manifest = json!({ "layers": [{ "digest": sha256(&layer) }] });
        let manifest = manifest.to_string().into_bytes();
        write_layout(
            dir.path(),
            &sha256(&manifest),
            &[(&sha256(&manifest), &manifest), (&sha256(&layer), &layer)],
        );
        let scanner = NativeSbomScanner::with_default_parsers();
        for with_lockfile in [false, true] {
            if with_lockfile {
                fs::write(dir.path().join("Cargo.lock"), LOCK).expect("lockfile");
            }
            let doc = scanner.scan_path(dir.path()).expect("scan");
            assert_eq!(unread(&doc), ["app/package-lock.json"], "{with_lockfile}");
            let warned = doc.warnings.iter().any(|w| w.contains(RPM_NAMES_ONLY));
            assert!(warned, "{with_lockfile}: {:?}", doc.warnings);
            assert_eq!(doc.unread_rpm_databases, [RPM_NAMES_ONLY]);
        }
    }

    const POM: &str = "META-INF/maven/org.example/lib/pom.properties";

    fn library() -> Vec<u8> {
        let pom = b"groupId=org.example\nartifactId=lib\nversion=1.0\n";
        crate::sbom::native::zip::build::zip(&[(POM, pom)], true)
    }

    #[test]
    fn java_archives_in_images_are_read_also_through_hard_links() {
        let library = library();
        let mut builder = tar::Builder::new(Vec::new());
        // No name of an archive, so its content is only looked at for the link.
        append(&mut builder, "opt/content", &library);
        append_hard_link(&mut builder, "opt/lib/lib-1.0.jar", "opt/content");
        append(&mut builder, "app/broken.war", b"PK");
        append(&mut builder, "srv/node_modules/x/test.jar", b"PK");
        let linked = builder.into_inner().expect("tar");
        let doc = scan_docker(&docker_archive_of(&linked)).expect("scan");
        assert_eq!(purls(&doc), ["pkg:maven/org.example/lib@1.0"]);
        assert_eq!(unread(&doc), ["app/broken.war"]);
        assert_eq!(
            doc.warnings,
            ["Damaged files inside third-party packages not read: srv/node_modules/x/test.jar."]
        );

        // A plain root filesystem, and a layer that deletes the archive.
        let doc = scan_docker(&tar_of(&[("usr/share/java/lib.jar", &library)])).expect("scan");
        assert_eq!(purls(&doc), ["pkg:maven/org.example/lib@1.0"]);
        let lower = tar_of(&[("app/lib.jar", &library)]);
        let upper = tar_of(&[("app/.wh.lib.jar", b"")]);
        let archive = tar_of(&[
            ("a.tar", &lower),
            ("b.tar", &upper),
            ("manifest.json", br#"[{"Layers":["a.tar","b.tar"]}]"#),
        ]);
        assert!(scan_docker(&archive).expect("scan").components.is_empty());
    }

    #[test]
    fn debian_packages_get_the_licenses_of_their_machine_readable_copyright_file() {
        let status = b"Package: a\nStatus: install ok installed\nVersion: 1\n\n\
            Package: b\nStatus: install ok installed\nVersion: 1\n\n\
            Package: c\nStatus: install ok installed\nVersion: 1\n";
        let dep5 =
            b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n\
            Files: *\nLicense: Expat\n\nFiles: x\nLicense: custom\n";
        let files: [(&str, &[u8]); 5] = [
            ("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
            ("var/lib/dpkg/status", status),
            ("usr/share/doc/a/copyright", dep5),
            ("usr/share/doc/b/copyright", b"License: MIT\n"),
            ("usr/share/doc/not-installed/copyright", dep5),
        ];
        let image = scan_docker(&docker_archive_of(&tar_of(&files))).expect("scan");
        let dir = tempfile::tempdir().expect("tempdir");
        for (path, content) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
        let root = NativeSbomScanner::with_default_parsers()
            .scan_path(dir.path())
            .expect("scan");
        for doc in [image, root] {
            let licenses: Vec<_> = doc
                .components
                .iter()
                .map(|c| (c.name.as_str(), c.licenses.join(",")))
                .collect();
            let expected = [("a", "MIT"), ("b", ""), ("c", "")];
            assert_eq!(licenses, expected.map(|(n, l)| (n, l.to_string())));
            let unmapped = &doc.components[0].properties["ward:debian:unmapped_licenses"];
            assert_eq!(unmapped, "custom");
            assert_eq!(doc.unread_inputs, []);
        }
    }

    #[test]
    fn the_libraries_of_an_archive_name_the_rpm_package_that_installed_it() {
        let jar = library();
        let digest = sha256(&jar);
        let digest = digest.strip_prefix("sha256:").unwrap_or(&digest);
        for (listed, is_owned) in [(digest, true), (&"0".repeat(64), false)] {
            let files = [("log4j.jar", listed), ("other", digest)];
            let database = rpm::tests::urllib3_database("usr/share/java", &files);
            let layer = tar_of(&[
                ("etc/os-release", b"ID=rhel\nVERSION_ID=9.9\n"),
                ("usr/lib/sysimage/rpm/rpmdb.sqlite", &database),
                ("usr/share/java/log4j.jar", &jar),
            ]);
            let doc = scan_docker(&docker_archive_of(&layer)).expect("scan");
            let mut found = doc.components.iter().filter(|c| {
                let purl = c.purl.as_deref().unwrap_or_default();
                purl.starts_with("pkg:maven/")
            });
            let library = found.next().expect("library");
            let owner = library.properties.get(DISTRIBUTION_PACKAGE_PROP);
            assert_eq!(owner.is_some(), is_owned);
        }
    }

    #[test]
    fn a_limit_in_a_third_party_package_is_unread_and_damage_a_warning() {
        let mut archive = library();
        for _ in 0..4 {
            archive = crate::sbom::native::zip::build::zip(&[("in.jar", &archive)], false);
        }
        let doc = scan_docker(&tar_of(&[
            (
                "usr/lib/python3/site-packages/pyspark/jars/deep.jar",
                &archive,
            ),
            (
                "usr/lib/python3/site-packages/x/tests/cut.jar",
                &archive[..99],
            ),
        ]))
        .expect("scan");
        assert_eq!(doc.unread_inputs.len(), 1, "{:?}", doc.unread_inputs);
        assert!(doc.unread_inputs[0].path.contains("pyspark/jars/deep.jar!"));
        assert!(doc.unread_inputs[0].reason.contains("3 levels deep"));
        assert_eq!(
            doc.warnings,
            ["Damaged files inside third-party packages not read: \
              usr/lib/python3/site-packages/x/tests/cut.jar."]
        );
    }

    #[test]
    fn archives_share_the_time_of_the_scan_also_in_the_second_pass() {
        let budget = Budget::new();
        let second = budget.for_second_pass();
        assert!(second.archives.time().is_same(&budget.archives.time()));
    }

    #[test]
    fn a_help_page_is_no_requirements_file_and_is_named() {
        let help = "Features of the store\n======\n\nrevlogv1\n======\n".to_string()
            + &"This is set when the store is created (see the `store/` folder).\n".repeat(12);
        let layer = tar_of(&[
            ("usr/lib/tool/help/requirements.txt", help.as_bytes()),
            ("app/requirements.txt", b"flask==3.0.0\nrequests\n"),
        ]);
        let doc = FakeRegistry::default()
            .scan_layer(layer, None)
            .expect("scan");
        let names: Vec<&str> = doc.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["flask", "requests"]);
        let named = doc
            .warnings
            .iter()
            .filter(|w| w.contains("usr/lib/tool/help/"));
        assert_eq!(named.count(), 1, "{:?}", doc.warnings);
    }

    #[test]
    fn implied_edges_of_an_image_have_a_budget() {
        let sketch = b"profiles:\n  a:\n    platforms:\n      - platform: p:q (1.0.0)\n    libraries:\n      - L (2.0.0)\n";
        let files = BTreeMap::from([("app/sketch.yaml", LayerFile::Text(sketch.to_vec()))]);
        let files = files.iter().map(|(path, file)| (*path, file)).collect();
        let scanner = NativeSbomScanner::with_default_parsers();
        let scan = |edges| analyze_layer_files("i", None, &files, scanner.parsers(), &edges);
        assert!(scan(EdgeBudget::default()).unread_inputs.is_empty());
        let full = scan(EdgeBudget::new(0));
        assert_eq!(full.components.len(), 2);
        assert_eq!(full.unread_inputs[0].path, "app/sketch.yaml");
    }
}
