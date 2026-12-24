//! RPM packages of images and root filesystems: the SQLite, NDB and Berkeley DB databases of
//! `rpm`, and the `container-manifest-2` list of distroless Azure Linux images.
//!
//! A database is untrusted input. It is only read, from memory, and the packages taken from it can
//! never hold more bytes than the file itself. Limits on their memory and on the time SQLite takes
//! keep a small crafted file from stopping the scan. Whatever cannot be read is an error, so that a
//! damaged database is not mistaken for an image with fewer packages.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, ErrorCode};

use crate::models::{Component, SbomEntity};
use crate::sbom::fedora_license;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::os_packages::{
    RawOsStanza, detect_os_distro, os_release_value, resolve_os_stanzas,
};
use crate::sbom::native::owners::{FileDigest, Owners, WantedFiles};
use crate::sbom::purl::{normalize_purl, percent_encode, split_source_rpm};

/// Largest RPM database Ward reads. A database takes about 40 KiB per package.
pub(crate) const MAX_RPM_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

/// Largest memory that the packages of a database may take, as [`Package::memory`] estimates it. A
/// real package takes about 5 KiB.
const MAX_PACKAGE_MEMORY: usize = 256 * 1024 * 1024;

/// Memory of a name besides its text: the string, and what allocating it costs.
const NAME_MEMORY: usize = size_of::<String>() + 16;

/// Longest time SQLite may take for a database. One of 15 MB takes less than a tenth of a second.
const MAX_SQLITE_TIME: Duration = Duration::from_secs(30);

/// Longest name or release of a distribution that is copied into the PURL of every package.
const MAX_DISTRO_LENGTH: usize = 64;

/// Files that list the installed RPM packages, relative to the root of the filesystem.
const DATABASES: [&str; 10] = [
    "var/lib/rpm/rpmdb.sqlite",
    "var/lib/rpm/Packages.db",
    "var/lib/rpm/Packages",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/Packages.db",
    "usr/lib/sysimage/rpm/Packages",
    "usr/share/rpm/rpmdb.sqlite",
    "usr/share/rpm/Packages.db",
    "usr/share/rpm/Packages",
    "var/lib/rpmmanifest/container-manifest-2",
];

const WAL_REASON: &str =
    "changes to the RPM database that were not written into it yet, which Ward does not read";

/// Root of the filesystem that the RPM database at `path` describes, empty or ending in `/`.
pub(crate) fn database_root(path: &str) -> Option<&str> {
    DATABASES
        .iter()
        .filter_map(|name| path.strip_suffix(name))
        .find(|root| root.is_empty() || root.ends_with('/'))
}

/// Whether `path` is the write-ahead log of an RPM database.
pub(crate) fn is_write_ahead_log(path: &str) -> bool {
    path.strip_suffix("-wal")
        .is_some_and(|name| name.ends_with(".sqlite") && database_root(name).is_some())
}

/// Why the write-ahead log with `content` makes its database incomplete, unless it is empty.
pub(crate) fn write_ahead_log_problem(content: &[u8]) -> Option<String> {
    (!content.is_empty()).then(|| WAL_REASON.to_string())
}

/// [`LockfileParser`] that claims the RPM databases by path. They are not text, so the scanner
/// reads them with [`read_database`]; [`Self::parse`] only reads a `container-manifest-2`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RpmDatabaseParser;

impl LockfileParser for RpmDatabaseParser {
    fn ecosystem(&self) -> &'static str {
        "rpm"
    }

    fn matches(&self, path: &Path) -> bool {
        database_root(&path.to_string_lossy().replace('\\', "/")).is_some()
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut packages = Packages::default();
        let _ = read_manifest(content, &mut packages);
        components(&packages, None).0
    }
}

/// Packages of an RPM database or manifest, and why the list may be incomplete. `os_release` is
/// the text of the `os-release` file of the same filesystem.
pub(crate) fn read_database(
    path: &str,
    bytes: &[u8],
    os_release: Option<&str>,
) -> (Vec<Component>, Option<String>) {
    let (wanted, mut owners) = (WantedFiles::default(), Owners::default());
    read_database_with_files(path, bytes, os_release, &wanted, &mut owners)
}

/// [`read_database`] that also notes in `owners` which packages list the `wanted` files.
pub(crate) fn read_database_with_files(
    path: &str,
    bytes: &[u8],
    os_release: Option<&str>,
    wanted: &WantedFiles,
    owners: &mut Owners,
) -> (Vec<Component>, Option<String>) {
    let mut packages = Packages::default();
    let read = if path.ends_with("container-manifest-2") {
        std::str::from_utf8(bytes)
            .map_err(|_| "not valid UTF-8".to_string())
            .and_then(|text| read_manifest(text, &mut packages))
    } else {
        read_binary(bytes, wanted, &mut packages)
    };
    let (found, incomplete) = components(&packages, os_release);
    for (package, component) in packages.list.iter().filter(|p| !p.is_key()).zip(&found) {
        for (path, digest) in &package.files {
            // Without a PURL nothing can be looked up for the owner.
            let digest = digest.filter(|_| component.purl.is_some());
            owners.add(path, digest, component.purl.as_deref().unwrap_or_default());
        }
    }
    let problem = read
        .err()
        .or(incomplete)
        .map(|reason| format!("RPM packages cannot be read: {reason}"));
    (found, problem)
}

/// Read the RPM database at `path` in a directory, with the `os-release` file next to it.
pub(crate) fn read_database_file(path: &Path) -> (Vec<Component>, Option<String>) {
    let label = path.to_string_lossy().replace('\\', "/");
    let mut bytes = Vec::new();
    let read = fs::File::open(path).and_then(|file| {
        file.take(MAX_RPM_DATABASE_BYTES + 1)
            .read_to_end(&mut bytes)
    });
    if let Err(e) = read {
        return (Vec::new(), Some(e.to_string()));
    }
    if bytes.len() as u64 > MAX_RPM_DATABASE_BYTES {
        let reason = format!("larger than {MAX_RPM_DATABASE_BYTES} bytes");
        return (Vec::new(), Some(reason));
    }
    if bytes.is_empty() {
        return (Vec::new(), None);
    }
    // A symbolic link in a root filesystem may point to a file of the host.
    let root = Path::new(database_root(&label).unwrap_or_default());
    let os_release = ["usr/lib/os-release", "etc/os-release"]
        .iter()
        .map(|name| root.join(name))
        .filter(|file| fs::symlink_metadata(file).is_ok_and(|meta| meta.is_file()))
        .find_map(|file| fs::read_to_string(file).ok());
    let (found, problem) = read_database(&label, &bytes, os_release.as_deref());
    let log = fs::metadata(format!("{}-wal", path.display())).is_ok_and(|meta| meta.len() > 0);
    let problem = problem.or_else(|| log.then(|| WAL_REASON.to_string()));
    (found, problem)
}

/// What a package header says about an installed package.
#[derive(Debug, Default, PartialEq, Eq)]
struct Package {
    name: String,
    /// `<version>-<release>`.
    version: String,
    epoch: Option<u32>,
    arch: Option<String>,
    vendor: Option<String>,
    license: Option<String>,
    /// File name of the source package.
    source: Option<String>,
    /// Module, stream, version and context of a package that belongs to a module.
    module: Option<String>,
    requires: Vec<String>,
    provides: Vec<String>,
    /// Those of its files whose package is wanted.
    files: Vec<(String, Option<FileDigest>)>,
}

impl Package {
    /// Whether this is a key that `rpm --import` stores as if it were a package.
    fn is_key(&self) -> bool {
        self.name == "gpg-pubkey"
    }

    /// Estimate of the memory the package takes, with the component made of it.
    fn memory(&self) -> usize {
        const COMPONENT: usize = 1024;
        let optional = [
            &self.arch,
            &self.vendor,
            &self.license,
            &self.source,
            &self.module,
        ];
        let text: usize = optional.into_iter().flatten().map(String::len).sum();
        let names = self.requires.iter().chain(&self.provides);
        let files = self.files.iter().map(|(path, _)| path);
        let names = names.chain(files);
        // The PURL is kept twice, and encoding may make a text three times as long.
        COMPONENT
            + 8 * (self.name.len() + self.version.len() + text)
            + names.map(|name| name.len() + NAME_MEMORY).sum::<usize>()
    }
}

/// Packages read so far, within [`MAX_PACKAGE_MEMORY`].
#[derive(Default)]
struct Packages {
    list: Vec<Package>,
    memory: usize,
}

impl Packages {
    fn add(&mut self, package: Package) -> Result<(), String> {
        self.memory += package.memory();
        if self.memory > MAX_PACKAGE_MEMORY {
            return Err(too_large());
        }
        self.list.push(package);
        Ok(())
    }
}

fn too_large() -> String {
    format!("the packages take more than {MAX_PACKAGE_MEMORY} bytes of memory")
}

fn stated(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty() && text != "(none)").then(|| text.to_string())
}

/// Read the tab-separated `rpm --query` output that Azure Linux leaves in distroless images: name,
/// version, install time, build time, vendor, epoch, size, architecture, epoch or 0, source.
fn read_manifest(text: &str, packages: &mut Packages) -> Result<(), String> {
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let &[name, version, _, _, vendor, epoch, _, arch, _, source] = fields.as_slice() else {
            return Err(format!("line {} is not a package", i + 1));
        };
        let epoch = stated(epoch).map(|e| e.parse()).transpose();
        let (Some(name), Some(version), Ok(epoch)) = (stated(name), stated(version), epoch) else {
            return Err(format!("line {} is not a package", i + 1));
        };
        packages.add(Package {
            name,
            version,
            epoch,
            arch: stated(arch),
            vendor: stated(vendor),
            source: stated(source),
            ..Package::default()
        })?;
    }
    Ok(())
}

fn read_binary(bytes: &[u8], wanted: &WantedFiles, packages: &mut Packages) -> Result<(), String> {
    // Damaged references may name the same bytes many times, which a real database never does.
    let mut left = bytes.len();
    let mut add = |header: &[u8]| {
        left = left
            .checked_sub(header.len())
            .ok_or("its packages are larger than the database")?;
        let files = wanted_files(header, wanted).unwrap_or_default();
        packages.add(Package {
            files,
            ..parse_header(header)?
        })
    };
    if bytes.starts_with(b"SQLite format 3\0") {
        read_sqlite(bytes, MAX_SQLITE_TIME, &mut add)
    } else if bytes.starts_with(b"RpmP") {
        read_ndb(bytes, &mut add)
    } else if u32_le(bytes, 12) == Some(BDB_HASH_MAGIC) {
        read_berkeley_db(bytes, &mut add)
    } else {
        Err("not an SQLite, NDB or little-endian Berkeley DB hash database".to_string())
    }
}

type AddHeader<'a> = dyn FnMut(&[u8]) -> Result<(), String> + 'a;

/// Read `rpmdb.sqlite` with the bundled SQLite, from memory and without writing.
fn read_sqlite(bytes: &[u8], limit: Duration, add: &mut AddHeader) -> Result<(), String> {
    let (Some(start), Some(rest)) = (bytes.get(..18), bytes.get(20..)) else {
        return Err("the file is truncated".to_string());
    };
    // SQLite would fill up the last page with zeros. A page of 65536 bytes is written as 1.
    let page_size = match u16::from_be_bytes([start[16], start[17]]) {
        1 => 65536,
        size => usize::from(size),
    };
    if page_size == 0 || !bytes.len().is_multiple_of(page_size) {
        return Err("the file is truncated".to_string());
    }
    // The two bytes ask for a write-ahead log, which a database in memory cannot have.
    let content = start.chain(&[1u8, 1][..]).chain(rest);
    let read = || -> rusqlite::Result<Connection> {
        let mut db = Connection::open_in_memory()?;
        db.deserialize_read_exact("main", content, bytes.len(), true)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        let length = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        db.set_limit(Limit::SQLITE_LIMIT_LENGTH, length)?;
        Ok(db)
    };
    let mut db = read().map_err(|e| e.to_string())?;
    let start = Instant::now();
    db.progress_handler(10_000, Some(move || start.elapsed() > limit))
        .map_err(|e| e.to_string())?;
    let sql = |e: rusqlite::Error| match e.sqlite_error_code() {
        Some(ErrorCode::OperationInterrupted) => "the database takes too long to read".to_string(),
        _ => e.to_string(),
    };
    // A view, a virtual table, or an expression in the definition of the table could compute
    // anything. Every expression has parentheses of its own, which the table of `rpm` has not:
    // `CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)`.
    let is_table: bool = db
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'Packages'
             AND rootpage > 0 AND length(sql) - length(replace(sql, '(', '')) = 1",
            [],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !is_table {
        return Err("the database has no plain table of packages".to_string());
    }
    // Only this table: the definition of another one may hold a check that computes for hours in a
    // single step, where the time limit does not reach.
    let check: String = db
        .query_row("PRAGMA quick_check(Packages)", [], |row| row.get(0))
        .map_err(sql)?;
    if check != "ok" {
        return Err(format!("the database is damaged: {check}"));
    }
    let mut query = db
        .prepare("SELECT blob FROM Packages ORDER BY hnum")
        .map_err(sql)?;
    let mut rows = query.query([]).map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        let header = row.get_ref(0).map_err(sql)?;
        add(header.as_blob().map_err(|e| e.to_string())?)?;
    }
    Ok(())
}

const NDB_PAGE: usize = 4096;
const NDB_BLOCK: usize = 16;

/// Read the `Packages.db` of SUSE and openEuler: a table of slots, each naming one blob.
/// Format: `lib/backend/ndb/rpmpkg.c` of RPM.
fn read_ndb(bytes: &[u8], add: &mut AddHeader) -> Result<(), String> {
    const TRUNCATED: &str = "the file is truncated";
    if u32_le(bytes, 4) != Some(0) {
        return Err("unknown version of the NDB format".to_string());
    }
    let pages = u32_le(bytes, 12).ok_or(TRUNCATED)? as usize;
    let slots = pages
        .checked_mul(NDB_PAGE)
        .and_then(|end| bytes.get(2 * NDB_BLOCK..end))
        .ok_or(TRUNCATED)?;
    // Damaged slots may all name the same blob, whose checksum would be computed for each.
    let mut left = bytes.len();
    for slot in slots.as_chunks::<NDB_BLOCK>().0 {
        let field = |i: usize| u32_le(slot, i * 4).unwrap_or_default();
        if !slot.starts_with(b"Slot") {
            return Err("the table of packages is damaged".to_string());
        }
        let (index, offset, blocks) = (field(1), field(2) as usize, field(3) as usize);
        if index == 0 {
            continue;
        }
        let start = offset.checked_mul(NDB_BLOCK).ok_or(TRUNCATED)?;
        let end = blocks
            .checked_mul(NDB_BLOCK)
            .and_then(|size| size.checked_add(start))
            .ok_or(TRUNCATED)?;
        let blob = bytes.get(start..end).ok_or(TRUNCATED)?;
        left = left
            .checked_sub(blob.len())
            .ok_or("its packages are larger than the database")?;
        // The last three numbers are the checksum of all before them, the length and "BlbE".
        let damaged = || format!("package {index} is damaged");
        let (content, tail) = blob.split_last_chunk::<12>().ok_or_else(damaged)?;
        if !content.starts_with(b"BlbS")
            || u32_le(content, 4) != Some(index)
            || u32_le(tail, 0) != Some(adler32(content))
        {
            return Err(damaged());
        }
        let length = u32_le(content, 12).ok_or_else(damaged)? as usize;
        let header = content[NDB_BLOCK..].get(..length).ok_or_else(damaged)?;
        add(header)?;
    }
    Ok(())
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    // The largest run whose sums cannot overflow.
    for run in bytes.chunks(5552) {
        for byte in run {
            a += u32::from(*byte);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

const BDB_HASH_MAGIC: u32 = 0x0006_1561;
const BDB_PAGE_HEADER: usize = 26;

/// Read the Berkeley DB `Packages` of older distributions: a hash table whose values are kept in
/// chains of overflow pages. Format: `src/dbinc/db_page.h` of Berkeley DB.
fn read_berkeley_db(bytes: &[u8], add: &mut AddHeader) -> Result<(), String> {
    const DAMAGED: &str = "the Berkeley DB file is truncated or damaged";
    const HASH_UNSORTED: u8 = 2;
    const OVERFLOW: u8 = 7;
    const HASH: u8 = 13;
    let size = u32_le(bytes, 20).ok_or(DAMAGED)? as usize;
    let last = u32_le(bytes, 32).ok_or(DAMAGED)? as usize;
    // The number of pairs of a key and a value in all hash pages.
    let stated = u32_le(bytes, 88).ok_or(DAMAGED)? as usize;
    let mut pairs = 0;
    if !size.is_power_of_two() || !(512..=65536).contains(&size) {
        return Err(DAMAGED.to_string());
    }
    if bytes.get(24) != Some(&0) {
        return Err("the Berkeley DB file is encrypted".to_string());
    }
    let page = |number: usize| -> Result<&[u8], String> {
        let start = number.checked_mul(size).ok_or(DAMAGED)?;
        Ok(bytes.get(start..start + size).ok_or(DAMAGED)?)
    };
    // The last page also tells whether the end of the file is missing.
    page(last)?;
    for number in 1..=last {
        let page_bytes = page(number)?;
        if !matches!(page_bytes[25], HASH | HASH_UNSORTED) {
            continue;
        }
        let count = usize::from(u16_le(page_bytes, 20).ok_or(DAMAGED)?);
        // Items are stored from the end of the page to its start, a key before each value.
        let mut end = size;
        let mut items = Vec::new();
        for i in 0..count {
            let start = usize::from(u16_le(page_bytes, BDB_PAGE_HEADER + i * 2).ok_or(DAMAGED)?);
            items.push(page_bytes.get(start..end).ok_or(DAMAGED)?);
            end = start;
        }
        for pair in items.as_chunks::<2>().0 {
            let [key, value] = pair;
            pairs += 1;
            // The entry with key 0 only holds the number of the next package.
            if **key == [1, 0, 0, 0, 0] {
                continue;
            }
            match value.first() {
                // Stored in the page itself.
                Some(1) => add(&value[1..])?,
                Some(3) => {
                    let mut next = u32_le(value, 4).ok_or(DAMAGED)? as usize;
                    let length = u32_le(value, 8).ok_or(DAMAGED)? as usize;
                    if length > bytes.len() {
                        return Err(DAMAGED.to_string());
                    }
                    let mut header = Vec::with_capacity(length);
                    while header.len() < length {
                        let part = page(next)?;
                        let used = usize::from(u16_le(part, 22).ok_or(DAMAGED)?);
                        if part[25] != OVERFLOW || used == 0 {
                            return Err(DAMAGED.to_string());
                        }
                        let data = part.get(BDB_PAGE_HEADER..BDB_PAGE_HEADER + used);
                        header.extend_from_slice(data.ok_or(DAMAGED)?);
                        next = u32_le(part, 16).ok_or(DAMAGED)? as usize;
                    }
                    if header.len() != length {
                        return Err(DAMAGED.to_string());
                    }
                    add(&header)?;
                }
                _ => return Err(DAMAGED.to_string()),
            }
        }
    }
    if pairs != stated {
        return Err(format!(
            "the Berkeley DB file is damaged: it has {pairs} of {stated} entries"
        ));
    }
    Ok(())
}

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let raw = bytes.get(at..)?.first_chunk()?;
    Some(u16::from_le_bytes(*raw))
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(*raw))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_be_bytes(*raw))
}

/// Decode a package header: the number of index entries and data bytes, the index (tag, type,
/// offset and count of each value), then the data. All numbers are big-endian.
fn parse_header(header: &[u8]) -> Result<Package, String> {
    const DAMAGED: &str = "a package header is damaged";
    const NAME: u32 = 1000;
    const VERSION: u32 = 1001;
    const RELEASE: u32 = 1002;
    const EPOCH: u32 = 1003;
    const VENDOR: u32 = 1011;
    const LICENSE: u32 = 1014;
    const ARCH: u32 = 1022;
    const SOURCE_RPM: u32 = 1044;
    const PROVIDE_NAME: u32 = 1047;
    const REQUIRE_NAME: u32 = 1049;
    const MODULARITY_LABEL: u32 = 5096;
    const INT32: u32 = 4;
    const STRING: u32 = 6;
    const STRING_ARRAY: u32 = 8;
    const I18N_STRING: u32 = 9;

    let entries = u32_be(header, 0).ok_or(DAMAGED)? as usize;
    let length = u32_be(header, 4).ok_or(DAMAGED)? as usize;
    let index_end = entries
        .checked_mul(16)
        .and_then(|n| n.checked_add(8))
        .ok_or(DAMAGED)?;
    let index = header.get(8..index_end).ok_or(DAMAGED)?;
    let data = header[index_end..].get(..length).ok_or(DAMAGED)?;

    let mut values: HashMap<u32, (u32, &[u8], usize)> = HashMap::new();
    for entry in index.as_chunks::<16>().0 {
        let field = |i: usize| u32_be(entry, i * 4).unwrap_or_default();
        let tag = field(0);
        if (NAME..=REQUIRE_NAME).contains(&tag) || tag == MODULARITY_LABEL {
            let value = data.get(field(2) as usize..).ok_or(DAMAGED)?;
            values
                .entry(tag)
                .or_insert((field(1), value, field(3) as usize));
        }
    }
    // Up to `most` of the strings a tag has.
    let texts = |tag: u32, most: usize| -> Result<Vec<&[u8]>, String> {
        let Some(&(kind, mut data, count)) = values.get(&tag) else {
            return Ok(Vec::new());
        };
        if !matches!(kind, STRING | STRING_ARRAY | I18N_STRING) {
            return Err(DAMAGED.to_string());
        }
        let mut out = Vec::new();
        for _ in 0..count.min(most) {
            let end = data.iter().position(|b| *b == 0).ok_or(DAMAGED)?;
            // An empty name says nothing, and millions of them fit into a small file.
            if end > 0 {
                out.push(&data[..end]);
                if out.len() > MAX_PACKAGE_MEMORY / NAME_MEMORY {
                    return Err(too_large());
                }
            }
            data = &data[end + 1..];
        }
        Ok(out)
    };
    let owned = |text: &[u8]| String::from_utf8_lossy(text).into_owned();
    let names = |tag: u32| -> Result<Vec<String>, String> {
        Ok(texts(tag, usize::MAX)?.into_iter().map(owned).collect())
    };
    let string = |tag: u32| -> Result<Option<String>, String> {
        let first = texts(tag, 1)?;
        Ok(first.first().and_then(|text| stated(&owned(text))))
    };
    let epoch = match values.get(&EPOCH) {
        None => None,
        Some(&(INT32, data, _)) => Some(u32_be(data, 0).ok_or(DAMAGED)?),
        Some(_) => return Err(DAMAGED.to_string()),
    };
    let (Some(name), Some(version), Some(release)) =
        (string(NAME)?, string(VERSION)?, string(RELEASE)?)
    else {
        return Err("a package has no name, version or release".to_string());
    };
    Ok(Package {
        name,
        version: format!("{version}-{release}"),
        epoch,
        arch: string(ARCH)?,
        vendor: string(VENDOR)?,
        license: string(LICENSE)?,
        source: string(SOURCE_RPM)?,
        module: string(MODULARITY_LABEL)?,
        requires: names(REQUIRE_NAME)?,
        provides: names(PROVIDE_NAME)?,
        files: Vec::new(),
    })
}

/// The `wanted` files that a package header lists, with their digests: the names of the folders, and
/// for each file its folder, its name and its digest. `None` when it lists none or is damaged.
fn wanted_files(header: &[u8], wanted: &WantedFiles) -> Option<Vec<(String, Option<FileDigest>)>> {
    const DIGESTS: u32 = 1035;
    const DIR_INDEXES: u32 = 1116;
    const BASE_NAMES: u32 = 1117;
    const DIR_NAMES: u32 = 1118;
    const INT32: u32 = 4;
    const STRING_ARRAY: u32 = 8;
    if wanted.is_empty() {
        return None;
    }
    let index_end = (u32_be(header, 0)? as usize)
        .checked_mul(16)?
        .checked_add(8)?;
    let index = header.get(8..index_end)?.as_chunks::<16>().0;
    let value = |tag: u32, kind: u32| {
        let entry = index.iter().find(|entry| u32_be(*entry, 0) == Some(tag))?;
        let data = header[index_end..].get(u32_be(entry, 8)? as usize..)?;
        (u32_be(entry, 4) == Some(kind)).then_some((data, u32_be(entry, 12)? as usize))
    };
    let texts = |tag: u32| {
        let (data, count) = value(tag, STRING_ARRAY)?;
        Some(data.split(|b| *b == 0).take(count))
    };
    let mut dirs = Vec::new();
    for dir in texts(DIR_NAMES)? {
        let dir = std::str::from_utf8(dir).ok();
        let dir = dir.map(|dir| dir.trim_start_matches('/').trim_end_matches('/'));
        dirs.push(dir.and_then(|dir| Some((dir, wanted.in_dir(dir)?))));
    }
    if dirs.iter().all(Option::is_none) {
        return None;
    }
    let (places, _) = value(DIR_INDEXES, INT32)?;
    let places = places.as_chunks::<4>().0.iter();
    let mut out = Vec::new();
    for ((name, digest), place) in texts(BASE_NAMES)?.zip(texts(DIGESTS)?).zip(places) {
        let Some(Some((dir, names))) = dirs.get(u32::from_be_bytes(*place) as usize) else {
            continue;
        };
        if let Ok(name) = std::str::from_utf8(name)
            && names.contains(name)
        {
            out.push((format!("{dir}/{name}"), FileDigest::from_hex(digest)));
        }
    }
    Some(out)
}

/// PURL namespace and `distro` qualifier of the distribution that `os_release` describes.
fn distribution(os_release: &str) -> Option<(String, String)> {
    let id = detect_os_distro(os_release)?;
    let namespace = match id.as_str() {
        "rhel" => "redhat",
        "sles" | "sled" | "sles_sap" => "suse",
        id if id.starts_with("opensuse") => "opensuse",
        id => id,
    }
    .to_string();
    let mut release = os_release_value(os_release, "VERSION_ID").unwrap_or_default();
    // Every service pack has the same VERSION_ID. VERSION is "24.03 (LTS-SP1)" or "22.03 LTS".
    if id == "openeuler"
        && let Some(version) = os_release_value(os_release, "VERSION")
        && let Some(variant) = version.strip_prefix(release.as_str())
    {
        let words = variant.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')'));
        for word in words.filter(|word| !word.is_empty()) {
            release = format!("{release}-{word}");
        }
    }
    if namespace.len().max(release.len()) > MAX_DISTRO_LENGTH {
        return None;
    }
    let distro = if release.is_empty() {
        id
    } else {
        format!("{id}-{release}")
    };
    Some((namespace, distro))
}

/// Property with the license as an RPM package states it, when Ward gives it as an SPDX expression.
pub(crate) const LICENSE_PROP: &str = "ward:rpm:license";

/// The packages as components, and why their dependencies are left out, if they are.
fn components(packages: &Packages, os_release: Option<&str>) -> (Vec<Component>, Option<String>) {
    let packages = &packages.list;
    let distribution = os_release.and_then(distribution);
    // A header names the source package, but not its epoch. The packages built with the version of
    // their source also have its epoch; `perl-Errno`, for example, has a version of its own.
    let mut source_epochs: HashMap<&str, u32> = HashMap::new();
    for p in packages {
        if let Some(source) = p.source.as_deref()
            && let Some((_, version)) = split_source_rpm(source)
            && version == p.version
        {
            let epoch = p.epoch.unwrap_or_default();
            // The lowest can only find more.
            let known = source_epochs.entry(source).or_insert(epoch);
            *known = epoch.min(*known);
        }
    }
    let mut stanzas: Vec<RawOsStanza> = packages
        .iter()
        .filter(|p| !p.is_key())
        .map(|p| {
            let purl = rpm_purl(p, distribution.as_ref(), &source_epochs);
            let spdx = p.license.as_deref().and_then(fedora_license::to_spdx);
            RawOsStanza {
                component: Component {
                    component_type: "library".to_string(),
                    bom_ref: purl.clone(),
                    name: p.name.clone(),
                    version: Some(p.version.clone()),
                    skipped_reason: purl
                        .is_none()
                        .then(|| "invalid or missing PURL".to_string()),
                    purl,
                    supplier: p.vendor.clone().map(|name| SbomEntity {
                        name,
                        email: None,
                        url: None,
                    }),
                    licenses: spdx.clone().or(p.license.clone()).into_iter().collect(),
                    hashes: BTreeMap::new(),
                    dependencies: Vec::new(),
                    properties: spdx
                        .and(p.license.clone())
                        .map(|stated| (LICENSE_PROP.to_string(), stated))
                        .into_iter()
                        .collect(),
                },
                depends: p.requires.clone(),
                provides: p.provides.clone(),
            }
        })
        .collect();
    // Each dependency is a copy of the PURL of its target.
    let purl_length = |s: &RawOsStanza| s.component.purl.as_ref().map_or(0, String::len);
    let longest = stanzas.iter().map(purl_length).max().unwrap_or_default();
    let names: usize = stanzas.iter().map(|s| s.depends.len()).sum();
    let too_many = names.saturating_mul(longest) > MAX_PACKAGE_MEMORY;
    if too_many {
        for stanza in &mut stanzas {
            stanza.depends.clear();
        }
    }
    (resolve_os_stanzas(stanzas), too_many.then(too_large))
}

fn rpm_purl(
    package: &Package,
    distribution: Option<&(String, String)>,
    source_epochs: &HashMap<&str, u32>,
) -> Option<String> {
    let mut raw = "pkg:rpm/".to_string();
    if let Some((namespace, _)) = distribution {
        raw.push_str(&format!("{}/", percent_encode(namespace)));
    }
    let version = &package.version;
    raw.push_str(&format!(
        "{}@{}",
        percent_encode(&package.name),
        percent_encode(version)
    ));
    let mut qualifiers = Vec::new();
    if let Some(arch) = &package.arch {
        qualifiers.push(format!("arch={}", percent_encode(arch)));
    }
    if let Some((_, distro)) = distribution {
        qualifiers.push(format!("distro={}", percent_encode(distro)));
    }
    if let Some(epoch) = package.epoch {
        qualifiers.push(format!("epoch={epoch}"));
    }
    if let Some(module) = &package.module {
        qualifiers.push(format!("rpmmod={}", percent_encode(module)));
    }
    if let Some(file) = &package.source
        && let Some((name, source_version)) = split_source_rpm(file)
    {
        let own = package.epoch.unwrap_or_default();
        // Without a package that shows it, the epoch is not known and left out.
        let epoch = source_epochs.get(file.as_str()).copied().unwrap_or(0);
        let upstream = if source_version != *version || epoch != own {
            match epoch {
                0 => format!("{name}@{source_version}"),
                epoch => format!("{name}@{epoch}:{source_version}"),
            }
        } else if name != package.name {
            name.to_string()
        } else {
            String::new()
        };
        if !upstream.is_empty() {
            qualifiers.push(format!("upstream={}", percent_encode(&upstream)));
        }
    }
    if !qualifiers.is_empty() {
        raw.push('?');
        raw.push_str(&qualifiers.join("&"));
    }
    normalize_purl(Some(&raw))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const ROCKY: &str = "ID=\"rocky\"\nVERSION_ID=\"9.4\"\n";

    enum Value<'a> {
        Text(&'a [&'a str]),
        Number(u32),
        Numbers(&'a [u32]),
    }

    fn header(values: &[(u32, Value)]) -> Vec<u8> {
        let (mut index, mut data) = (Vec::new(), Vec::new());
        for (tag, value) in values {
            let offset = data.len() as u32;
            let (kind, count) = match value {
                Value::Text(items) => {
                    for item in *items {
                        data.extend_from_slice(item.as_bytes());
                        data.push(0);
                    }
                    (if items.len() == 1 { 6 } else { 8 }, items.len() as u32)
                }
                Value::Number(number) => {
                    data.extend_from_slice(&number.to_be_bytes());
                    (4, 1)
                }
                Value::Numbers(numbers) => {
                    data.extend(numbers.iter().flat_map(|number| number.to_be_bytes()));
                    (4, numbers.len() as u32)
                }
            };
            for field in [*tag, kind, offset, count] {
                index.extend_from_slice(&field.to_be_bytes());
            }
        }
        let mut out = (values.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend(index);
        out.extend(data);
        out
    }

    /// `openssl-libs`, which has an epoch and needs `glibc`, and a key that is no package.
    fn headers() -> Vec<Vec<u8>> {
        use Value::{Number, Text};
        vec![
            header(&[
                (1000, Text(&["openssl-libs"])),
                (1001, Text(&["3.0.7"])),
                (1002, Text(&["27.el9"])),
                (1003, Number(1)),
                (1011, Text(&["Rocky Enterprise Software Foundation"])),
                (1014, Text(&["ASL 2.0"])),
                (1022, Text(&["x86_64"])),
                (1044, Text(&["openssl-3.0.7-27.el9.src.rpm"])),
                (1049, Text(&["libc.so.6()(64bit)", "rpmlib(FileDigests)"])),
            ]),
            header(&[
                (1000, Text(&["glibc"])),
                (1001, Text(&["2.34"])),
                (1002, Text(&["100.el9"])),
                (1022, Text(&["x86_64"])),
                (1044, Text(&["glibc-2.34-100.el9.src.rpm"])),
                (1047, Text(&["glibc", "libc.so.6()(64bit)"])),
            ]),
            header(&[
                (1000, Text(&["gpg-pubkey"])),
                (1001, Text(&["350d275d"])),
                (1002, Text(&["6279464b"])),
            ]),
        ]
    }

    /// Bytes of the SQLite database that `setup` creates in WAL mode, as `rpm` does.
    fn sqlite(setup: impl FnOnce(&Connection)) -> Vec<u8> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rpmdb.sqlite");
        let db = Connection::open(&path).expect("open");
        db.pragma_update(None, "journal_mode", "WAL").expect("WAL");
        setup(&db);
        db.close().expect("close");
        fs::read(path).expect("read")
    }

    fn sqlite_of(headers: &[Vec<u8>]) -> Vec<u8> {
        sqlite(|db| {
            db.execute_batch(
                "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
            )
            .expect("table");
            for header in headers {
                db.execute("INSERT INTO Packages (blob) VALUES (?1)", [header])
                    .expect("insert");
            }
        })
    }

    /// `rpmdb.sqlite` with `glibc` and `openssl-libs` of Rocky Linux 9.
    pub(crate) fn rocky_database() -> Vec<u8> {
        sqlite_of(&headers())
    }

    /// `rpmdb.sqlite` with `python3-urllib3` 1.26.5-11.el9_9 of Red Hat, which lists the files of a
    /// folder with these digests.
    pub(crate) fn urllib3_database(dir: &str, files: &[(&str, &str)]) -> Vec<u8> {
        use Value::{Numbers, Text};
        let (names, digests): (Vec<&str>, Vec<&str>) = files.iter().copied().unzip();
        let folder = format!("/{dir}/");
        sqlite_of(&[header(&[
            (1000, Text(&["python3-urllib3"])),
            (1001, Text(&["1.26.5"])),
            (1002, Text(&["11.el9_9"])),
            (1011, Text(&["Red Hat, Inc."])),
            (1022, Text(&["noarch"])),
            (1035, Text(&digests)),
            (1044, Text(&["python-urllib3-1.26.5-11.el9_9.src.rpm"])),
            (1116, Numbers(&vec![1; files.len()])),
            (1117, Text(&names)),
            (1118, Text(&["/usr/share/doc/", &folder])),
        ])])
    }

    #[test]
    fn a_damaged_file_list_has_no_files() {
        const DIR: &str = "usr/lib/a.dist-info";
        let path = format!("{DIR}/METADATA");
        let mut wanted = WantedFiles::default();
        wanted.add(&path);
        let of = |header: &[u8]| wanted_files(header, &wanted).unwrap_or_default();
        let list = |names: &[&str], places: &[u32]| {
            header(&[
                (1035, Value::Text(&["", &"ab".repeat(32)])),
                (1116, Value::Numbers(places)),
                (1117, Value::Text(names)),
                (1118, Value::Text(&["/etc/", "/usr/lib/a.dist-info/"])),
            ])
        };
        let good = list(&["a", "METADATA"], &[0, 1]);
        let digest = FileDigest::from_hex("ab".repeat(32).as_bytes());
        assert!(digest.is_some());
        assert_eq!(of(&good), [(path.clone(), digest)]);
        // A ghost file has no digest, and the folder may be another or none.
        assert_eq!(
            of(&list(&["METADATA", "a"], &[1, 1])),
            [(path.clone(), None)]
        );
        for places in [&[0, 0][..], &[0, 7], &[0, u32::MAX], &[0]] {
            assert_eq!(of(&list(&["a", "METADATA"], places)), []);
        }
        for at in 0..good.len() {
            let _ = of(&good[..at]);
            let mut damaged = good.clone();
            damaged[at] = 0xff;
            let _ = of(&damaged);
        }
    }

    fn ndb_of(headers: &[Vec<u8>]) -> Vec<u8> {
        let words =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let mut out = b"RpmP".to_vec();
        out.extend(words(&[0, 1, 1, 9, 0, 0, 0]));
        out.extend(b"Slot\0\0\0\0\0\0\0\0\0\0\0\0".repeat(254));
        for (i, header) in headers.iter().enumerate() {
            let index = i as u32 + 1;
            let start = out.len();
            out.extend(b"BlbS");
            out.extend(words(&[index, 1, header.len() as u32]));
            out.extend(header);
            out.resize((out.len() + 12).next_multiple_of(16) - 12, 0);
            let checksum = adler32(&out[start..]);
            out.extend(words(&[checksum, header.len() as u32]));
            out.extend(b"BlbE");
            let slot = words(&[index, start as u32 / 16, (out.len() - start) as u32 / 16]);
            // A deleted package leaves an empty slot.
            out[32 + 32 * i + 4..32 + 32 * i + 16].copy_from_slice(&slot);
        }
        out
    }

    fn berkeley_db_of(headers: &[Vec<u8>]) -> Vec<u8> {
        const SIZE: usize = 512;
        let page = |kind: u8, next: u32, count: u16, offset: u16| {
            let mut page = vec![0u8; SIZE];
            page[16..20].copy_from_slice(&next.to_le_bytes());
            page[20..22].copy_from_slice(&count.to_le_bytes());
            page[22..24].copy_from_slice(&offset.to_le_bytes());
            page[25] = kind;
            page
        };
        let mut pages = vec![page(8, 0, 0, 0), page(13, 0, 0, 0)];
        let mut items: Vec<Vec<u8>> = vec![vec![1, 0, 0, 0, 0], vec![1, 9, 0, 0, 0]];
        for (i, header) in headers.iter().enumerate() {
            let mut value = vec![3u8, 0, 0, 0];
            value.extend((pages.len() as u32).to_le_bytes());
            value.extend((header.len() as u32).to_le_bytes());
            items.push(vec![1, i as u8 + 1, 0, 0, 0]);
            items.push(value);
            let mut parts = header.chunks(SIZE - BDB_PAGE_HEADER).peekable();
            while let Some(part) = parts.next() {
                let next = if parts.peek().is_some() {
                    pages.len() as u32 + 1
                } else {
                    0
                };
                let mut overflow = page(7, next, 1, part.len() as u16);
                overflow[BDB_PAGE_HEADER..][..part.len()].copy_from_slice(part);
                pages.push(overflow);
            }
        }
        let mut end = SIZE;
        let table = &mut pages[1];
        table[20..22].copy_from_slice(&(items.len() as u16).to_le_bytes());
        for (i, item) in items.iter().enumerate() {
            end -= item.len();
            table[end..][..item.len()].copy_from_slice(item);
            table[BDB_PAGE_HEADER + 2 * i..][..2].copy_from_slice(&(end as u16).to_le_bytes());
        }
        let last = pages.len() as u32 - 1;
        pages[0][12..16].copy_from_slice(&BDB_HASH_MAGIC.to_le_bytes());
        pages[0][20..24].copy_from_slice(&(SIZE as u32).to_le_bytes());
        pages[0][32..36].copy_from_slice(&last.to_le_bytes());
        pages[0][88..92].copy_from_slice(&(items.len() as u32 / 2).to_le_bytes());
        pages.concat()
    }

    fn purls(components: &[Component]) -> Vec<&str> {
        components
            .iter()
            .filter_map(|c| c.purl.as_deref())
            .collect()
    }

    #[test]
    fn every_database_format_lists_the_same_packages() {
        // One header longer than a Berkeley DB page.
        let mut headers = headers();
        headers[1].resize(1500, 0);
        for bytes in [
            sqlite_of(&headers),
            ndb_of(&headers),
            berkeley_db_of(&headers),
        ] {
            let (found, problem) = read_database("var/lib/rpm/x", &bytes, Some(ROCKY));
            assert_eq!(problem, None);
            assert_eq!(
                purls(&found),
                [
                    "pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rocky-9.4&epoch=1&upstream=openssl",
                    "pkg:rpm/rocky/glibc@2.34-100.el9?arch=x86_64&distro=rocky-9.4",
                ]
            );
            assert_eq!(found[0].version.as_deref(), Some("3.0.7-27.el9"));
            assert_eq!(found[0].licenses, ["Apache-2.0"]);
            assert_eq!(found[0].properties["ward:rpm:license"], "ASL 2.0");
            let supplier = found[0].supplier.as_ref().map(|s| s.name.as_str());
            assert_eq!(supplier, Some("Rocky Enterprise Software Foundation"));
            assert_eq!(Some(&found[0].dependencies[0]), found[1].purl.as_ref());
            assert!(found[1].supplier.is_none() && found[1].licenses.is_empty());
        }
    }

    #[test]
    fn damaged_databases_are_reported_and_never_panic() {
        let headers = headers();
        let read = |bytes: &[u8]| read_database("var/lib/rpm/x", bytes, None);
        for bytes in [
            sqlite_of(&headers),
            ndb_of(&headers),
            berkeley_db_of(&headers),
        ] {
            for len in [1, 15, 17, 19, 30, 100, bytes.len() / 2, bytes.len() - 1] {
                let (_, problem) = read(&bytes[..len]);
                assert!(problem.is_some(), "{len} of {} bytes", bytes.len());
            }
            // Whatever a changed byte does, it must not panic or loop.
            for at in (0..bytes.len()).step_by(7) {
                for value in [0x00, 0xFF, bytes[at] ^ 1] {
                    let mut damaged = bytes.clone();
                    damaged[at] = value;
                    read(&damaged);
                }
            }
        }
        for header in &headers {
            for at in 0..header.len() {
                assert!(parse_header(&header[..at]).is_err());
                let mut damaged = header.clone();
                damaged[at] = 0xFF;
                let _ = parse_header(&damaged);
            }
        }
        // The good package stays next to the reason why the list is incomplete.
        let (found, problem) = read(&sqlite_of(&[headers[0].clone(), vec![0xFF; 40]]));
        assert_eq!(found.len(), 1);
        assert!(problem.is_some_and(|p| p.contains("header is damaged")));
    }

    #[test]
    fn a_flipped_bit_in_an_ndb_package_does_not_match_its_checksum() {
        let mut bytes = ndb_of(&headers());
        let at = bytes.len() - 40;
        bytes[at] ^= 1;
        let (_, problem) = read_database("Packages.db", &bytes, None);
        assert!(problem.is_some_and(|p| p.contains("package 3 is damaged")));
    }

    #[test]
    fn only_a_plain_table_of_packages_is_read() {
        for schema in [
            "CREATE TABLE Other (hnum, blob)",
            "CREATE VIEW Packages AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) \
             SELECT i AS hnum, x'00' AS blob FROM n",
            "CREATE VIRTUAL TABLE Packages USING fts5(hnum, blob)",
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob AS (hex(zeroblob(5000000 + hnum))))",
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob, CHECK (hex(zeroblob(hnum)) > ''))",
        ] {
            let bytes = sqlite(|db| db.execute_batch(schema).expect(schema));
            let (found, problem) = read_database("rpmdb.sqlite", &bytes, None);
            assert!(found.is_empty());
            assert!(problem.is_some_and(|p| p.contains("no plain table of packages")));
        }
    }

    #[test]
    fn a_check_of_another_table_is_not_computed() {
        // One call that takes minutes, and never gives SQLite a chance to look at the time.
        let bytes = sqlite(|db| {
            db.execute_batch(
                "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);
                 CREATE TABLE Name (x INTEGER, CHECK (instr(zeroblob(4000000 + x),
                     CAST(zeroblob(2000000) || x'01' AS BLOB)) = 0));
                 CREATE TABLE Large (x BLOB);
                 INSERT INTO Large VALUES (zeroblob(5000000));
                 PRAGMA ignore_check_constraints = ON;
                 INSERT INTO Name VALUES (1);",
            )
            .expect("schema");
            db.execute("INSERT INTO Packages (blob) VALUES (?1)", [&headers()[0]])
                .expect("insert");
        });
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(read_database("rpmdb.sqlite", &bytes, None)));
        let (found, problem) = receiver
            .recv_timeout(Duration::from_secs(20))
            .expect("the database is read in time");
        assert_eq!((found.len(), problem), (1, None));
    }

    #[test]
    fn a_berkeley_db_without_all_of_its_entries_is_reported() {
        let mut bytes = berkeley_db_of(&headers());
        // Page 1 is the only one that names packages.
        bytes[512..1024].fill(0);
        let (found, problem) = read_database("Packages", &bytes, None);
        assert!(found.is_empty());
        assert!(problem.is_some_and(|p| p.contains("0 of 4 entries")));
    }

    #[test]
    fn the_module_of_a_package_is_in_its_purl() {
        let bytes = sqlite_of(&[header(&[
            (1000, Value::Text(&["php-common"])),
            (1001, Value::Text(&["8.3.36"])),
            (1002, Value::Text(&["1.el9"])),
            (5096, Value::Text(&["php:8.3:9080020261209:rhel9"])),
        ])]);
        let (found, problem) = read_database("rpmdb.sqlite", &bytes, Some(ROCKY));
        assert_eq!(problem, None);
        assert_eq!(
            purls(&found),
            [
                "pkg:rpm/rocky/php-common@8.3.36-1.el9?distro=rocky-9.4&rpmmod=php%3A8.3%3A9080020261209%3Arhel9"
            ]
        );
    }

    #[test]
    fn small_databases_cannot_make_the_packages_take_much_memory() {
        let package = |requires: &str, count: u32| {
            let mut header = header(&[
                (1000, Value::Text(&["a"])),
                (1001, Value::Text(&["1"])),
                (1002, Value::Text(&["1"])),
                (1049, Value::Text(&[requires])),
            ]);
            // The type and the number of the names, in the last entry of the index.
            header[8 + 3 * 16 + 4..][..4].copy_from_slice(&8u32.to_be_bytes());
            header[8 + 3 * 16 + 12..][..4].copy_from_slice(&count.to_be_bytes());
            header
        };
        // Empty names are left out.
        let found = parse_header(&package(&"\0".repeat(1_000_000), 1_000_000)).expect("header");
        assert!(found.requires.is_empty());
        // Seven million names of one letter.
        let error = parse_header(&package(&"b\0".repeat(7_000_000), 7_000_000));
        assert!(error.is_err_and(|e| e.contains("bytes of memory")));

        // The packages before the limit stay next to the reason.
        let line = "a\t1\t\t\t\t\t\t\t\t\n";
        let count = MAX_PACKAGE_MEMORY / 1024;
        let mut packages = Packages::default();
        let error = read_manifest(&line.repeat(count), &mut packages);
        assert!(error.is_err_and(|e| e.contains("bytes of memory")));
        assert!(!packages.list.is_empty() && packages.list.len() < count);

        // Every dependency repeats the PURL of its target, here a long one.
        let long = "x".repeat(1_000_000);
        let list = vec![Package {
            name: long.clone(),
            version: "1-1".to_string(),
            requires: vec![long; 300],
            ..Package::default()
        }];
        let packages = Packages { list, memory: 0 };
        let (found, problem) = components(&packages, None);
        assert_eq!(found.len(), 1);
        assert!(problem.is_some_and(|p| p.contains("bytes of memory")));
    }

    #[test]
    fn a_database_of_thousands_of_packages_is_read() {
        let texts: Vec<[String; 2]> = (0..6000)
            .map(|i| {
                [
                    format!("package-with-a-name-{i}"),
                    format!("lib{i}.so.6()(64bit)"),
                ]
            })
            .collect();
        let headers: Vec<Vec<u8>> = texts
            .iter()
            .enumerate()
            .map(|(i, [name, library])| {
                let needed: Vec<&str> = (1..=60)
                    .map(|n| texts[(i + n) % texts.len()][1].as_str())
                    .collect();
                header(&[
                    (1000, Value::Text(&[name])),
                    (1001, Value::Text(&["1.2.3"])),
                    (1002, Value::Text(&["4.el9"])),
                    (1047, Value::Text(&[name, library])),
                    (1049, Value::Text(&needed)),
                ])
            })
            .collect();
        let bytes = sqlite_of(&headers);
        let (found, problem) = read_database("rpmdb.sqlite", &bytes, Some(ROCKY));
        assert_eq!(problem, None);
        assert_eq!(found.len(), 6000);
        assert!(found.iter().all(|c| c.dependencies.len() == 60));
        let error = read_sqlite(&bytes, Duration::ZERO, &mut |_| Ok(()));
        assert!(error.is_err_and(|e| e.contains("takes too long")));
    }

    #[test]
    fn slots_that_share_a_package_are_not_read_again_and_again() {
        // A short header in a long blob.
        let mut header = headers().remove(0);
        let length = header.len() as u32;
        header.resize(20_000, 0);
        let mut bytes = ndb_of(&[header]);
        let tail = bytes.len() - 12;
        bytes[NDB_PAGE + 12..][..4].copy_from_slice(&length.to_le_bytes());
        let checksum = adler32(&bytes[NDB_PAGE..tail]);
        bytes[tail..][..4].copy_from_slice(&checksum.to_le_bytes());
        let slot: Vec<u8> = bytes[32..48].to_vec();
        for at in (48..NDB_PAGE).step_by(NDB_BLOCK) {
            bytes[at..at + NDB_BLOCK].copy_from_slice(&slot);
        }
        let (found, problem) = read_database("Packages.db", &bytes, None);
        assert_eq!(found.len(), 1);
        assert!(problem.is_some_and(|p| p.contains("larger than the database")));
    }

    #[test]
    fn the_epoch_of_the_source_comes_from_a_package_with_its_version() {
        let package = |name: &str, version: &str, epoch| Package {
            name: name.to_string(),
            version: version.to_string(),
            epoch,
            source: Some("perl-5.32.1-481.el9.src.rpm".to_string()),
            ..Package::default()
        };
        let list = vec![
            package("perl-Errno", "1.30-481.el9", None),
            package("perl-libs", "5.32.1-481.el9", Some(4)),
        ];
        let packages = Packages { list, memory: 0 };
        assert_eq!(
            purls(&components(&packages, Some(ROCKY)).0),
            [
                "pkg:rpm/rocky/perl-Errno@1.30-481.el9?distro=rocky-9.4&upstream=perl%404%3A5.32.1-481.el9",
                "pkg:rpm/rocky/perl-libs@5.32.1-481.el9?distro=rocky-9.4&epoch=4&upstream=perl",
            ]
        );
        // Alone, a package does not show it. Its own epoch says nothing about that of the source.
        let list = vec![package("perl-Module-Loaded", "0.08-481.el9", Some(1))];
        let packages = Packages { list, memory: 0 };
        assert_eq!(
            purls(&components(&packages, Some(ROCKY)).0),
            [
                "pkg:rpm/rocky/perl-Module-Loaded@0.08-481.el9?distro=rocky-9.4&epoch=1&upstream=perl%405.32.1-481.el9"
            ]
        );
    }

    #[test]
    fn container_manifests_are_read_line_by_line() {
        let line = "openssl-libs\t3.3.7-9.azl3\t1796655732\t1795886404\tMicrosoft Corporation\t(none)\t6595552\tx86_64\t0\topenssl-3.3.7-9.azl3.src.rpm\n";
        let path = "var/lib/rpmmanifest/container-manifest-2";
        let release = Some("ID=azurelinux\nVERSION_ID=\"3.0\"\n");
        let (found, problem) = read_database(path, line.as_bytes(), release);
        assert_eq!(problem, None);
        assert_eq!(
            purls(&found),
            [
                "pkg:rpm/azurelinux/openssl-libs@3.3.7-9.azl3?arch=x86_64&distro=azurelinux-3.0&upstream=openssl"
            ]
        );
        let (found, problem) =
            read_database(path, format!("{line}glibc\t2.38").as_bytes(), release);
        assert_eq!(found.len(), 1);
        assert!(problem.is_some_and(|p| p.contains("line 2")));
    }

    #[test]
    fn distributions_are_named_as_in_os_release() {
        let of = |text: &str| distribution(text).map(|(n, d)| format!("{n} {d}"));
        for (text, expected) in [
            ("ID=\"rhel\"\nVERSION_ID=\"9.4\"", Some("redhat rhel-9.4")),
            ("ID=fedora\nVERSION_ID=41", Some("fedora fedora-41")),
            (
                "ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"",
                Some("opensuse opensuse-leap-15.6"),
            ),
            (
                "ID=\"openEuler\"\nVERSION=\"24.03 (LTS-SP1)\"\nVERSION_ID=\"24.03\"",
                Some("openeuler openeuler-24.03-LTS-SP1"),
            ),
            (
                "ID=\"openEuler\"\nVERSION=\"22.03 LTS\"\nVERSION_ID=\"22.03\"",
                Some("openeuler openeuler-22.03-LTS"),
            ),
            (
                "ID=\"openEuler\"\nVERSION=\"24.03 (LTS)\"\nVERSION_ID=\"24.03\"",
                Some("openeuler openeuler-24.03-LTS"),
            ),
            ("VERSION_ID=9", None),
        ] {
            assert_eq!(of(text).as_deref(), expected, "{text}");
        }
    }
}
