//! Reader for ZIP archives that takes single files out of them, for archives nobody vouches for.
//!
//! The central directory decides what an archive holds, as it does for the Java runtime. Every
//! size in it is a claim: sizes, counts, checksums and the total work are checked against it and
//! against the limits below, and anything that does not fit is an error, never a shorter list.

use std::cell::Cell;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use flate2::Crc;
use flate2::read::DeflateDecoder;

/// Largest central directory of one archive, about a million files.
const MAX_DIRECTORY_BYTES: u64 = 128 * 1024 * 1024;
/// Most files in the archives of one scan.
const MAX_ENTRIES: u64 = 20_000_000;
/// Most files Ward has to look into in the archives of one scan.
const MAX_WANTED: u64 = 200_000;
/// Most bytes unpacked from the archives of one scan.
const MAX_UNPACKED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Longest time spent on one archive with everything in it, and on all archives of one scan. An
/// image can hold any number of them; the largest real ones take well below a minute.
const MAX_ARCHIVE_TIME: Duration = Duration::from_secs(120);
const MAX_SCAN_TIME: Duration = Duration::from_secs(300);

const END_LEN: u64 = 22;
const END_SIGNATURE: [u8; 4] = *b"PK\x05\x06";
const END64_LEN: u64 = 56;
const END64_SIGNATURE: [u8; 4] = *b"PK\x06\x06";
const LOCATOR_LEN: u64 = 20;
const LOCATOR_SIGNATURE: [u8; 4] = *b"PK\x06\x07";
const ENTRY_LEN: usize = 46;
const ENTRY_SIGNATURE: [u8; 4] = *b"PK\x01\x02";
const LOCAL_LEN: usize = 30;
const LOCAL_SIGNATURE: [u8; 4] = *b"PK\x03\x04";

/// Data of an archive on its way to a decoder. A stream can be long and unpack to nothing, so the
/// time is checked where it is read, not only where something comes out.
struct Timed<'a, R> {
    inner: R,
    budget: &'a ZipBudget,
}

impl<R: Read> Read for Timed<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.budget.check_time()?;
        self.inner.read(buf)
    }
}

/// Time left for the archives of one scan, whose projects can be read by several threads. Each
/// thread counts.
#[derive(Clone)]
pub(crate) struct ScanTime(Arc<Mutex<Duration>>);

impl Default for ScanTime {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(MAX_SCAN_TIME)))
    }
}

impl ScanTime {
    #[cfg(test)]
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn left(&self) -> MutexGuard<'_, Duration> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the archives of one scan may still use.
pub(crate) struct ZipBudget {
    entries: Cell<u64>,
    wanted: Cell<u64>,
    unpacked: Cell<u64>,
    deadline: Cell<Instant>,
    /// Whether the deadline is that of the scan, not that of the archive.
    is_last: Cell<bool>,
    time: ScanTime,
}

impl ZipBudget {
    pub(crate) fn new(time: ScanTime) -> Self {
        Self {
            entries: Cell::new(MAX_ENTRIES),
            wanted: Cell::new(MAX_WANTED),
            unpacked: Cell::new(MAX_UNPACKED_BYTES),
            deadline: Cell::new(Instant::now() + MAX_ARCHIVE_TIME),
            is_last: Cell::new(false),
            time,
        }
    }

    pub(crate) fn time(&self) -> ScanTime {
        self.time.clone()
    }

    /// Run `read`, which reads one archive with everything in it, against the clock.
    pub(crate) fn time_archive<T>(&self, read: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let left = *self.time.left();
        let start = Instant::now();
        self.deadline.set(start + left.min(MAX_ARCHIVE_TIME));
        self.is_last.set(left < MAX_ARCHIVE_TIME);
        let result = self.check_time().and_then(|()| read());
        let mut left = self.time.left();
        *left = left.saturating_sub(start.elapsed());
        result
    }

    fn spend(counter: &Cell<u64>, amount: u64, what: &str) -> io::Result<()> {
        let left = counter
            .get()
            .checked_sub(amount)
            .ok_or_else(|| limit_reached(what))?;
        counter.set(left);
        Ok(())
    }

    fn check_time(&self) -> io::Result<()> {
        if Instant::now() >= self.deadline.get() {
            let (limit, what) = match self.is_last.get() {
                true => (MAX_SCAN_TIME, "all archives"),
                false => (MAX_ARCHIVE_TIME, "one archive"),
            };
            let limit = limit.as_secs();
            return Err(limit_reached(&format!("{limit} seconds for {what}")));
        }
        Ok(())
    }
}

/// A file in an archive, as the central directory describes it.
#[derive(Debug, Clone)]
pub(crate) struct ZipEntry {
    /// Path inside the archive; bytes that are not UTF-8 are replaced.
    pub name: String,
    method: u16,
    encrypted: bool,
    crc: u32,
    compressed: u64,
    size: u64,
    /// Position of the local header in the file.
    position: u64,
}

fn damaged(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("not a readable ZIP archive: {what}"),
    )
}

/// Whether the archive is broken, and not only more than Ward reads.
pub(crate) fn is_damage(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    )
}

/// Error for a limit that is used up, so that nothing more can be read.
pub(crate) fn limit_reached(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::QuotaExceeded,
        format!("scan limit reached: {what}"),
    )
}

pub(crate) fn is_limit(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::QuotaExceeded
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from(u16_at(bytes, at)) | u32::from(u16_at(bytes, at + 2)) << 16
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32_at(bytes, at)) | u64::from(u32_at(bytes, at + 4)) << 32
}

/// Read `len` bytes at `position`.
fn read_at(reader: &mut (impl Read + Seek), position: u64, len: usize) -> io::Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(position))?;
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Where the central directory lies in the file.
#[derive(Debug, Clone, Copy)]
struct Directory {
    start: u64,
    size: u64,
    count: u64,
    /// Whether `count` is exact; without ZIP64 it wraps at 65536.
    exact: bool,
    /// Bytes in front of the archive, such as the start script of an executable JAR. Positions in
    /// the directory do not count them.
    prefix: u64,
}

impl Directory {
    /// Read the end record at `end`, or the ZIP64 record in front of it.
    fn from_end_record(
        reader: &mut (impl Read + Seek),
        record: &[u8],
        end: u64,
    ) -> io::Result<Self> {
        let (count, size, offset) = (u16_at(record, 10), u32_at(record, 12), u32_at(record, 16));
        let is_zip64 = count == u16::MAX || size == u32::MAX || offset == u32::MAX;
        if is_zip64 && let Some(directory) = Self::zip64(reader, end)? {
            return Ok(directory);
        }
        if u16_at(record, 4) != 0 || u16_at(record, 6) != 0 {
            return Err(damaged("it is split into several files"));
        }
        Self::ending_at(
            end,
            u64::from(size),
            u64::from(offset),
            u64::from(count),
            false,
        )
    }

    fn zip64(reader: &mut (impl Read + Seek), end: u64) -> io::Result<Option<Self>> {
        let Some(locator_at) = end.checked_sub(LOCATOR_LEN) else {
            return Ok(None);
        };
        let locator = read_at(reader, locator_at, LOCATOR_LEN as usize)?;
        if !locator.starts_with(&LOCATOR_SIGNATURE) {
            return Ok(None);
        }
        // The stated position does not count bytes in front of the archive.
        let positions = [locator_at.checked_sub(END64_LEN), Some(u64_at(&locator, 8))];
        for at in positions.into_iter().flatten() {
            if at.checked_add(END64_LEN).is_none_or(|end| end > locator_at) {
                continue;
            }
            let record = read_at(reader, at, END64_LEN as usize)?;
            if record.starts_with(&END64_SIGNATURE) {
                let (count, size, offset) = (
                    u64_at(&record, 32),
                    u64_at(&record, 40),
                    u64_at(&record, 48),
                );
                return Self::ending_at(at, size, offset, count, true).map(Some);
            }
        }
        Err(damaged("its ZIP64 end record is missing"))
    }

    fn ending_at(end: u64, size: u64, offset: u64, count: u64, exact: bool) -> io::Result<Self> {
        let start = end.checked_sub(size);
        let prefix = start.and_then(|start| start.checked_sub(offset));
        match (start, prefix) {
            (Some(start), Some(prefix)) => Ok(Self {
                start,
                size,
                count,
                exact,
                prefix,
            }),
            _ => Err(damaged("its file list lies outside the file")),
        }
    }

    fn find(reader: &mut (impl Read + Seek)) -> io::Result<Self> {
        let len = reader.seek(SeekFrom::End(0))?;
        if len == 0 {
            return Err(damaged("the file is empty"));
        }
        // The end record is followed by a comment of up to 64 KiB.
        let tail_len = len.min(END_LEN + u64::from(u16::MAX));
        let tail_at = len - tail_len;
        let tail = read_at(reader, tail_at, tail_len as usize)?;
        let mut problem = None;
        for at in (0..tail.len()).rev() {
            let Some(record) = tail[at..].get(..END_LEN as usize) else {
                continue;
            };
            if !record.starts_with(&END_SIGNATURE)
                || at + record.len() + usize::from(u16_at(record, 20)) > tail.len()
            {
                continue;
            }
            // The signature may also be part of the comment: then no file list ends here.
            let end = tail_at + at as u64;
            let found = Self::from_end_record(reader, record, end).and_then(|directory| {
                // An empty archive is an end record and nothing else.
                let is_list = end == 0 && directory.size == 0 && directory.count == 0
                    || directory.size >= ENTRY_LEN as u64
                        && read_at(reader, directory.start, 4)? == ENTRY_SIGNATURE;
                is_list
                    .then_some(directory)
                    .ok_or_else(|| damaged("its file list is not where it should be"))
            });
            match found {
                Ok(directory) => return Ok(directory),
                Err(e) => problem = problem.or(Some(e)),
            }
        }
        Err(problem.unwrap_or_else(|| damaged("it has no end record, so it may be cut off")))
    }
}

/// Files of the archive in `reader` whose path `wanted` accepts.
pub(crate) fn list_entries(
    reader: &mut (impl Read + Seek),
    budget: &ZipBudget,
    wanted: impl Fn(&str) -> bool,
) -> io::Result<Vec<ZipEntry>> {
    let directory = Directory::find(reader)?;
    if directory.size > MAX_DIRECTORY_BYTES {
        return Err(io::Error::other(format!(
            "its file list is larger than {MAX_DIRECTORY_BYTES} bytes"
        )));
    }
    reader.seek(SeekFrom::Start(directory.start))?;
    let mut list = BufReader::new(reader.take(directory.size));
    let mut left = directory.size;
    let mut count = 0u64;
    let mut entries = Vec::new();
    while left > 0 {
        let mut head = [0u8; ENTRY_LEN];
        list.read_exact(&mut head)
            .map_err(|_| damaged("its file list is cut off"))?;
        if !head.starts_with(&ENTRY_SIGNATURE) {
            return Err(damaged("its file list is damaged"));
        }
        ZipBudget::spend(&budget.entries, 1, "20000000 files in archives")?;
        budget.check_time()?;
        let (name_len, extra_len, comment_len) =
            (u16_at(&head, 28), u16_at(&head, 30), u16_at(&head, 32));
        let variable = usize::from(name_len) + usize::from(extra_len) + usize::from(comment_len);
        left = left
            .checked_sub((ENTRY_LEN + variable) as u64)
            .ok_or_else(|| damaged("its file list is cut off"))?;
        let mut rest = vec![0; variable];
        list.read_exact(&mut rest)
            .map_err(|_| damaged("its file list is cut off"))?;
        count += 1;

        let (name, rest) = rest.split_at(usize::from(name_len));
        let name = String::from_utf8_lossy(name);
        if !wanted(&name) {
            continue;
        }
        ZipBudget::spend(&budget.wanted, 1, "200000 package files in archives")?;
        let extra = &rest[..usize::from(extra_len)];
        let mut large = zip64_sizes(extra);
        let mut size_of = |stated: u32| {
            if stated == u32::MAX {
                large.next().unwrap_or(u64::from(stated))
            } else {
                u64::from(stated)
            }
        };
        let size = size_of(u32_at(&head, 24));
        let compressed = size_of(u32_at(&head, 20));
        let offset = size_of(u32_at(&head, 42));
        let position = directory
            .prefix
            .checked_add(offset)
            .ok_or_else(|| damaged("a file lies outside the archive"))?;
        entries.push(ZipEntry {
            name: name.into_owned(),
            method: u16_at(&head, 10),
            encrypted: u16_at(&head, 8) & 1 != 0,
            crc: u32_at(&head, 16),
            compressed,
            size,
            position,
        });
    }
    let expected = if directory.exact {
        count
    } else {
        count & 0xFFFF
    };
    if expected != directory.count {
        return Err(damaged("its file list does not have the stated length"));
    }
    Ok(entries)
}

/// Values of the ZIP64 extra field, which holds those that do not fit in 32 bits, in order.
fn zip64_sizes(mut extra: &[u8]) -> impl Iterator<Item = u64> {
    let mut values: &[u8] = &[];
    while extra.len() >= 4 {
        let (id, len) = (u16_at(extra, 0), usize::from(u16_at(extra, 2)));
        let Some(content) = extra.get(4..4 + len) else {
            break;
        };
        if id == 1 {
            values = content;
            break;
        }
        extra = &extra[4 + len..];
    }
    values
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| u64::from_le_bytes(*b))
}

/// Unpack one file of at most `limit` bytes and check it against its size and checksum.
pub(crate) fn read_entry(
    reader: &mut (impl Read + Seek),
    entry: &ZipEntry,
    limit: u64,
    budget: &ZipBudget,
) -> io::Result<Vec<u8>> {
    if entry.encrypted {
        return Err(io::Error::other("the file is encrypted"));
    }
    if entry.size > limit {
        return Err(io::Error::other(format!(
            "the file is larger than {limit} bytes"
        )));
    }
    // Several entries can point at the same data, so what goes in counts too. It has to be there.
    let len = reader.seek(SeekFrom::End(0))?;
    if entry.compressed > len.saturating_sub(entry.position) {
        return Err(damaged("a file lies outside the archive"));
    }
    ZipBudget::spend(
        &budget.unpacked,
        entry.size.max(entry.compressed),
        "16 GiB of data unpacked from archives",
    )?;
    let local = read_at(reader, entry.position, LOCAL_LEN)
        .map_err(|_| damaged("a file lies outside the archive"))?;
    if !local.starts_with(&LOCAL_SIGNATURE) {
        return Err(damaged("a file is not where the list says"));
    }
    let skip = u64::from(u16_at(&local, 26)) + u64::from(u16_at(&local, 28));
    reader.seek(SeekFrom::Current(skip as i64))?;
    let stored = Timed {
        inner: reader.take(entry.compressed),
        budget,
    };
    match entry.method {
        0 => unpack(stored, entry),
        8 => unpack(DeflateDecoder::new(stored), entry),
        method => Err(io::Error::other(format!(
            "compression method {method} is not supported"
        ))),
    }
}

fn unpack(mut content: impl Read, entry: &ZipEntry) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut crc = Crc::new();
    let mut chunk = vec![0; 64 * 1024];
    loop {
        let n = match content.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_limit(&e) => return Err(e),
            Err(e) => return Err(damaged(&e.to_string())),
        };
        if (bytes.len() + n) as u64 > entry.size {
            return Err(damaged("a file is longer than stated"));
        }
        crc.update(&chunk[..n]);
        bytes.extend_from_slice(&chunk[..n]);
    }
    if bytes.len() as u64 != entry.size || crc.sum() != entry.crc {
        return Err(damaged("a file does not match its size and checksum"));
    }
    Ok(bytes)
}

/// Archives for tests.
#[cfg(test)]
pub(crate) mod build {
    use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
    use std::time::Instant;

    use super::ZipBudget;
    use flate2::Crc;
    use flate2::write::DeflateEncoder;

    /// Reader of an archive whose time is over as soon as `left` bytes were read.
    pub(crate) struct SlowReader<'a> {
        pub(crate) inner: Cursor<&'a [u8]>,
        pub(crate) budget: &'a ZipBudget,
        pub(crate) left: usize,
    }

    impl Read for SlowReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.left = self.left.saturating_sub(n);
            if self.left == 0 {
                self.budget.deadline.set(Instant::now());
            }
            Ok(n)
        }
    }

    impl Seek for SlowReader<'_> {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.inner.seek(position)
        }
    }

    /// A ZIP archive with `files`, compressed or stored.
    pub(crate) fn zip(files: &[(&str, &[u8])], compress: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut list = Vec::new();
        for (name, content) in files {
            let mut crc = Crc::new();
            crc.update(content);
            let data = if compress {
                let mut encoder = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(content).expect("deflate");
                encoder.finish().expect("deflate")
            } else {
                content.to_vec()
            };
            let mut common = Vec::new();
            common.extend([20, 0, 0, 0, if compress { 8 } else { 0 }, 0, 0, 0, 0, 0]);
            common.extend(crc.sum().to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((content.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            common.extend([0, 0]);
            let position = out.len() as u32;
            out.extend(super::LOCAL_SIGNATURE);
            out.extend(&common);
            out.extend(name.as_bytes());
            out.extend(data);
            list.extend(super::ENTRY_SIGNATURE);
            list.extend([20, 0]);
            list.extend(common);
            list.extend([0; 10]);
            list.extend(position.to_le_bytes());
            list.extend(name.as_bytes());
        }
        let start = out.len() as u32;
        let count = files.len() as u16;
        out.extend(&list);
        out.extend(super::END_SIGNATURE);
        out.extend([0; 4]);
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend((list.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend([0, 0]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn read_all(bytes: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
        let budget = ZipBudget::new(ScanTime::default());
        let mut reader = Cursor::new(bytes);
        let entries = list_entries(&mut reader, &budget, |_| true)?;
        let read = |e: ZipEntry| Ok((e.name.clone(), read_entry(&mut reader, &e, 1000, &budget)?));
        entries.into_iter().map(read).collect()
    }

    fn expected() -> Vec<(String, Vec<u8>)> {
        vec![
            ("a.txt".to_string(), b"first".to_vec()),
            ("d/b".to_string(), vec![7; 900]),
        ]
    }

    fn sample(compress: bool) -> Vec<u8> {
        build::zip(&[("a.txt", b"first"), ("d/b", &[7; 900])], compress)
    }

    /// The end record replaced by a ZIP64 one that alone has the counts and positions.
    fn as_zip64(zip: &[u8]) -> Vec<u8> {
        let end = zip.len() - END_LEN as usize;
        let record = &zip[end..];
        let mut out = zip[..end].to_vec();
        out.extend(END64_SIGNATURE);
        out.extend([0; 20]);
        for _ in 0..2 {
            out.extend(u64::from(u16_at(record, 10)).to_le_bytes());
        }
        out.extend(u64::from(u32_at(record, 12)).to_le_bytes());
        out.extend(u64::from(u32_at(record, 16)).to_le_bytes());
        out.extend(LOCATOR_SIGNATURE);
        out.extend([0; 4]);
        out.extend((end as u64).to_le_bytes());
        out.extend([0; 4]);
        out.extend(END_SIGNATURE);
        out.extend([0; 4]);
        out.extend([0xFF; 12]);
        out.extend([0, 0]);
        out
    }

    #[test]
    fn stored_compressed_prefixed_commented_and_zip64_archives_are_read() {
        for zip in [sample(true), sample(false), as_zip64(&sample(true))] {
            assert_eq!(read_all(&zip).expect("zip"), expected());
            // An executable JAR starts with a shell script.
            let script = [b"#!/bin/sh\n".as_slice(), &zip].concat();
            assert_eq!(read_all(&script).expect("prefix"), expected());
        }
        let empty = build::zip(&[], true);
        assert_eq!(read_all(&empty).expect("empty"), []);
        // A comment that looks like the end record of an empty archive.
        let mut commented = sample(true);
        let comment = [END_SIGNATURE.as_slice(), &[0; 30]].concat();
        let len = commented.len();
        commented[len - 2] = comment.len() as u8;
        commented.extend(comment);
        assert_eq!(read_all(&commented).expect("comment"), expected());
    }

    #[test]
    fn anything_else_is_an_error_and_never_a_shorter_list() {
        let zip = sample(true);
        for len in 0..zip.len() {
            assert!(read_all(&zip[..len]).is_err(), "{len} bytes");
        }
        let end = zip.len() - END_LEN as usize;
        for (at, value) in [
            // Fewer files, a longer list, another list position.
            (end + 10, 1),
            (end + 12, 1),
            (end + 16, 0xFF),
            // Content of the first file.
            (LOCAL_LEN + 5 + 2, 0xFF),
        ] {
            let mut broken = zip.clone();
            broken[at] = value;
            assert!(read_all(&broken).is_err(), "byte {at}");
        }
        for (field, value, message) in [(8, 1, "encrypted"), (10, 99, "method 99")] {
            let mut entry = zip.clone();
            let start = u32_at(&zip, end + 16) as usize;
            entry[start + field] = value;
            let error = read_all(&entry).expect_err("unsupported").to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn a_file_that_unpacks_to_more_than_it_states_stops_at_the_stated_size() {
        let mut zip = build::zip(&[("a", &[0; 5000])], true);
        let error = read_all(&zip).expect_err("limit").to_string();
        assert!(error.contains("larger than 1000"), "{error}");
        let start = u32_at(&zip, zip.len() - 6) as usize;
        zip[start + 24..start + 28].copy_from_slice(&10u32.to_le_bytes());
        let error = read_all(&zip).expect_err("longer").to_string();
        assert!(error.contains("longer than stated"), "{error}");
    }

    #[test]
    fn the_work_of_one_scan_is_limited() {
        let zip = sample(true);
        for (budget, message) in [
            (ZipBudget::new(ScanTime::default()), "16 GiB"),
            (ZipBudget::new(ScanTime::default()), "20000000 files"),
            (ZipBudget::new(ScanTime::default()), "200000 package files"),
            (ZipBudget::new(ScanTime::default()), "120 seconds"),
        ] {
            match message {
                "16 GiB" => budget.unpacked.set(5),
                "20000000 files" => budget.entries.set(1),
                "200000 package files" => budget.wanted.set(1),
                _ => budget.deadline.set(Instant::now()),
            }
            let mut reader = Cursor::new(&zip);
            let result = list_entries(&mut reader, &budget, |_| true).and_then(|entries| {
                entries
                    .iter()
                    .try_for_each(|e| read_entry(&mut reader, e, 1000, &budget).map(drop))
            });
            let error = result.expect_err(message).to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn data_that_unpacks_to_nothing_costs_time_and_bytes_too() {
        // Empty blocks, then the last one: a megabyte of input for a file of zero bytes.
        let mut stream = [0, 0, 0, 0xFF, 0xFF].repeat(200_000);
        stream.extend([1, 0, 0, 0xFF, 0xFF]);
        let mut zip = build::zip(&[("a", &stream)], false);
        let list = u32_at(&zip, zip.len() - 6) as usize;
        zip[list + 10] = 8;
        zip[list + 16..list + 20].fill(0);
        zip[list + 24..list + 28].fill(0);

        let budget = ZipBudget::new(ScanTime::default());
        let mut plain = Cursor::new(&zip[..]);
        let entries = list_entries(&mut plain, &budget, |_| true).expect("list");
        let before = budget.unpacked.get();
        let content = read_entry(&mut plain, &entries[0], 1000, &budget).expect("empty file");
        assert_eq!(content, b"");
        assert_eq!(before - budget.unpacked.get(), stream.len() as u64);

        let mut slow = build::SlowReader {
            inner: Cursor::new(&zip),
            budget: &budget,
            left: stream.len() / 2,
        };
        let error = read_entry(&mut slow, &entries[0], 1000, &budget).expect_err("too slow");
        assert!(error.to_string().contains("120 seconds"), "{error}");
        assert!(slow.inner.position() < zip.len() as u64 * 3 / 4);
    }

    #[test]
    fn all_archives_of_a_scan_share_their_time() {
        let time = ScanTime::default();
        // Two projects of one scan.
        let (one, two) = (ZipBudget::new(time.clone()), ZipBudget::new(time.clone()));
        let wait = Duration::from_millis(5);
        one.time_archive(|| {
            std::thread::sleep(wait);
            Ok(())
        })
        .expect("in time");
        assert!(*two.time().left() <= MAX_SCAN_TIME - wait);

        *time.left() = Duration::ZERO;
        let result = two.time_archive(|| -> io::Result<()> { panic!("read without time") });
        let error = result.expect_err("no time");
        assert!(is_limit(&error) && !is_damage(&error));
        assert!(error.to_string().contains("300 seconds for all archives"));
        // Time that runs out within an archive.
        *time.left() = wait;
        let result = one.time_archive(|| {
            std::thread::sleep(wait * 2);
            one.check_time()
        });
        let error = result.expect_err("too slow").to_string();
        assert!(error.contains("all archives"), "{error}");
        assert_eq!(*time.left(), Duration::ZERO);
    }
}
