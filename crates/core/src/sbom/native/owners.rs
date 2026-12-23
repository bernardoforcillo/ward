//! Which distribution package installed a file, by the file lists of `dpkg`, `apk` and `rpm`.
//!
//! A file belongs to a package only when exactly one package lists it, and with the digest the file
//! has now. One that `pip` or `npm` replaced later has another digest and belongs to none.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use sha2::{Digest as _, Sha256};

use crate::models::{Component, DISTRIBUTION_PACKAGE_PROP};
use crate::sbom::native::util::{decode_base64, encode_hex};

/// Digest of a file, with the algorithm the package database uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileDigest {
    /// `dpkg`, and `rpm` packages of old distributions.
    Md5([u8; 16]),
    /// `apk`.
    Sha1([u8; 20]),
    /// `rpm`.
    Sha256([u8; 32]),
}

impl FileDigest {
    pub(crate) fn sha256(content: &[u8]) -> Self {
        Self::Sha256(Sha256::digest(content).into())
    }

    /// Read a hexadecimal MD5 or SHA-256, going by its length.
    pub(crate) fn from_hex(text: &[u8]) -> Option<Self> {
        let mut bytes = [0u8; 32];
        let (pairs, []) = text.as_chunks::<2>() else {
            return None;
        };
        if !matches!(pairs.len(), 16 | 32) {
            return None;
        }
        for (byte, pair) in bytes.iter_mut().zip(pairs) {
            let digit = |c: u8| (c as char).to_digit(16);
            *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
        }
        Some(match pairs.len() {
            32 => Self::Sha256(bytes),
            _ => Self::Md5(*bytes.first_chunk()?),
        })
    }

    /// In hexadecimal, of which the length shows the algorithm.
    fn hex(&self) -> String {
        match self {
            Self::Md5(digest) => encode_hex(digest),
            Self::Sha1(digest) => encode_hex(digest),
            Self::Sha256(digest) => encode_hex(digest),
        }
    }

    fn is_of(&self, content: &[u8]) -> bool {
        match self {
            Self::Md5(digest) => md5(content) == *digest,
            Self::Sha1(digest) => sha1(content) == *digest,
            Self::Sha256(_) => Self::sha256(content) == *self,
        }
    }
}

/// Call `block` for each 64 bytes of `content` with the padding that MD5 and SHA-1 share.
fn for_each_block(content: &[u8], length: [u8; 8], mut block: impl FnMut(&[u8; 64])) {
    let (blocks, rest) = content.as_chunks::<64>();
    blocks.iter().for_each(&mut block);
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let end = if rest.len() < 56 { 64 } else { 128 };
    tail[end - 8..end].copy_from_slice(&length);
    tail[..end].as_chunks::<64>().0.iter().for_each(block);
}

const MD5_START: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
const SHA1_START: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

fn md5_block(state: &mut [u32; 4], block: &[u8; 64]) {
    const SHIFTS: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    static CONSTANTS: LazyLock<[u32; 64]> = LazyLock::new(|| {
        std::array::from_fn(|i| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32)
    });
    let words = block.as_chunks::<4>().0;
    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64 {
        let (mix, word) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), 5 * i + 1),
            2 => (b ^ c ^ d, 3 * i + 5),
            _ => (c ^ (b | !d), 7 * i),
        };
        let sum = a
            .wrapping_add(mix)
            .wrapping_add(CONSTANTS[i])
            .wrapping_add(u32::from_le_bytes(words[word % 16]));
        let rotated = sum.rotate_left(SHIFTS[i / 16][i % 4]);
        (a, d, c, b) = (d, c, b, b.wrapping_add(rotated));
    }
    for (part, add) in state.iter_mut().zip([a, b, c, d]) {
        *part = part.wrapping_add(add);
    }
}

fn sha1_block(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut words = [0u32; 80];
    for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..80 {
        words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, word) in words.iter().enumerate() {
        let (mix, constant) = match i / 20 {
            0 => ((b & c) | (!b & d), 0x5a82_7999),
            1 => (b ^ c ^ d, 0x6ed9_eba1),
            2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6u32),
        };
        let sum = a
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(*word);
        (e, d, c, b, a) = (d, c, b.rotate_left(30), a, sum);
    }
    for (part, add) in state.iter_mut().zip([a, b, c, d, e]) {
        *part = part.wrapping_add(add);
    }
}

fn md5_bytes(state: [u32; 4]) -> [u8; 16] {
    let mut out = [0; 16];
    for (bytes, part) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = part.to_le_bytes();
    }
    out
}

fn sha1_bytes(state: [u32; 5]) -> [u8; 20] {
    let mut out = [0; 20];
    for (bytes, part) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = part.to_be_bytes();
    }
    out
}

/// MD5 (RFC 1321), which `dpkg` lists. It only tells whether a file was replaced: whoever builds the
/// image writes the list too.
fn md5(content: &[u8]) -> [u8; 16] {
    let mut state = MD5_START;
    let bits = (content.len() as u64).wrapping_mul(8);
    for_each_block(content, bits.to_le_bytes(), |block| {
        md5_block(&mut state, block)
    });
    md5_bytes(state)
}

/// SHA-1 (FIPS 180-4), which `apk` lists.
fn sha1(content: &[u8]) -> [u8; 20] {
    let mut state = SHA1_START;
    let bits = (content.len() as u64).wrapping_mul(8);
    for_each_block(content, bits.to_be_bytes(), |block| {
        sha1_block(&mut state, block)
    });
    sha1_bytes(state)
}

/// MD5 and SHA-1 of a file that is read in parts.
pub(crate) struct ContentHasher {
    md5: [u32; 4],
    sha1: [u32; 5],
    /// What does not fill a block yet.
    rest: Vec<u8>,
    length: u64,
}

impl ContentHasher {
    pub(crate) fn new() -> Self {
        Self {
            md5: MD5_START,
            sha1: SHA1_START,
            rest: Vec::new(),
            length: 0,
        }
    }

    pub(crate) fn update(&mut self, content: &[u8]) {
        self.length = self.length.wrapping_add(content.len() as u64);
        self.rest.extend_from_slice(content);
        let (blocks, rest) = self.rest.as_chunks::<64>();
        for block in blocks {
            md5_block(&mut self.md5, block);
            sha1_block(&mut self.sha1, block);
        }
        let done = self.rest.len() - rest.len();
        self.rest.drain(..done);
    }

    /// Both digests in hexadecimal, for [`Owners::was_replaced`].
    pub(crate) fn finish(mut self) -> String {
        let bits = self.length.wrapping_mul(8);
        for_each_block(&self.rest, bits.to_le_bytes(), |block| {
            md5_block(&mut self.md5, block);
        });
        for_each_block(&self.rest, bits.to_be_bytes(), |block| {
            sha1_block(&mut self.sha1, block);
        });
        let (md5, sha1) = (md5_bytes(self.md5), sha1_bytes(self.sha1));
        format!("{} {}", encode_hex(&md5), encode_hex(&sha1))
    }
}

/// The file in which an installer of Python packages leaves its name, next to the metadata at
/// `path`. pip writes it, also when it installs the version again that a package had installed.
pub(crate) fn installer_of(metadata: &str) -> Option<String> {
    let dir = metadata.strip_suffix("/METADATA")?;
    dir.ends_with(".dist-info")
        .then(|| format!("{dir}/INSTALLER"))
}

pub(crate) fn is_installer(path: &str) -> bool {
    path.ends_with(".dist-info/INSTALLER")
}

/// Name of the Debian package, without the architecture, whose checksums are at `path`.
pub(crate) fn md5sums_package(path: &str) -> Option<&str> {
    let name = path
        .strip_prefix("var/lib/dpkg/info/")
        // Distroless images.
        .or_else(|| path.strip_prefix("var/lib/dpkg/status.d/"))?
        .strip_suffix(".md5sums")?;
    (!name.contains('/')).then_some(name)
}

pub(crate) const APK_REPOSITORIES: &str = "etc/apk/repositories";
pub(crate) const APK_WORLD: &str = "etc/apk/world";

/// The files whose package is wanted, by directory.
#[derive(Default)]
pub(crate) struct WantedFiles<'a>(HashMap<&'a str, HashSet<&'a str>>);

impl<'a> WantedFiles<'a> {
    pub(crate) fn add(&mut self, path: &'a str) {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.0.entry(dir).or_default().insert(name);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Names of the wanted files in `dir`.
    pub(crate) fn in_dir(&self, dir: &str) -> Option<&HashSet<&'a str>> {
        self.0.get(dir)
    }

    fn contains(&self, path: &str) -> bool {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.in_dir(dir).is_some_and(|names| names.contains(name))
    }
}

/// Packages by the files they list. A path that several list, or one lists twice, has none.
#[derive(Default)]
pub(crate) struct Owners(HashMap<String, Option<(FileDigest, String)>>);

impl Owners {
    /// The package with the PURL `package` lists the file at `path`.
    pub(crate) fn add(&mut self, path: &str, digest: Option<FileDigest>, package: &str) {
        let owner = digest.map(|digest| (digest, package.to_string()));
        match self.0.get_mut(path) {
            Some(known) => *known = None,
            None => {
                self.0.insert(path.to_string(), owner);
            }
        }
    }

    /// Read the checksums of the Debian package `name`: a digest, two spaces and a path per line.
    pub(crate) fn add_md5sums(
        &mut self,
        name: &str,
        text: &str,
        packages: &HashMap<&str, Vec<&str>>,
        wanted: &WantedFiles,
    ) {
        let (name, arch) = name.split_once(':').unwrap_or((name, ""));
        let same_name = packages.get(name).map_or(&[][..], Vec::as_slice);
        let arch = format!("arch={arch}");
        let of_arch = |purl: &&&str| purl.split(['?', '&']).any(|part| part == arch);
        let package = match same_name {
            [only] => Some(only),
            several => several.iter().find(of_arch),
        };
        for line in text.lines() {
            let Some((digest, path)) = line.split_once("  ") else {
                continue;
            };
            if wanted.contains(path) {
                let digest = FileDigest::from_hex(digest.as_bytes()).filter(|_| package.is_some());
                self.add(path, digest, package.copied().unwrap_or_default());
            }
        }
    }

    /// Read the file lists in the database of `apk`: `F:` a directory, `R:` a file in it, and `Z:`
    /// the digest of that file.
    pub(crate) fn add_apk(
        &mut self,
        text: &str,
        packages: &HashMap<&str, Vec<&str>>,
        wanted: &WantedFiles,
    ) {
        let (mut name, mut dir) = ("", "");
        let mut file: Option<String> = None;
        for line in text.lines() {
            let (key, value) = line.split_once(':').unwrap_or(("", ""));
            if !matches!(key, "a" | "Z")
                && let Some(path) = file.take()
            {
                self.add(&path, None, "");
            }
            match key {
                "" => (name, dir) = ("", ""),
                "P" => name = value,
                "F" => dir = value,
                "R" => {
                    let names = wanted.in_dir(dir);
                    file = names
                        .filter(|names| names.contains(value))
                        .map(|_| format!("{dir}/{value}"));
                }
                "Z" => {
                    let Some(path) = file.take() else {
                        continue;
                    };
                    let digest = value.strip_prefix("Q1").and_then(decode_base64);
                    let digest = digest.and_then(|bytes| bytes.try_into().ok());
                    match packages.get(name).map(Vec::as_slice) {
                        Some([only]) => self.add(&path, digest.map(FileDigest::Sha1), only),
                        _ => self.add(&path, None, ""),
                    }
                }
                _ => {}
            }
        }
        if let Some(path) = file {
            self.add(&path, None, "");
        }
    }

    /// PURL of the package that lists the file at `path`, whatever it holds now. Empty when several
    /// do, or when Ward does not know the package.
    pub(crate) fn lists(&self, path: &str) -> Option<&str> {
        let owner = self.0.get(path)?.as_ref();
        Some(owner.map_or("", |(_, package)| package.as_str()))
    }

    /// Whether the package that lists the file at `path` lists another digest than those the file has
    /// now, given in hexadecimal.
    pub(crate) fn was_replaced<'d>(
        &self,
        path: &str,
        mut digests: impl Iterator<Item = &'d str>,
    ) -> bool {
        let Some(Some((listed, _))) = self.0.get(path) else {
            return false;
        };
        let listed = listed.hex();
        digests.any(|digest| digest.len() == listed.len() && digest != listed)
    }

    /// PURL of the package that installed the file at `path`, whose `content` or digest is given.
    pub(crate) fn of(&self, path: &str, content: Content) -> Option<&str> {
        let (digest, package) = self.0.get(path)?.as_ref()?;
        let is_same = match content {
            Content::Bytes(bytes) => digest.is_of(bytes),
            Content::Digest(own) => *digest == own,
        };
        is_same.then_some(package.as_str())
    }
}

/// What is known about the content of a file.
pub(crate) enum Content<'a> {
    Bytes(&'a [u8]),
    Digest(FileDigest),
}

/// Whether nothing shows that `apk` installed packages of others than Alpine Linux `release`: every
/// repository is one of that release, and none was installed from a file, whose digest `world` has.
/// A repository given with `--repository` is in neither file.
pub(crate) fn is_plain_alpine(
    release: &str,
    repositories: Option<&str>,
    world: Option<&str>,
) -> bool {
    let mut parts = release.split('.');
    let (Some(major), Some(minor)) = (parts.next(), parts.next()) else {
        return false;
    };
    let branch = format!("alpinelinux.org/alpine/v{major}.{minor}/");
    let Some((repositories, world)) = repositories.zip(world) else {
        return false;
    };
    let mut lines = repositories
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .peekable();
    lines.peek().is_some() && lines.all(|line| line.contains(&branch)) && !world.contains("><")
}

/// More packages than this that install the same library say nothing certain about it, and each copy
/// would name all of them.
const MAX_OWNERS: usize = 16;

/// Leave the owner only on packages of which every copy has one. The same version installed twice is
/// one component, and the copy that `pip` or `npm` installed has no owner.
pub(crate) fn keep_certain(components: &mut [Component]) {
    let mut owners: HashMap<String, Option<Vec<String>>> = HashMap::new();
    let owned = |c: &&Component| c.properties.contains_key(DISTRIBUTION_PACKAGE_PROP);
    for purl in components
        .iter()
        .filter(owned)
        .filter_map(|c| c.purl.as_ref())
    {
        owners.insert(purl.clone(), Some(Vec::new()));
    }
    let known = |owners: &mut HashMap<String, Option<Vec<String>>>, c: &Component| {
        let slot = c.purl.as_ref().and_then(|purl| owners.get_mut(purl))?;
        match (c.properties.get(DISTRIBUTION_PACKAGE_PROP), slot.as_mut()) {
            (Some(owner), Some(list)) if !list.contains(owner) => {
                list.push(owner.clone());
                if list.len() > MAX_OWNERS {
                    *slot = None;
                }
            }
            (Some(_), _) => {}
            (None, _) => *slot = None,
        }
        Some(())
    };
    for component in components.iter() {
        known(&mut owners, component);
    }
    for component in components {
        let list = component.purl.as_ref().and_then(|purl| owners.get(purl));
        match list {
            Some(Some(list)) => component
                .properties
                .insert(DISTRIBUTION_PACKAGE_PROP.to_string(), list.join(" ")),
            _ => component.properties.remove(DISTRIBUTION_PACKAGE_PROP),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_library_of_very_many_packages_has_no_owner() {
        let left = |owners: usize| {
            let mut copies: Vec<Component> = (0..owners)
                .map(|at| {
                    let mut copy = crate::sbom::native::util::make_library_component(
                        "left",
                        "1",
                        "pkg:pypi/left@1",
                    );
                    let owner = format!("pkg:deb/debian/p{at}@1");
                    copy.properties
                        .insert(DISTRIBUTION_PACKAGE_PROP.to_string(), owner);
                    copy
                })
                .collect();
            keep_certain(&mut copies);
            let named = copies
                .iter()
                .filter_map(|c| c.properties.get(DISTRIBUTION_PACKAGE_PROP));
            named.map(|list| list.split(' ').count()).sum::<usize>()
        };
        assert_eq!(left(MAX_OWNERS), MAX_OWNERS * MAX_OWNERS);
        assert_eq!(left(5_000), 0);
    }

    #[test]
    fn digests_match_the_published_test_vectors() {
        let hex = crate::sbom::native::util::encode_hex;
        // RFC 1321, RFC 3174, and lengths at which the padding needs another block.
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            hex(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        for (length, of_md5, of_sha1) in [
            (
                55,
                "ef1772b6dff9a122358552954ad0df65",
                "c1c8bbdc22796e28c0e15163d20899b65621d65a",
            ),
            (
                56,
                "3b0c8ac703f828b04c6c197006d17218",
                "c2db330f6083854c99d4b5bfb6e8f29f201be699",
            ),
            (
                63,
                "b06521f39153d618550606be297466d5",
                "03f09f5b158a7a8cdad920bddc29b81c18a551f5",
            ),
            (
                64,
                "014842d480b571495a4a0363793f7367",
                "0098ba824b5c16427bd7a1122a5a442a25ec644d",
            ),
            (
                65,
                "c743a45e0d2e6a95cb859adae0248435",
                "11655326c708d70319be2610e8a57d9a5b959d3b",
            ),
            (
                1000,
                "cabe45dcc9ae5b66ba86600cca6b8ba8",
                "291e9a6c66994949b57ba5e650361e98fc36b1ba",
            ),
        ] {
            let text = vec![b'a'; length];
            assert_eq!(hex(&md5(&text)), of_md5, "{length}");
            assert_eq!(hex(&sha1(&text)), of_sha1, "{length}");
            let mut parts = ContentHasher::new();
            text.chunks(7).for_each(|part| parts.update(part));
            assert_eq!(parts.finish(), format!("{of_md5} {of_sha1}"), "{length}");
        }
    }

    #[test]
    fn a_file_has_an_owner_only_when_one_package_lists_it_as_it_is() {
        const PATH: &str = "usr/lib/python3/dist-packages/a-1.dist-info/METADATA";
        let packages = HashMap::from([
            ("a", vec!["pkg:deb/debian/a@1?arch=all"]),
            (
                "b",
                vec![
                    "pkg:deb/debian/b@1?arch=amd64",
                    "pkg:deb/debian/b@1?arch=i386",
                ],
            ),
        ]);
        let mut wanted = WantedFiles::default();
        wanted.add(PATH);
        let owner = |lists: &[(&str, &str)], content: &[u8]| {
            let mut owners = Owners::default();
            for (name, digest) in lists {
                let text = format!("damaged\n{digest}  {PATH}\n");
                owners.add_md5sums(name, &text, &packages, &wanted);
            }
            owners.of(PATH, Content::Bytes(content)).map(str::to_string)
        };
        let abc = "900150983cd24fb0d6963f7d28e17f72";
        let deb = |purl: &str| Some(format!("pkg:deb/debian/{purl}"));
        assert_eq!(owner(&[("a", abc)], b"abc"), deb("a@1?arch=all"));
        assert_eq!(owner(&[("b:i386", abc)], b"abc"), deb("b@1?arch=i386"));
        // Replaced, listed by two packages, by one of unknown architecture or by one that is gone.
        assert_eq!(owner(&[("a", abc)], b"abd"), None);
        assert_eq!(owner(&[("a", abc), ("b:i386", abc)], b"abc"), None);
        assert_eq!(owner(&[("b", abc)], b"abc"), None);
        assert_eq!(owner(&[("c", abc)], b"abc"), None);
        assert_eq!(owner(&[("a", "zz")], b"abc"), None);
    }

    #[test]
    fn apk_lists_files_by_directory() {
        const DIR: &str = "usr/lib/python3.12/site-packages/a-1.dist-info";
        let path = format!("{DIR}/METADATA");
        let packages = HashMap::from([("py3-a", vec!["pkg:apk/alpine/py3-a@1-r0"])]);
        let mut wanted = WantedFiles::default();
        wanted.add(&path);
        // The digest is the SHA-1 of "abc".
        let digest = "Z:Q1qZk+NkcGgWq6PiVxeFDCbJzQ2J0=";
        for (text, owned) in [
            (
                format!("P:py3-a\nF:{DIR}\nR:METADATA\na:0:0:644\n{digest}\n"),
                true,
            ),
            (format!("P:py3-a\nF:{DIR}\nR:RECORD\n{digest}\n"), false),
            (
                format!("P:py3-a\nF:{DIR}\nR:METADATA\nR:RECORD\n{digest}\n"),
                false,
            ),
            (
                format!("P:py3-a\nF:{DIR}\nR:METADATA\n\nP:b\n{digest}\n"),
                false,
            ),
            (format!("P:py3-a\nF:{DIR}\nR:METADATA"), false),
        ] {
            let mut owners = Owners::default();
            owners.add_apk(&text, &packages, &wanted);
            let owner = owners.of(&path, Content::Bytes(b"abc"));
            assert_eq!(owner.is_some(), owned, "{text}");
        }
    }

    #[test]
    fn packages_of_other_repositories_are_not_taken_for_those_of_alpine() {
        let main = "https://dl-cdn.alpinelinux.org/alpine/v3.20/main\n#https://x.example/\n";
        let plain = |repositories: &str, world: &str| {
            is_plain_alpine("3.20.3", Some(repositories), Some(world))
        };
        assert!(plain(main, "py3-pip\n"));
        assert!(!plain(main, "py3-pip><Q1abc=\n"));
        assert!(!plain("", ""));
        for other in [
            "https://x.example/v3.20/",
            "https://dl-cdn.alpinelinux.org/alpine/edge/main",
        ] {
            assert!(!plain(&format!("{main}{other}\n"), ""));
        }
        assert!(!is_plain_alpine("3.20.3", None, Some("")));
    }
}
