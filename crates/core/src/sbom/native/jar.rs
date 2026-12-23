//! Java archives (JAR, WAR, EAR), with the archives inside them.
//!
//! Maven records the coordinates of an artifact in `META-INF/maven/<group>/<artifact>/pom.properties`.
//! An archive with several of them contains several artifacts (a shaded JAR). One without them is
//! listed without a PURL: neither its file name nor its manifest states the group, and a wrong group
//! would look up another package and could make a vulnerable one look clean.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest as _, Sha512};

use crate::models::{Component, UnreadInput};
use crate::sbom::native::java::make_maven_component;
use crate::sbom::native::util::{encode_hex, record_filename, without_userinfo};
use crate::sbom::native::zip::{
    ScanTime, ZipBudget, is_damage, is_limit, limit_reached, list_entries, read_entry,
};

/// Largest archive kept in memory, and the most for all nested archives open at the same time.
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
/// Largest archive read from disk, where it does not have to fit in memory.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// How deep archives may lie inside the scanned one: an EAR with a WAR with a JAR has two levels.
const MAX_NESTING: usize = 3;
/// Most memory for what one scan notes down about archives, at [`NOTE_BYTES`] and two paths each.
const MAX_NOTED_BYTES: u64 = 256 * 1024 * 1024;
const NOTE_BYTES: u64 = 2048;
/// Largest `pom.properties` or manifest.
const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;

/// Property with the place of a component: `app.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar`.
pub(crate) const ARCHIVE_PATH_PROP: &str = "ward:archive_path";

/// Folders of the classes of an application archive, which can hold Maven data too.
const CLASS_ROOTS: [&str; 3] = ["", "WEB-INF/classes/", "BOOT-INF/classes/"];
const MANIFEST: &str = "META-INF/MANIFEST.MF";

const NO_COORDINATES: &str = "Java archive without Maven coordinates (no pom.properties)";
const OTHER_COORDINATES: &str = "Java archive whose pom.properties may all belong to bundled libraries \
     (none matches its file name or manifest)";
const ONLY_POM_XML: &str =
    "Maven artifact in a Java archive without its version (no pom.properties)";
const INVALID_COORDINATES: &str = "Maven artifact in a Java archive without usable coordinates (damaged or unfiltered pom.properties)";

/// Whether the file at `path` is a Java archive, going by its extension.
pub(crate) fn is_java_archive(path: &str) -> bool {
    path.rsplit(['/', '\\'])
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .is_some_and(|(stem, extension)| {
            !stem.is_empty()
                && ["jar", "war", "ear"]
                    .iter()
                    .any(|known| extension.eq_ignore_ascii_case(known))
        })
}

/// Whether the archive at `path`, relative to the scanned directory, is the one that starts Gradle
/// or Maven in a project. It says nothing about the dependencies of the project.
pub(crate) fn is_build_wrapper(path: &str) -> bool {
    [
        "gradle/wrapper/gradle-wrapper.jar",
        ".mvn/wrapper/maven-wrapper.jar",
    ]
    .iter()
    .filter_map(|wrapper| path.strip_suffix(wrapper))
    .any(|dir| dir.is_empty() || dir.ends_with('/'))
}

/// Folders of build tools with a copy of whatever they ever downloaded, plugins included.
const BUILD_CACHES: [&str; 4] = [".m2", ".gradle", ".ivy2", ".cache"];
/// Folders with the test data of a project.
const TEST_FOLDERS: [&str; 8] = [
    "test",
    "tests",
    "__tests__",
    "testdata",
    "test-data",
    "fixtures",
    "mocks",
    "__mocks__",
];

/// Whether a directory scan leaves out the archive at `path`, relative to the scanned directory:
/// it is in a build cache or among test data, so it does not show what the project ships.
pub(crate) fn is_left_out(path: &str) -> bool {
    let (dirs, _) = path.rsplit_once('/').unwrap_or_default();
    dirs.split('/')
        .any(|dir| BUILD_CACHES.contains(&dir) || TEST_FOLDERS.contains(&dir))
}

/// What the archives of one scan may still use.
pub(crate) struct ArchiveBudget {
    zip: ZipBudget,
    /// Bytes of nested archives that may still be in memory at the same time.
    held: Cell<u64>,
    /// Bytes that may still be noted down.
    noted: Cell<u64>,
}

impl Default for ArchiveBudget {
    fn default() -> Self {
        Self::new(ScanTime::default())
    }
}

impl ArchiveBudget {
    /// Budget of one target. `time` is that of the whole scan.
    pub(crate) fn new(time: ScanTime) -> Self {
        Self {
            zip: ZipBudget::new(time),
            held: Cell::new(MAX_ARCHIVE_BYTES),
            noted: Cell::new(MAX_NOTED_BYTES),
        }
    }

    pub(crate) fn time(&self) -> ScanTime {
        self.zip.time()
    }
}

/// What a Java archive holds.
#[derive(Debug, Clone, Default)]
pub(crate) struct JavaArchive {
    pub components: Vec<Component>,
    /// The archive itself or files in it that could not be read.
    pub unread: Vec<UnreadInput>,
    /// Paths of `unread` that are damaged. The others are more than Ward reads.
    pub damaged: BTreeSet<String>,
    /// Artifact and version of the archive itself, when it states them.
    pub identity: Option<(String, Option<String>)>,
}

impl JavaArchive {
    /// An archive nothing is known about, for `reason`.
    pub(crate) fn unreadable(path: &str, reason: &str) -> Self {
        Self {
            unread: vec![UnreadInput::new(path, reason)],
            ..Self::default()
        }
    }

    fn add_unread(&mut self, path: &str, error: &io::Error) {
        if is_damage(error) {
            self.damaged.insert(path.to_string());
        }
        self.unread.push(UnreadInput::new(path, &error.to_string()));
    }
}

/// Read the archive file at `path`, called `label` in messages.
pub(crate) fn read_archive_file(path: &Path, label: &str, budget: &ArchiveBudget) -> JavaArchive {
    let open = || {
        let file = std::fs::File::open(path)?;
        if file.metadata()?.len() > MAX_FILE_BYTES {
            return Err(io::Error::other(format!(
                "the archive is larger than {MAX_FILE_BYTES} bytes"
            )));
        }
        Ok(file)
    };
    match open() {
        Ok(mut file) => read_archive(&mut file, label, budget),
        Err(e) => JavaArchive::unreadable(label, &e.to_string()),
    }
}

/// Read an archive called `label` in messages, whose last part is its file name.
pub(crate) fn read_archive(
    reader: &mut (impl Read + Seek),
    label: &str,
    budget: &ArchiveBudget,
) -> JavaArchive {
    let mut found = JavaArchive::default();
    // Each level fails on its own, so one damaged library does not hide the others.
    let result = (budget.zip).time_archive(|| visit(reader, label, 0, budget, &mut found));
    if let Err(e) = result {
        found.add_unread(label, &e);
    }
    found
}

/// A file of an archive that says what the archive holds.
#[derive(Debug, PartialEq, Eq)]
enum Content<'a> {
    Manifest,
    /// `pom.properties` or `pom.xml` with the group and artifact their folder names.
    Pom {
        group: &'a str,
        artifact: &'a str,
        has_version: bool,
    },
    Archive,
}

fn classify(name: &str) -> Option<Content<'_>> {
    if name == MANIFEST {
        return Some(Content::Manifest);
    }
    let maven = CLASS_ROOTS
        .iter()
        .filter_map(|root| name.strip_prefix(root)?.strip_prefix("META-INF/maven/"))
        .next();
    if let Some((folder, file @ ("pom.properties" | "pom.xml"))) =
        maven.and_then(|rest| rest.rsplit_once('/'))
    {
        let (group, artifact) = folder.split_once('/').unwrap_or(("", folder));
        return Some(Content::Pom {
            group,
            artifact,
            has_version: file == "pom.properties",
        });
    }
    is_java_archive(name).then_some(Content::Archive)
}

/// Values of a Java `.properties` file; the last one of a key counts.
fn property<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().rev().find_map(|line| {
        let line = line.trim();
        let (name, value) = line.split_once(['=', ':'])?;
        (name.trim_end() == key).then(|| value.trim())
    })
}

/// The Maven coordinates in a `pom.properties`, if they are complete and could name a release.
fn coordinates(text: &str) -> Option<[&str; 3]> {
    // What Maven itself accepts. A template that was never filled in has `${project.version}`.
    let is_id = |s: &str| {
        (1..=200).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let is_version = |s: &str| {
        (1..=200).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !br#"\/:"<>|?*[](){},$@#%"#.contains(&b))
    };
    let (group, artifact, version) = (
        property(text, "groupId")?,
        property(text, "artifactId")?,
        property(text, "version")?,
    );
    (is_id(group) && is_id(artifact) && is_version(version)).then_some([group, artifact, version])
}

/// What the main section of a manifest says about the archive.
#[derive(Debug, Default)]
struct Manifest {
    title: Option<String>,
    symbolic_name: Option<String>,
    version: Option<String>,
}

impl Manifest {
    fn parse(text: &str) -> Self {
        let mut lines: Vec<String> = Vec::new();
        for line in text.lines().take_while(|line| !line.is_empty()) {
            match (line.strip_prefix(' '), lines.last_mut()) {
                (Some(rest), Some(last)) => last.push_str(rest),
                _ => lines.push(line.to_string()),
            }
        }
        let value = |key: &str| {
            lines.iter().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                let value = value.trim();
                let usable = name.eq_ignore_ascii_case(key)
                    && !value.is_empty()
                    && value.len() <= 200
                    && !value.contains("${");
                usable.then(|| value.to_string())
            })
        };
        Self {
            title: value("Implementation-Title"),
            // Directives follow a semicolon: `org.example.lib;singleton:=true`.
            symbolic_name: value("Bundle-SymbolicName")
                .and_then(|name| Some(name.split(';').next()?.trim().to_string())),
            version: value("Implementation-Version").or_else(|| value("Bundle-Version")),
        }
    }

    fn names(&self, group: &str, artifact: &str, version: &str) -> bool {
        let is_bundle = self
            .symbolic_name
            .as_deref()
            .is_some_and(|name| name == artifact || name == format!("{group}.{artifact}"));
        is_bundle
            || self.title.as_deref() == Some(artifact) && self.version.as_deref() == Some(version)
    }
}

/// Whether an archive called `file` is the artifact: `<artifact>.jar` or `<artifact>-<version>…jar`.
/// Quarkus puts the group and a dot in front.
fn is_named_after(file: &str, group: &str, artifact: &str, version: &str) -> bool {
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let stem = stem
        .strip_prefix(group)
        .and_then(|rest| rest.strip_prefix('.'))
        .unwrap_or(stem);
    let Some(rest) = stem.strip_prefix(artifact) else {
        return false;
    };
    // The file of a snapshot has a time stamp instead of `SNAPSHOT`.
    let version = version.strip_suffix("SNAPSHOT").unwrap_or(version);
    rest.is_empty()
        || rest
            .strip_prefix('-')
            .is_some_and(|rest| rest.starts_with(version))
}

/// Component for something in an archive that no advisory can be looked up for. `id` tells it from
/// others of the same name.
fn unidentified(name: &str, version: Option<String>, id: &str, reason: &str) -> Component {
    let name = without_userinfo(name).replace(char::is_control, "\u{FFFD}");
    let version = version.map(|v| without_userinfo(&v).replace(char::is_control, "\u{FFFD}"));
    Component {
        component_type: "library".to_string(),
        bom_ref: Some(format!("java-archive:{name}:{id}")),
        name,
        version,
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: Default::default(),
        dependencies: Vec::new(),
        properties: Default::default(),
        skipped_reason: Some(reason.to_string()),
    }
}

fn sha512(reader: &mut (impl Read + Seek)) -> io::Result<String> {
    reader.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha512::new();
    let mut chunk = vec![0; 64 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(encode_hex(&hasher.finalize())),
            Ok(n) => hasher.update(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn visit(
    reader: &mut (impl Read + Seek),
    path: &str,
    depth: usize,
    budget: &ArchiveBudget,
    found: &mut JavaArchive,
) -> io::Result<()> {
    let entries = list_entries(reader, &budget.zip, |name| classify(name).is_some())?;
    let hash = sha512(reader)?;
    let file = path.rsplit('/').next().unwrap_or(path);
    let start = found.components.len();
    let mut manifest = Manifest::default();
    let mut poms = Vec::new();
    // `<group>/<artifact>` folders with and without a version.
    let mut with_version = BTreeSet::new();
    let mut without_version = BTreeSet::new();
    for entry in &entries {
        let place = || format!("{path}!/{}", entry.name);
        let noted = (path.len() + entry.name.len()) as u64 + NOTE_BYTES;
        budget.noted.set(
            budget
                .noted
                .get()
                .checked_sub(noted)
                .ok_or_else(|| limit_reached("package data in archives"))?,
        );
        // A limit ends the archive with one message, not with one for each file that is left.
        let mut read = |limit| match read_entry(reader, entry, limit, &budget.zip) {
            Err(e) if is_limit(&e) => Err(e),
            result => Ok(result),
        };
        match classify(&entry.name) {
            Some(Content::Manifest) => match read(MAX_METADATA_BYTES)? {
                Ok(bytes) => manifest = Manifest::parse(&String::from_utf8_lossy(&bytes)),
                Err(e) => found.add_unread(&place(), &e),
            },
            Some(Content::Pom {
                group,
                artifact,
                has_version: false,
            }) => {
                without_version.insert((group, artifact));
            }
            Some(Content::Pom {
                group, artifact, ..
            }) => {
                with_version.insert((group, artifact));
                match read(MAX_METADATA_BYTES)? {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        let valid = coordinates(&text).map(|c| c.map(ToString::to_string));
                        poms.push(((group, artifact), valid));
                    }
                    Err(e) => found.add_unread(&place(), &e),
                }
            }
            Some(Content::Archive) if depth == MAX_NESTING => found.unread.push(UnreadInput::new(
                &place(),
                &format!("archives are only read {MAX_NESTING} levels deep"),
            )),
            Some(Content::Archive) => {
                // What is in memory at once is limited, whatever the archives say about their size.
                let held = budget.held.get();
                match read(held)? {
                    Ok(bytes) => {
                        budget.held.set(held.saturating_sub(bytes.len() as u64));
                        let place = place();
                        let nested = &mut Cursor::new(&bytes);
                        let result = visit(nested, &place, depth + 1, budget, found);
                        budget.held.set(held);
                        match result {
                            Err(e) if is_limit(&e) => return Err(e),
                            Err(e) => found.add_unread(&place, &e),
                            Ok(()) => {}
                        }
                    }
                    Err(e) => found.add_unread(&place(), &e),
                }
            }
            None => {}
        }
    }

    let is_own = |matches: &dyn Fn(&[String; 3]) -> bool| {
        poms.iter()
            .position(|(_, valid)| valid.as_ref().is_some_and(matches))
    };
    let own = is_own(&|[group, artifact, v]| is_named_after(file, group, artifact, v))
        .or_else(|| is_own(&|[group, artifact, v]| manifest.names(group, artifact, v)));
    if let Some((_, Some([_, artifact, version]))) = own.and_then(|own| poms.get(own))
        && depth == 0
    {
        found.identity = Some((artifact.clone(), Some(version.clone())));
    }
    let mut artifacts = Vec::new();
    for ((group, artifact), valid) in &poms {
        match valid {
            Some([group, artifact, version]) => {
                artifacts.push(make_maven_component(group, artifact, version));
            }
            None => artifacts.push(unidentified(
                &format!("{group}:{artifact}"),
                None,
                &hash[..16],
                INVALID_COORDINATES,
            )),
        }
    }
    for (group, artifact) in without_version.difference(&with_version) {
        artifacts.push(unidentified(
            &format!("{group}:{artifact}"),
            None,
            &hash[..16],
            ONLY_POM_XML,
        ));
    }
    let own = own.unwrap_or_else(|| {
        let reason = match poms.is_empty() {
            true => NO_COORDINATES,
            false => OTHER_COORDINATES,
        };
        let version = manifest.version.take();
        artifacts.push(unidentified(file, version, &hash[..16], reason));
        artifacts.len() - 1
    });
    artifacts[own].hashes.insert("SHA-512".to_string(), hash);
    record_filename(&mut artifacts[own], file);
    let place = without_userinfo(path).replace(char::is_control, "\u{FFFD}");
    for component in &mut artifacts {
        component
            .properties
            .insert(ARCHIVE_PATH_PROP.to_string(), place.clone());
    }
    // The archive comes before what is in it.
    found.components.splice(start..start, artifacts);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::NativeSbomScanner;
    use crate::sbom::native::util::resolve_and_deduplicate_components;
    use crate::sbom::native::zip::build::{SlowReader, zip};
    use std::fs;

    fn pom(group: &str, artifact: &str, version: &str) -> (String, Vec<u8>) {
        (
            format!("META-INF/maven/{group}/{artifact}/pom.properties"),
            format!(
                "#Generated by Maven\r\nversion={version}\r\ngroupId = {group}\nartifactId: {artifact}\n"
            )
            .into_bytes(),
        )
    }

    fn jar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
        let files: Vec<(&str, &[u8])> = files.iter().map(|(n, c)| (&n[..], &c[..])).collect();
        zip(&files, true)
    }

    fn maven_jar(group: &str, artifact: &str, version: &str) -> Vec<u8> {
        jar(&[pom(group, artifact, version)])
    }

    fn read(name: &str, bytes: &[u8]) -> JavaArchive {
        read_archive(&mut Cursor::new(bytes), name, &ArchiveBudget::default())
    }

    /// PURL, or name and reason, with the place of each component.
    fn listed(found: &JavaArchive) -> Vec<(String, &str)> {
        let id = |c: &Component| match (&c.purl, &c.skipped_reason) {
            (Some(purl), None) => purl.clone(),
            (None, Some(reason)) => format!("{}: {reason}", c.name),
            other => panic!("{other:?}"),
        };
        found
            .components
            .iter()
            .map(|c| (id(c), c.properties[ARCHIVE_PATH_PROP].as_str()))
            .collect()
    }

    #[test]
    fn archives_inside_archives_are_read_with_their_place_and_hash() {
        let log4j = maven_jar("org.apache.logging.log4j", "log4j-core", "2.14.1");
        let spring = jar(&[(
            MANIFEST.to_string(),
            b"Manifest-Version: 1.0\r\nImplementation-Version: 5.3.\r\n 18\r\n\r\nName: x\r\n"
                .to_vec(),
        )]);
        let war = jar(&[
            (
                "WEB-INF/lib/log4j-core-2.14.1.jar".to_string(),
                log4j.clone(),
            ),
            ("WEB-INF/lib/spring-core-5.3.18.jar".to_string(), spring),
            pom("com.example", "shop", "1.0"),
        ]);
        let ear = jar(&[("shop-1.0.war".to_string(), war)]);
        let found = read("shop.ear", &ear);
        assert_eq!(found.unread, []);
        assert_eq!(
            listed(&found),
            [
                (format!("shop.ear: {NO_COORDINATES}"), "shop.ear"),
                (
                    "pkg:maven/com.example/shop@1.0".to_string(),
                    "shop.ear!/shop-1.0.war"
                ),
                (
                    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_string(),
                    "shop.ear!/shop-1.0.war!/WEB-INF/lib/log4j-core-2.14.1.jar"
                ),
                (
                    format!("spring-core-5.3.18.jar: {NO_COORDINATES}"),
                    "shop.ear!/shop-1.0.war!/WEB-INF/lib/spring-core-5.3.18.jar"
                ),
            ]
        );
        let library = &found.components[2];
        assert_eq!(
            library.hashes["SHA-512"],
            encode_hex(&Sha512::digest(&log4j))
        );
        assert_eq!(
            library.properties["bsi:component:filename"],
            "log4j-core-2.14.1.jar"
        );
        assert_eq!(found.components[3].version.as_deref(), Some("5.3.18"));
    }

    #[test]
    fn a_shaded_archive_lists_every_artifact_and_itself_only_once() {
        let shaded = [
            pom("com.google.guava", "guava", "29.0-jre"),
            pom("org.example", "lib", "2.0-SNAPSHOT"),
            (
                "META-INF/maven/org.example/half/pom.xml".to_string(),
                b"<project/>".to_vec(),
            ),
            (
                "META-INF/maven/org.example/lib/pom.xml".to_string(),
                b"<project/>".to_vec(),
            ),
            pom("org.example", "template", "${project.version}"),
        ];
        let expected = [
            "pkg:maven/com.google.guava/guava@29.0-jre".to_string(),
            "pkg:maven/org.example/lib@2.0-SNAPSHOT".to_string(),
            format!("org.example:template: {INVALID_COORDINATES}"),
            format!("org.example:half: {ONLY_POM_XML}"),
        ];
        let ids = |found: &JavaArchive| {
            let ids = listed(found).into_iter().map(|(id, _)| id);
            ids.collect::<Vec<_>>()
        };
        for name in [
            "lib-2.0-SNAPSHOT.jar",
            "lib-2.0-20240102.030405-1.jar",
            "LIB.jar/lib-2.0-SNAPSHOT-all.JAR",
            "org.example.lib-2.0-SNAPSHOT.jar",
            "lib.jar",
        ] {
            let found = read(name, &jar(&shaded));
            assert_eq!(ids(&found), expected, "{name}");
            let hashed = found.components.iter().filter(|c| !c.hashes.is_empty());
            let hashed: Vec<&str> = hashed.map(|c| c.name.as_str()).collect();
            assert_eq!(hashed, ["org.example:lib"], "{name}");
            assert!(found.identity.is_some());
        }
        // Renamed: nothing says which artifact the archive itself is, unless its manifest does.
        let renamed = read("app.jar", &jar(&shaded));
        assert_eq!(ids(&renamed)[..4], expected);
        assert_eq!(ids(&renamed)[4], format!("app.jar: {OTHER_COORDINATES}"));
        assert_eq!(renamed.identity, None);
        for manifest in [
            "Implementation-Title: lib\nImplementation-Version: 2.0-SNAPSHOT\n",
            "Bundle-SymbolicName: org.example.lib;singleton:=true\n",
        ] {
            let mut files = shaded.to_vec();
            files.push((MANIFEST.to_string(), manifest.as_bytes().to_vec()));
            assert_eq!(ids(&read("app.jar", &jar(&files))), expected, "{manifest}");
        }
        // The start of the name alone is not enough.
        assert_eq!(ids(&read("lib-extra-1.0.jar", &jar(&shaded))).len(), 5);
    }

    #[test]
    fn coordinates_that_could_not_name_a_release_give_no_purl() {
        for (group, artifact, version) in [
            ("", "a", "1"),
            ("g", "a", ""),
            ("g/x", "a", "1"),
            ("g", "a b", "1"),
            ("g", "a", "@version@"),
            ("g", "a", "1?x=y"),
            ("g", "a", "https://user:secret@host/1"),
        ] {
            let text = format!("groupId={group}\nartifactId={artifact}\nversion={version}\n");
            assert_eq!(coordinates(&text), None, "{text}");
        }
        assert_eq!(coordinates("groupId=g\nartifactId=a"), None);
        let valid = "version=0\ngroupId=g\nartifactId=a_b\nversion=1.0+build.2~x";
        assert_eq!(coordinates(valid), Some(["g", "a_b", "1.0+build.2~x"]));
    }

    #[test]
    fn what_cannot_be_read_is_named_and_does_not_hide_the_rest() {
        let good = maven_jar("g", "good", "1");
        let mut damaged = maven_jar("g", "bad", "1");
        damaged.truncate(damaged.len() - 30);
        let found = read(
            "app.jar",
            &jar(&[
                ("lib/bad.jar".to_string(), damaged),
                ("lib/empty.jar".to_string(), Vec::new()),
                ("lib/good-1.jar".to_string(), good.clone()),
            ]),
        );
        let unread: Vec<&str> = found.unread.iter().map(|u| u.path.as_str()).collect();
        assert_eq!(unread, ["app.jar!/lib/bad.jar", "app.jar!/lib/empty.jar"]);
        assert_eq!(listed(&found)[1].0, "pkg:maven/g/good@1");
        for bytes in [
            &b""[..],
            b"version https://git-lfs",
            &good[..good.len() - 1],
        ] {
            let found = read("x.jar", bytes);
            assert!(found.components.is_empty());
            assert_eq!(found.unread.len(), 1);
        }

        // One level too deep.
        let mut nested = maven_jar("g", "deep", "1");
        for level in (1..=4).rev() {
            nested = jar(&[(format!("l{level}.jar"), nested)]);
        }
        let found = read("l0.jar", &nested);
        assert_eq!(found.components.len(), 4);
        assert_eq!(found.unread.len(), 1);
        assert!(found.unread[0].path.ends_with("l3.jar!/l4.jar"));
        assert!(found.unread[0].reason.contains("3 levels"));
    }

    #[test]
    fn nested_archives_share_the_memory_limit() {
        let inner = maven_jar("g", "inner", "1");
        let outer = zip(
            &[
                ("a.jar", &zip(&[("inner-1.jar", &inner)], false)),
                ("inner-1.jar", &inner),
            ],
            false,
        );
        let budget = ArchiveBudget::default();
        budget.held.set(inner.len() as u64 * 2);
        let found = read_archive(&mut Cursor::new(&outer), "o.jar", &budget);
        // `a.jar` and the archive in it do not fit together, each one alone does.
        assert_eq!(found.unread.len(), 1, "{:?}", found.unread);
        assert_eq!(found.unread[0].path, "o.jar!/a.jar!/inner-1.jar");
        assert_eq!(
            listed(&found).last().expect("inner").0,
            "pkg:maven/g/inner@1"
        );
        assert_eq!(budget.held.get(), inner.len() as u64 * 2);

        budget.noted.set(NOTE_BYTES);
        let found = read_archive(&mut Cursor::new(&outer), "o.jar", &budget);
        assert!(found.unread[0].reason.contains("scan limit"), "{found:?}");
    }

    #[test]
    fn damaged_archives_never_panic() {
        let library = maven_jar("g", "lib", "1");
        let archive = jar(&[("lib/lib-1.jar".to_string(), library), pom("g", "app", "1")]);
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..3000 {
            let mut broken = archive.clone();
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let at = (seed >> 8) as usize % broken.len();
                broken[at] = seed as u8;
            }
            let found = read("app-1.jar", &broken);
            assert!(!found.unread.is_empty() || !found.components.is_empty());
        }
    }

    #[test]
    fn directories_leave_out_caches_and_test_data_and_say_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |path: &str, bytes: &[u8]| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, bytes).expect("write");
        };
        write("lib/a-1.jar", &maven_jar("g", "a", "1"));
        write(".m2/repository/g/b/1/b-1.jar", &maven_jar("g", "b", "1"));
        write("app/src/test/resources/c-1.jar", b"broken on purpose");
        write("target/d-1.jar", &maven_jar("g", "d", "1"));
        let scanner = NativeSbomScanner::with_default_parsers();
        let doc = scanner.scan_path(dir.path()).expect("scan");
        let purls: Vec<_> = doc.components.iter().map(|c| c.purl.as_deref()).collect();
        assert_eq!(purls, [Some("pkg:maven/g/a@1")]);
        assert_eq!(doc.sources["pkg:maven/g/a@1"], "lib/a-1.jar");
        assert_eq!(doc.unread_inputs, []);
        assert_eq!(
            doc.warnings,
            ["Java archives in build caches and test data not read: \
              .m2/repository/g/b/1/b-1.jar, app/src/test/resources/c-1.jar. \
              Scan them on their own to check them."]
        );
        // The folder an archive is named with does not matter when it is the target.
        let resources = dir.path().join("app/src/test/resources");
        for target in [&resources, &resources.join("c-1.jar")] {
            let doc = scanner.scan_path(target).expect("scan");
            assert_eq!(doc.unread_inputs.len(), 1);
            assert_eq!(doc.warnings, [""; 0]);
        }

        // Directories that only hold archives belong to a project of a workspace too, but archives
        // that no scan reads make no project.
        for lock in ["x/Cargo.lock", "y/Cargo.lock"] {
            write(lock, b"");
        }
        let found = crate::workspace::discover::discover_workspace(dir.path()).expect("discover");
        let paths: Vec<&str> = found.iter().map(|p| p.relative_path.as_str()).collect();
        assert_eq!(paths, ["lib", "x", "y"]);
    }

    #[test]
    fn a_merged_artifact_keeps_path_hash_and_file_name_of_one_archive() {
        let lib = maven_jar("g", "lib", "1");
        let cli = jar(&[pom("g", "cli", "2"), pom("g", "lib", "1")]);
        let other = jar(&[pom("g", "lib", "1"), pom("g", "x", "1")]);
        let [cli, lib, other] = [
            ("lib/cli-2.jar", &cli),
            ("lib/lib-1.jar", &lib),
            ("lib/lib-1-all.jar", &other),
        ];
        for (files, place) in [
            // Shaded into `cli` first, and the archive of its own first.
            ([cli, lib, other], lib),
            ([lib, cli, other], lib),
            ([other, cli, lib], other),
        ] {
            let files = files.map(|(name, bytes)| (name.to_string(), bytes.clone()));
            let found = read("app.war", &jar(&files));
            let merged = resolve_and_deduplicate_components(found.components);
            let ids: Vec<_> = merged.iter().filter(|c| c.name == "g:lib").collect();
            assert_eq!(ids.len(), 1);
            let (name, bytes) = place;
            let properties = &ids[0].properties;
            assert_eq!(properties[ARCHIVE_PATH_PROP], format!("app.war!/{name}"));
            assert_eq!(properties["bsi:component:filename"], name[4..]);
            assert_eq!(ids[0].hashes["SHA-512"], encode_hex(&Sha512::digest(bytes)));
        }
        // Without an archive of its own the first place stays.
        let mut files = [("a.jar", "a"), ("b.jar", "b")].map(|(file, own)| {
            (
                file.to_string(),
                jar(&[pom("g", own, "1"), pom("g", "lib", "1")]),
            )
        });
        files.sort();
        let found = read("app.war", &jar(&files));
        let merged = resolve_and_deduplicate_components(found.components);
        let lib = merged.iter().find(|c| c.name == "g:lib").expect("lib");
        assert_eq!(lib.properties[ARCHIVE_PATH_PROP], "app.war!/a.jar");
        assert!(lib.hashes.is_empty());
    }

    #[test]
    fn an_archive_that_takes_too_long_is_reported_once() {
        let names: Vec<String> = (0..50).map(|i| format!("lib/{i}.jar")).collect();
        let files: Vec<_> = names.iter().map(|n| (n.clone(), Vec::new())).collect();
        let app = jar(&files);
        let budget = ArchiveBudget::default();
        let mut found = JavaArchive::default();
        // Over while the archive is hashed, when its files are known.
        let mut slow = SlowReader {
            inner: Cursor::new(&app),
            budget: &budget.zip,
            left: app.len() * 2,
        };
        let error = visit(&mut slow, "app.jar", 0, &budget, &mut found);
        assert!(
            error
                .expect_err("limit")
                .to_string()
                .contains("120 seconds")
        );
        assert_eq!(found.unread, []);

        // The same inside another archive; the next one has all of the memory again.
        let nested = zip(&[("a.jar", &app), ("b.jar", &app)], false);
        budget.noted.set((NOTE_BYTES + 100) * 4);
        let found = read_archive(&mut Cursor::new(&nested), "app.war", &budget);
        let unread: Vec<_> = found
            .unread
            .iter()
            .filter(|u| u.reason.contains("limit"))
            .collect();
        assert_eq!(unread.len(), 1, "{:?}", found.unread);
        assert_eq!(unread[0].path, "app.war");
        assert_eq!(budget.held.get(), MAX_ARCHIVE_BYTES);
    }

    #[test]
    fn the_wrapper_of_a_build_tool_is_no_dependency_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |path: &str| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(&path, jar(&[(MANIFEST.to_string(), Vec::new())])).expect("write");
            path
        };
        let wrapper = write("app/gradle/wrapper/gradle-wrapper.jar");
        write(".mvn/wrapper/maven-wrapper.jar");
        let scanner = NativeSbomScanner::with_default_parsers();
        let nothing = "No supported dependency files were found.";
        let doc = scanner.scan_path(dir.path()).expect("scan");
        assert_eq!(doc.components.len(), 2);
        assert_eq!(doc.warnings, [nothing]);
        assert!(scanner.scan_path(&wrapper).is_ok());
        write("libs/other-wrapper/gradle-wrapper.jar");
        let doc = scanner.scan_path(dir.path()).expect("scan");
        assert_eq!(doc.warnings, [""; 0]);
    }

    #[test]
    fn an_archive_as_target_is_the_product_whatever_lies_next_to_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("shop-1.2.jar");
        fs::write(&file, maven_jar("com.example", "shop", "1.2")).expect("write");
        fs::write(
            dir.path().join("package.json"),
            r#"{"name": "other", "version": "9.9"}"#,
        )
        .expect("write");
        let doc = NativeSbomScanner::with_default_parsers()
            .scan_path(&file)
            .expect("scan");
        let metadata = &doc.metadata;
        assert_eq!(metadata.name.as_deref(), Some("shop"));
        assert_eq!(metadata.version.as_deref(), Some("1.2"));
        assert_eq!(metadata.lifecycle.as_deref(), Some("post-build"));
        assert_eq!(
            doc.root_completeness,
            Some(crate::models::Completeness::Unknown)
        );
        assert!(doc.dependency_completeness.is_empty());
    }
}
