//! Language runtimes and servers that an image has without a package of its distribution, such as
//! Node.js in the official images.
//!
//! A program is only looked at when its file has the usual name. Its version comes from a text that
//! the program or a file of its installation states about itself, never from a path or a tag. When
//! there is none, or several differ, the program is listed without a version.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read};
use std::ops::Bound;

use crate::models::{Component, SbomEntity};
use crate::sbom::native::binaries::find_subslice;
use crate::sbom::native::installed::mark_installed;
use crate::sbom::native::owners::ContentHasher;
use crate::sbom::native::util::{make_library_component, make_skipped_component};
use crate::sbom::purl::{bitnami_name, percent_decode};

/// Property with the paths of the files, other than the program, that state its version.
pub(super) const VERSION_FILE_PROP: &str = "ward:version_file";
/// Largest file that states the version of a runtime. Real ones have up to 15 KB.
pub(super) const MAX_STATEMENT_BYTES: u64 = 64 * 1024;

const UNREADABLE: &str = "program without a version that Ward can read";
const NO_SOURCE: &str = "program for which Ward knows no advisories in OSV";

/// Where a program states its version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Statement {
    /// In the executable: the text before the version, and what may follow it.
    Text(&'static str, &'static [&'static str]),
    /// In `include/python3.12/patchlevel.h` next to `bin`.
    PythonHeader,
    /// In the file `release` of the Java installation.
    JavaRelease,
    /// In `lib/ruby/3.4.0/<platform>/rbconfig.rb` next to `bin`.
    RubyConfig,
    /// Not in a form that Ward could tell from other numbers.
    None,
}

/// A program Ward knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Program {
    /// Name of the component, also in its `pkg:generic` PURL.
    name: &'static str,
    statement: Statement,
}

/// Names of the packages that bring a program: those of Bitnami, and what those of distributions
/// start with.
const PACKAGES: [(&str, &[&str], &[&str]); 16] = [
    ("node", &["node", "node-min"], &["nodejs"]),
    ("nginx", &["nginx"], &["nginx"]),
    ("httpd", &["apache"], &["httpd", "apache2"]),
    ("php", &["php", "php-min"], &["php"]),
    ("postgresql", &["postgresql"], &["postgresql"]),
    ("memcached", &["memcached"], &["memcached"]),
    ("busybox", &[], &["busybox"]),
    (
        "java",
        &["java", "java-min", "jre"],
        &["java", "jdk", "jre", "openjdk", "temurin", "zulu"],
    ),
    ("ruby", &["ruby", "ruby-min"], &["ruby"]),
    ("python", &["python", "python-min"], &["python"]),
    ("redis-server", &["redis", "redis-sentinel"], &["redis"]),
    ("valkey-server", &["valkey", "valkey-sentinel"], &["valkey"]),
    ("haproxy", &["haproxy"], &["haproxy"]),
    (
        "mysqld",
        &["mysql", "mariadb", "mariadb-galera", "mariadb-min"],
        &["mysql", "mariadb"],
    ),
    (
        "mariadbd",
        &["mariadb", "mariadb-galera", "mariadb-min"],
        &["mariadb"],
    ),
    ("mongod", &["mongodb"], &["mongodb"]),
];

/// The programs that the package `name`, one of Bitnami or of a distribution, can have brought.
pub(super) fn programs_of(name: &str, is_bitnami: bool) -> impl Iterator<Item = &'static str> {
    let is_own = move |(_, bitnami, starts): &&(_, &[&str], &[&str])| match is_bitnami {
        true => bitnami.contains(&name),
        // `nodejs-22`, `python3.12-minimal`, `php8.2-cli`.
        false => starts.iter().any(|start| {
            let rest = name.strip_prefix(start);
            rest.is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphabetic()))
        }),
    };
    PACKAGES.iter().filter(is_own).map(|(program, ..)| *program)
}

/// File names with the program they stand for.
const PROGRAMS: [(&str, &str, Statement); 17] = [
    (
        "node",
        "node",
        Statement::Text("https://nodejs.org/download/release/v", &["/node-v"]),
    ),
    (
        "nginx",
        "nginx",
        Statement::Text("nginx version: nginx/", &["\n", " ("]),
    ),
    ("httpd", "httpd", Statement::Text("\0Apache/", &[" ("])),
    ("php", "php", PHP),
    ("php-cgi", "php", PHP),
    ("php-fpm", "php", PHP),
    (
        "postgres",
        "postgresql",
        Statement::Text("postgres (PostgreSQL) ", &["\n"]),
    ),
    (
        "memcached",
        "memcached",
        Statement::Text("\0memcached ", &["\n", "\0"]),
    ),
    ("busybox", "busybox", Statement::Text("BusyBox v", &[" ("])),
    ("java", "java", Statement::JavaRelease),
    ("ruby", "ruby", Statement::RubyConfig),
    ("redis-server", "redis-server", Statement::None),
    ("valkey-server", "valkey-server", Statement::None),
    ("haproxy", "haproxy", Statement::None),
    ("mysqld", "mysqld", Statement::None),
    ("mariadbd", "mariadbd", Statement::None),
    ("mongod", "mongod", Statement::None),
];
const PHP: Statement = Statement::Text("X-Powered-By: PHP/", &["\0"]);

/// The program that a file at `path` is, if it is an executable.
pub(super) fn program(path: &str) -> Option<Program> {
    let file = path.rsplit('/').next().unwrap_or(path);
    if let Some((_, name, statement)) = PROGRAMS.iter().find(|(known, _, _)| *known == file) {
        return Some(Program {
            name,
            statement: *statement,
        });
    }
    is_python(file).then_some(Program {
        name: "python",
        statement: Statement::PythonHeader,
    })
}

/// `python3.12`, and `python3.13t` without the global lock.
fn is_python(name: &str) -> bool {
    let version = name.strip_prefix("python").and_then(|v| v.split_once('.'));
    version.is_some_and(|(major, minor)| {
        let minor = minor.strip_suffix('t').unwrap_or(minor);
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        matches!(major, "2" | "3") && is_number(minor)
    })
}

/// Whether the file at `path` can state the version of an installation.
pub(super) fn is_statement(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    match parts.next() {
        Some("release") => true,
        Some("patchlevel.h") => {
            parts.next().is_some_and(is_python) && parts.next() == Some("include")
        }
        Some("rbconfig.rb") => parts.nth(2) == Some("ruby") && parts.next() == Some("lib"),
        _ => false,
    }
}

/// Longest version, and the most bytes around it, that are looked for in an executable.
const MAX_VERSION: usize = 32;
const OVERLAP: usize = 128;
const CHUNK: usize = 64 * 1024;

/// Reader that looks for the version an executable states in what is read through it.
pub(super) struct ProgramReader<R> {
    inner: R,
    program: Option<Program>,
    /// What was read last, in case a statement goes on in the next part.
    window: Vec<u8>,
    version: Option<String>,
    /// Whether the executable states several versions.
    is_unclear: bool,
    hasher: ContentHasher,
}

impl<R: Read> ProgramReader<R> {
    pub(super) fn new(inner: R, program: Option<Program>) -> Self {
        Self {
            inner,
            program,
            window: Vec::new(),
            version: None,
            is_unclear: false,
            hasher: ContentHasher::new(),
        }
    }

    /// Read the rest, and return what the program is, with the digests of the file.
    pub(super) fn finish(mut self) -> io::Result<Option<(Component, String)>> {
        let Some(program) = self.program else {
            return Ok(None);
        };
        io::copy(&mut self, &mut io::sink())?;
        let version = self.version.filter(|_| !self.is_unclear);
        let component = component(program.name, version.as_deref());
        Ok(Some((component, self.hasher.finish())))
    }

    fn search(&mut self, (before, after): (&str, &[&str])) {
        let mut from = 0;
        while let Some(at) = find_subslice(&self.window, before.as_bytes(), from) {
            from = at + before.len();
            let rest = &self.window[from..];
            let is_part = |b: &u8| b.is_ascii_digit() || *b == b'.';
            let len = rest
                .iter()
                .take(MAX_VERSION)
                .take_while(|b| is_part(b))
                .count();
            let (version, end) = rest.split_at(len);
            if !after.iter().any(|text| end.starts_with(text.as_bytes())) {
                continue;
            }
            let Some(version) = std::str::from_utf8(version).ok().filter(|v| is_version(v)) else {
                continue;
            };
            match &self.version {
                Some(known) => self.is_unclear |= known != version,
                None => self.version = Some(version.to_string()),
            }
        }
    }
}

impl<R: Read> Read for ProgramReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.program.is_some() {
            self.hasher.update(&buf[..n]);
        }
        if let Some(Program {
            statement: Statement::Text(before, after),
            ..
        }) = self.program
        {
            for part in buf[..n].chunks(CHUNK) {
                self.window.extend_from_slice(part);
                // In small steps, the same bytes would be searched again and again.
                self.search((before, after));
                let done = self.window.len().saturating_sub(OVERLAP);
                self.window.drain(..done);
            }
        }
        Ok(n)
    }
}

/// At least two numbers with dots between them.
fn is_version(text: &str) -> bool {
    text.contains('.')
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// The program called `name`. It gets a PURL only when OSV has advisories for its `version`.
fn component(name: &str, version: Option<&str>) -> Component {
    let mut comp = match version {
        Some(version) if bitnami_name(name).is_some() => {
            make_library_component(name, version, &format!("pkg:generic/{name}@{version}"))
        }
        Some(_) => make_skipped_component("generic", name, version, NO_SOURCE),
        None => make_skipped_component("generic", name, None, UNREADABLE),
    };
    comp.component_type = "application".to_string();
    mark_installed(&mut comp);
    comp
}

/// The value of a line `#define <key> "<value>"`, `<key>="<value>"` or `<key> = "<value>"`.
fn quoted<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let line = line.trim();
        let line = line.strip_prefix("#define ").unwrap_or(line);
        let rest = line.strip_prefix(key)?;
        // `PY_VERSION_HEX` is another key.
        let rest = rest.strip_prefix([' ', '\t', '='])?;
        let rest = rest.trim_start_matches([' ', '\t', '=']);
        let (value, _) = rest.strip_prefix('"')?.split_once('"')?;
        let is_possible = value.len() <= 64 && !value.chars().any(char::is_control);
        (is_possible && !value.is_empty()).then_some(value)
    })
}

/// A program found in an image, with its path.
pub(super) type Found<'a> = (&'a str, Component);

/// Name the version of each program in `found` and leave out those that a package of the distribution
/// or of Bitnami brought, which `is_packaged` tells by the path, the name and the version.
///
/// `statements` are the files for which [`is_statement`] holds.
pub(super) fn settle<'a>(
    found: Vec<Found<'a>>,
    statements: &BTreeMap<&'a str, String>,
    is_packaged: impl Fn(&str, &str, Option<&str>) -> bool,
) -> Vec<Component> {
    let mut merged: Vec<Component> = Vec::new();
    let mut paths: Vec<[Vec<&str>; 2]> = Vec::new();
    let mut index: HashMap<(String, Option<String>), usize> = HashMap::new();
    for (path, mut comp) in found {
        // Another name of the file, such as `httpd` for BusyBox.
        let Some(program) = program(path).filter(|program| program.name == comp.name) else {
            continue;
        };
        let mut file = None;
        if let Some((at, text)) = statement_of(program, path, statements)
            && let Some(version) = version_in(program.statement, text)
        {
            comp = component(program.name, Some(&version));
            if program.statement == Statement::JavaRelease {
                comp.supplier = quoted(text, "IMPLEMENTOR").map(|name| SbomEntity {
                    name: name.to_string(),
                    email: None,
                    url: None,
                });
            }
            file = Some(at);
        }
        if is_packaged(path, program.name, comp.version.as_deref()) {
            continue;
        }
        let key = (comp.name.clone(), comp.version.clone());
        let at = *index.entry(key).or_insert_with(|| {
            merged.push(comp);
            paths.push(Default::default());
            merged.len() - 1
        });
        paths[at][0].push(path);
        paths[at][1].extend(file);
    }
    for (comp, [programs, mut files]) in merged.iter_mut().zip(paths) {
        files.dedup();
        for (key, list) in [
            (super::container::BINARY_PATH_PROP, programs),
            (VERSION_FILE_PROP, files),
        ] {
            if !list.is_empty() {
                comp.properties.insert(key.to_string(), list.join("; "));
            }
        }
    }
    merged
}

/// The file that states the version of the `program` at `path`.
fn statement_of<'a, 'b>(
    program: Program,
    path: &str,
    statements: &'b BTreeMap<&'a str, String>,
) -> Option<(&'a str, &'b str)> {
    let (dir, file) = path.rsplit_once('/')?;
    let home = dir.strip_suffix("bin")?;
    let get = |path: String| {
        let (path, text) = statements.get_key_value(path.as_str())?;
        Some((*path, text.as_str()))
    };
    match program.statement {
        Statement::PythonHeader => get(format!("{home}include/{file}/patchlevel.h")),
        // Java 8 has `jre/bin/java` in the folder of the JDK.
        Statement::JavaRelease => get(format!("{home}release"))
            .or_else(|| get(format!("{}release", home.strip_suffix("jre/")?))),
        Statement::RubyConfig => {
            let prefix = format!("{home}lib/ruby/");
            let mut all = statements
                .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
                .take_while(|(path, _)| path.starts_with(&prefix));
            let (path, text) = all.next()?;
            // Of several, nothing says which one belongs to the program.
            all.next().is_none().then_some((*path, text.as_str()))
        }
        Statement::Text(..) | Statement::None => None,
    }
}

fn version_in(statement: Statement, text: &str) -> Option<String> {
    let version = match statement {
        Statement::PythonHeader => quoted(text, "PY_VERSION")?.to_string(),
        Statement::JavaRelease => quoted(text, "JAVA_VERSION")?.to_string(),
        Statement::RubyConfig => {
            let part = |key: &str| quoted(text, &format!("CONFIG[\"{key}\"]"));
            format!("{}.{}.{}", part("MAJOR")?, part("MINOR")?, part("TEENY")?)
        }
        Statement::Text(..) | Statement::None => return None,
    };
    let is_word = version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    is_word.then_some(version)
}

/// Whether a package with the version `owner` can have brought `program` with `version`: the numbers
/// agree. A file that was replaced later is still in the list of the package.
pub(super) fn is_same_release(program: &str, version: Option<&str>, owner: &str) -> bool {
    let numbers = |text: &str| -> Vec<u64> {
        let text = percent_decode(text);
        // An epoch.
        let text = text.split_once(':').map_or(text.as_str(), |(_, rest)| rest);
        let mut numbers: Vec<u64> = text
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|part| part.parse().ok())
            .collect();
        // Java 8 is `1.8.0_432`, `8u432-b06`, `1.8.0.432.b06`, `8.0.432` or `1.8.432`.
        if program == "java" {
            let start: &[u64] = match numbers.as_slice() {
                [1, 8, 0, ..] => &[1, 8, 0],
                [1, 8, ..] => &[1, 8],
                [8, 0, ..] => &[8, 0],
                _ => &[],
            };
            if !start.is_empty() {
                numbers.splice(..start.len(), [8]);
            }
        }
        numbers
    };
    match version {
        Some(version) => numbers(owner).starts_with(&numbers(version)),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reader that returns a few bytes at a time.
    struct Slow<'a>(&'a [u8], usize);

    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.1.min(buf.len()).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn version(path: &str, content: &[u8], step: usize) -> Option<String> {
        let reader = ProgramReader::new(Slow(content, step), program(path));
        let (found, _) = reader.finish().expect("read").expect("program");
        assert_eq!(found.version.is_none(), found.skipped_reason.is_some());
        found.version
    }

    #[test]
    fn a_program_states_its_version_once() {
        let node = |version: &str| {
            format!("https://nodejs.org/download/release/v{version}/node-v{version}.tar.gz\0")
        };
        for (path, text, expected) in [
            ("usr/local/bin/node", node("22.24.0"), Some("22.24.0")),
            // Built twice into it, and two that differ.
            ("node", node("22.24.0") + &node("22.24.0"), Some("22.24.0")),
            ("node", node("22.24.0") + &node("22.23.0"), None),
            (
                "node",
                "https://nodejs.org/download/release/v22.24.0/x".into(),
                None,
            ),
            (
                "node",
                "https://nodejs.org/download/release/v22/node-v".into(),
                None,
            ),
            (
                "nginx",
                "nginx version: nginx/1.31.11\n".into(),
                Some("1.31.11"),
            ),
            (
                "nginx",
                "nginx version: nginx/1.31.11 (Ubuntu)\n".into(),
                Some("1.31.11"),
            ),
            ("nginx", "nginx version: openresty/1.27.1.2\n".into(), None),
            ("httpd", "\0Apache/2.4.72 (Unix)\0".into(), Some("2.4.72")),
            ("httpd", "\0Apache/2.4\0Apache/%d (Unix)\0".into(), None),
            (
                "php-fpm",
                "X-Powered-By: PHP/8.3.38\0".into(),
                Some("8.3.38"),
            ),
            (
                "postgres",
                "postgres (PostgreSQL) 19.0\n".into(),
                Some("19.0"),
            ),
            ("memcached", "\0memcached 1.6.47\0".into(), Some("1.6.47")),
            ("redis-server", "7.2.0".into(), None),
        ] {
            for step in [1, 7, 4096] {
                for padding in [0, 100, CHUNK - 20, 3 * CHUNK] {
                    // Small steps through much padding take long and show nothing new.
                    if step < 4096 && padding > 100 {
                        continue;
                    }
                    let mut content = vec![b'x'; padding];
                    content.extend(text.as_bytes());
                    content.extend([b'y'; 300]);
                    let found = version(path, &content, step);
                    assert_eq!(found.as_deref(), expected, "{text} {step} {padding}");
                }
            }
        }
    }

    #[test]
    fn programs_and_their_files_are_known_by_name() {
        for name in [
            "python3.12",
            "python3.13t",
            "python2.7",
            "bin/java",
            "a/ruby",
        ] {
            assert!(program(name).is_some(), "{name}");
        }
        for name in [
            "python",
            "python3",
            "python3.12-config",
            "python3.",
            "nodejs",
            "",
        ] {
            assert!(program(name).is_none(), "{name}");
        }
        for path in [
            "opt/java/release",
            "usr/local/include/python3.12/patchlevel.h",
            "usr/local/lib/ruby/3.4.0/x86_64-linux/rbconfig.rb",
        ] {
            assert!(is_statement(path), "{path}");
        }
        for path in [
            "etc/os-release",
            "usr/include/perl/patchlevel.h",
            "usr/local/lib/ruby/rbconfig.rb",
            "rbconfig.rb",
        ] {
            assert!(!is_statement(path), "{path}");
        }
    }

    #[test]
    fn a_package_brought_a_program_when_the_numbers_agree() {
        for (version, owner, expected) in [
            ("3.12.3", "3.12.3-1ubuntu0.5", true),
            ("1.36.1", "1%3A1.36.1-9", true),
            ("1.8.0_432", "8u432-b06-1", true),
            ("1.8.0_432", "1:1.8.0.432.b06-2.el9", true),
            ("1.8.0_432", "1.8.432-7-1", true),
            ("1.8.0_432", "8.0.432.0.0+6-0", true),
            ("1.8.0_514", "8.0.514-1", true),
            ("1.8.0_514", "8.0.513-1", false),
            ("21.0.8", "21.0.8-12-0", true),
            ("21.0.13.1", "21.0.13.1+1-1", true),
            ("22.24.0", "22.23.0-r0", false),
            ("3.4.0", "3.4.1-1", false),
            // A package without a version explains nothing.
            ("3.4.0", "", false),
        ] {
            let is_same = is_same_release("java", Some(version), owner);
            assert_eq!(is_same, expected, "{version}");
        }
        assert!(is_same_release("java", None, "1.0"));
        assert!(!is_same_release("php", Some("8.0.30"), "8.30.0"));
    }

    #[test]
    fn packages_are_known_by_the_program_they_bring() {
        for (program, name, is_bitnami) in [
            ("redis-server", "redis", true),
            ("valkey-server", "valkey", true),
            ("mysqld", "mysql", true),
            ("mysqld", "mariadb", true),
            ("mariadbd", "mariadb", true),
            ("mongod", "mongodb", true),
            ("java", "jre", true),
            ("httpd", "apache", true),
            ("node", "nodejs-22", false),
            ("python", "python3.11-minimal", false),
            ("php", "php8.2-cli", false),
            ("java", "zulu8-jre-headless", false),
            ("java", "java-1.8.0-openjdk-headless", false),
            ("postgresql", "postgresql-15", false),
        ] {
            assert!(
                programs_of(name, is_bitnami).any(|p| p == program),
                "{name}"
            );
        }
        assert_eq!(programs_of("nginx", true).collect::<Vec<_>>(), ["nginx"]);
        assert_eq!(programs_of("javascript-common", false).next(), None);
        let known = PROGRAMS.iter().map(|(_, name, _)| *name);
        for name in known.chain(["python"]) {
            assert!(PACKAGES.iter().any(|(program, ..)| *program == name));
        }
    }
}
