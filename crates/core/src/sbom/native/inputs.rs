//! Reading dependency files defensively.
//!
//! Parsers return only components, so on their own they cannot tell "no dependencies" from "could
//! not read this file". The checks here run once, before any parser, and say why a file cannot be
//! trusted to be complete.

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::arduino::ArduinoSketchParser;
use crate::sbom::native::deno::deno_problem;
use crate::sbom::native::dotnet::{is_deps_json, is_packages_config};
use crate::sbom::native::elixir::MixLockParser;
use crate::sbom::native::javascript::{pnpm_problem, strip_jsonc};
use crate::sbom::native::msbuild::is_project_file;
use crate::sbom::native::platformio::PlatformIoParser;
use crate::sbom::native::python::is_script_lock;
use crate::sbom::native::python_locks::{is_pylock_name, lockfile_problem};
use crate::sbom::native::zephyr::{ZephyrModuleParser, ZephyrWestParser};

/// Decoded text of a dependency file, with the reason it may be incomplete.
pub(crate) struct Input {
    /// File content as UTF-8, without a byte order mark.
    pub text: String,
    /// Set when the content is damaged; whatever a parser still finds is kept.
    pub problem: Option<String>,
}

/// JSON files, whose parsers return nothing at all on a syntax error.
const JSON_FILES: [&str; 13] = [
    "bun.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "composer.lock",
    "packages.lock.json",
    "Package.resolved",
    "conan.lock",
    "vcpkg.json",
    "library.json",
    "renv.lock",
    "Pipfile.lock",
    "deno.lock",
    // Installed npm packages in an image.
    "package.json",
];

/// TOML files read line by line, where a truncated file still yields some components.
const TOML_FILES: [&str; 4] = ["Cargo.lock", "poetry.lock", "uv.lock", "Manifest.toml"];

/// Read and check the dependency file at `path`. `Err` carries the reason it cannot be opened.
pub(crate) fn read_input(path: &Path) -> Result<Input, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    Ok(check_input(name, &bytes))
}

/// Decode and check the content of a dependency file called `name`.
pub(crate) fn check_input(name: &str, bytes: &[u8]) -> Input {
    let (text, valid) = decode(bytes);
    let problem = find_problem(name, &text, valid);
    Input { text, problem }
}

/// Why `parsed` cannot be looked up although its file was read: undecodable names or versions.
pub(crate) fn find_undecodable(parsed: &[Component]) -> Option<String> {
    parsed
        .iter()
        .any(|c| {
            [Some(&c.name), c.version.as_ref()]
                .iter()
                .flatten()
                .any(|s| s.contains('\u{FFFD}'))
        })
        .then(|| "a package name or version is not valid UTF-8".to_string())
}

/// Read `path` as text: any byte order mark is honored and invalid bytes are replaced.
pub(crate) fn read_text(path: &Path) -> std::io::Result<String> {
    Ok(decode(&fs::read(path)?).0)
}

/// Decode UTF-8 (with or without BOM) or UTF-16 with BOM; the flag is false if bytes were replaced.
fn decode(bytes: &[u8]) -> (String, bool) {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks().0.iter().map(|pair| unit(*pair)).collect();
        match String::from_utf16(&units) {
            Ok(text) => (text, rest.len().is_multiple_of(2)),
            Err(_) => (String::from_utf16_lossy(&units), false),
        }
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] | rest => match std::str::from_utf8(rest) {
            Ok(text) => (text.to_string(), true),
            Err(_) => (String::from_utf8_lossy(rest).into_owned(), false),
        },
    }
}

fn find_problem(name: &str, text: &str, valid: bool) -> Option<String> {
    if text.contains('\0') {
        return Some("not a text file, or UTF-16 without a byte order mark".to_string());
    }
    if text.starts_with("version https://git-lfs.github.com/spec/") {
        return Some("Git LFS pointer; the real file was not downloaded".to_string());
    }
    if text
        .lines()
        .any(|l| l.starts_with("<<<<<<< ") || l.starts_with(">>>>>>> "))
    {
        return Some("unresolved merge conflict".to_string());
    }
    let is_json = JSON_FILES.contains(&name) || is_deps_json(name);
    let is_uv_script = is_script_lock(name) && text.contains("[[package]]");
    let is_toml = TOML_FILES.contains(&name) || is_uv_script;
    let is_nested_toml = name == "pdm.lock" || is_pylock_name(name);
    // The other formats are read line by line: a stray Latin-1 byte in a comment is harmless.
    if (is_json || is_toml || is_nested_toml) && !valid {
        return Some("not valid UTF-8".to_string());
    }
    if is_json {
        // Bun writes JSON with trailing commas.
        let parsed = if name == "bun.lock" {
            serde_json::from_str::<Value>(&strip_jsonc(text))
        } else {
            serde_json::from_str(text)
        };
        return match parsed {
            Ok(value) if name == "deno.lock" && value.is_object() => deno_problem(&value),
            // PlatformIO's `library.json` is a generic name; other tools put lists in it.
            Ok(value) if is_deps_json(name) => deps_json_problem(&value),
            Ok(value) if value.is_object() && name == "Pipfile.lock" => {
                lockfile_problem(name, text)
            }
            Ok(value) if value.is_object() || name == "library.json" => None,
            Ok(_) => Some("invalid JSON: expected an object".to_string()),
            Err(e) => Some(format!("invalid JSON: {e}")),
        };
    }
    if is_toml {
        return toml_problem(text).map(|p| format!("invalid TOML: {p}"));
    }
    if is_nested_toml {
        return lockfile_problem(name, text);
    }
    // Installed Python packages in an image.
    if matches!(name, "METADATA" | "PKG-INFO") {
        return metadata_problem(text);
    }
    match name {
        "pnpm-lock.yaml" => return pnpm_problem(text),
        "module.yml" => return ZephyrModuleParser::read(text).1,
        "west.yml" => return ZephyrWestParser::read(text).1,
        "platformio.ini" => return PlatformIoParser::read(text).1,
        "sketch.yaml" => return ArduinoSketchParser::read(text).1,
        "mix.lock" => return MixLockParser::problem(text),
        name if is_packages_config(name)
            && (name == "packages.config" || text.contains("<packages")) =>
        {
            return xml_problem(text, "packages").map(|p| format!("invalid XML: {p}"));
        }
        _ => {}
    }
    if name == "pom.xml" {
        return xml_problem(text, "project").map(|p| format!("invalid XML: {p}"));
    }
    let is_msbuild = [".props", ".targets"].iter().any(|end| name.ends_with(end));
    if is_msbuild || is_project_file(Path::new(name)) {
        return xml_problem(text, "Project").map(|p| format!("invalid XML: {p}"));
    }
    None
}

/// A `<app>.deps.json` of .NET lists its libraries, even when there are none. Other tools use the
/// name for files of their own, without a runtime target.
fn deps_json_problem(value: &Value) -> Option<String> {
    let is_dotnet = value.get("runtimeTarget").is_some() || value.get("targets").is_some();
    (is_dotnet && !value.get("libraries").is_some_and(Value::is_object))
        .then(|| "no list of libraries".to_string())
}

/// Python package metadata always has a name and a version. The value may be `UNKNOWN`, which
/// setuptools writes for a package that does not declare them.
fn metadata_problem(text: &str) -> Option<String> {
    let has = |key: &str| {
        text.lines()
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| line.strip_prefix(key))
            .any(|value| !value.trim().is_empty())
    };
    (!has("Name:") || !has("Version:")).then(|| "no package name or version".to_string())
}

/// Structural TOML check: strings and brackets are closed, and every statement is a table header
/// or an assignment. Enough to notice truncated and unrelated files without a TOML parser.
fn toml_problem(text: &str) -> Option<String> {
    let mut rest = text;
    let mut line = 1usize;
    let mut depth = 0usize;
    // Current statement: whether it has any content, and whether it is a header or assignment.
    let (mut started, mut statement) = (false, false);
    while let Some(c) = rest.chars().next() {
        let mut consumed = c.len_utf8();
        match c {
            '\n' => {
                if depth == 0 {
                    if started && !statement {
                        return Some(format!("unexpected content on line {line}"));
                    }
                    (started, statement) = (false, false);
                }
                line += 1;
            }
            '#' => consumed = rest.find('\n').unwrap_or(rest.len()),
            '"' | '\'' => {
                started = true;
                let Some(len) = toml_string_len(rest, c) else {
                    return Some(format!("unterminated string on line {line}"));
                };
                line += rest[..len].matches('\n').count();
                consumed = len;
            }
            '[' | '{' => {
                statement |= !started && c == '[';
                started = true;
                depth += 1;
            }
            ']' | '}' => {
                let Some(outer) = depth.checked_sub(1) else {
                    return Some(format!("unexpected `{c}` on line {line}"));
                };
                depth = outer;
            }
            '=' => statement |= started,
            c if c.is_whitespace() => {}
            _ => started = true,
        }
        rest = &rest[consumed..];
    }
    if depth > 0 {
        return Some("the file ends inside a bracket".to_string());
    }
    (started && !statement).then(|| format!("unexpected content on line {line}"))
}

/// Byte length of the TOML string starting `rest`, quotes included; `None` when unterminated.
fn toml_string_len(rest: &str, quote: char) -> Option<usize> {
    let triple = if quote == '"' { "\"\"\"" } else { "'''" };
    let multiline = rest.starts_with(triple);
    let open = if multiline { 3 } else { 1 };
    let mut escaped = false;
    for (i, c) in rest[open..].char_indices() {
        let at = open + i;
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote && !multiline {
            return Some(at + 1);
        } else if multiline && rest[at..].starts_with(triple) {
            // Up to two more quotes may belong to the content.
            let extra = rest[at + 3..].chars().take(2).take_while(|c| *c == quote);
            return Some(at + 3 + extra.count());
        } else if c == '\n' && !multiline {
            return None;
        }
    }
    None
}

/// Position of the `>` that ends the tag at the start of `rest`, not counting those in quotes.
pub(super) fn xml_tag_end(rest: &str) -> Option<usize> {
    let mut quote = None;
    rest.char_indices().find_map(|(i, c)| {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '>' => return Some(i),
            None => {}
        }
        None
    })
}

/// Start and end of the parts of an XML file in which `<` starts no tag.
pub(super) const XML_WITHOUT_TAGS: [(&str, &str); 3] =
    [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")];

/// Structural XML check: the root is called `root` and every tag is closed in order.
fn xml_problem(text: &str, root: &str) -> Option<String> {
    let mut open: Vec<&str> = Vec::new();
    let mut has_root = false;
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        let skip_to = XML_WITHOUT_TAGS
            .iter()
            .find(|(prefix, _)| rest.starts_with(prefix));
        if let Some((prefix, end)) = skip_to {
            let Some(len) = rest[prefix.len()..].find(end) else {
                return Some("the file ends inside a comment or declaration".to_string());
            };
            rest = &rest[prefix.len() + len + end.len()..];
            continue;
        }
        let Some(end) = xml_tag_end(rest) else {
            return Some("the file ends inside a tag".to_string());
        };
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        if tag.starts_with('!') {
            continue;
        }
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim();
            if open.pop() != Some(name) {
                return Some(format!(
                    "unexpected `</{}>`",
                    name.chars().take(40).collect::<String>()
                ));
            }
            continue;
        }
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        has_root |= open.is_empty() && name.rsplit(':').next() == Some(root);
        if !tag.ends_with('/') {
            open.push(name);
        }
    }
    if !open.is_empty() {
        return Some("the file ends before every tag is closed".to_string());
    }
    (!has_root).then(|| format!("no `{root}` element"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(name: &str, bytes: &[u8]) -> Option<String> {
        check_input(name, bytes).problem
    }

    #[test]
    fn byte_order_marks_are_honored() {
        let le: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("a==1\n".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let be: Vec<u8> = [0xFE, 0xFF]
            .into_iter()
            .chain("a==1\n".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        for bytes in [&b"\xEF\xBB\xBFa==1\n"[..], &le, &be, b"a==1\n"] {
            assert_eq!(decode(bytes), ("a==1\n".to_string(), true));
        }
        // UTF-16 without a mark is valid UTF-8 full of NUL bytes.
        assert!(problem("requirements.txt", &le[2..]).is_some());
    }

    #[test]
    fn line_based_files_tolerate_stray_bytes_and_structured_ones_do_not() {
        assert!(problem("requirements.txt", b"# caf\xE9\na==1\n").is_none());
        assert!(problem("package-lock.json", b"{\"name\":\"caf\xE9\"}").is_some());
    }

    #[test]
    fn damaged_files_are_reported() {
        for (name, text) in [
            ("package-lock.json", "{\"packages\":{}"),
            ("package-lock.json", ""),
            ("composer.lock", "[]"),
            ("yarn.lock", "<<<<<<< HEAD\na@1:\n"),
            (
                "yarn.lock",
                "version https://git-lfs.github.com/spec/v1\noid sha256:0\n",
            ),
            ("Cargo.lock", "[[package]]\nname = \"a"),
            (
                "Cargo.lock",
                "[[package]]\nname = \"a\"\ndependencies = [\n \"b\",\n",
            ),
            ("poetry.lock", "<html><body>404</body></html>\n"),
            ("Pipfile.lock", "{}"),
            ("Pipfile.lock", r#"{"default": {"a": "==1"}}"#),
            ("pdm.lock", ""),
            ("pdm.lock", "[metadata]\nlock_version = \"9.0\"\n"),
            (
                "pdm.lock",
                "[metadata]\nlock_version = \"4.5.0\"\n[[package]]\nna",
            ),
            ("pylock.toml", "lock-version = \"2.0\"\n"),
            (
                "pylock.dev.toml",
                "lock-version = \"1.0\"\n[[packages]]\nversion = \"1\"\n",
            ),
            ("deno.lock", r#"{"version": "6"}"#),
            ("deno.lock", r#"{"version": "5", "npm": []}"#),
            ("deno.lock", r#"{"version": "5", "npm": {"a": {}}}"#),
            ("App.csproj", "<Project><ItemGroup>"),
            ("Directory.Packages.props", "<html></html>"),
            ("pom.xml", "<project><dependencies><dependency>"),
            ("pom.xml", "<html></html>"),
            ("METADATA", ""),
            ("METADATA", "Metadata-Version: 2.1\nName: a\nVers"),
            ("PKG-INFO", "Name: a\n\nVersion: 1\n"),
            ("pom.xml", "<project><a></b></project>"),
            ("App.deps.json", "{\"targets\": {"),
            ("App.deps.json", "{\"targets\": {}}"),
            ("mix.lock", "%{\n  \"jason\": {:hex, :jason, \"1.4"),
            ("packages.config", "<packages><package id=\"a\""),
        ] {
            assert!(problem(name, text.as_bytes()).is_some(), "{name}: {text}");
        }
    }

    #[test]
    fn valid_files_pass() {
        let toml = r##"# comment with "quote
version = 3
"quoted = key" = 'it''s'
[[package]] # [
name = "a\"]"
source = { url = "x", tags = ["b", "#"] }
text = """multi "line" [
end""""
lit = '''
\'''
deps = [
  "b",
]
"##
        .replace("'it''s'", "'its'");
        assert_eq!(toml_problem(&toml), None);
        assert_eq!(toml_problem(""), None);
        let pom = r#"<?xml version="1.0"?><!DOCTYPE project><!-- <a> -->
<project xmlns="x" note="a > b"><a/><b c="d" /><![CDATA[<x>]]><d></d ></project>"#;
        assert_eq!(xml_problem(pom, "project"), None);
        assert!(problem("library.json", b"[1]").is_none());
        assert!(problem("mix.lock", b"%{\n}\n").is_none());
        assert!(problem("packages.config", b"<packages />").is_none());
        assert!(problem("other.deps.json", b"[\"a.d\"]").is_none());
        assert!(problem("METADATA", b"Name: UNKNOWN\nVersion: 0.0.0\n").is_none());
    }

    #[test]
    fn edges_that_a_file_only_implies_are_limited_and_the_file_counts_as_not_read() {
        let many = |entry: &str| -> String {
            (0..3000)
                .map(|i| entry.replace('#', &i.to_string()))
                .collect()
        };
        let files = [
            (
                "west.yml",
                many("- name: a#\n  revision: 1\n  import: true\n- name: b#\n  revision: 1\n"),
                "- name: a\n  revision: 1\n  import: true\n- name: b\n  revision: 1\n",
            ),
            (
                "sketch.yaml",
                format!(
                    "profiles:\n  x:\n    platforms:\n{}    libraries:\n{}",
                    many("      - platform: p# (1)\n"),
                    many("      - l# (1)\n")
                ),
                "profiles:\n  x:\n    platforms:\n      - platform: p (1)\n    libraries:\n      - l (1)\n",
            ),
            (
                "platformio.ini",
                format!(
                    "[env:x]\n{}lib_deps =\n{}",
                    many("platform = p#@1\n"),
                    many("  l#@1\n")
                ),
                "[env:x]\nplatform = p@1\nlib_deps =\n  l@1\n",
            ),
        ];
        let parsers = crate::sbom::NativeSbomScanner::with_default_parsers();
        for (name, hostile, plain) in files {
            let edges = |text: &str| -> usize {
                let parser = parsers
                    .parsers()
                    .iter()
                    .find(|p| p.matches(Path::new(name)));
                let found = parser.expect(name).parse(text);
                found.iter().map(|c| c.dependencies.len()).sum()
            };
            assert_eq!(edges(plain), 1, "{name}");
            assert_eq!(check_input(name, plain.as_bytes()).problem, None, "{name}");
            assert!(edges(&hostile) < 2_000_000, "{name}");
            let problem = check_input(name, hostile.as_bytes()).problem;
            assert!(problem.is_some_and(|p| p.contains("too many")), "{name}");
        }
        let module = format!("name: a\ndepends:\n{}", many("  - m#\n"));
        assert!(
            check_input("module.yml", module.as_bytes())
                .problem
                .is_some()
        );
    }
}
