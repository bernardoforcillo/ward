//! GitHub Actions that workflows and composite actions use.
//!
//! They run in the build and are not part of the product, so a scan lists them only on request (see
//! [`crate::scope::Scope::github_actions`]). The `uses` entries are read line by line, and only
//! where GitHub reads them: in the steps and jobs of a workflow and in the steps of an action.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Component as PathPart, Path, PathBuf};

use super::IGNORED_DIRS;
use crate::models::{Component, DependencyScope};
use crate::sbom::native::util::{make_library_component, make_skipped_component};
use crate::sbom::purl::{is_full_version, percent_encode};

/// The version that the comment behind a `uses` entry states. Nothing checks that it is the one of
/// the pinned commit.
pub(crate) const STATED_VERSION_PROP: &str = "ward:github_actions:stated_version";

/// Whether GitHub reads the actions in the file at `path`: a workflow, or the metadata of an action.
pub(crate) fn is_actions_file(path: &Path) -> bool {
    let name = |path: Option<&Path>| Some(path?.file_name()?.to_str()?.to_string());
    let Some(file) = name(Some(path)) else {
        return false;
    };
    let folder = path.parent();
    let is_workflow = (file.ends_with(".yml") || file.ends_with(".yaml"))
        && name(folder).as_deref() == Some("workflows")
        && name(folder.and_then(Path::parent)).as_deref() == Some(".github");
    is_workflow || file == "action.yml" || file == "action.yaml"
}

/// Whether `path`, the keys above an entry, leads to a job, a step, or a list of them. An empty one leads
/// to the whole document.
fn is_structure(path: &[&str]) -> bool {
    matches!(
        path,
        [] | ["jobs"] | ["jobs", _] | ["jobs", _, "steps"] | ["runs"] | ["runs", "steps"]
    )
}

/// Whether a `uses` below the keys in `path` names an action or a reusable workflow.
fn takes_uses(path: &[&str]) -> bool {
    matches!(path, ["jobs", _] | ["jobs", _, "steps"] | ["runs", "steps"])
}

/// Position after the quote that closes the string `text` is in.
fn quote_end(text: &str, quote: char) -> Option<usize> {
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\\' && quote == '"' {
            chars.next();
        } else if c == quote {
            // `''` is a quote inside a string in single quotes.
            if quote == '\'' && chars.peek().is_some_and(|(_, next)| *next == quote) {
                chars.next();
            } else {
                return Some(at + 1);
            }
        }
    }
    None
}

/// Split `key: value`. The value is empty when it is on the next lines.
fn split_key(text: &str) -> Option<(&str, &str)> {
    let (key, rest) = if let Some(quote) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let end = quote_end(&text[1..], quote)?;
        (
            &text[1..end],
            text[end + 1..].trim_start().strip_prefix(':')?,
        )
    } else {
        let end = match text.find(": ").or_else(|| text.find(":\t")) {
            Some(end) => end,
            None => text.trim_end().strip_suffix(':')?.len(),
        };
        (&text[..end], &text[end + 1..])
    };
    Some((key.trim(), rest.trim()))
}

/// Split a value from the comment behind it, and drop the quotes around it.
fn split_comment(value: &str) -> (&str, &str) {
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
    let (value, rest) = match quote {
        Some(quote) => match quote_end(&value[1..], quote) {
            Some(end) => (&value[1..end], &value[end + 1..]),
            None => (&value[1..], ""),
        },
        None => match value.find(" #") {
            Some(end) => value.split_at(end),
            None => (value, ""),
        },
    };
    (value.trim(), rest.trim().trim_start_matches('#').trim())
}

/// `text` without the anchors and tags in front of it.
fn without_properties(mut text: &str) -> &str {
    while text.starts_with(['&', '!']) {
        text = text
            .split_once(char::is_whitespace)
            .map_or("", |(_, rest)| rest.trim_start());
    }
    text
}

/// Whether `text` can have a key `uses`, maybe written with escapes such as `\u0075`.
fn may_name_uses(text: &str) -> bool {
    ["uses", "\\x", "\\u", "\\U"]
        .iter()
        .any(|part| text.contains(part))
}

/// Whether a value in braces or brackets goes on after this line, or has a `uses` in it.
fn may_hold_uses(value: &str) -> bool {
    let count = |brackets: [char; 2]| value.matches(brackets).count();
    may_name_uses(value) || count(['{', '[']) != count(['}', ']'])
}

/// Whether the key on this line is one that [`split_key`] cannot read: an explicit one (`? uses`) or the
/// alias of another (`*key : value`).
fn is_unusual_key(line: &str) -> bool {
    line.split_whitespace().next() == Some("?")
        || (line.starts_with('*') && (line.contains(" : ") || line.trim_end().ends_with(" :")))
}

/// Whether the value of a `uses` entry is not the plain text of a reference on the same line.
fn is_unread_reference(value: &str) -> bool {
    match value.chars().next() {
        None => true,
        Some(quote @ ('"' | '\'')) => match quote_end(&value[1..], quote) {
            Some(end) => quote == '"' && value[..=end].contains('\\'),
            None => true,
        },
        Some(first) => matches!(first, '{' | '[' | '*' | '|' | '>' | '#'),
    }
}

/// The version at the start of a comment such as `v4.2.2`, `tag=v4.2.2` or `pin@v4`.
fn stated_version(comment: &str) -> Option<&str> {
    let word = comment.split_whitespace().next()?;
    let word = word.rsplit(['=', '@']).next().unwrap_or(word);
    let number = word.strip_prefix('v').unwrap_or(word);
    let is_version = number.starts_with(|c: char| c.is_ascii_digit())
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
    is_version.then_some(word)
}

/// Whether a `uses` entry names an action or a workflow in the same repository.
fn is_local(value: &str) -> bool {
    ["./", "../", "$/"]
        .iter()
        .any(|start| value.starts_with(start))
}

/// The component for the value of a `uses` entry that is not local.
fn action(value: &str, comment: &str) -> Option<Component> {
    let skipped = |reason| make_skipped_component("github-actions", value, None, reason);
    let mut found = if value.starts_with("docker://") {
        skipped("a container image that a workflow runs; scan the image itself")
    } else {
        let is_name = |part: &str| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        let split = value.split_once('@').filter(|(name, reference)| {
            name.contains('/')
                && name.split('/').all(is_name)
                && !reference.is_empty()
                && !reference.contains(|c: char| c.is_whitespace() || matches!(c, '$' | '@'))
        });
        match split {
            Some((name, reference)) => {
                let mut parts = name.splitn(3, '/');
                // GitHub ignores the case of these two, and a PURL has them in lower case.
                let repository = [parts.next()?, parts.next()?]
                    .join("/")
                    .to_ascii_lowercase();
                let folder = parts
                    .next()
                    .map_or(String::new(), |path| format!("#{path}"));
                let version = percent_encode(reference);
                let purl = format!("pkg:github/{repository}@{version}{folder}");
                make_library_component(name, reference, &purl)
            }
            None => skipped("not a repository with a tag, branch or commit"),
        }
    };
    let is_exact = found.version.as_deref().is_some_and(is_full_version);
    if let Some(version) = stated_version(comment).filter(|_| !is_exact) {
        found
            .properties
            .insert(STATED_VERSION_PROP.to_string(), version.to_string());
    }
    // Actions build and test the product.
    found.set_dependency_scope(Some(DependencyScope::Development));
    Some(found)
}

/// What a workflow or an `action.yml` uses.
#[derive(Default)]
pub(crate) struct Uses {
    pub(crate) components: Vec<Component>,
    /// References to actions and workflows in the same repository, whose own files are read.
    pub(crate) local: BTreeSet<String>,
    /// Why some may be missing, if so.
    pub(crate) problem: Option<String>,
}

/// The actions in the text of a workflow or of `action.yml`.
pub(crate) fn read(content: &str) -> Uses {
    let mut found = Uses::default();
    let mut unread_line = None;
    // Indentation and name of the keys around the current line.
    let mut keys: Vec<(usize, &str)> = Vec::new();
    // Indentation of the entry whose text block, such as a script, is being skipped.
    let mut block: Option<usize> = None;
    // Indentation of the entry whose value, without quotes, may go on in lines that are deeper.
    let mut plain: Option<usize> = None;
    // Quote of the string that is being skipped, and the line it starts in.
    let mut open_quote: Option<(char, usize)> = None;
    for (number, raw) in (1..).zip(content.lines()) {
        if let Some((quote, _)) = open_quote {
            if quote_end(raw, quote).is_some() {
                open_quote = None;
            }
            continue;
        }
        let mut line = raw.trim_start_matches(' ');
        let mut indent = raw.len() - line.len();
        if line.trim().is_empty() {
            continue;
        }
        if block.is_some_and(|parent| indent > parent) {
            continue;
        }
        block = None;
        if line.starts_with('#') {
            continue;
        }
        plain = plain.filter(|parent| indent > *parent);
        let marker = ["---", "..."]
            .iter()
            .filter(|_| indent == 0)
            .find_map(|mark| line.strip_prefix(mark))
            .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
        if let Some(rest) = marker {
            keys.clear();
            // A document in braces may start behind the marker.
            line = rest.trim_start();
            indent = raw.len() - line.len();
        }
        let is_top = indent == 0;
        let mut dash = None;
        while let Some(rest) = line
            .strip_prefix('-')
            .filter(|rest| rest.trim().is_empty() || rest.starts_with([' ', '\t']))
        {
            // A list may start at the column of the key it belongs to.
            while keys.last().is_some_and(|(at, _)| *at > indent) {
                keys.pop();
            }
            dash = Some(indent);
            let item = rest.trim_start();
            indent += line.len() - item.len();
            line = item;
        }
        line = without_properties(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let split = split_key(line).filter(|_| !line.starts_with(['{', '[', '*']));
        if split.is_none() && plain.is_some() {
            // The rest of a text, where quotes and brackets mean nothing.
            continue;
        }
        let holds_steps = |(_, key): &(usize, &str)| matches!(*key, "jobs" | "runs");
        if is_unusual_key(line) && (is_top || keys.first().is_none_or(holds_steps)) {
            unread_line.get_or_insert(number);
        }
        let (value, parent) = match split {
            Some((key, value)) => {
                while keys.last().is_some_and(|(at, _)| *at >= indent) {
                    keys.pop();
                }
                keys.push((indent, key));
                (value, indent)
            }
            None => {
                // The value of the key on a line above, or an item of a list.
                let key = keys.last().map(|(at, _)| *at).filter(|at| *at < indent);
                (line.trim_end(), dash.or(key).unwrap_or(indent))
            }
        };
        let value = without_properties(value);
        // Deeper than a step nothing is of interest.
        let path = [0, 1, 2, 3, 4].map(|at| keys.get(at).map_or("", |(_, key)| *key));
        let path = &path[..keys.len().min(path.len())];
        let is_uses = match path {
            [above @ .., "uses"] => split.is_some() && takes_uses(above),
            _ => false,
        };
        let is_flow = value.starts_with(['{', '[']) && may_hold_uses(value);
        let is_escaped_key = match (split, path) {
            (Some((key, _)), [above @ .., _]) => {
                line.starts_with('"') && key.contains('\\') && is_structure(above)
            }
            _ => false,
        };
        let is_unread = match is_uses {
            true => is_unread_reference(value),
            false => is_flow && is_structure(path),
        };
        if is_unread || is_escaped_key {
            unread_line.get_or_insert(number);
        } else if is_uses {
            let (value, comment) = split_comment(value);
            if is_local(value) {
                found.local.insert(value.to_string());
            } else {
                found.components.extend(action(value, comment));
            }
        }
        plain = None;
        match value.chars().next() {
            None | Some('#') => {}
            Some('|' | '>') => block = Some(parent),
            Some(quote @ ('"' | '\'')) => {
                let is_open = quote_end(&value[1..], quote).is_none();
                open_quote = is_open.then_some((quote, number));
            }
            // The next lines of a list of steps in brackets are looked at.
            Some('{' | '[') if is_structure(path) => {}
            Some(_) => plain = Some(parent),
        }
    }
    // Everything after a quote that never closes was skipped.
    let unread_line = unread_line.or(open_quote.map(|(_, line)| line));
    found.problem = unread_line.filter(|_| may_name_uses(content)).map(|line| {
        format!(
            "line {line} is written in a form that Ward does not read, so actions may be missing"
        )
    });
    found
}

/// Whether a walk through `base` passes over `file`, because of the name of a folder or a link.
fn is_passed_over(base: &Path, file: &Path) -> bool {
    let is_ignored = |path: &Path| {
        let name = path.file_name().and_then(|name| name.to_str());
        name.is_some_and(|name| IGNORED_DIRS.contains(&name))
    };
    file.ancestors()
        .take_while(|path| *path != base)
        .any(|path| is_ignored(path) || path.is_symlink())
}

/// Files of the local actions and workflows `references`, which the file at `path` uses, that a walk
/// through the scanned directory `base` passes over: `.github/actions/build` is a common place for
/// an action, but `build` usually holds the results of a build. Also returns the references without a
/// file in `base`, which a workflow may create or check out. Those in `excluded` are in neither.
pub(crate) fn passed_over_files(
    base: &Path,
    path: &Path,
    references: &BTreeSet<String>,
    excluded: &HashSet<PathBuf>,
) -> (Vec<PathBuf>, Vec<String>) {
    let github = path.ancestors().find(|folder| folder.ends_with(".github"));
    // A scan can cover several repositories.
    let is_repository =
        |folder: &&Path| [".github", ".git"].iter().any(|n| folder.join(n).exists());
    let mut folders = path.ancestors().skip(1).take_while(|f| f.starts_with(base));
    let repository = github
        .and_then(Path::parent)
        .or_else(|| folders.find(is_repository))
        .unwrap_or(base);
    let is_in_base = |file: &Path| {
        file.starts_with(base)
            && fs::canonicalize(file)
                .and_then(|file| Ok(file.starts_with(fs::canonicalize(base)?)))
                .unwrap_or(false)
    };
    let (mut files, mut missing) = (Vec::new(), Vec::new());
    for reference in references {
        let inner = reference
            .strip_prefix("./")
            .or_else(|| reference.strip_prefix("$/"));
        let mut target = repository.to_path_buf();
        let is_inside = inner.is_some_and(|inner| {
            Path::new(inner).components().all(|part| match part {
                PathPart::Normal(name) => {
                    target.push(name);
                    true
                }
                part => part == PathPart::CurDir,
            })
        });
        if is_inside && target.ancestors().any(|folder| excluded.contains(folder)) {
            continue;
        }
        let candidates = [
            target.clone(),
            target.join("action.yml"),
            target.join("action.yaml"),
            // It has no steps, but is an action of its own.
            target.join("Dockerfile"),
        ];
        let file = candidates
            .into_iter()
            .find(|file| is_inside && file.is_file() && is_in_base(file));
        match file {
            Some(file) if file.ends_with("Dockerfile") => {}
            Some(file) if is_passed_over(base, &file) => files.push(file),
            Some(_) => {}
            None => missing.push(reference.clone()),
        }
    }
    (files, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(content: &str) -> Vec<String> {
        let found = read(content);
        assert_eq!(found.problem, None, "{content}");
        found
            .components
            .into_iter()
            .map(|c| c.purl.or(c.bom_ref).expect("ref"))
            .collect()
    }

    #[test]
    fn references_are_listed_as_written() {
        let commit = "9426d40962ed5378910ee2e21d5f8c6fcbf2dd96";
        let workflow = format!(
            "name: CI\non:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n\
             \x20     - uses: tj-actions/changed-files@{commit} # v47.0.6\n\
             \x20       with:\n          uses: not/an-action@v1\n\
             \x20     - name: b\n        \"uses\": 'Actions/Checkout@v4.2.2'  # v3\n\
             \x20     # - uses: old/one@v1\n\
             \x20     - run: |\n          cat <<EOF\n          - uses: in/a-script@v1\n          x: \"open\n          EOF\n\
             \x20     - run: \"echo\n        uses: in/a-string@v1\n        \"\n\
             \x20     - uses: ./.github/actions/local\n\
             \x20     - uses: $/.github/actions/local\n\
             \x20     - uses: github/codeql-action/init@releases/v3\n\
             \x20     - uses: docker://alpine:3.20\n\
             \x20     - uses: owner/no-reference\n\
             \x20 call:\n    uses: o/r/.github/workflows/x.yml@main\n    with:\n      steps:\n        - uses: a/b@v1\n"
        );
        assert_eq!(
            names(&workflow),
            [
                format!("pkg:github/tj-actions/changed-files@{commit}").as_str(),
                "pkg:github/actions/checkout@v4.2.2",
                "pkg:github/github/codeql-action@releases%2Fv3#init",
                "github-actions:docker://alpine:3.20",
                "github-actions:owner/no-reference",
                "pkg:github/o/r@main#.github/workflows/x.yml",
            ]
        );
        let uses = read(&workflow);
        assert_eq!(uses.local.len(), 2);
        let found = uses.components;
        assert_eq!(found[1].name, "Actions/Checkout");
        assert_eq!(found[0].name, "tj-actions/changed-files");
        assert_eq!(found[0].version.as_deref(), Some(commit));
        assert_eq!(found[0].properties[STATED_VERSION_PROP], "v47.0.6");
        assert!(!found[1].properties.contains_key(STATED_VERSION_PROP));
        assert!(
            found
                .iter()
                .all(|c| c.dependency_scope() == Some(DependencyScope::Development))
        );
    }

    #[test]
    fn steps_of_an_action_may_start_at_the_column_of_their_key() {
        let action = "runs:\n  using: composite\n  steps:\n  - run: >-\n      uses: a/b@v1\n    \
                      shell: sh\n  - &step id: x\n    uses: &pin a/b@v1.2.3\noutputs:\n  steps:\n  - uses: c/d@v1\n";
        assert_eq!(names(action), ["pkg:github/a/b@v1.2.3"]);
        // `action.yml` is also a name for files of other tools.
        assert!(names("steps:\n  - uses: a/b@v1\n").is_empty());
    }

    #[test]
    fn forms_that_are_not_read_are_reported() {
        for steps in [
            "    steps: [{uses: a/b@v1}]",
            "    steps:\n      - {uses: a/b@v1}",
            "    steps: [{name: ']'},\n      {uses: a/b@v1}]",
            "    steps:\n      - uses: *pinned",
            "    steps:\n      - uses:\n          a/b@v1",
            "    steps:\n      - uses: >-\n          a/b@v1",
            "    steps:\n      - ? uses\n        : a/b@v1.2.3",
            "    steps:\n      - \"\\u0075ses\": a/b@v1.2.3",
            "    steps:\n      - uses: \"a/b@\\\n          v1.2.3\"",
            "    steps:\n      - uses: \"a/b@v1\\x2e2.3\"",
            "    env: {k: &k uses}\n    steps:\n      - *k : a/b@v1.2.3",
        ] {
            let found = read(&format!("jobs:\n  a:\n{steps}\n"));
            assert!(found.components.is_empty(), "{steps}");
            let problem = found.problem;
            assert!(problem.is_some_and(|p| p.starts_with("line ")), "{steps}");
        }
        for text in [
            "{jobs: {a: {steps: [{uses: a/b@v1.2.3}]}}}",
            "{\n  \"jobs\": {\"a\": {\"steps\": [{\"uses\": \"a/b@v1.2.3\"}]}}\n}",
            "--- {jobs: {a: {steps: [{\"\\u0075ses\": a/b@v1.2.3}]}}}",
            "? jobs\n: a:\n    uses: a/b@v1.2.3\n",
            "\"\\u006aobs\":\n  a:\n    uses: a/b@v1.2.3\n",
            "jobs:\n  a:\n    name: \"open\n    uses: a/b@v1.2.3\n",
        ] {
            let found = read(text);
            assert!(
                found.components.is_empty() && found.problem.is_some(),
                "{text}"
            );
        }
        assert!(
            names(
                "on: [push]\njobs:\n  a:\n    needs: [b]\n    steps: []\nruns: {using: node20}\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn texts_over_several_lines_do_not_hide_later_steps() {
        for text in [
            "name: that\n          'tis fine",
            "name:\n          that\n          'tis fine",
            "name: that\n          | is\n          \"fine",
            "run:\n          |\n          \"open",
            "with: {a: [b,\n          'c']}",
            "# note: x",
        ] {
            let text = format!("runs:\n  steps:\n      - {text}\n        uses: a/b@v1.2.3\n");
            assert_eq!(names(&text), ["pkg:github/a/b@v1.2.3"], "{text}");
        }
    }

    #[test]
    fn hostile_text_neither_panics_nor_hangs() {
        for text in [
            "- ".repeat(200_000),
            "a:\n".repeat(200_000),
            (0..2_000)
                .map(|i| format!("{}a:\n", " ".repeat(i)))
                .collect(),
            "jobs:\n  a:\n    steps:\n      - uses: \"".to_string(),
            "\"\n'\n\":\n- '\u{e9}\\\n&\n!\n:\n: \n-\t-\n".to_string(),
            "jobs:\n  a:\n    uses: '\u{e9}/\u{e9}@\u{e9}' #\u{e9}\n".to_string(),
        ] {
            let _ = read(&text);
        }
    }

    #[test]
    fn only_files_github_reads_count() {
        for (path, expected) in [
            (".github/workflows/ci.yml", true),
            ("x/.github/workflows/ci.yaml", true),
            (".github/actions/setup/action.yml", true),
            (".github/dependabot.yml", false),
            ("workflows/ci.yml", false),
        ] {
            assert_eq!(is_actions_file(Path::new(path)), expected, "{path}");
        }
    }
}
