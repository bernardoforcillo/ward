//! Handler for `ward sbom diff`.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use comfy_table::{Table, presets};
use ward_core::sanitize::{markdown_code, terminal};
use ward_core::sbom::diff::{Change, ListedPackage, SbomDiff, SbomSummary};
use ward_core::sbom::{SbomFile, diff_sboms};

use crate::cli::{DiffArgs, DiffFormatArg};
use crate::commands::{exit_with, unless_reader_left};

const NOT_STATED: &str = "not stated";
const COMPARED: &str = "Compared: package version, license, supplier name, and hashes when the version is the same. Not compared: dependencies, package URL qualifiers other than arch, classifier, platform and type, and other fields. The product of each file is only named above, not compared as a package.";
const CAUTION: &str = "An SBOM lists what its generator found: a package that only one file lists was not necessarily missing from the other product.";

/// Makes text from the files safe in the output format.
type Escape = fn(&str) -> String;

/// `a, b`, or that nothing is stated.
fn values(items: &[String], escape: Escape) -> String {
    match items {
        [] => NOT_STATED.to_string(),
        _ => items
            .iter()
            .map(|v| escape(v))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn versions(items: &[Option<String>], escape: Escape) -> String {
    let shown: Vec<String> = items
        .iter()
        .map(|v| v.as_deref().map_or_else(|| NOT_STATED.to_string(), escape))
        .collect();
    shown.join(", ")
}

/// Change, package, old version, new version and details of every difference.
fn rows(diff: &SbomDiff, escape: Escape) -> Vec<[String; 5]> {
    let listed = |label: &str, p: &ListedPackage, is_old: bool| {
        let version = versions(std::slice::from_ref(&p.version), escape);
        let (old, new) = match is_old {
            true => (version, String::new()),
            false => (String::new(), version),
        };
        let details = format!(
            "license {}; supplier {}",
            values(&p.licenses, escape),
            values(&p.suppliers, escape)
        );
        [label.to_string(), escape(&p.package), old, new, details]
    };
    let detail = |name: &str, change: &Option<Change>| {
        change.as_ref().map(|c| {
            let (old, new) = (values(&c.old, escape), values(&c.new, escape));
            format!("{name} {old} -> {new}")
        })
    };
    let changed = diff.changed.iter().map(|c| {
        let details: Vec<String> = [
            detail("license", &c.licenses),
            detail("supplier", &c.suppliers),
            detail("hash", &c.hashes),
        ]
        .into_iter()
        .flatten()
        .collect();
        [
            "changed".to_string(),
            escape(&c.package),
            versions(&c.old_versions, escape),
            versions(&c.new_versions, escape),
            details.join("; "),
        ]
    });
    let added = diff.added.iter().map(|p| listed("added", p, false));
    let removed = diff.removed.iter().map(|p| listed("removed", p, true));
    added.chain(removed).chain(changed).collect()
}

fn file_line(label: &str, path: &Path, file: &SbomSummary, escape: Escape) -> String {
    let stated = |text: &Option<String>| {
        text.as_deref()
            .map_or_else(|| NOT_STATED.to_string(), escape)
    };
    format!(
        "{label}: {} ({}) - product {}, version {}, supplier {}, created {}, {} component(s)",
        escape(&path.display().to_string()),
        escape(&file.format),
        stated(&file.product_name),
        stated(&file.product_version),
        stated(&file.product_supplier),
        file.created_at
            .map_or_else(|| NOT_STATED.to_string(), |t| t.to_string()),
        file.components,
    )
}

fn unread_text(diff: &SbomDiff) -> String {
    format!(
        "{} component(s) of the old and {} of the new file could not be read (no name, or damaged)",
        diff.old.unread_components, diff.new.unread_components
    )
}

/// The result in one sentence, and what it does not cover.
fn notes(diff: &SbomDiff) -> Vec<String> {
    let mut out = vec![format!(
        "{} added, {} removed, {} changed, {} without a difference.",
        diff.added.len(),
        diff.removed.len(),
        diff.changed.len(),
        diff.unchanged
    )];
    if diff.is_incomplete() {
        out.push(format!("Incomplete: {}.", unread_text(diff)));
    }
    if diff.hashes_not_compared > 0 {
        out.push(format!(
            "{} package version(s) in both files have no hash algorithm in common, so nothing shows whether their content is the same.",
            diff.hashes_not_compared
        ));
    }
    let other = diff.old.other_elements + diff.new.other_elements;
    if other > 0 {
        out.push(format!(
            "Not compared: {other} service(s), AI package(s) or dataset(s) in the two files."
        ));
    }
    out.extend([COMPARED.to_string(), CAUTION.to_string()]);
    out
}

fn print_table(args: &DiffArgs, diff: &SbomDiff, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "{}", file_line("Old", &args.old, &diff.old, terminal))?;
    writeln!(out, "{}", file_line("New", &args.new, &diff.new, terminal))?;
    let rows = rows(diff, terminal);
    if !rows.is_empty() {
        let mut table = Table::new();
        table
            .load_style(presets::NOTHING)
            .set_header(["Change", "Package", "Old", "New", "Details"])
            .add_rows(rows);
        writeln!(out, "\n{}", table.trim_fmt())?;
    }
    writeln!(out)?;
    for note in notes(diff) {
        writeln!(out, "{note}")?;
    }
    Ok(())
}

fn print_markdown(args: &DiffArgs, diff: &SbomDiff, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "## SBOM comparison\n")?;
    let old = file_line("Old", &args.old, &diff.old, markdown_code);
    let new = file_line("New", &args.new, &diff.new, markdown_code);
    writeln!(out, "- {old}\n- {new}\n")?;
    let rows = rows(diff, markdown_code);
    if !rows.is_empty() {
        writeln!(
            out,
            "| Change | Package | Old | New | Details |\n|---|---|---|---|---|"
        )?;
        for row in rows {
            writeln!(out, "| {} |", row.join(" | "))?;
        }
        writeln!(out)?;
    }
    for note in notes(diff) {
        writeln!(out, "{note}\n")?;
    }
    Ok(())
}

fn print_json(args: &DiffArgs, diff: &SbomDiff, mut out: impl Write) -> io::Result<()> {
    let mut value = serde_json::to_value(diff)?;
    value["old"]["file"] = args.old.display().to_string().into();
    value["new"]["file"] = args.new.display().to_string().into();
    value["product_changed"] = diff.product_changed().into();
    value["incomplete"] = diff.is_incomplete().into();
    serde_json::to_writer_pretty(&mut out, &value)?;
    writeln!(out)
}

/// Execute `ward sbom diff`: exit 0 whether or not the files differ, 2 when one of them or an entry
/// in it cannot be read.
pub fn run(args: DiffArgs) -> ExitCode {
    let files = SbomFile::load(&args.old).and_then(|old| Ok((old, SbomFile::load(&args.new)?)));
    let diff = match files {
        Ok((old, new)) => diff_sboms(&old, &new),
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };
    let out = io::stdout().lock();
    let printed = match args.format {
        DiffFormatArg::Table => print_table(&args, &diff, out),
        DiffFormatArg::Json => print_json(&args, &diff, out),
        DiffFormatArg::Markdown => print_markdown(&args, &diff, out),
    };
    if let Err(err) = unless_reader_left(printed) {
        return exit_with(2, Some(&err.to_string()));
    }
    if diff.is_incomplete() {
        return exit_with(
            2,
            Some(&format!(
                "SBOM comparison incomplete: {}.",
                unread_text(&diff)
            )),
        );
    }
    ExitCode::SUCCESS
}
