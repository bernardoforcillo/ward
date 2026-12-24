//! Handler for `ward doctor`.

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::osv;
use ward_core::paths::default_db_path;
use ward_core::report::DISCLAIMER;
use ward_core::sbom::SUPPORTED_LOCKFILES;

use crate::{guide, render};

fn paint(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Execute `ward doctor`.
pub fn run() -> ExitCode {
    guide::maybe_print_first_run(false);
    let color = render::use_color(io::stdout().is_terminal());
    let ok = paint("✓", "32", color);
    let warn = paint("▲", "33", color);
    let err_icon = paint("✗", "1;31", color);

    println!(
        "\n{} {}  {}  {}",
        paint("◆ ward", "1;36", color),
        paint(&format!("v{}", env!("CARGO_PKG_VERSION")), "2", color),
        paint("·", "2", color),
        paint("doctor", "1", color)
    );
    println!(
        "{}",
        paint(
            "──────────────────────────────────────────────────────────────",
            "2",
            color
        )
    );
    println!("  {ok} Native SBOM   {SUPPORTED_LOCKFILES}");

    let cache_path = default_db_path();
    let cache_state = if cache_path.exists() {
        "exists"
    } else {
        "will be created"
    };
    println!(
        "  {ok} Cache         {} ({cache_state})",
        cache_path.display()
    );

    match Cache::open_default() {
        Ok(cache) => match cache.get_kev_fetched_at() {
            Ok(Some(ts)) if ward_core::kev::is_catalog_outdated(Some(ts)) => {
                println!("  {warn} KEV cache     {ts} (outdated, run `ward update`)");
            }
            Ok(Some(ts)) => println!("  {ok} KEV cache     {}", ts),
            Ok(None) => println!("  {warn} KEV cache     empty (run `ward update`)"),
            Err(err) => println!("  {err_icon} KEV cache     error ({err})"),
        },
        Err(err) => println!("  {err_icon} KEV cache     unavailable ({err})"),
    }

    if osv::ping() {
        println!("  {ok} OSV API       reachable");
    } else {
        println!("  {warn} OSV API       unreachable");
    }

    println!(
        "\n  {} {}\n",
        paint("ⓘ", "2", color),
        paint(DISCLAIMER, "2", color)
    );

    ExitCode::SUCCESS
}
