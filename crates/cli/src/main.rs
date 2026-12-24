/// Like the macros of the standard library, which panic when nobody reads the output any more, as
/// after `ward scan . | head`. The scan and its exit code matter also then.
macro_rules! println {
    ($($arg:tt)*) => { $crate::commands::print_line(format_args!($($arg)*)) };
}
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        // There is no other place to report a failure of stderr.
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod cli;
mod commands;
mod guide;
mod render;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{BundleCommand, Cli, Commands, SbomCommand, VexCommand};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => commands::scan::run(*args, cli.log),
        Commands::Review(args) => commands::review::run(args),
        Commands::SetBaseline { report } => commands::checks::set_baseline(&report),
        Commands::CompareChecks { baseline, current } => {
            commands::checks::compare_command(&baseline, &current)
        }
        Commands::History { limit } => commands::checks::history_command(limit),
        Commands::Mcp(args) => commands::mcp::run(args),
        Commands::Doctor => commands::doctor::run(),
        Commands::Update => commands::update::run(cli.log),
        Commands::Report(args) => commands::report::run(args, cli.log),
        Commands::Vex(VexCommand::Add(args)) => commands::vex::add(args),
        Commands::Vex(VexCommand::List(args)) => commands::vex::list(args),
        Commands::Bundle(BundleCommand::Verify(args)) => commands::bundle::verify(args),
        Commands::Sbom(SbomCommand::Verify(args)) => commands::verify::run(args),
        Commands::Sbom(SbomCommand::Lint(args)) => commands::lint::run(args),
        Commands::Sbom(SbomCommand::Diff(args)) => commands::diff::run(args),
    }
}
