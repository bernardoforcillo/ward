mod cli;
mod commands;
mod guide;
mod render;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{BundleCommand, Cli, Commands, SbomCommand};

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
        Commands::Draft(args) => commands::draft::run(args),
        Commands::Mcp(args) => commands::mcp::run(args),
        Commands::Doctor => commands::doctor::run(),
        Commands::Update => commands::update::run(cli.log),
        Commands::Report(args) => commands::report::run(args, cli.log),
        Commands::Bundle(BundleCommand::Verify(args)) => commands::bundle::verify(args),
        Commands::Sbom(SbomCommand::Verify(args)) => commands::verify::run(args),
        Commands::Sbom(SbomCommand::Lint(args)) => commands::lint::run(args),
        Commands::Sbom(SbomCommand::Diff(args)) => commands::diff::run(args),
    }
}
