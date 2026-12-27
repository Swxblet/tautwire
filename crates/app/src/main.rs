//! `tautwire`: single binary — CLI, TUI and MCP server over the same
//! engine (`tautwire-core` + `tautwire-ops`).
//! Phase 1 ships the `check` and `graph` subcommands; the full CLI

mod cli;
mod i18n;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = match cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    match cli::run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}
