//! `tautwire`: single binary — CLI, TUI and MCP server over the same
//! engine (`tautwire-core` + `tautwire-ops`).
//! Phase 4 adds the TUI (`tui/`) and the Spanish locale (`--lang es`);
//! the MCP server (`mcp.rs`) lands in phase 5.

mod cli;
mod i18n;
mod mcp;
mod tui;
mod viewmodel;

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
