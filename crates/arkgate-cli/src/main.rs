//! The `arkgate` command line tool.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "arkgate", version, about = "Arkgate policy tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate and compile a policy file.
    Check { file: PathBuf },
    /// Compile a policy file and run its embedded tests.
    Test { file: PathBuf },
    /// Print the compiled form of a policy file as JSON, with its hash.
    Explain { file: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let name = match cli.command {
        Command::Check { .. } => "check",
        Command::Test { .. } => "test",
        Command::Explain { .. } => "explain",
    };
    eprintln!("arkgate {name}: not implemented yet");
    ExitCode::from(2)
}
