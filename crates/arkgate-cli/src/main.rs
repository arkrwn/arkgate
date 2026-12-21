//! The `arkgate` command line tool.
//!
//! Exit codes: 0 on success, 1 when the policy is invalid or a test fails,
//! 2 when the file cannot be read or its format is not supported.
//! Results go to standard output and problems go to standard error.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use arkgate_admin::accounts::{Accounts, Role};
use arkgate_config::model::Policy;
use arkgate_config::{ConfigError, Format, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_policy::{PolicyError, compile, hash, selftest};
use clap::{Parser, Subcommand};

const EXIT_INVALID: u8 = 1;
const EXIT_USAGE: u8 = 2;

#[derive(Debug, Parser)]
#[command(name = "arkgate", version, about = "Arkgate proxy and policy tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Translate local SecRule files and print a JSON program and report.
    ImportCrs {
        /// Inspect XML attribute values in attack rules. Stock CRS 4.25 leaves this off.
        #[arg(long)]
        xml_attributes: bool,
        /// The highest paranoia level to translate. Levels above 1 are experimental.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=4))]
        paranoia_level: u8,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Translate a KrakenD version 3 JSON file into a policy, upstream lines
    /// and a compatibility report. Experimental, see docs/krakend.md.
    ImportKrakend {
        file: PathBuf,
        /// Directory for policy.json, upstreams.kdl and report.json. None of
        /// them may exist.
        #[arg(long)]
        out: PathBuf,
        /// The kinds of `unsafe` entries to accept, separated by commas,
        /// such as `header-allow-list,path-variable`. An endpoint gets its
        /// route when every unsafe kind it has is named. Without a value the
        /// command names the kinds of this file and writes nothing.
        #[arg(long, num_args = 0..=1, value_delimiter = ',')]
        allow_unsafe: Option<Vec<String>>,
    },
    /// Run a role from its process file.
    Serve {
        file: PathBuf,
        /// proxy runs the listeners, admin runs the admin API and web UI.
        /// Use all for local development with the file compiler.
        #[arg(long,default_value="proxy",value_parser=["proxy","admin","all"])]
        role: String,
    },
    /// Manage the accounts of the admin role, on its host.
    Account {
        /// The process file of the admin role.
        file: PathBuf,
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Validate and compile a policy file.
    Check { file: PathBuf },
    /// Compile a policy file and run its embedded tests.
    Test { file: PathBuf },
    /// Print the compiled form of a policy file as JSON, with its hash.
    Explain { file: PathBuf },
}

#[derive(Debug, Subcommand)]
enum AccountAction {
    /// Create an account, or replace its password and roles. The password is
    /// one line on standard input.
    Set {
        name: String,
        /// viewer, editor, approver or admin. Every account can read, and an
        /// admin manages accounts in the web UI.
        #[arg(long = "role", required = true)]
        roles: Vec<Role>,
    },
    /// Remove an account and end its sessions.
    Remove { name: String },
    /// Print the names and roles.
    List,
}

/// A failure that has already been reported on standard error.
struct Failed(u8);

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::ImportCrs {
            xml_attributes,
            paranoia_level,
            files,
        } => import_crs(files, *xml_attributes, *paranoia_level),
        Command::ImportKrakend {
            file,
            out,
            allow_unsafe,
        } => import_krakend(file, out, allow_unsafe.as_deref()),
        Command::Serve { file, role } => serve(file, role),
        Command::Account { file, action } => account(file, action),
        Command::Check { file } => check(file),
        Command::Test { file } => test(file),
        Command::Explain { file } => explain(file),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failed(code)) => ExitCode::from(code),
    }
}

fn import_crs(paths: &[PathBuf], xml_attributes: bool, paranoia_level: u8) -> Result<(), Failed> {
    let mut files = Vec::new();
    for path in paths {
        let text = std::fs::read_to_string(path).map_err(|_| {
            eprintln!("error: cannot read CRS file {}", path.display());
            Failed(EXIT_USAGE)
        })?;
        files.push((path.display().to_string(), text));
    }
    // Phrase files are read from the directory of the rule file that names them.
    let data = |rule_file: &str, name: &str| {
        if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) {
            return None;
        }
        std::fs::read_to_string(Path::new(rule_file).parent()?.join(name)).ok()
    };
    let report = arkgate_policy::crs::import::compile(
        &files,
        &data,
        arkgate_policy::crs::import::Options {
            xml_attributes,
            paranoia_level,
        },
    );
    serde_json::to_writer(std::io::stdout().lock(), &report).map_err(|_| Failed(EXIT_USAGE))
}

/// Exit 0 when every endpoint became a route, 1 when the files are written
/// and at least one endpoint has no route, 2 when nothing is written.
fn import_krakend(file: &Path, out: &Path, allow: Option<&[String]>) -> Result<(), Failed> {
    use arkgate_policy::krakend;
    use std::io::{Read, Write};
    let usage = |message: &str| {
        eprintln!("error: {message}");
        Failed(EXIT_USAGE)
    };
    // One byte above the bound is enough to know that the file is too large.
    let mut source = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| {
            f.take(krakend::MAX_BYTES as u64 + 1)
                .read_to_end(&mut source)
        })
        .map_err(|_| usage("cannot read the KrakenD file"))?;
    let kinds: Vec<&str> = allow
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let output = krakend::translate(&source, &kinds).map_err(|error| usage(&error.to_string()))?;
    if allow.is_some_and(<[String]>::is_empty) {
        // One flag for everything would hide what is given up. The kinds
        // are fixed words of the translator, not text of the file.
        let found = |kind: &&str| output.report.entries.iter().any(|e| e.code == *kind);
        let found: Vec<&str> = krakend::UNSAFE_KINDS.into_iter().filter(found).collect();
        return Err(usage(&format!(
            "--allow-unsafe needs the kinds to allow, nothing was written. This file has: {}",
            if found.is_empty() {
                "none".to_owned()
            } else {
                found.join(",")
            }
        )));
    }
    let json = |value: Result<Vec<u8>, serde_json::Error>| {
        value
            .map(|mut bytes| {
                bytes.push(b'\n');
                bytes
            })
            .map_err(|_| usage("cannot write the result as JSON"))
    };
    let files = [
        (
            "policy.json",
            json(serde_json::to_vec_pretty(&output.policy))?,
        ),
        ("upstreams.kdl", output.upstreams.into_bytes()),
        (
            "report.json",
            json(serde_json::to_vec_pretty(&output.report))?,
        ),
    ];
    std::fs::create_dir_all(out).map_err(|_| usage("cannot create the output directory"))?;
    if files.iter().any(|(name, _)| out.join(name).exists()) {
        return Err(usage(
            "the output directory already has a result, nothing was written",
        ));
    }
    for (name, bytes) in &files {
        // A file that appeared since the check is not replaced either.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out.join(name))
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|_| usage("cannot write into the output directory"))?;
    }
    let summary = &output.report.summary;
    eprintln!(
        "{} of {} endpoints became routes, {} unsafe and {} manual-action entries, see report.json",
        summary.routes, summary.endpoints, summary.unsafe_, summary.manual_action
    );
    if summary.routes < summary.endpoints {
        return Err(Failed(EXIT_INVALID));
    }
    Ok(())
}

fn admin_config(file: &Path) -> Result<arkgate_admin::config::Config, Failed> {
    arkgate_admin::config::Config::load(file).map_err(|error| {
        eprintln!("error: {}: {error}", file.display());
        Failed(EXIT_USAGE)
    })
}

fn account(file: &Path, action: &AccountAction) -> Result<(), Failed> {
    let accounts = Accounts::open(&admin_config(file)?.state);
    let failed = |error: Box<dyn std::error::Error + Send + Sync>| {
        eprintln!("error: {error}");
        Failed(EXIT_INVALID)
    };
    match action {
        AccountAction::Set { name, roles } => {
            if std::io::stdin().is_terminal() {
                eprintln!("error: pass the password on standard input, it would be visible here");
                return Err(Failed(EXIT_USAGE));
            }
            let mut password = String::new();
            std::io::stdin()
                .read_line(&mut password)
                .map_err(|error| failed(error.into()))?;
            let password = password.trim_end_matches(['\r', '\n']);
            accounts.set(name, roles, password).map_err(failed)?;
            println!("ok: {name}");
        }
        AccountAction::Remove { name } => {
            if !accounts.remove(name).map_err(failed)? {
                return Err(failed(format!("there is no account {name}").into()));
            }
            println!("ok: {name} removed");
        }
        AccountAction::List => {
            for account in accounts.list().map_err(failed)? {
                let roles: Vec<_> = account.roles.iter().map(ToString::to_string).collect();
                println!("{}\t{}", account.name, roles.join(","));
            }
        }
    }
    Ok(())
}

fn serve(file: &Path, role: &str) -> Result<(), Failed> {
    if role == "admin" {
        return arkgate_admin::server::serve(admin_config(file)?).map_err(|error| {
            eprintln!("error: admin startup failed: {error}");
            Failed(EXIT_INVALID)
        });
    }
    // Parser errors may contain fragments of the input. Keep them out of logs.
    let config = arkgate_proxy::config::Config::load(file).map_err(|_| {
        eprintln!("error: cannot load process configuration");
        Failed(EXIT_USAGE)
    })?;
    if role == "all" {
        eprintln!("development mode: local file policy compiler and proxy enabled");
    }
    arkgate_proxy::service::serve(config).map_err(|error| {
        // Only a reason for an unserved part of a pool or split is shown: it
        // is fixed words and a checked name. Any other start error can hold
        // parts of the file, so it stays out of the log.
        match error.downcast_ref::<arkgate_proxy::config::Unserved>() {
            Some(reason) => eprintln!("error: {reason}"),
            None => eprintln!(
                "error: proxy startup failed, check policy, state directory and TLS settings"
            ),
        }
        Failed(EXIT_INVALID)
    })
}

fn check(file: &Path) -> Result<(), Failed> {
    let (_, _, hash) = load(file)?;
    println!("ok: {} ({hash})", file.display());
    Ok(())
}

fn test(file: &Path) -> Result<(), Failed> {
    let (policy, compiled, _) = load(file)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    match selftest::run(&compiled, &policy.tests, now) {
        Ok(()) => {
            println!("ok: {} test(s) passed", policy.tests.len());
            Ok(())
        }
        Err(error) => Err(report_policy_error(file, error)),
    }
}

fn explain(file: &Path) -> Result<(), Failed> {
    let (_, compiled, hash) = load(file)?;
    let output = serde_json::json!({ "hash": hash, "policy": compiled });
    match serde_json::to_string_pretty(&output) {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(error) => {
            eprintln!("error: {}: {error}", file.display());
            Err(Failed(EXIT_INVALID))
        }
    }
}

/// Reads, parses, and compiles a policy file. Reports every problem it finds.
fn load(file: &Path) -> Result<(Policy, CompiledPolicy, String), Failed> {
    let extension = file.extension().and_then(|e| e.to_str()).unwrap_or("");
    let format = Format::from_extension(extension).map_err(|_| {
        eprintln!(
            "error: {}: unsupported file extension, use .kdl, .json, or .toml",
            file.display()
        );
        Failed(EXIT_USAGE)
    })?;
    let input = std::fs::read_to_string(file).map_err(|error| {
        eprintln!("error: {}: {error}", file.display());
        Failed(EXIT_USAGE)
    })?;
    let policy = formats::parse(format, &input).map_err(|error| {
        match error {
            ConfigError::Invalid {
                message,
                line: Some(line),
                column: Some(column),
            } => eprintln!("error: {}:{line}:{column}: {message}", file.display()),
            other => eprintln!("error: {}: {other}", file.display()),
        }
        Failed(EXIT_INVALID)
    })?;
    let base_dir = match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let (compiled, warnings) = compile::compile_with_warnings(&policy, base_dir)
        .map_err(|error| report_policy_error(file, error))?;
    for warning in warnings {
        if warning.location.is_empty() {
            eprintln!("warning: {}: {}", file.display(), warning.message);
        } else {
            eprintln!(
                "warning: {}: {}: {}",
                file.display(),
                warning.location,
                warning.message
            );
        }
    }
    let hash = hash::policy_hash(&compiled).map_err(|error| report_policy_error(file, error))?;
    Ok((policy, compiled, hash))
}

fn report_policy_error(file: &Path, error: PolicyError) -> Failed {
    match &error {
        PolicyError::Invalid(diagnostics) | PolicyError::TestsFailed(diagnostics) => {
            for diagnostic in diagnostics {
                if diagnostic.location.is_empty() {
                    eprintln!("error: {}: {}", file.display(), diagnostic.message);
                } else {
                    eprintln!(
                        "error: {}: {}: {}",
                        file.display(),
                        diagnostic.location,
                        diagnostic.message
                    );
                }
            }
            eprintln!("{}: {error}", file.display());
        }
        PolicyError::NotImplemented(_) => eprintln!("error: {}: {error}", file.display()),
    }
    Failed(EXIT_INVALID)
}
