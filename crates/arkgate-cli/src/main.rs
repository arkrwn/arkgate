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
        /// A setup value that switches on rules that stock CRS leaves off, as
        /// NAME=VALUE. Repeat it for more values. The names are arg_name_length,
        /// arg_length, total_arg_length, max_num_args, max_file_size,
        /// combined_file_sizes and crs_validate_utf8_encoding (only 1).
        #[arg(long = "setup", value_name = "NAME=VALUE")]
        setup: Vec<String>,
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
    /// Translate an OpenAPI 3.0 or 3.1 document in JSON form into routes,
    /// schema files and a report of what is not checked. Experimental, see
    /// docs/config-kdl.md.
    ImportOpenapi {
        file: PathBuf,
        /// Directory for policy.kdl, schemas/ and report.json. None of them
        /// may exist.
        #[arg(long)]
        out: PathBuf,
        /// The upstream that every route names.
        #[arg(long)]
        upstream: String,
        /// The largest body that a route reads, in bytes.
        #[arg(long, default_value_t = 65_536, value_parser = clap::value_parser!(u64).range(1..=1_048_576))]
        max_body_bytes: u64,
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
    /// Fetch a list of addresses over HTTPS and put it in the place of an
    /// address list file, when it reads as one. Meant for a timer of the
    /// host, see "Fetch a feed" in docs/config-kdl.md. Exit 0 when the file is written or
    /// has the same list already, 1 when the file is left as it was.
    FetchList {
        /// Starts with https://. No redirect is followed.
        #[arg(long)]
        url: String,
        /// The file that an `address-list` line of the process file names.
        #[arg(long)]
        out: PathBuf,
        /// A PEM file with more authorities, for a feed inside the
        /// organisation.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// A file with `Name: value` lines that go into the request, for a
        /// feed that wants a key. Only its owner may read it.
        #[arg(long)]
        header_file: Option<PathBuf>,
        /// Seconds for the whole exchange.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=600))]
        timeout: u64,
        /// The fewest entries that the list has.
        #[arg(long, default_value_t = 1)]
        min_entries: usize,
        /// The most that the list may lose against the file in use, in
        /// percent of its entries. 100 is no limit.
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u8).range(0..=100))]
        max_drop: u8,
        /// Write an empty list when the feed has no entry.
        #[arg(long)]
        allow_empty: bool,
        /// Accept a feed in which more lines are skipped than read.
        #[arg(long)]
        allow_skipped: bool,
        /// The server of the feed may have a private or loopback address.
        #[arg(long)]
        allow_private: bool,
    },
    /// The rule packs of this build, and a check for a pack that you write.
    /// See "Rule packs" in docs/config-kdl.md.
    Pack {
        #[command(subcommand)]
        action: PackAction,
    },
    /// Validate and compile a policy file.
    Check { file: PathBuf },
    /// Compile a policy file and run its embedded tests.
    Test { file: PathBuf },
    /// Print the compiled form of a policy file as JSON, with its hash.
    Explain { file: PathBuf },
}

#[derive(Debug, Subcommand)]
enum PackAction {
    /// Print the packs of this build: folder, name, version, rules, title.
    List {
        /// Print JSON with every rule in it.
        #[arg(long)]
        json: bool,
    },
    /// Print the rules of one pack, with what each matches.
    Show {
        name: String,
        /// Print the pack as a file in this format, to copy rules from.
        #[arg(long, value_parser = ["kdl", "json", "toml"])]
        format: Option<String>,
    },
    /// Check a pack file before it goes into the folder `rules`: its words,
    /// its rules and its tests. Exit 0 when nothing is wrong with it.
    Check {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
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
            setup,
            files,
        } => import_crs(files, *xml_attributes, *paranoia_level, setup),
        Command::ImportKrakend {
            file,
            out,
            allow_unsafe,
        } => import_krakend(file, out, allow_unsafe.as_deref()),
        Command::ImportOpenapi {
            file,
            out,
            upstream,
            max_body_bytes,
        } => import_openapi(file, out, upstream, *max_body_bytes),
        Command::Serve { file, role } => serve(file, role),
        Command::Account { file, action } => account(file, action),
        Command::FetchList {
            url,
            out,
            ca,
            header_file,
            timeout,
            min_entries,
            max_drop,
            allow_empty,
            allow_skipped,
            allow_private,
        } => fetch_list(
            url,
            out,
            ca.as_deref(),
            header_file.as_deref(),
            *timeout,
            *allow_private,
            arkgate_proxy::lists::Rules {
                min_entries: *min_entries,
                allow_empty: *allow_empty,
                allow_skipped: *allow_skipped,
                max_drop: *max_drop,
            },
        ),
        Command::Pack { action } => pack(action),
        Command::Check { file } => check(file),
        Command::Test { file } => test(file),
        Command::Explain { file } => explain(file),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failed(code)) => ExitCode::from(code),
    }
}

fn import_crs(
    paths: &[PathBuf],
    xml_attributes: bool,
    paranoia_level: u8,
    setup: &[String],
) -> Result<(), Failed> {
    let mut values = arkgate_policy::crs::import::Setup::default();
    for pair in setup {
        values.set(pair).map_err(|reason| {
            eprintln!("error: --setup: {reason}");
            Failed(EXIT_USAGE)
        })?;
    }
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
            setup: values,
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

/// Exit 0 when every operation became a route and the result compiles, 1
/// when files are written and an operation has no route or the result does
/// not compile, 2 when nothing is written.
fn import_openapi(
    file: &Path,
    out: &Path,
    upstream: &str,
    max_body_bytes: u64,
) -> Result<(), Failed> {
    use arkgate_policy::openapi;
    use std::io::{Read, Write};
    let usage = |message: &str| {
        eprintln!("error: {message}");
        Failed(EXIT_USAGE)
    };
    let mut source = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| {
            f.take(openapi::MAX_BYTES as u64 + 1)
                .read_to_end(&mut source)
        })
        .map_err(|_| usage("cannot read the OpenAPI file"))?;
    let options = openapi::Options {
        upstream: upstream.to_owned(),
        max_body_bytes,
    };
    let output =
        openapi::translate(&source, &options).map_err(|error| usage(&error.to_string()))?;
    let mut report = serde_json::to_vec_pretty(&output.report)
        .map_err(|_| usage("cannot write the report as JSON"))?;
    report.push(b'\n');
    if out.join("policy.kdl").exists()
        || out.join("report.json").exists()
        || out.join("schemas").exists()
    {
        return Err(usage(
            "the output directory already has a result, nothing was written",
        ));
    }
    std::fs::create_dir_all(out.join("schemas"))
        .map_err(|_| usage("cannot create the output directory"))?;
    let mut files: Vec<(String, Vec<u8>)> = output.schemas;
    files.push(("policy.kdl".to_owned(), output.policy.into_bytes()));
    files.push(("report.json".to_owned(), report));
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
        "{} of {} operations became routes, {} bodies are checked, see report.json",
        summary.routes, summary.operations, summary.bodies_checked
    );
    // The result must be a policy that compiles, with its schema files.
    load(&out.join("policy.kdl"))?;
    if summary.routes < summary.operations {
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
    let config = admin_config(file)?;
    let accounts = Accounts::open(&config.state);
    let failed = |error: Box<dyn std::error::Error + Send + Sync>| {
        eprintln!("error: {error}");
        Failed(EXIT_INVALID)
    };
    // With more than one admin process on the state, a change waits for
    // their turn and tells them afterwards.
    let cluster = config
        .shared_state
        .then(|| arkgate_admin::cluster::Cluster::open(&config.state, ([127, 0, 0, 1], 0).into()))
        .transpose()
        .map_err(failed)?;
    let _turn = cluster
        .as_deref()
        .map(|cluster| cluster.change(|| Ok(())))
        .transpose()
        .map_err(failed)?;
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
    // Parser errors may contain fragments of the input. Keep them out of
    // logs. A rule of the checks that refuses the file is fixed words, and
    // without it nobody can tell what to change.
    let config = arkgate_proxy::config::Config::load(file).map_err(|error| {
        match error.downcast_ref::<arkgate_proxy::config::Reason>() {
            Some(reason) => eprintln!("error: cannot load process configuration: {reason}"),
            None => eprintln!("error: cannot load process configuration"),
        }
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

/// Fetches a feed and replaces a list file with it. Every refusal leaves
/// the file as it was, and no message holds the URL or a header.
fn fetch_list(
    url: &str,
    out: &Path,
    ca: Option<&Path>,
    header_file: Option<&Path>,
    timeout: u64,
    private: bool,
    rules: arkgate_proxy::lists::Rules,
) -> Result<(), Failed> {
    use std::os::unix::fs::MetadataExt;
    let refuse = |message: &str| {
        eprintln!("error: {message}");
        Failed(EXIT_INVALID)
    };
    let headers = match header_file {
        None => Vec::new(),
        Some(file) => {
            let meta = std::fs::metadata(file)
                .map_err(|_| refuse("the file of --header-file cannot be read"))?;
            if !meta.is_file() || meta.mode() & 0o077 != 0 {
                return Err(refuse(
                    "the file of --header-file is a file that only its owner can read (mode 600)",
                ));
            }
            let text = std::fs::read_to_string(file)
                .map_err(|_| refuse("the file of --header-file cannot be read"))?;
            arkgate_admin::feed::headers(&text).map_err(|message| refuse(&message))?
        }
    };
    let bytes = arkgate_admin::feed::fetch(&arkgate_admin::feed::Ask {
        url,
        ca,
        headers: &headers,
        private,
        // One byte stays for the newline that ends the file.
        most: arkgate_engine::lists::MAX_FILE_BYTES - 1,
        total: std::time::Duration::from_secs(timeout),
    })
    .map_err(|message| refuse(&message))?;
    match arkgate_proxy::lists::replace(out, &bytes, rules).map_err(|message| refuse(&message))? {
        arkgate_proxy::lists::Replaced::Unchanged { entries } => {
            println!("unchanged: {} ({entries} entries)", out.display());
        }
        arkgate_proxy::lists::Replaced::Written { entries, skipped } => {
            println!(
                "written: {} ({entries} entries, {skipped} lines skipped)",
                out.display()
            );
        }
    }
    Ok(())
}

fn pack(action: &PackAction) -> Result<(), Failed> {
    use arkgate_policy::packs;
    match action {
        PackAction::List { json: true } => {
            let list: Vec<serde_json::Value> = packs::catalog()
                .iter()
                .map(|entry| serde_json::json!({ "folder": entry.folder, "pack": entry.pack }))
                .collect();
            print_json(&serde_json::Value::Array(list))
        }
        PackAction::List { json: false } => {
            for entry in packs::catalog() {
                let pack = &entry.pack;
                let recording = pack.rules.iter().filter(|rule| is_shadow(rule.mode));
                println!(
                    "{:<10} {:<14} {:<7} {:>2} rule(s), {} recording only  {}",
                    entry.folder,
                    pack.pack,
                    pack.version,
                    pack.rules.len(),
                    recording.count(),
                    pack.title
                );
            }
            Ok(())
        }
        PackAction::Show { name, format } => {
            let Some(entry) = packs::named(name) else {
                eprintln!(
                    "error: this build has no pack `{name}`: `arkgate pack list` prints what it has"
                );
                return Err(Failed(EXIT_INVALID));
            };
            let pack = &entry.pack;
            if let Some(format) = format {
                let format = Format::from_extension(format).map_err(|_| Failed(EXIT_USAGE))?;
                let text = formats::serialize_pack(format, pack).map_err(|error| {
                    eprintln!("error: {error}");
                    Failed(EXIT_INVALID)
                })?;
                print!("{text}");
                return Ok(());
            }
            println!("{} {} ({})", pack.pack, pack.version, entry.folder);
            println!("{}", pack.title);
            println!("{}", pack.description);
            println!("by {}, {}", pack.author, pack.license);
            for rule in &pack.rules {
                let mode = if is_shadow(rule.mode) {
                    "records"
                } else {
                    "acts"
                };
                println!();
                println!("{}.{}  {mode}  {}", pack.pack, rule.id, rule.action.reason);
                println!("    {}", rule.about);
                if !rule.tags.is_empty() {
                    println!("    tags: {}", rule.tags.join(", "));
                }
            }
            Ok(())
        }
        PackAction::Check { files } => {
            let mut failed = false;
            for file in files {
                failed |= pack_check(file).is_err();
            }
            if failed {
                Err(Failed(EXIT_INVALID))
            } else {
                Ok(())
            }
        }
    }
}

fn is_shadow(mode: arkgate_config::model::Mode) -> bool {
    mode == arkgate_config::model::Mode::Shadow
}

fn print_json(value: &serde_json::Value) -> Result<(), Failed> {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(error) => {
            eprintln!("error: {error}");
            Err(Failed(EXIT_INVALID))
        }
    }
}

/// Checks one pack file as the build checks the packs it carries, and the
/// name of the file and the names that this build has already.
fn pack_check(file: &Path) -> Result<(), Failed> {
    use arkgate_policy::packs;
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
    let pack = formats::parse_pack(format, &input).map_err(|error| {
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
    let mut found = packs::check(&pack);
    if file.file_stem().and_then(|stem| stem.to_str()) != Some(pack.pack.as_str()) {
        found.push(arkgate_policy::Diagnostic {
            location: "pack".into(),
            message: format!(
                "a pack has the name of its file: name the file {}.{extension}",
                pack.pack
            ),
        });
    }
    // A build cannot tell a new version of its own pack from another pack
    // with the same name, so it says what it has and leaves the rest to
    // the person who sends the file.
    if let Some(other) = packs::named(&pack.pack).filter(|entry| entry.pack != pack) {
        eprintln!(
            "note: {}: this build has a pack `{}` in the folder {}, version {}. The file replaces it. A new pack needs a name of its own.",
            file.display(),
            pack.pack,
            other.folder,
            other.pack.version
        );
    }
    if found.is_empty() {
        println!(
            "ok: {} ({} {}, {} rule(s), {} test(s))",
            file.display(),
            pack.pack,
            pack.version,
            pack.rules.len(),
            pack.tests.len()
        );
        return Ok(());
    }
    for one in &found {
        if one.location.is_empty() {
            eprintln!("error: {}: {}", file.display(), one.message);
        } else {
            eprintln!(
                "error: {}: {}: {}",
                file.display(),
                one.location,
                one.message
            );
        }
    }
    eprintln!("{}: {} problem(s)", file.display(), found.len());
    Err(Failed(EXIT_INVALID))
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
