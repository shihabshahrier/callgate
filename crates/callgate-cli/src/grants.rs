//! `callgate grants list` and `callgate grants revoke <ID>` (APP-004,
//! ruling 5 on #216; cli.md, "callgate grants"): the scoped grants live in
//! the config's journal store, and revoking one through the store, so a
//! revoked grant matches no later call on any replica. The revocation is
//! journaled with its revoker. Constraint values are untrusted text,
//! escaped.

use std::path::PathBuf;
use std::process::ExitCode;

use callgate::config;
use callgate::grants::{self, GrantsError, RevokeSeal};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};

use crate::{Output, codes as code, escape};

const GRANTS_HELP: &str = "\
A grant allows one tool, where its arguments equal the constraints an approver
kept, for one run or one conversation, until it expires; it answers only the
rules whose ask it was given for. Grants are made only by a person answering an
approval request with one. They live in the config's [journal] store (the config
is found as for every command: --config FILE, $CALLGATE_CONFIG, ./callgate.toml,
then the user config directory). A revoked grant matches no later call, on any
callgate serve on the store.

Exit status:
  0  done
  1  no journal, the store cannot be read, the config is not valid, or
     (revoke) no live grant has the id
  2  usage error";

/// `callgate grants`'s command line.
pub(crate) fn command() -> Command {
    Command::new("grants")
        .about("List and revoke the scoped grants approvers gave")
        .subcommand_required(true)
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("The config file whose journal store holds the grants [default: see below]"),
        )
        .after_help(GRANTS_HELP)
        .subcommand(
            Command::new("list")
                .about("List the grants live now: neither revoked nor expired")
                .after_help(GRANTS_HELP),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke a grant, so it matches no later call")
                .after_help(GRANTS_HELP)
                .arg(
                    Arg::new("id")
                        .value_name("ID")
                        .required(true)
                        .help("The grant's id, as `grants list` shows it"),
                ),
        )
}

/// Why `grants` failed.
struct Failure {
    code: &'static str,
    message: String,
}

impl From<GrantsError> for Failure {
    fn from(error: GrantsError) -> Self {
        let code = match error.code {
            "journal_missing" => code::JOURNAL_MISSING,
            "unknown_grant" => code::UNKNOWN_GRANT,
            _ => code::IO_ERROR,
        };
        Failure {
            code,
            message: error.message,
        }
    }
}

/// `callgate grants list|revoke`.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let (name, sub) = args.subcommand().expect("clap requires a subcommand");
    let what = format!("callgate grants {name}");
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                &what,
                &Failure {
                    code: code::IO_ERROR,
                    message: format!("cannot start a runtime: {error}"),
                },
                output,
            );
        }
    };
    let result = runtime.block_on(async {
        let loaded = load(args, output)?;
        match name {
            "list" => {
                let listing = grants::list(&loaded).await?;
                print_list(&listing, output);
                Ok(())
            }
            _ => {
                let id = sub.get_one::<String>("id").expect("clap requires ID");
                let revoked = grants::revoke(&loaded, id).await?;
                let (seal, note) = match revoked.seal {
                    RevokeSeal::Sealed => ("sealed", None),
                    RevokeSeal::Forged => (
                        "forged",
                        Some(
                            "its row fails its seal (a writer to the store made or changed it, \
                             or it was sealed under a key no longer in the approval key ring), \
                             so it was revoked in the store's index and not sealed again; it \
                             grants nothing",
                        ),
                    ),
                    RevokeSeal::Unsealed => (
                        "unsealed",
                        Some(
                            "revoked; not sealed, so a writer to the store could undo it: run \
                             it again with the key ring",
                        ),
                    ),
                };
                if output.json {
                    outln!(
                        "{}",
                        escape::json(
                            &json!({"revoked": grants::view(&revoked.grant), "seal": seal})
                                .to_string()
                        )
                    );
                } else if !output.quiet {
                    outln!("revoked {}", escape::line(&revoked.grant.grant_id));
                }
                // A warning about what was not done: said under `--quiet`
                // too (the re-check of #289 at `ca1ab657`).
                if let Some(note) = note {
                    errln!("callgate grants revoke: {note}");
                }
                Ok(())
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => fail(&what, &failure, output),
    }
}

fn print_list(listing: &grants::Listing, output: Output) {
    let live = &listing.live;
    if output.json {
        let listed: Vec<Value> = live.iter().map(grants::view).collect();
        outln!(
            "{}",
            escape::json(
                &json!({
                    "grants": listed,
                    "invalid": listing.invalid,
                    "seals_checked": listing.checked,
                })
                .to_string()
            )
        );
        return;
    }
    if output.quiet {
        return;
    }
    if !listing.checked {
        errln!(
            "callgate grants list: the approval key ring cannot be read, so the seals were not \
             checked: a row a writer to the store made may be listed"
        );
    }
    for id in &listing.invalid {
        outln!(
            "{}  fails its seal (a writer to the store made or changed it, or it was sealed \
             under a key no longer in the approval key ring): grants nothing",
            escape::line(id)
        );
    }
    if live.is_empty() {
        outln!("no live grants");
        return;
    }
    for grant in live {
        let constraints = if grant.constraints.is_empty() {
            "any arguments".to_owned()
        } else {
            grant
                .constraints
                .iter()
                .map(|(key, value)| {
                    format!(
                        "{}=={}",
                        escape::line(key),
                        escape::line(&value.to_string())
                    )
                })
                .collect::<Vec<_>>()
                .join(" and ")
        };
        let until = grant
            .expires_at_ms
            .and_then(callgate::runs::rfc3339)
            .unwrap_or_else(|| "the run's end".to_owned());
        outln!(
            "{}  allow {} where {constraints}  for this {} until {until}  answering {}",
            escape::line(&grant.grant_id),
            escape::line(&grant.tool),
            escape::line(&grant.scope),
            escape::line(&grant.rules.join(", ")),
        );
    }
}

/// The discovered config, loaded.
fn load(args: &ArgMatches, output: Output) -> Result<config::Loaded, Failure> {
    let flag = args.get_one::<PathBuf>("config").map(PathBuf::as_path);
    let path = match config::discover(flag) {
        Ok((path, _)) => path,
        Err(looked) => {
            let looked: Vec<String> = looked.iter().map(|p| p.display().to_string()).collect();
            return Err(Failure {
                code: code::IO_ERROR,
                message: format!(
                    "no config found (looked for {}); pass --config <FILE>, or set \
                     CALLGATE_CONFIG",
                    looked.join(" and ")
                ),
            });
        }
    };
    let name = path.display().to_string();
    let bytes = config::read_config(&path).map_err(|error| Failure {
        code: code::IO_ERROR,
        message: format!("cannot read {name}: {error}"),
    })?;
    config::load(&path, &bytes).map_err(|diagnostics| {
        err!("{}", crate::render_all(&name, &diagnostics, output));
        Failure {
            code: code::CONFIG_INVALID,
            message: format!("{name} is not a valid config; `callgate check {name}` says why"),
        }
    })
}

/// Prints `failure` on stderr, and with `--json` as the one document.
fn fail(what: &str, failure: &Failure, output: Output) -> ExitCode {
    errln!(
        "{what}: {}: {}: {}",
        output.label("error"),
        failure.code,
        escape::line(&failure.message)
    );
    if output.json {
        let document = json!({"error": {"code": failure.code, "message": failure.message}});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::FAILURE
}
