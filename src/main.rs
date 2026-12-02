//! dawgkey: local secrets broker for agent workloads.

use std::process::ExitCode;

use dawgkey::cli;

const USAGE: &str = "dawgkey: local secrets broker for agent workloads

SET UP (once per device)
  dawgkey init --device NAME            first device: makes its keys, signer and the store
  dawgkey init --join --device NAME     another device: makes its keys and prints the add command
  dawgkey device ls|add NAME --me R [--agents R] [--signer PUB] [--phone]|rm NAME
  dawgkey slot ls | add NAME | rm NAME
      Further unlocks of your own secrets on this device: a recovery code, or the secret another
      passkey makes. Adding one takes an existing unlock and DAWGKEY_NEW_PASSPHRASE (or a prompt).
  dawgkey unlock --device | lock --device | unlock --status
      Store (or forget) the agents passphrase for this device's own jobs: DPAPI on Windows,
      the login Keychain on macOS. The owner passphrase is entered separately.
  dawgkey sync                          commit, pull and push the store (requires a configured Git remote for network sync)

KEYS
  dawgkey add NAME [--label L] [--kind password|api_key|token|money|note] [--tier agents|me]
                   [--account A] [--url U] [--tag T]... [--grant KIND:ID]... [--stdin | --file PATH]
                   [--replace] [--request ID]
      Stores a value (typed hidden, or from stdin or a file). Kind password defaults to the me tier.
  dawgkey add NAME ... --stage          the same, but only encrypts into staging and prints the
                                        exact text to sign (JSON: rev, cipher, canonical)
  dawgkey add NAME --commit --signed-by ID --signature B64 --rev N [--request ID]
                                        writes the staged value with that signature (the phone flow)
  dawgkey get NAME [--raw]              shows a value (requires an owner unlock for either tier)
  dawgkey ls [--json] [--kind K] [--tier T]
  dawgkey show NAME [--json]            metadata, grants, signature and the last audit rows
  dawgkey rm NAME

POLICY (sign with an owner unlock or an enrolled external signer)
  dawgkey grant NAME KIND:ID [--note N] [--off]     KIND: scope, agent, model, team
  dawgkey revoke NAME KIND:ID
  dawgkey enable NAME | disable NAME
  dawgkey canon NAME [--grant ..] [--revoke ..] [--enable|--disable] [--rev N] [--json]
      The exact text a remote signer signs for a change to an existing key; apply with
      --signed-by ID --signature B64 --rev N. The policy names the ciphertext by its hash.
  dawgkey verify                        checks the roster and every policy signature and revision
  dawgkey trust NAME | trust --roster   the owner accepts, with their passphrase, a record put back from an
                                        older copy or a roster signed by a signer this device had not seen

AGENTS
  dawgkey use NAME --as agent:ID [--scope S]... [--model M]... [--txn ID] [--env VAR] [--to-file]
              -- COMMAND [ARGS]
      Checks the policy, decrypts, runs COMMAND with the value in $DAWGKEY_<NAME> (or VAR, or a
      temporary file in VAR_FILE), then writes an audit row. Exit 3 when refused.
  dawgkey check NAME --as agent:ID [--scope S]... [--txn ID] [--json]
  dawgkey request NAME --label L [--kind K] --for agent:ID [--grant KIND:ID]... --why TEXT
      Records a local request for the owner without a secret value.
  dawgkey requests [--json] | enter ID | decline ID

  dawgkey status [--json] | audit [--tail N] [--name NAME] [--json] | version

Money keys require Treasury membership and a transaction reference (--txn).
A me-tier key is unavailable through use. get requires an owner unlock for both tiers.
--as is a caller-supplied claim recorded in the audit. DAWGKEY_HOME overrides the store root
(default ~/.dawg/keys). Run dawgkey api for the versioned JSON stdin/stdout interface.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or(&[]);
    let command = args.first().map(String::as_str);
    if command == Some("api") {
        return if dawgkey::api::run(rest).is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let needs_lock = matches!(
        command,
        Some(
            "init"
                | "device"
                | "devices"
                | "add"
                | "set"
                | "put"
                | "get"
                | "ls"
                | "list"
                | "show"
                | "rm"
                | "remove"
                | "grant"
                | "revoke"
                | "enable"
                | "disable"
                | "canon"
                | "check"
                | "request"
                | "requests"
                | "enter"
                | "decline"
                | "trust"
                | "slot"
                | "slots"
                | "unlock"
                | "lock"
                | "status"
                | "verify"
                | "sync"
        )
    );
    let _lock = if needs_lock {
        match dawgkey::store::lock() {
            Ok(lock) => Some(lock),
            Err(e) => {
                eprintln!("dawgkey: could not lock the store: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let result: cli::Res = match command {
        Some("init") => cli::init(rest),
        Some("device" | "devices") => cli::device(rest),
        Some("add" | "set" | "put") => cli::add(rest),
        Some("get") => cli::get(rest),
        Some("ls" | "list") => cli::ls(rest),
        Some("show") => cli::show(rest),
        Some("rm" | "remove") => cli::rm(rest),
        Some("grant") => cli::grant(rest),
        Some("revoke") => cli::revoke(rest),
        Some("enable") => cli::enable(rest, true),
        Some("disable") => cli::enable(rest, false),
        Some("canon") => cli::canon(rest),
        Some("use" | "run") => cli::use_(rest),
        Some("check") => cli::check(rest),
        Some("request") => cli::request(rest),
        Some("requests") => cli::requests(rest),
        Some("enter") => cli::enter(rest),
        Some("decline") => cli::decline(rest),
        Some("trust") => cli::trust(rest),
        Some("slot" | "slots") => cli::slot(rest),
        Some("unlock") => cli::unlock(rest, false),
        Some("lock") => cli::unlock(rest, true),
        Some("status") => cli::status(rest),
        Some("audit") => cli::audit(rest),
        Some("verify") => cli::verify(),
        Some("sync") => cli::sync(),
        Some("version" | "--version" | "-V") => {
            println!("dawgkey {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("help" | "--help" | "-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(cli::Fail {
            code: 2,
            msg: format!("unknown command {other:?}\n\n{USAGE}"),
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            if !f.msg.is_empty() {
                eprintln!("dawgkey: {}", f.msg);
            }
            ExitCode::from(f.code)
        }
    }
}
