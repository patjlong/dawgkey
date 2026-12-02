//! Versioned, one-request JSON transport for the local machine API.

mod keys;
mod setup;
mod sync;

use std::io::{self, Read, Write};

use age::secrecy::SecretString;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::model::{check_id, check_name, name_suggestion, valid_device_name, Audit};
use crate::unlock::{self, Session, Which};
use crate::{cli, crypto, paths, policy, store};

type Args = Map<String, Value>;
type Reply = Result<Outcome, ApiError>;
const LIMIT: u64 = 1024 * 1024;
const OPS: &[&str] = &[
    "meta.version",
    "setup.status",
    "setup.validate_name",
    "setup.init",
    "setup.join",
    "device.list",
    "device.add",
    "device.remove",
    "device.unlock",
    "device.lock",
    "keys.list",
    "keys.show",
    "keys.add",
    "keys.grant",
    "keys.revoke",
    "keys.enable",
    "keys.disable",
    "keys.remove",
    "keys.reveal",
    "keys.preview",
    "audit.list",
    "requests.list",
    "requests.enter",
    "requests.decline",
    "store.verify",
    "store.sync",
    "store.set_remote",
    "store.trust",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    v: u64,
    op: String,
    #[serde(default)]
    args: Args,
    #[serde(default)]
    secrets: Secrets,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Secrets {
    me: Option<String>,
    agents: Option<String>,
    new: Option<String>,
    value: Option<String>,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.me.zeroize();
        self.agents.zeroize();
        self.new.zeroize();
        self.value.zeroize();
    }
}

impl Secrets {
    fn me(&mut self) -> Result<SecretString, ApiError> {
        passphrase(&mut self.me, "me")
    }

    fn agents(&mut self) -> Result<SecretString, ApiError> {
        passphrase(&mut self.agents, "agents")
    }

    fn owner_session(&mut self) -> Result<Session, ApiError> {
        Ok(Session::machine(Some(self.me()?), None))
    }

    fn value(&mut self) -> Result<Zeroizing<String>, ApiError> {
        let value = Zeroizing::new(self.value.take().unwrap_or_default());
        if value.trim().is_empty() {
            return Err(ApiError::input(
                "secrets.value",
                "Supply a nonempty key value.",
            ));
        }
        Ok(value)
    }
}

fn passphrase(slot: &mut Option<String>, which: &'static str) -> Result<SecretString, ApiError> {
    slot.take()
        .filter(|p| !p.is_empty())
        .map(SecretString::from)
        .ok_or_else(|| {
            let mut error = ApiError::new(
                "needs_passphrase",
                "A passphrase is required.",
                "Include the requested passphrase in secrets on stdin.",
            );
            error.which = Some(which);
            error
        })
}

#[derive(Serialize)]
struct ApiError {
    code: &'static str,
    message: &'static str,
    hint: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    which: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggestion: Option<String>,
    #[serde(skip)]
    data: Option<Box<Value>>,
}

impl ApiError {
    fn new(code: &'static str, message: &'static str, hint: &'static str) -> Self {
        Self {
            code,
            message,
            hint,
            field: None,
            which: None,
            suggestion: None,
            data: None,
        }
    }

    fn input(field: &'static str, message: &'static str) -> Self {
        let mut error = Self::new(
            "invalid_input",
            message,
            "Correct the indicated field and retry.",
        );
        error.field = Some(field);
        error
    }

    fn internal<T>(_: T) -> Self {
        Self::new(
            "internal",
            "The store operation failed.",
            "Check store permissions and try store.verify.",
        )
    }

    fn conflict(message: &'static str) -> Self {
        Self::new(
            "conflict",
            message,
            "Refresh store status and resolve the conflict before retrying.",
        )
    }

    fn denied(message: &'static str) -> Self {
        Self::new(
            "policy_denied",
            message,
            "Verify the store and review the signed policy.",
        )
    }

    fn not_found(message: &'static str) -> Self {
        Self::new(
            "not_found",
            message,
            "Refresh the list and check the identifier.",
        )
    }

    fn partial() -> Self {
        let mut error = Self::new(
            "partial_write",
            "An operation stopped during publication.",
            "Check store state before retrying.",
        );
        error.data = Some(Box::new(json!({ "recovery": [
            "Keep a copy of the current store and any setup staging directory.",
            "Run setup.status and store.verify before retrying.",
            "Compare the affected files with a known-good store copy if verification fails."
        ] })));
        error
    }

    fn credential(why: &str, field: &'static str) -> Self {
        if why == "wrong passphrase" {
            let mut error = Self::new(
                "bad_passphrase",
                "The supplied passphrase did not unlock the device.",
                "Retry with the passphrase for the selected tier.",
            );
            error.field = Some(field);
            error
        } else {
            Self::denied("The credential or signing authority could not be verified.")
        }
    }

    fn device_change(f: cli::Fail) -> Self {
        if f.msg.starts_with("partial_write:") {
            Self::partial()
        } else if f.msg.starts_with("no device or signer") {
            Self::not_found("No device or signer has that name.")
        } else if f.msg.contains("is already in the roster") {
            Self::conflict("That name is already enrolled.")
        } else {
            Self::credential(&f.msg, "secrets.me")
        }
    }

    fn vault() -> Self {
        Self::new(
            "vault_unavailable",
            "The operating system credential vault could not complete the request.",
            "Check access to the login Keychain or Windows DPAPI and retry.",
        )
    }
}

struct Outcome {
    data: Value,
    warnings: Vec<&'static str>,
}

impl Outcome {
    fn new(data: Value) -> Self {
        Self {
            data,
            warnings: Vec::new(),
        }
    }

    fn audit(&mut self, action: &str, name: &str, detail: &str) {
        let row = Audit {
            action: action.into(),
            name: name.into(),
            why: detail.into(),
            ok: true,
            ..Default::default()
        };
        if store::append_audit(row).is_err() {
            self.warnings
                .push("The local audit row could not be written.");
        }
    }
}

/// Serialize once and report an unsuccessful exit only if stdout cannot be written.
pub fn run(rest: &[String]) -> io::Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    let (op, result) = if !rest.is_empty() {
        (
            None,
            Err(ApiError::input(
                "argv",
                "The api command takes its request on stdin.",
            )),
        )
    } else if io::stdin()
        .lock()
        .take(LIMIT + 1)
        .read_to_end(&mut raw)
        .is_err()
    {
        (
            None,
            Err(ApiError::input("stdin", "The request could not be read.")),
        )
    } else if raw.len() as u64 > LIMIT {
        (
            None,
            Err(ApiError::input(
                "stdin",
                "The request exceeds the 1 MiB limit.",
            )),
        )
    } else {
        match serde_json::from_slice::<Request>(&raw) {
            Ok(request) => {
                raw.zeroize();
                let op = OPS.iter().copied().find(|&op| op == request.op);
                let result = if request.v != 1 {
                    Err(ApiError::input("v", "Use API version 1."))
                } else if let Some(op) = op {
                    dispatch(op, request.args, request.secrets)
                } else {
                    Err(ApiError::new(
                        "unsupported_op",
                        "The operation is unsupported.",
                        "Use a v1 operation.",
                    ))
                };
                (op, result)
            }
            Err(_) => (
                None,
                Err(ApiError::input(
                    "request",
                    "Supply one JSON request with v, op, args and optional secrets.",
                )),
            ),
        }
    };
    let mut response = match result {
        Ok(outcome) => {
            json!({ "v": 1, "op": op, "ok": true, "data": outcome.data, "warnings": outcome.warnings })
        }
        Err(err) => {
            let mut value = json!({ "v": 1, "op": op, "ok": false, "error": err });
            if let Some(data) = err.data {
                value["data"] = *data;
            }
            value
        }
    };
    let mut stdout = io::stdout().lock();
    let result = serde_json::to_writer(&mut stdout, &response)
        .map_err(io::Error::other)
        .and_then(|_| stdout.write_all(b"\n"))
        .and_then(|_| stdout.flush());
    if let Some(Value::String(value)) = response.pointer_mut("/data/value") {
        value.zeroize();
    }
    if let Some(Value::String(account)) = response.pointer_mut("/data/account") {
        account.zeroize();
    }
    result
}

fn args_as<T: DeserializeOwned>(args: Args) -> Result<T, ApiError> {
    serde_json::from_value(Value::Object(args)).map_err(|_| {
        ApiError::input(
            "args",
            "An argument is missing, unexpected, or has the wrong type.",
        )
    })
}

fn no_args(args: Args) -> Result<(), ApiError> {
    if !args.is_empty() {
        return Err(ApiError::input(
            "args",
            "This operation accepts no arguments.",
        ));
    }
    Ok(())
}

fn take_arg<T: DeserializeOwned>(
    args: &mut Args,
    key: &str,
    field: &'static str,
) -> Result<T, ApiError> {
    serde_json::from_value(args.remove(key).unwrap_or(Value::Null))
        .map_err(|_| ApiError::input(field, "Supply a valid argument in this field."))
}

fn require_setup() -> Result<(), ApiError> {
    if !store::is_set_up() {
        return Err(ApiError::new(
            "not_setup",
            "This device has no local setup.",
            "Run setup.init or setup.join first.",
        ));
    }
    Ok(())
}

fn validate_name(name: &str, device: bool, field: &'static str) -> Result<(), ApiError> {
    let valid = if device {
        valid_device_name(name)
    } else {
        check_name(name).is_ok()
    };
    if !valid {
        let mut error = ApiError::input(
            field,
            if device {
                "Use 1 to 32 lowercase ASCII letters, digits or hyphens for a device name."
            } else {
                "Start with a lowercase ASCII letter or digit. Use up to 64 lowercase letters, digits or . _ / -, with no .., // or trailing slash."
            },
        );
        error.suggestion = name_suggestion(name, device);
        return Err(error);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceName {
    device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateName {
    kind: String,
    name: String,
}

fn dispatch(op: &str, args: Args, mut secrets: Secrets) -> Reply {
    match op {
        "meta.version" => {
            no_args(args)?;
            return Ok(Outcome::new(json!({
                "version": env!("CARGO_PKG_VERSION"), "api_versions": [1],
                "platform": std::env::consts::OS, "store_root": paths::root(),
            })));
        }
        "setup.validate_name" => {
            let args: ValidateName = args_as(args)?;
            let device = match args.kind.as_str() {
                "device" => true,
                "key" => false,
                _ => return Err(ApiError::input("args.kind", "Use device or key.")),
            };
            validate_name(&args.name, device, "args.name")?;
            return Ok(Outcome::new(json!({ "valid": true })));
        }
        "setup.init" | "setup.join" => {
            let args: DeviceName = args_as(args)?;
            validate_name(&args.device, true, "args.device")?;
            let me = secrets.me()?;
            let agents = secrets.agents()?;
            use age::secrecy::ExposeSecret;
            for (field, pass) in [("secrets.me", &me), ("secrets.agents", &agents)] {
                if pass.expose_secret().chars().count() < 8 {
                    return Err(ApiError::input(
                        field,
                        "Choose a passphrase of at least eight characters.",
                    ));
                }
            }
            if me.expose_secret() == agents.expose_secret() {
                return Err(ApiError::input(
                    "secrets.agents",
                    "Choose two different passphrases.",
                ));
            }
            let _lock = store::lock().map_err(ApiError::internal)?;
            return setup::run(&args.device, &me, &agents, op == "setup.join");
        }
        _ => {}
    }

    let _lock = store::lock().map_err(ApiError::internal)?;
    match op {
        "setup.status" => status(args),
        "device.list" => list_devices(args),
        "device.add" => add_device(args, secrets),
        "device.remove" => remove_device(args, secrets),
        "device.unlock" => device_unlock(args, secrets),
        "device.lock" => device_lock(args),
        "keys.list" => keys::list(args),
        "keys.show" => keys::show(args),
        "keys.add" => keys::add(args, secrets, None),
        "keys.reveal" => keys::reveal(args, secrets),
        "keys.grant" | "keys.revoke" | "keys.enable" | "keys.disable" | "keys.remove" => {
            keys::change(op, args, secrets)
        }
        "keys.preview" => keys::preview(args),
        "audit.list" => audit(args),
        "requests.list" => requests(args),
        "requests.enter" => enter(args, secrets),
        "requests.decline" => decline(args, secrets),
        "store.verify" => keys::verify(args),
        "store.sync" => {
            no_args(args)?;
            sync::run()
        }
        "store.set_remote" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Remote {
                url: String,
            }
            let remote: Remote = args_as(args)?;
            require_setup()?;
            let mut session = secrets.owner_session()?;
            unlock::signer_secret(&mut session)
                .map_err(|e| ApiError::credential(&e, "secrets.me"))?;
            sync::set_remote(&remote.url)
        }
        "store.trust" => trust(args, secrets),
        _ => Err(ApiError::internal(())),
    }
}

fn status(args: Args) -> Reply {
    no_args(args)?;
    let set_up = store::is_set_up();
    let unlocked = set_up && unlock::device_unlock_present();
    let roster_ok = paths::roster_file().is_file() && policy::live_signers().is_ok();
    let mut problems = Vec::new();
    if !set_up {
        problems.push(json!({ "code": "not_setup", "hint": "Run setup.init or setup.join." }));
    } else if !roster_ok {
        problems.push(json!({ "code": "policy_denied", "hint": "Check store.verify and the enrollment on another device." }));
    }
    let keys = if paths::store().exists() {
        match store::entries_strict() {
            Ok(entries) => Some(entries.len()),
            Err(_) => {
                problems.push(json!({ "code": "internal", "hint": "Check the permissions and contents of the store index." }));
                None
            }
        }
    } else {
        Some(0)
    };
    let requests = store::requests().map_err(ApiError::internal)?;
    Ok(Outcome::new(json!({
        "device": store::device_name(), "set_up": set_up, "locked": !unlocked, "device_unlock": unlocked,
        "roster_ok": roster_ok, "remote_url": sync::remote_url(), "last_sync": store::last_sync(),
        "keys_count": keys, "open_requests": requests.iter().filter(|r| r.status == "open").count(), "problems": problems,
    })))
}

fn list_devices(args: Args) -> Reply {
    no_args(args)?;
    let devices = store::devices().map_err(ApiError::internal)?;
    let signers = store::signers().map_err(ApiError::internal)?;
    let signers: Vec<_> = signers.iter().map(|s| json!({
        "id": s.id, "name": s.name, "kind": s.kind, "enabled": s.enabled,
        "pub_key": s.pub_key, "fingerprint": crypto::fingerprint(&s.pub_key), "added_at": s.added_at,
    })).collect();
    Ok(Outcome::new(json!({
        "this": store::device_name(), "devices": devices, "signers": signers,
        "roster_ok": policy::live_signers().is_ok(),
    })))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AddDevice {
    name: String,
    me: String,
    agents: String,
    signer: String,
    phone: bool,
}

fn add_device(args: Args, mut secrets: Secrets) -> Reply {
    let args: AddDevice = args_as(args)?;
    validate_name(&args.name, true, "args.name")?;
    if args.me.is_empty() && args.signer.is_empty() {
        return Err(ApiError::input(
            "args",
            "Supply a me recipient or a signing public key.",
        ));
    }
    for (field, recipient) in [("args.me", &args.me), ("args.agents", &args.agents)] {
        if !recipient.is_empty() && crypto::parse_recipient(recipient).is_err() {
            return Err(ApiError::input(
                field,
                "Supply an age X25519 public recipient.",
            ));
        }
    }
    if !args.signer.is_empty()
        && !crypto::unb64(&args.signer).is_ok_and(|bytes| {
            bytes.len() == 65 && p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).is_ok()
        })
    {
        return Err(ApiError::input(
            "args.signer",
            "Supply a base64-encoded uncompressed P-256 public point.",
        ));
    }
    require_setup()?;
    let mut session = secrets.owner_session()?;
    let count = cli::add_device(
        &args.name,
        args.me.trim().into(),
        args.agents.trim().into(),
        args.signer.trim().into(),
        args.phone,
        &mut session,
    )
    .map_err(ApiError::device_change)?;
    let mut reply = Outcome::new(json!({ "name": args.name, "keys_reencrypted": count }));
    reply.audit("device-add", &args.name, "");
    Ok(reply)
}

fn remove_device(args: Args, mut secrets: Secrets) -> Reply {
    let args: Name = args_as(args)?;
    validate_name(&args.name, true, "args.name")?;
    require_setup()?;
    let mut session = secrets.owner_session()?;
    let count = cli::remove_device(&args.name, &mut session).map_err(ApiError::device_change)?;
    let mut reply = Outcome::new(json!({ "name": args.name, "keys_reencrypted": count }));
    reply.audit("device-rm", &args.name, "");
    Ok(reply)
}

fn device_unlock(args: Args, mut secrets: Secrets) -> Reply {
    no_args(args)?;
    require_setup()?;
    let pass = secrets.agents()?;
    let mut session = Session::machine(None, Some(crypto::copy_secret(&pass)));
    unlock::identity(&mut session, Which::Agents, false)
        .map_err(|e| ApiError::credential(&e, "secrets.agents"))?;
    unlock::device_unlock_set(&pass).map_err(|_| ApiError::vault())?;
    let mut reply = Outcome::new(json!({ "locked": false }));
    reply.audit("unlock-device", "", "");
    Ok(reply)
}

fn device_lock(args: Args) -> Reply {
    no_args(args)?;
    require_setup()?;
    unlock::device_unlock_clear().map_err(|_| ApiError::vault())?;
    let mut reply = Outcome::new(json!({ "locked": true }));
    reply.audit("lock-device", "", "");
    Ok(reply)
}

fn audit_json(rows: Vec<Audit>) -> Vec<Value> {
    rows.into_iter()
        .map(|a| {
            json!({
                "time": a.at, "device": a.device, "action": a.action,
                "key": a.name, "ok": a.ok, "principal": a.principal, "detail": a.why,
            })
        })
        .collect()
}

fn audit(args: Args) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Filter {
        name: Option<String>,
        tail: Option<usize>,
    }
    let filter: Filter = args_as(args)?;
    if let Some(name) = &filter.name {
        validate_name(name, false, "args.name")?;
    }
    Ok(Outcome::new(json!({
        "rows": audit_json(store::audit_rows(filter.name.as_deref(), filter.tail.unwrap_or(50))),
    })))
}

fn requests(args: Args) -> Reply {
    no_args(args)?;
    let mut recent_closed = 0;
    let requests: Vec<_> = store::requests()
        .map_err(ApiError::internal)?
        .into_iter()
        .filter(|request| {
            if request.status == "open" {
                return true;
            }
            recent_closed += 1;
            recent_closed <= 50
        })
        .collect();
    Ok(Outcome::new(json!({ "requests": requests })))
}

fn open_request(id: &str) -> Result<crate::model::Request, ApiError> {
    check_id(id).map_err(|_| ApiError::input("args.id", "Supply a valid request ID."))?;
    let request = store::request(id).map_err(|e| {
        if e.starts_with("no request ") {
            ApiError::not_found("No request has that ID.")
        } else {
            ApiError::internal(e)
        }
    })?;
    if request.status != "open" {
        return Err(ApiError::conflict("The request is already closed."));
    }
    Ok(request)
}

fn enter(mut args: Args, secrets: Secrets) -> Reply {
    let id: String = take_arg(&mut args, "id", "args.id")?;
    keys::add(args, secrets, Some(&id))
}

fn decline(mut args: Args, mut secrets: Secrets) -> Reply {
    let id: String = take_arg(&mut args, "id", "args.id")?;
    no_args(args)?;
    require_setup()?;
    open_request(&id)?;
    let mut session = secrets.owner_session()?;
    let r = cli::decline_request(&id, &mut session)
        .map_err(|f| ApiError::credential(&f.msg, "secrets.me"))?;
    let mut reply = Outcome::new(json!({ "id": r.id, "status": r.status }));
    reply.audit("decline", &r.name, &r.id);
    Ok(reply)
}

fn trust(args: Args, mut secrets: Secrets) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Target {
        name: Option<String>,
        roster: Option<bool>,
    }
    let target: Target = args_as(args)?;
    require_setup()?;
    let mut session = secrets.owner_session()?;
    let secret =
        unlock::signer_secret(&mut session).map_err(|e| ApiError::credential(&e, "secrets.me"))?;
    match (target.name, target.roster) {
        (None, Some(true)) => {
            let (_, _, r) = cli::trust_roster(&secret)
                .map_err(|_| ApiError::denied("The roster cannot be trusted."))?;
            let mut reply =
                Outcome::new(json!({ "roster": true, "rev": r.rev, "signed_by": r.signed_by }));
            reply.audit("trust-roster", "", "");
            Ok(reply)
        }
        (Some(name), None) => {
            let entry = keys::entry(&name)?;
            let signers = policy::live_signers()
                .map_err(|_| ApiError::denied("The roster could not be verified."))?;
            policy::verify_entry(&entry, &signers)
                .and_then(|_| policy::verify_cipher(&entry))
                .map_err(|_| {
                    ApiError::denied("The signature or ciphertext could not be verified.")
                })?;
            if entry.rev <= policy::deletion_rev(&name).map_err(ApiError::internal)? {
                return Err(ApiError::denied(
                    "A signed deletion is newer than this key.",
                ));
            }
            store::reset_rev(&name, entry.rev).map_err(ApiError::internal)?;
            let mut reply = Outcome::new(json!({ "name": name, "rev": entry.rev }));
            reply.audit("trust", &name, "");
            Ok(reply)
        }
        _ => Err(ApiError::input(
            "args",
            "Supply either name or roster: true.",
        )),
    }
}
