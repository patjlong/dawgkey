use std::collections::HashMap;

use crate::model::{Entry, Grant, Request, Tombstone};

use super::*;

fn strict_entries() -> Result<Vec<Entry>, ApiError> {
    if !paths::store().exists() {
        return Ok(Vec::new());
    }
    store::entries_strict().map_err(ApiError::internal)
}

pub(super) fn entry(name: &str) -> Result<Entry, ApiError> {
    validate_name(name, false, "args.name")?;
    store::entry(name).map_err(|e| {
        if e.starts_with("no key named ") {
            ApiError::not_found("No key has that name.")
        } else {
            ApiError::internal(e)
        }
    })
}

fn verify_entry(e: &Entry, signers: &[crate::model::Signer]) -> Result<String, &'static str> {
    let signer = policy::verify_entry(e, signers)
        .map_err(|_| "The policy signature is invalid or its signer is unavailable.")?;
    policy::rollback_check(e).map_err(|_| {
        "This record is older than a known revision or its deletion could not be verified."
    })?;
    store::note_rev(&e.name, e.rev).map_err(|_| "The local revision could not be recorded.")?;
    policy::verify_cipher(e).map_err(|_| "The ciphertext does not match the signed policy.")?;
    Ok(signer.id.clone())
}

fn verify_live(e: &Entry) -> Result<(), ApiError> {
    let signers = policy::live_signers()
        .map_err(|_| ApiError::denied("The roster could not be verified."))?;
    verify_entry(e, &signers)
        .map(|_| ())
        .map_err(ApiError::denied)
}

pub(super) fn list(args: Args) -> Reply {
    no_args(args)?;
    let entries = strict_entries()?;
    let signers = policy::live_signers();
    let mut used = HashMap::new();
    for row in store::audit_rows(None, usize::MAX) {
        if row.action == "use" && row.ok {
            used.insert(row.name, row.at);
        }
    }
    let keys: Vec<_> = entries.iter().map(|e| {
        let signature_ok = signers.as_ref().is_ok_and(|signers| verify_entry(e, signers).is_ok());
        json!({
            "name": e.name, "label": e.label, "kind": e.kind, "tier": e.tier,
            "enabled": e.enabled, "rev": e.rev, "grants": e.grants, "signature_ok": signature_ok,
            "last_used": used.get(&e.name),
        })
    }).collect();
    Ok(Outcome::new(json!({ "keys": keys })))
}

pub(super) fn show(args: Args) -> Reply {
    let args: Name = args_as(args)?;
    let key = entry(&args.name)?;
    let verification = verify_live(&key);
    Ok(Outcome::new(json!({
        "key": key, "signature_ok": verification.is_ok(),
        "signature_problem": verification.err().map(|e| e.message),
        "canonical": key.canonical(), "audit": audit_json(store::audit_rows(Some(&key.name), 20)),
    })))
}

pub(super) fn reveal(args: Args, mut secrets: Secrets) -> Reply {
    let args: Name = args_as(args)?;
    require_setup()?;
    let key = entry(&args.name)?;
    verify_live(&key)?;
    let mut session = secrets.owner_session()?;
    let identity = unlock::identity(&mut session, Which::Me, false)
        .map_err(|e| ApiError::credential(&e, "secrets.me"))?;
    let (value, account) = cli::open_payload(&identity, &key.name).map_err(ApiError::internal)?;
    Ok(Outcome::new(
        json!({ "value": value.as_str(), "account": account.as_str() }),
    ))
}

struct Addition {
    entry: Entry,
    account: Option<Zeroizing<String>>,
    replace: bool,
    request: Option<Request>,
}

fn plan_add(mut args: Args, request_id: Option<&str>) -> Result<Addition, ApiError> {
    let supplied_name: Option<String> = take_arg(&mut args, "name", "args.name")?;
    let account: Option<String> = take_arg(&mut args, "account", "args.account")?;
    let account = account.map(Zeroizing::new);
    if account
        .as_ref()
        .is_some_and(|a| a.len() > 200 || a.contains(['\r', '\n']))
    {
        return Err(ApiError::input(
            "args.account",
            "Use one line of at most 200 bytes.",
        ));
    }
    let replace: Option<bool> = take_arg(&mut args, "replace", "args.replace")?;
    let replace = replace.unwrap_or(false);
    let options: cli::AddOptions = args_as(args)?;
    if options
        .kind
        .as_deref()
        .is_some_and(|kind| !crate::model::KINDS.contains(&kind))
        || (options.kind.is_none() && request_id.is_none())
    {
        return Err(ApiError::input(
            "args.kind",
            "Choose password, api_key, token, money or note.",
        ));
    }
    if options
        .tier
        .as_deref()
        .is_some_and(|tier| !crate::model::TIERS.contains(&tier))
    {
        return Err(ApiError::input("args.tier", "Choose me or agents."));
    }
    for spec in &options.grants {
        parse_grant(spec, "args.grants")?;
    }
    let request = request_id.map(open_request).transpose()?;
    let name = match (supplied_name, request.as_ref()) {
        (Some(name), Some(r)) if name != r.name => {
            return Err(ApiError::input(
                "args.name",
                "Use the name from the request.",
            ))
        }
        (Some(name), _) => name,
        (None, Some(r)) => r.name.clone(),
        _ => return Err(ApiError::input("args.name", "Supply the key name.")),
    };
    validate_name(&name, false, "args.name")?;
    require_setup()?;
    let existing = if store::entry_exists(&name) {
        if !replace {
            return Err(ApiError::conflict(
                "The key already exists. Set replace to change its value.",
            ));
        }
        let key = entry(&name)?;
        verify_live(&key)?;
        Some(key)
    } else {
        None
    };
    let entry = cli::prepare_add(&name, options, existing.as_ref(), request.as_ref(), true)
        .map_err(|f| {
            if f.code == 3 {
                ApiError::denied("The grants are not permitted for this kind or tier of key.")
            } else {
                ApiError::input("args", "The key metadata or grants are invalid.")
            }
        })?;
    Ok(Addition {
        entry,
        account,
        replace: existing.is_some(),
        request,
    })
}

pub(super) fn add(args: Args, mut secrets: Secrets, request_id: Option<&str>) -> Reply {
    let Addition {
        mut entry,
        account,
        replace,
        request,
    } = plan_add(args, request_id)?;
    let mut session = secrets.owner_session()?;
    let value = secrets.value()?;
    let account = match account {
        Some(account) => account,
        None if replace => {
            let identity = unlock::identity(&mut session, Which::Me, false)
                .map_err(|e| ApiError::credential(&e, "secrets.me"))?;
            cli::open_payload(&identity, &entry.name)
                .map_err(ApiError::internal)?
                .1
        }
        None => Zeroizing::new(String::new()),
    };
    let (devices, _) = store::roster_checked()
        .map_err(|_| ApiError::denied("The roster could not be verified."))?;
    let (recipients, names) = cli::recipients_for(&entry.tier, &devices)
        .map_err(|_| ApiError::denied("No valid set of recipients is available for this tier."))?;
    let ct = cli::seal(&entry.name, &value, &account, &recipients).map_err(ApiError::internal)?;
    entry.devices = names;
    entry.cipher = crypto::sha256_hex(&ct);
    policy::sign_here(&mut entry, &mut session)
        .map_err(|e| ApiError::credential(&e, "secrets.me"))?;
    store::write_payload(&entry.name, &ct).map_err(ApiError::internal)?;
    save_entry(&entry)?;
    let mut reply = Outcome::new(json!({
        "name": entry.name, "rev": entry.rev, "signed_canonical": entry.canonical(),
    }));
    if let Some(mut request) = request {
        request.status = "entered".into();
        store::save_request(&request).map_err(|_| ApiError::partial())?;
        reply.data["id"] = json!(request.id);
        reply.data["status"] = json!(request.status);
    }
    reply.audit(if replace { "replace" } else { "add" }, &entry.name, "");
    Ok(reply)
}

fn save_entry(entry: &Entry) -> Result<(), ApiError> {
    store::save_entry(entry)
        .and_then(|_| store::note_rev(&entry.name, entry.rev))
        .map_err(|_| ApiError::partial())
}

enum Change {
    Policy(Box<Entry>, String),
    Delete(Tombstone),
}

fn parse_grant(spec: &str, field: &'static str) -> Result<Grant, ApiError> {
    Grant::parse(spec).map_err(|_| {
        ApiError::input(
            field,
            "Use a grant subject such as agent:it-ops, scope:ops, model:local or team:treasury.",
        )
    })
}

fn plan_change(op: &str, args: Args) -> Result<Change, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GrantChange {
        name: String,
        subject: String,
        note: Option<String>,
    }
    let (name, grant, note) = match op {
        "keys.grant" | "keys.revoke" => {
            let args: GrantChange = args_as(args)?;
            let grant = parse_grant(&args.subject, "args.subject")?;
            (args.name, Some(grant), args.note.unwrap_or_default())
        }
        "keys.enable" | "keys.disable" | "keys.remove" => {
            let args: Name = args_as(args)?;
            (args.name, None, String::new())
        }
        _ => {
            return Err(ApiError::input(
                "args.op",
                "Choose a key change that can be previewed.",
            ))
        }
    };
    require_setup()?;
    let mut e = entry(&name)?;
    verify_live(&e)?;
    let summary = match (op, grant) {
        ("keys.grant", Some(grant)) => cli::apply_grant(&mut e, grant, &note, false)
            .map_err(|_| ApiError::denied("The grant is not permitted for this key."))?,
        ("keys.revoke", Some(grant)) => cli::apply_revoke(&mut e, &grant)
            .map_err(|_| ApiError::not_found("The key does not have that grant."))?,
        ("keys.remove", _) => {
            return Ok(Change::Delete(
                cli::deletion(&e).map_err(ApiError::internal)?,
            ))
        }
        _ => {
            e.enabled = op == "keys.enable";
            if e.enabled {
                "enabled".into()
            } else {
                "disabled".into()
            }
        }
    };
    Ok(Change::Policy(Box::new(e), summary))
}

pub(super) fn change(op: &str, args: Args, mut secrets: Secrets) -> Reply {
    let change = plan_change(op, args)?;
    let mut session = secrets.owner_session()?;
    let (name, rev, canonical) = match change {
        Change::Policy(mut e, _) => {
            policy::sign_here(&mut e, &mut session)
                .map_err(|why| ApiError::credential(&why, "secrets.me"))?;
            save_entry(&e)?;
            let canonical = e.canonical();
            (e.name, e.rev, canonical)
        }
        Change::Delete(mut t) => {
            cli::sign_deletion(&mut t, &mut session)
                .map_err(|why| ApiError::credential(&why, "secrets.me"))?;
            cli::publish_deletion(&t).map_err(|_| ApiError::partial())?;
            let canonical = t.canonical();
            (t.name, t.rev, canonical)
        }
    };
    let mut reply =
        Outcome::new(json!({ "name": name, "rev": rev, "signed_canonical": canonical }));
    let action = &op["keys.".len()..];
    reply.audit(if action == "remove" { "rm" } else { action }, &name, "");
    Ok(reply)
}

pub(super) fn preview(args: Args) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Preview {
        op: String,
        args: Args,
    }
    let target: Preview = args_as(args)?;
    let data = if target.op == "keys.add" {
        let Addition { entry, replace, .. } = plan_add(target.args, None)?;
        let action = if replace { "Replace" } else { "Add" };
        json!({
            "summary": format!("{action} {} ({} in the {} tier)", entry.name, entry.kind, entry.tier),
            "exact": false, "name": entry.name, "kind": entry.kind, "tier": entry.tier, "enabled": entry.enabled,
            "grants": entry.grants,
        })
    } else {
        match plan_change(&target.op, target.args)? {
            Change::Policy(mut e, summary) => {
                e.rev = policy::next_rev(&e.name, e.rev).map_err(ApiError::internal)?;
                json!({ "summary": format!("{}: {summary}", e.name), "exact": true, "canonical": e.canonical() })
            }
            Change::Delete(t) => {
                json!({ "summary": format!("Remove {}", t.name), "exact": true, "canonical": t.canonical() })
            }
        }
    };
    Ok(Outcome::new(data))
}

pub(super) fn verify(args: Args) -> Reply {
    no_args(args)?;
    if !paths::store().is_dir() {
        require_setup()?;
    }
    let signers = policy::live_signers();
    let keys: Vec<_> = strict_entries()?.iter().map(|e| {
        let state = match &signers {
            Ok(signers) => verify_entry(e, signers),
            Err(_) => Err("The roster could not be verified."),
        };
        let ok = state.is_ok();
        let (signed_by, problem) = match state {
            Ok(signer) => (Some(signer), None),
            Err(problem) => (None, Some(problem)),
        };
        json!({ "name": e.name, "rev": e.rev, "ok": ok, "signed_by": signed_by, "problem": problem })
    }).collect();
    let tombstones: Vec<_> = store::tombstones()
        .map_err(ApiError::internal)?
        .into_iter()
        .map(|t| {
            let ok = signers.as_ref().is_ok_and(|s| t.verify(s).is_ok());
            if ok {
                store::note_rev(&t.name, t.rev).map_err(ApiError::internal)?;
            }
            Ok(json!({ "name": t.name, "rev": t.rev, "ok": ok }))
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Outcome::new(json!({
        "roster_ok": signers.is_ok(),
        "roster_problem": signers.is_err().then_some("The roster could not be verified."),
        "keys": keys, "tombstones": tombstones,
    })))
}
