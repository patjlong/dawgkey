//! The commands. Each returns `Ok(())` or a `Fail` with the exit code `main` ends with:
//! 1 an error, 2 usage, 3 refused by the policy, 4 this device is not set up or is locked.

use std::io::{IsTerminal, Read, Seek, Write};
use std::process::{Command, Stdio};

use age::secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use zeroize::Zeroizing;

use crate::model::{
    check_name, check_txn, Audit, Device, Entry, Grant, Payload, Request, Signer, Tombstone, KINDS,
    TIERS,
};
use crate::unlock::{self, Session, Which};
use crate::{crypto, metadata, paths, policy, store, when};

pub struct Fail {
    pub code: u8,
    pub msg: String,
}

pub type Res = Result<(), Fail>;

fn fail(code: u8, msg: impl Into<String>) -> Fail {
    Fail {
        code,
        msg: msg.into(),
    }
}

impl From<String> for Fail {
    fn from(msg: String) -> Self {
        let code = if msg.contains("run `dawgkey init")
            || msg.contains("needs a terminal")
            || msg.contains("no terminal")
        {
            4
        } else {
            1
        };
        Fail { code, msg }
    }
}

// ---- arguments ----

/// Flags that take no value (everything else starting with `--` takes the next word).
const BOOLS: &[&str] = &[
    "--json",
    "--stdin",
    "--raw",
    "--replace",
    "--join",
    "--no-card",
    "--to-file",
    "--off",
    "--enable",
    "--disable",
    "--status",
    "--phone",
    "--resign",
    "--roster",
    "--stage",
    "--commit",
];

/// The word after `name`, unless it is itself a flag (so `--txn --to-file` is a missing value, not a transaction).
pub fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .filter(|v| !v.starts_with("--"))
        .cloned()
}

pub fn flags(args: &[String], name: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .filter_map(|(i, _)| args.get(i + 1))
        .filter(|v| !v.starts_with("--"))
        .cloned()
        .collect()
}

pub fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn positionals(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            let takes_value = !BOOLS.contains(&a.as_str())
                && args.get(i + 1).is_some_and(|v| !v.starts_with("--"));
            i += if takes_value { 2 } else { 1 };
        } else {
            out.push(a.clone());
            i += 1;
        }
    }
    out
}

fn positional(args: &[String], i: usize, what: &str) -> Result<String, Fail> {
    positionals(args)
        .get(i)
        .cloned()
        .ok_or_else(|| fail(2, format!("missing {what}")))
}

fn need_set_up() -> Result<(), Fail> {
    if store::is_set_up() {
        Ok(())
    } else {
        Err(fail(4, "this device is not set up: run `dawgkey init --device NAME` first (see `dawgkey help`)"))
    }
}

fn check_device_name(name: &str) -> Result<(), Fail> {
    if crate::model::valid_device_name(name) {
        Ok(())
    } else {
        let suggestion = crate::model::name_suggestion(name, true)
            .map(|s| format!("; try {s:?}"))
            .unwrap_or_default();
        Err(fail(2, format!("device name {name:?}: lower case letters, digits and -, like laptop, mini or phone{suggestion}")))
    }
}

/// The recipients a key of this tier is encrypted to, and the device names they belong to.
pub(crate) fn recipients_for(
    tier: &str,
    devices: &[Device],
) -> Result<(Vec<age::x25519::Recipient>, Vec<String>), String> {
    let mut recipients = Vec::new();
    let mut names = Vec::new();
    for d in devices.iter().filter(|d| d.enabled) {
        let mut any = false;
        if !d.me.is_empty() {
            recipients.push(crypto::parse_recipient(&d.me)?);
            any = true;
        }
        if tier == "agents" && !d.agents.is_empty() {
            recipients.push(crypto::parse_recipient(&d.agents)?);
            any = true;
        }
        if any {
            names.push(d.name.clone());
        }
    }
    if recipients.is_empty() {
        return Err("no enabled device has a key for this tier".into());
    }
    Ok((recipients, names))
}

fn write_wrapped(file: &str, pass: &SecretString, plain: &[u8]) -> Result<(), String> {
    let ct = crypto::wrap_with_passphrase(pass, plain)?;
    store::write_atomic(&paths::identities().join(file), &ct)
}

fn say_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Decrypts one payload and checks it is the key that was asked for, so one key's ciphertext
/// copied over another's is refused (the policy's own hash check comes before this).
/// The value and the account (username) inside one ciphertext.
pub(crate) fn open_payload(
    identity: &age::x25519::Identity,
    name: &str,
) -> Result<(Zeroizing<String>, Zeroizing<String>), Fail> {
    let plain = crypto::decrypt_with(identity, &store::read_payload(name)?)?;
    let payload: Payload = serde_json::from_slice(&plain)
        .map_err(|_| fail(1, "the decrypted payload is not what dawgkey wrote"))?;
    if payload.name != name {
        return Err(fail(1, format!("the ciphertext under {name} belongs to {:?}: the store was changed outside dawgkey", payload.name)));
    }
    Ok((
        Zeroizing::new(payload.value),
        Zeroizing::new(payload.account),
    ))
}

pub(crate) fn seal(
    name: &str,
    value: &str,
    account: &str,
    recipients: &[age::x25519::Recipient],
) -> Result<Vec<u8>, Fail> {
    let payload = encode_payload(name, value, account)?;
    Ok(crypto::encrypt_to(recipients, &payload)?)
}

fn encode_payload(name: &str, value: &str, account: &str) -> Result<Zeroizing<Vec<u8>>, Fail> {
    #[derive(serde::Serialize)]
    struct Fields<'a> {
        name: &'a str,
        value: &'a str,
        account: &'a str,
    }
    serde_json::to_vec(&Fields {
        name,
        value,
        account,
    })
    .map(Zeroizing::new)
    .map_err(|e| fail(1, e.to_string()))
}

// ---- init and devices ----

pub fn init(args: &[String]) -> Res {
    let name = flag(args, "--device")
        .ok_or_else(|| fail(2, "init needs --device NAME (laptop, mini, ...)"))?;
    check_device_name(&name)?;
    let join = has(args, "--join");
    for d in [paths::root(), paths::identities(), paths::tmp_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| fail(1, format!("{}: {e}", d.display())))?;
    }
    if store::is_set_up() {
        return Err(fail(
            1,
            format!(
                "this device is already set up as {:?}. To start over, remove {} yourself.",
                store::device_name(),
                paths::identities().display()
            ),
        ));
    }
    let devices = store::devices()?;
    if !join && !devices.is_empty() {
        return Err(fail(1, "the store already lists devices: add this one with `dawgkey init --join --device NAME`"));
    }
    if devices.iter().any(|d| d.name == name) {
        return Err(fail(
            1,
            format!("a device named {name:?} is already in the store"),
        ));
    }
    let mut s = Session::default();
    println!("Two passphrases, and they must differ. Yours unlocks your own passwords and signs every policy change.");
    println!("The agents passphrase unlocks the keys agents may use; `dawgkey unlock --device` stores it for this device's jobs.");
    let me_pass = s.new_passphrase(Which::Me)?;
    let ag_pass = s.new_passphrase(Which::Agents)?;
    if me_pass.expose_secret() == ag_pass.expose_secret() {
        return Err(fail(2, "the two passphrases are the same. An unlocked device could then open your own passwords and sign policy; choose a different agents passphrase."));
    }
    let (me_secret, me_pub) = crypto::new_identity();
    let (ag_secret, ag_pub) = crypto::new_identity();
    let (sig_secret, sig_pub) = crypto::new_signer();
    write_wrapped("me.age", &me_pass, me_secret.expose_secret().as_bytes())?;
    write_wrapped("agents.age", &ag_pass, ag_secret.expose_secret().as_bytes())?;
    write_wrapped("signer.age", &me_pass, &sig_secret)?;
    store::set_device_name(&name)?;
    let now = when::now_iso();
    if join {
        println!("Keys made for {name}. Clone the store from your other device into {} (git clone <remote> store), then on that device run:", paths::store().display());
        println!("  dawgkey device add {name} --me {me_pub} --agents {ag_pub} --signer {sig_pub}");
        println!("and `dawgkey sync` on both.");
        store::audit(Audit {
            action: "init-join".into(),
            ok: true,
            ..Default::default()
        });
        return Ok(());
    }
    store::ensure_dirs()?;
    let devices = vec![Device {
        name: name.clone(),
        me: me_pub.clone(),
        agents: ag_pub.clone(),
        added_at: now.clone(),
        enabled: true,
    }];
    let signers = vec![Signer {
        id: name.clone(),
        name: name.clone(),
        kind: "device".into(),
        pub_key: sig_pub.clone(),
        added_at: now,
        enabled: true,
    }];
    store::save_roster(&devices, &signers, &sig_secret)?;
    let git = store::git_init()
        .unwrap_or_else(|e| format!("git not set up ({e}); the store still works on this device"));
    store::audit(Audit {
        action: "init".into(),
        ok: true,
        ..Default::default()
    });
    println!("DAWG Keys is set up on {name}.");
    println!("  store      {}", paths::store().display());
    println!("  me         {me_pub}");
    println!("  agents     {ag_pub}");
    println!(
        "  signer     {} ({})",
        crypto::fingerprint(&sig_pub),
        sig_pub
    );
    println!("  {git}");
    println!("Next: `dawgkey unlock --device` so this device's jobs can use agents keys, then `dawgkey add NAME`.");
    Ok(())
}

pub fn device(args: &[String]) -> Res {
    match args.first().map(String::as_str) {
        Some("ls") | None => {
            let devices = store::devices()?;
            let signers = store::signers()?;
            let roster = store::roster_checked()
                .map(|_| "ok".to_string())
                .unwrap_or_else(|e| format!("PROBLEM: {e}"));
            if has(args, "--json") {
                say_json(
                    &json!({ "this": store::device_name(), "devices": devices, "signers": signers, "roster": roster }),
                );
                return Ok(());
            }
            println!("this device: {}", store::device_name());
            for d in &devices {
                println!(
                    "  {:<10} {} me {}  agents {}",
                    d.name,
                    if d.enabled { "on " } else { "off" },
                    if d.me.is_empty() {
                        "(none)".into()
                    } else {
                        short(&d.me)
                    },
                    if d.agents.is_empty() {
                        "(none)".into()
                    } else {
                        short(&d.agents)
                    }
                );
            }
            println!("signers:");
            for s in &signers {
                println!(
                    "  {:<10} {} {:<7} {}",
                    s.id,
                    if s.enabled { "on " } else { "off" },
                    s.kind,
                    crypto::fingerprint(&s.pub_key)
                );
            }
            println!("roster: {roster}");
            Ok(())
        }
        Some("add") => {
            need_set_up()?;
            let name = positional(&args[1..], 0, "the device name")?;
            check_device_name(&name)?;
            let me = flag(args, "--me").unwrap_or_default();
            let agents = flag(args, "--agents").unwrap_or_default();
            let signer = flag(args, "--signer").unwrap_or_default();
            if me.is_empty() && signer.is_empty() {
                return Err(fail(2, "device add needs --me age1... (a device that decrypts, with --agents age1... for its jobs) or --signer PUB (a phone that only signs policy)"));
            }
            if !me.is_empty() {
                crypto::parse_recipient(&me)?;
            }
            if !agents.is_empty() {
                crypto::parse_recipient(&agents)?;
            }
            if !signer.is_empty() && crypto::unb64(&signer).map(|b| b.len()).unwrap_or(0) != 65 {
                return Err(fail(2, "--signer is the base64 of a 65 byte uncompressed P-256 point (WebCrypto's raw export)"));
            }
            let count = add_device(
                &name,
                me,
                agents,
                signer,
                has(args, "--phone"),
                &mut Session::default(),
            )?;
            store::audit(Audit {
                action: "device-add".into(),
                name: name.clone(),
                ok: true,
                why: format!("{count} keys re-encrypted"),
                ..Default::default()
            });
            println!("added {name}; {count} key(s) re-encrypted to the new device set. Run `dawgkey sync` here and there.");
            Ok(())
        }
        Some("rm") => {
            need_set_up()?;
            let name = positional(&args[1..], 0, "the device name")?;
            let count = remove_device(&name, &mut Session::default())?;
            store::audit(Audit {
                action: "device-rm".into(),
                name: name.clone(),
                ok: true,
                why: format!("{count} keys re-encrypted"),
                ..Default::default()
            });
            println!("removed {name}; {count} key(s) re-encrypted without it. Its old copies of the store can still open old ciphertext: rotate any key that matters.");
            Ok(())
        }
        Some(other) => Err(fail(2, format!("device {other}: use ls, add or rm"))),
    }
}

pub(crate) fn add_device(
    name: &str,
    me: String,
    agents: String,
    signer: String,
    phone: bool,
    session: &mut Session,
) -> Result<usize, Fail> {
    let (mut devices, mut signers) = store::roster_checked()?;
    if devices.iter().any(|d| d.name == name) || signers.iter().any(|s| s.id == name) {
        return Err(fail(1, format!("{name:?} is already in the roster")));
    }
    let secret = unlock::signer_secret(session)?;
    let now = when::now_iso();
    let old_signers = signers.clone();
    devices.push(Device {
        name: name.into(),
        me,
        agents,
        added_at: now.clone(),
        enabled: true,
    });
    if !signer.is_empty() {
        signers.push(Signer {
            id: name.into(),
            name: name.into(),
            kind: if phone { "phone" } else { "device" }.into(),
            pub_key: signer,
            added_at: now,
            enabled: true,
        });
    }
    publish_roster(session, &devices, &old_signers, &signers, &secret)
}

pub(crate) fn remove_device(name: &str, session: &mut Session) -> Result<usize, Fail> {
    if name == store::device_name() {
        return Err(fail(
            1,
            "a device does not remove itself; do it from another device",
        ));
    }
    let (mut devices, mut signers) = store::roster_checked()?;
    let old_signers = signers.clone();
    let before = devices.len() + signers.len();
    devices.retain(|d| d.name != name);
    signers.retain(|x| x.id != name);
    if devices.len() + signers.len() == before {
        return Err(fail(1, format!("no device or signer named {name:?}")));
    }
    let secret = unlock::signer_secret(session)?;
    let public = crypto::public_of(&secret)?;
    if !signers.iter().any(|x| x.enabled && x.pub_key == public) {
        return Err(fail(
            1,
            "removing that would leave this device's signer out of the roster",
        ));
    }
    publish_roster(session, &devices, &old_signers, &signers, &secret)
}

fn publish_roster(
    session: &mut Session,
    devices: &[Device],
    old_signers: &[Signer],
    signers: &[Signer],
    secret: &[u8],
) -> Result<usize, Fail> {
    let (entries, deletions) =
        prepare_reencryption(session, devices, old_signers, signers, secret)?;
    let count = entries.len();
    let result = (|| {
        for (e, ct) in entries {
            store::write_payload(&e.name, &ct)?;
            store::save_entry(&e)?;
            store::note_rev(&e.name, e.rev)?;
        }
        for t in &deletions {
            store::save_tombstone(t)?;
        }
        store::save_roster(devices, signers, secret)
    })();
    result.map_err(|why| fail(1, format!("partial_write: {why}")))?;
    Ok(count)
}

fn short(recipient: &str) -> String {
    if recipient.len() > 16 {
        format!("{}…{}", &recipient[..8], &recipient[recipient.len() - 6..])
    } else {
        recipient.to_string()
    }
}

/// Decrypts every key with the owner's identity and encrypts it again to the given device set. Every
/// index record must be readable and its policy must verify against the roster as it was. Each
/// record is then signed again by this device (the ciphertext, and so its hash in the policy,
/// changed; the owner's passphrase is in hand). Everything is encrypted and signed in memory before the
/// first file is written, and revisions are noted only after their files are, so a failure
/// changes nothing on disk or in what this device has seen.
type Reencrypted = (Vec<(Entry, Vec<u8>)>, Vec<Tombstone>);

fn prepare_reencryption(
    s: &mut Session,
    devices: &[Device],
    old_signers: &[Signer],
    new_signers: &[Signer],
    secret: &[u8],
) -> Result<Reencrypted, String> {
    let entries = store::entries_strict()?;
    for e in &entries {
        policy::verify_entry(e, old_signers).map_err(|why| {
            format!(
                "{}: {why}. Fix that first (`dawgkey verify`, `dawgkey trust`).",
                e.name
            )
        })?;
        policy::rollback_check(e)?;
        policy::verify_cipher(e)?;
    }
    let public = crypto::public_of(secret)?;
    let me_id = new_signers
        .iter()
        .find(|x| x.pub_key == public && x.enabled)
        .map(|x| x.id.clone())
        .ok_or("this device's signer is not an enabled signer of the new roster")?;
    let mut deletions = Vec::new();
    for mut t in store::tombstones()? {
        t.verify(old_signers)?;
        if !new_signers.iter().any(|s| s.enabled && s.id == t.signed_by) {
            t.signed_by = me_id.clone();
            t.signature = crypto::sign(secret, t.canonical().as_bytes())?;
            deletions.push(t);
        }
    }
    if entries.is_empty() {
        return Ok((Vec::new(), deletions));
    }
    let me = unlock::identity(s, Which::Me, false)?;
    let mut ready = Vec::new();
    for mut e in entries {
        let (plain, account) = open_payload(&me, &e.name).map_err(|f| f.msg)?;
        let (recipients, names) = recipients_for(&e.tier, devices)?;
        let ct = seal(&e.name, &plain, &account, &recipients).map_err(|f| f.msg)?;
        e.devices = names;
        e.cipher = crypto::sha256_hex(&ct);
        policy::sign_with(&mut e, secret, &me_id)?;
        ready.push((e, ct));
    }
    Ok((ready, deletions))
}

// ---- keys ----

fn read_value(args: &[String], label: &str) -> Result<Zeroizing<String>, Fail> {
    let raw: Zeroizing<Vec<u8>> = if let Some(path) = flag(args, "--file") {
        Zeroizing::new(std::fs::read(&path).map_err(|e| fail(1, format!("{path}: {e}")))?)
    } else if has(args, "--stdin") {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| fail(1, format!("stdin: {e}")))?;
        Zeroizing::new(buf)
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(fail(
                2,
                "no terminal to type the value on: use --stdin or --file PATH",
            ));
        }
        let a = rpassword::prompt_password(format!("Value for {label} (hidden): "))
            .map_err(|e| fail(1, e.to_string()))?;
        let b =
            rpassword::prompt_password("Type it again: ").map_err(|e| fail(1, e.to_string()))?;
        if a != b {
            return Err(fail(1, "the two entries differ"));
        }
        Zeroizing::new(a.into_bytes())
    };
    let mut text =
        String::from_utf8(raw.to_vec()).map_err(|_| fail(1, "the value is not UTF-8 text"))?;
    while text.ends_with('\n') || text.ends_with('\r') {
        text.pop();
    }
    if text.trim().is_empty() {
        return Err(fail(1, "the value is empty"));
    }
    Ok(Zeroizing::new(text))
}

/// A policy change signed here, or a signature made elsewhere over exactly this policy at `--rev`.
fn apply_signature(entry: &mut Entry, args: &[String], s: &mut Session) -> Result<(), Fail> {
    if let Some(sig) = flag(args, "--signature") {
        let by = flag(args, "--signed-by")
            .ok_or_else(|| fail(2, "--signature needs --signed-by SIGNER and --rev N"))?;
        let rev = flag(args, "--rev")
            .and_then(|r| r.parse::<u64>().ok())
            .ok_or_else(|| {
                fail(
                    2,
                    "--signature needs --rev N, the revision the text was signed for",
                )
            })?;
        policy::sign_from(entry, &by, &sig, rev)?;
    } else {
        policy::sign_here(entry, s)?;
    }
    Ok(())
}

/// Before the owner signs a change to an existing record, the record as it stands must verify, or they
/// would be signing someone else's edit. `--resign` says he has looked at it and means it.
fn verified_or_resign(e: &Entry, args: &[String]) -> Result<(), Fail> {
    if has(args, "--resign") {
        println!(
            "re-signing {} as it stands: {} {} rev {}; grants: {}",
            e.name,
            e.kind,
            if e.enabled { "enabled" } else { "disabled" },
            e.rev,
            grants_text(e)
        );
        return Ok(());
    }
    policy::verify_live(e).map(|_| ()).map_err(|why| {
        fail(
            1,
            format!(
                "{why}. Look at `dawgkey show {}`; if the record is right, add --resign.",
                e.name
            ),
        )
    })
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AddOptions {
    pub kind: Option<String>,
    pub tier: Option<String>,
    pub label: Option<String>,
    pub url: Option<String>,
    pub tags: Vec<String>,
    pub grants: Vec<String>,
}

pub(crate) fn prepare_add(
    name: &str,
    options: AddOptions,
    existing: Option<&Entry>,
    request: Option<&Request>,
    machine: bool,
) -> Result<Entry, Fail> {
    let from_req = |key: &str| {
        request
            .map(|r| match key {
                "kind" => r.kind.clone(),
                "tier" => r.tier.clone(),
                "label" => r.label.clone(),
                _ => String::new(),
            })
            .filter(|v| !v.is_empty())
    };
    let kind = options
        .kind
        .or_else(|| from_req("kind"))
        .or_else(|| existing.map(|e| e.kind.clone()))
        .unwrap_or_else(|| "api_key".into());
    if !KINDS.contains(&kind.as_str()) {
        return Err(fail(2, format!("--kind is one of {}", KINDS.join(", "))));
    }
    let tier = options
        .tier
        .or_else(|| from_req("tier"))
        .or_else(|| existing.map(|e| e.tier.clone()))
        .unwrap_or_else(|| {
            if kind == "password" {
                "me".into()
            } else {
                "agents".into()
            }
        });
    if !TIERS.contains(&tier.as_str()) {
        return Err(fail(2, format!("--tier is one of {}", TIERS.join(", "))));
    }
    let label = options
        .label
        .or_else(|| from_req("label"))
        .or_else(|| existing.map(|e| e.label.clone()))
        .unwrap_or_else(|| name.to_string());
    let mut entry = existing.cloned().unwrap_or_else(|| Entry {
        name: name.to_string(),
        enabled: true,
        created_at: when::now_iso(),
        ..Default::default()
    });
    entry.label = label;
    entry.kind = kind;
    entry.tier = tier;
    if let Some(u) = options.url {
        entry.url = u;
    }
    let tags = options.tags;
    if !tags.is_empty() {
        entry.tags = tags;
    }
    let mut grant_specs = options.grants;
    if let Some(r) = request {
        if grant_specs.is_empty() {
            grant_specs = r.grants.iter().map(|g| g.key()).collect();
        }
    }
    for spec in &grant_specs {
        let g = Grant {
            added_at: when::now_iso(),
            ..Grant::parse(spec).map_err(|why| fail(if machine { 2 } else { 1 }, why))?
        };
        policy::grant_allowed(&entry, &g).map_err(|why| fail(if machine { 3 } else { 1 }, why))?;
        if let Some(old) = entry.grant_mut(&g.key()) {
            old.enabled = true;
        } else {
            entry.grants.push(g);
        }
    }
    if entry.tier == "me" && !entry.grants.is_empty() {
        return Err(fail(if machine { 3 } else { 2 }, "a key in the me tier has no grants: agents never use it. Use --tier agents for a key agents may use."));
    }
    if machine {
        // A replace can change kind while keeping existing grants.
        for grant in &entry.grants {
            policy::grant_allowed(&entry, grant).map_err(|why| fail(3, why))?;
        }
    }
    if let Some(why) = metadata::refusal(&format!("{} {}", entry.label, entry.url)) {
        return Err(fail(
            if machine { 2 } else { 1 },
            format!("the label or url {why}"),
        ));
    }
    Ok(entry)
}

/// `add`, in three shapes. Plain: the value in, encrypted, the policy signed here, written. With
/// `--stage`: the value in and encrypted into staging, and the exact text to sign printed (the
/// phone flow, where the signature comes later). With `--commit`: the staged value and the
/// signature made over that text, written.
pub fn add(args: &[String]) -> Res {
    need_set_up()?;
    let name = positional(args, 0, "the key name (like brokerage/api)")?;
    check_name(&name)?;
    let staging = has(args, "--stage");
    let commit = has(args, "--commit");
    if staging && commit {
        return Err(fail(2, "--stage or --commit, not both"));
    }
    let request = match flag(args, "--request") {
        Some(id) => Some(store::request(&id)?),
        None => None,
    };
    if let Some(r) = &request {
        if r.status != "open" {
            return Err(fail(1, format!("request {} is {}", r.id, r.status)));
        }
        if r.name != name {
            return Err(fail(
                2,
                format!("request {} is for {}, not {name}", r.id, r.name),
            ));
        }
    }
    let existing = if store::entry_exists(&name) {
        Some(store::entry(&name)?)
    } else {
        None
    };
    let existing_rev = existing.as_ref().map(|e| e.rev).unwrap_or(0);
    let replace = has(args, "--replace") || (commit && existing.is_some());
    let (mut entry, ct) = if commit {
        let stale = |why: &str| fail(1, format!("stale_draft: {why}"));
        let (draft, ct) = store::read_staged(&name).map_err(|e| stale(&e))?;
        let (devices, _) = store::roster_checked()?;
        let (recipients, names) = recipients_for(&draft.tier, &devices).map_err(|e| stale(&e))?;
        if !TIERS.contains(&draft.tier.as_str())
            || draft.cipher != crypto::sha256_hex(&ct)
            || draft.devices != names
            || !crypto::staged_binding_valid(&ct, &recipients, store::STAGE_SECS)
            || draft.rev < policy::next_rev(&name, existing_rev)?
        {
            return Err(stale("the ciphertext, recipient set or revision changed, or the draft expired; stage the value again"));
        }
        (draft, ct)
    } else {
        if existing.is_some() && !replace {
            return Err(fail(
                1,
                format!("{name} exists: add --replace to store a new value (its grants are kept)"),
            ));
        }
        if let Some(e) = &existing {
            verified_or_resign(e, args)?;
        }
        let options = AddOptions {
            kind: flag(args, "--kind"),
            tier: flag(args, "--tier"),
            label: flag(args, "--label"),
            url: flag(args, "--url"),
            tags: flags(args, "--tag"),
            grants: flags(args, "--grant"),
        };
        let mut entry = prepare_add(&name, options, existing.as_ref(), request.as_ref(), false)?;
        // The account (username, email) travels inside the ciphertext with the value, never in the index.
        let account = flag(args, "--account").unwrap_or_default();
        if account.len() > 200 || account.contains('\n') {
            return Err(fail(2, "--account is one line of at most 200 characters"));
        }
        let value = read_value(args, &entry.label)?;
        let (devices, _) = store::roster_checked()?;
        let (recipients, names) = recipients_for(&entry.tier, &devices)?;
        let ct = if staging {
            crypto::encrypt_staged(&recipients, &encode_payload(&name, &value, &account)?)?
        } else {
            seal(&name, &value, &account, &recipients)?
        };
        entry.devices = names;
        entry.cipher = crypto::sha256_hex(&ct);
        (entry, ct)
    };
    if staging {
        entry.rev = policy::next_rev(&name, entry.rev)?;
        store::write_staged(&entry, &ct)?;
        store::audit(Audit {
            action: "stage".into(),
            name: name.clone(),
            ok: true,
            why: format!("rev {} proposed", entry.rev),
            ..Default::default()
        });
        say_json(
            &json!({ "ok": true, "name": name, "rev": entry.rev, "cipher": entry.cipher, "canonical": entry.canonical(), "expires_in_secs": store::STAGE_SECS }),
        );
        return Ok(());
    }
    let mut s = Session::default();
    if commit {
        let sig = flag(args, "--signature").ok_or_else(|| fail(2, "--commit needs --signed-by SIGNER --signature B64 --rev N, the signature over the text --stage printed"))?;
        let by = flag(args, "--signed-by")
            .ok_or_else(|| fail(2, "--commit needs --signed-by SIGNER"))?;
        let rev = flag(args, "--rev")
            .and_then(|r| r.parse::<u64>().ok())
            .ok_or_else(|| fail(2, "--commit needs --rev N"))?;
        if rev != entry.rev {
            return Err(fail(
                1,
                format!(
                    "stale_draft: --rev {rev} is not the staged rev {}",
                    entry.rev
                ),
            ));
        }
        entry.rev = existing_rev;
        policy::sign_from(&mut entry, &by, &sig, rev)?;
    } else {
        apply_signature(&mut entry, args, &mut s)?;
    }
    store::write_payload(&name, &ct)?;
    store::save_entry(&entry)?;
    store::note_rev(&name, entry.rev)?;
    if commit {
        store::clear_staged(&name)?;
    }
    if let Some(mut r) = request {
        r.status = "entered".into();
        store::save_request(&r)?;
    }
    store::audit(Audit {
        action: if replace { "replace" } else { "add" }.into(),
        name: name.clone(),
        ok: true,
        why: format!("{} {} rev {}", entry.kind, entry.tier, entry.rev),
        ..Default::default()
    });
    println!(
        "stored {name} ({}, {} tier, rev {}) for {}; grants: {}",
        entry.kind,
        entry.tier,
        entry.rev,
        entry.devices.join(" "),
        grants_text(&entry)
    );
    Ok(())
}

fn grants_text(e: &Entry) -> String {
    if e.grants.is_empty() {
        "none".into()
    } else {
        e.grants
            .iter()
            .map(|g| format!("{}{}", g.key(), if g.enabled { "" } else { " (off)" }))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// `get` is the owner's: it always takes his own passphrase, whatever the tier, and never the device
/// unlock, so an unlocked device's jobs cannot print a value (they `use`). `--json` gives the
/// account (username) with the value, for a client to display.
pub fn get(args: &[String]) -> Res {
    need_set_up()?;
    let name = positional(args, 0, "the key name")?;
    let entry = store::entry(&name)?;
    let raw = has(args, "--raw");
    let as_json = has(args, "--json");
    if !std::io::stdout().is_terminal() && !raw && !as_json {
        return Err(fail(2, "stdout is not a terminal: add --raw to print the value into a pipe (and think about `dawgkey use` instead)"));
    }
    policy::verify_live(&entry)?;
    let mut s = Session::default();
    let identity = unlock::identity(&mut s, Which::Me, false)?;
    let (value, account) = open_payload(&identity, &name)?;
    store::audit(Audit {
        action: "get".into(),
        name: name.clone(),
        ok: true,
        why: if raw {
            "raw"
        } else if as_json {
            "json"
        } else {
            "shown"
        }
        .into(),
        ..Default::default()
    });
    let mut out = std::io::stdout().lock();
    let _ = if as_json {
        writeln!(
            out,
            "{}",
            json!({ "name": name, "label": entry.label, "kind": entry.kind, "tier": entry.tier, "account": account.as_str(), "value": value.as_str() })
        )
    } else if raw {
        write!(out, "{}", value.as_str())
    } else {
        writeln!(out, "{}", value.as_str())
    };
    let _ = out.flush();
    Ok(())
}

/// The signature, revision and ciphertext state of one record, for listings. A revision that
/// verifies is noted as seen, whatever else is wrong with the record.
fn signature_state(e: &Entry, signers: &Result<Vec<Signer>, String>) -> Result<String, String> {
    let signers = signers.as_ref().map_err(|s| s.clone())?;
    let by = policy::verify_entry(e, signers)?.id.clone();
    policy::rollback_check(e)?;
    let _ = store::note_rev(&e.name, e.rev);
    policy::verify_cipher(e)?;
    Ok(by)
}

pub fn ls(args: &[String]) -> Res {
    let entries = store::entries()?;
    let signers = policy::live_signers();
    let kind = flag(args, "--kind");
    let tier = flag(args, "--tier");
    let rows: Vec<serde_json::Value> = entries
        .iter()
        .filter(|e| kind.as_deref().is_none_or(|k| e.kind == k) && tier.as_deref().is_none_or(|t| e.tier == t))
        .map(|e| {
            let sig = signature_state(e, &signers);
            json!({
                "name": e.name, "label": e.label, "kind": e.kind, "tier": e.tier, "enabled": e.enabled, "rev": e.rev,
                "url": e.url, "tags": e.tags,
                "grants": e.grants, "devices": e.devices, "updated_at": e.updated_at, "updated_by": e.updated_by,
                "signed_by": e.signed_by, "signature_ok": sig.is_ok(), "signature_problem": sig.err().unwrap_or_default(),
                "canonical": e.canonical(),
            })
        })
        .collect();
    if has(args, "--json") {
        say_json(
            &json!({ "device": store::device_name(), "roster_problem": signers.err().unwrap_or_default(), "keys": rows }),
        );
        return Ok(());
    }
    if rows.is_empty() {
        println!("no keys yet: `dawgkey add NAME`");
        return Ok(());
    }
    println!(
        "{:<28} {:<9} {:<6} {:<4} {:<5} grants",
        "name", "kind", "tier", "on", "sig"
    );
    for r in &rows {
        println!(
            "{:<28} {:<9} {:<6} {:<4} {:<5} {}",
            r["name"].as_str().unwrap_or(""),
            r["kind"].as_str().unwrap_or(""),
            r["tier"].as_str().unwrap_or(""),
            if r["enabled"].as_bool().unwrap_or(false) {
                "yes"
            } else {
                "no"
            },
            if r["signature_ok"].as_bool().unwrap_or(false) {
                "ok"
            } else {
                "BAD"
            },
            r["grants"]
                .as_array()
                .map(|g| g
                    .iter()
                    .map(|x| format!(
                        "{}:{}{}",
                        x["kind"].as_str().unwrap_or(""),
                        x["id"].as_str().unwrap_or(""),
                        if x["enabled"].as_bool().unwrap_or(false) {
                            ""
                        } else {
                            "(off)"
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join(" "))
                .unwrap_or_default()
        );
    }
    Ok(())
}

pub fn show(args: &[String]) -> Res {
    let name = positional(args, 0, "the key name")?;
    let e = store::entry(&name)?;
    let sig = signature_state(&e, &policy::live_signers());
    let audit = store::audit_rows(Some(&name), 10);
    if has(args, "--json") {
        say_json(
            &json!({ "key": e, "signature_ok": sig.is_ok(), "signature_problem": sig.clone().err().unwrap_or_default(), "canonical": e.canonical(), "audit": audit }),
        );
        return Ok(());
    }
    println!("{}  ({})", e.name, e.label);
    println!(
        "  kind {}  tier {}  {}  rev {}",
        e.kind,
        e.tier,
        if e.enabled { "enabled" } else { "DISABLED" },
        e.rev
    );
    if !e.url.is_empty() {
        println!("  url {}", e.url);
    }
    if !e.tags.is_empty() {
        println!("  tags {}", e.tags.join(", "));
    }
    println!("  devices {}", e.devices.join(", "));
    println!("  grants {}", grants_text(&e));
    println!(
        "  signature {}",
        match &sig {
            Ok(by) => format!("ok, by {by}"),
            Err(why) => format!("BAD: {why}"),
        }
    );
    println!("  updated {} by {}", e.updated_at, e.updated_by);
    if !audit.is_empty() {
        println!("  recent:");
        for a in audit {
            println!(
                "    {} {:<8} {} {} {}",
                a.at,
                a.action,
                if a.ok { "ok" } else { "no" },
                a.principal.join(" "),
                a.why
            );
        }
    }
    Ok(())
}

pub(crate) fn deletion(entry: &Entry) -> Result<Tombstone, String> {
    Ok(Tombstone {
        name: entry.name.clone(),
        rev: policy::next_rev(&entry.name, entry.rev)?,
        ..Default::default()
    })
}

pub(crate) fn sign_deletion(t: &mut Tombstone, session: &mut Session) -> Result<(), String> {
    let secret = unlock::signer_secret(session)?;
    let public = crypto::public_of(&secret)?;
    let signers = policy::live_signers()?;
    let signer = signers
        .iter()
        .find(|s| s.enabled && s.pub_key == public)
        .ok_or("this device's signer is not enabled in the roster")?;
    t.signed_by = signer.id.clone();
    t.signature = crypto::sign(&secret, t.canonical().as_bytes())?;
    Ok(())
}

pub(crate) fn publish_deletion(t: &Tombstone) -> Result<(), String> {
    store::save_tombstone(t)?;
    store::note_rev(&t.name, t.rev)?;
    store::remove_entry(&t.name)?;
    store::clear_staged(&t.name)
}

/// Publish the signed deletion before removing the index and ciphertext.
pub fn rm(args: &[String]) -> Res {
    need_set_up()?;
    let name = positional(args, 0, "the key name")?;
    let entry = store::entry(&name)?;
    policy::verify_live(&entry)?;
    let mut tombstone = deletion(&entry)?;
    sign_deletion(&mut tombstone, &mut Session::default())?;
    publish_deletion(&tombstone)?;
    store::audit(Audit {
        action: "rm".into(),
        name: name.clone(),
        ok: true,
        ..Default::default()
    });
    println!("removed {name}. Rotate it at the service too: old copies of the store can still open the old ciphertext.");
    Ok(())
}

fn change_policy(
    args: &[String],
    action: &str,
    change: impl FnOnce(&mut Entry) -> Result<String, String>,
) -> Res {
    need_set_up()?;
    let name = positional(args, 0, "the key name")?;
    let mut e = store::entry(&name)?;
    verified_or_resign(&e, args)?;
    let said = change(&mut e)?;
    let mut s = Session::default();
    apply_signature(&mut e, args, &mut s)?;
    store::save_entry(&e)?;
    store::note_rev(&name, e.rev)?;
    store::audit(Audit {
        action: action.into(),
        name: name.clone(),
        ok: true,
        why: format!("{said}; rev {}", e.rev),
        ..Default::default()
    });
    println!(
        "{name}: {said} (rev {}, signed by {}); grants: {}",
        e.rev,
        e.signed_by,
        grants_text(&e)
    );
    Ok(())
}

pub fn grant(args: &[String]) -> Res {
    let spec = positional(
        args,
        1,
        "the grant (kind:id, like agent:it-ops, scope:publish, team:treasury)",
    )?;
    let note = flag(args, "--note").unwrap_or_default();
    let off = has(args, "--off");
    change_policy(args, "grant", move |e| {
        apply_grant(e, Grant::parse(&spec)?, &note, off)
    })
}

pub(crate) fn apply_grant(
    e: &mut Entry,
    mut g: Grant,
    note: &str,
    off: bool,
) -> Result<String, String> {
    if e.tier == "me" {
        return Err("a key in the me tier takes no grants".into());
    }
    g.enabled = !off;
    g.note = note.to_string();
    g.added_at = when::now_iso();
    policy::grant_allowed(e, &g)?;
    let key = g.key();
    if let Some(old) = e.grant_mut(&key) {
        old.enabled = !off;
        if !note.is_empty() {
            old.note = note.to_string();
        }
        Ok(format!(
            "{key} {}",
            if off { "turned off" } else { "turned on" }
        ))
    } else {
        e.grants.push(g);
        Ok(format!("{key} granted{}", if off { " (off)" } else { "" }))
    }
}

pub fn revoke(args: &[String]) -> Res {
    let spec = positional(args, 1, "the grant to revoke (kind:id)")?;
    change_policy(args, "revoke", move |e| {
        apply_revoke(e, &Grant::parse(&spec)?)
    })
}

pub(crate) fn apply_revoke(e: &mut Entry, grant: &Grant) -> Result<String, String> {
    let key = grant.key();
    let before = e.grants.len();
    e.grants.retain(|g| g.key() != key);
    if e.grants.len() == before {
        return Err(format!("{} has no grant {key}", e.name));
    }
    Ok(format!("{key} revoked"))
}

pub fn enable(args: &[String], on: bool) -> Res {
    change_policy(args, if on { "enable" } else { "disable" }, move |e| {
        e.enabled = on;
        Ok(if on { "enabled" } else { "disabled" }.into())
    })
}

/// The exact text to sign for a proposed policy change on an existing key, for a signer that is
/// not on this device (an enrolled external signer). A new key goes through `add --stage`.
pub fn canon(args: &[String]) -> Res {
    let name = positional(args, 0, "the key name")?;
    if has(args, "--new") {
        return Err(fail(2, "a new key is staged, not canon'd: `dawgkey add NAME --stdin --stage` prints the text to sign, then `add NAME --commit`"));
    }
    let mut e = store::entry(&name)?;
    for spec in flags(args, "--grant") {
        let g = Grant::parse(&spec)?;
        policy::grant_allowed(&e, &g)?;
        if let Some(old) = e.grant_mut(&g.key()) {
            old.enabled = true;
        } else {
            e.grants.push(g);
        }
    }
    for spec in flags(args, "--revoke") {
        let key = Grant::parse(&spec)?.key();
        e.grants.retain(|g| g.key() != key);
    }
    if has(args, "--enable") {
        e.enabled = true;
    }
    if has(args, "--disable") {
        e.enabled = false;
    }
    e.rev = match flag(args, "--rev").and_then(|r| r.parse().ok()) {
        Some(rev) => rev,
        None => policy::next_rev(&e.name, e.rev)?,
    };
    if has(args, "--json") {
        say_json(
            &json!({ "name": e.name, "rev": e.rev, "canonical": e.canonical(), "sha256": crypto::sha256_hex(e.canonical().as_bytes()) }),
        );
    } else {
        print!("{}", e.canonical());
    }
    Ok(())
}

// ---- the agent path ----

fn principal_of(args: &[String]) -> Result<(policy::Principal, String), Fail> {
    let as_ =
        flag(args, "--as").ok_or_else(|| fail(2, "--as agent:ID is required (who is asking)"))?;
    let p = policy::Principal::parse(&as_, &flags(args, "--scope"), &flags(args, "--model"))
        .map_err(|e| fail(2, e))?;
    let txn = flag(args, "--txn").unwrap_or_default();
    if has(args, "--txn") {
        check_txn(&txn).map_err(|e| fail(2, e))?;
    }
    Ok((p, txn))
}

/// The policy verdict for a use: the roster, the signature, the revision (noted as seen as soon
/// as the signature holds, whatever the verdict), the ciphertext, then the grants.
fn verdict(e: &Entry, p: &policy::Principal, txn: &str) -> Result<String, String> {
    let signers = policy::live_signers()?;
    policy::verify_entry(e, &signers)?;
    policy::rollback_check(e)?;
    store::note_rev(&e.name, e.rev)?;
    policy::verify_cipher(e)?;
    policy::decide(e, p, &signers, txn)
}

pub fn check(args: &[String]) -> Res {
    let name = positional(args, 0, "the key name")?;
    let e = store::entry(&name)?;
    let (p, txn) = principal_of(args)?;
    let v = verdict(&e, &p, &txn);
    if has(args, "--json") {
        say_json(
            &json!({ "name": name, "principal": p.labels(), "ok": v.is_ok(), "why": v.clone().unwrap_or_else(|e| e) }),
        );
    }
    match v {
        Ok(why) => {
            if !has(args, "--json") {
                println!("allowed: {why}");
            }
            Ok(())
        }
        Err(why) => Err(fail(
            3,
            if has(args, "--json") {
                String::new()
            } else {
                format!("refused: {why}")
            },
        )),
    }
}

fn env_name(name: &str) -> String {
    let body: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("DAWGKEY_{body}")
}

/// A plaintext file for a command that needs one (a PEM), private from its first byte, zeroed
/// through its own handle and removed when the command ends, or when writing it failed.
struct TempValue {
    path: std::path::PathBuf,
    file: std::fs::File,
    len: usize,
}

impl TempValue {
    fn new(value: &str) -> Result<TempValue, String> {
        std::fs::create_dir_all(paths::tmp_dir())
            .map_err(|e| format!("{}: {e}", paths::tmp_dir().display()))?;
        let path = paths::tmp_dir().join(crypto::random_id("use"));
        let file = store::create_private(&path)?;
        let mut t = TempValue {
            path,
            file,
            len: value.len(),
        };
        t.file
            .write_all(value.as_bytes())
            .and_then(|_| t.file.sync_all())
            .map_err(|e| format!("{}: {e}", t.path.display()))?;
        Ok(t)
    }
}

impl Drop for TempValue {
    fn drop(&mut self) {
        // Through the handle opened at creation: a path swapped under us is never followed.
        let _ = self.file.seek(std::io::SeekFrom::Start(0));
        let _ = self.file.write_all(&vec![0u8; self.len]);
        let _ = self.file.sync_all();
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn use_(args: &[String]) -> Res {
    let lock = store::lock()?;
    need_set_up()?;
    let split = args.iter().position(|a| a == "--").ok_or_else(|| {
        fail(
            2,
            "use NAME --as agent:ID [--scope S] [--txn ID] -- COMMAND [ARGS]",
        )
    })?;
    let (opts, cmd) = (&args[..split], &args[split + 1..]);
    if cmd.is_empty() {
        return Err(fail(2, "nothing to run after --"));
    }
    let name = positional(opts, 0, "the key name")?;
    let e = store::entry(&name)?;
    let (p, txn) = principal_of(opts)?;
    let program = cmd[0].clone();
    let why = match verdict(&e, &p, &txn) {
        Ok(why) => why,
        Err(why) => {
            store::audit(Audit {
                action: "use".into(),
                name: name.clone(),
                principal: p.labels(),
                ok: false,
                why: why.clone(),
                cmd: program,
                txn,
                ..Default::default()
            });
            return Err(fail(3, format!("refused: {why}")));
        }
    };
    let mut s = Session::default();
    let identity = unlock::identity(&mut s, Which::Agents, true).map_err(|m| fail(4, m))?;
    let (value, account) = open_payload(&identity, &name)?;
    let var = flag(opts, "--env").unwrap_or_else(|| env_name(&name));
    let mut command = Command::new(&program);
    command
        .args(&cmd[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    store::scrub(&mut command);
    if !account.is_empty() {
        command.env(format!("{var}_USER"), account.as_str());
    }
    let temp = if has(opts, "--to-file") {
        let t = TempValue::new(&value)?;
        command.env(format!("{var}_FILE"), &t.path);
        Some(t)
    } else {
        command.env(&var, value.as_str());
        None
    };
    // The child may call dawgkey itself. Release the store while it runs.
    drop(lock);
    let status = command.status();
    drop(temp);
    let _lock = store::lock()?;
    let code = match status {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            store::audit(Audit {
                action: "use".into(),
                name: name.clone(),
                principal: p.labels(),
                ok: false,
                why: format!("{why}; could not start {program}: {e}"),
                cmd: program.clone(),
                txn,
                ..Default::default()
            });
            return Err(fail(1, format!("could not start {program}: {e}")));
        }
    };
    store::audit(Audit {
        action: "use".into(),
        name,
        principal: p.labels(),
        ok: true,
        why: format!("{why}; exit {code}"),
        cmd: program,
        txn,
        ..Default::default()
    });
    if code == 0 {
        Ok(())
    } else {
        Err(fail(code.clamp(1, 255) as u8, String::new()))
    }
}

// ---- local requests ----

pub fn request(args: &[String]) -> Res {
    let name = positional(args, 0, "the key name the agent needs")?;
    check_name(&name)?;
    let kind = flag(args, "--kind").unwrap_or_else(|| "api_key".into());
    if !KINDS.contains(&kind.as_str()) {
        return Err(fail(2, format!("--kind is one of {}", KINDS.join(", "))));
    }
    let tier = flag(args, "--tier").unwrap_or_else(|| "agents".into());
    if tier != "agents" {
        return Err(fail(
            2,
            "an agent can only ask for a key in the agents tier",
        ));
    }
    let who = flag(args, "--for").unwrap_or_default();
    let mut specs = flags(args, "--grant");
    if !who.is_empty() && !specs.contains(&who) {
        specs.insert(0, who.clone());
    }
    let probe = Entry {
        name: name.clone(),
        kind: kind.clone(),
        tier: tier.clone(),
        ..Default::default()
    };
    let mut grants = Vec::new();
    for spec in specs {
        let g = Grant {
            added_at: when::now_iso(),
            ..Grant::parse(&spec)?
        };
        policy::grant_allowed(&probe, &g)?;
        grants.push(g);
    }
    let why = flag(args, "--why")
        .ok_or_else(|| fail(2, "--why TEXT: what the key is for, in plain words"))?;
    let req = Request {
        id: crypto::random_id("kr"),
        name: name.clone(),
        label: flag(args, "--label").unwrap_or_else(|| name.clone()),
        kind,
        tier,
        grants,
        why,
        asked_by: who
            .strip_prefix("agent:")
            .map(String::from)
            .unwrap_or(who.clone()),
        at: when::now_iso(),
        status: "open".into(),
    };
    if let Some(why) = metadata::refusal(&format!("{} {} {}", req.label, req.why, req.asked_by)) {
        return Err(fail(1, why));
    }
    store::ensure_dirs()?;
    store::save_request(&req)?;
    store::audit(Audit {
        action: "request".into(),
        name,
        principal: req.grants.iter().map(|g| g.key()).collect(),
        ok: true,
        why: req.id.clone(),
        ..Default::default()
    });
    println!(
        "request {} for {} ({}); recorded locally. The owner can run: dawgkey enter {}",
        req.id, req.name, req.label, req.id
    );
    Ok(())
}

pub fn requests(args: &[String]) -> Res {
    let reqs = store::requests()?;
    if has(args, "--json") {
        say_json(&json!({ "requests": reqs }));
        return Ok(());
    }
    if reqs.is_empty() {
        println!("no requests");
    }
    for r in reqs {
        println!(
            "{:<22} {:<9} {:<24} {} {} [{}]",
            r.id,
            r.status,
            r.name,
            r.kind,
            r.label,
            r.grants
                .iter()
                .map(|g| g.key())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    Ok(())
}

pub fn enter(args: &[String]) -> Res {
    let id = positional(args, 0, "the request id (dawgkey requests)")?;
    let r = store::request(&id)?;
    if r.status != "open" {
        return Err(fail(1, format!("request {id} is {}", r.status)));
    }
    println!(
        "{}: {} ({}), for {}",
        r.name,
        r.label,
        r.kind,
        r.grants
            .iter()
            .map(|g| g.key())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("why: {}", r.why);
    let mut forwarded: Vec<String> = vec![r.name.clone(), "--request".into(), id];
    forwarded.extend(args[1..].iter().cloned());
    add(&forwarded)
}

pub fn decline(args: &[String]) -> Res {
    let id = positional(args, 0, "the request id")?;
    let r = decline_request(&id, &mut Session::default())?;
    store::audit(Audit {
        action: "decline".into(),
        name: r.name.clone(),
        ok: true,
        why: id.clone(),
        ..Default::default()
    });
    println!("declined {id} ({})", r.name);
    Ok(())
}

pub(crate) fn decline_request(id: &str, session: &mut Session) -> Result<Request, Fail> {
    let mut request = store::request(id)?;
    if request.status != "open" {
        return Err(fail(1, format!("request {id} is {}", request.status)));
    }
    unlock::signer_secret(session)?;
    request.status = "declined".into();
    store::save_request(&request)?;
    Ok(request)
}

// ---- further unlocks of the owner's own secrets ----

/// `slot ls|add NAME|rm NAME`: the recovery code, or another passkey's secret, as a further way to
/// open the me identity and the signer on this device. Adding one takes an existing unlock and the
/// new passphrase (DAWGKEY_NEW_PASSPHRASE, or typed twice).
pub fn slot(args: &[String]) -> Res {
    need_set_up()?;
    match args.first().map(String::as_str) {
        Some("ls") | None => {
            let names = unlock::slot_names();
            if has(args, "--json") {
                say_json(&json!({ "slots": names }));
            } else {
                println!(
                    "first unlock, then: {}",
                    if names.is_empty() {
                        "none".into()
                    } else {
                        names.join(", ")
                    }
                );
            }
            Ok(())
        }
        Some("add") => {
            let name = positional(&args[1..], 0, "the slot name (recovery, laptop-hello, ...)")?;
            let mut s = Session::default();
            let new_pass = match std::env::var("DAWGKEY_NEW_PASSPHRASE")
                .ok()
                .filter(|v| v.len() >= 8)
            {
                Some(v) => SecretString::from(v),
                None => {
                    let a = unlock::prompt(
                        "New passphrase for this slot (8 characters or more): ",
                        Which::Me,
                    )?;
                    if a.expose_secret().chars().count() < 8 {
                        return Err(fail(2, "use at least 8 characters"));
                    }
                    let b = unlock::prompt("Type it again: ", Which::Me)?;
                    if a.expose_secret() != b.expose_secret() {
                        return Err(fail(1, "the two entries differ"));
                    }
                    a
                }
            };
            unlock::add_slot(&name, &mut s, &new_pass)?;
            store::audit(Audit {
                action: "slot-add".into(),
                name: name.clone(),
                ok: true,
                ..Default::default()
            });
            println!(
                "slot {name} added: it opens your own passwords and signs policy on this device"
            );
            Ok(())
        }
        Some("rm") => {
            let name = positional(&args[1..], 0, "the slot name")?;
            let mut s = Session::default();
            unlock::signer_secret(&mut s)?;
            unlock::remove_slot(&name)?;
            store::audit(Audit {
                action: "slot-rm".into(),
                name: name.clone(),
                ok: true,
                ..Default::default()
            });
            println!("slot {name} removed");
            Ok(())
        }
        Some(other) => Err(fail(2, format!("slot {other}: use ls, add or rm"))),
    }
}

// ---- device unlock, trust, status, audit, verify, sync ----

pub fn unlock(args: &[String], lock: bool) -> Res {
    need_set_up()?;
    if has(args, "--status") {
        println!(
            "{}",
            if unlock::device_unlock_present() {
                "unlocked for this device's jobs"
            } else {
                "locked: every use asks for the agents passphrase"
            }
        );
        return Ok(());
    }
    if !has(args, "--device") {
        return Err(fail(
            2,
            if lock {
                "lock --device"
            } else {
                "unlock --device (store the agents passphrase for this device's own jobs) or unlock --status"
            },
        ));
    }
    if lock {
        unlock::device_unlock_clear()?;
        store::audit(Audit {
            action: "lock-device".into(),
            ok: true,
            ..Default::default()
        });
        println!("locked: this device's jobs will ask for the agents passphrase again");
        return Ok(());
    }
    if !unlock::device_unlock_supported() {
        return Err(fail(1, "this platform has no OS key store dawgkey knows, so the agents passphrase is not kept here; give it to each job as DAWGKEY_AGENTS_PASSPHRASE from your own secret store"));
    }
    let mut s = Session::default();
    let pass = s.passphrase(Which::Agents, false)?;
    unlock::identity(&mut s, Which::Agents, false)?;
    unlock::device_unlock_set(&pass)?;
    store::audit(Audit {
        action: "unlock-device".into(),
        ok: true,
        ..Default::default()
    });
    println!("unlocked: this device's own jobs can now use agents keys without a prompt (DPAPI on Windows, Keychain on macOS). `dawgkey lock --device` undoes it.");
    Ok(())
}

/// The owner, with their passphrase, accepts a record or the roster as it stands after looking at it:
/// a key put back from an older copy, or a roster signed by a signer this device had not seen.
pub fn trust(args: &[String]) -> Res {
    need_set_up()?;
    let mut s = Session::default();
    let secret = unlock::signer_secret(&mut s)?;
    if has(args, "--roster") {
        let (devices, signers, roster) = trust_roster(&secret)?;
        store::audit(Audit {
            action: "trust-roster".into(),
            ok: true,
            why: format!("rev {} by {}", roster.rev, roster.signed_by),
            ..Default::default()
        });
        println!(
            "accepted the roster at rev {} (signed by {}): {} device(s), {} signer(s)",
            roster.rev, roster.signed_by, devices, signers
        );
        return device(&["ls".to_string()]);
    }
    let name = positional(args, 0, "the key name, or --roster")?;
    let e = store::entry(&name)?;
    let signers = policy::live_signers()?;
    let by = policy::verify_entry(&e, &signers)?.id.clone();
    policy::verify_cipher(&e)?;
    if e.rev <= policy::deletion_rev(&name)? {
        return Err(fail(
            1,
            "a signed deletion is newer than this key; add a fresh value",
        ));
    }
    store::reset_rev(&name, e.rev)?;
    store::audit(Audit {
        action: "trust".into(),
        name: name.clone(),
        ok: true,
        why: format!("rev {} by {by}", e.rev),
        ..Default::default()
    });
    println!(
        "{name}: accepted rev {} (signed by {by}); grants: {}",
        e.rev,
        grants_text(&e)
    );
    Ok(())
}

pub(crate) fn trust_roster(secret: &[u8]) -> Result<(usize, usize, crate::model::Roster), Fail> {
    let devices = store::devices()?;
    let signers = store::signers()?;
    let roster = store::roster()?;
    let signer = signers
        .iter()
        .find(|x| x.id == roster.signed_by)
        .ok_or_else(|| {
            fail(
                1,
                format!(
                    "the roster is signed by {:?}, which is not in it",
                    roster.signed_by
                ),
            )
        })?;
    if !signer.enabled {
        return Err(fail(1, "the roster is signed by a disabled signer"));
    }
    if !crypto::verify(
        &signer.pub_key,
        crate::model::roster_canonical(&devices, &signers, roster.rev).as_bytes(),
        &roster.signature,
    ) {
        return Err(fail(1, "the roster signature does not verify at all; re-sign it from a device that is in it: `dawgkey device add` or `rm` re-signs, or restore the store from a good copy"));
    }
    if !signers
        .iter()
        .any(|x| x.enabled && x.pub_key == crypto::public_of(secret).unwrap_or_default())
    {
        return Err(fail(1, "this device's signer is not an enabled signer of that roster, so it cannot be the one to accept it"));
    }
    store::set_roster_pin(&devices, &signers, roster.rev)?;
    Ok((devices.len(), signers.len(), roster))
}

pub fn status(args: &[String]) -> Res {
    let entries = store::entries().unwrap_or_default();
    let signers_live = policy::live_signers();
    let signers = store::signers().unwrap_or_default();
    let devices = store::devices().unwrap_or_default();
    let bad: Vec<String> = entries
        .iter()
        .filter(|e| signature_state(e, &signers_live).is_err())
        .map(|e| e.name.clone())
        .collect();
    let open = store::requests()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.status == "open")
        .count();
    let mut kinds = std::collections::BTreeMap::new();
    for e in &entries {
        *kinds.entry(e.kind.clone()).or_insert(0) += 1;
    }
    let v = json!({
        "device": store::device_name(),
        "set_up": store::is_set_up(),
        "root": paths::root(),
        "device_unlock": unlock::device_unlock_present(),
        "slots": unlock::slot_names(),
        "roster_ok": signers_live.is_ok(),
        "roster_problem": signers_live.as_ref().err().cloned().unwrap_or_default(),
        "devices": devices.iter().map(|d| json!({"name": d.name, "enabled": d.enabled, "has_agents_key": !d.agents.is_empty()})).collect::<Vec<_>>(),
        "signers": signers.iter().map(|s| json!({"id": s.id, "kind": s.kind, "enabled": s.enabled, "fingerprint": crypto::fingerprint(&s.pub_key)})).collect::<Vec<_>>(),
        "keys": entries.len(),
        "by_tier": { "agents": entries.iter().filter(|e| e.tier == "agents").count(), "me": entries.iter().filter(|e| e.tier == "me").count() },
        "by_kind": kinds,
        "disabled": entries.iter().filter(|e| !e.enabled).count(),
        "bad_signatures": bad,
        "open_requests": open,
        "store": store::git_state(),
    });
    if has(args, "--json") {
        say_json(&v);
        return Ok(());
    }
    println!(
        "DAWG Keys on {} ({})",
        v["device"].as_str().unwrap_or("?"),
        if v["set_up"].as_bool().unwrap_or(false) {
            "set up"
        } else {
            "NOT set up: dawgkey init --device NAME"
        }
    );
    println!("  root        {}", paths::root().display());
    println!("  store       {}", v["store"].as_str().unwrap_or(""));
    println!(
        "  roster      {}",
        match &signers_live {
            Ok(_) => "ok".to_string(),
            Err(e) => format!("PROBLEM: {e}"),
        }
    );
    println!(
        "  unlock      {}",
        if v["device_unlock"].as_bool().unwrap_or(false) {
            "this device's jobs can use agents keys"
        } else {
            "locked (dawgkey unlock --device)"
        }
    );
    println!(
        "  devices     {}",
        devices
            .iter()
            .map(|d| format!("{}{}", d.name, if d.enabled { "" } else { "(off)" }))
            .collect::<Vec<_>>()
            .join(" ")
    );
    println!(
        "  signers     {}",
        signers
            .iter()
            .map(|s| format!("{} [{}]", s.id, crypto::fingerprint(&s.pub_key)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "  keys        {} ({} agents, {} me; {} disabled)",
        entries.len(),
        v["by_tier"]["agents"],
        v["by_tier"]["me"],
        v["disabled"]
    );
    println!(
        "  by kind     {}",
        kinds
            .iter()
            .map(|(k, n)| format!("{k} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("  requests    {open} open");
    if !bad.is_empty() {
        println!("  BAD SIGNATURES: {}  (changed outside dawgkey, or older than this device has seen; unusable until the owner re-signs or trusts them)", bad.join(", "));
    }
    Ok(())
}

pub fn audit(args: &[String]) -> Res {
    let tail = flag(args, "--tail")
        .and_then(|n| n.parse().ok())
        .unwrap_or(50);
    let name = flag(args, "--name");
    let rows = store::audit_rows(name.as_deref(), tail);
    if has(args, "--json") {
        say_json(&json!({ "rows": rows }));
        return Ok(());
    }
    for a in rows {
        println!(
            "{} {:<8} {:<12} {:<26} {} {} {}{}",
            a.at,
            a.device,
            a.action,
            a.name,
            if a.ok { "ok " } else { "NO " },
            a.principal.join(" "),
            a.why,
            if a.cmd.is_empty() {
                String::new()
            } else {
                format!(" [{}]", a.cmd)
            }
        );
    }
    Ok(())
}

pub fn verify() -> Res {
    let entries = store::entries_strict()?;
    let signers = policy::live_signers();
    if let Err(e) = &signers {
        println!("ROSTER {e}");
    }
    let mut bad = 0;
    for e in &entries {
        match signature_state(e, &signers) {
            Ok(by) => println!("ok   {} (rev {}, by {by})", e.name, e.rev),
            Err(why) => {
                bad += 1;
                println!("BAD  {}: {why}", e.name);
            }
        }
    }
    let mut bad_deletions = false;
    if let Ok(signers) = &signers {
        for t in store::tombstones()? {
            let result = t
                .verify(signers)
                .and_then(|()| store::note_rev(&t.name, t.rev));
            if let Err(why) = result {
                println!("BAD  deletion {}: {why}", t.name);
                bad_deletions = true;
            }
        }
    }
    println!("{} key(s), {} with a bad signature", entries.len(), bad);
    if bad > 0 || bad_deletions || signers.is_err() {
        Err(fail(1, String::new()))
    } else {
        Ok(())
    }
}

pub fn sync() -> Res {
    for line in store::git_sync()? {
        println!("{line}");
    }
    Ok(())
}
