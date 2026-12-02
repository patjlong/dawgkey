//! Reading and writing the store on disk. The synced part (`store/`) holds only public keys,
//! ciphertext and signed metadata, so a private Git repository can carry it. What this device
//! has accepted (the roster pin, the revisions seen) stays outside it.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::model::{
    check_id, check_name, file_stem, roster_canonical, Audit, Device, Entry, Request, Roster,
    RosterPin, Signer, Tombstone,
};
use crate::{crypto, paths, when};

/// Keep the handle open for the whole operation. The OS releases its lock after a crash.
pub fn lock() -> Result<fs::File, String> {
    let root = paths::root();
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".store.lock"))
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(file)
}

pub fn ensure_dirs() -> Result<(), String> {
    for d in [
        paths::root(),
        paths::identities(),
        paths::store(),
        paths::secrets_dir(),
        paths::index_dir(),
        paths::staging_dir(),
        paths::requests_dir(),
        paths::tmp_dir(),
    ] {
        fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    Ok(())
}

pub fn is_set_up() -> bool {
    paths::identities().join("agents.age").is_file() && paths::device_file().is_file()
}

/// Every child process dawgkey starts gets this: the passphrase variables never reach git, ssh,
/// PowerShell, `security` or their hooks and descendants.
pub fn scrub(cmd: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("DAWGKEY_") && upper != "DAWGKEY_HOME" {
            cmd.env_remove(name);
        }
    }
    cmd
}

pub fn read_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// A file only this user can read, from its first byte (mode 0600 on Unix; Windows inherits the
/// user profile's ACL). `create_new` so a planted file or link at the path is refused.
pub fn create_private(path: &Path) -> Result<fs::File, String> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes whole or not at all: a private temporary file beside the target, then a rename, which
/// replaces the target in one step on Windows and Unix alike (the original is never deleted first).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp-{:x}", rand::random::<u64>()));
    let written = (|| {
        let mut f = create_private(&tmp)?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_atomic(path, format!("{text}\n").as_bytes())
}

// ---- devices, signers and the roster ----

pub fn devices() -> Result<Vec<Device>, String> {
    read_json(&paths::devices_file())
}
pub fn signers() -> Result<Vec<Signer>, String> {
    read_json(&paths::signers_file())
}
pub fn roster() -> Result<Roster, String> {
    read_json(&paths::roster_file())
}
pub fn roster_pin() -> Result<RosterPin, String> {
    read_json(&paths::roster_pin_file())
}

/// The roster as it stands, with the signature on it checked and this device's pin honoured:
/// the signature must verify against an enabled signer in the roster, and when this device has a
/// pin, that signer must be one the pinned roster already had enabled (so adding a signer takes
/// one of the owner's signatures, a disabled signer cannot re-enable itself, and a roster rewritten by
/// someone else is refused here). A device with no pin yet (a fresh clone) accepts the first
/// roster it sees and pins it.
pub fn roster_checked() -> Result<(Vec<Device>, Vec<Signer>), String> {
    let devices = devices()?;
    let signers = signers()?;
    let roster = roster()?;
    if roster.signature.is_empty() {
        return Err("the roster of devices and signers is unsigned: `dawgkey trust --roster` on a device with the owner's passphrase".into());
    }
    let signer = signers
        .iter()
        .find(|s| s.id == roster.signed_by)
        .ok_or_else(|| {
            format!(
                "the roster is signed by {:?}, which is not in it",
                roster.signed_by
            )
        })?;
    if !signer.enabled {
        return Err(format!(
            "the roster is signed by {:?}, a disabled signer",
            roster.signed_by
        ));
    }
    let text = roster_canonical(&devices, &signers, roster.rev);
    if !crypto::verify(&signer.pub_key, text.as_bytes(), &roster.signature) {
        return Err("the roster signature does not verify: devices.json or signers.json was changed outside dawgkey (`dawgkey device ls`, then `dawgkey trust --roster` if that is right)".into());
    }
    let sha = crypto::sha256_hex(text.as_bytes());
    let pin = roster_pin()?;
    if pin.sha256.is_empty() {
        set_roster_pin(&devices, &signers, roster.rev)?;
        return Ok((devices, signers));
    }
    if pin.sha256 == sha {
        return Ok((devices, signers));
    }
    if roster.rev <= pin.rev {
        return Err(format!("the roster is rev {} but this device already accepted rev {}: an older or replayed roster (`dawgkey trust --roster` after `dawgkey device ls`)", roster.rev, pin.rev));
    }
    if !pin.signer_pubs.contains(&signer.pub_key) {
        return Err(format!("the roster changed and was signed by {:?}, a signer this device had not accepted before (`dawgkey device ls`, then `dawgkey trust --roster` if that is right)", signer.id));
    }
    set_roster_pin(&devices, &signers, roster.rev)?;
    Ok((devices, signers))
}

pub fn set_roster_pin(devices: &[Device], signers: &[Signer], rev: u64) -> Result<(), String> {
    let text = roster_canonical(devices, signers, rev);
    write_json(
        &paths::roster_pin_file(),
        &RosterPin {
            rev,
            sha256: crypto::sha256_hex(text.as_bytes()),
            signer_pubs: signers
                .iter()
                .filter(|s| s.enabled)
                .map(|s| s.pub_key.clone())
                .collect(),
            pinned_at: when::now_iso(),
        },
    )
}

/// Writes devices.json, signers.json and a roster signed with `secret` (whose public key must be
/// an enabled signer), bumping the roster revision, and pins it here.
pub fn save_roster(devices: &[Device], signers: &[Signer], secret: &[u8]) -> Result<(), String> {
    let public = crypto::public_of(secret)?;
    let me = signers
        .iter()
        .find(|s| s.pub_key == public && s.enabled)
        .ok_or("this device's signer is not an enabled signer of the roster it is signing")?;
    let rev = roster().map(|r| r.rev).unwrap_or(0) + 1;
    let text = roster_canonical(devices, signers, rev);
    let signature = crypto::sign(secret, text.as_bytes())?;
    write_json(&paths::devices_file(), &devices)?;
    write_json(&paths::signers_file(), &signers)?;
    write_json(
        &paths::roster_file(),
        &Roster {
            rev,
            signed_by: me.id.clone(),
            signature,
            updated_at: when::now_iso(),
        },
    )?;
    set_roster_pin(devices, signers, rev)
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct DeviceFile {
    name: String,
}

pub fn device_name() -> String {
    read_json::<DeviceFile>(&paths::device_file())
        .map(|d| d.name)
        .unwrap_or_default()
}
pub fn set_device_name(name: &str) -> Result<(), String> {
    write_json(&paths::device_file(), &DeviceFile { name: name.into() })
}

// ---- revisions this device has seen (no rollback) ----

pub fn seen_rev(name: &str) -> u64 {
    read_json::<std::collections::BTreeMap<String, u64>>(&paths::seen_file())
        .ok()
        .and_then(|m| m.get(name).copied())
        .unwrap_or(0)
}

pub fn note_rev(name: &str, rev: u64) -> Result<(), String> {
    let mut m: std::collections::BTreeMap<String, u64> = read_json(&paths::seen_file())?;
    let cur = m.get(name).copied().unwrap_or(0);
    if rev > cur {
        m.insert(name.to_string(), rev);
        write_json(&paths::seen_file(), &m)?;
    }
    Ok(())
}

pub fn reset_rev(name: &str, rev: u64) -> Result<(), String> {
    let mut m: std::collections::BTreeMap<String, u64> = read_json(&paths::seen_file())?;
    m.insert(name.to_string(), rev);
    write_json(&paths::seen_file(), &m)
}

// ---- entries ----

fn index_path(name: &str) -> PathBuf {
    paths::index_dir().join(format!("{}.json", file_stem(name)))
}

pub fn payload_path(name: &str) -> PathBuf {
    paths::secrets_dir().join(format!("{}.age", file_stem(name)))
}

pub fn staged_payload_path(name: &str) -> PathBuf {
    paths::staging_dir().join(format!("{}.age", file_stem(name)))
}

pub fn staged_entry_path(name: &str) -> PathBuf {
    paths::staging_dir().join(format!("{}.json", file_stem(name)))
}

fn read_entries(strict: bool) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    let dir = paths::index_dir();
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !strict => return Ok(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if paths::store().is_dir() {
                Ok(out)
            } else {
                Err(format!("{}: {e}", dir.display()))
            }
        }
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for e in rd {
        let p = match e {
            Ok(e) => e.path(),
            Err(why) if strict => return Err(format!("{}: {why}", dir.display())),
            Err(_) => continue,
        };
        if p.extension().and_then(|x| x.to_str()) == Some("json") {
            match read_json::<Entry>(&p) {
                Ok(entry) if !entry.name.is_empty() => out.push(entry),
                Ok(_) if strict => return Err(format!("{} names no key", p.display())),
                Ok(_) => {}
                Err(why) if strict => return Err(why),
                Err(why) => eprintln!("dawgkey: skipping {}: {why}", p.display()),
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Every readable index record; an unreadable one is said on stderr and skipped (listing).
pub fn entries() -> Result<Vec<Entry>, String> {
    read_entries(false)
}

/// Every index record, or an error naming the first thing that could not be read (anything that
/// rewrites the store).
pub fn entries_strict() -> Result<Vec<Entry>, String> {
    read_entries(true)
}

pub fn entry_exists(name: &str) -> bool {
    index_path(name).is_file()
}

pub fn entry(name: &str) -> Result<Entry, String> {
    check_name(name)?;
    let path = index_path(name);
    if !path.is_file() {
        return Err(format!("no key named {name:?}"));
    }
    let e: Entry = read_json(&path)?;
    if e.name != name {
        return Err(format!(
            "{} names {:?}, not {name:?}",
            path.display(),
            e.name
        ));
    }
    Ok(e)
}

pub fn save_entry(e: &Entry) -> Result<(), String> {
    check_name(&e.name)?;
    write_json(&index_path(&e.name), e)
}

fn tombstone_dir() -> PathBuf {
    paths::store().join("tombstones")
}

fn tombstone_path(name: &str) -> PathBuf {
    tombstone_dir().join(format!("{}.json", file_stem(name)))
}

pub(crate) fn tombstone(name: &str) -> Result<Option<Tombstone>, String> {
    check_name(name)?;
    let path = tombstone_path(name);
    let t: Tombstone = read_json(&path)?;
    if t.name.is_empty() && !path.exists() {
        return Ok(None);
    }
    if t.name != name || t.rev == 0 {
        return Err("invalid deletion record".into());
    }
    Ok(Some(t))
}

pub(crate) fn tombstones() -> Result<Vec<Tombstone>, String> {
    let dir = match fs::read_dir(tombstone_dir()) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut records = Vec::new();
    for item in dir {
        let path = item.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or("invalid deletion filename")?;
            if let Some(t) = tombstone(&stem.replace('~', "/"))? {
                records.push(t);
            }
        }
    }
    Ok(records)
}

pub(crate) fn save_tombstone(t: &Tombstone) -> Result<(), String> {
    write_json(&tombstone_path(&t.name), t)
}

pub fn remove_entry(name: &str) -> Result<(), String> {
    check_name(name)?;
    for p in [index_path(name), payload_path(name)] {
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    Ok(())
}

pub fn read_payload(name: &str) -> Result<Vec<u8>, String> {
    let p = payload_path(name);
    fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn write_payload(name: &str, bytes: &[u8]) -> Result<(), String> {
    write_atomic(&payload_path(name), bytes)
}

/// A staged value (phone flow): the ciphertext and the unsigned draft record, kept apart from the
/// live store until a signature for exactly that draft arrives. Ten minutes at most.
pub const STAGE_SECS: u64 = 600;

pub fn write_staged(e: &Entry, ct: &[u8]) -> Result<(), String> {
    fs::create_dir_all(paths::staging_dir())
        .map_err(|x| format!("{}: {x}", paths::staging_dir().display()))?;
    write_atomic(&staged_payload_path(&e.name), ct)?;
    write_json(&staged_entry_path(&e.name), e)
}

pub fn read_staged(name: &str) -> Result<(Entry, Vec<u8>), String> {
    let ep = staged_entry_path(name);
    let cp = staged_payload_path(name);
    if !ep.is_file() || !cp.is_file() {
        return Err(format!(
            "nothing is staged for {name}: run `dawgkey add {name} --stage` first"
        ));
    }
    let age = fs::metadata(&ep)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    if age.is_none_or(|age| age >= std::time::Duration::from_secs(STAGE_SECS)) {
        let _ = clear_staged(name);
        return Err(format!("the staged value for {name} is older than {} minutes and was discarded: stage it again", STAGE_SECS / 60));
    }
    let e: Entry = read_json(&ep)?;
    if e.name != name {
        return Err(format!("{} names {:?}, not {name:?}", ep.display(), e.name));
    }
    let ct = fs::read(&cp).map_err(|x| format!("{}: {x}", cp.display()))?;
    Ok((e, ct))
}

pub fn clear_staged(name: &str) -> Result<(), String> {
    for p in [staged_entry_path(name), staged_payload_path(name)] {
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Ok(())
}

// ---- requests ----

fn request_path(id: &str) -> PathBuf {
    paths::requests_dir().join(format!("{id}.json"))
}

pub fn requests() -> Result<Vec<Request>, String> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(paths::requests_dir()) else {
        return Ok(out);
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) == Some("json") {
            if let Ok(r) = read_json::<Request>(&p) {
                if check_id(&r.id).is_ok() {
                    out.push(r);
                }
            }
        }
    }
    out.sort_by(|a, b| b.at.cmp(&a.at));
    Ok(out)
}

pub fn request(id: &str) -> Result<Request, String> {
    check_id(id)?;
    let p = request_path(id);
    if !p.is_file() {
        return Err(format!("no request {id}"));
    }
    let request: Request = read_json(&p)?;
    if request.id != id {
        return Err(format!("request file does not match request {id}"));
    }
    Ok(request)
}

pub fn save_request(r: &Request) -> Result<(), String> {
    check_id(&r.id)?;
    write_json(&request_path(&r.id), r)
}

// ---- audit ----

/// Appends one row. Best effort: a key use must not fail because the log could not be written,
/// but the failure is said on stderr.
pub fn audit(row: Audit) {
    if let Err(e) = append_audit(row) {
        eprintln!(
            "dawgkey: audit row not written to {}: {e}",
            paths::audit_file().display()
        );
    }
}

pub(crate) fn append_audit(mut row: Audit) -> Result<(), String> {
    if row.at.is_empty() {
        row.at = when::now_iso();
    }
    if row.device.is_empty() {
        row.device = device_name();
    }
    let line = serde_json::to_string(&row).map_err(|e| e.to_string())?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths::audit_file())
        .and_then(|mut f| writeln!(f, "{line}"))
        .map_err(|e| e.to_string())
}

pub fn audit_rows(name: Option<&str>, tail: usize) -> Vec<Audit> {
    let text = fs::read_to_string(paths::audit_file()).unwrap_or_default();
    let rows: Vec<Audit> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Audit>(l).ok())
        .filter(|r| name.is_none_or(|n| r.name == n))
        .collect();
    let skip = rows.len().saturating_sub(tail);
    rows.into_iter().skip(skip).collect()
}

// ---- git sync ----

fn git(args: &[&str]) -> Result<String, String> {
    git_at(&paths::store(), args)
}

pub(crate) fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .stdin(Stdio::null())
        .env_remove("GIT_DIR")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    scrub(&mut cmd);
    cmd
}

fn git_at(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = git_command(dir)
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text.trim().to_string())
    } else {
        Err(format!("git {}: {}", args.join(" "), text.trim()))
    }
}

pub fn git_init() -> Result<String, String> {
    if paths::store().join(".git").is_dir() {
        return Ok("store is already a git repo".into());
    }
    git_init_at(&paths::store())?;
    Ok("store is now a git repo (add a private remote, then `dawgkey sync`)".into())
}

pub(crate) fn git_init_at(dir: &Path) -> Result<(), String> {
    git_at(dir, &["init", "-q"])?;
    let _ = git_at(dir, &["config", "user.name", "dawgkey"]);
    let _ = git_at(dir, &["config", "user.email", "dawgkey@local"]);
    write_atomic(&dir.join(".gitattributes"), b"* -text\n")?;
    write_atomic(&dir.join(".gitignore"), b"staging/\n")
}

pub(crate) fn note_sync() -> Result<String, String> {
    let now = when::now_iso();
    write_json(&paths::root().join("last-sync.json"), &now)?;
    Ok(now)
}

pub(crate) fn last_sync() -> Option<String> {
    read_json(&paths::root().join("last-sync.json"))
        .ok()
        .flatten()
}

/// Commits what changed, then pulls with rebase and pushes when a remote exists.
pub fn git_sync() -> Result<Vec<String>, String> {
    if !paths::store().join(".git").is_dir() {
        return Err(
            "the store is not a git repo: run `dawgkey init` on the first device, or clone it here"
                .into(),
        );
    }
    let mut said = Vec::new();
    git(&["add", "-A"])?;
    let staged = git(&["diff", "--cached", "--name-only"])?;
    if !staged.is_empty() {
        git(&[
            "commit",
            "-q",
            "-m",
            &format!("dawgkey {} {}", device_name(), when::now_iso()),
        ])?;
        said.push(format!("committed {} file(s)", staged.lines().count()));
    } else {
        said.push("nothing new to commit".into());
    }
    let remotes = git(&["remote"])?;
    if remotes.is_empty() {
        said.push(
            "no remote set: `git -C <store-directory> remote add origin <private-repository>`"
                .into(),
        );
        return Ok(said);
    }
    match git(&["pull", "-q", "--rebase", "--autostash"]) {
        Ok(_) => said.push("pulled".into()),
        Err(e) => {
            return Err(format!(
                "{e}\nThe store is left as it is; fix the conflict in {} and sync again.",
                paths::store().display()
            ))
        }
    }
    git(&["push", "-q"])?;
    said.push("pushed".into());
    let _ = note_sync();
    Ok(said)
}

pub fn git_state() -> String {
    if !paths::store().join(".git").is_dir() {
        return "not a git repo".into();
    }
    let dirty = git(&["status", "--porcelain"])
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let remote = git(&["remote"]).map(|s| !s.is_empty()).unwrap_or(false);
    format!(
        "git repo, {}{}",
        if dirty {
            "changes not yet synced"
        } else {
            "clean"
        },
        if remote { "" } else { ", no remote" }
    )
}
