//! Unlocking this device's identities and signer. A passphrase comes from, in this order: an
//! environment variable (tests, and scheduled jobs that fetch it from the OS store themselves),
//! the device unlock store (the agents passphrase only, set once with `dawgkey unlock --device`),
//! or a prompt on the terminal. Never from a file in the clear: on a platform with no OS key
//! store the device unlock is refused.

use std::io::{IsTerminal, Write};
use std::process::{Command, Stdio};

use age::secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{crypto, paths, store};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Me,
    Agents,
}

impl Which {
    pub fn file(self) -> &'static str {
        match self {
            Which::Me => "me.age",
            Which::Agents => "agents.age",
        }
    }
    pub fn env(self) -> &'static str {
        match self {
            Which::Me => "DAWGKEY_ME_PASSPHRASE",
            Which::Agents => "DAWGKEY_AGENTS_PASSPHRASE",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Which::Me => "your passphrase",
            Which::Agents => "the agents passphrase",
        }
    }
}

/// Passphrases found once per command, so one `add` asks once.
#[derive(Default)]
pub struct Session {
    me: Option<SecretString>,
    agents: Option<SecretString>,
    stdin_only: bool,
}

impl Session {
    pub(crate) fn machine(me: Option<SecretString>, agents: Option<SecretString>) -> Self {
        Self {
            me,
            agents,
            stdin_only: true,
        }
    }

    pub fn passphrase(
        &mut self,
        which: Which,
        allow_device_unlock: bool,
    ) -> Result<SecretString, String> {
        let slot = match which {
            Which::Me => &mut self.me,
            Which::Agents => &mut self.agents,
        };
        if let Some(p) = slot {
            return Ok(crypto::copy_secret(p));
        }
        if self.stdin_only {
            return Err("missing stdin passphrase".into());
        }
        let from_env = std::env::var(which.env())
            .ok()
            .filter(|v| !v.is_empty())
            .map(SecretString::from);
        let found = from_env.or_else(|| {
            if which == Which::Agents && allow_device_unlock {
                device_unlock_get()
            } else {
                None
            }
        });
        let p = match found {
            Some(p) => p,
            None => prompt(&format!("Enter {}: ", which.label()), which)?,
        };
        *slot = Some(crypto::copy_secret(&p));
        Ok(p)
    }

    /// For `init`: a new passphrase, typed twice (or taken from the environment variable).
    pub fn new_passphrase(&mut self, which: Which) -> Result<SecretString, String> {
        if self.stdin_only {
            return self.passphrase(which, false);
        }
        if let Some(v) = std::env::var(which.env()).ok().filter(|v| !v.is_empty()) {
            let p = SecretString::from(v);
            self.remember(which, &p);
            return Ok(p);
        }
        let a = prompt(
            &format!("Choose {} (8 characters or more): ", which.label()),
            which,
        )?;
        if a.expose_secret().chars().count() < 8 {
            return Err("use at least 8 characters".into());
        }
        let b = prompt("Type it again: ", which)?;
        if a.expose_secret() != b.expose_secret() {
            return Err("the two entries differ".into());
        }
        self.remember(which, &a);
        Ok(a)
    }

    fn remember(&mut self, which: Which, p: &SecretString) {
        let slot = match which {
            Which::Me => &mut self.me,
            Which::Agents => &mut self.agents,
        };
        *slot = Some(crypto::copy_secret(p));
    }
}

pub fn prompt(label: &str, which: Which) -> Result<SecretString, String> {
    if !std::io::stdin().is_terminal() {
        return Err(format!(
            "{}is needed and there is no terminal to ask on. Set {} for this run{}.",
            label
                .trim_end_matches(": ")
                .trim_end_matches(' ')
                .to_string()
                + " ",
            which.env(),
            if which == Which::Agents {
                ", or run `dawgkey unlock --device` once on this device"
            } else {
                ""
            }
        ));
    }
    rpassword::prompt_password(label)
        .map(SecretString::from)
        .map_err(|e| format!("could not read the passphrase: {e}"))
}

/// The wrapped copies of one secret: `<stem>.age` (the first unlock) and `<stem>.<slot>.age`, one per
/// further unlock (a recovery code, another passkey). Any one of them opens with its own passphrase.
fn wrapped_copies(stem: &str) -> Vec<std::path::PathBuf> {
    let dir = paths::identities();
    let mut out = vec![dir.join(format!("{stem}.age"))];
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut extra: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                n.starts_with(&format!("{stem}."))
                    && n.ends_with(".age")
                    && n != format!("{stem}.age")
            })
            .collect();
        extra.sort();
        out.extend(extra);
    }
    out
}

/// Unwraps one of the copies of `stem` with the passphrase: the first that opens.
fn unwrap_any(stem: &str, pass: &SecretString) -> Result<Zeroizing<Vec<u8>>, String> {
    let copies = wrapped_copies(stem);
    let mut tried = 0;
    for p in &copies {
        let Ok(ct) = std::fs::read(p) else { continue };
        tried += 1;
        match crypto::unwrap_with_passphrase(pass, &ct) {
            Ok(plain) => return Ok(plain),
            Err(e) if e == "wrong passphrase" => continue,
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    if tried == 0 {
        return Err(format!(
            "{} is missing: run `dawgkey init --device NAME` on this device first",
            copies[0].display()
        ));
    }
    Err("wrong passphrase".into())
}

/// This device's `me` or `agents` identity, unlocked.
pub fn identity(
    session: &mut Session,
    which: Which,
    allow_device_unlock: bool,
) -> Result<age::x25519::Identity, String> {
    let stem = which.file().trim_end_matches(".age");
    let pass = session.passphrase(which, allow_device_unlock)?;
    let plain = unwrap_any(stem, &pass)?;
    let text = SecretString::from(
        String::from_utf8(plain.to_vec())
            .map_err(|_| "the identity file is not text".to_string())?,
    );
    crypto::parse_identity(&text)
}

/// This device's policy signing key, unlocked by the owner's own passphrase (any of its unlocks).
pub fn signer_secret(session: &mut Session) -> Result<Zeroizing<Vec<u8>>, String> {
    let pass = session.passphrase(Which::Me, false)?;
    unwrap_any("signer", &pass)
}

/// The names of the further unlocks of the owner's own secrets (besides the first).
pub fn slot_names() -> Vec<String> {
    wrapped_copies("me")
        .iter()
        .skip(1)
        .filter_map(|p| {
            p.file_name().and_then(|n| n.to_str()).map(|n| {
                n.trim_start_matches("me.")
                    .trim_end_matches(".age")
                    .to_string()
            })
        })
        .collect()
}

pub fn check_slot_name(name: &str) -> Result<(), String> {
    if !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        Ok(())
    } else {
        Err(format!(
            "slot name {name:?}: lower case letters, digits and -, like recovery or laptop-hello"
        ))
    }
}

/// A further unlock for the owner's own secrets: the me identity and the signer, wrapped again with a new
/// passphrase (a recovery code, or the secret another passkey makes). Needs an existing unlock.
pub fn add_slot(name: &str, session: &mut Session, new_pass: &SecretString) -> Result<(), String> {
    check_slot_name(name)?;
    let pass = session.passphrase(Which::Me, false)?;
    let me = unwrap_any("me", &pass)?;
    let signer = unwrap_any("signer", &pass)?;
    let dir = paths::identities();
    for (stem, plain) in [("me", &me), ("signer", &signer)] {
        let path = dir.join(format!("{stem}.{name}.age"));
        if path.exists() {
            return Err(format!("slot {name:?} exists; remove it first"));
        }
        let ct = crypto::wrap_with_passphrase(new_pass, plain)?;
        store::write_atomic(&path, &ct)?;
    }
    Ok(())
}

pub fn remove_slot(name: &str) -> Result<(), String> {
    check_slot_name(name)?;
    let dir = paths::identities();
    let mut removed = 0;
    for stem in ["me", "signer"] {
        let path = dir.join(format!("{stem}.{name}.age"));
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            removed += 1;
        }
    }
    if removed == 0 {
        return Err(format!("no slot named {name:?}"));
    }
    Ok(())
}

// ---- the device unlock store ----

pub fn device_unlock_supported() -> bool {
    cfg!(any(target_os = "windows", target_os = "macos"))
}

pub fn device_unlock_present() -> bool {
    if cfg!(target_os = "macos") {
        keychain_read().is_some()
    } else {
        paths::unlock_file().is_file()
    }
}

/// The agents passphrase this device stored for its own jobs, if any.
pub fn device_unlock_get() -> Option<SecretString> {
    if cfg!(target_os = "macos") {
        return keychain_read().map(SecretString::from);
    }
    if !cfg!(target_os = "windows") {
        return None;
    }
    let blob = std::fs::read_to_string(paths::unlock_file()).ok()?;
    dpapi(false, blob.trim()).ok().map(SecretString::from)
}

pub fn device_unlock_set(pass: &SecretString) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        return keychain_write(pass);
    }
    if !cfg!(target_os = "windows") {
        return Err("this platform has no OS key store dawgkey knows, so the agents passphrase is not kept here; give it to each job as DAWGKEY_AGENTS_PASSPHRASE from your own secret store".into());
    }
    let body = dpapi(true, pass.expose_secret())?;
    store::write_atomic(&paths::unlock_file(), body.as_bytes())
}

pub fn device_unlock_clear() -> Result<(), String> {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("security");
        cmd.args(["delete-generic-password", "-s", &keychain_service()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let out = store::scrub(&mut cmd)
            .output()
            .map_err(|e| format!("security: {e}"))?;
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        // Success, or "could not be found" (nothing was stored), are the only two outcomes that
        // mean the item is gone; anything else is reported, never assumed.
        if out.status.success() || err.contains("could not be found") {
            return Ok(());
        }
        return Err(format!("the Keychain item was not removed: {}", err.trim()));
    }
    match std::fs::remove_file(paths::unlock_file()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", paths::unlock_file().display())),
    }
}

/// One Keychain item per store root, so two stores under one account never share or clobber it.
fn keychain_service() -> String {
    let root = paths::root().to_string_lossy().to_string();
    format!(
        "dawgkey-agents-{}",
        &crypto::sha256_hex(root.as_bytes())[..12]
    )
}

fn keychain_read() -> Option<String> {
    let mut cmd = Command::new("security");
    cmd.args(["find-generic-password", "-s", &keychain_service(), "-w"])
        .stderr(Stdio::null());
    let out = store::scrub(&mut cmd).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim_end_matches(['\r', '\n']).to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Writes through `security -i` (commands on stdin), so the passphrase never sits on a command line.
fn keychain_write(pass: &SecretString) -> Result<(), String> {
    let user = std::env::var("USER").unwrap_or_else(|_| "pat".into());
    let value = pass.expose_secret();
    if value.contains('\'') || value.contains('\n') {
        return Err(
            "the agents passphrase may not contain a single quote or a line break on macOS".into(),
        );
    }
    let script = format!(
        "add-generic-password -U -a '{user}' -s {} -w '{value}'\n",
        keychain_service()
    );
    let mut cmd = Command::new("security");
    cmd.arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = store::scrub(&mut cmd)
        .spawn()
        .map_err(|e| format!("security: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("security: no stdin")?
        .write_all(script.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "security: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Windows DPAPI through PowerShell, no FFI and nothing on a command line. Both directions cross
/// the pipe as base64, because the console's own encoding (IBM437 here) would mangle anything
/// outside ASCII. `protect` takes the passphrase and gives the DPAPI blob; the reverse gives the
/// passphrase back. Needs PowerShell in full language mode (constrained language mode cannot call
/// ProtectedData); the error names that case.
fn dpapi(protect: bool, input: &str) -> Result<String, String> {
    const ENTROPY: &str = "[Text.Encoding]::UTF8.GetBytes('dawgkey-v1')";
    let script = if protect {
        format!(
            "$in=[Console]::In.ReadToEnd().Trim(); Add-Type -AssemblyName System.Security; \
             [Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Protect([Convert]::FromBase64String($in), {ENTROPY}, 'CurrentUser'))"
        )
    } else {
        format!(
            "$in=[Console]::In.ReadToEnd().Trim(); Add-Type -AssemblyName System.Security; \
             [Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($in), {ENTROPY}, 'CurrentUser'))"
        )
    };
    let fed = if protect {
        crypto::b64(input.as_bytes())
    } else {
        input.trim().to_string()
    };
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = store::scrub(&mut cmd)
        .spawn()
        .map_err(|e| format!("powershell: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("powershell: no stdin")?
        .write_all(fed.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let why = if err.contains("language mode") || err.contains("ConstrainedLanguage") {
            "PowerShell runs in constrained language mode here, so DPAPI cannot be reached; set DAWGKEY_AGENTS_PASSPHRASE for this job instead".to_string()
        } else {
            format!("DPAPI failed: {}", err.lines().next().unwrap_or("").trim())
        };
        return Err(why);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if protect {
        Ok(text)
    } else {
        String::from_utf8(crypto::unb64(&text)?)
            .map_err(|_| "the unlocked passphrase is not text".to_string())
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip() {
        let blob = dpapi(true, "pass phrase").unwrap();
        assert_ne!(blob, "pass phrase");
        assert_eq!(dpapi(false, &blob).unwrap(), "pass phrase");
        // Anything outside ASCII survives the console's own code page.
        let odd = "pässe phrasé 密码 🔑";
        assert_eq!(dpapi(false, &dpapi(true, odd).unwrap()).unwrap(), odd);
    }
}
