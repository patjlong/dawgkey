//! Where DAWG Keys lives. `DAWGKEY_HOME` overrides the root (tests use a temporary folder).
//!
//! ```text
//! ~/.dawg/keys/
//!   device.json             this device's name
//!   identities/me.age       this device's `me` identity, wrapped with the owner's passphrase
//!   identities/agents.age   this device's `agents` identity, wrapped with the agents passphrase
//!   identities/signer.age   this device's policy signing key, wrapped with the owner's passphrase
//!   device.unlock           the agents passphrase, protected by the OS (DPAPI; Keychain on macOS)
//!   roster.pin.json         the roster (devices and signers) this device last accepted
//!   seen.json               the highest policy revision this device has seen per key
//!   .store.lock             OS advisory lock for commands that read or change the store
//!   last-sync.json          the last successful remote sync on this device
//!   audit.jsonl             this device's audit rows (never a value)
//!   tmp/                    short-lived files `use --to-file` hands to a command
//!   store/                  the synced part (a git repo): only public keys and ciphertext
//!     devices.json          every device's public keys
//!     signers.json          every public key that may sign a policy
//!     roster.json           the signature over devices.json and signers.json
//!     secrets/<name>.age    the encrypted value (a / in the name is a ~ in the file name)
//!     index/<name>.json     the label, kind, tier and signed policy, with the ciphertext's hash
//!     tombstones/<name>.json  a signed deletion and its revision
//!     staging/              a value entered but not yet signed for (phone flow), minutes at most
//!     requests/<id>.json    "needs a key" requests from agents
//! ```

use std::path::PathBuf;

pub fn home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_root() -> PathBuf {
    home_dir().join(".dawg").join("keys")
}

pub fn root() -> PathBuf {
    std::env::var_os("DAWGKEY_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(default_root)
}

/// A store somewhere other than the real one (tests), where a test registry may be used.
fn is_test_store() -> bool {
    match std::env::var_os("DAWGKEY_HOME") {
        None => false,
        Some(p) => {
            let p = PathBuf::from(p);
            let same = |a: &PathBuf, b: &PathBuf| {
                a.canonicalize()
                    .ok()
                    .zip(b.canonicalize().ok())
                    .map(|(x, y)| x == y)
                    .unwrap_or(a == b)
            };
            !same(&p, &default_root())
        }
    }
}

pub fn store() -> PathBuf {
    root().join("store")
}
pub fn identities() -> PathBuf {
    root().join("identities")
}
pub fn device_file() -> PathBuf {
    root().join("device.json")
}
pub fn unlock_file() -> PathBuf {
    root().join("device.unlock")
}
pub fn roster_pin_file() -> PathBuf {
    root().join("roster.pin.json")
}
pub fn seen_file() -> PathBuf {
    root().join("seen.json")
}
pub fn audit_file() -> PathBuf {
    root().join("audit.jsonl")
}
pub fn tmp_dir() -> PathBuf {
    root().join("tmp")
}
pub fn devices_file() -> PathBuf {
    store().join("devices.json")
}
pub fn signers_file() -> PathBuf {
    store().join("signers.json")
}
pub fn roster_file() -> PathBuf {
    store().join("roster.json")
}
pub fn secrets_dir() -> PathBuf {
    store().join("secrets")
}
pub fn index_dir() -> PathBuf {
    store().join("index")
}
pub fn staging_dir() -> PathBuf {
    store().join("staging")
}
pub fn requests_dir() -> PathBuf {
    store().join("requests")
}

/// The DAWG team registry (`dawgos`), read to learn which team an agent is on. Fixed to
/// `~/.dawg/team.json` for the real store; only a test store (one under a `DAWGKEY_HOME` that is
/// not the real root) may point elsewhere with `DAWG_TEAM_JSON`, so a caller cannot bring its own
/// membership to the real store.
pub fn team_registry() -> PathBuf {
    if is_test_store() {
        if let Some(p) = std::env::var_os("DAWG_TEAM_JSON") {
            return PathBuf::from(p);
        }
    }
    home_dir().join(".dawg").join("team.json")
}
