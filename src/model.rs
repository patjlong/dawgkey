//! The records DAWG Keys keeps, and the canonical texts the signatures cover: one per key's
//! policy (which binds the ciphertext by its hash), one for the roster of devices and signers.

use serde::{Deserialize, Serialize};

use crate::crypto;

pub const KINDS: [&str; 5] = ["password", "api_key", "token", "money", "note"];
pub const TIERS: [&str; 2] = ["agents", "me"];
pub const GRANT_KINDS: [&str; 4] = ["scope", "agent", "model", "team"];
/// The team that alone may hold a grant on a `money` key.
pub const TREASURY: &str = "treasury";

/// One of the owner's devices: its two age recipients (public keys). A phone has neither (it only signs).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Device {
    pub name: String,
    pub me: String,
    pub agents: String,
    pub added_at: String,
    pub enabled: bool,
}

/// A public key that may sign a policy: a device's signer (unlocked by the owner's passphrase) or
/// the owner's phone (WebCrypto P-256, non-extractable, behind his passkey).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Signer {
    pub id: String,
    pub name: String,
    /// `device` or `phone`.
    pub kind: String,
    /// Base64 of the 65-byte uncompressed SEC1 point (what WebCrypto exports as "raw").
    pub pub_key: String,
    pub added_at: String,
    pub enabled: bool,
}

/// The signature over the roster (devices.json and signers.json). A new roster is valid only when
/// an enabled signer of the previous roster signed it, so nobody adds a device or a signer to the
/// store without the owner's passphrase or an external signer.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Roster {
    pub rev: u64,
    pub signed_by: String,
    pub signature: String,
    pub updated_at: String,
}

/// The exact text a roster signature covers.
pub fn roster_canonical(devices: &[Device], signers: &[Signer], rev: u64) -> String {
    let mut d: Vec<&Device> = devices.iter().collect();
    d.sort_by(|a, b| a.name.cmp(&b.name));
    let mut s: Vec<&Signer> = signers.iter().collect();
    s.sort_by(|a, b| a.id.cmp(&b.id));
    let mut out = format!("dawgkey-roster-v1\nrev={rev}\n");
    for x in d {
        out.push_str(&format!(
            "device={}|{}|{}|{}\n",
            x.name,
            x.me,
            x.agents,
            if x.enabled { "on" } else { "off" }
        ));
    }
    for x in s {
        out.push_str(&format!(
            "signer={}|{}|{}|{}\n",
            x.id,
            x.kind,
            x.pub_key,
            if x.enabled { "on" } else { "off" }
        ));
    }
    out
}

/// What this device last accepted as the roster, kept outside the synced store.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RosterPin {
    pub rev: u64,
    pub sha256: String,
    /// The public keys of the enabled signers in that roster: a newer roster must be signed by one of them.
    pub signer_pubs: Vec<String>,
    pub pinned_at: String,
}

/// Who may use a key: a scope (a mandate on the mini), an agent id, a model id or a team.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default)]
pub struct Grant {
    pub kind: String,
    pub id: String,
    pub enabled: bool,
    pub added_at: String,
    pub note: String,
}

impl Grant {
    pub fn parse(spec: &str) -> Result<Grant, String> {
        let (kind, id) = spec.split_once(':').ok_or_else(|| {
            format!("a grant is kind:id, such as agent:it-ops or scope:publish, not {spec:?}")
        })?;
        if !GRANT_KINDS.contains(&kind) {
            return Err(format!(
                "grant kind {kind:?} is not one of {}",
                GRANT_KINDS.join(", ")
            ));
        }
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._:/-@".contains(c))
        {
            return Err(format!(
                "grant id {id:?} may use letters, digits and . _ : / - @"
            ));
        }
        Ok(Grant {
            kind: kind.into(),
            id: id.into(),
            enabled: true,
            ..Default::default()
        })
    }

    pub fn key(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }
}

/// The index record of one key: everything but the value, with the signed policy. The policy
/// names the ciphertext by its hash, so an older or fabricated age file under the same name is
/// refused.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Entry {
    pub name: String,
    pub label: String,
    pub kind: String,
    pub url: String,
    pub tags: Vec<String>,
    pub tier: String,
    pub enabled: bool,
    /// Policy revision; every signed change bumps it, and a device never accepts a lower one.
    pub rev: u64,
    /// sha256 (hex) of the age file this policy was signed for.
    pub cipher: String,
    pub grants: Vec<Grant>,
    /// The device names whose recipients the value is encrypted to.
    pub devices: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub updated_by: String,
    /// The signer id and base64 r||s ECDSA P-256 signature over `canonical()`.
    pub signed_by: String,
    pub signature: String,
}

impl Entry {
    /// The exact text a policy signature covers. External signers must use the same encoding.
    pub fn canonical(&self) -> String {
        let mut grants: Vec<&Grant> = self.grants.iter().collect();
        grants.sort_by_key(|g| g.key());
        let mut s = format!(
            "dawgkey-policy-v1\nname={}\nkind={}\ntier={}\nenabled={}\nrev={}\ncipher={}\n",
            self.name, self.kind, self.tier, self.enabled, self.rev, self.cipher
        );
        for g in grants {
            s.push_str(&format!(
                "grant={}={}\n",
                g.key(),
                if g.enabled { "on" } else { "off" }
            ));
        }
        s
    }

    pub fn grant_mut(&mut self, key: &str) -> Option<&mut Grant> {
        self.grants.iter_mut().find(|g| g.key() == key)
    }
}

/// A signed deletion, kept separately so restoring an old index and ciphertext cannot replace it.
#[derive(Serialize, Deserialize, Default)]
pub(crate) struct Tombstone {
    pub name: String,
    pub rev: u64,
    pub signed_by: String,
    pub signature: String,
}

impl Tombstone {
    pub fn canonical(&self) -> String {
        format!(
            "dawgkey-tombstone-v1\nname={}\nrev={}\n",
            self.name, self.rev
        )
    }

    pub fn verify(&self, signers: &[Signer]) -> Result<(), String> {
        let signer = signers
            .iter()
            .find(|s| s.enabled && s.id == self.signed_by)
            .ok_or("the deletion signer is not enabled in the roster")?;
        if !crypto::verify(
            &signer.pub_key,
            self.canonical().as_bytes(),
            &self.signature,
        ) {
            return Err("the deletion signature does not verify".into());
        }
        Ok(())
    }
}

/// What the age file holds, as JSON. The name inside is checked against the name asked for, so
/// one key's ciphertext copied over another's is refused even before the hash is.
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Payload {
    pub name: String,
    pub value: String,
    /// The username, email or account id the value belongs to. Inside the ciphertext, like the
    /// value, never in the index.
    pub account: String,
}

/// A locally stored request for the owner to review.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Request {
    pub id: String,
    pub name: String,
    pub label: String,
    pub kind: String,
    pub tier: String,
    pub grants: Vec<Grant>,
    pub why: String,
    pub asked_by: String,
    pub at: String,
    /// `open`, `entered`, `declined`.
    pub status: String,
}

/// One audit row. Never carries a value.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Audit {
    pub at: String,
    pub device: String,
    pub action: String,
    pub name: String,
    pub principal: Vec<String>,
    pub ok: bool,
    pub why: String,
    pub cmd: String,
    pub txn: String,
}

pub(crate) fn valid_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub(crate) fn name_suggestion(name: &str, device: bool) -> Option<String> {
    let mut fixed = String::new();
    for c in name.trim().bytes().map(|b| b.to_ascii_lowercase() as char) {
        let c = if c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || c == '-'
            || (!device && "._/".contains(c))
        {
            c
        } else {
            '-'
        };
        if !device
            && ((fixed.is_empty() && !c.is_ascii_alphanumeric())
                || (matches!(c, '.' | '/') && fixed.ends_with(c)))
        {
            continue;
        }
        fixed.push(c);
        if fixed.len() == if device { 32 } else { 64 } {
            break;
        }
    }
    let fixed = fixed.trim_end_matches('/').to_string();
    (fixed != name && !fixed.is_empty()).then_some(fixed)
}

/// A key name: lower case, `a-z 0-9 . _ / -`, starting with a letter or digit, at most 64 chars.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._/-".contains(c))
        && !name.contains("..")
        && !name.contains("//")
        && !name.ends_with('/');
    if ok {
        Ok(())
    } else {
        let suggestion = name_suggestion(name, false)
            .map(|s| format!("; try {s:?}"))
            .unwrap_or_default();
        Err(format!("key name {name:?}: lower case letters, digits, . _ / and -, like brokerage/api or personal/login{suggestion}"))
    }
}

/// The file name for a key: `/` becomes `~`, a character no name may contain, so two names never
/// share a file.
pub fn file_stem(name: &str) -> String {
    name.replace('/', "~")
}

/// A short id of dawgkey's own making (`kr-...`, `p-...`): letters, digits and dashes only.
pub fn check_id(id: &str) -> Result<(), String> {
    if !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        Ok(())
    } else {
        Err(format!("{id:?} is not an id dawgkey made"))
    }
}

/// A transaction id for a money use: letters, digits and . _ : - only, never a flag.
pub fn check_txn(txn: &str) -> Result<(), String> {
    if !txn.is_empty()
        && txn.len() <= 64
        && !txn.starts_with('-')
        && txn
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
    {
        Ok(())
    } else {
        Err(format!(
            "--txn {txn:?}: a transaction id uses letters, digits and . _ : -"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_is_sorted_and_stable() {
        let mut e = Entry {
            name: "brokerage/api".into(),
            kind: "money".into(),
            tier: "agents".into(),
            enabled: true,
            rev: 3,
            cipher: "abc".into(),
            ..Default::default()
        };
        e.grants.push(Grant::parse("team:treasury").unwrap());
        e.grants.push(Grant {
            enabled: false,
            ..Grant::parse("agent:treasury-teller").unwrap()
        });
        assert_eq!(
            e.canonical(),
            "dawgkey-policy-v1\nname=brokerage/api\nkind=money\ntier=agents\nenabled=true\nrev=3\ncipher=abc\ngrant=agent:treasury-teller=off\ngrant=team:treasury=on\n"
        );
    }

    #[test]
    fn roster_text() {
        let d = vec![
            Device {
                name: "mini".into(),
                me: "age1b".into(),
                agents: "age1c".into(),
                enabled: true,
                ..Default::default()
            },
            Device {
                name: "laptop".into(),
                me: "age1a".into(),
                enabled: true,
                ..Default::default()
            },
        ];
        let s = vec![
            Signer {
                id: "phone".into(),
                kind: "phone".into(),
                pub_key: "P".into(),
                enabled: true,
                ..Default::default()
            },
            Signer {
                id: "laptop".into(),
                kind: "device".into(),
                pub_key: "L".into(),
                enabled: false,
                ..Default::default()
            },
        ];
        assert_eq!(roster_canonical(&d, &s, 2), "dawgkey-roster-v1\nrev=2\ndevice=laptop|age1a||on\ndevice=mini|age1b|age1c|on\nsigner=laptop|device|L|off\nsigner=phone|phone|P|on\n");
    }

    #[test]
    fn names_ids_and_txns() {
        assert!(check_name("brokerage/api").is_ok());
        assert!(check_name("personal/login").is_ok());
        assert!(check_name("a_/b").is_ok() && check_name("a/_b").is_ok());
        assert_ne!(file_stem("a_/b"), file_stem("a/_b"));
        assert_eq!(file_stem("brokerage/api"), "brokerage~api");
        assert!(check_name("Bad Name").is_err());
        assert!(check_name("../x").is_err());
        assert!(check_name("a//b").is_err());
        assert!(check_name("a~b").is_err());
        assert!(check_name("").is_err());
        assert!(Grant::parse("agent:it-ops").is_ok());
        assert!(Grant::parse("user:x").is_err());
        assert!(Grant::parse("nocolon").is_err());
        assert!(check_id("p-1791859879").is_ok());
        assert!(check_id("p-1; rm -rf /").is_err());
        assert!(check_txn("tx-42").is_ok());
        assert!(check_txn("--to-file").is_err());
        assert!(check_txn("").is_err());
    }
}
