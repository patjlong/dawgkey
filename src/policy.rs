//! Who may use a key, decided from the signed policy and nothing else.
//!
//! A principal is the agent asking plus what it is working under: its team (from the DAWG team
//! registry, never from the caller), the scopes it names, the model it runs on. A key is usable
//! when the roster of signers verifies, the key's policy signature verifies against one of them,
//! the ciphertext on disk is the one the policy names, the revision is not older than one this
//! device has seen, the key is enabled, it is in the `agents` tier, and one enabled grant matches
//! a facet of the principal. A `money` key also needs the Treasury team and a transaction id.
//!
//! Said plainly: `--as agent:X` is what the caller says it is. Every agent on a machine runs as
//! the same user, so dawgkey cannot prove which one is asking; it records the claim in the audit
//! row, and the policy, the device unlock and the Treasury rule are the boundaries that hold.

use crate::model::{Entry, Grant, Signer, TREASURY};
use crate::{crypto, paths, store};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Principal {
    pub facets: Vec<(String, String)>,
}

impl Principal {
    /// `as_` is `agent:<id>` and nothing else; scopes and models add facets. An agent's team
    /// comes from the registry only; an agent the registry does not know has no team.
    pub fn parse(as_: &str, scopes: &[String], models: &[String]) -> Result<Principal, String> {
        let who = Grant::parse(as_).map_err(|e| format!("--as: {e}"))?;
        if who.kind != "agent" {
            return Err(format!("--as names the agent asking (agent:ID), not a {}; scopes go in --scope, and a team is the registry's to say", who.kind));
        }
        let mut facets = vec![(who.kind.clone(), who.id.clone())];
        if let Some(team) = team_of(&who.id) {
            facets.push(("team".into(), team));
        }
        for s in scopes {
            facets.push(("scope".into(), s.clone()));
        }
        for m in models {
            facets.push(("model".into(), m.clone()));
        }
        for (_, id) in &facets {
            if id.is_empty()
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._:/-@".contains(c))
            {
                return Err(format!("{id:?} may use letters, digits and . _ : / - @"));
            }
        }
        facets.dedup();
        Ok(Principal { facets })
    }

    pub fn has(&self, kind: &str, id: &str) -> bool {
        self.facets.iter().any(|(k, i)| k == kind && i == id)
    }

    pub fn is_treasury(&self) -> bool {
        self.has("team", TREASURY)
    }

    pub fn labels(&self) -> Vec<String> {
        self.facets
            .iter()
            .map(|(k, i)| format!("{k}:{i}"))
            .collect()
    }
}

/// The team an agent belongs to in the DAWG team registry (`~/.dawg/team.json`). A registry that
/// is missing or unreadable gives no team to anyone (fail closed).
pub fn team_of(agent_id: &str) -> Option<String> {
    let text = std::fs::read_to_string(paths::team_registry()).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("agents")?
        .as_array()?
        .iter()
        .find(|a| a.get("id").and_then(|x| x.as_str()) == Some(agent_id))
        .and_then(|a| a.get("team").and_then(|t| t.as_str()).map(String::from))
        .filter(|t| !t.is_empty())
}

/// The signers this device trusts right now: the roster, checked and pinned.
pub fn live_signers() -> Result<Vec<Signer>, String> {
    store::roster_checked().map(|(_, s)| s)
}

/// The signer that signed this entry's policy, when the signature verifies.
pub fn verify_entry<'a>(entry: &Entry, signers: &'a [Signer]) -> Result<&'a Signer, String> {
    if entry.signature.is_empty() || entry.signed_by.is_empty() {
        return Err("the policy is unsigned".into());
    }
    let signer = signers
        .iter()
        .find(|s| s.id == entry.signed_by)
        .ok_or_else(|| format!("signer {:?} is not enrolled", entry.signed_by))?;
    if !signer.enabled {
        return Err(format!("signer {:?} is disabled", signer.id));
    }
    if crypto::verify(
        &signer.pub_key,
        entry.canonical().as_bytes(),
        &entry.signature,
    ) {
        Ok(signer)
    } else {
        Err(format!("the policy signature by {:?} does not verify: the index record was changed outside dawgkey", signer.id))
    }
}

/// The age file on disk is the one the signed policy names.
pub fn verify_cipher(entry: &Entry) -> Result<(), String> {
    let bytes = store::read_payload(&entry.name)?;
    if crypto::sha256_hex(&bytes) == entry.cipher {
        Ok(())
    } else {
        Err(format!("the ciphertext under {} is not the one its policy was signed for: an older or foreign age file was put there", entry.name))
    }
}

/// A record older than one this device already accepted is a restore or a replay, not a policy.
pub fn rollback_check(entry: &Entry) -> Result<(), String> {
    let deleted = deletion_rev(&entry.name)?;
    let seen = store::seen_rev(&entry.name).max(deleted);
    if entry.rev < seen || (deleted > 0 && entry.rev == deleted) {
        return Err(format!(
            "{} is at rev {} but this device already saw rev {seen}: an older record put back (`dawgkey trust {}` after you have checked its grants)",
            entry.name, entry.rev, entry.name
        ));
    }
    Ok(())
}

pub(crate) fn deletion_rev(name: &str) -> Result<u64, String> {
    let Some(t) = store::tombstone(name)? else {
        return Ok(0);
    };
    t.verify(&live_signers()?)?;
    store::note_rev(name, t.rev)?;
    Ok(t.rev)
}

pub(crate) fn next_rev(name: &str, rev: u64) -> Result<u64, String> {
    rev.max(deletion_rev(name)?)
        .max(store::seen_rev(name))
        .checked_add(1)
        .ok_or_else(|| "the revision limit was reached".into())
}

/// Everything a reader checks before trusting an index record: the roster, the signature, the
/// ciphertext and the revision. The revision is noted as seen as soon as the signature and roster
/// hold, whatever the verdict after that. Returns the signer id.
pub fn verify_live(entry: &Entry) -> Result<String, String> {
    let signers = live_signers()?;
    let signer = verify_entry(entry, &signers)?.id.clone();
    rollback_check(entry)?;
    store::note_rev(&entry.name, entry.rev)?;
    verify_cipher(entry)?;
    Ok(signer)
}

/// A grant may be put on this key: a `money` key goes only to the Treasury team or its agents.
pub fn grant_allowed(entry: &Entry, g: &Grant) -> Result<(), String> {
    if entry.kind != "money" {
        return Ok(());
    }
    let ok = match g.kind.as_str() {
        "team" => g.id == TREASURY,
        "agent" => team_of(&g.id).as_deref() == Some(TREASURY),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{} is a money key: only team:{TREASURY} or an agent on that team may hold a grant on it", entry.name))
    }
}

/// Why this principal may use the key (the matching grant), or why not. Pure: the caller
/// supplies the trusted signers and has run the rollback and cipher checks.
pub fn decide(
    entry: &Entry,
    p: &Principal,
    signers: &[Signer],
    txn: &str,
) -> Result<String, String> {
    verify_entry(entry, signers)?;
    if !entry.enabled {
        return Err(format!("{} is disabled", entry.name));
    }
    if entry.tier != "agents" {
        return Err(format!(
            "{} is in the {} tier: the owner's own, never handed to an agent",
            entry.name, entry.tier
        ));
    }
    if entry.kind == "money" {
        if !p.is_treasury() {
            return Err(format!(
                "{} is a money key: only the {TREASURY} team may use it",
                entry.name
            ));
        }
        if txn.is_empty() {
            return Err(format!(
                "{} is a money key: name the transaction request with --txn",
                entry.name
            ));
        }
    }
    let hit = entry
        .grants
        .iter()
        .filter(|g| g.enabled)
        .find(|g| p.has(&g.kind, &g.id));
    match hit {
        Some(g) => Ok(format!("grant {}", g.key())),
        None => Err(format!(
            "no grant on {} for {}",
            entry.name,
            p.labels().join(" ")
        )),
    }
}

/// Signs an entry's policy with this device's signer, bumping its revision first. The signer must
/// be in the checked roster. The caller writes the record and then notes the revision.
pub fn sign_here(entry: &mut Entry, session: &mut crate::unlock::Session) -> Result<(), String> {
    let secret = crate::unlock::signer_secret(session)?;
    let public = crypto::public_of(&secret)?;
    let device = store::device_name();
    let signers = live_signers()?;
    let me = signers
        .iter()
        .find(|s| s.pub_key == public)
        .ok_or_else(|| format!("this device's signer ({device}) is not in the roster; add it from another device with `dawgkey device add`"))?;
    if !me.enabled {
        return Err(format!("signer {} is disabled", me.id));
    }
    let id = me.id.clone();
    sign_with(entry, &secret, &id)
}

/// Signs an entry with an already unlocked signer secret, bumping the revision past anything
/// this device has seen. Nothing is written or noted here.
pub fn sign_with(entry: &mut Entry, secret: &[u8], signer_id: &str) -> Result<(), String> {
    entry.rev = next_rev(&entry.name, entry.rev)?;
    entry.signature = crypto::sign(secret, entry.canonical().as_bytes())?;
    entry.signed_by = signer_id.to_string();
    entry.updated_at = crate::when::now_iso();
    entry.updated_by = store::device_name();
    Ok(())
}

/// Applies a signature made elsewhere (the owner's phone) over the exact canonical text, for the
/// revision it names. The signer must be enabled in the checked roster and the text must match
/// to the byte; the revision must be newer than the record's and than any this device has seen.
pub fn sign_from(
    entry: &mut Entry,
    signer_id: &str,
    signature: &str,
    rev: u64,
) -> Result<(), String> {
    let signers = live_signers()?;
    let signer = signers
        .iter()
        .find(|s| s.id == signer_id)
        .ok_or_else(|| format!("signer {signer_id:?} is not enrolled"))?;
    if !signer.enabled {
        return Err(format!("signer {signer_id:?} is disabled"));
    }
    if rev <= entry.rev && entry.rev != 0 {
        return Err(format!(
            "rev {rev} is not newer than the current rev {}",
            entry.rev
        ));
    }
    if rev <= store::seen_rev(&entry.name).max(deletion_rev(&entry.name)?) {
        return Err(format!(
            "rev {rev} is not newer than rev {} this device already saw",
            store::seen_rev(&entry.name)
        ));
    }
    let mut next = entry.clone();
    next.rev = rev;
    if !crypto::verify(&signer.pub_key, next.canonical().as_bytes(), signature) {
        return Err("the signature does not cover this exact policy: sign the text `dawgkey canon` (or `add --stage`) prints, unchanged".into());
    }
    entry.rev = rev;
    entry.signature = signature.to_string();
    entry.signed_by = signer_id.to_string();
    entry.updated_at = crate::when::now_iso();
    entry.updated_by = signer_id.to_string();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(kind: &str, grants: &[&str]) -> (Entry, Vec<Signer>) {
        let (sk, pk) = crypto::new_signer();
        let mut e = Entry {
            name: "x/y".into(),
            kind: kind.into(),
            tier: "agents".into(),
            enabled: true,
            rev: 1,
            cipher: "c".into(),
            ..Default::default()
        };
        for g in grants {
            e.grants.push(Grant::parse(g).unwrap());
        }
        e.signed_by = "laptop".into();
        e.signature = crypto::sign(&sk, e.canonical().as_bytes()).unwrap();
        let signers = vec![Signer {
            id: "laptop".into(),
            pub_key: pk,
            enabled: true,
            ..Default::default()
        }];
        (e, signers)
    }

    #[test]
    fn grants_decide() {
        let (e, s) = signed("api_key", &["agent:it-ops", "scope:publish"]);
        let p = Principal {
            facets: vec![("agent".into(), "it-ops".into())],
        };
        assert_eq!(decide(&e, &p, &s, "").unwrap(), "grant agent:it-ops");
        let q = Principal {
            facets: vec![
                ("agent".into(), "other".into()),
                ("scope".into(), "publish".into()),
            ],
        };
        assert_eq!(decide(&e, &q, &s, "").unwrap(), "grant scope:publish");
        let r = Principal {
            facets: vec![("agent".into(), "other".into())],
        };
        assert!(decide(&e, &r, &s, "").unwrap_err().starts_with("no grant"));
    }

    #[test]
    fn tamper_disable_tier_and_money() {
        let (mut e, s) = signed("api_key", &["agent:it-ops"]);
        let p = Principal {
            facets: vec![("agent".into(), "it-ops".into())],
        };
        e.grants.push(Grant::parse("agent:intruder").unwrap());
        assert!(decide(&e, &p, &s, "")
            .unwrap_err()
            .contains("does not verify"));
        e.grants.pop();
        e.cipher = "other".into();
        assert!(decide(&e, &p, &s, "")
            .unwrap_err()
            .contains("does not verify"));
        e.cipher = "c".into();
        e.enabled = false;
        assert!(decide(&e, &p, &s, "").is_err());

        let (me, s2) = signed("password", &["agent:it-ops"]);
        let mut me = me;
        me.tier = "me".into();
        assert!(decide(&me, &p, &s2, "").is_err());

        let (m, s3) = signed("money", &["team:treasury"]);
        let teller = Principal {
            facets: vec![
                ("agent".into(), "treasury-teller".into()),
                ("team".into(), "treasury".into()),
            ],
        };
        assert!(decide(&m, &teller, &s3, "").unwrap_err().contains("--txn"));
        assert_eq!(
            decide(&m, &teller, &s3, "tx-1").unwrap(),
            "grant team:treasury"
        );
        let earner = Principal {
            facets: vec![
                ("agent".into(), "earner".into()),
                ("team".into(), "earners".into()),
            ],
        };
        assert!(decide(&m, &earner, &s3, "tx-1")
            .unwrap_err()
            .contains("treasury"));
        assert!(grant_allowed(&m, &Grant::parse("scope:trade").unwrap()).is_err());
        assert!(grant_allowed(&m, &Grant::parse("team:treasury").unwrap()).is_ok());
    }

    #[test]
    fn unenrolled_or_disabled_signer() {
        let (e, mut s) = signed("api_key", &["agent:it-ops"]);
        let p = Principal {
            facets: vec![("agent".into(), "it-ops".into())],
        };
        s[0].enabled = false;
        assert!(decide(&e, &p, &s, "").unwrap_err().contains("disabled"));
        assert!(decide(&e, &p, &[], "")
            .unwrap_err()
            .contains("not enrolled"));
    }

    #[test]
    fn a_caller_is_an_agent_and_names_no_team() {
        let p = Principal::parse("agent:nobody", &["s".into()], &["m".into()]).unwrap();
        assert!(!p.is_treasury());
        assert_eq!(p.labels(), vec!["agent:nobody", "scope:s", "model:m"]);
        assert!(Principal::parse("agent:bad id", &[], &[]).is_err());
        assert!(Principal::parse("team:treasury", &[], &[])
            .unwrap_err()
            .contains("agent:ID"));
        assert!(Principal::parse("scope:x", &[], &[]).is_err());
    }
}
