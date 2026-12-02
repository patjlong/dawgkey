//! The cryptography, all from audited crates and nothing written here: age (X25519 and
//! ChaCha20-Poly1305 for files, scrypt for passphrases) and RustCrypto's P-256 ECDSA for policy
//! signatures (the curve the owner's phone signs with in WebCrypto, so one verifier serves both).

use std::io::{Read, Write};

use age::secrecy::{ExposeSecret, SecretString};
use base64::Engine;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn unb64(s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s.trim()).map_err(|e| format!("not base64: {e}"))
}

pub fn copy_secret(p: &SecretString) -> SecretString {
    SecretString::from(p.expose_secret().to_string())
}

/// A new X25519 identity: the secret `AGE-SECRET-KEY-1...` and its public `age1...` recipient.
pub fn new_identity() -> (SecretString, String) {
    let id = age::x25519::Identity::generate();
    let public = id.to_public().to_string();
    (id.to_string(), public)
}

pub fn parse_identity(secret: &SecretString) -> Result<age::x25519::Identity, String> {
    secret
        .expose_secret()
        .trim()
        .parse::<age::x25519::Identity>()
        .map_err(|e| format!("not an age identity: {e}"))
}

pub fn parse_recipient(s: &str) -> Result<age::x25519::Recipient, String> {
    s.trim()
        .parse::<age::x25519::Recipient>()
        .map_err(|e| format!("{s:?} is not an age recipient (age1...): {e}"))
}

/// Encrypts to every recipient; any one of their identities can decrypt.
pub fn encrypt_to(
    recipients: &[age::x25519::Recipient],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    if recipients.is_empty() {
        return Err("no recipients: no enabled device holds a key for this tier".into());
    }
    encrypt_with(
        recipients.iter().map(|r| r as &dyn age::Recipient),
        plaintext,
    )
}

fn encrypt_with<'a>(
    recipients: impl Iterator<Item = &'a dyn age::Recipient>,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let enc = age::Encryptor::with_recipients(recipients).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).map_err(|e| e.to_string())?;
    w.write_all(plaintext).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

// age X25519 stanzas do not identify their recipients. Put the digest of the actual
// recipient set in a public stanza so the phone's existing ciphertext hash signs it too.
const RECIPIENT_TAG: &str = "dawgkey-recipients-v1";

struct RecipientBinding {
    digest: String,
    created: u64,
}

impl age::Recipient for RecipientBinding {
    fn wrap_file_key(
        &self,
        _: &age_core::format::FileKey,
    ) -> Result<
        (
            Vec<age_core::format::Stanza>,
            std::collections::HashSet<String>,
        ),
        age::EncryptError,
    > {
        let stanza = age_core::format::Stanza {
            tag: RECIPIENT_TAG.into(),
            args: vec![self.digest.clone(), self.created.to_string()],
            body: vec![0],
        };
        Ok((vec![stanza], Default::default()))
    }
}

fn recipient_digest(recipients: &[age::x25519::Recipient]) -> String {
    let mut keys: Vec<_> = recipients.iter().map(ToString::to_string).collect();
    keys.sort_unstable();
    keys.dedup();
    sha256_hex(keys.join("\n").as_bytes())
}

fn unix_seconds() -> Result<u64, String> {
    std::time::UNIX_EPOCH
        .elapsed()
        .map(|d| d.as_secs())
        .map_err(|e| e.to_string())
}

pub(crate) fn encrypt_staged(
    recipients: &[age::x25519::Recipient],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let binding = RecipientBinding {
        digest: recipient_digest(recipients),
        created: unix_seconds()?,
    };
    encrypt_with(
        recipients
            .iter()
            .map(|r| r as &dyn age::Recipient)
            .chain(std::iter::once(&binding as &dyn age::Recipient)),
        plaintext,
    )
}

pub(crate) fn staged_binding_valid(
    ct: &[u8],
    recipients: &[age::x25519::Recipient],
    max_age: u64,
) -> bool {
    let prefix = format!("-> {RECIPIENT_TAG} ");
    let mut bindings = ct
        .split(|&byte| byte == b'\n')
        .take_while(|line| !line.starts_with(b"--- "))
        .filter_map(|line| line.strip_prefix(prefix.as_bytes()));
    let Some((digest, created)) = bindings
        .next()
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|b| b.split_once(' '))
    else {
        return false;
    };
    let age = unix_seconds()
        .ok()
        .zip(created.parse::<u64>().ok())
        .and_then(|(now, then)| now.checked_sub(then));
    bindings.next().is_none()
        && digest == recipient_digest(recipients)
        && age.is_some_and(|n| n < max_age)
}

pub fn decrypt_with(
    identity: &age::x25519::Identity,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let dec = age::Decryptor::new(ciphertext).map_err(|e| e.to_string())?;
    let mut r = dec
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => {
                "this device's key is not among the recipients of that file".to_string()
            }
            other => other.to_string(),
        })?;
    let mut out = Zeroizing::new(Vec::new());
    r.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Wraps bytes with a passphrase (age's scrypt recipient).
pub fn wrap_with_passphrase(pass: &SecretString, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let enc = age::Encryptor::with_user_passphrase(copy_secret(pass));
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).map_err(|e| e.to_string())?;
    w.write_all(plaintext).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn unwrap_with_passphrase(
    pass: &SecretString,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let dec = age::Decryptor::new(ciphertext).map_err(|e| e.to_string())?;
    let id = age::scrypt::Identity::new(copy_secret(pass));
    let mut r = dec
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => {
                "wrong passphrase".to_string()
            }
            other => other.to_string(),
        })?;
    let mut out = Zeroizing::new(Vec::new());
    r.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// A new P-256 signing key: its 32 secret bytes and the base64 public point.
pub fn new_signer() -> (Zeroizing<Vec<u8>>, String) {
    let sk = SigningKey::random(&mut rand::rngs::OsRng);
    let pk = sk.verifying_key().to_encoded_point(false);
    (Zeroizing::new(sk.to_bytes().to_vec()), b64(pk.as_bytes()))
}

pub fn public_of(secret: &[u8]) -> Result<String, String> {
    let sk = SigningKey::from_slice(secret).map_err(|e| format!("signer key: {e}"))?;
    Ok(b64(sk.verifying_key().to_encoded_point(false).as_bytes()))
}

/// ECDSA P-256 over SHA-256, the signature as base64 r||s (WebCrypto's own layout).
pub fn sign(secret: &[u8], message: &[u8]) -> Result<String, String> {
    let sk = SigningKey::from_slice(secret).map_err(|e| format!("signer key: {e}"))?;
    let sig: Signature = sk.sign(message);
    Ok(b64(&sig.to_bytes()))
}

pub fn verify(pub_b64: &str, message: &[u8], sig_b64: &str) -> bool {
    let (Ok(pk), Ok(sig)) = (unb64(pub_b64), unb64(sig_b64)) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&pk) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A short, readable fingerprint of a public key: `3f1a 9c0d 77b2 e410`.
pub fn fingerprint(pub_b64: &str) -> String {
    let hex = sha256_hex(pub_b64.trim().as_bytes());
    hex.as_bytes()[..16]
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn random_id(prefix: &str) -> String {
    format!("{prefix}-{:x}", rand::random::<u64>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let (secret, public) = new_identity();
        let id = parse_identity(&secret).unwrap();
        let r = parse_recipient(&public).unwrap();
        let ct = encrypt_to(&[r], b"hello").unwrap();
        assert_eq!(&*decrypt_with(&id, &ct).unwrap(), b"hello");
        let (other, _) = new_identity();
        assert!(decrypt_with(&parse_identity(&other).unwrap(), &ct).is_err());

        let pass = SecretString::from("correct horse".to_string());
        let wrapped = wrap_with_passphrase(&pass, b"inner").unwrap();
        assert_eq!(&*unwrap_with_passphrase(&pass, &wrapped).unwrap(), b"inner");
        assert_eq!(
            unwrap_with_passphrase(&SecretString::from("wrong".to_string()), &wrapped).unwrap_err(),
            "wrong passphrase"
        );
    }

    #[test]
    fn signatures() {
        let (sk, pk) = new_signer();
        let sig = sign(&sk, b"policy").unwrap();
        assert!(verify(&pk, b"policy", &sig));
        assert!(!verify(&pk, b"policy changed", &sig));
        let (_, other) = new_signer();
        assert!(!verify(&other, b"policy", &sig));
        assert!(!verify(&pk, b"policy", "not base64!"));
        assert_eq!(public_of(&sk).unwrap(), pk);
        assert_eq!(fingerprint(&pk).len(), 19);
    }
}
