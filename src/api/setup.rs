use std::fs;
use std::path::PathBuf;

use age::secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use crate::model::{roster_canonical, Device, Roster, RosterPin, Signer};
use crate::{crypto, paths, store, when};

use super::{ApiError, Outcome, Reply};

struct Staging {
    dir: PathBuf,
    preserve: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.preserve {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

pub(super) fn run(name: &str, me: &SecretString, agents: &SecretString, join: bool) -> Reply {
    let root = paths::root();
    let parts: &[&str] = if join {
        &["identities", "device.json"]
    } else {
        &["identities", "store", "roster.pin.json", "device.json"]
    };
    let devices = store::devices().map_err(ApiError::internal)?;
    if devices.iter().any(|d| d.name == name) || (!join && !devices.is_empty()) {
        return Err(ApiError::conflict("The store already has an enrolled device. Check the device name and use setup.join to add a device."));
    }

    let mut empty = Vec::new();
    for &part in parts {
        let target = root.join(part);
        match fs::symlink_metadata(&target) {
            Ok(meta)
                if meta.is_dir() && fs::read_dir(&target).is_ok_and(|mut d| d.next().is_none()) =>
            {
                empty.push(part)
            }
            Ok(_) => return Err(ApiError::conflict(
                "Setup files already exist. Check setup status and preserve any recovery files.",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(ApiError::internal(e)),
        }
    }

    let dir = root.join(crypto::random_id(".setup"));
    fs::create_dir(&dir).map_err(ApiError::internal)?;
    let mut stage = Staging {
        dir,
        preserve: false,
    };
    let (me_secret, me_public) = crypto::new_identity();
    let (ag_secret, ag_public) = crypto::new_identity();
    let (sig_secret, sig_public) = crypto::new_signer();
    for (file, pass, secret) in [
        ("me.age", me, me_secret.expose_secret().as_bytes()),
        ("agents.age", agents, ag_secret.expose_secret().as_bytes()),
        ("signer.age", me, sig_secret.as_slice()),
    ] {
        let wrapped = crypto::wrap_with_passphrase(pass, secret).map_err(ApiError::internal)?;
        store::write_atomic(&stage.dir.join("identities").join(file), &wrapped)
            .map_err(ApiError::internal)?;
    }
    store::write_json(&stage.dir.join("device.json"), &json!({ "name": name }))
        .map_err(ApiError::internal)?;
    if !join {
        let store_dir = stage.dir.join("store");
        for subdir in ["index", "secrets", "requests", "staging"] {
            fs::create_dir_all(store_dir.join(subdir)).map_err(ApiError::internal)?;
        }
        let at = when::now_iso();
        let devices = [Device {
            name: name.into(),
            me: me_public.clone(),
            agents: ag_public.clone(),
            enabled: true,
            added_at: at.clone(),
        }];
        let signers = [Signer {
            id: name.into(),
            name: name.into(),
            kind: "device".into(),
            pub_key: sig_public.clone(),
            enabled: true,
            added_at: at.clone(),
        }];
        let canonical = roster_canonical(&devices, &signers, 1);
        let roster = Roster {
            rev: 1,
            signed_by: name.into(),
            signature: crypto::sign(&sig_secret, canonical.as_bytes())
                .map_err(ApiError::internal)?,
            updated_at: at.clone(),
        };
        let pin = RosterPin {
            rev: 1,
            sha256: crypto::sha256_hex(canonical.as_bytes()),
            signer_pubs: vec![sig_public.clone()],
            pinned_at: at,
        };
        store::write_json(&store_dir.join("devices.json"), &devices).map_err(ApiError::internal)?;
        store::write_json(&store_dir.join("signers.json"), &signers).map_err(ApiError::internal)?;
        store::write_json(&store_dir.join("roster.json"), &roster).map_err(ApiError::internal)?;
        store::write_json(&stage.dir.join("roster.pin.json"), &pin).map_err(ApiError::internal)?;
        store::git_init_at(&store_dir).map_err(ApiError::internal)?;
    }

    // Move only paths owned by setup. Preserve existing empty directories if publication fails.
    let backup = stage.dir.join("empty");
    fs::create_dir(&backup).map_err(ApiError::internal)?;
    let mut moves = Vec::new();
    let publish = (|| {
        for part in empty {
            let from = root.join(part);
            let to = backup.join(part);
            fs::rename(&from, &to)?;
            moves.push((from, to));
        }
        for part in parts {
            let from = stage.dir.join(part);
            let to = root.join(part);
            fs::rename(&from, &to)?;
            moves.push((from, to));
        }
        Ok::<_, std::io::Error>(())
    })();
    if let Err(error) = publish {
        for (from, to) in moves.into_iter().rev() {
            if fs::rename(to, from).is_err() {
                stage.preserve = true;
            }
        }
        return Err(if stage.preserve {
            ApiError::partial()
        } else {
            ApiError::internal(error)
        });
    }
    let mut reply = Outcome::new(json!({
        "device": name, "me": me_public, "agents": ag_public, "signer": sig_public,
    }));
    if join {
        reply.data["device_add_args"] =
            json!({ "name": name, "me": me_public, "agents": ag_public, "signer": sig_public });
    }
    reply.audit(if join { "init-join" } else { "init" }, "", "");
    Ok(reply)
}
