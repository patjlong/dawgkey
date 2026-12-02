//! The machine protocol through the binary. Every process uses an isolated store.

use std::fs::{self, FileTimes, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime};

use dawgkey::{
    crypto,
    model::{roster_canonical, Device, Entry, Roster, Signer},
};
use serde_json::{json, Value};

const ME: &str = "api-sentinel-owner-71dc";
const AGENTS: &str = "api-sentinel-agents-826f";
const NEW: &str = "api-sentinel-new-93f0";
const VALUE: &str = "api-sentinel-value-a401";
const ACCOUNT: &str = "api-sentinel-account-b512";
const SENTINELS: [&str; 5] = [ME, AGENTS, NEW, VALUE, ACCOUNT];

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let path = std::env::temp_dir().join(crypto::random_id("dawgkey-api-test"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dawgkey"));
        command
            .env("DAWGKEY_HOME", &self.0)
            .env("DAWG_TEAM_JSON", self.0.join("inactive-team.json"))
            .env("DAWGKEY_ME_PASSPHRASE", ME)
            .env("DAWGKEY_AGENTS_PASSPHRASE", AGENTS)
            .env("DAWGKEY_NEW_PASSPHRASE", NEW);
        command
    }

    fn start(&self, cli: &[&str], input: &[u8]) -> Child {
        let mut child = self
            .command()
            .args(cli)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child
    }

    fn human(&self, cli: &[&str], input: &str) -> Output {
        self.start(cli, input.as_bytes())
            .wait_with_output()
            .unwrap()
    }

    fn human_ok(&self, cli: &[&str], input: &str) -> String {
        let out = self.human(cli, input);
        assert!(
            out.status.success(),
            "{cli:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn api_raw(&self, bytes: &[u8]) -> Output {
        self.start(&["api"], bytes).wait_with_output().unwrap()
    }

    fn call(&self, op: &str, args: Value, secrets: Value) -> Value {
        let out = self.api_raw(&request(op, args, secrets));
        self.read_reply(Some(op), out)
    }

    fn read_reply(&self, op: Option<&str>, out: Output) -> Value {
        assert!(out.status.success(), "{op:?}: status {}", out.status);
        assert!(out.stderr.is_empty(), "{op:?} wrote stderr");
        let mut reply: Value = serde_json::from_slice(&out.stdout).expect("one JSON response");
        assert_eq!(reply["v"], 1);
        assert_eq!(reply["op"].as_str(), op);
        let plaintext = if op == Some("keys.reveal") && reply["ok"] == true {
            let data = reply["data"].as_object_mut().unwrap();
            Some((
                data.remove("value").unwrap(),
                data.remove("account").unwrap(),
            ))
        } else {
            None
        };
        let response = reply.to_string();
        let audit = fs::read_to_string(self.0.join("audit.jsonl")).unwrap_or_default();
        for sentinel in SENTINELS {
            assert!(
                !response.contains(sentinel),
                "{op:?} leaked a sentinel in the reply"
            );
            assert!(
                !audit.contains(sentinel),
                "{op:?} leaked a sentinel in the audit"
            );
        }
        if let Some((value, account)) = plaintext {
            reply["data"]["value"] = value;
            reply["data"]["account"] = account;
        }
        reply
    }

    fn ok(&self, op: &str, args: Value) -> Value {
        let reply = self.call(op, args, secrets());
        assert_eq!(reply["ok"], true, "{op}: {reply}");
        assert!(reply["warnings"].is_array());
        reply["data"].clone()
    }

    fn error(&self, op: &str, args: Value, secret_fields: Value, code: &str) -> Value {
        let reply = self.call(op, args, secret_fields);
        assert_eq!(reply["ok"], false, "{op}: {reply}");
        assert_eq!(reply["error"]["code"], code, "{op}: {reply}");
        assert!(reply["error"]["hint"].is_string());
        reply
    }

    fn setup(&self, name: &str) {
        self.ok("setup.init", json!({ "device": name }));
    }

    fn store(&self) -> PathBuf {
        self.0.join("store")
    }

    fn index(&self, name: &str) -> PathBuf {
        self.store()
            .join("index")
            .join(format!("{}.json", name.replace('/', "~")))
    }

    fn payload(&self, name: &str) -> PathBuf {
        self.store()
            .join("secrets")
            .join(format!("{}.age", name.replace('/', "~")))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn secrets() -> Value {
    json!({ "me": ME, "agents": AGENTS, "new": NEW, "value": VALUE })
}

fn request(op: &str, args: Value, secrets: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({ "v": 1, "op": op, "args": args, "secrets": secrets })).unwrap()
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn ask(home: &Home, name: &str) -> String {
    let output = home.human_ok(
        &[
            "request",
            name,
            "--why",
            "Needed for a test",
            "--no-card",
            "--for",
            "agent:ops",
        ],
        "",
    );
    output.split_whitespace().nth(1).unwrap().into()
}

#[test]
fn every_operation_and_secret_leak_check() {
    let first = Home::new();
    let joined = Home::new();
    let remote = Home::new();
    git(&remote.0, &["init", "--bare", "-q"]);

    let v = first.ok("meta.version", json!({}));
    assert_eq!(v["api_versions"], json!([1]));
    assert_eq!(v["platform"], std::env::consts::OS);
    assert_eq!(v["store_root"], json!(first.0));
    assert_eq!(first.ok("setup.status", json!({}))["set_up"], false);
    assert_eq!(
        first.ok(
            "setup.validate_name",
            json!({ "kind": "device", "name": "laptop" })
        )["valid"],
        true
    );
    first.setup("laptop");
    let status = first.ok("setup.status", json!({}));
    assert_eq!(status["roster_ok"], true);
    assert_eq!(status["locked"], true);
    assert_eq!(status["keys_count"], 0);
    assert!(status["remote_url"].is_null());
    assert!(status["last_sync"].is_null());

    let add = json!({ "name": "example/api", "kind": "api_key", "account": ACCOUNT,
        "tags": ["ops"], "grants": ["agent:ops"] });
    let proposal = first.ok("keys.preview", json!({ "op": "keys.add", "args": add }));
    assert_eq!(proposal["exact"], false);
    assert!(proposal.get("canonical").is_none());
    assert_eq!(proposal["tier"], "agents");
    assert_eq!(proposal["grants"][0]["id"], "ops");
    let stored = first.ok("keys.add", add);
    let listing = first.ok("keys.list", json!({}));
    assert_eq!(listing["keys"][0]["name"], "example/api");
    assert_eq!(listing["keys"][0]["signature_ok"], true);
    assert!(listing["keys"][0].get("account").is_none());
    assert!(listing["keys"][0]["last_used"].is_null());
    let shown = first.ok("keys.show", json!({ "name": "example/api" }));
    assert_eq!(stored["signed_canonical"], shown["canonical"]);
    assert_eq!(shown["key"]["tags"][0], "ops");

    let replacement = json!({ "name": "example/api", "kind": "api_key", "replace": true });
    let preview = first.ok(
        "keys.preview",
        json!({ "op": "keys.add", "args": replacement }),
    );
    assert_eq!(preview["exact"], false);
    assert!(preview.get("canonical").is_none());
    first.ok("keys.add", replacement);
    let log_before = fs::read(first.0.join("audit.jsonl")).unwrap();
    let value = first.ok("keys.reveal", json!({ "name": "example/api" }));
    assert_eq!(value, json!({ "value": VALUE, "account": ACCOUNT }));
    assert_eq!(fs::read(first.0.join("audit.jsonl")).unwrap(), log_before);
    let changed = first.ok(
        "keys.add",
        json!({
            "name": "example/api", "kind": "api_key", "replace": true, "account": "",
        }),
    );
    assert_eq!(changed["rev"], 3);
    assert_eq!(
        first.ok("keys.reveal", json!({ "name": "example/api" }))["account"],
        ""
    );

    for (op, args) in [
        (
            "keys.grant",
            json!({ "name": "example/api", "subject": "scope:ops", "note": "read access" }),
        ),
        (
            "keys.revoke",
            json!({ "name": "example/api", "subject": "agent:ops" }),
        ),
        ("keys.disable", json!({ "name": "example/api" })),
        ("keys.enable", json!({ "name": "example/api" })),
    ] {
        let preview = first.ok("keys.preview", json!({ "op": op, "args": args }));
        assert_eq!(preview["exact"], true);
        let result = first.ok(op, args);
        assert_eq!(result["signed_canonical"], preview["canonical"]);
    }
    let shown = first.ok("keys.show", json!({ "name": "example/api" }));
    assert_eq!(shown["key"]["grants"][0]["note"], "read access");
    let rows = first.ok("audit.list", json!({ "name": "example/api", "tail": 2 }));
    assert_eq!(rows["rows"].as_array().unwrap().len(), 2);
    assert_eq!(rows["rows"][0]["action"], "disable");
    assert!(rows["rows"][0]["time"].is_string());

    let enter = ask(&first, "needs/key");
    let decline = ask(&first, "unused/key");
    let rows = first.ok("requests.list", json!({}));
    assert_eq!(rows["requests"].as_array().unwrap().len(), 2);
    assert_eq!(
        first.ok("requests.enter", json!({ "id": enter }))["status"],
        "entered"
    );
    assert_eq!(
        first.ok("requests.decline", json!({ "id": decline }))["status"],
        "declined"
    );
    assert_eq!(first.ok("store.verify", json!({}))["keys"][0]["ok"], true);
    first.ok("store.trust", json!({ "name": "example/api" }));
    first.ok("store.trust", json!({ "roster": true }));

    assert_eq!(first.ok("store.sync", json!({}))["local_only"], true);
    assert_eq!(
        first.ok("store.set_remote", json!({ "url": remote.0 }))["pushed"],
        true
    );
    assert!(first.ok("setup.status", json!({}))["last_sync"].is_string());

    let join = joined.ok("setup.join", json!({ "device": "mini" }));
    let args = join["device_add_args"].clone();
    assert_eq!(args["name"], "mini");
    assert!(args["me"].as_str().unwrap().starts_with("age1"));
    assert_eq!(first.ok("device.add", args)["keys_reencrypted"], 2);
    assert_eq!(first.ok("store.sync", json!({}))["pushed"], true);
    assert_eq!(
        joined.ok("store.set_remote", json!({ "url": remote.0 }))["pulled"],
        true
    );
    let devices = joined.ok("device.list", json!({}));
    assert_eq!(devices["devices"].as_array().unwrap().len(), 2);
    assert!(devices["signers"][0]["fingerprint"].is_string());
    assert_eq!(
        joined.ok("keys.reveal", json!({ "name": "example/api" }))["value"],
        VALUE
    );

    if cfg!(any(windows, target_os = "macos")) {
        assert_eq!(first.ok("device.unlock", json!({}))["locked"], false);
        assert_eq!(first.ok("setup.status", json!({}))["locked"], false);
    } else {
        first.error("device.unlock", json!({}), secrets(), "vault_unavailable");
    }
    assert_eq!(first.ok("device.lock", json!({}))["locked"], true);

    // Remove on the second device, then remove it on the first. The signed deletion survives.
    let remove_args = json!({ "name": "example/api" });
    let preview = joined.ok(
        "keys.preview",
        json!({ "op": "keys.remove", "args": remove_args }),
    );
    let removed = joined.ok("keys.remove", remove_args);
    assert_eq!(preview["exact"], true);
    assert_eq!(removed["signed_canonical"], preview["canonical"]);
    joined.ok("store.sync", json!({}));
    first.ok("store.sync", json!({}));
    assert_eq!(
        first.ok("device.remove", json!({ "name": "mini" }))["keys_reencrypted"],
        1
    );
    assert_eq!(
        first.ok("store.verify", json!({}))["tombstones"][0]["ok"],
        true
    );
}

#[test]
fn unknown_arguments_are_rejected_by_every_operation() {
    let h = Home::new();
    for (op, args) in [
        ("meta.version", json!({})),
        ("setup.status", json!({})),
        ("setup.validate_name", json!({"kind":"key","name":"test"})),
        ("setup.init", json!({"device":"test"})),
        ("setup.join", json!({"device":"test"})),
        ("device.list", json!({})),
        ("device.add", json!({"name":"test"})),
        ("device.remove", json!({"name":"test"})),
        ("device.unlock", json!({})),
        ("device.lock", json!({})),
        ("keys.list", json!({})),
        ("keys.show", json!({"name":"test"})),
        ("keys.add", json!({"name":"test","kind":"note"})),
        ("keys.grant", json!({"name":"test","subject":"agent:one"})),
        ("keys.revoke", json!({"name":"test","subject":"agent:one"})),
        ("keys.enable", json!({"name":"test"})),
        ("keys.disable", json!({"name":"test"})),
        ("keys.remove", json!({"name":"test"})),
        ("keys.reveal", json!({"name":"test"})),
        (
            "keys.preview",
            json!({"op":"keys.enable","args":{"name":"test"}}),
        ),
        ("audit.list", json!({})),
        ("requests.list", json!({})),
        ("requests.enter", json!({"id":"kr-test"})),
        ("requests.decline", json!({"id":"kr-test"})),
        ("store.verify", json!({})),
        ("store.sync", json!({})),
        ("store.set_remote", json!({"url":"fake"})),
        ("store.trust", json!({"roster":true})),
    ] {
        let mut args = args;
        args["unexpected"] = json!(true);
        let response = h.error(op, args, secrets(), "invalid_input");
        assert_eq!(response["error"]["field"], "args");
    }
    h.error(
        "keys.preview",
        json!({"op":"keys.disable","args":{"name":"test","extra":1}}),
        secrets(),
        "invalid_input",
    );
}

#[test]
fn transport_limits_and_passphrase_source() {
    let h = Home::new();
    let mut exact = request("meta.version", json!({}), secrets());
    exact.resize(1024 * 1024, b' ');
    assert_eq!(
        h.read_reply(Some("meta.version"), h.api_raw(&exact))["ok"],
        true
    );
    exact.push(b' ');
    let oversize = h.read_reply(None, h.api_raw(&exact));
    assert_eq!(oversize["error"]["code"], "invalid_input");
    assert_eq!(oversize["error"]["field"], "stdin");
    for input in [b"{}".as_slice(), b"{} {}", b"not json"] {
        assert_eq!(
            h.read_reply(None, h.api_raw(input))["error"]["code"],
            "invalid_input"
        );
    }
    let unsupported = h.api_raw(&request(ME, json!({}), secrets()));
    assert_eq!(
        h.read_reply(None, unsupported)["error"]["code"],
        "unsupported_op"
    );
    let version = h.api_raw(br#"{"v":2,"op":"meta.version","args":{}}"#);
    assert_eq!(
        h.read_reply(Some("meta.version"), version)["error"]["field"],
        "v"
    );
    assert_eq!(
        h.error(
            "setup.init",
            json!({"device":"test"}),
            json!({}),
            "needs_passphrase"
        )["error"]["which"],
        "me"
    );
    assert_eq!(
        h.error(
            "setup.init",
            json!({"device":"test"}),
            json!({"me":ME}),
            "needs_passphrase"
        )["error"]["which"],
        "agents"
    );
    assert_eq!(
        h.error(
            "setup.init",
            json!({"device":"test"}),
            json!({"me":ME,"agents":"short\0\n"}),
            "invalid_input"
        )["error"]["field"],
        "secrets.agents"
    );
    assert!(!h.0.join(".store.lock").exists());
    assert_eq!(
        h.error(
            "setup.init",
            json!({"device":"test"}),
            json!({"me":ME,"agents":ME}),
            "invalid_input"
        )["error"]["field"],
        "secrets.agents"
    );
    assert_eq!(
        h.error(
            "setup.init",
            json!({"device":"test"}),
            json!({"me":"short","agents":AGENTS}),
            "invalid_input"
        )["error"]["field"],
        "secrets.me"
    );
    assert_eq!(fs::read_dir(&h.0).unwrap().count(), 0);
    let invalid = h.error(
        "setup.validate_name",
        json!({"kind":"device","name":"DEMO-PEER"}),
        secrets(),
        "invalid_input",
    );
    assert_eq!(invalid["error"]["suggestion"], "demo-peer");
    let human = h.human(&["init", "--device", "DEMO-PEER"], "");
    assert!(String::from_utf8_lossy(&human.stderr).contains("try \"demo-peer\""));
    h.setup("test");
    assert_eq!(
        h.error("device.unlock", json!({}), json!({}), "needs_passphrase")["error"]["which"],
        "agents"
    );
    assert_eq!(
        h.error(
            "device.unlock",
            json!({}),
            json!({"agents":NEW}),
            "bad_passphrase"
        )["error"]["field"],
        "secrets.agents"
    );
    h.error(
        "keys.add",
        json!({"name":"note","kind":"note"}),
        json!({}),
        "needs_passphrase",
    );
    h.error(
        "keys.add",
        json!({"name":"note","kind":"note"}),
        json!({"me":ME}),
        "invalid_input",
    );
}

#[test]
fn setup_failure_does_not_publish_any_parts() {
    let h = Home::new();
    // Block Git initialization after identities and the roster have been staged.
    let mut child = h.command();
    child
        .arg("api")
        .env("GIT_TEMPLATE_DIR", &h.0)
        .env("GIT_CONFIG_COUNT", "invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // An invalid global configuration value makes Git commands fail before publication.
    let failure = h.0.join("invalid.gitconfig");
    fs::write(&failure, "[broken\n").unwrap();
    child.env("GIT_CONFIG_GLOBAL", &failure);
    let mut child = child.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&request("setup.init", json!({"device":"test"}), secrets()))
        .unwrap();
    let reply = h.read_reply(Some("setup.init"), child.wait_with_output().unwrap());
    assert_eq!(reply["error"]["code"], "internal");
    for part in [
        "identities",
        "device.json",
        "store",
        "roster.pin.json",
        "audit.jsonl",
    ] {
        assert!(!h.0.join(part).exists(), "{part} was published");
    }
    assert!(!fs::read_dir(&h.0)
        .unwrap()
        .flatten()
        .any(|item| item.file_name().to_string_lossy().starts_with(".setup-")));
    h.setup("test");
}

#[test]
fn policy_authorization_and_missing_records() {
    let h = Home::new();
    h.error("device.lock", json!({}), secrets(), "not_setup");
    h.error("store.verify", json!({}), secrets(), "not_setup");
    h.error("store.sync", json!({}), secrets(), "not_setup");
    h.setup("test");
    h.error(
        "setup.init",
        json!({"device":"test"}),
        secrets(),
        "conflict",
    );
    h.error(
        "setup.join",
        json!({"device":"second"}),
        secrets(),
        "conflict",
    );
    h.error(
        "device.add",
        json!({"name":"bad","me":"bad-recipient"}),
        secrets(),
        "invalid_input",
    );
    h.error(
        "device.remove",
        json!({"name":"unknown"}),
        secrets(),
        "not_found",
    );
    h.error(
        "store.set_remote",
        json!({"url":"https://user:demo-password@example.com/repo"}),
        secrets(),
        "invalid_input",
    );
    h.error(
        "store.trust",
        json!({"name":"absent"}),
        secrets(),
        "not_found",
    );
    for op in [
        "keys.show",
        "keys.enable",
        "keys.disable",
        "keys.remove",
        "keys.reveal",
    ] {
        h.error(op, json!({"name":"absent"}), secrets(), "not_found");
    }
    h.error(
        "keys.revoke",
        json!({"name":"absent","subject":"agent:ops"}),
        secrets(),
        "not_found",
    );
    h.error(
        "keys.add",
        json!({"name":"money","kind":"money","grants":["scope:ops"]}),
        secrets(),
        "policy_denied",
    );
    h.ok("keys.add", json!({"name":"mine","kind":"password"}));
    h.error(
        "keys.grant",
        json!({"name":"mine","subject":"agent:ops"}),
        secrets(),
        "policy_denied",
    );
    h.error(
        "keys.reveal",
        json!({"name":"mine"}),
        json!({"me":NEW}),
        "bad_passphrase",
    );
    h.error(
        "keys.add",
        json!({"name":"mine","kind":"note"}),
        secrets(),
        "conflict",
    );
    h.error(
        "keys.preview",
        json!({"op":"keys.reveal","args":{"name":"mine"}}),
        secrets(),
        "invalid_input",
    );
    h.error(
        "requests.enter",
        json!({"id":"kr-missing"}),
        secrets(),
        "not_found",
    );
    h.error(
        "requests.decline",
        json!({"id":"kr-missing"}),
        secrets(),
        "not_found",
    );
}

#[test]
fn decline_needs_the_owner_and_an_open_request() {
    let h = Home::new();
    h.setup("test");
    let id = ask(&h, "wanted");
    let missing = h
        .command()
        .args(["decline", &id])
        .env_remove("DAWGKEY_ME_PASSPHRASE")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let args = json!({"id":id});
    h.error(
        "requests.decline",
        args.clone(),
        json!({"me": NEW}),
        "bad_passphrase",
    );
    h.error(
        "requests.decline",
        args.clone(),
        json!({}),
        "needs_passphrase",
    );
    assert_eq!(
        h.ok("requests.list", json!({}))["requests"][0]["status"],
        "open"
    );
    h.ok("requests.decline", args.clone());
    h.error("requests.decline", args, secrets(), "conflict");
    assert!(!h.human(&["decline", &id], "").status.success());
}

#[test]
fn trust_requires_the_roster_signer_to_be_enabled() {
    let h = Home::new();
    h.setup("test");
    let (secret, public) = crypto::new_signer();
    let args = json!({"name":"phone","signer":public,"phone":true});
    h.ok("device.add", args);
    let dir = h.store();
    let devices: Vec<Device> =
        serde_json::from_slice(&fs::read(dir.join("devices.json")).unwrap()).unwrap();
    let mut signers: Vec<Signer> =
        serde_json::from_slice(&fs::read(dir.join("signers.json")).unwrap()).unwrap();
    signers
        .iter_mut()
        .find(|s| s.id == "phone")
        .unwrap()
        .enabled = false;
    fs::write(
        dir.join("signers.json"),
        serde_json::to_vec(&signers).unwrap(),
    )
    .unwrap();
    let canonical = roster_canonical(&devices, &signers, 3);
    let roster = Roster {
        rev: 3,
        signed_by: "phone".into(),
        signature: crypto::sign(&secret, canonical.as_bytes()).unwrap(),
        ..Default::default()
    };
    fs::write(
        dir.join("roster.json"),
        serde_json::to_vec(&roster).unwrap(),
    )
    .unwrap();
    let pin = fs::read(h.0.join("roster.pin.json")).unwrap();
    h.error(
        "store.trust",
        json!({"roster":true}),
        secrets(),
        "policy_denied",
    );
    assert!(!h.human(&["trust", "--roster"], "").status.success());
    assert_eq!(fs::read(h.0.join("roster.pin.json")).unwrap(), pin);
}

#[test]
fn deletion_rejects_a_restored_index_and_ciphertext_at_the_deleted_revision() {
    let h = Home::new();
    h.setup("test");
    let args = json!({"name":"note"});
    let added = h.ok("keys.add", json!({"name":"note","kind":"note"}));
    let idx = h.index("note");
    let ct = h.payload("note");
    let previous_index = fs::read(&idx).unwrap();
    let previous_payload = fs::read(&ct).unwrap();
    let deleted = h.ok("keys.remove", args.clone());
    assert_eq!(
        deleted["rev"].as_u64().unwrap(),
        added["rev"].as_u64().unwrap() + 1
    );
    assert!(!idx.exists() && !ct.exists());
    assert_eq!(h.ok("store.verify", json!({}))["tombstones"][0]["ok"], true);
    fs::write(&idx, previous_index).unwrap();
    fs::write(&ct, previous_payload).unwrap();
    // Even after losing the local high-water mark, the synced signed tombstone still applies.
    fs::remove_file(h.0.join("seen.json")).unwrap();
    h.error("keys.reveal", args.clone(), secrets(), "policy_denied");
    h.error("store.trust", args, secrets(), "policy_denied");
    assert_eq!(h.ok("store.verify", json!({}))["keys"][0]["ok"], false);
}

#[test]
fn staged_commit_rechecks_ciphertext_recipients_and_expiry() {
    let h = Home::new();
    h.setup("test");
    let (signer, public) = crypto::new_signer();
    h.ok(
        "device.add",
        json!({"name":"phone","signer":public,"phone":true}),
    );

    for name in ["tampered", "expired", "recipients"] {
        let draft: Value =
            serde_json::from_str(&h.human_ok(&["add", name, "--stage", "--stdin"], VALUE)).unwrap();
        let canonical = draft["canonical"].as_str().unwrap();
        let signature = crypto::sign(&signer, canonical.as_bytes()).unwrap();
        let draft_dir = h.store().join("staging");
        let draft_index = draft_dir.join(format!("{name}.json"));
        match name {
            "tampered" => fs::write(
                draft_dir.join(format!("{name}.age")),
                b"modified ciphertext",
            )
            .unwrap(),
            "expired" => {
                let then = SystemTime::now() - Duration::from_secs(601);
                OpenOptions::new()
                    .write(true)
                    .open(&draft_index)
                    .unwrap()
                    .set_times(FileTimes::new().set_modified(then))
                    .unwrap();
            }
            _ => {
                let (_, public) = crypto::new_identity();
                h.ok("device.add", json!({"name":"new-peer","me":public}));
                // A device-name edit in the draft cannot update the recipients bound to the ciphertext.
                let mut e: Entry =
                    serde_json::from_slice(&fs::read(&draft_index).unwrap()).unwrap();
                e.devices.push("new-peer".into());
                fs::write(draft_index, serde_json::to_vec(&e).unwrap()).unwrap();
            }
        }
        let out = h.human(
            &[
                "add",
                name,
                "--commit",
                "--signed-by",
                "phone",
                "--signature",
                &signature,
                "--rev",
                "1",
            ],
            "",
        );
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("stale_draft"));
        assert!(!h.index(name).exists());
    }
}

#[test]
fn use_scrubs_credentials_from_its_child() {
    let h = Home::new();
    h.setup("test");
    h.ok(
        "keys.add",
        json!({"name":"agent/key","kind":"api_key","grants":["agent:ops"]}),
    );
    let shell: &[&str] = if cfg!(windows) {
        &["cmd", "/c", "set DAWGKEY_"]
    } else {
        &["env"]
    };
    let mut command = h.command();
    command
        .args(["use", "agent/key", "--as", "agent:ops", "--"])
        .args(shell)
        .env("DAWGKEY_FUTURE_CREDENTIAL", "another-credential-to-scrub");
    let out = command.output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("DAWGKEY_AGENT_KEY="));
    for forbidden in [
        "DAWGKEY_ME_PASSPHRASE",
        "DAWGKEY_AGENTS_PASSPHRASE",
        "DAWGKEY_NEW_PASSPHRASE",
        "DAWGKEY_FUTURE_CREDENTIAL",
    ] {
        assert!(!stdout.contains(forbidden));
    }
}

#[test]
fn api_mutations_wait_for_the_store_lock() {
    let h = Home::new();
    h.setup("test");
    h.ok("keys.add", json!({"name":"note","kind":"note"}));
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(h.0.join(".store.lock"))
        .unwrap();
    lock.lock().unwrap();
    let mut children = ["one", "two"].map(|id| {
        h.start(
            &["api"],
            &request(
                "keys.grant",
                json!({"name":"note","subject":format!("agent:{id}")}),
                secrets(),
            ),
        )
    });
    // Both must wait on the exact handle dawgkey opens, then keep each other's changes.
    std::thread::sleep(Duration::from_millis(200));
    for child in &mut children {
        assert!(child.try_wait().unwrap().is_none());
    }
    drop(lock);
    let mut revs = children.map(|c| {
        h.read_reply(Some("keys.grant"), c.wait_with_output().unwrap())["data"]["rev"]
            .as_u64()
            .unwrap()
    });
    revs.sort_unstable();
    assert_eq!(revs, [2, 3]);
    let shown = h.ok("keys.show", json!({"name":"note"}));
    assert_eq!(shown["key"]["grants"].as_array().unwrap().len(), 2);
}

#[test]
fn sync_reports_the_files_in_a_rebase_conflict() {
    let a = Home::new();
    let b = Home::new();
    let remote = Home::new();
    git(&remote.0, &["init", "--bare", "-q"]);
    a.setup("a");
    a.ok("keys.add", json!({"name":"note","kind":"note"}));
    a.ok("store.set_remote", json!({"url":remote.0}));
    git(&b.0, &["clone", "-q", &remote.0.to_string_lossy(), "store"]);
    a.ok("keys.disable", json!({"name":"note"}));
    a.ok("store.sync", json!({}));
    let index = b.index("note");
    let mut key: Entry = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    key.rev += 42;
    fs::write(index, serde_json::to_vec_pretty(&key).unwrap()).unwrap();
    let conflict = b.error("store.sync", json!({}), secrets(), "conflict");
    assert_eq!(conflict["data"]["files"], json!(["index/note.json"]));
    let again = b.error("store.sync", json!({}), secrets(), "conflict");
    assert_eq!(again["data"]["files"], conflict["data"]["files"]);
}

#[test]
fn interrupted_deletion_reports_recovery_and_still_blocks_reveal() {
    let h = Home::new();
    h.setup("test");
    h.ok("keys.add", json!({"name":"note","kind":"note"}));
    let broken_staging_path = h.store().join("staging").join("note.age");
    fs::create_dir(&broken_staging_path).unwrap();
    let reply = h.error(
        "keys.remove",
        json!({"name":"note"}),
        secrets(),
        "partial_write",
    );
    assert!(!reply["data"]["recovery"].as_array().unwrap().is_empty());
    h.error(
        "keys.reveal",
        json!({"name":"note"}),
        secrets(),
        "not_found",
    );
    assert_eq!(h.ok("store.verify", json!({}))["tombstones"][0]["ok"], true);
}
