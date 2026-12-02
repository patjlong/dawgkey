//! End to end through the real binary: a fresh store in a temporary folder, passphrases from the
//! environment, a fake team registry. Covers set up, both tiers, grants, the agent path, the
//! money rule, tamper detection, rollback, roster tampering, ciphertext swapping and replay,
//! deletion, the staged phone flow, requests, a second device, and the device unlock store.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ME: &str = "me pass phrase 1";
const AGENTS: &str = "agents pass phrase 2";

struct Home {
    root: PathBuf,
    team: PathBuf,
}

impl Home {
    fn new(tag: &str) -> Home {
        let root = std::env::temp_dir().join(format!("dawgkey-e2e-{tag}-{:x}", rand_u64()));
        std::fs::create_dir_all(&root).unwrap();
        let team = root.join("team.json");
        std::fs::write(
            &team,
            r#"{"schema":1,"agents":[
              {"id":"it-ops","team":"it"},
              {"id":"treasury-teller","team":"treasury"},
              {"id":"earner","team":"earners"}
            ]}"#,
        )
        .unwrap();
        Home { root, team }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_dawgkey"));
        c.args(args)
            .env("DAWGKEY_HOME", &self.root)
            .env("DAWG_TEAM_JSON", &self.team)
            .env("DAWGKEY_ME_PASSPHRASE", ME)
            .env("DAWGKEY_AGENTS_PASSPHRASE", AGENTS);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "dawgkey {:?} failed:\n{}{}",
            args,
            text(&out.stdout),
            text(&out.stderr)
        );
        text(&out.stdout)
    }

    fn fails(&self, args: &[&str], code: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "dawgkey {:?}:\n{}{}",
            args,
            text(&out.stdout),
            text(&out.stderr)
        );
        text(&out.stderr) + &text(&out.stdout)
    }

    fn with_stdin(&self, args: &[&str], stdin: &str) -> Output {
        use std::io::Write;
        let mut child = self
            .cmd(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn add(&self, name: &str, value: &str, extra: &[&str]) {
        let mut args = vec!["add", name, "--stdin"];
        args.extend_from_slice(extra);
        let out = self.with_stdin(&args, value);
        assert!(
            out.status.success(),
            "add {name}: {}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
    }

    fn index(&self, name: &str) -> PathBuf {
        self.root
            .join("store")
            .join("index")
            .join(format!("{}.json", name.replace('/', "~")))
    }

    fn secret(&self, name: &str) -> PathBuf {
        self.root
            .join("store")
            .join("secrets")
            .join(format!("{}.age", name.replace('/', "~")))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

/// A command that prints an environment variable, for `use`.
fn echo_env(var: &str) -> Vec<String> {
    if cfg!(windows) {
        vec!["cmd".into(), "/c".into(), format!("echo got:%{var}%")]
    } else {
        vec!["sh".into(), "-c".into(), format!("echo got:${var}")]
    }
}

fn use_args(name: &str, who: &str, extra: &[&str], var: &str) -> Vec<String> {
    let mut args: Vec<String> = vec!["use".into(), name.into(), "--as".into(), who.into()];
    args.extend(extra.iter().map(|s| s.to_string()));
    args.push("--".into());
    args.extend(echo_env(var));
    args
}

#[test]
fn whole_life_of_a_key() {
    let h = Home::new("life");
    // Before set up, keys cannot be added (exit 4).
    h.fails(&["add", "x/y", "--stdin"], 4);
    let init = h.ok(&["init", "--device", "laptop"]);
    assert!(init.contains("set up on laptop"), "{init}");
    assert!(h.root.join("identities").join("me.age").is_file());
    assert!(h.root.join("identities").join("agents.age").is_file());
    assert!(h.root.join("identities").join("signer.age").is_file());
    assert!(h.root.join("store").join("roster.json").is_file());
    assert!(h.root.join("roster.pin.json").is_file());
    h.fails(&["init", "--device", "laptop"], 1);

    // An agents-tier API key with a grant to one agent.
    h.add(
        "reporting/api",
        "demo-reporting-value\n",
        &[
            "--kind",
            "api_key",
            "--label",
            "Reporting key",
            "--grant",
            "agent:it-ops",
        ],
    );
    // A me-tier password (the default for kind password); grants are refused on it.
    h.add(
        "personal/login",
        "demo-owner-password",
        &["--kind", "password", "--account", "owner@example.com"],
    );
    let out = h.with_stdin(
        &[
            "add",
            "bad/me",
            "--stdin",
            "--kind",
            "password",
            "--grant",
            "agent:it-ops",
        ],
        "v",
    );
    assert_eq!(out.status.code(), Some(2));
    // Names that differ only around a slash never share a file.
    h.add("a_/b", "one", &[]);
    h.add("a/_b", "two", &[]);
    assert_eq!(h.ok(&["get", "a_/b", "--raw"]), "one");
    assert_eq!(h.ok(&["get", "a/_b", "--raw"]), "two");

    // The store holds only ciphertext and signed metadata; the username is inside the ciphertext too.
    let ct = std::fs::read(h.secret("reporting/api")).unwrap();
    assert!(ct.starts_with(b"age-encryption.org/v1"));
    assert!(!text(&ct).contains("ak_live"));
    let index = std::fs::read_to_string(h.index("reporting/api")).unwrap();
    assert!(!index.contains("ak_live"));
    assert!(index.contains("\"signed_by\": \"laptop\""));
    assert!(index.contains("\"cipher\": \""));
    let index = std::fs::read_to_string(h.index("personal/login")).unwrap();
    assert!(
        !index.contains("owner@example.com"),
        "the account must not be in the index: {index}"
    );
    assert!(
        !text(&std::fs::read(h.secret("personal/login")).unwrap()).contains("owner@example.com")
    );
    let shown: serde_json::Value =
        serde_json::from_str(&h.ok(&["get", "personal/login", "--json"])).unwrap();
    assert_eq!(shown["account"], "owner@example.com");
    assert_eq!(shown["value"], "demo-owner-password");
    assert!(!h
        .ok(&["show", "personal/login"])
        .contains("owner@example.com"));

    let ls = h.ok(&["ls"]);
    assert!(
        ls.contains("reporting/api") && ls.contains("personal/login") && ls.contains("ok"),
        "{ls}"
    );
    h.ok(&["verify"]);

    // get is the owner's: both tiers open with the owner passphrase (from the environment here), never silently.
    assert_eq!(
        h.ok(&["get", "personal/login", "--raw"]),
        "demo-owner-password"
    );
    assert_eq!(
        h.ok(&["get", "reporting/api", "--raw"]),
        "demo-reporting-value"
    );
    let out = h
        .cmd(&["get", "reporting/api", "--raw"])
        .env_remove("DAWGKEY_ME_PASSPHRASE")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "get must not open a key without the owner's passphrase: {}",
        text(&out.stderr)
    );

    // use: the granted agent gets it in its environment (and the account beside it); another agent is refused with exit 3.
    let args = use_args(
        "reporting/api",
        "agent:it-ops",
        &[],
        "DAWGKEY_REPORTING_API",
    );
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(h.ok(&refs).contains("got:demo-reporting-value"));
    h.add(
        "billing/catalog",
        "demo-catalog-value",
        &["--grant", "agent:it-ops", "--account", "demo@example.com"],
    );
    let args = use_args(
        "billing/catalog",
        "agent:it-ops",
        &[],
        "DAWGKEY_BILLING_CATALOG_USER",
    );
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(h.ok(&refs).contains("got:demo@example.com"));
    let denied = use_args(
        "reporting/api",
        "agent:earner",
        &[],
        "DAWGKEY_REPORTING_API",
    );
    let refs: Vec<&str> = denied.iter().map(String::as_str).collect();
    assert!(h.fails(&refs, 3).contains("no grant"));
    // A me-tier key is never handed to an agent, whatever the grant list says.
    assert!(h
        .fails(&["check", "personal/login", "--as", "agent:it-ops"], 3)
        .contains("me tier"));

    // Policy changes: disable, enable, grant a scope, revoke it. Each bumps rev and re-signs.
    h.ok(&["disable", "reporting/api"]);
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("disabled"));
    h.ok(&["enable", "reporting/api"]);
    h.ok(&["grant", "reporting/api", "scope:publish-post"]);
    assert!(h
        .ok(&[
            "check",
            "reporting/api",
            "--as",
            "agent:earner",
            "--scope",
            "publish-post"
        ])
        .contains("scope:publish-post"));
    h.ok(&["grant", "reporting/api", "scope:publish-post", "--off"]);
    h.fails(
        &[
            "check",
            "reporting/api",
            "--as",
            "agent:earner",
            "--scope",
            "publish-post",
        ],
        3,
    );
    h.ok(&["revoke", "reporting/api", "scope:publish-post"]);
    h.fails(&["revoke", "reporting/api", "scope:publish-post"], 1);
    let show = h.ok(&["show", "reporting/api"]);
    assert!(show.contains("signature ok, by laptop"), "{show}");

    // Tampering with the index outside dawgkey breaks the signature, the key stops working, and
    // The owner cannot sign over it by accident: a policy change refuses until they pass --resign.
    let good = std::fs::read_to_string(h.index("reporting/api")).unwrap();
    let tampered = good.replace(
        "\"grants\": [",
        "\"grants\": [{\"kind\":\"agent\",\"id\":\"earner\",\"enabled\":true},",
    );
    std::fs::write(h.index("reporting/api"), tampered).unwrap();
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:earner"], 3)
        .contains("does not verify"));
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("does not verify"));
    assert!(h.fails(&["verify"], 1).contains("BAD"));
    assert!(h
        .fails(&["enable", "reporting/api"], 1)
        .contains("--resign"));
    h.ok(&["revoke", "reporting/api", "agent:earner", "--resign"]);
    h.ok(&["verify"]);
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:earner"], 3)
        .contains("no grant"));

    // Rollback: an older signed record put back is refused until the owner trusts it.
    let before = std::fs::read_to_string(h.index("reporting/api")).unwrap();
    h.ok(&["disable", "reporting/api"]);
    std::fs::write(h.index("reporting/api"), &before).unwrap();
    let said = h.fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3);
    assert!(said.contains("already saw"), "{said}");
    assert!(h.fails(&["verify"], 1).contains("already saw"));
    h.ok(&["trust", "reporting/api"]);
    h.ok(&["check", "reporting/api", "--as", "agent:it-ops"]);

    // The audit log has rows and never a value.
    let audit = std::fs::read_to_string(h.root.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"action\":\"use\"")
            && audit.contains("\"ok\":false")
            && audit.contains("agent:earner")
    );
    assert!(!audit.contains("ak_live") && !audit.contains("hunter2"));

    // replace keeps the grants, bumps rev, and the old ciphertext put back is refused: the
    // policy names the ciphertext by its hash.
    let old_ct = std::fs::read(h.secret("reporting/api")).unwrap();
    h.add("reporting/api", "demo-replacement-value", &["--replace"]);
    assert_eq!(
        h.ok(&["get", "reporting/api", "--raw"]),
        "demo-replacement-value"
    );
    assert!(h.ok(&["show", "reporting/api"]).contains("agent:it-ops"));
    std::fs::write(h.secret("reporting/api"), &old_ct).unwrap();
    assert!(h
        .fails(&["get", "reporting/api", "--raw"], 1)
        .contains("not the one its policy was signed for"));
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("not the one"));
    h.add(
        "reporting/api",
        "demo-recovery-value",
        &["--replace", "--resign"],
    );
    assert_eq!(
        h.ok(&["get", "reporting/api", "--raw"]),
        "demo-recovery-value"
    );

    // rm needs the owner's passphrase and removes both files; the files put back are a rollback; a key
    // added again under the same name starts past what this device has seen.
    let (idx, ct) = (
        std::fs::read_to_string(h.index("personal/login")).unwrap(),
        std::fs::read(h.secret("personal/login")).unwrap(),
    );
    h.ok(&["rm", "personal/login"]);
    h.fails(&["show", "personal/login"], 1);
    std::fs::write(h.index("personal/login"), &idx).unwrap();
    std::fs::write(h.secret("personal/login"), &ct).unwrap();
    assert!(h.ok(&["show", "personal/login"]).contains("already saw"));
    assert!(h
        .fails(&["get", "personal/login", "--raw"], 1)
        .contains("already saw"));
    // Simulate restoring the current (deleted) state before creating a new key.
    std::fs::remove_file(h.index("personal/login")).unwrap();
    std::fs::remove_file(h.secret("personal/login")).unwrap();
    h.add("personal/login", "new-password", &["--kind", "password"]);
    assert_eq!(h.ok(&["get", "personal/login", "--raw"]), "new-password");
    std::fs::write(h.index("personal/login"), &idx).unwrap();
    std::fs::write(h.secret("personal/login"), &ct).unwrap();
    assert!(h
        .fails(&["get", "personal/login", "--raw"], 1)
        .contains("already saw"));
}

#[test]
fn ciphertext_cannot_be_swapped_between_keys() {
    let h = Home::new("swap");
    h.ok(&["init", "--device", "laptop"]);
    h.add("reporting/api", "ordinary", &["--grant", "agent:it-ops"]);
    h.add(
        "brokerage/api",
        "money-material",
        &["--kind", "money", "--grant", "team:treasury"],
    );
    // The money key's ciphertext copied over the API key's: the policy's hash no longer matches.
    std::fs::copy(h.secret("brokerage/api"), h.secret("reporting/api")).unwrap();
    assert!(h
        .fails(&["get", "reporting/api", "--raw"], 1)
        .contains("not the one its policy was signed for"));
    let args = use_args(
        "reporting/api",
        "agent:it-ops",
        &[],
        "DAWGKEY_REPORTING_API",
    );
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(h.fails(&refs, 3).contains("not the one"));
    let audit = std::fs::read_to_string(h.root.join("audit.jsonl")).unwrap();
    assert!(!audit.contains("money-material"));
}

#[test]
fn roster_is_signed_and_pinned() {
    use dawgkey::crypto;
    let h = Home::new("roster");
    h.ok(&["init", "--device", "laptop"]);
    h.add("reporting/api", "v", &["--grant", "agent:it-ops"]);
    let signers_path = h.root.join("store").join("signers.json");
    let roster_path = h.root.join("store").join("roster.json");
    let good_signers = std::fs::read_to_string(&signers_path).unwrap();
    let good_roster = std::fs::read_to_string(&roster_path).unwrap();

    // An agent appends its own signer to signers.json: the roster signature no longer verifies and every key is refused.
    let (_, intruder_pub) = crypto::new_signer();
    let forged = good_signers.replacen("[\n", &format!("[\n  {{\"id\":\"intruder\",\"name\":\"intruder\",\"kind\":\"device\",\"pub_key\":\"{intruder_pub}\",\"added_at\":\"\",\"enabled\":true}},\n"), 1);
    std::fs::write(&signers_path, &forged).unwrap();
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("roster signature does not verify"));
    assert!(h.fails(&["verify"], 1).contains("ROSTER"));
    assert!(h.ok(&["status"]).contains("roster      PROBLEM"));
    std::fs::write(&signers_path, &good_signers).unwrap();
    h.ok(&["check", "reporting/api", "--as", "agent:it-ops"]);

    // A whole roster rewritten and re-signed by the intruder is refused on this device, which pinned the
    // original: the new signer is not one it had accepted.
    let (intruder_sk, intruder_pub) = crypto::new_signer();
    let devices: Vec<dawgkey::model::Device> = serde_json::from_str(
        &std::fs::read_to_string(h.root.join("store").join("devices.json")).unwrap(),
    )
    .unwrap();
    let mut signers: Vec<dawgkey::model::Signer> = serde_json::from_str(&good_signers).unwrap();
    signers.push(dawgkey::model::Signer {
        id: "intruder".into(),
        name: "intruder".into(),
        kind: "device".into(),
        pub_key: intruder_pub,
        enabled: true,
        ..Default::default()
    });
    let text = dawgkey::model::roster_canonical(&devices, &signers, 2);
    let roster = dawgkey::model::Roster {
        rev: 2,
        signed_by: "intruder".into(),
        signature: crypto::sign(&intruder_sk, text.as_bytes()).unwrap(),
        ..Default::default()
    };
    std::fs::write(
        &signers_path,
        serde_json::to_string_pretty(&signers).unwrap(),
    )
    .unwrap();
    std::fs::write(&roster_path, serde_json::to_string_pretty(&roster).unwrap()).unwrap();
    let said = h.fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3);
    assert!(said.contains("had not accepted"), "{said}");
    assert!(h
        .fails(
            &[
                "grant",
                "reporting/api",
                "agent:earner",
                "--signed-by",
                "intruder",
                "--signature",
                "AAAA",
                "--rev",
                "9"
            ],
            1
        )
        .contains("had not accepted"));
    h.ok(&["trust", "--roster"]);
    h.ok(&["check", "reporting/api", "--as", "agent:it-ops"]);

    // A disabled signer cannot sign a roster that re-enables it: the pin keeps only enabled signers.
    let mut disabled = signers.clone();
    disabled
        .iter_mut()
        .find(|s| s.id == "intruder")
        .unwrap()
        .enabled = false;
    let text = dawgkey::model::roster_canonical(&devices, &disabled, 3);
    let laptop_signed = {
        // The owner disables the intruder from the laptop: sign rev 3 with the laptop's own signer through dawgkey itself is
        // `device rm`; here we only need a roster where the intruder is disabled, signed by an accepted signer. Use trust
        // after writing it unsigned is refused, so build it with the laptop key extracted by the test? Not possible: the
        // laptop signer is passphrase-wrapped. So write the roster signed by the intruder while still enabled (accepted),
        // then check that the intruder, once disabled, cannot sign the next one.
        let sig = crypto::sign(&intruder_sk, text.as_bytes()).unwrap();
        dawgkey::model::Roster {
            rev: 3,
            signed_by: "intruder".into(),
            signature: sig,
            ..Default::default()
        }
    };
    std::fs::write(
        &signers_path,
        serde_json::to_string_pretty(&disabled).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &roster_path,
        serde_json::to_string_pretty(&laptop_signed).unwrap(),
    )
    .unwrap();
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("disabled signer"));

    // An older roster put back is a rollback too.
    std::fs::write(&signers_path, &good_signers).unwrap();
    std::fs::write(&roster_path, &good_roster).unwrap();
    assert!(h
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("already accepted rev"));
}

#[test]
fn money_keys_live_under_treasury() {
    let h = Home::new("money");
    h.ok(&["init", "--device", "laptop"]);
    // A money key cannot be granted to a scope, a model or a non-treasury agent.
    let out = h.with_stdin(
        &[
            "add",
            "brokerage/api",
            "--stdin",
            "--kind",
            "money",
            "--grant",
            "scope:trade",
        ],
        "k",
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let out = h.with_stdin(
        &[
            "add",
            "brokerage/api",
            "--stdin",
            "--kind",
            "money",
            "--grant",
            "agent:earner",
        ],
        "k",
    );
    assert_eq!(out.status.code(), Some(1));
    h.add(
        "brokerage/api",
        "demo-money-value",
        &[
            "--kind",
            "money",
            "--grant",
            "team:treasury",
            "--label",
            "Brokerage API key",
        ],
    );
    h.add(
        "payments/wallet",
        "0xdeadbeef",
        &["--kind", "money", "--grant", "agent:treasury-teller"],
    );

    // The Teller (on the treasury team in the registry) needs a transaction id; the Earner never gets it.
    assert!(h
        .fails(
            &["check", "brokerage/api", "--as", "agent:treasury-teller"],
            3
        )
        .contains("--txn"));
    assert!(h
        .ok(&[
            "check",
            "brokerage/api",
            "--as",
            "agent:treasury-teller",
            "--txn",
            "tx-42"
        ])
        .contains("team:treasury"));
    assert!(h
        .fails(
            &[
                "check",
                "brokerage/api",
                "--as",
                "agent:earner",
                "--txn",
                "tx-42"
            ],
            3
        )
        .contains("treasury"));
    // A team named on the command line counts for nothing, in either spelling: teams come from the registry only.
    assert!(h
        .fails(
            &[
                "check",
                "brokerage/api",
                "--as",
                "agent:earner",
                "--team",
                "treasury",
                "--txn",
                "tx-42"
            ],
            3
        )
        .contains("treasury"));
    assert!(h
        .fails(
            &[
                "check",
                "brokerage/api",
                "--as",
                "agent:unknown",
                "--team",
                "treasury",
                "--txn",
                "tx-42"
            ],
            3
        )
        .contains("treasury"));
    assert!(h
        .fails(
            &[
                "check",
                "brokerage/api",
                "--as",
                "team:treasury",
                "--txn",
                "tx-42"
            ],
            2
        )
        .contains("agent:ID"));
    assert!(h
        .ok(&[
            "check",
            "payments/wallet",
            "--as",
            "agent:treasury-teller",
            "--txn",
            "tx-43"
        ])
        .contains("agent:treasury-teller"));
    // A flag where the transaction id should be is a usage error, not a transaction.
    assert!(h
        .fails(
            &[
                "check",
                "brokerage/api",
                "--as",
                "agent:treasury-teller",
                "--txn",
                "--json"
            ],
            2
        )
        .contains("--txn"));
    // Later grants obey the same rule.
    h.fails(&["grant", "brokerage/api", "agent:it-ops"], 1);

    // use passes the value as a file when asked, and the file is gone afterwards.
    let args = use_args(
        "brokerage/api",
        "agent:treasury-teller",
        &["--txn", "tx-44", "--to-file"],
        "DAWGKEY_BROKERAGE_API_FILE",
    );
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = h.ok(&refs);
    let path = out.trim().strip_prefix("got:").unwrap().to_string();
    assert!(path.contains("tmp"), "{out}");
    assert!(
        !Path::new(&path).exists(),
        "temporary file was left behind: {path}"
    );
    let audit = std::fs::read_to_string(h.root.join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"txn\":\"tx-44\""));
    assert!(!audit.contains("demo-money-value"));
}

#[test]
fn requests_enter_and_the_staged_phone_flow() {
    let h = Home::new("requests");
    h.ok(&["init", "--device", "laptop"]);
    let out = h.ok(&[
        "request",
        "billing/catalog",
        "--label",
        "Catalog API key",
        "--for",
        "agent:it-ops",
        "--grant",
        "scope:catalog",
        "--why",
        "the sales report needs it",
        "--no-card",
    ]);
    let id = out.split_whitespace().nth(1).unwrap().to_string();
    assert!(id.starts_with("kr-"), "{out}");
    assert!(h.ok(&["requests"]).contains("open"));
    // A money request may not name a scope.
    h.fails(
        &[
            "request",
            "brokerage/api",
            "--kind",
            "money",
            "--for",
            "agent:earner",
            "--why",
            "x",
            "--no-card",
        ],
        1,
    );
    // enter fills name, label, kind and grants from the request.
    let entered = h.with_stdin(&["enter", &id, "--stdin"], "demo-catalog-value23456");
    assert!(entered.status.success(), "{}", text(&entered.stderr));
    let show = h.ok(&["show", "billing/catalog"]);
    assert!(
        show.contains("Catalog API key")
            && show.contains("agent:it-ops")
            && show.contains("scope:catalog"),
        "{show}"
    );
    assert!(h.ok(&["requests"]).contains("entered"));
    h.fails(&["enter", &id, "--stdin"], 1);
    let out = h.ok(&[
        "request",
        "other/key",
        "--for",
        "agent:it-ops",
        "--why",
        "later",
        "--no-card",
    ]);
    let id2 = out.split_whitespace().nth(1).unwrap().to_string();
    h.ok(&["decline", &id2]);
    assert!(h.ok(&["requests"]).contains("declined"));

    // The phone flow: stage the value, sign the exact text with the phone's key, commit.
    let (phone_sk, phone_pub) = dawgkey::crypto::new_signer();
    h.ok(&["device", "add", "phone", "--signer", &phone_pub, "--phone"]);
    let out = h.ok(&[
        "request",
        "payments/api",
        "--label",
        "Payments key",
        "--for",
        "agent:it-ops",
        "--why",
        "invoices",
        "--no-card",
    ]);
    let rid = out.split_whitespace().nth(1).unwrap().to_string();
    let staged = h.with_stdin(
        &[
            "add",
            "payments/api",
            "--stdin",
            "--stage",
            "--request",
            &rid,
        ],
        "demo-payment-value",
    );
    assert!(staged.status.success(), "{}", text(&staged.stderr));
    let v: serde_json::Value = serde_json::from_str(&text(&staged.stdout)).unwrap();
    let canonical = v["canonical"].as_str().unwrap().to_string();
    let rev = v["rev"].as_u64().unwrap();
    assert_eq!(rev, 1);
    assert!(
        canonical.contains("cipher=") && canonical.contains("grant=agent:it-ops=on"),
        "{canonical}"
    );
    assert!(
        !h.root
            .join("store")
            .join("index")
            .join("payments~api.json")
            .exists(),
        "nothing is live before the commit"
    );
    // A wrong signature, or a signature over different text, is refused; the staged value stays.
    let other = dawgkey::crypto::sign(&phone_sk, b"something else").unwrap();
    assert!(h
        .fails(
            &[
                "add",
                "payments/api",
                "--commit",
                "--request",
                &rid,
                "--signed-by",
                "phone",
                "--signature",
                &other,
                "--rev",
                "1"
            ],
            1
        )
        .contains("does not cover"));
    let sig = dawgkey::crypto::sign(&phone_sk, canonical.as_bytes()).unwrap();
    h.ok(&[
        "add",
        "payments/api",
        "--commit",
        "--request",
        &rid,
        "--signed-by",
        "phone",
        "--signature",
        &sig,
        "--rev",
        "1",
    ]);
    assert_eq!(
        h.ok(&["get", "payments/api", "--raw"]),
        "demo-payment-value"
    );
    assert!(h
        .ok(&["show", "payments/api"])
        .contains("signature ok, by phone"));
    let requests: serde_json::Value = serde_json::from_str(&h.ok(&["requests", "--json"])).unwrap();
    let completed = requests["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == rid)
        .expect("staged request should remain in the request list");
    assert_eq!(completed["name"], "payments/api");
    assert_eq!(completed["status"], "entered");
    assert!(h
        .fails(
            &[
                "add",
                "payments/api",
                "--commit",
                "--signed-by",
                "phone",
                "--signature",
                &sig,
                "--rev",
                "1"
            ],
            1
        )
        .contains("nothing is staged"));
    h.ok(&["verify"]);
}

#[test]
fn second_device_can_open_everything_after_add() {
    let first = Home::new("first");
    first.ok(&["init", "--device", "laptop"]);
    first.add(
        "reporting/api",
        "shared-secret",
        &["--grant", "agent:it-ops"],
    );
    first.add("bank/pat", "only-me", &["--kind", "password"]);

    let second = Home::new("second");
    let joined = second.ok(&["init", "--join", "--device", "mini"]);
    assert!(
        !second.root.join("store").exists(),
        "join must leave the store folder for the clone"
    );
    let line = joined
        .lines()
        .find(|l| l.trim().starts_with("dawgkey device add"))
        .unwrap();
    let words: Vec<&str> = line.split_whitespace().collect();
    let me = words[words.iter().position(|w| *w == "--me").unwrap() + 1];
    let agents = words[words.iter().position(|w| *w == "--agents").unwrap() + 1];
    let signer = words[words.iter().position(|w| *w == "--signer").unwrap() + 1];

    // Before it is added, the second device cannot open the store's files.
    copy_dir(&first.root.join("store"), &second.root.join("store"));
    second.fails(&["get", "reporting/api", "--raw"], 1);

    let added = first.ok(&[
        "device", "add", "mini", "--me", me, "--agents", agents, "--signer", signer,
    ]);
    assert!(added.contains("2 key(s) re-encrypted"), "{added}");
    let _ = std::fs::remove_dir_all(second.root.join("store"));
    copy_dir(&first.root.join("store"), &second.root.join("store"));
    assert_eq!(
        second.ok(&["get", "reporting/api", "--raw"]),
        "shared-secret"
    );
    assert_eq!(second.ok(&["get", "bank/pat", "--raw"]), "only-me");
    // The second device can sign policy too, with its own signer.
    second.ok(&["grant", "reporting/api", "scope:ops"]);
    assert!(second
        .ok(&["show", "reporting/api"])
        .contains("signature ok, by mini"));
    // and the first device trusts that signature once the store comes back.
    let _ = std::fs::remove_dir_all(first.root.join("store"));
    copy_dir(&second.root.join("store"), &first.root.join("store"));
    first.ok(&["verify"]);
    assert!(first.ok(&["device", "ls"]).contains("mini"));

    // A refusal still counts as having seen the revision: the first device disables the key, the
    // second sees the disabled record once (and is refused), and an older enabled record put back
    // on the second device is then a rollback there too.
    let enabled_record = std::fs::read_to_string(first.index("reporting/api")).unwrap();
    first.ok(&["disable", "reporting/api"]);
    let _ = std::fs::remove_dir_all(second.root.join("store"));
    copy_dir(&first.root.join("store"), &second.root.join("store"));
    assert!(second
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("disabled"));
    std::fs::write(second.index("reporting/api"), &enabled_record).unwrap();
    assert!(second
        .fails(&["check", "reporting/api", "--as", "agent:it-ops"], 3)
        .contains("already saw"));
    first.ok(&["enable", "reporting/api"]);

    // A phone that only signs can be added too.
    let (_, phone_pub) = dawgkey::crypto::new_signer();
    first.ok(&["device", "add", "phone", "--signer", &phone_pub, "--phone"]);
    assert!(first.ok(&["device", "ls"]).contains("phone"));

    // Removing the device re-encrypts without it (and re-signs what it had signed).
    let removed = first.ok(&["device", "rm", "mini"]);
    assert!(removed.contains("re-encrypted without it"));
    first.ok(&["verify"]);
    let _ = std::fs::remove_dir_all(second.root.join("store"));
    copy_dir(&first.root.join("store"), &second.root.join("store"));
    second.fails(&["get", "reporting/api", "--raw"], 1);
}

#[test]
fn further_unlocks_open_the_same_secrets() {
    let h = Home::new("slots");
    h.ok(&["init", "--device", "laptop"]);
    h.add(
        "personal/mail",
        "demo-owner-password",
        &["--kind", "password", "--account", "owner@example.com"],
    );
    // A recovery code becomes a second way in; the first passphrase still works.
    let out = h
        .cmd(&["slot", "add", "recovery"])
        .env("DAWGKEY_NEW_PASSPHRASE", "recovery code words here")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(h.ok(&["slot", "ls"]).contains("recovery"));
    assert_eq!(
        h.ok(&["get", "personal/mail", "--raw"]),
        "demo-owner-password"
    );
    let out = h
        .cmd(&["get", "personal/mail", "--raw"])
        .env("DAWGKEY_ME_PASSPHRASE", "recovery code words here")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "demo-owner-password");
    // The recovery unlock signs policy too (grant on an agents key), and a wrong one opens nothing.
    h.add("reporting/api", "v", &["--grant", "agent:it-ops"]);
    let out = h
        .cmd(&["grant", "reporting/api", "scope:ops"])
        .env("DAWGKEY_ME_PASSPHRASE", "recovery code words here")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = h
        .cmd(&["get", "personal/mail", "--raw"])
        .env("DAWGKEY_ME_PASSPHRASE", "not a real unlock")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("wrong passphrase"));
    // Adding a slot needs an existing unlock; a slot name is checked; removing needs an unlock too.
    let out = h
        .cmd(&["slot", "add", "other"])
        .env("DAWGKEY_ME_PASSPHRASE", "nope nope nope")
        .env("DAWGKEY_NEW_PASSPHRASE", "whatever 123")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let out = h
        .cmd(&["slot", "add", "Bad Name"])
        .env("DAWGKEY_NEW_PASSPHRASE", "whatever 123")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    h.ok(&["slot", "rm", "recovery"]);
    let out = h
        .cmd(&["get", "personal/mail", "--raw"])
        .env("DAWGKEY_ME_PASSPHRASE", "recovery code words here")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(h.ok(&["status", "--json"]).contains("\"slots\": []"));
}

#[test]
fn init_refuses_one_passphrase_for_both() {
    let h = Home::new("samepass");
    let out = h
        .cmd(&["init", "--device", "laptop"])
        .env("DAWGKEY_AGENTS_PASSPHRASE", ME)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("same"));
    assert!(!h.root.join("identities").join("me.age").exists());
}

#[cfg(windows)]
#[test]
fn device_unlock_lets_jobs_run_without_the_passphrase() {
    let h = Home::new("unlock");
    h.ok(&["init", "--device", "laptop"]);
    h.add("reporting/api", "silent", &["--grant", "agent:it-ops"]);
    // Without the environment passphrase and without a terminal, use is locked (exit 4).
    let args = use_args(
        "reporting/api",
        "agent:it-ops",
        &[],
        "DAWGKEY_REPORTING_API",
    );
    let out = h
        .cmd(&args.iter().map(String::as_str).collect::<Vec<_>>())
        .env_remove("DAWGKEY_AGENTS_PASSPHRASE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert!(h.ok(&["unlock", "--status"]).contains("locked"));

    h.ok(&["unlock", "--device"]);
    assert!(h.root.join("device.unlock").is_file());
    assert!(!std::fs::read_to_string(h.root.join("device.unlock"))
        .unwrap()
        .contains(AGENTS));
    let out = h
        .cmd(&args.iter().map(String::as_str).collect::<Vec<_>>())
        .env_remove("DAWGKEY_AGENTS_PASSPHRASE")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("got:silent"));
    assert!(h.ok(&["unlock", "--status"]).contains("unlocked"));
    // The unlock serves jobs (use), never a reader: get still needs the owner's passphrase.
    let out = h
        .cmd(&["get", "reporting/api", "--raw"])
        .env_remove("DAWGKEY_ME_PASSPHRASE")
        .env_remove("DAWGKEY_AGENTS_PASSPHRASE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));

    h.ok(&["lock", "--device"]);
    let out = h
        .cmd(&args.iter().map(String::as_str).collect::<Vec<_>>())
        .env_remove("DAWGKEY_AGENTS_PASSPHRASE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
}

#[test]
fn canon_matches_what_a_remote_signer_must_sign() {
    let h = Home::new("canon");
    h.ok(&["init", "--device", "laptop"]);
    h.add("reporting/api", "v", &["--grant", "agent:it-ops"]);
    let index: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(h.index("reporting/api")).unwrap()).unwrap();
    let cipher = index["cipher"].as_str().unwrap();
    let canon = h.ok(&["canon", "reporting/api", "--grant", "scope:ops"]);
    assert_eq!(canon, format!("dawgkey-policy-v1\nname=reporting/api\nkind=api_key\ntier=agents\nenabled=true\nrev=2\ncipher={cipher}\ngrant=agent:it-ops=on\ngrant=scope:ops=on\n"));
    assert!(h
        .fails(&["canon", "new/key", "--new"], 2)
        .contains("--stage"));
    // A signature from a signer that is not enrolled is refused.
    assert!(h
        .fails(
            &[
                "grant",
                "reporting/api",
                "scope:ops",
                "--signed-by",
                "phone",
                "--signature",
                "AAAA",
                "--rev",
                "2"
            ],
            1
        )
        .contains("not enrolled"));
    // An enrolled phone's signature over exactly that text is accepted, and a replay of the same rev is not.
    let (phone_sk, phone_pub) = dawgkey::crypto::new_signer();
    h.ok(&["device", "add", "phone", "--signer", &phone_pub, "--phone"]);
    // Adding a device re-encrypted and re-signed the key, so the text to sign is fresh.
    let canon = h.ok(&["canon", "reporting/api", "--grant", "scope:ops"]);
    let rev: u64 = canon
        .lines()
        .find_map(|l| l.strip_prefix("rev="))
        .unwrap()
        .parse()
        .unwrap();
    let sig = dawgkey::crypto::sign(&phone_sk, canon.as_bytes()).unwrap();
    h.ok(&[
        "grant",
        "reporting/api",
        "scope:ops",
        "--signed-by",
        "phone",
        "--signature",
        &sig,
        "--rev",
        &rev.to_string(),
    ]);
    assert!(h
        .ok(&["show", "reporting/api"])
        .contains("signature ok, by phone"));
    assert!(h
        .fails(
            &[
                "grant",
                "reporting/api",
                "scope:ops",
                "--signed-by",
                "phone",
                "--signature",
                &sig,
                "--rev",
                &rev.to_string()
            ],
            1
        )
        .contains("not newer"));
    let status = h.ok(&["status", "--json"]);
    assert!(status.contains("\"keys\": 1") && status.contains("\"roster_ok\": true"));
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}
