# dawgkey

A local secrets broker for AI agents. It checks owner-signed grants before passing credentials to child commands, keeping raw values out of normal agent requests and broker logs.

## What it does

- Encrypts each secret with age to the enrolled devices that need it.
- Gives owners a separate unlock for viewing passwords and signing policy changes.
- Checks signed grants for a scope, agent, model or team before handing a credential to a child process.
- Adds a Treasury membership check and a transaction reference for money keys.
- Exposes a Rust CLI and a versioned JSON subprocess API for management tools.

## Why I built it

I wanted scheduled agent jobs to call APIs without putting credentials in prompts, logs or configuration files. I designed dawgkey so I could review and sign a grant once, then see which jobs used it. I directed the design and security controls.

## How I build with AI

In general I don't build with one coding assistant. I combine and orchestrate several: Claude Code, Codex, Gemini through Antigravity, Grok, local Qwen models, and local Inkling 2 Mini models that I run with llama.cpp on my own Mac mini. On this project that meant code written with one provider's model was reviewed by a model from a different provider.

Tools with a recorded role on dawgkey:

- Claude Fable 5.1 co-wrote the original v0.1.0 build: the age store, signed grants, the use path, the money rule, requests, DPAPI handling, unlock slots and the original README, plus the fixes from both security review rounds.
- Codex reviewed that build as an adversarial reviewer from a different provider. Its first pass returned 21 findings and a STOP verdict. A second pass found 12 more, also STOP. The fixes from both passes landed in two follow-up commits, covered by tests.
- Codex later co-wrote the v1 machine API (the JSON subprocess API and its tests) and ran a source-only audit of the desktop integration.
- Claude Code reviewed the Codex-written machine API after it was committed, building from an archive copy so the repository was not touched.

This portfolio copy was prepared by Codex, independently reviewed by Gemini through Antigravity, and orchestrated and leak-screened by Claude Code, with me directing and approving.

## Architecture

```mermaid
flowchart LR
    Owner["Owner or management client"] --> Manage["CLI / JSON API"]
    Manage --> Store["age ciphertext and signed policy"]
    Agent["Agent job"] --> Use["CLI use command"]
    Store --> Use
    Unlock["Device-local agent unlock"] --> Use
    Use -->|"Credential in child environment"| Child["Trusted child command"]
    Use -->|"Decision and command metadata"| Audit["Local JSONL audit"]
```

| Component | Responsibility |
| --- | --- |
| CLI and JSON API | Human commands, local key requests and machine-readable management operations |
| Policy verifier | Checks the signed roster, P-256 policy signatures, revisions and matching grants |
| Encrypted store | Keeps values and optional account names in age files alongside policy metadata |
| Device unlock | Opens the agent identity with Windows DPAPI, macOS Keychain or a supplied agent passphrase |
| Command runner | Decrypts on use, starts the child and records audit metadata |

## How it works

- **Two tiers.** Owner-only keys use each enrolled device's `me` recipient. Agent-usable keys also include the enrolled `agents` recipients. The agent unlock opens the latter identity. Owner reveal requires an owner unlock for either tier.
- **Signed intent.** A canonical record binds the key name, tier, grants, revision and ciphertext digest. ECDSA P-256 signatures support the local owner signer and enrolled external signers. Device-local state remembers accepted roster and policy revisions.
- **Explicit handoff.** The trusted child receives the value in its environment or, with `--to-file`, through a temporary file. The broker writes decision and command metadata to a local JSONL audit file.
- **Owner unlock slots.** A slot can wrap the owner identity and signer with a recovery code or a passkey PRF-derived secret. The passkey client must obtain the PRF output. This repository contains the CLI and API, without a browser client.

### Security model and limits

The child process receives the plaintext credential and can disclose it. `--as` is a caller-supplied claim, so on an unlocked device a same-user process can use granted keys. A broken signature causes verification to refuse the key while the signature is invalid. The broker leaves the signed enabled flag and the upstream credential unchanged. See [SECURITY.md](SECURITY.md) for the trust boundaries and audit limits.

## Quickstart

Windows PowerShell, stable Rust with Cargo and a Windows linker, and Git on PATH. The example uses a disposable store and synthetic values. It requires no service account, Git remote or platform credential vault.

```powershell
cargo build
$env:DAWGKEY_HOME = Join-Path $PWD ('target/demo-' + [guid]::NewGuid().ToString('N'))
$env:DAWGKEY_ME_PASSPHRASE = 'demo-owner-unlock'
$env:DAWGKEY_AGENTS_PASSPHRASE = 'demo-agent-unlock'
$key = Join-Path $PWD 'target/debug/dawgkey.exe'

& $key init --device demo
'demo-credential' | & $key add reporting/api --stdin --grant agent:reporter
& $key check reporting/api --as agent:reporter
& $key use reporting/api --as agent:reporter --env DAWGKEY_DEMO -- powershell.exe -NoProfile -Command 'if ($env:DAWGKEY_DEMO) { Write-Output (''Credential received'') } else { exit 1 }'
& $key audit --name reporting/api
'{"v":1,"op":"keys.list","args":{}}' | & $key api

Remove-Item Env:DAWGKEY_ME_PASSPHRASE, Env:DAWGKEY_AGENTS_PASSPHRASE, Env:DAWGKEY_HOME
```

Expect `grant agent:reporter`, then `Credential received`, a local audit row and a JSON key listing. Outside the demo, the store defaults to `~/.dawg/keys` under the current user's home directory. Set `DAWGKEY_HOME` to override it. Team lookups use `~/.dawg/team.json` for the default store.

### Machine API

Run `dawgkey api` as a subprocess. Write one UTF-8 JSON request of up to 1 MiB to stdin, close the pipe, then read the JSON reply from stdout. Check the reply's `ok` field because structured application errors also return process status zero. Passphrases and secret values go in the request's `secrets` object. Protect the pipes on both sides, especially for `keys.reveal`, which returns plaintext to the owner client. Agent execution uses the CLI's `use` command.

## Tests

The local Windows run on Rust 1.99.0 passed 35 tests with zero failures or ignored tests. Run `cargo test` to repeat it. The suite uses synthetic keys and temporary stores to cover grants, denied use, ciphertext substitution, roster and policy verification, owner unlock slots, Windows DPAPI and the JSON API. The workflow in [.github/workflows/ci.yml](.github/workflows/ci.yml) defines formatting, Clippy and test checks. GitHub Actions execution is unverified.

## Project status

This is a local prototype for trusted owner-operated devices. The portfolio snapshot demonstrates the CLI and JSON API. Review of the machine API is ongoing, including roster recovery and the relationship between preview and apply. The Windows setup was verified locally. macOS Keychain and a browser passkey ceremony were outside that verification.

## Repository layout

```text
dawgkey/
|-- .github/
|   `-- workflows/
|-- src/
|   |-- api/
|   |-- api.rs
|   |-- cli.rs
|   |-- crypto.rs
|   |-- lib.rs
|   |-- main.rs
|   |-- metadata.rs
|   |-- model.rs
|   |-- paths.rs
|   |-- policy.rs
|   |-- store.rs
|   |-- unlock.rs
|   `-- when.rs
|-- tests/
|   |-- api.rs
|   `-- e2e.rs
|-- .gitignore
|-- Cargo.lock
|-- Cargo.toml
|-- README.md
|-- REFLECTION.md
`-- SECURITY.md
```

## License

MIT. See [LICENSE](LICENSE).
