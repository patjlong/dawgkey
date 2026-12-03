# Reflection

## Why I built it

Agent jobs were calling APIs with keys in environment variables, where any process running as me could read them, and my Mac mini kept credentials in env files and launchd job files. A key pasted into a note also synced across machines and into git history. I wanted one private store across my phone, laptop, and Mac mini, managed from my inbox, where I toggle keys per scope, agent, model, or team and jobs use credentials without reading them.

I rejected Vaultwarden (too much server surface for one person) and KeePass (one master password with no per-device keys). I built on the `age` format (readable by `age`, `rage`, `passage`, and `sops`), adding a P-256 signature only my unlock can make so credentials stay mine and no agent widens its own permissions. I sign a grant once, the audit logs job usage, and money keys require Treasury membership plus a transaction reference (while limits and reconciliation stay in the transaction system).

## What went wrong and what I did

Claude Fable 5.1 co-wrote v0.1.0, and Codex (`gpt-6.1-sol`) ran a read-only Code Skeptic review from another provider. It returned 21 findings and STOP, then 12 more findings and STOP. Jobs on an unlocked device could read keys with `get`, the roster was unsigned, old records could be replayed, and CLI team names were trusted unchecked. The second pass caught that signed policies did not name their ciphertext by hash. Fixes landed the same night, reaching 24 Rust tests, and I tested denial paths for modified records, changed ciphertext, and restored older policies.

One identity boundary remains open. Because local agents run as my OS user, `--as` is an unauthenticated audit claim, and any same-user process on an unlocked device can use granted keys. We documented that limit in `SECURITY.md` and the README, locked `get` to my unlock, restricted `--as` to agent names, and required registry teams.

I disliked typing two passphrases at setup, so unlock slots with a WebAuthn passkey PRF secret and a one-time recovery code replaced them. Still, a 17 November 2026 audit found zero keys in either store and about 20 plaintext credential files on the Mac mini. On 1 December 2026 I initialized the Mac mini and signed an agents-tier grant at revision 3 for one mail job, while the laptop store and remaining plaintext files still wait for migration.

## How I keep AI-written code honest

Codex co-wrote the v1 machine API (19 files) and audited the desktop integration, and Claude Code reviewed that API from a git archive copy. This portfolio copy was prepared by Codex, reviewed by Gemini through Antigravity, leak-screened by Claude Code, and passed 35 Rust tests on Windows (`Rust 1.99.0`), after passing 22 tests on the Mac mini via Homebrew.

I am a business information systems student without a computer science degree, and I am not a deeply technical person. Reading Rust code, checking key schemas, and mapping credential flows in UML helped me direct this build, while AI wrote the code without me reviewing every line.

## What I'd do differently

I would initialize both machines and migrate old plaintext files before considering the broker active.

## Skills applied

- I used Rust, Cargo, Serde and integration tests to expose the same local store through a CLI and versioned JSON subprocess API.
- I combined age X25519 recipients for device access with P-256 signatures for policy changes and SHA-256 digests to bind policy to ciphertext.
- I worked with Windows DPAPI, macOS Keychain and additional owner unlock slots to keep agent execution and policy signing on separate unlock paths.
- I tested denial paths for modified records, changed ciphertext and restored older policies. I also tested that the child receives the intended value and that broker audit records omit it.
