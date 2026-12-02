# Security model and limits

dawgkey assumes an owner-controlled device, a trusted OS account and trusted child commands. It separates owner operations from normal agent execution and verifies signed policies before handing credentials to a command.

## Storage and authorization

- age encrypts values and optional account names to enrolled device recipients. Owner-only `me` records exclude the agent recipients. The `agents` tier includes both the owner and agent recipients. Labels, URLs, grants and other index metadata are visible in the store.
- Owner unlocks protect the local owner identity and signing key. Device unlock stores the agent passphrase using Windows DPAPI for the current user or the macOS login Keychain. The device unlock does not open the owner identity.
- A P-256 signature covers the canonical policy, including a digest of the encrypted payload. If the signature breaks, policy verification refuses the key. This does not actively disable the key, update the policy, revoke the upstream credential or stop a child that already received it.
- The signed roster and locally remembered revisions help the broker detect unauthorized store edits and older records it has already superseded. These checks depend on the integrity of the local pin and revision files. Device removal cannot revoke prior copies of ciphertext and decrypting identities.

## Process trust

- The caller chooses the executable. The child process receives the secret in plaintext in its environment or in a temporary file. It can read, copy, print, forward or retain the secret. A crash can leave a handoff file behind.
- `--as agent:ID` is a claim recorded in the audit, not authenticated agent identity. Scope and model flags are also caller-supplied. On an unlocked device, any process running as the same OS user can use granted keys by claiming a matching principal. The OS account and its local files are within the trust boundary.
- The CLI checks Treasury membership and requires a transaction reference to use a money key. It does not confirm the transaction was approved, enforce spending limits or inspect what an external service does with the credential.
- `get` and JSON `keys.reveal` deliberately return plaintext after an owner unlock. A client must manage that plaintext securely. A browser passkey PRF flow belongs in the calling client.

## Audit and sync

The local audit records fields such as key name, claimed principal, command and transaction reference. The broker omits the secret value and child arguments. Audit writes are best effort, the local log is mutable and coverage is incomplete. For example, JSON owner reveals do not produce audit entries.

Use only private, owner-controlled Git remotes if syncing the store. Remote history can retain old ciphertext and metadata. Store sync and device changes span multiple files, and this prototype has no independent security audit. Use synthetic credentials when evaluating it.
