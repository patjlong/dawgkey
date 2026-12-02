# Reflection

## Skills applied

- I used Rust, Cargo, Serde and integration tests to expose the same local store through a CLI and versioned JSON subprocess API.
- I combined age X25519 recipients for device access with P-256 signatures for policy changes and SHA-256 digests to bind policy to ciphertext.
- I worked with Windows DPAPI, macOS Keychain and additional owner unlock slots to keep agent execution and policy signing on separate unlock paths.
- I tested denial paths for modified records, changed ciphertext and restored older policies. I also tested that the child receives the intended value and that broker audit records omit it.

## What I learned

- The earlier policy format signed the grant without identifying the exact encrypted file. Binding the ciphertext digest to the signed record made substitution a verification failure.
- The device unlock is convenient for unattended jobs. It also makes the OS account part of the trust boundary, and a caller-supplied agent label does not establish identity.
- The same secret can travel through several interfaces. I had to test the child environment, audit output and owner reveal separately to understand where plaintext appears.
- A transaction reference helps explain why a financial credential was used. Approval, amount limits and reconciliation belong in the system that handles the transaction.

## Real-world use and career relevance

I see this project as a small example of AI governance at the point where an agent calls a tool. It gave me practice turning approval rules into signed controls, testing failure paths and describing what the audit evidence can support. The same work comes up in secure agent deployment, credential management and compliance reviews, where teams need to know who authorized access, where plaintext can flow and which decisions were recorded.
