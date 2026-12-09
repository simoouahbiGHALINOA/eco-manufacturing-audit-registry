# eco-manufacturing-audit-registry

A safe Rust registry for approved production changes, recorded in an ordered SHA-256 digest chain.

## Integrity model

Each event captures a change ID, work order, machine, changed attribute, before/after values, approver, and caller-supplied event time. The registry rejects blank fields, no-op changes, duplicate change IDs, and timestamps earlier than the previous event. Events receive a contiguous sequence number and hash the versioned, length-prefixed event data together with the preceding digest. The first event links to a fixed all-zero genesis digest.

`AuditRegistry::verify` checks every event's data invariants, uniqueness, time ordering, sequence, chain link, and SHA-256 digest. Event fields are private and exposed through read-only accessors. Mutating a copied or internally corrupted event causes verification to fail.

This is an in-memory integrity mechanism, not a signed ledger or durable database. SHA-256 chaining makes edits detectable when a trusted prior digest is retained; it does not authenticate approvers, prevent rollback of the entire registry, or replace access controls and durable backups.

## Run

```powershell
cargo run
```

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

## Architecture and Pages

The Rust library validates production changes and owns append/verification behavior. The `sha2` crate supplies SHA-256. `docs/architecture.md` documents event encoding and verification. `docs/index.html` is the static GitHub Pages overview; `docs/chat.html` is a lightweight project FAQ, not a connected AI service.
