# Architecture

## Purpose and record model

`ProductionChange` describes a manufacturing change with a caller-provided event time, work order, machine, attribute, before/after values, and approver identifier. The registry is deterministic and in-memory: it does not generate timestamps, persist records, or make external calls.

## Append and verification

1. Reject blank fields and no-op changes.
2. Enforce unique change IDs and nondecreasing event times.
3. Assign the next contiguous sequence number.
4. Compute SHA-256 over a version tag, fixed-width big-endian sequence/time values, and length-prefixed UTF-8 fields, including the previous event digest.
5. Store each event with private fields and read-only accessors. The first previous digest is 64 zero characters.

`verify` rechecks domain constraints, uniqueness, time order, sequence, prior-digest links, and every digest. A changed event is reported at its chain index. This design provides tamper evidence only when a trusted digest is stored separately; it is not an authenticated or durable ledger.

## Interfaces and operations

- `AuditRegistry::append(ProductionChange)` validates and adds an event.
- `AuditRegistry::verify()` validates the full chain.
- `AuditRegistry::events()` provides read-only event access.
- `src/main.rs` appends and verifies an example production change.
- Unit tests cover deterministic chains, field validation, duplicate IDs, timestamp order, and tampering.
- GitHub Actions validates formatting, Clippy warnings, tests, and build. The Pages workflow serves the static `docs/` content from the default branch.
