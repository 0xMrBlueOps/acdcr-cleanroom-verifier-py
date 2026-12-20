# Clean-Room Governance (`GOVERNANCE.md`)

**Project:** ACDCR Clean-Room Offline Verifier — Python (`acdcr-cleanroom-verifier-py`)

1. **Independent Clean-Room Mandate:** This verifier **MUST** remain independently implemented strictly from [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) (`ACDCR-SPEC-00` through `ACDCR-SPEC-03`, `RFC-0001`, `RFC-0002`, and `schemas/v0.1-draft/acdcr-evidence-bundle.schema.json`). Maintainers **MUST NOT** copy source code from the Rust `acdcr` implementation.
2. **Differential Parity Gate:** `acdcr_verify_cleanroom.py` **MUST** maintain `100%` exit-code and status parity (`72/72` conformance vectors) with the canonical Rust `acdcr-verify` CLI under zero-network offline execution.
3. **Subordination to `acdcr-spec`:** Any change to parser limits, regular-file/symlink policy, hash-chain verification, or Ed25519 signature rules requires an accepted upstream `acdcr-spec` RFC and conformance vector first.
