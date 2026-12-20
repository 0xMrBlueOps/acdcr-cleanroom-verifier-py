# Security Policy (`SECURITY.md`)

**Project:** ACDCR Clean-Room Offline Verifier — Python (`acdcr-cleanroom-verifier-py`)  
**Target Specification:** `acdcr-spec` `v0.1-draft` (`ACDCR-SPEC-00` through `ACDCR-SPEC-03`, `RFC-0001`, `RFC-0002`)

Security vulnerability reporting, coordinated disclosure SLAs (`<= 24h` acknowledgment, `<= 72h` triage, `<= 7d` critical remediation plan, `<= 30d` advisory & regression vector release), and safe-harbor protections follow [`../acdcr-spec/SECURITY.md`](../acdcr-spec/SECURITY.md).

- **Do NOT open public issues for undisclosed vulnerabilities.**
- Report privately via GitHub Security Advisories or PGP-encrypted email to `security@acdcr.dev`.
- Any differential discrepancy between `acdcr_verify_cleanroom.py` and Rust `acdcr-verify` on valid or adversarial evidence bundles **MUST** be reported and pinned as a permanent conformance vector in `acdcr-spec/conformance/`.
