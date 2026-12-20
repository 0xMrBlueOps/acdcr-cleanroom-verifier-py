# Security Policy (`SECURITY.md`)

**Project:** ACDCR Clean-Room Offline Verifier — Python (`acdcr-cleanroom-verifier-py`)  
**Target Specification:** `acdcr-spec` `v0.1-draft` (`ACDCR-SPEC-00` through `ACDCR-SPEC-03`, `RFC-0001`, `RFC-0002`)

Security vulnerability reporting, coordinated disclosure SLAs (`<= 24h` acknowledgment, `<= 72h` triage, `<= 7d` critical remediation plan, `<= 30d` advisory & regression vector release), and safe-harbor protections follow [`acdcr-spec/SECURITY.md`](https://github.com/0xMrBlueOps/acdcr-spec/blob/main/SECURITY.md).

- **Do NOT open public issues for undisclosed vulnerabilities.**
- Report privately via GitHub Security Advisories: https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py/security/advisories/new
- Any differential discrepancy between `acdcr_verify_cleanroom.py` and Rust `acdcr-verify` on valid or adversarial evidence bundles **MUST** be reported and pinned as a permanent conformance vector in `acdcr-spec/conformance/`.
