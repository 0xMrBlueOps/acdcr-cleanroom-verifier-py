# Contributing & DCO Policy (`CONTRIBUTING.md`)

All contributions to `acdcr-cleanroom-verifier-py` are governed by [`acdcr-spec/CONTRIBUTING.md`](https://github.com/0xMrBlueOps/acdcr-spec/blob/main/CONTRIBUTING.md):

1. **DCO 1.1 Sign-Off Required:** Every commit **MUST** carry a `Signed-off-by: Real Name <email>` trailer (`git commit -s`) certifying compliance with the Developer Certificate of Origin 1.1 (`https://developercertificate.org/`) under `Apache-2.0`.
2. **Clean-Room Rule:** Implement changes strictly from normative `acdcr-spec` documents and JSON schemas—never copy logic from Rust `acdcr` crates.
3. **Differential Parity Requirement:** Every pull request **MUST** pass `test_cleanroom_synthetic.py` and `72/72` differential parity against Rust `acdcr-verify`.
