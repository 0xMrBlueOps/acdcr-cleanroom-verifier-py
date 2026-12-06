# Clean-Room Offline Verifier (`acdcr-verify`) — Python Implementation

Independent clean-room implementation of the ACDCR `v0.1-draft` offline evidence verifier (`acdcr-verify`), authored strictly from the normative specification documents (`ACDCR-SPEC-00` through `ACDCR-SPEC-03`) and `acdcr-evidence-bundle.schema.json`.

## Usage

```bash
python acdcr_verify_cleanroom.py \
  --bundle <DIR> \
  --trust-store <FILE> \
  [--anchor <FILE>] \
  [--attestation <FILE>] \
  [--json]
```

## Normative Coverage

- **Phase A (`Exit 2` / `Exit 14`):** CLI argument validation (`SPEC-CLI-001`), strict offline filesystem checks (`SPEC-CLI-002`), auto-detection of `<bundle>/recovery_attestation.jcs.json`, and external anchor lookup.
- **Phase B (`Exit 10`):** Custom recursive-descent Restricted-JCS parser and serializer enforcing `SPEC-JCS-001` through `SPEC-JCS-010` (strict UTF-8 without BOM, unpaired surrogate rejection, safe-integer range `[-9007199254740991, +9007199254740991]`, raw token inspection prohibiting floats/exponents/`-0`/leading zeros, reject-on-deviation Unicode NFC, duplicate key rejection, UTF-16 code-unit key sorting, canonical escaping, and byte-for-byte wire canonicality).
- **Phase C (`Exit 11`):** Strict schema and unknown-field rejection (`SPEC-CHAIN-001`), trust store uniqueness and `recovery_verifier` `off_host_sealed` custody checks (`SPEC-SIG-003`), tightening-only ML verdicts, monotonic containment lattice transitions, `RECOVERY_ATTESTATION` gate rule, post-`SNAPSHOTTED` shadow-sink gating (`SPEC-CHAIN-006`), and internal recovery attestation safety invariants (`SPEC-REC-001`).
- **Phase D (`Exit 12`):** Non-empty event log, `run_id` binding, `0..N-1` sequence monotonicity, genesis/previous hash linkage, and `ACDCR-RECORD-V1\x00` SHA-256 record hash computation (`SPEC-CHAIN-002..004`).
- **Phase E (`Exit 13`):** Canonical RFC 8032 point decompression, Torsion-8 small-order public key & `R`-point rejection, `0 <= S < L` scalar check, cofactorless verification cross-checked with OpenSSL (`SPEC-SIG-002`), event-to-domain authorization matrix (`SPEC-SIG-004`), and domain-separated signatures over `ACDCR-EVENT-SIG-V1\x00`, `ACDCR-ANCHOR-SIG-V1\x00`, and `ACDCR-RECOVERY-SIG-V1\x00`.
- **Phase F (`Exit 14`):** External chain-head anchor bindings (`SPEC-ANCHOR-002`) and recovery attestation chain-head bindings (`SPEC-REC-001`).

## Running Synthetic Clean-Room Self-Tests

```bash
python -m unittest discover -s . -p "test_cleanroom_synthetic.py" -v
```
