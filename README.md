# `acdcr-cleanroom-verifier-py` — Independent Clean-Room Offline Verifier (`v0.1-draft` & `v0.2-draft`)

Independent clean-room Python implementation of the standalone zero-network ACDCR evidence bundle verifier (`acdcr_verify_cleanroom.py`), authored strictly from the normative specifications in [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) with **zero shared code** from the Rust reference implementation ([`acdcr`](https://github.com/0xMrBlueOps/acdcr)).

**Differential Parity:** **`105/105`** (`72/72` `v0.1-draft` + `33/33` `v0.2-draft`, `0` divergences against Rust `acdcr-verify`) + **`5/5`** `ACDCR-TREE-V2\x00` canonical tree-hash vectors + **`4/4`** live POSIX blob safety probes (`23/23` unit & conformance tests passing).  
**Sibling Repositories:** [`acdcr`](https://github.com/0xMrBlueOps/acdcr) | [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) | [`acdcr-adapters`](https://github.com/0xMrBlueOps/acdcr-adapters)  
**License:** `Apache-2.0` ([`LICENSE`](LICENSE))

---

## Usage

```bash
python3 acdcr_verify_cleanroom.py \
  --bundle <DIR> \
  --trust-store <FILE> \
  [--anchor <FILE>] \
  [--attestation <FILE>] \
  [--json]
```

Dual-version dispatch automatically inspects `manifest.jcs.json` (`acdcr-spec/v0.1-draft` vs. `acdcr-spec/v0.2-draft`) and rejects intra-bundle version mixing fail-closed with `Exit 11`.

---

## Normative Verification Pipeline (Phases A–F)

| Phase | Exit Code | Verified Invariants (`v0.1-draft` + `v0.2-draft`) |
| :--- | :---: | :--- |
| **Phase A** | `2` / `14` | Strict CLI validation (`SPEC-CLI-001`), zero-network offline execution (`SPEC-CLI-002`), `O_NOFOLLOW \| O_NONBLOCK` + `S_ISREG` regular-file checks (non-blocking refusal of symlinks, FIFOs, directories, devices), auto-detection of `<bundle>/recovery_attestation.jcs.json`, and `blobs/sha256/` filename & `S_ISREG` hygiene |
| **Phase B** | `10` | Iterative Restricted-JCS parser & canonicalizer (`SPEC-JCS-001..011`, `RFC-0001..0002`): strict UTF-8 without BOM, unpaired surrogate rejection, safe integers `[-2^53+1, 2^53-1]` (no floats, exponents, `-0`, leading zeros), reject-on-deviation Unicode NFC, duplicate-key rejection, UTF-16 code-unit key sorting, resource ceilings (`depth <= 64`, `members <= 1024`, `elements <= 4096`, `nodes <= 16384`, `doc <= 1 MiB`, `NDJSON <= 64 MiB` / `65,536` records), and streaming blob ceilings (`<= 64 MiB` single blob, `<= 256 MiB` aggregate) |
| **Phase C** | `11` | Strict schema & unknown-field rejection across all V1 + 9 additive V2 event types (`LLM_REQUEST_RECORDED`, `LLM_STREAM_COMPLETED`, `MCP_CALL_INTENT_RECORDED`, `POLICY_DECISION_RECORDED`, `MCP_CALL_RECEIPT_RECORDED`, `PERSISTENT_STATE_MUTATION_EVALUATED`, `SHELL_EXEC_EVALUATED`, `WORKSPACE_COMMIT_ATTESTED`, `WORKSPACE_OVERLAY_DISPOSITION_RECORDED`); cross-record `intent_seq` + `call_id` + `decision_seq` `ALLOW` binding; tightening-only ML verdicts; acyclic `K -> K + 1 -> K + 2` `VERIFIED_COMMIT` ordering & unresolved `UNKNOWN` write refusal; dangling `K + 1` crash-window refusal; `ATOMIC_DISCARD` `lowerdir_pre == lowerdir_post` check |
| **Phase D** | `12` | Non-empty event log, `run_id` + V2 `(session_id, slot_id, agent_id)` envelope consistency, `0..N-1` sequence monotonicity, `genesis`/`prev_record_hash` linkage, and `ACDCR-RECORD-V1\x00` SHA-256 record hashes |
| **Phase E** | `13` | Canonical RFC 8032 Ed25519 point decompression, Torsion-8 small-order public key & `R`-point rejection, `0 <= S < L` scalar check, strict `(event_type, trust_domain)` `SPEC-SIG-004` authorization matrix, and domain-separated signatures over `ACDCR-EVENT-SIG-V1\x00`, `ACDCR-ANCHOR-SIG-V1\x00`, and `ACDCR-RECOVERY-SIG-V1\x00` |
| **Phase F** | `14` | External chain-head anchor binding (`SPEC-ANCHOR-002`), V2 `session_id`/`slot_id` anchor binding, offline `blobs/sha256/<hex64>.bin` streaming SHA-256 + exact `size_bytes` matching against declared `blobs_present` entries, and `RecoveryAttestation` head/disposition binding (`SPEC-REC-001`, `SPEC-C2-006`) |

Includes standalone `compute_canonical_tree_v2()` implementing `ACDCR-TREE-V2\x00` UTF-16-sorted canonical directory hashing (`SPEC-C2-003`).

---

## Running Clean-Room Unit & Conformance Tests (`23/23`)

```bash
python3 -m unittest discover -s . -p "test_cleanroom_synthetic.py" -v
```

Requires a sibling checkout of [`acdcr-spec`](https://github.com/0xMrBlueOps/acdcr-spec) at `../acdcr-spec` for the `105`-vector conformance tests (`test_conformance_v01_all_72_vectors`, `test_conformance_v02_all_33_vectors`, and `test_conformance_v02_tree_hash_all_5_vectors`).

---

## Governance & Policies

[`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
