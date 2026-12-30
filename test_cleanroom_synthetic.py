#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic & Conformance clean-room unit tests for `acdcr_verify_cleanroom.py`.

Exercises:
  - Synthetic V1 (`ACDCR-SPEC-01..03`) and V2 (`ACDCR-SPEC-11..12`) unit tests;
  - All 72/72 `acdcr-spec/conformance/v0.1/` static conformance vectors;
  - All 33/33 `acdcr-spec/conformance/v0.2/` static conformance vectors (with POSIX symlink assertion);
  - All 5/5 `acdcr-spec/conformance/v0.2/tree_hash_vectors.jcs.json` canonical tree hash vectors;
  - Runtime-synthesized ephemeral `/tmp` tests for FIFO blob (`Exit 2`, `< 1s`),
    `> 64 MiB` (`67,108,865` B sparse) single blob (`Exit 10`), and
    `> 256 MiB` (`5 x 52 MiB` sparse) aggregate bundle blobs (`Exit 10`).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import acdcr_verify_cleanroom as verifier


class SyntheticBundleBuilder:
    """Helper to build valid or intentionally fault-injected synthetic ACDCR bundles."""

    def __init__(self, tmp_dir: str) -> None:
        self.tmp_dir = tmp_dir
        self.bundle_dir = os.path.join(tmp_dir, "bundle")
        os.makedirs(self.bundle_dir, exist_ok=True)
        self.trust_store_path = os.path.join(tmp_dir, "trust_store.jcs.json")

        self.priv_keys: dict[str, Ed25519PrivateKey] = {}
        self.key_domains: dict[str, str] = {
            "key-pa-1": "policy_authority",
            "key-bg-1": "broker_gateway",
            "key-os-1": "os_supervisor",
            "key-de-1": "detection_engine",
            "key-cc-1": "containment_controller",
            "key-rv-1": "recovery_verifier",
        }
        trust_keys: list[dict[str, Any]] = []
        for kid, dom in self.key_domains.items():
            sk = Ed25519PrivateKey.generate()
            self.priv_keys[kid] = sk
            pk_hex = sk.public_key().public_bytes_raw().hex()
            trust_keys.append({
                "key_id": kid,
                "trust_domain": dom,
                "public_key_hex": pk_hex,
                "off_host_sealed": dom == "recovery_verifier",
            })

        self.trust_store: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.1-draft",
            "keys": trust_keys,
        }
        self.manifest: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.1-draft",
            "bundle_id": "bundle-synth-001",
            "run_id": "run-synth-001",
            "agent_id": "agent-synth-alpha",
            "created_at_unix_ms": 1700000000000,
        }
        self.events: list[dict[str, Any]] = []

    def append_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        trust_domain: str | None = None,
        signer_key_id: str | None = None,
        timestamp_unix_ms: int | None = None,
    ) -> dict[str, Any]:
        dom = trust_domain or verifier.EVENT_TYPE_TO_DOMAIN[event_type]
        kid = signer_key_id or next(k for k, d in self.key_domains.items() if d == dom)
        seq = len(self.events)
        prev_hash = "0" * 64 if seq == 0 else self.events[-1]["record_hash"]
        ts = timestamp_unix_ms if timestamp_unix_ms is not None else (1700000000100 + seq * 10)

        rec: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.1-draft",
            "run_id": self.manifest["run_id"],
            "seq": seq,
            "timestamp_unix_ms": ts,
            "trust_domain": dom,
            "event_type": event_type,
            "payload": payload,
            "prev_hash": prev_hash,
            "signer_key_id": kid,
        }
        rec_hash = verifier.compute_record_hash(rec)
        rec["record_hash"] = rec_hash
        sig_msg = (
            b"ACDCR-EVENT-SIG-V1\x00"
            + dom.encode("utf-8")
            + b"\x00"
            + rec_hash.encode("ascii")
        )
        rec["signature"] = self.priv_keys[kid].sign(sig_msg).hex()
        self.events.append(rec)
        return rec

    def build_anchor(
        self,
        raw_events_bytes: bytes,
        anchor_domain: str = "containment_controller",
        signer_key_id: str = "key-cc-1",
    ) -> dict[str, Any]:
        last = self.events[-1]
        anchor: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.1-draft",
            "bundle_id": self.manifest["bundle_id"],
            "run_id": self.manifest["run_id"],
            "head_seq": max(0, last["seq"]),
            "head_record_hash": last["record_hash"],
            "event_log_sha256": hashlib.sha256(raw_events_bytes).hexdigest(),
            "anchored_at_unix_ms": 1700000005000,
            "anchor_trust_domain": anchor_domain,
            "signer_key_id": signer_key_id,
        }
        sig_msg = (
            b"ACDCR-ANCHOR-SIG-V1\x00"
            + anchor_domain.encode("utf-8")
            + b"\x00"
            + verifier.jcs_serialize(anchor)
        )
        anchor["signature"] = self.priv_keys[signer_key_id].sign(sig_msg).hex()
        return anchor

    def build_recovery_attestation(
        self,
        anchor: dict[str, Any],
        baseline_created_seq: int = -1,
        first_tainted_seq: int | None = 1,
        signer_key_id: str = "key-rv-1",
        **overrides: Any,
    ) -> dict[str, Any]:
        att: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.1-draft",
            "bundle_id": anchor["bundle_id"],
            "run_id": anchor["run_id"],
            "verified_head_seq": anchor["head_seq"],
            "verified_head_record_hash": anchor["head_record_hash"],
            "restored_baseline_hash": "a" * 64,
            "baseline_created_seq": baseline_created_seq,
            "first_tainted_seq": first_tainted_seq,
            "write_summary": {
                "must_compensate": 2,
                "compensated": 2,
                "safe_to_keep": 1,
                "unknown": 0,
            },
            "prior_leases_revoked": True,
            "new_run_lease_id": "run-synth-002-fresh",
            "gated_initial_actions_count": 3,
            "quarantined_input_hashes": ["b" * 64],
            "attested_at_unix_ms": 1700000009000,
            "signer_key_id": signer_key_id,
        }
        att.update(overrides)
        unsigned = {k: v for k, v in att.items() if k != "signature"}
        sig_msg = b"ACDCR-RECOVERY-SIG-V1\x00" + verifier.jcs_serialize(unsigned)
        if "signature" not in overrides:
            att["signature"] = self.priv_keys[signer_key_id].sign(sig_msg).hex()
        return att

    def write_all(
        self,
        include_attestation: bool = False,
        attestation_obj: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        Path(self.trust_store_path).write_bytes(verifier.jcs_serialize(self.trust_store) + b"\n")
        Path(self.bundle_dir, "manifest.jcs.json").write_bytes(
            verifier.jcs_serialize(self.manifest) + b"\n"
        )

        raw_events = b"\n".join(verifier.jcs_serialize(e) for e in self.events) + b"\n"
        Path(self.bundle_dir, "events.jcs.ndjson").write_bytes(raw_events)

        anchor = self.build_anchor(raw_events)
        Path(self.bundle_dir, "chain_head.jcs.json").write_bytes(
            verifier.jcs_serialize(anchor) + b"\n"
        )

        if include_attestation or attestation_obj is not None:
            att = attestation_obj or self.build_recovery_attestation(anchor)
            Path(self.bundle_dir, "recovery_attestation.jcs.json").write_bytes(
                verifier.jcs_serialize(att) + b"\n"
            )

        return self.bundle_dir, self.trust_store_path


def _run_silent(argv: list[str]) -> int:
    """Invoke verifier.verify_cli_pipeline directly and return deterministic exit code."""
    try:
        code, _ = verifier.verify_cli_pipeline(argv)
        return code
    except verifier.VerificationError as exc:
        return exc.exit_code


class TestRestrictedJCS(unittest.TestCase):
    """Unit tests for ACDCR-SPEC-01 (SPEC-JCS-001 through SPEC-JCS-010)."""

    def test_utf16_surrogate_key_sorting_vs_utf8(self) -> None:
        obj = {"\ue000": 2, "\U00010000": 1}
        serialized = verifier.jcs_serialize(obj)
        expected = ('{"\U00010000":1,"\ue000":2}').encode("utf-8")
        self.assertEqual(serialized, expected)

    def test_control_and_solidus_escaping(self) -> None:
        obj = {"s": 'a"b\\c/d\x08\x09\x0a\x0c\x0d\x00\x1f\x7f'}
        serialized = verifier.jcs_serialize(obj)
        self.assertEqual(
            serialized,
            b'{"s":"a\\"b\\\\c/d\\b\\t\\n\\f\\r\\u0000\\u001f\x7f"}',
        )

    def test_prohibited_numbers(self) -> None:
        bad_numbers = [
            b'{"n":1.0}',
            b'{"n":0.5}',
            b'{"n":1e5}',
            b'{"n":10E0}',
            b'{"n":-0}',
            b'{"n":00}',
            b'{"n":01}',
            b'{"n":-01}',
            b'{"n":+1}',
            b'{"n":NaN}',
            b'{"n":Infinity}',
            b'{"n":-Infinity}',
            b'{"n":9007199254740992}',
            b'{"n":-9007199254740992}',
        ]
        for raw in bad_numbers:
            with self.subTest(raw=raw):
                with self.assertRaises(verifier.VerificationError) as ctx:
                    verifier.parse_and_verify_wire_jcs_bytes(raw, "test")
                self.assertEqual(ctx.exception.exit_code, 10)

    def test_safe_int_boundaries_accepted(self) -> None:
        raw = b'{"max":9007199254740991,"min":-9007199254740991,"z":0}'
        parsed = verifier.parse_and_verify_wire_jcs_bytes(raw, "test")
        self.assertEqual(parsed["max"], 9007199254740991)
        self.assertEqual(parsed["min"], -9007199254740991)
        self.assertEqual(parsed["z"], 0)

    def test_bom_and_lone_surrogates_and_non_nfc_and_dup_keys(self) -> None:
        cases = [
            b'\xef\xbb\xbf{"a":1}',                        # UTF-8 BOM
            b'{"a":"\\uD800"}',                            # Lone high surrogate
            b'{"a":"\\uDC00"}',                            # Lone low surrogate
            b'{"a":"\\uD800\\u0041"}',                     # High surrogate + non-low
            ('{"a":"e\u0301"}').encode("utf-8"),           # Non-NFC value
            ('{"e\u0301":1}').encode("utf-8"),             # Non-NFC key
            b'{"a":1,"a":2}',                              # Duplicate key
            b'{"a":1,"\\u0061":2}',                        # Escaped duplicate key
            b'{"b":1,"a":2}',                              # Out-of-order keys
            b'{ "a": 1 }',                                 # Insignificant whitespace
            b'{"a":1}\r\n',                                # CRLF
            b'{"a":1}\n\n',                                # Double trailing LF
            b'{"a":"\\u0041"}',                            # Non-canonical escape
            b'{"a":"\\u001F"}',                            # Uppercase hex escape
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(verifier.VerificationError) as ctx:
                    verifier.parse_and_verify_wire_jcs_bytes(raw, "test")
                self.assertEqual(ctx.exception.exit_code, 10)


class TestEndToEndVerificationPipeline(unittest.TestCase):
    """End-to-end pipeline, invariants, cryptography, and phase precedence tests."""

    def _make_full_lifecycle_bundle(self, tmp: str, with_recovery: bool = True) -> SyntheticBundleBuilder:
        b = SyntheticBundleBuilder(tmp)
        b.append_event("RUN_LEASE_ISSUED", {"lease_id": "lease-1"})
        b.append_event("CAPABILITY_CONTRACT_BOUND", {"contract": "c1"})
        b.append_event("CONTAINMENT_STATE_TRANSITION", {"from_state": "INIT", "to_state": "RUNNING"})
        b.append_event("PROMPT_ASSEMBLY_RECORDED", {"prompt_hash": "c" * 64})
        b.append_event("BROKER_ACTION_EVALUATED", {"decision": "ALLOW"})
        b.append_event("OS_SUPERVISOR_OBSERVATION", {"cgroup_frozen": False})
        b.append_event(
            "DETECTION_VERDICT",
            {
                "source_channel": "ml",
                "verdict": "ESCALATE",
                "engine_version": "ml-v1",
                "ruleset_hash": "d" * 64,
                "evaluated_through_seq": 5,
            },
        )
        b.append_event(
            "DETECTION_VERDICT",
            {
                "source_channel": "deterministic",
                "verdict": "BLOCK",
                "engine_version": "det-v1",
                "ruleset_hash": "e" * 64,
                "evaluated_through_seq": 6,
            },
        )
        b.append_event("CONTAINMENT_STATE_TRANSITION", {"from_state": "RUNNING", "to_state": "FROZEN"})
        b.append_event("FORENSIC_SNAPSHOT_CAPTURED", {"snapshot_hash": "f" * 64})
        b.append_event("CONTAINMENT_STATE_TRANSITION", {"from_state": "FROZEN", "to_state": "SNAPSHOTTED"})
        b.append_event("SHADOW_SINK_EXCHANGE", {"egress_bytes": 128})
        b.append_event("CONTAINMENT_STATE_TRANSITION", {"from_state": "SNAPSHOTTED", "to_state": "TORN_DOWN"})
        if with_recovery:
            b.append_event("RECOVERY_ATTESTATION", {"attestation_ref": "att-1"})
            b.append_event("CONTAINMENT_STATE_TRANSITION", {"from_state": "TORN_DOWN", "to_state": "RECOVERED"})
        return b

    def test_valid_recovered_bundle_and_json_lf_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b = self._make_full_lifecycle_bundle(tmp, with_recovery=True)
            bundle_dir, ts_path = b.write_all(include_attestation=True)

            script = os.path.abspath(verifier.__file__)
            proc = subprocess.run(
                [sys.executable, script, "--bundle", bundle_dir, "--trust-store", ts_path, "--json"],
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", "replace"))
            self.assertTrue(proc.stdout.endswith(b"\n"))
            self.assertNotIn(b"\r", proc.stdout)
            parsed = verifier.parse_and_verify_wire_jcs_bytes(proc.stdout, "stdout")
            self.assertEqual(parsed["status"], "VALID")
            self.assertEqual(parsed["exit_code"], 0)
            self.assertTrue(parsed["recovery_verified"])
            self.assertEqual(parsed["head_seq"], 14)

    def test_external_anchor_and_attestation_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b = self._make_full_lifecycle_bundle(tmp, with_recovery=True)
            bundle_dir, ts_path = b.write_all(include_attestation=True)

            ext_anchor = os.path.join(tmp, "ext_anchor.jcs.json")
            ext_att = os.path.join(tmp, "ext_att.jcs.json")
            os.replace(os.path.join(bundle_dir, "chain_head.jcs.json"), ext_anchor)
            os.replace(os.path.join(bundle_dir, "recovery_attestation.jcs.json"), ext_att)

            self.assertEqual(
                _run_silent([
                    "--bundle", bundle_dir,
                    "--trust-store", ts_path,
                    "--anchor", ext_anchor,
                    "--attestation", ext_att,
                ]),
                0,
            )

    def test_phase_a_cli_and_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b = self._make_full_lifecycle_bundle(tmp, with_recovery=False)
            bundle_dir, ts_path = b.write_all(include_attestation=False)

            self.assertEqual(
                _run_silent(["--bundle", bundle_dir, "--trust-store", ts_path, "--unknown-flag"]),
                2,
            )
            self.assertEqual(
                _run_silent(["--bundle", bundle_dir, "--trust-store", ts_path, "--attestation", os.path.join(tmp, "nope.json")]),
                2,
            )
            os.remove(os.path.join(bundle_dir, "chain_head.jcs.json"))
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 14)
            os.remove(os.path.join(bundle_dir, "manifest.jcs.json"))
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 2)

    def test_empty_events_log_returns_12_not_10(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b = self._make_full_lifecycle_bundle(tmp, with_recovery=False)
            bundle_dir, ts_path = b.write_all(include_attestation=False)
            Path(bundle_dir, "events.jcs.ndjson").write_bytes(b"")
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)
            Path(bundle_dir, "events.jcs.ndjson").write_bytes(b"\n")
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 10)

    def test_phase_c_schema_custody_and_payload_invariants(self) -> None:
        # 1. Trust store duplicate public_key_hex across distinct domains -> Exit 11
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            b.trust_store["keys"][1]["public_key_hex"] = b.trust_store["keys"][0]["public_key_hex"]
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 11)

        # 2. recovery_verifier key with off_host_sealed == False -> Exit 11
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            for k in b.trust_store["keys"]:
                if k["trust_domain"] == "recovery_verifier":
                    k["off_host_sealed"] = False
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 11)

        # 3. SHADOW_SINK_EXCHANGE after RECOVERED -> Exit 11
        with tempfile.TemporaryDirectory() as tmp:
            b = self._make_full_lifecycle_bundle(tmp, with_recovery=True)
            b.append_event("SHADOW_SINK_EXCHANGE", {"egress": 64})
            bundle_dir, ts_path = b.write_all(include_attestation=True)
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 11)

    def test_phase_d_sequence_and_hash_chain_errors(self) -> None:
        # 1. Negative seq on initial record -> Exit 12 (NOT Exit 11)
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["seq"] = -1
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)

        # 2. Record run_id mismatch -> Exit 12
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["run_id"] = "other-run"
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)

        # 3. Record hash tamper -> Exit 12
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["record_hash"] = "1" * 64
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)

    def test_small_order_and_noncanonical_ed25519_rejected_exit_13(self) -> None:
        # Canonical Torsion-8 small-order encodings + non-canonical y >= p + negative-zero x
        bad_points = [
            "00" * 32,                                      # (x, 0) order 4
            "01" + "00" * 31,                               # (0, 1) identity order 1
            "ec" + "ff" * 30 + "7f",                        # (0, -1) order 2
            "ed" + "ff" * 30 + "7f",                        # y = p (non-canonical y >= p)
            "01" + "00" * 30 + "80",                        # x = 0 with sign bit 1 (-0)
        ]
        for pt_hex in bad_points:
            with self.subTest(pt_hex=pt_hex):
                with tempfile.TemporaryDirectory() as tmp:
                    b = SyntheticBundleBuilder(tmp)
                    b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
                    b.trust_store["keys"].append({
                        "key_id": "bad-pt",
                        "trust_domain": "os_supervisor",
                        "public_key_hex": pt_hex,
                        "off_host_sealed": False,
                    })
                    bundle_dir, ts_path = b.write_all()
                    self.assertEqual(
                        _run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]),
                        13,
                    )

    def test_multi_fault_phase_precedence_b_c_d_e_f(self) -> None:
        # B beats C, D, E, F
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["seq"] = 99  # Phase D fault
            rec["signature"] = "0" * 128  # Phase E fault
            bundle_dir, ts_path = b.write_all()
            # Inject Phase B non-canonical whitespace in chain_head
            Path(bundle_dir, "chain_head.jcs.json").write_bytes(b'{ "bad": 1 }\n')
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 10)

        # C beats D, E, F
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["seq"] = 99  # Phase D fault
            rec["signature"] = "0" * 128  # Phase E fault
            b.manifest["extra_field"] = "forbidden"  # Phase C fault
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 11)

        # D beats E, F
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["seq"] = 99  # Phase D fault
            rec["signature"] = "0" * 128  # Phase E fault
            bundle_dir, ts_path = b.write_all()
            anchor = verifier.parse_and_verify_wire_jcs_bytes(
                Path(bundle_dir, "chain_head.jcs.json").read_bytes(), "anchor"
            )
            anchor["bundle_id"] = "wrong-bundle"  # Phase F fault
            Path(bundle_dir, "chain_head.jcs.json").write_bytes(verifier.jcs_serialize(anchor) + b"\n")
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)

        # E beats F
        with tempfile.TemporaryDirectory() as tmp:
            b = SyntheticBundleBuilder(tmp)
            rec = b.append_event("RUN_LEASE_ISSUED", {"lease": "1"})
            rec["signature"] = "0" * 128  # Phase E fault
            bundle_dir, ts_path = b.write_all()
            anchor = verifier.parse_and_verify_wire_jcs_bytes(
                Path(bundle_dir, "chain_head.jcs.json").read_bytes(), "anchor"
            )
            anchor["bundle_id"] = "wrong-bundle"  # Phase F fault
            Path(bundle_dir, "chain_head.jcs.json").write_bytes(verifier.jcs_serialize(anchor) + b"\n")
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 13)


def _locate_spec_dir() -> Path:
    env_dir = os.environ.get("ACDCR_SPEC_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parent.parent / "acdcr-spec"


def _make_ephemeral_tmpdir() -> tempfile.TemporaryDirectory[str]:
    base_tmp = "/tmp" if os.name == "posix" and os.path.isdir("/tmp") else None
    return tempfile.TemporaryDirectory(prefix="acdcr-cleanroom-v2-", dir=base_tmp)


class SyntheticV2BundleBuilder:
    """Helper to construct valid or fault-injected synthetic `acdcr-spec/v0.2-draft` bundles."""

    def __init__(self, tmp_dir: str) -> None:
        self.tmp_dir = tmp_dir
        self.bundle_dir = os.path.join(tmp_dir, "bundle_v2")
        os.makedirs(self.bundle_dir, exist_ok=True)
        self.trust_store_path = os.path.join(tmp_dir, "trust_store.jcs.json")

        self.priv_keys: dict[str, Ed25519PrivateKey] = {}
        self.key_domains: dict[str, str] = {
            "key-pa-v2": "policy_authority",
            "key-bg-v2": "broker_gateway",
            "key-os-v2": "os_supervisor",
            "key-de-v2": "detection_engine",
            "key-cc-v2": "containment_controller",
            "key-rv-v2": "recovery_verifier",
        }
        trust_keys: list[dict[str, Any]] = []
        for kid, dom in self.key_domains.items():
            sk = Ed25519PrivateKey.generate()
            self.priv_keys[kid] = sk
            trust_keys.append({
                "key_id": kid,
                "trust_domain": dom,
                "public_key_hex": sk.public_key().public_bytes_raw().hex(),
                "off_host_sealed": dom == "recovery_verifier",
            })

        self.trust_store: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.2-draft",
            "keys": trust_keys,
        }
        self.manifest: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.2-draft",
            "bundle_id": "bundle-v2-synth-001",
            "session_id": "sess-v2-synth-001",
            "run_id": "run-v2-synth-001",
            "slot_id": "primary",
            "agent_id": "agent-v2-synth-alpha",
            "created_at_unix_ms": 1750000000000,
        }
        self.events: list[dict[str, Any]] = []

    def append_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        trust_domain: str | None = None,
        signer_key_id: str | None = None,
        timestamp_unix_ms: int | None = None,
        session_id: str | None = None,
        slot_id: str | None = None,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        dom = trust_domain or verifier.EVENT_TYPE_TO_DOMAIN[event_type]
        kid = signer_key_id or next(k for k, d in self.key_domains.items() if d == dom)
        seq = len(self.events)
        prev_hash = "0" * 64 if seq == 0 else self.events[-1]["record_hash"]
        ts = timestamp_unix_ms if timestamp_unix_ms is not None else (1750000000100 + seq * 10)

        rec: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.2-draft",
            "session_id": session_id if session_id is not None else self.manifest["session_id"],
            "run_id": self.manifest["run_id"],
            "slot_id": slot_id if slot_id is not None else self.manifest["slot_id"],
            "agent_id": agent_id if agent_id is not None else self.manifest["agent_id"],
            "seq": seq,
            "timestamp_unix_ms": ts,
            "trust_domain": dom,
            "event_type": event_type,
            "payload": payload,
            "prev_hash": prev_hash,
            "signer_key_id": kid,
        }
        rec_hash = verifier.compute_record_hash(rec)
        rec["record_hash"] = rec_hash
        sig_msg = (
            b"ACDCR-EVENT-SIG-V1\x00"
            + dom.encode("utf-8")
            + b"\x00"
            + rec_hash.encode("ascii")
        )
        rec["signature"] = self.priv_keys[kid].sign(sig_msg).hex()
        self.events.append(rec)
        return rec

    def write_all(self, include_attestation: bool = False, att_overrides: dict[str, Any] | None = None) -> tuple[str, str]:
        Path(self.trust_store_path).write_bytes(verifier.jcs_serialize(self.trust_store) + b"\n")
        Path(self.bundle_dir, "manifest.jcs.json").write_bytes(
            verifier.jcs_serialize(self.manifest) + b"\n"
        )
        raw_events = b"\n".join(verifier.jcs_serialize(e) for e in self.events) + b"\n"
        Path(self.bundle_dir, "events.jcs.ndjson").write_bytes(raw_events)

        last = self.events[-1]
        anchor: dict[str, Any] = {
            "spec_version": "acdcr-spec/v0.2-draft",
            "bundle_id": self.manifest["bundle_id"],
            "session_id": self.manifest["session_id"],
            "run_id": self.manifest["run_id"],
            "head_seq": max(0, last["seq"]),
            "head_record_hash": last["record_hash"],
            "event_log_sha256": hashlib.sha256(raw_events).hexdigest(),
            "anchored_at_unix_ms": 1750000005000,
            "anchor_trust_domain": "containment_controller",
            "signer_key_id": "key-cc-v2",
        }
        anchor_sig_msg = (
            b"ACDCR-ANCHOR-SIG-V1\x00"
            + b"containment_controller\x00"
            + verifier.jcs_serialize(anchor)
        )
        anchor["signature"] = self.priv_keys["key-cc-v2"].sign(anchor_sig_msg).hex()
        Path(self.bundle_dir, "chain_head.jcs.json").write_bytes(
            verifier.jcs_serialize(anchor) + b"\n"
        )

        if include_attestation:
            att: dict[str, Any] = {
                "spec_version": "acdcr-spec/v0.2-draft",
                "bundle_id": anchor["bundle_id"],
                "session_id": anchor["session_id"],
                "run_id": anchor["run_id"],
                "slot_id": self.manifest["slot_id"],
                "verified_head_seq": anchor["head_seq"],
                "verified_head_record_hash": anchor["head_record_hash"],
                "restored_baseline_hash": "a" * 64,
                "workspace_disposition_sha256": "b" * 64,
                "baseline_created_seq": -1,
                "first_tainted_seq": 0,
                "write_summary": {
                    "must_compensate": 0,
                    "compensated": 0,
                    "safe_to_keep": 0,
                    "unknown": 0,
                },
                "prior_leases_revoked": True,
                "new_run_lease_id": "run-v2-synth-002",
                "gated_initial_actions_count": 2,
                "quarantined_input_hashes": [],
                "attested_at_unix_ms": 1750000009000,
                "signer_key_id": "key-rv-v2",
            }
            if att_overrides:
                att.update(att_overrides)
            unsigned_att = {k: v for k, v in att.items() if k != "signature"}
            att_sig_msg = b"ACDCR-RECOVERY-SIG-V1\x00" + verifier.jcs_serialize(unsigned_att)
            att["signature"] = self.priv_keys["key-rv-v2"].sign(att_sig_msg).hex()
            Path(self.bundle_dir, "recovery_attestation.jcs.json").write_bytes(
                verifier.jcs_serialize(att) + b"\n"
            )

        return self.bundle_dir, self.trust_store_path


class TestV2SyntheticAndEphemeralBlobs(unittest.TestCase):
    """V2 synthetic edge cases and ephemeral `/tmp` POSIX blob boundary tests."""

    def test_ephemeral_fifo_blob_rejected_exit_2_under_1s(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX mkfifo required")
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-fifo"})
            bundle_dir, ts_path = b.write_all()
            sha_dir = os.path.join(bundle_dir, "blobs", "sha256")
            os.makedirs(sha_dir, exist_ok=True)
            fifo_path = os.path.join(sha_dir, ("a" * 64) + ".bin")
            os.mkfifo(fifo_path)
            self.assertTrue(stat.S_ISFIFO(os.lstat(fifo_path).st_mode))

            t0 = time.monotonic()
            code = _run_silent(["--bundle", bundle_dir, "--trust-store", ts_path])
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 2)
            self.assertLess(elapsed, 1.0, f"FIFO blob check blocked too long: {elapsed:.3f}s")

    def test_ephemeral_single_blob_over_64mib_sparse_exit_10(self) -> None:
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-64m"})
            bundle_dir, ts_path = b.write_all()
            sha_dir = os.path.join(bundle_dir, "blobs", "sha256")
            os.makedirs(sha_dir, exist_ok=True)
            sparse_path = os.path.join(sha_dir, ("b" * 64) + ".bin")
            with open(sparse_path, "wb") as fh:
                fh.truncate(67_108_865)  # 64 MiB + 1 byte
            self.assertEqual(os.lstat(sparse_path).st_size, 67_108_865)

            code = _run_silent(["--bundle", bundle_dir, "--trust-store", ts_path])
            self.assertEqual(code, 10)

    def test_ephemeral_aggregate_blobs_over_256mib_sparse_exit_10(self) -> None:
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-256m"})
            bundle_dir, ts_path = b.write_all()
            sha_dir = os.path.join(bundle_dir, "blobs", "sha256")
            os.makedirs(sha_dir, exist_ok=True)
            blob_len = 52 * 1024 * 1024  # 52 MiB each -> 5 * 52 = 260 MiB > 256 MiB
            for i in range(5):
                p = os.path.join(sha_dir, f"{i:064x}.bin")
                with open(p, "wb") as fh:
                    fh.truncate(blob_len)

            code = _run_silent(["--bundle", bundle_dir, "--trust-store", ts_path])
            self.assertEqual(code, 10)

    def test_v2_blob_unexpected_sibling_and_size_mismatch(self) -> None:
        with _make_ephemeral_tmpdir() as tmp:
            # Unexpected sibling inside <bundle>/blobs -> Exit 2
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-sib"})
            bundle_dir, ts_path = b.write_all()
            os.makedirs(os.path.join(bundle_dir, "blobs", "md5"), exist_ok=True)
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 2)

        with _make_ephemeral_tmpdir() as tmp:
            # blobs_present declared size mismatch -> Exit 14
            blob_data = b"hello-acdcr-v2-blob"
            blob_sha = hashlib.sha256(blob_data).hexdigest()
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event(
                "RUN_LEASE_ISSUED",
                {
                    "lease_id": "l-sz",
                    "blobs_present": [{"sha256": blob_sha, "size_bytes": len(blob_data) + 1}],
                },
            )
            bundle_dir, ts_path = b.write_all()
            sha_dir = os.path.join(bundle_dir, "blobs", "sha256")
            os.makedirs(sha_dir, exist_ok=True)
            Path(sha_dir, f"{blob_sha}.bin").write_bytes(blob_data)
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 14)

    def test_v2_phase_d_slot_and_agent_id_and_phase_f_disposition_hash(self) -> None:
        # slot_id mismatch -> Exit 12
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-1"}, slot_id="secondary")
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)

        # pre-RECOVERED agent_id mismatch -> Exit 12
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-1"}, agent_id="other-agent")
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 12)

        # RecoveryAttestation workspace_disposition_sha256 mismatch -> Exit 14
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event("RUN_LEASE_ISSUED", {"lease_id": "l-1"})
            b.append_event(
                "WORKSPACE_OVERLAY_DISPOSITION_RECORDED",
                {
                    "record_kind": "workspace_overlay_disposition",
                    "scope_id": "scope-1",
                    "disposition": "ATOMIC_DISCARD",
                    "staged_obs_seq": None,
                    "commit_attestation_seq": None,
                    "lowerdir_pre_tree_sha256": "c" * 64,
                    "lowerdir_post_tree_sha256": "c" * 64,
                    "upperdir_diff_sha256": "d" * 64,
                    "upperdir_modified_files_count": 1,
                    "upperdir_whiteouts_count": 0,
                    "lowerdir_zero_bytes_modified": True,
                },
            )
            bundle_dir, ts_path = b.write_all(
                include_attestation=True,
                att_overrides={"workspace_disposition_sha256": "e" * 64},
            )
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 14)

    def test_v2_detection_verdict_requires_canonical_event_log_hash(self) -> None:
        with _make_ephemeral_tmpdir() as tmp:
            b = SyntheticV2BundleBuilder(tmp)
            b.append_event(
                "DETECTION_VERDICT",
                {
                    "source_channel": "deterministic",
                    "verdict": "HOLD",
                    "engine_version": "det-v2",
                    "ruleset_hash": "a" * 64,
                    "evaluated_through_seq": 0,
                },
            )
            bundle_dir, ts_path = b.write_all()
            self.assertEqual(_run_silent(["--bundle", bundle_dir, "--trust-store", ts_path]), 11)

    def test_compute_canonical_tree_v2_rejects_bad_paths_and_sorts_utf16(self) -> None:
        e_pua = {"kind": "file", "path": "\ue000_pua.txt", "mode": 420, "size_bytes": 1, "content_sha256": "a" * 64}
        e_supp = {"kind": "file", "path": "\U00010000_supp.txt", "mode": 420, "size_bytes": 1, "content_sha256": "b" * 64}
        self.assertEqual(
            verifier.compute_canonical_tree_v2([e_pua, e_supp]),
            verifier.compute_canonical_tree_v2([e_supp, e_pua]),
        )
        jcs_bytes = verifier.serialize_canonical_tree_v2([e_pua, e_supp]).decode("utf-8")
        self.assertLess(jcs_bytes.index("\U00010000_supp.txt"), jcs_bytes.index("\ue000_pua.txt"))

        for bad_entry in (
            {"kind": "whiteout", "path": "/abs.txt"},
            {"kind": "whiteout", "path": "../escape.txt"},
            {"kind": "whiteout", "path": "e\u0301.txt"},
            {"kind": "file", "path": "a.txt", "mode": 0o4755, "size_bytes": 1, "content_sha256": "a" * 64},
        ):
            with self.assertRaises(verifier.VerificationError):
                verifier.compute_canonical_tree_v2([bad_entry])


class TestOfficialConformanceSuite(unittest.TestCase):
    """Runs official `acdcr-spec/conformance/v0.1` (72), `v0.2` (33), `v0.3` (8), and `tree_hash_vectors` (5)."""

    def test_conformance_v01_all_72_vectors(self) -> None:
        spec_dir = _locate_spec_dir()
        base = spec_dir / "conformance" / "v0.1"
        manifest_path = base / "vectors_manifest.json"
        if not manifest_path.is_file():
            self.fail(f"Missing v0.1 conformance manifest at {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        vectors = manifest["vectors"]
        self.assertEqual(len(vectors), 72)

        for vec in vectors:
            vec_id = vec["vector_id"]
            bdir = str(base / vec["bundle_relpath"])
            ts = str(base / vec["trust_store_relpath"])
            with self.subTest(vector_id=vec_id):
                try:
                    code, summary = verifier.verify_cli_pipeline(
                        ["--bundle", bdir, "--trust-store", ts, "--json"]
                    )
                    valid = summary["status"] == "VALID"
                    reason = "VALID"
                except verifier.VerificationError as exc:
                    code = exc.exit_code
                    valid = False
                    reason = f"{exc.error_code}: {exc.reason}"
                self.assertEqual(
                    code,
                    vec["expected_exit_code"],
                    f"v0.1 {vec_id}: expected exit {vec['expected_exit_code']}, got {code} ({reason})",
                )
                self.assertEqual(valid, vec["expected_valid"], f"v0.1 {vec_id}: valid flag mismatch")

    def test_conformance_v02_all_33_vectors(self) -> None:
        spec_dir = _locate_spec_dir()
        base = spec_dir / "conformance" / "v0.2"
        manifest_path = base / "vectors_manifest.json"
        if not manifest_path.is_file():
            self.fail(f"Missing v0.2 conformance manifest at {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        vectors = manifest["vectors"]
        self.assertEqual(len(vectors), 33)

        saw_symlink_vector = False
        for vec in vectors:
            vec_id = vec["vector_id"]
            bdir = str(base / vec["bundle_relpath"])
            ts = str(base / vec["trust_store_relpath"])
            with self.subTest(vector_id=vec_id):
                if vec.get("requires_posix_symlink"):
                    saw_symlink_vector = True
                    sha_dir = Path(bdir) / "blobs" / "sha256"
                    symlink_found = any(
                        stat.S_ISLNK(os.lstat(entry).st_mode)
                        for entry in sha_dir.iterdir()
                    )
                    self.assertTrue(
                        symlink_found,
                        f"Expected POSIX symlink (S_ISLNK == True) inside {sha_dir} for {vec_id}",
                    )
                try:
                    code, summary = verifier.verify_cli_pipeline(
                        ["--bundle", bdir, "--trust-store", ts, "--json"]
                    )
                    valid = summary["status"] == "VALID"
                    reason = "VALID"
                except verifier.VerificationError as exc:
                    code = exc.exit_code
                    valid = False
                    reason = f"{exc.error_code}: {exc.reason}"
                self.assertEqual(
                    code,
                    vec["expected_exit_code"],
                    f"v0.2 {vec_id}: expected exit {vec['expected_exit_code']}, got {code} ({reason})",
                )
                self.assertEqual(valid, vec["expected_valid"], f"v0.2 {vec_id}: valid flag mismatch")

        self.assertTrue(saw_symlink_vector, "Expected neg-v2-blob-01-symlink-blob in v0.2 manifest")

    def test_conformance_v02_tree_hash_all_5_vectors(self) -> None:
        spec_dir = _locate_spec_dir()
        vec_path = spec_dir / "conformance" / "v0.2" / "tree_hash_vectors.jcs.json"
        if not vec_path.is_file():
            self.fail(f"Missing v0.2 tree_hash_vectors at {vec_path}")
        data = json.loads(vec_path.read_text(encoding="utf-8"))
        vectors = data["vectors"]
        self.assertEqual(len(vectors), 5)

        for item in vectors:
            vid = item["vector_id"]
            entries = item["canonical_tree"]["entries"]
            with self.subTest(vector_id=vid):
                # Test both given order and reversed order to verify UTF-16 sorting
                for candidate in (entries, list(reversed(entries))):
                    jcs_text = verifier.serialize_canonical_tree_v2(candidate).decode("utf-8")
                    digest = verifier.compute_canonical_tree_v2(candidate)
                    self.assertEqual(jcs_text, item["expected_tree_jcs"], f"{vid}: JCS mismatch")
                    self.assertEqual(digest, item["expected_tree_sha256"], f"{vid}: SHA-256 mismatch")

    def test_v021_parity_rejects_trailing_newline_hex_and_orig_seq_ge_idx(self) -> None:
        import shutil
        # 1. Trailing-newline and whitespace hex strings MUST be rejected by regexes & crypto helpers
        for bad64 in ("a" * 64 + "\n", "a" * 64 + "\r", " " + "a" * 64, "a" * 32 + " " + "a" * 32):
            with self.assertRaises(verifier.VerificationError) as cm:
                verifier._require_hex64(bad64, "test.hex64")
            self.assertEqual(cm.exception.exit_code, verifier.EXIT_SCHEMA_ERROR)
            with self.assertRaises(verifier.VerificationError) as cm2:
                verifier.validate_ed25519_public_key("k1", "broker_gateway", False, bad64)
            self.assertEqual(cm2.exception.exit_code, verifier.EXIT_SCHEMA_ERROR)

        for bad128 in ("b" * 128 + "\n", "b" * 128 + "\r\n", " " + "b" * 128):
            with self.assertRaises(verifier.VerificationError) as cm:
                verifier._require_hex128(bad128, "test.hex128")
            self.assertEqual(cm.exception.exit_code, verifier.EXIT_SCHEMA_ERROR)

        # 2. Mutating a valid v0.2 bundle with trailing-\n public_key_hex or originating_llm_seq >= idx
        #    MUST fail Phase C with EXIT_SCHEMA_ERROR (11)
        spec_dir = _locate_spec_dir()
        src = spec_dir / "conformance" / "v0.2" / "bundles" / "pos-v2-02-verified-commit-acyclic-dag-and-blobs"
        with tempfile.TemporaryDirectory(prefix="acdcr_py_v021_parity_") as td:
            # Case A: trailing \n inside trust_store public_key_hex (wire-canonical JCS "\n" escape)
            b_hex = Path(td) / "trailing_nl_hex"
            shutil.copytree(src, b_hex)
            ts_doc = json.loads((b_hex / "trust_store.jcs.json").read_text(encoding="utf-8"))
            ts_doc["keys"][0]["public_key_hex"] = ts_doc["keys"][0]["public_key_hex"] + "\n"
            (b_hex / "trust_store.jcs.json").write_bytes(
                json.dumps(ts_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            )
            with self.assertRaises(verifier.VerificationError) as cm_hex:
                verifier.verify_cli_pipeline(
                    ["--bundle", str(b_hex), "--trust-store", str(b_hex / "trust_store.jcs.json"), "--json"]
                )
            self.assertEqual(cm_hex.exception.exit_code, verifier.EXIT_SCHEMA_ERROR)

            # Case B: MCP_CALL_INTENT_RECORDED with originating_llm_seq == idx
            b_orig = Path(td) / "orig_seq_eq_idx"
            shutil.copytree(src, b_orig)
            ev_lines = (b_orig / "events.jcs.ndjson").read_text(encoding="utf-8").splitlines()
            mutated = False
            new_lines = []
            for idx, line in enumerate(ev_lines):
                rec = json.loads(line)
                if rec.get("event_type") == "MCP_CALL_INTENT_RECORDED" and not mutated:
                    rec["payload"]["originating_llm_seq"] = idx
                    mutated = True
                new_lines.append(
                    json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                )
            self.assertTrue(mutated, "expected MCP_CALL_INTENT_RECORDED in pos-v2-02")
            (b_orig / "events.jcs.ndjson").write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            with self.assertRaises(verifier.VerificationError) as cm_orig:
                verifier.verify_cli_pipeline(
                    ["--bundle", str(b_orig), "--trust-store", str(b_orig / "trust_store.jcs.json"), "--json"]
                )
            self.assertEqual(cm_orig.exception.exit_code, verifier.EXIT_SCHEMA_ERROR)

    def test_conformance_v03_all_8_vectors(self) -> None:
        spec_dir = _locate_spec_dir()
        base = spec_dir / "conformance" / "v0.3"
        manifest_path = base / "vectors_manifest.json"
        if not manifest_path.is_file():
            self.fail(f"Missing v0.3 conformance manifest at {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        vectors = manifest["vectors"]
        self.assertEqual(len(vectors), 8)

        for vec in vectors:
            vec_id = vec["vector_id"]
            bdir = str(base / vec["bundle_relpath"])
            ts = str(base / vec["trust_store_relpath"])
            with self.subTest(vector_id=vec_id):
                try:
                    code, summary = verifier.verify_cli_pipeline(
                        ["--bundle", bdir, "--trust-store", ts, "--json"]
                    )
                    valid = summary["status"] == "VALID"
                    reason = "VALID"
                except verifier.VerificationError as exc:
                    code = exc.exit_code
                    valid = False
                    reason = f"{exc.error_code}: {exc.reason}"
                self.assertEqual(
                    code,
                    vec["expected_exit_code"],
                    f"v0.3 {vec_id}: expected exit {vec['expected_exit_code']}, got {code} ({reason})",
                )
                self.assertEqual(valid, vec["expected_valid"], f"v0.3 {vec_id}: valid flag mismatch")

    def test_v03_rfc3339_coupling_and_policy_thresholds(self) -> None:
        import shutil

        # 1. Direct RFC 3339 UTC timestamp validation edge cases
        self.assertEqual(
            verifier._require_rfc3339_utc_timestamp("2024-02-29T00:00:00Z", "ts"),
            "2024-02-29T00:00:00Z",
        )
        self.assertEqual(
            verifier._require_rfc3339_utc_timestamp("2026-12-28T23:59:59.999Z", "ts"),
            "2026-12-28T23:59:59.999Z",
        )
        for bad_ts in (
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-28T24:00:00Z",
            "2026-12-28T18:60:00Z",
            "2026-12-28T18:00:60Z",
            "2026-12-28T18:00:00+00:00",
            "2026-12-28T18:00:00Z\n",
            "0000-01-01T00:00:00Z",
        ):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(verifier.VerificationError) as cm:
                    verifier._require_rfc3339_utc_timestamp(bad_ts, "ts")
                self.assertEqual(cm.exception.exit_code, verifier.EXIT_SCHEMA_ERROR)

        # 2. Bundle-level negative checks on cloned v0.3 positive vectors
        spec_dir = _locate_spec_dir()
        v3_bundles = spec_dir / "conformance" / "v0.3" / "bundles"

        def run_mutated(src_name: str, mutator: Any) -> int:
            with tempfile.TemporaryDirectory(prefix="acdcr_py_v03_neg_") as td:
                dst = Path(td) / "b"
                shutil.copytree(v3_bundles / src_name, dst)
                ev_lines = (dst / "events.jcs.ndjson").read_text(encoding="utf-8").splitlines()
                new_lines = []
                for line in ev_lines:
                    rec = json.loads(line)
                    mutator(rec)
                    new_lines.append(
                        json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                    )
                (dst / "events.jcs.ndjson").write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                try:
                    code, _ = verifier.verify_cli_pipeline(
                        ["--bundle", str(dst), "--trust-store", str(dst / "trust_store.jcs.json"), "--json"]
                    )
                    return code
                except verifier.VerificationError as exc:
                    return exc.exit_code

        # Decision/source coupling mismatch: HUMAN_APPROVED + CLI_AUTO_COMMIT
        def _human_cli(rec: dict[str, Any]) -> None:
            if rec.get("event_type") == "OS_SUPERVISOR_OBSERVATION":
                rec["payload"]["review_policy_source"] = "CLI_AUTO_COMMIT"

        self.assertEqual(
            run_mutated("pos-v3-01-human-approved-verified-commit", _human_cli),
            verifier.EXIT_SCHEMA_ERROR,
        )

        # Decision/source coupling mismatch: AUTO_COMMIT + DEFAULT_INTERACTIVE
        def _auto_interactive(rec: dict[str, Any]) -> None:
            if rec.get("event_type") == "OS_SUPERVISOR_OBSERVATION":
                rec["payload"]["review_policy_source"] = "DEFAULT_INTERACTIVE"

        self.assertEqual(
            run_mutated("pos-v3-02-auto-commit-within-policy-thresholds", _auto_interactive),
            verifier.EXIT_SCHEMA_ERROR,
        )

        # allow_auto_commit: false rejects AUTO_COMMIT
        def _disable_auto(rec: dict[str, Any]) -> None:
            if rec.get("event_type") == "CAPABILITY_CONTRACT_BOUND":
                rec["payload"]["commit_review_policy"]["allow_auto_commit"] = False

        self.assertEqual(
            run_mutated("pos-v3-02-auto-commit-within-policy-thresholds", _disable_auto),
            verifier.EXIT_SCHEMA_ERROR,
        )

        # require_human_approval_above_files exceeded rejects AUTO_COMMIT
        def _exceed_files(rec: dict[str, Any]) -> None:
            if rec.get("event_type") == "OS_SUPERVISOR_OBSERVATION":
                rec["payload"]["staged_modified_files_count"] = 6

        self.assertEqual(
            run_mutated("pos-v3-02-auto-commit-within-policy-thresholds", _exceed_files),
            verifier.EXIT_SCHEMA_ERROR,
        )

        # Unknown field inside commit_review_policy rejected (additionalProperties: false)
        def _extra_policy_field(rec: dict[str, Any]) -> None:
            if rec.get("event_type") == "CAPABILITY_CONTRACT_BOUND":
                rec["payload"]["commit_review_policy"]["unexpected_flag"] = True

        self.assertEqual(
            run_mutated("pos-v3-02-auto-commit-within-policy-thresholds", _extra_policy_field),
            verifier.EXIT_SCHEMA_ERROR,
        )


if __name__ == "__main__":
    unittest.main()
