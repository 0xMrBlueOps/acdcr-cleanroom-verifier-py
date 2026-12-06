#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic clean-room unit tests for `acdcr_verify_cleanroom.py`.

Constructs synthetic bundles strictly from ACDCR-SPEC-01..03 without referencing
any external fixtures, testing all exit codes (0, 2, 10, 11, 12, 13, 14) and phase precedence.
"""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()
