#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent clean-room offline verifier (`acdcr-verify`) for ACDCR v0.1-draft+a2, v0.2-draft & v0.3-draft.

Implemented strictly from the normative specifications:
  - ACDCR-SPEC-00: Architecture, Dual-Plane Threat Model & V1/V2 Roadmap
  - ACDCR-SPEC-01 (v0.1-draft+a1 / RFC-0001): Restricted-JCS Profile & Resource Bounds
  - ACDCR-SPEC-02: Evidence Hash Chain, Trust Domains & External Chain-Head Anchor
  - ACDCR-SPEC-03 (v0.1-draft+a2 / RFC-0001..0002): `acdcr-verify` Offline Verification CLI
  - ACDCR-SPEC-11 (v0.2-draft / RFC-0010): Live Runtime Wrapper, Streaming Broker & V2 Offline Verification
  - ACDCR-SPEC-12 (v0.2-draft / RFC-0010): Class 2 Persistent-State, OverlayFS, ACDCR-TREE-V2 & Recovery
  - ACDCR-SPEC-13 (v0.3-draft / RFC-0012): Pre-Commit Interactive Diff Review, Quarantine & Broker Parity
  - acdcr-evidence-bundle.schema.json (v0.1-draft, v0.2-draft & v0.3-draft)

Operates completely offline using only local filesystem inputs, bounded `LIMIT + 1`
file reads, O(1)-memory streaming blob checks, and iterative non-recursive heap-stack
JCS parsing and serialization.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import unicodedata
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# ---------------------------------------------------------------------------
# Normative Constants (ACDCR-SPEC-01 v0.1-draft+a1, ACDCR-SPEC-02, ACDCR-SPEC-03)
# ---------------------------------------------------------------------------

SPEC_VERSION_V1 = "acdcr-spec/v0.1-draft"
SPEC_VERSION_V2 = "acdcr-spec/v0.2-draft"
SPEC_VERSION_V3 = "acdcr-spec/v0.3-draft"
SPEC_VERSION = SPEC_VERSION_V1

MIN_SAFE_INT = -9007199254740991  # -(2^53 - 1)
MAX_SAFE_INT = 9007199254740991   # +(2^53 - 1)

# RFC-0001 / SPEC-JCS-011..017 Normative Resource Bounds
MAX_CONTAINER_DEPTH = 64
MAX_ENCODED_DOC_BYTES = 1_048_576        # 1 MiB
MAX_ENCODED_NDJSON_BYTES = 67_108_864    # 64 MiB
MAX_NDJSON_RECORDS = 65_536
MAX_STRING_UTF8_BYTES = 65_536           # 64 KiB
MAX_OBJECT_MEMBERS = 1_024
MAX_ARRAY_ELEMENTS = 4_096
MAX_TOTAL_NODES = 16_384

# RFC-0010 / SPEC-V2-ENV-004 Offline Content-Addressed Blob Bounds
MAX_BLOB_BYTES = 67_108_864              # 64 MiB per blob
MAX_BUNDLE_BLOBS_TOTAL_BYTES = 268_435_456  # 256 MiB aggregate bundle blobs
BLOB_READ_CHUNK_BYTES = 65_536           # 64 KiB streaming read chunk

EXIT_VALID = 0
EXIT_CLI_USAGE_ERROR = 2
EXIT_JCS_ERROR = 10
EXIT_SCHEMA_ERROR = 11
EXIT_SEQUENCE_OR_CHAIN_ERROR = 12
EXIT_SIGNATURE_OR_DOMAIN_ERROR = 13
EXIT_ANCHOR_OR_ATTESTATION_MISMATCH = 14

SYMBOLIC_CODES: dict[int, str] = {
    EXIT_VALID: "VALID",
    EXIT_CLI_USAGE_ERROR: "CLI_USAGE_ERROR",
    EXIT_JCS_ERROR: "JCS_CANONICALIZATION_ERROR",
    EXIT_SCHEMA_ERROR: "SCHEMA_VALIDATION_ERROR",
    EXIT_SEQUENCE_OR_CHAIN_ERROR: "SEQUENCE_OR_CHAIN_ERROR",
    EXIT_SIGNATURE_OR_DOMAIN_ERROR: "SIGNATURE_OR_DOMAIN_ERROR",
    EXIT_ANCHOR_OR_ATTESTATION_MISMATCH: "ANCHOR_OR_ATTESTATION_MISMATCH",
}

TRUST_DOMAINS: frozenset[str] = frozenset({
    "policy_authority",
    "broker_gateway",
    "os_supervisor",
    "detection_engine",
    "containment_controller",
    "recovery_verifier",
})

ANCHOR_AUTHORIZED_DOMAINS: frozenset[str] = frozenset({
    "policy_authority",
    "containment_controller",
    "recovery_verifier",
})

V1_EVENT_TYPE_TO_DOMAIN: dict[str, str] = {
    "RUN_LEASE_ISSUED": "policy_authority",
    "CAPABILITY_CONTRACT_BOUND": "policy_authority",
    "PROMPT_ASSEMBLY_RECORDED": "broker_gateway",
    "BROKER_ACTION_EVALUATED": "broker_gateway",
    "OS_SUPERVISOR_OBSERVATION": "os_supervisor",
    "DETECTION_VERDICT": "detection_engine",
    "CONTAINMENT_STATE_TRANSITION": "containment_controller",
    "FORENSIC_SNAPSHOT_CAPTURED": "os_supervisor",
    "SHADOW_SINK_EXCHANGE": "broker_gateway",
    "RECOVERY_ATTESTATION": "recovery_verifier",
}

V2_ADDITIVE_EVENT_TYPE_TO_DOMAIN: dict[str, str] = {
    "LLM_REQUEST_RECORDED": "broker_gateway",
    "LLM_STREAM_COMPLETED": "broker_gateway",
    "MCP_CALL_INTENT_RECORDED": "broker_gateway",
    "POLICY_DECISION_RECORDED": "detection_engine",
    "MCP_CALL_RECEIPT_RECORDED": "broker_gateway",
    "PERSISTENT_STATE_MUTATION_EVALUATED": "broker_gateway",
    "SHELL_EXEC_EVALUATED": "broker_gateway",
    "WORKSPACE_COMMIT_ATTESTED": "recovery_verifier",
    "WORKSPACE_OVERLAY_DISPOSITION_RECORDED": "os_supervisor",
}

EVENT_TYPE_TO_DOMAIN: dict[str, str] = {
    **V1_EVENT_TYPE_TO_DOMAIN,
    **V2_ADDITIVE_EVENT_TYPE_TO_DOMAIN,
}

V1_EVENT_TYPES: frozenset[str] = frozenset(V1_EVENT_TYPE_TO_DOMAIN.keys())
V2_EVENT_TYPES: frozenset[str] = frozenset(EVENT_TYPE_TO_DOMAIN.keys())
EVENT_TYPES: frozenset[str] = V1_EVENT_TYPES

WRITE_CLASSES: frozenset[str] = frozenset({
    "READ_ONLY",
    "SAFE_TO_KEEP",
    "MUST_COMPENSATE",
    "UNKNOWN",
})

POLICY_DECISIONS: frozenset[str] = frozenset({"ALLOW", "HOLD", "BLOCK"})
PROVIDER_WIRE_FORMATS: frozenset[str] = frozenset({
    "openai_chat_completions",
    "openai_responses",
    "anthropic_messages",
})
STREAM_STATUSES: frozenset[str] = frozenset({
    "COMPLETED",
    "CLIENT_ABORTED",
    "UPSTREAM_ERROR",
    "TIMEOUT",
    "BOUNDED_CAP_EXCEEDED",
})
JSONRPC_METHODS: frozenset[str] = frozenset({"tools/call", "resources/read"})
MCP_ENVELOPE_FORMATS: frozenset[str] = frozenset({"jsonrpc_2_0_nested", "v1_flat_compat"})
MCP_RECEIPT_OUTCOMES: frozenset[str] = frozenset({
    "succeeded",
    "blocked_pre_exec",
    "blocked_gate_precheck",
    "upstream_error",
    "timed_out",
})
PERSISTENT_STORE_KINDS: frozenset[str] = frozenset({
    "overlay_workspace",
    "persistent_memory",
    "rag_index",
})
PERSISTENT_OPERATIONS: frozenset[str] = frozenset({
    "read",
    "write",
    "delete",
    "rename",
    "upsert",
})
WORKSPACE_DISPOSITIONS: frozenset[str] = frozenset({"ATOMIC_DISCARD", "VERIFIED_COMMIT"})
REVIEW_DECISIONS: frozenset[str] = frozenset({
    "HUMAN_APPROVED",
    "AUTO_COMMIT",
    "HUMAN_REJECTED",
})
VERIFIED_REVIEW_DECISIONS: frozenset[str] = frozenset({
    "HUMAN_APPROVED",
    "AUTO_COMMIT",
})
REVIEW_POLICY_SOURCES: frozenset[str] = frozenset({
    "DEFAULT_INTERACTIVE",
    "CLI_AUTO_COMMIT",
    "HOST_GLOBAL_CONFIG",
})

CONTAINMENT_RANKS: dict[str, int] = {
    "INIT": 0,
    "RUNNING": 1,
    "HELD": 2,
    "FROZEN": 3,
    "SNAPSHOTTED": 4,
    "TORN_DOWN": 5,
    "RECOVERED": 6,
}

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
BLOB_FILENAME_RE = re.compile(r"\A[0-9a-f]{64}\.bin\Z")
RFC3339_UTC_RE = re.compile(
    r"\A([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{3}))?Z\Z"
)
SAFE_INT_TOKEN_RE = re.compile(r"\A(?:0|-?[1-9][0-9]*)\Z")
SAFE_STR_CHUNK_RE = re.compile(r'[^\x00-\x1f"\\]+')
NEEDS_ESCAPE_OR_SURROGATE_RE = re.compile(r'[\x00-\x1f"\\\ud800-\udfff]')
NUMBER_STOP_CHARS = frozenset({" ", "\t", "\n", "\r", ",", "]", "}"})

GENESIS_PREV_HASH = "0" * 64

RECORD_HASH_PREFIX = b"ACDCR-RECORD-V1\x00"        # 16 bytes
EVENT_SIG_PREFIX = b"ACDCR-EVENT-SIG-V1\x00"       # 19 bytes
ANCHOR_SIG_PREFIX = b"ACDCR-ANCHOR-SIG-V1\x00"     # 20 bytes
RECOVERY_SIG_PREFIX = b"ACDCR-RECOVERY-SIG-V1\x00" # 22 bytes
TREE_V2_HASH_PREFIX = b"ACDCR-TREE-V2\x00"         # 14 bytes
TREE_V2_SCHEMA = "acdcr-tree-v2"

# RFC 8032 Section 5.1 Ed25519 Curve Parameters
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)

# Extended homogeneous coordinates (X, Y, Z, T) where x = X/Z, y = Y/Z, x*y = T/Z
_ExtPoint = tuple[int, int, int, int]
_ED25519_NEUTRAL: _ExtPoint = (0, 1, 1, 0)


# ---------------------------------------------------------------------------
# Verification Error Hierarchy
# ---------------------------------------------------------------------------

class VerificationError(Exception):
    """Deterministic phase-bound verification failure."""

    def __init__(self, exit_code: int, reason: str) -> None:
        super().__init__(reason)
        self.exit_code = exit_code
        self.error_code = SYMBOLIC_CODES[exit_code]
        self.reason = unicodedata.normalize("NFC", reason)


# ---------------------------------------------------------------------------
# Iterative Restricted-JCS Parser & Serializer (SPEC-JCS-001..017)
# ---------------------------------------------------------------------------

_STATE_EXPECT_VALUE = 0
_STATE_OBJ_EXPECT_KEY = 1
_STATE_AFTER_VALUE = 2


def _scalar_utf8_len(cp: int) -> int:
    if cp <= 0x7F:
        return 1
    if cp <= 0x7FF:
        return 2
    if cp <= 0xFFFF:
        return 3
    return 4


class _RestrictedJCSParser:
    """Iterative heap-stack parser enforcing SPEC-JCS-001..006 and SPEC-JCS-011..017."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._len = len(text)
        self._pos = 0
        self._total_nodes = 0

    def _bump_total_nodes(self) -> None:
        self._total_nodes += 1
        if self._total_nodes > MAX_TOTAL_NODES:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"Document exceeds MAX_TOTAL_NODES ({MAX_TOTAL_NODES})",
            )

    def parse(self) -> Any:
        self._skip_ws()
        if self._pos >= self._len:
            raise VerificationError(EXIT_JCS_ERROR, "Empty JSON input")

        # Explicit heap-allocated container frame stack (bounded to <= MAX_CONTAINER_DEPTH):
        #   Array frame:  ["ARR", list_obj]
        #   Object frame: ["OBJ", dict_obj, pending_key_or_none]
        stack: list[list[Any]] = []
        state = _STATE_EXPECT_VALUE
        completed_value: Any = None

        while True:
            if state == _STATE_EXPECT_VALUE:
                self._skip_ws()
                if self._pos >= self._len:
                    raise VerificationError(EXIT_JCS_ERROR, "Unexpected end of JSON input")

                ch = self._text[self._pos]
                if ch == "{":
                    # SPEC-JCS-011: Entering '{' increments active container nesting depth by 1
                    if len(stack) >= MAX_CONTAINER_DEPTH:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Container nesting depth exceeds MAX_CONTAINER_DEPTH ({MAX_CONTAINER_DEPTH})",
                        )
                    # SPEC-JCS-016: Object counts as 1 value node
                    self._bump_total_nodes()
                    self._pos += 1  # consume '{'
                    self._skip_ws()
                    if self._pos < self._len and self._text[self._pos] == "}":
                        self._pos += 1
                        completed_value = {}
                        state = _STATE_AFTER_VALUE
                    else:
                        stack.append(["OBJ", {}, None])
                        state = _STATE_OBJ_EXPECT_KEY

                elif ch == "[":
                    # SPEC-JCS-011: Entering '[' increments active container nesting depth by 1
                    if len(stack) >= MAX_CONTAINER_DEPTH:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Container nesting depth exceeds MAX_CONTAINER_DEPTH ({MAX_CONTAINER_DEPTH})",
                        )
                    # SPEC-JCS-016: Array counts as 1 value node
                    self._bump_total_nodes()
                    self._pos += 1  # consume '['
                    self._skip_ws()
                    if self._pos < self._len and self._text[self._pos] == "]":
                        self._pos += 1
                        completed_value = []
                        state = _STATE_AFTER_VALUE
                    else:
                        stack.append(["ARR", []])
                        state = _STATE_EXPECT_VALUE

                elif ch == '"':
                    self._bump_total_nodes()
                    completed_value = self._parse_string()
                    state = _STATE_AFTER_VALUE

                elif ch == "t":
                    if self._text.startswith("true", self._pos):
                        self._bump_total_nodes()
                        self._pos += 4
                        completed_value = True
                        state = _STATE_AFTER_VALUE
                    else:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Invalid token at offset {self._pos}",
                        )

                elif ch == "f":
                    if self._text.startswith("false", self._pos):
                        self._bump_total_nodes()
                        self._pos += 5
                        completed_value = False
                        state = _STATE_AFTER_VALUE
                    else:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Invalid token at offset {self._pos}",
                        )

                elif ch == "n":
                    if self._text.startswith("null", self._pos):
                        self._bump_total_nodes()
                        self._pos += 4
                        completed_value = None
                        state = _STATE_AFTER_VALUE
                    else:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Invalid token at offset {self._pos}",
                        )

                elif ch == "-" or ("0" <= ch <= "9") or ch in ("+", ".", "N", "I"):
                    self._bump_total_nodes()
                    completed_value = self._parse_number()
                    state = _STATE_AFTER_VALUE

                else:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Unexpected character {ch!r} at offset {self._pos}",
                    )

            elif state == _STATE_OBJ_EXPECT_KEY:
                frame = stack[-1]
                dict_obj: dict[str, Any] = frame[1]
                self._skip_ws()
                if self._pos >= self._len or self._text[self._pos] != '"':
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Expected string key in object at offset {self._pos}",
                    )
                # SPEC-JCS-014: Bounded Object Member Count (<= 1,024 direct members)
                if len(dict_obj) >= MAX_OBJECT_MEMBERS:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Object exceeds MAX_OBJECT_MEMBERS ({MAX_OBJECT_MEMBERS})",
                    )
                # SPEC-JCS-016: Object member keys are structural labels and do NOT increment total_nodes
                key = self._parse_string()
                # SPEC-JCS-006: Strict Duplicate Object Key Rejection
                if key in dict_obj:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Duplicate JSON object key {key!r}",
                    )

                self._skip_ws()
                if self._pos >= self._len or self._text[self._pos] != ":":
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Expected ':' after object key at offset {self._pos}",
                    )
                self._pos += 1  # consume ':'
                frame[2] = key
                state = _STATE_EXPECT_VALUE

            else:  # _STATE_AFTER_VALUE
                if not stack:
                    break
                frame = stack[-1]
                kind = frame[0]
                if kind == "ARR":
                    arr_obj: list[Any] = frame[1]
                    if len(arr_obj) >= MAX_ARRAY_ELEMENTS:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Array exceeds MAX_ARRAY_ELEMENTS ({MAX_ARRAY_ELEMENTS})",
                        )
                    arr_obj.append(completed_value)
                    self._skip_ws()
                    if self._pos >= self._len:
                        raise VerificationError(EXIT_JCS_ERROR, "Unterminated JSON array")
                    sep = self._text[self._pos]
                    if sep == "]":
                        self._pos += 1
                        stack.pop()
                        completed_value = arr_obj
                        # remain in _STATE_AFTER_VALUE to unwind enclosing frame
                    elif sep == ",":
                        # SPEC-JCS-015: Reject immediately if ',' would start element 4,097
                        if len(arr_obj) >= MAX_ARRAY_ELEMENTS:
                            raise VerificationError(
                                EXIT_JCS_ERROR,
                                f"Array exceeds MAX_ARRAY_ELEMENTS ({MAX_ARRAY_ELEMENTS})",
                            )
                        self._pos += 1
                        state = _STATE_EXPECT_VALUE
                    else:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Expected ',' or ']' in array at offset {self._pos}",
                        )
                else:  # "OBJ"
                    obj_map: dict[str, Any] = frame[1]
                    pending_key: str = frame[2]
                    obj_map[pending_key] = completed_value
                    frame[2] = None
                    self._skip_ws()
                    if self._pos >= self._len:
                        raise VerificationError(EXIT_JCS_ERROR, "Unterminated JSON object")
                    sep = self._text[self._pos]
                    if sep == "}":
                        self._pos += 1
                        stack.pop()
                        completed_value = obj_map
                        # remain in _STATE_AFTER_VALUE to unwind enclosing frame
                    elif sep == ",":
                        # SPEC-JCS-014: Reject immediately if ',' would start member 1,025
                        if len(obj_map) >= MAX_OBJECT_MEMBERS:
                            raise VerificationError(
                                EXIT_JCS_ERROR,
                                f"Object exceeds MAX_OBJECT_MEMBERS ({MAX_OBJECT_MEMBERS})",
                            )
                        self._pos += 1
                        state = _STATE_OBJ_EXPECT_KEY
                    else:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Expected ',' or '}}' in object at offset {self._pos}",
                        )

        self._skip_ws()
        if self._pos != self._len:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"Trailing characters after JSON root value at offset {self._pos}",
            )
        return completed_value

    def _skip_ws(self) -> None:
        text = self._text
        n = self._len
        pos = self._pos
        while pos < n and text[pos] in (" ", "\t", "\n", "\r"):
            pos += 1
        self._pos = pos

    def _parse_string(self) -> str:
        self._pos += 1  # consume opening '"'
        text = self._text
        n = self._len
        chars: list[str] = []
        utf8_bytes = 0

        while self._pos < n:
            # Bounded chunk scan for unescaped characters >= 0x20, capped so we never scan
            # beyond the remaining MAX_STRING_UTF8_BYTES + 1 character budget (SPEC-JCS-013)
            max_chars_ahead = (MAX_STRING_UTF8_BYTES - utf8_bytes) + 1
            chunk_end_limit = min(n, self._pos + max_chars_ahead)
            m = SAFE_STR_CHUNK_RE.match(text, self._pos, chunk_end_limit)
            if m is not None:
                chunk = m.group(0)
                chunk_bytes = len(chunk) if chunk.isascii() else len(chunk.encode("utf-8"))
                utf8_bytes += chunk_bytes
                if utf8_bytes > MAX_STRING_UTF8_BYTES:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Decoded string/key exceeds MAX_STRING_UTF8_BYTES ({MAX_STRING_UTF8_BYTES})",
                    )
                chars.append(chunk)
                self._pos = m.end()
                if self._pos >= n:
                    break

            ch = text[self._pos]
            self._pos += 1
            if ch == '"':
                decoded = "".join(chars)
                # SPEC-JCS-005: Mandatory Unicode NFC Normalization (Reject-on-Deviation)
                if not decoded.isascii() and unicodedata.normalize("NFC", decoded) != decoded:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        "Non-NFC Unicode string or key encountered",
                    )
                return decoded

            if ch == "\\":
                if self._pos >= n:
                    raise VerificationError(EXIT_JCS_ERROR, "Unterminated string escape")
                esc = text[self._pos]
                self._pos += 1
                if esc == '"':
                    scalar_ch = '"'
                    scalar_bytes = 1
                elif esc == "\\":
                    scalar_ch = "\\"
                    scalar_bytes = 1
                elif esc == "/":
                    scalar_ch = "/"
                    scalar_bytes = 1
                elif esc == "b":
                    scalar_ch = "\x08"
                    scalar_bytes = 1
                elif esc == "f":
                    scalar_ch = "\x0c"
                    scalar_bytes = 1
                elif esc == "n":
                    scalar_ch = "\x0a"
                    scalar_bytes = 1
                elif esc == "r":
                    scalar_ch = "\x0d"
                    scalar_bytes = 1
                elif esc == "t":
                    scalar_ch = "\x09"
                    scalar_bytes = 1
                elif esc == "u":
                    code = self._read_hex4()
                    # SPEC-JCS-001: Reject lone UTF-16 surrogates; decode valid pairs
                    if 0xD800 <= code <= 0xDBFF:
                        if self._pos + 6 > n or text[self._pos : self._pos + 2] != "\\u":
                            raise VerificationError(
                                EXIT_JCS_ERROR,
                                f"Unpaired high UTF-16 surrogate U+{code:04X}",
                            )
                        self._pos += 2  # consume '\u'
                        low = self._read_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise VerificationError(
                                EXIT_JCS_ERROR,
                                f"Invalid low surrogate U+{low:04X} following U+{code:04X}",
                            )
                        scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                        scalar_ch = chr(scalar)
                        scalar_bytes = 4
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise VerificationError(
                            EXIT_JCS_ERROR,
                            f"Unpaired low UTF-16 surrogate U+{code:04X}",
                        )
                    else:
                        scalar_ch = chr(code)
                        scalar_bytes = _scalar_utf8_len(code)
                else:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Invalid JSON escape sequence '\\{esc}'",
                    )

                utf8_bytes += scalar_bytes
                if utf8_bytes > MAX_STRING_UTF8_BYTES:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Decoded string/key exceeds MAX_STRING_UTF8_BYTES ({MAX_STRING_UTF8_BYTES})",
                    )
                chars.append(scalar_ch)
            else:
                if ord(ch) < 0x20:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Unescaped control character U+{ord(ch):04X} in string",
                    )
                utf8_bytes += _scalar_utf8_len(ord(ch))
                if utf8_bytes > MAX_STRING_UTF8_BYTES:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Decoded string/key exceeds MAX_STRING_UTF8_BYTES ({MAX_STRING_UTF8_BYTES})",
                    )
                chars.append(ch)

        raise VerificationError(EXIT_JCS_ERROR, "Unterminated JSON string literal")

    def _read_hex4(self) -> int:
        if self._pos + 4 > self._len:
            raise VerificationError(EXIT_JCS_ERROR, "Truncated \\uXXXX escape sequence")
        hex_slice = self._text[self._pos : self._pos + 4]
        self._pos += 4
        for c in hex_slice:
            if not (("0" <= c <= "9") or ("a" <= c <= "f") or ("A" <= c <= "F")):
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"Invalid hex digits in \\u{hex_slice} escape",
                )
        return int(hex_slice, 16)

    def _parse_number(self) -> int:
        start = self._pos
        text = self._text
        n = self._len
        while self._pos < n and text[self._pos] not in NUMBER_STOP_CHARS:
            self._pos += 1
        token = text[start : self._pos]

        # SPEC-JCS-003: Prohibit floats, exponents, NaN/Infinity/hex, +1, leading zeros, -0
        if not SAFE_INT_TOKEN_RE.match(token):
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"Prohibited numeric token {token!r} under Restricted-JCS",
            )

        val = int(token, 10)
        # SPEC-JCS-004: Safe Integer Range Enforcement
        if val < MIN_SAFE_INT or val > MAX_SAFE_INT:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"Integer {val} outside safe integer range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]",
            )
        return val


def _validate_and_measure_string(s: str) -> None:
    """Enforce SPEC-JCS-013 (<= 65,536 UTF-8 bytes) and SPEC-JCS-005 (NFC) prior to sorting/escaping."""
    # Check UTF-8 length before running NFC/UTF-16 passes (protecting against surrogates via try/except)
    if s.isascii():
        if len(s) > MAX_STRING_UTF8_BYTES:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"String/key exceeds MAX_STRING_UTF8_BYTES ({MAX_STRING_UTF8_BYTES})",
            )
        return

    try:
        utf8_len = len(s.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise VerificationError(EXIT_JCS_ERROR, "Lone surrogate cannot be serialized") from exc

    if utf8_len > MAX_STRING_UTF8_BYTES:
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"String/key exceeds MAX_STRING_UTF8_BYTES ({MAX_STRING_UTF8_BYTES})",
        )
    if unicodedata.normalize("NFC", s) != s:
        raise VerificationError(EXIT_JCS_ERROR, "Cannot serialize non-NFC string")


def jcs_escape_string(s: str) -> str:
    """Serialize a Python NFC string per SPEC-JCS-008 & SPEC-JCS-013."""
    _validate_and_measure_string(s)
    if NEEDS_ESCAPE_OR_SURROGATE_RE.search(s) is None:
        return f'"{s}"'

    out: list[str] = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise VerificationError(EXIT_JCS_ERROR, "Lone surrogate cannot be serialized")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_utf16_sort_key(key: str) -> bytes:
    """Sort key encoding decoded Unicode string as big-endian UTF-16 code units (SPEC-JCS-007)."""
    return key.encode("utf-16-be")


def _jcs_serialize_str(value: Any) -> str:
    """Iteratively serialize a Restricted-JCS value to canonical JSON text (SPEC-JCS-002..017).

    Uses an explicit heap-allocated cursor stack bounded to <= MAX_CONTAINER_DEPTH (64),
    consuming O(1) Python call-stack frames regardless of nesting depth.
    """
    out: list[str] = []
    frames: list[list[Any]] = []
    total_nodes = 0

    def _emit_or_push(val: Any) -> None:
        nonlocal total_nodes
        total_nodes += 1
        if total_nodes > MAX_TOTAL_NODES:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"Document exceeds MAX_TOTAL_NODES ({MAX_TOTAL_NODES})",
            )

        if val is None:
            out.append("null")
            return
        if val is True:
            out.append("true")
            return
        if val is False:
            out.append("false")
            return
        if isinstance(val, int):
            if val < MIN_SAFE_INT or val > MAX_SAFE_INT:
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"Integer {val} outside Restricted-JCS safe bounds",
                )
            out.append(str(val))
            return
        if isinstance(val, str):
            out.append(jcs_escape_string(val))
            return
        if isinstance(val, list):
            if len(frames) >= MAX_CONTAINER_DEPTH:
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"Container nesting depth exceeds MAX_CONTAINER_DEPTH ({MAX_CONTAINER_DEPTH})",
                )
            if len(val) > MAX_ARRAY_ELEMENTS:
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"Array exceeds MAX_ARRAY_ELEMENTS ({MAX_ARRAY_ELEMENTS})",
                )
            if len(val) == 0:
                out.append("[]")
                return
            out.append("[")
            frames.append(["ARR", val, 0])
            return
        if isinstance(val, dict):
            if len(frames) >= MAX_CONTAINER_DEPTH:
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"Container nesting depth exceeds MAX_CONTAINER_DEPTH ({MAX_CONTAINER_DEPTH})",
                )
            if len(val) > MAX_OBJECT_MEMBERS:
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"Object exceeds MAX_OBJECT_MEMBERS ({MAX_OBJECT_MEMBERS})",
                )
            if len(val) == 0:
                out.append("{}")
                return
            for k in val.keys():
                if not isinstance(k, str):
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Object key must be str, got {type(k).__name__}",
                    )
                _validate_and_measure_string(k)
            sorted_items = sorted(val.items(), key=lambda kv: jcs_utf16_sort_key(kv[0]))
            out.append("{")
            frames.append(["OBJ", sorted_items, 0])
            return

        raise VerificationError(
            EXIT_JCS_ERROR,
            f"Unsupported data type {type(val).__name__} in Restricted-JCS",
        )

    _emit_or_push(value)
    while frames:
        top = frames[-1]
        kind = top[0]
        items = top[1]
        idx: int = top[2]
        if kind == "ARR":
            if idx >= len(items):
                out.append("]")
                frames.pop()
            else:
                if idx > 0:
                    out.append(",")
                top[2] = idx + 1
                _emit_or_push(items[idx])
        else:  # "OBJ"
            if idx >= len(items):
                out.append("}")
                frames.pop()
            else:
                if idx > 0:
                    out.append(",")
                k, v = items[idx]
                top[2] = idx + 1
                out.append(jcs_escape_string(k))
                out.append(":")
                _emit_or_push(v)

    return "".join(out)


def jcs_serialize(value: Any) -> bytes:
    """Serialize a Restricted-JCS value to canonical UTF-8 bytes (enforcing SPEC-JCS-011..017)."""
    encoded = _jcs_serialize_str(value).encode("utf-8")
    if len(encoded) > MAX_ENCODED_DOC_BYTES:
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"Serialized document exceeds MAX_ENCODED_DOC_BYTES ({MAX_ENCODED_DOC_BYTES})",
        )
    return encoded


def parse_and_verify_wire_jcs_bytes(raw_bytes: bytes, label: str) -> Any:
    """Parse a standalone .jcs.json byte buffer and enforce SPEC-JCS-001..017."""
    # SPEC-JCS-012(1): Enforce raw encoded byte limit prior to stripping optional trailing LF
    if len(raw_bytes) > MAX_ENCODED_DOC_BYTES:
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"{label}: Raw byte length exceeds MAX_ENCODED_DOC_BYTES ({MAX_ENCODED_DOC_BYTES})",
        )

    # SPEC-JCS-001: Reject UTF-8 BOM
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise VerificationError(EXIT_JCS_ERROR, f"{label}: UTF-8 BOM is prohibited")

    # SPEC-JCS-010(1): Strip at most a single optional trailing LF (0x0A)
    body_bytes = raw_bytes[:-1] if raw_bytes.endswith(b"\n") else raw_bytes

    try:
        text = body_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"{label}: Invalid UTF-8 encoding ({exc})",
        ) from exc

    parsed = _RestrictedJCSParser(text).parse()
    canonical_bytes = jcs_serialize(parsed)
    if body_bytes != canonical_bytes:
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"{label}: Stored bytes violate Restricted-JCS wire canonicality",
        )
    return parsed


def parse_and_verify_wire_ndjson_bytes(raw_bytes: bytes, label: str) -> list[Any]:
    """Parse events.jcs.ndjson and enforce SPEC-JCS-001..017.

    Note per SPEC-JCS-010(2) & ACDCR-SPEC-03 Phase C/D: a 0-byte file (0 records) yields []
    in Phase B so that empty event logs are deterministically rejected in Phase D (Exit 12).
    """
    # SPEC-JCS-012(2): Stream byte cap (64 MiB) prior to UTF-8 decoding
    if len(raw_bytes) > MAX_ENCODED_NDJSON_BYTES:
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"{label}: Stream exceeds MAX_ENCODED_NDJSON_BYTES ({MAX_ENCODED_NDJSON_BYTES})",
        )

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise VerificationError(EXIT_JCS_ERROR, f"{label}: UTF-8 BOM is prohibited")

    # SPEC-JCS-010(2): CR (0x0D) is prohibited anywhere in NDJSON
    if b"\r" in raw_bytes:
        raise VerificationError(EXIT_JCS_ERROR, f"{label}: CR (0x0D) is prohibited in NDJSON")

    if len(raw_bytes) == 0:
        return []

    # SPEC-JCS-010(2) (RFC-0002): Every record in a non-empty NDJSON stream MUST end with LF (0x0A)
    if not raw_bytes.endswith(b"\n"):
        raise VerificationError(
            EXIT_JCS_ERROR,
            f"{label}: Non-empty NDJSON stream must terminate with LF (0x0A)",
        )

    body = raw_bytes[:-1]
    if len(body) == 0:
        raise VerificationError(EXIT_JCS_ERROR, f"{label}: Empty line in NDJSON")

    records: list[Any] = []
    pos = 0
    body_len = len(body)
    line_num = 0

    while pos <= body_len:
        line_num += 1
        # SPEC-JCS-012(2): Bounded record count (<= 65,536) checked incrementally
        if line_num > MAX_NDJSON_RECORDS:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"{label}: Record count exceeds MAX_NDJSON_RECORDS ({MAX_NDJSON_RECORDS})",
            )

        nl_idx = body.find(b"\n", pos)
        if nl_idx == -1:
            line_bytes = body[pos:]
            next_pos = body_len + 1
        else:
            line_bytes = body[pos:nl_idx]
            next_pos = nl_idx + 1

        if len(line_bytes) == 0:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"{label}: Empty line at line {line_num}",
            )

        # SPEC-JCS-012(2): Per-line encoded byte bound (<= 1,048,576 excluding terminating LF)
        if len(line_bytes) > MAX_ENCODED_DOC_BYTES:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"{label}: Line {line_num} exceeds MAX_ENCODED_DOC_BYTES ({MAX_ENCODED_DOC_BYTES})",
            )

        try:
            line_text = line_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"{label}: Invalid UTF-8 at line {line_num} ({exc})",
            ) from exc

        parsed = _RestrictedJCSParser(line_text).parse()
        if line_bytes != jcs_serialize(parsed):
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"{label}: Line {line_num} violates Restricted-JCS wire canonicality",
            )
        records.append(parsed)

        if nl_idx == body_len - 1:
            # Trailing empty slice after an internal '\n' at end of stripped body (i.e. '\n\n')
            if line_num + 1 > MAX_NDJSON_RECORDS:
                raise VerificationError(
                    EXIT_JCS_ERROR,
                    f"{label}: Empty line at line {line_num + 1}",
                )
            raise VerificationError(
                EXIT_JCS_ERROR,
                f"{label}: Empty line at line {line_num + 1}",
            )

        pos = next_pos

    return records


# ---------------------------------------------------------------------------
# Strict Non-Malleable Ed25519 Primitives (SPEC-SIG-002 / RFC 8032 §5.1)
# ---------------------------------------------------------------------------

def _ed25519_decompress(enc: bytes) -> _ExtPoint | None:
    """Canonically decompress a 32-byte RFC 8032 §5.1.3 Ed25519 point.

    Rejects non-canonical y >= p, off-curve encodings, and negative zero (x == 0, sign == 1).
    """
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    x_0 = (enc[31] >> 7) & 1
    if y >= _ED25519_P:
        return None

    u = (y * y - 1) % _ED25519_P
    v = (_ED25519_D * y * y + 1) % _ED25519_P
    v3 = pow(v, 3, _ED25519_P)
    v7 = (v3 * v3 * v) % _ED25519_P
    x = (u * v3 * pow((u * v7) % _ED25519_P, (_ED25519_P - 5) // 8, _ED25519_P)) % _ED25519_P

    vxx = (v * x * x) % _ED25519_P
    if vxx == u:
        pass
    elif vxx == (-u) % _ED25519_P:
        x = (x * _ED25519_I) % _ED25519_P
    else:
        return None

    if x == 0 and x_0 == 1:
        return None
    if (x & 1) != x_0:
        x = _ED25519_P - x

    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_point_eq(p1: _ExtPoint, p2: _ExtPoint) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _ED25519_P == 0) and ((y1 * z2 - y2 * z1) % _ED25519_P == 0)


def _ed25519_point_add(p1: _ExtPoint, p2: _ExtPoint) -> _ExtPoint:
    """Complete extended twisted Edwards addition for a = -1 (RFC 8032 §5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (t1 * 2 * _ED25519_D * t2) % _ED25519_P
    d = (z1 * 2 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed25519_scalar_mul(scalar: int, pt: _ExtPoint) -> _ExtPoint:
    res = _ED25519_NEUTRAL
    addend = pt
    s = scalar
    while s > 0:
        if s & 1:
            res = _ed25519_point_add(res, addend)
        addend = _ed25519_point_add(addend, addend)
        s >>= 1
    return res


def _ed25519_is_small_order(pt: _ExtPoint) -> bool:
    """Return True iff [8]P == O (point belongs to the 8-element torsion subgroup)."""
    p2 = _ed25519_point_add(pt, pt)
    p4 = _ed25519_point_add(p2, p2)
    p8 = _ed25519_point_add(p4, p4)
    return _ed25519_point_eq(p8, _ED25519_NEUTRAL)


def _ed25519_encode(pt: _ExtPoint) -> bytes:
    """Canonically encode an extended Edwards point to 32 bytes per RFC 8032 §5.1.2."""
    x, y, z, _ = pt
    z_inv = pow(z, _ED25519_P - 2, _ED25519_P)
    aff_x = (x * z_inv) % _ED25519_P
    aff_y = (y * z_inv) % _ED25519_P
    return (aff_y | ((aff_x & 1) << 255)).to_bytes(32, "little")


def _init_ed25519_basepoint() -> _ExtPoint:
    by = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    enc = by.to_bytes(32, "little")
    pt = _ed25519_decompress(enc)
    assert pt is not None
    return pt


def _init_ed25519_torsion8_encodings() -> frozenset[bytes]:
    """Derive all 8 canonical 32-byte Torsion-8 encodings ([8]P == O) once at import."""
    for y_candidate in range(2, 256):
        pt = _ed25519_decompress(y_candidate.to_bytes(32, "little"))
        if pt is None:
            continue
        gen = _ed25519_scalar_mul(_ED25519_L, pt)
        p2 = _ed25519_point_add(gen, gen)
        p4 = _ed25519_point_add(p2, p2)
        if not _ed25519_point_eq(p4, _ED25519_NEUTRAL):
            cur = _ED25519_NEUTRAL
            encodings: set[bytes] = set()
            for _ in range(8):
                encodings.add(_ed25519_encode(cur))
                cur = _ed25519_point_add(cur, gen)
            assert _ed25519_point_eq(cur, _ED25519_NEUTRAL)
            assert len(encodings) == 8
            return frozenset(encodings)
    raise RuntimeError("Failed to initialize Ed25519 Torsion-8 subgroup")


_ED25519_BASE: _ExtPoint = _init_ed25519_basepoint()
_ED25519_TORSION8_ENCODINGS: frozenset[bytes] = _init_ed25519_torsion8_encodings()
_ED25519_MASK_255: int = (1 << 255) - 1


class ValidatedPublicKey:
    """Ed25519 public key verified as a canonical, non-small-order Edwards point."""

    def __init__(
        self,
        key_id: str,
        trust_domain: str,
        off_host_sealed: bool,
        pub_bytes: bytes,
        ext_point: _ExtPoint,
        crypto_pk: Ed25519PublicKey,
    ) -> None:
        self.key_id = key_id
        self.trust_domain = trust_domain
        self.off_host_sealed = off_host_sealed
        self.pub_bytes = pub_bytes
        self.ext_point = ext_point
        self.crypto_pk = crypto_pk


def validate_ed25519_public_key(
    key_id: str,
    trust_domain: str,
    off_host_sealed: bool,
    public_key_hex: str,
) -> ValidatedPublicKey:
    """Validate public key per SPEC-SIG-002 (Phase E)."""
    if (
        not isinstance(public_key_hex, str)
        or any(ch in " \t\n\r\v\f" for ch in public_key_hex)
        or HEX64_RE.fullmatch(public_key_hex) is None
    ):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"Trust key {key_id!r} public_key_hex must be a 64-character lowercase hex string without whitespace",
        )
    pub_bytes = bytes.fromhex(public_key_hex)
    pt = _ed25519_decompress(pub_bytes)
    if pt is None:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"Trust key {key_id!r} is not a valid canonical Ed25519 curve point",
        )
    if _ed25519_is_small_order(pt):
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"Trust key {key_id!r} is a rejected small-order (torsion-8) Ed25519 point",
        )
    try:
        crypto_pk = Ed25519PublicKey.from_public_bytes(pub_bytes)
    except Exception as exc:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"Failed to load Ed25519 public key {key_id!r}: {exc}",
        ) from exc
    return ValidatedPublicKey(
        key_id=key_id,
        trust_domain=trust_domain,
        off_host_sealed=off_host_sealed,
        pub_bytes=pub_bytes,
        ext_point=pt,
        crypto_pk=crypto_pk,
    )


def verify_ed25519_strict(key: ValidatedPublicKey, sig_hex: str, message: bytes, context: str) -> None:
    """Verify strict non-malleable Ed25519 signature per SPEC-SIG-002."""
    if (
        not isinstance(sig_hex, str)
        or any(ch in " \t\n\r\v\f" for ch in sig_hex)
        or HEX128_RE.fullmatch(sig_hex) is None
    ):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{context}: signature must be a 128-character lowercase hex string without whitespace",
        )
    sig_bytes = bytes.fromhex(sig_hex)
    if len(sig_bytes) != 64:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"{context}: Ed25519 signature must be 64 bytes",
        )
    r_bytes = sig_bytes[:32]
    s_scalar = int.from_bytes(sig_bytes[32:], "little")

    if s_scalar >= _ED25519_L:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"{context}: Non-canonical Ed25519 signature scalar S >= L",
        )

    r_y = int.from_bytes(r_bytes, "little") & _ED25519_MASK_255
    r_sign = (r_bytes[31] >> 7) & 1
    if r_y >= _ED25519_P or (r_sign == 1 and (r_y == 1 or r_y == _ED25519_P - 1)):
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"{context}: Invalid or non-canonical Ed25519 R point encoding",
        )

    if r_bytes in _ED25519_TORSION8_ENCODINGS:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"{context}: Small-order (torsion-8) Ed25519 R point rejected",
        )

    try:
        key.crypto_pk.verify(sig_bytes, message)
    except InvalidSignature as exc:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"{context}: Ed25519 signature verification failed",
        ) from exc


# ---------------------------------------------------------------------------
# Canonical Directory-Tree Hash (`ACDCR-TREE-V2\x00`, ACDCR-SPEC-12 SPEC-C2-001)
# ---------------------------------------------------------------------------

def _validate_tree_v2_relpath(path: Any, label: str) -> str:
    if not isinstance(path, str) or len(path) < 1:
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}: path must be a non-empty string")
    _validate_and_measure_string(path)
    if "\x00" in path or path.startswith("/") or path.endswith("/") or path.startswith("./"):
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}: invalid relative path {path!r}")
    for seg in path.split("/"):
        if seg in ("", ".", ".."):
            raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}: invalid path segment in {path!r}")
    return path


def _canonicalize_tree_v2_entry(entry: Any, idx: int) -> dict[str, Any]:
    label = f"tree_v2.entries[{idx}]"
    obj = _require_object(entry, label)
    kind = obj.get("kind")
    if kind == "file":
        _require_object(obj, label, {"content_sha256", "kind", "mode", "path", "size_bytes"})
        path = _validate_tree_v2_relpath(obj["path"], f"{label}.path")
        mode = _require_safe_int(obj["mode"], f"{label}.mode", minimum=0)
        if mode > 0o777:
            raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}.mode: Must be <= 511 (got {mode})")
        return {
            "content_sha256": _require_hex64(obj["content_sha256"], f"{label}.content_sha256"),
            "kind": "file",
            "mode": mode,
            "path": path,
            "size_bytes": _require_safe_int(obj["size_bytes"], f"{label}.size_bytes", minimum=0),
        }
    if kind == "dir":
        _require_object(obj, label, {"kind", "mode", "opaque", "path"})
        path = _validate_tree_v2_relpath(obj["path"], f"{label}.path")
        mode = _require_safe_int(obj["mode"], f"{label}.mode", minimum=0)
        if mode > 0o777:
            raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}.mode: Must be <= 511 (got {mode})")
        return {
            "kind": "dir",
            "mode": mode,
            "opaque": _require_bool(obj["opaque"], f"{label}.opaque"),
            "path": path,
        }
    if kind == "whiteout":
        _require_object(obj, label, {"kind", "path"})
        path = _validate_tree_v2_relpath(obj["path"], f"{label}.path")
        return {
            "kind": "whiteout",
            "path": path,
        }
    raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}.kind: Unsupported entry kind {kind!r}")


def serialize_canonical_tree_v2(entries: list[dict[str, Any]]) -> bytes:
    """Sort entries by UTF-16 code-unit order of `path` and serialize `acdcr-tree-v2` via Restricted-JCS."""
    if not isinstance(entries, list):
        raise VerificationError(EXIT_SCHEMA_ERROR, "tree_v2.entries: Must be a list")
    normalized: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for idx, entry in enumerate(entries):
        norm = _canonicalize_tree_v2_entry(entry, idx)
        p = norm["path"]
        if p in seen_paths:
            raise VerificationError(EXIT_SCHEMA_ERROR, f"tree_v2.entries: Duplicate path {p!r}")
        seen_paths.add(p)
        normalized.append(norm)
    sorted_entries = sorted(normalized, key=lambda e: jcs_utf16_sort_key(e["path"]))
    tree_obj = {"entries": sorted_entries, "tree_schema": TREE_V2_SCHEMA}
    return jcs_serialize(tree_obj)


def compute_canonical_tree_v2(entries: list[dict[str, Any]]) -> str:
    """Compute byte-exact `ACDCR-TREE-V2\\x00` directory-tree SHA-256 digest (`SPEC-C2-001`)."""
    tree_jcs_bytes = serialize_canonical_tree_v2(entries)
    return hashlib.sha256(TREE_V2_HASH_PREFIX + tree_jcs_bytes).hexdigest()


# ---------------------------------------------------------------------------
# Phase C Helpers — Schema, Type & Security Invariant Validation (Exit 11)
# ---------------------------------------------------------------------------

def _is_safe_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and MIN_SAFE_INT <= val <= MAX_SAFE_INT


def _require_object(val: Any, label: str, exact_keys: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{label}: Expected JSON object")
    if exact_keys is not None:
        actual = set(val.keys())
        missing = exact_keys - actual
        extra = actual - exact_keys
        if missing:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"{label}: Missing required field(s): {sorted(missing)}",
            )
        if extra:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"{label}: Unknown field(s) prohibited: {sorted(extra)}",
            )
    return val


def _require_spec_version(obj: dict[str, Any], label: str, expected_version: str = SPEC_VERSION_V1) -> None:
    if obj.get("spec_version") != expected_version:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{label}: spec_version must equal {expected_version!r}",
        )


def _require_str(val: Any, field_label: str) -> str:
    if not isinstance(val, str):
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{field_label}: Must be a string")
    return val


def _require_non_empty_str(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or len(val) < 1:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be a non-empty string",
        )
    return val


def _require_nullable_str(val: Any, field_label: str) -> str | None:
    if val is None:
        return None
    return _require_str(val, field_label)


def _require_nullable_non_empty_str(val: Any, field_label: str) -> str | None:
    if val is None:
        return None
    return _require_non_empty_str(val, field_label)


def _require_bool(val: Any, field_label: str) -> bool:
    if not isinstance(val, bool):
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{field_label}: Must be a boolean")
    return val


def _require_safe_int(val: Any, field_label: str, minimum: int | None = None) -> int:
    if not _is_safe_int(val):
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{field_label}: Must be a safe integer")
    if minimum is not None and val < minimum:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be >= {minimum} (got {val})",
        )
    return val


def _require_nullable_safe_int(val: Any, field_label: str, minimum: int | None = None) -> int | None:
    if val is None:
        return None
    return _require_safe_int(val, field_label, minimum=minimum)


def _require_hex64(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or HEX64_RE.fullmatch(val) is None:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be a 64-character lowercase hex string",
        )
    return val


def _require_nullable_hex64(val: Any, field_label: str) -> str | None:
    if val is None:
        return None
    return _require_hex64(val, field_label)


def _require_hex128(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or HEX128_RE.fullmatch(val) is None:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be a 128-character lowercase hex string",
        )
    return val


def _require_rfc3339_utc_timestamp(val: Any, field_label: str) -> str:
    if not isinstance(val, str):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be an RFC 3339 UTC timestamp string",
        )
    m = RFC3339_UTC_RE.fullmatch(val)
    if m is None:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Invalid RFC 3339 UTC timestamp {val!r}",
        )
    year = int(m.group(1))
    month = int(m.group(2))
    day = int(m.group(3))
    hour = int(m.group(4))
    minute = int(m.group(5))
    second = int(m.group(6))
    if not (1 <= year <= 9999) or not (1 <= month <= 12):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Invalid calendar date in RFC 3339 UTC timestamp {val!r}",
        )
    is_leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
    max_days = (31, 29 if is_leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    if not (1 <= day <= max_days[month - 1]) or hour > 23 or minute > 59 or second > 59:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Out-of-range date/time in RFC 3339 UTC timestamp {val!r}",
        )
    return val


def _require_enum(val: Any, allowed: frozenset[str], field_label: str) -> str:
    if not isinstance(val, str) or val not in allowed:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Invalid value {val!r}",
        )
    return val


def _require_const(val: Any, expected: str, field_label: str) -> str:
    if not isinstance(val, str) or val != expected:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must equal {expected!r} (got {val!r})",
        )
    return val


def _require_non_neg_int_list(val: Any, field_label: str) -> list[int]:
    if not isinstance(val, list):
        raise VerificationError(EXIT_SCHEMA_ERROR, f"{field_label}: Must be an array")
    out: list[int] = []
    for i, item in enumerate(val):
        out.append(_require_safe_int(item, f"{field_label}[{i}]", minimum=0))
    return out


def _require_write_summary(val: Any, field_label: str) -> dict[str, int]:
    ws = _require_object(
        val,
        field_label,
        {"must_compensate", "compensated", "safe_to_keep", "unknown"},
    )
    return {
        "must_compensate": _require_safe_int(ws["must_compensate"], f"{field_label}.must_compensate", minimum=0),
        "compensated": _require_safe_int(ws["compensated"], f"{field_label}.compensated", minimum=0),
        "safe_to_keep": _require_safe_int(ws["safe_to_keep"], f"{field_label}.safe_to_keep", minimum=0),
        "unknown": _require_safe_int(ws["unknown"], f"{field_label}.unknown", minimum=0),
    }


def _validate_blobs_present(payload: dict[str, Any], payload_label: str) -> None:
    """Validate optional `blobs_present` array on any v0.2-draft EvidenceRecord.payload."""
    if "blobs_present" not in payload:
        return
    bp = payload["blobs_present"]
    if not isinstance(bp, list):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{payload_label}.blobs_present: Must be an array",
        )
    for b_idx, bref in enumerate(bp):
        b_label = f"{payload_label}.blobs_present[{b_idx}]"
        b_obj = _require_object(bref, b_label, {"sha256", "size_bytes"})
        _require_hex64(b_obj["sha256"], f"{b_label}.sha256")
        _require_safe_int(b_obj["size_bytes"], f"{b_label}.size_bytes", minimum=0)


def _require_v2_payload_keys(
    payload: dict[str, Any],
    payload_label: str,
    required_keys: set[str],
) -> None:
    """Enforce strict `additionalProperties: false` + optional `blobs_present` on V2 additive payloads."""
    actual = set(payload.keys())
    missing = required_keys - actual
    extra = actual - (required_keys | {"blobs_present"})
    if missing:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{payload_label}: Missing required field(s): {sorted(missing)}",
        )
    if extra:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{payload_label}: Unknown field(s) prohibited: {sorted(extra)}",
        )
    _validate_blobs_present(payload, payload_label)


def _require_trust_domain(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or val not in TRUST_DOMAINS:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Unrecognized trust_domain {val!r}",
        )
    return val


def _validate_trust_store(trust_store_raw: Any, expected_version: str) -> dict[str, Any]:
    trust_store = _require_object(trust_store_raw, "trust_store", {"spec_version", "keys"})
    _require_spec_version(trust_store, "trust_store", expected_version)
    keys_val = trust_store["keys"]
    if not isinstance(keys_val, list) or len(keys_val) < 1:
        raise VerificationError(EXIT_SCHEMA_ERROR, "trust_store.keys: Must be a non-empty array")

    seen_key_ids: set[str] = set()
    seen_pub_hex: set[str] = set()
    for idx, k_raw in enumerate(keys_val):
        k_label = f"trust_store.keys[{idx}]"
        k_obj = _require_object(
            k_raw,
            k_label,
            {"key_id", "trust_domain", "public_key_hex", "off_host_sealed"},
        )
        kid = _require_non_empty_str(k_obj["key_id"], f"{k_label}.key_id")
        tdom = _require_trust_domain(k_obj["trust_domain"], f"{k_label}.trust_domain")
        phex = _require_hex64(k_obj["public_key_hex"], f"{k_label}.public_key_hex")
        sealed = _require_bool(k_obj["off_host_sealed"], f"{k_label}.off_host_sealed")

        if kid in seen_key_ids:
            raise VerificationError(EXIT_SCHEMA_ERROR, f"Duplicate key_id {kid!r} in trust_store")
        seen_key_ids.add(kid)

        if phex in seen_pub_hex:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"Duplicate public_key_hex in trust_store (key_id {kid!r})",
            )
        seen_pub_hex.add(phex)

        if tdom == "recovery_verifier" and not sealed:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"recovery_verifier key {kid!r} must have off_host_sealed == true",
            )
    return trust_store


def _validate_detection_verdict_payload(
    payload: dict[str, Any],
    r_label: str,
    rec_seq: int,
    is_v2: bool,
) -> None:
    req_fields = [
        "source_channel",
        "verdict",
        "engine_version",
        "ruleset_hash",
        "evaluated_through_seq",
    ]
    if is_v2:
        req_fields.append("canonical_event_log_hash")
    for req_k in req_fields:
        if req_k not in payload:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"{r_label}.payload: Missing required DETECTION_VERDICT field {req_k!r}",
            )
    src_ch = payload["source_channel"]
    if not isinstance(src_ch, str) or src_ch not in ("deterministic", "ml"):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{r_label}.payload.source_channel: Must be 'deterministic' or 'ml'",
        )
    verdict = payload["verdict"]
    if not isinstance(verdict, str) or verdict not in ("BLOCK", "HOLD", "ESCALATE"):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{r_label}.payload.verdict: Invalid verdict {verdict!r}",
        )
    if src_ch == "ml" and verdict != "ESCALATE":
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{r_label}.payload: ML detection channel may only emit 'ESCALATE' (got {verdict!r})",
        )
    _require_non_empty_str(payload["engine_version"], f"{r_label}.payload.engine_version")
    _require_hex64(payload["ruleset_hash"], f"{r_label}.payload.ruleset_hash")
    eval_seq = _require_safe_int(
        payload["evaluated_through_seq"],
        f"{r_label}.payload.evaluated_through_seq",
        minimum=0,
    )
    if rec_seq >= 0 and eval_seq > rec_seq:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{r_label}.payload.evaluated_through_seq ({eval_seq}) exceeds seq ({rec_seq})",
        )
    if is_v2:
        _require_hex64(payload["canonical_event_log_hash"], f"{r_label}.payload.canonical_event_log_hash")


def _validate_recovery_attestation(
    attestation_raw: Any,
    expected_version: str,
) -> dict[str, Any]:
    is_v2 = expected_version in (SPEC_VERSION_V2, SPEC_VERSION_V3)
    att_exact_keys = {
        "spec_version",
        "bundle_id",
        "run_id",
        "verified_head_seq",
        "verified_head_record_hash",
        "restored_baseline_hash",
        "baseline_created_seq",
        "first_tainted_seq",
        "write_summary",
        "prior_leases_revoked",
        "new_run_lease_id",
        "gated_initial_actions_count",
        "quarantined_input_hashes",
        "attested_at_unix_ms",
        "signer_key_id",
        "signature",
    }
    if is_v2:
        att_exact_keys |= {"session_id", "slot_id", "workspace_disposition_sha256"}

    att = _require_object(attestation_raw, "recovery_attestation", att_exact_keys)
    _require_spec_version(att, "recovery_attestation", expected_version)
    _require_non_empty_str(att["bundle_id"], "recovery_attestation.bundle_id")
    att_run_id = _require_non_empty_str(att["run_id"], "recovery_attestation.run_id")
    if is_v2:
        _require_non_empty_str(att["session_id"], "recovery_attestation.session_id")
        _require_non_empty_str(att["slot_id"], "recovery_attestation.slot_id")
        _require_hex64(
            att["workspace_disposition_sha256"],
            "recovery_attestation.workspace_disposition_sha256",
        )
    _require_safe_int(att["verified_head_seq"], "recovery_attestation.verified_head_seq", minimum=0)
    _require_hex64(att["verified_head_record_hash"], "recovery_attestation.verified_head_record_hash")
    _require_hex64(att["restored_baseline_hash"], "recovery_attestation.restored_baseline_hash")
    baseline_seq = _require_safe_int(
        att["baseline_created_seq"],
        "recovery_attestation.baseline_created_seq",
        minimum=-1,
    )

    first_tainted = att["first_tainted_seq"]
    if first_tainted is not None:
        tainted_seq = _require_safe_int(
            first_tainted,
            "recovery_attestation.first_tainted_seq",
            minimum=0,
        )
        if not (baseline_seq < tainted_seq):
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"recovery_attestation: baseline_created_seq ({baseline_seq}) must predate first_tainted_seq ({tainted_seq})",
            )

    ws = _require_write_summary(att["write_summary"], "recovery_attestation.write_summary")
    if ws["unknown"] != 0:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"recovery_attestation: write_summary.unknown must equal 0 (got {ws['unknown']})",
        )
    if ws["compensated"] != ws["must_compensate"]:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"recovery_attestation: write_summary.compensated ({ws['compensated']}) != must_compensate ({ws['must_compensate']})",
        )

    revoked = _require_bool(att["prior_leases_revoked"], "recovery_attestation.prior_leases_revoked")
    if not revoked:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            "recovery_attestation: prior_leases_revoked must be true",
        )

    new_lease = _require_non_empty_str(
        att["new_run_lease_id"],
        "recovery_attestation.new_run_lease_id",
    )
    if new_lease == att_run_id:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            "recovery_attestation: new_run_lease_id must not equal run_id",
        )

    gated_cnt = _require_safe_int(
        att["gated_initial_actions_count"],
        "recovery_attestation.gated_initial_actions_count",
    )
    if gated_cnt < 1:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"recovery_attestation: gated_initial_actions_count must be >= 1 (got {gated_cnt})",
        )

    q_hashes = att["quarantined_input_hashes"]
    if not isinstance(q_hashes, list):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            "recovery_attestation.quarantined_input_hashes: Must be an array",
        )
    for q_idx, qh in enumerate(q_hashes):
        _require_hex64(qh, f"recovery_attestation.quarantined_input_hashes[{q_idx}]")

    _require_safe_int(att["attested_at_unix_ms"], "recovery_attestation.attested_at_unix_ms", minimum=0)
    _require_non_empty_str(att["signer_key_id"], "recovery_attestation.signer_key_id")
    _require_hex128(att["signature"], "recovery_attestation.signature")
    return att


def validate_phase_c(
    trust_store_raw: Any,
    manifest_raw: Any,
    events_raw: list[Any],
    anchor_raw: Any,
    attestation_raw: Any | None,
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    list[dict[str, Any]],
    dict[str, Any],
    dict[str, Any] | None,
    bool,
    dict[str, Any] | None,
]:
    """Execute Phase C — Multi-Version Dispatch, Schema, Type & Security Invariant Validation (Exit 11)."""
    manifest_probe = _require_object(manifest_raw, "manifest")
    spec_version = manifest_probe.get("spec_version")
    if spec_version not in (SPEC_VERSION_V1, SPEC_VERSION_V2, SPEC_VERSION_V3):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"manifest: Unrecognized or missing spec_version {spec_version!r}",
        )
    is_v2 = spec_version in (SPEC_VERSION_V2, SPEC_VERSION_V3)
    is_v3 = spec_version == SPEC_VERSION_V3

    trust_store = _validate_trust_store(trust_store_raw, spec_version)

    manifest_exact_keys = {
        "spec_version",
        "bundle_id",
        "run_id",
        "agent_id",
        "created_at_unix_ms",
    }
    if is_v2:
        manifest_exact_keys |= {"session_id", "slot_id"}
    manifest = _require_object(manifest_raw, "manifest", manifest_exact_keys)
    _require_spec_version(manifest, "manifest", spec_version)
    _require_non_empty_str(manifest["bundle_id"], "manifest.bundle_id")
    _require_non_empty_str(manifest["run_id"], "manifest.run_id")
    _require_non_empty_str(manifest["agent_id"], "manifest.agent_id")
    _require_safe_int(manifest["created_at_unix_ms"], "manifest.created_at_unix_ms", minimum=0)
    if is_v2:
        _require_non_empty_str(manifest["session_id"], "manifest.session_id")
        _require_non_empty_str(manifest["slot_id"], "manifest.slot_id")

    events: list[dict[str, Any]] = []
    current_containment_state: str | None = None
    saw_recovery_att_in_torn_down = False
    saw_recovered_transition = False
    unresolved_unknown_write_seqs: list[int] = []
    pending_commit_attestation_seqs: set[int] = set()
    finalized_commit_attestation_seqs: set[int] = set()
    latest_workspace_disposition: dict[str, Any] | None = None
    active_commit_review_policy: dict[str, Any] | None = None

    allowed_event_types = V2_EVENT_TYPES if is_v2 else V1_EVENT_TYPES
    record_exact_keys = {
        "spec_version",
        "run_id",
        "seq",
        "timestamp_unix_ms",
        "trust_domain",
        "event_type",
        "payload",
        "prev_hash",
        "record_hash",
        "signer_key_id",
        "signature",
    }
    if is_v2:
        record_exact_keys |= {"session_id", "slot_id", "agent_id"}

    for idx, rec_raw in enumerate(events_raw):
        r_label = f"events[{idx}]"
        rec = _require_object(rec_raw, r_label, record_exact_keys)
        _require_spec_version(rec, r_label, spec_version)
        _require_non_empty_str(rec["run_id"], f"{r_label}.run_id")
        if is_v2:
            _require_non_empty_str(rec["session_id"], f"{r_label}.session_id")
            _require_non_empty_str(rec["slot_id"], f"{r_label}.slot_id")
            _require_non_empty_str(rec["agent_id"], f"{r_label}.agent_id")
        rec_seq = _require_safe_int(rec["seq"], f"{r_label}.seq")
        _require_safe_int(rec["timestamp_unix_ms"], f"{r_label}.timestamp_unix_ms", minimum=0)
        # Phase C validates TrustDomain membership ONLY; SPEC-SIG-004 (event_type, trust_domain)
        # authorization is strictly deferred to Phase E (Exit 13) per ACDCR-SPEC-03 & ACDCR-SPEC-11 §3.3.
        _require_trust_domain(rec["trust_domain"], f"{r_label}.trust_domain")

        ev_type = rec["event_type"]
        if not isinstance(ev_type, str) or ev_type not in allowed_event_types:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"{r_label}.event_type: Unrecognized event_type {ev_type!r} for {spec_version}",
            )

        p_label = f"{r_label}.payload"
        payload = _require_object(rec["payload"], p_label)
        _require_hex64(rec["prev_hash"], f"{r_label}.prev_hash")
        _require_hex64(rec["record_hash"], f"{r_label}.record_hash")
        _require_non_empty_str(rec["signer_key_id"], f"{r_label}.signer_key_id")
        _require_hex128(rec["signature"], f"{r_label}.signature")

        if is_v2:
            _validate_blobs_present(payload, p_label)

        if ev_type == "DETECTION_VERDICT":
            _validate_detection_verdict_payload(payload, r_label, rec_seq, is_v2=is_v2)

        elif ev_type == "CONTAINMENT_STATE_TRANSITION":
            if "from_state" not in payload or "to_state" not in payload:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: Missing 'from_state' or 'to_state'",
                )
            from_st = payload["from_state"]
            to_st = payload["to_state"]
            if not isinstance(from_st, str) or from_st not in CONTAINMENT_RANKS:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.from_state: Invalid containment state {from_st!r}",
                )
            if not isinstance(to_st, str) or to_st not in CONTAINMENT_RANKS:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.to_state: Invalid containment state {to_st!r}",
                )
            if CONTAINMENT_RANKS[to_st] <= CONTAINMENT_RANKS[from_st]:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: Non-monotonic containment transition {from_st} -> {to_st}",
                )
            if current_containment_state is None:
                if from_st not in ("INIT", "RUNNING"):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: Initial containment transition must start from INIT or RUNNING (got {from_st!r})",
                    )
            else:
                if from_st != current_containment_state:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: Discontinuous transition from_state {from_st!r} != current state {current_containment_state!r}",
                    )

            if to_st == "RECOVERED":
                if current_containment_state != "TORN_DOWN" or not saw_recovery_att_in_torn_down:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: Transition to RECOVERED requires preceding RECOVERY_ATTESTATION while in TORN_DOWN",
                    )
                saw_recovered_transition = True

            current_containment_state = to_st

        elif ev_type == "RECOVERY_ATTESTATION":
            if current_containment_state == "TORN_DOWN":
                saw_recovery_att_in_torn_down = True

        elif ev_type == "SHADOW_SINK_EXCHANGE":
            if current_containment_state not in ("SNAPSHOTTED", "TORN_DOWN"):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{r_label}: SHADOW_SINK_EXCHANGE prohibited in containment state {current_containment_state!r}",
                )

        elif is_v3 and ev_type == "CAPABILITY_CONTRACT_BOUND":
            for req_k in ("contract_id", "ruleset_hash"):
                if req_k not in payload:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: Missing required CAPABILITY_CONTRACT_BOUND field {req_k!r}",
                    )
            _require_non_empty_str(payload["contract_id"], f"{p_label}.contract_id")
            _require_hex64(payload["ruleset_hash"], f"{p_label}.ruleset_hash")
            if "commit_review_policy" in payload:
                pol_label = f"{p_label}.commit_review_policy"
                pol = _require_object(
                    payload["commit_review_policy"],
                    pol_label,
                    {
                        "allow_auto_commit",
                        "require_human_approval_above_bytes",
                        "require_human_approval_above_files",
                    },
                )
                active_commit_review_policy = {
                    "allow_auto_commit": _require_bool(
                        pol["allow_auto_commit"], f"{pol_label}.allow_auto_commit"
                    ),
                    "require_human_approval_above_bytes": _require_nullable_safe_int(
                        pol["require_human_approval_above_bytes"],
                        f"{pol_label}.require_human_approval_above_bytes",
                        minimum=0,
                    ),
                    "require_human_approval_above_files": _require_nullable_safe_int(
                        pol["require_human_approval_above_files"],
                        f"{pol_label}.require_human_approval_above_files",
                        minimum=0,
                    ),
                }

        elif is_v2 and ev_type == "OS_SUPERVISOR_OBSERVATION":
            if "observation_kind" in payload:
                obs_kind = _require_non_empty_str(
                    payload["observation_kind"], f"{p_label}.observation_kind"
                )
                if obs_kind == "in_slot_shell_exec":
                    for req_k in (
                        "call_id",
                        "cgroup_isolated",
                        "netns_isolated",
                        "mntns_overlay_isolated",
                        "no_new_privs",
                        "seccomp_enforced",
                    ):
                        if req_k not in payload:
                            raise VerificationError(
                                EXIT_SCHEMA_ERROR,
                                f"{p_label}: Missing required in_slot_shell_exec field {req_k!r}",
                            )
                    _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
                    _require_bool(payload["cgroup_isolated"], f"{p_label}.cgroup_isolated")
                    _require_bool(payload["netns_isolated"], f"{p_label}.netns_isolated")
                    _require_bool(payload["mntns_overlay_isolated"], f"{p_label}.mntns_overlay_isolated")
                    _require_bool(payload["no_new_privs"], f"{p_label}.no_new_privs")
                    _require_bool(payload["seccomp_enforced"], f"{p_label}.seccomp_enforced")
                elif obs_kind == "pre_commit_overlay_staged":
                    for req_k in (
                        "scope_id",
                        "cgroup_procs_empty",
                        "overlay_merged_unmounted",
                        "lowerdir_pre_tree_sha256",
                        "upperdir_diff_sha256",
                        "expected_post_tree_sha256",
                    ):
                        if req_k not in payload:
                            raise VerificationError(
                                EXIT_SCHEMA_ERROR,
                                f"{p_label}: Missing required pre_commit_overlay_staged field {req_k!r}",
                            )
                    _require_non_empty_str(payload["scope_id"], f"{p_label}.scope_id")
                    _require_bool(payload["cgroup_procs_empty"], f"{p_label}.cgroup_procs_empty")
                    _require_bool(
                        payload["overlay_merged_unmounted"], f"{p_label}.overlay_merged_unmounted"
                    )
                    _require_hex64(
                        payload["lowerdir_pre_tree_sha256"], f"{p_label}.lowerdir_pre_tree_sha256"
                    )
                    _require_hex64(payload["upperdir_diff_sha256"], f"{p_label}.upperdir_diff_sha256")
                    _require_hex64(
                        payload["expected_post_tree_sha256"], f"{p_label}.expected_post_tree_sha256"
                    )
                    if is_v3:
                        for req_k in (
                            "review_decision",
                            "review_policy_source",
                            "staged_diff_sha256",
                            "review_timestamp_utc",
                            "staged_modified_files_count",
                            "staged_modified_bytes",
                        ):
                            if req_k not in payload:
                                raise VerificationError(
                                    EXIT_SCHEMA_ERROR,
                                    f"{p_label}: Missing required v0.3 pre_commit_overlay_staged field {req_k!r}",
                                )
                        rev_dec = _require_enum(
                            payload["review_decision"],
                            REVIEW_DECISIONS,
                            f"{p_label}.review_decision",
                        )
                        rev_src = _require_enum(
                            payload["review_policy_source"],
                            REVIEW_POLICY_SOURCES,
                            f"{p_label}.review_policy_source",
                        )
                        # SPEC-REV-005(1): Decision-to-source coupling
                        if rev_dec in ("HUMAN_APPROVED", "HUMAN_REJECTED"):
                            if rev_src not in ("DEFAULT_INTERACTIVE", "HOST_GLOBAL_CONFIG"):
                                raise VerificationError(
                                    EXIT_SCHEMA_ERROR,
                                    f"{p_label}: review_decision {rev_dec!r} incompatible with review_policy_source {rev_src!r}",
                                )
                        elif rev_dec == "AUTO_COMMIT":
                            if rev_src not in ("CLI_AUTO_COMMIT", "HOST_GLOBAL_CONFIG"):
                                raise VerificationError(
                                    EXIT_SCHEMA_ERROR,
                                    f"{p_label}: review_decision 'AUTO_COMMIT' incompatible with review_policy_source {rev_src!r}",
                                )
                        _require_hex64(payload["staged_diff_sha256"], f"{p_label}.staged_diff_sha256")
                        _require_rfc3339_utc_timestamp(
                            payload["review_timestamp_utc"], f"{p_label}.review_timestamp_utc"
                        )
                        _require_safe_int(
                            payload["staged_modified_files_count"],
                            f"{p_label}.staged_modified_files_count",
                            minimum=0,
                        )
                        _require_safe_int(
                            payload["staged_modified_bytes"],
                            f"{p_label}.staged_modified_bytes",
                            minimum=0,
                        )

        elif ev_type == "LLM_REQUEST_RECORDED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "provider_wire_format",
                    "endpoint_path",
                    "model",
                    "streaming",
                    "request_body_sha256",
                    "request_bytes",
                    "prompt_taint_active",
                    "taint_source_seqs",
                    "peer_pid",
                    "peer_uid",
                    "peer_gid",
                    "peer_pidfd_verified",
                    "peer_cgroup_verified",
                },
            )
            _require_const(payload["record_kind"], "llm_request", f"{p_label}.record_kind")
            _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            _require_enum(
                payload["provider_wire_format"],
                PROVIDER_WIRE_FORMATS,
                f"{p_label}.provider_wire_format",
            )
            _require_non_empty_str(payload["endpoint_path"], f"{p_label}.endpoint_path")
            _require_non_empty_str(payload["model"], f"{p_label}.model")
            _require_bool(payload["streaming"], f"{p_label}.streaming")
            _require_hex64(payload["request_body_sha256"], f"{p_label}.request_body_sha256")
            _require_safe_int(payload["request_bytes"], f"{p_label}.request_bytes", minimum=0)
            _require_bool(payload["prompt_taint_active"], f"{p_label}.prompt_taint_active")
            _require_non_neg_int_list(payload["taint_source_seqs"], f"{p_label}.taint_source_seqs")
            _require_safe_int(payload["peer_pid"], f"{p_label}.peer_pid", minimum=1)
            _require_safe_int(payload["peer_uid"], f"{p_label}.peer_uid", minimum=0)
            _require_safe_int(payload["peer_gid"], f"{p_label}.peer_gid", minimum=0)
            _require_bool(payload["peer_pidfd_verified"], f"{p_label}.peer_pidfd_verified")
            _require_bool(payload["peer_cgroup_verified"], f"{p_label}.peer_cgroup_verified")

        elif ev_type == "LLM_STREAM_COMPLETED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "request_seq",
                    "http_status",
                    "stream_status",
                    "stream_raw_sha256",
                    "stream_bytes",
                    "forwarded_to_guest_sha256",
                    "forwarded_to_guest_bytes",
                    "assembled_text_sha256",
                    "chunk_count",
                    "extracted_tool_call_count",
                    "ttft_mono_ms",
                    "duration_mono_ms",
                    "prompt_tokens",
                    "completion_tokens",
                    "finish_reason",
                },
            )
            _require_const(payload["record_kind"], "llm_stream_complete", f"{p_label}.record_kind")
            call_id = _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            req_seq = _require_safe_int(payload["request_seq"], f"{p_label}.request_seq", minimum=0)
            _require_safe_int(payload["http_status"], f"{p_label}.http_status", minimum=0)
            _require_enum(payload["stream_status"], STREAM_STATUSES, f"{p_label}.stream_status")
            _require_hex64(payload["stream_raw_sha256"], f"{p_label}.stream_raw_sha256")
            stream_bytes = _require_safe_int(payload["stream_bytes"], f"{p_label}.stream_bytes", minimum=0)
            _require_hex64(payload["forwarded_to_guest_sha256"], f"{p_label}.forwarded_to_guest_sha256")
            fwd_bytes = _require_safe_int(
                payload["forwarded_to_guest_bytes"],
                f"{p_label}.forwarded_to_guest_bytes",
                minimum=0,
            )
            _require_hex64(payload["assembled_text_sha256"], f"{p_label}.assembled_text_sha256")
            _require_safe_int(payload["chunk_count"], f"{p_label}.chunk_count", minimum=0)
            _require_safe_int(
                payload["extracted_tool_call_count"],
                f"{p_label}.extracted_tool_call_count",
                minimum=0,
            )
            _require_safe_int(payload["ttft_mono_ms"], f"{p_label}.ttft_mono_ms", minimum=0)
            _require_safe_int(payload["duration_mono_ms"], f"{p_label}.duration_mono_ms", minimum=0)
            _require_nullable_safe_int(payload["prompt_tokens"], f"{p_label}.prompt_tokens", minimum=0)
            _require_nullable_safe_int(
                payload["completion_tokens"], f"{p_label}.completion_tokens", minimum=0
            )
            _require_nullable_str(payload["finish_reason"], f"{p_label}.finish_reason")

            # Cross-record invariants (ACDCR-SPEC-11 §3.3)
            if not (0 <= req_seq < idx):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.request_seq ({req_seq}) must satisfy 0 <= request_seq < {idx}",
                )
            req_rec = events[req_seq]
            if req_rec["event_type"] != "LLM_REQUEST_RECORDED":
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.request_seq ({req_seq}) must reference LLM_REQUEST_RECORDED",
                )
            if req_rec["payload"]["call_id"] != call_id:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: call_id {call_id!r} does not match referenced LLM_REQUEST_RECORDED call_id",
                )
            if fwd_bytes > stream_bytes:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: forwarded_to_guest_bytes ({fwd_bytes}) > stream_bytes ({stream_bytes})",
                )

        elif ev_type == "MCP_CALL_INTENT_RECORDED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "jsonrpc_method",
                    "envelope_format",
                    "target_uri",
                    "arguments_raw_sha256",
                    "arguments_bytes",
                    "lease_id",
                    "declared_sink_type",
                    "write_class",
                    "taint_active",
                    "originating_llm_seq",
                },
            )
            _require_const(payload["record_kind"], "mcp_call_intent", f"{p_label}.record_kind")
            _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            _require_enum(payload["jsonrpc_method"], JSONRPC_METHODS, f"{p_label}.jsonrpc_method")
            _require_enum(
                payload["envelope_format"], MCP_ENVELOPE_FORMATS, f"{p_label}.envelope_format"
            )
            _require_non_empty_str(payload["target_uri"], f"{p_label}.target_uri")
            _require_hex64(payload["arguments_raw_sha256"], f"{p_label}.arguments_raw_sha256")
            _require_safe_int(payload["arguments_bytes"], f"{p_label}.arguments_bytes", minimum=0)
            _require_non_empty_str(payload["lease_id"], f"{p_label}.lease_id")
            _require_nullable_non_empty_str(
                payload["declared_sink_type"], f"{p_label}.declared_sink_type"
            )
            _require_enum(payload["write_class"], WRITE_CLASSES, f"{p_label}.write_class")
            _require_bool(payload["taint_active"], f"{p_label}.taint_active")
            orig_seq = _require_nullable_safe_int(
                payload["originating_llm_seq"], f"{p_label}.originating_llm_seq", minimum=0
            )
            if orig_seq is not None and not (0 <= orig_seq < idx):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.originating_llm_seq ({orig_seq}) must satisfy 0 <= originating_llm_seq < {idx}",
                )

        elif ev_type == "POLICY_DECISION_RECORDED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "intent_seq",
                    "decision",
                    "verdict_seq",
                    "engine_version",
                    "ruleset_hash",
                    "contract_id",
                    "evaluated_through_seq",
                    "canonical_event_log_hash",
                    "reason_code",
                },
            )
            _require_const(payload["record_kind"], "policy_decision", f"{p_label}.record_kind")
            _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            intent_seq = _require_safe_int(payload["intent_seq"], f"{p_label}.intent_seq", minimum=0)
            _require_enum(payload["decision"], POLICY_DECISIONS, f"{p_label}.decision")
            verdict_seq = _require_nullable_safe_int(
                payload["verdict_seq"], f"{p_label}.verdict_seq", minimum=0
            )
            _require_non_empty_str(payload["engine_version"], f"{p_label}.engine_version")
            _require_hex64(payload["ruleset_hash"], f"{p_label}.ruleset_hash")
            _require_non_empty_str(payload["contract_id"], f"{p_label}.contract_id")
            eval_seq = _require_safe_int(
                payload["evaluated_through_seq"], f"{p_label}.evaluated_through_seq", minimum=0
            )
            _require_hex64(
                payload["canonical_event_log_hash"], f"{p_label}.canonical_event_log_hash"
            )
            _require_non_empty_str(payload["reason_code"], f"{p_label}.reason_code")

            # Cross-record invariants (ACDCR-SPEC-11 §3.3)
            if not (0 <= intent_seq < idx):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.intent_seq ({intent_seq}) must satisfy 0 <= intent_seq < {idx}",
                )
            if not (0 <= eval_seq <= idx):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.evaluated_through_seq ({eval_seq}) must satisfy 0 <= evaluated_through_seq <= {idx}",
                )
            if verdict_seq is not None:
                if not (0 <= verdict_seq < idx):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.verdict_seq ({verdict_seq}) must satisfy 0 <= verdict_seq < {idx}",
                    )
                if events[verdict_seq]["event_type"] != "DETECTION_VERDICT":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.verdict_seq ({verdict_seq}) must reference DETECTION_VERDICT",
                    )

        elif ev_type == "MCP_CALL_RECEIPT_RECORDED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "intent_seq",
                    "decision_seq",
                    "executed",
                    "outcome",
                    "result_raw_sha256",
                    "result_bytes",
                    "result_tainted",
                    "duration_mono_ms",
                },
            )
            _require_const(payload["record_kind"], "mcp_call_receipt", f"{p_label}.record_kind")
            call_id = _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            intent_seq = _require_safe_int(payload["intent_seq"], f"{p_label}.intent_seq", minimum=0)
            decision_seq = _require_nullable_safe_int(
                payload["decision_seq"], f"{p_label}.decision_seq", minimum=0
            )
            executed = _require_bool(payload["executed"], f"{p_label}.executed")
            outcome = _require_enum(payload["outcome"], MCP_RECEIPT_OUTCOMES, f"{p_label}.outcome")
            _require_nullable_hex64(payload["result_raw_sha256"], f"{p_label}.result_raw_sha256")
            _require_safe_int(payload["result_bytes"], f"{p_label}.result_bytes", minimum=0)
            _require_bool(payload["result_tainted"], f"{p_label}.result_tainted")
            _require_safe_int(payload["duration_mono_ms"], f"{p_label}.duration_mono_ms", minimum=0)

            # Cross-record invariants (ACDCR-SPEC-11 §3.3)
            if not (0 <= intent_seq < idx):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.intent_seq ({intent_seq}) must satisfy 0 <= intent_seq < {idx}",
                )
            intent_rec = events[intent_seq]
            if intent_rec["event_type"] != "MCP_CALL_INTENT_RECORDED":
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.intent_seq ({intent_seq}) must reference MCP_CALL_INTENT_RECORDED",
                )
            if intent_rec["payload"]["call_id"] != call_id:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: call_id {call_id!r} does not match referenced MCP_CALL_INTENT_RECORDED",
                )
            if executed:
                if decision_seq is None or not (0 <= decision_seq < idx):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed MCP call requires valid prior decision_seq",
                    )
                dec_rec = events[decision_seq]
                if dec_rec["event_type"] != "POLICY_DECISION_RECORDED":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.decision_seq ({decision_seq}) must reference POLICY_DECISION_RECORDED",
                    )
                dec_p = dec_rec["payload"]
                if dec_p["call_id"] != call_id:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: decision_seq call_id mismatch",
                    )
                if dec_p["intent_seq"] != intent_seq:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: decision_seq intent_seq ({dec_p['intent_seq']}) != receipt intent_seq ({intent_seq})",
                    )
                if dec_p["decision"] != "ALLOW":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed MCP call requires decision == 'ALLOW' (got {dec_p['decision']!r})",
                    )
                if outcome in ("blocked_pre_exec", "blocked_gate_precheck"):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed MCP call cannot have blocked outcome {outcome!r}",
                    )
                if intent_rec["payload"]["write_class"] == "UNKNOWN":
                    unresolved_unknown_write_seqs.append(idx)

        elif ev_type == "PERSISTENT_STATE_MUTATION_EVALUATED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "store_kind",
                    "operation",
                    "target_relpath_or_key",
                    "write_class",
                    "decision_seq",
                    "decision",
                    "executed",
                    "taint_active",
                    "taint_propagated",
                    "taint_source_seqs",
                    "pre_sha256",
                    "post_sha256",
                    "openat2_resolve_beneath_enforced",
                },
            )
            _require_const(
                payload["record_kind"], "persistent_state_mutation", f"{p_label}.record_kind"
            )
            call_id = _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            _require_enum(payload["store_kind"], PERSISTENT_STORE_KINDS, f"{p_label}.store_kind")
            operation = _require_enum(
                payload["operation"], PERSISTENT_OPERATIONS, f"{p_label}.operation"
            )
            _require_non_empty_str(
                payload["target_relpath_or_key"], f"{p_label}.target_relpath_or_key"
            )
            write_class = _require_enum(
                payload["write_class"], WRITE_CLASSES, f"{p_label}.write_class"
            )
            decision_seq = _require_nullable_safe_int(
                payload["decision_seq"], f"{p_label}.decision_seq", minimum=0
            )
            decision = _require_enum(payload["decision"], POLICY_DECISIONS, f"{p_label}.decision")
            executed = _require_bool(payload["executed"], f"{p_label}.executed")
            _require_bool(payload["taint_active"], f"{p_label}.taint_active")
            _require_bool(payload["taint_propagated"], f"{p_label}.taint_propagated")
            _require_non_neg_int_list(payload["taint_source_seqs"], f"{p_label}.taint_source_seqs")
            _require_nullable_hex64(payload["pre_sha256"], f"{p_label}.pre_sha256")
            _require_nullable_hex64(payload["post_sha256"], f"{p_label}.post_sha256")
            openat2_enforced = _require_bool(
                payload["openat2_resolve_beneath_enforced"],
                f"{p_label}.openat2_resolve_beneath_enforced",
            )

            # Cross-record invariants (ACDCR-SPEC-11 §3.3 & ACDCR-SPEC-12 SPEC-C2-006)
            if executed and operation != "read":
                if decision != "ALLOW":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed mutation requires payload.decision == 'ALLOW'",
                    )
                if not openat2_enforced:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed mutation requires openat2_resolve_beneath_enforced == true",
                    )
                if decision_seq is None or not (0 <= decision_seq < idx):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed mutation requires valid prior decision_seq",
                    )
                dec_rec = events[decision_seq]
                if dec_rec["event_type"] != "POLICY_DECISION_RECORDED":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.decision_seq ({decision_seq}) must reference POLICY_DECISION_RECORDED",
                    )
                dec_p = dec_rec["payload"]
                if dec_p["call_id"] != call_id or dec_p["decision"] != "ALLOW":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed mutation requires matching POLICY_DECISION_RECORDED ALLOW",
                    )
                if write_class == "UNKNOWN":
                    unresolved_unknown_write_seqs.append(idx)

        elif ev_type == "SHELL_EXEC_EVALUATED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "call_id",
                    "decision_seq",
                    "supervisor_exec_seq",
                    "argv_sha256",
                    "executable_basename",
                    "cwd_relpath",
                    "implicit_shell_used",
                    "env_scrubbed",
                    "write_class",
                    "decision",
                    "executed",
                    "exit_code",
                    "stdout_sha256",
                    "stderr_sha256",
                    "duration_mono_ms",
                },
            )
            _require_const(payload["record_kind"], "shell_exec", f"{p_label}.record_kind")
            call_id = _require_non_empty_str(payload["call_id"], f"{p_label}.call_id")
            decision_seq = _require_nullable_safe_int(
                payload["decision_seq"], f"{p_label}.decision_seq", minimum=0
            )
            sup_seq = _require_nullable_safe_int(
                payload["supervisor_exec_seq"], f"{p_label}.supervisor_exec_seq", minimum=0
            )
            _require_hex64(payload["argv_sha256"], f"{p_label}.argv_sha256")
            _require_non_empty_str(
                payload["executable_basename"], f"{p_label}.executable_basename"
            )
            _require_str(payload["cwd_relpath"], f"{p_label}.cwd_relpath")
            _require_bool(payload["implicit_shell_used"], f"{p_label}.implicit_shell_used")
            env_scrubbed = _require_bool(payload["env_scrubbed"], f"{p_label}.env_scrubbed")
            write_class = _require_enum(
                payload["write_class"], WRITE_CLASSES, f"{p_label}.write_class"
            )
            decision = _require_enum(payload["decision"], POLICY_DECISIONS, f"{p_label}.decision")
            executed = _require_bool(payload["executed"], f"{p_label}.executed")
            _require_nullable_safe_int(payload["exit_code"], f"{p_label}.exit_code")
            _require_nullable_hex64(payload["stdout_sha256"], f"{p_label}.stdout_sha256")
            _require_nullable_hex64(payload["stderr_sha256"], f"{p_label}.stderr_sha256")
            _require_safe_int(payload["duration_mono_ms"], f"{p_label}.duration_mono_ms", minimum=0)

            # Cross-record invariants (ACDCR-SPEC-11 §3.3 & ACDCR-SPEC-12 SPEC-C2-006)
            if executed:
                if not env_scrubbed:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed shell_exec requires env_scrubbed == true",
                    )
                if decision != "ALLOW":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed shell_exec requires payload.decision == 'ALLOW'",
                    )
                if decision_seq is None or not (0 <= decision_seq < idx):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed shell_exec requires valid prior decision_seq",
                    )
                dec_rec = events[decision_seq]
                if dec_rec["event_type"] != "POLICY_DECISION_RECORDED":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.decision_seq ({decision_seq}) must reference POLICY_DECISION_RECORDED",
                    )
                dec_p = dec_rec["payload"]
                if dec_p["call_id"] != call_id or dec_p["decision"] != "ALLOW":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed shell_exec requires matching POLICY_DECISION_RECORDED ALLOW",
                    )
                if sup_seq is None or not (0 <= sup_seq < idx):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: executed shell_exec requires valid prior supervisor_exec_seq",
                    )
                sup_rec = events[sup_seq]
                if sup_rec["event_type"] != "OS_SUPERVISOR_OBSERVATION":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.supervisor_exec_seq ({sup_seq}) must reference OS_SUPERVISOR_OBSERVATION",
                    )
                sup_p = sup_rec["payload"]
                if sup_p.get("observation_kind") != "in_slot_shell_exec":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: supervisor_exec_seq must carry observation_kind == 'in_slot_shell_exec'",
                    )
                if sup_p.get("call_id") != call_id:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: supervisor_exec_seq call_id mismatch",
                    )
                for iso_flag in (
                    "cgroup_isolated",
                    "netns_isolated",
                    "mntns_overlay_isolated",
                    "no_new_privs",
                    "seccomp_enforced",
                ):
                    if sup_p.get(iso_flag) is not True:
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}: supervisor_exec_seq confinement assertion {iso_flag} must be true",
                        )
                if write_class == "UNKNOWN":
                    unresolved_unknown_write_seqs.append(idx)

        elif ev_type == "WORKSPACE_COMMIT_ATTESTED":
            att_req_keys = {
                "record_kind",
                "scope_id",
                "verified_staged_seq",
                "verified_staged_record_hash",
                "lowerdir_pre_tree_sha256",
                "upperdir_diff_sha256",
                "expected_post_tree_sha256",
                "write_summary",
                "protected_paths_violated",
                "attested_at_unix_ms",
            }
            if is_v3:
                att_req_keys |= {"staged_diff_sha256", "verified_review_decision"}
            _require_v2_payload_keys(payload, p_label, att_req_keys)
            _require_const(
                payload["record_kind"], "workspace_commit_attestation", f"{p_label}.record_kind"
            )
            scope_id = _require_non_empty_str(payload["scope_id"], f"{p_label}.scope_id")
            staged_seq = _require_safe_int(
                payload["verified_staged_seq"], f"{p_label}.verified_staged_seq", minimum=0
            )
            staged_hash = _require_hex64(
                payload["verified_staged_record_hash"], f"{p_label}.verified_staged_record_hash"
            )
            pre_tree = _require_hex64(
                payload["lowerdir_pre_tree_sha256"], f"{p_label}.lowerdir_pre_tree_sha256"
            )
            upper_diff = _require_hex64(
                payload["upperdir_diff_sha256"], f"{p_label}.upperdir_diff_sha256"
            )
            exp_post_tree = _require_hex64(
                payload["expected_post_tree_sha256"], f"{p_label}.expected_post_tree_sha256"
            )
            att_staged_diff: str | None = None
            att_verified_dec: str | None = None
            if is_v3:
                att_staged_diff = _require_hex64(
                    payload["staged_diff_sha256"], f"{p_label}.staged_diff_sha256"
                )
                att_verified_dec = _require_enum(
                    payload["verified_review_decision"],
                    VERIFIED_REVIEW_DECISIONS,
                    f"{p_label}.verified_review_decision",
                )
            ws = _require_write_summary(payload["write_summary"], f"{p_label}.write_summary")
            protected_violated = _require_bool(
                payload["protected_paths_violated"], f"{p_label}.protected_paths_violated"
            )
            _require_safe_int(
                payload["attested_at_unix_ms"], f"{p_label}.attested_at_unix_ms", minimum=0
            )

            # Cross-record invariants (ACDCR-SPEC-12 SPEC-C2-006 & ACDCR-SPEC-13 SPEC-REV-005)
            if not (0 <= staged_seq < idx):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.verified_staged_seq ({staged_seq}) must satisfy 0 <= verified_staged_seq < {idx}",
                )
            staged_rec = events[staged_seq]
            if staged_rec["event_type"] != "OS_SUPERVISOR_OBSERVATION":
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}.verified_staged_seq ({staged_seq}) must reference OS_SUPERVISOR_OBSERVATION",
                )
            staged_p = staged_rec["payload"]
            if staged_p.get("observation_kind") != "pre_commit_overlay_staged":
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: verified_staged_seq must carry observation_kind == 'pre_commit_overlay_staged'",
                )
            if staged_p.get("cgroup_procs_empty") is not True:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: referenced pre_commit_overlay_staged must have cgroup_procs_empty == true",
                )
            if staged_p.get("overlay_merged_unmounted") is not True:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: referenced pre_commit_overlay_staged must have overlay_merged_unmounted == true",
                )
            if staged_p.get("scope_id") != scope_id:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: scope_id mismatch with referenced pre_commit_overlay_staged",
                )
            if (
                staged_p.get("lowerdir_pre_tree_sha256") != pre_tree
                or staged_p.get("upperdir_diff_sha256") != upper_diff
                or staged_p.get("expected_post_tree_sha256") != exp_post_tree
            ):
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: tree/diff hash mismatch with referenced pre_commit_overlay_staged",
                )
            if staged_hash != staged_rec["record_hash"]:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: verified_staged_record_hash does not match events[{staged_seq}].record_hash",
                )
            if is_v3:
                s_dec = staged_p.get("review_decision")
                s_diff = staged_p.get("staged_diff_sha256")
                s_files = staged_p.get("staged_modified_files_count")
                s_bytes = staged_p.get("staged_modified_bytes")
                if s_dec == "HUMAN_REJECTED":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: WORKSPACE_COMMIT_ATTESTED prohibited after HUMAN_REJECTED review_decision",
                    )
                if att_staged_diff != s_diff:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: staged_diff_sha256 mismatch with referenced pre_commit_overlay_staged",
                    )
                if att_verified_dec != s_dec:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: verified_review_decision ({att_verified_dec!r}) != staged review_decision ({s_dec!r})",
                    )
                if s_dec == "AUTO_COMMIT" and active_commit_review_policy is not None:
                    if not active_commit_review_policy["allow_auto_commit"]:
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}: AUTO_COMMIT prohibited by commit_review_policy.allow_auto_commit == false",
                        )
                    max_files = active_commit_review_policy["require_human_approval_above_files"]
                    if max_files is not None and s_files > max_files:
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}: AUTO_COMMIT staged_modified_files_count ({s_files}) > require_human_approval_above_files ({max_files})",
                        )
                    max_bytes = active_commit_review_policy["require_human_approval_above_bytes"]
                    if max_bytes is not None and s_bytes > max_bytes:
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}: AUTO_COMMIT staged_modified_bytes ({s_bytes}) > require_human_approval_above_bytes ({max_bytes})",
                        )
            if ws["unknown"] != 0:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: write_summary.unknown must equal 0 (got {ws['unknown']})",
                )
            if ws["compensated"] != ws["must_compensate"]:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: write_summary.compensated ({ws['compensated']}) != must_compensate ({ws['must_compensate']})",
                )
            if protected_violated:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: protected_paths_violated must be false for WORKSPACE_COMMIT_ATTESTED",
                )
            if unresolved_unknown_write_seqs:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{p_label}: Unresolved UNKNOWN write(s) at seq {unresolved_unknown_write_seqs} block WORKSPACE_COMMIT_ATTESTED",
                )
            pending_commit_attestation_seqs.add(idx)

        elif ev_type == "WORKSPACE_OVERLAY_DISPOSITION_RECORDED":
            _require_v2_payload_keys(
                payload,
                p_label,
                {
                    "record_kind",
                    "scope_id",
                    "disposition",
                    "staged_obs_seq",
                    "commit_attestation_seq",
                    "lowerdir_pre_tree_sha256",
                    "lowerdir_post_tree_sha256",
                    "upperdir_diff_sha256",
                    "upperdir_modified_files_count",
                    "upperdir_whiteouts_count",
                    "lowerdir_zero_bytes_modified",
                },
            )
            _require_const(
                payload["record_kind"], "workspace_overlay_disposition", f"{p_label}.record_kind"
            )
            scope_id = _require_non_empty_str(payload["scope_id"], f"{p_label}.scope_id")
            disposition = _require_enum(
                payload["disposition"], WORKSPACE_DISPOSITIONS, f"{p_label}.disposition"
            )
            staged_obs_seq = _require_nullable_safe_int(
                payload["staged_obs_seq"], f"{p_label}.staged_obs_seq", minimum=0
            )
            commit_att_seq = _require_nullable_safe_int(
                payload["commit_attestation_seq"], f"{p_label}.commit_attestation_seq", minimum=0
            )
            pre_tree = _require_hex64(
                payload["lowerdir_pre_tree_sha256"], f"{p_label}.lowerdir_pre_tree_sha256"
            )
            post_tree = _require_hex64(
                payload["lowerdir_post_tree_sha256"], f"{p_label}.lowerdir_post_tree_sha256"
            )
            upper_diff = _require_hex64(
                payload["upperdir_diff_sha256"], f"{p_label}.upperdir_diff_sha256"
            )
            _require_safe_int(
                payload["upperdir_modified_files_count"],
                f"{p_label}.upperdir_modified_files_count",
                minimum=0,
            )
            _require_safe_int(
                payload["upperdir_whiteouts_count"],
                f"{p_label}.upperdir_whiteouts_count",
                minimum=0,
            )
            zero_bytes_mod = _require_bool(
                payload["lowerdir_zero_bytes_modified"], f"{p_label}.lowerdir_zero_bytes_modified"
            )

            # Cross-record invariants (ACDCR-SPEC-12 SPEC-C2-006)
            if disposition == "ATOMIC_DISCARD":
                if commit_att_seq is not None:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: ATOMIC_DISCARD requires commit_attestation_seq == null",
                    )
                if not zero_bytes_mod:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: ATOMIC_DISCARD requires lowerdir_zero_bytes_modified == true",
                    )
                if pre_tree != post_tree:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: ATOMIC_DISCARD requires lowerdir_pre_tree_sha256 == lowerdir_post_tree_sha256",
                    )
                if is_v3 and staged_obs_seq is not None:
                    if not (0 <= staged_obs_seq < idx):
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}.staged_obs_seq ({staged_obs_seq}) must satisfy 0 <= staged_obs_seq < {idx}",
                        )
                    s_rec = events[staged_obs_seq]
                    s_p = s_rec["payload"]
                    if (
                        s_rec["event_type"] != "OS_SUPERVISOR_OBSERVATION"
                        or s_p.get("observation_kind") != "pre_commit_overlay_staged"
                        or s_p.get("scope_id") != scope_id
                        or s_p.get("lowerdir_pre_tree_sha256") != pre_tree
                        or s_p.get("upperdir_diff_sha256") != upper_diff
                    ):
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}.staged_obs_seq ({staged_obs_seq}) does not match OS_SUPERVISOR_OBSERVATION(pre_commit_overlay_staged) bindings",
                        )
            else:  # VERIFIED_COMMIT
                if current_containment_state in ("HELD", "FROZEN", "SNAPSHOTTED", "TORN_DOWN"):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: VERIFIED_COMMIT prohibited in containment state {current_containment_state!r}",
                    )
                if unresolved_unknown_write_seqs:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: Unresolved UNKNOWN write(s) at seq {unresolved_unknown_write_seqs} block VERIFIED_COMMIT",
                    )
                if zero_bytes_mod != (pre_tree == post_tree):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: VERIFIED_COMMIT lowerdir_zero_bytes_modified must equal (pre_tree == post_tree)",
                    )
                if staged_obs_seq is None or commit_att_seq is None:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: VERIFIED_COMMIT requires non-null staged_obs_seq and commit_attestation_seq",
                    )
                if not (0 <= staged_obs_seq < commit_att_seq < idx):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: VERIFIED_COMMIT violates acyclic DAG 0 <= staged_obs_seq ({staged_obs_seq}) < commit_attestation_seq ({commit_att_seq}) < {idx}",
                    )
                att_rec = events[commit_att_seq]
                if att_rec["event_type"] != "WORKSPACE_COMMIT_ATTESTED":
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}.commit_attestation_seq ({commit_att_seq}) must reference WORKSPACE_COMMIT_ATTESTED",
                    )
                att_p = att_rec["payload"]
                if att_p["verified_staged_seq"] != staged_obs_seq:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: staged_obs_seq ({staged_obs_seq}) != commit attestation verified_staged_seq ({att_p['verified_staged_seq']})",
                    )
                if att_p["scope_id"] != scope_id:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: scope_id mismatch with WORKSPACE_COMMIT_ATTESTED",
                    )
                if (
                    att_p["lowerdir_pre_tree_sha256"] != pre_tree
                    or att_p["upperdir_diff_sha256"] != upper_diff
                ):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: lowerdir_pre_tree_sha256 or upperdir_diff_sha256 mismatch with WORKSPACE_COMMIT_ATTESTED",
                    )
                if att_p["expected_post_tree_sha256"] != post_tree:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{p_label}: lowerdir_post_tree_sha256 != WORKSPACE_COMMIT_ATTESTED.expected_post_tree_sha256",
                    )
                if is_v3:
                    s_p = events[staged_obs_seq]["payload"]
                    if s_p.get("review_decision") == "HUMAN_REJECTED":
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}: VERIFIED_COMMIT prohibited after HUMAN_REJECTED review_decision",
                        )
                    if att_p.get("staged_diff_sha256") != s_p.get("staged_diff_sha256"):
                        raise VerificationError(
                            EXIT_SCHEMA_ERROR,
                            f"{p_label}: VERIFIED_COMMIT staged_diff_sha256 mismatch between staged observation and commit attestation",
                        )
                finalized_commit_attestation_seqs.add(commit_att_seq)

            latest_workspace_disposition = payload

        events.append(rec)

    # Crash-window consistency check (ACDCR-SPEC-12 SPEC-C2-006 item 4)
    dangling_commit_att = pending_commit_attestation_seqs - finalized_commit_attestation_seqs
    if dangling_commit_att:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"Dangling unfinalized WORKSPACE_COMMIT_ATTESTED record(s) at seq {sorted(dangling_commit_att)} without subsequent VERIFIED_COMMIT disposition",
        )

    anchor_exact_keys = {
        "spec_version",
        "bundle_id",
        "run_id",
        "head_seq",
        "head_record_hash",
        "event_log_sha256",
        "anchored_at_unix_ms",
        "anchor_trust_domain",
        "signer_key_id",
        "signature",
    }
    if is_v2:
        anchor_exact_keys.add("session_id")
    anchor = _require_object(anchor_raw, "chain_head", anchor_exact_keys)
    _require_spec_version(anchor, "chain_head", spec_version)
    _require_non_empty_str(anchor["bundle_id"], "chain_head.bundle_id")
    if is_v2:
        _require_non_empty_str(anchor["session_id"], "chain_head.session_id")
    _require_non_empty_str(anchor["run_id"], "chain_head.run_id")
    _require_safe_int(anchor["head_seq"], "chain_head.head_seq", minimum=0)
    _require_hex64(anchor["head_record_hash"], "chain_head.head_record_hash")
    _require_hex64(anchor["event_log_sha256"], "chain_head.event_log_sha256")
    _require_safe_int(anchor["anchored_at_unix_ms"], "chain_head.anchored_at_unix_ms", minimum=0)
    _require_trust_domain(anchor["anchor_trust_domain"], "chain_head.anchor_trust_domain")
    _require_non_empty_str(anchor["signer_key_id"], "chain_head.signer_key_id")
    _require_hex128(anchor["signature"], "chain_head.signature")

    attestation: dict[str, Any] | None = None
    if attestation_raw is not None:
        attestation = _validate_recovery_attestation(attestation_raw, spec_version)

    return (
        trust_store,
        manifest,
        events,
        anchor,
        attestation,
        saw_recovered_transition,
        latest_workspace_disposition,
    )


# ---------------------------------------------------------------------------
# Phase D — Sequence, Run-ID & Hash-Chain Verification (Exit 12)
# ---------------------------------------------------------------------------

def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute domain-separated SHA-256 record_hash per SPEC-CHAIN-004."""
    unsigned_record = {
        k: v for k, v in record.items() if k not in ("record_hash", "signature")
    }
    jcs_bytes = jcs_serialize(unsigned_record)
    return hashlib.sha256(RECORD_HASH_PREFIX + jcs_bytes).hexdigest()


def validate_phase_d(manifest: dict[str, Any], events: list[dict[str, Any]]) -> None:
    """Execute Phase D — Sequence, Identity & Hash-Chain Verification (Exit 12)."""
    if len(events) < 1:
        raise VerificationError(
            EXIT_SEQUENCE_OR_CHAIN_ERROR,
            "events.jcs.ndjson must contain at least one EvidenceRecord",
        )

    is_v2 = manifest["spec_version"] in (SPEC_VERSION_V2, SPEC_VERSION_V3)
    expected_run_id = manifest["run_id"]
    expected_session_id = manifest.get("session_id")
    expected_slot_id = manifest.get("slot_id")
    expected_agent_id = manifest["agent_id"]
    reached_recovered = False

    for idx, rec in enumerate(events):
        if rec["run_id"] != expected_run_id:
            raise VerificationError(
                EXIT_SEQUENCE_OR_CHAIN_ERROR,
                f"events[{idx}]: run_id {rec['run_id']!r} != manifest.run_id {expected_run_id!r}",
            )
        if is_v2:
            if rec["session_id"] != expected_session_id:
                raise VerificationError(
                    EXIT_SEQUENCE_OR_CHAIN_ERROR,
                    f"events[{idx}]: session_id {rec['session_id']!r} != manifest.session_id {expected_session_id!r}",
                )
            if rec["slot_id"] != expected_slot_id:
                raise VerificationError(
                    EXIT_SEQUENCE_OR_CHAIN_ERROR,
                    f"events[{idx}]: slot_id {rec['slot_id']!r} != manifest.slot_id {expected_slot_id!r}",
                )
            if not reached_recovered and rec["agent_id"] != expected_agent_id:
                raise VerificationError(
                    EXIT_SEQUENCE_OR_CHAIN_ERROR,
                    f"events[{idx}]: pre-RECOVERED agent_id {rec['agent_id']!r} != manifest.agent_id {expected_agent_id!r}",
                )
        if rec["seq"] != idx:
            raise VerificationError(
                EXIT_SEQUENCE_OR_CHAIN_ERROR,
                f"events[{idx}]: Expected seq {idx}, got {rec['seq']}",
            )
        expected_prev = GENESIS_PREV_HASH if idx == 0 else events[idx - 1]["record_hash"]
        if rec["prev_hash"] != expected_prev:
            raise VerificationError(
                EXIT_SEQUENCE_OR_CHAIN_ERROR,
                f"events[{idx}]: Broken prev_hash linkage at seq {idx}",
            )
        computed_hash = compute_record_hash(rec)
        if rec["record_hash"] != computed_hash:
            raise VerificationError(
                EXIT_SEQUENCE_OR_CHAIN_ERROR,
                f"events[{idx}]: Computed record_hash mismatch at seq {idx}",
            )
        if (
            rec["event_type"] == "CONTAINMENT_STATE_TRANSITION"
            and rec["payload"].get("to_state") == "RECOVERED"
        ):
            reached_recovered = True


# ---------------------------------------------------------------------------
# Phase E — Trust-Domain Authorization & Ed25519 Signature Verification (Exit 13)
# ---------------------------------------------------------------------------

def validate_phase_e(
    trust_store: dict[str, Any],
    events: list[dict[str, Any]],
    anchor: dict[str, Any],
    attestation: dict[str, Any] | None,
) -> None:
    """Execute Phase E — Trust-Domain Authorization & Ed25519 Signatures (Exit 13)."""
    key_map: dict[str, ValidatedPublicKey] = {}
    for k_obj in trust_store["keys"]:
        validated_key = validate_ed25519_public_key(
            key_id=k_obj["key_id"],
            trust_domain=k_obj["trust_domain"],
            off_host_sealed=k_obj["off_host_sealed"],
            public_key_hex=k_obj["public_key_hex"],
        )
        key_map[validated_key.key_id] = validated_key

    for idx, rec in enumerate(events):
        ev_type = rec["event_type"]
        rec_domain = rec["trust_domain"]
        required_domain = EVENT_TYPE_TO_DOMAIN[ev_type]
        if rec_domain != required_domain:
            raise VerificationError(
                EXIT_SIGNATURE_OR_DOMAIN_ERROR,
                f"events[{idx}]: event_type {ev_type!r} requires trust_domain {required_domain!r}, got {rec_domain!r}",
            )

        signer_id = rec["signer_key_id"]
        if signer_id not in key_map:
            raise VerificationError(
                EXIT_SIGNATURE_OR_DOMAIN_ERROR,
                f"events[{idx}]: Unknown signer_key_id {signer_id!r}",
            )
        key = key_map[signer_id]
        if key.trust_domain != rec_domain:
            raise VerificationError(
                EXIT_SIGNATURE_OR_DOMAIN_ERROR,
                f"events[{idx}]: Key {signer_id!r} belongs to {key.trust_domain!r}, not {rec_domain!r}",
            )

        event_sig_msg = (
            EVENT_SIG_PREFIX
            + rec_domain.encode("utf-8")
            + b"\x00"
            + rec["record_hash"].encode("ascii")
        )
        verify_ed25519_strict(key, rec["signature"], event_sig_msg, f"events[{idx}]")

    anchor_domain = anchor["anchor_trust_domain"]
    if anchor_domain not in ANCHOR_AUTHORIZED_DOMAINS:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"chain_head: Unauthorized anchor_trust_domain {anchor_domain!r}",
        )
    anchor_signer_id = anchor["signer_key_id"]
    if anchor_signer_id not in key_map:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"chain_head: Unknown signer_key_id {anchor_signer_id!r}",
        )
    anchor_key = key_map[anchor_signer_id]
    if anchor_key.trust_domain != anchor_domain:
        raise VerificationError(
            EXIT_SIGNATURE_OR_DOMAIN_ERROR,
            f"chain_head: Key {anchor_signer_id!r} belongs to {anchor_key.trust_domain!r}, not {anchor_domain!r}",
        )

    unsigned_anchor = {k: v for k, v in anchor.items() if k != "signature"}
    anchor_sig_msg = (
        ANCHOR_SIG_PREFIX
        + anchor_domain.encode("utf-8")
        + b"\x00"
        + jcs_serialize(unsigned_anchor)
    )
    verify_ed25519_strict(anchor_key, anchor["signature"], anchor_sig_msg, "chain_head")

    if attestation is not None:
        att_signer_id = attestation["signer_key_id"]
        if att_signer_id not in key_map:
            raise VerificationError(
                EXIT_SIGNATURE_OR_DOMAIN_ERROR,
                f"recovery_attestation: Unknown signer_key_id {att_signer_id!r}",
            )
        att_key = key_map[att_signer_id]
        if att_key.trust_domain != "recovery_verifier" or not att_key.off_host_sealed:
            raise VerificationError(
                EXIT_SIGNATURE_OR_DOMAIN_ERROR,
                f"recovery_attestation: Key {att_signer_id!r} is not an off-host-sealed recovery_verifier key",
            )
        unsigned_att = {k: v for k, v in attestation.items() if k != "signature"}
        att_sig_msg = RECOVERY_SIG_PREFIX + jcs_serialize(unsigned_att)
        verify_ed25519_strict(att_key, attestation["signature"], att_sig_msg, "recovery_attestation")


# ---------------------------------------------------------------------------
# Phase F — External Anchor & Recovery Chain-Head Binding (Exit 14)
# ---------------------------------------------------------------------------

def validate_phase_f(
    manifest: dict[str, Any],
    events: list[dict[str, Any]],
    raw_events_bytes: bytes,
    anchor: dict[str, Any],
    attestation: dict[str, Any] | None,
    saw_recovered_transition: bool,
    latest_workspace_disposition: dict[str, Any] | None = None,
    verified_blobs: dict[str, tuple[int, str]] | None = None,
) -> None:
    """Execute Phase F — External Anchor, Recovery & Offline Blob Binding (Exit 14)."""
    is_v2 = manifest["spec_version"] in (SPEC_VERSION_V2, SPEC_VERSION_V3)
    blobs_map = verified_blobs if verified_blobs is not None else {}

    if anchor["bundle_id"] != manifest["bundle_id"]:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            f"chain_head.bundle_id ({anchor['bundle_id']!r}) != manifest.bundle_id ({manifest['bundle_id']!r})",
        )
    if is_v2 and anchor["session_id"] != manifest["session_id"]:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            f"chain_head.session_id ({anchor['session_id']!r}) != manifest.session_id ({manifest['session_id']!r})",
        )
    if anchor["run_id"] != manifest["run_id"]:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            f"chain_head.run_id ({anchor['run_id']!r}) != manifest.run_id ({manifest['run_id']!r})",
        )

    last_event = events[-1]
    if anchor["head_seq"] != last_event["seq"]:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            f"chain_head.head_seq ({anchor['head_seq']}) != last_event.seq ({last_event['seq']})",
        )
    if anchor["head_record_hash"] != last_event["record_hash"]:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            "chain_head.head_record_hash does not match last_event.record_hash",
        )

    computed_log_sha256 = hashlib.sha256(raw_events_bytes).hexdigest()
    if anchor["event_log_sha256"] != computed_log_sha256:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            "chain_head.event_log_sha256 does not match SHA-256 of raw events.jcs.ndjson",
        )

    if saw_recovered_transition and attestation is None:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            "Containment transitioned to RECOVERED without an external recovery_attestation.jcs.json",
        )

    if attestation is not None:
        if attestation["bundle_id"] != anchor["bundle_id"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.bundle_id does not match anchor.bundle_id",
            )
        if is_v2 and attestation["session_id"] != anchor["session_id"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.session_id does not match anchor.session_id",
            )
        if attestation["run_id"] != anchor["run_id"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.run_id does not match anchor.run_id",
            )
        if is_v2 and attestation["slot_id"] != manifest["slot_id"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.slot_id does not match manifest.slot_id",
            )
        if attestation["verified_head_seq"] != anchor["head_seq"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.verified_head_seq does not match anchor.head_seq",
            )
        if attestation["verified_head_record_hash"] != anchor["head_record_hash"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.verified_head_record_hash does not match anchor.head_record_hash",
            )
        if not (attestation["baseline_created_seq"] < anchor["head_seq"]):
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                f"recovery_attestation.baseline_created_seq ({attestation['baseline_created_seq']}) must be < anchor.head_seq ({anchor['head_seq']})",
            )
        if is_v2 and latest_workspace_disposition is not None:
            expected_disp_hash = latest_workspace_disposition["lowerdir_post_tree_sha256"]
            if attestation["workspace_disposition_sha256"] != expected_disp_hash:
                raise VerificationError(
                    EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                    "recovery_attestation.workspace_disposition_sha256 does not match latest workspace disposition lowerdir_post_tree_sha256",
                )

    # SPEC-V2-ENV-004 Phase F: verify every present blob matches its <hex64>.bin digest
    for expected_sha256, (_actual_size, computed_sha256) in blobs_map.items():
        if computed_sha256 != expected_sha256:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                f"Blob blobs/sha256/{expected_sha256}.bin SHA-256 mismatch (computed {computed_sha256})",
            )

    # SPEC-V2-ENV-004 Phase F: verify every EvidenceRecord.payload.blobs_present reference
    if is_v2:
        for idx, rec in enumerate(events):
            blobs_present = rec["payload"].get("blobs_present")
            if not blobs_present:
                continue
            for bref in blobs_present:
                h = bref["sha256"]
                sz = bref["size_bytes"]
                if h not in blobs_map:
                    raise VerificationError(
                        EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                        f"events[{idx}]: Declared blob blobs/sha256/{h}.bin missing from bundle",
                    )
                actual_size, computed_sha256 = blobs_map[h]
                if actual_size != sz:
                    raise VerificationError(
                        EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                        f"events[{idx}]: Declared blob {h}.bin size_bytes ({sz}) != actual size ({actual_size})",
                    )
                if computed_sha256 != h:
                    raise VerificationError(
                        EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                        f"events[{idx}]: Declared blob {h}.bin SHA-256 mismatch",
                    )


# ---------------------------------------------------------------------------
# CLI Pipeline Orchestration & Bounded File Ingestion (ACDCR-SPEC-03 + RFC-0001)
# ---------------------------------------------------------------------------

class _CleanRoomArgumentParser(argparse.ArgumentParser):
    """ArgumentParser raising VerificationError(2) instead of uncontrolled exit."""

    def error(self, message: str) -> NoReturn:
        raise VerificationError(EXIT_CLI_USAGE_ERROR, f"CLI argument error: {message}")


def _read_file_bounded(
    path: str,
    max_bytes: int,
    exit_code_on_io_error: int,
    label: str,
) -> bytes:
    """Ingest at most `max_bytes + 1` bytes from a verified regular non-symlink file (`SPEC-CLI-006`, `SPEC-JCS-017(2)`).

    Raises `exit_code_on_io_error` (2 or 14) in Phase A if missing, unreadable, a symlink,
    or a non-regular file (directory, FIFO, socket, character/block device);
    any oversized payload (`len == max_bytes + 1`) is rejected in Phase B (`Exit 10`).
    """
    import io
    import stat

    try:
        st = os.lstat(path)
    except OSError as exc:
        raise VerificationError(
            exit_code_on_io_error,
            f"{label} not found or unreadable: {path} ({exc})",
        ) from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VerificationError(
            exit_code_on_io_error,
            f"{label} must be a regular non-symlink file: {path}",
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
        try:
            fd_st = os.fstat(fd)
            if not stat.S_ISREG(fd_st.st_mode):
                raise VerificationError(
                    exit_code_on_io_error,
                    f"{label} descriptor is not a regular file: {path}",
                )
            target = max_bytes + 1
            fio = io.FileIO(fd, "rb", closefd=False)
            data = fio.read(target)
            if len(data) < target:
                extra = fio.read(target - len(data))
                if extra:
                    buf = bytearray(data)
                    buf.extend(extra)
                    while len(buf) < target:
                        chunk = fio.read(target - len(buf))
                        if not chunk:
                            break
                        buf.extend(chunk)
                    data = bytes(buf)
            return data
        finally:
            os.close(fd)
    except OSError as exc:
        raise VerificationError(
            exit_code_on_io_error,
            f"Unable to read {label}: {exc}",
        ) from exc


def _discover_and_validate_blobs_phase_a(bundle_dir: str) -> list[tuple[str, str]]:
    """Validate `<bundle>/blobs/` tree and regular non-symlink blob descriptors in Phase A (`Exit 2`)."""
    import stat

    blobs_dir = os.path.join(bundle_dir, "blobs")
    try:
        blobs_st = os.lstat(blobs_dir)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"Unable to inspect blobs directory {blobs_dir}: {exc}",
        ) from exc

    if stat.S_ISLNK(blobs_st.st_mode) or not stat.S_ISDIR(blobs_st.st_mode):
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"<bundle>/blobs must be a real non-symlink directory: {blobs_dir}",
        )

    try:
        top_entries = sorted(os.listdir(blobs_dir))
    except OSError as exc:
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"Unable to list blobs directory {blobs_dir}: {exc}",
        ) from exc

    for name in top_entries:
        if name != "sha256":
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Unexpected entry {name!r} inside <bundle>/blobs (only 'sha256' permitted)",
            )

    if not top_entries:
        return []

    sha256_dir = os.path.join(blobs_dir, "sha256")
    try:
        sha256_st = os.lstat(sha256_dir)
    except OSError as exc:
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"Unable to inspect blobs/sha256 directory {sha256_dir}: {exc}",
        ) from exc

    if stat.S_ISLNK(sha256_st.st_mode) or not stat.S_ISDIR(sha256_st.st_mode):
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"<bundle>/blobs/sha256 must be a real non-symlink directory: {sha256_dir}",
        )

    try:
        blob_entries = sorted(os.listdir(sha256_dir))
    except OSError as exc:
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"Unable to list blobs/sha256 directory {sha256_dir}: {exc}",
        ) from exc

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    validated: list[tuple[str, str]] = []
    for entry_name in blob_entries:
        if not BLOB_FILENAME_RE.match(entry_name):
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Invalid blob filename {entry_name!r} in <bundle>/blobs/sha256/ (expected <hex64>.bin)",
            )
        blob_path = os.path.join(sha256_dir, entry_name)
        try:
            st = os.lstat(blob_path)
        except OSError as exc:
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Unable to stat blob {blob_path}: {exc}",
            ) from exc

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Blob must be a regular non-symlink file: {blob_path}",
            )

        try:
            fd = os.open(blob_path, open_flags)
            try:
                fd_st = os.fstat(fd)
                if not stat.S_ISREG(fd_st.st_mode):
                    raise VerificationError(
                        EXIT_CLI_USAGE_ERROR,
                        f"Blob descriptor is not a regular file: {blob_path}",
                    )
            finally:
                os.close(fd)
        except OSError as exc:
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Unable to open blob {blob_path}: {exc}",
            ) from exc

        validated.append((entry_name[:-4], blob_path))

    return validated


def _stream_hash_blobs_phase_b(
    validated_blobs: list[tuple[str, str]],
) -> dict[str, tuple[int, str]]:
    """Stream-read blobs in 64 KiB chunks enforcing 64 MiB/blob & 256 MiB/bundle caps (`Exit 10`)."""
    import stat

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    results: dict[str, tuple[int, str]] = {}
    total_blob_bytes = 0

    for expected_sha256, blob_path in validated_blobs:
        try:
            fd = os.open(blob_path, open_flags)
        except OSError as exc:
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Unable to open blob {blob_path} in Phase B: {exc}",
            ) from exc
        try:
            fd_st = os.fstat(fd)
            if not stat.S_ISREG(fd_st.st_mode):
                raise VerificationError(
                    EXIT_CLI_USAGE_ERROR,
                    f"Blob descriptor is not a regular file: {blob_path}",
                )
            hasher = hashlib.sha256()
            blob_size = 0
            while True:
                remaining_blob = (MAX_BLOB_BYTES + 1) - blob_size
                remaining_total = (MAX_BUNDLE_BLOBS_TOTAL_BYTES + 1) - total_blob_bytes
                to_read = min(BLOB_READ_CHUNK_BYTES, remaining_blob, remaining_total)
                if to_read <= 0:
                    break
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                n = len(chunk)
                blob_size += n
                total_blob_bytes += n
                if blob_size > MAX_BLOB_BYTES:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Blob {expected_sha256}.bin exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})",
                    )
                if total_blob_bytes > MAX_BUNDLE_BLOBS_TOTAL_BYTES:
                    raise VerificationError(
                        EXIT_JCS_ERROR,
                        f"Aggregate bundle blobs exceed MAX_BUNDLE_BLOBS_TOTAL_BYTES ({MAX_BUNDLE_BLOBS_TOTAL_BYTES})",
                    )
                hasher.update(chunk)
            results[expected_sha256] = (blob_size, hasher.hexdigest())
        except OSError as exc:
            raise VerificationError(
                EXIT_CLI_USAGE_ERROR,
                f"Unable to read blob {blob_path}: {exc}",
            ) from exc
        finally:
            os.close(fd)

    return results


def verify_cli_pipeline(argv: list[str]) -> tuple[int, dict[str, Any]]:
    """Run Phases A through F strictly in normative order and return (exit_code, result_dict)."""
    import stat

    parser = _CleanRoomArgumentParser(
        prog="acdcr-verify",
        description="ACDCR v0.1-draft+a2, v0.2-draft & v0.3-draft offline evidence bundle verifier",
        allow_abbrev=False,
    )
    parser.add_argument("--bundle", required=True, help="Path to evidence bundle directory")
    parser.add_argument("--trust-store", required=True, dest="trust_store", help="Path to trust_store.jcs.json")
    parser.add_argument("--anchor", required=False, default=None, help="Path to external chain_head.jcs.json")
    parser.add_argument("--attestation", required=False, default=None, help="Path to recovery_attestation.jcs.json")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit Restricted-JCS summary to stdout")

    args = parser.parse_args(argv)

    # -----------------------------------------------------------------------
    # Phase A — CLI Arguments, Symlink Rejection & Regular-File Validation (Exit 2 / Exit 14)
    # Bounded `LIMIT + 1` reads prevent unbounded RAM allocation on multi-GB files
    # while checking existence/openability and SPEC-CLI-006 / SPEC-V2-ENV-004 prior to Phase B.
    # -----------------------------------------------------------------------
    bundle_dir = args.bundle
    try:
        bundle_st = os.lstat(bundle_dir)
    except OSError as exc:
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"Bundle directory does not exist: {bundle_dir} ({exc})",
        ) from exc
    if stat.S_ISLNK(bundle_st.st_mode) or not stat.S_ISDIR(bundle_st.st_mode):
        raise VerificationError(
            EXIT_CLI_USAGE_ERROR,
            f"Bundle path must be a real non-symlink directory: {bundle_dir}",
        )

    manifest_path = os.path.join(bundle_dir, "manifest.jcs.json")
    events_path = os.path.join(bundle_dir, "events.jcs.ndjson")

    raw_manifest = _read_file_bounded(
        manifest_path,
        MAX_ENCODED_DOC_BYTES,
        EXIT_CLI_USAGE_ERROR,
        "manifest.jcs.json",
    )
    raw_events = _read_file_bounded(
        events_path,
        MAX_ENCODED_NDJSON_BYTES,
        EXIT_CLI_USAGE_ERROR,
        "events.jcs.ndjson",
    )
    raw_trust_store = _read_file_bounded(
        args.trust_store,
        MAX_ENCODED_DOC_BYTES,
        EXIT_CLI_USAGE_ERROR,
        "trust_store.jcs.json",
    )

    raw_attestation: bytes | None = None
    if args.attestation is not None:
        raw_attestation = _read_file_bounded(
            args.attestation,
            MAX_ENCODED_DOC_BYTES,
            EXIT_CLI_USAGE_ERROR,
            "recovery_attestation.jcs.json",
        )
    else:
        default_att_path = os.path.join(bundle_dir, "recovery_attestation.jcs.json")
        if os.path.lexists(default_att_path):
            raw_attestation = _read_file_bounded(
                default_att_path,
                MAX_ENCODED_DOC_BYTES,
                EXIT_CLI_USAGE_ERROR,
                "recovery_attestation.jcs.json",
            )

    validated_blob_paths = _discover_and_validate_blobs_phase_a(bundle_dir)

    anchor_path = args.anchor if args.anchor is not None else os.path.join(bundle_dir, "chain_head.jcs.json")
    raw_anchor = _read_file_bounded(
        anchor_path,
        MAX_ENCODED_DOC_BYTES,
        EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
        "chain_head.jcs.json",
    )

    # -----------------------------------------------------------------------
    # Phase B — Restricted-JCS Parse, Resource Bounds & Wire-Canonicality (Exit 10)
    # Order: trust_store, manifest, events (stream + line-by-line), chain_head,
    # recovery_attestation, plus O(1)-memory streaming size/hash over blobs/sha256/*.bin
    # -----------------------------------------------------------------------
    trust_store_parsed = parse_and_verify_wire_jcs_bytes(raw_trust_store, "trust_store.jcs.json")
    manifest_parsed = parse_and_verify_wire_jcs_bytes(raw_manifest, "manifest.jcs.json")
    events_parsed = parse_and_verify_wire_ndjson_bytes(raw_events, "events.jcs.ndjson")
    anchor_parsed = parse_and_verify_wire_jcs_bytes(raw_anchor, "chain_head.jcs.json")
    attestation_parsed: Any | None = None
    if raw_attestation is not None:
        attestation_parsed = parse_and_verify_wire_jcs_bytes(
            raw_attestation,
            "recovery_attestation.jcs.json",
        )
    verified_blobs = _stream_hash_blobs_phase_b(validated_blob_paths)

    # -----------------------------------------------------------------------
    # Phase C — Schema, Type & Security Invariant Validation (Exit 11)
    # -----------------------------------------------------------------------
    (
        trust_store,
        manifest,
        events,
        anchor,
        attestation,
        saw_recovered,
        latest_workspace_disposition,
    ) = validate_phase_c(
        trust_store_parsed,
        manifest_parsed,
        events_parsed,
        anchor_parsed,
        attestation_parsed,
    )

    # -----------------------------------------------------------------------
    # Phase D — Sequence, Identity & Hash-Chain Verification (Exit 12)
    # -----------------------------------------------------------------------
    validate_phase_d(manifest, events)

    # -----------------------------------------------------------------------
    # Phase E — Trust-Domain Authorization & Ed25519 Signature Verification (Exit 13)
    # -----------------------------------------------------------------------
    validate_phase_e(trust_store, events, anchor, attestation)

    # -----------------------------------------------------------------------
    # Phase F — External Anchor, Recovery & Offline Blob Binding (Exit 14)
    # Note: raw_events came from _read_file_bounded(MAX_ENCODED_NDJSON_BYTES + 1) and passed
    # Phase B (<= MAX_ENCODED_NDJSON_BYTES), so it equals the complete file byte-for-byte.
    # -----------------------------------------------------------------------
    validate_phase_f(
        manifest,
        events,
        raw_events,
        anchor,
        attestation,
        saw_recovered,
        latest_workspace_disposition=latest_workspace_disposition,
        verified_blobs=verified_blobs,
    )

    summary: dict[str, Any] = {
        "bundle_id": manifest["bundle_id"],
        "exit_code": EXIT_VALID,
        "head_record_hash": events[-1]["record_hash"],
        "head_seq": events[-1]["seq"],
        "recovery_verified": attestation is not None,
        "run_id": manifest["run_id"],
        "status": "VALID",
    }
    return EXIT_VALID, summary


def _emit_jcs_stdout(payload: dict[str, Any]) -> None:
    """Write a single Restricted-JCS line terminated by LF (0x0A) to stdout (SPEC-CLI-005)."""
    sys.stdout.buffer.write(jcs_serialize(payload) + b"\n")
    sys.stdout.buffer.flush()


def main(argv: list[str] | None = None) -> int:
    effective_argv = sys.argv[1:] if argv is None else argv
    json_requested = "--json" in effective_argv

    try:
        exit_code, result = verify_cli_pipeline(effective_argv)
    except VerificationError as err:
        if json_requested:
            error_obj: dict[str, Any] = {
                "error_code": err.error_code,
                "exit_code": err.exit_code,
                "reason": err.reason,
                "status": "INVALID",
            }
            _emit_jcs_stdout(error_obj)
        else:
            sys.stderr.write(f"[{err.error_code}] (exit {err.exit_code}): {err.reason}\n")
            sys.stderr.flush()
        return err.exit_code

    if json_requested:
        _emit_jcs_stdout(result)
    else:
        sys.stdout.write(
            f"[VALID] bundle_id={result['bundle_id']} run_id={result['run_id']} "
            f"head_seq={result['head_seq']} recovery_verified={result['recovery_verified']}\n"
        )
        sys.stdout.flush()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
