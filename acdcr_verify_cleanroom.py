#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent clean-room offline verifier (`acdcr-verify`) for ACDCR v0.1-draft+a1.

Implemented strictly from the normative specifications:
  - ACDCR-SPEC-00: Architecture, Dual-Plane Threat Model & V1/V2 Roadmap
  - ACDCR-SPEC-01 (v0.1-draft+a1 / RFC-0001): Restricted-JCS Profile & Resource Bounds
  - ACDCR-SPEC-02: Evidence Hash Chain, Trust Domains & External Chain-Head Anchor
  - ACDCR-SPEC-03 (v0.1-draft+a1 / RFC-0001): `acdcr-verify` Offline Verification CLI
  - acdcr-evidence-bundle.schema.json (v0.1-draft)

Operates completely offline using only local filesystem inputs, bounded `LIMIT + 1`
file reads, and iterative non-recursive heap-stack JCS parsing and serialization.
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

SPEC_VERSION = "acdcr-spec/v0.1-draft"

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

EVENT_TYPE_TO_DOMAIN: dict[str, str] = {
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

EVENT_TYPES: frozenset[str] = frozenset(EVENT_TYPE_TO_DOMAIN.keys())

CONTAINMENT_RANKS: dict[str, int] = {
    "INIT": 0,
    "RUNNING": 1,
    "HELD": 2,
    "FROZEN": 3,
    "SNAPSHOTTED": 4,
    "TORN_DOWN": 5,
    "RECOVERED": 6,
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
SAFE_INT_TOKEN_RE = re.compile(r"^(?:0|-?[1-9][0-9]*)$")
SAFE_STR_CHUNK_RE = re.compile(r'[^\x00-\x1f"\\]+')
NEEDS_ESCAPE_OR_SURROGATE_RE = re.compile(r'[\x00-\x1f"\\\ud800-\udfff]')
NUMBER_STOP_CHARS = frozenset({" ", "\t", "\n", "\r", ",", "]", "}"})

GENESIS_PREV_HASH = "0" * 64

RECORD_HASH_PREFIX = b"ACDCR-RECORD-V1\x00"        # 16 bytes
EVENT_SIG_PREFIX = b"ACDCR-EVENT-SIG-V1\x00"       # 19 bytes
ANCHOR_SIG_PREFIX = b"ACDCR-ANCHOR-SIG-V1\x00"     # 20 bytes
RECOVERY_SIG_PREFIX = b"ACDCR-RECOVERY-SIG-V1\x00" # 22 bytes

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


def _require_spec_version(obj: dict[str, Any], label: str) -> None:
    if obj.get("spec_version") != SPEC_VERSION:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{label}: spec_version must equal {SPEC_VERSION!r}",
        )


def _require_non_empty_str(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or len(val) < 1:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be a non-empty string",
        )
    return val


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


def _require_hex64(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or not HEX64_RE.match(val):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be a 64-character lowercase hex string",
        )
    return val


def _require_hex128(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or not HEX128_RE.match(val):
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Must be a 128-character lowercase hex string",
        )
    return val


def _require_trust_domain(val: Any, field_label: str) -> str:
    if not isinstance(val, str) or val not in TRUST_DOMAINS:
        raise VerificationError(
            EXIT_SCHEMA_ERROR,
            f"{field_label}: Unrecognized trust_domain {val!r}",
        )
    return val


def validate_phase_c(
    trust_store_raw: Any,
    manifest_raw: Any,
    events_raw: list[Any],
    anchor_raw: Any,
    attestation_raw: Any | None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any], dict[str, Any] | None, bool]:
    """Execute Phase C — Schema, Type & Security Invariant Validation (Exit 11)."""
    trust_store = _require_object(trust_store_raw, "trust_store", {"spec_version", "keys"})
    _require_spec_version(trust_store, "trust_store")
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

    manifest = _require_object(
        manifest_raw,
        "manifest",
        {"spec_version", "bundle_id", "run_id", "agent_id", "created_at_unix_ms"},
    )
    _require_spec_version(manifest, "manifest")
    _require_non_empty_str(manifest["bundle_id"], "manifest.bundle_id")
    _require_non_empty_str(manifest["run_id"], "manifest.run_id")
    _require_non_empty_str(manifest["agent_id"], "manifest.agent_id")
    _require_safe_int(manifest["created_at_unix_ms"], "manifest.created_at_unix_ms", minimum=0)

    events: list[dict[str, Any]] = []
    current_containment_state: str | None = None
    saw_recovery_att_in_torn_down = False
    saw_recovered_transition = False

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

    for idx, rec_raw in enumerate(events_raw):
        r_label = f"events[{idx}]"
        rec = _require_object(rec_raw, r_label, record_exact_keys)
        _require_spec_version(rec, r_label)
        _require_non_empty_str(rec["run_id"], f"{r_label}.run_id")
        rec_seq = _require_safe_int(rec["seq"], f"{r_label}.seq")
        _require_safe_int(rec["timestamp_unix_ms"], f"{r_label}.timestamp_unix_ms", minimum=0)
        _require_trust_domain(rec["trust_domain"], f"{r_label}.trust_domain")

        ev_type = rec["event_type"]
        if not isinstance(ev_type, str) or ev_type not in EVENT_TYPES:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"{r_label}.event_type: Unrecognized event_type {ev_type!r}",
            )

        payload = _require_object(rec["payload"], f"{r_label}.payload")
        _require_hex64(rec["prev_hash"], f"{r_label}.prev_hash")
        _require_hex64(rec["record_hash"], f"{r_label}.record_hash")
        _require_non_empty_str(rec["signer_key_id"], f"{r_label}.signer_key_id")
        _require_hex128(rec["signature"], f"{r_label}.signature")

        if ev_type == "DETECTION_VERDICT":
            for req_k in (
                "source_channel",
                "verdict",
                "engine_version",
                "ruleset_hash",
                "evaluated_through_seq",
            ):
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

        elif ev_type == "CONTAINMENT_STATE_TRANSITION":
            if "from_state" not in payload or "to_state" not in payload:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{r_label}.payload: Missing 'from_state' or 'to_state'",
                )
            from_st = payload["from_state"]
            to_st = payload["to_state"]
            if not isinstance(from_st, str) or from_st not in CONTAINMENT_RANKS:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{r_label}.payload.from_state: Invalid containment state {from_st!r}",
                )
            if not isinstance(to_st, str) or to_st not in CONTAINMENT_RANKS:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{r_label}.payload.to_state: Invalid containment state {to_st!r}",
                )
            if CONTAINMENT_RANKS[to_st] <= CONTAINMENT_RANKS[from_st]:
                raise VerificationError(
                    EXIT_SCHEMA_ERROR,
                    f"{r_label}.payload: Non-monotonic containment transition {from_st} -> {to_st}",
                )
            if current_containment_state is None:
                if from_st not in ("INIT", "RUNNING"):
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{r_label}.payload: Initial containment transition must start from INIT or RUNNING (got {from_st!r})",
                    )
            else:
                if from_st != current_containment_state:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{r_label}.payload: Discontinuous transition from_state {from_st!r} != current state {current_containment_state!r}",
                    )

            if to_st == "RECOVERED":
                if current_containment_state != "TORN_DOWN" or not saw_recovery_att_in_torn_down:
                    raise VerificationError(
                        EXIT_SCHEMA_ERROR,
                        f"{r_label}.payload: Transition to RECOVERED requires preceding RECOVERY_ATTESTATION while in TORN_DOWN",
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

        events.append(rec)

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
    anchor = _require_object(anchor_raw, "chain_head", anchor_exact_keys)
    _require_spec_version(anchor, "chain_head")
    _require_non_empty_str(anchor["bundle_id"], "chain_head.bundle_id")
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
        att = _require_object(attestation_raw, "recovery_attestation", att_exact_keys)
        _require_spec_version(att, "recovery_attestation")
        _require_non_empty_str(att["bundle_id"], "recovery_attestation.bundle_id")
        att_run_id = _require_non_empty_str(att["run_id"], "recovery_attestation.run_id")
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

        ws = _require_object(
            att["write_summary"],
            "recovery_attestation.write_summary",
            {"must_compensate", "compensated", "safe_to_keep", "unknown"},
        )
        must_comp = _require_safe_int(
            ws["must_compensate"],
            "recovery_attestation.write_summary.must_compensate",
            minimum=0,
        )
        comp = _require_safe_int(
            ws["compensated"],
            "recovery_attestation.write_summary.compensated",
            minimum=0,
        )
        _require_safe_int(
            ws["safe_to_keep"],
            "recovery_attestation.write_summary.safe_to_keep",
            minimum=0,
        )
        unk = _require_safe_int(
            ws["unknown"],
            "recovery_attestation.write_summary.unknown",
            minimum=0,
        )

        if unk != 0:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"recovery_attestation: write_summary.unknown must equal 0 (got {unk})",
            )
        if comp != must_comp:
            raise VerificationError(
                EXIT_SCHEMA_ERROR,
                f"recovery_attestation: write_summary.compensated ({comp}) != must_compensate ({must_comp})",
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
        attestation = att

    return trust_store, manifest, events, anchor, attestation, saw_recovered_transition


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
    """Execute Phase D — Sequence, Run-ID & Hash-Chain Verification (Exit 12)."""
    if len(events) < 1:
        raise VerificationError(
            EXIT_SEQUENCE_OR_CHAIN_ERROR,
            "events.jcs.ndjson must contain at least one EvidenceRecord",
        )

    expected_run_id = manifest["run_id"]
    for idx, rec in enumerate(events):
        if rec["run_id"] != expected_run_id:
            raise VerificationError(
                EXIT_SEQUENCE_OR_CHAIN_ERROR,
                f"events[{idx}]: run_id {rec['run_id']!r} != manifest.run_id {expected_run_id!r}",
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
) -> None:
    """Execute Phase F — External Anchor & Recovery Chain-Head Binding (Exit 14)."""
    if anchor["bundle_id"] != manifest["bundle_id"]:
        raise VerificationError(
            EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
            f"chain_head.bundle_id ({anchor['bundle_id']!r}) != manifest.bundle_id ({manifest['bundle_id']!r})",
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
        if attestation["run_id"] != anchor["run_id"]:
            raise VerificationError(
                EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
                "recovery_attestation.run_id does not match anchor.run_id",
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


def verify_cli_pipeline(argv: list[str]) -> tuple[int, dict[str, Any]]:
    """Run Phases A through F strictly in normative order and return (exit_code, result_dict)."""
    import io
    import stat

    parser = _CleanRoomArgumentParser(
        prog="acdcr-verify",
        description="ACDCR v0.1-draft+a2 offline evidence bundle verifier",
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
    # while checking existence/openability and SPEC-CLI-006 on all inputs prior to Phase B.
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

    anchor_path = args.anchor if args.anchor is not None else os.path.join(bundle_dir, "chain_head.jcs.json")
    raw_anchor = _read_file_bounded(
        anchor_path,
        MAX_ENCODED_DOC_BYTES,
        EXIT_ANCHOR_OR_ATTESTATION_MISMATCH,
        "chain_head.jcs.json",
    )

    # -----------------------------------------------------------------------
    # Phase B — Restricted-JCS Parse, Resource Bounds & Wire-Canonicality (Exit 10)
    # Order: trust_store, manifest, events (stream + line-by-line), chain_head, recovery_attestation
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

    # -----------------------------------------------------------------------
    # Phase C — Schema, Type & Security Invariant Validation (Exit 11)
    # -----------------------------------------------------------------------
    trust_store, manifest, events, anchor, attestation, saw_recovered = validate_phase_c(
        trust_store_parsed,
        manifest_parsed,
        events_parsed,
        anchor_parsed,
        attestation_parsed,
    )

    # -----------------------------------------------------------------------
    # Phase D — Sequence, Run-ID & Hash-Chain Verification (Exit 12)
    # -----------------------------------------------------------------------
    validate_phase_d(manifest, events)

    # -----------------------------------------------------------------------
    # Phase E — Trust-Domain Authorization & Ed25519 Signature Verification (Exit 13)
    # -----------------------------------------------------------------------
    validate_phase_e(trust_store, events, anchor, attestation)

    # -----------------------------------------------------------------------
    # Phase F — External Anchor & Recovery Chain-Head Binding (Exit 14)
    # Note: raw_events came from _read_file_bounded(MAX_ENCODED_NDJSON_BYTES + 1) and passed
    # Phase B (<= MAX_ENCODED_NDJSON_BYTES), so it equals the complete file byte-for-byte.
    # -----------------------------------------------------------------------
    validate_phase_f(manifest, events, raw_events, anchor, attestation, saw_recovered)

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
