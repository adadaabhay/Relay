#!/usr/bin/env python3
"""Independent pure-stdlib verifier for SilentBridge proto/bridge.proto and spec/vectors/.

Validates:
  1. Every binary fixture hash matches spec/vectors/expected.json.
  2. Outer framing decoder (split headers at bytes 1..4, byte-at-a-time streaming,
     coalesced multi-frame buffer, truncated header/payload, empty payload,
     unknown frame type, oversized lengths rejected pre-allocation).
  3. Minimal independent proto3 wire decoder + Envelope semantic invariants
     (zero-byte file Offer/Finish, 64-bit 7,000,000,000-byte Offer, 31-byte bad digest).
  4. All 13 boundary file sizes (0 through 7,516,192,768 bytes) incl. exact chunk math
     and signed 32-bit wrap regression on 7,000,000,000 bytes.
  5. Version & capability negotiation rules (exact, major mismatch, older minor,
     future minor, missing required capability, invalid chunk/window limits).
  6. Offset, end-record size/chunk/digest conflict rules, and short/empty final windows.
  7. G0 probe framing & SplitMix64 fixture parity (signed/unsigned constants,
     64-byte, unaligned offset 3..20, and 1 MiB SHA-256 digests for all 3 seeds).
  8. Static proto3 syntax/uniqueness audit of proto/bridge.proto (and runs protoc if found).

Exits 0 only if every single check passes.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = Path(__file__).resolve().parent
EXPECTED_PATH = VECTORS_DIR / "expected.json"
PROTO_PATH = REPO_ROOT / "proto" / "bridge.proto"

FRAME_HEADER_BYTES = 5
FRAME_TYPE_ENVELOPE = 0x01
MAX_FRAME_BYTES = 4 * 1024 * 1024
DEFAULT_CHUNK_BYTES = 2 * 1024 * 1024
MAX_WINDOW_BYTES = 16 * 1024 * 1024
DIGEST_BYTES = 32
CAP_FILE_TRANSFER = 1
MASK64 = 0xFFFFFFFFFFFFFFFF

# Known Envelope oneof payload field tags -> name (mirrors plan.md#wire-contract)
ENVELOPE_PAYLOAD_TAGS = {
    10: "hello",
    11: "hello_ack",
    12: "ping",
    13: "pong",
    14: "error",
    15: "goodbye",
    16: "peer_sleeping",
    17: "revoke_notice",
    18: "desk_mode_state",
    20: "pair_request",
    21: "pair_challenge",
    22: "pair_confirm",
    23: "pair_result",
    30: "offer",
    31: "offer_reply",
    32: "chunk_data",
    33: "chunk_ack",
    34: "finish",
    35: "status_query",
    36: "status_reply",
    37: "cancel",
    38: "cancel_reply",
    39: "receipt",
    40: "browse_list_request",
    41: "browse_list_response",
    42: "browse_open_request",
    43: "browse_open_response",
    44: "browse_grant_revoked",
    50: "text_offer",
    51: "text_ack",
    60: "control_session_request",
    61: "control_session_response",
    62: "control_discrete_command",
    63: "control_continuous_input",
    64: "control_stop",
    65: "control_status",
}


class ProtoDecodeError(ValueError):
    pass


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    value = 0
    while True:
        if pos >= len(buf):
            raise ProtoDecodeError("truncated varint")
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return value, pos
        shift += 7
        if shift >= 70:
            raise ProtoDecodeError("varint overflow (>64 bits)")


def decode_proto_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    """Minimal independent proto3 wire decoder returning (field_num, wire_type, value)."""
    pos = 0
    fields: list[tuple[int, int, Any]] = []
    n = len(buf)
    while pos < n:
        tag, pos = read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ProtoDecodeError("field number 0 is illegal in protobuf")
        if wire_type == 0:
            val, pos = read_varint(buf, pos)
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:
            if pos + 8 > n:
                raise ProtoDecodeError("truncated fixed64")
            fields.append((field_num, wire_type, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            length, pos = read_varint(buf, pos)
            if length < 0 or pos + length > n:
                raise ProtoDecodeError("truncated length-delimited field")
            fields.append((field_num, wire_type, buf[pos : pos + length]))
            pos += length
        elif wire_type == 5:
            if pos + 4 > n:
                raise ProtoDecodeError("truncated fixed32")
            fields.append((field_num, wire_type, buf[pos : pos + 4]))
            pos += 4
        else:
            raise ProtoDecodeError(f"unsupported/invalid proto3 wire type: {wire_type}")
    return fields


def fields_to_map(fields: list[tuple[int, int, Any]]) -> dict[int, list[Any]]:
    out: dict[int, list[Any]] = {}
    for num, _wt, val in fields:
        out.setdefault(num, []).append(val)
    return out


def decode_packed_varints(raw: bytes) -> list[int]:
    pos = 0
    out: list[int] = []
    while pos < len(raw):
        v, pos = read_varint(raw, pos)
        out.append(v)
    return out


def decode_envelope(payload: bytes) -> dict[str, Any]:
    raw_fields = decode_proto_fields(payload)
    fmap = fields_to_map(raw_fields)
    major = fmap.get(1, [0])[-1]
    minor = fmap.get(2, [0])[-1]
    stream_id = fmap.get(3, [0])[-1]
    seq_no = fmap.get(4, [0])[-1]

    payload_hits = [num for num, _wt, _val in raw_fields if num in ENVELOPE_PAYLOAD_TAGS]
    if len(payload_hits) != 1:
        raise ProtoDecodeError(f"expected exactly 1 Envelope payload field, got {payload_hits}")
    pfield = payload_hits[0]
    pcase = ENVELOPE_PAYLOAD_TAGS[pfield]
    pbytes = fmap[pfield][-1]
    pfmap = fields_to_map(decode_proto_fields(pbytes))

    env: dict[str, Any] = {
        "protocol_major": major,
        "protocol_minor": minor,
        "stream_id": stream_id,
        "seq_no": seq_no,
        "payload_field": pfield,
        "payload_case": pcase,
    }

    if pcase == "hello":
        caps: list[int] = []
        for entry in pfmap.get(3, []):
            caps.extend(decode_packed_varints(entry) if isinstance(entry, (bytes, bytearray)) else [entry])
        env["capabilities"] = caps
        env["max_chunk_bytes"] = pfmap.get(4, [0])[-1]
        env["max_window_bytes"] = pfmap.get(5, [0])[-1]
    elif pcase == "ping":
        env["nonce"] = pfmap.get(1, [0])[-1]
        env["sent_at_utc_ms"] = pfmap.get(2, [0])[-1]
    elif pcase == "pong":
        env["nonce"] = pfmap.get(1, [0])[-1]
        env["echoed_at_utc_ms"] = pfmap.get(2, [0])[-1]
    elif pcase == "goodbye":
        env["reason"] = pfmap.get(1, [b""])[-1].decode("utf-8")
    elif pcase == "offer":
        env["transfer_id"] = pfmap.get(1, [b""])[-1].decode("utf-8")
        env["display_name"] = pfmap.get(2, [b""])[-1].decode("utf-8")
        env["total_bytes"] = pfmap.get(3, [0])[-1]
        env["chunk_bytes"] = pfmap.get(4, [0])[-1]
        env["total_chunks"] = pfmap.get(5, [0])[-1]
        manifest = pfmap.get(6, [b""])[-1]
        if len(manifest) != DIGEST_BYTES:
            raise ProtoDecodeError(f"Offer.manifest_sha256 length {len(manifest)} != {DIGEST_BYTES}")
        env["manifest_sha256"] = manifest.hex()
        if 7 in pfmap:
            exp_hash = pfmap[7][-1]
            if len(exp_hash) != DIGEST_BYTES:
                raise ProtoDecodeError(f"Offer.expected_file_sha256 length {len(exp_hash)} != {DIGEST_BYTES}")
            env["expected_file_sha256"] = exp_hash.hex()
        if (env["total_bytes"] == 0) != (env["total_chunks"] == 0):
            raise ProtoDecodeError("Offer invariant failed: total_chunks == 0 iff total_bytes == 0")
    elif pcase == "finish":
        env["transfer_id"] = pfmap.get(1, [b""])[-1].decode("utf-8")
        env["total_bytes"] = pfmap.get(2, [0])[-1]
        digest = pfmap.get(3, [b""])[-1]
        if len(digest) != DIGEST_BYTES:
            raise ProtoDecodeError(f"Finish.final_file_sha256 length {len(digest)} != {DIGEST_BYTES}")
        env["final_file_sha256"] = digest.hex()
        env["total_chunks"] = pfmap.get(4, [0])[-1]
        if (env["total_bytes"] == 0) != (env["total_chunks"] == 0):
            raise ProtoDecodeError("Finish invariant failed: total_chunks == 0 iff total_bytes == 0")

    return env


def decode_frame(buf: bytes) -> tuple[str, Any, int]:
    """Independent frame decoder enforcing pre-allocation validation.

    Returns (status, value_or_error_code, consumed_bytes).
    Never allocates a payload buffer when frame_type or payload_len is invalid.
    """
    if len(buf) < FRAME_HEADER_BYTES:
        return ("ERROR", "INCOMPLETE_HEADER", 0)
    frame_type, payload_len = struct.unpack(">BI", buf[:FRAME_HEADER_BYTES])
    if frame_type != FRAME_TYPE_ENVELOPE:
        return ("ERROR", "INVALID_FRAME_TYPE", 0)
    if payload_len == 0:
        return ("ERROR", "EMPTY_PAYLOAD", 0)
    if payload_len > MAX_FRAME_BYTES:
        return ("ERROR", "OVERSIZED_PAYLOAD", 0)
    total = FRAME_HEADER_BYTES + payload_len
    if len(buf) < total:
        return ("ERROR", "INCOMPLETE_PAYLOAD", 0)
    payload = buf[FRAME_HEADER_BYTES:total]
    try:
        env = decode_envelope(payload)
    except (ProtoDecodeError, UnicodeDecodeError):
        return ("ERROR", "INVALID_PROTOBUF", total)
    return ("OK", env, total)


def negotiate(local: dict[str, Any], peer: dict[str, Any]) -> dict[str, Any]:
    if local["major"] != peer["major"]:
        return {"result": "Incompatible", "reason": "INCOMPATIBLE_MAJOR_MISMATCH"}
    agreed_minor = min(local["minor"], peer["minor"])
    agreed_caps = sorted(set(local["capabilities"]) & set(peer["capabilities"]))
    if CAP_FILE_TRANSFER not in agreed_caps:
        return {"result": "Incompatible", "reason": "INCOMPATIBLE_MISSING_REQUIRED_CAPABILITY"}
    agreed_chunk = min(local["max_chunk_bytes"], peer["max_chunk_bytes"])
    if agreed_chunk == 0 or agreed_chunk > DEFAULT_CHUNK_BYTES:
        return {"result": "Incompatible", "reason": "INCOMPATIBLE_INVALID_LIMITS"}
    agreed_window = min(local["max_window_bytes"], peer["max_window_bytes"])
    if agreed_window < agreed_chunk or agreed_window > MAX_WINDOW_BYTES:
        return {"result": "Incompatible", "reason": "INCOMPATIBLE_INVALID_LIMITS"}
    return {
        "result": "AgreedSession",
        "agreed_major": local["major"],
        "agreed_minor": agreed_minor,
        "agreed_capabilities": agreed_caps,
        "agreed_chunk_bytes": agreed_chunk,
        "agreed_window_bytes": agreed_window,
    }


def validate_chunk(offer: dict[str, Any], chunk: dict[str, Any]) -> str | None:
    total = offer["total_bytes"]
    chunk_size = offer["chunk_bytes"]
    total_chunks = offer["total_chunks"]
    idx = chunk["chunk_index"]
    offset = chunk["offset_bytes"]
    length = chunk["length"]

    if total == 0:
        return "ERROR_INVALID_OFFSET"
    if idx >= total_chunks:
        return "ERROR_INVALID_OFFSET"
    expected_offset = idx * chunk_size
    if offset != expected_offset:
        return "ERROR_INVALID_OFFSET"
    expected_len = min(chunk_size, total - expected_offset)
    if length == 0 or length != expected_len:
        return "ERROR_SIZE_CONFLICT"
    return None


def validate_finish(offer: dict[str, Any], finish: dict[str, Any], staged_sha256: str) -> str | None:
    if finish["total_bytes"] != offer["total_bytes"]:
        return "ERROR_SIZE_CONFLICT"
    if finish["total_chunks"] != offer["total_chunks"]:
        return "ERROR_SIZE_CONFLICT"
    if offer.get("expected_file_sha256") and finish["final_file_sha256"] != offer["expected_file_sha256"]:
        return "ERROR_DIGEST_MISMATCH"
    if finish["final_file_sha256"] != staged_sha256:
        return "ERROR_DIGEST_MISMATCH"
    return None


def splitmix64_block(seed: int, block_index: int, gamma: int, mix1: int, mix2: int) -> int:
    z = (seed + block_index * gamma) & MASK64
    z = ((z ^ (z >> 30)) * mix1) & MASK64
    z = ((z ^ (z >> 27)) * mix2) & MASK64
    return (z ^ (z >> 31)) & MASK64


def gen_splitmix(seed: int, start_offset: int, length: int, gamma: int, mix1: int, mix2: int) -> bytes:
    out = bytearray()
    pos = start_offset
    end = start_offset + length
    while pos < end:
        word = splitmix64_block(seed, pos >> 3, gamma, mix1, mix2)
        wbytes = struct.pack("<Q", word)
        intra = pos & 7
        take = min(8 - intra, end - pos)
        out.extend(wbytes[intra : intra + take])
        pos += take
    return bytes(out)


def static_audit_proto(proto_path: Path) -> list[str]:
    """Pure-stdlib static validator for proto/bridge.proto syntax & invariants."""
    errors: list[str] = []
    text = proto_path.read_text(encoding="utf-8")
    # Strip line comments
    clean = re.sub(r"//.*", "", text)

    if 'syntax = "proto3";' not in clean:
        errors.append("Missing syntax = \"proto3\";")
    if "package silentbridge.v1;" not in clean:
        errors.append("Missing package silentbridge.v1;")

    # Brace balance
    depth = 0
    for ch in clean:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                errors.append("Unmatched closing brace '}'")
                break
    if depth != 0:
        errors.append(f"Unbalanced braces (net depth={depth})")

    # Parse enums and messages
    global_enum_values: dict[str, str] = {}
    message_names: set[str] = set()
    enum_names: set[str] = set()

    block_re = re.compile(r"\b(enum|message)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
    pos = 0
    blocks: list[tuple[str, str, str]] = []
    while True:
        m = block_re.search(clean, pos)
        if not m:
            break
        kind, name = m.group(1), m.group(2)
        brace_start = m.end() - 1
        d = 0
        end = brace_start
        while end < len(clean):
            if clean[end] == "{":
                d += 1
            elif clean[end] == "}":
                d -= 1
                if d == 0:
                    break
            end += 1
        body = clean[brace_start + 1 : end]
        blocks.append((kind, name, body))
        if kind == "message":
            if name in message_names:
                errors.append(f"Duplicate message name: {name}")
            message_names.add(name)
        else:
            if name in enum_names:
                errors.append(f"Duplicate enum name: {name}")
            enum_names.add(name)
        pos = end + 1

    scalars = {
        "double", "float", "int32", "int64", "uint32", "uint64",
        "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64",
        "bool", "string", "bytes",
    }

    for kind, name, body in blocks:
        if kind == "enum":
            vals: dict[str, int] = {}
            nums: set[int] = set()
            first_num: int | None = None
            for stmt in body.split(";"):
                s = stmt.strip()
                if not s:
                    continue
                em = re.fullmatch(r"([A-Z][A-Z0-9_]*)\s*=\s*(-?\d+)", s)
                if not em:
                    errors.append(f"Invalid enum entry in {name}: {s!r}")
                    continue
                vname, vnum = em.group(1), int(em.group(2))
                if first_num is None:
                    first_num = vnum
                if vnum in nums:
                    errors.append(f"Duplicate enum value number {vnum} in {name}")
                nums.add(vnum)
                if vname in vals:
                    errors.append(f"Duplicate enum value name {vname} in {name}")
                vals[vname] = vnum
                if vname in global_enum_values:
                    errors.append(f"Global proto3 enum value collision: {vname} in {global_enum_values[vname]} and {name}")
                global_enum_values[vname] = name
            if first_num != 0:
                errors.append(f"Proto3 enum {name} must start with value 0 (got {first_num})")
        else:
            # Message validation (flattening oneofs so field numbers are checked across whole message)
            flat_body = re.sub(r"\boneof\s+[A-Za-z_][A-Za-z0-9_]*\s*\{([^}]*)\}", r"\1", body)
            field_nums: dict[int, str] = {}
            field_names: set[str] = set()
            for stmt in flat_body.split(";"):
                s = stmt.strip()
                if not s:
                    continue
                if s.startswith("reserved "):
                    continue
                fm = re.fullmatch(
                    r"(?:(repeated|optional)\s+)?([A-Za-z_][A-Za-z0-9_\.]*)\s+([a-z][a-z0-9_]*)\s*=\s*(\d+)",
                    s,
                )
                if not fm:
                    errors.append(f"Invalid field syntax in message {name}: {s!r}")
                    continue
                _label, ftype, fname, fnum_s = fm.groups()
                fnum = int(fnum_s)
                if fnum < 1 or (19000 <= fnum <= 19999):
                    errors.append(f"Illegal field number {fnum} in message {name}")
                if fnum in field_nums:
                    errors.append(f"Duplicate field number {fnum} in message {name}: {field_nums[fnum]} vs {fname}")
                field_nums[fnum] = fname
                if fname in field_names:
                    errors.append(f"Duplicate field name {fname} in message {name}")
                field_names.add(fname)
                if ftype not in scalars and ftype not in message_names and ftype not in enum_names:
                    errors.append(f"Unknown type {ftype!r} referenced by {name}.{fname}")

    return errors


class Runner:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, cond: bool, label: str, detail: str = "") -> None:
        if cond:
            self.passed += 1
        else:
            self.failed += 1
            print(f"FAIL: {label}" + (f" -- {detail}" if detail else ""))


def main() -> int:
    r = Runner()
    expected = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    consts = expected["protocol_constants"]

    r.check(consts["PROTOCOL_MAJOR"] == 1 and consts["PROTOCOL_MINOR"] == 0, "constants.version")
    r.check(consts["FRAME_HEADER_BYTES"] == FRAME_HEADER_BYTES, "constants.header_bytes")
    r.check(consts["MAX_FRAME_BYTES"] == MAX_FRAME_BYTES, "constants.max_frame_bytes")
    r.check(consts["DEFAULT_CHUNK_BYTES"] == DEFAULT_CHUNK_BYTES, "constants.default_chunk_bytes")
    r.check(consts["MAX_WINDOW_BYTES"] == MAX_WINDOW_BYTES, "constants.max_window_bytes")
    r.check(consts["EMPTY_SHA256_HEX"] == hashlib.sha256(b"").hexdigest(), "constants.empty_sha256")

    # 1. Framing vectors
    for vec in expected["framing_vectors"]:
        vid = vec["id"]
        if "split_points" in vec:
            data = (VECTORS_DIR / vec["source_file"]).read_bytes()
            r.check(hashlib.sha256(data).hexdigest() == vec["sha256"], f"framing.{vid}.sha256")
            sp = vec["split_points"][0]
            st1, err1, _ = decode_frame(data[:sp])
            r.check(st1 == "ERROR" and err1 == vec["intermediate_error_before_header"], f"framing.{vid}.partial", f"{st1}/{err1}")
            st2, env2, cons2 = decode_frame(data[:sp] + data[sp:])
            r.check(st2 == "OK" and cons2 == len(data) and env2["payload_case"] == vec["expected_payload_case"], f"framing.{vid}.reassembled")
        elif "chunk_feed_size" in vec:
            data = (VECTORS_DIR / vec["source_file"]).read_bytes()
            r.check(hashlib.sha256(data).hexdigest() == vec["sha256"], f"framing.{vid}.sha256")
            buf = bytearray()
            decoded = None
            for i, b in enumerate(data):
                buf.append(b)
                st, val, cons = decode_frame(bytes(buf))
                if i < len(data) - 1:
                    expected_inter = "INCOMPLETE_HEADER" if len(buf) < FRAME_HEADER_BYTES else "INCOMPLETE_PAYLOAD"
                    r.check(st == "ERROR" and val == expected_inter and cons == 0, f"framing.{vid}.byte_{i}", f"{st}/{val}")
                else:
                    r.check(st == "OK" and cons == len(data), f"framing.{vid}.final", f"{st}/{val}")
                    decoded = val
            r.check(decoded is not None and decoded["payload_case"] == vec["expected_payload_case"], f"framing.{vid}.payload_case")
        elif vid == "exact_max_frame_header_metadata":
            hdr = bytes.fromhex(vec["header_hex"])
            ftype, dlen = struct.unpack(">BI", hdr)
            r.check(ftype == FRAME_TYPE_ENVELOPE and dlen == MAX_FRAME_BYTES, f"framing.{vid}")
        elif vid == "coalesced_multi_frame":
            data = (VECTORS_DIR / vec["file"]).read_bytes()
            r.check(len(data) == vec["byte_length"], f"framing.{vid}.len")
            r.check(hashlib.sha256(data).hexdigest() == vec["sha256"], f"framing.{vid}.sha256")
            pos = 0
            cases: list[str] = []
            seqs: list[int] = []
            while pos < len(data):
                st, env, cons = decode_frame(data[pos:])
                r.check(st == "OK" and cons > 0, f"framing.{vid}.frame_{len(cases)}", f"{st}/{env}")
                if st != "OK":
                    break
                cases.append(env["payload_case"])
                seqs.append(env["seq_no"])
                pos += cons
            r.check(len(cases) == vec["expected_frame_count"], f"framing.{vid}.count")
            r.check(cases == vec["expected_payload_cases"], f"framing.{vid}.cases", str(cases))
            r.check(seqs == vec["expected_seq_nos"], f"framing.{vid}.seqs", str(seqs))
            r.check((len(data) - pos) == vec["expected_trailing_bytes"], f"framing.{vid}.trailing")
        else:
            data = (VECTORS_DIR / vec["file"]).read_bytes()
            r.check(len(data) == vec["byte_length"], f"framing.{vid}.len")
            r.check(hashlib.sha256(data).hexdigest() == vec["sha256"], f"framing.{vid}.sha256")
            st, val, cons = decode_frame(data)
            if vec["expected_status"] == "OK":
                r.check(st == "OK" and cons == len(data), f"framing.{vid}.decode", f"{st}/{val}")
                if st == "OK":
                    for k, ev in vec["expected_envelope"].items():
                        r.check(val.get(k) == ev, f"framing.{vid}.field.{k}", f"{val.get(k)!r} != {ev!r}")
            else:
                r.check(st == "ERROR" and val == vec["expected_error"], f"framing.{vid}.error", f"{st}/{val} != {vec['expected_error']}")
                if vec.get("reject_before_alloc"):
                    r.check(cons == 0, f"framing.{vid}.pre_alloc_reject", f"consumed={cons}")

    # 2. Boundary sizes (all 13)
    boundaries = expected["boundary_sizes"]
    r.check(len(boundaries) == 13, "boundaries.count_13", f"got {len(boundaries)}")
    for b in boundaries:
        total = b["total_bytes"]
        cs = b["chunk_bytes"]
        chunks = 0 if total == 0 else (total + cs - 1) // cs
        final_off = None if total == 0 else (chunks - 1) * cs
        final_len = 0 if total == 0 else total - final_off
        signed32 = total & 0xFFFFFFFF
        if signed32 >= 0x80000000:
            signed32 -= 0x100000000
        r.check(chunks == b["total_chunks"], f"boundary.{total}.chunks", f"{chunks} != {b['total_chunks']}")
        r.check(final_off == b["final_chunk_offset"], f"boundary.{total}.final_offset")
        r.check(final_len == b["final_chunk_length"], f"boundary.{total}.final_length")
        r.check(chunks * DIGEST_BYTES == b["digest_index_bytes"], f"boundary.{total}.digest_index_bytes")
        r.check((total > 0x7FFFFFFF) == b["overflows_signed_int32"], f"boundary.{total}.overflows_i32")
        r.check((total > 0xFFFFFFFF) == b["overflows_unsigned_int32"], f"boundary.{total}.overflows_u32")
        r.check(signed32 == b["signed_int32_wrap_value"], f"boundary.{total}.i32_wrap")
        if total == 7_000_000_000:
            r.check(chunks == 3338 and final_off == 6_998_196_224 and final_len == 1_803_776 and chunks * 32 == 106_816 and signed32 == -1_589_934_592, "boundary.7b.exact_f10")
        if total == 7_516_192_768:
            r.check(chunks == 3584 and final_len == DEFAULT_CHUNK_BYTES, "boundary.7gib.exact")
        if total == 0:
            r.check(b["expected_sha256"] == hashlib.sha256(b"").hexdigest() and b["phantom_chunk_forbidden"], "boundary.0.no_phantom")

    # 3. Negotiation vectors
    for nv in expected["negotiation_vectors"]:
        got = negotiate(nv["local"], nv["peer"])
        r.check(got == nv["expected"], f"negotiate.{nv['id']}", f"{got} != {nv['expected']}")

    # 4. Conflict & window vectors
    for cv in expected["conflict_and_window_vectors"]:
        cid = cv["id"]
        if "chunk" in cv:
            err = validate_chunk(cv["offer"], cv["chunk"])
            r.check(err == cv["expected_error"], f"conflict.{cid}", f"{err} != {cv['expected_error']}")
        elif "finish" in cv:
            err = validate_finish(cv["offer"], cv["finish"], cv["staged_sha256"])
            r.check(err == cv["expected_error"], f"conflict.{cid}", f"{err} != {cv['expected_error']}")
        else:
            offer = cv["offer"]
            rem = offer["total_chunks"] % cv["window_chunks"]
            r.check(rem == cv["trailing_chunks_in_final_window"], f"window.{cid}.trailing")
            final_len = 0 if offer["total_bytes"] == 0 else (offer["total_bytes"] - (offer["total_chunks"] - 1) * offer["chunk_bytes"])
            r.check(final_len == cv["final_chunk_length"], f"window.{cid}.final_len")
            r.check(cv["must_finalize_without_full_window"] is True, f"window.{cid}.finalize")

    # 5. G0 parity vectors (framing + SplitMix64)
    g0 = expected["g0_parity_vectors"]
    for key, expected_payload in [("client_hello_fixture", b"G0-CLIENT"), ("server_hello_fixture", b"G0-SERVER")]:
        meta = g0["framing"][key]
        raw = (VECTORS_DIR / meta["file"]).read_bytes()
        r.check(hashlib.sha256(raw).hexdigest() == meta["sha256"], f"g0.framing.{key}.sha256")
        tag, plen = struct.unpack(">BI", raw[:5])
        r.check(tag == 1 and plen == len(expected_payload) and raw[5:] == expected_payload, f"g0.framing.{key}.bytes")

    sm = g0["splitmix64"]
    gamma = int(sm["golden_gamma_hex"], 16)
    mix1 = int(sm["mix1_hex"], 16)
    mix2 = int(sm["mix2_hex"], 16)
    r.check((gamma - (1 << 64)) == sm["golden_gamma_signed64"], "g0.splitmix.gamma_twos_complement")
    r.check((mix1 - (1 << 64)) == sm["mix1_signed64"], "g0.splitmix.mix1_twos_complement")
    r.check((mix2 - (1 << 64)) == sm["mix2_signed64"], "g0.splitmix.mix2_twos_complement")

    for label, entry in sm["seeds"].items():
        seed = int(entry["seed_hex"], 16)
        b64 = gen_splitmix(seed, 0, 64, gamma, mix1, mix2)
        bunaligned = gen_splitmix(seed, 3, 17, gamma, mix1, mix2)
        h1m = hashlib.sha256()
        for off in range(0, 1024 * 1024, 65536):
            h1m.update(gen_splitmix(seed, off, 65536, gamma, mix1, mix2))
        r.check(b64.hex() == entry["first_64_bytes_hex"], f"g0.splitmix.{label}.64b_hex")
        r.check(hashlib.sha256(b64).hexdigest() == entry["first_64_bytes_sha256"], f"g0.splitmix.{label}.64b_sha256")
        r.check(bunaligned.hex() == entry["slice_offset3_len17_hex"], f"g0.splitmix.{label}.offset3_len17")
        r.check(h1m.hexdigest() == entry["one_mib_sha256"], f"g0.splitmix.{label}.1mib_sha256")

    # 6. Policy boundary metadata checks
    pol = expected["policy_boundary_vectors"]
    r.check(pol["receipt_retention_count"] == 500 and pol["eviction_probe_transfer_count"] == 501, "policy.receipt_eviction")
    r.check(pol["max_reconnect_attempts"] == 4, "policy.reconnect_cap")
    r.check(pol["text_handoff"]["max_utf8_bytes"] == 32_768 and pol["text_handoff"]["reject_over_limit_bytes"] == 32_769 and pol["text_handoff"]["offer_ttl_seconds"] == 60, "policy.text_handoff")

    # 7. proto/bridge.proto static validation (+ protoc check)
    r.check(PROTO_PATH.exists(), "proto.exists")
    proto_errors = static_audit_proto(PROTO_PATH) if PROTO_PATH.exists() else ["missing file"]
    r.check(len(proto_errors) == 0, "proto.static_syntax_audit", "; ".join(proto_errors))

    protoc = shutil.which("protoc")
    if protoc:
        proc = subprocess.run(
            [protoc, f"--proto_path={REPO_ROOT / 'proto'}", "--descriptor_set_out=" + str(VECTORS_DIR / ".tmp_check.pb"), str(PROTO_PATH)],
            capture_output=True,
            text=True,
        )
        tmp_pb = VECTORS_DIR / ".tmp_check.pb"
        if tmp_pb.exists():
            tmp_pb.unlink()
        r.check(proc.returncode == 0, "proto.protoc_compile", proc.stderr.strip())
        protoc_note = f"protoc OK ({protoc})"
    else:
        protoc_note = "protoc NOT INSTALLED (codegen BLOCKED; static syntax audit executed)"

    print(f"SUMMARY: passed={r.passed} failed={r.failed} protoc=[{protoc_note}]")
    return 0 if r.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
