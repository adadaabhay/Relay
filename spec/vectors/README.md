# SilentBridge Cross-Language Wire Test Vectors (`spec/vectors/`)

Both clients use the same test fixtures for [the SilentBridge protocol](../../proto/bridge.proto).

## Files

- `expected.json` — authoritative expectations for framing, boundary chunk math (0 B through 7,516,192,768 B, metadata only — zero large files stored on disk), version/capability negotiation, offset/end-record conflicts, short/empty final windows, G0 SplitMix64 parity, and policy bounds.
- `frames/*.bin` — hand-encoded outer frames (`[frame_type:1][payload_len:4 BE][bytes]`) with SHA-256 checksums recorded in `expected.json`. Includes valid `Envelope` frames, coalesced 3-frame stream, split/truncated cases, empty payload, invalid frame tags, oversized length headers (`4 MiB + 1`, `0x80000000`, `0xFFFFFFFF`) for pre-allocation rejection, malformed protobuf payloads, 0-byte file `Offer`/`Finish`, 7,000,000,000-byte `Offer` (64-bit varint), semantic bad-digest `Finish`, and G0 probe `HELLO` frames.
- `verify_vectors.py` — pure-stdlib Python 3 verifier that checks every fixture hash, runs an independent frame & proto3 wire decoder, validates all math/negotiation/conflict rules, cross-checks G0 SplitMix64 64 B / unaligned / 1 MiB SHA-256 digests, and statically audits `proto/bridge.proto`.
- `recovery_vectors.json` — recovery and cancellation cases, 501-transfer receipt eviction checks, changed-source vectors, 7,000,000,000 B interrupt math (10%, 50%, 90%), and in-flight 16 MiB window corruption vector.
- `verify_recovery.py` — pure-stdlib Python 3 reference WAL-ordered recovery & chunk-window verifier (double-recovery idempotency + real temp SQLite WAL `synchronous=FULL` smoke test).

## Run

```powershell
python .\spec\vectors\verify_vectors.py
python .\spec\vectors\verify_recovery.py
```

Exits `0` only if every check passes. Both Kotlin (`android/`) and C#/.NET (`windows/`) test suites must consume `expected.json` and `frames/*.bin` directly before production I/O.
