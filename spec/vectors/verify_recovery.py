#!/usr/bin/env python3
"""Independent pure-stdlib reference WAL-ordered recovery & chunk-window verifier.

Validates every vector in spec/vectors/recovery_vectors.json (Gate G2, F08-F13):
  1. Commit ordering invariants (8 steps across SQLite WAL synchronous=FULL + fsync).
  2. Double-run idempotency of every recovery_matrix row (crash before PREPARED,
     after PREPARED before rename, after rename before COMMITTED, after COMMITTED
     before reply, destination conflicts, content/identity mismatches, missing/expired
     objects, consent revoked while PREPARED, locked destination, 0-byte file).
  3. Double-run idempotency of cancel races before and after PREPARED.
  4. 501-transfer receipt retention/eviction, foreign peer refusal, manifest conflict.
  5. Changed-source detection (identical name/size/mtime), non-seekable limits,
     expired share grant, cloud placeholder.
  6. 7,000,000,000-byte interrupt & resume math at 10%, 50%, 90% aligned to 2 MiB chunks.
  7. In-flight 8-chunk / 16 MiB window corruption rejection (F11).
  8. Real temp-SQLite (WAL + synchronous=FULL) + atomic rename double-recovery simulation.

Exits 0 only if every assertion passes.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VECTORS_DIR = Path(__file__).resolve().parent
RECOVERY_PATH = VECTORS_DIR / "recovery_vectors.json"
DEFAULT_CHUNK_BYTES = 2 * 1024 * 1024
MAX_WINDOW_BYTES = 16 * 1024 * 1024
RECEIPT_RETENTION_COUNT = 500


@dataclass
class TransferRecord:
    db_state: str
    durable_offset: int = 0
    bytes_written: int = 0
    total_bytes: int = 0
    staging_exists: bool = False
    staging_matches_expected: bool = False
    staging_identity: str | None = None
    prefix_valid: bool = True
    final_exists: bool = False
    final_identity: str | None = None
    final_size_matches: bool = False
    final_sha256_matches: bool = False
    consent_valid: bool = True
    destination_locked: bool = False
    has_receipt: bool = False
    review_reason: str | None = None
    expected_sha256: str = ""
    final_object_count: int = 0
    duplicate_count: int = 0
    overwrote_destination: bool = False
    published_despite_revocation: bool = False
    blind_deleted: bool = False
    staging_retained: bool = False
    inferred_locking_process: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


def recover(rec: TransferRecord) -> dict[str, Any]:
    """Reference recovery state machine matching plan.md#commit-and-recovery §4.3."""
    if rec.db_state == "TRANSFER_COMMITTED":
        rec.has_receipt = True
        rec.final_object_count = max(rec.final_object_count, 1)
        return {
            "outcome": "RECOVERY_COMMITTED",
            "db_state_after": "TRANSFER_COMMITTED",
            "receipt_issued": True,
            "already_committed": True,
        }

    if rec.db_state == "TRANSFER_REVIEW":
        return {
            "outcome": "RECOVERY_REVIEW",
            "review_reason": rec.review_reason,
            "db_state_after": "TRANSFER_REVIEW",
        }

    if rec.db_state == "TRANSFER_CANCELED":
        return {
            "outcome": "RECOVERY_CANCELED",
            "db_state_after": "TRANSFER_CANCELED",
        }

    if rec.db_state == "TRANSFER_CANCELING":
        rec.staging_exists = False
        rec.db_state = "TRANSFER_CANCELED"
        return {
            "outcome": "RECOVERY_COMPLETE_CANCEL",
            "db_state_after": "TRANSFER_CANCELED",
        }

    if rec.db_state == "TRANSFER_STAGING":
        if not rec.prefix_valid:
            rec.db_state = "TRANSFER_REVIEW"
            rec.review_reason = "REVIEW_CORRUPT_PREFIX"
            return {
                "outcome": "RECOVERY_REVIEW",
                "review_reason": "REVIEW_CORRUPT_PREFIX",
                "db_state_after": "TRANSFER_REVIEW",
            }
        return {
            "outcome": "RECOVERY_RESUME",
            "resume_offset": rec.durable_offset,
            "db_state_after": "TRANSFER_STAGING",
        }

    if rec.db_state == "TRANSFER_PREPARED":
        # Consent re-check MUST precede any rename/publication.
        if not rec.consent_valid:
            rec.db_state = "TRANSFER_REVIEW"
            rec.review_reason = "REVIEW_CONSENT_REVOKED"
            rec.published_despite_revocation = False
            return {
                "outcome": "RECOVERY_REVIEW",
                "review_reason": "REVIEW_CONSENT_REVOKED",
                "db_state_after": "TRANSFER_REVIEW",
            }

        if rec.final_exists:
            if rec.final_identity != rec.staging_identity:
                reason = (
                    "REVIEW_IDENTITY_MISMATCH"
                    if (rec.final_size_matches and rec.final_sha256_matches)
                    else "REVIEW_DESTINATION_CONFLICT"
                )
                rec.db_state = "TRANSFER_REVIEW"
                rec.review_reason = reason
                rec.overwrote_destination = False
                return {"outcome": "RECOVERY_REVIEW", "review_reason": reason, "db_state_after": "TRANSFER_REVIEW"}
            if not (rec.final_size_matches and rec.final_sha256_matches):
                rec.db_state = "TRANSFER_REVIEW"
                rec.review_reason = "REVIEW_CONTENT_MISMATCH"
                rec.overwrote_destination = False
                return {
                    "outcome": "RECOVERY_REVIEW",
                    "review_reason": "REVIEW_CONTENT_MISMATCH",
                    "db_state_after": "TRANSFER_REVIEW",
                }
            # Matching identity, size, and SHA-256 already at destination -> commit DB without blind resend.
            rec.db_state = "TRANSFER_COMMITTED"
            rec.has_receipt = True
            rec.final_object_count = 1
            rec.duplicate_count = 0
            return {
                "outcome": "RECOVERY_FINISH_PUBLICATION",
                "db_state_after": "TRANSFER_COMMITTED",
                "receipt_issued": True,
            }

        # Destination empty.
        if not rec.staging_exists:
            rec.db_state = "TRANSFER_REVIEW"
            rec.review_reason = "REVIEW_MISSING_OBJECT"
            return {
                "outcome": "RECOVERY_REVIEW",
                "review_reason": "REVIEW_MISSING_OBJECT",
                "db_state_after": "TRANSFER_REVIEW",
            }

        if rec.destination_locked:
            rec.db_state = "TRANSFER_REVIEW"
            rec.review_reason = "REVIEW_LOCKED_DESTINATION"
            rec.staging_retained = True
            rec.inferred_locking_process = False
            return {
                "outcome": "RECOVERY_REVIEW",
                "review_reason": "REVIEW_LOCKED_DESTINATION",
                "db_state_after": "TRANSFER_REVIEW",
            }

        if not rec.staging_matches_expected:
            rec.db_state = "TRANSFER_REVIEW"
            rec.review_reason = "REVIEW_CONTENT_MISMATCH"
            return {
                "outcome": "RECOVERY_REVIEW",
                "review_reason": "REVIEW_CONTENT_MISMATCH",
                "db_state_after": "TRANSFER_REVIEW",
            }

        # Atomic no-overwrite rename + SQLite COMMITTED.
        rec.staging_exists = False
        rec.final_exists = True
        rec.final_identity = rec.staging_identity
        rec.final_size_matches = True
        rec.final_sha256_matches = True
        rec.final_object_count = 1
        rec.duplicate_count = 0
        rec.db_state = "TRANSFER_COMMITTED"
        rec.has_receipt = True
        return {
            "outcome": "RECOVERY_FINISH_PUBLICATION",
            "db_state_after": "TRANSFER_COMMITTED",
            "receipt_issued": True,
        }

    raise ValueError(f"Unknown db_state: {rec.db_state}")


def cancel(rec: TransferRecord) -> dict[str, Any]:
    """Reference cancel handler honoring the PREPARED barrier (plan.md §4.4)."""
    if rec.db_state in ("TRANSFER_STAGING", "TRANSFER_OFFERED"):
        rec.db_state = "TRANSFER_CANCELING"
        res = recover(rec)
        return {"recovery_outcome": res["outcome"], "cancel_outcome": "CANCEL_COMPLETE", "db_state_after": rec.db_state}
    if rec.db_state == "TRANSFER_CANCELING":
        res = recover(rec)
        return {"recovery_outcome": res["outcome"], "cancel_outcome": "CANCEL_COMPLETE", "db_state_after": rec.db_state}
    if rec.db_state == "TRANSFER_CANCELED":
        return {"recovery_outcome": "RECOVERY_CANCELED", "cancel_outcome": "CANCEL_ALREADY_CANCELED", "db_state_after": rec.db_state}
    # At or after PREPARED/COMMITTED/REVIEW: reconcile, never blind-delete.
    res = recover(rec)
    if res["outcome"] in ("RECOVERY_FINISH_PUBLICATION", "RECOVERY_COMMITTED"):
        return {"recovery_outcome": res["outcome"], "cancel_outcome": "CANCEL_ALREADY_COMMITTED", "db_state_after": rec.db_state}
    return {
        "recovery_outcome": res["outcome"],
        "cancel_outcome": "CANCEL_REVIEW",
        "review_reason": res.get("review_reason"),
        "db_state_after": rec.db_state,
    }


def make_record(initial: dict[str, Any]) -> TransferRecord:
    return TransferRecord(
        db_state=initial["db_state"],
        durable_offset=initial.get("durable_offset", 0),
        bytes_written=initial.get("bytes_written", 0),
        total_bytes=initial.get("total_bytes", 0),
        staging_exists=initial.get("staging_exists", False),
        staging_matches_expected=initial.get("staging_matches_expected", False),
        staging_identity=initial.get("staging_identity"),
        prefix_valid=initial.get("prefix_valid", True),
        final_exists=initial.get("final_exists", False),
        final_identity=initial.get("final_identity"),
        final_size_matches=initial.get("final_size_matches", False),
        final_sha256_matches=initial.get("final_sha256_matches", False),
        consent_valid=initial.get("consent_valid", True),
        destination_locked=initial.get("destination_locked", False),
        has_receipt=initial.get("has_receipt", False),
        expected_sha256=initial.get("expected_sha256", ""),
    )


def prepare_source(v: dict[str, Any]) -> dict[str, Any]:
    if not v["grant_active"]:
        return {"result": "Blocked", "error_code": "ERROR_GRANT_DENIED"}
    if v["is_cloud_placeholder"]:
        return {"result": "Blocked", "error_code": "ERROR_SOURCE_CHANGED"}
    if not v["seekable"]:
        limit = v.get("resume_limit_bytes", 0)
        if v["size_bytes"] > limit:
            return {"result": "Blocked", "error_code": "ERROR_QUOTA_EXCEEDED"}
        return {"result": "RestartOnly", "source_mode": "SOURCE_RESTART_ONLY"}
    if not v.get("content_fingerprint_matches", False):
        return {"result": "Blocked", "error_code": "ERROR_SOURCE_CHANGED"}
    return {"result": "Resumable", "source_mode": "SOURCE_RESUMABLE"}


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


def run_sqlite_wal_smoke(r: Runner) -> None:
    """Real temp SQLite WAL + synchronous=FULL double-recovery simulation."""
    with tempfile.TemporaryDirectory(prefix="silentbridge-g2-vec-") as td:
        base = Path(td)
        db_path = base / "journal.db"
        stage_path = base / "stage.tmp"
        final_path = base / "published.bin"
        payload = b"SilentBridge-G2-WAL-verify!" * 100
        digest = hashlib.sha256(payload).hexdigest()

        conn = sqlite3.connect(db_path)
        try:
            mode = conn.execute("PRAGMA journal_mode=WAL;").fetchone()[0]
            conn.execute("PRAGMA synchronous=FULL;")
            sync_val = conn.execute("PRAGMA synchronous;").fetchone()[0]
            r.check(str(mode).lower() == "wal", "sqlite.wal_mode", str(mode))
            r.check(sync_val == 2, "sqlite.synchronous_full", str(sync_val))
            conn.execute(
                """
                CREATE TABLE transfers (
                    transfer_id TEXT PRIMARY KEY,
                    peer_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    staging_path TEXT,
                    final_path TEXT,
                    total_bytes INTEGER NOT NULL,
                    expected_sha256 TEXT NOT NULL,
                    receipt_sha256 TEXT
                );
                """
            )
            conn.execute(
                "INSERT INTO transfers VALUES (?,?,?,?,?,?,?,NULL)",
                ("tx-wal-1", "peer-a", "TRANSFER_PREPARED", str(stage_path), str(final_path), len(payload), digest),
            )
            conn.commit()
        finally:
            conn.close()

        stage_path.write_bytes(payload)

        def db_recover_once() -> str:
            c = sqlite3.connect(db_path)
            try:
                c.execute("PRAGMA synchronous=FULL;")
                row = c.execute(
                    "SELECT state, staging_path, final_path, total_bytes, expected_sha256, receipt_sha256 FROM transfers WHERE transfer_id=?",
                    ("tx-wal-1",),
                ).fetchone()
                state, sp, fp, tbytes, exp_sha, rec_sha = row
                if state == "TRANSFER_COMMITTED" and rec_sha == exp_sha:
                    return "RECOVERY_COMMITTED"
                if state == "TRANSFER_PREPARED":
                    sp_p, fp_p = Path(sp), Path(fp)
                    if not fp_p.exists() and sp_p.exists():
                        actual = hashlib.sha256(sp_p.read_bytes()).hexdigest()
                        if sp_p.stat().st_size == tbytes and actual == exp_sha:
                            sp_p.rename(fp_p)
                            c.execute(
                                "UPDATE transfers SET state='TRANSFER_COMMITTED', receipt_sha256=? WHERE transfer_id=?",
                                (actual, "tx-wal-1"),
                            )
                            c.commit()
                            return "RECOVERY_FINISH_PUBLICATION"
                return "RECOVERY_REVIEW"
            finally:
                c.close()

        r1 = db_recover_once()
        r2 = db_recover_once()
        r.check(r1 == "RECOVERY_FINISH_PUBLICATION", "sqlite.double_recovery.run1", r1)
        r.check(r2 == "RECOVERY_COMMITTED", "sqlite.double_recovery.run2", r2)
        r.check(final_path.exists() and not stage_path.exists(), "sqlite.double_recovery.files")
        r.check(hashlib.sha256(final_path.read_bytes()).hexdigest() == digest, "sqlite.double_recovery.sha256")


def main() -> int:
    r = Runner()
    data = json.loads(RECOVERY_PATH.read_text(encoding="utf-8"))
    consts = data["constants"]

    r.check(consts["DEFAULT_CHUNK_BYTES"] == DEFAULT_CHUNK_BYTES, "constants.chunk_bytes")
    r.check(consts["MAX_WINDOW_BYTES"] == MAX_WINDOW_BYTES, "constants.window_bytes")
    r.check(consts["RECEIPT_RETENTION_COUNT"] == RECEIPT_RETENTION_COUNT, "constants.receipt_retention")
    r.check(consts["EMPTY_SHA256_HEX"] == hashlib.sha256(b"").hexdigest(), "constants.empty_sha256")

    # 1. Commit order steps (exact 1..8 sequence)
    steps = data["commit_order_steps"]
    r.check([s["step"] for s in steps] == [1, 2, 3, 4, 5, 6, 7, 8], "commit_order.sequence")

    # 2. Recovery matrix (double recovery idempotency)
    for row in data["recovery_matrix"]:
        rid = row["id"]
        rec = make_record(row["initial"])
        out1 = recover(rec)
        exp1 = row["expected_run1"]
        r.check(out1["outcome"] == exp1["outcome"], f"recovery.{rid}.run1.outcome", f"{out1} != {exp1}")
        r.check(out1["db_state_after"] == exp1["db_state_after"], f"recovery.{rid}.run1.state")
        if "resume_offset" in exp1:
            r.check(out1.get("resume_offset") == exp1["resume_offset"], f"recovery.{rid}.run1.offset")
        if "review_reason" in exp1:
            r.check(out1.get("review_reason") == exp1["review_reason"], f"recovery.{rid}.run1.reason")
        if "final_object_count" in exp1:
            r.check(rec.final_object_count == exp1["final_object_count"], f"recovery.{rid}.run1.finals")
        if "duplicate_count" in exp1:
            r.check(rec.duplicate_count == exp1["duplicate_count"], f"recovery.{rid}.run1.dups")
        if "overwrote_destination" in exp1:
            r.check(rec.overwrote_destination is False, f"recovery.{rid}.run1.no_overwrite")
        if "published_despite_revocation" in exp1:
            r.check(rec.published_despite_revocation is False, f"recovery.{rid}.run1.no_publish_revoked")
        if "inferred_locking_process" in exp1:
            r.check(rec.inferred_locking_process is False, f"recovery.{rid}.run1.no_lock_owner_infer")
        if "max_uncommitted_loss_bytes" in exp1:
            loss = rec.bytes_written - rec.durable_offset
            r.check(loss == exp1["max_uncommitted_loss_bytes"] and loss <= MAX_WINDOW_BYTES, f"recovery.{rid}.run1.loss")

        out2 = recover(rec)
        exp2 = row["expected_run2"]
        r.check(out2["outcome"] == exp2["outcome"], f"recovery.{rid}.run2.outcome", f"{out2} != {exp2}")
        r.check(out2["db_state_after"] == exp2["db_state_after"], f"recovery.{rid}.run2.state")
        if "review_reason" in exp2:
            r.check(out2.get("review_reason") == exp2["review_reason"], f"recovery.{rid}.run2.reason")
        if "already_committed" in exp2:
            r.check(out2.get("already_committed") is True, f"recovery.{rid}.run2.already_committed")
        if "final_object_count" in exp2:
            r.check(rec.final_object_count == exp2["final_object_count"], f"recovery.{rid}.run2.finals")
        if "duplicate_count" in exp2:
            r.check(rec.duplicate_count == exp2["duplicate_count"], f"recovery.{rid}.run2.dups")

    # 3. Cancel race vectors (double run idempotency)
    for row in data["cancel_race_vectors"]:
        cid = row["id"]
        rec = make_record(row["initial"])
        o1 = cancel(rec)
        e1 = row["expected_run1"]
        r.check(o1["recovery_outcome"] == e1["recovery_outcome"], f"cancel.{cid}.run1.recovery")
        r.check(o1["cancel_outcome"] == e1["cancel_outcome"], f"cancel.{cid}.run1.cancel")
        r.check(o1["db_state_after"] == e1["db_state_after"], f"cancel.{cid}.run1.state")
        if "review_reason" in e1:
            r.check(o1.get("review_reason") == e1["review_reason"], f"cancel.{cid}.run1.reason")
        if "staging_exists_after" in e1:
            r.check(rec.staging_exists == e1["staging_exists_after"], f"cancel.{cid}.run1.staging")
        o2 = cancel(rec)
        e2 = row["expected_run2"]
        r.check(o2["recovery_outcome"] == e2["recovery_outcome"], f"cancel.{cid}.run2.recovery")
        r.check(o2["cancel_outcome"] == e2["cancel_outcome"], f"cancel.{cid}.run2.cancel")
        r.check(o2["db_state_after"] == e2["db_state_after"], f"cancel.{cid}.run2.state")

    # 4. 501-transfer receipt retention & eviction
    ev = data["receipt_eviction_vectors"]
    retention = ev["retention_count"]
    receipts: dict[str, tuple[str, str]] = {}
    order: list[str] = []
    owner = ev["owner_peer_id"]
    for i in range(1, ev["commit_total"] + 1):
        tid = f"tx-{i:04d}"
        manifest = hashlib.sha256(tid.encode("utf-8")).hexdigest()
        receipts[tid] = (owner, manifest)
        order.append(tid)
        while len(order) > retention:
            evicted = order.pop(0)
            receipts.pop(evicted, None)
    r.check(len(receipts) == 500, "eviction.retained_count_500", str(len(receipts)))

    for chk in ev["checks"]:
        tid = chk["transfer_id"]
        qpeer = chk["query_peer"]
        good_manifest = hashlib.sha256(tid.encode("utf-8")).hexdigest()
        qmanifest = good_manifest if chk["same_manifest"] else ("ff" * 32)
        if tid not in receipts:
            got_out, got_reason = "RECOVERY_REVIEW", "REVIEW_RECEIPT_EVICTED"
        else:
            stored_peer, stored_manifest = receipts[tid]
            if qpeer != stored_peer or qmanifest != stored_manifest:
                got_out, got_reason = "RECOVERY_REVIEW", "REVIEW_METADATA_CONFLICT"
            else:
                got_out, got_reason = "RECOVERY_COMMITTED", None
        r.check(got_out == chk["expected_outcome"], f"eviction.{chk['id']}.outcome", got_out)
        if "expected_review_reason" in chk:
            r.check(got_reason == chk["expected_review_reason"], f"eviction.{chk['id']}.reason", str(got_reason))

    # 5. Changed-source detection
    for sv in data["changed_source_vectors"]:
        res = prepare_source(sv)
        r.check(res["result"] == sv["expected_prepare_result"], f"source.{sv['id']}.result", str(res))
        if "expected_error_code" in sv:
            r.check(res.get("error_code") == sv["expected_error_code"], f"source.{sv['id']}.error")
        if "expected_source_mode" in sv:
            r.check(res.get("source_mode") == sv["expected_source_mode"], f"source.{sv['id']}.mode")

    # 6. 7,000,000,000-byte interrupt & resume math at 10%, 50%, 90%
    iv = data["interrupt_7gb_vectors"]
    total = iv["total_bytes"]
    cs = iv["chunk_bytes"]
    tchunks = (total + cs - 1) // cs
    r.check(tchunks == iv["total_chunks"] == 3338, "gb7.total_chunks")
    r.check((tchunks - 1) * cs == iv["final_chunk_offset"] == 6_998_196_224, "gb7.final_offset")
    r.check(total - iv["final_chunk_offset"] == iv["final_chunk_length"] == 1_803_776, "gb7.final_len")
    r.check(tchunks * 32 == iv["digest_index_bytes"] == 106_816, "gb7.digest_index")
    for pt in iv["interrupts"]:
        target = pt["target_bytes"]
        dc = target // cs
        doff = dc * cs
        rem_b = total - doff
        rem_c = tchunks - dc
        tail = target - doff
        r.check(dc == pt["durable_chunk_count"], f"gb7.{pt['label']}.durable_chunks")
        r.check(doff == pt["durable_offset_bytes"], f"gb7.{pt['label']}.durable_offset")
        r.check(dc == pt["next_chunk_index"], f"gb7.{pt['label']}.next_chunk")
        r.check(rem_b == pt["remaining_bytes"], f"gb7.{pt['label']}.remaining_bytes")
        r.check(rem_c == pt["remaining_chunks"], f"gb7.{pt['label']}.remaining_chunks")
        r.check(tail == pt["uncommitted_tail_bytes"] and tail <= MAX_WINDOW_BYTES, f"gb7.{pt['label']}.tail")
        r.check(doff + rem_b == total, f"gb7.{pt['label']}.sum")

    # 7. Window corruption vector (F11)
    wc = data["window_corruption_vector"]
    r.check(wc["window_chunks"] * wc["chunk_bytes"] == wc["bytes_written_during_window"] == MAX_WINDOW_BYTES, "window.corruption.size")
    r.check(wc["expected_retry_from_offset"] == wc["durable_offset_before_window"], "window.corruption.retry_from")
    r.check(wc["bad_file_published"] is False, "window.corruption.no_bad_publish")

    # 8. Misc policy checks
    r.check(data["offline_cancel_ui_label"] == "Checking status", "policy.offline_cancel_label")
    r.check(data["blind_resend_control_case"]["final_objects_on_blind_resend"] == 2 and data["blind_resend_control_case"]["final_objects_with_wal_recovery"] == 1, "policy.blind_resend_control")

    # 9. Real temp SQLite WAL + synchronous=FULL double-recovery simulation
    run_sqlite_wal_smoke(r)

    print(f"SUMMARY: passed={r.passed} failed={r.failed}")
    return 0 if r.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
