"""Thread-safe SQLite state store for pending sends, audit log, and deadline worker."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from mail_hub.models import DraftSnapshot, PendingSendRecord


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class StateStore:
    """SQLite persistence backing per-send approvals, audit logs, and worker dedup."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            con = sqlite3.connect(self.db_path, timeout=15, check_same_thread=False)
            con.row_factory = sqlite3.Row
            try:
                con.execute("PRAGMA journal_mode=WAL;")
                con.execute("PRAGMA foreign_keys=ON;")
                yield con
                con.commit()
            except Exception:
                con.rollback()
                raise
            finally:
                con.close()

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS pending_sends (
                    approval_id TEXT PRIMARY KEY,
                    csrf_token TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    draft_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_at TEXT,
                    sent_message_id TEXT,
                    error_message TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    account_id TEXT,
                    target_id TEXT,
                    status TEXT NOT NULL,
                    detail_json TEXT
                );

                CREATE TABLE IF NOT EXISTS processed_deadlines (
                    msg_key TEXT PRIMARY KEY,
                    processed_at TEXT NOT NULL,
                    events_found INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS created_deadline_events (
                    dedup_key TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    start_date TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _row_to_pending_send(row: sqlite3.Row) -> PendingSendRecord:
        snapshot = DraftSnapshot.model_validate_json(row["snapshot_json"])
        return PendingSendRecord(
            approval_id=row["approval_id"],
            csrf_token=row["csrf_token"],
            account_id=row["account_id"],
            draft_id=row["draft_id"],
            content_hash=row["content_hash"],
            snapshot=snapshot,
            status=row["status"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row["decided_at"],
            sent_message_id=row["sent_message_id"],
            error_message=row["error_message"],
        )

    def create_pending_send(self, record: PendingSendRecord) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO pending_sends (
                    approval_id, csrf_token, account_id, draft_id, content_hash,
                    snapshot_json, status, created_at, expires_at,
                    decided_at, sent_message_id, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.approval_id,
                    record.csrf_token,
                    record.account_id,
                    record.draft_id,
                    record.content_hash,
                    record.snapshot.model_dump_json(),
                    record.status,
                    record.created_at,
                    record.expires_at,
                    record.decided_at,
                    record.sent_message_id,
                    record.error_message,
                ),
            )

    def get_pending_send(self, approval_id: str) -> PendingSendRecord | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM pending_sends WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return self._row_to_pending_send(row) if row else None

    def transition_pending_send(
        self,
        approval_id: str,
        expected_status: str,
        new_status: str,
        decided_at: str | None = None,
        sent_message_id: str | None = None,
        error_message: str | None = None,
    ) -> bool:
        """Atomically transition a pending send only if its current status matches expected_status."""
        with self._connect() as con:
            cur = con.execute(
                """
                UPDATE pending_sends
                SET status = ?,
                    decided_at = COALESCE(?, decided_at),
                    sent_message_id = COALESCE(?, sent_message_id),
                    error_message = COALESCE(?, error_message)
                WHERE approval_id = ? AND status = ?
                """,
                (
                    new_status,
                    decided_at,
                    sent_message_id,
                    error_message,
                    approval_id,
                    expected_status,
                ),
            )
            return cur.rowcount == 1

    def log_audit(
        self,
        actor: str,
        action: str,
        status: str,
        account_id: str | None = None,
        target_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO audit_log (timestamp, actor, action, account_id, target_id, status, detail_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now_iso(),
                    actor,
                    action,
                    account_id,
                    target_id,
                    status,
                    json.dumps(detail or {}, sort_keys=True),
                ),
            )

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def is_deadline_message_processed(self, msg_key: str) -> bool:
        with self._connect() as con:
            row = con.execute(
                "SELECT 1 FROM processed_deadlines WHERE msg_key = ?",
                (msg_key,),
            ).fetchone()
            return row is not None

    def mark_deadline_message_processed(self, msg_key: str, events_found: int) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT OR REPLACE INTO processed_deadlines (msg_key, processed_at, events_found)
                VALUES (?, ?, ?)
                """,
                (msg_key, utc_now_iso(), events_found),
            )

    def is_deadline_event_created(self, dedup_key: str) -> bool:
        with self._connect() as con:
            row = con.execute(
                "SELECT 1 FROM created_deadline_events WHERE dedup_key = ?",
                (dedup_key,),
            ).fetchone()
            return row is not None

    def mark_deadline_event_created(self, dedup_key: str, title: str, start_date: str) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT OR REPLACE INTO created_deadline_events (dedup_key, title, start_date, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (dedup_key, title, start_date, utc_now_iso()),
            )
