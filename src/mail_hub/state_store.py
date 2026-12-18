"""Thread-safe SQLite state store for pending sends, audit log, and deadline worker."""

from __future__ import annotations

import hashlib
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


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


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

                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret_hash TEXT,
                    client_name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    code_challenge_method TEXT NOT NULL,
                    resource TEXT,
                    scope TEXT,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    token_type TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    resource TEXT,
                    scope TEXT,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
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

    # ---- OAuth 2.1 persistence ----

    def create_oauth_client(
        self,
        client_id: str,
        client_name: str,
        redirect_uris: list[str],
        token_endpoint_auth_method: str,
        client_secret_hash: str | None = None,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO oauth_clients (
                    client_id, client_secret_hash, client_name,
                    redirect_uris_json, token_endpoint_auth_method, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    client_id,
                    client_secret_hash,
                    client_name,
                    json.dumps(redirect_uris),
                    token_endpoint_auth_method,
                    utc_now_iso(),
                ),
            )

    def get_oauth_client(self, client_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "client_id": row["client_id"],
                "client_secret_hash": row["client_secret_hash"],
                "client_name": row["client_name"],
                "redirect_uris": json.loads(row["redirect_uris_json"]),
                "token_endpoint_auth_method": row["token_endpoint_auth_method"],
                "created_at": row["created_at"],
            }

    def create_oauth_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        resource: str | None,
        scope: str | None,
        expires_at: str,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO oauth_codes (
                    code, client_id, redirect_uri, code_challenge,
                    code_challenge_method, resource, scope, expires_at, used
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    code,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    resource,
                    scope,
                    expires_at,
                ),
            )

    def consume_oauth_code(self, code: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM oauth_codes WHERE code = ? AND used = 0",
                (code,),
            ).fetchone()
            if row is None:
                return None
            cur = con.execute(
                "UPDATE oauth_codes SET used = 1 WHERE code = ? AND used = 0",
                (code,),
            )
            if cur.rowcount != 1:
                return None
            return dict(row)

    def store_oauth_token(
        self,
        raw_token: str,
        token_type: str,
        client_id: str,
        resource: str | None,
        scope: str | None,
        expires_at: str,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO oauth_tokens (
                    token_hash, token_type, client_id, resource, scope, expires_at, revoked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    hash_token(raw_token),
                    token_type,
                    client_id,
                    resource,
                    scope,
                    expires_at,
                    utc_now_iso(),
                ),
            )

    def validate_oauth_token(self, raw_token: str, token_type: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM oauth_tokens WHERE token_hash = ? AND token_type = ? AND revoked = 0",
                (hash_token(raw_token), token_type),
            ).fetchone()
            if row is None:
                return None
            expires_at = datetime.fromisoformat(row["expires_at"])
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) >= expires_at:
                return None
            return dict(row)

    def revoke_oauth_token(self, raw_token: str) -> None:
        with self._connect() as con:
            con.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?",
                (hash_token(raw_token),),
            )
