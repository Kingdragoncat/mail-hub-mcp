"""Safety guards: strict per-send human approval and hard-delete policy enforcement."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from mail_hub.config import AccountConfig
from mail_hub.models import DraftSnapshot, MailHubError, PendingSendRecord
from mail_hub.providers.base import MailProvider
from mail_hub.state_store import StateStore, utc_now_iso


def compute_draft_hash(account_id: str, snapshot: DraftSnapshot) -> str:
    """Compute canonical SHA-256 hash over the immutable contents of a draft."""
    canonical = {
        "account_id": account_id,
        "from_addr": snapshot.from_addr.strip().lower(),
        "to": sorted(addr.strip().lower() for addr in snapshot.to if addr.strip()),
        "cc": sorted(addr.strip().lower() for addr in snapshot.cc if addr.strip()),
        "bcc": sorted(addr.strip().lower() for addr in snapshot.bcc if addr.strip()),
        "subject": snapshot.subject,
        "body_text": snapshot.body_text,
        "body_html": snapshot.body_html or "",
        "in_reply_to": snapshot.in_reply_to or "",
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def enforce_delete_policy(account_cfg: AccountConfig, permanent: bool) -> None:
    """Reject permanent deletion unless explicitly enabled for this account."""
    if permanent and not account_cfg.allow_hard_delete:
        raise MailHubError(
            "HARD_DELETE_DISABLED",
            f"Permanent deletion is disabled for account '{account_cfg.id}'. Use permanent=false to move to Trash.",
        )


def _is_expired(expires_at_iso: str) -> bool:
    exp = datetime.fromisoformat(expires_at_iso)
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) >= exp


class ApprovalService:
    """Manages strict single-use, hash-verified per-send approval records."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    def request_send_approval(
        self,
        account_id: str,
        draft_id: str,
        provider: MailProvider,
        approval_base_url: str,
        ttl_minutes: int = 15,
    ) -> dict[str, Any]:
        snapshot = provider.get_draft(draft_id)
        content_hash = compute_draft_hash(account_id, snapshot)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(minutes=ttl_minutes)
        approval_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)

        record = PendingSendRecord(
            approval_id=approval_id,
            csrf_token=csrf_token,
            account_id=account_id,
            draft_id=draft_id,
            content_hash=content_hash,
            snapshot=snapshot,
            status="pending",
            created_at=now.isoformat(),
            expires_at=expires.isoformat(),
        )
        self.store.create_pending_send(record)
        self.store.log_audit(
            actor="mcp",
            action="request_send_approval",
            status="pending",
            account_id=account_id,
            target_id=draft_id,
            detail={"approval_id": approval_id, "to": snapshot.to, "subject": snapshot.subject},
        )

        base = approval_base_url.rstrip("/")
        body_preview = (snapshot.body_text or "")[:200]
        return {
            "approval_id": approval_id,
            "status": "pending",
            "expires_at": record.expires_at,
            "approval_url": f"{base}/approve/{approval_id}",
            "preview": {
                "account_id": account_id,
                "from": snapshot.from_addr,
                "to": snapshot.to,
                "cc": snapshot.cc,
                "bcc": snapshot.bcc,
                "subject": snapshot.subject,
                "body_preview": body_preview,
            },
        }

    def get_send_status(self, approval_id: str) -> dict[str, Any]:
        record = self.store.get_pending_send(approval_id)
        if record is None:
            raise MailHubError("NOT_FOUND", f"Approval request '{approval_id}' was not found.")

        if record.status == "pending" and _is_expired(record.expires_at):
            self.store.transition_pending_send(
                approval_id,
                expected_status="pending",
                new_status="expired",
                decided_at=utc_now_iso(),
            )
            record = self.store.get_pending_send(approval_id) or record

        return {
            "approval_id": record.approval_id,
            "account_id": record.account_id,
            "draft_id": record.draft_id,
            "status": record.status,
            "created_at": record.created_at,
            "expires_at": record.expires_at,
            "decided_at": record.decided_at,
            "sent_message_id": record.sent_message_id,
            "error_message": record.error_message,
            "subject": record.snapshot.subject,
            "to": record.snapshot.to,
        }

    def get_review_record(self, approval_id: str) -> PendingSendRecord:
        """Return full record (for server-rendered human approval page only)."""
        record = self.store.get_pending_send(approval_id)
        if record is None:
            raise MailHubError("NOT_FOUND", f"Approval request '{approval_id}' was not found.")
        if record.status == "pending" and _is_expired(record.expires_at):
            self.store.transition_pending_send(
                approval_id,
                expected_status="pending",
                new_status="expired",
                decided_at=utc_now_iso(),
            )
            record = self.store.get_pending_send(approval_id) or record
        return record

    def approve_and_send(
        self,
        approval_id: str,
        csrf_token: str,
        provider: MailProvider,
    ) -> PendingSendRecord:
        record = self.get_review_record(approval_id)
        if not hmac.compare_digest(record.csrf_token, csrf_token or ""):
            raise MailHubError("AUTH_FAILED", "Invalid CSRF token for send approval.")

        if record.status == "expired":
            raise MailHubError("APPROVAL_EXPIRED", "This approval request has expired.")
        if record.status != "pending":
            raise MailHubError(
                "APPROVAL_ALREADY_DECIDED",
                f"This approval request already has status '{record.status}'.",
            )

        # Re-fetch draft and verify content hash to prevent TOCTOU tampering.
        try:
            current_snapshot = provider.get_draft(record.draft_id)
        except MailHubError as exc:
            if exc.code == "NOT_FOUND":
                self.store.transition_pending_send(
                    approval_id,
                    expected_status="pending",
                    new_status="invalidated",
                    decided_at=utc_now_iso(),
                    error_message="Draft was deleted before approval.",
                )
                raise MailHubError(
                    "APPROVAL_HASH_MISMATCH",
                    "Draft no longer exists on the server; approval invalidated.",
                ) from exc
            raise

        current_hash = compute_draft_hash(record.account_id, current_snapshot)
        if not hmac.compare_digest(current_hash, record.content_hash):
            self.store.transition_pending_send(
                approval_id,
                expected_status="pending",
                new_status="invalidated",
                decided_at=utc_now_iso(),
                error_message="Draft contents changed after approval was requested.",
            )
            self.store.log_audit(
                actor="human",
                action="approve_and_send",
                status="invalidated",
                account_id=record.account_id,
                target_id=record.draft_id,
                detail={"approval_id": approval_id, "reason": "hash_mismatch"},
            )
            raise MailHubError(
                "APPROVAL_HASH_MISMATCH",
                "Draft was modified after approval was requested; send aborted.",
            )

        if not self.store.transition_pending_send(
            approval_id,
            expected_status="pending",
            new_status="sending",
        ):
            raise MailHubError(
                "APPROVAL_ALREADY_DECIDED",
                "This approval request was already claimed.",
            )

        try:
            send_res = provider.send_draft(record.draft_id, current_snapshot)
        except Exception as exc:
            msg = exc.message if isinstance(exc, MailHubError) else str(exc)
            self.store.transition_pending_send(
                approval_id,
                expected_status="sending",
                new_status="failed",
                decided_at=utc_now_iso(),
                error_message=msg,
            )
            self.store.log_audit(
                actor="human",
                action="approve_and_send",
                status="failed",
                account_id=record.account_id,
                target_id=record.draft_id,
                detail={"approval_id": approval_id, "error": msg},
            )
            if isinstance(exc, MailHubError):
                raise
            raise MailHubError("PROVIDER_ERROR", f"Failed to send draft: {exc}") from exc

        self.store.transition_pending_send(
            approval_id,
            expected_status="sending",
            new_status="sent",
            decided_at=send_res.sent_at_iso,
            sent_message_id=send_res.sent_message_id,
        )
        self.store.log_audit(
            actor="human",
            action="approve_and_send",
            status="sent",
            account_id=record.account_id,
            target_id=record.draft_id,
            detail={
                "approval_id": approval_id,
                "sent_message_id": send_res.sent_message_id,
                "to": current_snapshot.to,
                "subject": current_snapshot.subject,
            },
        )
        return self.store.get_pending_send(approval_id) or record

    def reject_send(self, approval_id: str, csrf_token: str) -> PendingSendRecord:
        record = self.get_review_record(approval_id)
        if not hmac.compare_digest(record.csrf_token, csrf_token or ""):
            raise MailHubError("AUTH_FAILED", "Invalid CSRF token for send rejection.")

        if record.status == "expired":
            raise MailHubError("APPROVAL_EXPIRED", "This approval request has already expired.")
        if record.status != "pending":
            raise MailHubError(
                "APPROVAL_ALREADY_DECIDED",
                f"This approval request already has status '{record.status}'.",
            )

        if not self.store.transition_pending_send(
            approval_id,
            expected_status="pending",
            new_status="rejected",
            decided_at=utc_now_iso(),
        ):
            raise MailHubError(
                "APPROVAL_ALREADY_DECIDED",
                "This approval request was already decided.",
            )

        self.store.log_audit(
            actor="human",
            action="reject_send",
            status="rejected",
            account_id=record.account_id,
            target_id=record.draft_id,
            detail={"approval_id": approval_id},
        )
        return self.store.get_pending_send(approval_id) or record
