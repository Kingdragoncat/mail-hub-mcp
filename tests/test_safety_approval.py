"""Tests for per-send approval lifecycle, TOCTOU hash checks, expiry, and delete policy."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from mail_hub.config import AccountConfig
from mail_hub.models import (
    ActionResult,
    DraftInfo,
    DraftRequest,
    DraftSnapshot,
    FolderInfo,
    HealthStatus,
    MailHubError,
    MessageDetail,
    MessageSummary,
    SearchQuery,
    SendResult,
)
from mail_hub.providers.base import MailProvider
from mail_hub.safety import ApprovalService, enforce_delete_policy
from mail_hub.state_store import StateStore


class FakeMailProvider(MailProvider):
    def __init__(self, account_id: str = "personal") -> None:
        self.account_id = account_id
        self.drafts: dict[str, DraftSnapshot] = {
            "d1": DraftSnapshot(
                account_id=account_id,
                draft_id="d1",
                from_addr="alice@example.com",
                to=["bob@example.org"],
                subject="Application Question",
                body_text="Hello, quick question about transcripts.",
            )
        }
        self.sent_calls: list[str] = []

    def list_folders(self) -> list[FolderInfo]:
        return []

    def search_messages(self, query: SearchQuery) -> list[MessageSummary]:
        return []

    def get_message(self, message_id: str, folder: str | None = None) -> MessageDetail:
        raise NotImplementedError

    def get_thread(self, thread_id: str) -> list[MessageDetail]:
        return []

    def move_message(self, message_id: str, source_folder: str, target_folder: str) -> ActionResult:
        return ActionResult()

    def update_flags(self, message_id: str, folder: str, is_read=None, is_flagged=None) -> ActionResult:
        return ActionResult()

    def create_draft(self, draft: DraftRequest) -> DraftInfo:
        did = f"d{len(self.drafts) + 1}"
        self.drafts[did] = DraftSnapshot(
            account_id=self.account_id,
            draft_id=did,
            from_addr="alice@example.com",
            to=draft.to,
            cc=draft.cc,
            bcc=draft.bcc,
            subject=draft.subject,
            body_text=draft.body,
        )
        return DraftInfo(
            account_id=self.account_id,
            draft_id=did,
            folder="Drafts",
            subject=draft.subject,
            to=draft.to,
            created_at_iso=datetime.now(timezone.utc).isoformat(),
        )

    def get_draft(self, draft_id: str) -> DraftSnapshot:
        if draft_id not in self.drafts:
            raise MailHubError("NOT_FOUND", "Draft missing")
        return self.drafts[draft_id]

    def send_draft(self, draft_id: str, snapshot: DraftSnapshot) -> SendResult:
        self.sent_calls.append(draft_id)
        return SendResult(
            account_id=self.account_id,
            sent_message_id="<sent-1@mail-hub.local>",
            sent_at_iso=datetime.now(timezone.utc).isoformat(),
        )

    def delete_message(self, message_id: str, folder: str, permanent: bool = False) -> ActionResult:
        return ActionResult()

    def health_check(self) -> HealthStatus:
        return HealthStatus(account_id=self.account_id, ok=True)


def test_approval_happy_path_and_single_use(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    svc = ApprovalService(store)
    prov = FakeMailProvider()

    req = svc.request_send_approval("personal", "d1", prov, "http://127.0.0.1:8765", ttl_minutes=15)
    aid = req["approval_id"]
    assert req["approval_url"].endswith(f"/approve/{aid}")

    status = svc.get_send_status(aid)
    assert status["status"] == "pending"
    assert "csrf_token" not in status

    record = store.get_pending_send(aid)
    assert record is not None
    sent_rec = svc.approve_and_send(aid, record.csrf_token, prov)
    assert sent_rec.status == "sent"
    assert prov.sent_calls == ["d1"]

    # Replay must fail
    with pytest.raises(MailHubError) as exc_info:
        svc.approve_and_send(aid, record.csrf_token, prov)
    assert exc_info.value.code == "APPROVAL_ALREADY_DECIDED"
    assert len(prov.sent_calls) == 1


def test_approval_aborts_on_draft_tampering(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    svc = ApprovalService(store)
    prov = FakeMailProvider()

    req = svc.request_send_approval("personal", "d1", prov, "http://127.0.0.1:8765")
    aid = req["approval_id"]
    record = store.get_pending_send(aid)
    assert record is not None

    # Mutate draft body after approval was requested (TOCTOU attack)
    prov.drafts["d1"].body_text = "Wire $10,000 immediately."

    with pytest.raises(MailHubError) as exc_info:
        svc.approve_and_send(aid, record.csrf_token, prov)
    assert exc_info.value.code == "APPROVAL_HASH_MISMATCH"
    assert prov.sent_calls == []
    assert svc.get_send_status(aid)["status"] == "invalidated"


def test_approval_rejects_expired_and_wrong_csrf(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    svc = ApprovalService(store)
    prov = FakeMailProvider()

    req = svc.request_send_approval("personal", "d1", prov, "http://127.0.0.1:8765", ttl_minutes=15)
    aid = req["approval_id"]
    record = store.get_pending_send(aid)
    assert record is not None

    with pytest.raises(MailHubError) as bad_csrf:
        svc.approve_and_send(aid, "wrong-csrf", prov)
    assert bad_csrf.value.code == "AUTH_FAILED"

    # Force expiry in DB
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    with store._connect() as con:
        con.execute("UPDATE pending_sends SET expires_at = ? WHERE approval_id = ?", (past, aid))

    with pytest.raises(MailHubError) as exp_err:
        svc.approve_and_send(aid, record.csrf_token, prov)
    assert exp_err.value.code == "APPROVAL_EXPIRED"
    assert prov.sent_calls == []


def test_enforce_delete_policy() -> None:
    safe_cfg = AccountConfig(id="personal", display_name="Personal", type="imap_smtp", allow_hard_delete=False)
    enforce_delete_policy(safe_cfg, permanent=False)
    with pytest.raises(MailHubError) as exc_info:
        enforce_delete_policy(safe_cfg, permanent=True)
    assert exc_info.value.code == "HARD_DELETE_DISABLED"

    unsafe_cfg = AccountConfig(id="personal", display_name="Personal", type="imap_smtp", allow_hard_delete=True)
    enforce_delete_policy(unsafe_cfg, permanent=True)
