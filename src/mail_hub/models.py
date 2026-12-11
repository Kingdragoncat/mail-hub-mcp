"""Shared domain models and structured errors for Mail Hub MCP."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


ErrorCode = Literal[
    "ACCOUNT_NOT_FOUND",
    "CAPABILITY_UNSUPPORTED",
    "AUTH_FAILED",
    "NOT_FOUND",
    "APPROVAL_EXPIRED",
    "APPROVAL_ALREADY_DECIDED",
    "APPROVAL_HASH_MISMATCH",
    "HARD_DELETE_DISABLED",
    "PROVIDER_ERROR",
]


class MailHubError(Exception):
    """Structured domain error returned cleanly by MCP tools and HTTP handlers."""

    def __init__(self, code: ErrorCode, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code: ErrorCode = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return {"error": payload}


class HealthStatus(BaseModel):
    account_id: str
    ok: bool
    message: str = "ok"


class AccountSummary(BaseModel):
    id: str
    display_name: str
    type: str
    email: str = ""
    capabilities: list[str] = Field(default_factory=list)
    allow_hard_delete: bool = False
    health: HealthStatus | None = None


class FolderInfo(BaseModel):
    name: str
    path: str
    unread_count: int | None = None
    total_count: int | None = None


class SearchQuery(BaseModel):
    folder: str | None = None
    from_addr: str | None = None
    subject: str | None = None
    query: str | None = None
    unread_only: bool = False
    since_iso: str | None = None
    limit: int = 25


class MessageSummary(BaseModel):
    account_id: str
    message_id: str
    thread_id: str | None = None
    folder: str
    from_addr: str
    from_name: str = ""
    to: list[str] = Field(default_factory=list)
    subject: str = ""
    date_iso: str = ""
    is_read: bool = False
    is_flagged: bool = False
    snippet: str = ""


class AttachmentInfo(BaseModel):
    filename: str
    content_type: str = "application/octet-stream"
    size_bytes: int = 0


class MessageDetail(BaseModel):
    account_id: str
    message_id: str
    thread_id: str | None = None
    folder: str
    from_addr: str
    from_name: str = ""
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    subject: str = ""
    date_iso: str = ""
    rfc_message_id: str | None = None
    in_reply_to: str | None = None
    is_read: bool = False
    is_flagged: bool = False
    body_text: str = ""
    body_html: str | None = None
    attachments: list[AttachmentInfo] = Field(default_factory=list)


class DraftRequest(BaseModel):
    to: list[str]
    subject: str
    body: str
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)
    html: bool = False
    reply_to_message_id: str | None = None


class DraftInfo(BaseModel):
    account_id: str
    draft_id: str
    folder: str
    subject: str
    to: list[str]
    created_at_iso: str


class DraftSnapshot(BaseModel):
    account_id: str
    draft_id: str
    from_addr: str
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)
    subject: str = ""
    body_text: str = ""
    body_html: str | None = None
    in_reply_to: str | None = None


class SendResult(BaseModel):
    account_id: str
    sent_message_id: str
    sent_at_iso: str


class PendingSendRecord(BaseModel):
    approval_id: str
    csrf_token: str
    account_id: str
    draft_id: str
    content_hash: str
    snapshot: DraftSnapshot
    status: Literal["pending", "sending", "sent", "rejected", "expired", "invalidated", "failed"]
    created_at: str
    expires_at: str
    decided_at: str | None = None
    sent_message_id: str | None = None
    error_message: str | None = None


class CalendarInfo(BaseModel):
    account_id: str
    calendar_id: str
    name: str
    read_only: bool = False
    timezone: str = "UTC"


class CalendarEvent(BaseModel):
    account_id: str
    calendar_id: str
    event_id: str
    title: str
    start_iso: str
    end_iso: str
    all_day: bool = False
    location: str = ""
    description: str = ""
    etag: str | None = None


class CalendarEventInput(BaseModel):
    title: str
    start_iso: str
    end_iso: str
    all_day: bool = False
    location: str = ""
    description: str = ""
    reminder_minutes: list[int] | None = None


class CalendarEventPatch(BaseModel):
    title: str | None = None
    start_iso: str | None = None
    end_iso: str | None = None
    all_day: bool | None = None
    location: str | None = None
    description: str | None = None
    reminder_minutes: list[int] | None = None


class ActionResult(BaseModel):
    ok: bool = True
    message: str = "ok"
    details: dict[str, Any] = Field(default_factory=dict)
