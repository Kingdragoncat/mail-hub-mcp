"""Google OAuth 2.0 MailProvider + CalendarProvider (Gmail REST v1 + Calendar REST v3)."""

from __future__ import annotations

import base64
import email
import email.policy
import email.utils
import json
import os
import time
import urllib.parse
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx

from mail_hub.config import AccountConfig
from mail_hub.models import (
    ActionResult,
    CalendarEvent,
    CalendarEventInput,
    CalendarEventPatch,
    CalendarInfo,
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
from mail_hub.providers.base import CalendarProvider, MailProvider
from mail_hub.providers.imap_smtp import _extract_bodies_and_attachments, _parse_addresses, _parse_date_iso

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
CALENDAR_API = "https://www.googleapis.com/calendar/v3"
GOOGLE_SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/calendar.events",
    "https://www.googleapis.com/auth/calendar.readonly",
]


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(val: str) -> bytes:
    padded = val + "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


class GoogleProvider(MailProvider, CalendarProvider):
    """Unified Gmail + Google Calendar provider backed by OAuth 2.0 refresh tokens."""

    def __init__(
        self,
        config: AccountConfig,
        data_dir: Path,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config
        self.account_id = config.id
        self.data_dir = Path(data_dir)
        self._client = client or httpx.Client(timeout=30.0)
        self.token_path = (
            Path(config.token_file)
            if config.token_file
            else self.data_dir / "tokens" / f"{self.account_id}.json"
        )

    def _load_token_data(self) -> dict[str, Any]:
        if not self.token_path.exists():
            raise MailHubError(
                "AUTH_FAILED",
                f"Google OAuth token not found for '{self.account_id}' at {self.token_path}. Run 'mail-hub auth-google {self.account_id}'.",
            )
        return json.loads(self.token_path.read_text(encoding="utf-8"))

    def _save_token_data(self, data: dict[str, Any]) -> None:
        self.token_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.token_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.token_path)
        try:
            os.chmod(self.token_path, 0o600)
        except OSError:
            pass

    def _get_access_token(self) -> str:
        tok = self._load_token_data()
        access = tok.get("access_token", "")
        expires_at = float(tok.get("expires_at", 0))
        if access and time.time() < expires_at - 60:
            return access

        refresh_token = tok.get("refresh_token")
        if not refresh_token:
            raise MailHubError("AUTH_FAILED", f"Missing refresh_token for '{self.account_id}'.")
        if not (self.config.client_id and self.config.client_secret):
            raise MailHubError("AUTH_FAILED", f"Missing Google client_id/client_secret for '{self.account_id}'.")

        resp = self._client.post(
            GOOGLE_TOKEN_URL,
            data={
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
        )
        if resp.status_code != 200:
            raise MailHubError("AUTH_FAILED", f"Google token refresh failed ({resp.status_code}): {resp.text[:200]}")

        refreshed = resp.json()
        tok["access_token"] = refreshed["access_token"]
        tok["expires_at"] = time.time() + int(refreshed.get("expires_in", 3600))
        self._save_token_data(tok)
        return tok["access_token"]

    def _request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        headers = dict(kwargs.pop("headers", {}))
        headers["Authorization"] = f"Bearer {self._get_access_token()}"
        resp = self._client.request(method, url, headers=headers, **kwargs)
        if resp.status_code == 401:
            raise MailHubError("AUTH_FAILED", f"Google API unauthorized for '{self.account_id}'.")
        if resp.status_code == 404:
            raise MailHubError("NOT_FOUND", f"Google API resource not found: {url}")
        if resp.status_code >= 400:
            raise MailHubError("PROVIDER_ERROR", f"Google API error ({resp.status_code}): {resp.text[:250]}")
        if resp.status_code == 204 or not resp.text:
            return {}
        return resp.json()

    # ---- MailProvider ----

    def list_folders(self) -> list[FolderInfo]:
        data = self._request("GET", f"{GMAIL_API}/labels")
        return [
            FolderInfo(
                name=lbl.get("name", lbl["id"]),
                path=lbl["id"],
                unread_count=lbl.get("messagesUnread"),
                total_count=lbl.get("messagesTotal"),
            )
            for lbl in data.get("labels", [])
        ]

    def search_messages(self, query: SearchQuery) -> list[MessageSummary]:
        q_parts: list[str] = []
        if query.from_addr:
            q_parts.append(f"from:{query.from_addr}")
        if query.subject:
            q_parts.append(f"subject:({query.subject})")
        if query.query:
            q_parts.append(query.query)
        if query.unread_only:
            q_parts.append("is:unread")
        if query.since_iso:
            q_parts.append(f"after:{query.since_iso[:10].replace('-', '/')}")

        params: dict[str, Any] = {"maxResults": max(1, min(query.limit, 100))}
        if q_parts:
            params["q"] = " ".join(q_parts)
        if query.folder:
            params["labelIds"] = query.folder

        listed = self._request("GET", f"{GMAIL_API}/messages", params=params)
        summaries: list[MessageSummary] = []
        for item in listed.get("messages", [])[: query.limit]:
            meta = self._request(
                "GET",
                f"{GMAIL_API}/messages/{item['id']}",
                params={"format": "metadata", "metadataHeaders": ["From", "To", "Subject", "Date"]},
            )
            hdrs = {
                h["name"].lower(): h["value"]
                for h in (meta.get("payload") or {}).get("headers", [])
            }
            from_name, from_addr = email.utils.parseaddr(hdrs.get("from", ""))
            labels = set(meta.get("labelIds", []))
            summaries.append(
                MessageSummary(
                    account_id=self.account_id,
                    message_id=item["id"],
                    thread_id=meta.get("threadId"),
                    folder=query.folder or ("INBOX" if "INBOX" in labels else next(iter(labels), "")),
                    from_addr=from_addr,
                    from_name=from_name,
                    to=_parse_addresses(hdrs.get("to")),
                    subject=hdrs.get("subject", ""),
                    date_iso=_parse_date_iso(hdrs.get("date")),
                    is_read="UNREAD" not in labels,
                    is_flagged="STARRED" in labels,
                    snippet=meta.get("snippet", ""),
                )
            )
        return summaries

    def _parse_gmail_raw(self, raw_msg: dict[str, Any]) -> MessageDetail:
        raw_bytes = _b64url_decode(raw_msg["raw"])
        parsed = email.message_from_bytes(raw_bytes, policy=email.policy.default)
        from_name, from_addr = email.utils.parseaddr(parsed.get("From", ""))
        body_text, body_html, attachments = _extract_bodies_and_attachments(parsed)
        labels = set(raw_msg.get("labelIds", []))
        return MessageDetail(
            account_id=self.account_id,
            message_id=raw_msg["id"],
            thread_id=raw_msg.get("threadId"),
            folder="INBOX" if "INBOX" in labels else next(iter(labels), ""),
            from_addr=from_addr,
            from_name=from_name,
            to=_parse_addresses(parsed.get("To")),
            cc=_parse_addresses(parsed.get("Cc")),
            subject=parsed.get("Subject", ""),
            date_iso=_parse_date_iso(parsed.get("Date")),
            rfc_message_id=(parsed.get("Message-ID") or "").strip() or None,
            in_reply_to=(parsed.get("In-Reply-To") or "").strip() or None,
            is_read="UNREAD" not in labels,
            is_flagged="STARRED" in labels,
            body_text=body_text,
            body_html=body_html,
            attachments=attachments,
        )

    def get_message(self, message_id: str, folder: str | None = None) -> MessageDetail:
        raw_msg = self._request("GET", f"{GMAIL_API}/messages/{message_id}", params={"format": "raw"})
        return self._parse_gmail_raw(raw_msg)

    def get_thread(self, thread_id: str) -> list[MessageDetail]:
        data = self._request("GET", f"{GMAIL_API}/threads/{thread_id}", params={"format": "raw"})
        return [self._parse_gmail_raw(m) for m in data.get("messages", [])]

    def move_message(self, message_id: str, source_folder: str, target_folder: str) -> ActionResult:
        body: dict[str, Any] = {"addLabelIds": [target_folder]}
        if source_folder and source_folder != target_folder:
            body["removeLabelIds"] = [source_folder]
        self._request("POST", f"{GMAIL_API}/messages/{message_id}/modify", json=body)
        return ActionResult(ok=True, message=f"Moved '{message_id}' to '{target_folder}'.")

    def update_flags(
        self,
        message_id: str,
        folder: str,
        is_read: bool | None = None,
        is_flagged: bool | None = None,
    ) -> ActionResult:
        add_ids: list[str] = []
        remove_ids: list[str] = []
        if is_read is True:
            remove_ids.append("UNREAD")
        elif is_read is False:
            add_ids.append("UNREAD")
        if is_flagged is True:
            add_ids.append("STARRED")
        elif is_flagged is False:
            remove_ids.append("STARRED")
        self._request(
            "POST",
            f"{GMAIL_API}/messages/{message_id}/modify",
            json={"addLabelIds": add_ids, "removeLabelIds": remove_ids},
        )
        return ActionResult(ok=True, message="Updated Gmail labels.")

    def create_draft(self, draft: DraftRequest) -> DraftInfo:
        msg = EmailMessage()
        msg["From"] = self.config.email
        msg["To"] = ", ".join(draft.to)
        if draft.cc:
            msg["Cc"] = ", ".join(draft.cc)
        if draft.bcc:
            msg["Bcc"] = ", ".join(draft.bcc)
        msg["Subject"] = draft.subject
        thread_id: str | None = None
        if draft.reply_to_message_id:
            parent = self.get_message(draft.reply_to_message_id)
            thread_id = parent.thread_id
            if parent.rfc_message_id:
                msg["In-Reply-To"] = parent.rfc_message_id
                msg["References"] = parent.rfc_message_id
        if draft.html:
            msg.set_content("This email requires an HTML-capable client.")
            msg.add_alternative(draft.body, subtype="html")
        else:
            msg.set_content(draft.body)

        message_payload: dict[str, Any] = {"raw": _b64url_encode(msg.as_bytes())}
        if thread_id:
            message_payload["threadId"] = thread_id

        res = self._request("POST", f"{GMAIL_API}/drafts", json={"message": message_payload})
        return DraftInfo(
            account_id=self.account_id,
            draft_id=res["id"],
            folder="DRAFT",
            subject=draft.subject,
            to=list(draft.to),
            created_at_iso=datetime.now(timezone.utc).isoformat(),
        )

    def get_draft(self, draft_id: str) -> DraftSnapshot:
        res = self._request("GET", f"{GMAIL_API}/drafts/{draft_id}", params={"format": "raw"})
        raw_bytes = _b64url_decode(res["message"]["raw"])
        parsed = email.message_from_bytes(raw_bytes, policy=email.policy.default)
        _, from_addr = email.utils.parseaddr(parsed.get("From", ""))
        body_text, body_html, _ = _extract_bodies_and_attachments(parsed)
        return DraftSnapshot(
            account_id=self.account_id,
            draft_id=draft_id,
            from_addr=from_addr or self.config.email,
            to=_parse_addresses(parsed.get("To")),
            cc=_parse_addresses(parsed.get("Cc")),
            bcc=_parse_addresses(parsed.get("Bcc")),
            subject=parsed.get("Subject", ""),
            body_text=body_text,
            body_html=body_html,
            in_reply_to=(parsed.get("In-Reply-To") or "").strip() or None,
        )

    def send_draft(self, draft_id: str, snapshot: DraftSnapshot) -> SendResult:
        res = self._request("POST", f"{GMAIL_API}/drafts/send", json={"id": draft_id})
        return SendResult(
            account_id=self.account_id,
            sent_message_id=res.get("id", draft_id),
            sent_at_iso=datetime.now(timezone.utc).isoformat(),
        )

    def delete_message(self, message_id: str, folder: str, permanent: bool = False) -> ActionResult:
        if permanent:
            self._request("DELETE", f"{GMAIL_API}/messages/{message_id}")
            return ActionResult(ok=True, message=f"Permanently deleted Gmail message '{message_id}'.")
        self._request("POST", f"{GMAIL_API}/messages/{message_id}/trash")
        return ActionResult(ok=True, message=f"Moved Gmail message '{message_id}' to Trash.")

    # ---- CalendarProvider ----

    def list_calendars(self) -> list[CalendarInfo]:
        data = self._request("GET", f"{CALENDAR_API}/users/me/calendarList")
        return [
            CalendarInfo(
                account_id=self.account_id,
                calendar_id=item["id"],
                name=item.get("summary", item["id"]),
                read_only=item.get("accessRole") in ("reader", "freeBusyReader"),
                timezone=item.get("timeZone", "UTC"),
            )
            for item in data.get("items", [])
        ]

    @staticmethod
    def _to_gcal_event(account_id: str, calendar_id: str, item: dict[str, Any]) -> CalendarEvent:
        start = item.get("start", {})
        end = item.get("end", {})
        all_day = "date" in start
        return CalendarEvent(
            account_id=account_id,
            calendar_id=calendar_id,
            event_id=item["id"],
            title=item.get("summary", "(Untitled)"),
            start_iso=start.get("date") or start.get("dateTime", ""),
            end_iso=end.get("date") or end.get("dateTime", ""),
            all_day=all_day,
            location=item.get("location", ""),
            description=item.get("description", ""),
            etag=item.get("etag"),
        )

    def list_events(self, calendar_id: str, start_iso: str, end_iso: str) -> list[CalendarEvent]:
        cal_enc = urllib.parse.quote(calendar_id, safe="")
        data = self._request(
            "GET",
            f"{CALENDAR_API}/calendars/{cal_enc}/events",
            params={"timeMin": start_iso, "timeMax": end_iso, "singleEvents": "true", "orderBy": "startTime"},
        )
        return [self._to_gcal_event(self.account_id, calendar_id, item) for item in data.get("items", [])]

    def create_event(self, calendar_id: str, event: CalendarEventInput) -> CalendarEvent:
        cal_enc = urllib.parse.quote(calendar_id, safe="")
        body: dict[str, Any] = {
            "summary": event.title,
            "location": event.location,
            "description": event.description,
        }
        if event.all_day:
            body["start"] = {"date": event.start_iso[:10]}
            body["end"] = {"date": event.end_iso[:10]}
        else:
            body["start"] = {"dateTime": event.start_iso}
            body["end"] = {"dateTime": event.end_iso}
        if event.reminder_minutes:
            body["reminders"] = {
                "useDefault": False,
                "overrides": [{"method": "popup", "minutes": m} for m in event.reminder_minutes],
            }
        item = self._request("POST", f"{CALENDAR_API}/calendars/{cal_enc}/events", json=body)
        return self._to_gcal_event(self.account_id, calendar_id, item)

    def update_event(self, calendar_id: str, event_id: str, patch: CalendarEventPatch) -> CalendarEvent:
        cal_enc = urllib.parse.quote(calendar_id, safe="")
        ev_enc = urllib.parse.quote(event_id, safe="")
        body: dict[str, Any] = {}
        if patch.title is not None:
            body["summary"] = patch.title
        if patch.location is not None:
            body["location"] = patch.location
        if patch.description is not None:
            body["description"] = patch.description
        if patch.start_iso is not None:
            body["start"] = {"date": patch.start_iso[:10]} if patch.all_day else {"dateTime": patch.start_iso}
        if patch.end_iso is not None:
            body["end"] = {"date": patch.end_iso[:10]} if patch.all_day else {"dateTime": patch.end_iso}
        item = self._request("PATCH", f"{CALENDAR_API}/calendars/{cal_enc}/events/{ev_enc}", json=body)
        return self._to_gcal_event(self.account_id, calendar_id, item)

    def delete_event(self, calendar_id: str, event_id: str) -> ActionResult:
        cal_enc = urllib.parse.quote(calendar_id, safe="")
        ev_enc = urllib.parse.quote(event_id, safe="")
        self._request("DELETE", f"{CALENDAR_API}/calendars/{cal_enc}/events/{ev_enc}")
        return ActionResult(ok=True, message=f"Deleted Google Calendar event '{event_id}'.")

    def health_check(self) -> HealthStatus:
        try:
            self._request("GET", f"{GMAIL_API}/profile")
            return HealthStatus(account_id=self.account_id, ok=True, message="Google OAuth active")
        except MailHubError as exc:
            return HealthStatus(account_id=self.account_id, ok=False, message=exc.message)
        except Exception as exc:
            return HealthStatus(account_id=self.account_id, ok=False, message=str(exc))


def run_google_oauth_flow(account_cfg: AccountConfig, data_dir: Path) -> Path:
    """Interactive SSH-friendly OAuth 2.0 console flow for Google accounts."""
    if not (account_cfg.client_id and account_cfg.client_secret):
        raise RuntimeError("Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env first.")

    redirect_uri = "http://localhost:8766"
    params = urllib.parse.urlencode(
        {
            "client_id": account_cfg.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(GOOGLE_SCOPES),
            "access_type": "offline",
            "prompt": "consent",
            "login_hint": account_cfg.email,
        }
    )
    print(f"\n1. Open this URL in your browser and sign in as {account_cfg.email}:\n")
    print(f"   {GOOGLE_AUTH_URL}?{params}\n")
    print("2. After approving, your browser will redirect to http://localhost:8766/?code=...")
    raw = input("   Paste either the full redirected URL or just the 'code' parameter: ").strip()
    if raw.startswith("http"):
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        code = (qs.get("code") or [""])[0]
    else:
        code = raw
    if not code:
        raise RuntimeError("No authorization code provided.")

    resp = httpx.post(
        GOOGLE_TOKEN_URL,
        data={
            "client_id": account_cfg.client_id,
            "client_secret": account_cfg.client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
        timeout=30.0,
    )
    resp.raise_for_status()
    tok = resp.json()
    tok["expires_at"] = time.time() + int(tok.get("expires_in", 3600))
    provider = GoogleProvider(account_cfg, data_dir)
    provider._save_token_data(tok)
    return provider.token_path
