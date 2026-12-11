"""Unit tests for CalDAV, Google, and IMAP/SMTP providers using mocked transports."""

from __future__ import annotations

import base64
import json
import time
from email.message import EmailMessage
from pathlib import Path

import httpx

from mail_hub.config import AccountConfig, CalendarEntryConfig
from mail_hub.models import CalendarEventInput, DraftRequest, SearchQuery
from mail_hub.providers.caldav import CalDavProvider
from mail_hub.providers.google_provider import GoogleProvider
from mail_hub.providers.imap_smtp import ImapSmtpProvider


def test_caldav_provider_list_create_delete() -> None:
    seen_requests: list[tuple[str, str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url), request.content))
        if request.method == "REPORT":
            xml = """<?xml version="1.0" encoding="utf-8"?>
            <d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
              <d:response>
                <d:propstat>
                  <d:prop>
                    <d:getetag>"etag-1"</d:getetag>
                    <c:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:ev-1
DTSTART;VALUE=DATE:20270501
DTEND;VALUE=DATE:20270502
SUMMARY:Offer Deadline
END:VEVENT
END:VCALENDAR</c:calendar-data>
                  </d:prop>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            return httpx.Response(207, text=xml)
        if request.method == "PUT":
            return httpx.Response(201, headers={"ETag": '"etag-new"'})
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    cfg = AccountConfig(
        id="personal_cal",
        display_name="Personal iCloud",
        type="caldav",
        username="alice@example.com",
        password="app-password",
        calendars=[CalendarEntryConfig(id="primary", name="Primary", url="https://cal.example/primary")],
    )
    prov = CalDavProvider(cfg, client=httpx.Client(transport=httpx.MockTransport(handler)))

    events = prov.list_events("primary", "2027-04-01T00:00:00Z", "2027-06-01T00:00:00Z")
    assert len(events) == 1
    assert events[0].title == "Offer Deadline"
    assert events[0].etag == '"etag-1"'

    created = prov.create_event(
        "primary",
        CalendarEventInput(title="Tuition Due", start_iso="2027-06-01", end_iso="2027-06-01", all_day=True),
    )
    assert created.title == "Tuition Due"
    assert created.etag == '"etag-new"'

    del_res = prov.delete_event("primary", created.event_id)
    assert del_res.ok is True
    assert [r[0] for r in seen_requests] == ["REPORT", "PUT", "DELETE"]


def test_google_provider_mail_and_calendar(tmp_path: Path) -> None:
    tok_path = tmp_path / "tokens" / "business_gmail.json"
    tok_path.parent.mkdir(parents=True, exist_ok=True)
    tok_path.write_text(
        json.dumps({"access_token": "valid-token", "refresh_token": "ref", "expires_at": time.time() + 3600}),
        encoding="utf-8",
    )

    sample_msg = EmailMessage()
    sample_msg["From"] = "Client <client@example.com>"
    sample_msg["To"] = "work@example.com"
    sample_msg["Subject"] = "Project Quote"
    sample_msg["Message-ID"] = "<abc@example.com>"
    sample_msg.set_content("Can you send the quote?")
    raw_b64 = base64.urlsafe_b64encode(sample_msg.as_bytes()).decode("ascii").rstrip("=")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.endswith("/messages?maxResults=25"):
            return httpx.Response(200, json={"messages": [{"id": "m1"}]})
        if request.method == "GET" and "/messages/m1?format=metadata" in url:
            return httpx.Response(
                200,
                json={
                    "id": "m1",
                    "threadId": "t1",
                    "labelIds": ["INBOX", "UNREAD"],
                    "snippet": "Can you send...",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "Client <client@example.com>"},
                            {"name": "To", "value": "work@example.com"},
                            {"name": "Subject", "value": "Project Quote"},
                            {"name": "Date", "value": "Thu, 10 Dec 2026 12:00:00 +0000"},
                        ]
                    },
                },
            )
        if request.method == "GET" and "/messages/m1?format=raw" in url:
            return httpx.Response(200, json={"id": "m1", "threadId": "t1", "labelIds": ["INBOX"], "raw": raw_b64})
        if request.method == "POST" and url.endswith("/drafts"):
            return httpx.Response(200, json={"id": "draft-123"})
        if request.method == "GET" and "/drafts/draft-123" in url:
            dmsg = EmailMessage()
            dmsg["From"] = "work@example.com"
            dmsg["To"] = "client@example.com"
            dmsg["Subject"] = "Re: Project Quote"
            dmsg.set_content("Here is your quote.")
            draw = base64.urlsafe_b64encode(dmsg.as_bytes()).decode("ascii").rstrip("=")
            return httpx.Response(200, json={"id": "draft-123", "message": {"raw": draw}})
        if request.method == "POST" and url.endswith("/drafts/send"):
            return httpx.Response(200, json={"id": "sent-999"})
        if request.method == "POST" and url.endswith("/calendars/primary/events"):
            return httpx.Response(
                200,
                json={
                    "id": "gcal-ev-1",
                    "summary": "Client Call",
                    "start": {"dateTime": "2026-12-12T10:00:00-06:00"},
                    "end": {"dateTime": "2026-12-12T11:00:00-06:00"},
                },
            )
        return httpx.Response(404, text=f"Unhandled {request.method} {url}")

    cfg = AccountConfig(
        id="business_gmail",
        display_name="Business Gmail",
        type="google",
        email="work@example.com",
    )
    gp = GoogleProvider(cfg, tmp_path, client=httpx.Client(transport=httpx.MockTransport(handler)))

    found = gp.search_messages(SearchQuery())
    assert len(found) == 1
    assert found[0].subject == "Project Quote"
    assert found[0].is_read is False

    draft_info = gp.create_draft(DraftRequest(to=["client@example.com"], subject="Re: Project Quote", body="Here is your quote."))
    assert draft_info.draft_id == "draft-123"
    snap = gp.get_draft("draft-123")
    assert snap.subject == "Re: Project Quote"
    sent = gp.send_draft("draft-123", snap)
    assert sent.sent_message_id == "sent-999"

    cev = gp.create_event(
        "primary",
        CalendarEventInput(title="Client Call", start_iso="2026-12-12T10:00:00-06:00", end_iso="2026-12-12T11:00:00-06:00"),
    )
    assert cev.event_id == "gcal-ev-1"


def test_imap_smtp_provider_draft_move_and_send() -> None:
    class FakeIMAP:
        def __init__(self) -> None:
            self.selected = "INBOX"
            self.folders: dict[str, dict[str, tuple[str, bytes]]] = {
                "INBOX": {},
                "Drafts": {},
                "Sent Messages": {},
                "University": {},
            }
            msg = EmailMessage()
            msg["From"] = "bob@example.org"
            msg["To"] = "alice@example.com"
            msg["Subject"] = "Offer of Admission"
            msg["Date"] = "Thu, 10 Dec 2026 12:00:00 +0000"
            msg["Message-ID"] = "<msg-1@example.org>"
            msg.set_content("Accept by May 1.")
            self.folders["INBOX"]["10"] = (r"(\Seen)", msg.as_bytes())
            self._next_uid = 20

        def login(self, u, p):
            return ("OK", [b"Logged in"])

        def logout(self):
            return ("BYE", [])

        def list(self):
            return ("OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren) "/" "University"'])

        def select(self, mailbox, readonly=True):
            self.selected = mailbox.strip('"')
            return ("OK", [b"1"])

        def response(self, code):
            return (code, [b"42"])

        def uid(self, cmd, *args):
            c = cmd.lower()
            cur = self.folders[self.selected]
            if c == "search":
                return ("OK", [" ".join(cur.keys()).encode("ascii")])
            if c == "fetch":
                uid_arg = args[0]
                out = []
                for u in uid_arg.split(","):
                    if u in cur:
                        flags, raw = cur[u]
                        out.append((f"1 (UID {u} FLAGS {flags})".encode("ascii"), raw))
                return ("OK", out)
            if c == "copy":
                uid_arg, dest = args[0], args[1].strip('"')
                self.folders[dest][uid_arg] = cur[uid_arg]
                return ("OK", [])
            if c == "store":
                uid_arg, mode, flag = args[0], args[1], args[2]
                flags, raw = cur[uid_arg]
                if "+FLAGS" in mode and r"\Deleted" in flag:
                    cur[uid_arg] = (flags + r" \Deleted", raw)
                return ("OK", [])
            return ("BAD", [])

        def append(self, mailbox, flags, date_time, message):
            dest = mailbox.strip('"')
            uid = str(self._next_uid)
            self._next_uid += 1
            self.folders[dest][uid] = (flags, message)
            return ("OK", [f"[APPENDUID 42 {uid}]".encode("ascii")])

        def expunge(self):
            cur = self.folders[self.selected]
            for k in [k for k, (fl, _) in cur.items() if r"\Deleted" in fl]:
                del cur[k]
            return ("OK", [])

    class FakeSMTP:
        def __init__(self) -> None:
            self.sent: list[tuple[str, list[str], bytes]] = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def sendmail(self, from_addr, to_addrs, msg_bytes):
            self.sent.append((from_addr, to_addrs, msg_bytes))

    fake_imap = FakeIMAP()
    fake_smtp = FakeSMTP()
    cfg = AccountConfig(
        id="personal",
        display_name="Personal",
        type="imap_smtp",
        email="alice@example.com",
        username="alice@example.com",
        password="pw",
        imap_host="imap.mail.me.com",
        smtp_host="smtp.mail.me.com",
        drafts_folder="Drafts",
        sent_folder="Sent Messages",
    )
    prov = ImapSmtpProvider(cfg, imap_factory=lambda h, p: fake_imap, smtp_factory=lambda: fake_smtp)

    assert len(prov.list_folders()) == 2
    hits = prov.search_messages(SearchQuery(folder="INBOX"))
    assert len(hits) == 1
    assert hits[0].message_id == "INBOX::42::10"

    prov.move_message("INBOX::42::10", "INBOX", "University")
    assert "10" not in fake_imap.folders["INBOX"]
    assert "10" in fake_imap.folders["University"]

    draft = prov.create_draft(DraftRequest(to=["bob@example.org"], subject="Accept", body="Yes!"))
    snap = prov.get_draft(draft.draft_id)
    assert snap.subject == "Accept"
    sent = prov.send_draft(draft.draft_id, snap)
    assert sent.sent_message_id
    assert len(fake_smtp.sent) == 1
    assert len(fake_imap.folders["Drafts"]) == 0
    assert len(fake_imap.folders["Sent Messages"]) == 1
