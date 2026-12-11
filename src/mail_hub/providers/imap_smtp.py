"""IMAP4_SSL + SMTP_SSL/STARTTLS MailProvider implementation."""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import imaplib
import re
import smtplib
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from html.parser import HTMLParser
from typing import Callable, Iterator

from mail_hub.config import AccountConfig
from mail_hub.models import (
    ActionResult,
    AttachmentInfo,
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


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in ("script", "style", "head"):
            self._skip += 1
        elif t in ("p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4"):
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style", "head") and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def _decode_header(val: str | None) -> str:
    if not val:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(val)))
    except Exception:
        return val


def _parse_addresses(header_val: str | None) -> list[str]:
    if not header_val:
        return []
    decoded = _decode_header(header_val)
    return [addr.strip() for _, addr in email.utils.getaddresses([decoded]) if addr.strip()]


def _parse_date_iso(date_val: str | None) -> str:
    if not date_val:
        return ""
    try:
        dt = email.utils.parsedate_to_datetime(date_val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        return date_val


def _extract_bodies_and_attachments(
    msg: email.message.Message,
) -> tuple[str, str | None, list[AttachmentInfo]]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = part.get_content_disposition()
            ctype = (part.get_content_type() or "").lower()
            filename = part.get_filename()
            if disp == "attachment" or (filename and ctype not in ("text/plain", "text/html")):
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    AttachmentInfo(
                        filename=filename or "attachment",
                        content_type=ctype or "application/octet-stream",
                        size_bytes=len(payload),
                    )
                )
                continue
            if ctype not in ("text/plain", "text/html"):
                continue
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                plain_parts.append(content)
            else:
                html_parts.append(content)
    else:
        ctype = (msg.get_content_type() or "").lower()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_parts.append(content)
        else:
            plain_parts.append(content)

    body_html = "\n".join(html_parts).strip() or None
    body_text = "\n\n".join(p.strip() for p in plain_parts if p and p.strip())
    if not body_text and body_html:
        parser = _HTMLTextExtractor()
        parser.feed(body_html)
        parser.close()
        body_text = parser.get_text()
    return body_text, body_html, attachments


def _quote_folder(folder: str) -> str:
    escaped = folder.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _make_compound_id(folder: str, uidvalidity: str, uid: str) -> str:
    return f"{folder}::{uidvalidity}::{uid}"


def _parse_compound_id(message_id: str, default_folder: str | None = None) -> tuple[str, str | None, str]:
    parts = message_id.split("::")
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    if default_folder and message_id.isdigit():
        return default_folder, None, message_id
    raise MailHubError(
        "NOT_FOUND",
        f"Invalid IMAP message identifier '{message_id}'. Expected '<folder>::<uidvalidity>::<uid>'.",
    )


class ImapSmtpProvider(MailProvider):
    """Standard IMAP4_SSL + SMTP_SSL/STARTTLS mail provider."""

    def __init__(
        self,
        config: AccountConfig,
        imap_factory: Callable[[str, int], imaplib.IMAP4_SSL] | None = None,
        smtp_factory: Callable[[], smtplib.SMTP] | None = None,
    ) -> None:
        self.config = config
        self.account_id = config.id
        self._imap_factory = imap_factory or (lambda h, p: imaplib.IMAP4_SSL(h, p, timeout=30))
        self._smtp_factory = smtp_factory

    def _require_credentials(self) -> None:
        if not (self.config.imap_host and (self.config.username or self.config.email) and self.config.password):
            raise MailHubError(
                "AUTH_FAILED",
                f"Account '{self.account_id}' is missing IMAP host, username, or password.",
            )

    @contextmanager
    def _imap_session(self) -> Iterator[imaplib.IMAP4_SSL]:
        self._require_credentials()
        username = self.config.username or self.config.email
        try:
            imap = self._imap_factory(self.config.imap_host, self.config.imap_port)
            typ, _ = imap.login(username, self.config.password)
            if typ != "OK":
                raise MailHubError("AUTH_FAILED", f"IMAP login failed for '{self.account_id}': {typ}")
        except MailHubError:
            raise
        except imaplib.IMAP4.error as exc:
            raise MailHubError("AUTH_FAILED", f"IMAP auth error for '{self.account_id}': {exc}") from exc
        except Exception as exc:
            raise MailHubError("PROVIDER_ERROR", f"IMAP connection error for '{self.account_id}': {exc}") from exc

        try:
            yield imap
        finally:
            try:
                imap.logout()
            except Exception:
                pass

    def _select_folder(self, imap: imaplib.IMAP4_SSL, folder: str, readonly: bool = True) -> str:
        typ, _ = imap.select(_quote_folder(folder), readonly=readonly)
        if typ != "OK":
            raise MailHubError("NOT_FOUND", f"Folder '{folder}' not found in account '{self.account_id}'.")
        resp = imap.response("UIDVALIDITY")[1]
        if resp and resp[0]:
            return resp[0].decode("ascii", errors="ignore")
        return "0"

    def _assert_uidvalidity(
        self, imap: imaplib.IMAP4_SSL, folder: str, expected_uv: str | None, readonly: bool = True
    ) -> str:
        actual_uv = self._select_folder(imap, folder, readonly=readonly)
        if expected_uv and actual_uv != expected_uv:
            raise MailHubError(
                "NOT_FOUND",
                f"Folder '{folder}' UIDVALIDITY changed ({expected_uv} -> {actual_uv}); re-search for fresh message IDs.",
            )
        return actual_uv

    def list_folders(self) -> list[FolderInfo]:
        with self._imap_session() as imap:
            typ, data = imap.list()
            if typ != "OK" or not data:
                return []
            folders: list[FolderInfo] = []
            for raw in data:
                if not raw:
                    continue
                line = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
                m = re.match(r'^\(([^)]*)\)\s+"?([^"\s]+)"?\s+(.+)$', line)
                if not m:
                    continue
                flags, _, name_part = m.groups()
                if r"\Noselect" in flags:
                    continue
                name = name_part.strip()
                if name.startswith('"') and name.endswith('"'):
                    name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
                folders.append(FolderInfo(name=name, path=name))
            return folders

    def search_messages(self, query: SearchQuery) -> list[MessageSummary]:
        folder = query.folder or "INBOX"
        with self._imap_session() as imap:
            uidvalidity = self._select_folder(imap, folder, readonly=True)
            criteria: list[str] = []
            if query.unread_only:
                criteria.append("UNSEEN")
            if query.from_addr:
                criteria.extend(["FROM", f'"{query.from_addr}"'])
            if query.subject:
                criteria.extend(["SUBJECT", f'"{query.subject}"'])
            if query.query:
                criteria.extend(["TEXT", f'"{query.query}"'])
            if query.since_iso:
                try:
                    dt = datetime.fromisoformat(query.since_iso.replace("Z", "+00:00"))
                    criteria.extend(["SINCE", dt.strftime("%d-%b-%Y")])
                except ValueError:
                    pass
            if not criteria:
                criteria = ["ALL"]

            typ, data = imap.uid("search", None, *criteria)
            if typ != "OK" or not data or not data[0]:
                return []
            uids = data[0].decode("ascii", errors="ignore").split()
            if not uids:
                return []

            selected_uids = list(reversed(uids[-max(1, min(query.limit, 100)) :]))
            typ, fetch_data = imap.uid(
                "fetch",
                ",".join(selected_uids),
                "(FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])",
            )
            if typ != "OK" or not fetch_data:
                return []

            summaries: list[MessageSummary] = []
            for item in fetch_data:
                if not isinstance(item, tuple) or len(item) < 2:
                    continue
                meta = item[0].decode("ascii", errors="ignore")
                uid_m = re.search(r"UID\s+(\d+)", meta)
                if not uid_m:
                    continue
                uid = uid_m.group(1)
                is_read = r"\Seen" in meta
                is_flagged = r"\Flagged" in meta
                hdr = email.message_from_bytes(item[1], policy=email.policy.default)
                from_decoded = _decode_header(hdr.get("From"))
                from_name, from_addr = email.utils.parseaddr(from_decoded)
                summaries.append(
                    MessageSummary(
                        account_id=self.account_id,
                        message_id=_make_compound_id(folder, uidvalidity, uid),
                        thread_id=(hdr.get("Message-ID") or "").strip() or None,
                        folder=folder,
                        from_addr=from_addr.strip(),
                        from_name=from_name.strip(),
                        to=_parse_addresses(hdr.get("To")),
                        subject=_decode_header(hdr.get("Subject")),
                        date_iso=_parse_date_iso(hdr.get("Date")),
                        is_read=is_read,
                        is_flagged=is_flagged,
                    )
                )
            summaries.sort(key=lambda s: s.date_iso, reverse=True)
            return summaries[: query.limit]

    def get_message(self, message_id: str, folder: str | None = None) -> MessageDetail:
        fld, expected_uv, uid = _parse_compound_id(message_id, default_folder=folder)
        with self._imap_session() as imap:
            uv = self._assert_uidvalidity(imap, fld, expected_uv, readonly=True)
            typ, fetch_data = imap.uid("fetch", uid, "(FLAGS BODY.PEEK[])")
            if typ != "OK" or not fetch_data:
                raise MailHubError("NOT_FOUND", f"Message '{message_id}' not found.")
            raw_bytes: bytes | None = None
            meta = ""
            for item in fetch_data:
                if isinstance(item, tuple) and len(item) >= 2:
                    meta = item[0].decode("ascii", errors="ignore")
                    raw_bytes = item[1]
                    break
            if raw_bytes is None:
                raise MailHubError("NOT_FOUND", f"Message '{message_id}' body unavailable.")

            msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
            from_name, from_addr = email.utils.parseaddr(_decode_header(msg.get("From")))
            body_text, body_html, attachments = _extract_bodies_and_attachments(msg)
            return MessageDetail(
                account_id=self.account_id,
                message_id=_make_compound_id(fld, uv, uid),
                thread_id=(msg.get("Message-ID") or "").strip() or None,
                folder=fld,
                from_addr=from_addr.strip(),
                from_name=from_name.strip(),
                to=_parse_addresses(msg.get("To")),
                cc=_parse_addresses(msg.get("Cc")),
                subject=_decode_header(msg.get("Subject")),
                date_iso=_parse_date_iso(msg.get("Date")),
                rfc_message_id=(msg.get("Message-ID") or "").strip() or None,
                in_reply_to=(msg.get("In-Reply-To") or "").strip() or None,
                is_read=r"\Seen" in meta,
                is_flagged=r"\Flagged" in meta,
                body_text=body_text,
                body_html=body_html,
                attachments=attachments,
            )

    def get_thread(self, thread_id: str) -> list[MessageDetail]:
        # Support either compound message_id or RFC Message-ID string.
        if "::" in thread_id:
            seed = self.get_message(thread_id)
            clean_subj = re.sub(r"^(?:re|fwd?):\s*", "", seed.subject, flags=re.IGNORECASE).strip()
            folders = [seed.folder]
            if self.config.sent_folder and self.config.sent_folder not in folders:
                folders.append(self.config.sent_folder)
            if "INBOX" not in folders:
                folders.append("INBOX")
        else:
            clean_subj = ""
            folders = ["INBOX"]
            if self.config.sent_folder:
                folders.append(self.config.sent_folder)

        collected: list[MessageDetail] = []
        seen_ids: set[str] = set()
        for fld in folders:
            q = SearchQuery(
                folder=fld,
                subject=clean_subj if clean_subj else None,
                query=None if clean_subj else thread_id,
                limit=25,
            )
            try:
                hits = self.search_messages(q)
            except MailHubError:
                continue
            for hit in hits:
                if hit.message_id in seen_ids:
                    continue
                seen_ids.add(hit.message_id)
                try:
                    collected.append(self.get_message(hit.message_id))
                except MailHubError:
                    continue
        collected.sort(key=lambda m: m.date_iso)
        return collected

    def move_message(self, message_id: str, source_folder: str, target_folder: str) -> ActionResult:
        fld, expected_uv, uid = _parse_compound_id(message_id, default_folder=source_folder)
        with self._imap_session() as imap:
            self._assert_uidvalidity(imap, fld, expected_uv, readonly=False)
            c_typ, _ = imap.uid("copy", uid, _quote_folder(target_folder))
            if c_typ != "OK":
                raise MailHubError("PROVIDER_ERROR", f"Failed to copy message '{message_id}' to '{target_folder}'.")
            s_typ, _ = imap.uid("store", uid, "+FLAGS.SILENT", r"(\Deleted)")
            if s_typ != "OK":
                raise MailHubError("PROVIDER_ERROR", f"Copied message '{message_id}' but failed to mark Deleted.")
            imap.expunge()
            return ActionResult(
                ok=True,
                message=f"Moved message from '{fld}' to '{target_folder}'.",
                details={"source_folder": fld, "target_folder": target_folder},
            )

    def update_flags(
        self,
        message_id: str,
        folder: str,
        is_read: bool | None = None,
        is_flagged: bool | None = None,
    ) -> ActionResult:
        fld, expected_uv, uid = _parse_compound_id(message_id, default_folder=folder)
        with self._imap_session() as imap:
            self._assert_uidvalidity(imap, fld, expected_uv, readonly=False)
            if is_read is True:
                imap.uid("store", uid, "+FLAGS.SILENT", r"(\Seen)")
            elif is_read is False:
                imap.uid("store", uid, "-FLAGS.SILENT", r"(\Seen)")
            if is_flagged is True:
                imap.uid("store", uid, "+FLAGS.SILENT", r"(\Flagged)")
            elif is_flagged is False:
                imap.uid("store", uid, "-FLAGS.SILENT", r"(\Flagged)")
            return ActionResult(
                ok=True,
                message="Updated message flags.",
                details={"message_id": message_id, "is_read": is_read, "is_flagged": is_flagged},
            )

    def _build_mime_message(self, draft: DraftRequest, in_reply_to: str | None = None) -> tuple[EmailMessage, str]:
        msg = EmailMessage()
        from_addr = self.config.email or self.config.username
        msg["From"] = from_addr
        msg["To"] = ", ".join(draft.to)
        if draft.cc:
            msg["Cc"] = ", ".join(draft.cc)
        if draft.bcc:
            msg["Bcc"] = ", ".join(draft.bcc)
        msg["Subject"] = draft.subject
        msg["Date"] = email.utils.formatdate(localtime=True)
        rfc_msg_id = f"<{uuid.uuid4()}@mail-hub.local>"
        msg["Message-ID"] = rfc_msg_id
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to
            msg["References"] = in_reply_to
        if draft.html:
            msg.set_content("This email requires an HTML-capable client.")
            msg.add_alternative(draft.body, subtype="html")
        else:
            msg.set_content(draft.body)
        return msg, rfc_msg_id

    def create_draft(self, draft: DraftRequest) -> DraftInfo:
        in_reply_to: str | None = None
        if draft.reply_to_message_id:
            if "::" in draft.reply_to_message_id:
                parent = self.get_message(draft.reply_to_message_id)
                in_reply_to = parent.rfc_message_id
            else:
                in_reply_to = draft.reply_to_message_id

        msg, rfc_msg_id = self._build_mime_message(draft, in_reply_to=in_reply_to)
        drafts_folder = self.config.drafts_folder or "Drafts"
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._imap_session() as imap:
            typ, append_data = imap.append(
                _quote_folder(drafts_folder),
                r"(\Draft \Seen)",
                imaplib.Time2Internaldate(datetime.now(timezone.utc).timestamp()),
                msg.as_bytes(),
            )
            if typ != "OK":
                raise MailHubError("PROVIDER_ERROR", f"Failed to append draft to '{drafts_folder}': {typ}")

            uv = self._select_folder(imap, drafts_folder, readonly=True)
            uid: str | None = None
            # Check APPENDUID if server returned it
            for item in append_data or []:
                text = item.decode("ascii", errors="ignore") if isinstance(item, bytes) else str(item)
                m = re.search(r"APPENDUID\s+(\d+)\s+(\d+)", text)
                if m:
                    uv, uid = m.group(1), m.group(2)
                    break

            if not uid:
                s_typ, s_data = imap.uid("search", None, "HEADER", "Message-ID", rfc_msg_id)
                if s_typ == "OK" and s_data and s_data[0]:
                    uids = s_data[0].decode("ascii", errors="ignore").split()
                    if uids:
                        uid = uids[-1]

            if not uid:
                raise MailHubError("PROVIDER_ERROR", "Draft was saved but could not resolve its IMAP UID.")

            draft_id = _make_compound_id(drafts_folder, uv, uid)
            return DraftInfo(
                account_id=self.account_id,
                draft_id=draft_id,
                folder=drafts_folder,
                subject=draft.subject,
                to=list(draft.to),
                created_at_iso=now_iso,
            )

    def get_draft(self, draft_id: str) -> DraftSnapshot:
        fld, expected_uv, uid = _parse_compound_id(draft_id, default_folder=self.config.drafts_folder or "Drafts")
        with self._imap_session() as imap:
            self._assert_uidvalidity(imap, fld, expected_uv, readonly=True)
            typ, fetch_data = imap.uid("fetch", uid, "(BODY.PEEK[])")
            if typ != "OK" or not fetch_data:
                raise MailHubError("NOT_FOUND", f"Draft '{draft_id}' not found.")
            raw_bytes: bytes | None = None
            for item in fetch_data:
                if isinstance(item, tuple) and len(item) >= 2:
                    raw_bytes = item[1]
                    break
            if raw_bytes is None:
                raise MailHubError("NOT_FOUND", f"Draft '{draft_id}' not found.")

            msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
            _, from_addr = email.utils.parseaddr(_decode_header(msg.get("From")))
            body_text, body_html, _ = _extract_bodies_and_attachments(msg)
            return DraftSnapshot(
                account_id=self.account_id,
                draft_id=draft_id,
                from_addr=from_addr.strip() or (self.config.email or self.config.username),
                to=_parse_addresses(msg.get("To")),
                cc=_parse_addresses(msg.get("Cc")),
                bcc=_parse_addresses(msg.get("Bcc")),
                subject=_decode_header(msg.get("Subject")),
                body_text=body_text,
                body_html=body_html,
                in_reply_to=(msg.get("In-Reply-To") or "").strip() or None,
            )

    def _open_smtp(self) -> smtplib.SMTP:
        if self._smtp_factory is not None:
            return self._smtp_factory()
        if not self.config.smtp_host:
            raise MailHubError("AUTH_FAILED", f"Account '{self.account_id}' has no SMTP host configured.")
        username = self.config.username or self.config.email
        if self.config.smtp_use_starttls:
            smtp = smtplib.SMTP(self.config.smtp_host, self.config.smtp_port, timeout=30)
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
        else:
            smtp = smtplib.SMTP_SSL(self.config.smtp_host, self.config.smtp_port, timeout=30)
        smtp.login(username, self.config.password)
        return smtp

    def send_draft(self, draft_id: str, snapshot: DraftSnapshot) -> SendResult:
        fld, expected_uv, uid = _parse_compound_id(draft_id, default_folder=self.config.drafts_folder or "Drafts")
        recipients = list(snapshot.to) + list(snapshot.cc) + list(snapshot.bcc)
        if not recipients:
            raise MailHubError("PROVIDER_ERROR", "Cannot send draft with no recipients.")

        msg = EmailMessage()
        from_addr = snapshot.from_addr or self.config.email or self.config.username
        msg["From"] = from_addr
        if snapshot.to:
            msg["To"] = ", ".join(snapshot.to)
        if snapshot.cc:
            msg["Cc"] = ", ".join(snapshot.cc)
        msg["Subject"] = snapshot.subject
        msg["Date"] = email.utils.formatdate(localtime=True)
        sent_msg_id = f"<{uuid.uuid4()}@mail-hub.local>"
        msg["Message-ID"] = sent_msg_id
        if snapshot.in_reply_to:
            msg["In-Reply-To"] = snapshot.in_reply_to
            msg["References"] = snapshot.in_reply_to

        if snapshot.body_html:
            msg.set_content(snapshot.body_text or "This email requires an HTML-capable client.")
            msg.add_alternative(snapshot.body_html, subtype="html")
        else:
            msg.set_content(snapshot.body_text)

        raw_msg = msg.as_bytes()
        try:
            with self._open_smtp() as smtp:
                smtp.sendmail(from_addr, recipients, raw_msg)
        except MailHubError:
            raise
        except smtplib.SMTPAuthenticationError as exc:
            raise MailHubError("AUTH_FAILED", f"SMTP auth failed for '{self.account_id}': {exc}") from exc
        except Exception as exc:
            raise MailHubError("PROVIDER_ERROR", f"SMTP send failed: {exc}") from exc

        # Clean up draft from Drafts and store a Sent copy if sent_folder is configured
        with self._imap_session() as imap:
            if self.config.sent_folder:
                try:
                    imap.append(
                        _quote_folder(self.config.sent_folder),
                        r"(\Seen)",
                        imaplib.Time2Internaldate(datetime.now(timezone.utc).timestamp()),
                        raw_msg,
                    )
                except Exception:
                    pass
            self._assert_uidvalidity(imap, fld, expected_uv, readonly=False)
            imap.uid("store", uid, "+FLAGS.SILENT", r"(\Deleted)")
            imap.expunge()

        return SendResult(
            account_id=self.account_id,
            sent_message_id=sent_msg_id,
            sent_at_iso=datetime.now(timezone.utc).isoformat(),
        )

    def delete_message(self, message_id: str, folder: str, permanent: bool = False) -> ActionResult:
        if permanent:
            fld, expected_uv, uid = _parse_compound_id(message_id, default_folder=folder)
            with self._imap_session() as imap:
                self._assert_uidvalidity(imap, fld, expected_uv, readonly=False)
                imap.uid("store", uid, "+FLAGS.SILENT", r"(\Deleted)")
                imap.expunge()
                return ActionResult(ok=True, message=f"Permanently deleted '{message_id}'.")

        trash_folder = self.config.trash_folder or "Trash"
        return self.move_message(message_id, folder, trash_folder)

    def health_check(self) -> HealthStatus:
        try:
            with self._imap_session() as imap:
                self._select_folder(imap, "INBOX", readonly=True)
            return HealthStatus(account_id=self.account_id, ok=True, message="IMAP authenticated")
        except MailHubError as exc:
            return HealthStatus(account_id=self.account_id, ok=False, message=exc.message)
        except Exception as exc:
            return HealthStatus(account_id=self.account_id, ok=False, message=str(exc))
