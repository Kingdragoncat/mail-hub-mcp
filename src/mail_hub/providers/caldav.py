"""CalDAV CalendarProvider implementation (iCloud Family/Home/Work & standard CalDAV)."""

from __future__ import annotations

import base64
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import httpx

from mail_hub.config import AccountConfig, CalendarEntryConfig
from mail_hub.ics_builder import build_ics_event, parse_ics_events
from mail_hub.models import (
    ActionResult,
    CalendarEvent,
    CalendarEventInput,
    CalendarEventPatch,
    CalendarInfo,
    HealthStatus,
    MailHubError,
)
from mail_hub.providers.base import CalendarProvider

_NS = {"d": "DAV:", "c": "urn:ietf:params:xml:ns:caldav"}


def _to_caldav_utc(iso_str: str) -> str:
    raw = iso_str.strip()
    if len(raw) == 10 and "T" not in raw:
        raw = f"{raw}T00:00:00+00:00"
    elif raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class CalDavProvider(CalendarProvider):
    """CalDAV client backed by httpx and RFC 5545 iCalendar payloads."""

    def __init__(self, config: AccountConfig, client: httpx.Client | None = None) -> None:
        self.config = config
        self.account_id = config.id
        self._client = client

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(timeout=30.0)

    def _auth_headers(self) -> dict[str, str]:
        user = self.config.username or self.config.email
        if not user or not self.config.password:
            raise MailHubError(
                "AUTH_FAILED",
                f"CalDAV account '{self.account_id}' is missing username or password.",
            )
        token = base64.b64encode(f"{user}:{self.config.password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def _get_calendar_entry(self, calendar_id: str) -> CalendarEntryConfig:
        for cal in self.config.calendars:
            if cal.id == calendar_id or cal.name.lower() == calendar_id.lower():
                return cal
        raise MailHubError(
            "NOT_FOUND",
            f"Calendar '{calendar_id}' not found on account '{self.account_id}'.",
        )

    def list_calendars(self) -> list[CalendarInfo]:
        return [
            CalendarInfo(
                account_id=self.account_id,
                calendar_id=cal.id,
                name=cal.name,
                read_only=cal.read_only,
                timezone=self.config.timezone,
            )
            for cal in self.config.calendars
        ]

    def list_events(self, calendar_id: str, start_iso: str, end_iso: str) -> list[CalendarEvent]:
        cal = self._get_calendar_entry(calendar_id)
        start_utc = _to_caldav_utc(start_iso)
        end_utc = _to_caldav_utc(end_iso)

        report_xml = (
            '<?xml version="1.0" encoding="utf-8" ?>'
            '<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
            "<d:prop><d:getetag/><c:calendar-data/></d:prop>"
            "<c:filter><c:comp-filter name=\"VCALENDAR\">"
            '<c:comp-filter name="VEVENT">'
            f'<c:time-range start="{start_utc}" end="{end_utc}"/>'
            "</c:comp-filter></c:comp-filter></c:filter>"
            "</c:calendar-query>"
        )
        headers = {
            **self._auth_headers(),
            "Depth": "1",
            "Content-Type": "application/xml; charset=utf-8",
        }
        client = self._get_client()
        resp = client.request("REPORT", cal.url, content=report_xml.encode("utf-8"), headers=headers)
        if resp.status_code == 401:
            raise MailHubError("AUTH_FAILED", f"CalDAV authentication failed for '{self.account_id}'.")
        if resp.status_code not in (200, 207):
            raise MailHubError(
                "PROVIDER_ERROR",
                f"CalDAV REPORT failed with HTTP {resp.status_code}: {resp.text[:200]}",
            )

        root = ET.fromstring(resp.text)
        events: list[CalendarEvent] = []
        for response_el in root.findall("d:response", _NS):
            etag_el = response_el.find(".//d:getetag", _NS)
            cal_data_el = response_el.find(".//c:calendar-data", _NS)
            if cal_data_el is None or not cal_data_el.text:
                continue
            etag = etag_el.text.strip() if etag_el is not None and etag_el.text else None
            events.extend(
                parse_ics_events(
                    cal_data_el.text,
                    calendar_id=cal.id,
                    account_id=self.account_id,
                    default_tz=self.config.timezone,
                    etag=etag,
                )
            )
        events.sort(key=lambda e: e.start_iso)
        return events

    def create_event(self, calendar_id: str, event: CalendarEventInput) -> CalendarEvent:
        cal = self._get_calendar_entry(calendar_id)
        if cal.read_only:
            raise MailHubError("CAPABILITY_UNSUPPORTED", f"Calendar '{cal.id}' is read-only.")

        uid = f"mailhub-{uuid.uuid4()}@mail-hub.local"
        ics_payload = build_ics_event(uid, event, tz_name=self.config.timezone)
        target_url = f"{cal.url.rstrip('/')}/{uid}.ics"
        headers = {
            **self._auth_headers(),
            "Content-Type": "text/calendar; charset=utf-8",
            "If-None-Match": "*",
        }
        client = self._get_client()
        resp = client.put(target_url, content=ics_payload.encode("utf-8"), headers=headers)
        if resp.status_code == 401:
            raise MailHubError("AUTH_FAILED", f"CalDAV authentication failed for '{self.account_id}'.")
        if resp.status_code not in (200, 201, 204):
            raise MailHubError(
                "PROVIDER_ERROR",
                f"CalDAV PUT failed with HTTP {resp.status_code}: {resp.text[:200]}",
            )

        etag = resp.headers.get("ETag")
        parsed = parse_ics_events(
            ics_payload,
            calendar_id=cal.id,
            account_id=self.account_id,
            default_tz=self.config.timezone,
            etag=etag,
        )
        return parsed[0]

    def update_event(self, calendar_id: str, event_id: str, patch: CalendarEventPatch) -> CalendarEvent:
        cal = self._get_calendar_entry(calendar_id)
        if cal.read_only:
            raise MailHubError("CAPABILITY_UNSUPPORTED", f"Calendar '{cal.id}' is read-only.")

        target_url = f"{cal.url.rstrip('/')}/{event_id}.ics"
        client = self._get_client()
        get_resp = client.get(target_url, headers=self._auth_headers())
        if get_resp.status_code == 404:
            raise MailHubError("NOT_FOUND", f"Event '{event_id}' not found on calendar '{cal.id}'.")
        if get_resp.status_code == 401:
            raise MailHubError("AUTH_FAILED", f"CalDAV authentication failed for '{self.account_id}'.")
        if get_resp.status_code != 200:
            raise MailHubError("PROVIDER_ERROR", f"CalDAV GET failed with HTTP {get_resp.status_code}.")

        existing = parse_ics_events(
            get_resp.text,
            calendar_id=cal.id,
            account_id=self.account_id,
            default_tz=self.config.timezone,
            etag=get_resp.headers.get("ETag"),
        )
        if not existing:
            raise MailHubError("NOT_FOUND", f"Event '{event_id}' contained no VEVENT.")
        cur = existing[0]

        merged = CalendarEventInput(
            title=patch.title if patch.title is not None else cur.title,
            start_iso=patch.start_iso if patch.start_iso is not None else cur.start_iso,
            end_iso=patch.end_iso if patch.end_iso is not None else cur.end_iso,
            all_day=patch.all_day if patch.all_day is not None else cur.all_day,
            location=patch.location if patch.location is not None else cur.location,
            description=patch.description if patch.description is not None else cur.description,
            reminder_minutes=patch.reminder_minutes,
        )
        ics_payload = build_ics_event(event_id, merged, tz_name=self.config.timezone)
        headers = {
            **self._auth_headers(),
            "Content-Type": "text/calendar; charset=utf-8",
        }
        if cur.etag:
            headers["If-Match"] = cur.etag

        put_resp = client.put(target_url, content=ics_payload.encode("utf-8"), headers=headers)
        if put_resp.status_code not in (200, 201, 204):
            raise MailHubError("PROVIDER_ERROR", f"CalDAV PUT update failed with HTTP {put_resp.status_code}.")

        return parse_ics_events(
            ics_payload,
            calendar_id=cal.id,
            account_id=self.account_id,
            default_tz=self.config.timezone,
            etag=put_resp.headers.get("ETag"),
        )[0]

    def delete_event(self, calendar_id: str, event_id: str) -> ActionResult:
        cal = self._get_calendar_entry(calendar_id)
        if cal.read_only:
            raise MailHubError("CAPABILITY_UNSUPPORTED", f"Calendar '{cal.id}' is read-only.")

        target_url = f"{cal.url.rstrip('/')}/{event_id}.ics"
        client = self._get_client()
        resp = client.delete(target_url, headers=self._auth_headers())
        if resp.status_code == 404:
            raise MailHubError("NOT_FOUND", f"Event '{event_id}' not found.")
        if resp.status_code == 401:
            raise MailHubError("AUTH_FAILED", f"CalDAV authentication failed for '{self.account_id}'.")
        if resp.status_code not in (200, 202, 204):
            raise MailHubError("PROVIDER_ERROR", f"CalDAV DELETE failed with HTTP {resp.status_code}.")

        return ActionResult(ok=True, message=f"Deleted event '{event_id}' from '{cal.id}'.")

    def health_check(self) -> HealthStatus:
        if not self.config.calendars:
            return HealthStatus(account_id=self.account_id, ok=False, message="No calendars configured")
        try:
            cal = self.config.calendars[0]
            body = (
                '<?xml version="1.0" encoding="utf-8" ?>'
                '<d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>'
            )
            headers = {
                **self._auth_headers(),
                "Depth": "0",
                "Content-Type": "application/xml; charset=utf-8",
            }
            resp = self._get_client().request("PROPFIND", cal.url, content=body.encode("utf-8"), headers=headers)
            if resp.status_code in (200, 207):
                return HealthStatus(account_id=self.account_id, ok=True, message="CalDAV authenticated")
            return HealthStatus(
                account_id=self.account_id,
                ok=False,
                message=f"CalDAV PROPFIND returned HTTP {resp.status_code}",
            )
        except MailHubError as exc:
            return HealthStatus(account_id=self.account_id, ok=False, message=exc.message)
        except Exception as exc:
            return HealthStatus(account_id=self.account_id, ok=False, message=str(exc))
