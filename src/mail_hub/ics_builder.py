"""RFC 5545 VCALENDAR/VEVENT builder and parser for CalDAV calendars."""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from mail_hub.models import CalendarEvent, CalendarEventInput


def escape_ics_text(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace(";", r"\;")
        .replace(",", r"\,")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\n", r"\n")
    )


def unescape_ics_text(value: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt in ("n", "N"):
                out.append("\n")
            elif nxt in ("\\", ";", ","):
                out.append(nxt)
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def fold_ics_line(line: str) -> str:
    if len(line.encode("utf-8")) <= 75:
        return line
    chunks: list[str] = []
    cur = ""
    for ch in line:
        cand = cur + ch
        max_bytes = 75 if not chunks else 74
        if len(cand.encode("utf-8")) > max_bytes:
            chunks.append(cur)
            cur = " " + ch
        else:
            cur = cand
    if cur:
        chunks.append(cur)
    return "\r\n".join(chunks)


def unfold_ics_lines(ics_text: str) -> list[str]:
    normalized = ics_text.replace("\r\n", "\n").replace("\r", "\n")
    unfolded = re.sub(r"\n[ \t]", "", normalized)
    return [line for line in unfolded.split("\n") if line]


def _parse_iso_dt(value: str, tz_name: str, is_end: bool = False, all_day: bool = False) -> datetime | date:
    raw = value.strip()
    if all_day or (len(raw) == 10 and "T" not in raw):
        return date.fromisoformat(raw[:10])
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=ZoneInfo(tz_name))
    return dt.astimezone(ZoneInfo(tz_name))


def _format_valarm_trigger(minutes: int) -> str:
    if minutes <= 0:
        return "-PT0M"
    if minutes % 1440 == 0:
        return f"-P{minutes // 1440}D"
    return f"-PT{minutes}M"


def build_ics_event(
    uid: str,
    event: CalendarEventInput,
    tz_name: str = "UTC",
) -> str:
    """Build a valid RFC 5545 VCALENDAR string containing one VEVENT."""
    now_utc = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//mail-hub-mcp//CalDAV//EN",
        "CALSCALE:GREGORIAN",
    ]

    if not event.all_day:
        jan = datetime(2026, 1, 15, 12, tzinfo=ZoneInfo(tz_name))
        jul = datetime(2026, 7, 15, 12, tzinfo=ZoneInfo(tz_name))
        jan_off = jan.strftime("%z") or "+0000"
        jul_off = jul.strftime("%z") or "+0000"
        if jan_off == jul_off:
            lines.extend(
                [
                    "BEGIN:VTIMEZONE",
                    f"TZID:{tz_name}",
                    "BEGIN:STANDARD",
                    "DTSTART:19700101T000000",
                    f"TZOFFSETFROM:{jan_off}",
                    f"TZOFFSETTO:{jan_off}",
                    f"TZNAME:{jan.tzname() or 'STD'}",
                    "END:STANDARD",
                    "END:VTIMEZONE",
                ]
            )
        else:
            lines.extend(
                [
                    "BEGIN:VTIMEZONE",
                    f"TZID:{tz_name}",
                    "BEGIN:STANDARD",
                    "DTSTART:19701101T020000",
                    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU",
                    f"TZOFFSETFROM:{jul_off}",
                    f"TZOFFSETTO:{jan_off}",
                    f"TZNAME:{jan.tzname() or 'STD'}",
                    "END:STANDARD",
                    "BEGIN:DAYLIGHT",
                    "DTSTART:19700308T020000",
                    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU",
                    f"TZOFFSETFROM:{jan_off}",
                    f"TZOFFSETTO:{jul_off}",
                    f"TZNAME:{jul.tzname() or 'DST'}",
                    "END:DAYLIGHT",
                    "END:VTIMEZONE",
                ]
            )

    lines.extend(["BEGIN:VEVENT", f"UID:{uid}", f"DTSTAMP:{now_utc}"])

    if event.all_day:
        start_d = _parse_iso_dt(event.start_iso, tz_name, all_day=True)
        end_d = _parse_iso_dt(event.end_iso, tz_name, is_end=True, all_day=True)
        assert isinstance(start_d, date) and isinstance(end_d, date)
        if end_d < start_d:
            end_d = start_d
        # RFC 5545 all-day DTEND is exclusive; accept either inclusive same-day or exclusive end.
        dt_end_excl = end_d + timedelta(days=1) if end_d == start_d else end_d
        lines.append(f"DTSTART;VALUE=DATE:{start_d.strftime('%Y%m%d')}")
        lines.append(f"DTEND;VALUE=DATE:{dt_end_excl.strftime('%Y%m%d')}")
    else:
        start_dt = _parse_iso_dt(event.start_iso, tz_name, all_day=False)
        end_dt = _parse_iso_dt(event.end_iso, tz_name, is_end=True, all_day=False)
        if isinstance(start_dt, date) and not isinstance(start_dt, datetime):
            start_dt = datetime.combine(start_dt, datetime.min.time(), tzinfo=ZoneInfo(tz_name))
        if isinstance(end_dt, date) and not isinstance(end_dt, datetime):
            end_dt = datetime.combine(end_dt, datetime.min.time(), tzinfo=ZoneInfo(tz_name))
        if end_dt <= start_dt:
            end_dt = start_dt + timedelta(hours=1)
        lines.append(f"DTSTART;TZID={tz_name}:{start_dt.strftime('%Y%m%dT%H%M%S')}")
        lines.append(f"DTEND;TZID={tz_name}:{end_dt.strftime('%Y%m%dT%H%M%S')}")

    lines.append(f"SUMMARY:{escape_ics_text(event.title)}")
    if event.description:
        lines.append(f"DESCRIPTION:{escape_ics_text(event.description)}")
    if event.location:
        lines.append(f"LOCATION:{escape_ics_text(event.location)}")

    for mins in event.reminder_minutes or []:
        lines.extend(
            [
                "BEGIN:VALARM",
                "ACTION:DISPLAY",
                f"DESCRIPTION:{escape_ics_text(event.title)}",
                f"TRIGGER:{_format_valarm_trigger(mins)}",
                "END:VALARM",
            ]
        )

    lines.extend(["END:VEVENT", "END:VCALENDAR"])
    return "\r\n".join(fold_ics_line(line) for line in lines) + "\r\n"


def _parse_ics_dt_prop(prop_key: str, raw_val: str, default_tz: str) -> tuple[str, bool]:
    """Parse an ICS DTSTART/DTEND property into (ISO string, is_all_day)."""
    params = prop_key.upper().split(";")[1:]
    tzid = default_tz
    is_date = False
    for p in params:
        if p == "VALUE=DATE":
            is_date = True
        elif p.startswith("TZID="):
            tzid = p.split("=", 1)[1]

    val = raw_val.strip()
    if is_date or (len(val) == 8 and val.isdigit()):
        d = datetime.strptime(val[:8], "%Y%m%d").date()
        return d.isoformat(), True

    if val.endswith("Z"):
        dt = datetime.strptime(val, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        return dt.isoformat(), False

    dt = datetime.strptime(val[:15], "%Y%m%dT%H%M%S")
    try:
        dt = dt.replace(tzinfo=ZoneInfo(tzid))
    except Exception:
        dt = dt.replace(tzinfo=ZoneInfo(default_tz))
    return dt.isoformat(), False


def parse_ics_events(
    ics_text: str,
    calendar_id: str,
    account_id: str,
    default_tz: str = "UTC",
    etag: str | None = None,
) -> list[CalendarEvent]:
    """Parse VEVENT components from an iCalendar payload."""
    events: list[CalendarEvent] = []
    current: dict[str, tuple[str, str]] | None = None
    in_alarm = False

    for line in unfold_ics_lines(ics_text):
        upper = line.upper()
        if upper == "BEGIN:VEVENT":
            current = {}
            in_alarm = False
            continue
        if upper == "END:VEVENT":
            if current is not None:
                uid = current.get("UID", ("UID", ""))[1]
                title = unescape_ics_text(current.get("SUMMARY", ("SUMMARY", "(Untitled)"))[1])
                description = unescape_ics_text(current.get("DESCRIPTION", ("DESCRIPTION", ""))[1])
                location = unescape_ics_text(current.get("LOCATION", ("LOCATION", ""))[1])
                dtstart_k, dtstart_v = current.get("DTSTART", ("DTSTART", ""))
                dtend_k, dtend_v = current.get("DTEND", ("DTEND", dtstart_v))

                start_iso, all_day = (
                    _parse_ics_dt_prop(dtstart_k, dtstart_v, default_tz)
                    if dtstart_v
                    else ("", False)
                )
                end_iso, _ = (
                    _parse_ics_dt_prop(dtend_k, dtend_v, default_tz)
                    if dtend_v
                    else (start_iso, all_day)
                )

                events.append(
                    CalendarEvent(
                        account_id=account_id,
                        calendar_id=calendar_id,
                        event_id=uid,
                        title=title,
                        start_iso=start_iso,
                        end_iso=end_iso,
                        all_day=all_day,
                        location=location,
                        description=description,
                        etag=etag,
                    )
                )
            current = None
            continue

        if current is None:
            continue
        if upper == "BEGIN:VALARM":
            in_alarm = True
            continue
        if upper == "END:VALARM":
            in_alarm = False
            continue
        if in_alarm or ":" not in line:
            continue

        key_part, val_part = line.split(":", 1)
        base_name = key_part.split(";", 1)[0].upper()
        current[base_name] = (key_part, val_part)

    return events
