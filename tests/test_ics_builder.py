"""Tests for RFC 5545 ICS builder and parser."""

from mail_hub.ics_builder import build_ics_event, parse_ics_events
from mail_hub.models import CalendarEventInput


def test_build_and_parse_all_day_event() -> None:
    ev = CalendarEventInput(
        title="Project Kickoff, Final; Day\\Now",
        start_iso="2027-05-01",
        end_iso="2027-05-01",
        all_day=True,
        location="Online Portal",
        description="Line 1\nLine 2, with comma; and semicolon",
        reminder_minutes=[10080, 1440],
    )
    ics = build_ics_event("uid-allday-1", ev)
    assert "\r\n" in ics
    assert "DTSTART;VALUE=DATE:20270501" in ics
    assert "DTEND;VALUE=DATE:20270502" in ics
    assert "TRIGGER:-P7D" in ics
    assert "TRIGGER:-P1D" in ics

    parsed = parse_ics_events(ics, calendar_id="primary", account_id="personal_cal")
    assert len(parsed) == 1
    p = parsed[0]
    assert p.event_id == "uid-allday-1"
    assert p.all_day is True
    assert p.start_iso == "2027-05-01"
    assert p.end_iso == "2027-05-02"
    assert p.title == ev.title
    assert p.description == ev.description
    assert p.location == "Online Portal"


def test_build_and_parse_timed_event_with_folding() -> None:
    long_desc = "A" * 180
    ev = CalendarEventInput(
        title="Advisor Call",
        start_iso="2027-02-15T14:30:00-05:00",
        end_iso="2027-02-15T15:30:00-05:00",
        all_day=False,
        description=long_desc,
        reminder_minutes=[30],
    )
    ics = build_ics_event("uid-timed-1", ev, tz_name="America/New_York")
    assert "BEGIN:VTIMEZONE" in ics
    assert "DTSTART;TZID=America/New_York:20270215T143000" in ics
    assert "TRIGGER:-PT30M" in ics
    for raw_line in ics.split("\r\n"):
        assert len(raw_line.encode("utf-8")) <= 75

    parsed = parse_ics_events(ics, calendar_id="primary", account_id="personal_cal")
    assert len(parsed) == 1
    assert parsed[0].all_day is False
    assert parsed[0].description == long_desc
    assert parsed[0].start_iso.startswith("2027-02-15T14:30:00")
