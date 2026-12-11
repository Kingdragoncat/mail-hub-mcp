"""Optional background worker for extracting email deadlines to a configured calendar."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import date, datetime
from zoneinfo import ZoneInfo

import httpx

from mail_hub.config import HubConfig
from mail_hub.models import CalendarEventInput, SearchQuery
from mail_hub.providers.base import ProviderRegistry
from mail_hub.state_store import StateStore

logger = logging.getLogger("mail_hub.deadline_worker")


def extract_deadlines_with_gemini(
    api_key: str,
    model: str,
    today_local: date,
    tz_name: str,
    sender: str,
    subject: str,
    body: str,
) -> list[dict]:
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent?key={api_key}"
    )
    prompt = (
        f"Today's local date is {today_local.isoformat()} ({tz_name}).\n"
        "Extract ONLY concrete future deadlines or scheduled events from this email "
        "(application deadlines, billing/payment due dates, document submissions, "
        "appointments, interviews, or scheduled meetings).\n"
        "Ignore generic marketing, verification codes, or dates strictly before today.\n"
        'Return strict JSON: {"events": [{"title": "...", "start_date": "YYYY-MM-DD", '
        '"end_date": "YYYY-MM-DD or null", "start_time": "HH:MM or null", '
        '"end_time": "HH:MM or null", "all_day": true, "location": "... or null", '
        '"notes": "..."}]}\n\n'
        f"From: {sender}\nSubject: {subject}\nBody:\n{body[:6000]}\n"
    )
    resp = httpx.post(
        url,
        json={
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
        },
        timeout=45.0,
    )
    resp.raise_for_status()
    data = resp.json()
    parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts")) or []
    raw_text = "".join(p.get("text", "") for p in parts).strip()
    if not raw_text:
        return []
    parsed = json.loads(raw_text)
    events = parsed.get("events") if isinstance(parsed, dict) else []
    return events if isinstance(events, list) else []


def run_deadline_pass(
    config: HubConfig,
    registry: ProviderRegistry,
    store: StateStore,
    dry_run: bool = False,
) -> dict[str, int]:
    """Scan unprocessed source_folder messages and push future deadlines to the configured calendar."""
    wcfg = config.deadlines_worker
    if not wcfg.gemini_api_key:
        logger.info("Deadlines worker skipped: GEMINI_API_KEY not set.")
        return {"scanned": 0, "events_created": 0}

    mail_prov = registry.get_mail_provider(wcfg.account)
    cal_prov = registry.get_calendar_provider(wcfg.calendar_account)
    tz = ZoneInfo(wcfg.timezone)
    today_local = datetime.now(tz).date()

    summaries = mail_prov.search_messages(SearchQuery(folder=wcfg.source_folder, limit=100))
    scanned = 0
    created = 0

    for summ in summaries:
        msg_key = summ.thread_id or summ.message_id
        if store.is_deadline_message_processed(msg_key):
            continue

        detail = mail_prov.get_message(summ.message_id, folder=wcfg.source_folder)
        scanned += 1
        events = extract_deadlines_with_gemini(
            api_key=wcfg.gemini_api_key,
            model=wcfg.gemini_model,
            today_local=today_local,
            tz_name=wcfg.timezone,
            sender=detail.from_addr,
            subject=detail.subject,
            body=detail.body_text,
        )

        sender_domain = detail.from_addr.split("@")[-1].lower() if "@" in detail.from_addr else detail.from_addr.lower()
        msg_created = 0
        for ev in events:
            if not isinstance(ev, dict):
                continue
            start_str = str(ev.get("start_date") or "").strip()
            try:
                start_d = date.fromisoformat(start_str)
            except ValueError:
                continue
            if start_d < today_local:
                continue

            title = str(ev.get("title") or "").strip()
            if not title:
                continue
            norm_title = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", title.lower())).strip()
            dedup_key = hashlib.sha256(f"{sender_domain}|{start_d.isoformat()}|{norm_title}".encode()).hexdigest()[:16]
            if store.is_deadline_event_created(dedup_key):
                continue

            if not dry_run:
                all_day = bool(ev.get("all_day", True)) or not ev.get("start_time")
                if all_day:
                    end_d_str = str(ev.get("end_date") or start_d.isoformat())
                    start_iso = start_d.isoformat()
                    end_iso = end_d_str
                else:
                    st = str(ev.get("start_time"))
                    et = str(ev.get("end_time") or st)
                    start_iso = f"{start_d.isoformat()}T{st}:00"
                    end_iso = f"{str(ev.get('end_date') or start_d.isoformat())}T{et}:00"

                cal_prov.create_event(
                    wcfg.calendar_id,
                    CalendarEventInput(
                        title=f"[Deadline] {title}",
                        start_iso=start_iso,
                        end_iso=end_iso,
                        all_day=all_day,
                        location=str(ev.get("location") or ""),
                        description=f"{ev.get('notes', '')}\n\nFrom: {detail.from_addr}\nSubject: {detail.subject}".strip(),
                        reminder_minutes=[10080, 1440],
                    ),
                )
                store.mark_deadline_event_created(dedup_key, title, start_d.isoformat())
            msg_created += 1
            created += 1

        if not dry_run:
            store.mark_deadline_message_processed(msg_key, msg_created)

    return {"scanned": scanned, "events_created": created}


async def deadline_worker_loop(
    config: HubConfig,
    registry: ProviderRegistry,
    store: StateStore,
) -> None:
    """Periodic background loop firing once daily at deadlines_worker.run_hour."""
    last_run_day: date | None = None
    tz = ZoneInfo(config.deadlines_worker.timezone)
    while True:
        try:
            now_local = datetime.now(tz)
            if now_local.hour == config.deadlines_worker.run_hour and last_run_day != now_local.date():
                logger.info("Running daily deadline extraction pass for %s", now_local.date())
                res = await asyncio.to_thread(run_deadline_pass, config, registry, store, False)
                logger.info("Deadline pass complete: %s", res)
                last_run_day = now_local.date()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Deadline worker error: %s", exc)
        await asyncio.sleep(900)
