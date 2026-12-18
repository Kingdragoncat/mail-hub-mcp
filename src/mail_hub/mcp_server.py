"""Streamable HTTP MCP server + Starlette web app with pure ASGI Bearer auth."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount
from starlette.types import ASGIApp, Receive, Scope, Send

from mail_hub.approval_web import create_approval_routes
from mail_hub.config import HubConfig
from mail_hub.deadline_worker import deadline_worker_loop
from mail_hub.oauth import create_oauth_routes
from mail_hub.models import (
    CalendarEventInput,
    CalendarEventPatch,
    DraftRequest,
    MailHubError,
    SearchQuery,
)
from mail_hub.providers.base import ProviderRegistry
from mail_hub.safety import ApprovalService, enforce_delete_policy
from mail_hub.state_store import StateStore

TOOL_NAMES = (
    "list_accounts",
    "list_folders",
    "list_calendars",
    "search_messages",
    "get_message",
    "get_thread",
    "move_message",
    "update_message_flags",
    "create_draft",
    "request_send_approval",
    "get_send_status",
    "delete_message",
    "list_events",
    "create_event",
    "update_event",
    "delete_event",
)


class BearerAuthMiddleware:
    """Pure ASGI middleware enforcing static Bearer or OAuth 2.1 access token auth on /mcp routes."""

    def __init__(
        self,
        app: ASGIApp,
        expected_token: str,
        store: StateStore | None = None,
        public_base_url: str = "",
    ) -> None:
        self.app = app
        self.expected_token = expected_token
        self.store = store
        self.public_base_url = public_base_url.rstrip("/")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            path = scope.get("path", "")
            if path == "/mcp" or path.startswith("/mcp/"):
                if scope.get("method", "").upper() == "OPTIONS":
                    cors = {
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                        "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
                        "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
                    }
                    await Response(status_code=204, headers=cors)(scope, receive, send)
                    return

                headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in scope.get("headers", [])
                }
                auth_header = headers.get("authorization", "")
                provided = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
                static_ok = bool(
                    self.expected_token
                    and provided
                    and hmac.compare_digest(provided, self.expected_token)
                )
                oauth_ok = bool(
                    not static_ok
                    and provided
                    and self.store is not None
                    and self.store.validate_oauth_token(provided, "access") is not None
                )
                if not (static_ok or oauth_ok):
                    if self.public_base_url:
                        base = self.public_base_url
                    else:
                        proto = headers.get("x-forwarded-proto", "").split(",")[0].strip() or scope.get("scheme", "http")
                        host = headers.get("x-forwarded-host", "").split(",")[0].strip() or headers.get("host", "").strip()
                        base = f"{proto}://{host}".rstrip("/") if host else "http://127.0.0.1:8765"
                    resp = JSONResponse(
                        {"error": {"code": "AUTH_FAILED", "message": "Missing or invalid Bearer token."}},
                        status_code=401,
                        headers={
                            "WWW-Authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
                            "Access-Control-Allow-Origin": "*",
                            "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
                        },
                    )
                    await resp(scope, receive, send)
                    return
        await self.app(scope, receive, send)


def _run_tool(fn: Callable[[], Any]) -> str:
    try:
        result = fn()
        return json.dumps(result, default=_json_default, indent=2)
    except MailHubError as exc:
        return json.dumps(exc.to_dict(), indent=2)
    except Exception as exc:
        return json.dumps(MailHubError("PROVIDER_ERROR", str(exc)).to_dict(), indent=2)


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def build_mcp_server(
    config: HubConfig,
    registry: ProviderRegistry,
    store: StateStore,
    approval_service: ApprovalService,
) -> FastMCP:
    """Instantiate FastMCP and register all 16 unified Mail + Calendar tools."""
    kwargs: dict[str, Any] = {
        "name": "mail-hub",
        "streamable_http_path": "/mcp",
        "stateless_http": True,
    }
    try:
        from mcp.server.transport_security import TransportSecuritySettings

        kwargs["transport_security"] = TransportSecuritySettings(
            enable_dns_rebinding_protection=False,
        )
    except ImportError:
        pass

    mcp = FastMCP(**kwargs)

    @mcp.tool()
    def list_accounts(check_health: bool = False) -> str:
        """List all configured email and calendar accounts and their capabilities."""
        return _run_tool(lambda: [a.model_dump() for a in registry.list_accounts(check_health=check_health)])

    @mcp.tool()
    def list_folders(account: str) -> str:
        """List mail folders/labels for a specific account."""
        return _run_tool(lambda: [f.model_dump() for f in registry.get_mail_provider(account).list_folders()])

    @mcp.tool()
    def list_calendars(account: str | None = None) -> str:
        """List calendars across one account or all configured calendar accounts."""
        def _op() -> list[dict[str, Any]]:
            ids = [account] if account else registry.all_calendar_account_ids()
            out: list[dict[str, Any]] = []
            for aid in ids:
                cals = registry.get_calendar_provider(aid).list_calendars()
                out.extend(c.model_dump() for c in cals)
            return out
        return _run_tool(_op)

    @mcp.tool()
    def search_messages(
        account: str | None = None,
        folder: str | None = None,
        from_addr: str | None = None,
        subject: str | None = None,
        query: str | None = None,
        unread_only: bool = False,
        since_iso: str | None = None,
        limit: int = 25,
    ) -> str:
        """Search emails in one account or across all mail accounts, merged newest-first."""
        def _op() -> list[dict[str, Any]]:
            sq = SearchQuery(
                folder=folder,
                from_addr=from_addr,
                subject=subject,
                query=query,
                unread_only=unread_only,
                since_iso=since_iso,
                limit=limit,
            )
            ids = [account] if account else registry.all_mail_account_ids()
            results = []
            for aid in ids:
                results.extend(registry.get_mail_provider(aid).search_messages(sq))
            results.sort(key=lambda m: m.date_iso, reverse=True)
            return [m.model_dump() for m in results[:limit]]
        return _run_tool(_op)

    @mcp.tool()
    def get_message(account: str, message_id: str, folder: str | None = None) -> str:
        """Fetch full headers, body text, and attachments for a specific email."""
        return _run_tool(lambda: registry.get_mail_provider(account).get_message(message_id, folder=folder).model_dump())

    @mcp.tool()
    def get_thread(account: str, thread_id: str) -> str:
        """Fetch messages in an email thread chronologically."""
        return _run_tool(lambda: [m.model_dump() for m in registry.get_mail_provider(account).get_thread(thread_id)])

    @mcp.tool()
    def move_message(account: str, message_id: str, source_folder: str, target_folder: str) -> str:
        """Move an email between folders/labels directly on the server (syncs to Wino Mail)."""
        def _op() -> dict[str, Any]:
            res = registry.get_mail_provider(account).move_message(message_id, source_folder, target_folder)
            store.log_audit("mcp", "move_message", "ok", account_id=account, target_id=message_id, detail={"to": target_folder})
            return res.model_dump()
        return _run_tool(_op)

    @mcp.tool()
    def update_message_flags(
        account: str,
        message_id: str,
        folder: str,
        is_read: bool | None = None,
        is_flagged: bool | None = None,
    ) -> str:
        """Mark an email read/unread or flagged/unflagged directly on the server."""
        def _op() -> dict[str, Any]:
            res = registry.get_mail_provider(account).update_flags(message_id, folder, is_read=is_read, is_flagged=is_flagged)
            store.log_audit("mcp", "update_message_flags", "ok", account_id=account, target_id=message_id)
            return res.model_dump()
        return _run_tool(_op)

    @mcp.tool()
    def create_draft(
        account: str,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
        html: bool = False,
        reply_to_message_id: str | None = None,
        request_approval: bool = False,
    ) -> str:
        """Create a real draft in the server's Drafts folder (visible in Wino Mail). Optionally request human send approval."""
        def _op() -> dict[str, Any]:
            prov = registry.get_mail_provider(account)
            info = prov.create_draft(
                DraftRequest(
                    to=to,
                    subject=subject,
                    body=body,
                    cc=cc or [],
                    bcc=bcc or [],
                    html=html,
                    reply_to_message_id=reply_to_message_id,
                )
            )
            store.log_audit("mcp", "create_draft", "ok", account_id=account, target_id=info.draft_id, detail={"to": to, "subject": subject})
            payload = info.model_dump()
            if request_approval:
                payload["approval"] = approval_service.request_send_approval(
                    account_id=account,
                    draft_id=info.draft_id,
                    provider=prov,
                    approval_base_url=config.server.approval_base_url,
                    ttl_minutes=config.server.approval_ttl_minutes,
                )
            return payload
        return _run_tool(_op)

    @mcp.tool()
    def request_send_approval(account: str, draft_id: str) -> str:
        """Freeze a draft's content hash and return a Tailscale-only URL for strict one-time human send approval."""
        def _op() -> dict[str, Any]:
            prov = registry.get_mail_provider(account)
            return approval_service.request_send_approval(
                account_id=account,
                draft_id=draft_id,
                provider=prov,
                approval_base_url=config.server.approval_base_url,
                ttl_minutes=config.server.approval_ttl_minutes,
            )
        return _run_tool(_op)

    @mcp.tool()
    def get_send_status(approval_id: str) -> str:
        """Check the status (pending, sent, rejected, expired, invalidated) of a send approval request."""
        return _run_tool(lambda: approval_service.get_send_status(approval_id))

    @mcp.tool()
    def delete_message(account: str, message_id: str, folder: str, permanent: bool = False) -> str:
        """Move an email to Trash (permanent=True is blocked unless allow_hard_delete is enabled for the account)."""
        def _op() -> dict[str, Any]:
            cfg = registry.get_account_config(account)
            enforce_delete_policy(cfg, permanent)
            res = registry.get_mail_provider(account).delete_message(message_id, folder, permanent=permanent)
            store.log_audit("mcp", "delete_message", "ok", account_id=account, target_id=message_id, detail={"permanent": permanent})
            return res.model_dump()
        return _run_tool(_op)

    @mcp.tool()
    def list_events(
        start_iso: str,
        end_iso: str,
        account: str | None = None,
        calendar_id: str | None = None,
    ) -> str:
        """List calendar events in a date/time window across one or all calendar accounts."""
        def _op() -> list[dict[str, Any]]:
            ids = [account] if account else registry.all_calendar_account_ids()
            events = []
            for aid in ids:
                prov = registry.get_calendar_provider(aid)
                cals = [calendar_id] if calendar_id else [c.calendar_id for c in prov.list_calendars()]
                for cid in cals:
                    events.extend(prov.list_events(cid, start_iso, end_iso))
            events.sort(key=lambda e: e.start_iso)
            return [e.model_dump() for e in events]
        return _run_tool(_op)

    @mcp.tool()
    def create_event(
        account: str,
        calendar_id: str,
        title: str,
        start_iso: str,
        end_iso: str,
        all_day: bool = False,
        location: str = "",
        description: str = "",
        reminder_minutes: list[int] | None = None,
    ) -> str:
        """Create an event on a CalDAV (e.g., iCloud Family) or Google Calendar."""
        def _op() -> dict[str, Any]:
            ev = registry.get_calendar_provider(account).create_event(
                calendar_id,
                CalendarEventInput(
                    title=title,
                    start_iso=start_iso,
                    end_iso=end_iso,
                    all_day=all_day,
                    location=location,
                    description=description,
                    reminder_minutes=reminder_minutes,
                ),
            )
            store.log_audit("mcp", "create_event", "ok", account_id=account, target_id=ev.event_id, detail={"calendar_id": calendar_id, "title": title})
            return ev.model_dump()
        return _run_tool(_op)

    @mcp.tool()
    def update_event(
        account: str,
        calendar_id: str,
        event_id: str,
        title: str | None = None,
        start_iso: str | None = None,
        end_iso: str | None = None,
        all_day: bool | None = None,
        location: str | None = None,
        description: str | None = None,
        reminder_minutes: list[int] | None = None,
    ) -> str:
        """Update an existing calendar event on CalDAV or Google Calendar."""
        def _op() -> dict[str, Any]:
            ev = registry.get_calendar_provider(account).update_event(
                calendar_id,
                event_id,
                CalendarEventPatch(
                    title=title,
                    start_iso=start_iso,
                    end_iso=end_iso,
                    all_day=all_day,
                    location=location,
                    description=description,
                    reminder_minutes=reminder_minutes,
                ),
            )
            store.log_audit("mcp", "update_event", "ok", account_id=account, target_id=event_id)
            return ev.model_dump()
        return _run_tool(_op)

    @mcp.tool()
    def delete_event(account: str, calendar_id: str, event_id: str) -> str:
        """Delete a calendar event from CalDAV or Google Calendar."""
        def _op() -> dict[str, Any]:
            res = registry.get_calendar_provider(account).delete_event(calendar_id, event_id)
            store.log_audit("mcp", "delete_event", "ok", account_id=account, target_id=event_id)
            return res.model_dump()
        return _run_tool(_op)

    return mcp


def create_app(
    config: HubConfig,
    registry: ProviderRegistry | None = None,
    store: StateStore | None = None,
) -> ASGIApp:
    """Create the complete ASGI application combining /health, /approve/*, and Bearer-protected /mcp."""
    reg = registry or ProviderRegistry(config)
    st = store or StateStore(config.data_dir / "state.db")
    approval_service = ApprovalService(st)

    mcp = build_mcp_server(config, reg, st, approval_service)
    mcp_asgi = mcp.streamable_http_app()

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette):
        worker_task: asyncio.Task | None = None
        async with mcp.session_manager.run():
            if config.deadlines_worker.enabled:
                worker_task = asyncio.create_task(deadline_worker_loop(config, reg, st))
            try:
                yield
            finally:
                if worker_task is not None:
                    worker_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await worker_task

    routes = [
        *create_approval_routes(reg, approval_service, lambda: len(TOOL_NAMES)),
        *create_oauth_routes(config, st),
        Mount("/", app=mcp_asgi),
    ]
    starlette_app = Starlette(routes=routes, lifespan=lifespan)
    return BearerAuthMiddleware(
        starlette_app,
        expected_token=config.server.bearer_token,
        store=st,
        public_base_url=config.server.public_base_url,
    )
