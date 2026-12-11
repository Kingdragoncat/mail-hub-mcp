"""Human-only web routes for reviewing, approving, or rejecting pending email sends."""

from __future__ import annotations

import hmac
import html
from typing import Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from mail_hub.models import MailHubError, PendingSendRecord
from mail_hub.providers.base import ProviderRegistry
from mail_hub.safety import ApprovalService

_COOKIE_NAME = "mh_csrf"


def _page_shell(title: str, body_html: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)} · Mail Hub Approval</title>
  <style>
    :root {{ color-scheme: dark light; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; background: #0f172a; color: #e2e8f0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.5rem; box-shadow: 0 10px 30px rgba(0,0,0,0.3); }}
    h1 {{ margin-top: 0; font-size: 1.35rem; }}
    .badge {{ display: inline-block; padding: 0.2rem 0.65rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; text-transform: uppercase; }}
    .badge-pending {{ background: #92400e; color: #fef3c7; }}
    .badge-sent {{ background: #065f46; color: #d1fae5; }}
    .badge-rejected, .badge-expired, .badge-invalidated, .badge-failed {{ background: #7f1d1d; color: #fee2e2; }}
    .meta {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.95rem; }}
    .meta th {{ text-align: left; width: 110px; color: #94a3b8; padding: 0.35rem 0.5rem 0.35rem 0; vertical-align: top; }}
    .meta td {{ padding: 0.35rem 0; word-break: break-word; }}
    .body-box {{ background: #0b1120; border: 1px solid #334155; border-radius: 8px; padding: 1rem; white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9rem; max-height: 420px; overflow-y: auto; }}
    .actions {{ display: flex; gap: 0.75rem; margin-top: 1.25rem; flex-wrap: wrap; }}
    button {{ border: none; border-radius: 8px; padding: 0.7rem 1.25rem; font-size: 0.95rem; font-weight: 600; cursor: pointer; }}
    .btn-approve {{ background: #16a34a; color: #ffffff; }}
    .btn-approve:hover {{ background: #15803d; }}
    .btn-reject {{ background: #dc2626; color: #ffffff; }}
    .btn-reject:hover {{ background: #b91c1c; }}
    .muted {{ color: #94a3b8; font-size: 0.85rem; }}
  </style>
</head>
<body>
  <div class="card">
    {body_html}
  </div>
</body>
</html>"""


def _render_review_page(record: PendingSendRecord, banner: str = "") -> str:
    snap = record.snapshot
    badge_cls = f"badge-{html.escape(record.status)}"
    body_text = snap.body_text or snap.body_html or "(empty message body)"

    banner_html = f"<p><strong>{html.escape(banner)}</strong></p>" if banner else ""
    actions_html = ""
    if record.status == "pending":
        tok = html.escape(record.csrf_token)
        aid = html.escape(record.approval_id)
        actions_html = f"""
        <div class="actions">
          <form method="post" action="/approve/{aid}/confirm">
            <input type="hidden" name="csrf_token" value="{tok}" />
            <button type="submit" class="btn-approve">Approve &amp; Send Email</button>
          </form>
          <form method="post" action="/approve/{aid}/reject">
            <input type="hidden" name="csrf_token" value="{tok}" />
            <button type="submit" class="btn-reject">Reject</button>
          </form>
        </div>"""
    elif record.error_message:
        actions_html = f'<p class="muted">Details: {html.escape(record.error_message)}</p>'

    cc_row = f"<tr><th>Cc</th><td>{html.escape(', '.join(snap.cc))}</td></tr>" if snap.cc else ""
    bcc_row = f"<tr><th>Bcc</th><td>{html.escape(', '.join(snap.bcc))}</td></tr>" if snap.bcc else ""

    content = f"""
    <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;">
      <h1>Review Outgoing Email</h1>
      <span class="badge {badge_cls}">{html.escape(record.status)}</span>
    </div>
    {banner_html}
    <table class="meta">
      <tr><th>Account</th><td>{html.escape(record.account_id)}</td></tr>
      <tr><th>From</th><td>{html.escape(snap.from_addr)}</td></tr>
      <tr><th>To</th><td>{html.escape(', '.join(snap.to))}</td></tr>
      {cc_row}
      {bcc_row}
      <tr><th>Subject</th><td><strong>{html.escape(snap.subject)}</strong></td></tr>
      <tr><th>Expires</th><td class="muted">{html.escape(record.expires_at)}</td></tr>
    </table>
    <div class="body-box">{html.escape(body_text)}</div>
    {actions_html}
    <p class="muted" style="margin-top:1rem;">Draft hash: <code>{html.escape(record.content_hash[:16])}</code> · Sending verifies the draft has not changed since approval was requested.</p>
    """
    return _page_shell(snap.subject or "Review Email", content)


def _error_status_code(exc: MailHubError) -> int:
    return {
        "NOT_FOUND": 404,
        "AUTH_FAILED": 403,
        "APPROVAL_EXPIRED": 410,
        "APPROVAL_ALREADY_DECIDED": 409,
        "APPROVAL_HASH_MISMATCH": 409,
    }.get(exc.code, 500)


def create_approval_routes(
    registry: ProviderRegistry,
    approval_service: ApprovalService,
    tool_count_provider: Callable[[], int],
) -> list[Route]:
    """Build Starlette routes for /health and /approve/*."""

    async def health(request: Request) -> JSONResponse:
        accounts = [a.id for a in registry.list_accounts(check_health=False)]
        return JSONResponse({"status": "ok", "accounts": accounts, "tools": tool_count_provider()})

    async def review_get(request: Request) -> HTMLResponse:
        approval_id = request.path_params["approval_id"]
        try:
            record = approval_service.get_review_record(approval_id)
        except MailHubError as exc:
            return HTMLResponse(
                _page_shell("Not Found", f"<h1>Not Found</h1><p>{html.escape(exc.message)}</p>"),
                status_code=_error_status_code(exc),
            )
        resp = HTMLResponse(_render_review_page(record), status_code=200)
        resp.set_cookie(
            key=_COOKIE_NAME,
            value=record.csrf_token,
            httponly=True,
            samesite="strict",
            path="/approve",
        )
        return resp

    async def _validate_csrf(request: Request, approval_id: str) -> str:
        form = await request.form()
        form_tok = str(form.get("csrf_token") or "")
        cookie_tok = str(request.cookies.get(_COOKIE_NAME) or "")
        if not form_tok or not cookie_tok or not hmac.compare_digest(form_tok, cookie_tok):
            raise MailHubError("AUTH_FAILED", "Missing or invalid CSRF confirmation cookie/token.")
        return form_tok

    async def confirm_post(request: Request) -> HTMLResponse:
        approval_id = request.path_params["approval_id"]
        try:
            csrf_tok = await _validate_csrf(request, approval_id)
            record = approval_service.get_review_record(approval_id)
            provider = registry.get_mail_provider(record.account_id)
            updated = approval_service.approve_and_send(approval_id, csrf_tok, provider)
            return HTMLResponse(
                _render_review_page(updated, banner="Email approved and sent successfully."),
                status_code=200,
            )
        except MailHubError as exc:
            return HTMLResponse(
                _page_shell("Action Blocked", f"<h1>Action Blocked ({html.escape(exc.code)})</h1><p>{html.escape(exc.message)}</p>"),
                status_code=_error_status_code(exc),
            )

    async def reject_post(request: Request) -> HTMLResponse:
        approval_id = request.path_params["approval_id"]
        try:
            csrf_tok = await _validate_csrf(request, approval_id)
            updated = approval_service.reject_send(approval_id, csrf_tok)
            return HTMLResponse(
                _render_review_page(updated, banner="Send request rejected. The draft remains in Drafts."),
                status_code=200,
            )
        except MailHubError as exc:
            return HTMLResponse(
                _page_shell("Action Blocked", f"<h1>Action Blocked ({html.escape(exc.code)})</h1><p>{html.escape(exc.message)}</p>"),
                status_code=_error_status_code(exc),
            )

    return [
        Route("/health", endpoint=health, methods=["GET"]),
        Route("/approve/{approval_id}", endpoint=review_get, methods=["GET"]),
        Route("/approve/{approval_id}/confirm", endpoint=confirm_post, methods=["POST"]),
        Route("/approve/{approval_id}/reject", endpoint=reject_post, methods=["POST"]),
    ]
