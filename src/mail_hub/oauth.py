"""OAuth 2.1 (PKCE + Dynamic Client Registration + CIMD) endpoints for remote MCP clients."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import secrets
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mail_hub.config import HubConfig
from mail_hub.state_store import StateStore, hash_token

_OAUTH_CSRF_COOKIE = "mh_oauth_csrf"
_CODE_TTL_SECONDS = 300
_ALLOWED_AUTH_METHODS = ("none", "client_secret_post", "client_secret_basic")

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version",
    "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
}


def resolve_public_base_url(config: HubConfig, headers: dict[str, str], default_scheme: str = "http") -> str:
    """Resolve the external base URL from config or forwarded request headers."""
    if config.server.public_base_url:
        return config.server.public_base_url.rstrip("/")
    proto = headers.get("x-forwarded-proto", "").split(",")[0].strip() or default_scheme or "http"
    host = headers.get("x-forwarded-host", "").split(",")[0].strip() or headers.get("host", "").strip()
    if host:
        return f"{proto}://{host}".rstrip("/")
    return f"http://127.0.0.1:{config.server.port}"


def _headers_dict(request: Request) -> dict[str, str]:
    return {k.lower(): v for k, v in request.headers.items()}


def _is_valid_redirect_uri(uri: str) -> bool:
    if not isinstance(uri, str) or not uri:
        return False
    return (
        uri.startswith("https://")
        or uri.startswith("http://localhost")
        or uri.startswith("http://127.0.0.1")
    )


def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urllib.parse.urlparse(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    existing.extend((k, v) for k, v in params.items() if v is not None)
    new_query = urllib.parse.urlencode(existing)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def _oauth_error_json(error: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers={**CORS_HEADERS, "Cache-Control": "no-store"},
    )


def _page_shell(title: str, body_html: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)} · Mail Hub OAuth</title>
  <style>
    :root {{ color-scheme: dark light; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 480px; margin: 4rem auto; padding: 0 1rem; line-height: 1.5; background: #0f172a; color: #e2e8f0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.75rem; box-shadow: 0 10px 30px rgba(0,0,0,0.3); }}
    h1 {{ margin-top: 0; font-size: 1.3rem; }}
    .meta {{ background: #0b1120; border: 1px solid #334155; border-radius: 8px; padding: 0.9rem 1rem; margin: 1rem 0; font-size: 0.9rem; }}
    .meta div {{ margin: 0.25rem 0; word-break: break-word; }}
    .label {{ color: #94a3b8; font-weight: 600; }}
    label {{ display: block; font-size: 0.9rem; font-weight: 600; margin-bottom: 0.35rem; }}
    input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 0.65rem 0.75rem; border-radius: 8px; border: 1px solid #475569; background: #0b1120; color: #f8fafc; font-size: 0.95rem; }}
    .actions {{ display: flex; gap: 0.75rem; margin-top: 1.25rem; }}
    button {{ border: none; border-radius: 8px; padding: 0.7rem 1.15rem; font-size: 0.95rem; font-weight: 600; cursor: pointer; }}
    .btn-primary {{ background: #2563eb; color: #ffffff; flex: 1; }}
    .btn-primary:hover {{ background: #1d4ed8; }}
    .btn-deny {{ background: #475569; color: #e2e8f0; }}
    .btn-deny:hover {{ background: #334155; }}
    .err {{ background: #7f1d1d; color: #fee2e2; padding: 0.6rem 0.85rem; border-radius: 8px; font-size: 0.9rem; margin-bottom: 1rem; }}
    .muted {{ color: #94a3b8; font-size: 0.8rem; margin-top: 1rem; }}
  </style>
</head>
<body>
  <div class="card">
    {body_html}
  </div>
</body>
</html>"""


def _render_authorize_page(
    *,
    client_name: str,
    redirect_uri: str,
    scope: str,
    csrf_token: str,
    params: dict[str, str],
    error_message: str = "",
) -> str:
    parsed = urllib.parse.urlparse(redirect_uri)
    redirect_host = parsed.netloc or redirect_uri
    err_html = f'<div class="err">{html.escape(error_message)}</div>' if error_message else ""
    hidden_inputs = "\n".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}" />'
        for k, v in params.items()
    )
    body = f"""
    <h1>Authorize Mail Hub MCP</h1>
    <p>An application is requesting access to your Mail &amp; Calendar MCP tools (sending email still requires separate out-of-band approval).</p>
    {err_html}
    <div class="meta">
      <div><span class="label">Client:</span> {html.escape(client_name)}</div>
      <div><span class="label">Redirect host:</span> {html.escape(redirect_host)}</div>
      <div><span class="label">Scope:</span> {html.escape(scope or 'mail_hub')}</div>
    </div>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}" />
      {hidden_inputs}
      <label for="passphrase">OAuth Passphrase</label>
      <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" autofocus />
      <div class="actions">
        <button type="submit" name="action" value="allow" class="btn-primary">Authorize &amp; Connect</button>
        <button type="submit" name="action" value="deny" class="btn-deny">Deny</button>
      </div>
    </form>
    <p class="muted">Protected with OAuth 2.1 + PKCE (S256).</p>
    """
    return _page_shell("Authorize Client", body)


async def _resolve_and_validate_client(
    store: StateStore, client_id: str, redirect_uri: str
) -> dict[str, Any] | None:
    """Resolve a registered client (or HTTPS CIMD client document) and validate redirect_uri."""
    if not client_id or not redirect_uri:
        return None
    client = store.get_oauth_client(client_id)
    if client is not None:
        if redirect_uri in client["redirect_uris"]:
            return client
        return None

    # Client ID Metadata Document (CIMD) support
    if client_id.startswith("https://") and _is_valid_redirect_uri(redirect_uri):
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as http:
                resp = await http.get(client_id)
            if resp.status_code != 200:
                return None
            doc = resp.json()
            if not isinstance(doc, dict):
                return None
            uris = doc.get("redirect_uris")
            if isinstance(uris, list) and redirect_uri in uris:
                return {
                    "client_id": client_id,
                    "client_name": str(doc.get("client_name") or client_id),
                    "redirect_uris": uris,
                    "client_secret_hash": None,
                    "token_endpoint_auth_method": str(doc.get("token_endpoint_auth_method") or "none"),
                }
        except Exception:
            return None
    return None


def _verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    if not code_verifier or not code_challenge:
        return False
    try:
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    except UnicodeEncodeError:
        return False
    computed = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return hmac.compare_digest(computed, code_challenge)


def _extract_basic_auth(request: Request) -> tuple[str, str]:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Basic "):
        return "", ""
    try:
        decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
        if ":" in decoded:
            cid, csec = decoded.split(":", 1)
            return urllib.parse.unquote(cid), urllib.parse.unquote(csec)
    except Exception:
        pass
    return "", ""


def create_oauth_routes(config: HubConfig, store: StateStore) -> list[Route]:
    """Build Starlette routes for RFC 9728, RFC 8414, RFC 7591, and OAuth 2.1 PKCE."""

    async def options_ok(request: Request) -> Response:
        return Response(status_code=204, headers=CORS_HEADERS)

    async def protected_resource_meta(request: Request) -> JSONResponse:
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=CORS_HEADERS)  # type: ignore[return-value]
        base = resolve_public_base_url(config, _headers_dict(request), request.url.scheme)
        return JSONResponse(
            {
                "resource": f"{base}/mcp",
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mail_hub"],
            },
            headers=CORS_HEADERS,
        )

    async def auth_server_meta(request: Request) -> JSONResponse:
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=CORS_HEADERS)  # type: ignore[return-value]
        base = resolve_public_base_url(config, _headers_dict(request), request.url.scheme)
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "registration_endpoint": f"{base}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": list(_ALLOWED_AUTH_METHODS),
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mail_hub"],
                "client_id_metadata_document_supported": True,
            },
            headers=CORS_HEADERS,
        )

    async def register_client(request: Request) -> Response:
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=CORS_HEADERS)
        try:
            body = await request.json()
        except Exception:
            return _oauth_error_json("invalid_client_metadata", "Request body must be valid JSON.")
        if not isinstance(body, dict):
            return _oauth_error_json("invalid_client_metadata", "Request body must be a JSON object.")

        redirect_uris = body.get("redirect_uris")
        if (
            not isinstance(redirect_uris, list)
            or not redirect_uris
            or not all(_is_valid_redirect_uri(u) for u in redirect_uris)
        ):
            return _oauth_error_json(
                "invalid_redirect_uri",
                "redirect_uris must be a non-empty list of https://, http://localhost, or http://127.0.0.1 URIs.",
            )

        client_name = str(body.get("client_name") or "MCP Client").strip() or "MCP Client"
        auth_method = str(body.get("token_endpoint_auth_method") or "none")
        if auth_method not in _ALLOWED_AUTH_METHODS:
            auth_method = "none"

        client_id = f"mh_{secrets.token_urlsafe(18)}"
        client_secret: str | None = None
        client_secret_hash: str | None = None
        if auth_method != "none":
            client_secret = secrets.token_urlsafe(32)
            client_secret_hash = hash_token(client_secret)

        store.create_oauth_client(
            client_id=client_id,
            client_name=client_name,
            redirect_uris=redirect_uris,
            token_endpoint_auth_method=auth_method,
            client_secret_hash=client_secret_hash,
        )
        store.log_audit("oauth", "register_client", "ok", target_id=client_id, detail={"client_name": client_name})

        resp_body: dict[str, Any] = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
            "client_id_issued_at": int(time.time()),
        }
        if client_secret is not None:
            resp_body["client_secret"] = client_secret
            resp_body["client_secret_expires_at"] = 0

        return JSONResponse(resp_body, status_code=201, headers={**CORS_HEADERS, "Cache-Control": "no-store"})

    async def authorize_get(request: Request) -> Response:
        qp = request.query_params
        response_type = qp.get("response_type", "")
        client_id = qp.get("client_id", "")
        redirect_uri = qp.get("redirect_uri", "")
        code_challenge = qp.get("code_challenge", "")
        code_challenge_method = qp.get("code_challenge_method", "")
        state = qp.get("state", "")
        scope = qp.get("scope", "") or "mail_hub"
        resource = qp.get("resource", "")

        if response_type != "code" or not code_challenge or code_challenge_method != "S256":
            return HTMLResponse(
                _page_shell("Invalid Request", "<h1>Invalid OAuth Request</h1><p>Only response_type=code with PKCE S256 is supported.</p>"),
                status_code=400,
            )

        client = await _resolve_and_validate_client(store, client_id, redirect_uri)
        if client is None:
            return HTMLResponse(
                _page_shell("Invalid Client", "<h1>Invalid Client</h1><p>Unknown client_id or unauthorized redirect_uri.</p>"),
                status_code=400,
            )

        csrf_token = secrets.token_urlsafe(24)
        params = {
            "response_type": response_type,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "state": state,
            "scope": scope,
            "resource": resource,
        }
        page = _render_authorize_page(
            client_name=client["client_name"],
            redirect_uri=redirect_uri,
            scope=scope,
            csrf_token=csrf_token,
            params=params,
        )
        resp = HTMLResponse(page, status_code=200)
        resp.set_cookie(
            key=_OAUTH_CSRF_COOKIE,
            value=csrf_token,
            httponly=True,
            samesite="lax",
            path="/oauth/authorize",
        )
        return resp

    async def authorize_post(request: Request) -> Response:
        form = await request.form()
        csrf_form = str(form.get("csrf_token") or "")
        csrf_cookie = str(request.cookies.get(_OAUTH_CSRF_COOKIE) or "")
        if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
            return HTMLResponse(
                _page_shell("Forbidden", "<h1>Invalid CSRF Token</h1><p>Please reload the authorization page and try again.</p>"),
                status_code=403,
            )

        response_type = str(form.get("response_type") or "")
        client_id = str(form.get("client_id") or "")
        redirect_uri = str(form.get("redirect_uri") or "")
        code_challenge = str(form.get("code_challenge") or "")
        code_challenge_method = str(form.get("code_challenge_method") or "")
        state = str(form.get("state") or "")
        scope = str(form.get("scope") or "mail_hub")
        resource = str(form.get("resource") or "")
        action = str(form.get("action") or "allow")
        passphrase = str(form.get("passphrase") or "")

        if response_type != "code" or not code_challenge or code_challenge_method != "S256":
            return HTMLResponse(
                _page_shell("Invalid Request", "<h1>Invalid OAuth Request</h1><p>Missing required PKCE parameters.</p>"),
                status_code=400,
            )

        client = await _resolve_and_validate_client(store, client_id, redirect_uri)
        if client is None:
            return HTMLResponse(
                _page_shell("Invalid Client", "<h1>Invalid Client</h1><p>Unknown client_id or unauthorized redirect_uri.</p>"),
                status_code=400,
            )

        if action == "deny":
            err_params = {"error": "access_denied"}
            if state:
                err_params["state"] = state
            return RedirectResponse(_append_query_params(redirect_uri, err_params), status_code=302)

        expected = config.server.oauth_passphrase or config.server.bearer_token
        if not expected or not passphrase or not hmac.compare_digest(passphrase, expected):
            params = {
                "response_type": response_type,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method,
                "state": state,
                "scope": scope,
                "resource": resource,
            }
            page = _render_authorize_page(
                client_name=client["client_name"],
                redirect_uri=redirect_uri,
                scope=scope,
                csrf_token=csrf_cookie,
                params=params,
                error_message="Incorrect passphrase. Please try again.",
            )
            return HTMLResponse(page, status_code=401)

        code = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=_CODE_TTL_SECONDS)).isoformat()
        store.create_oauth_code(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource or None,
            scope=scope,
            expires_at=expires_at,
        )
        store.log_audit("oauth", "oauth_authorize", "ok", target_id=client_id)

        ok_params = {"code": code}
        if state:
            ok_params["state"] = state
        return RedirectResponse(_append_query_params(redirect_uri, ok_params), status_code=302)

    async def token_endpoint(request: Request) -> Response:
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=CORS_HEADERS)

        ctype = (request.headers.get("content-type") or "").lower()
        data: dict[str, str]
        if "application/json" in ctype:
            try:
                raw = await request.json()
                data = {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
            except Exception:
                return _oauth_error_json("invalid_request", "Invalid JSON body.")
        else:
            form = await request.form()
            data = {str(k): str(v) for k, v in form.items()}

        basic_id, basic_secret = _extract_basic_auth(request)
        grant_type = data.get("grant_type", "")
        client_id = data.get("client_id") or basic_id
        client_secret = data.get("client_secret") or basic_secret

        if grant_type == "authorization_code":
            code = data.get("code", "")
            code_verifier = data.get("code_verifier", "")
            redirect_uri = data.get("redirect_uri", "")
            if not code or not code_verifier or not redirect_uri or not client_id:
                return _oauth_error_json("invalid_request", "Missing required authorization_code parameters.")

            rec = store.consume_oauth_code(code)
            if rec is None:
                return _oauth_error_json("invalid_grant", "Authorization code is invalid or already used.")

            exp = datetime.fromisoformat(rec["expires_at"])
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) >= exp:
                return _oauth_error_json("invalid_grant", "Authorization code has expired.")

            if rec["client_id"] != client_id or rec["redirect_uri"] != redirect_uri:
                return _oauth_error_json("invalid_grant", "Client ID or redirect URI mismatch.")

            client = store.get_oauth_client(client_id)
            if client is not None and client["client_secret_hash"]:
                if not client_secret or not hmac.compare_digest(hash_token(client_secret), client["client_secret_hash"]):
                    return _oauth_error_json("invalid_client", "Invalid client credentials.", status_code=401)

            if not _verify_pkce_s256(code_verifier, rec["code_challenge"]):
                return _oauth_error_json("invalid_grant", "PKCE code_verifier verification failed.")

            access_ttl = config.server.oauth_access_token_ttl_seconds
            refresh_ttl = config.server.oauth_refresh_token_ttl_seconds
            now = datetime.now(timezone.utc)
            access_token = f"mha_{secrets.token_urlsafe(32)}"
            refresh_token = f"mhr_{secrets.token_urlsafe(32)}"

            store.store_oauth_token(
                access_token,
                "access",
                client_id,
                rec.get("resource"),
                rec.get("scope") or "mail_hub",
                (now + timedelta(seconds=access_ttl)).isoformat(),
            )
            store.store_oauth_token(
                refresh_token,
                "refresh",
                client_id,
                rec.get("resource"),
                rec.get("scope") or "mail_hub",
                (now + timedelta(seconds=refresh_ttl)).isoformat(),
            )
            store.log_audit("oauth", "oauth_token_issued", "ok", target_id=client_id)

            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": access_ttl,
                    "refresh_token": refresh_token,
                    "scope": rec.get("scope") or "mail_hub",
                },
                headers={**CORS_HEADERS, "Cache-Control": "no-store"},
            )

        if grant_type == "refresh_token":
            old_refresh = data.get("refresh_token", "")
            tok = store.validate_oauth_token(old_refresh, "refresh")
            if tok is None:
                return _oauth_error_json("invalid_grant", "Refresh token is invalid, expired, or revoked.")

            if client_id and client_id != tok["client_id"]:
                return _oauth_error_json("invalid_grant", "Client ID mismatch.")
            eff_client_id = tok["client_id"]

            client = store.get_oauth_client(eff_client_id)
            if client is not None and client["client_secret_hash"]:
                if not client_secret or not hmac.compare_digest(hash_token(client_secret), client["client_secret_hash"]):
                    return _oauth_error_json("invalid_client", "Invalid client credentials.", status_code=401)

            store.revoke_oauth_token(old_refresh)

            access_ttl = config.server.oauth_access_token_ttl_seconds
            refresh_ttl = config.server.oauth_refresh_token_ttl_seconds
            now = datetime.now(timezone.utc)
            new_access = f"mha_{secrets.token_urlsafe(32)}"
            new_refresh = f"mhr_{secrets.token_urlsafe(32)}"

            store.store_oauth_token(
                new_access,
                "access",
                eff_client_id,
                tok.get("resource"),
                tok.get("scope") or "mail_hub",
                (now + timedelta(seconds=access_ttl)).isoformat(),
            )
            store.store_oauth_token(
                new_refresh,
                "refresh",
                eff_client_id,
                tok.get("resource"),
                tok.get("scope") or "mail_hub",
                (now + timedelta(seconds=refresh_ttl)).isoformat(),
            )
            store.log_audit("oauth", "oauth_token_refreshed", "ok", target_id=eff_client_id)

            return JSONResponse(
                {
                    "access_token": new_access,
                    "token_type": "Bearer",
                    "expires_in": access_ttl,
                    "refresh_token": new_refresh,
                    "scope": tok.get("scope") or "mail_hub",
                },
                headers={**CORS_HEADERS, "Cache-Control": "no-store"},
            )

        return _oauth_error_json("unsupported_grant_type", f"Grant type '{grant_type}' is not supported.")

    return [
        Route("/.well-known/oauth-protected-resource", endpoint=protected_resource_meta, methods=["GET", "OPTIONS"]),
        Route("/.well-known/oauth-protected-resource/mcp", endpoint=protected_resource_meta, methods=["GET", "OPTIONS"]),
        Route("/.well-known/oauth-authorization-server", endpoint=auth_server_meta, methods=["GET", "OPTIONS"]),
        Route("/.well-known/openid-configuration", endpoint=auth_server_meta, methods=["GET", "OPTIONS"]),
        Route("/oauth/register", endpoint=register_client, methods=["POST", "OPTIONS"]),
        Route("/oauth/authorize", endpoint=authorize_get, methods=["GET"]),
        Route("/oauth/authorize", endpoint=authorize_post, methods=["POST"]),
        Route("/oauth/token", endpoint=token_endpoint, methods=["POST", "OPTIONS"]),
    ]
