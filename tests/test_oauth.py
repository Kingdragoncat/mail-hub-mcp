"""Unit tests for OAuth 2.1 discovery, DCR, PKCE S256, token refresh, and dual Bearer auth."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from pathlib import Path

from starlette.testclient import TestClient

from mail_hub.config import AccountConfig, HubConfig, ServerConfig
from mail_hub.mcp_server import TOOL_NAMES, create_app
from mail_hub.providers.base import ProviderRegistry
from mail_hub.state_store import StateStore
from tests.test_safety_approval import FakeMailProvider


def _make_pkce_pair(verifier: str = "test-pkce-verifier-0123456789abcdef0123456789abcdef") -> tuple[str, str]:
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return verifier, challenge


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m, "CSRF token hidden input not found"
    return m.group(1)


def _parse_mcp_response(resp) -> dict:
    ct = resp.headers.get("content-type", "")
    if "text/event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data: "):
                return json.loads(line[6:])
        raise AssertionError(f"No data line in SSE response: {resp.text}")
    return resp.json()


def _make_app(tmp_path: Path):
    cfg = HubConfig(
        data_dir=tmp_path,
        server=ServerConfig(
            bearer_token="static-secret-token",
            approval_base_url="http://127.0.0.1:8765",
            public_base_url="https://mailhub.example.com",
            oauth_passphrase="super-secret-oauth-pass",
        ),
        accounts=[AccountConfig(id="personal", display_name="Personal", type="imap_smtp", email="alice@example.com")],
    )
    reg = ProviderRegistry(cfg)
    reg.register_provider(cfg.accounts[0], mail_provider=FakeMailProvider("personal"))
    store = StateStore(tmp_path / "state.db")
    return create_app(cfg, registry=reg, store=store)


def test_oauth_discovery_and_www_authenticate_challenge(tmp_path: Path) -> None:
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        unauth = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert unauth.status_code == 401
        assert (
            unauth.headers["www-authenticate"]
            == 'Bearer resource_metadata="https://mailhub.example.com/.well-known/oauth-protected-resource"'
        )

        for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            prm = client.get(path)
            assert prm.status_code == 200
            data = prm.json()
            assert data["resource"] == "https://mailhub.example.com/mcp"
            assert data["authorization_servers"] == ["https://mailhub.example.com"]
            assert data["bearer_methods_supported"] == ["header"]

        as_meta = client.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200
        meta = as_meta.json()
        assert meta["issuer"] == "https://mailhub.example.com"
        assert meta["authorization_endpoint"] == "https://mailhub.example.com/oauth/authorize"
        assert meta["token_endpoint"] == "https://mailhub.example.com/oauth/token"
        assert meta["registration_endpoint"] == "https://mailhub.example.com/oauth/register"
        assert meta["code_challenge_methods_supported"] == ["S256"]
        assert meta["client_id_metadata_document_supported"] is True


def test_oauth_dcr_validation(tmp_path: Path) -> None:
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        bad = client.post(
            "/oauth/register",
            json={"client_name": "Bad Client", "redirect_uris": ["http://evil.example.com/cb"]},
        )
        assert bad.status_code == 400
        assert bad.json()["error"] == "invalid_redirect_uri"

        ok = client.post(
            "/oauth/register",
            json={
                "client_name": "Claude Duet",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert ok.status_code == 201
        reg_data = ok.json()
        assert reg_data["client_id"].startswith("mh_")
        assert reg_data["redirect_uris"] == ["https://claude.ai/api/mcp/auth_callback"]
        assert "client_secret" not in reg_data


def test_oauth_full_pkce_flow_mcp_access_and_refresh(tmp_path: Path) -> None:
    app = _make_app(tmp_path)
    verifier, challenge = _make_pkce_pair()
    redirect_uri = "https://claude.ai/api/mcp/auth_callback"

    with TestClient(app) as client:
        # 1. Dynamic client registration
        reg = client.post(
            "/oauth/register",
            json={
                "client_name": "Claude Test",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code == 201
        client_id = reg.json()["client_id"]

        # 2. Authorization page GET
        auth_params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "xyz-state-123",
            "scope": "mail_hub",
            "resource": "https://mailhub.example.com/mcp",
        }
        get_auth = client.get("/oauth/authorize", params=auth_params)
        assert get_auth.status_code == 200
        assert "Claude Test" in get_auth.text
        csrf = _extract_csrf(get_auth.text)

        # 3. Missing/wrong CSRF cookie fails with 403
        saved_cookies = dict(client.cookies)
        client.cookies.clear()
        no_csrf = client.post(
            "/oauth/authorize",
            data={**auth_params, "csrf_token": csrf, "passphrase": "super-secret-oauth-pass", "action": "allow"},
            follow_redirects=False,
        )
        assert no_csrf.status_code == 403
        client.cookies.update(saved_cookies)

        # 4. Wrong passphrase returns 401
        bad_pw = client.post(
            "/oauth/authorize",
            data={**auth_params, "csrf_token": csrf, "passphrase": "wrong", "action": "allow"},
            follow_redirects=False,
        )
        assert bad_pw.status_code == 401
        assert "Incorrect passphrase" in bad_pw.text

        # 5. Valid passphrase redirects with code & state
        ok_auth = client.post(
            "/oauth/authorize",
            data={**auth_params, "csrf_token": csrf, "passphrase": "super-secret-oauth-pass", "action": "allow"},
            follow_redirects=False,
        )
        assert ok_auth.status_code == 302
        parsed = urllib.parse.urlparse(ok_auth.headers["location"])
        qs = urllib.parse.parse_qs(parsed.query)
        assert parsed.netloc == "claude.ai"
        assert qs["state"] == ["xyz-state-123"]
        code = qs["code"][0]

        # 6. Wrong PKCE verifier fails (and consumes the single-use code!)
        # Re-authorize to test wrong verifier separately from valid exchange
        bad_pkce = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_verifier": "wrong-verifier",
            },
        )
        assert bad_pkce.status_code == 400
        assert bad_pkce.json()["error"] == "invalid_grant"

        # 7. Re-authorize and perform valid exchange
        ok_auth2 = client.post(
            "/oauth/authorize",
            data={**auth_params, "csrf_token": csrf, "passphrase": "super-secret-oauth-pass", "action": "allow"},
            follow_redirects=False,
        )
        code2 = urllib.parse.parse_qs(urllib.parse.urlparse(ok_auth2.headers["location"]).query)["code"][0]

        tok_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert tok_resp.status_code == 200
        tok = tok_resp.json()
        assert tok["token_type"] == "Bearer"
        access_token = tok["access_token"]
        refresh_token = tok["refresh_token"]

        # 8. Code replay must fail
        replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert replay.status_code == 400

        # 9. OAuth access token authenticates /mcp and lists all 16 tools
        mcp_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        init_res = client.post(
            "/mcp",
            headers=mcp_headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert init_res.status_code == 200, init_res.text

        tools_res = client.post(
            "/mcp",
            headers=mcp_headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert tools_res.status_code == 200
        names = [t["name"] for t in _parse_mcp_response(tools_res)["result"]["tools"]]
        assert set(names) == set(TOOL_NAMES)
        assert len(names) == 16

        # 10. Refresh token rotates and revokes the old refresh token
        ref_resp = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id},
        )
        assert ref_resp.status_code == 200
        new_tok = ref_resp.json()
        assert new_tok["access_token"] != access_token
        assert new_tok["refresh_token"] != refresh_token

        old_ref = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id},
        )
        assert old_ref.status_code == 400

        # New access token works on /mcp
        new_init = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {new_tok['access_token']}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert new_init.status_code == 200

        # 11. Static Bearer token still works simultaneously
        static_init = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer static-secret-token",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert static_init.status_code == 200
