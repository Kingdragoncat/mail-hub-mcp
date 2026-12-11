"""End-to-end ASGI tests for Bearer auth, Streamable HTTP MCP transport, and all 16 tools."""

from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from mail_hub.config import AccountConfig, HubConfig, ServerConfig
from mail_hub.mcp_server import TOOL_NAMES, create_app
from mail_hub.providers.base import ProviderRegistry
from mail_hub.state_store import StateStore
from tests.test_safety_approval import FakeMailProvider

MCP_HEADERS = {
    "Authorization": "Bearer secret-mcp-token",
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _parse_mcp_response(resp) -> dict:
    ct = resp.headers.get("content-type", "")
    if "text/event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data: "):
                return json.loads(line[6:])
        raise AssertionError(f"No data line in SSE response: {resp.text}")
    return resp.json()


def _rpc(client: TestClient, req_id: int, method: str, params: dict | None = None) -> dict:
    payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    resp = client.post("/mcp", headers=MCP_HEADERS, json=payload)
    assert resp.status_code == 200, resp.text
    return _parse_mcp_response(resp)


def test_mcp_auth_and_tool_execution(tmp_path: Path) -> None:
    cfg = HubConfig(
        data_dir=tmp_path,
        server=ServerConfig(bearer_token="secret-mcp-token", approval_base_url="http://testserver"),
        accounts=[AccountConfig(id="personal", display_name="Personal", type="imap_smtp", email="alice@example.com")],
    )
    reg = ProviderRegistry(cfg)
    prov = FakeMailProvider("personal")
    reg.register_provider(cfg.accounts[0], mail_provider=prov)
    store = StateStore(tmp_path / "state.db")
    app = create_app(cfg, registry=reg, store=store)

    with TestClient(app) as client:
        # /health is open and reports 16 tools
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["tools"] == 16

        # /mcp rejects missing or wrong Bearer token
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code == 401
        assert (
            client.post(
                "/mcp",
                headers={"Authorization": "Bearer wrong-token", "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            ).status_code
            == 401
        )

        # Valid initialize
        init_res = _rpc(
            client,
            1,
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        )
        assert "result" in init_res

        # List all 16 tools and verify NO self-approval tool exists
        tools_res = _rpc(client, 2, "tools/list", {})
        names = [t["name"] for t in tools_res["result"]["tools"]]
        assert set(names) == set(TOOL_NAMES)
        assert len(names) == 16
        assert not any("approve" in n for n in names)

        # Call create_draft with request_approval=True
        draft_res = _rpc(
            client,
            3,
            "tools/call",
            {
                "name": "create_draft",
                "arguments": {
                    "account": "personal",
                    "to": ["bob@example.org"],
                    "subject": "Transcript Question",
                    "body": "When are midterms due?",
                    "request_approval": True,
                },
            },
        )
        draft_payload = json.loads(draft_res["result"]["content"][0]["text"])
        approval_id = draft_payload["approval"]["approval_id"]
        assert draft_payload["approval"]["status"] == "pending"
        assert prov.sent_calls == []

        # Poll status via MCP
        status_res = _rpc(
            client,
            4,
            "tools/call",
            {"name": "get_send_status", "arguments": {"approval_id": approval_id}},
        )
        status_payload = json.loads(status_res["result"]["content"][0]["text"])
        assert status_payload["status"] == "pending"
        assert "csrf_token" not in status_payload

        # Hard delete must be blocked by policy
        del_res = _rpc(
            client,
            5,
            "tools/call",
            {
                "name": "delete_message",
                "arguments": {"account": "personal", "message_id": "INBOX::1::1", "folder": "INBOX", "permanent": True},
            },
        )
        del_payload = json.loads(del_res["result"]["content"][0]["text"])
        assert del_payload["error"]["code"] == "HARD_DELETE_DISABLED"
