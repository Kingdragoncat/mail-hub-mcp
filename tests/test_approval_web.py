"""Tests for human-only approval web routes (/health and /approve/*)."""

from pathlib import Path

from starlette.testclient import TestClient

from mail_hub.config import AccountConfig, HubConfig, ServerConfig
from mail_hub.mcp_server import create_app
from mail_hub.providers.base import ProviderRegistry
from mail_hub.safety import ApprovalService
from mail_hub.state_store import StateStore
from tests.test_safety_approval import FakeMailProvider


def _make_test_app(tmp_path: Path):
    cfg = HubConfig(
        data_dir=tmp_path,
        server=ServerConfig(bearer_token="test-bearer-xyz", approval_base_url="http://testserver"),
        accounts=[AccountConfig(id="personal", display_name="Personal", type="imap_smtp", email="alice@example.com")],
    )
    reg = ProviderRegistry(cfg)
    prov = FakeMailProvider("personal")
    reg.register_provider(cfg.accounts[0], mail_provider=prov)
    store = StateStore(tmp_path / "state.db")
    app = create_app(cfg, registry=reg, store=store)
    return app, ApprovalService(store), prov


def test_approval_web_flow_and_csrf_protection(tmp_path: Path) -> None:
    app, svc, prov = _make_test_app(tmp_path)
    req = svc.request_send_approval("personal", "d1", prov, "http://testserver")
    aid = req["approval_id"]

    with TestClient(app) as client:
        assert client.get("/approve/does-not-exist").status_code == 404

        get_resp = client.get(f"/approve/{aid}")
        assert get_resp.status_code == 200
        assert "Application Question" in get_resp.text
        assert prov.sent_calls == []  # GET must never send

        # POST without matching cookie must fail with 403
        rec = svc.get_review_record(aid)
        client.cookies.clear()
        no_cookie = client.post(f"/approve/{aid}/confirm", data={"csrf_token": rec.csrf_token})
        assert no_cookie.status_code == 403
        assert prov.sent_calls == []

        # Re-fetch review page to restore cookie, then valid POST sends once
        assert client.get(f"/approve/{aid}").status_code == 200
        ok_post = client.post(f"/approve/{aid}/confirm", data={"csrf_token": rec.csrf_token})
        assert ok_post.status_code == 200
        assert "approved and sent" in ok_post.text.lower()
        assert prov.sent_calls == ["d1"]

        # Second POST returns 409 conflict
        replay = client.post(f"/approve/{aid}/confirm", data={"csrf_token": rec.csrf_token})
        assert replay.status_code == 409
        assert len(prov.sent_calls) == 1


def test_approval_web_reject_flow(tmp_path: Path) -> None:
    app, svc, prov = _make_test_app(tmp_path)
    req = svc.request_send_approval("personal", "d1", prov, "http://testserver")
    aid = req["approval_id"]
    rec = svc.get_review_record(aid)

    with TestClient(app) as client:
        assert client.get(f"/approve/{aid}").status_code == 200
        rej = client.post(f"/approve/{aid}/reject", data={"csrf_token": rec.csrf_token})
        assert rej.status_code == 200
        assert "rejected" in rej.text.lower()
        assert prov.sent_calls == []
        assert svc.get_send_status(aid)["status"] == "rejected"
