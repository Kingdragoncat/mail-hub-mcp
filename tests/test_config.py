"""Tests for YAML + .env config loading and interpolation."""

from pathlib import Path

from mail_hub.config import load_config


def test_load_config_interpolates_env_and_defaults(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("MCP_BEARER_TOKEN", raising=False)
    monkeypatch.delenv("ICLOUD_APP_PASSWORD", raising=False)

    (tmp_path / ".env").write_text(
        'MCP_BEARER_TOKEN="tok-secret-123"\n'
        "ICLOUD_EMAIL=alice@example.com\n"
        "ICLOUD_APP_PASSWORD=app-pw-xyz\n"
        "# comment line\n",
        encoding="utf-8",
    )
    (tmp_path / "accounts.yaml").write_text(
        """
server:
  bearer_token: "${MCP_BEARER_TOKEN}"
  approval_base_url: "http://127.0.0.1:8765"
accounts:
  - id: personal
    display_name: "Personal"
    type: imap_smtp
    email: "${ICLOUD_EMAIL}"
    username: "${ICLOUD_EMAIL}"
    password: "${ICLOUD_APP_PASSWORD}"
    imap_host: "imap.mail.me.com"
  - id: disabled_acct
    display_name: "Disabled"
    type: imap_smtp
    enabled: false
deadlines_worker:
  enabled: true
  gemini_api_key: "${MISSING_OPTIONAL_VAR}"
""",
        encoding="utf-8",
    )

    cfg = load_config(tmp_path)
    assert cfg.server.bearer_token == "tok-secret-123"
    acct = cfg.get_account("personal")
    assert acct is not None
    assert acct.email == "alice@example.com"
    assert acct.password == "app-pw-xyz"
    assert acct.allow_hard_delete is False
    assert cfg.get_account("disabled_acct") is None
    assert cfg.deadlines_worker.enabled is True
    assert cfg.deadlines_worker.gemini_api_key == ""
