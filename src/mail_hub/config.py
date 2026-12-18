"""YAML + .env configuration loader with ${ENV_VAR} interpolation."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ServerConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8765
    approval_base_url: str = "http://127.0.0.1:8765"
    approval_ttl_minutes: int = 15
    bearer_token: str = ""
    public_base_url: str = ""
    oauth_passphrase: str = ""
    oauth_access_token_ttl_seconds: int = 86400
    oauth_refresh_token_ttl_seconds: int = 7776000


class CalendarEntryConfig(BaseModel):
    id: str
    name: str
    url: str
    read_only: bool = False


class AccountConfig(BaseModel):
    id: str
    display_name: str
    type: Literal["imap_smtp", "caldav", "google"]
    enabled: bool = True
    email: str = ""
    username: str = ""
    password: str = ""
    allow_hard_delete: bool = False

    # IMAP/SMTP fields
    imap_host: str = ""
    imap_port: int = 993
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_use_starttls: bool = True
    drafts_folder: str = "Drafts"
    sent_folder: str = "Sent"
    trash_folder: str = "Trash"

    # CalDAV fields
    timezone: str = "UTC"
    calendars: list[CalendarEntryConfig] = Field(default_factory=list)

    # Google OAuth fields
    client_id: str = ""
    client_secret: str = ""
    token_file: str = ""


class DeadlinesWorkerConfig(BaseModel):
    enabled: bool = False
    account: str = "personal"
    source_folder: str = "Deadlines"
    target_folder: str = "Deadlines"
    calendar_account: str = "personal_cal"
    calendar_id: str = "primary"
    timezone: str = "UTC"
    run_hour: int = 17
    gemini_model: str = "gemini-2.5-flash-lite"
    gemini_api_key: str = ""
    sort_inbox: bool = False


class HubConfig(BaseModel):
    data_dir: Path = Path("/data")
    server: ServerConfig = Field(default_factory=ServerConfig)
    accounts: list[AccountConfig] = Field(default_factory=list)
    deadlines_worker: DeadlinesWorkerConfig = Field(default_factory=DeadlinesWorkerConfig)

    def get_account(self, account_id: str) -> AccountConfig | None:
        for acct in self.accounts:
            if acct.id == account_id and acct.enabled:
                return acct
        return None


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a dotenv file into a key/value dictionary."""
    result: dict[str, str] = {}
    if not path.exists():
        return result
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        result[key] = val
    return result


def interpolate_env(value: Any, env_map: dict[str, str]) -> Any:
    """Recursively replace ${VAR} references using env_map (falling back to empty string)."""
    if isinstance(value, str):
        return _ENV_REF_RE.sub(lambda m: env_map.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [interpolate_env(item, env_map) for item in value]
    if isinstance(value, dict):
        return {k: interpolate_env(v, env_map) for k, v in value.items()}
    return value


def resolve_data_dir(data_dir: Path | str | None = None) -> Path:
    if data_dir is not None:
        return Path(data_dir)
    return Path(os.environ.get("MAIL_HUB_DATA_DIR", "/data"))


def load_config(data_dir: Path | str | None = None) -> HubConfig:
    """Load configuration from <data_dir>/.env and <data_dir>/accounts.yaml."""
    root = resolve_data_dir(data_dir)
    env_map = dict(os.environ)
    file_env = parse_env_file(root / ".env")
    # File values override blanks or unset process vars, while explicit process vars also work
    for k, v in file_env.items():
        if v or k not in env_map:
            env_map[k] = v

    yaml_path = root / "accounts.yaml"
    if yaml_path.exists():
        raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or {}
    else:
        raw = {}

    expanded = interpolate_env(raw, env_map)
    if not isinstance(expanded, dict):
        raise ValueError("accounts.yaml must decode to a mapping")

    expanded["data_dir"] = root
    cfg = HubConfig.model_validate(expanded)
    if not cfg.server.bearer_token and env_map.get("MCP_BEARER_TOKEN"):
        cfg.server.bearer_token = env_map["MCP_BEARER_TOKEN"]
    if not cfg.server.public_base_url and env_map.get("MCP_PUBLIC_BASE_URL"):
        cfg.server.public_base_url = env_map["MCP_PUBLIC_BASE_URL"].rstrip("/")
    if not cfg.server.oauth_passphrase and env_map.get("MCP_OAUTH_PASSPHRASE"):
        cfg.server.oauth_passphrase = env_map["MCP_OAUTH_PASSPHRASE"]
    if not cfg.deadlines_worker.gemini_api_key and env_map.get("GEMINI_API_KEY"):
        cfg.deadlines_worker.gemini_api_key = env_map["GEMINI_API_KEY"]
    return cfg
