"""CLI entrypoint for Mail Hub MCP (`serve`, `test-auth`, `auth-google`, `run-deadlines`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import uvicorn

from mail_hub.config import load_config
from mail_hub.deadline_worker import run_deadline_pass
from mail_hub.mcp_server import create_app
from mail_hub.providers.base import ProviderRegistry
from mail_hub.providers.google_provider import run_google_oauth_flow
from mail_hub.state_store import StateStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mail-hub", description="Unified Mail + Calendar MCP Hub")
    parser.add_argument("--data-dir", type=Path, default=None, help="Override MAIL_HUB_DATA_DIR (default /data)")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run the Streamable HTTP MCP + approval web server")
    sub.add_parser("test-auth", help="Verify authentication across all configured accounts")

    ag = sub.add_parser("auth-google", help="Run OAuth 2.0 setup for a configured Google account")
    ag.add_argument("account_id", help="Account ID from accounts.yaml")

    rd = sub.add_parser("run-deadlines", help="Run university deadline extraction pass once")
    rd.add_argument("--dry-run", action="store_true", help="Preview extracted deadlines without creating calendar events")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config(args.data_dir)

    if args.command == "serve":
        app = create_app(config)
        uvicorn.run(app, host=config.server.host, port=config.server.port, log_level="info")
        return 0

    if args.command == "test-auth":
        registry = ProviderRegistry(config)
        summaries = registry.list_accounts(check_health=True)
        if not summaries:
            print("No enabled accounts configured in accounts.yaml.")
            return 1
        all_ok = True
        for acct in summaries:
            ok = acct.health.ok if acct.health else False
            msg = acct.health.message if acct.health else "unknown"
            status = "OK" if ok else "FAIL"
            print(f"[{status}] {acct.id} ({acct.type}): {msg}")
            if not ok:
                all_ok = False
        return 0 if all_ok else 1

    if args.command == "auth-google":
        acct = config.get_account(args.account_id)
        if acct is None or acct.type != "google":
            print(f"Account '{args.account_id}' not found or not of type 'google'.", file=sys.stderr)
            return 1
        tok_path = run_google_oauth_flow(acct, config.data_dir)
        print(f"Saved OAuth token to {tok_path}")
        return 0

    if args.command == "run-deadlines":
        registry = ProviderRegistry(config)
        store = StateStore(config.data_dir / "state.db")
        res = run_deadline_pass(config, registry, store, dry_run=args.dry_run)
        print(f"Deadline pass finished: {res}")
        return 0

    return 1
