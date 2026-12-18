# Mail Hub MCP

A self-hosted **unified Mail & Calendar MCP server** (Streamable HTTP) that merges **IMAP/SMTP**, **CalDAV**, **Gmail**, and **Google Calendar** accounts behind **one single MCP endpoint**—with **strict, prompt-injection-safe per-send human approval**.

Connect your email and calendar accounts **once** on your homeserver or workstation, and point any AI client (**Claude Code**, **Claude Desktop**, **Antigravity**, **Cursor**, custom agents) at a single endpoint. Because every write goes straight to your upstream mail/calendar servers, your desktop or mobile mail apps (Wino Mail, Apple Mail, Thunderbird, Gmail, etc.) stay 100% untouched and automatically in sync.

---

## Why Mail Hub MCP?

1. **One MCP server instead of 5 separate integrations:** Search across all mailboxes at once, organize folders, create drafts, and manage calendars across iCloud, Gmail, and custom IMAP/CalDAV servers from one toolset.
2. **Prompt-injection-safe sending (strict per-send human approval):** Giving an LLM direct `send_email` access is dangerous if an incoming email contains prompt-injection instructions. Here, agents can only save drafts and request approval—**no MCP token can self-approve or send mail**.

### How Per-Send Approval Works

```mermaid
sequenceDiagram
    participant Agent as AI Agent (/mcp + Bearer Token)
    participant Hub as Mail Hub MCP
    participant Server as Mail Server (Drafts / SMTP / Gmail)
    participant Human as Human (Browser /approve/{id})

    Agent->>Hub: create_draft(account, to, subject, body, request_approval=True)
    Hub->>Server: Save draft in Drafts folder
    Hub->>Hub: Compute SHA-256 content_hash, store PendingSend (15m TTL)
    Hub-->>Agent: Return draft_id + approval_url (cannot be approved via MCP)
    Human->>Hub: GET /approve/{approval_id}
    Hub-->>Human: Render full To/Cc/Bcc/Subject/Body + CSRF cookie/form
    Human->>Hub: POST /approve/{approval_id}/confirm (Approve & Send)
    Hub->>Server: Re-fetch draft & verify SHA-256 content_hash matches
    alt Draft unchanged & not expired
        Hub->>Server: Send email & delete draft
        Hub-->>Human: Sent!
    else Draft tampered / expired / already decided
        Hub-->>Human: Aborted (no email sent)
    end
```

---

## Security Model

- **Channel & auth separation:** `/mcp` requires `Authorization: Bearer <MCP_BEARER_TOKEN>` (verified with `hmac.compare_digest`). No MCP tool exists to approve sends.
- **TOCTOU tamper protection:** `request_send_approval` freezes a canonical SHA-256 `content_hash` over `(account, from, to, cc, bcc, subject, body, in_reply_to)`. Before sending on confirmation, the server re-fetches the draft from the upstream mail server and aborts (`APPROVAL_HASH_MISMATCH`) if anything changed.
- **Single-use + CSRF + TTL:** Approval IDs are 256-bit random tokens, expire in 15 minutes by default, require a matching `SameSite=Strict; HttpOnly` CSRF cookie + form token on `POST`, and transition atomically in SQLite so replays fail.
- **Safe deletion by default:** `delete_message` moves messages to Trash (`permanent=False`). Passing `permanent=True` is rejected (`HARD_DELETE_DISABLED`) unless `allow_hard_delete: true` is explicitly configured per account.
- **Private binding:** Designed to bind strictly to `127.0.0.1` or your private Tailscale/VPN interface (`BIND_HOST`).

---

## MCP Tools (16)

| Category | Tool | Description |
| --- | --- | --- |
| **Discovery** | `list_accounts` | List configured accounts, capabilities (`mail`, `calendar`), and optional health checks |
| | `list_folders` | List folders/labels on a mail account |
| | `list_calendars` | List calendars across one or all calendar accounts |
| **Mail Read** | `search_messages` | Search one account or fan out across all mail accounts (merged newest-first) |
| | `get_message` | Fetch full headers, extracted plain-text/HTML body, and attachments |
| | `get_thread` | Fetch chronological messages in a thread |
| **Mail Write** | `move_message` | Move a message between folders/labels on the server |
| | `update_message_flags` | Mark read/unread or flagged/unflagged |
| | `create_draft` | Save a real draft into the server's Drafts folder (optionally request send approval) |
| | `request_send_approval` | Freeze a draft's SHA-256 hash and return a one-time human review URL |
| | `get_send_status` | Poll approval state (`pending`, `sent`, `rejected`, `expired`, `invalidated`) |
| | `delete_message` | Move to Trash (`permanent=True` disabled unless explicitly opted in) |
| **Calendar** | `list_events` | List events in a date/time window across one or all calendars |
| | `create_event` | Create an event on CalDAV or Google Calendar |
| | `update_event` | Update an existing event |
| | `delete_event` | Delete an event |

---

## Quickstart (Docker Compose)

1. **Clone and prepare config:**
   ```bash
   git clone https://github.com/Kingdragoncat/mail-hub-mcp.git
   cd mail-hub-mcp
   ```

2. **Start the container:**
   ```bash
   # Optional: set BIND_HOST to your Tailscale IP (defaults to 127.0.0.1)
   docker compose up -d --build
   ```

3. **Create `/data/.env` and `/data/accounts.yaml` inside the `mail_hub_data` volume** (using `.env.example` and `accounts.example.yaml` as templates):
   ```bash
   docker cp .env.example mail-hub-mcp:/data/.env
   docker cp accounts.example.yaml mail-hub-mcp:/data/accounts.yaml
   docker exec mail-hub-mcp chmod 600 /data/.env /data/accounts.yaml
   ```
   Edit `/data/.env` with a strong `MCP_BEARER_TOKEN` (`python -c "import secrets; print(secrets.token_urlsafe(32))"`) and your account credentials (e.g. an Apple App-Specific Password from `account.apple.com` for iCloud IMAP/CalDAV).

4. **(Optional) Authorize Google accounts (Gmail + Google Calendar):**
   Create a **Desktop app** OAuth 2.0 client in Google Cloud Console with **Gmail API** and **Google Calendar API** enabled, add `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` to `/data/.env`, enable the account in `/data/accounts.yaml`, and run:
   ```bash
   docker exec -it mail-hub-mcp python -m mail_hub auth-google personal_gmail
   ```

5. **Restart and verify all accounts:**
   ```bash
   docker restart mail-hub-mcp
   docker exec mail-hub-mcp python -m mail_hub test-auth
   ```

---

## Connecting AI Clients

Replace `<HOST>` (e.g. `127.0.0.1` or your Tailscale IP) and `<MCP_BEARER_TOKEN>`.

### Claude Code (CLI)
```bash
claude mcp add --transport http --scope user mail-hub http://<HOST>:8765/mcp --header "Authorization: Bearer <MCP_BEARER_TOKEN>"
```

### Claude Desktop / Antigravity / Cursor (`mcp-remote` bridge)
Add under `"mcpServers"` in your client's `mcp_config.json` / `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "mail-hub": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://<HOST>:8765/mcp",
        "--allow-http",
        "--header",
        "Authorization: Bearer <MCP_BEARER_TOKEN>"
      ]
    }
  }
}
```
*(Omit `--allow-http` if fronting `mail-hub-mcp` with HTTPS via a reverse proxy such as Caddy or Tailscale Serve.)*

### Claude.ai / Claude Duet (Remote Custom Connector via OAuth 2.1)
`mail-hub-mcp` includes built-in **OAuth 2.1 (PKCE S256)**, **Dynamic Client Registration (RFC 7591)**, **Protected Resource Metadata (RFC 9728)**, **Authorization Server Metadata (RFC 8414)**, and **Client ID Metadata Documents (CIMD)** so cloud MCP clients can connect securely without static header config:

1. Set `MCP_PUBLIC_BASE_URL=https://mailhub.example.com` and a strong `MCP_OAUTH_PASSPHRASE` in `/data/.env`.
2. Expose **only** `/.well-known/*`, `/oauth/*`, and `/mcp` over HTTPS (for example via a path-restricted Cloudflare Tunnel returning `404` for everything else so `/approve/*` stays private on your LAN/Tailnet).
3. In Claude / Claude Duet, go to **Customize → Connectors → + Add → Add custom connector**, enter `https://mailhub.example.com/mcp`, click **Connect**, and enter your `MCP_OAUTH_PASSPHRASE`.

Your existing local clients continue using `MCP_BEARER_TOKEN`, and outgoing emails still require out-of-band human approval on `/approve/*`.

---

## Running Tests Locally

```bash
pip install -e ".[dev]"
pytest -v
```

---

## Acknowledgments

Development of this project was assisted with **Gemini 4 Neon**.

## License

[MIT](LICENSE)
