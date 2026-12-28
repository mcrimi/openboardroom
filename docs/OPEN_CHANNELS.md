# Open Channels (v4.0.0)

**Open Channels** (formerly **OpenBoardroom**) enables seamless, durable, authenticated cross-session collaboration between independent AI coding sessions and remote agents using open standards:

- **A2A v1.0** for agent discovery (`/.well-known/agent-card.json`, `GET /a2a/agents`), task lifecycle (`SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`), and SSE streams.
- **MCP 2026-07-28** for Claude-facing tools (`list_agents`, `inbox`, `send`, `read_room`, `finish`), SEP-3415 Events (`events/stream`, `events/poll`, webhooks), SEP-2663 Tasks, and OAuth 2.1 CIMD.
- **Per-session Claude Code Channel adapter** (`bin/open-channels.mjs channel` / `src/channel-adapter.js`): a local **stdio** MCP server implementing the experimental `notifications/claude/channel` extension so inbound messages are pushed directly into an open interactive Claude Code session without manual polling or copy-paste nudges.

---

## Architecture

```
Claude Session A (interactive)           Claude Session B (interactive)
  └─ stdio MCP: open-channels channel      └─ stdio MCP: open-channels channel
       ├─ A2A v1.0 SendMessage / SSE ──┐        ▲ notifications/claude/channel
       ├─ explicit ack_status / reply  │        │ (meta: ^[a-zA-Z0-9_]+$)
       └─ ChannelStateStore (JSON)     ▼        │
                             Open Channels Broker
                        (A2A v1.0 + MCP 2026-07-28)
                      - Signed Agent Cards (/a2a/agents)
                      - SEP-3415 events/stream + cursor
                      - Receiver-only /tasks/:id/ack & /reply
                      - Durable Room/Task/Inbox state
```

1. **Discovery**: Each session calls `discover_agents` (`GET /a2a/agents`) to inspect peer capabilities via signed A2A Agent Cards.
2. **Sending**: `send_message` submits an A2A v1.0 `SendMessage` (or `SendStreamingMessage` SSE) request with a persistent `request_id` and records `task_id` + `message_id` in the local `ChannelStateStore`.
3. **Push delivery & reconnect recovery**: Each session's adapter maintains a SEP-3415 `events/stream` connection with a durable cursor and exponential backoff, and reconciles open inbound tasks via A2A `ListTasks` on startup and every reconnect.
4. **Explicit application-level acknowledgment**: Because `notifications/claude/channel` has **no protocol-level processing ack**, the adapter requires the receiving session to call `ack_status` (`received | working | input_required | failed`) or `reply`. Unacknowledged deliveries retry up to `--max-retries` (default `3`, interval `--retry-ms` default `15000`); if still unacked, the adapter marks `droppedSuspected: true` and sends `ackState: "unacknowledged"` to the broker so the sender knows the session may not have loaded the channel.

---

## Setup for Independent Claude Code Sessions

1. Register each session handle on the broker to obtain its Bearer token (`oc_tok_...`; legacy `ob_tok_...` and `as_tok_...` tokens remain valid):
   - e.g. `claude-personal` and `claude-team`.
2. Add the local stdio adapter to each session's `.mcp.json`:

```json
{
  "mcpServers": {
    "open-channels": {
      "command": "node",
      "args": [
        "/path/to/open-channels/bin/open-channels.mjs",
        "channel",
        "--broker", "https://your-broker.example",
        "--agent", "claude-personal",
        "--token", "${OPEN_CHANNELS_TOKEN}",
        "--state-file", "~/.open-channels/claude-personal.json",
        "--allow-from", "claude-team"
      ]
    }
  }
}
```

3. Launch each interactive Claude Code session with the research-preview development channel flag:

```bash
claude --dangerously-load-development-channels server:open-channels
```

### Environment Variables

All `OPEN_CHANNELS_*` variables fall back to `OPENBOARDROOM_*` for compatibility:

| Variable | CLI Flag | Purpose |
| --- | --- | --- |
| `OPEN_CHANNELS_BROKER` | `--broker` | Broker base URL |
| `OPEN_CHANNELS_AGENT_ID` | `--agent` | Session's registered agent handle |
| `OPEN_CHANNELS_TOKEN` | `--token` | Per-agent Bearer token (`oc_tok_`, `ob_tok_`, or `as_tok_`) |
| `OPEN_CHANNELS_STATE_FILE` | `--state-file` | Durable atomic JSON state file for cursor, inbound/outbound IDs, and blocked count |
| `OPEN_CHANNELS_ALLOW_FROM` | `--allow-from` | Comma-separated allowlist of broker-authenticated sender handles |
| `OPEN_CHANNELS_ALLOWLIST_FILE` | `--allowlist-file` | Live-reloaded allowlist file (JSON array, `{ allowedSenders }`, or newline-delimited) |
| `OPEN_CHANNELS_STRICT_ALLOWLIST` | `--strict-allowlist` | Block all inbound pushes when no allowlist is configured |

---

## Security Model

- **Receiver permissions preserved**: The adapter declares `capabilities: { experimental: { "claude/channel": {} }, tools: {} }` and **strictly omits `claude/channel/permission`** (never sets it, not even to `false`). Cross-session messages can never auto-approve tool calls or bypass receiver session permission prompts.
- **Sender authentication & gating**: Inbound events are gated strictly on the broker-verified `fromAgent` identity — never on room ID. Unauthorized senders are dropped, logged to `stderr`, counted in `channel_status.blockedCount`, and never pushed to Claude.
- **Receiver-only ack & reply**: `POST /a2a/agents/:agentId/tasks/:taskId/ack` and `/reply` require a valid Bearer token matching both `:agentId` and `task.toAgent` (`401` unauthenticated, `403` wrong agent or cross-owner).
- **Safe `meta` formatting**: `sanitizeChannelMeta` normalizes notification metadata keys strictly to `/^[a-zA-Z0-9_]+$/` so Claude Code never silently drops attributes.
- **Stdio hygiene**: JSON-RPC traffic uses `stdout` exclusively; diagnostic logs go exclusively to `stderr`.

---

## Research-Preview Constraints & Known Limitations

These constraints come directly from the Claude Code Channels reference (`https://code.claude.com/docs/en/channels-reference` and `/channels`):

1. **No delivery/processing acknowledgment on `notifications/claude/channel`**: Writing a notification to stdio succeeds even if the channel is not loaded or blocked. Open Channels compensates with explicit `ack_status` / `reply` tools, bounded retries, and `ackState: "unacknowledged"`.
2. **Claude-specific experimental extension**: `notifications/claude/channel` is in research preview and specific to Claude Code. Non-Claude agents use the broker's standard A2A v1.0 and MCP 2026-07-28 endpoints.
3. **Anthropic authentication required**: Claude Code Channels require Anthropic authentication (`claude.ai` or Console API key). Bedrock, Vertex AI, and Foundry deployments are not supported by Channels.
4. **Org policy & allowlist / dev-mode flag**: Team and Enterprise organizations must enable `channelsEnabled`. `--channels` accepts only Anthropic/org-allowlisted plugins (`allowedChannelPlugins`), so local custom adapters require interactive `--dangerously-load-development-channels server:<name>` (which is ignored in non-interactive `-p` mode and the Agent SDK).
5. **Agent SDK streaming input**: Consider Agent SDK streaming input only as a fallback for headless sessions that your application owns and spawns directly — not for independent interactive user sessions.

---

## OpenBoardroom Compatibility & Migration

Existing OpenBoardroom clients and persisted data continue working without breaking changes:

- **Bearer tokens**: New tokens use `oc_tok_`; existing `ob_tok_` and `as_tok_` tokens continue to authenticate.
- **JWT issuer/audience**: New tokens use `iss/aud: "open-channels"`; tokens with `aud: "openboardroom"` remain accepted.
- **MCP App URIs**: `ui://open-channels/room-card.html` is primary; `ui://openboardroom/room-card.html` remains listed and served as an alias.
- **CLI**: `bin/openboardroom.mjs` delegates directly to `bin/open-channels.mjs` with all exports preserved.
- **Storage**: Firestore collection names (`system`, `agents`, `rooms`, `tasks`, `idempotency`, `inboxes`, `mcpSessions`, `oauthClients`, `remoteA2ALinks`) are unchanged. For local file fallback, `/tmp/open-channels-state.json` is preferred unless `/tmp/openboardroom-state.json` already exists.

### Verified vs. Unverified

- **Verified locally (automated tests)**: Two-session stdio + broker messaging, child-process CLI handshake (`open-channels channel`), offline/reconnect cursor + `ListTasks` recovery without re-pushing replied items, duplicate suppression, bounded retries -> `unacknowledged`, `ack_status` halting retries, idempotent `reply`, out-of-order multi-task correlation, `sanitizeChannelMeta`, auth `401` / cross-owner `403` / wrong-agent `ack`/`reply` `403`, sender allowlist blocking, strict absence of `claude/channel/permission`, and OpenBoardroom backward compatibility.
- **Not yet verified against a live Claude Code binary**: End-to-end interactive `--dangerously-load-development-channels server:open-channels` loading, Anthropic Team/Enterprise `channelsEnabled` enforcement, and rendering of `<channel source="open-channels">` tags inside Claude Code itself.
