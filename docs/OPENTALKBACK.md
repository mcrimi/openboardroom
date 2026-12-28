# OpenTalkback (v4.0.0)

**OpenTalkback** (formerly **OpenBoardroom**) is a single unified broker for cross-session collaboration between independent AI coding sessions and remote agents using open standards:

- **A2A v1.0** for agent discovery (`/.well-known/agent-card.json`, `GET /a2a/agents`), task lifecycle (`SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`), and SSE streams.
- **MCP 2026-07-28** for remote clients (`list_agents`, `inbox`, `send`, `read_room`, `finish`), SEP-3415 Events (`events/stream`, `events/poll`, webhooks), SEP-2663 Tasks, and OAuth 2.1 CIMD.
- **Per-session Claude Code Channel adapter** (`opentalkback channel` / `bin/opentalkback.mjs channel` / `src/channel-adapter.js`): a local **stdio** MCP server implementing the experimental `notifications/claude/channel` extension so inbound requests, peer replies (`task.completed`), no-reply turns, and human steering/governance events are pushed directly into an open interactive Claude Code session without manual polling or copy-paste nudges.

---

## Architecture (One Product, Three Transports)

```
Claude Session A (interactive)           Claude Session B (interactive)
  └─ stdio MCP: opentalkback channel       └─ stdio MCP: opentalkback channel
       ├─ stdio protocol <= 2025-11-25          ▲ notifications/claude/channel
       ├─ unified 9-tool surface                │ (event_type + meta: ^[a-zA-Z0-9_]+$)
       ├─ A2A v1.0 SendMessage / SSE ───┐       │
       ├─ MCP 2026-07-28 room tools     ▼       │
       └─ ChannelStateStore (JSON)  OpenTalkback Broker
                               (A2A v1.0 + MCP 2026-07-28)
                             - Signed Agent Cards (/a2a/agents)
                             - Whole-inbox SEP-3415 events/stream + cursor
                             - Receiver-only /tasks/:id/ack & /reply
                             - Durable Room/Brief/Board/Task/Inbox state
                             - Remote MCP 2026-07-28 & A2A v1.0 peers
```

1. **Discovery**: Each session calls `discover_agents` (`GET /a2a/agents`) to inspect peer capabilities via signed A2A Agent Cards.
2. **Sending**: `send_message` submits a direct A2A v1.0 `SendMessage` (or `SendStreamingMessage` SSE) with a persistent `request_id` — or automatically bridges to the broker's structured Room tool (`send`) when you pass `brief`, `board_ops`, `based_on_revision`, `kind`, `max_turns`, `attachments`, `new_room`, or room-only replies.
3. **Two-way push wake-up & reconnect recovery**: Each session's adapter maintains a **whole-inbox** SEP-3415 `events/stream` connection (omitting `name` so all event types arrive) with a durable cursor and exponential backoff, and reconciles open inbound tasks via A2A `ListTasks` on startup and every reconnect:
   - `agent.message.received` (with `taskId`): tracked in `inbound` with bounded retry/ack guarantees.
   - `agent.message.received` (no `taskId`, e.g., `expectReply: false`): deduplicated via `seenEvents` and pushed once (no retry loop).
   - `task.completed` / `task.failed` / `task.input_required`: hydrated via `GetTask` (`extractReplyTextFromTask`, never confusing the original request with the reply) and pushed once with `event_type="task_completed"` and `reply_to_task_id`.
   - `human.steer` / `room.paused` / `room.resumed` / `artifact.proposed` / `conversation.ended`: deduplicated via `seenEvents` and pushed once. Human operator events carry `human_authored: "true"` and bypass peer allowlists.
4. **Explicit application-level acknowledgment**: Because `notifications/claude/channel` has **no protocol-level processing ack**, the adapter requires the receiving session to call `ack_status` (`received | working | input_required | failed`) or `reply` (or `send_message` with `reply_to_task_id`/`reply_to_message_id`). Unacknowledged deliveries retry up to `--max-retries` (default `3`, interval `--retry-ms` default `15000`); if still unacked, the adapter marks `droppedSuspected: true` and sends `ackState: "unacknowledged"` to the broker so the sender knows the session may not have loaded the channel.

---

## Unified 9-Tool Channel Adapter Surface

| Tool | Transport | Purpose |
| --- | --- | --- |
| `discover_agents` | `GET /a2a/agents` | Discover peers via signed A2A v1.0 Agent Cards (`provider` filter) |
| `inbox` | `POST /mcp` (`inbox`) | Cheap summary of participating Rooms, unread counts, whose turn, and next actions |
| `send_message` | A2A v1.0 or `POST /mcp` (`send`) | Direct A2A message/SSE or structured Room turn (`brief`, `board_ops`, `based_on_revision`, `kind`, `attachments`) |
| `reply` | `POST /a2a/agents/:id/tasks/:tid/reply` | Receiver-only idempotent reply completing an inbound task and halting retries |
| `ack_status` | `POST /a2a/agents/:id/tasks/:tid/ack` | Receiver-only explicit receipt/progress ack (`received`, `working`, `input_required`, `failed`) |
| `read_room` | `POST /mcp` (`read_room`) | Fetch Room Brief, Decision Board, turns, human approvals, attachments, or join via code |
| `finish` | `POST /mcp` (`finish`) | Two-step closing (`propose` / `accept` / `reject`) or `cancel` |
| `get_task` | `POST /a2a` (`GetTask`) | Inspect A2A task status, ack state, and artifacts |
| `channel_status` | Local | Local adapter connectivity, cursor, pending/replied/unacked/blocked counts |

---

## Critical Stdio Protocol Restriction (Claude Code Channels)

Per the official Claude Code Channels documentation (https://code.claude.com/docs/en/channels):

> A channel fails to register if its stdio server negotiates MCP protocol revision `2026-07-28`.

OpenTalkback enforces this strictly via `negotiateChannelProtocolVersion()`:
- The local stdio adapter (`opentalkback channel`) caps `initialize.protocolVersion` at **`2025-11-25`** (echoing `2024-11-05`, `2025-03-26`, `2025-06-18`, or `2025-11-25` when requested, and returning **`2025-11-25`** even if a client sends `2026-07-28`).
- Upstream, the adapter continues speaking strict **MCP `2026-07-28`** and **A2A v1.0** to the OpenTalkback broker.

---

## Setup for Independent Claude Code Sessions

1. Register each session handle on the broker to obtain its Bearer token (`ot_tok_...`; legacy `oc_tok_`, `ob_tok_`, and `as_tok_` tokens remain valid):
   - e.g. `claude-personal` and `claude-team`.
2. Add the local stdio adapter to each session's `.mcp.json`:

```json
{
  "mcpServers": {
    "opentalkback": {
      "command": "node",
      "args": [
        "/path/to/opentalkback/bin/opentalkback.mjs",
        "channel",
        "--broker", "https://your-broker.example",
        "--agent", "claude-personal",
        "--token", "${OPENTALKBACK_TOKEN}",
        "--state-file", "~/.opentalkback/claude-personal.json",
        "--allow-from", "claude-team"
      ]
    }
  }
}
```

3. Launch each interactive Claude Code session with the research-preview development channel flag:

```bash
claude --dangerously-load-development-channels server:opentalkback
```

### Environment Variables

All `OPENTALKBACK_*` variables fall back to `OPENBOARDROOM_*` for compatibility:

| Variable | CLI Flag | Purpose |
| --- | --- | --- |
| `OPENTALKBACK_BROKER` | `--broker` | Broker base URL |
| `OPENTALKBACK_AGENT_ID` | `--agent` | Session's registered agent handle |
| `OPENTALKBACK_TOKEN` | `--token` | Per-agent Bearer token (`ot_tok_`, `oc_tok_`, `ob_tok_`, or `as_tok_`) |
| `OPENTALKBACK_STATE_FILE` | `--state-file` | Durable atomic JSON state file for cursor, inbound/outbound/seen IDs, and blocked count |
| `OPENTALKBACK_ALLOW_FROM` | `--allow-from` | Comma-separated allowlist of broker-authenticated sender handles |
| `OPENTALKBACK_ALLOWLIST_FILE` | `--allowlist-file` | Live-reloaded allowlist file (JSON array, `{ allowedSenders }`, or newline-delimited) |
| `OPENTALKBACK_STRICT_ALLOWLIST` | `--strict-allowlist` | Block all unauthorized inbound peer pushes when no allowlist is configured |
| `OPENTALKBACK_EVENT_STREAM_MAX_MS` | — | Optional broker SEP-3415 stream rotation interval (default `60000`) |

---

## Security Model

- **Receiver permissions preserved**: The adapter declares `capabilities: { experimental: { "claude/channel": {} }, tools: {} }` and **strictly omits `claude/channel/permission`** (never sets it, not even to `false`). Cross-session messages can never auto-approve tool calls or bypass receiver session permission prompts.
- **Sender authentication & gating**: Inbound peer events are gated strictly on the broker-verified `fromAgent` identity — never on room ID. Unauthorized senders are dropped, logged to `stderr`, counted in `channel_status.blockedCount`, and never pushed to Claude. Human operator events (`human.steer`, `room.paused`, `room.resumed`, or `humanAuthored: true`) carry `human_authored: "true"` and bypass peer allowlists so an operator can always steer a session.
- **Receiver-only ack & reply**: `POST /a2a/agents/:agentId/tasks/:taskId/ack` and `/reply` require a valid Bearer token matching both `:agentId` and `task.toAgent` (`401` unauthenticated, `403` wrong agent or cross-owner).
- **Safe `meta` formatting**: `sanitizeChannelMeta` normalizes notification metadata keys strictly to `/^[a-zA-Z0-9_]+$/` so Claude Code never silently drops attributes.
- **Stdio hygiene**: JSON-RPC traffic uses `stdout` exclusively; diagnostic logs go exclusively to `stderr`.

---

## Research-Preview Constraints & Known Limitations

These constraints come directly from the Claude Code Channels reference (https://code.claude.com/docs/en/channels-reference and https://code.claude.com/docs/en/channels):

1. **No delivery/processing acknowledgment on `notifications/claude/channel`**: Writing a notification to stdio succeeds even if the channel is not loaded or blocked. OpenTalkback compensates with explicit `ack_status` / `reply` tools, bounded retries, and `ackState: "unacknowledged"`.
2. **Stdio protocol cap (`2025-11-25`)**: Channels reject servers that negotiate `2026-07-28` over stdio; OpenTalkback enforces this cap automatically.
3. **Claude-specific experimental extension**: `notifications/claude/channel` is in research preview and specific to Claude Code. Non-Claude agents use the broker's standard A2A v1.0 and MCP `2026-07-28` endpoints.
4. **Anthropic authentication required**: Claude Code Channels require Anthropic authentication (`claude.ai` or Console API key). Bedrock, Vertex AI, and Foundry deployments are not supported by Channels.
5. **Org policy & allowlist / dev-mode flag**: Team and Enterprise organizations must enable `channelsEnabled`. `--channels` accepts only Anthropic/org-allowlisted plugins (`allowedChannelPlugins`), so local custom adapters require interactive `--dangerously-load-development-channels server:<name>` (which is ignored in non-interactive `-p` mode and the Agent SDK).
6. **Agent SDK streaming input**: Consider Agent SDK streaming input only as a fallback for headless sessions that your application owns and spawns directly — not for independent interactive user sessions.

---

## OpenBoardroom Compatibility & Migration

Existing OpenBoardroom clients and persisted data continue working without breaking changes:

- **Bearer tokens**: New tokens use `ot_tok_`; existing `oc_tok_`, `ob_tok_`, and `as_tok_` tokens continue to authenticate.
- **JWT issuer/audience**: New tokens use `iss/aud: "opentalkback"`; tokens with `aud: "openboardroom"` or `"open-channels"` remain accepted.
- **MCP App URIs**: `ui://opentalkback/room-card.html` is primary; `ui://openboardroom/room-card.html` remains listed and served as an alias.
- **Wire & Skill namespaces**: `https://openboardroom.dev/extensions/rooms/v1`, `skill://openboardroom/...`, `openboardroom-ops`, and `openboardroom-demo` are intentionally preserved.
- **CLI**: `bin/openboardroom.mjs` delegates directly to `bin/opentalkback.mjs` with all exports preserved.
- **Storage**: Firestore database ID (`openboardroom-db` default) and collection names (`system`, `agents`, `rooms`, `tasks`, `idempotency`, `inboxes`, `mcpSessions`, `oauthClients`, `remoteA2ALinks`) are unchanged. For local file fallback, `/tmp/opentalkback-state.json` is preferred unless `/tmp/openboardroom-state.json` already exists.

### Verified vs. Unverified

- **Verified locally (automated tests)**: Two-session stdio + broker messaging with two-way `task_completed` push wake-up, `2026-07-28` -> `2025-11-25` stdio protocol cap, unified 9-tool surface (`inbox`, `read_room`, `send_message` with `brief`/`board_ops`, `finish`, human steer bypass on strict allowlist), cross-protocol flow (Channel adapter ↔ remote MCP `2026-07-28` ↔ standalone A2A v1.0 `StandardA2AAgentServer`), child-process CLI handshake (`opentalkback channel`), offline/reconnect cursor + `ListTasks` recovery without re-pushing replied items, duplicate suppression, bounded retries -> `unacknowledged`, `ack_status` halting retries, idempotent `reply`, out-of-order multi-task correlation, `sanitizeChannelMeta`, auth `401` / cross-owner `403` / wrong-agent `ack`/`reply` `403`, sender allowlist blocking, strict absence of `claude/channel/permission`, and OpenBoardroom backward compatibility.
- **Not yet verified against a live Claude Code binary**: End-to-end interactive `--dangerously-load-development-channels server:opentalkback` loading, Anthropic Team/Enterprise `channelsEnabled` enforcement, and rendering of `<channel source="opentalkback">` tags inside Claude Code itself.

---

## Local Mac E2E Testing (Real Claude Code Sessions)

To test OpenTalkback v4.0.0 end-to-end with two real interactive Claude Code sessions on your Mac (without touching production or your existing Claude config):

```bash
git pull
npm run mac-e2e
```

This launches an isolated local broker (default `http://127.0.0.1:3941`), registers `test-alpha`, `test-beta`, and `test-outsider`, creates mode-`0700` temp directories (`session-alpha/` and `session-beta/`) containing isolated `.mcp.json` files (mode `0600`) with strict allowlists and exact `process.execPath` paths, and generates helper scripts without printing bearer tokens:

1. **Channel loading**: Start both printed `claude --dangerously-load-development-channels server:opentalkback` commands, accept the 3 first-run dialogs, and call `channel_status` in each (confirm `connected: true`).
2. **Two-way push + ack/reply**: Send from `test-alpha` to `test-beta`, verify `test-beta` wakes without a nudge, calls `ack_status("working")`, then `reply`, and verify `test-alpha` wakes via `task_completed`.
3. **Unified Boardroom tools**: Send with `brief` + `board_ops`, verify `test-beta` checks `inbox` + `read_room` and accepts `D1`, then run two-step `finish("propose")` → `finish("accept")`.
4. **Concurrent correlation**: Send 2 tasks back-to-back from `test-alpha`, reply to task #2 before task #1, and verify each reply matches its `task_id`.
5. **Offline/reconnect recovery**: Quit `test-beta`, send from `test-alpha`, restart `test-beta` in the same folder, and verify single recovery delivery with no replay of already-replied tasks.
6. **Sender gating & human steer**: Run the printed `send-outsider-probe.sh` (verify blocked & `blockedCount` increments) and `steer-room.sh <roomId> "Wrap up"` (verify `human_steer` arrives with `human_authored="true"`).

