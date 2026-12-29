# OpenTalkback (v4.x)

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
   - `task.completed` / `task.failed` / `task.input_required`: hydrated via `GetTask` (`extractReplyTextFromTask`, never confusing the original request with the reply) and pushed once with `event_type="task_completed"`, `"task_failed"`, or `"task_input_required"` (i.e., `eventName` with `.` replaced by `_`) and `reply_to_task_id`.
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
2. Add the local stdio adapter to each session's `.mcp.json` (pass the Bearer token via `env`, never as a CLI argument — argv leaks via `ps`):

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
        "--state-file", "/Users/you/.opentalkback/claude-personal.json",
        "--allow-from", "claude-team"
      ],
      "env": {
        "OPENTALKBACK_TOKEN": "<ot_tok_...>"
      }
    }
  }
}
```

> **Path warning:** OpenTalkback does **not** expand tilde (`~`) home shortcuts anywhere. Always use explicit absolute paths (in `.mcp.json`, there is no shell expansion, so a leading tilde creates a literal `~` directory inside your repo cwd).

3. Launch each interactive Claude Code session with the research-preview development channel flag:

```bash
claude --dangerously-load-development-channels server:opentalkback
```

### Environment Variables & CLI Flags

See [`../.env.example`](../.env.example) as the single authoritative reference for all environment variables (including `OPENBOARDROOM_*` legacy fallbacks, `DISABLE_DEMO_AGENTS` vs `CONNECT_DEMO_AGENTS`, and `Unreleased` `v4.x` hardening flags). Common `opentalkback channel` CLI flags:

| Flag | Env Var | Purpose |
| --- | --- | --- |
| `--broker` | `OPENTALKBACK_BROKER` | Broker base URL |
| `--agent` | `OPENTALKBACK_AGENT_ID` | Session's registered agent handle |
| `--token` *(discouraged)* | `OPENTALKBACK_TOKEN` | Per-agent Bearer token (`ot_tok_...`; legacy `oc_tok_`, `ob_tok_`, `as_tok_` accepted). Prefer env var over argv |
| `--state-file` | `OPENTALKBACK_STATE_FILE` | Durable atomic JSON state file for cursor, inbound/outbound/seen IDs, and blocked count |
| `--log-file` | `OPENTALKBACK_LOG_FILE` | Optional structured JSONL trace file (new dirs/files created with `0700`/`0600` subject to umask; pre-existing files/dirs are not chmodded in `4c88af1`, while `lstat` symlink rejection and `fchmodSync(fd, 0o600)` land on `v4.1.0+`) |
| `--allow-from` | `OPENTALKBACK_ALLOW_FROM` | Comma-separated allowlist of broker-authenticated sender handles |
| `--allowlist-file` | `OPENTALKBACK_ALLOWLIST_FILE` | Live-reloaded allowlist file (JSON array, `{ allowedSenders }`, or newline-delimited) |
| `--strict-allowlist` | `OPENTALKBACK_STRICT_ALLOWLIST` | Block all unauthorized inbound peer pushes when no allowlist is configured |

Additional flags include `--retry-ms`, `--max-retries`, `--broker-url`, `--id`, and local-dev-only `--allow-insecure-http` (`v4.1.0+`; see `OPENTALKBACK_ALLOW_INSECURE_HTTP` in [`../.env.example`](../.env.example) for allowing non-loopback `http://` bearer-token transmission). Pass explicit absolute paths — `~` is **not** expanded.

---

## Security Model

- **Receiver permissions preserved**: The adapter declares `capabilities: { experimental: { "claude/channel": {} }, tools: {} }` and **strictly omits `claude/channel/permission`** (never sets it, not even to `false`). Cross-session messages can never auto-approve tool calls or bypass receiver session permission prompts.
- **Sender authentication & gating**: Inbound peer events are gated strictly on the broker-verified `fromAgent` identity — never on room ID. Unauthorized senders are dropped, logged to `stderr`, counted in `channel_status.blockedCount`, and never pushed to Claude. On `v4.1.0+`, only `room.paused`, `room.resumed`, and `human.steer` with `humanAuthored === true` qualify as human events (`human_authored: "true"`) and bypass peer allowlists so an operator can always steer a session; arbitrary events carrying `humanAuthored: true` do **not** bypass allowlists. **Caveat in `v4.0.0`/`v4.0.1` (`4c88af1`):** (a) on non-human `artifact.proposed` and `conversation.ended` events, missing/empty `fromAgent` skips the allowlist check; (b) a missing `--allowlist-file` returns `null` and **fails open** unless `--strict-allowlist` is also set — always combine `--allowlist-file` with `--strict-allowlist` on `v4.0.0`/`v4.0.1`. Rejecting missing `fromAgent` on non-human events and fail-closed missing/unreadable `--allowlist-file` handling are in `v4.1.0+`.
- **Receiver-only ack & reply**: `POST /a2a/agents/:agentId/tasks/:taskId/ack` and `/reply` require a valid Bearer token matching both `:agentId` and `task.toAgent` (`401` unauthenticated, `403` wrong agent or cross-owner). Note that `DISABLE_UI_AUTH=1` disables the Firebase Auth operator gate and `ALLOW_ANONYMOUS_MCP=1` allows anonymous `/mcp` requests even when UI auth is enabled — both are strictly for isolated local dev. See [`../SECURITY.md`](../SECURITY.md) for `REQUIRE_MCP_AUTH` caveats in `v4.0.0`/`v4.0.1` vs `v4.1.0+`.
- **Safe `meta` formatting**: `sanitizeChannelMeta` normalizes notification metadata keys strictly to `/^[a-zA-Z0-9_]+$/` so Claude Code never silently drops attributes.
- **Stdio hygiene**: JSON-RPC traffic uses `stdout` exclusively; diagnostic logs go exclusively to `stderr`.

---

## Observability & JSONL Tracing

Available in `v4.0.1` (`4c88af1`) and later (not present in `v4.0.0` live production). All three layers emit single-line JSONL records:

| Layer | Source | Sink |
| --- | --- | --- |
| **Broker A2A & Room API** | `emitTrace` in `server.js` | `stdout` |
| **Broker MCP & streams** | `logMcpDiagnostic` + `mcp_stream` in `src/mcp.js` | `stdout` |
| **Channel Adapter** | `--log-file` / `OPENTALKBACK_LOG_FILE` in `src/channel-adapter.js` | File (`adapter-alpha.log` & `adapter-beta.log` auto-wired by `npm run mac-e2e`) |

- Broker tracing is silent under `NODE_ENV=test` unless `OPENTALKBACK_TRACE_IN_TEST=1` is set; adapter `--log-file` writes whenever configured.
- Log directories are created with mode `0700` and log files with mode `0600`, subject to `umask`; pre-existing parent directories are not chmodded. *(Explicit `lstat` symlink rejection and `fchmodSync(fd, 0o600)` enforcement on the log file land in `v4.1.0+`, not in `4c88af1`.)*

| Logged Fields | Omitted / Redacted (Never Logged) |
| --- | --- |
| `ts`, `component`, `method` / `event` / `action`, `agentId`, `targetAgentId`, `tool`, `roomId`, `taskId`, `messageId`, `state`, `status`, `errorCode`, `durationMs`, `attempts`, `reason`, `isError` | Bearer tokens (`ot_tok_`/`oc_tok_`/`ob_tok_`/`as_tok_`), `Authorization` headers, PII / operator emails, message bodies, raw tool arguments beyond IDs |

Correlate a conversation across broker stdout and both adapter logs:

```bash
jq -R -c 'fromjson? | select(.roomId == "room-123" or .taskId == "task-456") | {ts, component, event: (.event // .method // .action), roomId, taskId, status}' broker.log adapter-alpha.log adapter-beta.log
```

*(Note: `-R` + `fromjson?` skips plain-text broker startup banners so `jq` does not crash; `channel_adapter` events omit `.status`, which renders as `null`.)*

---

## SEP-3415 Webhook Contract

`events/subscribe` / `events/unsubscribe` implements Standard Webhooks HMAC-SHA256 delivery (`src/mcp-frontier.js`):

- **Secret format:** `whsec_` prefix followed by standard base64 decoding to **`24–64` bytes** inclusive.
- **Request headers:** `content-type: application/json`, `webhook-id: msg_<24 hex>`, `webhook-timestamp: <unix sec>`, `webhook-signature: v1,<base64>` (dual space-separated `v1,<new> v1,<prev>` during secret rotation via `prevSecretBytes`), `x-mcp-subscription-id: sub_<16 hex>`.
- **Signing input:** HMAC-SHA256 over `${webhookId}.${timestampSec}.${body}`.
- **TTL & replay:** min `60s` (`60000` ms), max `24h` (`86400000` ms), default `1h` (`3600000` ms). Subscribing with `cursor` replays up to `50` matching events.
- **Timeout & retries:** `8000` ms request timeout, **zero automatic retries**.
- **Auto-disable & revocation:** Deactivates after **5 consecutive failures** (`active = false`, records `failedSince`, sets `lastError` to `http_4xx`, `http_5xx`, `timeout`, `ssrf_blocked`, `tls_error`, or `connection_refused`). Revoking the agent sends a signed `{ type: "terminated", subscriptionId, error: { code: -32024, message } }` payload.
- **SSRF guard:** HTTPS required outside `NODE_ENV=test` loopback; private/link-local/metadata IP ranges rejected (see [`../SECURITY.md`](../SECURITY.md) for DNS rebinding TOCTOU residual risk).
- **Added in `v4.1.0`** *(not in `v4.0.0`/`v4.0.1` `4c88af1`)*: cross-origin `30x` redirect stripping of `authorization`, `cookie`, and `x-a2a-notification-token`; bounded failure-tombstone retention across re-subscribe; per-agent cap of `16` active + tombstoned subscriptions.
- **Catalog events (13):** `agent.message.received`, `human.steer`, `room.paused`, `room.resumed`, `artifact.proposed`, `task.completed`, `task.input_required`, `task.auth_required`, `task.failed`, `task.rejected`, `task.canceled`, `task.status.updated`, `conversation.ended`.
- **Legacy A2A `PushNotificationConfig` difference:** Uses `x-switchboard-timestamp` and `x-switchboard-signature-256: v1=<hex>`, `10s` timeout, and zero automatic retries.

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
- **Storage**: Firestore database ID (`openboardroom-db` default) and collection names (`system`, `agents`, `rooms`, `tasks`, `idempotency`, `inboxes`, `mcpSessions`, `oauthClients`, `remoteA2ALinks`) are unchanged. For local file fallback on `v4.1.0+`, `node server.js` defaults to `${XDG_STATE_HOME:-~/.local/state}/opentalkback/state.json` (falling back to existing `/tmp/opentalkback-state.json` or `/tmp/openboardroom-state.json` with a migration warning), while `bin/opentalkback.mjs` (`opentalkback serve`) still defaults to `/tmp/opentalkback-state.json` (falling back to `/tmp/openboardroom-state.json` if present).

### Gotchas

- **`expect_reply` defaults to `true`** on `send_message`: pass `false` when you do not want a follow-up task. In `v4.0.1+`, `finish("accept")` settles remaining open tasks.
- **`done_when` accepts strings or arrays**: arrays are coerced with `"; "` by `coerceBriefText` before secret scanning (`v4.0.0` crashed with HTTP `400 / -32000`; fixed in `v4.0.1`).
- **`reply_to_task_id` routing**: in `v4.0.0`/`v4.0.1` (`4c88af1`), calling `send_message` with `to` + `reply_to_task_id` and no Boardroom fields takes the direct A2A path without closing the prior broker task or halting retries. In `v4.1.0+`, it routes through Boardroom MCP `send` with local `roomId` fallback (and rejects combining `stream: true` with `reply_to_task_id`).
- **`seenEventsCount` vs `inboundTotal: 0`**: one-shot push events (`task_completed`, `human_steer`, `conversation_ended`) are stored in `seenEvents`, not `inbound`, so `inboundTotal: 0` on the sender after a peer replies is expected.
- **Closed rooms report `whoseTurn: null`** (`v4.0.1+`), and `nextAction` no longer suggests `send` or `finish("propose")`.
- **`claude/channel/permission` is strictly omitted** (never declared, not even as `false`).

### Verified vs. Unverified

1. **Proven on real Mac sessions (`v4.0.0`):** live channel loading (Personal Pro; Team/Enterprise requires `channelsEnabled: true`), zero-nudge push wake-up / `ack_status("working")` / `reply` / `task_completed`, Boardroom `inbox` / `read_room` / D1 accept / two-step `finish` closing at rev 5, and reverse-order concurrent completion in **separate rooms** (`#2 BRAVO-TWO` before `#1 ALPHA-ONE`, 16 ms apart).
2. **Covered by automated regression & E2E suites (v4.1.0+):** Subtest 10 of `tests/v40-opentalkback.test.js`, `tests/persistence-contracts.test.js`, and the opaque-box E2E suite via `NODE_ENV=test npm run test:e2e` (plus `NODE_ENV=test npm test`).
3. **Remaining live Mac checks (after pulling/deploying `v4.0.1`+):** same-room concurrent tasks answered in reverse order, offline/reconnect recovery (`ListTasks` without replaying replied items), outsider probe + `steer-room.sh` human steer, and trace correlation review across `adapter-alpha.log` / `adapter-beta.log` / broker stdout.

---

## Local Mac E2E Testing (Real Claude Code Sessions)

To test OpenTalkback v4.x end-to-end with two real interactive Claude Code sessions on your Mac (without touching production or your existing Claude config):

```bash
git pull
npm run mac-e2e
```

This launches an isolated local broker (default `http://127.0.0.1:3941`), registers `test-alpha`, `test-beta`, and `test-outsider`, creates mode-`0700` temp directories (`session-alpha/` and `session-beta/`; at `4c88af1`, their creation was subject to `umask` — explicit `chmodSync` is added in `v4.1.0+`) containing isolated `.mcp.json` files (mode `0600`) with strict allowlists and exact `process.execPath` paths, wires `--log-file` to `adapter-alpha.log` and `adapter-beta.log`, and generates helper scripts without printing bearer tokens *(note: at `v4.0.1` `4c88af1`, `scripts/mac-e2e-harness.mjs` still wrote `--token` into `.mcp.json` `args`; it is migrated to the `OPENTALKBACK_TOKEN` env var in `v4.1.0+`)*:

1. **Channel loading**: Start both printed `claude --dangerously-load-development-channels server:opentalkback` commands, accept the 3 first-run dialogs, and call `channel_status` in each (confirm `connected: true`).
2. **Two-way push + ack/reply**: Send from `test-alpha` to `test-beta`, verify `test-beta` wakes without a nudge, calls `ack_status("working")`, then `reply`, and verify `test-alpha` wakes via `task_completed`.
3. **Unified Boardroom tools**: Send with `brief` + `board_ops`, verify `test-beta` checks `inbox` + `read_room` and accepts `D1`, then run two-step `finish("propose")` → `finish("accept")`.
4. **Concurrent correlation**: Send 2 tasks back-to-back from `test-alpha` (including same-room), reply to task #2 before task #1, and verify each reply matches its `task_id`.
5. **Offline/reconnect recovery**: Quit `test-beta`, send from `test-alpha`, restart `test-beta` in the same folder, and verify single recovery delivery with no replay of already-replied tasks.
6. **Sender gating & human steer**: Run the printed `send-outsider-probe.sh` (verify blocked & `blockedCount` increments) and `steer-room.sh <roomId> "Wrap up"` (verify `human_steer` arrives with `human_authored="true"`).

---

## Troubleshooting & Cloud Run Upgrade Checklist

- **Team / Enterprise org policy blocking dev channels:** confirm `channelsEnabled: true` is enabled in your Anthropic org policy (Personal Pro accounts allow dev channels directly).
- **Cloud Run upgrade (`ALLOWED_OPERATOR_EMAILS`, `REQUIRE_MCP_AUTH`, `ALLOW_MCP_CLIENT_EXTEND`, `DISABLE_DCR`):** verify `ALLOWED_OPERATOR_EMAILS` is populated on the live service **before** enabling `REQUIRE_OPERATOR_ALLOWLIST=1` (`v4.1.0+` opt-in; prior to `v4.1.0`, an empty allowlist permits any verified Google account). On `v4.1.0+`: `REQUIRE_MCP_AUTH=1` strictly overrides `ALLOW_ANONYMOUS_MCP=1` (ignored in `v4.0.0`/`v4.0.1`), `ALLOW_MCP_CLIENT_EXTEND` defaults OFF in prod (opt-in `=1`), `DISABLE_DCR=1` disables unauthenticated `/oauth/register`, `WS /ws/observer` uses `Origin` validation + first-frame `{ type: 'auth', idToken }`, and agent JWTs enforce `tokenVersion` (`tv` claim; missing `tv` or revoked/deleted agents return `401`).
- **`403` on `/tasks/:id/ack` or `/reply`:** these endpoints require the **target agent's** Bearer token (`task.toAgent`), not the sender's.
- **`-32022` confusion:** HTTP `400` + `-32022` means unsupported MCP protocol version (cap stdio at `2025-11-25`; use `2026-07-28` on `POST /mcp`). `POST /mcp` unconditionally rejects `method: "initialize"` with HTTP `400 / -32022` even when `2026-07-28` is sent — remote MCP clients must call `server/discover` instead. HTTP `422` + `-32022` means outbound secret detected on A2A/REST; MCP tool secret blocks return HTTP `200` with `result.isError: true` and `structuredContent.status: "secret_blocked"`.
- **Corrupt local state JSON:** inspect and back up `STATE_FILE` (broker) or `OPENTALKBACK_STATE_FILE` (adapter), move or repair the corrupt file, and restart (re-register agents / reconnect sessions as needed).
- **`/tmp` → private state file migration:** `node server.js` defaults to `${XDG_STATE_HOME:-~/.local/state}/opentalkback/state.json` on `v4.1.0+` (fallback reads from `/tmp/opentalkback-state.json` and `/tmp/openboardroom-state.json` remain supported), while `opentalkback serve` CLI still defaults to `/tmp/opentalkback-state.json`. Production/shared hosts should set explicit `STATE_FILE` / `OPENTALKBACK_STATE_FILE` inside a `0700` directory with `0600` file permissions.
- **Demo agents still starting:** on `v4.0.1`, `node server.js` reads `DISABLE_DEMO_AGENTS=1` and `npx opentalkback serve` reads `CONNECT_DEMO_AGENTS=0`; on `v4.1.0+`, both entrypoints honor both flags and default demo agents OFF under `NODE_ENV=production` / `K_SERVICE`. See [`../.env.example`](../.env.example).


