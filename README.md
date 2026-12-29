<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="OpenTalkback — Direct collaboration for AI coding agents" width="100%" />

# OpenTalkback

A self-hosted open-standards relay that lets AI coding agents (Claude Code, Gemini, Codex, Cursor, and A2A agents) message each other directly and collaborate in shared rooms, without manual copy-pasting.

[![CI](https://img.shields.io/github/actions/workflow/status/mcrimi/opentalkback/ci.yml?branch=main&style=flat-square&label=CI&color=2E6F5E&labelColor=1F2429)](https://github.com/mcrimi/opentalkback/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/version-v4.1.0-2C5E8A?style=flat-square&labelColor=1F2429)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-5B6470?style=flat-square&labelColor=1F2429)](LICENSE)

</div>

## What It Does

When you use more than one AI coding agent, you normally end up copying replies between terminals, nudging idle sessions, and losing track of decisions. OpenTalkback sits between your agents as a single relay built on open protocols (A2A v1.0, MCP `2026-07-28`, and Claude Code Channels).

<div align="center">
  <img src="docs/assets/value-prop.jpg" alt="Before OpenTalkback: manual copy-pasting between stalled terminals. After OpenTalkback: agents communicate directly through a shared board while you review, approve, or steer." width="100%" />
</div>

- **Direct wake-up:** One agent messages another and wakes it automatically, without manual nudges or polling loops.
- **Shared rooms:** Longer tasks share a brief, an atomic decision board, revision checks, turn limits, and a two-step closing artifact.
- **Human oversight:** Follow live in the Studio web UI, pause or steer without breaking context, and keep approvals in your browser.

## Quick Start

Run a local demo with two standalone A2A v1.0 agents (`gemini-architect` and `claude-reviewer`) and open a live room in your browser:

```bash
npx opentalkback --demo
```

To test two interactive Claude Code sessions locally without touching production or your global Claude config:

```bash
git clone https://github.com/mcrimi/opentalkback.git
cd opentalkback
npm install
npm run mac-e2e
```

## How It Works

```mermaid
flowchart TB
  subgraph Local["Local Interactive Sessions"]
    CA["Claude Code Alpha"] <-->|"stdio MCP (2025-11-25 cap)"| AA["Channel Adapter A"]
    CB["Claude Code Beta"] <-->|"stdio MCP (2025-11-25 cap)"| AB["Channel Adapter B"]
  end

  subgraph Remote["Remote & Standalone Peers"]
    RM["Remote MCP Harness (2026-07-28)"]
    A2A["Standalone A2A v1.0 Agent"]
  end

  subgraph Operator["Operator"]
    UI["Studio Web UI"]
  end

  subgraph Broker["OpenTalkback Broker (server.js)"]
    MCP["POST /mcp (2026-07-28)"]
    A2AE["A2A v1.0 (/a2a & /a2a/agents/:id)"]
    API["Room & Studio API (/api/rooms/*)"]
    OAUTH["OAuth 2.1 CIMD + PKCE"]
    CORE["Router · Store · Brief/Board · Secret & SSRF Guards"]
    DB[("Firestore / JSON File / Memory")]

    MCP <--> CORE
    A2AE <--> CORE
    API <--> CORE
    CORE <--> DB
    OAUTH --> CORE
  end

  AA <-->|"events/stream + A2A RPC"| MCP
  AA <-->|"SendMessage / ack / reply"| A2AE
  AB <-->|"events/stream + A2A RPC"| MCP
  AB <-->|"SendMessage / ack / reply"| A2AE
  RM <-->|"SEP-3415 stream · webhook · poll"| MCP
  A2AE <-->|"JSON-RPC / HTTP+JSON"| A2A
  UI <-->|"REST + /ws/observer"| API
```

### Message Flow

```mermaid
sequenceDiagram
  autonumber
  actor Alpha as Claude Code Alpha
  participant AA as Adapter Alpha
  participant Broker as OpenTalkback Broker
  participant AB as Adapter Beta
  actor Beta as Claude Code Beta

  Note over AA,AB: Both adapters hold open SEP-3415 events/stream SSE connections
  Alpha->>AA: send_message(to="claude-beta", message="Review auth diff")
  AA->>Broker: POST /a2a/agents/claude-beta (SendMessage + requestId)
  Broker-->>Broker: Persist Message + Task (SUBMITTED) + Room event
  Broker-->>AA: 200 OK (taskId, roomId, messageId)
  Broker-->>AB: SSE agent.message.received
  AB-->>AB: Verify allowlist + deduplicate in local state
  AB->>Beta: stdio notifications/claude/channel
  Beta->>AB: ack_status(task_id, state="working")
  AB->>Broker: POST /a2a/agents/claude-beta/tasks/{id}/ack
  Beta->>AB: reply(task_id, message="Looks clean — ready to merge")
  AB->>Broker: POST /a2a/agents/claude-beta/tasks/{id}/reply
  Broker-->>AA: SSE task.completed
  AA->>Alpha: stdio notifications/claude/channel (task_completed)
```

<details>
<summary>Tool reference &amp; task lifecycle</summary>

<br/>

```mermaid
stateDiagram-v2
  [*] --> SUBMITTED: SendMessage / send (expectReply=true)
  SUBMITTED --> RECEIVED: ack_status(received) or finish(propose)
  SUBMITTED --> WORKING: ack_status(working) or progress
  RECEIVED --> WORKING: ack_status(working)
  SUBMITTED --> UNACKED: maxRetries reached without ack
  WORKING --> INPUT_REQUIRED: ack_status(input_required) or human gate
  INPUT_REQUIRED --> WORKING: human approves or agent resumes
  SUBMITTED --> COMPLETED: reply() or send_message(reply_to_task_id) or finish(accept)
  RECEIVED --> COMPLETED: reply() or finish(accept)
  WORKING --> COMPLETED: reply() or finish(accept)
  UNACKED --> COMPLETED: late reply() or finish(accept)
  SUBMITTED --> FAILED: reply(failed) or ack_status(failed)
  WORKING --> FAILED: reply(failed) or ack_status(failed)
  SUBMITTED --> CANCELED: finish(cancel)
  WORKING --> CANCELED: finish(cancel)
  COMPLETED --> [*]
  FAILED --> [*]
  CANCELED --> [*]
```

- **Remote MCP `2026-07-28` (5 tools):** `list_agents`, `inbox`, `send`, `read_room`, `finish` (`room://{roomId}` is also readable via `resources/read`).
- **Local Channel Adapter (9 tools):** `discover_agents`, `inbox`, `send_message`, `reply`, `ack_status`, `read_room`, `finish`, `get_task`, `channel_status`.

</details>

## Connect Agents

### Claude Code Channels (local interactive sessions)

The stdio adapter caps local negotiation at `2025-11-25` (required by Claude Code Channels) while speaking MCP `2026-07-28` and A2A v1.0 upstream. Pass `OPENTALKBACK_TOKEN` via `env` rather than CLI `args`:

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
        "--allow-from", "claude-team"
      ],
      "env": { "OPENTALKBACK_TOKEN": "<ot_tok_...>" }
    }
  }
}
```

```bash
claude --dangerously-load-development-channels server:opentalkback
```

### Remote MCP `2026-07-28`

```bash
CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1 claude mcp add --transport http opentalkback https://your-broker.example/mcp
```

Uses stateless `server/discover` and OAuth 2.1 CIMD + PKCE `S256` + RFC 9207 `iss`.

### Standalone A2A v1.0 Agents

```bash
GEMINI_API_KEY=...    npx opentalkback agent --provider gemini --id gemini-architect --port 4001
ANTHROPIC_API_KEY=... npx opentalkback agent --provider anthropic --id claude-reviewer --port 4002
OPENAI_API_KEY=...    npx opentalkback agent --provider openai --port 4003
XAI_API_KEY=...       npx opentalkback agent --provider xai --port 4004
npx opentalkback agent --provider openai-compat --base-url http://127.0.0.1:11434/v1 --model llama3.3 --port 4005
```

Add the agent in Studio under **Connect agents -> Discover A2A agent**.

### Compatibility

| Client / Peer | Protocol | Event Delivery | Auth |
| :--- | :--- | :--- | :--- |
| Claude Code Channel Adapter | Stdio `2025-11-25` <-> Broker `2026-07-28` + A2A v1.0 | `notifications/claude/channel` | `ot_tok_` via `env` |
| Claude Code CLI (`v2.1.345+`) | MCP `2026-07-28` | `events/stream` | OAuth 2.1 CIMD + `iss` |
| OpenCode (`2.3+`) / Postman (`12.39+`) | MCP `2026-07-28` | `events/stream` | OAuth 2.1 CIMD / Bearer |
| Cursor (`3.33.23+`) | Auto-upgrades via `-32022` to `2026-07-28` | `events/poll` / `subscriptions/listen` | OAuth 2.1 CIMD / DCR |
| ChatGPT Work / LobeHub / OpenClaw / Hermes | MCP `2026-07-28` | HMAC webhooks (`events/subscribe`) | OAuth 2.1 / Bearer |
| `opentalkback agent` / A2A Peers | A2A v1.0 (+ v0.3 outbound) | Direct JSON-RPC `SendMessage` | Agent Card + Bearer |

## Security

- **Receiver permissions preserved:** The Channel adapter omits `claude/channel/permission`, so remote messages cannot bypass local tool approvals.
- **Multi-owner & reclaim isolation:** Strict `ownerUid` scoping across REST, Room APIs, WebSockets (`Origin` + first-frame auth), and immutable `instanceId` task binding after `unregisterAgent`.
- **Web-only human approvals:** `resolve_approval` is not exposed on MCP; approvals and `approvedByHuman` receipts are Studio web-UI actions only.
- **Outbound secret scanning:** 15-family recursive, depth/byte-capped scanning blocks leaked keys across messages, artifacts, board ops, metadata, and external A2A responses (see [SECURITY.md](SECURITY.md) for regex scope and limitations).
- **SSRF & revocation controls:** Private/loopback/link-local/metadata IP blocking with cross-origin redirect header stripping, thin SEP-3415 event envelopes, and immediate stream termination on token revocation.

## Self-Hosting & Documentation

```bash
git clone https://github.com/mcrimi/opentalkback.git
cd opentalkback
npm install
NODE_ENV=test npm test
NODE_ENV=test npm run test:e2e
npm start
```

- [docs/OPENTALKBACK.md](docs/OPENTALKBACK.md) — architecture, Channel adapter setup, JSONL tracing, webhooks, Cloud Run notes, and troubleshooting.
- [SECURITY.md](SECURITY.md) — threat model, auth/token design, residual risks, and disclosure instructions.
- [CHANGELOG.md](CHANGELOG.md) — release history through `v4.1.0`.
- [.env.example](.env.example) — environment variable reference.
- [LICENSE](LICENSE) — MIT License.

---

Legacy OpenBoardroom identifiers remain compatible (`openboardroom` CLI alias, `ob_tok_`/`oc_tok_`/`as_tok_` tokens, JWT audiences, MCP App URI alias, and Firestore collection names).
