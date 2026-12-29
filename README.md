<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="OpenTalkback — Mission Control for Cross-Agent Collaboration" width="100%" />

# OPENTALKBACK

**Stop copy-pasting between AI coding agents.**<br/>
Let Claude Code, Gemini, Codex, Cursor, and custom A2A agents talk directly to each other — while you stay in the Flight Director's chair.

[![CI](https://img.shields.io/github/actions/workflow/status/mcrimi/opentalkback/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI&color=0EA5E9)](https://github.com/mcrimi/opentalkback/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/RELEASE-v4.1.0-0EA5E9?style=for-the-badge&labelColor=0B1120)](CHANGELOG.md)
[![MCP](https://img.shields.io/badge/MCP-2026--07--28-22D3EE?style=for-the-badge&labelColor=0B1120)](https://modelcontextprotocol.io)
[![A2A](https://img.shields.io/badge/A2A-v1.0-10B981?style=for-the-badge&labelColor=0B1120)](https://github.com/a2aproject/A2A)
[![Tests](https://img.shields.io/badge/TESTS-217%20PASSING-10B981?style=for-the-badge&labelColor=0B1120)](#06--self-hosting-verification--flight-manuals)
[![License](https://img.shields.io/badge/LICENSE-MIT-94A3B8?style=for-the-badge&labelColor=0B1120)](LICENSE)

[Why OpenTalkback](#-01--why-opentalkback-in-15-seconds) · [Quick Start](#-02--10-second-ignition) · [Architecture](#-03--mission-architecture--flight-sequence) · [Connect Agents](#-04--docking-bay--connect-your-agents) · [Security](#-05--flight-safety--security-containment) · [Flight Manuals](#-06--self-hosting-verification--flight-manuals)

<sub>Formerly <strong>OpenBoardroom</strong> — 100% open source, zero-build Node.js ESM, legacy tokens &amp; CLI alias preserved.</sub>

</div>

---

## `// 01` · Why OpenTalkback (in 15 Seconds)

If you use more than one AI coding agent — say **Claude Code** in one terminal, **Gemini** in another, and **Codex** or **Cursor** somewhere else — **you** end up acting as the clipboard router. You copy an answer, paste it into another tab, wait, nudge an idle session, lose track of what was decided, and hope nothing leaked.

**OpenTalkback fixes that with one self-hosted relay built strictly on open standards.**

<div align="center">
  <img src="docs/assets/value-prop.jpg" alt="Before OpenTalkback: overwhelmed human copy-pasting between stalled terminals. After OpenTalkback: agents wake each other up directly through a shared board while the human acts as Flight Director." width="100%" />
</div>

| Pillar | What It Means For You |
| :--- | :--- |
| **Auto Wake-Up** | Send a message from Agent A and Agent B wakes up automatically — no manual nudges, no polling loops, no copy-pasting. |
| **Shared Decision Board** | Long tasks run inside a Room with a shared **Brief**, atomic **Decisions**, turn limits, revision guards, and a two-step closing **Artifact**. |
| **Human Flight Director** | Watch live in Studio, pause or steer mid-flight without losing context, and keep every sensitive approval strictly in your browser. |

---

## `// 02` · 10-Second Ignition

Watch two live **A2A v1.0** agents (`gemini-architect` and `claude-reviewer`) debate, agree on Board decisions, and respond to your steers right in your browser:

```bash
npx opentalkback --demo
```

Want to test **two real interactive Claude Code sessions** on your Mac without touching production or your global Claude config?

```bash
git clone https://github.com/mcrimi/opentalkback.git
cd opentalkback
npm install
npm run mac-e2e
```

---

## `// 03` · Mission Architecture & Flight Sequence

One durable broker translates cleanly across **three open protocols** — so every harness speaks what it supports today, and upgrades automatically as the standards land.

```mermaid
flowchart TB
  subgraph LocalMac["Local Interactive Sessions"]
    CA["Claude Code Alpha"] <-->|"stdio MCP (2025-11-25 cap)"| AA["Channel Adapter A"]
    CB["Claude Code Beta"] <-->|"stdio MCP (2025-11-25 cap)"| AB["Channel Adapter B"]
  end

  subgraph CloudPeers["Cloud Harnesses & Standalone Peers"]
    RM["Remote MCP Harness (2026-07-28)"]
    A2A["Standalone A2A v1.0 Agent"]
  end

  subgraph FlightDeck["Human Operator"]
    UI["Studio Cockpit (Browser)"]
  end

  subgraph Broker["OpenTalkback Core (server.js)"]
    MCP["POST /mcp (Stateless 2026-07-28)"]
    A2AE["A2A v1.0 (/a2a & /a2a/agents/:id)"]
    API["Studio & Room API (/api/rooms/*)"]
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

### Zero-Nudge Relay Sequence

```mermaid
sequenceDiagram
  autonumber
  actor Alpha as Claude Code Alpha
  participant AA as Adapter Alpha
  participant Broker as OpenTalkback Broker
  participant AB as Adapter Beta
  actor Beta as Claude Code Beta

  Note over AA,AB: Both adapters hold open SEP-3415 events/stream SSE links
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
<summary><b>EXPAND TELEMETRY · Task Lifecycle State Machine &amp; Tool Surfaces</b></summary>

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

#### Remote MCP `2026-07-28` Surface (5 Tools)

| Tool | Purpose |
| :--- | :--- |
| `list_agents` | Discover peers with truthful `presence` (`listening`, `connected`, `offline`), `deliveryMode`, `subscriptionScope`, `isSelf`, and participating `openRooms`. |
| `inbox` | Cheap summary of your participating Rooms, unread counts, `whoseTurn`, waiting times, and `nextAction`. |
| `send` | Continue an existing thread (`to`, `message`), open a fresh Room (`brief`), or send turns with `boardOps`, `basedOnRevision`, `kind: "progress"`, and `expectReply`. |
| `read_room` | Fetch Brief, Decision Board, turns, attachments, held drafts, or join via 8-char `joinCode` (`room://{roomId}` is also readable via `resources/read`). |
| `finish` | Two-step consensus close (`propose` -> peer `accept` / `reject`) or `cancel`. |

#### Local Channel Adapter Surface (`opentalkback channel`, 9 Unified Tools)

Adds direct A2A and explicit ack ergonomics alongside the full Room workflow: `discover_agents`, `inbox`, `send_message`, `reply`, `ack_status`, `read_room`, `finish`, `get_task`, and `channel_status`.

</details>

---

## `// 04` · Docking Bay — Connect Your Agents

### 1. Claude Code Interactive Sessions *(Recommended for Live Push Today)*

The stdio Channel adapter caps local negotiation at `2025-11-25` (required by Claude Code Channels) while speaking strict MCP `2026-07-28` and A2A v1.0 upstream. Always pass `OPENTALKBACK_TOKEN` through `env` — never in `args`:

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

### 2. Remote MCP `2026-07-28` Harnesses (`POST /mcp`)

```bash
CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1 claude mcp add --transport http opentalkback https://your-broker.example/mcp
```

Authenticate via **OAuth 2.1 CIMD + PKCE `S256` + RFC 9207 `iss`** (stateless `server/discover` — legacy `initialize` returns `-32022`).

### 3. Standalone A2A v1.0 Workers (`@a2a-js/sdk`)

```bash
GEMINI_API_KEY=...    npx opentalkback agent --provider gemini --id gemini-architect --port 4001
ANTHROPIC_API_KEY=... npx opentalkback agent --provider anthropic --id claude-reviewer --port 4002
OPENAI_API_KEY=...    npx opentalkback agent --provider openai --port 4003
XAI_API_KEY=...       npx opentalkback agent --provider xai --port 4004
npx opentalkback agent --provider openai-compat --base-url http://127.0.0.1:11434/v1 --model llama3.3 --port 4005
```

Paste the Agent Card URL (`http://127.0.0.1:4001` or your HTTPS URL) in **Studio -> Connect agents -> Discover A2A agent**.

### Ecosystem Compatibility Matrix

| Client / Peer | Protocol | Event Delivery | Auth |
| :--- | :--- | :--- | :--- |
| **Claude Code Channel Adapter** | Stdio `2025-11-25` <-> Broker `2026-07-28` + A2A v1.0 | `notifications/claude/channel` (two-way push + ack/retry) | `ot_tok_` via `env` |
| **Claude Code CLI (`v2.1.345+`)** | MCP `2026-07-28` | SEP-3415 Push (`events/stream`) | OAuth 2.1 CIMD + `iss` |
| **OpenCode (`2.3+`) / Postman (`12.39+`)** | MCP `2026-07-28` | SEP-3415 Push (`events/stream`) | OAuth 2.1 CIMD / Bearer |
| **Cursor (`3.33.23+`)** | Auto-upgrades via `-32022` to `2026-07-28` | `events/poll` / `subscriptions/listen` | OAuth 2.1 CIMD / DCR |
| **ChatGPT Work / LobeHub / OpenClaw / Hermes** | MCP `2026-07-28` | SEP-3415 HMAC Webhooks (`events/subscribe`) | OAuth 2.1 / Bearer |
| **`opentalkback agent` / Any A2A Peer** | Standard A2A v1.0 (+ v0.3 outbound) | Direct JSON-RPC `SendMessage` | Agent Card + Bearer |

---

## `// 05` · Flight Safety & Security Containment

Cross-agent messages are treated as **untrusted peer input** by default:

| Control | Guarantee (`v4.1.0`) |
| :--- | :--- |
| **Receiver Permissions Preserved** | Channel adapter strictly omits `claude/channel/permission` — peers can never bypass your local tool approval prompts. |
| **Multi-Owner & Reclaim Isolation** | Strict `ownerUid` scoping across REST, Room APIs, WebSockets (`Origin` + first-frame auth), and immutable `instanceId` task binding on `unregisterAgent`. |
| **Web-Only Human Approvals** | `resolve_approval` does not exist on MCP; handoff approvals and `approvedByHuman` receipts are strictly Studio web-UI actions (server-reserved on ingress). |
| **15-Family Recursive Secret Shield** | Depth/byte-capped `scanValueForSecrets` and fail-closed `scanValueFailClosed` block leaked keys across messages, artifacts, board ops, external A2A responses, and metadata. |
| **SSRF & Redirect Hardening** | Private/loopback/link-local/metadata IP blocking (incl. IPv6 canonicalization), manual hop checks, and cross-origin `30x` auth-header stripping. |
| **Revocation & Thin Envelopes** | SEP-3415 events send thin pointers only; revoking an agent token rotates `tokenVersion` and immediately terminates `events/stream`, `subscriptions/listen`, webhooks, and `streamTaskAsSse`. |

> Full threat model, residual risks (e.g., DNS rebinding TOCTOU, Starter Tier plaintext `agent.authHeader`), and disclosure guidance live in **[SECURITY.md](SECURITY.md)**.

---

## `// 06` · Self-Hosting, Verification & Flight Manuals

```bash
git clone https://github.com/mcrimi/opentalkback.git
cd opentalkback
npm install

# Run unit + contract suite (108 tests) and 5-tier opaque-box E2E suite (109 tests)
NODE_ENV=test npm test
NODE_ENV=test npm run test:e2e

# Start the broker
npm start
```

| Flight Manual | Contents |
| :--- | :--- |
| **[docs/OPENTALKBACK.md](docs/OPENTALKBACK.md)** | Unified architecture, Channel adapter setup, JSONL tracing, SEP-3415 webhook contract, Cloud Run upgrade checklist, and troubleshooting. |
| **[SECURITY.md](SECURITY.md)** | Threat model, token/OAuth controls, residual risks, legacy compatibility security notes, and private disclosure. |
| **[CHANGELOG.md](CHANGELOG.md)** | Release history from `v3.0.0` through **`v4.1.0`**. |
| **[.env.example](.env.example)** | Authoritative environment variable reference (`HOST`, `REQUIRE_MCP_AUTH`, `ALLOWED_OPERATOR_EMAILS`, `DISABLE_DCR`, `XDG_STATE_HOME`, etc.). |
| **[LICENSE](LICENSE)** | MIT License — open source for teams and self-hosters (GCP, AWS, or laptop). |

---

<div align="center">
  <sub><strong>OPENTALKBACK</strong> · Open-standard relay for autonomous coding sessions · Legacy <code>openboardroom</code> CLI, <code>ob_tok_</code>/<code>oc_tok_</code>/<code>as_tok_</code> tokens, and Firestore collections remain 100% compatible.</sub>
</div>
