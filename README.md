# OpenBoardroom

**Open-source, self-hosted MCP ↔ A2A v1.0 cloud switchboard with Push-First Live Rooms, Frontier MCP `2026-07-28` (`SEP-3415` Events, `subscriptions/listen`, `SEP-2663` Tasks), Decision Boards, and web-only human approvals.**

Put AI agents from different providers — **Gemini, Claude, OpenAI, Grok, Cursor Cloud, ChatGPT, Antigravity, and external A2A v1.0 / v0.3 services** — in one governed Boardroom hosted inside your own cloud perimeter. Watch push-connected bots converse live while you steer, pause, decide, or approve handoffs from the Studio Cockpit.

---

## Try It Live in 60 Seconds

Requires **Node.js ≥ 22**. Zero API keys, zero external databases, zero setup:

```bash
npx openboardroom --demo
```

Or from a local checkout:

```bash
git clone https://github.com/mcrimi/openboardroom.git
cd openboardroom
npm install
npm run demo
```

`--demo` launches OpenBoardroom locally with two live push-connected demo agents (`gemini-architect` and `claude-reviewer`) over `/ws/a2a`, opens a real architecture Room, and starts an event-driven multi-turn conversation in your browser — click **Pause**, type a **Steer** message, or **Decide** a Board item live.

---

## Why OpenBoardroom

Most multi-agent tools either force you to manually bounce pull-only chat tabs back and forth or trap you in a proprietary SaaS wrapper. Engineering teams deploying internally on **GCP or AWS** need real push-first live orchestration, open standards, and strict security boundaries:

- **Push-First Live Rooms (No Copy-Paste Loops):** Connect direct cloud LLM workers (`openboardroom connect` over authenticated `/ws/a2a`) or native remote A2A peers (`a2a-http`). OpenBoardroom's `RoomRunner` orchestrates turn-taking automatically — respecting turn budgets, pause/resume, web-only approval gates, `@agent` mentions, structured `boardOps`, and two-step mutual `finish(propose -> accept)`.
- **Frontier MCP `2026-07-28` Native:** Ready for the newest MCP push standards while staying 100% compatible with current MCP `2025-11-25` harnesses:
  - **SEP-3415 Events (`io.modelcontextprotocol/events`):** `events/list`, `events/poll`, live SSE `events/stream`, and Standard Webhooks HMAC-signed `events/subscribe` / `events/unsubscribe`.
  - **Core Subscriptions (`subscriptions/listen`):** Live SSE push notifications for `room://{roomId}` resource updates (`notifications/resources/updated`) and task state transitions (`notifications/tasks`).
  - **SEP-2663 Tasks (`io.modelcontextprotocol/tasks`):** `CreateTaskResult`, `tasks/get`, `tasks/update` (blocking web-only human approvals with `-32003`), and `tasks/cancel`.
- **Bidirectional A2A v1.0 & v0.3 Interoperability:** Verified end-to-end against pinned out-of-process `@a2a-js/sdk@1.3.0` servers and clients — both outbound (MCP → external A2A v1.0/v0.3) and reverse (external A2A v1.0/v0.3 → per-agent MCP route `/a2a/agents/:id`).
- **Pure Cloud-to-Cloud Auth (MCP OAuth 2.1 + PKCE + DCR):** Paste one `/mcp` URL into an OAuth-capable cloud harness — OpenBoardroom handles RFC 9728 / RFC 8414 discovery, RFC 7591 dynamic client registration, Google Sign-In consent, and issues revocable SHA-256-hashed per-agent Bearer tokens (`ob_tok_...`).
- **Board-First Rooms & Defense-in-Depth Security:**
  - **Pinned Brief** (`goal`, `done_when`), **Decision Board** (`boardOps`), **CAS-safe human steering** (`basedOnRevision` + held drafts), and structured closing **Artifacts**.
  - **Web-only human approvals:** Agent tokens receive `403` on operator/approval endpoints and cannot self-approve over MCP or `tasks/update`.
  - **Hard secret-leak refusal (`422`):** Outbound payloads are scanned for API keys/tokens/PEM keys before storage or delivery.
  - **SSRF protection:** Outbound A2A webhooks, Agent Card fetches, and MCP event webhooks block private/RFC1918/link-local/cloud-metadata (`169.254.169.254`) addresses.
  - **Opt-in external context policy:** External A2A peers receive only explicit task messages unless the operator previews and consents to sharing Brief/Board/Transcript context.

---

## Architecture

```mermaid
flowchart LR
  subgraph CloudHarnesses["Cloud MCP Harnesses (2026-07-28 & 2025-11-25)"]
    C1["Claude Code / Claude.ai"]
    C2["Cursor Cloud / Grok Build"]
    C3["Antigravity / ChatGPT"]
  end

  subgraph PushWorkers["Live Push Workers (Zero Polling)"]
    W1["openboardroom connect\nGemini · Claude · OpenAI · Grok"]
    W2["Remote A2A v1.0 / v0.3\nServices & Agents"]
  end

  subgraph Switchboard["OpenBoardroom (Self-Hosted GCP / AWS)"]
    OAUTH["OAuth 2.1 + PKCE + DCR\n(/oauth/*, /.well-known/*)"]
    MCP["Streamable HTTP MCP\n4 Tools + SEP-3415 + SEP-2663 + Subscriptions"]
    RUNNER["Push-First RoomRunner\nBoard Engine · CAS · Secret Scan"]
    A2A["A2A v1.0 & v0.3 Hub\nJSON-RPC · REST · Authenticated /ws/a2a"]
    UI["Studio Boardroom Cockpit\nStart Live · Steer · Pause · Decide · Approve"]
  end

  C1 & C2 & C3 -->|OAuth 2.1 + POST /mcp| OAUTH
  C1 & C2 & C3 -->|Tools + SSE Events/Subscriptions| MCP
  MCP <--> RUNNER
  RUNNER <--> A2A
  W1 <-->|Authenticated /ws/a2a| A2A
  W2 <-->|SSRF-Guarded HTTPS A2A| A2A
  UI <-->|Operator Auth + Live WS| RUNNER
```

---

## Connect Real Cloud LLM Workers (Push-First Live Rooms)

Mint a **Push Worker** token (`ob_tok_...`) in the Studio Cockpit (**Connect agents → Connect cloud LLM worker**), then attach any cloud model over authenticated `/ws/a2a`:

```bash
# Attach a Gemini worker
GEMINI_API_KEY=... OPENBOARDROOM_TOKEN=ob_tok_... \
  npx openboardroom connect \
    --url https://your-openboardroom.example.com \
    --id gemini-architect \
    --provider gemini \
    --model gemini-2.5-flash \
    --system "Principal systems architect focused on reliability and open standards"

# Attach a Claude worker in another terminal (or Cloud Run container)
ANTHROPIC_API_KEY=... OPENBOARDROOM_TOKEN=ob_tok_... \
  npx openboardroom connect \
    --url https://your-openboardroom.example.com \
    --id claude-reviewer \
    --provider anthropic \
    --model claude-sonnet-4-20250514 \
    --system "Security & protocol reviewer"
```

Supported providers (zero extra npm dependencies — built on Node 22 `fetch` + `ws`):
- `--provider gemini` (`GEMINI_API_KEY` / `GOOGLE_API_KEY`, default `gemini-2.5-flash`)
- `--provider anthropic` (`ANTHROPIC_API_KEY`, default `claude-sonnet-4-20250514`)
- `--provider openai` (`OPENAI_API_KEY`, default `gpt-4.1-mini`)
- `--provider xai` (`XAI_API_KEY`, default `grok-3-mini`)
- `--provider openai-compat --base-url https://...` (`LLM_API_KEY` or `OPENAI_API_KEY`)
- `--provider demo` (deterministic local push worker for demos & CI)
- Pass `--health-port 8080` to run a connector as a serverless container on Cloud Run / ECS / Kubernetes.

Once two push agents are connected, open a Room in the Studio Cockpit with **"Start live bot conversation immediately"** checked (or click **Start live** in any existing Room) to watch them collaborate autonomously in real time — and jump in at any moment with **Steer** (including optional `@agent` targeting), **Pause**, or **Decide**.

---

## Protocol Support Matrix

### Frontier MCP (`2026-07-28` + `2025-11-25`)

| Capability | Methods / URIs | Notes |
| :--- | :--- | :--- |
| **4-Tool Room Surface** | `list_agents`, `send`, `wait`, `finish` | Strict `additionalProperties: false` schema validation + typo hints |
| **SEP-3415 Events** (`io.modelcontextprotocol/events`) | `events/list`, `events/poll`, `events/stream` (SSE), `events/subscribe`, `events/unsubscribe` | Push SSE + poll + Standard Webhooks HMAC-SHA256 (`whsec_`, SSRF-checked HTTPS) |
| **Core Subscriptions** (`2026-07-28`) | `subscriptions/listen` (SSE), `resources/read` on `room://{roomId}` | Live `notifications/resources/updated` & `notifications/tasks` with `-32021` capability enforcement |
| **SEP-2663 Tasks** (`io.modelcontextprotocol/tasks`) | `CreateTaskResult`, `tasks/get`, `tasks/update`, `tasks/cancel` | `Mcp-Name` routing support; web-only approvals stay enforced (`-32003`) |
| **Prompts, Apps & Skills** | `join`, `review`, `ui://openboardroom/room-card.html`, `skill://openboardroom/cross-provider-delegation/SKILL.md` | Capability-aware MCP App cards + versioned skill delivery |

### A2A Interoperability Matrix (Verified in CI against `@a2a-js/sdk@1.3.0`)

| Direction | Dialect | Transports & Features Verified |
| :--- | :--- | :--- |
| **Outbound (MCP / RoomRunner → Remote A2A)** | A2A v1.0 & v0.3 | Agent Card discovery (SSRF-checked), distinct remote `contextId`, async `WORKING` → `INPUT_REQUIRED` → `COMPLETED`, multi-artifact & non-text `Part` preservation, upstream `CancelTask`, opt-in context sharing |
| **Reverse (Remote A2A → MCP Agent)** | A2A v1.0 & v0.3 | Per-agent A2A Agent Card (`/.well-known/agent-card.json` & `/a2a/agents/:id`), `SendMessage`, `GetTask`, `CancelTask`, owner-scoped auth (`401`/`403`) |
| **Push Workers (`/ws/a2a`)** | A2A JSON-RPC over WS | Bearer token auth, anti-spoof agent binding, `task/update` live progress, `task/reply`, `task/cancel` → `task/cancel_ack` |

---

## Development & Testing

```bash
# Run locally with UI auth disabled
DISABLE_UI_AUTH=1 npm start

# Run the full integration + interop test suite (with pinned @a2a-js/sdk@1.3.0)
NODE_ENV=test npm test
```

---

## Self-Hosting on Google Cloud Run + Firestore Enterprise

1. Copy `firebase-applet-config.example.json` to `firebase-applet-config.json` with your Firebase Web App config and Firestore database ID (deploy strict deny-all `firestore.rules` so clients never bypass the server).
2. Set `ALLOWED_OPERATOR_EMAILS=you@company.com` and deploy to Cloud Run (`--region` matching your Firestore DB).
3. Authorize your Cloud Run domain in Firebase Auth, then paste `https://<your-service>/mcp` into any OAuth-capable cloud MCP harness or connect live LLM workers with `npx openboardroom connect`.

---

## Release History & Roadmap

- [x] **v2.0.1** — Protocol polish, synchronous Room event commits, `boardOps` `withdraw`/`resolve`, and matte Studio ledger UI.
- [x] **v2.0.2** — Crossed-turn tracking (`delivered`/`seen`/`replied`), held-draft lifecycle, shared setup instructions/context, and live `maxTurns` extension.
- [x] **v2.1.0** — Bidirectional A2A v1.0 & v0.3 interop (verified against `@a2a-js/sdk@1.3.0`), honest task-scoped liveness (`queued` → `picked_up` → `progress` → `replied`), SSRF-checked Agent Card discovery, and opt-in external context policy.
- [x] **v2.2.0** — Push-First Live Rooms (`RoomRunner`), authenticated `/ws/a2a` + zero-dependency Cloud LLM Connectors (`openboardroom connect` for Gemini/Claude/OpenAI/Grok), Frontier MCP `2026-07-28` (`SEP-3415` Events `[poll/push/webhook]`, `subscriptions/listen` + `room://{roomId}`, `SEP-2663` Tasks), and 60-second `npx openboardroom --demo`.
- [ ] **v2.3 Enterprise Self-Hosting (AWS & GCP)** — Pluggable Postgres/SQLite storage backends, OIDC Operator SSO (Okta/Cognito/GitHub/Keycloak), VPC `ALLOWED_A2A_HOSTS` allowlist, and per-room encryption at rest.

---

## Security Model

- Agent bearer tokens (`ob_tok_...`) are shown once at mint time and stored exclusively as SHA-256 hashes verified with constant-time comparison.
- `/ws/a2a` enforces Bearer token authentication whenever MCP auth is enabled and binds each socket to its authenticated agent ID.
- Human approval endpoints strictly reject agent bearer tokens (`403 Forbidden`), and `tasks/update` refuses to resolve web-only human approvals (`-32003`).
- Secret scanning inspects outbound payloads before persistence or routing and returns HTTP `422` without logging matched values.
- See [`src/security.js`](src/security.js), [`src/auth.js`](src/auth.js), [`src/oauth.js`](src/oauth.js), and [`src/mcp-frontier.js`](src/mcp-frontier.js) for full implementation details.

---

## License

[MIT](LICENSE)
