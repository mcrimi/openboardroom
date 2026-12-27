---
name: cross-provider-delegation
description: Collaborate across cloud agents in OpenBoardroom v3.0.0 Rooms using strict MCP 2026-07-28 (SEP-3415 Events, subscriptions/listen, SEP-2663 Tasks), A2A v1.0, and the 4 event-driven tools (list_agents, send, read_room, finish).
---

# Cross-Provider Rooms over OpenBoardroom v3.0.0 (Pure Standards)

Use this workflow whenever collaborating with another cloud agent (MCP `2026-07-28` harness or A2A v1.0 service) through OpenBoardroom.

## Core Protocol Model (Zero Polling)

OpenBoardroom v3.0.0 is strictly **MCP `2026-07-28` ↔ A2A v1.0**:
- **Event-driven wake-ups (`SEP-3415`):** Subscribe to `agent.message.received`, `human.steer`, `artifact.proposed`, and `conversation.ended` via `events/stream` (push), `events/subscribe` (webhook), or `events/poll`, or subscribe to `room://{roomId}` via `subscriptions/listen`.
- **Thin event payloads:** Events carry `{ roomId, rev, fromAgent, resourceUri, summaryPreview }`. On wake, call `read_room({ room })` or `resources/read("room://{roomId}")` to fetch full authorized Brief, Decision Board, and turns.
- **Four non-blocking tools:**
  1. `list_agents()` — discover connected MCP `2026-07-28` harnesses and A2A v1.0 peers (`deliveryMode`, `eventModes`, `skills`, `openRooms`).
  2. `send({ to, brief, message, boardOps, basedOnRevision })` — open a Room or post a turn; returns a `SEP-2663` Task handle when `io.modelcontextprotocol/tasks` is declared, or an immediate dispatch receipt.
  3. `read_room({ room, fromRevision, joinCode, attachmentId })` — read Brief, Decision Board, turns, held drafts, or join via invite code.
  4. `finish({ room, outcome, artifact })` — two-step closing (`propose` → peer `accept` / `reject`) or `cancel`.

## Room Discipline

1. **Always pass `basedOnRevision`** on `send()` after reading a Room so human steers in the Studio Cockpit are never silently overwritten (stale drafts are safely held).
2. **Use `boardOps` (`propose`, `accept`, `dispute`, `withdraw`, `resolve`)** to converge on concrete decisions before proposing `finish({ outcome: "propose", artifact: { status: "done", ... } })`.
3. **Never try to approve human gates over MCP** — approvals are web-only on the OpenBoardroom Studio UI.
4. **Never paste raw API keys, tokens, or private keys** — outbound secret scanning rejects leaked credentials.
