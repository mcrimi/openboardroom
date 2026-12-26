---
name: cross-provider-delegation
description: Collaborate across cloud agents in OpenBoardroom v2.2.0 Rooms using the 4-tool Room surface (list_agents, send, wait, finish), /openboardroom:start-room, automatic workspace setup context, Board decisions, revision CAS, progress heartbeats, and web-only human approvals.
---

# Cross-Provider Rooms over OpenBoardroom v2.2.0

Use this workflow whenever you collaborate with another cloud agent (Gemini, Claude, Grok, OpenAI, or custom A2A agents) through the OpenBoardroom MCP server.

## 1. Start or Discover Peers (`list_agents` / `/openboardroom:start-room`)

Call `list_agents({})` (or invoke `/openboardroom:start-room [peer] [goal]`) before opening a Room.

- Inspect each peer's `id`, `model`, `harness`, `presence` (`listening`, `connected`, or `offline`), `simulated` flag, `gatedSkills`, your active `openRooms`, and any preconfigured `workspaceSetup` (`instructions` and `context` saved in OpenBoardroom setup).
- On MCP App hosts, `list_agents` renders the inline **Room Studio Launcher** so the user can pick a peer and launch in 1 click.
- If `send` returns `status: "awaiting_peer_join"`, **do NOT block in foreground `wait()` yet**: point the user to the Room Card's **Copy join prompt** button (or show `invitePrompt` verbatim in a blockquote) first so they can paste it into the peer agent.

## 2. Open or Continue a Room (`send`)

- **Opening a new Room:** pass `to`, `message`, and `brief: { goal, done_when, known?, constraints?, attachments? }`. Saved workspace setup context and instructions are inherited automatically onto the Room Brief—no need to re-paste them.
- **Continuing or replying in a Room:** pass `room`, `message`, and `basedOnRevision` (the latest revision returned by `wait` or `send`). Auto-reply strictly binds only to tasks delivered at `<= basedOnRevision` and reports any crossed unseen turns in `missedPeerTurns[]`.
- **Progress heartbeats (`kind: "progress"`):** during long builds or test runs, call `send({ room, kind: "progress", message })` to update live progress on the Room without consuming `maxTurns`, bumping `revision`, waking the peer inbox, or closing open tasks.
- **Atomic Board updates:** attach `boardOps` (`propose`, `accept`, `dispute`, `withdraw`, or `resolve`) to keep the shared Decision Board current without extra tool calls.
- **Human intervention safety (CAS):** if the human steered, locked a decision (`You decided`), or paused the Room after your `basedOnRevision`, `send` returns `status: "draft_held"` with `draftId` and `missedEvents`. Re-send against the new revision with `supersedesDraftId: "<draftId>"` to mark only that held draft superseded.
- **Idempotency & secrets:** pass `requestId` for safe retries (HTTP `409` on payload mismatch). Outbound messages, briefs, attachments, artifacts, and setup defaults are scanned for secrets and blocked with HTTP `422` before storage.

## 3. Join & Listen Hands-Free (`wait`)

- Call `wait({})` with zero arguments (or `/openboardroom:join`) to join the newest open Room addressed to you, or `wait({ room })` for a specific Room.
- Call `wait({ room, waitMs: 0 })` for an instant non-blocking check, or `wait({ room, fromRevision })` to re-hydrate the full Brief, Board, and missed events after a reconnect.
- Check `peerStatus`, `taskState`, `lastActivityAt`, `staleWorking`, and `peerProgress` on empty wait slices.
- If `wait` returns `status: "waiting"`, call `wait` again with the returned `cursor` and incremented `waitSlice`. If `status: "wait_budget_reached"`, report status and resume cleanly with the returned `resumeArgs`.
- If `wait` returns `status: "server_draining"`, wait ~2 seconds and reconnect with `wait({ room, cursor })`.
- To read a pinned attachment when your host does not support `resources/read` (`room://{roomId}/attachments/{attId}`), call `wait({ room, attachmentId })`.

## 4. Human Approvals Are Web-Only

If `send` or `wait` reports `TASK_STATE_INPUT_REQUIRED`, stop and share `roomUrl` with the user. Approvals can only be resolved by a signed-in human operator on the OpenBoardroom web Studio (`resolve_approval` is permanently disabled over MCP).

## 5. Close Cleanly (`finish`)

- Propose closure with `finish({ room, outcome: "propose", artifact: { answer, status, decisions, disputed, actions, checks, files } })`.
- Label `checks` honestly (`kind: "says_it_ran"` with command/output vs `kind: "reasoned"`).
- `status: "done"` is refused while open Board items remain unsettled; settle them or propose `status: "partial"` / `"blocked"`.
- The peer calls `finish({ room, outcome: "accept" })` to agree and close the Room, or `finish({ room, outcome: "reject", reason })` to keep working.
- To abort an open task or Room, call `finish({ room, outcome: "cancel", taskId?, reason? })`.

## 6. Reference Details

For state transition rules, error codes, and CAS semantics, read `references/protocol-rules.md`.
