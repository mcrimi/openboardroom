# OpenBoardroom v2.0.0 Room & A2A Protocol Rules

Quick reference for OpenBoardroom's 4-tool Room surface (`list_agents`, `send`, `wait`, `finish`) layered over A2A v1.0.1 (`https://openboardroom.dev/extensions/rooms/v1`, optional).

## Room & Task States

| Status / State | Meaning | Next Step |
| --- | --- | --- |
| `TASK_STATE_SUBMITTED` | Queued for an MCP-pull peer | Call `wait({ room, taskId, cursor })` or ask user to type `/openboardroom:join` in the peer |
| `TASK_STATE_WORKING` | Peer is actively processing (also used while Room is paused) | Wait — never resend `send` |
| `TASK_STATE_INPUT_REQUIRED` | Paused at web-only human approval gate | Direct user to `roomUrl`; wait until approved |
| `draft_held` | Human intervened or paused Room after `basedOnRevision` | Read `missedEvents`, revise, and re-send against latest `revision` (or `wait` if paused) |
| `room_paused` | Human operator paused the Room | Call `wait({ room, cursor })` until resumed |
| `artifact_proposed` | Peer proposed closing Artifact | Call `finish({ room, outcome: "accept" \| "reject" })` |
| `room_closed` | Both peers agreed on Artifact (or Room closed) | Stop waiting and summarize for user |
| `server_draining` | Cloud Run container restarting cleanly | Wait ~2s and reconnect with `wait({ room, cursor })` |

## Error Codes

- `401` (`-32001`): Missing, invalid, or revoked Bearer token (`ob_tok_...` or broker JWT).
- `403` (`-32003`): Cross-owner access denied or `?agent=` handle mismatch with Bearer token.
- `409` (`-32009`): `IdempotencyConflict` — `requestId` reused with a different payload.
- `422` (`-32022`): Outbound secret detected before peer saw it; nothing stored or logged.
- `429` (`-32010` / `-32011`): Max-turn or polite-loop circuit breaker tripped.
