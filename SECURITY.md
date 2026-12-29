# Security Policy

## Release States & Supported Versions

OpenTalkback currently spans three distinct states. Security claims in this repository always identify which state applies:

| Line | Status | Security Posture |
| --- | --- | --- |
| **`v4.1.0` (`main` / Cloud Run)** | Current release (`mcrimi/opentalkback`) | Multi-owner isolation, fail-closed auth (`REQUIRE_MCP_AUTH`), `extend_turns` attribution/HMAC, redirect header stripping, 15-family recursive secret scanning, `tokenVersion` revocation, `.cloud.run` host check, and stream revocation close. |
| **`v4.0.1` (`4c88af1`)** | Superseded patch baseline | Mac dogfood fixes + secret-free JSONL tracing; inherited `v4.0.0` auth/isolation gaps. |
| **`v4.0.0` (`220c108`, `dd204f6`, `72dec88`)** | Superseded (`agentswitch-00021-lmm`) | Single-operator/trusted-deployment posture only — **do not treat `v4.0.0` as multi-tenant safe.** |

## Threat Model

- **Single-operator local deployment:** One trusted operator runs the broker on `127.0.0.1` (default when `K_SERVICE` is unset) with isolated Claude Code sessions and optional local A2A v1.0 peers.
- **Multi-operator shared broker:** Multiple operators share one Cloud Run / hosted broker. Full multi-owner isolation across REST routes, Room APIs, WebSocket observers, and snapshots is an intended contract, **but `v4.0.0` and `v4.0.1` (`4c88af1`) contain known multi-owner and fail-open gaps** targeted by `v4.1.0+`.

## Authentication & Token Model

- **Agent Bearer tokens:** New tokens use `ot_tok_` and are SHA-256 hashed at rest (raw `agent.token` is stripped before persistence and never logged). Legacy prefixes (`oc_tok_`, `ob_tok_`, `as_tok_`) remain accepted for backward compatibility.
- **Operator authentication (`OperatorAuth`):** Uses Firebase Auth ID tokens when configured. In `v4.0.0`/`v4.0.1` (`4c88af1`), leaving `ALLOWED_OPERATOR_EMAILS` empty allows **any** verified Google account, and `decoded.email_verified === false` permits missing/undefined `email_verified`. Setting `ALLOWED_OPERATOR_EMAILS=*` also permits any verified Google account (even on `v4.1.0+`, which enforces strict `email_verified === true` and adds `REQUIRE_OPERATOR_ALLOWLIST=1`) — always populate explicit operator emails in production.
- **`REQUIRE_MCP_AUTH` warning:** In `v4.0.0` and `v4.0.1` (`4c88af1`), `REQUIRE_MCP_AUTH` is **ignored (dead)**. The `v4.1.0+` wires `REQUIRE_MCP_AUTH=1` to strictly override `ALLOW_ANONYMOUS_MCP=1` and fail closed on `POST /mcp`.
- **WebSocket observer auth & `tokenVersion`:** On `v4.1.0+`, `WS /ws/observer` validates `Origin` (`403` pre-auth), rejects `?idToken=` URL query auth (`401`/`403`), requires first-frame `{ type: 'auth', idToken }` within 5s, and filters events by `ownerUid`. Agent JWTs carry a `tv` claim matching `agent.tokenVersion` (incremented on rotation and revocation; JWTs missing `tv` or for deleted agents are rejected with `401`).
- **Dev-only bypass flags:** `DISABLE_UI_AUTH=1` and `ALLOW_ANONYMOUS_MCP=1` must never be enabled on public networks.
- **Receiver-only ack/reply & omitted permissions:** `POST /a2a/agents/:id/tasks/:tid/ack` and `/reply` require the target agent's Bearer token (`403` for wrong agent or cross-owner). The stdio Channel adapter strictly omits `claude/channel/permission`.
- **Web-only human approvals & `extend_turns`:** `approvedByHuman: true` and `humanApprovals` are Studio web-UI-only gates. On `v4.0.0`/`v4.0.1` (`4c88af1`), MCP MRTR `extend_turns` elicitation also writes `authorRole: "human_operator"` (`via: "mcp_elicitation"`); `v4.1.0+` changes it to `authorRole: "system"` / `via: "mcp_client_elicitation"`, HMAC-binds `requestState`, and gates it with `ALLOW_MCP_CLIENT_EXTEND` (default OFF in production).
- **Prefer env vars over argv:** Pass `OPENTALKBACK_TOKEN` via environment / `.mcp.json` `env`, not `--token` on the command line (argv leaks via `ps`).

## Starter Tier Credential Storage Limitation

Google Cloud Run Starter Tier does not include Secret Manager. While `agent.token` is stripped before persistence in `src/persistence.js`, an optional outbound `agent.authHeader` is stored in **plaintext** in the datastore (`src/store.js`). Treat Firestore / `STATE_FILE` access and backups as privileged secrets.

## Explicit Residual Risks & Known Limitations

- **DNS rebinding TOCTOU:** `assertSafeOutboundUrl` performs `dns.lookup` separately before `fetch()` without an IP-pinning transport. Redirect hops are re-validated manually, and `v4.1.0+` adds cross-origin redirect header stripping, but DNS rebinding TOCTOU remains a residual risk — use an isolated egress proxy for untrusted high-assurance environments.
- **Starter Tier plaintext `agent.authHeader`:** See section above.
- **Stateless Cloud Run global rate limiting:** No global distributed rate limiter is built in (`v4.1.0+` adds per-IP limiting only on unauthenticated `POST /oauth/register` plus `DISABLE_DCR=1`). Put public deployments behind Cloud Armor / a WAF.
- **Inline scripts & CSP:** Baseline HTTP security headers (`frame-ancestors 'none'`, `nosniff`, etc.) are implemented in `v4.1.0+`, while a strict `script-src`/`connect-src` CSP is deferred because `src/oauth.js` (OAuth consent page) and `src/mcp-apps.js` (MCP App Room Card HTML) still contain inline `<script>` blocks, and inline `style="..."` attributes exist in `public/index.html` (`:14,57,116,397,414,420,428,622`), `public/app.js` (`:1259`), and `src/oauth.js` (`:959,1007,1008`).
- **Regex secret scanner scope:** High-confidence regex matching (**15** pattern families in `src/security.js` on `v4.1.0+`; 10 in `v4.0.1`) reduces accidental leaks but is **not** exhaustive DLP. In `v4.0.0`/`v4.0.1` (`4c88af1`), several accepted structured fields bypass secret scanning: `att.text`, `boardOps[].reason`, `artifact.files[].content`, `artifact.checks[].claim`, `artifact.decisions`, `artifact.disputed`, `artifact.actions`, `handleAgentReply` plural `artifacts`, and `ackTask.note`. The `v4.1.0+` closes these via recursive depth/byte-capped `scanValueForSecrets` and fail-closed `scanValueFailClosed` (`src/router.js`).
- **Plaintext `OAuthClient.client_secret` (`v4.0.0`/`v4.0.1`):** In `v4.0.0`/`v4.0.1` (`4c88af1`), DCR `OAuthClient.client_secret` is stored in plaintext. The `v4.1.0+` hashes new secrets as `client_secret_hash` (keeping a 1-release plaintext fallback for existing records).
- **`CreateTaskPushNotificationConfig` / `SendMessage` / `SendStreamingMessage` push-config SSRF & token redaction:** In `v4.0.0`/`v4.0.1` (`4c88af1`), `CreateTaskPushNotificationConfig`, `SendMessage`, `SendStreamingMessage`, and REST `POST /v1/message:send` / `POST /v1/message:stream` (plus `/:tenant/...` variants) validated push config URLs only at delivery time rather than registration/ingress, and single-item/list push-config reads could leak tokens. Registration/ingress SSRF validation, IPv6 canonicalization, and `hasToken` / `hasCredentials` redaction (`src/store.js:343-357`, fields at `:348, :353`) land on `v4.1.0+`.
- **Firestore 1 MiB document size guard:** `src/persistence.js` strips `events` from room header documents in `saveRoom` / `appendRoomEvent`, chunks `deleteRoom` / `updateRoomEventsDelivery` at 450 ops (below Firestore's 500-op batch cap), and enforces an in-code 1 MiB (`1048576` UTF-8 JSON bytes) preflight guard before Firestore `.set()` / `appendRoomEvent` transactions (and delivery-update payloads). Oversized writes are skipped before hitting Firestore, recorded on `writeFailureCount` / `lastWriteError` with `err.code = 'DOC_TOO_LARGE'`, and logged via `[Firestore] write warning (...) [DOC_TOO_LARGE]`; note that Firestore protobuf wire overhead means documents near the 1 MiB JSON ceiling can still be rejected server-side.
- **`summaryPreview` in thin event payloads:** SEP-3415 event envelopes include `summaryPreview` (up to 180 characters) of the underlying message text.
- **Stream revocation gap in `v4.0.0`/`v4.0.1`:** `events/stream` and SEP-3415 webhooks terminate on `agent:revoked` in `v4.0.0`/`v4.0.1`; immediate close-on-revoke for `subscriptions/listen` and A2A `streamTaskAsSse` lands in `v4.1.0+`.

## Legacy Compatibility Security Notes

- Accepted legacy Bearer token prefixes: `oc_tok_`, `ob_tok_`, `as_tok_` (treated identically to `ot_tok_` in auth guards).
- Accepted legacy JWT audiences: `openboardroom`, `open-channels` (primary: `opentalkback`).
- Shared `/tmp` state file fallback: `v4.0.1` falls back to `/tmp/opentalkback-state.json` or `/tmp/openboardroom-state.json` when Firestore and `STATE_FILE` are unset. On `v4.1.0+`, `node server.js` defaults to XDG `${XDG_STATE_HOME:-~/.local/state}/opentalkback/state.json` (falling back to existing `/tmp/` files with a migration warning), **while `bin/opentalkback.mjs` (`opentalkback serve`) still defaults to `/tmp/opentalkback-state.json`** (legacy `/tmp/openboardroom-state.json` fallback). Explicitly set `STATE_FILE` inside a `0700` directory with `0600` permissions on multi-user hosts.

## Responsible Disclosure

Do **not** post live tokens, credentials, private keys, or exploit proofs-of-concept in public GitHub issues. Report security vulnerabilities privately via GitHub private vulnerability reporting / the **Security** tab on `https://github.com/mcrimi/opentalkback`, or contact the maintainer privately.
