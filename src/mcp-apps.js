export const MCP_APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const MCP_APPS_EXTENSION_ID = 'io.modelcontextprotocol/ui';
export const MCP_APPS_PROTOCOL_VERSION = '2026-01-26';

export const MCP_APP_URIS = {
  ROOM_CARD: 'ui://opentalkback/room-card.html',
  LEGACY_ROOM_CARD: 'ui://openboardroom/room-card.html'
};

const RESOURCE_META = {
  ui: {
    prefersBorder: true,
    csp: {}
  }
};

export function listMcpAppResources() {
  return [
    {
      uri: MCP_APP_URIS.ROOM_CARD,
      name: 'opentalkback-room-card',
      title: 'OpenTalkback Studio Card',
      description: 'Warm Modern Studio inline Inbox, Conversation Composer, and Live Room Card (on inbox/list_agents/send/read_room/finish) with truthful delivery states, explicit ack status, compact transcript, inline quick reply, peer nudges, human-approval badges, and web cockpit link.',
      mimeType: MCP_APP_MIME_TYPE,
      _meta: RESOURCE_META
    },
    {
      uri: MCP_APP_URIS.LEGACY_ROOM_CARD,
      name: 'openboardroom-room-card',
      title: 'OpenBoardroom Studio Card (legacy alias)',
      description: 'Legacy OpenBoardroom URI alias serving the OpenTalkback Studio Card for backward compatibility.',
      mimeType: MCP_APP_MIME_TYPE,
      _meta: RESOURCE_META
    }
  ];
}

export function readMcpAppResource(uri, { controlPlaneUrl = '' } = {}) {
  const safeBase = String(controlPlaneUrl || '').replace(/\/$/, '');
  if (uri === MCP_APP_URIS.ROOM_CARD || uri === MCP_APP_URIS.LEGACY_ROOM_CARD) {
    return {
      contents: [
        {
          uri,
          mimeType: MCP_APP_MIME_TYPE,
          text: buildRoomCardHtml(safeBase),
          _meta: RESOURCE_META
        }
      ]
    };
  }
  return null;
}

function buildRoomCardHtml(controlPlaneUrl) {
  const escapedBase = JSON.stringify(controlPlaneUrl || '').replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<title>OpenTalkback Studio</title>
<style>
:root {
  color-scheme: light dark;
  --ob-bg: var(--color-background-primary, light-dark(#faf8f3, #1e1c19));
  --ob-surface: var(--color-background-secondary, light-dark(#f5f2eb, #161513));
  --ob-surface-hover: light-dark(#efeae0, #282521);
  --ob-text: var(--color-text-primary, light-dark(#191816, #f2eee6));
  --ob-muted: var(--color-text-secondary, light-dark(#696258, #9d968a));
  --ob-border: var(--color-border-tertiary, light-dark(#d6cec0, #332f2a));
  --ob-border-strong: light-dark(#b8ae9d, #4a453e);
  --ob-ok: var(--color-text-success, light-dark(#2b594a, #7ec4aa));
  --ob-ok-bg: var(--color-background-success, light-dark(#e1ece7, #1a2c25));
  --ob-warn: var(--color-text-warning, light-dark(#875814, #e2b368));
  --ob-warn-bg: var(--color-background-warning, light-dark(#f3ebdc, #2e2517));
  --ob-info: light-dark(#2c5270, #89b4d4);
  --ob-info-bg: light-dark(#e2ebef, #1c2730);
  --ob-danger: light-dark(#9b3135, #e88e91);
  --ob-danger-bg: light-dark(#f7e5e5, #331d1e);
  --ob-accent: light-dark(#b35230, #e08767);
  --ob-primary-bg: light-dark(#191816, #f2eee6);
  --ob-primary-fg: light-dark(#f5f2eb, #161513);
  --ob-serif: var(--font-serif, "Newsreader", Georgia, "Times New Roman", serif);
  --ob-font: var(--font-sans, "IBM Plex Sans", ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
  --ob-mono: var(--font-mono, "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
}
:root[data-theme="light"] { color-scheme: light; }
:root[data-theme="dark"] { color-scheme: dark; }

*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: transparent;
  color: var(--ob-text);
  font-family: var(--ob-font);
  font-size: 13px;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
}
#root {
  container-type: inline-size;
  background: var(--ob-bg);
  border: 1px solid var(--ob-border);
  border-radius: 6px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
[hidden] { display: none !important; }
.row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.cluster {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.eyebrow {
  font-family: var(--ob-mono);
  font-size: 10.5px;
  font-weight: 500;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ob-accent);
}
.title {
  margin: 0;
  font-family: var(--ob-serif);
  font-size: 17px;
  font-weight: 500;
  letter-spacing: -0.015em;
  color: var(--ob-text);
}
.muted { color: var(--ob-muted); margin: 0; font-size: 12px; }

/* Accessible Tabs (bottom-border indicator, focusgroup + arrow-key fallback) */
.tablist {
  display: flex;
  align-items: center;
  gap: 4px;
  border-bottom: 1px solid var(--ob-border);
  margin: 0;
}
.tab {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-block-size: 30px;
  padding: 6px 10px;
  border: 0;
  background: transparent;
  color: var(--ob-muted);
  font: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}
.tab:hover { color: var(--ob-text); }
.tab[aria-selected="true"] {
  color: var(--ob-text);
  font-weight: 600;
}
.tab[aria-selected="true"]::after {
  content: "";
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  background: var(--ob-text);
  border-radius: 2px 2px 0 0;
}
.tab:focus-visible {
  outline: 2px solid var(--ob-ok);
  outline-offset: -2px;
  border-radius: 4px;
}

.pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--ob-border);
  background: var(--ob-surface);
  font-size: 11px;
  font-weight: 500;
  color: var(--ob-text);
}
.pill-mono { font-family: var(--ob-mono); }
.pill-ok {
  background: var(--ob-ok-bg);
  color: var(--ob-ok);
  border-color: transparent;
}
.pill-info {
  background: var(--ob-info-bg);
  color: var(--ob-info);
  border-color: transparent;
}
.pill-warn {
  background: var(--ob-warn-bg);
  color: var(--ob-warn);
  border-color: transparent;
  font-weight: 600;
}
.dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  flex: none;
}
.panel {
  background: var(--ob-surface);
  border: 1px solid var(--ob-border);
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.panel-warn {
  background: var(--ob-warn-bg);
  border-color: transparent;
}
.panel-ok {
  background: var(--ob-ok-bg);
  border-color: transparent;
}
.panel-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--ob-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.panel-warn .panel-label { color: var(--ob-warn); }
.panel-ok .panel-label { color: var(--ob-ok); }
.invite-code {
  margin: 0;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--ob-bg);
  border: 1px solid var(--ob-border);
  font-family: var(--ob-mono);
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--ob-text);
  word-break: break-word;
}
.form {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.quick-reply {
  display: flex;
  align-items: center;
  gap: 6px;
}
.quick-reply .input { flex: 1; }
.field {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.field label {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--ob-muted);
}
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
.input, .select {
  width: 100%;
  min-block-size: 32px;
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid var(--ob-border);
  background: var(--ob-surface);
  color: var(--ob-text);
  font: inherit;
  font-size: 12.5px;
}
.input:focus-visible, .select:focus-visible {
  outline: 2px solid var(--ob-ok);
  outline-offset: 1px;
  border-color: var(--ob-border-strong);
}
.check-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: var(--ob-muted);
  cursor: pointer;
}
.rooms-list, .turns-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.room-chip {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-block-size: 34px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--ob-border);
  background: var(--ob-bg);
  color: var(--ob-text);
  font: inherit;
  text-align: left;
  cursor: pointer;
}
.room-chip:hover { background: var(--ob-surface-hover); }
.room-chip:focus-visible { outline: 2px solid var(--ob-ok); outline-offset: 1px; }
.room-chip-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}
.room-chip-title {
  font-size: 12.5px;
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.room-chip-meta {
  font-size: 11px;
  color: var(--ob-muted);
}
.turn-row {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 6px 8px;
  border-radius: 6px;
  background: var(--ob-bg);
  border: 1px solid var(--ob-border);
}
.turn-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 11px;
  color: var(--ob-muted);
}
.turn-author { font-weight: 600; color: var(--ob-text); }
.turn-text {
  font-size: 12px;
  color: var(--ob-text);
  white-space: pre-wrap;
  word-break: break-word;
}
.actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding-top: 2px;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-block-size: 28px;
  padding: 6px 11px;
  border-radius: 8px;
  border: 1px solid var(--ob-border);
  background: var(--ob-surface);
  color: var(--ob-text);
  font: inherit;
  font-size: 12px;
  font-weight: 500;
  text-decoration: none;
  cursor: pointer;
  transition: background-color 120ms ease, opacity 120ms ease;
}
.btn:hover:not(:disabled) { background: var(--ob-surface-hover); }
.btn:disabled { opacity: 0.55; cursor: default; }
.btn:focus-visible { outline: 2px solid var(--ob-ok); outline-offset: 2px; }
.btn-primary {
  background: var(--ob-primary-bg);
  color: var(--ob-primary-fg);
  border-color: transparent;
}
.btn-primary:hover:not(:disabled) { opacity: 0.9; background: var(--ob-primary-bg); }
.btn-needs {
  background: var(--ob-warn);
  color: #111113;
  border-color: transparent;
  font-weight: 600;
}
.btn-needs:hover:not(:disabled) { opacity: 0.92; background: var(--ob-warn); }
.alert {
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--ob-danger-bg);
  color: var(--ob-danger);
  font-size: 12px;
  margin: 0;
}
@media (prefers-reduced-motion: reduce) {
  .btn { transition: none; }
}
@container (max-width: 340px) {
  #root { padding: 12px; }
  .actions { flex-direction: column; align-items: stretch; }
  .quick-reply { flex-direction: column; align-items: stretch; }
}
</style>
</head>
<body>
<main id="root" aria-live="polite">
  <div class="tablist" id="studio-tabs" role="tablist" aria-label="OpenTalkback views" focusgroup="tablist nomemory" hidden>
    <button type="button" class="tab" id="tab-inbox" role="tab" aria-selected="false" aria-controls="inbox-view">Inbox</button>
    <button type="button" class="tab" id="tab-compose" role="tab" aria-selected="true" aria-controls="launcher-view">Message peer</button>
  </div>

  <section id="inbox-view" role="tabpanel" aria-labelledby="tab-inbox" hidden>
    <div class="row">
      <span class="eyebrow">OpenTalkback Inbox</span>
      <span class="pill" id="inbox-you-badge">Checking…</span>
    </div>
    <h1 class="title" id="inbox-title">Your conversations</h1>
    <div class="panel panel-warn" id="inbox-tip" hidden>
      <span class="panel-label">Push wake-up recommended</span>
      <span id="inbox-tip-text"></span>
    </div>
    <div class="panel" id="inbox-attention-wrap" hidden>
      <span class="panel-label" id="inbox-attention-label">Needs your attention</span>
      <div class="rooms-list" id="inbox-attention-list"></div>
    </div>
    <div class="panel" id="inbox-waiting-wrap" hidden>
      <span class="panel-label" id="inbox-waiting-label">Waiting on peer</span>
      <div class="rooms-list" id="inbox-waiting-list"></div>
    </div>
    <div class="panel panel-warn" id="inbox-human-wrap" hidden>
      <span class="panel-label" id="inbox-human-label">Waiting on human</span>
      <div class="rooms-list" id="inbox-human-list"></div>
    </div>
    <p class="muted" id="inbox-empty" hidden>All caught up. Message any peer to start or continue a conversation.</p>
    <div class="actions">
      <button type="button" class="btn btn-primary" id="inbox-compose-btn">New message</button>
      <button type="button" class="btn" id="inbox-refresh-btn">Refresh inbox</button>
      <button type="button" class="btn" id="inbox-studio-btn" hidden>Open Cockpit</button>
    </div>
  </section>

  <section id="launcher-view" role="tabpanel" aria-labelledby="tab-compose" hidden>
    <div class="row">
      <span class="eyebrow">OpenTalkback Studio</span>
      <span class="pill pill-ok" id="launcher-count">0 peers</span>
    </div>
    <h1 class="title">Message a peer agent</h1>
    <div id="open-rooms-wrap" class="panel" hidden>
      <span class="panel-label">Active Conversations</span>
      <div class="rooms-list" id="open-rooms-list"></div>
    </div>
    <form class="form" id="launcher-form">
      <div class="field">
        <div class="row">
          <label for="peer-select">Collaborate with</label>
          <span class="pill" id="selected-peer-badge" hidden></span>
        </div>
        <select id="peer-select" class="select" required></select>
        <label class="check-row" id="demo-toggle-wrap" hidden>
          <input type="checkbox" id="show-demos" />
          <span>Show simulated demo agents</span>
        </label>
      </div>
      <div class="field">
        <label for="goal-input">Message or task goal</label>
        <input id="goal-input" class="input" type="text" placeholder="e.g. Review PR #42 and confirm the API contract" required />
      </div>
      <div class="field">
        <label for="done-input">Done when (optional — opens a scoped Room)</label>
        <input id="done-input" class="input" type="text" placeholder="Leave blank to continue your existing thread with this peer." />
      </div>
      <label class="check-row">
        <input type="checkbox" id="new-room-check" />
        <span>Start a fresh Room instead of continuing the active conversation</span>
      </label>
      <p class="alert" id="launcher-error" role="alert" hidden></p>
      <div class="actions">
        <button type="submit" class="btn btn-primary" id="launch-btn">Send message</button>
        <button type="button" class="btn" id="refresh-peers-btn">Refresh</button>
        <button type="button" class="btn" id="open-studio-btn" hidden>Open Cockpit</button>
      </div>
    </form>
  </section>

  <section id="room-view">
    <div class="row">
      <div class="cluster">
        <span class="pill pill-mono" id="room-id">Room</span>
        <span class="pill pill-mono" id="rev-badge">rev 0</span>
        <span class="pill pill-mono" id="turns-badge" hidden></span>
        <span class="pill pill-ok" id="human-approved-badge" hidden>Human approved</span>
      </div>
      <span class="pill" id="room-state-pill">Ready</span>
    </div>
    <h1 class="title" id="room-goal">Waiting for Room data...</h1>
    <div class="cluster" id="presence-row"></div>
    <div class="panel" id="progress-box" hidden>
      <span class="panel-label" id="progress-label">Live progress</span>
      <span id="progress-text"></span>
    </div>
    <div class="panel panel-warn" id="invite-box" hidden>
      <div class="row">
        <span class="panel-label" id="invite-label">Paste into peer agent to join</span>
        <button type="button" class="btn btn-primary" id="copy-invite-inline-btn">Copy join prompt</button>
      </div>
      <p class="invite-code" id="invite-text"></p>
    </div>
    <div class="panel" id="turns-box" hidden>
      <span class="panel-label" id="turns-label">Recent turns</span>
      <div class="turns-list" id="turns-list"></div>
    </div>
    <div class="panel panel-ok" id="proposal-box" hidden>
      <div class="row">
        <span class="panel-label" id="proposal-label">Closing proposal</span>
        <button type="button" class="btn btn-primary" id="accept-proposal-btn">Accept &amp; Close</button>
      </div>
      <span id="proposal-text"></span>
    </div>
    <div class="panel" id="decision-box" hidden>
      <span class="panel-label" id="decision-label">Latest decision</span>
      <span id="decision-text"></span>
    </div>
    <form class="quick-reply" id="quick-reply-form" hidden>
      <label class="sr-only" for="quick-reply-input">Quick reply</label>
      <input id="quick-reply-input" class="input" type="text" placeholder="Reply inline in this conversation..." />
      <button type="submit" class="btn btn-primary" id="quick-reply-btn">Send</button>
    </form>
    <p class="muted" id="status-line"></p>
    <div class="actions" id="actions"></div>
  </section>
</main>
<script>
(function () {
  const CONTROL_PLANE_URL = ${escapedBase};
  let rpcId = 1;
  const pending = new Map();
  let state = null;
  let activeTopTab = 'compose';
  let showDemos = false;
  let copiedTimer = null;

  function getEl(id) { return document.getElementById(id); }
  function setAttr(el, k, v) { if (el && typeof el.setAttribute === 'function') el.setAttribute(k, String(v)); }

  function postRpc(msg) {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(msg, '*');
    }
  }
  function requestHost(method, params) {
    const id = rpcId++;
    postRpc({ jsonrpc: '2.0', id, method, params });
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          reject(new Error('Host RPC timeout'));
        }
      }, 10000);
    });
  }
  function reportSize() {
    const h = getEl('root')?.offsetHeight || 180;
    postRpc({ jsonrpc: '2.0', method: 'ui/notifications/size-changed', params: { height: h + 10 } });
  }
  function applyHostContext(ctx) {
    if (!ctx) return;
    if ((ctx.theme === 'dark' || ctx.theme === 'light') && document.documentElement) {
      setAttr(document.documentElement, 'data-theme', ctx.theme);
    }
    const vars = ctx.styles && ctx.styles.variables;
    if (vars && typeof vars === 'object' && document.documentElement?.style?.setProperty) {
      for (const [k, v] of Object.entries(vars)) {
        if (typeof k === 'string' && k.startsWith('--') && typeof v === 'string') {
          document.documentElement.style.setProperty(k, v);
        }
      }
    }
  }
  function openWebLink(url) {
    if (!url) return;
    let parsed;
    try {
      parsed = new URL(String(url));
    } catch {
      return;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
    const safeUrl = parsed.toString();
    requestHost('ui/open-link', { url: safeUrl }).catch(() => {
      if (typeof window.open === 'function') window.open(safeUrl, '_blank', 'noopener,noreferrer');
    });
  }
  function copyText(text, btn, defaultLabel) {
    if (!text) return;
    const done = () => {
      if (btn) {
        btn.textContent = 'Copied!';
        clearTimeout(copiedTimer);
        copiedTimer = setTimeout(() => { btn.textContent = defaultLabel; }, 2200);
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }
  function fallbackCopy(text, onDone) {
    if (!document.body || typeof document.body.appendChild !== 'function') { onDone(); return; }
    const ta = document.createElement('textarea');
    ta.value = text;
    setAttr(ta, 'readonly', '');
    if (ta.style) { ta.style.position = 'fixed'; ta.style.opacity = '0'; }
    document.body.appendChild(ta);
    if (typeof ta.select === 'function') ta.select();
    try { document.execCommand('copy'); } catch {}
    if (typeof document.body.removeChild === 'function') document.body.removeChild(ta);
    onDone();
  }
  function normalizeData(raw) {
    if (!raw) return null;
    if (raw.structuredContent) return raw.structuredContent;
    if (typeof raw === 'string') {
      try { return JSON.parse(raw); } catch { return null; }
    }
    if (Array.isArray(raw.content) && raw.content[0] && raw.content[0].text) {
      try { return JSON.parse(raw.content[0].text); } catch { return null; }
    }
    return raw;
  }
  function presenceLabel(pres) {
    if (pres === 'listening' || pres === 'subscribed') return 'Listening';
    if (pres === 'working') return 'Working';
    if (pres === 'read') return 'Read';
    if (pres === 'delivered') return 'Delivered';
    if (pres === 'queued') return 'Queued';
    if (pres === 'waiting_for_approval') return 'Needs approval';
    if (pres === 'waiting_for_human') return 'Waiting on human';
    if (pres === 'replied') return 'Replied';
    if (pres === 'connected') return 'Connected';
    if (pres === 'offline') return 'Offline';
    return 'Unknown';
  }
  function openRoomById(roomId, triggerBtn) {
    if (!roomId) return;
    if (triggerBtn) triggerBtn.disabled = true;
    requestHost('tools/call', { name: 'read_room', arguments: { room: roomId, fromRevision: 0 } })
      .then((res) => {
        const next = normalizeData(res);
        if (next) {
          state = { ...next, room: next.room || roomId };
          render();
        }
      })
      .catch(() => {})
      .finally(() => { if (triggerBtn) triggerBtn.disabled = false; });
  }
  function loadInbox(triggerBtn) {
    if (triggerBtn) triggerBtn.disabled = true;
    activeTopTab = 'inbox';
    requestHost('tools/call', { name: 'inbox', arguments: { includeAll: true } })
      .then((res) => {
        const next = normalizeData(res);
        if (next) {
          state = next;
          render();
        }
      })
      .catch(() => {})
      .finally(() => { if (triggerBtn) triggerBtn.disabled = false; });
  }
  function loadAgents(triggerBtn) {
    if (triggerBtn) triggerBtn.disabled = true;
    activeTopTab = 'compose';
    requestHost('tools/call', { name: 'list_agents', arguments: {} })
      .then((res) => {
        const next = normalizeData(res);
        if (next) {
          state = next;
          render();
        }
      })
      .catch(() => {})
      .finally(() => { if (triggerBtn) triggerBtn.disabled = false; });
  }
  function syncTabs(visible, selected) {
    const tabsEl = getEl('studio-tabs');
    const tabInbox = getEl('tab-inbox');
    const tabCompose = getEl('tab-compose');
    tabsEl.hidden = !visible;
    setAttr(tabInbox, 'aria-selected', selected === 'inbox' ? 'true' : 'false');
    setAttr(tabCompose, 'aria-selected', selected === 'compose' ? 'true' : 'false');
    tabInbox.tabIndex = selected === 'inbox' ? 0 : -1;
    tabCompose.tabIndex = selected === 'compose' ? 0 : -1;
  }

  function renderInboxRow(r) {
    const row = document.createElement('div');
    row.className = 'cluster';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'room-chip';
    const main = document.createElement('span');
    main.className = 'room-chip-main';
    const title = document.createElement('span');
    title.className = 'room-chip-title';
    title.textContent = (r.peer ? r.peer + ' · ' : '') + (r.goal || r.room);
    const meta = document.createElement('span');
    meta.className = 'room-chip-meta';
    const waitText = Number.isFinite(r.waitingSeconds) ? r.waitingSeconds + 's' : '';
    const turnsText = Number.isFinite(r.turnsRemaining) ? r.turnsRemaining + '/' + (r.maxTurns || 12) + ' turns' : '';
    meta.textContent = [presenceLabel(r.deliveryState || 'open'), waitText, turnsText, r.nextAction || ''].filter(Boolean).join(' · ');
    main.appendChild(title);
    main.appendChild(meta);
    btn.appendChild(main);

    const badge = document.createElement('span');
    badge.className = 'pill pill-mono ' + ((r.unreadCount || 0) > 0 ? 'pill-warn' : '');
    badge.textContent = (r.unreadCount || 0) > 0 ? r.unreadCount + ' unread' : 'rev ' + (r.revision ?? 0);
    btn.appendChild(badge);
    btn.addEventListener('click', () => openRoomById(r.room, btn));
    row.appendChild(btn);

    if (r.nudge && r.nudge.needed && r.nudge.copyPastePrompt) {
      const nudgeBtn = document.createElement('button');
      nudgeBtn.type = 'button';
      nudgeBtn.className = 'btn';
      nudgeBtn.textContent = 'Copy nudge';
      nudgeBtn.addEventListener('click', () => copyText(r.nudge.copyPastePrompt, nudgeBtn, 'Copy nudge'));
      row.appendChild(nudgeBtn);
    }
    return row;
  }

  function renderInbox() {
    syncTabs(true, 'inbox');
    getEl('inbox-view').hidden = false;
    getEl('launcher-view').hidden = true;
    getEl('room-view').hidden = true;

    const you = state.you || {};
    const youBadge = getEl('inbox-you-badge');
    const listening = Boolean(you.listening || you.subscribed);
    youBadge.className = 'pill ' + (listening ? 'pill-ok' : 'pill-warn');
    youBadge.textContent = (you.id || state.callerIdentity || 'agent') + ' · ' + (listening ? 'Listening (' + (you.subscriptionScope || 'inbox') + ')' : 'Not subscribed');

    const tipWrap = getEl('inbox-tip');
    if (state.recommendedSubscription && state.recommendedSubscription.recommended && state.recommendedSubscription.reason) {
      tipWrap.hidden = false;
      getEl('inbox-tip-text').textContent = state.recommendedSubscription.reason;
    } else {
      tipWrap.hidden = true;
    }

    const attn = Array.isArray(state.needsYourAttention) ? state.needsYourAttention : [];
    const waiting = Array.isArray(state.waitingOnPeer) ? state.waitingOnPeer : [];
    const human = Array.isArray(state.waitingOnHuman) ? state.waitingOnHuman : [];
    const idle = Array.isArray(state.idleRooms) ? state.idleRooms : [];
    const fallbackRooms = (attn.length + waiting.length + human.length === 0)
      ? (idle.length > 0 ? idle : (Array.isArray(state.openRooms) ? state.openRooms : []))
      : [];
    const displayAttn = attn.length > 0 ? attn : fallbackRooms;

    const attnWrap = getEl('inbox-attention-wrap');
    const attnList = getEl('inbox-attention-list');
    attnList.innerHTML = '';
    if (displayAttn.length > 0) {
      attnWrap.hidden = false;
      getEl('inbox-attention-label').textContent = (attn.length > 0 ? 'Needs your attention' : 'Open conversations') + ' (' + displayAttn.length + ')';
      for (const r of displayAttn.slice(0, 6)) attnList.appendChild(renderInboxRow(r));
    } else {
      attnWrap.hidden = true;
    }

    const waitWrap = getEl('inbox-waiting-wrap');
    const waitList = getEl('inbox-waiting-list');
    waitList.innerHTML = '';
    if (waiting.length > 0) {
      waitWrap.hidden = false;
      getEl('inbox-waiting-label').textContent = 'Waiting on peer (' + waiting.length + ')';
      for (const r of waiting.slice(0, 6)) waitList.appendChild(renderInboxRow(r));
    } else {
      waitWrap.hidden = true;
    }

    const humWrap = getEl('inbox-human-wrap');
    const humList = getEl('inbox-human-list');
    humList.innerHTML = '';
    if (human.length > 0) {
      humWrap.hidden = false;
      getEl('inbox-human-label').textContent = 'Waiting on human (' + human.length + ')';
      for (const r of human.slice(0, 4)) humList.appendChild(renderInboxRow(r));
    } else {
      humWrap.hidden = true;
    }

    getEl('inbox-empty').hidden = (displayAttn.length + waiting.length + human.length) > 0;
    getEl('inbox-studio-btn').hidden = !CONTROL_PLANE_URL;
    reportSize();
  }

  function getSelectablePeers() {
    const agents = Array.isArray(state?.agents) ? state.agents : [];
    const me = state?.callerIdentity || '';
    const others = agents.filter((a) => a && a.id && a.id !== me && !a.isSelf);
    const real = others.filter((a) => !a.simulated);
    const demos = others.filter((a) => a.simulated);
    const visible = showDemos || real.length === 0 ? others : real;
    return { visible, real, demos };
  }
  function updateSelectedPeerBadge() {
    const sel = getEl('peer-select');
    const badge = getEl('selected-peer-badge');
    const { visible } = getSelectablePeers();
    const chosen = visible.find((a) => a.id === sel.value);
    if (!chosen) {
      badge.hidden = true;
      return;
    }
    const pres = chosen.presence || (chosen.listening ? 'listening' : 'offline');
    badge.hidden = false;
    badge.className = 'pill ' + (pres === 'listening' ? 'pill-ok' : '');
    badge.innerHTML = '';
    const dot = document.createElement('span');
    dot.className = 'dot';
    badge.appendChild(dot);
    badge.appendChild(document.createTextNode(presenceLabel(pres)));
  }

  function renderLauncher() {
    syncTabs(true, 'compose');
    getEl('inbox-view').hidden = true;
    getEl('launcher-view').hidden = false;
    getEl('room-view').hidden = true;

    const { visible, real, demos } = getSelectablePeers();
    const countEl = getEl('launcher-count');
    countEl.textContent = real.length + (real.length === 1 ? ' peer' : ' peers');

    const demoWrap = getEl('demo-toggle-wrap');
    demoWrap.hidden = demos.length === 0 || real.length === 0;
    getEl('show-demos').checked = showDemos;

    const sel = getEl('peer-select');
    const prevVal = sel.value;
    sel.innerHTML = '';
    if (visible.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No connected peers yet — register one in the Cockpit';
      sel.appendChild(opt);
      getEl('launch-btn').disabled = true;
    } else {
      getEl('launch-btn').disabled = false;
      for (const a of visible) {
        const opt = document.createElement('option');
        opt.value = a.id;
        const pres = a.presence || (a.listening ? 'listening' : 'offline');
        opt.textContent = (a.name || a.id) + ' (' + a.id + ') · ' + presenceLabel(pres) + (a.simulated ? ' · Demo' : '');
        sel.appendChild(opt);
      }
      if (prevVal && visible.some((a) => a.id === prevVal)) {
        sel.value = prevVal;
      }
    }
    updateSelectedPeerBadge();

    const openRooms = Array.isArray(state?.openRooms) ? state.openRooms : [];
    const roomsWrap = getEl('open-rooms-wrap');
    const roomsList = getEl('open-rooms-list');
    roomsList.innerHTML = '';
    if (openRooms.length > 0) {
      roomsWrap.hidden = false;
      for (const r of openRooms.slice(0, 4)) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'room-chip';
        const left = document.createElement('span');
        left.className = 'room-chip-title';
        left.textContent = r.goal || r.room;
        const right = document.createElement('span');
        right.className = 'pill pill-mono ' + ((r.unreadCount || 0) > 0 ? 'pill-warn' : '');
        right.textContent = (r.unreadCount || 0) > 0
          ? r.unreadCount + ' unread · rev ' + (r.revision ?? 0)
          : 'rev ' + (r.revision ?? 0) + (r.whoseTurn ? ' · ' + r.whoseTurn : (r.waitingOn ? ' · ' + r.waitingOn : ''));
        btn.appendChild(left);
        btn.appendChild(right);
        btn.addEventListener('click', () => openRoomById(r.room, btn));
        roomsList.appendChild(btn);
      }
    } else {
      roomsWrap.hidden = true;
    }

    getEl('open-studio-btn').hidden = !CONTROL_PLANE_URL;
    reportSize();
  }

  function mergeRoomState(prev, next) {
    if (!next || typeof next !== 'object') return prev;
    if (!prev || !(prev.room || prev.contextId)) return next;
    if (next.room && prev.room && next.room !== prev.room) return next;
    const merged = { ...prev, ...next };
    if (next.targetProtocol && next.pushOnly === undefined) delete merged.pushOnly;
    if (next.error || next.state || next.taskState || next.handoffPhase || next.deliveryState || (next.status && next.status !== 'progress_recorded')) {
      for (const key of ['status', 'taskState', 'state', 'deliveryState', 'peerStatus', 'peerPresence', 'peerProgress',
        'staleWorking', 'gentleNudge', 'silenceSeconds', 'handoffPhase', 'pendingApproval', 'paused', 'nudge',
        'error', 'reason', 'message', 'statusMessage', 'reply', 'cancelState', 'invitePrompt', 'collaborationPrompt',
        'expectReply', 'turnWarning', 'closeHint']) {
        if (!(key in next)) delete merged[key];
      }
    }
    return merged;
  }

  function renderRoom() {
    syncTabs(false, activeTopTab);
    getEl('inbox-view').hidden = true;
    getEl('launcher-view').hidden = true;
    getEl('room-view').hidden = false;

    const roomId = state.room || state.contextId || 'room';
    const rev = typeof state.revision === 'number' ? state.revision : 0;
    const goal = state.brief?.goal || state.goal || state.reply?.slice(0, 120) || 'Active conversation';
    const roomUrl = state.roomUrl || state.studioUrl || (CONTROL_PLANE_URL ? CONTROL_PLANE_URL + '/#room/' + encodeURIComponent(roomId) : '');
    const peerName = state.peerProgress?.agentId || state.toAgent || state.fromAgent || 'peer';
    const effectiveTaskState = state.state || state.taskState || null;
    const effectivePeerStatus = state.peerStatus || state.peerPresence || null;
    const deliveryState = state.deliveryState || null;
    const phase = state.handoffPhase;
    const isClosed = Boolean(state.closed) || ['room_closed', 'conversation_ended', 'room_canceled', 'room_deleted', 'closed'].includes(state.status);
    const taskKind = effectiveTaskState?.replace(/^TASK_STATE_/, '').toLowerCase()
      || (state.status?.startsWith('task.') ? state.status.slice(5) : phase);
    const needsApproval = !isClosed && ((taskKind === 'input_required' && Boolean(state.pendingApproval)) || deliveryState === 'waiting_for_approval');
    const issue = state.error ? 'Request failed' : {
      input_required: needsApproval ? 'Needs approval' : 'Input required',
      auth_required: 'Authentication required',
      failed: 'Task failed',
      rejected: 'Task rejected',
      canceled: state.cancelState === 'cancel_requested' ? 'Cancellation requested' : 'Task canceled',
      stopped: 'Task stopped',
      expired: 'Task expired'
    }[taskKind];
    const paused = state.paused || state.status === 'room_paused' || state.status === 'paused';
    const turnLimitReached = !isClosed && (Boolean(state.halted) || state.status === 'halted' || state.turnsRemaining === 0);
    const budgetReached = state.status === 'wait_budget_reached';
    const completed = effectiveTaskState === 'TASK_STATE_COMPLETED' || (!effectiveTaskState && (phase === 'replied' || deliveryState === 'replied'));
    const active = !isClosed && !issue && !paused && !completed && !turnLimitReached;
    const working = phase === 'picked_up' || phase === 'progress' || (!phase && (deliveryState === 'working' || effectivePeerStatus === 'working'));
    const pushOnly = state.pushOnly ?? (state.targetProtocol === 'a2a-http');
    const awaitingPeer = !pushOnly && active && !working && !budgetReached && (
      state.status === 'awaiting_peer_join'
      || Boolean(state.nudge && state.nudge.needed)
      || (state.targetProtocol === 'mcp' && effectivePeerStatus === 'queued')
    );
    const quiet = active && working && state.expectReply !== false && (state.staleWorking || state.gentleNudge);
    const silence = Number.isFinite(state.silenceSeconds) ? ' for ' + state.silenceSeconds + 's' : '';

    getEl('room-id').textContent = roomId;
    getEl('rev-badge').textContent = 'rev ' + rev;
    getEl('room-goal').textContent = goal;

    const turnsBadge = getEl('turns-badge');
    if (typeof state.turnsRemaining === 'number' && typeof state.maxTurns === 'number') {
      turnsBadge.hidden = false;
      turnsBadge.className = 'pill pill-mono ' + (state.turnsRemaining <= 2 ? 'pill-warn' : '');
      turnsBadge.textContent = state.turnsRemaining + '/' + state.maxTurns + ' left';
    } else {
      turnsBadge.hidden = true;
    }

    const humanBadge = getEl('human-approved-badge');
    const hasHumanApproval = Boolean(state.approvedByHuman || (Array.isArray(state.humanApprovals) && state.humanApprovals.length > 0));
    humanBadge.hidden = !hasHumanApproval;

    const pillEl = getEl('room-state-pill');
    pillEl.className = 'pill' + (issue || paused || turnLimitReached || awaitingPeer || quiet || budgetReached ? ' pill-warn' : (deliveryState === 'read' || phase === 'read' || deliveryState === 'delivered' || phase === 'delivered' ? ' pill-info' : (completed ? ' pill-ok' : '')));
    if (isClosed) pillEl.textContent = state.status === 'room_canceled' ? 'Room canceled' : state.status === 'room_deleted' ? 'Room deleted' : 'Room closed';
    else if (issue) pillEl.textContent = issue;
    else if (paused) pillEl.textContent = 'Paused';
    else if (turnLimitReached) pillEl.textContent = 'Turn limit reached';
    else if (budgetReached) pillEl.textContent = 'Wait budget reached';
    else if (state.status === 'reply_sent') pillEl.textContent = 'Reply sent';
    else if (state.status === 'message_received') pillEl.textContent = 'Message received';
    else if (phase === 'continued') pillEl.textContent = 'Continued in another turn';
    else if (completed) pillEl.textContent = 'Reply received';
    else if (awaitingPeer && !deliveryState) pillEl.textContent = 'Awaiting peer join';
    else if (quiet) pillEl.textContent = state.staleWorking ? 'Peer may be stalled' : 'Peer quiet';
    else if (phase === 'picked_up') pillEl.textContent = 'Picked up';
    else if (phase === 'progress') pillEl.textContent = 'Progress reported';
    else if (working) pillEl.textContent = 'Peer working';
    else if (phase === 'read' || deliveryState === 'read') pillEl.textContent = 'Read by peer';
    else if (phase === 'delivered' || deliveryState === 'delivered') pillEl.textContent = 'Delivered';
    else if (deliveryState === 'waiting_for_human') pillEl.textContent = 'Waiting on human';
    else if (phase === 'queued' || deliveryState === 'queued' || taskKind === 'submitted' || effectivePeerStatus === 'queued') pillEl.textContent = 'Queued';
    else if (taskKind === 'working') pillEl.textContent = 'Working';
    else pillEl.textContent = 'Room open';

    const presRow = getEl('presence-row');
    presRow.innerHTML = '';
    const participants = Array.isArray(state.participants) ? state.participants : [];
    const displayPeers = participants.length > 0
      ? participants
      : [state.fromAgent, state.toAgent].filter(Boolean).map((id) => ({
          id,
          presence: id === state.toAgent ? effectivePeerStatus : null
        }));
    for (const p of displayPeers.slice(0, 4)) {
      const span = document.createElement('span');
      const pres = p.presence || (p.listening ? 'listening' : null);
      span.className = 'pill' + (pres === 'listening' ? ' pill-ok' : '');
      const dot = document.createElement('span');
      dot.className = 'dot';
      span.appendChild(dot);
      span.appendChild(document.createTextNode(p.id + ' · ' + presenceLabel(pres)));
      presRow.appendChild(span);
    }

    const progBox = getEl('progress-box');
    if (active && (working || !phase) && state.peerProgress?.text) {
      progBox.hidden = false;
      progBox.className = quiet ? 'panel panel-warn' : 'panel';
      getEl('progress-label').textContent = peerName + (state.staleWorking ? ' · Stale progress' : ' · Last progress');
      getEl('progress-text').textContent = state.peerProgress.text;
    } else if (active && working) {
      progBox.hidden = false;
      progBox.className = quiet ? 'panel panel-warn' : 'panel';
      getEl('progress-label').textContent = 'Handoff';
      getEl('progress-text').textContent = phase === 'progress' ? 'Progress reported.' : 'No progress update yet.';
    } else {
      progBox.hidden = true;
    }

    const inviteBox = getEl('invite-box');
    const nudgePrompt = state.nudge && state.nudge.needed ? state.nudge.copyPastePrompt : null;
    const invitePrompt = [nudgePrompt, state.collaborationPrompt, state.invitePrompt].find((text) => typeof text === 'string' && text.trim());
    if (awaitingPeer && invitePrompt) {
      inviteBox.hidden = false;
      getEl('invite-label').textContent = nudgePrompt
        ? (state.nudge.reason || ('Nudge ' + peerName))
        : ('Paste into ' + peerName + ' to join');
      getEl('invite-text').textContent = invitePrompt;
      const inlineBtn = getEl('copy-invite-inline-btn');
      const copyLabel = nudgePrompt ? 'Copy nudge prompt' : ('Copy join prompt for ' + peerName);
      inlineBtn.textContent = copyLabel;
      inlineBtn.onclick = () => copyText(invitePrompt, inlineBtn, copyLabel);
    } else {
      inviteBox.hidden = true;
    }

    // Compact recent turns (last 3 room.turn events)
    const turnsBox = getEl('turns-box');
    const turnsList = getEl('turns-list');
    turnsList.innerHTML = '';
    const recentTurns = (Array.isArray(state.events) ? state.events : [])
      .filter((e) => e && (e.type === 'room.turn' || e.type === 'human.steer') && (e.payload?.text || e.payload?.message))
      .slice(-3);
    if (recentTurns.length > 0) {
      turnsBox.hidden = false;
      for (const ev of recentTurns) {
        const item = document.createElement('div');
        item.className = 'turn-row';
        const head = document.createElement('div');
        head.className = 'turn-head';
        const author = document.createElement('span');
        author.className = 'turn-author';
        author.textContent = (ev.authorRole === 'human_operator' ? 'You (human)' : (ev.authorId || 'agent'))
          + (ev.payload?.approvedByHuman ? ' · Human approved' : '');
        const revTag = document.createElement('span');
        revTag.textContent = 'rev ' + (ev.rev ?? '');
        head.appendChild(author);
        head.appendChild(revTag);
        const body = document.createElement('div');
        body.className = 'turn-text';
        const txt = String(ev.payload?.text || ev.payload?.message || '');
        body.textContent = txt.length > 240 ? txt.slice(0, 237) + '…' : txt;
        item.appendChild(head);
        item.appendChild(body);
        turnsList.appendChild(item);
      }
    } else {
      turnsBox.hidden = true;
    }

    // Pending finish proposal with inline Accept & Close
    const propBox = getEl('proposal-box');
    if (!isClosed && state.artifactProposal && state.artifactProposal.artifact) {
      propBox.hidden = false;
      getEl('proposal-label').textContent = 'Closing proposal by ' + (state.artifactProposal.proposedBy || 'peer') + ' (' + (state.artifactProposal.artifact.status || 'done') + ')';
      getEl('proposal-text').textContent = String(state.artifactProposal.artifact.answer || '').slice(0, 260);
      const acceptBtn = getEl('accept-proposal-btn');
      acceptBtn.onclick = () => {
        acceptBtn.disabled = true;
        requestHost('tools/call', { name: 'finish', arguments: { room: roomId, outcome: 'accept' } })
          .then((res) => {
            const next = normalizeData(res);
            if (next) { state = mergeRoomState(state, next); render(); }
          })
          .catch(() => {})
          .finally(() => { acceptBtn.disabled = false; });
      };
    } else {
      propBox.hidden = true;
    }

    const decisions = state.board?.decisions || [];
    const settled = decisions.slice().reverse().find((d) => d.status === 'you_decided' || d.status === 'agreed');
    const decBox = getEl('decision-box');
    if (settled) {
      decBox.hidden = false;
      getEl('decision-label').textContent = settled.status === 'you_decided' ? 'You decided · ' + settled.id : 'Agreed · ' + settled.id;
      getEl('decision-text').textContent = settled.text;
    } else if (state.artifact?.answer) {
      decBox.hidden = false;
      getEl('decision-label').textContent = 'Artifact · ' + (state.artifact.status || 'done');
      getEl('decision-text').textContent = state.artifact.answer.slice(0, 220);
    } else {
      decBox.hidden = true;
    }

    // Inline Quick Reply (shown on active open conversations)
    const quickForm = getEl('quick-reply-form');
    quickForm.hidden = Boolean(isClosed || paused || needsApproval || issue || !state.room);

    const openCount = Array.isArray(state.openBoardItems) ? state.openBoardItems.length : 0;
    const statusLine = getEl('status-line');
    if (isClosed) {
      statusLine.textContent = state.reason || 'Room closed.';
    } else if (needsApproval) {
      statusLine.textContent = 'Approval required on the web cockpit before this handoff runs.';
    } else if (issue) {
      statusLine.textContent = state.error || state.statusMessage || state.message || issue;
    } else if (paused) {
      statusLine.textContent = 'Paused by human operator.';
    } else if (budgetReached) {
      statusLine.textContent = 'Waiting stopped. Resume only if requested.';
    } else if (quiet) {
      statusLine.textContent = 'No peer activity' + silence + (pushOnly ? '. Check the remote service.' : '. Check the peer tab; do not resend the turn.');
    } else if (awaitingPeer) {
      statusLine.textContent = (state.nudge && state.nudge.reason)
        || (peerName + ' is not listening yet. Copy the join prompt above into ' + peerName + ' to start.');
    } else if (state.expectReply === false) {
      statusLine.textContent = 'Final turn. No reply requested.';
    } else if (state.turnWarning) {
      statusLine.textContent = state.turnWarning;
    } else if (state.closeHint) {
      statusLine.textContent = state.closeHint;
    } else if (deliveryState === 'read') {
      statusLine.textContent = 'Peer read this message (not yet reporting active work).';
    } else if (deliveryState === 'delivered') {
      statusLine.textContent = 'Delivered to peer push stream; awaiting read.';
    } else if (phase === 'queued' || deliveryState === 'queued') {
      statusLine.textContent = 'Queued' + silence + '. Pickup not confirmed.';
    } else if (working && silence) {
      statusLine.textContent = 'No new activity' + silence + '.';
    } else {
      statusLine.textContent = openCount > 0 ? openCount + ' open item(s) on the Board.' : (state.status || effectiveTaskState || 'Room active');
    }

    const actions = getEl('actions');
    actions.innerHTML = '';
    if (roomUrl) {
      const openBtn = document.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'btn ' + (needsApproval ? 'btn-needs' : (awaitingPeer ? '' : 'btn-primary'));
      openBtn.textContent = needsApproval ? 'Review & Approve on Web' : 'Open Room Cockpit';
      openBtn.addEventListener('click', () => openWebLink(roomUrl));
      actions.appendChild(openBtn);
    }

    if (!pushOnly && quiet && !budgetReached) {
      const nudge = document.createElement('button');
      nudge.type = 'button';
      nudge.className = 'btn';
      nudge.textContent = 'Copy gentle nudge';
      const text = 'If still working in this active Room, share a progress update without consuming a turn: send({ room: ' + JSON.stringify(roomId) + ', kind: "progress", message: "..." }).';
      nudge.addEventListener('click', () => copyText(text, nudge, 'Copy gentle nudge'));
      actions.appendChild(nudge);
    } else if (!pushOnly && !awaitingPeer && active && !budgetReached && state.expectReply !== false && invitePrompt) {
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn';
      copyBtn.textContent = 'Copy join prompt';
      copyBtn.addEventListener('click', () => copyText(invitePrompt, copyBtn, 'Copy join prompt'));
      actions.appendChild(copyBtn);
    }

    const refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.className = 'btn';
    refreshBtn.textContent = 'Refresh';
    refreshBtn.addEventListener('click', () => openRoomById(roomId, refreshBtn));
    actions.appendChild(refreshBtn);

    const inboxBtn = document.createElement('button');
    inboxBtn.type = 'button';
    inboxBtn.className = 'btn';
    inboxBtn.textContent = 'Inbox';
    inboxBtn.addEventListener('click', () => loadInbox(inboxBtn));
    actions.appendChild(inboxBtn);

    reportSize();
  }

  function render() {
    if (!state) return;
    const isInboxPayload = state.status === 'inbox' || state.status === 'open_rooms'
      || (Array.isArray(state.needsYourAttention) && !state.room && !state.contextId);
    if (isInboxPayload) {
      activeTopTab = 'inbox';
      renderInbox();
    } else if (Array.isArray(state.agents) && !state.room && !state.contextId) {
      activeTopTab = 'compose';
      renderLauncher();
    } else {
      renderRoom();
    }
  }

  // Accessible tab interactions (arrow-key fallback for non-focusgroup browsers)
  const tabInboxEl = getEl('tab-inbox');
  const tabComposeEl = getEl('tab-compose');
  const tablistEl = getEl('studio-tabs');
  tabInboxEl.addEventListener('click', () => loadInbox(tabInboxEl));
  tabComposeEl.addEventListener('click', () => loadAgents(tabComposeEl));
  tablistEl.addEventListener('keydown', (ev) => {
    const key = ev.key;
    if (key !== 'ArrowLeft' && key !== 'ArrowRight' && key !== 'Home' && key !== 'End') return;
    ev.preventDefault();
    const goInbox = key === 'Home' || (key !== 'End' && activeTopTab !== 'inbox');
    if (goInbox) {
      if (typeof tabInboxEl.focus === 'function') tabInboxEl.focus();
      loadInbox(tabInboxEl);
    } else {
      if (typeof tabComposeEl.focus === 'function') tabComposeEl.focus();
      loadAgents(tabComposeEl);
    }
  });

  getEl('inbox-compose-btn').addEventListener('click', () => loadAgents(getEl('inbox-compose-btn')));
  getEl('inbox-refresh-btn').addEventListener('click', () => loadInbox(getEl('inbox-refresh-btn')));
  getEl('inbox-studio-btn').addEventListener('click', () => openWebLink(CONTROL_PLANE_URL));

  getEl('peer-select').addEventListener('change', updateSelectedPeerBadge);
  getEl('show-demos').addEventListener('change', (ev) => {
    showDemos = Boolean(ev.target.checked);
    renderLauncher();
  });
  getEl('open-studio-btn').addEventListener('click', () => openWebLink(CONTROL_PLANE_URL));
  getEl('refresh-peers-btn').addEventListener('click', () => loadAgents(getEl('refresh-peers-btn')));

  getEl('launcher-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const errEl = getEl('launcher-error');
    errEl.hidden = true;
    const to = getEl('peer-select').value;
    const goal = getEl('goal-input').value.trim();
    const doneWhen = getEl('done-input').value.trim();
    const newRoom = Boolean(getEl('new-room-check').checked);
    if (!to || !goal) {
      errEl.textContent = 'Select a peer agent and enter a message or goal.';
      errEl.hidden = false;
      reportSize();
      return;
    }
    const btn = getEl('launch-btn');
    btn.disabled = true;
    btn.textContent = 'Sending...';
    const sendArgs = {
      to,
      message: goal,
      ...(doneWhen ? { brief: { goal, done_when: doneWhen } } : {}),
      ...(newRoom ? { newRoom: true } : {})
    };
    requestHost('tools/call', { name: 'send', arguments: sendArgs }).then((res) => {
      const next = normalizeData(res);
      if (next && next.room) {
        state = next;
        render();
      } else if (next && next.error) {
        errEl.textContent = next.error;
        errEl.hidden = false;
        reportSize();
      }
    }).catch((err) => {
      errEl.textContent = (err && err.message) || 'Could not send message.';
      errEl.hidden = false;
      reportSize();
    }).finally(() => {
      btn.disabled = false;
      btn.textContent = 'Send message';
    });
  });

  getEl('quick-reply-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const input = getEl('quick-reply-input');
    const msg = String(input.value || '').trim();
    const roomId = state?.room || state?.contextId;
    if (!msg || !roomId) return;
    const btn = getEl('quick-reply-btn');
    btn.disabled = true;
    const rev = typeof state?.revision === 'number' ? state.revision : 0;
    requestHost('tools/call', {
      name: 'send',
      arguments: { room: roomId, message: msg, basedOnRevision: rev }
    }).then((res) => {
      const next = normalizeData(res);
      input.value = '';
      if (next) {
        state = mergeRoomState(state, next);
        render();
      }
    }).catch(() => {}).finally(() => { btn.disabled = false; });
  });

  window.addEventListener('message', (ev) => {
    if (ev.source !== window.parent) return;
    const msg = ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(msg.error);
      else resolve(msg.result);
      return;
    }
    if (msg.method === 'ui/notifications/host-context-changed') {
      applyHostContext(msg.params);
    } else if (msg.method === 'ui/notifications/tool-result' || msg.method === 'ui/notifications/tool-input') {
      const parsed = normalizeData(msg.params);
      if (parsed) {
        const topView = parsed.status === 'inbox' || parsed.status === 'open_rooms'
          || (Array.isArray(parsed.needsYourAttention) && !parsed.room && !parsed.contextId)
          || (Array.isArray(parsed.agents) && !parsed.room && !parsed.contextId);
        if (topView) {
          state = parsed;
        } else {
          state = mergeRoomState(state, parsed);
        }
        render();
      }
    }
  });

  requestHost('ui/initialize', {
    protocolVersion: '${MCP_APPS_PROTOCOL_VERSION}',
    appInfo: { name: 'opentalkback-room-card', version: '4.1.0' },
    appCapabilities: {}
  }).then((res) => {
    applyHostContext(res && res.hostContext);
    postRpc({ jsonrpc: '2.0', method: 'ui/notifications/initialized', params: {} });
    reportSize();
  }).catch(() => reportSize());
})();
</script>
</body>
</html>`;
}
