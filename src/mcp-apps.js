export const MCP_APP_MIME_TYPE = 'text/html;profile=mcp-app';
export const MCP_APPS_EXTENSION_ID = 'io.modelcontextprotocol/ui';
export const MCP_APPS_PROTOCOL_VERSION = '2026-01-26';

export const MCP_APP_URIS = {
  ROOM_CARD: 'ui://openboardroom/room-card.html'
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
      name: 'openboardroom-room-card',
      title: 'OpenBoardroom Room Studio Card',
      description: 'Warm Modern Studio inline Room Launcher (on list_agents) and Live Room / 1-Click Invite Card (on send/wait/finish) with peer presence, progress heartbeats, latest settled decision, and web cockpit link.',
      mimeType: MCP_APP_MIME_TYPE,
      _meta: RESOURCE_META
    }
  ];
}

export function readMcpAppResource(uri, { controlPlaneUrl = '' } = {}) {
  const safeBase = String(controlPlaneUrl || '').replace(/\/$/, '');
  if (uri === MCP_APP_URIS.ROOM_CARD) {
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
  const escapedBase = JSON.stringify(controlPlaneUrl || '');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<title>OpenBoardroom Room Studio</title>
<style>
:root {
  color-scheme: light dark;
  --ob-bg: var(--color-background-primary, light-dark(#ffffff, #18181b));
  --ob-surface: var(--color-background-secondary, light-dark(#faf9f7, #111113));
  --ob-surface-hover: light-dark(#f3f1ec, #202024);
  --ob-text: var(--color-text-primary, light-dark(#18181b, #f4f4f5));
  --ob-muted: var(--color-text-secondary, light-dark(#71717a, #a1a1aa));
  --ob-border: var(--color-border-tertiary, light-dark(rgba(24, 24, 27, 0.11), rgba(244, 244, 245, 0.13)));
  --ob-border-strong: light-dark(rgba(24, 24, 27, 0.2), rgba(244, 244, 245, 0.22));
  --ob-ok: var(--color-text-success, light-dark(#059669, #34d399));
  --ob-ok-bg: var(--color-background-success, light-dark(#ecfdf5, rgba(16, 185, 129, 0.14)));
  --ob-warn: var(--color-text-warning, light-dark(#d97706, #fbbf24));
  --ob-warn-bg: var(--color-background-warning, light-dark(#fffbeb, rgba(245, 158, 11, 0.14)));
  --ob-danger: light-dark(#dc2626, #f87171);
  --ob-danger-bg: light-dark(#fef2f2, rgba(239, 68, 68, 0.14));
  --ob-primary-bg: light-dark(#18181b, #f4f4f5);
  --ob-primary-fg: light-dark(#ffffff, #111113);
  --ob-font: var(--font-sans, ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
  --ob-mono: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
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
  border-radius: 10px;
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
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--ob-muted);
}
.title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  letter-spacing: -0.015em;
  color: var(--ob-text);
}
.muted { color: var(--ob-muted); margin: 0; font-size: 12px; }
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
.panel-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--ob-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.panel-warn .panel-label { color: var(--ob-warn); }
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
.input, .select {
  width: 100%;
  padding: 7px 10px;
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
.rooms-list {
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
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--ob-border);
  background: var(--ob-surface);
  color: var(--ob-text);
  font: inherit;
  text-align: left;
  cursor: pointer;
}
.room-chip:hover { background: var(--ob-surface-hover); }
.room-chip:focus-visible { outline: 2px solid var(--ob-ok); outline-offset: 1px; }
.room-chip-title {
  font-size: 12.5px;
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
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
  padding: 7px 12px;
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
@container (max-width: 340px) {
  #root { padding: 12px; }
  .actions { flex-direction: column; align-items: stretch; }
}
</style>
</head>
<body>
<main id="root" aria-live="polite">
  <section id="launcher-view" hidden>
    <div class="row">
      <span class="eyebrow">OpenBoardroom Studio</span>
      <span class="pill pill-ok" id="launcher-count">0 peers</span>
    </div>
    <h1 class="title">Start a cross-agent Room</h1>
    <div id="open-rooms-wrap" class="panel" hidden>
      <span class="panel-label">Active Rooms</span>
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
        <label for="goal-input">Room goal</label>
        <input id="goal-input" class="input" type="text" placeholder="e.g. Review PR #42 and agree on API changes" required />
      </div>
      <div class="field">
        <label for="done-input">Done when (optional)</label>
        <input id="done-input" class="input" type="text" placeholder="Both agents agree on the final artifact and settle all open Board items." />
      </div>
      <p class="alert" id="launcher-error" role="alert" hidden></p>
      <div class="actions">
        <button type="submit" class="btn btn-primary" id="launch-btn">Open Room</button>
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
    <div class="panel" id="decision-box" hidden>
      <span class="panel-label" id="decision-label">Latest decision</span>
      <span id="decision-text"></span>
    </div>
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
  let showDemos = false;
  let copiedTimer = null;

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
    const h = document.getElementById('root')?.offsetHeight || 180;
    postRpc({ jsonrpc: '2.0', method: 'ui/notifications/size-changed', params: { height: h + 10 } });
  }
  function applyHostContext(ctx) {
    if (!ctx) return;
    if (ctx.theme === 'dark' || ctx.theme === 'light') {
      document.documentElement.setAttribute('data-theme', ctx.theme);
    }
    const vars = ctx.styles && ctx.styles.variables;
    if (vars && typeof vars === 'object') {
      for (const [k, v] of Object.entries(vars)) {
        if (typeof v === 'string') document.documentElement.style.setProperty(k, v);
      }
    }
  }
  function openWebLink(url) {
    if (!url) return;
    requestHost('ui/open-link', { url }).catch(() => {
      window.open(url, '_blank', 'noopener,noreferrer');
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
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch {}
    document.body.removeChild(ta);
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
    if (pres === 'listening') return 'Listening';
    if (pres === 'working') return 'Working';
    if (pres === 'queued') return 'Queued';
    if (pres === 'connected') return 'Connected';
    if (pres === 'offline') return 'Offline';
    return 'Unknown';
  }
  function getSelectablePeers() {
    const agents = Array.isArray(state?.agents) ? state.agents : [];
    const me = state?.callerIdentity || '';
    const others = agents.filter((a) => a && a.id && a.id !== me);
    const real = others.filter((a) => !a.simulated);
    const demos = others.filter((a) => a.simulated);
    const visible = showDemos || real.length === 0 ? others : real;
    return { visible, real, demos };
  }
  function updateSelectedPeerBadge() {
    const sel = document.getElementById('peer-select');
    const badge = document.getElementById('selected-peer-badge');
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
    document.getElementById('launcher-view').hidden = false;
    document.getElementById('room-view').hidden = true;

    const { visible, real, demos } = getSelectablePeers();
    const countEl = document.getElementById('launcher-count');
    countEl.textContent = real.length + (real.length === 1 ? ' peer' : ' peers');

    const demoWrap = document.getElementById('demo-toggle-wrap');
    demoWrap.hidden = demos.length === 0 || real.length === 0;
    document.getElementById('show-demos').checked = showDemos;

    const sel = document.getElementById('peer-select');
    const prevVal = sel.value;
    sel.innerHTML = '';
    if (visible.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No connected peers yet — register one in the Cockpit';
      sel.appendChild(opt);
      document.getElementById('launch-btn').disabled = true;
    } else {
      document.getElementById('launch-btn').disabled = false;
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
    const roomsWrap = document.getElementById('open-rooms-wrap');
    const roomsList = document.getElementById('open-rooms-list');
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
        right.className = 'pill pill-mono';
        right.textContent = 'rev ' + (r.revision ?? 0) + (r.waitingOn ? ' · ' + r.waitingOn : '');
        btn.appendChild(left);
        btn.appendChild(right);
        btn.addEventListener('click', () => {
          btn.disabled = true;
          requestHost('tools/call', { name: 'wait', arguments: { room: r.room, waitMs: 0, fromRevision: 0 } })
            .then((res) => {
              const next = normalizeData(res);
              if (next) {
                state = { ...next, room: next.room || r.room };
                render();
              }
            })
            .catch(() => {})
            .finally(() => { btn.disabled = false; });
        });
        roomsList.appendChild(btn);
      }
    } else {
      roomsWrap.hidden = true;
    }

    const studioBtn = document.getElementById('open-studio-btn');
    if (CONTROL_PLANE_URL) {
      studioBtn.hidden = false;
    } else {
      studioBtn.hidden = true;
    }

    reportSize();
  }

  function mergeRoomState(prev, next) {
    if (!next || typeof next !== 'object') return prev;
    if (!prev || !(prev.room || prev.contextId)) return next;
    if (next.room && prev.room && next.room !== prev.room) return next;
    const merged = { ...prev, ...next };
    if (next.targetProtocol && next.pushOnly === undefined) delete merged.pushOnly;
    // A fresh handoff snapshot replaces transient state, including fields now absent.
    if (next.error || next.state || next.taskState || next.handoffPhase || (next.status && next.status !== 'progress_recorded')) {
      for (const key of ['status', 'taskState', 'state', 'peerStatus', 'peerPresence', 'peerProgress',
        'staleWorking', 'gentleNudge', 'silenceSeconds', 'handoffPhase', 'pendingApproval', 'paused',
        'error', 'reason', 'message', 'statusMessage', 'reply', 'cancelState', 'invitePrompt', 'collaborationPrompt', 'expectReply']) {
        if (!(key in next)) delete merged[key];
      }
    }
    return merged;
  }

  function renderRoom() {
    document.getElementById('launcher-view').hidden = true;
    document.getElementById('room-view').hidden = false;

    const roomId = state.room || state.contextId || 'room';
    const rev = typeof state.revision === 'number' ? state.revision : 0;
    const goal = state.brief?.goal || state.goal || state.reply?.slice(0, 120) || 'Active collaboration room';
    const roomUrl = state.roomUrl || (CONTROL_PLANE_URL ? CONTROL_PLANE_URL + '/#room/' + encodeURIComponent(roomId) : '');
    const peerName = state.peerProgress?.agentId || state.toAgent || state.fromAgent || 'peer';
    const effectiveTaskState = state.state || state.taskState || null;
    const effectivePeerStatus = state.peerStatus || state.peerPresence || null;
    const phase = state.handoffPhase;
    const isClosed = ['room_closed', 'conversation_ended', 'room_canceled', 'room_deleted'].includes(state.status);
    const taskKind = effectiveTaskState?.replace(/^TASK_STATE_/, '').toLowerCase()
      || (state.status?.startsWith('task.') ? state.status.slice(5) : phase);
    const needsApproval = !isClosed && taskKind === 'input_required' && Boolean(state.pendingApproval);
    const issue = state.error ? 'Request failed' : {
      input_required: needsApproval ? 'Needs approval' : 'Input required',
      auth_required: 'Authentication required',
      failed: 'Task failed',
      rejected: 'Task rejected',
      canceled: state.cancelState === 'cancel_requested' ? 'Cancellation requested' : 'Task canceled',
      stopped: 'Task stopped',
      expired: 'Task expired'
    }[taskKind];
    const paused = state.paused || state.status === 'room_paused';
    const budgetReached = state.status === 'wait_budget_reached';
    const completed = effectiveTaskState === 'TASK_STATE_COMPLETED' || (!effectiveTaskState && phase === 'replied');
    const active = !isClosed && !issue && !paused && !completed;
    const working = phase === 'picked_up' || phase === 'progress' || (!phase && effectivePeerStatus === 'working');
    const pushOnly = state.pushOnly ?? (state.targetProtocol === 'a2a-http' || state.targetProtocol === 'websocket');
    const awaitingPeer = !pushOnly && active && !working && !budgetReached && (
      state.status === 'awaiting_peer_join'
      || (state.targetProtocol === 'mcp-pull' && effectivePeerStatus === 'queued')
    );
    const quiet = active && working && state.expectReply !== false && (state.staleWorking || state.gentleNudge);
    const silence = Number.isFinite(state.silenceSeconds) ? ' for ' + state.silenceSeconds + 's' : '';

    document.getElementById('room-id').textContent = roomId;
    document.getElementById('rev-badge').textContent = 'rev ' + rev;
    document.getElementById('room-goal').textContent = goal;

    const pillEl = document.getElementById('room-state-pill');
    pillEl.className = 'pill' + (issue || paused || awaitingPeer || quiet || budgetReached ? ' pill-warn' : '');
    if (isClosed) pillEl.textContent = state.status === 'room_canceled' ? 'Room canceled' : state.status === 'room_deleted' ? 'Room deleted' : 'Room closed';
    else if (issue) pillEl.textContent = issue;
    else if (paused) pillEl.textContent = 'Paused';
    else if (budgetReached) pillEl.textContent = 'Wait budget reached';
    else if (state.status === 'reply_sent') pillEl.textContent = 'Reply sent';
    else if (state.status === 'message_received') pillEl.textContent = 'Message received';
    else if (phase === 'continued') pillEl.textContent = 'Continued in another turn';
    else if (completed) pillEl.textContent = 'Reply received';
    else if (awaitingPeer) pillEl.textContent = 'Awaiting peer join';
    else if (quiet) pillEl.textContent = state.staleWorking ? 'Peer may be stalled' : 'Peer quiet';
    else if (phase === 'picked_up') pillEl.textContent = 'Picked up';
    else if (phase === 'progress') pillEl.textContent = 'Progress reported';
    else if (working) pillEl.textContent = 'Peer working';
    else if (phase === 'queued' || taskKind === 'submitted' || effectivePeerStatus === 'queued') pillEl.textContent = 'Queued';
    else if (taskKind === 'working') pillEl.textContent = 'Working';
    else pillEl.textContent = 'Room open';

    const presRow = document.getElementById('presence-row');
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

    const progBox = document.getElementById('progress-box');
    if (active && (working || !phase) && state.peerProgress?.text) {
      progBox.hidden = false;
      progBox.className = quiet ? 'panel panel-warn' : 'panel';
      document.getElementById('progress-label').textContent = peerName + (state.staleWorking ? ' · Stale progress' : ' · Last progress');
      document.getElementById('progress-text').textContent = state.peerProgress.text;
    } else if (active && working) {
      progBox.hidden = false;
      progBox.className = quiet ? 'panel panel-warn' : 'panel';
      document.getElementById('progress-label').textContent = 'Handoff';
      document.getElementById('progress-text').textContent = phase === 'progress' ? 'Progress reported.' : 'No progress update yet.';
    } else {
      progBox.hidden = true;
    }

    const inviteBox = document.getElementById('invite-box');
    const invitePrompt = [state.collaborationPrompt, state.invitePrompt].find((text) => typeof text === 'string' && text.trim());
    if (awaitingPeer && invitePrompt) {
      inviteBox.hidden = false;
      document.getElementById('invite-label').textContent = 'Paste into ' + peerName + ' to join';
      document.getElementById('invite-text').textContent = invitePrompt;
      const inlineBtn = document.getElementById('copy-invite-inline-btn');
      const copyLabel = 'Copy join prompt for ' + peerName;
      inlineBtn.textContent = copyLabel;
      inlineBtn.onclick = () => copyText(invitePrompt, inlineBtn, copyLabel);
    } else {
      inviteBox.hidden = true;
    }

    const decisions = state.board?.decisions || [];
    const settled = decisions.slice().reverse().find((d) => d.status === 'you_decided' || d.status === 'agreed');
    const decBox = document.getElementById('decision-box');
    if (settled) {
      decBox.hidden = false;
      document.getElementById('decision-label').textContent = settled.status === 'you_decided' ? 'You decided · ' + settled.id : 'Agreed · ' + settled.id;
      document.getElementById('decision-text').textContent = settled.text;
    } else if (state.artifact?.answer) {
      decBox.hidden = false;
      document.getElementById('decision-label').textContent = 'Artifact · ' + (state.artifact.status || 'done');
      document.getElementById('decision-text').textContent = state.artifact.answer.slice(0, 220);
    } else {
      decBox.hidden = true;
    }

    const openCount = Array.isArray(state.openBoardItems) ? state.openBoardItems.length : 0;
    const statusLine = document.getElementById('status-line');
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
      statusLine.textContent = peerName + ' is not listening yet. Copy the join prompt above into ' + peerName + ' to start.';
    } else if (state.expectReply === false) {
      statusLine.textContent = 'Final turn. No reply requested.';
    } else if (phase === 'queued') {
      statusLine.textContent = 'Queued' + silence + '. Pickup not confirmed.';
    } else if (working && silence) {
      statusLine.textContent = 'No new activity' + silence + '.';
    } else {
      statusLine.textContent = openCount > 0 ? openCount + ' open item(s) on the Board.' : (state.status || effectiveTaskState || 'Room active');
    }

    const actions = document.getElementById('actions');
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
    refreshBtn.addEventListener('click', () => {
      refreshBtn.disabled = true;
      requestHost('tools/call', { name: 'wait', arguments: { room: roomId, waitMs: 0, fromRevision: rev } })
        .then((res) => {
          const next = normalizeData(res);
          if (next) {
            state = mergeRoomState(state, next);
            render();
          }
        })
        .catch(() => {})
        .finally(() => { refreshBtn.disabled = false; });
    });
    actions.appendChild(refreshBtn);

    reportSize();
  }

  function render() {
    if (!state) return;
    if (Array.isArray(state.agents) && !state.room && !state.contextId) {
      renderLauncher();
    } else {
      renderRoom();
    }
  }

  document.getElementById('peer-select').addEventListener('change', updateSelectedPeerBadge);
  document.getElementById('show-demos').addEventListener('change', (ev) => {
    showDemos = Boolean(ev.target.checked);
    renderLauncher();
  });
  document.getElementById('open-studio-btn').addEventListener('click', () => openWebLink(CONTROL_PLANE_URL));
  document.getElementById('refresh-peers-btn').addEventListener('click', () => {
    const btn = document.getElementById('refresh-peers-btn');
    btn.disabled = true;
    requestHost('tools/call', { name: 'list_agents', arguments: {} })
      .then((res) => {
        const next = normalizeData(res);
        if (next) {
          state = next;
          render();
        }
      })
      .catch(() => {})
      .finally(() => { btn.disabled = false; });
  });
  document.getElementById('launcher-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const errEl = document.getElementById('launcher-error');
    errEl.hidden = true;
    const to = document.getElementById('peer-select').value;
    const goal = document.getElementById('goal-input').value.trim();
    const doneWhen = document.getElementById('done-input').value.trim()
      || 'Both agents agree on the final artifact and settle all open Board items.';
    if (!to || !goal) {
      errEl.textContent = 'Select a peer agent and enter a Room goal.';
      errEl.hidden = false;
      reportSize();
      return;
    }
    const btn = document.getElementById('launch-btn');
    btn.disabled = true;
    btn.textContent = 'Opening Room...';
    requestHost('tools/call', {
      name: 'send',
      arguments: {
        to,
        brief: { goal, done_when: doneWhen },
        message: goal,
        waitMs: 0
      }
    }).then((res) => {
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
      errEl.textContent = (err && err.message) || 'Could not open Room.';
      errEl.hidden = false;
      reportSize();
    }).finally(() => {
      btn.disabled = false;
      btn.textContent = 'Open Room';
    });
  });

  window.addEventListener('message', (ev) => {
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
        if (Array.isArray(parsed.agents) && !parsed.room && !parsed.contextId) {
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
    appInfo: { name: 'openboardroom-room-card', version: '2.2.0' },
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

