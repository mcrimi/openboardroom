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
      title: 'OpenBoardroom Room Card',
      description: 'Compact in-chat Room summary showing Goal, honest participant presence, latest settled decision, revision badge, and a direct link to the OpenBoardroom Room Cockpit for steering and web-only approval.',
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
<title>OpenBoardroom Room Card</title>
<style>
:root {
  color-scheme: light dark;
  --as-bg: var(--color-background-primary, light-dark(#ffffff, #262624));
  --as-surface: var(--color-background-secondary, light-dark(#f6f5f0, #1e1e1c));
  --as-text: var(--color-text-primary, light-dark(#171715, #f5f4ef));
  --as-muted: var(--color-text-secondary, light-dark(#5c5b56, #a8a69e));
  --as-border: var(--color-border-tertiary, light-dark(rgba(23,23,21,0.14), rgba(245,244,239,0.16)));
  --as-accent: var(--color-text-warning, light-dark(#b45309, #f59e0b));
  --as-accent-bg: var(--color-background-warning, light-dark(#fef3c7, #3d2c0b));
  --as-ok: var(--color-text-success, light-dark(#1f6f3d, #6ee7b7));
  --as-ok-bg: var(--color-background-success, light-dark(#ecfdf5, #102a1f));
  --as-font: var(--font-sans, ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
  --as-mono: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: transparent;
  color: var(--as-text);
  font-family: var(--as-font);
  font-size: 13px;
  line-height: 1.45;
}
#root {
  container-type: inline-size;
  background: var(--as-bg);
  border-radius: 10px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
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
.goal {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
}
.muted { color: var(--as-muted); margin: 0; font-size: 12px; }
.pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--as-border);
  background: var(--as-surface);
  font-size: 11px;
  font-weight: 500;
  color: var(--as-text);
}
.pill-mono { font-family: var(--as-mono); }
.pill-needs {
  background: var(--as-accent-bg);
  color: var(--as-accent);
  border-color: transparent;
  font-weight: 600;
}
.pill-ok {
  background: var(--as-ok-bg);
  color: var(--as-ok);
  border-color: transparent;
}
.dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  flex: none;
}
.decision-box {
  background: var(--as-surface);
  border: 1px solid var(--as-border);
  border-radius: 8px;
  padding: 9px 11px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.decision-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--as-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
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
  gap: 6px;
  padding: 6px 11px;
  border-radius: 7px;
  border: 1px solid var(--as-border);
  background: var(--as-surface);
  color: var(--as-text);
  font: inherit;
  font-size: 12px;
  font-weight: 500;
  text-decoration: none;
  cursor: pointer;
}
.btn:hover { filter: brightness(0.96); }
.btn:focus-visible { outline: 2px solid var(--as-accent); outline-offset: 2px; }
.btn-primary {
  background: var(--as-text);
  color: var(--as-bg);
  border-color: transparent;
}
.btn-needs {
  background: var(--as-accent);
  color: #ffffff;
  border-color: transparent;
}
.icon {
  width: 13px;
  height: 13px;
  stroke: currentColor;
  fill: none;
  stroke-width: 1.8;
  stroke-linecap: round;
  stroke-linejoin: round;
}
</style>
</head>
<body>
<main id="root" aria-live="polite">
  <div class="row">
    <span class="pill pill-mono" id="room-id">Room</span>
    <span class="pill pill-mono" id="rev-badge">as of rev 0</span>
  </div>
  <h1 class="goal" id="room-goal">Waiting for Room data...</h1>
  <div class="cluster" id="presence-row"></div>
  <div class="decision-box" id="decision-box" hidden>
    <span class="decision-label" id="decision-label">Latest decision</span>
    <span id="decision-text"></span>
  </div>
  <p class="muted" id="status-line"></p>
  <div class="actions" id="actions"></div>
</main>
<script>
(function () {
  const CONTROL_PLANE_URL = ${escapedBase};
  let rpcId = 1;
  const pending = new Map();
  let state = null;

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
    const h = document.getElementById('root')?.offsetHeight || 160;
    postRpc({ jsonrpc: '2.0', method: 'ui/notifications/size-changed', params: { height: h + 8 } });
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

  function render() {
    if (!state) return;
    const roomId = state.room || state.contextId || 'room';
    const rev = typeof state.revision === 'number' ? state.revision : 0;
    const goal = state.brief?.goal || state.goal || state.reply?.slice(0, 120) || 'Active collaboration room';
    const roomUrl = state.roomUrl || (CONTROL_PLANE_URL ? CONTROL_PLANE_URL + '/#room/' + encodeURIComponent(roomId) : '');

    document.getElementById('room-id').textContent = roomId;
    document.getElementById('rev-badge').textContent = 'as of rev ' + rev;
    document.getElementById('room-goal').textContent = goal;

    const presRow = document.getElementById('presence-row');
    presRow.innerHTML = '';
    const participants = Array.isArray(state.participants) ? state.participants : [];
    const displayPeers = participants.length > 0
      ? participants
      : [state.fromAgent, state.toAgent].filter(Boolean).map((id) => ({
          id,
          presence: id === state.toAgent ? (state.peerPresence || 'connected') : 'connected'
        }));
    for (const p of displayPeers.slice(0, 4)) {
      const span = document.createElement('span');
      const pres = p.presence || (p.listening ? 'listening' : 'connected');
      span.className = 'pill' + (pres === 'listening' ? ' pill-ok' : '');
      const dot = document.createElement('span');
      dot.className = 'dot';
      span.appendChild(dot);
      span.appendChild(document.createTextNode(p.id + ' · ' + (pres === 'listening' ? 'Listening' : pres === 'connected' ? 'Connected' : 'Offline')));
      presRow.appendChild(span);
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

    const needsApproval = state.state === 'TASK_STATE_INPUT_REQUIRED' || Boolean(state.pendingApproval);
    const openCount = Array.isArray(state.openBoardItems) ? state.openBoardItems.length : 0;
    const statusLine = document.getElementById('status-line');
    if (needsApproval) {
      statusLine.textContent = 'Approval required on the web cockpit before this handoff runs.';
    } else if (state.paused) {
      statusLine.textContent = 'Paused by human operator.';
    } else if (state.status === 'room_closed' || state.status === 'conversation_ended') {
      statusLine.textContent = 'Room finished.';
    } else {
      statusLine.textContent = openCount > 0 ? openCount + ' open item(s) on the Board.' : (state.status || state.state || 'Room active');
    }

    const actions = document.getElementById('actions');
    actions.innerHTML = '';
    if (roomUrl) {
      const openBtn = document.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'btn ' + (needsApproval ? 'btn-needs' : 'btn-primary');
      openBtn.textContent = needsApproval ? 'Review & Approve on Web' : 'Open Room Cockpit';
      openBtn.addEventListener('click', () => openWebLink(roomUrl));
      actions.appendChild(openBtn);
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
            state = { ...state, ...next };
            render();
          }
        })
        .catch(() => {})
        .finally(() => { refreshBtn.disabled = false; });
    });
    actions.appendChild(refreshBtn);

    reportSize();
  }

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
        state = { ...(state || {}), ...parsed };
        render();
      }
    }
  });

  requestHost('ui/initialize', {
    protocolVersion: '${MCP_APPS_PROTOCOL_VERSION}',
    appInfo: { name: 'openboardroom-room-card', version: '2.0.1' },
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
