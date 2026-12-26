// Ensure Google Sign-In popup always runs on authorized `localhost` rather than `127.0.0.1`
if (window.location.hostname === '127.0.0.1') {
  window.location.replace(window.location.href.replace('://127.0.0.1', '://localhost'));
}

const FIREBASE_SDK_VERSION = '11.10.0';

const state = {
  agents: [],
  rooms: [],
  home: { headline: 'Nothing needs you.', needsYouCount: 0, needsYou: [], pausedByYou: [], working: [], finished: [] },
  tasks: [],
  settings: { defaultMaxTurns: 6, requireCrossProviderApproval: false },
  endpoints: { mcp: '', a2a: '', a2aCard: '', a2aWs: '' },
  persistenceKind: 'memory',
  currentServerVersion: '2.0.1',
  authRequired: false,
  firebaseAuth: null,
  firebaseProvider: null,
  firebaseSignInWithPopup: null,
  firebaseSignOut: null,
  currentUser: null,
  observerWs: null,
  reconnectTimer: null,
  route: { view: 'home', roomId: null },
  selectedHomeIndex: 0,
  onboardingDismissed: false,
  mintedSecret: null, // { agentId, rawToken, harness } — held in memory only until dismissed
  activeSnippetTab: 'cloud-form',
  debugVisible: false,
  lastRenderedRev: null,
  steerDelivery: null // { rev, state: 'sending'|'sent'|'seen' }
};

const $ = (id) => document.getElementById(id);

const els = {
  primaryNav: $('primaryNav'),
  navNeedsBadge: $('navNeedsBadge'),
  navAgentsBadge: $('navAgentsBadge'),
  liveIndicator: $('liveIndicator'),
  liveText: $('liveText'),
  themeToggleBtn: $('themeToggleBtn'),
  themeLabel: $('themeLabel'),
  shortcutsBtn: $('shortcutsBtn'),
  operatorChip: $('operatorChip'),
  operatorEmail: $('operatorEmail'),
  signOutBtn: $('signOutBtn'),
  authGate: $('authGate'),
  authSubtitle: $('authSubtitle'),
  authError: $('authError'),
  googleSignInBtn: $('googleSignInBtn'),
  switchAccountBtn: $('switchAccountBtn'),
  openExternalSignIn: $('openExternalSignIn'),
  workspace: $('main-content'),
  toastRegion: $('toastRegion'),
  viewHome: $('viewHome'),
  viewRoom: $('viewRoom'),
  viewAgents: $('viewAgents'),
  viewLab: $('viewLab'),
  homeHeadline: $('homeHeadline'),
  homeSubline: $('homeSubline'),
  onboardingCard: $('onboardingCard'),
  onboardingSlots: $('onboardingSlots'),
  dismissOnboardingBtn: $('dismissOnboardingBtn'),
  homeBuckets: $('homeBuckets'),
  newRoomBtn: $('newRoomBtn'),
  // Room
  roomIdPill: $('roomIdPill'),
  roomRevPill: $('roomRevPill'),
  roomLivenessPill: $('roomLivenessPill'),
  roomInviteBtn: $('roomInviteBtn'),
  roomCloneBtn: $('roomCloneBtn'),
  roomDebugBtn: $('roomDebugBtn'),
  roomDeleteBtn: $('roomDeleteBtn'),
  roomParticipants: $('roomParticipants'),
  roomBanners: $('roomBanners'),
  boardContainer: $('boardContainer'),
  addHumanDecisionBtn: $('addHumanDecisionBtn'),
  artifactSection: $('artifactSection'),
  artifactStatusPill: $('artifactStatusPill'),
  artifactContainer: $('artifactContainer'),
  editArtifactBtn: $('editArtifactBtn'),
  copyMarkdownBtn: $('copyMarkdownBtn'),
  copyPrBtn: $('copyPrBtn'),
  downloadPatchBtn: $('downloadPatchBtn'),
  heldDraftsSection: $('heldDraftsSection'),
  heldDraftsContainer: $('heldDraftsContainer'),
  roomDebugSection: $('roomDebugSection'),
  roomDebugPre: $('roomDebugPre'),
  briefDisplay: $('briefDisplay'),
  editBriefBtn: $('editBriefBtn'),
  briefEditForm: $('briefEditForm'),
  cancelBriefEditBtn: $('cancelBriefEditBtn'),
  evidenceCount: $('evidenceCount'),
  evidenceList: $('evidenceList'),
  newActivityPill: $('newActivityPill'),
  steerForm: $('steerForm'),
  steerInput: $('steerInput'),
  steerStatus: $('steerStatus'),
  steerSubmitBtn: $('steerSubmitBtn'),
  pauseResumeBtn: $('pauseResumeBtn'),
  dropDirectionBtn: $('dropDirectionBtn'),
  // Agents
  mcpEndpointCode: $('mcpEndpointCode'),
  openRegisterBtn: $('openRegisterBtn'),
  oneTimeTokenCard: $('oneTimeTokenCard'),
  mintedAgentTitle: $('mintedAgentTitle'),
  mintedRawToken: $('mintedRawToken'),
  mintedSnippetPre: $('mintedSnippetPre'),
  closeTokenCardBtn: $('closeTokenCardBtn'),
  agentRosterGrid: $('agentRosterGrid'),
  showDemoAgents: $('showDemoAgents'),
  // Lab
  labOutputPre: $('labOutputPre'),
  toggleCrossApproval: $('toggleCrossApproval'),
  maxTurnsInput: $('maxTurnsInput'),
  maxTurnsValue: $('maxTurnsValue'),
  rotateSystemKeyBtn: $('rotateSystemKeyBtn'),
  labMcpUrl: $('labMcpUrl'),
  labCardUrl: $('labCardUrl'),
  labWsUrl: $('labWsUrl'),
  labPersistence: $('labPersistence'),
  // Dialogs
  registerDialog: $('registerDialog'),
  registerAgentForm: $('registerAgentForm'),
  newRoomDialog: $('newRoomDialog'),
  newRoomForm: $('newRoomForm'),
  newRoomShowDemoAgents: $('newRoomShowDemoAgents'),
  newRoomAgentA: $('newRoomAgentA'),
  newRoomAgentB: $('newRoomAgentB'),
  cardDialog: $('cardDialog'),
  cardVerifyStatus: $('cardVerifyStatus'),
  cardJsonOutput: $('cardJsonOutput'),
  shortcutsDialog: $('shortcutsDialog')
};

/* --- Theme Cycling (Modern Web Guidance: Auto / Light / Dark) --- */
const THEME_MODES = ['auto', 'light', 'dark'];
function applyTheme(mode) {
  if (mode === 'light' || mode === 'dark') {
    document.documentElement.setAttribute('data-theme', mode);
    localStorage.setItem('openboardroom-theme', mode);
  } else {
    document.documentElement.removeAttribute('data-theme');
    localStorage.removeItem('openboardroom-theme');
  }
  els.themeLabel.textContent = mode;
  els.themeToggleBtn.title = `Theme: ${mode} (click to switch)`;
}
applyTheme(localStorage.getItem('openboardroom-theme') || 'auto');
els.themeToggleBtn.addEventListener('click', () => {
  const cur = localStorage.getItem('openboardroom-theme') || 'auto';
  const next = THEME_MODES[(THEME_MODES.indexOf(cur) + 1) % THEME_MODES.length];
  applyTheme(next);
  toast(`Theme: ${next}`);
});

/* --- Light-Dismiss Dialog Fallback for Safari --- */
for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    dialog.addEventListener('click', (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    });
  }
}

document.addEventListener('click', (event) => {
  const closeBtn = event.target.closest('[data-close-dialog]');
  if (closeBtn) closeBtn.closest('dialog')?.close();

  const copyBtn = event.target.closest('[data-copy-target]');
  if (copyBtn) {
    const target = $(copyBtn.getAttribute('data-copy-target'));
    if (target) copyText(target.innerText || target.value || '');
  }
});

/* --- Utilities --- */
function toast(message) {
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = message;
  els.toastRegion.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

async function copyText(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    toast(label);
  } catch {
    toast('Copy failed — select and copy manually');
  }
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function relativeTime(iso) {
  if (!iso) return '';
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function presenceLabel(p) {
  if (p === 'listening') return 'Listening';
  if (p === 'connected') return 'Connected';
  return 'Offline';
}

/* --- Auth & Fetch --- */
function showWorkspace(operatorEmail = null) {
  els.authGate.hidden = true;
  els.primaryNav.hidden = false;
  els.liveIndicator.hidden = false;
  els.shortcutsBtn.hidden = false;
  els.workspace.hidden = false;
  if (operatorEmail && state.authRequired) {
    els.operatorChip.hidden = false;
    els.operatorEmail.textContent = operatorEmail;
    els.operatorEmail.title = operatorEmail;
  } else {
    els.operatorChip.hidden = true;
  }
}

function showAuthGate({ error = null, allowSwitch = false, showExternalLink = false } = {}) {
  disconnectObserverSocket();
  els.workspace.hidden = true;
  els.primaryNav.hidden = true;
  els.liveIndicator.hidden = true;
  els.shortcutsBtn.hidden = true;
  els.operatorChip.hidden = true;
  els.authGate.hidden = false;

  const isEmbedded = window.self !== window.top;
  els.openExternalSignIn.href = window.location.href;
  els.openExternalSignIn.hidden = !(isEmbedded || showExternalLink);

  if (error) {
    els.authError.textContent = error;
    els.authError.hidden = false;
  } else {
    els.authError.hidden = true;
  }

  els.switchAccountBtn.hidden = !allowSwitch;
  els.googleSignInBtn.hidden = allowSwitch;
  els.googleSignInBtn.disabled = false;
  els.googleSignInBtn.textContent = 'Sign in with Google';
}

async function getOperatorIdToken(forceRefresh = false) {
  if (!state.authRequired || !state.currentUser) return null;
  return state.currentUser.getIdToken(forceRefresh);
}

async function operatorFetch(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.authRequired) {
    const token = await getOperatorIdToken(false);
    if (token) headers.set('authorization', `Bearer ${token}`);
  }
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401 && state.authRequired && state.currentUser) {
    const fresh = await getOperatorIdToken(true);
    if (fresh) {
      headers.set('authorization', `Bearer ${fresh}`);
      return fetch(url, { ...options, headers });
    }
  }
  return res;
}

async function apiJson(url, options = {}) {
  const res = await operatorFetch(url, {
    ...options,
    headers: {
      'content-type': 'application/json',
      ...(options.headers || {})
    }
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (HTTP ${res.status})`);
  }
  return data;
}

/* --- WebSocket Observer --- */
function disconnectObserverSocket() {
  if (state.reconnectTimer) {
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;
  }
  if (state.observerWs) {
    try { state.observerWs.close(); } catch {}
    state.observerWs = null;
  }
}

async function connectObserverSocket() {
  disconnectObserverSocket();
  const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  let url = `${wsProto}//${location.host}/ws/observer`;
  if (state.authRequired) {
    const tok = await getOperatorIdToken(false);
    if (!tok) return;
    url += `?idToken=${encodeURIComponent(tok)}`;
  }

  const ws = new WebSocket(url);
  state.observerWs = ws;

  ws.addEventListener('open', () => {
    els.liveIndicator.classList.remove('disconnected');
    els.liveText.textContent = 'Live';
  });

  ws.addEventListener('message', (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.event === 'snapshot' && msg.data) {
      applySnapshot(msg.data);
    } else if (msg.event === 'room.updated' && msg.data) {
      upsertRoom(msg.data);
    } else if (msg.event === 'room.deleted' && msg.data?.id) {
      state.rooms = state.rooms.filter((r) => r.id !== msg.data.id);
      if (state.route.roomId === msg.data.id) {
        location.hash = '#home';
      }
      refreshHomeAndRender();
    } else if (msg.event === 'agent.updated' && msg.data) {
      const idx = state.agents.findIndex((a) => a.id === msg.data.id);
      if (idx >= 0) state.agents[idx] = msg.data;
      else state.agents.push(msg.data);
      renderNavBadges();
      renderCurrentView();
    } else if (msg.event === 'agent.removed' && msg.data?.id) {
      state.agents = state.agents.filter((a) => a.id !== msg.data.id);
      renderNavBadges();
      renderCurrentView();
    } else if (msg.event === 'settings.updated' && msg.data) {
      state.settings = msg.data;
      renderLab();
    }
  });

  ws.addEventListener('close', () => {
    if (state.observerWs !== ws) return;
    els.liveIndicator.classList.add('disconnected');
    els.liveText.textContent = 'Reconnecting…';
    state.reconnectTimer = setTimeout(() => connectObserverSocket(), 2500);
  });
}

function applySnapshot(snap) {
  if (Array.isArray(snap.agents)) state.agents = snap.agents;
  if (Array.isArray(snap.rooms)) state.rooms = snap.rooms;
  if (snap.home) state.home = snap.home;
  if (Array.isArray(snap.tasks)) state.tasks = snap.tasks;
  if (snap.settings) state.settings = snap.settings;
  if (snap.endpoints) state.endpoints = snap.endpoints;
  if (snap.persistenceKind) state.persistenceKind = snap.persistenceKind;
  if (snap.currentServerVersion) state.currentServerVersion = snap.currentServerVersion;
  renderNavBadges();
  renderCurrentView();
}

function upsertRoom(room) {
  const idx = state.rooms.findIndex((r) => r.id === room.id);
  const prevRev = idx >= 0 ? state.rooms[idx].revision : null;
  if (idx >= 0) state.rooms[idx] = room;
  else state.rooms.unshift(room);
  state.rooms.sort((a, b) => new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime());

  // Update steer delivery indicator when any peer has seen >= our steer rev
  if (state.route.roomId === room.id && state.steerDelivery && state.steerDelivery.state === 'sent') {
    const seenAny = Object.values(room.agentSeenRevision || {}).some((r) => r >= state.steerDelivery.rev);
    if (seenAny) {
      state.steerDelivery.state = 'seen';
      els.steerStatus.textContent = `Seen (rev ${state.steerDelivery.rev})`;
    }
  }

  // Stillness check: if scrolled up in evidence list when a new rev arrives, show quiet pill instead of hijacking scroll
  if (state.route.view === 'room' && state.route.roomId === room.id && prevRev !== null && room.revision > prevRev) {
    const list = els.evidenceList;
    const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
    if (!nearBottom) {
      els.newActivityPill.textContent = `New activity · rev ${room.revision} ↓`;
      els.newActivityPill.hidden = false;
    }
  }

  refreshHomeAndRender();
}

function refreshHomeAndRender() {
  const needsYou = state.rooms.filter((r) => r.bucket === 'needs_you');
  const pausedByYou = state.rooms.filter((r) => r.bucket === 'paused_by_you');
  const working = state.rooms.filter((r) => r.bucket === 'working');
  const finished = state.rooms.filter((r) => r.bucket === 'finished').slice(0, 15);

  let headline = 'Nothing needs you.';
  if (needsYou.length > 0) headline = `${needsYou.length} ${needsYou.length === 1 ? 'room needs' : 'rooms need'} you.`;
  else if (working.length > 0) headline = `Nothing needs you. ${working.length} ${working.length === 1 ? 'room' : 'rooms'} working.`;
  else if (pausedByYou.length > 0) headline = `Nothing needs you. ${pausedByYou.length} paused.`;

  state.home = { headline, needsYouCount: needsYou.length, needsYou, pausedByYou, working, finished };
  renderNavBadges();
  renderCurrentView();
}

/* --- Routing --- */
function parseHash() {
  const raw = (location.hash || '#home').replace(/^#/, '');
  if (raw.startsWith('room/')) {
    return { view: 'room', roomId: decodeURIComponent(raw.slice(5)) };
  }
  if (raw === 'agents') return { view: 'agents', roomId: null };
  if (raw === 'lab') return { view: 'lab', roomId: null };
  return { view: 'home', roomId: null };
}

function syncRoute() {
  state.route = parseHash();
  state.steerDelivery = null;
  els.steerStatus.textContent = '';
  els.newActivityPill.hidden = true;
  els.briefEditForm.hidden = true;
  els.briefDisplay.hidden = false;

  for (const a of document.querySelectorAll('.nav-tab')) {
    const target = a.getAttribute('data-nav');
    const active = target === state.route.view || (state.route.view === 'room' && target === 'home');
    a.classList.toggle('active', active);
    a.setAttribute('aria-current', active ? 'page' : 'false');
  }
  renderCurrentView();
}

window.addEventListener('hashchange', syncRoute);

function renderNavBadges() {
  const n = state.home.needsYouCount || 0;
  els.navNeedsBadge.textContent = String(n);
  els.navNeedsBadge.hidden = n === 0;
  const realAgents = state.agents.filter((a) => !a.simulated);
  els.navAgentsBadge.textContent = String(realAgents.filter((a) => a.ready).length || realAgents.length || state.agents.length);
}

function renderCurrentView() {
  els.viewHome.hidden = state.route.view !== 'home';
  els.viewRoom.hidden = state.route.view !== 'room';
  els.viewAgents.hidden = state.route.view !== 'agents';
  els.viewLab.hidden = state.route.view !== 'lab';

  if (state.route.view === 'home') renderHome();
  else if (state.route.view === 'room') renderRoom();
  else if (state.route.view === 'agents') renderAgents();
  else if (state.route.view === 'lab') renderLab();
}

/* --- VIEW 1: HOME --- */
function getFlatHomeRooms() {
  return [
    ...(state.home.needsYou || []),
    ...(state.home.pausedByYou || []),
    ...(state.home.working || []),
    ...(state.home.finished || [])
  ];
}

function renderHome() {
  els.homeHeadline.textContent = state.home.headline || 'Nothing needs you.';

  // Day-0 2-Slot Onboarding when fewer than 2 non-simulated agents are ready
  const userAgents = state.agents.filter((a) => !a.simulated);
  const readyUserAgents = userAgents.filter((a) => a.ready);
  const showOnboarding = !state.onboardingDismissed && readyUserAgents.length < 2;
  els.onboardingCard.hidden = !showOnboarding;
  if (showOnboarding) {
    renderOnboardingSlots(userAgents);
  }

  const buckets = [
    { key: 'needsYou', title: 'Needs you', cls: 'needs', items: state.home.needsYou || [] },
    { key: 'pausedByYou', title: 'Paused by you', cls: '', items: state.home.pausedByYou || [] },
    { key: 'working', title: 'Working', cls: '', items: state.home.working || [] },
    { key: 'finished', title: 'Finished', cls: '', items: state.home.finished || [] }
  ];

  const flat = getFlatHomeRooms();
  if (flat.length === 0) {
    els.homeBuckets.innerHTML = `
      <div class="empty-state">
        <h2>No active rooms yet</h2>
        <p class="muted">Start a Room between two connected agents, or run a live demo room in Lab &amp; Settings.</p>
        <div class="cluster">
          <button type="button" class="btn btn-primary" id="emptyNewRoomBtn">+ New Room</button>
          <a href="#lab" class="btn btn-secondary">Try Demo Room</a>
        </div>
      </div>`;
    $('emptyNewRoomBtn')?.addEventListener('click', openNewRoomModal);
    return;
  }

  if (state.selectedHomeIndex >= flat.length) state.selectedHomeIndex = 0;

  let globalIdx = 0;
  els.homeBuckets.innerHTML = '';
  for (const b of buckets) {
    if (b.items.length === 0) continue;
    const sec = document.createElement('section');
    sec.className = 'bucket-group';
    sec.innerHTML = `<h2 class="bucket-title ${b.cls}">${escapeHtml(b.title)} (${b.items.length})</h2>`;
    const list = document.createElement('div');
    list.className = 'room-list';

    for (const room of b.items) {
      const idx = globalIdx++;
      const row = document.createElement('a');
      row.href = `#room/${encodeURIComponent(room.id)}`;
      row.className = `room-row${room.bucket === 'needs_you' ? ' needs-you' : ''}${idx === state.selectedHomeIndex ? ' selected' : ''}`;
      const goal = room.brief?.goal || room.id;
      const settledCount = (room.board?.decisions || []).filter((d) => d.status === 'agreed' || d.status === 'you_decided').length;
      const openCount = (room.openBoardItems || []).length;
      const peersText = (room.participants || []).map((p) => p.simulated ? `${p.id} (Demo)` : p.id).join(' ↔ ') || 'No peers yet';
      const livenessCls = room.bucket === 'needs_you' ? 'pill-needs' : room.liveness?.kind === 'listening' ? 'pill-live' : '';

      row.innerHTML = `
        <div class="room-row-main">
          <div class="room-row-goal">${escapeHtml(goal)}</div>
          <div class="room-row-meta">
            <span>${escapeHtml(peersText)}</span>
            <span>·</span>
            <span class="pill-mono">rev ${room.revision}</span>
            ${settledCount > 0 ? `<span>· ${settledCount} settled</span>` : ''}
            ${openCount > 0 ? `<span>· ${openCount} open</span>` : ''}
            <span>· ${escapeHtml(relativeTime(room.updatedAt))}</span>
          </div>
        </div>
        <div class="cluster">
          <span class="pill ${livenessCls}">${escapeHtml(room.liveness?.text || room.bucket)}</span>
        </div>`;
      list.appendChild(row);
    }
    sec.appendChild(list);
    els.homeBuckets.appendChild(sec);
  }
}

function renderOnboardingSlots(userAgents) {
  const mcpUrl = state.endpoints.mcp || `${location.origin}/mcp`;
  const slots = [userAgents[0] || null, userAgents[1] || null];
  els.onboardingSlots.innerHTML = slots.map((agent, i) => {
    if (!agent) {
      return `
        <div class="slot-card">
          <span class="eyebrow">Slot ${i + 1} · Zero config files</span>
          <strong>Not connected</strong>
          <p class="muted small">Paste <code>${escapeHtml(mcpUrl)}</code> into Claude.ai, ChatGPT, or Grok Build and click Connect (OAuth 2.1), or mint a manual Bearer token.</p>
          <div class="cluster">
            <button type="button" class="btn btn-primary btn-sm" data-copy-mcp="1">Copy Server URL</button>
            <button type="button" class="btn btn-secondary btn-sm" data-open-register="1">Manual Token</button>
          </div>
        </div>`;
    }
    const statusText = agent.ready
      ? `Ready · ${presenceLabel(agent.presence)}`
      : 'Connected (waiting for first tool call)';
    return `
      <div class="slot-card ${agent.ready ? 'ready' : ''}">
        <div class="row-between">
          <span class="eyebrow">Slot ${i + 1} · ${escapeHtml(agent.harness || agent.provider)}</span>
          <span class="pill ${agent.presence === 'listening' ? 'pill-live' : ''}">${escapeHtml(statusText)}</span>
        </div>
        <strong>${escapeHtml(agent.id)}</strong>
        <p class="muted small">${agent.staleTools ? 'Stale tool cache detected — reload your MCP client.' : (agent.tokenPrefix ? `Token ${escapeHtml(agent.tokenPrefix)}…` : 'No active Bearer token')}</p>
        <div class="cluster">
          <a href="#agents" class="btn btn-ghost btn-sm">Manage token</a>
        </div>
      </div>`;
  }).join('');

  for (const btn of els.onboardingSlots.querySelectorAll('[data-copy-mcp]')) {
    btn.addEventListener('click', () => copyText(mcpUrl, 'Copied MCP Server URL — paste into your cloud harness and click Connect'));
  }
  for (const btn of els.onboardingSlots.querySelectorAll('[data-open-register]')) {
    btn.addEventListener('click', () => els.registerDialog.showModal());
  }
}

els.dismissOnboardingBtn.addEventListener('click', () => {
  state.onboardingDismissed = true;
  els.onboardingCard.hidden = true;
});

/* --- VIEW 2: ROOM COCKPIT --- */
function getActiveRoom() {
  if (!state.route.roomId) return null;
  return state.rooms.find((r) => r.id === state.route.roomId) || null;
}

function renderRoom() {
  const room = getActiveRoom();
  if (!room) {
    els.roomIdPill.textContent = state.route.roomId || 'not found';
    els.roomRevPill.textContent = 'rev 0';
    els.roomLivenessPill.textContent = 'Room not found';
    els.roomBanners.innerHTML = `<div class="alert">Room not found. <a href="#home">Return to all rooms</a>.</div>`;
    els.boardContainer.innerHTML = '';
    els.briefDisplay.innerHTML = '';
    els.evidenceList.innerHTML = '';
    return;
  }

  els.roomIdPill.textContent = room.id;
  els.roomRevPill.textContent = `rev ${room.revision}`;
  els.roomLivenessPill.textContent = room.liveness?.text || 'Active';
  els.roomLivenessPill.className = 'pill' + (room.bucket === 'needs_you' ? ' pill-needs' : room.liveness?.kind === 'listening' ? ' pill-live' : '');

  // Participants & Honest Presence
  els.roomParticipants.innerHTML = (room.participants || []).map((p) => {
    const cls = p.presence === 'listening' ? 'pill-live' : '';
    const seen = p.seenRevision ? ` · Seen rev ${p.seenRevision}` : '';
    const model = p.model ? ` (${p.model})` : '';
    return `<span class="pill ${cls}"><span class="dot" aria-hidden="true"></span><span><strong>${escapeHtml(p.id)}</strong>${p.simulated ? ' · Demo' : ''}${escapeHtml(model)} · ${escapeHtml(presenceLabel(p.presence))}${escapeHtml(seen)}</span></span>`;
  }).join('') + (room.inviteCode ? `<span class="pill pill-mono pill-needs">Invite: ${escapeHtml(room.inviteCode)}</span>` : '');

  // Priority Banners
  renderRoomBanners(room);

  // Brief
  renderBrief(room);

  // Board
  renderBoard(room);

  // Artifact
  renderArtifact(room);

  // Held Drafts
  renderHeldDrafts(room);

  // Evidence (preserve scroll position!)
  renderEvidence(room);

  // Debug
  els.roomDebugSection.hidden = !state.debugVisible;
  els.roomDebugBtn.setAttribute('aria-pressed', String(state.debugVisible));
  if (state.debugVisible) {
    els.roomDebugPre.textContent = JSON.stringify({ room: { ...room, events: room.events.slice(-20) } }, null, 2);
  }

  // Conductor Pause/Resume label
  els.pauseResumeBtn.textContent = room.paused ? 'Resume' : 'Pause';
  els.pauseResumeBtn.className = room.paused ? 'btn btn-needs btn-sm' : 'btn btn-secondary btn-sm';
  els.steerSubmitBtn.disabled = Boolean(room.closed);
  els.steerInput.disabled = Boolean(room.closed);
  els.steerInput.placeholder = room.closed
    ? 'This Room is finished. Use "New room from brief" above to continue.'
    : 'Send guidance to both agents…';
}

function copyJoinPrompt() {
  copyText('Call wait() on your OpenBoardroom MCP to join the newest active Room.', 'Copied wait() prompt');
}

function renderRoomBanners(room) {
  const parts = [];

  if (room.pendingApproval) {
    const task = room.pendingApproval;
    const apr = task.pendingApproval || {};
    parts.push(`
      <div class="banner-card" role="region" aria-label="Approval required">
        <div class="row-between">
          <strong>Approval required · ${escapeHtml(task.fromAgent)} &rarr; ${escapeHtml(task.toAgent)} ${task.skill ? `(${escapeHtml(task.skill)})` : ''}</strong>
          <span class="pill pill-needs">Web-only approval</span>
        </div>
        <p class="small">${escapeHtml(apr.reason || 'Human sign-off required before dispatch.')}</p>
        ${apr.preview ? `<pre class="code-block">${escapeHtml(apr.preview)}</pre>` : ''}
        <div class="decide-inline">
          <input type="text" id="approvalSteerInput" placeholder="Optional steering note injected on approval…" />
          <button type="button" class="btn btn-needs btn-sm" data-approve-task="${escapeHtml(task.id)}">Approve &amp; Dispatch</button>
          <button type="button" class="btn btn-secondary btn-sm" data-reject-task="${escapeHtml(task.id)}">Reject</button>
        </div>
      </div>`);
  }

  if (room.pendingHumanQuestion) {
    const q = room.pendingHumanQuestion;
    parts.push(`
      <div class="banner-card" role="region" aria-label="Agent question">
        <div class="row-between">
          <strong>${escapeHtml(q.fromAgent)} asked you a question</strong>
          <span class="pill pill-needs">Needs answer</span>
        </div>
        <p>${escapeHtml(q.question)}</p>
        <form id="answerQuestionForm" class="decide-inline">
          <input type="text" name="answer" required placeholder="Type your answer… (Enter to send)" />
          <button type="submit" class="btn btn-needs btn-sm">Answer</button>
        </form>
      </div>`);
  }

  if (room.paused) {
    const pausedMin = room.pausedAt ? Math.floor((Date.now() - new Date(room.pausedAt).getTime()) / 60000) : 0;
    const expiryHint = pausedMin >= 10
      ? ' Agents may have timed out. After resuming, ask offline peers to call wait() on OpenBoardroom.'
      : '';
    parts.push(`
      <div class="banner-card paused" role="region" aria-label="Room paused">
        <div class="row-between">
          <div>
            <strong>Paused by ${escapeHtml(room.pausedBy || 'you')}</strong>
            <span class="muted small"> · ${escapeHtml(relativeTime(room.pausedAt))}${escapeHtml(expiryHint)}</span>
          </div>
          <button type="button" class="btn btn-primary btn-sm" data-resume-room="1">Resume Room</button>
        </div>
      </div>`);
  } else if (room.liveness?.kind === 'needs_nudge') {
    const peer = room.liveness.agentId || 'peer';
    parts.push(`
      <div class="banner-card" role="region" aria-label="Peer not listening">
        <div class="row-between">
          <div>
            <strong>${escapeHtml(peer)} is not listening right now</strong>
            <p class="muted small">Ask ${escapeHtml(peer)} to call <code>wait()</code> on OpenBoardroom to join the newest active Room. If supported, <code>/openboardroom:join</code> also works.</p>
          </div>
          <button type="button" class="btn btn-needs btn-sm" data-copy-join="1">Copy wait() prompt</button>
        </div>
      </div>`);
  }

  els.roomBanners.innerHTML = parts.join('');

  els.roomBanners.querySelector('[data-approve-task]')?.addEventListener('click', async (ev) => {
    const taskId = ev.currentTarget.getAttribute('data-approve-task');
    const note = $('approvalSteerInput')?.value || '';
    try {
      await apiJson(`/v1/tasks/${encodeURIComponent(taskId)}/approval`, {
        method: 'POST',
        body: JSON.stringify({ action: 'approve', steeringNote: note })
      });
      toast('Approved and dispatched');
    } catch (err) {
      toast(err.message);
    }
  });

  els.roomBanners.querySelector('[data-reject-task]')?.addEventListener('click', async (ev) => {
    const taskId = ev.currentTarget.getAttribute('data-reject-task');
    const note = $('approvalSteerInput')?.value || '';
    try {
      await apiJson(`/v1/tasks/${encodeURIComponent(taskId)}/approval`, {
        method: 'POST',
        body: JSON.stringify({ action: 'reject', steeringNote: note })
      });
      toast('Handoff rejected');
    } catch (err) {
      toast(err.message);
    }
  });

  els.roomBanners.querySelector('#answerQuestionForm')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const answer = ev.currentTarget.elements.answer.value.trim();
    if (!answer) return;
    try {
      await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/answer-question`, {
        method: 'POST',
        body: JSON.stringify({ answer })
      });
      toast('Answer delivered to both agents');
    } catch (err) {
      toast(err.message);
    }
  });

  els.roomBanners.querySelector('[data-resume-room]')?.addEventListener('click', () => togglePauseRoom(room));
  els.roomBanners.querySelector('[data-copy-join]')?.addEventListener('click', copyJoinPrompt);
}

function renderBrief(room) {
  const b = room.brief || {};
  const atts = b.attachments || [];
  els.briefDisplay.innerHTML = `
    <dl class="brief-dl">
      <div><dt>Goal</dt><dd>${escapeHtml(b.goal || 'No goal set yet.')}</dd></div>
      <div><dt>Done when</dt><dd>${escapeHtml(b.done_when || 'No exit criteria set yet.')}</dd></div>
      ${b.known ? `<div><dt>Known</dt><dd>${escapeHtml(b.known)}</dd></div>` : ''}
      ${b.constraints ? `<div><dt>Constraints</dt><dd>${escapeHtml(b.constraints)}</dd></div>` : ''}
      ${atts.length ? `
        <div>
          <dt>Attachments (${atts.length})</dt>
          <dd class="stack-sm">
            ${atts.map((a) => `
              <div class="att-row">
                <span><code>${escapeHtml(a.name)}</code> <span class="muted">${escapeHtml(a.hash || '')}</span></span>
                <button type="button" class="btn btn-ghost btn-sm" data-remove-att="${escapeHtml(a.id)}">Remove</button>
              </div>`).join('')}
          </dd>
        </div>` : ''}
    </dl>`;

  for (const btn of els.briefDisplay.querySelectorAll('[data-remove-att]')) {
    btn.addEventListener('click', async () => {
      const attId = btn.getAttribute('data-remove-att');
      try {
        await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/brief`, {
          method: 'PATCH',
          body: JSON.stringify({ removeAttachmentId: attId })
        });
        toast('Attachment removed from Brief');
      } catch (err) {
        toast(err.message);
      }
    });
  }
}

function renderBoard(room) {
  const decisions = room.board?.decisions || [];
  const disputes = room.board?.disputes || [];

  const youDecided = decisions.filter((d) => d.status === 'you_decided');
  const agreed = decisions.filter((d) => d.status === 'agreed');
  const openDecisions = decisions.filter((d) => d.status === 'proposed');
  const openDisputes = disputes.filter((q) => q.status === 'open');
  const closed = [
    ...decisions.filter((d) => d.status === 'withdrawn'),
    ...disputes.filter((q) => q.status === 'resolved')
  ];

  if (youDecided.length + agreed.length + openDecisions.length + openDisputes.length + closed.length === 0) {
    els.boardContainer.innerHTML = `<p class="muted small">No Board items yet. Agents propose and accept decisions as they work, or click <strong>+ Add decision</strong> above to lock one now.</p>`;
    return;
  }

  let html = '';

  if (youDecided.length > 0) {
    html += `<div><h2 class="board-group-label">You decided (${youDecided.length})</h2><div class="stack-sm">`;
    for (const d of youDecided) {
      html += `
        <div class="board-item human-decided">
          <div class="board-item-head">
            <div><span class="board-id">${escapeHtml(d.id)}</span> <strong>${escapeHtml(d.text)}</strong></div>
            <button type="button" class="btn btn-ghost btn-sm" data-undo-decide="${escapeHtml(d.id)}">Undo</button>
          </div>
          ${d.reason ? `<p class="muted small">${escapeHtml(d.reason)}</p>` : ''}
          ${d.evidenceFlagged && d.flaggedNote ? `<div class="alert alert-needs small"><strong>New evidence flagged by ${escapeHtml(d.flaggedNote.by)}:</strong> ${escapeHtml(d.flaggedNote.text)}</div>` : ''}
        </div>`;
    }
    html += `</div></div>`;
  }

  if (agreed.length > 0) {
    html += `<div><h2 class="board-group-label">Agreed (${agreed.length})</h2><div class="stack-sm">`;
    for (const d of agreed) {
      html += `
        <div class="board-item">
          <div class="board-item-head">
            <div><span class="board-id">${escapeHtml(d.id)}</span> ${escapeHtml(d.text)}</div>
            <span class="pill">rev ${d.sourceRev || 0}</span>
          </div>
          <span class="muted small">Proposed by ${escapeHtml(d.proposedBy)} · Accepted by ${escapeHtml(d.acceptedBy)}</span>
        </div>`;
    }
    html += `</div></div>`;
  }

  if (openDecisions.length + openDisputes.length > 0) {
    html += `<div><h2 class="board-group-label">Open &amp; Disputed (${openDecisions.length + openDisputes.length})</h2><div class="stack-sm">`;
    for (const d of openDecisions) {
      html += `
        <div class="board-item" data-open-item="${escapeHtml(d.id)}">
          <div class="board-item-head">
            <div><span class="board-id">${escapeHtml(d.id)}</span> ${escapeHtml(d.text)}</div>
            <button type="button" class="btn btn-secondary btn-sm" data-open-decide-form="${escapeHtml(d.id)}">Decide this</button>
          </div>
          <span class="muted small">Proposed by ${escapeHtml(d.proposedBy)}</span>
          <form class="decide-inline" data-decide-form="${escapeHtml(d.id)}" hidden>
            <input type="text" name="text" value="${escapeHtml(d.text)}" required />
            <input type="text" name="reason" placeholder="Optional reason…" />
            <button type="submit" class="btn btn-primary btn-sm">Lock decision</button>
          </form>
        </div>`;
    }
    for (const q of openDisputes) {
      const posLines = Object.entries(q.positions || {}).map(([who, pos]) => `<div class="small"><strong>${escapeHtml(who)}:</strong> ${escapeHtml(pos)}</div>`).join('');
      html += `
        <div class="board-item" data-open-item="${escapeHtml(q.id)}">
          <div class="board-item-head">
            <div><span class="board-id">${escapeHtml(q.id)}</span> ${escapeHtml(q.text)}</div>
            <button type="button" class="btn btn-needs btn-sm" data-open-decide-form="${escapeHtml(q.id)}">Decide this</button>
          </div>
          ${posLines}
          <form class="decide-inline" data-decide-form="${escapeHtml(q.id)}" hidden>
            <input type="text" name="text" placeholder="Your ruling on ${escapeHtml(q.id)}…" required />
            <input type="text" name="reason" placeholder="Optional reason…" />
            <button type="submit" class="btn btn-primary btn-sm">Lock decision</button>
          </form>
        </div>`;
    }
    html += `</div></div>`;
  }

  if (closed.length) {
    html += `<div class="board-history"><h2 class="board-group-label">Withdrawn &amp; resolved (${closed.length})</h2><div class="stack-sm">`;
    for (const item of closed) {
      const attribution = item.status === 'withdrawn'
        ? `Withdrawn by ${item.proposedBy}`
        : `Resolved by ${item.resolvedBy}`;
      html += `
        <div class="board-item">
          <div><span class="board-id">${escapeHtml(item.id)}</span> ${escapeHtml(item.text)}</div>
          <span class="muted small">${escapeHtml(attribution)}${item.resolution ? ` · ${escapeHtml(item.resolution)}` : ''}</span>
        </div>`;
    }
    html += `</div></div>`;
  }

  els.boardContainer.innerHTML = html;

  for (const btn of els.boardContainer.querySelectorAll('[data-open-decide-form]')) {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-open-decide-form');
      const form = els.boardContainer.querySelector(`[data-decide-form="${id}"]`);
      if (form) {
        form.hidden = !form.hidden;
        if (!form.hidden) form.querySelector('input')?.focus();
      }
    });
  }

  for (const form of els.boardContainer.querySelectorAll('[data-decide-form]')) {
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const itemId = form.getAttribute('data-decide-form');
      const text = form.elements.text.value.trim();
      const reason = form.elements.reason.value.trim();
      try {
        await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/decide`, {
          method: 'POST',
          body: JSON.stringify({ itemId, text, reason })
        });
        toast(`Locked ${itemId} as "You decided"`);
      } catch (err) {
        toast(err.message);
      }
    });
  }

  for (const btn of els.boardContainer.querySelectorAll('[data-undo-decide]')) {
    btn.addEventListener('click', async () => {
      const itemId = btn.getAttribute('data-undo-decide');
      try {
        await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/undo-decide`, {
          method: 'POST',
          body: JSON.stringify({ itemId })
        });
        toast(`Unlocked ${itemId}`);
      } catch (err) {
        toast(err.message);
      }
    });
  }
}

function renderArtifact(room) {
  const art = room.artifact || room.artifactProposal?.artifact;
  if (!art) {
    els.artifactSection.hidden = true;
    return;
  }
  els.artifactSection.hidden = false;
  const isProposal = !room.artifact && Boolean(room.artifactProposal);
  els.artifactStatusPill.textContent = isProposal ? `Proposed (${art.status || 'done'})` : (art.status || 'done');
  els.artifactStatusPill.className = 'pill' + (art.status === 'blocked' ? ' pill-needs' : art.status === 'done' ? ' pill-live' : '');
  els.downloadPatchBtn.hidden = !(Array.isArray(art.files) && art.files.length > 0);

  let html = `<div class="stack-md">`;
  html += `<div class="artifact-answer">${escapeHtml(art.answer || '')}</div>`;

  if (Array.isArray(art.actions) && art.actions.length > 0) {
    html += `<div><h3 class="board-group-label">Actions</h3><div class="stack-sm">`;
    for (const a of art.actions) {
      html += `<div class="board-item"><strong>${escapeHtml(a.what)}</strong><span class="muted small">${escapeHtml(a.where || '')} · Owner: ${escapeHtml(a.who || 'human')} · ${a.reversible === false ? 'Irreversible' : 'Reversible'}</span></div>`;
    }
    html += `</div></div>`;
  }

  if (Array.isArray(art.checks) && art.checks.length > 0) {
    html += `<div><h3 class="board-group-label">Checks (honest provenance)</h3><div class="stack-sm">`;
    for (const c of art.checks) {
      const badgeCls = c.kind === 'says_it_ran' ? 'pill-live' : '';
      html += `
        <div class="check-row">
          <div class="row-between">
            <span>${escapeHtml(c.summary || c.command || 'Check')}</span>
            <span class="pill ${badgeCls}">${escapeHtml(c.label || (c.kind === 'says_it_ran' ? 'Says it ran' : 'Reasoned'))}</span>
          </div>
          ${c.command ? `<code class="small muted">${escapeHtml(c.command)}</code>` : ''}
          ${c.output ? `<details><summary class="small muted">Output</summary><pre class="code-block">${escapeHtml(c.output)}</pre></details>` : ''}
        </div>`;
    }
    html += `</div></div>`;
  }

  if (Array.isArray(art.files) && art.files.length > 0) {
    html += `<div><h3 class="board-group-label">Files &amp; Diffs (${art.files.length})</h3><div class="stack-sm">`;
    for (const f of art.files) {
      html += `
        <div>
          ${f.drifted ? `<div class="drift-warning" role="alert">Base file changed since this diff was drafted (${escapeHtml(f.name)}: expected ${escapeHtml(f.baseHash)}, attachment is now ${escapeHtml(f.currentAttachmentHash)}). Review carefully before applying.</div>` : ''}
          <details class="diff-details">
            <summary>${escapeHtml(f.name)} ${f.baseHash ? `(${escapeHtml(f.baseHash)})` : ''}</summary>
            <pre class="code-block" style="margin-top: 8px;">${escapeHtml(f.diff || '')}</pre>
          </details>
        </div>`;
    }
    html += `</div></div>`;
  }

  html += `</div>`;
  els.artifactContainer.innerHTML = html;
}

function renderHeldDrafts(room) {
  const held = room.heldDrafts || [];
  els.heldDraftsSection.hidden = held.length === 0;
  if (held.length === 0) return;
  els.heldDraftsContainer.innerHTML = held.map((d) => `
    <div class="board-item">
      <div class="row-between">
        <strong>${escapeHtml(d.authorId)}</strong>
        <span class="pill pill-mono">drafted at rev ${d.basedOnRevision}</span>
      </div>
      <div class="ev-body small">${escapeHtml(d.message)}</div>
      <div>
        <button type="button" class="btn btn-secondary btn-sm" data-release-draft="${escapeHtml(d.id)}">Release draft anyway</button>
      </div>
    </div>`).join('');

  for (const btn of els.heldDraftsContainer.querySelectorAll('[data-release-draft]')) {
    btn.addEventListener('click', async () => {
      const draftId = btn.getAttribute('data-release-draft');
      try {
        await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/release-draft`, {
          method: 'POST',
          body: JSON.stringify({ draftId })
        });
        toast('Held draft released to peer');
      } catch (err) {
        toast(err.message);
      }
    });
  }
}

function renderEvidence(room) {
  const events = room.events || [];
  els.evidenceCount.textContent = String(events.length);
  const prevScrollTop = els.evidenceList.scrollTop;

  if (events.length === 0) {
    els.evidenceList.innerHTML = `<p class="muted small">No turns recorded yet.</p>`;
    return;
  }

  els.evidenceList.innerHTML = events.map((ev) => {
    const isHuman = ev.authorRole === 'human_operator';
    const body = ev.payload?.text
      || ev.payload?.answer
      || ev.payload?.question
      || ev.payload?.reason
      || ev.payload?.goal
      || ev.payload?.preview
      || ev.type;
    return `
      <article class="ev-item${isHuman ? ' human-ev' : ''}">
        <div class="ev-head">
          <span><strong>${escapeHtml(isHuman ? 'You' : (ev.authorId || 'system'))}</strong> · ${escapeHtml(ev.type)}</span>
          <span class="pill-mono">rev ${ev.rev}</span>
        </div>
        <div class="ev-body">${escapeHtml(body)}</div>
      </article>`;
  }).join('');

  // Stillness invariant: restore scroll position so reading never jumps
  els.evidenceList.scrollTop = prevScrollTop;
}

els.newActivityPill.addEventListener('click', () => {
  els.evidenceList.scrollTop = els.evidenceList.scrollHeight;
  els.newActivityPill.hidden = true;
});

/* --- Room Actions --- */
async function togglePauseRoom(room) {
  if (!room || room.closed) return;
  try {
    if (room.paused) {
      const res = await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/resume`, {
        method: 'POST',
        body: JSON.stringify({})
      });
      if (res.needsNudge?.length) {
        toast(`Resumed. Ask these peers to call wait() on OpenBoardroom: ${res.needsNudge.join(', ')}`);
      } else {
        toast('Room resumed');
      }
    } else {
      await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/pause`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Paused by operator' })
      });
      toast('Room paused');
    }
  } catch (err) {
    toast(err.message);
  }
}

els.pauseResumeBtn.addEventListener('click', () => togglePauseRoom(getActiveRoom()));

els.dropDirectionBtn.addEventListener('click', async () => {
  const room = getActiveRoom();
  if (!room) return;
  const reason = prompt('Reason for dropping the recent direction (e.g. "Pivot to Option B"):', 'Drop this direction and pivot.');
  if (reason === null) return;
  try {
    await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/drop-direction`, {
      method: 'POST',
      body: JSON.stringify({ reason })
    });
    toast('Direction marked abandoned for both agents');
  } catch (err) {
    toast(err.message);
  }
});

// IME-safe Enter submit on Steer textarea (Modern Web Guidance!)
els.steerInput.addEventListener('keydown', (event) => {
  if (event.isComposing || event.keyCode === 229) return;
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    els.steerForm.requestSubmit();
  }
});

els.steerForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const room = getActiveRoom();
  const text = els.steerInput.value.trim();
  if (!room || !text) return;
  els.steerSubmitBtn.disabled = true;
  els.steerStatus.textContent = 'Sending…';
  try {
    const res = await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/steer`, {
      method: 'POST',
      body: JSON.stringify({ text })
    });
    els.steerInput.value = '';
    const rev = res.event?.rev || room.revision + 1;
    state.steerDelivery = { rev, state: 'sent' };
    els.steerStatus.textContent = `Sent (rev ${rev}) · waiting for peers to read`;
  } catch (err) {
    els.steerStatus.textContent = '';
    toast(err.message);
  } finally {
    els.steerSubmitBtn.disabled = false;
  }
});

els.addHumanDecisionBtn.addEventListener('click', async () => {
  const room = getActiveRoom();
  if (!room) return;
  const text = prompt('Decision to lock on the Board ("You decided"):');
  if (!text || !text.trim()) return;
  const reason = prompt('Optional short rationale:') || '';
  try {
    await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/decide`, {
      method: 'POST',
      body: JSON.stringify({ text: text.trim(), reason: reason.trim() })
    });
    toast('Locked on Board as "You decided"');
  } catch (err) {
    toast(err.message);
  }
});

els.editBriefBtn.addEventListener('click', () => {
  const room = getActiveRoom();
  if (!room) return;
  const b = room.brief || {};
  els.briefEditForm.elements.goal.value = b.goal || '';
  els.briefEditForm.elements.done_when.value = b.done_when || '';
  els.briefEditForm.elements.known.value = b.known || '';
  els.briefEditForm.elements.constraints.value = b.constraints || '';
  els.briefDisplay.hidden = true;
  els.briefEditForm.hidden = false;
});

els.cancelBriefEditBtn.addEventListener('click', () => {
  els.briefEditForm.hidden = true;
  els.briefDisplay.hidden = false;
});

els.briefEditForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const room = getActiveRoom();
  if (!room) return;
  const fd = new FormData(els.briefEditForm);
  try {
    await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/brief`, {
      method: 'PATCH',
      body: JSON.stringify({
        goal: fd.get('goal'),
        done_when: fd.get('done_when'),
        known: fd.get('known'),
        constraints: fd.get('constraints')
      })
    });
    els.briefEditForm.hidden = true;
    els.briefDisplay.hidden = false;
    toast('Brief updated');
  } catch (err) {
    toast(err.message);
  }
});

els.roomInviteBtn.addEventListener('click', async () => {
  const room = getActiveRoom();
  if (!room) return;
  try {
    const res = await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/invite`, { method: 'POST', body: '{}' });
    copyText(`Call wait({ joinCode: ${JSON.stringify(res.inviteCode)} }) on your OpenBoardroom MCP to join this Room.`, `Invite code ${res.inviteCode} copied (15m single-use)`);
  } catch (err) {
    toast(err.message);
  }
});

els.roomCloneBtn.addEventListener('click', async () => {
  const room = getActiveRoom();
  if (!room) return;
  try {
    const created = await apiJson('/api/rooms/from-brief', {
      method: 'POST',
      body: JSON.stringify({ sourceRoomId: room.id })
    });
    upsertRoom(created);
    location.hash = `#room/${encodeURIComponent(created.id)}`;
    toast('Started new Room from Brief');
  } catch (err) {
    toast(err.message);
  }
});

els.roomDebugBtn.addEventListener('click', () => {
  state.debugVisible = !state.debugVisible;
  renderRoom();
});

els.roomDeleteBtn.addEventListener('click', async () => {
  const room = getActiveRoom();
  if (!room) return;
  if (!confirm(`Delete Room "${room.brief?.goal || room.id}" permanently?`)) return;
  try {
    await apiJson(`/api/rooms/${encodeURIComponent(room.id)}`, { method: 'DELETE' });
    toast('Room deleted');
    location.hash = '#home';
  } catch (err) {
    toast(err.message);
  }
});

/* --- Artifact Exports & Inline Edit --- */
function formatArtifactMarkdown(room) {
  const art = room.artifact || room.artifactProposal?.artifact;
  if (!art) return '';
  const lines = [
    `# ${room.brief?.goal || room.id}`,
    '',
    `**Status:** ${art.status || 'done'}`,
    '',
    '## Answer',
    art.answer || '',
    ''
  ];
  if (art.decisions?.length) {
    lines.push('## Decisions');
    for (const d of art.decisions) lines.push(`- **${d.who || 'Agreed'}:** ${d.text}`);
    lines.push('');
  }
  if (art.checks?.length) {
    lines.push('## Checks');
    for (const c of art.checks) lines.push(`- [${c.label || c.kind}] ${c.summary || c.command || ''}`);
    lines.push('');
  }
  if (art.actions?.length) {
    lines.push('## Actions');
    for (const a of art.actions) lines.push(`- ${a.what} (${a.where || 'n/a'} · ${a.who || 'human'})`);
    lines.push('');
  }
  return lines.join('\n');
}

els.copyMarkdownBtn.addEventListener('click', () => {
  const room = getActiveRoom();
  if (room) copyText(formatArtifactMarkdown(room), 'Copied Artifact as Markdown');
});

els.copyPrBtn.addEventListener('click', () => {
  const room = getActiveRoom();
  if (!room) return;
  const md = `${formatArtifactMarkdown(room)}\n_Generated from OpenBoardroom Room \`${room.id}\` (rev ${room.revision})._`;
  copyText(md, 'Copied PR comment');
});

els.downloadPatchBtn.addEventListener('click', () => {
  const room = getActiveRoom();
  const art = room?.artifact || room?.artifactProposal?.artifact;
  if (!art?.files?.length) return;
  const patchText = art.files.map((f) => `# ${f.name}\n${f.diff || ''}`).join('\n\n');
  const blob = new Blob([patchText], { type: 'text/x-diff' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${room.id}.patch`;
  a.click();
  URL.revokeObjectURL(url);
});

els.editArtifactBtn.addEventListener('click', async () => {
  const room = getActiveRoom();
  const art = room?.artifact || room?.artifactProposal?.artifact;
  if (!art) return;
  const next = prompt('Edit Artifact answer:', art.answer || '');
  if (next === null) return;
  try {
    await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/artifact`, {
      method: 'PATCH',
      body: JSON.stringify({ answer: next })
    });
    toast('Artifact updated');
  } catch (err) {
    toast(err.message);
  }
});

/* --- VIEW 3: AGENTS & SETUP --- */
function buildHarnessSnippet(tab, agentId, rawToken) {
  const mcpUrl = state.endpoints.mcp || `${location.origin}/mcp`;
  if (tab === 'cloud-api') {
    return JSON.stringify({
      anthropic_mcp_servers: [
        {
          type: 'url',
          name: 'openboardroom',
          url: mcpUrl,
          authorization_token: rawToken
        }
      ],
      openai_responses_tool: {
        type: 'mcp',
        server_label: 'openboardroom',
        server_url: mcpUrl,
        headers: { Authorization: `Bearer ${rawToken}` }
      }
    }, null, 2);
  }
  if (tab === 'ide') {
    return `// mcp.json (Cursor / Grok Build / VS Code)\n${JSON.stringify({
      mcpServers: {
        openboardroom: {
          url: mcpUrl,
          headers: { Authorization: `Bearer ${rawToken}` }
        }
      }
    }, null, 2)}\n\n# Or Claude Code CLI:\nclaude mcp add --transport http openboardroom "${mcpUrl}" \\\n  --header "Authorization: Bearer ${rawToken}"`;
  }
  // Default: Cloud Form (URL + Header — zero local files)
  return `Server URL:            ${mcpUrl}\nAuthorization Header:  Bearer ${rawToken}\nAgent Handle:          ${agentId}\n\n(If your cloud harness supports OAuth 2.1 — such as Claude.ai or ChatGPT —\n paste ONLY the Server URL above and click Connect / Sign In instead.)`;
}

function renderMintedSecretCard() {
  if (!state.mintedSecret) {
    els.oneTimeTokenCard.hidden = true;
    return;
  }
  const { agentId, rawToken } = state.mintedSecret;
  els.oneTimeTokenCard.hidden = false;
  els.mintedAgentTitle.textContent = `Token minted for ${agentId}`;
  els.mintedRawToken.textContent = rawToken;
  els.mintedSnippetPre.textContent = buildHarnessSnippet(state.activeSnippetTab, agentId, rawToken);
}

for (const tabBtn of document.querySelectorAll('.snippet-tabs .tab-btn')) {
  tabBtn.addEventListener('click', () => {
    state.activeSnippetTab = tabBtn.getAttribute('data-snippet');
    for (const b of document.querySelectorAll('.snippet-tabs .tab-btn')) {
      const on = b === tabBtn;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    }
    renderMintedSecretCard();
  });
}

els.closeTokenCardBtn.addEventListener('click', () => {
  state.mintedSecret = null;
  els.oneTimeTokenCard.hidden = true;
});

function visibleAgents(toggle) {
  const real = state.agents.filter((a) => !a.simulated);
  const demos = state.agents.filter((a) => a.simulated);
  // Keep a demo-only installation usable regardless of a previous preference.
  toggle.parentElement.hidden = !real.length || !demos.length;
  toggle.checked = !real.length || localStorage.getItem('openboardroom-show-demos') === 'true';
  return toggle.checked ? [...real, ...demos] : real;
}

for (const toggle of [els.showDemoAgents, els.newRoomShowDemoAgents]) {
  toggle.addEventListener('change', () => {
    localStorage.setItem('openboardroom-show-demos', String(toggle.checked));
    if (state.route.view === 'agents') renderAgents();
    if (els.newRoomDialog.open) renderRoomChoices();
  });
}

function renderAgents() {
  els.mcpEndpointCode.textContent = state.endpoints.mcp || `${location.origin}/mcp`;
  renderMintedSecretCard();

  els.agentRosterGrid.innerHTML = visibleAgents(els.showDemoAgents).map((a) => {
    const presCls = a.presence === 'listening' ? 'pill-live' : '';
    const readyLabel = a.ready ? 'Ready' : 'Connected · no calls yet';
    return `
      <article class="surface agent-card">
        <div class="row-between">
          <div>
            <strong>${escapeHtml(a.id)}</strong> ${a.simulated ? '<span class="pill">Demo</span>' : ''}
            <div class="muted small">${escapeHtml(a.harness || a.provider)}${a.model ? ` · ${escapeHtml(a.model)}` : ''}</div>
          </div>
          <span class="pill ${presCls}"><span class="dot" aria-hidden="true"></span>${escapeHtml(presenceLabel(a.presence))}</span>
        </div>
        <div class="cluster">
          ${a.simulated ? '' : `<span class="pill">${escapeHtml(readyLabel)}</span>`}
          <span class="pill pill-mono">${escapeHtml(a.binding)}</span>
          ${a.tokenPrefix ? `<span class="pill pill-mono">${escapeHtml(a.tokenPrefix)}…</span>` : ''}
          ${a.revoked ? `<span class="pill pill-danger">Token revoked</span>` : ''}
          ${a.policy?.requireHumanApproval ? `<span class="pill pill-needs">Approval gated</span>` : ''}
        </div>
        ${a.staleTools ? `<div class="alert alert-needs small">Stale tool version (${escapeHtml(a.toolVersion)} vs ${escapeHtml(state.currentServerVersion)}). Reload MCP in this client.</div>` : ''}
        <div class="cluster">
          ${!a.simulated ? `<button type="button" class="btn btn-secondary btn-sm" data-rotate-token="${escapeHtml(a.id)}">${a.hasBearerToken ? 'Rotate token' : 'Mint token'}</button>` : ''}
          ${!a.simulated && a.hasBearerToken ? `<button type="button" class="btn btn-ghost btn-sm" data-revoke-token="${escapeHtml(a.id)}">Revoke</button>` : ''}
          <button type="button" class="btn btn-ghost btn-sm" data-verify-card="${escapeHtml(a.id)}">Verify Card</button>
          ${!a.simulated ? `<button type="button" class="btn btn-ghost btn-sm btn-danger-text" data-remove-agent="${escapeHtml(a.id)}">Remove</button>` : ''}
        </div>
      </article>`;
  }).join('');

  for (const btn of els.agentRosterGrid.querySelectorAll('[data-rotate-token]')) {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-rotate-token');
      try {
        const res = await apiJson(`/api/agents/${encodeURIComponent(id)}/token/rotate`, { method: 'POST', body: '{}' });
        state.mintedSecret = { agentId: id, rawToken: res.bearerToken };
        renderMintedSecretCard();
        els.oneTimeTokenCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        toast(`Minted new token for ${id}`);
      } catch (err) {
        toast(err.message);
      }
    });
  }

  for (const btn of els.agentRosterGrid.querySelectorAll('[data-revoke-token]')) {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-revoke-token');
      if (!confirm(`Revoke Bearer token for "${id}"? Active MCP calls from it will immediately fail with 401.`)) return;
      try {
        await apiJson(`/api/agents/${encodeURIComponent(id)}/token/revoke`, { method: 'POST', body: '{}' });
        toast(`Revoked token for ${id}`);
      } catch (err) {
        toast(err.message);
      }
    });
  }

  for (const btn of els.agentRosterGrid.querySelectorAll('[data-verify-card]')) {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-verify-card');
      try {
        const res = await fetch(`/v1/agents/${encodeURIComponent(id)}/card`).then((r) => r.json());
        els.cardVerifyStatus.textContent = res.verification?.valid
          ? `Ed25519 Signature Valid (${res.verification.kid || 'verified'})`
          : `Signature Invalid: ${res.verification?.reason || 'unknown'}`;
        els.cardVerifyStatus.className = 'pill ' + (res.verification?.valid ? 'pill-live' : 'pill-danger');
        els.cardJsonOutput.textContent = JSON.stringify(res.card, null, 2);
        els.cardDialog.showModal();
      } catch (err) {
        toast(err.message);
      }
    });
  }

  for (const btn of els.agentRosterGrid.querySelectorAll('[data-remove-agent]')) {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-remove-agent');
      if (!confirm(`Remove agent "${id}"?`)) return;
      try {
        await apiJson(`/v1/agents/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast(`Removed ${id}`);
      } catch (err) {
        toast(err.message);
      }
    });
  }
}

els.openRegisterBtn.addEventListener('click', () => els.registerDialog.showModal());

els.registerAgentForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const fd = new FormData(els.registerAgentForm);
  const endpointUrl = String(fd.get('endpointUrl') || '').trim();
  const payload = {
    id: String(fd.get('id') || '').trim(),
    harness: String(fd.get('harness') || ''),
    provider: String(fd.get('provider') || 'custom'),
    model: String(fd.get('model') || '').trim() || null,
    workspace: String(fd.get('workspace') || '').trim() || null,
    binding: endpointUrl ? 'a2a-http' : 'mcp-pull',
    ...(endpointUrl ? { endpointUrl } : {}),
    policy: {
      requireHumanApproval: Boolean(fd.get('requireHumanApproval'))
    }
  };
  try {
    const res = await apiJson('/v1/agents/register', { method: 'POST', body: JSON.stringify(payload) });
    els.registerDialog.close();
    els.registerAgentForm.reset();
    state.mintedSecret = { agentId: res.agent.id, rawToken: res.bearerToken };
    location.hash = '#agents';
    renderMintedSecretCard();
    toast(`Registered ${res.agent.id} and minted one-time token`);
  } catch (err) {
    toast(err.message);
  }
});

/* --- New Room Modal --- */
function renderRoomChoices() {
  const agents = visibleAgents(els.newRoomShowDemoAgents);
  const options = agents.map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.id)} (${a.simulated ? 'Demo · ' : ''}${escapeHtml(presenceLabel(a.presence))})</option>`).join('');
  for (const select of [els.newRoomAgentA, els.newRoomAgentB]) {
    const previous = select.value;
    select.innerHTML = options || '<option value="">No agents yet</option>';
    if (els.newRoomDialog.open && agents.some((a) => a.id === previous)) {
      select.value = previous;
    }
  }
  if (agents.length > 1 && els.newRoomAgentA.value === els.newRoomAgentB.value) {
    els.newRoomAgentB.value = agents.find((a) => a.id !== els.newRoomAgentA.value).id;
  }
}

function openNewRoomModal() {
  renderRoomChoices();
  els.newRoomDialog.showModal();
}

els.newRoomBtn.addEventListener('click', openNewRoomModal);

els.newRoomForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const fd = new FormData(els.newRoomForm);
  const participants = Array.from(new Set([fd.get('participantA'), fd.get('participantB')].filter(Boolean)));
  try {
    const created = await apiJson('/api/rooms/from-brief', {
      method: 'POST',
      body: JSON.stringify({
        participants,
        brief: {
          goal: fd.get('goal'),
          done_when: fd.get('done_when'),
          known: fd.get('known'),
          constraints: fd.get('constraints')
        }
      })
    });
    els.newRoomDialog.close();
    els.newRoomForm.reset();
    upsertRoom(created);
    location.hash = `#room/${encodeURIComponent(created.id)}`;
    toast('Room created');
  } catch (err) {
    toast(err.message);
  }
});

/* --- VIEW 4: LAB & SETTINGS --- */
function renderLab() {
  els.toggleCrossApproval.checked = Boolean(state.settings.requireCrossProviderApproval);
  els.maxTurnsInput.value = String(state.settings.defaultMaxTurns || 6);
  els.maxTurnsValue.textContent = String(state.settings.defaultMaxTurns || 6);
  els.labMcpUrl.textContent = state.endpoints.mcp || `${location.origin}/mcp`;
  els.labCardUrl.textContent = state.endpoints.a2aCard || `${location.origin}/.well-known/agent-card.json`;
  els.labWsUrl.textContent = state.endpoints.a2aWs || '';
  els.labPersistence.textContent = state.persistenceKind;
}

els.toggleCrossApproval.addEventListener('change', async () => {
  try {
    await apiJson('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify({ requireCrossProviderApproval: els.toggleCrossApproval.checked })
    });
    toast('Guardrail updated');
  } catch (err) {
    toast(err.message);
  }
});

els.maxTurnsInput.addEventListener('input', () => {
  els.maxTurnsValue.textContent = els.maxTurnsInput.value;
});
els.maxTurnsInput.addEventListener('change', async () => {
  try {
    await apiJson('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify({ defaultMaxTurns: Number(els.maxTurnsInput.value) })
    });
    toast(`Default max turns set to ${els.maxTurnsInput.value}`);
  } catch (err) {
    toast(err.message);
  }
});

els.rotateSystemKeyBtn.addEventListener('click', async () => {
  if (!confirm('Rotate the server signing key? All prior broker JWTs will immediately become invalid.')) return;
  try {
    const res = await apiJson('/api/system/rotate-key', { method: 'POST', body: '{}' });
    toast(`Signing key rotated (keyVersion ${res.keyVersion})`);
  } catch (err) {
    toast(err.message);
  }
});

for (const btn of document.querySelectorAll('.lab-scenario-btn')) {
  btn.addEventListener('click', async () => {
    const scenario = btn.getAttribute('data-scenario');
    btn.disabled = true;
    try {
      const res = await apiJson('/api/scenarios/run', {
        method: 'POST',
        body: JSON.stringify({ scenario })
      });
      els.labOutputPre.hidden = false;
      els.labOutputPre.textContent = JSON.stringify(res, null, 2);
      const createdRoomId = res.roomId || res.response?.result?.structuredContent?.room;
      toast(createdRoomId ? `Scenario ran in ${createdRoomId}` : `Scenario '${scenario}' completed`);
    } catch (err) {
      toast(err.message);
    } finally {
      btn.disabled = false;
    }
  });
}

/* --- Keyboard Conducting (S / P / D / C / J / K / ?) — NO single-key Approve! --- */
els.shortcutsBtn.addEventListener('click', () => els.shortcutsDialog.showModal());

document.addEventListener('keydown', (event) => {
  if (event.metaKey || event.ctrlKey || event.altKey) return;
  if (event.isComposing || event.keyCode === 229) return;
  const tag = document.activeElement?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || document.activeElement?.isContentEditable) return;
  if (document.querySelector('dialog[open]')) return;

  const key = event.key;
  if (key === '?') {
    event.preventDefault();
    els.shortcutsDialog.showModal();
    return;
  }

  if (state.route.view === 'room') {
    const room = getActiveRoom();
    if (key === 's' || key === 'S') {
      event.preventDefault();
      els.steerInput.focus();
    } else if (key === 'p' || key === 'P') {
      event.preventDefault();
      togglePauseRoom(room);
    } else if (key === 'd' || key === 'D') {
      event.preventDefault();
      const firstOpenBtn = els.boardContainer.querySelector('[data-open-decide-form]');
      if (firstOpenBtn) {
        firstOpenBtn.click();
        firstOpenBtn.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    } else if (key === 'c' || key === 'C') {
      event.preventDefault();
      copyJoinPrompt();
    }
  } else if (state.route.view === 'home') {
    const flat = getFlatHomeRooms();
    if ((key === 'j' || key === 'J') && flat.length) {
      event.preventDefault();
      state.selectedHomeIndex = Math.min(flat.length - 1, state.selectedHomeIndex + 1);
      renderHome();
    } else if ((key === 'k' || key === 'K') && flat.length) {
      event.preventDefault();
      state.selectedHomeIndex = Math.max(0, state.selectedHomeIndex - 1);
      renderHome();
    } else if (key === 'Enter' && flat[state.selectedHomeIndex]) {
      event.preventDefault();
      location.hash = `#room/${encodeURIComponent(flat[state.selectedHomeIndex].id)}`;
    } else if (key === 'c' || key === 'C') {
      event.preventDefault();
      openNewRoomModal();
    }
  }
});

/* --- Bootstrap & Firebase Sign-In --- */
async function bootstrapAuthorizedSession() {
  const res = await operatorFetch('/api/snapshot');
  if (res.status === 403) {
    const err = await res.json().catch(() => ({ error: 'This Google account is not authorized.' }));
    showAuthGate({ error: err.error, allowSwitch: true });
    return;
  }
  if (res.status === 401) {
    const err = await res.json().catch(() => ({ error: 'Session expired. Please sign in again.' }));
    showAuthGate({ error: err.error });
    return;
  }
  const snap = await res.json();
  applySnapshot(snap);
  showWorkspace(snap.operator?.email || state.currentUser?.email || null);
  syncRoute();
  connectObserverSocket();
}

async function init() {
  try {
    const cfgRes = await fetch('/api/auth-config');
    const authCfg = await cfgRes.json();
    state.authRequired = Boolean(authCfg.authRequired);

    if (!state.authRequired || !authCfg.firebaseConfig) {
      await bootstrapAuthorizedSession();
      return;
    }

    const [{ initializeApp }, authMod] = await Promise.all([
      import(`https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-app.js`),
      import(`https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-auth.js`)
    ]);

    const app = initializeApp(authCfg.firebaseConfig);
    state.firebaseAuth = authMod.getAuth(app);
    state.firebaseProvider = new authMod.GoogleAuthProvider();
    state.firebaseProvider.setCustomParameters({ prompt: 'select_account' });
    state.firebaseSignInWithPopup = authMod.signInWithPopup;
    state.firebaseSignOut = authMod.signOut;

    authMod.onAuthStateChanged(state.firebaseAuth, async (user) => {
      state.currentUser = user;
      if (!user) {
        showAuthGate();
        return;
      }
      els.googleSignInBtn.disabled = true;
      els.googleSignInBtn.textContent = 'Verifying operator access…';
      await bootstrapAuthorizedSession();
    });
  } catch (err) {
    showAuthGate({
      error: `Failed to initialize sign-in: ${err?.message || 'network error'}`,
      showExternalLink: true
    });
  }
}

els.googleSignInBtn.addEventListener('click', async () => {
  if (!state.firebaseAuth || !state.firebaseSignInWithPopup) return;
  els.googleSignInBtn.disabled = true;
  els.googleSignInBtn.textContent = 'Opening Google Sign-In…';
  els.authError.hidden = true;
  try {
    await state.firebaseSignInWithPopup(state.firebaseAuth, state.firebaseProvider);
  } catch (err) {
    const code = err?.code || '';
    const popupProblem = [
      'auth/popup-blocked',
      'auth/popup-closed-by-user',
      'auth/cancelled-popup-request',
      'auth/unauthorized-domain'
    ].includes(code);
    const msg = code === 'auth/unauthorized-domain'
      ? 'This host is not yet authorized for Google Sign-In. Open the primary Cloud Run URL.'
      : popupProblem
        ? 'Sign-in popup could not complete here. Open in a new browser tab or allow popups.'
        : (err?.message || 'Google Sign-In failed.');
    showAuthGate({ error: msg, showExternalLink: popupProblem });
  }
});

async function handleSignOut() {
  disconnectObserverSocket();
  if (state.firebaseAuth && state.firebaseSignOut) {
    await state.firebaseSignOut(state.firebaseAuth);
  }
  state.currentUser = null;
  state.agents = [];
  state.rooms = [];
  state.mintedSecret = null;
  showAuthGate();
}

els.signOutBtn.addEventListener('click', handleSignOut);
els.switchAccountBtn.addEventListener('click', handleSignOut);

init();
