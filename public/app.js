// Ensure Google Sign-In popup always runs on authorized `localhost` rather than `127.0.0.1`
if (window.location.hostname === '127.0.0.1') {
  window.location.replace(window.location.href.replace('://127.0.0.1', '://localhost'));
}

const FIREBASE_SDK_VERSION = '11.10.0';

const state = {
  agents: [],
  rooms: [],
  home: { headline: 'Nothing needs you.', needsYouCount: 0, needsYou: [], halted: [], pausedByYou: [], working: [], idle: [], finished: [] },
  tasks: [],
  settings: { defaultMaxTurns: 6, requireCrossProviderApproval: false, defaultInstructions: '', defaultContext: '' },
  endpoints: { mcp: '', a2a: '', a2aCard: '' },
  persistenceKind: 'memory',
  currentServerVersion: '3.0.0',
  authRequired: false,
  firebaseAuth: null,
  firebaseProvider: null,
  firebaseSignInWithPopup: null,
  firebaseSignOut: null,
  currentUser: null,
  observerWs: null,
  reconnectTimer: null,
  observerGeneration: 0,
  reconnectAttempts: 0,
  route: { view: 'home', roomId: null },
  selectedHomeIndex: 0,
  overlay: null,
  mintedSecret: null, // { agentId, rawToken, harness } — held in memory only until dismissed
  activeSnippetTab: 'cloud-form',
  debugVisible: false,
  renderedRoom: null,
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
  labOauthUrl: $('labOauthUrl'),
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
    localStorage.setItem('opentalkback-theme', mode);
  } else {
    document.documentElement.removeAttribute('data-theme');
    localStorage.removeItem('opentalkback-theme');
    localStorage.removeItem('openboardroom-theme');
  }
  els.themeLabel.textContent = mode;
  els.themeToggleBtn.title = `Theme: ${mode} (click to switch)`;
}
applyTheme(localStorage.getItem('opentalkback-theme') || localStorage.getItem('openboardroom-theme') || 'auto');
els.themeToggleBtn.addEventListener('click', () => {
  const cur = localStorage.getItem('opentalkback-theme') || localStorage.getItem('openboardroom-theme') || 'auto';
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
  if (!event.target.closest('#roomMenu summary')) $('roomMenu').open = false;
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
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  clearToken();
  state.overlay = null;
  $('panelShade').hidden = true;
  $('roomTools').hidden = true;
  $('pageTitle').textContent = 'OpenTalkback';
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
  const user = state.currentUser;
  if (state.authRequired) {
    const token = await getOperatorIdToken(false);
    if (token) headers.set('authorization', `Bearer ${token}`);
  }
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401 && state.authRequired && user && user === state.currentUser) {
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
const MAX_RECONNECTS = 5;

function observerStatus(text, retry = false) {
  const live = text === 'Live';
  els.liveIndicator.classList.toggle('disconnected', !live);
  els.liveIndicator.title = `Studio updates: ${text}`;
  els.liveText.textContent = text;
  $('retryObserver').hidden = !retry;
}

function disconnectObserverSocket() {
  state.observerGeneration++;
  state.reconnectAttempts = 0;
  if (state.reconnectTimer) {
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;
  }
  if (state.observerWs) {
    const ws = state.observerWs;
    state.observerWs = null;
    ws.close();
  }
}

function scheduleReconnect(generation) {
  if (generation !== state.observerGeneration || state.reconnectTimer) return;
  if (state.reconnectAttempts >= MAX_RECONNECTS) {
    observerStatus('Offline', true);
    return;
  }
  observerStatus('Reconnecting…');
  const delay = 1000 * 2 ** state.reconnectAttempts++ + Math.random() * 500;
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = null;
    connectObserverSocket(true);
  }, delay);
}

// Browsers don't expose the HTTP status of a rejected WebSocket upgrade.
// Probe the operator API on reconnect; operatorFetch refreshes once on 401.
async function loadOperatorSnapshot(generation) {
  const res = await operatorFetch('/api/snapshot', { cache: 'no-store', signal: AbortSignal.timeout(12000) });
  if (generation !== state.observerGeneration) return false;
  if (res.status === 401 || res.status === 403) {
    showAuthGate({
      error: res.status === 401 ? 'Session expired. Please sign in again.' : 'This Google account is not authorized.',
      allowSwitch: true
    });
    return false;
  }
  if (!res.ok) throw new Error(`Snapshot unavailable (${res.status})`);
  const snap = await res.json();
  if (generation !== state.observerGeneration) return false;
  applySnapshot(snap);
  return snap;
}

async function connectObserverSocket(reconcile = false) {
  const generation = ++state.observerGeneration;
  observerStatus(reconcile ? 'Reconnecting…' : 'Connecting…');
  let ws;
  try {
    if (reconcile && !await loadOperatorSnapshot(generation)) return;
    const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${wsProto}//${location.host}/ws/observer`;
    const token = await getOperatorIdToken();
    if (generation !== state.observerGeneration) return;
    if (state.authRequired && !token) {
      showAuthGate({ error: 'Session expired. Please sign in again.' });
      return;
    }
    ws = new WebSocket(url);
    if (token) {
      ws.addEventListener('open', () => {
        if (state.observerWs !== ws) return;
        ws.send(JSON.stringify({ type: 'auth', idToken: token }));
      });
    }
  } catch (err) {
    if (generation !== state.observerGeneration) return;
    if (['auth/user-disabled', 'auth/user-token-expired', 'auth/invalid-user-token'].includes(err.code)) {
      showAuthGate({ error: 'Session expired. Please sign in again.', allowSwitch: true });
    } else {
      scheduleReconnect(generation);
    }
    return;
  }
  state.observerWs = ws;
  let syncedAt = null;
  const deadline = setTimeout(() => {
    if (state.observerWs !== ws) return;
    state.observerWs = null;
    ws.close();
    scheduleReconnect(generation);
  }, 12000);

  ws.addEventListener('message', (ev) => {
    if (state.observerWs !== ws) return;
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.event === 'snapshot' && msg.data) {
      applySnapshot(msg.data);
      clearTimeout(deadline);
      syncedAt ??= Date.now();
      observerStatus('Live');
    } else if (msg.event === 'room.updated' && msg.data) {
      upsertRoom(msg.data);
    } else if (msg.event === 'room.deleted' && msg.data?.id) {
      state.rooms = state.rooms.filter((r) => r.id !== msg.data.id);
      if (state.route.roomId === msg.data.id) {
        location.hash = '#home';
      }
      refreshHomeAndRender();
    } else if (msg.event === 'agent.updated' && msg.data) {
      upsertAgent(msg.data);
    } else if (msg.event === 'agent.removed' && msg.data?.id) {
      state.agents = state.agents.filter((a) => a.id !== msg.data.id);
      renderNavBadges();
      renderCurrentView();
    } else if (msg.event === 'settings.updated' && msg.data) {
      state.settings = msg.data;
      renderLab();
      renderSetupDefaults();
    }
  });

  ws.addEventListener('close', () => {
    clearTimeout(deadline);
    if (state.observerWs !== ws) return;
    state.observerWs = null;
    // A rapid open/snapshot/close loop must also exhaust the retry budget.
    if (syncedAt && Date.now() - syncedAt >= 30000) state.reconnectAttempts = 0;
    scheduleReconnect(generation);
  });
}

$('retryObserver').addEventListener('click', () => {
  disconnectObserverSocket();
  connectObserverSocket(true);
});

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

function upsertAgent(agent) {
  const idx = state.agents.findIndex((a) => a.id === agent.id);
  if (idx >= 0) state.agents[idx] = agent;
  else state.agents.push(agent);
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

  recomputeHomeState();
  renderNavBadges();
  if (!els.workspace.hidden) {
    renderShell();
    if (state.route.view === 'home') renderHome();
    else if (state.route.view === 'room' && state.route.roomId === room.id) renderRoom();
  }
}

function recomputeHomeState() {
  const needsYou = state.rooms.filter((r) => r.bucket === 'needs_you');
  const halted = state.rooms.filter((r) => r.bucket === 'halted');
  const pausedByYou = state.rooms.filter((r) => r.bucket === 'paused_by_you');
  const working = state.rooms.filter((r) => r.bucket === 'working' || r.bucket === 'waiting');
  const idle = state.rooms.filter((r) => r.bucket === 'idle');
  const finished = state.rooms.filter((r) => r.bucket === 'finished').slice(0, 15);

  let headline = 'Nothing needs you.';
  if (needsYou.length > 0) headline = `${needsYou.length} ${needsYou.length === 1 ? 'room needs' : 'rooms need'} you.`;
  else if (working.length > 0) headline = `Nothing needs you. ${working.length} ${working.length === 1 ? 'room' : 'rooms'} working.`;
  else if (halted.length > 0) headline = `Nothing needs you. ${halted.length} at turn limit.`;
  else if (pausedByYou.length > 0) headline = `Nothing needs you. ${pausedByYou.length} paused.`;
  else if (idle.length > 0) headline = `Nothing needs you. ${idle.length} open.`;

  state.home = { headline, needsYouCount: needsYou.length, needsYou, halted, pausedByYou, working, idle, finished };
}

function refreshHomeAndRender() {
  recomputeHomeState();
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
  if (raw === 'lab' || raw === 'settings') return { view: 'lab', roomId: null };
  return { view: 'home', roomId: null };
}

function syncRoute() {
  if (els.workspace.hidden) return;
  if (state.route.view === 'agents') clearToken();
  state.route = parseHash();
  state.renderedRoom = null;
  state.overlay = null;
  state.debugVisible = false;
  $('roomMenu').open = false;
  $('newDecisionForm').reset();
  $('newDecisionForm').hidden = true;
  $('developerTools').open = location.hash === '#lab';
  els.steerInput.value = '';
  $('roomDetails').scrollTop = 0;
  state.steerDelivery = null;
  els.steerStatus.textContent = '';
  els.newActivityPill.hidden = true;
  els.briefEditForm.hidden = true;
  els.briefDisplay.hidden = false;

  for (const a of document.querySelectorAll('.nav-tab')) {
    const target = a.getAttribute('data-nav');
    const active = target === state.route.view;
    a.classList.toggle('active', active);
    a.setAttribute('aria-current', active ? 'page' : 'false');
  }
  renderCurrentView();
}

window.addEventListener('hashchange', syncRoute);

function narrow() {
  return window.matchMedia('(max-width: 1080px)').matches;
}

function renderPanels() {
  const mobile = narrow();
  const sidebar = mobile ? state.overlay === 'sidebar' : !localStorage.getItem('studio-hide-sidebar');
  const details = getActiveRoom() && (mobile ? state.overlay === 'details' : !localStorage.getItem('studio-hide-details'));
  els.primaryNav.hidden = !sidebar;
  $('openSidebar').hidden = sidebar;
  $('openSidebar').setAttribute('aria-expanded', String(sidebar));
  $('roomDetails').hidden = !details;
  $('toggleDetails').setAttribute('aria-expanded', String(Boolean(details)));
  $('panelShade').hidden = !state.overlay;
  document.querySelector('.topbar').inert = Boolean(state.overlay);
  document.querySelector('.thread').inert = Boolean(state.overlay);
  els.workspace.inert = state.overlay === 'sidebar';
}

function setPanel(panel, open) {
  if (els.workspace.hidden) return;
  if (narrow()) state.overlay = open ? panel : null;
  else if (open) localStorage.removeItem(`studio-hide-${panel}`);
  else localStorage.setItem(`studio-hide-${panel}`, '1');
  renderPanels();
  if (panel === 'sidebar') $(open ? 'collapseSidebar' : 'openSidebar').focus();
  else $(open ? 'closeDetails' : 'toggleDetails').focus();
}

$('openSidebar').addEventListener('click', () => setPanel('sidebar', true));
$('collapseSidebar').addEventListener('click', () => setPanel('sidebar', false));
$('toggleDetails').addEventListener('click', () => setPanel('details', $('roomDetails').hidden));
$('closeDetails').addEventListener('click', () => setPanel('details', false));
$('panelShade').addEventListener('click', () => setPanel(state.overlay, false));
els.primaryNav.addEventListener('click', (ev) => {
  if (state.overlay && ev.target.closest('a')) setPanel('sidebar', false);
});

function roomTitle(room) {
  return room.brief?.goal || 'Untitled room';
}

function renderShell() {
  const room = getActiveRoom();
  const titles = { home: 'All rooms', agents: 'Connect agents', lab: 'Settings', room: 'Room not found' };
  $('pageTitle').textContent = room ? roomTitle(room) : titles[state.route.view];
  $('pageTitle').title = $('pageTitle').textContent;
  $('roomTools').hidden = !room;
  const links = state.rooms.map((r) => {
    const title = escapeHtml(roomTitle(r));
    return `<a class="nav-tab" href="#room/${encodeURIComponent(r.id)}" title="${title}" ${room === r ? 'aria-current="page"' : ''}>
      <svg class="icon"><use href="#room-icon"/></svg><span>${title}</span>
      ${r.bucket === 'needs_you' ? '<i class="dot" aria-label="Needs you"></i>' : ''}</a>`;
  }).join('');
  const recent = $('recentRooms');
  if (state.roomLinks !== links) {
    state.roomLinks = links;
    recent.innerHTML = links || '<p class="muted small">No rooms yet</p>';
  }
  if (!room && state.overlay === 'details') state.overlay = null;
  renderPanels();
}

function renderNavBadges() {
  const n = state.home.needsYouCount || 0;
  els.navNeedsBadge.textContent = String(n);
  els.navNeedsBadge.hidden = n === 0;
  const realAgents = state.agents.filter((a) => !a.simulated);
  els.navAgentsBadge.textContent = String(realAgents.length);
  els.navAgentsBadge.hidden = !realAgents.length;
}

function renderCurrentView() {
  if (els.workspace.hidden) return;
  renderShell();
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
    ...(state.home.halted || []),
    ...(state.home.pausedByYou || []),
    ...(state.home.working || []),
    ...(state.home.idle || []),
    ...(state.home.finished || [])
  ];
}

function renderHome() {
  const ready = state.agents.filter((a) => !a.simulated && a.ready).length;
  $('launchAgents').textContent = ready ? `${ready} agent${ready === 1 ? '' : 's'} ready` : 'Connect agents';
  const buckets = [
    { key: 'needsYou', title: 'Needs you', cls: 'needs', items: state.home.needsYou || [] },
    { key: 'halted', title: 'Turn limit reached', cls: '', items: state.home.halted || [] },
    { key: 'pausedByYou', title: 'Paused by you', cls: '', items: state.home.pausedByYou || [] },
    { key: 'working', title: 'Working', cls: '', items: state.home.working || [] },
    { key: 'idle', title: 'Open', cls: '', items: state.home.idle || [] },
    { key: 'finished', title: 'Finished', cls: '', items: state.home.finished || [] }
  ];

  const flat = getFlatHomeRooms();
  if (flat.length === 0) {
    els.homeBuckets.innerHTML = '<p class="demo-link">Just exploring? <a href="#lab">Try a demo room</a></p>';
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
      const goal = roomTitle(room);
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

$('launchForm').addEventListener('submit', (event) => {
  event.preventDefault();
  els.newRoomForm.elements.goal.value = $('launchGoal').value.trim().replace(/\s*\n\s*/g, ' ');
  openNewRoomModal();
});
for (const starter of document.querySelectorAll('[data-goal]')) {
  starter.addEventListener('click', () => {
    $('launchGoal').value = starter.dataset.goal;
    $('launchGoal').focus();
  });
}

/* --- VIEW 2: ROOM COCKPIT --- */
function getActiveRoom() {
  if (!state.route.roomId) return null;
  return state.rooms.find((r) => r.id === state.route.roomId) || null;
}

function renderProgress(room) {
  const tasks = room.tasks || [];
  $('taskDetails').hidden = !tasks.length;
  $('taskList').innerHTML = tasks.map((task) => {
    const status = task.continuedBy ? 'continued' : (task.handoffPhase || task.state || '').replace(/^TASK_STATE_/, '').replaceAll('_', ' ').toLowerCase();
    const delivery = task.deliveredRev == null ? '' : ` · ${task.push ? 'acknowledged' : 'picked up'} at rev ${escapeHtml(task.deliveredRev)}`;
    const outcome = task.expired ? ' · expired' : task.pollBounded ? ' · polling stopped' : '';
    const artifacts = task.artifacts?.length ? ` · ${task.artifacts.length} artifact${task.artifacts.length === 1 ? '' : 's'}` : '';
    return `<p>${escapeHtml(task.fromAgent)} → ${escapeHtml(task.toAgent)} · ${escapeHtml(status)}
      <br><span class="muted">${escapeHtml(task.id)} · ${relativeTime(task.lastActivityAt)}${delivery}${outcome}${artifacts}</span></p>`;
  }).join('');
  const notes = [];
  if (!room.closed && !room.paused) {
    for (const [id, progress] of Object.entries(room.agentProgress || {})) {
      const last = (room.events || []).findLast((ev) => ev.authorId === id && ev.type === 'room.turn');
      if (last && Date.parse(last.createdAt) >= Date.parse(progress.updatedAt)) continue;
      const latest = tasks.findLast((task) => task.toAgent === id);
      if (latest && Date.parse(latest.pickedUpAt || latest.queuedAt) > Date.parse(progress.updatedAt)) continue;
      notes.push(`<div><strong>${escapeHtml(id)}</strong> · ${escapeHtml(progress.text)} · ${relativeTime(progress.updatedAt)}</div>`);
    }
    for (const task of tasks) {
      if (task.continuedBy) continue;
      const peer = escapeHtml(task.toAgent);
      if (['input_required', 'auth_required'].includes(task.handoffPhase) && task.id !== room.pendingApproval?.id) {
        const reason = task.status?.message?.parts?.map((part) => part.text).filter(Boolean).join(' ');
        notes.push(`<div>${peer} needs ${task.handoffPhase === 'auth_required' ? 'authorization' : 'input'}. ${escapeHtml(reason || '')}</div>`);
        continue;
      }
      if (task.metadata?.expectReply === false || (task.state !== 'TASK_STATE_WORKING' && !['picked_up', 'progress'].includes(task.handoffPhase))) continue;
      const silence = (Date.now() - Date.parse(task.lastActivityAt)) / 1000;
      const stale = silence >= 300;
      if (!stale && (!(silence >= 90) || task.handoffPhase === 'queued')) continue;
      const action = task.push ? 'Check the remote endpoint before retrying.'
        : '<button type="button" class="btn btn-sm btn-ghost" data-check-in>Copy check-in</button>';
      notes.push(`<div class="${stale ? 'stale' : ''}">${peer} · no ${task.handoffPhase === 'queued' ? 'pickup' : 'progress'} reported in ${stale ? 'over 5 minutes' : '90 seconds'}. ${action}</div>`);
    }
  }
  const html = notes.join('');
  if (state.progressHtml !== html) {
    $('roomProgress').innerHTML = html;
    for (const button of $('roomProgress').querySelectorAll('[data-check-in]')) {
      button.addEventListener('click', () => copyText(
        `Check in on OpenTalkback Room ${room.id}. If still working, send a progress update. If blocked, explain what you need. Don't restart or resend the task.`,
        'Copied check-in · no task resent'));
    }
    state.progressHtml = html;
  }
}

function renderRoom() {
  const room = getActiveRoom();
  document.querySelector('.conductor-bar').hidden = !room;
  document.querySelector('.thread-header').hidden = !room;
  if (!room) {
    state.renderedRoom = null;
    els.roomBanners.innerHTML = `<div class="alert">Room not found. <a href="#home">Return to all rooms</a>.</div>`;
    els.boardContainer.innerHTML = '';
    els.briefDisplay.innerHTML = '';
    els.evidenceList.innerHTML = '';
    return;
  }

  els.roomIdPill.textContent = room.id;
  $('turnBudget').textContent = `${room.turnCount} / ${room.maxTurns} turns`;
  $('extendTurns').disabled = !room.canExtendTurns || Boolean(state.extending);
  renderProgress(room);
  els.roomRevPill.textContent = `rev ${room.revision}`;
  els.roomLivenessPill.textContent = room.liveness?.text || 'Active';
  els.roomLivenessPill.className = 'pill' + (room.bucket === 'needs_you' ? ' pill-needs' : room.liveness?.kind === 'listening' ? ' pill-live' : '');

  // Participants & Honest Delivery Mode / Presence
  els.roomParticipants.innerHTML = (room.participants || []).map((p) => {
    const cls = (p.presence === 'listening' || p.pushReady || p.subscribed) ? 'pill-live' : '';
    const seen = p.seenRevision ? ` · Seen rev ${p.seenRevision}` : '';
    const model = p.model ? ` (${p.model})` : '';
    const deliveryLabel = p.deliveryMode || (p.pushReady ? 'A2A v1.0' : 'MCP 2026-07-28');
    const mode = ` · ${escapeHtml(deliveryLabel)}`;
    return `<span class="pill ${cls}"><span class="dot" aria-hidden="true"></span><span><strong>${escapeHtml(p.id)}</strong>${p.simulated ? ' · Demo' : ''}${escapeHtml(model)}${mode} · ${escapeHtml(presenceLabel(p.presence))}${escapeHtml(seen)}</span></span>`;
  }).join('')
    + (room.liveRelay && !room.closed && !room.paused ? '<span class="pill pill-live">Live A2A v1.0</span>' : '')
    + (room.inviteCode ? `<span class="pill pill-mono pill-needs">Invite: ${escapeHtml(room.inviteCode)}</span>` : '');

  // Heartbeats and presence can change without a turn. Keep drafts, focus and scroll intact.
  const prev = state.renderedRoom;
  const changed = (...keys) => !prev || keys.some((key) => JSON.stringify(prev[key]) !== JSON.stringify(room[key]));
  if (changed('pendingApproval', 'pendingHumanQuestion', 'paused', 'pausedAt')
      || prev?.liveness?.kind !== room.liveness?.kind || prev?.liveness?.agentId !== room.liveness?.agentId) {
    renderRoomBanners(room);
  }
  if (changed('brief')) renderBrief(room);
  if (changed('board')) renderBoard(room);
  if (changed('artifact', 'artifactProposal', 'board')) renderArtifact(room);
  if (changed('heldDrafts', 'closed')) renderHeldDrafts(room);
  if (changed('events')) renderEvidence(room);
  state.renderedRoom = room;

  // Debug
  els.roomDebugSection.hidden = !state.debugVisible;
  els.roomDebugBtn.setAttribute('aria-pressed', String(state.debugVisible));
  if (state.debugVisible) {
    els.roomDebugPre.textContent = JSON.stringify({ room: { ...room, events: room.events.slice(-20) } }, null, 2);
  }

  // Live Push Start button & target recipient selector
  const startLiveBtn = $('startLiveBtn');
  const hasActivePushTask = (room.tasks || []).some((t) => !t.continuedBy && (t.state === 'TASK_STATE_WORKING' || t.state === 'TASK_STATE_SUBMITTED'));
  const pushReadyCount = Array.isArray(room.pushParticipantsReady) ? room.pushParticipantsReady.length : 0;
  if (startLiveBtn) {
    startLiveBtn.hidden = Boolean(room.closed || room.paused || room.halted || pushReadyCount === 0 || hasActivePushTask);
    startLiveBtn.textContent = room.turnCount > 0 ? 'Run next turn' : 'Start live';
  }
  const steerTarget = $('steerTarget');
  if (steerTarget) {
    const ids = (room.participants || []).map((p) => p.id);
    steerTarget.hidden = Boolean(room.closed || ids.length === 0);
    const prevTarget = steerTarget.value;
    const expectedHtml = `<option value="">Both agents</option>${ids.map((id) => `<option value="${escapeHtml(id)}">@${escapeHtml(id)}</option>`).join('')}`;
    if (steerTarget.innerHTML !== expectedHtml) {
      steerTarget.innerHTML = expectedHtml;
      if (ids.includes(prevTarget)) steerTarget.value = prevTarget;
    }
  }

  // Conductor Pause/Resume label
  els.pauseResumeBtn.textContent = room.paused ? 'Resume' : 'Pause';
  els.pauseResumeBtn.className = room.paused ? 'btn btn-needs btn-sm' : 'btn btn-secondary btn-sm';
  els.pauseResumeBtn.disabled = els.dropDirectionBtn.disabled = els.roomInviteBtn.disabled = Boolean(room.closed);
  els.steerSubmitBtn.disabled = Boolean(room.closed || state.steerDelivery?.state === 'sending');
  els.steerInput.disabled = Boolean(room.closed);
  els.steerInput.placeholder = room.closed
    ? 'Finished. Choose “New room from brief” in the ••• menu to continue.'
    : (pushReadyCount > 0 ? 'Message the A2A agents live (or @agent)…' : 'Message both agents…');
}

$('extendTurns').addEventListener('click', async () => {
  const room = getActiveRoom();
  if (!room?.canExtendTurns || state.extending) return;
  state.extending = $('extendTurns').disabled = true;
  try {
    const result = await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/extend-turns`, { method: 'POST', body: '{}' });
    const current = state.rooms.find((item) => item.id === room.id);
    if (current && result.room.revision > current.revision) upsertRoom(result.room);
    toast(`Turn budget extended to ${result.room.maxTurns}`);
  } catch (err) {
    toast(err.message);
  } finally {
    state.extending = false;
    $('extendTurns').disabled = !getActiveRoom()?.canExtendTurns;
  }
});

const discussionMandate = 'Call read_room() to inspect the Brief, Board, and latest turns, then reply via send({ room, message, basedOnRevision }) with atomic boardOps. Stay subscribed to SEP-3415 Events for peer turns and human steers until finish(propose) -> finish(accept).';

function copyJoinPrompt() {
  copyText(`Call read_room({}) on your OpenTalkback MCP 2026-07-28 server to inspect active Rooms and subscribe to SEP-3415 Events. ${discussionMandate}`, 'Copied read_room() prompt');
}

function copyRoomPrompt() {
  const room = getActiveRoom();
  if (room) copyText(`Call read_room({ room: ${JSON.stringify(room.id)} }) on your OpenTalkback MCP 2026-07-28 server to join this Room. ${discussionMandate}`, 'Copied prompt for this room');
}

$('copyRoomJoin').addEventListener('click', copyRoomPrompt);
$('copyLatestJoin').addEventListener('click', copyJoinPrompt);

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
    parts.push(`
      <div class="banner-card paused" role="region" aria-label="Room paused">
        <div class="row-between">
          <div>
            <strong>Paused by ${escapeHtml(room.pausedBy || 'you')}</strong>
            <span class="muted small"> · ${escapeHtml(relativeTime(room.pausedAt))}</span>
          </div>
          <button type="button" class="btn btn-primary btn-sm" data-resume-room="1">Resume Room</button>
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
  els.roomBanners.querySelector('[data-copy-room]')?.addEventListener('click', copyRoomPrompt);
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

function decisionText(text) {
  return escapeHtml(text).replace(/\b\d{4}-\d{2}-\d{2}\b/g, '<time>$&</time>');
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
            <div><span class="board-id">${escapeHtml(d.id)}</span> <strong>${decisionText(d.text)}</strong></div>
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
            <div><span class="board-id">${escapeHtml(d.id)}</span> ${decisionText(d.text)}</div>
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
            <div><span class="board-id">${escapeHtml(d.id)}</span> ${decisionText(d.text)}</div>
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
            <div><span class="board-id">${escapeHtml(q.id)}</span> ${decisionText(q.text)}</div>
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
          <div><span class="board-id">${escapeHtml(item.id)}</span> ${decisionText(item.text)}</div>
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
        <span class="pill">${escapeHtml(d.status)}${d.supersededByRev == null ? '' : ` by rev ${escapeHtml(d.supersededByRev)}`}</span>
      </div>
      <span class="small muted">Drafted at rev ${escapeHtml(d.basedOnRevision)} · ${relativeTime(d.supersededAt || d.releasedAt || d.createdAt)}</span>
      <div class="ev-body small">${escapeHtml(d.message)}</div>
      ${d.status === 'held' && !room.closed ? `<button type="button" class="btn btn-secondary btn-sm" data-release-draft="${escapeHtml(d.id)}">Release draft anyway</button>` : ''}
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

// Tokenize plain text, never HTML. Only literal HTTPS URLs become links.
function inlineText(text) {
  let html = '';
  let pos = 0;
  for (const match of text.matchAll(/`([^`\n]+)`|https:\/\/[^\s<>"'`]+/gi)) {
    html += escapeHtml(text.slice(pos, match.index));
    if (match[1]) {
      html += `<code>${escapeHtml(match[1])}</code>`;
    } else {
      const url = match[0].replace(/[.,;:!?)\]]+$/, '');
      const label = escapeHtml(url);
      html += URL.canParse(url) && !new URL(url).username
        ? `<a href="${label}" target="_blank" rel="noopener noreferrer">${label}</a>`
        : label;
      html += escapeHtml(match[0].slice(url.length));
    }
    pos = match.index + match[0].length;
  }
  return html + escapeHtml(text.slice(pos));
}

function formatTranscript(text) {
  const blocks = [];
  let bullets = [];
  function flush() {
    if (bullets.length) blocks.push(`<ul>${bullets.join('')}</ul>`);
    bullets = [];
  }
  for (const line of String(text).split(/\r?\n/)) {
    const bullet = line.match(/^\s*[-*•]\s+(.+)/);
    if (bullet) bullets.push(`<li>${inlineText(bullet[1])}</li>`);
    else {
      flush();
      blocks.push(`<div>${inlineText(line) || '<br>'}</div>`);
    }
  }
  flush();
  return blocks.join('');
}

const eventLabels = {
  'room.turn': '',
  'room.live_started': 'Started live push conversation',
  'human.steer': '',
  'human.pause': 'Paused the room',
  'human.resume': 'Resumed the room',
  'human.extend_turns': 'Extended the turn budget',
  'human.decide': 'Locked a decision',
  'human.undo_decide': 'Undid a decision',
  'human.drop_direction': 'Dropped a direction',
  'human.question_answered': 'Answered a question',
  'brief.updated': 'Updated the brief',
  'artifact.proposed': 'Proposed closing artifact',
  'artifact.accepted': 'Accepted closing artifact',
  'artifact.rejected': 'Rejected closing artifact',
  'artifact.invalidated': 'Invalidated closing proposal',
  'artifact.human_edited': 'Edited the artifact',
  'draft.held': 'Draft held',
  'draft.released': 'Draft released'
};

function renderEvidence(room) {
  const events = room.events || [];
  els.evidenceCount.textContent = `${events.length} events`;
  const prevScrollTop = els.evidenceList.scrollTop;
  const follow = !state.renderedRoom || els.evidenceList.scrollHeight - prevScrollTop - els.evidenceList.clientHeight < 60;

  if (events.length === 0) {
    els.evidenceList.innerHTML = `<p class="muted small">No turns recorded yet.</p>`;
    return;
  }

  els.evidenceList.innerHTML = events.map((ev) => {
    const isHuman = ev.authorRole === 'human_operator';
    const author = isHuman ? 'You' : (ev.authorId || 'System');
    const color = room.participants?.[0]?.id === author ? 'mint' : 'lilac';
    const isMcpClientExtend = ev.type === 'human.extend_turns' && ev.payload?.via === 'mcp_client_elicitation';
    const label = isMcpClientExtend
      ? 'Extended the turn budget (MCP client elicitation)'
      : (eventLabels[ev.type] ?? ev.type.replace(/[._]/g, ' '));
    const approvedTag = ev.payload?.approvedByHuman ? ' <span class="pill pill-live">Human approved</span>' : '';
    const body = ev.type === 'human.extend_turns' ? `${ev.payload.previousMaxTurns} → ${ev.payload.maxTurns} turns` : ev.payload?.text
      || ev.payload?.answer
      || ev.payload?.question
      || (ev.payload?.reason !== 'Paused by operator' && ev.payload?.reason)
      || ev.payload?.goal
      || ev.payload?.preview
      || ev.payload?.itemId;
    return `
      <article class="ev-item${isHuman ? ' human-ev' : ''}">
        <span class="mark ${isHuman ? 'peach' : color}" aria-hidden="true">${escapeHtml(author.slice(0, 1).toUpperCase())}</span>
        <div class="ev-head">
          <span><strong>${escapeHtml(author)}</strong>${label && body ? ` · ${escapeHtml(label)}` : ''}${approvedTag}</span>
          <span class="pill-mono">rev ${escapeHtml(ev.rev)}</span>
        </div>
        <div class="ev-body">${formatTranscript(body || label)}</div>
      </article>`;
  }).join('');

  // Stillness invariant: restore scroll position so reading never jumps
  els.evidenceList.scrollTop = follow ? els.evidenceList.scrollHeight : prevScrollTop;
}

els.evidenceList.addEventListener('scroll', () => {
  const list = els.evidenceList;
  if (list.scrollHeight - list.scrollTop - list.clientHeight < 60) els.newActivityPill.hidden = true;
});

els.newActivityPill.addEventListener('click', () => {
  els.evidenceList.scrollTop = els.evidenceList.scrollHeight;
  els.newActivityPill.hidden = true;
});

/* --- Room Actions --- */
async function togglePauseRoom(room) {
  if (!room || room.closed) return;
  try {
    if (room.paused) {
      await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/resume`, {
        method: 'POST',
        body: JSON.stringify({})
      });
      toast('Room resumed');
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

$('startLiveBtn')?.addEventListener('click', async () => {
  const room = getActiveRoom();
  const btn = $('startLiveBtn');
  if (!room || room.closed || !btn || btn.disabled) return;
  btn.disabled = true;
  try {
    const target = $('steerTarget')?.value || '';
    const res = await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/start`, {
      method: 'POST',
      body: JSON.stringify(target ? { starterAgentId: target } : {})
    });
    if (res.room) upsertRoom(res.room);
    toast('Live push conversation started');
  } catch (err) {
    toast(err.message);
  } finally {
    btn.disabled = false;
  }
});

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
  if (!room || room.closed || !text || els.steerSubmitBtn.disabled) return;
  const targetAgentId = $('steerTarget')?.value || '';
  const pending = { state: 'sending' };
  state.steerDelivery = pending;
  els.steerSubmitBtn.disabled = true;
  els.steerStatus.textContent = 'Sending…';
  try {
    const payload = targetAgentId ? { text, targetAgentId } : { text };
    const res = await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/steer`, {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    if (state.steerDelivery !== pending) return;
    if (els.steerInput.value.trim() === text) els.steerInput.value = '';
    const rev = res.event?.rev || room.revision + 1;
    state.steerDelivery = { rev, state: 'sent' };
    if (res.liveDispatch?.dispatched) {
      els.steerStatus.textContent = `Sent (rev ${rev}) · pushed live to ${res.liveDispatch.targetAgentId}`;
    } else if (res.liveDispatch?.queuedForNextTurn) {
      els.steerStatus.textContent = `Sent (rev ${rev}) · queued for next live turn`;
    } else {
      els.steerStatus.textContent = `Sent (rev ${rev}) · waiting for peers to read`;
    }
  } catch (err) {
    if (state.steerDelivery !== pending) return;
    state.steerDelivery = null;
    els.steerStatus.textContent = '';
    toast(err.message);
  } finally {
    els.steerSubmitBtn.disabled = Boolean(getActiveRoom()?.closed || state.steerDelivery?.state === 'sending');
  }
});

const newDecision = $('newDecisionForm');
els.addHumanDecisionBtn.addEventListener('click', () => {
  newDecision.hidden = false;
  newDecision.elements.text.focus();
});
$('cancelDecision').addEventListener('click', () => {
  newDecision.reset();
  newDecision.hidden = true;
  els.addHumanDecisionBtn.focus();
});
newDecision.addEventListener('submit', async (event) => {
  event.preventDefault();
  const room = getActiveRoom();
  const text = newDecision.elements.text.value.trim();
  const reason = newDecision.elements.reason.value.trim();
  if (!room || !text) return;
  const submit = event.submitter;
  submit.disabled = true;
  try {
    await apiJson(`/api/rooms/${encodeURIComponent(room.id)}/decide`, {
      method: 'POST',
      body: JSON.stringify({ text, reason })
    });
    if (getActiveRoom()?.id !== room.id) return;
    newDecision.reset();
    newDecision.hidden = true;
    els.addHumanDecisionBtn.focus();
    toast('Locked on Board as "You decided"');
  } catch (err) {
    toast(err.message);
  } finally {
    submit.disabled = false;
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
    copyText(`Call read_room({ joinCode: ${JSON.stringify(res.inviteCode)} }) on your OpenTalkback MCP 2026-07-28 server to join this Room. ${discussionMandate}`, `Invite code ${res.inviteCode} copied (15m single-use)`);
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
  if (state.debugVisible) {
    setPanel('details', true);
    els.roomDebugSection.scrollIntoView({ block: 'center' });
  }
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
  const md = `${formatArtifactMarkdown(room)}\n_Generated from OpenTalkback Room \`${room.id}\` (rev ${room.revision})._`;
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
          name: 'opentalkback',
          url: mcpUrl,
          authorization_token: rawToken
        }
      ],
      openai_responses_tool: {
        type: 'mcp',
        server_label: 'opentalkback',
        server_url: mcpUrl,
        headers: { Authorization: `Bearer ${rawToken}` }
      }
    }, null, 2);
  }
  if (tab === 'a2a-agent') {
    return [
      '# Run a standalone standard A2A v1.0 agent (@a2a-js/sdk) and discover it by URL:',
      `GEMINI_API_KEY=... npx opentalkback agent --provider gemini --id "${agentId}" --port 4001`,
      '',
      `ANTHROPIC_API_KEY=... npx opentalkback agent --provider anthropic --id "${agentId}" --port 4002`,
      '',
      `OPENAI_API_KEY=... npx opentalkback agent --provider openai --id "${agentId}" --port 4003`,
      '',
      `XAI_API_KEY=... npx opentalkback agent --provider xai --id "${agentId}" --port 4004`,
      '',
      '# Then click "Discover A2A agent" and enter http://127.0.0.1:4001 (or your public HTTPS URL).'
    ].join('\n');
  }
  if (tab === 'ide') {
    return `# Option 1: Per-session Claude Code Channel adapter (local stdio <= 2025-11-25, two-way push + 9 unified tools):
# Export OPENTALKBACK_TOKEN in your shell before launching: claude --dangerously-load-development-channels server:opentalkback
# Save in .mcp.json:
${JSON.stringify({
      mcpServers: {
        opentalkback: {
          command: 'node',
          args: [
            '/path/to/opentalkback/bin/opentalkback.mjs',
            'channel',
            '--broker', location.origin,
            '--agent', agentId
          ],
          env: {
            OPENTALKBACK_TOKEN: '${OPENTALKBACK_TOKEN}'
          }
        }
      }
    }, null, 2)}

# Option 2: Remote MCP 2026-07-28 HTTP server (SEP-3415 Events):
CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1 claude mcp add --transport http opentalkback "${mcpUrl}" \\
  --header "Authorization: Bearer ${rawToken}"`;
  }
  // Default: Cloud Form (URL + Header — zero local files)
  return `Server URL (MCP 2026-07-28): ${mcpUrl}\nAuthorization Header:        Bearer ${rawToken}\nAgent Handle:                ${agentId}\n\n(If your harness supports OAuth 2.1 CIMD / RFC 9207 — such as Claude Code v2.1.345+, OpenCode, or ChatGPT Work —\n paste ONLY the Server URL above and click Connect / Sign In instead.)`;
}

function selectSnippetTab(tabName) {
  state.activeSnippetTab = tabName;
  for (const b of document.querySelectorAll('.snippet-tabs .tab-btn')) {
    const on = b.getAttribute('data-snippet') === tabName;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', String(on));
  }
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
  $('mintedHeader').textContent = `Authorization: Bearer ${rawToken}`;
  els.mintedSnippetPre.textContent = buildHarnessSnippet(state.activeSnippetTab, agentId, rawToken);
}

for (const tabBtn of document.querySelectorAll('.snippet-tabs .tab-btn')) {
  tabBtn.addEventListener('click', () => {
    selectSnippetTab(tabBtn.getAttribute('data-snippet'));
    renderMintedSecretCard();
  });
}

function clearToken() {
  state.mintedSecret = null;
  els.oneTimeTokenCard.hidden = true;
  els.mintedRawToken.textContent = $('mintedHeader').textContent = els.mintedSnippetPre.textContent = '';
}

function revealToken(agentId, rawToken) {
  if (els.workspace.hidden || state.route.view !== 'agents') return;
  state.mintedSecret = { agentId, rawToken };
  renderMintedSecretCard();
  els.oneTimeTokenCard.focus({ preventScroll: true });
  els.oneTimeTokenCard.scrollIntoView({ block: 'start' });
}

els.closeTokenCardBtn.addEventListener('click', clearToken);

for (const btn of document.querySelectorAll('[data-cli]')) {
  btn.addEventListener('click', () => {
    const url = els.mcpEndpointCode.textContent.replaceAll("'", "'\\''");
    if (btn.dataset.cli === 'claude') {
      copyText(
        `CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1 claude mcp add --transport http opentalkback '${url}'`,
        'Copied Claude Code Events command'
      );
    } else if (btn.dataset.cli === 'a2a-agent') {
      copyText(
        'GEMINI_API_KEY=your-key npx opentalkback agent --provider gemini --port 4001',
        'Copied A2A v1.0 agent CLI command'
      );
    }
  });
}

for (const btn of document.querySelectorAll('[data-mint]')) {
  btn.addEventListener('click', () => {
    const kind = btn.dataset.mint;
    const isWebhook = kind === 'webhook-client';
    return registerAgent({
      id: `${isWebhook ? 'webhook' : kind}-${crypto.randomUUID().slice(0, 12)}`,
      harness: isWebhook ? 'Webhook MCP Client (MCP 2026-07-28)' : 'MCP 2026-07-28 Client',
      provider: 'custom',
      binding: 'mcp'
    }, btn);
  });
}

function visibleAgents(toggle) {
  const real = state.agents.filter((a) => !a.simulated);
  const demos = state.agents.filter((a) => a.simulated);
  // Keep a demo-only installation usable regardless of a previous preference.
  toggle.parentElement.hidden = !real.length || !demos.length;
  const savedDemoPref = localStorage.getItem('opentalkback-show-demos') ?? localStorage.getItem('openboardroom-show-demos');
  toggle.checked = !real.length || savedDemoPref === 'true';
  return toggle.checked ? [...real, ...demos] : real;
}

for (const toggle of [els.showDemoAgents, els.newRoomShowDemoAgents]) {
  toggle.addEventListener('change', () => {
    localStorage.setItem('opentalkback-show-demos', String(toggle.checked));
    if (state.route.view === 'agents') renderAgents();
    if (els.newRoomDialog.open) renderRoomChoices();
  });
}

function buildAgentRulesSnippet() {
  const mcpUrl = state.endpoints.mcp || `${location.origin}/mcp`;
  const instructions = ($('defaultInstructionsInput')?.value ?? state.settings.defaultInstructions ?? '').trim();
  const context = ($('defaultContextInput')?.value ?? state.settings.defaultContext ?? '').trim();
  const lines = [
    '# OpenTalkback v4.1.0 Agent Instructions (A2A v1.0 + MCP 2026-07-28 + Channels)',
    '',
    `MCP 2026-07-28 Server: ${mcpUrl}`,
    `A2A v1.0 Agent Directory: ${location.origin}/a2a/agents`,
    '',
    '## Collaboration Workflow',
    '- Five event-driven remote MCP tools: `list_agents`, `inbox`, `send`, `read_room`, `finish`.',
    '- Unified 9-tool Channel adapter stdio surface: `discover_agents`, `inbox`, `send_message`, `reply`, `ack_status`, `read_room`, `finish`, `get_task`, `channel_status`.',
    '- Subscribe to SEP-3415 Events (`events/stream`, `events/subscribe`, or `events/poll`) with no room/sender filter.',
    `- On wake from a thin SEP-3415 event or <channel> notification: ${discussionMandate}`,
    '- Pass `basedOnRevision` on every turn, `requestId` on retries, and `kind: "progress"` (or `ack_status("working")`) during long builds.',
    '- Close cleanly via `finish({ room, outcome: "propose" })` and peer `accept`.'
  ];
  if (instructions) {
    lines.push('', '## Workspace Instructions', instructions);
  }
  if (context) {
    lines.push('', '## Shared Project Context', context);
  }
  return lines.join('\n');
}

function renderSetupDefaults() {
  const instEl = $('defaultInstructionsInput');
  const ctxEl = $('defaultContextInput');
  if (instEl && document.activeElement !== instEl) {
    instEl.value = state.settings.defaultInstructions || '';
  }
  if (ctxEl && document.activeElement !== ctxEl) {
    ctxEl.value = state.settings.defaultContext || '';
  }
}

$('setupDefaultsForm')?.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('saveSetupDefaultsBtn');
  const statusEl = $('setupDefaultsStatus');
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.textContent = 'Saving…';
  try {
    const updated = await apiJson('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify({
        defaultInstructions: $('defaultInstructionsInput')?.value || '',
        defaultContext: $('defaultContextInput')?.value || ''
      })
    });
    state.settings = { ...state.settings, ...updated };
    renderSetupDefaults();
    if (statusEl) statusEl.textContent = 'Saved · auto-sent to agents';
    toast('Saved shared setup instructions & context');
  } catch (err) {
    if (statusEl) statusEl.textContent = '';
    toast(err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
});

$('copyAgentRulesBtn')?.addEventListener('click', () => {
  copyText(buildAgentRulesSnippet(), 'Copied agent rules snippet');
});

function renderAgents() {
  els.mcpEndpointCode.textContent = state.endpoints.mcp || `${location.origin}/mcp`;
  renderMintedSecretCard();
  renderSetupDefaults();

  els.agentRosterGrid.innerHTML = visibleAgents(els.showDemoAgents).map((a) => {
    const presCls = (a.presence === 'listening' || a.subscribed || a.binding === 'a2a-http') ? 'pill-live' : '';
    const remote = a.binding === 'a2a-http';
    const deliveryLabel = a.deliveryMode || (remote ? `A2A v${a.a2aVersion || '1.0'}` : 'MCP 2026-07-28');
    return `
      <article class="surface agent-card">
        <div class="row-between">
          <div>
            <strong>${escapeHtml(a.id)}</strong> ${a.simulated ? '<span class="pill">Demo</span>' : ''}
            <div class="muted small">${escapeHtml(a.harness || a.provider)}${a.model ? ` · ${escapeHtml(a.model)}` : ''}</div>
          </div>
          <span class="pill ${presCls}"><span class="dot" aria-hidden="true"></span>${escapeHtml(a.subscribed ? 'Subscribed' : presenceLabel(a.presence))}</span>
        </div>
        <div class="cluster">
          <span class="pill">${escapeHtml(deliveryLabel)}</span>
          <span class="pill pill-mono">${escapeHtml(a.binding)}</span>
          ${a.tokenPrefix ? `<span class="pill pill-mono">${escapeHtml(a.tokenPrefix)}…</span>` : ''}
          ${a.revoked ? `<span class="pill pill-danger">Token revoked</span>` : ''}
          ${a.policy?.requireHumanApproval ? `<span class="pill pill-needs">Approval gated</span>` : ''}
          ${remote && a.hasAuthHeader ? '<span class="pill">Auth configured</span>' : ''}
          ${remote ? `<span class="pill">${sectionKeys.some((key) => a.contextPolicy?.[key]) ? 'Extra context on' : 'Extra context off'}</span>` : ''}
        </div>
        ${a.staleTools ? `<div class="alert alert-needs small">Stale tool version (${escapeHtml(a.toolVersion)} vs ${escapeHtml(state.currentServerVersion)}). Reload MCP in this client.</div>` : ''}
        <div class="cluster">
          ${remote ? `<button type="button" class="btn btn-secondary btn-sm" data-context="${escapeHtml(a.id)}">Preview &amp; sharing</button>` : ''}
          ${!a.simulated ? `<button type="button" class="btn btn-secondary btn-sm" data-rotate-token="${escapeHtml(a.id)}">${a.hasBearerToken ? 'Rotate token' : 'Mint token'}</button>` : ''}
          ${!a.simulated && a.hasBearerToken ? `<button type="button" class="btn btn-ghost btn-sm" data-revoke-token="${escapeHtml(a.id)}">Revoke</button>` : ''}
          <button type="button" class="btn btn-ghost btn-sm" data-verify-card="${escapeHtml(a.id)}">Verify Card</button>
          ${!a.simulated ? `<button type="button" class="btn btn-ghost btn-sm btn-danger-text" data-remove-agent="${escapeHtml(a.id)}">Remove</button>` : ''}
        </div>
      </article>`;
  }).join('');

  for (const btn of els.agentRosterGrid.querySelectorAll('[data-context]')) {
    btn.addEventListener('click', () => openContext(state.agents.find((a) => a.id === btn.dataset.context)));
  }

  for (const btn of els.agentRosterGrid.querySelectorAll('[data-rotate-token]')) {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-rotate-token');
      try {
        const res = await apiJson(`/api/agents/${encodeURIComponent(id)}/token/rotate`, { method: 'POST', body: '{}' });
        revealToken(id, res.bearerToken);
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
        if (state.mintedSecret?.agentId === id) clearToken();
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
        const res = await apiJson(`/v1/agents/${encodeURIComponent(id)}/card`);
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
        if (state.mintedSecret?.agentId === id) clearToken();
        toast(`Removed ${id}`);
      } catch (err) {
        toast(err.message);
      }
    });
  }
}

/* --- A2A discovery and outbound policy --- */
const sectionKeys = ['includeBrief', 'includeBoard', 'includeAttachments'];
let discoveryRequest = 0;
let discovered = null;

function resetDiscovery() {
  discoveryRequest++;
  discovered = null;
  $('connectCardForm').hidden = true;
  $('cardAuth').value = '';
  $('discoverStatus').textContent = '';
  $('fetchCard').disabled = false;
}

$('discoverAgentBtn').addEventListener('click', () => {
  resetDiscovery();
  $('discoverDialog').showModal();
});
$('discoverDialog').addEventListener('close', resetDiscovery);
$('cardUrl').addEventListener('input', resetDiscovery);
$('discoverForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  resetDiscovery();
  const request = discoveryRequest;
  $('fetchCard').disabled = true;
  $('discoverStatus').textContent = 'Looking up card…';
  try {
    const url = $('cardUrl').value.trim();
    const result = await apiJson('/api/agents/discover-card', { method: 'POST', body: JSON.stringify({ url }) });
    if (request !== discoveryRequest || !$('discoverDialog').open) return;
    const { card, selectedInterface: endpoint, skills = [], warnings = [], authSchemes = [] } = result;
    if (!endpoint?.url || !['1.0', '0.3'].includes(endpoint.protocolVersion) || endpoint.protocolBinding !== 'JSONRPC') {
      $('discoverStatus').textContent = 'No supported A2A interface found.';
      return;
    }
    const target = new URL(endpoint.url);
    if (target.username || target.password || !['http:', 'https:'].includes(target.protocol)) throw new Error();
    const name = card.name || target.hostname;
    $('cardSummary').innerHTML = `
      <strong>${escapeHtml(name)}</strong>
      <p class="small">${escapeHtml(card.description || '')}</p>
      <div class="cluster"><span class="pill">A2A ${escapeHtml(endpoint.protocolVersion)}</span>
        <span class="pill">${escapeHtml(endpoint.protocolBinding)}</span></div>
      <code>${escapeHtml(endpoint.url)}</code>
      ${endpoint.tenant ? `<div class="muted small">Tenant: ${escapeHtml(endpoint.tenant)}</div>` : ''}
      <div class="muted small">Skills: ${escapeHtml(skills.map((s) => s.name || s.id).join(', ') || 'None listed')}</div>
      <div class="muted small">Auth: ${escapeHtml(authSchemes.join(', ') || 'None listed')}</div>
      ${warnings.map((w) => `<div class="alert alert-needs small">${escapeHtml(w)}</div>`).join('')}`;
    $('cardHandle').value = name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
    discovered = {
      name, description: card.description, skills,
      cardUrl: result.cardUrl, endpointUrl: endpoint.url,
      a2aVersion: endpoint.protocolVersion, a2aBinding: endpoint.protocolBinding,
      ...(endpoint.tenant ? { remoteTenant: endpoint.tenant } : {})
    };
    $('connectCardForm').hidden = false;
    $('discoverStatus').textContent = '';
  } catch {
    if (request === discoveryRequest) $('discoverStatus').textContent = 'Could not discover this card. Check the public URL and try again.';
  } finally {
    if (request === discoveryRequest) $('fetchCard').disabled = false;
  }
});

$('connectCardForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!discovered || $('connectCard').disabled) return;
  const id = $('cardHandle').value.trim();
  const authHeader = $('cardAuth').value.trim();
  $('cardAuth').value = '';
  if (state.agents.some((a) => a.id === id)) {
    $('discoverStatus').textContent = 'That handle is already registered. Choose a new one.';
    return;
  }
  if (authHeader && new URL(discovered.endpointUrl).protocol !== 'https:') {
    $('discoverStatus').textContent = 'Use HTTPS for credentials.';
    return;
  }
  const request = discoveryRequest;
  const payload = {
    ...discovered, id, createOnly: true, provider: 'custom', binding: 'a2a-http',
    contextPolicy: Object.fromEntries(sectionKeys.map((key) => [key, false])),
    ...(authHeader ? { authHeader } : {})
  };
  $('connectCard').disabled = true;
  $('discoverForm').inert = $('connectCardForm').inert = true;
  $('discoverStatus').textContent = 'Registering…';
  try {
    const res = await apiJson('/v1/agents/register', { method: 'POST', body: JSON.stringify(payload) });
    if (request !== discoveryRequest || !$('discoverDialog').open) return;
    $('discoverDialog').close();
    upsertAgent(res.agent);
    revealToken(res.agent.id, res.bearerToken);
    toast(`Registered ${res.agent.id}. Extra context is off.`);
  } catch {
    // Never display an upstream error that might include a submitted credential.
    if (request === discoveryRequest) $('discoverStatus').textContent = 'Registration failed. Check the endpoint and re-enter any credentials.';
  } finally {
    $('discoverForm').inert = $('connectCardForm').inert = false;
    $('connectCard').disabled = false;
  }
});

let contextPeer = null;
let previewRequest = 0;

function selectedPolicy() {
  return Object.fromEntries(sectionKeys.map((key) => [key, $(key).checked]));
}

function canSavePolicy() {
  return !Object.values(selectedPolicy()).some(Boolean) || (!$('previewResult').hidden && $('contextConsent').checked);
}

function resetPreview() {
  previewRequest++;
  $('previewResult').hidden = true;
  $('previewText').textContent = '';
  $('contextConsent').checked = false;
  $('previewContext').disabled = !$('previewRoom').value;
  $('saveContext').disabled = !canSavePolicy();
  $('contextStatus').textContent = $('previewRoom').value ? '' : 'Create a Room to preview and enable sharing. You can still turn off all sharing.';
}

function openContext(agent) {
  contextPeer = agent;
  $('contextPeer').textContent = `${agent.id} → ${agent.endpointUrl}`;
  for (const key of sectionKeys) $(key).checked = Boolean(agent.contextPolicy?.[key]);
  $('previewRoom').innerHTML = state.rooms.map((room) =>
    `<option value="${escapeHtml(room.id)}">${escapeHtml(room.brief?.goal || room.id)}</option>`).join('');
  resetPreview();
  $('contextDialog').showModal();
}

$('contextDialog').addEventListener('close', () => {
  contextPeer = null;
  $('contextForm').reset();
  resetPreview();
});
$('previewInputs').addEventListener('input', resetPreview);
$('contextConsent').addEventListener('change', () => { $('saveContext').disabled = !canSavePolicy(); });
$('previewContext').addEventListener('click', async () => {
  resetPreview();
  const request = previewRequest;
  const contextPolicy = selectedPolicy();
  const roomId = $('previewRoom').value;
  $('previewContext').disabled = true;
  $('contextStatus').textContent = 'Building preview…';
  try {
    const result = await apiJson(`/api/agents/${encodeURIComponent(contextPeer.id)}/context-preview`, {
      method: 'POST', body: JSON.stringify({ roomId, contextPolicy, sampleMessage: $('sampleMessage').value })
    });
    if (request !== previewRequest || !$('contextDialog').open) return;
    if (result.roomId !== roomId || result.agentId !== contextPeer.id || typeof result.previewText !== 'string'
        || sectionKeys.some((key) => result.contextPolicy?.[key] !== contextPolicy[key])) throw new Error();
    $('previewSummary').textContent = `${result.bytes} bytes · ${result.includedSections.join(', ')}`;
    $('previewText').textContent = result.previewText;
    $('consentRow').hidden = !Object.values(contextPolicy).some(Boolean);
    $('previewResult').hidden = false;
    $('contextStatus').textContent = 'Preview only. Nothing sent.';
  } catch {
    if (request === previewRequest) $('contextStatus').textContent = 'Preview unavailable. Check the Room and try again.';
  } finally {
    if (request === previewRequest) $('previewContext').disabled = false;
  }
});

$('contextForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!contextPeer || !canSavePolicy() || $('saveContext').disabled) return;
  const request = previewRequest;
  const id = contextPeer.id;
  const current = state.agents.find((a) => a.id === id);
  if (!current || current.endpointUrl !== contextPeer.endpointUrl) {
    $('contextStatus').textContent = 'The destination changed. Reopen the agent to review it.';
    return;
  }
  $('saveContext').disabled = true;
  $('contextForm').inert = true;
  try {
    const { agent } = await apiJson(`/api/agents/${encodeURIComponent(id)}/policy`, {
      method: 'PATCH', body: JSON.stringify({ contextPolicy: selectedPolicy(), consentConfirmed: $('contextConsent').checked })
    });
    if (request !== previewRequest || !$('contextDialog').open) return;
    if (agent?.id !== id) throw new Error();
    upsertAgent(agent);
    $('contextDialog').close();
    toast(`Saved sharing settings for ${id}`);
  } catch {
    if (request === previewRequest) {
      $('contextStatus').textContent = 'Could not save sharing settings. Try again.';
      $('saveContext').disabled = !canSavePolicy();
    }
  } finally {
    $('contextForm').inert = false;
  }
});

els.openRegisterBtn.addEventListener('click', () => els.registerDialog.showModal());

els.registerAgentForm.addEventListener('submit', (ev) => {
  ev.preventDefault();
  const fd = new FormData(els.registerAgentForm);
  const endpointUrl = String(fd.get('endpointUrl') || '').trim();
  const payload = {
    id: String(fd.get('id') || '').trim(),
    harness: String(fd.get('harness') || ''),
    provider: String(fd.get('provider') || 'custom'),
    model: String(fd.get('model') || '').trim() || null,
    workspace: String(fd.get('workspace') || '').trim() || null,
    binding: endpointUrl ? 'a2a-http' : 'mcp',
    ...(endpointUrl ? { endpointUrl } : {}),
    policy: {
      requireHumanApproval: Boolean(fd.get('requireHumanApproval'))
    }
  };
  registerAgent(payload, ev.submitter);
});

async function registerAgent(payload, button) {
  button.disabled = true;
  const user = state.currentUser;
  try {
    const res = await apiJson('/v1/agents/register', { method: 'POST', body: JSON.stringify(payload) });
    if (user !== state.currentUser || els.workspace.hidden) return;
    els.registerDialog.close();
    els.registerAgentForm.reset();
    revealToken(res.agent.id, res.bearerToken);
    toast(`Registered ${res.agent.id} and minted one-time token`);
  } catch (err) {
    toast(err.message);
  } finally {
    button.disabled = false;
  }
}

function isPushReadyAgent(agent) {
  return Boolean(agent && agent.binding === 'a2a-http');
}

function syncNewRoomAutoStart() {
  const row = $('newRoomAutoStartRow');
  if (!row) return;
  const selectedIds = [els.newRoomAgentA.value, els.newRoomAgentB.value].filter(Boolean);
  const anyPushReady = selectedIds.some((id) => isPushReadyAgent(state.agents.find((a) => a.id === id)));
  row.hidden = !anyPushReady;
}

/* --- New Room Modal --- */
function renderRoomChoices() {
  const agents = visibleAgents(els.newRoomShowDemoAgents);
  const options = agents.map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.id)} (${a.simulated ? 'Demo · ' : ''}${escapeHtml(a.deliveryMode || (isPushReadyAgent(a) ? 'A2A v1.0' : 'MCP 2026-07-28'))})</option>`).join('');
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
  syncNewRoomAutoStart();
}

els.newRoomAgentA?.addEventListener('change', syncNewRoomAutoStart);
els.newRoomAgentB?.addEventListener('change', syncNewRoomAutoStart);

function openNewRoomModal() {
  if (state.overlay) setPanel(state.overlay, false);
  renderRoomChoices();
  const hint = $('newRoomDefaultsHint');
  if (hint) {
    hint.hidden = !(String(state.settings.defaultInstructions || '').trim() || String(state.settings.defaultContext || '').trim());
  }
  els.newRoomDialog.showModal();
}

els.newRoomBtn.addEventListener('click', openNewRoomModal);

els.newRoomForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const fd = new FormData(els.newRoomForm);
  const participants = Array.from(new Set([fd.get('participantA'), fd.get('participantB')].filter(Boolean)));
  const autoStartRow = $('newRoomAutoStartRow');
  const autoStart = Boolean(autoStartRow && !autoStartRow.hidden && $('newRoomAutoStart')?.checked);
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
        },
        ...(autoStart ? { autoStart: true } : {})
      })
    });
    els.newRoomDialog.close();
    els.newRoomForm.reset();
    $('launchGoal').value = '';
    upsertRoom(created);
    location.hash = `#room/${encodeURIComponent(created.id)}`;
    toast(autoStart ? 'Room created — live conversation started' : 'Room created');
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
  els.labOauthUrl.textContent = `${location.origin}/.well-known/oauth-authorization-server`;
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
  if (els.workspace.hidden || document.querySelector('dialog[open]')) return;
  if (event.key === 'Escape') {
    if ($('roomMenu').open) $('roomMenu').open = false;
    else if (state.overlay) setPanel(state.overlay, false);
    return;
  }
  if (state.overlay) return;
  const tag = document.activeElement?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || document.activeElement?.isContentEditable) return;
  if (event.key === 'Enter' && ['BUTTON', 'A', 'SUMMARY'].includes(tag)) return;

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
      setPanel('details', true);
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
  disconnectObserverSocket();
  const generation = state.observerGeneration;
  try {
    const snap = await loadOperatorSnapshot(generation);
    if (!snap || generation !== state.observerGeneration) return;
    showWorkspace(snap.operator?.email || state.currentUser?.email || null);
    syncRoute();
    connectObserverSocket();
  } catch {
    if (generation === state.observerGeneration) showAuthGate({ error: 'Could not load Studio. Reload to retry.' });
  }
}

async function init() {
  try {
    const cfgRes = await fetch('/api/auth-config');
    const authCfg = await cfgRes.json();
    state.authRequired = Boolean(authCfg.authRequired);
    window.matchMedia('(max-width: 1080px)').addEventListener('change', () => {
      state.overlay = null;
      if (!els.workspace.hidden) renderPanels();
    });
    setInterval(() => {
      const room = getActiveRoom();
      if (!els.workspace.hidden && room) renderProgress(room);
    }, 15000);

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
