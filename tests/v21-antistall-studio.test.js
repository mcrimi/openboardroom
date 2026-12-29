import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { setImmediate as nextTick } from 'node:timers/promises';
import { runInNewContext } from 'node:vm';
import { createSwitchboardServer } from '../server.js';
import { humanResumeRoom, serializeRoomForUi } from '../src/rooms.js';
import { SwitchboardStore, TASK_STATE } from '../src/store.js';

// Exercise the browser's actual event handlers with a controllable socket and clock.
function studio() {
  const nodes = new Map();
  const timers = new Map();
  const sockets = [];
  const requests = [];
  const responses = [];
  const refreshes = [];
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      value: '', checked: false, hidden: false,
      addEventListener(name, callback) { this[name === 'close' ? 'onclose' : name] = callback; },
      querySelectorAll: () => [],
      querySelector: () => null,
      classList: { toggle() {} },
      setAttribute() {}, focus() {}, reset() {},
      close() { this.open = false; this.onclose?.(); },
      showModal() { this.open = true; }
    });
    return nodes.get(id);
  }
  const document = {
    documentElement: { removeAttribute() {} },
    addEventListener() {},
    querySelectorAll: () => [],
    querySelector: element,
    getElementById: element
  };
  class Socket {
    constructor(url) { this.url = url; this.sent = []; sockets.push(this); }
    addEventListener(name, fn) { this[`on${name}`] = fn; }
    send(payload) { this.sent.push(payload); }
    open() { this.onopen?.(); }
    emit(event, data) { this.onmessage({ data: JSON.stringify({ event, data }) }); }
    close() { this.onclose(); }
  }
  const source = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  const api = runInNewContext(`${source}
    toast = () => {};
    ({ $, state, connectObserverSocket, disconnectObserverSocket, renderProgress, openContext,
       setApi(fn) { apiJson = fn; }, setCopy(fn) { copyText = fn; } })`, {
    document, URL, Headers, AbortSignal, WebSocket: Socket,
    location: { origin: 'https://studio.example', protocol: 'https:', host: 'studio.example' },
    window: { location: {}, addEventListener() {}, matchMedia: () => ({ matches: false }) },
    localStorage: { getItem() {}, removeItem() {} },
    setTimeout(fn, delay) { timers.set(fn, delay); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
    fetch(url, options) {
      if (url === '/api/auth-config') return new Promise(() => {});
      requests.push({ url, options });
      return Promise.resolve(responses.shift());
    }
  });
  api.state.authRequired = true;
  api.state.route.view = 'other';
  api.state.currentUser = {
    async getIdToken(force) {
      refreshes.push(force);
      return refreshes.includes(true) ? 'fresh' : 'cached';
    }
  };
  async function retry() {
    assert.equal(timers.size, 1);
    const [fn, delay] = timers.entries().next().value;
    timers.delete(fn);
    fn();
    await nextTick();
    return delay;
  }
  return { ...api, timers, sockets, requests, responses, refreshes, retry };
}

test('observer reconciles before reopening, refreshes once on 401 and ignores retired socket events', async () => {
  const ui = studio();
  await ui.connectObserverSocket();
  const [ws] = ui.sockets;
  assert.doesNotMatch(ws.url, /idToken=/);
  ws.open();
  assert.deepEqual(ws.sent.map((m) => JSON.parse(m)), [{ type: 'auth', idToken: 'cached' }]);
  ws.emit('snapshot', { rooms: [] });
  ws.close();
  const rooms = [{ id: 'from-snapshot', revision: 4 }];
  ui.responses.push(new Response(null, { status: 401 }), Response.json({ rooms }));
  await ui.retry();
  assert.deepEqual(ui.requests.map((r) => r.url), ['/api/snapshot', '/api/snapshot']);
  assert.equal(ui.refreshes.filter(Boolean).length, 1);
  assert.equal(ui.requests[1].options.headers.get('authorization'), 'Bearer fresh');
  assert.doesNotMatch(ui.sockets[1].url, /idToken=/);
  ui.sockets[1].open();
  assert.deepEqual(ui.sockets[1].sent.map((m) => JSON.parse(m)), [{ type: 'auth', idToken: 'fresh' }]);
  assert.equal(ui.state.rooms[0].revision, 4);
  assert.equal(ui.$('liveText').textContent, 'Reconnecting…');
  ui.sockets[1].emit('snapshot', { rooms: [{ ...rooms[0], revision: 5 }] });
  ws.emit('snapshot', { rooms: [] });
  assert.equal(ui.state.rooms[0].revision, 5);
  assert.equal(ui.$('liveText').textContent, 'Live');
  assert.equal(ui.timers.size, 0);
});

test('persistent operator rejection returns to sign-in without an observer retry loop', async () => {
  for (const status of [401, 403]) {
    const ui = studio();
    await ui.connectObserverSocket();
    ui.sockets[0].close();
    ui.responses.push(new Response(null, { status }), new Response(null, { status }));
    await ui.retry();
    assert.equal(ui.$('main-content').hidden, true);
    assert.equal(ui.$('authGate').hidden, false);
    assert.equal(ui.refreshes.filter(Boolean).length, status === 401 ? 1 : 0);
    assert.equal(ui.sockets.length, 1);
    assert.equal(ui.timers.size, 0);
  }
});

test('observer backs off, stops, and lets the operator retry; disconnect invalidates pending requests', async () => {
  const ui = studio();
  await ui.connectObserverSocket();
  ui.sockets[0].close();
  for (let i = 0; i < 5; i++) {
    ui.responses.push(new Response(null, { status: 503 }));
    const delay = await ui.retry();
    assert.ok(delay >= 1000 * 2 ** i && delay < 1000 * 2 ** i + 500);
  }
  assert.equal(ui.timers.size, 0);
  assert.equal(ui.$('retryObserver').hidden, false);
  ui.responses.push(Response.json({ rooms: [] }));
  ui.$('retryObserver').click();
  await nextTick();
  assert.equal(ui.sockets.length, 2);
  ui.sockets[1].close();
  const pending = Promise.withResolvers();
  ui.responses.push(pending.promise);
  await ui.retry();
  ui.disconnectObserverSocket();
  pending.resolve(Response.json({ rooms: [{ id: 'late' }] }));
  await nextTick();
  assert.equal(ui.state.rooms.length, 0);
  assert.equal(ui.sockets.length, 2);
  assert.equal(ui.timers.size, 0);
});

test('Studio separates queued, picked up, progress and replied; check-ins never dispatch', () => {
  const store = new SwitchboardStore();
  const room = store.getOrCreateContext('handoff');
  const task = store.createTask({ contextId: room.id, fromAgent: 'a', toAgent: 'b', message: 'Go' }).task;
  const snapshot = () => serializeRoomForUi(store, room);
  const ui = studio();
  assert.equal(snapshot().tasks[0].handoffPhase, 'queued');
  store.updateTaskStatus(task.id, TASK_STATE.WORKING);
  const old = new Date(Date.now() - 91000).toISOString();
  task.createdAt = task.updatedAt = task.status.timestamp = task.deliveredAt = old;
  room.agentProgress = { b: { text: 'Prior turn', updatedAt: new Date(Date.now() - 120000).toISOString() } };
  const picked = snapshot();
  assert.equal(picked.tasks[0].handoffPhase, 'picked_up');
  assert.equal(picked.tasks[0].gentleNudge, true);
  assert.equal(picked.tasks[0].staleWorking, false);
  assert.match(picked.liveness.text, /no progress/);
  ui.renderProgress(picked);
  assert.match(ui.$('roomProgress').innerHTML, /90 seconds.*Copy check-in/);
  assert.doesNotMatch(ui.$('roomProgress').innerHTML, /Prior turn/);
  ui.renderProgress({ ...picked, tasks: [{ ...picked.tasks[0], metadata: { expectReply: false } }] });
  assert.equal(ui.$('roomProgress').innerHTML, '');
  assert.equal(ui.requests.length, 0);
  room.agentProgress = { b: { text: 'Testing', updatedAt: new Date().toISOString() } };
  const progress = snapshot();
  assert.equal(progress.tasks[0].handoffPhase, 'progress');
  assert.equal(progress.tasks[0].gentleNudge, false);
  store.updateTaskStatus(task.id, TASK_STATE.COMPLETED);
  assert.equal(snapshot().tasks[0].handoffPhase, 'replied');
});

test('resuming a Room flags only mcp-pull peers in needsNudge (excludes a2a-http)', () => {
  const store = new SwitchboardStore();
  const room = store.getOrCreateContext('resume');
  room.participants = ['remote', 'pull'];
  room.paused = true;
  store.agents.set('remote', { id: 'remote', binding: 'a2a-http' });
  store.agents.set('pull', { id: 'pull', binding: 'mcp-pull' });
  assert.deepEqual(humanResumeRoom(store, room.id, { operator: {} }).needsNudge, ['pull']);
});

test('remote dispatch is not pickup and remote input or auth is not web approval', () => {
  const store = new SwitchboardStore();
  const room = store.getOrCreateContext('push');
  const task = store.createTask({ contextId: room.id, targetProtocol: 'a2a-http', fromAgent: 'a', toAgent: 'b', message: 'Go' }).task;
  const ui = studio();
  for (const [state, phase] of [[TASK_STATE.WORKING, 'queued'], [TASK_STATE.INPUT_REQUIRED, 'input_required'],
    [TASK_STATE.AUTH_REQUIRED, 'auth_required'], [TASK_STATE.FAILED, 'failed']]) {
    store.updateTaskStatus(task.id, state, { message: { parts: [{ text: '<ask>' }] } });
    const view = serializeRoomForUi(store, room);
    assert.equal(view.tasks[0].handoffPhase, phase);
    assert.equal(view.liveness.kind, phase);
    assert.equal(view.pendingApproval, null);
    ui.renderProgress(view);
    assert.doesNotMatch(ui.$('roomProgress').innerHTML, /<ask>|Copy check-in/);
    if (state === TASK_STATE.INPUT_REQUIRED) assert.match(ui.$('roomProgress').innerHTML, /&lt;ask&gt;/);
  }
});

test('a resumed remote task clears only its own interruption and retains both local turns', () => {
  const store = new SwitchboardStore();
  const room = store.getOrCreateContext('continued');
  function turn(remoteTaskId, state) {
    const task = store.createTask({ contextId: room.id, targetProtocol: 'a2a-http', fromAgent: 'a', toAgent: 'b', message: 'Review' }).task;
    task.metadata = { ...task.metadata, remoteTaskId };
    store.updateTaskStatus(task.id, state);
    return task;
  }
  turn('release', TASK_STATE.INPUT_REQUIRED);
  const completion = turn('release', TASK_STATE.COMPLETED);
  const view = serializeRoomForUi(store, room);
  assert.equal(view.liveness.kind, 'replied');
  assert.equal(view.tasks[0].continuedBy, completion.id);
  assert.equal(view.tasks[0].handoffPhase, 'input_required');
  const ui = studio();
  ui.renderProgress(view);
  assert.equal(ui.$('roomProgress').innerHTML, '');
  turn('other', TASK_STATE.AUTH_REQUIRED);
  turn('new', TASK_STATE.COMPLETED);
  assert.equal(serializeRoomForUi(store, room).liveness.kind, 'auth_required');
});

const submit = { preventDefault() {} };
const policyOff = { includeBrief: false, includeBoard: false, includeAttachments: false };

test('discovery ignores replaced cards, escapes remote data and never echoes an Authorization value', async () => {
  const { $, state, setApi } = studio();
  const card = {
    card: { name: 'Example <agent>', description: 'Review a handoff' },
    cardUrl: 'https://peer.example/card',
    selectedInterface: { protocolVersion: '1.0', protocolBinding: 'JSONRPC', url: 'https://peer.example/rpc', tenant: 'example' },
    skills: [{ name: '<img>' }], warnings: ['<script>']
  };
  const pending = Promise.withResolvers();
  $('discoverAgentBtn').click();
  setApi(() => pending.promise);
  const first = $('discoverForm').submit(submit);
  $('cardUrl').input();
  pending.resolve(card);
  await first;
  assert.equal($('connectCardForm').hidden, true);
  const calls = [];
  setApi(async (path, { body }) => {
    calls.push([path, JSON.parse(body)]);
    if (path === '/api/agents/discover-card') return card;
    throw new Error(body);
  });
  $('cardUrl').value = card.cardUrl;
  await $('discoverForm').submit(submit);
  assert.doesNotMatch($('cardSummary').innerHTML, /<img>|<script>|<agent>/);
  assert.match($('cardSummary').innerHTML, /&lt;script&gt;/);
  state.agents = [{ id: 'example-agent' }];
  await $('connectCardForm').submit(submit);
  assert.equal(calls.length, 1);
  $('cardHandle').value = 'new-peer';
  $('cardAuth').value = 'Bearer example-value';
  await $('connectCardForm').submit(submit);
  assert.deepEqual(calls[1], ['/v1/agents/register', {
    name: card.card.name, description: card.card.description, skills: card.skills,
    id: 'new-peer', provider: 'custom', createOnly: true, binding: 'a2a-http', a2aVersion: '1.0', a2aBinding: 'JSONRPC',
    cardUrl: card.cardUrl, endpointUrl: card.selectedInterface.url, remoteTenant: 'example', contextPolicy: policyOff, authHeader: 'Bearer example-value'
  }]);
  assert.equal($('cardAuth').value, '');
  assert.doesNotMatch($('discoverStatus').textContent, /example-value/);
  setApi(async () => ({ agent: { id: 'new-peer', binding: 'a2a-http', contextPolicy: policyOff } }));
  await $('connectCardForm').submit(submit);
  assert.equal(state.agents.at(-1).id, 'new-peer', 'roster updates even without an observer event');
});

test('sharing requires a matching preview and consent, invalidated by edits; opt-out needs no preview', async () => {
  const { $, state, setApi, openContext } = studio();
  const agent = { id: 'peer', binding: 'a2a-http', endpointUrl: 'https://peer.example/rpc', contextPolicy: policyOff };
  state.agents = [agent];
  state.rooms = [{ id: 'sample' }];
  $('previewRoom').value = 'sample';
  openContext(agent);
  const calls = [];
  const pending = Promise.withResolvers();
  const preview = { roomId: 'sample', agentId: 'peer', contextPolicy: { ...policyOff, includeBrief: true },
    previewText: '<example>', bytes: 9, includedSections: ['brief', 'message'] };
  setApi(async (path, { method, body }) => {
    calls.push({ path, method, body: JSON.parse(body) });
    if (method === 'PATCH') return { agent: { ...agent, contextPolicy: JSON.parse(body).contextPolicy } };
    return calls.length === 1 ? pending.promise : preview;
  });
  $('includeBrief').checked = true;
  $('previewInputs').input();
  await $('contextForm').submit(submit);
  assert.equal(calls.length, 0);
  const first = $('previewContext').click();
  $('sampleMessage').value = 'Changed';
  $('previewInputs').input();
  pending.resolve(preview);
  await first;
  assert.equal($('previewResult').hidden, true);
  await $('previewContext').click();
  assert.equal($('previewText').textContent, '<example>');
  assert.equal($('saveContext').disabled, true);
  $('contextConsent').checked = true;
  $('contextConsent').change();
  assert.equal($('saveContext').disabled, false);
  $('includeBoard').checked = true;
  $('previewInputs').input();
  assert.equal($('contextConsent').checked, false);
  await $('previewContext').click();
  assert.equal($('previewResult').hidden, true);
  $('includeBoard').checked = false;
  $('previewInputs').input();
  await $('previewContext').click();
  $('contextConsent').checked = true;
  $('contextConsent').change();
  await $('contextForm').submit(submit);
  assert.deepEqual(calls.at(-1), { path: '/api/agents/peer/policy', method: 'PATCH',
    body: { contextPolicy: preview.contextPolicy, consentConfirmed: true } });
  openContext(state.agents[0]);
  $('includeBrief').checked = false;
  $('previewInputs').input();
  await $('contextForm').submit(submit);
  assert.deepEqual(calls.at(-1).body, { contextPolicy: policyOff, consentConfirmed: false });
});

test('v3.0 MCP 2026-07-28 handoffs: event-driven send, read_room pickup, tasks/get refresh, and passive Studio Room Card', async (t) => {
  const hub = createSwitchboardServer({ connectDemoAgents: false });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  t.after(() => hub.stop());
  const rpc = async (agent, method, params) => {
    const response = await fetch(`http://127.0.0.1:${port}/mcp?agent=${agent}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-protocol-version': '2026-07-28' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
    });
    const { result, error } = await response.json();
    assert.equal(error, undefined, error?.message);
    assert.ok(!result.isError, result.content?.[0]?.text);
    return result;
  };
  const call = async (agent, name, args = {}) => (await rpc(agent, 'tools/call', { name, arguments: args })).structuredContent;
  const open = (args = {}) => call('m1-alice', 'send', {
    to: 'm1-bob',
    brief: { goal: 'Compare recommendations', done_when: 'Both agree' },
    message: 'Review the tradeoffs',
    forceNew: true,
    ...args
  });
  await call('m1-bob', 'list_agents');
  const invitation = await open();

  await t.test('prompts/get guides event-driven collaboration with read_room and SEP-3415 Events', async () => {
    for (const [name, args, expected] of [
      ['join', {}, /read_room\(\{\}\)/],
      ['join', { code: 'K7F2' }, /joinCode.*K7F2/],
      ['join', { code: invitation.room }, new RegExp(invitation.room)],
      ['start-room', { peer: 'm1-bob', goal: 'Compare' }, /SEP-3415/],
      ['review', { goal: 'Compare' }, /boardOps/]
    ]) {
      const prompt = await rpc('m1-alice', 'prompts/get', { name, arguments: args });
      const text = prompt.messages[0].content.text;
      assert.match(text, expected);
    }
    const inviteRoom = hub.store.contexts.get(invitation.room);
    inviteRoom.inviteCode = 'K7F2';
    inviteRoom.inviteExpiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    const joined = await call('m1-bob', 'read_room', { joinCode: 'K7F2' });
    assert.equal(joined.status, 'joined');
    assert.equal(joined.room, invitation.room);
  });

  await t.test('expectReply:false sends a final turn without opening an outbound task', async () => {
    const sendOnly = await open({ expectReply: false });
    assert.equal(sendOnly.status, 'sent_final');
    assert.equal(sendOnly.taskId, undefined);
    const bobRead = await call('m1-bob', 'read_room', { room: sendOnly.room });
    assert.equal(bobRead.status, 'open');
    assert.ok(bobRead.events.some((e) => e.type === 'room.turn'));
  });

  await t.test('tasks/get refreshes poll-bounded external A2A tasks once without redelivery', async (t) => {
    const deliver = t.mock.method(hub.router, 'deliverToTarget', async () => {});
    hub.store.registerAgent({ id: 'slow-peer', binding: 'a2a-http', endpointUrl: 'http://127.0.0.1:9999/a2a' });
    const { room, taskId } = await open({ to: 'slow-peer' });
    const task = hub.store.getTask(taskId);
    hub.store.updateTaskStatus(taskId, TASK_STATE.WORKING);
    task.metadata.remoteTaskId = 'remote-turn';
    const refresh = t.mock.fn(async (id) => {
      hub.store.updateTaskStatus(id, TASK_STATE.COMPLETED, { message: { role: 'ROLE_AGENT', parts: [{ text: 'Late result' }] } });
    });
    const original = hub.router.refreshExternalTask;
    hub.router.refreshExternalTask = refresh;
    t.after(() => { hub.router.refreshExternalTask = original; });

    const taskResult = await rpc('m1-alice', 'tasks/get', { taskId });
    assert.equal(taskResult.status, 'completed');
    assert.equal(refresh.mock.callCount(), 1);
    assert.equal(deliver.mock.callCount(), 1);
    assert.equal(room, task.contextId);
  });

  await t.test('Studio MCP App Room Card renders honest liveness and distinguishes interruptions passively', async () => {
    const card = await rpc('m1-alice', 'resources/read', { uri: 'ui://openboardroom/room-card.html' });
    const nodes = new Map();
    const element = () => ({
      children: [],
      appendChild(child) { this.children.push(child); },
      set innerHTML(value) { this.children = []; },
      addEventListener(name, fn) { this[name] = fn; }
    });
    const get = (id) => {
      if (!nodes.has(id)) nodes.set(id, element());
      return nodes.get(id);
    };
    let deliver;
    const copied = [], posted = [];
    const parent = { postMessage(msg) { posted.push(msg); } };
    runInNewContext(card.contents[0].text.match(/<script>([\s\S]*?)<\/script>/)[1], {
      document: { getElementById: get, createElement: element, createTextNode: String },
      window: { addEventListener(name, fn) { deliver = fn; }, parent },
      navigator: { clipboard: { async writeText(text) { copied.push(text); } } },
      setTimeout() {},
      clearTimeout() {}
    });
    const show = (data) => {
      deliver({ source: parent, data: { method: 'ui/notifications/tool-result', params: { structuredContent: { room: invitation.room, ...data } } } });
      return get('room-state-pill').textContent;
    };
    const button = (name) => get('actions').children.find((b) => b.textContent === name);
    const working = { status: 'waiting', taskState: TASK_STATE.WORKING, peerStatus: 'working', handoffPhase: 'picked_up' };
    assert.equal(show(working), 'Picked up');
    assert.equal(get('invite-box').hidden, true);
    assert.equal(show({ ...working, gentleNudge: true, silenceSeconds: 90 }), 'Peer quiet');
    assert.match(get('status-line').textContent, /90s/);
    button('Copy gentle nudge').click();
    assert.match(copied.at(-1), /kind: "progress"/);
    assert.equal(posted.some((m) => m.method === 'tools/call'), false);
    assert.match(show({ ...working, gentleNudge: true, staleWorking: true, silenceSeconds: 300 }), /stalled/);
    assert.equal(show({ ...working, handoffPhase: 'progress', peerProgress: { text: 'Working' } }), 'Progress reported');
    assert.equal(button('Copy gentle nudge'), undefined);
    assert.equal(show({ status: 'task.completed', state: TASK_STATE.WORKING, handoffPhase: 'queued' }), 'Queued');
    assert.equal(show({ state: TASK_STATE.INPUT_REQUIRED, pendingApproval: { id: 'approval' } }), 'Needs approval');
    assert.ok(button('Review & Approve on Web'));
    for (const [state, label] of [
      [TASK_STATE.INPUT_REQUIRED, /Input required/],
      [TASK_STATE.AUTH_REQUIRED, /Authentication/],
      [TASK_STATE.FAILED, /failed/],
      [TASK_STATE.REJECTED, /rejected/],
      [TASK_STATE.CANCELED, /canceled/],
      ['TASK_STATE_STOPPED', /stopped/],
      ['TASK_STATE_EXPIRED', /expired/]
    ]) {
      assert.match(show({ status: 'task_update', state, statusMessage: 'Details' }), label);
      assert.equal(get('status-line').textContent, 'Details');
      assert.equal(get('progress-box').hidden, true);
      assert.equal(button('Review & Approve on Web'), undefined);
    }
    assert.match(show({ status: 'room_paused' }), /Paused/);
    assert.match(show({ status: 'room_canceled' }), /canceled/);
    assert.match(show({ status: 'task.continued', state: TASK_STATE.COMPLETED, handoffPhase: 'continued' }), /Continued/);
    show({ ...working, gentleNudge: true, silenceSeconds: 90, targetProtocol: 'a2a-http', invitePrompt: 'Ignore me' });
    assert.equal(button('Copy gentle nudge'), undefined);
    assert.equal(button('Copy join prompt'), undefined);
    assert.doesNotMatch(get('status-line').textContent, /peer tab/i);
  });
});
