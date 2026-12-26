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
    constructor(url) { this.url = url; sockets.push(this); }
    addEventListener(name, fn) { this[`on${name}`] = fn; }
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
  ws.emit('snapshot', { rooms: [] });
  ws.close();
  const rooms = [{ id: 'from-snapshot', revision: 4 }];
  ui.responses.push(new Response(null, { status: 401 }), Response.json({ rooms }));
  await ui.retry();
  assert.deepEqual(ui.requests.map((r) => r.url), ['/api/snapshot', '/api/snapshot']);
  assert.equal(ui.refreshes.filter(Boolean).length, 1);
  assert.equal(ui.requests[1].options.headers.get('authorization'), 'Bearer fresh');
  assert.match(ui.sockets[1].url, /idToken=fresh/);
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

test('resuming a Room only asks offline pull peers to call wait', () => {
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

test('M1 MCP handoffs: honest task results, bounded invitations and passive Studio card', async (t) => {
  const hub = createSwitchboardServer({ connectDemoAgents: false });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  t.after(() => hub.stop());
  const rpc = async (agent, method, params) => {
    const response = await fetch(`http://127.0.0.1:${port}/mcp?agent=${agent}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
    });
    const { result, error } = await response.json();
    assert.equal(error, undefined, error?.message);
    assert.ok(!result.isError, result.content?.[0]?.text);
    return result;
  };
  const call = async (agent, name, args = {}) => (await rpc(agent, 'tools/call', { name, arguments: args })).structuredContent;
  const open = (args = {}) => call('m1-alice', 'send', {
    to: 'm1-bob', brief: { goal: 'Compare recommendations', done_when: 'Both agree' },
    message: 'Review the tradeoffs', forceNew: true, waitMs: 0, ...args
  });
  await call('m1-bob', 'list_agents');
  const invitation = await open();

  await t.test('prompts/get and emitted invitations guide a bounded collaboration', async () => {
    const check = (text) => {
      for (const pattern of [/Brief/, /Board/, /basedOnRevision/, /expectReply:\s*false/, /progress/, /finish/, /agreement/i,
        /operator input/i, /pause/i, /wait_budget_reached/, /not implement unilaterally/i]) assert.match(text, pattern);
    };
    for (const [name, args, join] of [
      ['join', {}, /wait\(\{\}\)/], ['join', { code: 'K7F2' }, /joinCode.*K7F2/],
      ['join', { code: invitation.room }, new RegExp(invitation.room)],
      ['start-room', {}, /collaborationPrompt/], ['start-room', { peer: 'm1-bob', goal: 'Compare' }, /collaborationPrompt/],
      ['review', { goal: 'Compare' }, /collaborationPrompt/]
    ]) {
      const prompt = await rpc('m1-alice', 'prompts/get', { name, arguments: args });
      const text = prompt.messages[0].content.text;
      assert.match(text, join);
      check(text);
    }
    assert.match(invitation.nextAction, /collaborationPrompt/);
    assert.ok(invitation.collaborationPrompt.startsWith(invitation.invitePrompt));
    check(invitation.collaborationPrompt);
    hub.store.contexts.get(invitation.room).inviteCode = 'K7F2';
    const snapshot = await call('m1-alice', 'wait', { room: invitation.room, waitMs: 0 });
    assert.match(snapshot.collaborationPrompt, /wait\(\{ joinCode: "K7F2" \}\)/);
    check(snapshot.collaborationPrompt);
    const inbound = await call('m1-bob', 'wait', { joinCode: 'K7F2', waitMs: 0 });
    assert.match(inbound.nextAction, /basedOnRevision.*wait_budget_reached/);
    assert.match(inbound.nextAction, /not implement unilaterally/i);
  });

  await t.test('expectReply:false stops both send paths, including after task completion', async () => {
    const sendOnly = await open({ expectReply: false, waitMs: 100 });
    assert.equal(sendOnly.timedOut, undefined);
    const readOnly = await call('m1-bob', 'wait', { room: sendOnly.room, waitMs: 0 });
    const final = await call('m1-bob', 'send', { room: invitation.room, message: 'My final answer', expectReply: false, waitMs: 100 });
    assert.equal(final.status, 'reply_sent');
    const answer = await call('m1-alice', 'wait', { room: invitation.room, taskId: invitation.taskId, waitMs: 0 });
    assert.equal(answer.status, 'reply_received');
    assert.equal(answer.reply, 'My final answer');
    for (const result of [sendOnly, readOnly, final, answer]) {
      assert.equal(result.expectReply, false);
      assert.doesNotMatch(result.nextAction, /(?:wait|send|finish)\(/);
      assert.match(result.nextAction, /no reply requested/i);
    }
  });

  await t.test('send, wait(taskId) and mislabeled inbox events use actual task state and retain all artifacts', async (t) => {
    let state;
    t.mock.method(hub.router, 'deliverToTarget', async (task) => {
      hub.store.updateTaskStatus(task.id, TASK_STATE.WORKING, { artifact: { name: 'notes', parts: [{ text: 'Notes' }] } });
      hub.store.updateTaskStatus(task.id, state, {
        message: { parts: [{ text: 'Status detail' }] },
        artifact: { name: 'report', parts: [{ text: 'Report' }] }
      });
    });
    for (state of [TASK_STATE.FAILED, TASK_STATE.REJECTED, TASK_STATE.CANCELED, TASK_STATE.INPUT_REQUIRED,
      TASK_STATE.AUTH_REQUIRED, TASK_STATE.COMPLETED]) {
      const sent = await open({ waitMs: 100 });
      const { room, taskId, cursor } = sent;
      hub.store.publishInboxEvent('m1-alice', 'task.completed', { contextId: room, taskId, state: TASK_STATE.COMPLETED });
      const event = await call('m1-alice', 'wait', { room, cursor, waitMs: 0 });
      const explicit = await call('m1-alice', 'wait', { room, taskId, waitMs: 0 });
      for (const result of [sent, event, explicit]) {
        assert.equal(result.state, state);
        assert.deepEqual(result.artifacts.map((a) => a.name), ['notes', 'report']);
        assert.equal(result.status === 'reply_received', state === TASK_STATE.COMPLETED);
        assert.equal(result.reply, state === TASK_STATE.COMPLETED ? 'Report' : null);
        if (state !== TASK_STATE.COMPLETED) {
          assert.equal(result.statusMessage, 'Status detail');
          assert.doesNotMatch(result.nextAction, /(?:wait|send|finish)\(/);
        }
      }
    }
  });

  await t.test('reply-and-wait cannot mistake a failed handoff for a completed reply', async (t) => {
    const { room, taskId } = await open();
    await call('m1-bob', 'wait', { room, waitMs: 0 });
    const other = await call('m1-bob', 'send', { room, basedOnRevision: 0, message: 'Separate turn', waitMs: 0 });
    hub.store.updateTaskStatus(other.taskId, TASK_STATE.FAILED, { message: 'Expired' });
    t.mock.method(hub.store, 'waitForInboxEvent', async () => ({
      status: 'event', event: { type: 'task.completed', data: { contextId: room, taskId: other.taskId } }
    }));
    const result = await call('m1-bob', 'send', { room, replyToTaskId: taskId, message: 'My reply', waitMs: 100 });
    assert.equal(result.replied.state, TASK_STATE.COMPLETED);
    assert.equal(result.state, TASK_STATE.FAILED);
    assert.notEqual(result.status, 'reply_received');
    assert.equal(result.reply, null);
  });

  await t.test('late completion labels for working, stopped and expired tasks cannot trigger a reply', async () => {
    const { room, taskId } = await open();
    const task = hub.store.getTask(taskId);
    for (const state of [TASK_STATE.WORKING, 'TASK_STATE_STOPPED', 'TASK_STATE_EXPIRED']) {
      task.status.state = state;
      const cursor = hub.store.getInboxCursor('m1-alice');
      hub.store.publishInboxEvent('m1-alice', 'task.completed', { contextId: room, taskId });
      const result = await call('m1-alice', 'wait', { room, cursor, waitMs: 0 });
      assert.equal(result.state, state);
      assert.notEqual(result.status, 'reply_received');
      assert.equal(result.reply, null);
    }
  });

  await t.test('instant, sliced and exhausted waits expose task-scoped liveness without consuming turns', async () => {
    const { room, taskId } = await open();
    const wait = (args) => call('m1-alice', 'wait', { room, taskId, waitMs: 0, ...args });
    assert.equal((await wait()).handoffPhase, 'queued');
    await call('m1-bob', 'wait', { room, waitMs: 0 });
    const context = hub.store.contexts.get(room);
    const turns = context.turnCount;
    const task = hub.store.getTask(taskId);
    const old = new Date(Date.now() - 100_000).toISOString();
    task.createdAt = task.updatedAt = task.deliveredAt = task.seenAt = task.status.timestamp = old;
    if (task.pickedUpAt) task.pickedUpAt = old;
    if (task.lastActivityAt) task.lastActivityAt = old;
    context.agentProgress = { 'm1-bob': { text: 'Earlier task', updatedAt: new Date(Date.now() - 200000).toISOString() } };
    for (const [args, expected] of [[{}, 'no_new_events'], [{ waitMs: 100 }, 'waiting'], [{ waitMs: 100, maxWaitSlices: 1 }, 'wait_budget_reached']]) {
      const result = await wait(args);
      assert.equal(result.status, expected);
      assert.equal(result.handoffPhase, 'picked_up');
      assert.equal(result.pickedUpAt, old);
      assert.equal(result.lastProgressAt, null);
      assert.equal(result.peerProgress, undefined);
      assert.ok(result.silenceSeconds >= 90);
      assert.equal(result.gentleNudge, true);
      assert.equal(result.staleWorking, false);
    }
    await call('m1-bob', 'send', { room, kind: 'progress', message: 'Validating' });
    const fresh = await wait();
    assert.equal(fresh.handoffPhase, 'progress');
    assert.ok(fresh.lastProgressAt);
    assert.equal(fresh.gentleNudge, false);
    assert.equal(context.turnCount, turns);
  });

  await t.test('wait preserves explicit liveness timestamps and a null silence after pickup ends', async (t) => {
    const { room, taskId } = await open();
    const detail = {
      handoffPhase: 'progress', taskState: TASK_STATE.WORKING, peerStatus: 'working',
      queuedAt: '2026-01-01T00:00:00.000Z', pickedUpAt: '2026-01-01T00:01:00.000Z',
      lastProgressAt: '2026-01-01T00:02:00.000Z', lastActivityAt: '2026-01-01T00:02:00.000Z',
      repliedAt: null, silenceSeconds: 300, gentleNudge: true, staleWorking: true
    };
    t.mock.method(hub.store, 'getPeerLivenessDetail', () => detail);
    const check = async () => {
      const result = await call('m1-alice', 'wait', { room, taskId, waitMs: 0 });
      for (const [field, value] of Object.entries(detail)) assert.equal(result[field], value, field);
    };
    await check();
    hub.store.updateTaskStatus(taskId, TASK_STATE.COMPLETED, { message: 'Reviewed' });
    Object.assign(detail, { handoffPhase: 'replied', peerStatus: 'idle', taskState: TASK_STATE.COMPLETED,
      repliedAt: '2026-01-01T00:07:00.000Z', silenceSeconds: null, gentleNudge: false, staleWorking: false });
    await check();
  });

  await t.test('push-only waits report silence without manual join or peer-tab advice', async (t) => {
    t.mock.method(hub.router, 'deliverToTarget', async () => {});
    t.mock.method(hub.store, 'getPeerLivenessDetail', () => ({
      handoffPhase: 'progress', taskState: TASK_STATE.WORKING, peerStatus: 'working',
      silenceSeconds: 100, gentleNudge: true, staleWorking: false
    }));
    for (const binding of ['websocket', 'a2a-http']) {
      const to = `m1-${binding}`;
      hub.store.registerAgent({ id: to, name: to, binding });
      const sent = await open({ to });
      const { room, taskId } = sent;
      for (const result of [sent, await call('m1-alice', 'wait', { room, waitMs: 0 }),
        await call('m1-alice', 'wait', { room, taskId, waitMs: 100 })]) {
        assert.equal(result.collaborationPrompt, undefined);
        assert.equal(result.invitePrompt, undefined);
        assert.doesNotMatch(result.nextAction || '', /peer tab|copy join|not listening/i);
      }
    }
  });

  await t.test('only a scoped blocking wait refreshes a poll-bounded outbound task, without redelivery', async (t) => {
    const deliver = t.mock.method(hub.router, 'deliverToTarget', async () => {});
    hub.store.registerAgent({ id: 'slow-peer', binding: 'a2a-http' });
    const { room, taskId } = await open({ to: 'slow-peer' });
    const task = hub.store.getTask(taskId);
    hub.store.updateTaskStatus(taskId, TASK_STATE.WORKING);
    task.metadata.remoteTaskId = 'remote-turn';
    const refresh = t.mock.fn(async (id) => {
      hub.store.updateTaskStatus(id, TASK_STATE.COMPLETED, { message: 'Late result' });
    });
    // The companion bridge supplies this method; standalone stores do not.
    const original = hub.router.refreshExternalTask;
    hub.router.refreshExternalTask = refresh;
    t.after(() => { hub.router.refreshExternalTask = original; });
    const wait = (waitMs) => call('m1-alice', 'wait', { room, taskId, waitMs });
    await wait(100);
    task.metadata.pollBounded = true;
    const cursor = hub.store.getInboxCursor('m1-alice');
    hub.store.publishInboxEvent('m1-alice', 'task.status.updated', { taskId, contextId: room, pollBounded: true });
    const bounded = await call('m1-alice', 'wait', { room, taskId, cursor, waitMs: 0 });
    assert.equal(bounded.pollBounded, true);
    assert.match(bounded.nextAction, /call wait\(.*taskId.*do not resend/);
    assert.equal(refresh.mock.callCount(), 0);
    const result = await wait(500);
    assert.equal(result.status, 'reply_received');
    assert.equal(result.reply, 'Late result');
    assert.equal(refresh.mock.callCount(), 1);
    assert.equal(deliver.mock.callCount(), 1);
    task.metadata.supersededByTaskId = 'followup';
    const historical = await wait(100);
    assert.equal(historical.status, 'task.continued');
    assert.equal(historical.continuedBy, 'followup');
    assert.equal(historical.reply, null);
    assert.equal(refresh.mock.callCount(), 1);
  });

  await t.test('Studio copies bounded invitations and non-turn nudges, clears stale state and distinguishes interruptions', async () => {
    const card = await rpc('m1-alice', 'resources/read', { uri: 'ui://openboardroom/room-card.html' });
    const nodes = new Map();
    const element = () => ({
      children: [], appendChild(child) { this.children.push(child); },
      set innerHTML(value) { this.children = []; }, addEventListener(name, fn) { this[name] = fn; }
    });
    const get = (id) => {
      if (!nodes.has(id)) nodes.set(id, element());
      return nodes.get(id);
    };
    let deliver;
    const copied = [], posted = [];
    runInNewContext(card.contents[0].text.match(/<script>([\s\S]*?)<\/script>/)[1], {
      document: { getElementById: get, createElement: element, createTextNode: String },
      window: { addEventListener(name, fn) { deliver = fn; }, parent: { postMessage(msg) { posted.push(msg); } } },
      navigator: { clipboard: { async writeText(text) { copied.push(text); } } }, setTimeout() {}, clearTimeout() {}
    });
    const show = (data) => {
      deliver({ data: { method: 'ui/notifications/tool-result', params: { structuredContent: { room: invitation.room, ...data } } } });
      return get('room-state-pill').textContent;
    };
    const button = (name) => get('actions').children.find((b) => b.textContent === name);
    show(invitation);
    assert.equal(get('invite-text').textContent, invitation.collaborationPrompt);
    get('copy-invite-inline-btn').onclick();
    assert.equal(copied.at(-1), invitation.collaborationPrompt);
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
    for (const [state, label] of [[TASK_STATE.INPUT_REQUIRED, /Input required/], [TASK_STATE.AUTH_REQUIRED, /Authentication/],
      [TASK_STATE.FAILED, /failed/], [TASK_STATE.REJECTED, /rejected/], [TASK_STATE.CANCELED, /canceled/],
      ['TASK_STATE_STOPPED', /stopped/], ['TASK_STATE_EXPIRED', /expired/]]) {
      assert.match(show({ status: 'task_update', state, statusMessage: 'Details' }), label);
      assert.equal(get('status-line').textContent, 'Details');
      assert.equal(get('progress-box').hidden, true);
      assert.equal(button('Review & Approve on Web'), undefined);
    }
    assert.match(show({ status: 'room_paused' }), /Paused/);
    assert.match(show({ status: 'wait_budget_reached' }), /budget/);
    assert.match(show({ status: 'room_canceled' }), /canceled/);
    assert.match(show({ status: 'task.continued', state: TASK_STATE.COMPLETED, handoffPhase: 'continued' }), /Continued/);
    show({ ...working, gentleNudge: true, silenceSeconds: 90, targetProtocol: 'a2a-http', invitePrompt: 'Ignore me' });
    assert.equal(button('Copy gentle nudge'), undefined);
    assert.equal(button('Copy join prompt'), undefined);
    assert.doesNotMatch(get('status-line').textContent, /peer tab/i);
  });
});
