import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { setImmediate as nextTick } from 'node:timers/promises';
import { runInNewContext } from 'node:vm';
import { serializeRoomForUi } from '../src/rooms.js';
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
      addEventListener(name, callback) { this[name] = callback; },
      querySelectorAll: () => [],
      querySelector: () => null,
      classList: { toggle() {} },
      setAttribute() {}, focus() {}, reset() {}, close() {}, showModal() {}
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
    ({ $, state, connectObserverSocket, disconnectObserverSocket, renderProgress,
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
  const picked = snapshot();
  assert.equal(picked.tasks[0].handoffPhase, 'picked_up');
  assert.equal(picked.tasks[0].gentleNudge, true);
  assert.equal(picked.tasks[0].staleWorking, false);
  assert.match(picked.liveness.text, /no progress/);
  ui.renderProgress(picked);
  assert.match(ui.$('roomProgress').innerHTML, /90 seconds.*Copy check-in/);
  assert.equal(ui.requests.length, 0);
  room.agentProgress = { b: { text: 'Testing', updatedAt: new Date().toISOString() } };
  const progress = snapshot();
  assert.equal(progress.tasks[0].handoffPhase, 'progress');
  assert.equal(progress.tasks[0].gentleNudge, false);
  store.updateTaskStatus(task.id, TASK_STATE.COMPLETED);
  assert.equal(snapshot().tasks[0].handoffPhase, 'replied');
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
