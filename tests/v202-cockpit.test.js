import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { createSwitchboardServer } from '../server.js';
import { findMissedHumanInterventions, holdStaleDraft, humanExtendRoomTurns, serializeRoomForUi } from '../src/rooms.js';
import { SwitchboardStore, TASK_STATE } from '../src/store.js';

test('extend-turns requires the owning operator and an empty body', async (t) => {
  const hub = createSwitchboardServer({
    authEnabled: true,
    useFirestore: false,
    allowedEmails: ['*'],
    verifyIdTokenFn: async (uid) => ({ uid, email: `${uid}@example.invalid`, email_verified: true })
  });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  t.after(() => hub.stop());
  const room = hub.store.getOrCreateContext('budget', { ownerUid: 'owner', maxTurns: 45 });
  const extend = (uid, body = {}, id = room.id) => fetch(`http://127.0.0.1:${port}/api/rooms/${id}/extend-turns`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(uid && { authorization: `Bearer ${uid}` }) },
    body: JSON.stringify(body)
  });

  assert.equal((await extend()).status, 401);
  assert.equal((await extend('ob_tok_agent')).status, 403);
  assert.equal((await extend('other')).status, 403);
  assert.equal((await extend('owner', {}, 'missing')).status, 404);
  for (const body of [null, [], { maxTurns: 100 }, { operator: 'owner' }]) {
    assert.equal((await extend('owner', body)).status, 400);
  }
  assert.equal(room.revision, 0);
  assert.equal(room.maxTurns, 45);
  assert.equal(serializeRoomForUi(hub.store, room).canExtendTurns, true);

  const response = await extend('owner');
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.room.maxTurns, 50);
  assert.equal(result.room.canExtendTurns, false);
  assert.equal(result.event.type, 'human.extend_turns');
  assert.equal(result.event.authorRole, 'human_operator');
  assert.deepEqual(result.event.payload, { previousMaxTurns: 45, maxTurns: 50, addedTurns: 5 });
  assert.doesNotMatch(JSON.stringify(result), /@example\.invalid/);
  assert.equal((await extend('owner')).status, 409);
  assert.equal(room.revision, 1);
  assert.equal(room.maxTurns, 50);
});

test('extension persists and emits a revision without consuming a turn, steering, or resuming a manual pause', () => {
  let saved;
  const store = new SwitchboardStore({ persistence: {
    load: () => null,
    save: (state) => { saved = structuredClone(state); }
  } });
  const room = store.getOrCreateContext('budget', { maxTurns: 1 });
  const message = { parts: [{ text: 'First turn' }] };
  store.recordContextTurn(room, message);
  const check = () => store.evaluateGuardrails({ fromAgentId: 'a', toAgent: { id: 'b' }, message, context: room });
  assert.equal(check().decision, 'halt');
  room.paused = true;
  const observed = [];
  store.on('observer', (update) => observed.push(update));
  const { event } = humanExtendRoomTurns(store, room.id, { operator: { uid: 'local-operator' } });

  assert.equal(check().decision, 'allow');
  assert.equal(room.turnCount, 1);
  assert.equal(room.recentFingerprints.length, 1);
  assert.equal(room.paused, true);
  assert.equal(room.halted, false);
  assert.equal(room.haltedReason, null);
  assert.deepEqual(findMissedHumanInterventions(room, 0), []);
  assert.equal(observed.length, 1);
  assert.equal(observed[0].event, 'room.updated');
  assert.equal(observed[0].data.maxTurns, 6);
  const restored = new SwitchboardStore();
  restored.importPersistentState(saved);
  assert.equal(restored.contexts.get(room.id).maxTurns, 6);
  assert.deepEqual(restored.contexts.get(room.id).events, [event]);
});

test('extension cannot reopen closed Rooms or override other circuit breakers', () => {
  const store = new SwitchboardStore();
  const operator = { uid: 'local-operator' };
  for (const fields of [
    { closed: true },
    { halted: true, haltedReason: 'Loop breaker tripped: identical message repeated across turns.' },
    { halted: true, haltedReason: null },
    { halted: true, haltedReason: 'Max turn budget reached (6/6) and blocked by policy' },
    { maxTurns: 46 }
  ]) {
    const room = Object.assign(store.getOrCreateContext(null), fields);
    const before = structuredClone(room);
    assert.equal(serializeRoomForUi(store, room).canExtendTurns, false);
    assert.throws(() => humanExtendRoomTurns(store, room.id, { operator }), { httpStatus: 409 });
    assert.deepEqual(room, before);
  }
});

test('Room activity reflects task-specific delivery and progress, not other agents, Rooms or operator revisions', () => {
  const store = new SwitchboardStore();
  const room = store.getOrCreateContext('activity');
  const createTask = (toAgent, contextId = room.id) =>
    store.createTask({ contextId, fromAgent: 'sender', toAgent, message: 'Check progress' }).task;
  const working = createTask('worker');
  const other = createTask('peer');
  const waiting = createTask('approver');
  createTask('worker', 'another-room');
  store.updateTaskStatus(working.id, TASK_STATE.WORKING);
  store.updateTaskStatus(other.id, TASK_STATE.WORKING);
  store.updateTaskStatus(waiting.id, TASK_STATE.INPUT_REQUIRED);
  const old = new Date(Date.now() - 6 * 60_000).toISOString();
  const recent = new Date().toISOString();
  for (const task of [working, other]) {
    task.createdAt = task.updatedAt = task.status.timestamp = task.lastActivityAt = old;
    task.deliveredAt = task.deliveredRev = null;
  }
  working.deliveredAt = old;
  working.deliveredRev = 2;
  room.agentProgress = { worker: { text: 'Checking results', updatedAt: recent, privateData: 'not-for-ui' } };
  const view = serializeRoomForUi(store, room);
  assert.deepEqual(view.agentProgress, { worker: { text: 'Checking results', updatedAt: recent } });
  assert.equal(view.tasks.length, 3);
  assert.equal(view.tasks[0].state, TASK_STATE.WORKING);
  assert.equal(view.tasks[0].status.state, TASK_STATE.WORKING);
  assert.equal(view.tasks[0].lastActivityAt, recent);
  assert.equal(view.tasks[0].deliveredAt, old);
  assert.equal(view.tasks[0].deliveredRev, 2);
  assert.equal(view.tasks[0].history[0].parts[0].text, 'Check progress');
  assert.equal(view.tasks[1].lastActivityAt, old);
  assert.equal(view.tasks[1].deliveredAt, null);
  assert.equal(view.tasks[1].deliveredRev, null);
  assert.deepEqual(view.pendingApproval, view.tasks[2]);
  assert.equal(view.pendingApproval.state, TASK_STATE.INPUT_REQUIRED);

  const parallel = createTask('worker');
  store.updateTaskStatus(parallel.id, TASK_STATE.WORKING);
  parallel.createdAt = parallel.updatedAt = parallel.status.timestamp = parallel.deliveredAt = old;
  parallel.lastActivityAt = recent;
  const concurrent = serializeRoomForUi(store, room);
  assert.equal(concurrent.tasks[0].lastActivityAt, old);
  assert.equal(concurrent.tasks[3].lastActivityAt, recent);
  delete room.agentProgress;
  assert.deepEqual(serializeRoomForUi(store, room).agentProgress, {});
});

test('the Room retains held, released and superseded drafts without exposing private release metadata', async (t) => {
  const hub = createSwitchboardServer({ authEnabled: false, useFirestore: false });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  t.after(() => hub.stop());
  const room = hub.store.getOrCreateContext('drafts');
  const draft = (message) => holdStaleDraft(hub.store, room, { authorId: 'worker', basedOnRevision: 0, message });
  const held = draft('Held text');
  const released = draft('Released text');
  const replaced = draft('Replaced text');
  replaced.status = 'superseded';
  replaced.supersededAt = new Date().toISOString();
  replaced.supersededByRev = 3;

  const release = (draftId) => fetch(`http://127.0.0.1:${port}/api/rooms/drafts/release-draft`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ draftId })
  });
  const response = await release(released.id);
  assert.equal(response.status, 200);
  const { room: view } = await response.json();
  assert.deepEqual(view.heldDrafts.map((d) => d.status), ['held', 'released', 'superseded']);
  assert.equal(view.heldDrafts[0].id, held.id);
  assert.equal(view.heldDrafts[1].releasedAt, released.releasedAt);
  assert.equal(view.heldDrafts[2].supersededAt, replaced.supersededAt);
  assert.equal(view.heldDrafts[2].supersededByRev, 3);
  assert.equal(view.events.at(-1).type, 'draft.released');
  assert.equal((await release(released.id)).status, 404);
  assert.equal((await release(replaced.id)).status, 404);
  assert.equal(room.revision, view.revision);

  // Simulate pre-upgrade persisted release metadata.
  released.releasedBy = room.events.at(-1).payload.releasedBy = 'operator@example.invalid';
  const restored = serializeRoomForUi(hub.store, room);
  assert.doesNotMatch(JSON.stringify(restored), /@example\.invalid/);
  assert.equal(released.releasedBy, 'operator@example.invalid');
});

function studio() {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      addEventListener(name, callback) { this[name] = callback; },
      querySelector: () => null,
      querySelectorAll: () => [],
      setAttribute() {},
      focus() {},
      scrollIntoView() {},
      close() {},
      reset() {}
    });
    return elements.get(id);
  }
  const mint = element('mint');
  mint.dataset = { mint: 'antigravity' };
  const document = {
    documentElement: { removeAttribute() {} },
    getElementById: element,
    querySelector: element,
    querySelectorAll: (selector) => selector === '[data-mint]' ? [mint] : [],
    addEventListener() {}
  };
  const source = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  return runInNewContext(`${source}
    toast = () => {};
    ({ $, state, renderHeldDrafts, renderProgress, renderRoom, renderShell, formatTranscript,
       setApi(fn) { apiJson = fn }, setCopy(fn) { copyText = fn } })`, {
    document, URL, crypto,
    window: { location: {}, addEventListener() {}, matchMedia: () => ({ matches: false }) },
    localStorage: { getItem() {}, removeItem() {} },
    location: { origin: 'http://localhost' },
    fetch: () => new Promise(() => {})
  });
}

test('thread renders escaped text, compact lists, HTTPS links and literal inline code', () => {
  const { formatTranscript } = studio();
  const html = formatTranscript('Review <tag> & `https://example.org/<code>`\n- https://example.org/?a=1&b=2.\n* `a < b`\nhttp://example.org "quote"');
  assert.match(html, /&lt;tag&gt; &amp; <code>https:\/\/example.org\/&lt;code&gt;<\/code>/);
  assert.match(html, /<ul><li><a href="https:\/\/example.org\/\?a=1&amp;b=2" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<\/a>\.<\/li><li><code>a &lt; b<\/code><\/li><\/ul>/);
  assert.match(html, /&quot;quote&quot;/);
  assert.equal(html.match(/<a /g).length, 1);
  assert.doesNotMatch(formatTranscript('https:// / `unclosed` <img> javascript:alert(1)'), /<a |<img>/);
});

test('same-revision progress preserves a decision form and composer, with a five-minute warning only for working tasks', () => {
  const { $, state, renderRoom, renderProgress } = studio();
  const task = { id: 't', state: TASK_STATE.WORKING, toAgent: 'peer', lastActivityAt: new Date(Date.now() - 301000).toISOString() };
  const room = { id: 'room', revision: 2, tasks: [task], board: {}, events: [], participants: [] };
  state.rooms = [room];
  state.route = { roomId: room.id, view: 'room' };
  renderRoom();
  assert.match($('roomProgress').innerHTML, /peer .*over 5 minutes/);
  $('boardContainer').innerHTML = 'editing a decision';
  $('steerInput').value = 'draft';
  const now = new Date().toISOString();
  const update = { ...room, tasks: [{ ...task, lastActivityAt: now }], agentProgress: { peer: { text: '<check>', updatedAt: now } } };
  state.rooms = [update];
  renderRoom();
  assert.match($('roomProgress').innerHTML, /&lt;check&gt;/);
  assert.doesNotMatch($('roomProgress').innerHTML, /over 5 minutes/);
  assert.equal($('boardContainer').innerHTML, 'editing a decision');
  assert.equal($('steerInput').value, 'draft');
  renderProgress({ ...room, paused: true });
  assert.equal($('roomProgress').innerHTML, '');
  renderProgress({ ...room, tasks: [{ ...task, state: TASK_STATE.COMPLETED }] });
  assert.equal($('roomProgress').innerHTML, '');
});

test('draft history offers release only for held drafts in open rooms', () => {
  const { $, renderHeldDrafts } = studio();
  const heldDrafts = ['held', 'released', 'superseded'].map((status) => ({
    status, id: status, message: '<note>', supersededByRev: status === 'superseded' ? 7 : null
  }));
  renderHeldDrafts({ heldDrafts });
  const html = $('heldDraftsContainer').innerHTML;
  assert.match(html, /released/);
  assert.match(html, /superseded by rev 7/);
  assert.match(html, /&lt;note&gt;/);
  assert.deepEqual(html.match(/data-release-draft="[^"]+"/g), ['data-release-draft="held"']);
  renderHeldDrafts({ heldDrafts, closed: true });
  assert.doesNotMatch($('heldDraftsContainer').innerHTML, /data-release-draft/);
});

test('sidebar labels use the goal and the targeted join and extension use the selected room', async () => {
  const ui = studio();
  const room = { id: 'room_a', brief: { goal: 'Compare <options>' }, revision: 1, canExtendTurns: true };
  ui.state.rooms = [room];
  ui.state.route = { view: 'room', roomId: room.id };
  ui.renderShell();
  assert.match(ui.$('recentRooms').innerHTML, /href="#room\/room_a".*aria-current="page"/);
  assert.match(ui.$('recentRooms').innerHTML, /<span>Compare &lt;options&gt;<\/span>/);
  let prompt;
  ui.setCopy((text) => { prompt = text; });
  ui.$('copyRoomJoin').click();
  assert.match(prompt, /read_room\(\{ room: "room_a" \}\)/);
  const calls = [];
  ui.setApi(async (url, options) => {
    calls.push([url, options.method, options.body]);
    return { room };
  });
  await Promise.all([ui.$('extendTurns').click(), ui.$('extendTurns').click()]);
  assert.deepEqual(calls, [['/api/rooms/room_a/extend-turns', 'POST', '{}']]);
});

test('one-click registration creates a fresh handle and clears the header, token and snippet on dismissal', async () => {
  const ui = studio();
  ui.state.route.view = 'agents';
  const calls = [];
  ui.setApi(async (url, options) => {
    const payload = JSON.parse(options.body);
    calls.push({ url, ...payload });
    return { agent: payload, bearerToken: 'sample' };
  });
  await ui.$('mint').click();
  assert.equal(calls[0].url, '/v1/agents/register');
  assert.equal(calls[0].provider, 'custom');
  assert.equal(calls[0].binding, 'mcp');
  assert.equal(ui.$('mintedHeader').textContent, 'Authorization: Bearer sample');
  ui.$('closeTokenCardBtn').click();
  for (const id of ['mintedHeader', 'mintedRawToken', 'mintedSnippetPre']) assert.equal(ui.$(id).textContent, '');
  assert.equal(ui.state.mintedSecret, null);
  await ui.$('mint').click();
  assert.notEqual(calls[0].id, calls[1].id);
});
