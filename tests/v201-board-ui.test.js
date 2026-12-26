import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import {
  applyBoardOps, getOpenBoardItems, humanDecideBoardItem, normalizeStructuredArtifact, serializeRoomForUi
} from '../src/rooms.js';
import { TASK_STATE } from '../src/store.js';

// Exercise the actual Cockpit renderers without starting Firebase or a network session.
function cockpit(storage = new Map()) {
  const document = {
    documentElement: { removeAttribute() {} },
    addEventListener(type, listener) { this[type] = listener; },
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById: () => ({
      parentElement: {},
      addEventListener(type, listener) { this[type] = listener; },
      querySelectorAll: () => [],
      querySelector: () => null
    })
  };
  const script = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  return runInNewContext(`${script}\n({
    els, state, document, renderBoard, renderAgents, renderRoomChoices, renderRoomBanners,
    mockCopy(fn) { copyText = fn; },
    mockApi(fn) { apiJson = fn; }
  })`, {
    document,
    location: { origin: 'http://localhost' },
    window: { location: {}, addEventListener() {} },
    localStorage: {
      getItem: (key) => storage.get(key),
      setItem: (key, value) => storage.set(key, value),
      removeItem: (key) => storage.delete(key)
    },
    fetch: () => new Promise(() => {})
  });
}

test('withdraw closes only the proposer’s decision and linked open objections', () => {
  const room = {};
  applyBoardOps(room, 'a', [{ op: 'propose', text: 'First' }, { op: 'propose', text: 'Second' }]);
  applyBoardOps(room, 'b', [
    { op: 'dispute', id: 'D1', text: 'Cost?' },
    { op: 'dispute', id: 'D1', text: 'Scope?' },
    { op: 'dispute', text: 'Unrelated' },
    { op: 'resolve', id: 'Q1', text: 'Budget approved' }
  ]);
  const before = structuredClone(room.board);
  assert.equal(applyBoardOps(room, 'b', [{ op: 'withdraw', id: 'D1' }]).errors.length, 1);
  assert.deepEqual(room.board, before);

  const result = applyBoardOps(room, 'a', [{ op: 'withdraw', id: ' d1 ' }]);
  assert.deepEqual(result, { applied: [{ op: 'withdraw', id: 'D1', status: 'withdrawn' }], errors: [] });
  assert.equal(room.board.decisions[0].status, 'withdrawn');
  assert.deepEqual(room.board.disputes[0], before.disputes[0]);
  const linked = room.board.disputes[1];
  assert.equal(linked.status, 'resolved');
  assert.equal(linked.resolvedBy, 'a');
  assert.match(linked.resolution, /D1/);
  assert.deepEqual(getOpenBoardItems(room).map((i) => i.id), ['D2', 'Q3']);
  applyBoardOps(room, 'a', [{ op: 'withdraw', id: 'D2' }, { op: 'resolve', id: 'Q3' }]);
  assert.deepEqual(getOpenBoardItems(room), []);
  const artifact = normalizeStructuredArtifact({}, room);
  assert.deepEqual(artifact.decisions, []);
  assert.deepEqual(artifact.disputed, []);
});

test('resolving the last objection restores a pending proposal without inventing agreement', () => {
  const room = {};
  applyBoardOps(room, 'a', [{ op: 'propose', text: 'Plan' }]);
  applyBoardOps(room, 'b', [{ op: 'dispute', id: 'D1', text: 'Why?' }]);
  const result = applyBoardOps(room, 'b', [{ op: 'resolve', id: 'q1', text: '  Explained  ' }]);
  assert.deepEqual(result.applied, [{ op: 'resolve', id: 'Q1', status: 'resolved' }]);
  assert.equal(room.board.disputes[0].resolution, 'Explained');
  assert.equal(room.board.disputes[0].resolvedBy, 'b');
  assert.deepEqual(getOpenBoardItems(room).map((i) => i.id), ['D1']);
  applyBoardOps(room, 'b', [{ op: 'accept', id: 'D1' }, { op: 'dispute', id: 'D1', text: 'Wait' }]);
  applyBoardOps(room, 'a', [{ op: 'resolve', id: 'Q2' }]);
  assert.equal(room.board.decisions[0].status, 'agreed');
  assert.deepEqual(getOpenBoardItems(room), []);
});

test('invalid targets, human locks and closed items cannot be overwritten by stale operations', () => {
  const room = {};
  applyBoardOps(room, 'a', [
    { op: 'propose', text: 'A' }, { op: 'propose', text: 'B' }, { op: 'propose', text: 'C' },
    { op: 'withdraw', id: 'D1' }, { op: 'dispute', text: 'Q' }, { op: 'resolve', id: 'Q1' }
  ]);
  applyBoardOps(room, 'b', [{ op: 'accept', id: 'D2' }]);
  room.board.decisions[2].status = 'you_decided';
  room.board.disputes.push({ id: 'Q2', status: 'you_decided' });
  const before = structuredClone(room.board);
  const invalid = [
    { op: 'withdraw', id: 'D2' }, { op: 'withdraw', id: 'D3' }, { op: 'withdraw', id: 'Q1' },
    { op: 'resolve', id: 'Q1' }, { op: 'resolve', id: 'Q2' }, { op: 'resolve', id: 'D2' }
  ];
  assert.equal(applyBoardOps(room, 'a', invalid).errors.length, invalid.length);
  assert.equal(applyBoardOps(room, 'b', [
    { op: 'accept', id: 'D1' }, { op: 'dispute', id: 'D1', text: 'Wait' },
    { op: 'dispute', id: 'Q1', text: 'Wait' }
  ]).errors.length, 3);
  const store = { contexts: new Map([['room', room]]) };
  for (const itemId of ['D1', 'Q1']) {
    assert.throws(() => humanDecideBoardItem(store, 'room', { operator: {}, itemId }), { httpStatus: 409 });
  }
  assert.deepEqual(room.board, before);
});

test('Cockpit shows escaped, read-only Board history even when nothing is open', () => {
  const { els, renderBoard } = cockpit();
  const room = {};
  applyBoardOps(room, 'a', [
    { op: 'propose', text: '<draft>' }, { op: 'withdraw', id: 'D1' },
    { op: 'dispute', text: 'Question' }, { op: 'resolve', id: 'Q1', text: '<answer>' }
  ]);
  renderBoard(room);
  const html = els.boardContainer.innerHTML;
  assert.match(html, /Withdrawn by a/);
  assert.match(html, /Resolved by a · &lt;answer&gt;/);
  assert.match(html, /&lt;draft&gt;/);
  assert.doesNotMatch(html, /No Board items|data-open-item|Decide this/);
});

test('demo visibility follows the roster, persists across reloads and applies to both Room selectors', () => {
  const storage = new Map();
  const { els, state, renderAgents, renderRoomChoices } = cockpit(storage);
  state.route.view = 'agents';
  state.agents = [{ id: 'sample', simulated: true, ready: true }];
  renderAgents();
  assert.match(els.agentRosterGrid.innerHTML, />Demo</);
  assert.equal(els.showDemoAgents.parentElement.hidden, true);

  state.agents.push({ id: 'real', simulated: false, ready: true });
  renderAgents();
  renderRoomChoices();
  assert.equal(els.showDemoAgents.parentElement.hidden, false);
  assert.match(els.agentRosterGrid.innerHTML, />real</);
  assert.doesNotMatch(els.agentRosterGrid.innerHTML, /sample/);
  assert.doesNotMatch(els.newRoomAgentA.innerHTML, /sample/);
  els.newRoomDialog.open = true;
  els.newRoomShowDemoAgents.checked = true;
  els.newRoomShowDemoAgents.change();
  assert.match(els.agentRosterGrid.innerHTML, />Demo</);
  assert.match(els.newRoomAgentA.innerHTML, /sample \(Demo/);
  assert.equal(els.newRoomAgentB.innerHTML, els.newRoomAgentA.innerHTML);

  const reload = cockpit(storage);
  reload.state.agents = state.agents;
  reload.renderAgents();
  assert.equal(reload.els.showDemoAgents.checked, true);
  assert.match(reload.els.agentRosterGrid.innerHTML, /sample/);
  els.showDemoAgents.checked = false;
  els.showDemoAgents.change();
  assert.doesNotMatch(els.newRoomAgentB.innerHTML, /sample/);
});

test('existing Rooms retain demo participants with their simulated marker', () => {
  const store = {
    tasks: new Map(),
    getAgent: (id) => ({ simulated: id === 'sample' }),
    getAgentPresence: () => 'connected',
    isAgentListening: () => false
  };
  const room = serializeRoomForUi(store, { participants: ['sample', 'real'] });
  assert.deepEqual(room.participants.map((p) => p.simulated), [true, false]);
});

test('nudges and shortcuts default to wait(); cross-owner invites retain the join code', async () => {
  const ui = cockpit();
  const task = { contextId: 'room', toAgent: 'peer', status: { state: TASK_STATE.SUBMITTED } };
  const room = serializeRoomForUi({
    tasks: new Map([['task', task]]),
    serializeTaskForUi: (t) => t,
    getAgentPresence: () => 'offline'
  }, { id: 'room' });
  assert.match(room.liveness.text, /call wait\(\)/);
  const copies = [];
  ui.mockCopy((text) => copies.push(text));
  const button = {};
  ui.els.roomBanners.querySelector = (selector) => selector === '[data-copy-join]'
    ? { addEventListener: (name, fn) => { button[name] = fn; } }
    : null;
  ui.renderRoomBanners(room);
  assert.match(ui.els.roomBanners.innerHTML, /Copy wait\(\) prompt/);
  assert.match(ui.els.roomBanners.innerHTML, /If supported, <code>\/openboardroom:join/);
  button.click();
  ui.state.rooms = [room];
  ui.state.route = { view: 'room', roomId: room.id };
  ui.document.keydown({ key: 'c', preventDefault() {} });
  assert.match(copies[0], /^Call wait\(\) on your OpenBoardroom MCP/);
  assert.equal(copies[1], copies[0]);

  ui.mockApi(async () => ({ inviteCode: 'ABCD' }));
  await ui.els.roomInviteBtn.click();
  assert.match(copies[2], /wait\(\{ joinCode: "ABCD" \}\)/);
  ui.renderRoomBanners({ paused: true, pausedAt: new Date(0).toISOString() });
  assert.match(ui.els.roomBanners.innerHTML, /call wait\(\)/);
});
