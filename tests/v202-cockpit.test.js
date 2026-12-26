import assert from 'node:assert/strict';
import test from 'node:test';
import { createSwitchboardServer } from '../server.js';
import { findMissedHumanInterventions, humanExtendRoomTurns, serializeRoomForUi } from '../src/rooms.js';
import { SwitchboardStore } from '../src/store.js';

test('extend-turns requires the owning operator and an empty body', async (t) => {
  const hub = createSwitchboardServer({
    authEnabled: true,
    useFirestore: false,
    allowedEmails: ['*'],
    verifyIdTokenFn: async (uid) => ({ uid, email: `${uid}@example.invalid` })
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
