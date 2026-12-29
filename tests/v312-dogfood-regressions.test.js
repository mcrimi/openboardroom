import test from 'node:test';
import assert from 'node:assert/strict';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { EventsClientExtension } from '@modelcontextprotocol/client/ext/events';
import { createSwitchboardServer } from '../server.js';
import { TASK_STATE } from '../src/store.js';
import { buildHomeSummary, humanExtendRoomTurns, serializeRoomForUi } from '../src/rooms.js';

async function registerMcpAgent(baseUrl, body) {
  const res = await fetch(`${baseUrl}/v1/agents/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ binding: 'mcp', provider: 'anthropic', ...body })
  });
  assert.equal(res.status, 201, `register failed for ${body.id}`);
  return await res.json();
}

async function mcpPost(baseUrl, { token, agent, method, params = {}, id = 1, notification = false, accept = 'application/json' }) {
  const url = agent ? `${baseUrl}/mcp?agent=${encodeURIComponent(agent)}` : `${baseUrl}/mcp`;
  const headers = {
    'content-type': 'application/json',
    accept,
    'mcp-protocol-version': '2026-07-28',
    ...(token ? { authorization: `Bearer ${token}` } : {})
  };
  const payload = notification
    ? { jsonrpc: '2.0', method, params }
    : { jsonrpc: '2.0', id, method, params };
  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* ignore */ }
  return { status: res.status, headers: res.headers, text, json };
}

async function callTool(baseUrl, { token, agent }, name, args = {}, extraParams = {}, id = 1) {
  const res = await mcpPost(baseUrl, {
    token,
    agent,
    method: 'tools/call',
    params: { name, arguments: args, ...extraParams },
    id
  });
  assert.equal(res.status, 200, `tools/call ${name} returned HTTP ${res.status}: ${res.text}`);
  return res.json.result;
}

async function waitUntil(fn, { timeoutMs = 4000, intervalMs = 25 } = {}) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return await fn();
}

function readSseFrame(reader, decoder, state = { buf: '' }, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for SSE frame')), timeoutMs);
    const pump = async () => {
      try {
        while (true) {
          const sep = state.buf.indexOf('\n\n');
          if (sep !== -1) {
            const chunk = state.buf.slice(0, sep);
            state.buf = state.buf.slice(sep + 2);
            const dataLine = chunk.split('\n').find((l) => l.startsWith('data: '));
            if (dataLine) {
              clearTimeout(timer);
              resolve(JSON.parse(dataLine.slice(6)));
              return;
            }
            continue;
          }
          const { done, value } = await reader.read();
          if (done) {
            clearTimeout(timer);
            resolve(null);
            return;
          }
          state.buf += decoder.decode(value, { stream: true });
        }
      } catch (err) {
        clearTimeout(timer);
        reject(err);
      }
    };
    pump();
  });
}

test('OpenBoardroom v3.1.2 Dogfooding Regressions (Retest Fixes + Unverified Scenarios)', async (t) => {
  await t.test('1. Task-delivered replies via tasks/get AND notifications/tasks stamp deliveredAt immediately and preserve it on read_room', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    // Sub-case A: Delivery via tasks/get
    const s1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      brief: { goal: 'Check tasks/get delivery stamp', done_when: 'Reply delivered' },
      message: 'Question A'
    });
    const roomA = s1.structuredContent.room;
    const taskA = s1.structuredContent.taskId;
    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomA });
    const rA = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomA,
      message: 'Answer A',
      expectReply: false
    });
    assert.equal(rA.structuredContent.replyToTaskId, taskA);

    const beforeGet = await callTool(baseUrl, { token: team.bearerToken }, 'inbox', { includeAll: true });
    const beforeItemA = [...beforeGet.structuredContent.needsYourAttention, ...(beforeGet.structuredContent.idleRooms || [])]
      .find((r) => r.room === roomA);
    assert.equal(beforeItemA.deliveryState, 'queued');
    assert.equal(beforeItemA.latestTurnDelivery?.deliveredAt, null);

    const getRes = await mcpPost(baseUrl, {
      token: team.bearerToken,
      method: 'tasks/get',
      params: { taskId: taskA },
      id: 10
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.json.result.status, 'completed');
    assert.equal(getRes.json.result.result.structuredContent.replyToTaskId, taskA);
    assert.equal(getRes.json.result.result.structuredContent.replyToMessageId, s1.structuredContent.messageId);
    assert.equal(getRes.json.result.result.structuredContent.replyToRev, s1.structuredContent.rev);

    const afterGet = await callTool(baseUrl, { token: team.bearerToken }, 'inbox', { includeAll: true });
    const afterItemA = [...afterGet.structuredContent.needsYourAttention, ...(afterGet.structuredContent.idleRooms || [])]
      .find((r) => r.room === roomA);
    assert.equal(afterItemA.deliveryState, 'delivered');
    const stampedDeliveredA = afterItemA.latestTurnDelivery?.deliveredAt;
    assert.ok(stampedDeliveredA, 'tasks/get must stamp deliveredAt immediately');
    assert.equal(afterItemA.latestTurnDelivery?.readAt, null);

    await new Promise((r) => setTimeout(r, 30));
    const readA = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: roomA });
    assert.equal(readA.structuredContent.deliveryState, 'read');
    assert.equal(readA.structuredContent.latestTurnDelivery.deliveredAt, stampedDeliveredA, 'read_room must preserve earlier deliveredAt');
    assert.ok(readA.structuredContent.latestTurnDelivery.readAt);
    assert.ok(Date.parse(readA.structuredContent.latestTurnDelivery.readAt) >= Date.parse(stampedDeliveredA));

    // Sub-case B: Delivery via subscriptions/listen (notifications/tasks)
    const s2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      brief: { goal: 'Check notifications/tasks delivery stamp', done_when: 'Push received' },
      message: 'Question B',
      newRoom: true
    });
    const roomB = s2.structuredContent.room;
    const taskB = s2.structuredContent.taskId;

    const ac = new AbortController();
    st.after(() => ac.abort());
    const subRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${team.bearerToken}`
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 22,
        method: 'subscriptions/listen',
        params: {
          notifications: { taskIds: [taskB] },
          _meta: {
            'io.modelcontextprotocol/clientCapabilities': {
              extensions: { 'io.modelcontextprotocol/tasks': {} }
            }
          }
        }
      })
    });
    assert.equal(subRes.status, 200);
    const reader = subRes.body.getReader();
    const decoder = new TextDecoder();
    const sseState = { buf: '' };
    const ackFrame = await readSseFrame(reader, decoder, sseState);
    assert.equal(ackFrame.method, 'notifications/subscriptions/acknowledged');
    assert.deepEqual(ackFrame.params.notifications.taskIds, [taskB]);

    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomB });
    await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomB,
      message: 'Answer B over notifications/tasks',
      expectReply: false
    });

    const taskFrame = await readSseFrame(reader, decoder, sseState);
    assert.equal(taskFrame.method, 'notifications/tasks');
    assert.equal(taskFrame.params.status, 'completed');
    assert.equal(taskFrame.params.result.structuredContent.replyToTaskId, taskB);

    const afterPush = await callTool(baseUrl, { token: team.bearerToken }, 'inbox', { includeAll: true });
    const afterItemB = [...afterPush.structuredContent.needsYourAttention, ...(afterPush.structuredContent.idleRooms || [])]
      .find((r) => r.room === roomB);
    assert.equal(afterItemB.deliveryState, 'delivered');
    const stampedDeliveredB = afterItemB.latestTurnDelivery?.deliveredAt;
    assert.ok(stampedDeliveredB, 'notifications/tasks must stamp deliveredAt before read_room');

    await new Promise((r) => setTimeout(r, 30));
    const readB = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: roomB });
    assert.equal(readB.structuredContent.latestTurnDelivery.deliveredAt, stampedDeliveredB);
    assert.ok(readB.structuredContent.latestTurnDelivery.readAt);
  });

  await t.test('2. SUBMITTED handoffPhase tracks queued -> delivered -> read, and reading a legacy room never overwrites timestamps or task.updatedAt', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    const s1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      brief: { goal: 'Check handoffPhase transitions', done_when: 'Read verified' },
      message: 'Ping for phase transitions'
    });
    const roomId = s1.structuredContent.room;
    const taskId = s1.structuredContent.taskId;

    // Queued
    let roomSnap = serializeRoomForUi(hub.store, hub.store.contexts.get(roomId));
    assert.equal(roomSnap.tasks[0].handoffPhase, 'queued');
    assert.equal(roomSnap.liveness.kind, 'queued');
    assert.equal(roomSnap.bucket, 'waiting');

    // Delivered
    const origDeliveredAt = '2026-12-28T10:00:00.000Z';
    hub.store.markTaskDelivered(taskId, { rev: s1.structuredContent.rev, at: origDeliveredAt });
    roomSnap = serializeRoomForUi(hub.store, hub.store.contexts.get(roomId));
    assert.equal(roomSnap.tasks[0].handoffPhase, 'delivered');
    assert.equal(roomSnap.liveness.kind, 'delivered');
    assert.equal(roomSnap.bucket, 'waiting');

    // Read (via read_room)
    const readRes = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    assert.equal(readRes.structuredContent.liveness.kind, 'read');
    assert.equal(readRes.structuredContent.bucket, 'waiting');
    roomSnap = serializeRoomForUi(hub.store, hub.store.contexts.get(roomId));
    assert.equal(roomSnap.tasks[0].handoffPhase, 'read');
    assert.equal(roomSnap.tasks[0].deliveredAt, origDeliveredAt);
    assert.ok(roomSnap.tasks[0].readAt);
    const taskUpdatedAfterRead = hub.store.getTask(taskId).updatedAt;

    // Re-reading must NOT mutate deliveredAt, readAt, or task.updatedAt
    await new Promise((r) => setTimeout(r, 25));
    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    const taskAfterReRead = hub.store.getTask(taskId);
    assert.equal(taskAfterReRead.deliveredAt, origDeliveredAt);
    assert.equal(taskAfterReRead.readAt, roomSnap.tasks[0].readAt);
    assert.equal(taskAfterReRead.updatedAt, taskUpdatedAfterRead);

    // Legacy room simulation: turn lacks payload.delivery, agentSeenRevision already covers it
    const legacyRoom = hub.store.getOrCreateContext('room_legacy_test', {
      ownerUid: 'local-operator',
      participants: ['team', 'personal'],
      maxTurns: 6,
      brief: { goal: 'Legacy room', done_when: 'Unmutated' }
    });
    legacyRoom.events.push({
      rev: 1,
      type: 'room.turn',
      authorId: 'team',
      authorRole: 'agent',
      basedOnRevision: 0,
      payload: { messageId: 'msg_legacy_1', toAgent: 'personal', text: 'Old turn', expectReply: true },
      createdAt: '2026-12-27T09:00:00.000Z'
    });
    legacyRoom.revision = 1;
    legacyRoom.agentSeenRevision = { team: 1, personal: 1 };
    const { task: legacyTask } = hub.store.createTask({
      contextId: legacyRoom.id,
      fromAgent: 'team',
      toAgent: 'personal',
      originProtocol: 'mcp',
      targetProtocol: 'mcp',
      message: { role: 'ROLE_USER', parts: [{ text: 'Old turn' }], messageId: 'msg_legacy_1' },
      metadata: { messageId: 'msg_legacy_1', roomRev: 1 }
    });
    legacyTask.deliveredAt = '2026-12-27T09:00:01.000Z';
    legacyTask.readAt = '2026-12-27T09:00:05.000Z';
    legacyTask.updatedAt = '2026-12-27T09:00:05.000Z';
    hub.store.updateTaskStatus(legacyTask.id, TASK_STATE.COMPLETED, {
      message: { role: 'ROLE_AGENT', parts: [{ text: 'Old reply' }] }
    });
    const savedLegacyUpdatedAt = hub.store.getTask(legacyTask.id).updatedAt;

    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: legacyRoom.id });
    assert.equal(legacyRoom.events[0].payload.delivery, undefined, 'opening already-seen legacy room must not fabricate delivery timestamps');
    assert.equal(hub.store.getTask(legacyTask.id).deliveredAt, '2026-12-27T09:00:01.000Z');
    assert.equal(hub.store.getTask(legacyTask.id).readAt, '2026-12-27T09:00:05.000Z');
    assert.equal(hub.store.getTask(legacyTask.id).updatedAt, savedLegacyUpdatedAt);
  });

  await t.test('3. Full 5/5 halted room and open idle room never report bucket:working or liveness.kind:working', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    const r1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      maxTurns: 5,
      brief: { goal: 'Fill room to 5/5', done_when: 'Verify halted state' },
      message: 'Turn 1',
      expectReply: false
    });
    const haltedRoomId = r1.structuredContent.room;
    let rev = r1.structuredContent.revision;
    for (let i = 2; i <= 5; i += 1) {
      const res = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
        room: haltedRoomId,
        message: `Turn ${i}`,
        basedOnRevision: rev,
        expectReply: false
      });
      rev = res.structuredContent.revision;
    }

    const haltedRead = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: haltedRoomId });
    assert.equal(haltedRead.structuredContent.status, 'halted');
    assert.equal(haltedRead.structuredContent.halted, true);
    assert.equal(haltedRead.structuredContent.whoseTurn, null);
    assert.equal(haltedRead.structuredContent.bucket, 'halted');
    assert.equal(haltedRead.structuredContent.liveness.kind, 'halted');

    // Open idle room (no pending task, turns still left)
    const idleSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      newRoom: true,
      brief: { goal: 'Idle check', done_when: 'Done' },
      message: 'No reply expected here',
      expectReply: false
    });
    const idleRoomId = idleSend.structuredContent.room;
    const idleRead = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: idleRoomId });
    assert.equal(idleRead.structuredContent.bucket, 'idle');
    assert.equal(idleRead.structuredContent.liveness.kind, 'idle');

    const home = buildHomeSummary(hub.store, { ownerUid: 'local-operator' });
    assert.equal(home.working.length, 0);
    assert.ok(home.halted.some((r) => r.id === haltedRoomId));
    assert.ok(home.idle.some((r) => r.id === idleRoomId));
    assert.match(home.headline, /at turn limit/i);
  });

  await t.test('4. Brief-aware nextAction/closeHint/turnWarning, near-limit & at-limit guidance, gapped fromRevision, and no re-read loop', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    // Brief forbids both closing and extending
    const s1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      maxTurns: 4,
      brief: {
        goal: 'Test brief constraints',
        done_when: 'Stay open',
        constraints: 'Do not close the room and do not extend turns.'
      },
      message: 'Msg 1',
      expectReply: false
    });
    const roomId = s1.structuredContent.room;
    assert.equal(s1.structuredContent.closeHint, null);

    // Turn 2/4 -> 2 turns left (near limit!)
    const s2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Msg 2',
      expectReply: false
    });
    assert.equal(s2.structuredContent.turnsRemaining, 2);
    assert.match(s2.structuredContent.turnWarning, /2 turns remaining/i);
    assert.doesNotMatch(s2.structuredContent.turnWarning, /finish\(\)/i);
    assert.equal(s2.structuredContent.closeHint, null);

    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    const inboxNear = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', { includeAll: true });
    const nearItem = inboxNear.structuredContent.idleRooms.find((r) => r.room === roomId);
    assert.match(nearItem.nextAction, /2 turns left/i);
    assert.doesNotMatch(nearItem.nextAction, /finish\(/i);
    assert.doesNotMatch(nearItem.nextAction, /read_room/i, 'after read_room with unreadCount 0, nextAction must not suggest reading again');

    // Turn 3/4 -> 1 turn left
    const s3 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Msg 3',
      expectReply: false
    });
    assert.equal(s3.structuredContent.turnsRemaining, 1);
    assert.match(s3.structuredContent.turnWarning, /1 turn remaining/i);

    // Turn 4/4 -> at limit (forbids both closing and extending)
    const s4 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Msg 4',
      expectReply: false
    });
    assert.equal(s4.structuredContent.turnsRemaining, 0);
    assert.match(s4.structuredContent.turnWarning, /exhausted/i);
    assert.doesNotMatch(s4.structuredContent.turnWarning, /finish\(\)/i);
    assert.doesNotMatch(s4.structuredContent.turnWarning, /extend in Studio/i);
    const readFull = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    assert.match(readFull.structuredContent.nextAction, /kept open per brief/i);
    assert.doesNotMatch(readFull.structuredContent.nextAction, /finish\(/i);
    assert.doesNotMatch(readFull.structuredContent.nextAction, /extend/i);

    // Normal brief at turn limit explains no separate extend tool + elicitation + Studio URL
    const normal = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      newRoom: true,
      maxTurns: 1,
      brief: { goal: 'Normal room at limit', done_when: 'Done' },
      message: 'Single turn',
      expectReply: false
    });
    assert.match(normal.structuredContent.turnWarning, /No separate extend tool/i);
    assert.match(normal.structuredContent.turnWarning, /Studio/i);
    const normalRead = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: normal.structuredContent.room });
    assert.match(normalRead.structuredContent.nextAction, /No separate extend tool/i);
    assert.match(normalRead.structuredContent.nextAction, /Studio/i);

    // Older pending task + unrelated no-reply message: nextAction fromRevision must NOT miss older task;
    // gapped fromRevision read must NOT mark skipped task/turn as read or bump seenRevision!
    const pend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      newRoom: true,
      brief: { goal: 'Pending + FYI', done_when: 'Done' },
      message: 'Important question needing reply'
    });
    const pendRoom = pend.structuredContent.room;
    const pendRev = pend.structuredContent.rev;
    const pendTaskId = pend.structuredContent.taskId;

    const fyi = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: pendRoom,
      message: 'Unrelated FYI after question',
      expectReply: false
    });
    const fyiRev = fyi.structuredContent.rev;

    // Personal calls inbox BEFORE reading: must point read_room at fromRevision <= pendRev - 1
    const pInbox = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', {});
    const pendItem = pInbox.structuredContent.needsYourAttention.find((r) => r.room === pendRoom);
    assert.ok(pendItem);
    const m = /fromRevision:\s*(\d+)/.exec(pendItem.nextAction);
    assert.ok(m, `expected fromRevision in nextAction: ${pendItem.nextAction}`);
    assert.ok(Number(m[1]) <= pendRev - 1, `fromRevision (${m[1]}) must be <= ${pendRev - 1}`);

    // Gapped read starting right before fyiRev skips pendRev
    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: pendRoom, fromRevision: pendRev });
    assert.equal(hub.store.getTask(pendTaskId).readAt, null, 'gapped read must not mark skipped task read');
    assert.ok((hub.store.contexts.get(pendRoom).agentSeenRevision?.personal || 0) < fyiRev, 'gapped read must not advance seenRevision past skipped turns');
  });

  await t.test('5. Reply correlation metadata, multi-pending ambiguity guard, crossing expectReply:true, invalid target rejection, and roomless skip', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    // Create two pending sends in same room (two open inbound tasks for personal)
    const p1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      brief: { goal: 'Two pending requests', done_when: 'Both answered accurately' },
      message: 'First distinct question about database schema migration safety and rollback strategy.',
      requestId: 'req_multi_1'
    });
    const roomId = p1.structuredContent.room;
    const task1 = p1.structuredContent.taskId;
    const msg1 = p1.structuredContent.messageId;
    const rev1 = p1.structuredContent.rev;

    const p2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Second unrelated question about CDN caching headers and browser stale-while-revalidate.',
      requestId: 'req_multi_2',
      expectReply: true
    });
    const task2 = p2.structuredContent.taskId;
    const msg2 = p2.structuredContent.messageId;
    const rev2 = p2.structuredContent.rev;
    assert.notEqual(task2, task1, 'p2 must create a second distinct open inbound task');

    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });

    // Invalid replyToTaskId rejected pre-flight with ZERO room mutation
    const revBeforeInvalid = hub.store.contexts.get(roomId).revision;
    const turnsBeforeInvalid = hub.store.contexts.get(roomId).turnCount;
    const badReply = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      replyToTaskId: 'task_does_not_exist',
      message: 'Should be rejected'
    });
    assert.equal(badReply.isError, true);
    assert.equal(badReply.structuredContent.status, 'invalid_reply_target');
    assert.equal(hub.store.contexts.get(roomId).revision, revBeforeInvalid);
    assert.equal(hub.store.contexts.get(roomId).turnCount, turnsBeforeInvalid);

    // Ambiguous reply without replyToTaskId/replyToMessageId must NOT guess or close either task
    const ambig = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      message: 'Unanchored message while two are pending',
      expectReply: false
    });
    assert.equal(ambig.structuredContent.ambiguousInboundTasks, true);
    assert.equal(ambig.structuredContent.pendingInboundTasks.length, 2);
    assert.equal(hub.store.getTask(task1).status.state, TASK_STATE.SUBMITTED);
    assert.equal(hub.store.getTask(task2).status.state, TASK_STATE.SUBMITTED);

    // Explicit replyToMessageId correlates specifically to task1
    const reply1 = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      replyToMessageId: msg1,
      message: 'Answer specifically to Q1',
      expectReply: false
    });
    assert.equal(reply1.structuredContent.replyToTaskId, task1);
    assert.equal(reply1.structuredContent.replyToMessageId, msg1);
    assert.equal(reply1.structuredContent.replyToRev, rev1);
    assert.equal(hub.store.getTask(task1).status.state, TASK_STATE.COMPLETED);
    assert.equal(hub.store.getTask(task2).status.state, TASK_STATE.SUBMITTED);

    // Check room.turn event AND team inbox event both carry replyTo* metadata
    const roomEvents = hub.store.contexts.get(roomId).events;
    const replyTurnEv = roomEvents.find((e) => e.payload?.messageId === reply1.structuredContent.messageId);
    assert.equal(replyTurnEv.payload.replyToTaskId, task1);
    assert.equal(replyTurnEv.payload.replyToMessageId, msg1);
    assert.equal(replyTurnEv.payload.replyToRev, rev1);
    const teamPolled = hub.store.pollInboxEvents('team', { includeBacklogOnNull: true, maxEvents: 50 });
    const teamReplyEvents = teamPolled.events.filter((e) => e.data?.messageId === reply1.structuredContent.messageId);
    const completedEv = teamReplyEvents.find((e) => e.type === 'task.completed');
    const receivedEv = teamReplyEvents.find((e) => e.type === 'agent.message.received');
    assert.ok(completedEv, 'expected task.completed event for reply1');
    assert.ok(receivedEv, 'expected agent.message.received event for reply1');
    for (const ev of [completedEv, receivedEv]) {
      assert.equal(ev.data.replyToTaskId, task1);
      assert.equal(ev.data.replyToMessageId, msg1);
      assert.equal(ev.data.replyToRev, rev1);
    }

    // Explicit replyToTaskId correlates task2
    const reply2 = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      replyToTaskId: task2,
      message: 'Answer specifically to Q2',
      expectReply: false
    });
    assert.equal(reply2.structuredContent.replyToTaskId, task2);
    assert.equal(reply2.structuredContent.replyToMessageId, msg2);
    assert.equal(reply2.structuredContent.replyToRev, rev2);
    assert.equal(hub.store.getTask(task2).status.state, TASK_STATE.COMPLETED);

    // Crossing unrelated expectReply:true sends preserve BOTH sides' pendingInboundTasks in needsYourAttention
    const crossA = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      newRoom: true,
      brief: { goal: 'Cross room', done_when: 'Both tracked' },
      message: 'Team asks X'
    });
    const crossRoom = crossA.structuredContent.room;
    const crossTaskTeam = crossA.structuredContent.taskId;
    const crossB = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      to: 'team',
      message: 'Unrelated roomless expectReply:true question Y',
      expectReply: true
    });
    assert.equal(crossB.structuredContent.continuedConversation, true);
    assert.equal(crossB.structuredContent.room, crossRoom);
    assert.ok(crossB.structuredContent.otherOpenConversations >= 1);
    assert.equal(hub.store.getTask(crossTaskTeam).status.state, TASK_STATE.SUBMITTED);
    const pCrossInbox = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', {});
    assert.ok(pCrossInbox.structuredContent.needsYourAttention.some((r) => r.room === crossRoom && r.pendingInboundTasks?.some((t) => t.taskId === crossTaskTeam)));
    const tCrossInbox = await callTool(baseUrl, { token: team.bearerToken }, 'inbox', {});
    assert.ok(tCrossInbox.structuredContent.needsYourAttention.some((r) => r.room === crossRoom && r.pendingInboundTasks?.some((t) => t.taskId === crossB.structuredContent.taskId)));

    // Roomless send skips halted room
    const haltedOnly = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      newRoom: true,
      maxTurns: 1,
      message: 'Single turn to halt',
      expectReply: false
    });
    const haltedId = haltedOnly.structuredContent.room;
    assert.equal(hub.store.contexts.get(haltedId).halted, true);
    const afterHaltSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      message: 'Should NOT pick halted room'
    });
    assert.notEqual(afterHaltSend.structuredContent.room, haltedId);
  });

  await t.test('6. Turn-limit matrix: final-turn expectReply:true warning, accepted MRTR elicitation completing pending task, unsupported client + Studio extend', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    const r1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      maxTurns: 2,
      brief: { goal: 'Turn-limit matrix', done_when: 'Extended and answered' },
      message: 'Turn 1'
    });
    const roomId = r1.structuredContent.room;
    const task1 = r1.structuredContent.taskId;
    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });

    // Final turn (2/2) with expectReply:true warns peer cannot reply until extended
    const r2 = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      replyToTaskId: task1,
      message: 'Turn 2 expecting reply on final turn',
      expectReply: true
    });
    assert.equal(r2.structuredContent.halted, true);
    assert.equal(r2.structuredContent.turnsRemaining, 0);
    assert.match(r2.content[0].text, /cannot reply until turns are extended/i);
    assert.equal(hub.store.getTask(task1).status.state, TASK_STATE.COMPLETED);
    const task2 = r2.structuredContent.taskId;

    // Unsupported client (no elicitation.form capability) hits clear error explaining extension options
    const noElicit = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      replyToTaskId: task2,
      message: 'Blocked reply without elicitation'
    });
    assert.equal(noElicit.isError, true);
    assert.equal(noElicit.structuredContent.status, 'turn_limit_reached');
    assert.equal(noElicit.structuredContent.canExtendTurns, true);
    assert.match(noElicit.content[0].text, /No separate extend tool/i);
    assert.match(noElicit.content[0].text, /Studio/i);

    // Elicitation-capable client gets input_required, then accepts extend_6 -> unblocks and completes task2!
    const askExt = await callTool(
      baseUrl,
      { token: team.bearerToken },
      'send',
      { room: roomId, replyToTaskId: task2, message: 'Reply after elicitation extend' },
      { _meta: { 'io.modelcontextprotocol/clientCapabilities': { elicitation: { form: {} } } } }
    );
    assert.equal(askExt.resultType, 'input_required');
    assert.ok(askExt.inputRequests?.extend_turns);
    assert.ok(askExt.requestState);

    const accepted = await callTool(
      baseUrl,
      { token: team.bearerToken },
      'send',
      { room: roomId, replyToTaskId: task2, message: 'Reply after elicitation extend' },
      {
        requestState: askExt.requestState,
        inputResponses: { extend_turns: { action: 'accept', content: { decision: 'extend_6' } } }
      }
    );
    assert.equal(accepted.structuredContent.extendedByElicitation, 6);
    assert.equal(accepted.structuredContent.halted, false);
    assert.equal(accepted.structuredContent.replyToTaskId, task2);
    assert.equal(hub.store.getTask(task2).status.state, TASK_STATE.COMPLETED);

    // Studio humanExtendRoomTurns on a separate halted room unblocks it cleanly
    const sRoom = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      newRoom: true,
      maxTurns: 1,
      message: 'Studio extend test',
      expectReply: false
    });
    const studioRoomId = sRoom.structuredContent.room;
    assert.equal(hub.store.contexts.get(studioRoomId).halted, true);
    const extResult = humanExtendRoomTurns(hub.store, studioRoomId, { operator: { uid: 'local-operator' } });
    assert.equal(extResult.room.halted, false);
    assert.equal(extResult.room.maxTurns, 6);
    const postStudioSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: studioRoomId,
      message: 'Now allowed after Studio extend',
      expectReply: false
    });
    assert.equal(postStudioSend.structuredContent.status, 'sent_final');
  });

  await t.test('7. Subscription lifecycle: cancel, abandoned-stream rotation eviction, live SDK v2.6.0 reconnect with cursor, no resurrection, disconnected replay', async (st) => {
    const hub = createSwitchboardServer({
      connectDemoAgents: false,
      allowLoopbackWebhooks: true,
      requireMcpAuth: true,
      eventStreamMaxMs: 250,
      eventRotationGraceMs: 1500
    });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal' });

    // 7a. Disconnected delivery: queued -> replay on connect -> delivered -> read
    const offlineSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      brief: { goal: 'Disconnected replay', done_when: 'Delivered on reconnect' },
      message: 'Sent while offline'
    });
    const offlineRoom = offlineSend.structuredContent.room;
    assert.equal(offlineSend.structuredContent.deliveryState, 'queued');
    const preCursor = 'seq_0_invalid_force_replay';

    // 7b. Live @modelcontextprotocol/client@2.6.0 EventsClientExtension reconnects across rotation with cursor, 0 missed, 0 duplicates
    const eventsExt = new EventsClientExtension();
    const client = new Client(
      { name: 'personal', version: '2.1.358' },
      { versionNegotiation: { mode: 'auto' }, extensions: [eventsExt] }
    );
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${personal.bearerToken}` } }
    });
    await client.connect(transport);
    st.after(() => client.close().catch(() => {}));

    const sub = await eventsExt.subscribe({ name: 'agent.message.received', delivery: 'push', cursor: preCursor });
    const receivedIds = [];
    let stopLoop = false;
    const drainPromise = (async () => {
      for await (const ev of sub) {
        receivedIds.push(ev.data?.messageId || ev.eventId);
        if (stopLoop) break;
      }
    })();

    // Wait through at least two stream rotations (250ms each) while sending messages
    await waitUntil(() => receivedIds.includes(offlineSend.structuredContent.messageId), { timeoutMs: 2500 });
    assert.equal(hub.store.getTask(offlineSend.structuredContent.taskId).deliveredAt !== null, true);

    const sentMsgIds = [offlineSend.structuredContent.messageId];
    for (let i = 1; i <= 3; i += 1) {
      await new Promise((r) => setTimeout(r, 280));
      const res = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
        room: offlineRoom,
        message: `Live rotation message ${i}`,
        expectReply: false
      });
      sentMsgIds.push(res.structuredContent.messageId);
    }

    await waitUntil(() => sentMsgIds.every((id) => receivedIds.includes(id)), { timeoutMs: 4000 });
    assert.equal(new Set(receivedIds).size, receivedIds.length, 'must have zero duplicate deliveries across rotation');
    for (const id of sentMsgIds) {
      assert.ok(receivedIds.includes(id), `missed message ${id} across rotation`);
    }

    // Cancel subscription and confirm inbox()/list_agents() NEVER resurrect it
    stopLoop = true;
    await sub.cancel();
    await drainPromise.catch(() => {});
    await waitUntil(() => !hub.store.hasActiveEventSubscription('personal'), { timeoutMs: 1500 });
    assert.equal(hub.store.hasActiveEventSubscription('personal'), false);

    await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', {});
    await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', {});
    assert.equal(hub.store.hasActiveEventSubscription('personal'), false, 'inbox/list_agents must never resurrect subscription');

    // Read room after replay confirms read state
    const readOffline = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: offlineRoom });
    assert.ok(readOffline.structuredContent.events.some((e) => e.payload?.delivery?.state === 'read'));

    // 7c. Abandoned unclosed raw HTTP stream rotates and evicts cleanly within maxStreamMs + rotationGraceMs
    const abandoned = await registerMcpAgent(baseUrl, { id: 'abandoned' });
    const ac = new AbortController();
    st.after(() => ac.abort());
    const sse = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${abandoned.bearerToken}`
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 77, method: 'events/stream', params: { name: 'agent.message.received' } })
    });
    assert.equal(sse.status, 200);
    // Intentionally do NOT cancel or drain after reading initial frame
    assert.equal(hub.store.hasActiveEventSubscription('abandoned'), true);
    const evicted = await waitUntil(() => !hub.store.hasActiveEventSubscription('abandoned'), { timeoutMs: 2600 });
    assert.equal(evicted, true, 'abandoned stream must be evicted within eventStreamMaxMs + eventRotationGraceMs');

    // 7d. notifications/cancelled evicts immediately
    const cancellable = await registerMcpAgent(baseUrl, { id: 'cancellable' });
    const ac2 = new AbortController();
    st.after(() => ac2.abort());
    const sse2 = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac2.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${cancellable.bearerToken}`
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 88, method: 'events/stream', params: { name: 'agent.message.received' } })
    });
    assert.equal(sse2.status, 200);
    assert.equal(hub.store.hasActiveEventSubscription('cancellable'), true);

    const cancelRes = await mcpPost(baseUrl, {
      token: cancellable.bearerToken,
      method: 'notifications/cancelled',
      params: { requestId: 88 },
      notification: true
    });
    assert.equal(cancelRes.status, 202);
    const evictedCancel = await waitUntil(() => !hub.store.hasActiveEventSubscription('cancellable'), { timeoutMs: 500 });
    assert.equal(evictedCancel, true, 'notifications/cancelled must evict subscription immediately');
  });
});
