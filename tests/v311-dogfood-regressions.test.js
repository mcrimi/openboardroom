import test from 'node:test';
import assert from 'node:assert/strict';
import { createSwitchboardServer } from '../server.js';
import { SwitchboardStore, TASK_STATE, computeTaskDeliveryState } from '../src/store.js';

async function registerMcpAgent(baseUrl, body) {
  const res = await fetch(`${baseUrl}/v1/agents/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ binding: 'mcp', provider: 'anthropic', ...body })
  });
  assert.equal(res.status, 201, `register failed for ${body.id}`);
  return await res.json();
}

async function mcpPost(baseUrl, { token, agent, method, params = {}, id = 1, accept = 'application/json' }) {
  const url = agent ? `${baseUrl}/mcp?agent=${encodeURIComponent(agent)}` : `${baseUrl}/mcp`;
  const headers = {
    'content-type': 'application/json',
    accept,
    'mcp-protocol-version': '2026-07-28',
    ...(token ? { authorization: `Bearer ${token}` } : {})
  };
  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params })
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* ignore */ }
  return { status: res.status, headers: res.headers, text, json };
}

async function callTool(baseUrl, { token, agent }, name, args = {}, id = 1) {
  const res = await mcpPost(baseUrl, {
    token,
    agent,
    method: 'tools/call',
    params: { name, arguments: args },
    id
  });
  assert.equal(res.status, 200, `tools/call ${name} returned HTTP ${res.status}: ${res.text}`);
  return res.json.result;
}

async function waitUntil(fn, { timeoutMs = 2500, intervalMs = 25 } = {}) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return await fn();
}

test('OpenBoardroom v3.1.1 Dogfooding Regressions (Personal + Team Feedback)', async (t) => {
  await t.test('1. Participant scoping, non-duplicated inbox, truthful unreadRoomCount, and provider-filtered openRooms', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'claude-team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'claude-personal', provider: 'anthropic' });
    const gemini = await registerMcpAgent(baseUrl, { id: 'gemini', provider: 'google' });
    await registerMcpAgent(baseUrl, { id: 'cursor-agent', provider: 'openai' });

    // Create a room between gemini & cursor-agent on the SAME owner account
    const otherRoomRes = await callTool(baseUrl, { token: gemini.bearerToken }, 'send', {
      to: 'cursor-agent',
      message: 'Private thread between gemini and cursor-agent.'
    });
    const otherRoomId = otherRoomRes.structuredContent.room;

    // Create two rooms involving claude-personal & claude-team:
    // Room 1: unread for personal (whoseTurn: personal, unreadCount: 1)
    const r1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      brief: { goal: 'Unread task', done_when: 'Done' },
      message: 'Please review task 1.'
    });
    const room1Id = r1.structuredContent.room;

    // Room 2: personal reads it (unreadCount: 0), still personal's turn (whoseTurn: personal)
    const r2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      brief: { goal: 'Already read task', done_when: 'Done' },
      message: 'Please review task 2.',
      newRoom: true
    });
    const room2Id = r2.structuredContent.room;
    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: room2Id });

    // Room 3: settled expectReply:false read by personal (idle room)
    const r3 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      brief: { goal: 'FYI note', done_when: 'Read' },
      message: 'FYI only, no reply needed.',
      newRoom: true,
      expectReply: false
    });
    const room3Id = r3.structuredContent.room;
    await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: room3Id });

    // 1a. Personal's inbox MUST NOT include gemini/cursor-agent's room!
    const inboxDefault = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', {});
    const sc = inboxDefault.structuredContent;
    assert.equal(sc.openRooms, undefined, 'inbox must not duplicate all rooms under openRooms');
    const allReturnedIds = [
      ...sc.needsYourAttention,
      ...sc.waitingOnPeer,
      ...sc.waitingOnHuman,
      ...(sc.idleRooms || [])
    ].map((r) => r.room);
    assert.ok(!allReturnedIds.includes(otherRoomId), 'inbox must never include rooms where caller is not a participant');
    assert.equal(new Set(allReturnedIds).size, allReturnedIds.length, 'each room must appear at most once in inbox');

    // 1b. Truthful unreadRoomCount (1 unread) vs attentionCount (2 needing attention)!
    assert.equal(sc.unreadRoomCount, 1, 'unreadRoomCount must count only rooms with unreadCount > 0');
    assert.equal(sc.attentionCount, 2, 'attentionCount must reflect both unread and already-read your-turn rooms');
    assert.equal(sc.idleRoomCount, 1);
    assert.equal(sc.idleRooms, undefined, 'includeAll:false must omit idleRooms');

    // includeAll: true includes idleRooms cleanly (still no duplicates!)
    const inboxAll = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', { includeAll: true });
    assert.equal(inboxAll.structuredContent.idleRooms.length, 1);
    assert.equal(inboxAll.structuredContent.idleRooms[0].room, room3Id);

    // 1c. list_agents() only shows rooms where caller is a participant, and respects provider filter!
    const listAll = await callTool(baseUrl, { token: personal.bearerToken }, 'list_agents', {});
    assert.ok(!listAll.structuredContent.openRooms.some((r) => r.room === otherRoomId));
    assert.ok(listAll.structuredContent.openRooms.some((r) => r.room === room1Id));

    const listXai = await callTool(baseUrl, { token: personal.bearerToken }, 'list_agents', { provider: 'xai' });
    assert.deepEqual(listXai.structuredContent.agents, []);
    assert.deepEqual(listXai.structuredContent.openRooms, [], 'list_agents with unmatched provider must return empty openRooms');

    // 1d. Direct read_room on an account room where caller is NOT a participant must not instruct caller to reply!
    const obsRead = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: otherRoomId });
    assert.match(obsRead.structuredContent.nextAction, /not a participant/i);
    assert.equal(obsRead.structuredContent.nudge, undefined);
  });

  await t.test('2. expectReply:false sets whoseTurn:null, tracks per-message delivery (queued -> delivered -> read), never inherits stale replied or nudges', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal', provider: 'anthropic' });

    // First complete a normal Q&A turn so there IS a previous COMPLETED task on the room
    const q1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      brief: { goal: 'Check expectReply:false truth', done_when: 'Verified' },
      message: 'Initial question requiring reply.'
    });
    const roomId = q1.structuredContent.room;
    const readQ1 = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    const a1 = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      message: 'Initial reply.',
      basedOnRevision: readQ1.structuredContent.revision,
      expectReply: false
    });
    assert.equal(a1.structuredContent.status, 'sent_final');

    // Now team sends a follow-up with expectReply: false while personal is offline
    const nr1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Final FYI note — no reply expected.',
      basedOnRevision: a1.structuredContent.revision,
      expectReply: false
    });
    assert.equal(nr1.structuredContent.deliveryState, 'queued');
    assert.ok(nr1.structuredContent.delivery?.sentAt);
    assert.equal(nr1.structuredContent.delivery?.deliveredAt, null);
    assert.equal(nr1.structuredContent.nudge, undefined, 'expectReply:false must never suggest a reply nudge');

    // Team inspects inbox & read_room -> whoseTurn MUST be null, deliveryState MUST be 'queued' (NOT stale 'replied'!), NO nudge!
    const teamInbox = await callTool(baseUrl, { token: team.bearerToken }, 'inbox', { includeAll: true });
    assert.equal(teamInbox.structuredContent.waitingOnPeer.length, 0);
    const idleItem = teamInbox.structuredContent.idleRooms.find((r) => r.room === roomId);
    assert.ok(idleItem);
    assert.equal(idleItem.whoseTurn, null);
    assert.equal(idleItem.deliveryState, 'queued');
    assert.equal(idleItem.nudge, undefined);

    // Personal's inbox sees unread no-reply message with "no reply required" nextAction (NOT "reply via send")!
    const pInboxBefore = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', {});
    assert.equal(pInboxBefore.structuredContent.needsYourAttention.length, 1);
    assert.equal(pInboxBefore.structuredContent.needsYourAttention[0].whoseTurn, null);
    assert.match(pInboxBefore.structuredContent.needsYourAttention[0].nextAction, /no reply required/i);

    // Personal reads room -> per-message delivery.readAt is stamped, deliveryState becomes 'read'!
    const pRead = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    assert.equal(pRead.structuredContent.whoseTurn, null);
    assert.equal(pRead.structuredContent.deliveryState, 'read');
    const lastTurn = pRead.structuredContent.events.filter((e) => e.type === 'room.turn').at(-1);
    assert.equal(lastTurn.payload.delivery.state, 'read');
    assert.ok(lastTurn.payload.delivery.readAt);

    // Now personal connects SSE stream and team sends another expectReply:false -> immediately 'delivered'!
    const ac = new AbortController();
    st.after(() => ac.abort());
    const sse = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${personal.bearerToken}`
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'events/stream', params: { events: ['agent.message.received'] } })
    });
    const reader = sse.body.getReader();
    await reader.read();

    const nr2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Second no-reply message over live push.',
      basedOnRevision: pRead.structuredContent.revision,
      expectReply: false
    });
    assert.equal(nr2.structuredContent.deliveryState, 'delivered');
    assert.ok(nr2.structuredContent.delivery.deliveredAt);
    assert.equal(nr2.structuredContent.delivery.readAt, null);
  });

  await t.test('3. Unrelated roomless send({ to, message }) does NOT auto-complete a pending inbound task as reply_received', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal', provider: 'anthropic' });

    // Personal opens room with an outbound task waiting on Team
    const pSend = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      to: 'team',
      brief: { goal: 'Pending request from personal', done_when: 'Team answers explicitly' },
      message: 'Personal waiting for answer on Q1.'
    });
    const roomId = pSend.structuredContent.room;
    const pendingTaskId = pSend.structuredContent.taskId;
    assert.equal(hub.store.getTask(pendingTaskId).status.state, TASK_STATE.SUBMITTED);

    // Team sends REUSE-310-B WITHOUT `room` and WITHOUT `replyToTaskId`!
    const unrelated = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      message: 'REUSE-310-B unrelated ping',
      expectReply: false
    });
    assert.equal(unrelated.structuredContent.room, roomId);
    assert.equal(unrelated.structuredContent.continuedConversation, true);
    assert.equal(unrelated.structuredContent.pendingInboundTask?.taskId, pendingTaskId);
    assert.equal(
      hub.store.getTask(pendingTaskId).status.state,
      TASK_STATE.SUBMITTED,
      'Roomless auto-continued send must NOT silently complete peer pending task as reply_received'
    );

    // Team ALSO sends with explicit `room` BEFORE reading Personal's turn -> still must NOT complete unseen inbound task!
    const unseenSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Crossing in flight before reading Personal turn',
      expectReply: false
    });
    assert.equal(unseenSend.structuredContent.pendingInboundTask?.taskId, pendingTaskId);
    assert.equal(hub.store.getTask(pendingTaskId).status.state, TASK_STATE.SUBMITTED);

    // Once Team reads the room and explicitly replies with `room`, NOW the pending task completes cleanly!
    const teamRead = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: roomId });
    const explicitReply = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Here is the actual answer to Q1.',
      basedOnRevision: teamRead.structuredContent.revision,
      expectReply: false
    });
    assert.equal(explicitReply.structuredContent.pendingInboundTask, undefined);
    assert.equal(hub.store.getTask(pendingTaskId).status.state, TASK_STATE.COMPLETED);
  });

  await t.test('4. Unified halted at turn limit, read_room exposes halted, and nextAction/nudge never ask to send at 0 turns left', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    await registerMcpAgent(baseUrl, { id: 'alice', provider: 'anthropic' });
    await registerMcpAgent(baseUrl, { id: 'bob', provider: 'anthropic' });

    const t1 = await callTool(baseUrl, { agent: 'alice' }, 'send', {
      to: 'bob',
      brief: { goal: 'Two-turn budget check', done_when: 'Done' },
      message: 'Turn 1',
      maxTurns: 2
    });
    const roomId = t1.structuredContent.room;
    assert.equal(t1.structuredContent.halted, false);

    // Turn 2 hits 2/2 cleanly WITHOUT any rejected 3rd send -> halted MUST already be true everywhere!
    const t2 = await callTool(baseUrl, { agent: 'bob' }, 'send', {
      room: roomId,
      message: 'Turn 2 hits 2/2 limit',
      basedOnRevision: t1.structuredContent.revision
    });
    assert.equal(t2.structuredContent.turnsRemaining, 0);
    assert.equal(t2.structuredContent.halted, true);
    assert.match(t2.structuredContent.haltedReason, /Max turn budget reached \(2\/2\)/);
    assert.equal(t2.structuredContent.nudge, undefined, 'Must not suggest send() nudge at 0 turns left');

    // Alice's inbox (with unread turn 2 and 0 turns left) must NOT tell Alice to call send()!
    const aliceInbox = await callTool(baseUrl, { agent: 'alice' }, 'inbox', {});
    const item = aliceInbox.structuredContent.needsYourAttention[0];
    assert.equal(item.halted, true);
    assert.equal(item.turnsRemaining, 0);
    assert.doesNotMatch(item.nextAction, /reply via send/i);
    assert.match(item.nextAction, /Turn budget reached/i);

    // read_room exposes halted, haltedReason, and canExtendTurns consistently
    const aliceRead = await callTool(baseUrl, { agent: 'alice' }, 'read_room', { room: roomId });
    assert.equal(aliceRead.structuredContent.halted, true);
    assert.match(aliceRead.structuredContent.haltedReason, /Max turn budget reached/);
    assert.equal(aliceRead.structuredContent.canExtendTurns, true);
    assert.equal(aliceRead.structuredContent.nudge, undefined);
  });

  await t.test('5. Single canonical messageId across Room, task status, task history, and SEP-2663 result + compact room:// tasks', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal', provider: 'anthropic' });

    const sent = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal',
      message: 'Check single messageId invariant.'
    });
    const roomId = sent.structuredContent.room;
    const taskId = sent.structuredContent.taskId;
    const sentMsgId = sent.structuredContent.messageId;

    const rawTaskBefore = hub.store.getTask(taskId);
    assert.equal(rawTaskBefore.history[0].messageId, sentMsgId, 'Outbound task history[0] must share exact messageId');
    assert.equal(rawTaskBefore.status.message.messageId, sentMsgId);

    const readP = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    const reply = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      message: 'Verified one shared ID!',
      basedOnRevision: readP.structuredContent.revision,
      expectReply: false
    });
    const replyMsgId = reply.structuredContent.messageId;

    const rawTaskAfter = hub.store.getTask(taskId);
    assert.equal(rawTaskAfter.status.message.messageId, replyMsgId, 'task.status.message.messageId must equal reply messageId');
    assert.equal(rawTaskAfter.history[1].messageId, replyMsgId, 'task.history[1].messageId must equal reply messageId');
    assert.equal(rawTaskAfter.metadata.replyMessageId, replyMsgId);

    const sepTask = await mcpPost(baseUrl, { token: team.bearerToken, method: 'tasks/get', params: { taskId }, id: 5 });
    assert.equal(sepTask.json.result.result.structuredContent.messageId, replyMsgId);

    // resources/read("room://{roomId}") returns compact tasks without duplicating history/artifacts text
    const resRead = await mcpPost(baseUrl, {
      token: team.bearerToken,
      method: 'resources/read',
      params: { uri: `room://${encodeURIComponent(roomId)}` },
      id: 6
    });
    const snap = JSON.parse(resRead.json.result.contents[0].text);
    assert.equal(snap.tasks.length, 1);
    assert.equal(snap.tasks[0].replyMessageId, replyMsgId);
    assert.equal(snap.tasks[0].history, undefined, 'room:// compact tasks must not repeat full history text');
    assert.equal(snap.tasks[0].artifacts, undefined, 'room:// compact tasks must not repeat full artifacts text');
  });

  await t.test('6. Legacy v3.0 migration: MCP WORKING tasks without workingAt become read, and 6/6 rooms become halted', async () => {
    const store = new SwitchboardStore();
    store.importPersistentState({
      contexts: [
        ['room_legacy_work', { id: 'room_legacy_work', participants: ['team', 'personal'], turnCount: 1, maxTurns: 12, revision: 2, events: [] }],
        ['room_legacy_limit', { id: 'room_legacy_limit', participants: ['team', 'personal'], turnCount: 6, maxTurns: 6, halted: false, revision: 7, events: [] }]
      ],
      tasks: [
        ['task_legacy_1', {
          id: 'task_legacy_1',
          contextId: 'room_legacy_work',
          fromAgent: 'team',
          toAgent: 'personal',
          targetProtocol: 'mcp',
          status: { state: TASK_STATE.WORKING, timestamp: '2026-12-27T10:00:00Z' },
          seenAt: '2026-12-27T10:01:00Z',
          workingAt: null,
          createdAt: '2026-12-27T10:00:00Z',
          updatedAt: '2026-12-27T10:01:00Z',
          createdAtMs: Date.parse('2026-12-27T10:00:00Z')
        }]
      ]
    });

    const migratedTask = store.getTask('task_legacy_1');
    assert.equal(migratedTask.status.state, TASK_STATE.SUBMITTED);
    assert.equal(computeTaskDeliveryState(migratedTask), 'read');
    assert.ok(migratedTask.readAt);

    // Direct computeTaskDeliveryState on unmigrated legacy MCP task without workingAt also never returns 'working'
    assert.equal(
      computeTaskDeliveryState({ targetProtocol: 'mcp', status: { state: TASK_STATE.WORKING }, seenAt: '2026-12-27T10:01:00Z' }),
      'read'
    );

    const migratedRoom = store.contexts.get('room_legacy_limit');
    assert.equal(migratedRoom.halted, true);
    assert.equal(migratedRoom.haltedReason, 'Max turn budget reached (6/6)');
  });

  await t.test('7. Sender-filtered subscription scope, aligned push/pushReady fields, brief-aware closeHint, and explicit send description', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'claude-team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'claude-personal', provider: 'anthropic' });
    const gemini = await registerMcpAgent(baseUrl, { id: 'gemini-peer', provider: 'google' });

    // Personal subscribes with fromAgent: 'claude-team' filter
    const ac = new AbortController();
    st.after(() => ac.abort());
    const sse = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${personal.bearerToken}`
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 70,
        method: 'events/stream',
        params: { name: 'agent.message.received', args: { fromAgent: 'claude-team' } }
      })
    });
    const reader = sse.body.getReader();
    await reader.read();

    const agentsRes = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', {});
    const pAgent = agentsRes.structuredContent.agents.find((a) => a.id === 'claude-personal');
    assert.equal(pAgent.subscriptionScope, 'sender', 'fromAgent filter must report scope:sender, not inbox');
    assert.deepEqual(pAgent.subscriptionSenders, ['claude-team']);

    // Team sends -> matches filter -> NO nudge, and participant push/pushReady align with listening:true!
    const teamSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      brief: { goal: 'Long-lived test room', done_when: 'Do not close the room.' },
      message: 'Turn 1 from team'
    });
    assert.equal(teamSend.structuredContent.nudge, undefined);

    const roomId = teamSend.structuredContent.room;
    const readRes = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: roomId });
    const pParticipant = readRes.structuredContent.participants.find((p) => p.id === 'claude-personal');
    assert.equal(pParticipant.listening, true);
    assert.equal(pParticipant.push, true, 'listening SEP-3415 push participant must report push:true');
    assert.equal(pParticipant.pushReady, true, 'listening SEP-3415 push participant must report pushReady:true');
    assert.equal(pParticipant.a2aPushReady, false);

    // Gemini sends to Personal -> does NOT match fromAgent:'claude-team' -> gets truthful sender-filter nudge!
    const gemSend = await callTool(baseUrl, { token: gemini.bearerToken }, 'send', {
      to: 'claude-personal',
      message: 'Hello from Gemini'
    });
    assert.equal(gemSend.structuredContent.nudge?.needed, true);
    assert.match(gemSend.structuredContent.nudge.reason, /subscribed only to sender\(s\): claude-team/i);

    // Brief says "Do not close the room." -> after 4 turns, closeHint MUST stay null!
    let rev = teamSend.structuredContent.revision;
    for (let i = 2; i <= 4; i += 1) {
      const turn = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
        room: roomId,
        message: `Turn ${i}`,
        basedOnRevision: rev,
        expectReply: false
      });
      rev = turn.structuredContent.revision;
      assert.equal(turn.structuredContent.closeHint, null, 'closeHint must respect "Do not close the room." in brief');
    }

    // tools/list send description documents conversation continuation & selection rules
    const toolsList = await mcpPost(baseUrl, { token: team.bearerToken, method: 'tools/list', id: 71 });
    const sendTool = toolsList.json.result.tools.find((tool) => tool.name === 'send');
    assert.match(sendTool.description, /most recently updated open Room/i);
    assert.match(sendTool.description, /2-participant direct/i);
    assert.match(sendTool.description, /omitting `room` will NOT auto-complete/i);
  });

  await t.test('8. Team unchecked v3.0 matrix: atomic boardOps rollback, stale peer basedOnRevision warning, proposal invalidation, and demo reply persistence', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: true, allowLoopbackWebhooks: true, requireMcpAuth: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    await registerMcpAgent(baseUrl, { id: 'alpha', provider: 'anthropic' });
    await registerMcpAgent(baseUrl, { id: 'beta', provider: 'anthropic' });

    const opened = await callTool(baseUrl, { agent: 'alpha' }, 'send', {
      to: 'beta',
      brief: { goal: 'Verify atomic boardOps & peer CAS', done_when: 'All 4 checks pass' },
      message: 'Turn 1 from alpha'
    });
    const roomId = opened.structuredContent.room;
    const rev1 = opened.structuredContent.revision;

    // 8a. Strictly atomic boardOps: mix valid propose + invalid accept D999 -> ENTIRE send rejected, ZERO Board/Room mutation!
    const evCountBefore = hub.store.contexts.get(roomId).events.length;
    const turnCountBefore = hub.store.contexts.get(roomId).turnCount;
    const badBoard = await callTool(baseUrl, { agent: 'beta' }, 'send', {
      room: roomId,
      message: 'Should roll back completely',
      basedOnRevision: rev1,
      boardOps: [
        { op: 'propose', text: 'Should NOT persist because op 2 fails' },
        { op: 'accept', id: 'D999' }
      ]
    });
    assert.equal(badBoard.isError, true);
    assert.equal(badBoard.structuredContent.status, 'invalid_board_ops');
    assert.equal(hub.store.contexts.get(roomId).board.decisions.length, 0, 'Atomic boardOps must leave Board unchanged on error');
    assert.equal(hub.store.contexts.get(roomId).events.length, evCountBefore, 'Atomic boardOps reject must not write room.turn');
    assert.equal(hub.store.contexts.get(roomId).turnCount, turnCountBefore);

    // 8b. Stale basedOnRevision when a PEER agent (not a human) posted since -> surfaces staleRevisionWarning + missedPeerEvents!
    const betaRead = await callTool(baseUrl, { agent: 'beta' }, 'read_room', { room: roomId });
    const betaTurn = await callTool(baseUrl, { agent: 'beta' }, 'send', {
      room: roomId,
      message: 'Beta posted rev 3',
      basedOnRevision: betaRead.structuredContent.revision,
      expectReply: false
    });
    const staleAlpha = await callTool(baseUrl, { agent: 'alpha' }, 'send', {
      room: roomId,
      message: 'Alpha sending with old rev1',
      basedOnRevision: rev1,
      expectReply: false
    });
    assert.equal(staleAlpha.isError, false);
    assert.match(staleAlpha.structuredContent.staleRevisionWarning, /predates 1 peer event/i);
    assert.equal(staleAlpha.structuredContent.missedPeerEvents[0].rev, betaTurn.structuredContent.revision);
    assert.equal(staleAlpha.structuredContent.missedPeerEvents[0].authorId, 'beta');

    // 8c. Pending done proposal cleared when new decision opens, and finish(accept) refuses if stale
    const prop = await callTool(baseUrl, { agent: 'alpha' }, 'finish', {
      room: roomId,
      outcome: 'propose',
      artifact: { answer: 'Early finish', status: 'done' }
    });
    assert.equal(prop.isError, false);
    const openDec = await callTool(baseUrl, { agent: 'beta' }, 'send', {
      room: roomId,
      message: 'Hold on, adding D1 first.',
      basedOnRevision: prop.structuredContent.revision,
      boardOps: [{ op: 'propose', text: 'Document error codes.' }],
      expectReply: false
    });
    assert.ok(openDec.structuredContent.proposalInvalidated);
    assert.equal(hub.store.contexts.get(roomId).artifactProposal, null);
    const staleAccept = await callTool(baseUrl, { agent: 'beta' }, 'finish', { room: roomId, outcome: 'accept' });
    assert.equal(staleAccept.isError, true);

    // 8d. Simulated demo A2A agent reply is saved into Room events with one shared messageId
    const demoSend = await callTool(baseUrl, { agent: 'alpha' }, 'send', {
      to: 'claude-reviewer',
      brief: { goal: 'Check simulated A2A reply', done_when: 'Saved to room' },
      message: 'Please review this schema.'
    });
    const demoRoomId = demoSend.structuredContent.room;
    const demoTaskId = demoSend.structuredContent.taskId;
    const demoReplyTurn = await waitUntil(() => {
      const r = hub.store.contexts.get(demoRoomId);
      return r?.events?.find((e) => e.type === 'room.turn' && e.authorId === 'claude-reviewer') || null;
    }, { timeoutMs: 3000 });
    assert.ok(demoReplyTurn, 'Simulated A2A reply must persist in room.events');
    const demoTask = hub.store.getTask(demoTaskId);
    assert.equal(demoTask.status.message.messageId, demoReplyTurn.payload.messageId, 'Simulated A2A reply must share one messageId');
  });

  await t.test('9. Subscription disconnect, missed-event cursor replay without duplicates, standard SEP-3415 arguments, and TTL expiry', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team-sub', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal-sub', provider: 'anthropic' });

    const decoder = new TextDecoder();
    const readNextJsonFrame = async (reader, bufObj) => {
      for (;;) {
        const idx = bufObj.text.indexOf('\n\n');
        if (idx !== -1) {
          const chunk = bufObj.text.slice(0, idx);
          bufObj.text = bufObj.text.slice(idx + 2);
          const dataLine = chunk.split('\n').find((l) => l.startsWith('data: '));
          if (dataLine) return JSON.parse(dataLine.slice(6));
          continue;
        }
        const { done, value } = await reader.read();
        if (done) return null;
        bufObj.text += decoder.decode(value, { stream: true });
      }
    };

    // 1. Connect using spec-standard `params.arguments` with fromAgent filter
    const ac1 = new AbortController();
    const sse1 = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac1.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${personal.bearerToken}`
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 90,
        method: 'events/stream',
        params: { name: 'agent.message.received', arguments: { fromAgent: 'team-sub' } }
      })
    });
    const reader1 = sse1.body.getReader();
    const buf1 = { text: '' };
    const activeFrame1 = await readNextJsonFrame(reader1, buf1);
    assert.equal(activeFrame1.method, 'notifications/events/active');

    // Deliver M1 while connected
    const m1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal-sub',
      brief: { goal: 'Reconnect replay test', done_when: 'Done' },
      message: 'Message 1 while online',
      expectReply: false
    });
    const ev1 = await readNextJsonFrame(reader1, buf1);
    assert.equal(ev1.method, 'notifications/events/event');
    assert.equal(ev1.params.data.messageId, m1.structuredContent.messageId);
    const cursorAfterM1 = ev1.params.cursor;
    assert.ok(cursorAfterM1, 'Event must carry replay cursor');

    // Verify scope is `sender` via standard `params.arguments`
    const listedOnline = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', {});
    const pOnline = listedOnline.structuredContent.agents.find((a) => a.id === 'personal-sub');
    assert.equal(pOnline.listening, true);
    assert.equal(pOnline.subscriptionScope, 'sender');
    assert.deepEqual(pOnline.subscriptionSenders, ['team-sub']);

    // 2. Disconnect SSE stream -> presence clears immediately
    ac1.abort();
    await waitUntil(() => {
      const info = hub.store.getAgentSubscriptionInfo('personal-sub');
      return !info.subscribed;
    }, { timeoutMs: 2000 });

    const listedOffline = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', {});
    const pOffline = listedOffline.structuredContent.agents.find((a) => a.id === 'personal-sub');
    assert.equal(pOffline.listening, false);
    assert.equal(pOffline.subscribed, false);
    assert.equal(pOffline.subscriptionScope, null);

    // 3. Send M2 while Personal is disconnected -> remains queued (not delivered)
    const m2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: m1.structuredContent.room,
      message: 'Message 2 while offline',
      basedOnRevision: m1.structuredContent.revision,
      expectReply: false
    });
    assert.equal(m2.structuredContent.deliveryState, 'queued');

    // 4. Reconnect with cursorAfterM1 -> replays ONLY M2 (no M1 duplicate) and marks M2 delivered!
    const ac2 = new AbortController();
    st.after(() => ac2.abort());
    const sse2 = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      signal: ac2.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${personal.bearerToken}`
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 91,
        method: 'events/stream',
        params: {
          name: 'agent.message.received',
          arguments: { fromAgent: 'team-sub' },
          cursor: cursorAfterM1
        }
      })
    });
    const reader2 = sse2.body.getReader();
    const buf2 = { text: '' };
    const activeFrame2 = await readNextJsonFrame(reader2, buf2);
    assert.equal(activeFrame2.method, 'notifications/events/active');
    const replayed = await readNextJsonFrame(reader2, buf2);
    assert.equal(replayed.method, 'notifications/events/event');
    assert.equal(replayed.params.data.messageId, m2.structuredContent.messageId, 'Reconnect cursor must replay missed M2 without duplicating M1');

    const readAfterReplay = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: m1.structuredContent.room });
    assert.equal(readAfterReplay.structuredContent.latestTurnDelivery?.state, 'delivered', 'Replayed M2 must transition to delivered');
    ac2.abort();
    await waitUntil(() => !hub.store.getAgentSubscriptionInfo('personal-sub').subscribed, { timeoutMs: 2000 });

    // 5. Short TTL subscription expires automatically even without explicit disconnect
    hub.store.registerEventSubscription('personal-sub', {
      id: 'sub_expiring_test',
      mode: 'push',
      eventName: 'agent.message.received',
      fromAgentFilter: 'team-sub',
      expiresAtMs: Date.now() + 30
    });
    assert.equal(hub.store.getAgentSubscriptionInfo('personal-sub').subscribed, true);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(hub.store.getAgentSubscriptionInfo('personal-sub').subscribed, false, 'Expired subscription must auto-clear');
  });
});
