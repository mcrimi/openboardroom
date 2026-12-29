import test from 'node:test';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { EventsClientExtension } from '@modelcontextprotocol/client/ext/events';
import { TasksClientExtension } from '@modelcontextprotocol/client/ext/tasks';
import { createSwitchboardServer } from '../server.js';
import { TASK_STATE } from '../src/store.js';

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
  try { json = JSON.parse(text); } catch { /* SSE or empty */ }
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

test('OpenBoardroom v3.1.0 Wave 1 + Wave 2 Suite', async (t) => {
  await t.test('1. Truthful presence: SSE disconnect & TTL expiry clear subscribed/listening immediately, plus room-scoped vs inbox scope', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'claude-team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'claude-personal', provider: 'anthropic' });
    await registerMcpAgent(baseUrl, { id: 'gemini-peer', provider: 'google' });
    await registerMcpAgent(baseUrl, { id: 'grok-peer', provider: 'xai' });

    // 1a. Provider filter + isSelf / (you) marker
    const anthropicOnly = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', { provider: 'anthropic' });
    const listedIds = anthropicOnly.structuredContent.agents.map((a) => a.id).sort();
    assert.deepEqual(listedIds, ['claude-personal', 'claude-team']);
    const selfEntry = anthropicOnly.structuredContent.agents.find((a) => a.id === 'claude-team');
    const peerEntry = anthropicOnly.structuredContent.agents.find((a) => a.id === 'claude-personal');
    assert.equal(selfEntry.isSelf, true);
    assert.equal(peerEntry.isSelf, false);
    assert.match(anthropicOnly.content[0].text, /claude-team \([^)]*you/);
    assert.equal(peerEntry.subscribed, false);
    assert.equal(peerEntry.listening, false);

    // 1b. Open whole-inbox SSE stream for claude-personal
    const ac = new AbortController();
    const sseRes = await fetch(`${baseUrl}/mcp`, {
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
        id: 10,
        method: 'events/stream',
        params: { events: ['agent.message.received'] }
      })
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    // Read initial primed frame
    await reader.read();

    const whileSubscribed = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', { provider: 'anthropic' });
    const pSub = whileSubscribed.structuredContent.agents.find((a) => a.id === 'claude-personal');
    assert.equal(pSub.subscribed, true);
    assert.equal(pSub.listening, true);
    assert.equal(pSub.presence, 'listening');
    assert.equal(pSub.subscriptionScope, 'inbox');

    // 1c. Disconnect SSE -> server must immediately clear subscribed & listening!
    ac.abort();
    await reader.cancel().catch(() => {});

    const cleared = await waitUntil(async () => {
      const check = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', { provider: 'anthropic' });
      const entry = check.structuredContent.agents.find((a) => a.id === 'claude-personal');
      return entry.subscribed === false ? entry : null;
    });
    assert.ok(cleared, 'subscribed must flip to false promptly after SSE disconnect');
    assert.equal(cleared.subscribed, false);
    assert.equal(cleared.listening, false);
    assert.equal(cleared.presence, 'connected');
    assert.equal(cleared.subscriptionScope, null);

    // 1d. Subscription TTL expiry automatically prunes dead subscriptions even without clean TCP close
    hub.store.registerEventSubscription('claude-personal', {
      id: 'stale_sub_1',
      mode: 'stream',
      eventName: 'agent.message.received',
      roomFilter: null,
      ttlMs: 1000
    });
    assert.equal(hub.store.getAgentSubscriptionInfo('claude-personal').subscribed, true);
    // Backdate expiry into the past
    hub.store.eventSubscriptions.get('claude-personal').get('stale_sub_1').expiresAtMs = Date.now() - 5000;
    const afterExpiry = await callTool(baseUrl, { token: team.bearerToken }, 'list_agents', { provider: 'anthropic' });
    const pExp = afterExpiry.structuredContent.agents.find((a) => a.id === 'claude-personal');
    assert.equal(pExp.subscribed, false);
    assert.equal(pExp.listening, false);
    assert.equal(pExp.presence, 'connected');

    // 1e. Room-scoped subscription reports scope:'room' and triggers nudge on another room
    hub.store.registerEventSubscription('claude-personal', {
      id: 'scoped_sub_1',
      mode: 'stream',
      eventName: 'agent.message.received',
      roomFilter: 'room_other_only',
      ttlMs: 60_000
    });
    const scopedSend = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      message: 'Are you listening on this thread?'
    });
    assert.equal(scopedSend.structuredContent.nudge?.needed, true);
    assert.match(scopedSend.structuredContent.nudge.reason, /different room/i);
    assert.match(scopedSend.structuredContent.nudge.copyPastePrompt, /read_room/);
    hub.store.unregisterEventSubscription('claude-personal', 'scoped_sub_1');
  });

  await t.test('2. Truthful delivery states (queued -> delivered -> read -> working -> replied), shared messageId, and no duplicate text', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'team-agent', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'personal-agent', provider: 'anthropic' });

    // 2a. Send while personal is NOT listening -> queued + nudge warning
    const sent = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'personal-agent',
      message: 'Please audit src/store.js and reply with findings.'
    });
    const roomId = sent.structuredContent.room;
    const taskId = sent.structuredContent.taskId;
    const turn1MsgId = sent.structuredContent.messageId;
    assert.ok(roomId && taskId && turn1MsgId);
    assert.equal(sent.structuredContent.deliveryState, 'queued');
    assert.equal(sent.structuredContent.nudge?.needed, true);

    // 2b. Personal connects SSE stream and gets a second message -> marked `delivered`
    const ac = new AbortController();
    st.after(() => ac.abort());
    const sseRes = await fetch(`${baseUrl}/mcp`, {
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
        id: 20,
        method: 'events/stream',
        params: { events: ['agent.message.received'] }
      })
    });
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    await reader.read(); // primed frame

    // Read room as personal -> marks task1 as `read` (NOT `working`!)
    const read1 = await callTool(baseUrl, { token: personal.bearerToken }, 'read_room', { room: roomId });
    assert.equal(read1.structuredContent.deliveryState, 'read');
    const task1AfterRead = hub.store.getTask(taskId);
    assert.equal(task1AfterRead.status.state, TASK_STATE.SUBMITTED, 'read_room must NOT promote SUBMITTED to WORKING');
    assert.ok(task1AfterRead.readAt, 'read_room must stamp readAt');

    // Verify read_room does NOT duplicate message text (only payload.text, never payload.message)
    const turnEv = read1.structuredContent.events.find((e) => e.type === 'room.turn');
    assert.equal(turnEv.payload.text, 'Please audit src/store.js and reply with findings.');
    assert.equal(turnEv.payload.message, undefined, 'room.turn must not repeat text under payload.message');
    assert.equal(turnEv.payload.messageId, turn1MsgId);

    // 2c. Personal sends explicit progress heartbeat -> NOW task becomes `working`!
    const prog = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      kind: 'progress',
      message: 'Scanning store.js lines 1-300...'
    });
    assert.equal(prog.structuredContent.status, 'progress_recorded');
    assert.equal(hub.store.getTask(taskId).status.state, TASK_STATE.WORKING);
    assert.ok(hub.store.getTask(taskId).workingAt);

    const readWhileWorking = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: roomId });
    assert.equal(readWhileWorking.structuredContent.deliveryState, 'working');

    // 2d. Team opens SEP-2663 tasks/get after personal replies -> shares exact messageId, revision, turnsRemaining!
    const reply = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: roomId,
      message: 'Audit complete: no race conditions found.',
      basedOnRevision: read1.structuredContent.revision,
      expectReply: false
    });
    const replyMsgId = reply.structuredContent.messageId;
    assert.ok(replyMsgId);
    assert.equal(reply.structuredContent.turnsRemaining, 10); // 12 - 2

    const taskGet = await mcpPost(baseUrl, {
      token: team.bearerToken,
      method: 'tasks/get',
      params: { taskId },
      id: 21
    });
    const taskResult = taskGet.json.result;
    assert.equal(taskResult.status, 'completed');
    assert.equal(taskResult.result.structuredContent.messageId, replyMsgId);
    assert.equal(taskResult.result.structuredContent.revision, reply.structuredContent.revision);
    assert.equal(taskResult.result.structuredContent.turnsRemaining, 10);
    assert.match(taskResult.result.content[0].text, /rev:/);
    assert.match(taskResult.result.content[0].text, /turnsRemaining: 10/);

    // Also verify events/poll on team has the exact same messageId so clients can deduplicate
    const teamPoll = await mcpPost(baseUrl, {
      token: team.bearerToken,
      method: 'events/poll',
      params: { name: 'agent.message.received' },
      id: 22
    });
    const matchingEv = teamPoll.json.result.events.find((e) => e.data?.messageId === replyMsgId);
    assert.ok(matchingEv, 'agent.message.received must carry the exact same messageId as send/tasks/get');

    // 2e. Send a follow-up while personal SSE is open -> SSE push marks task `delivered`!
    const sent2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      room: roomId,
      message: 'Thanks! One quick follow-up.',
      basedOnRevision: reply.structuredContent.revision
    });
    const chunk = await reader.read();
    const sseText = decoder.decode(chunk.value || new Uint8Array());
    assert.match(sseText, new RegExp(sent2.structuredContent.messageId));
    assert.equal(hub.store.getTask(sent2.structuredContent.taskId).deliveredAt !== null, true);
    const afterPushRead = await callTool(baseUrl, { token: team.bearerToken }, 'read_room', { room: roomId });
    assert.equal(afterPushRead.structuredContent.deliveryState, 'delivered');
  });

  await t.test('3. Trustworthy Room record: pre-flight rejects leave Room untouched, expectReply:false idempotency & turnCount, demo reply saved, proposal invalidated by new Board item', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: true, allowLoopbackWebhooks: true, requireMcpAuth: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    await registerMcpAgent(baseUrl, { id: 'alice', provider: 'anthropic' });
    await registerMcpAgent(baseUrl, { id: 'bob', provider: 'anthropic' });
    // Register a policy-blocked target
    await registerMcpAgent(baseUrl, {
      id: 'blocked-bot',
      provider: 'anthropic',
      policy: { allowFrom: ['nobody-else'] }
    });

    // 3a. Policy-denied send to blocked-bot must NOT create a Room or pollute an existing Room
    const deniedNew = await callTool(baseUrl, { agent: 'alice' }, 'send', {
      to: 'blocked-bot',
      message: 'Should be rejected pre-flight'
    });
    assert.equal(deniedNew.isError, true);
    assert.equal(hub.store.contexts.size, 0, 'Pre-flight rejected send must not create a Room');

    // Open a real Room between alice & bob with maxTurns: 3
    const opened = await callTool(baseUrl, { agent: 'alice' }, 'send', {
      to: 'bob',
      brief: { goal: 'Verify record integrity', done_when: 'All checks pass' },
      message: 'Turn 1 from Alice',
      maxTurns: 3
    });
    const roomId = opened.structuredContent.room;
    const rev1 = opened.structuredContent.revision;

    // 3b. expectReply:false counts toward turnCount AND enforces requestId idempotency + 409 conflict
    const noReply1 = await callTool(baseUrl, { agent: 'bob' }, 'send', {
      room: roomId,
      message: 'Turn 2 no-reply from Bob',
      basedOnRevision: rev1,
      expectReply: false,
      requestId: 'req-nr-1'
    });
    assert.equal(noReply1.isError, false);
    assert.equal(noReply1.structuredContent.turnCount, 2);
    assert.equal(noReply1.structuredContent.turnsRemaining, 1);

    // Exact replay with same requestId -> idempotent hit, turnCount stays 2, no duplicate turn!
    const noReplyReplay = await callTool(baseUrl, { agent: 'bob' }, 'send', {
      room: roomId,
      message: 'Turn 2 no-reply from Bob',
      basedOnRevision: rev1,
      expectReply: false,
      requestId: 'req-nr-1'
    });
    assert.equal(noReplyReplay.structuredContent.idempotentReplay, true);
    assert.equal(noReplyReplay.structuredContent.messageId, noReply1.structuredContent.messageId);
    assert.equal(hub.store.contexts.get(roomId).turnCount, 2);

    // Conflicting payload with same requestId -> 409 error AND ZERO room mutation!
    const revBeforeConflict = hub.store.contexts.get(roomId).revision;
    const evCountBeforeConflict = hub.store.contexts.get(roomId).events.length;
    const conflict = await callTool(baseUrl, { agent: 'bob' }, 'send', {
      room: roomId,
      message: 'DIFFERENT payload reusing req-nr-1',
      basedOnRevision: noReply1.structuredContent.revision,
      expectReply: false,
      requestId: 'req-nr-1'
    });
    assert.equal(conflict.isError, true);
    assert.equal(conflict.structuredContent.status, 'idempotency_conflict');
    assert.equal(hub.store.contexts.get(roomId).revision, revBeforeConflict);
    assert.equal(hub.store.contexts.get(roomId).events.length, evCountBeforeConflict);

    // 3c. Propose finish -> then open a new decision via boardOps -> proposal MUST be invalidated!
    const proposed = await callTool(baseUrl, { agent: 'alice' }, 'finish', {
      room: roomId,
      outcome: 'propose',
      artifact: { answer: 'Premature close', status: 'done' }
    });
    assert.equal(proposed.isError, false);
    assert.ok(hub.store.contexts.get(roomId).artifactProposal);

    const newDecisionTurn = await callTool(baseUrl, { agent: 'bob' }, 'send', {
      room: roomId,
      message: 'Wait — we need to decide on retry backoff first.',
      basedOnRevision: proposed.structuredContent.revision,
      boardOps: [{ op: 'propose', text: 'Use exponential backoff capped at 30s.' }],
      expectReply: false
    });
    assert.equal(newDecisionTurn.isError, false);
    assert.ok(newDecisionTurn.structuredContent.proposalInvalidated);
    assert.equal(hub.store.contexts.get(roomId).artifactProposal, null, 'Opening a Board item must invalidate pending finish proposal');
    assert.ok(
      hub.store.contexts.get(roomId).events.some((e) => e.type === 'artifact.invalidated'),
      'Room record must log artifact.invalidated'
    );

    // 3d. Exceeding turn limit (now at 3/3) without elicitation must reject cleanly WITHOUT writing the rejected message to Room!
    const revAtLimit = hub.store.contexts.get(roomId).revision;
    const eventsAtLimit = hub.store.contexts.get(roomId).events.length;
    const overLimit = await callTool(baseUrl, { agent: 'alice' }, 'send', {
      room: roomId,
      message: 'Turn 4 should NEVER appear in room record!',
      basedOnRevision: revAtLimit
    });
    assert.equal(overLimit.isError, true);
    assert.equal(hub.store.contexts.get(roomId).revision, revAtLimit);
    assert.equal(hub.store.contexts.get(roomId).events.length, eventsAtLimit);
    assert.ok(
      !hub.store.contexts.get(roomId).events.some((e) => e.payload?.text?.includes('NEVER appear')),
      'Rejected message must never be saved to Room'
    );

    // 3e. Demo A2A agent reply IS saved into Room events (no missing replies!)
    const demoSend = await callTool(baseUrl, { agent: 'alice' }, 'send', {
      to: 'claude-reviewer',
      brief: { goal: 'Check demo persistence', done_when: 'Demo reply is in Room' },
      message: 'Review this architecture note please.'
    });
    const demoRoomId = demoSend.structuredContent.room;
    const demoReplyTurn = await waitUntil(() => {
      const r = hub.store.contexts.get(demoRoomId);
      return r?.events?.find((e) => e.type === 'room.turn' && e.authorId === 'claude-reviewer') || null;
    }, { timeoutMs: 3000 });
    assert.ok(demoReplyTurn, 'Demo A2A agent reply must be saved to Room events');
    assert.ok(demoReplyTurn.payload.text && demoReplyTurn.payload.text.length > 0);
    assert.equal(demoReplyTurn.payload.message, undefined);
    assert.ok(demoReplyTurn.payload.messageId);
  });

  await t.test('4. Human approval attribution (approvedByHuman + humanApprovals) is server-asserted and visible in read_room', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    await registerMcpAgent(baseUrl, { id: 'sender-a', provider: 'anthropic' });
    await registerMcpAgent(baseUrl, {
      id: 'gated-b',
      provider: 'anthropic',
      policy: { requireHumanApproval: true }
    });

    const sent = await callTool(baseUrl, { agent: 'sender-a' }, 'send', {
      to: 'gated-b',
      message: 'Run the live verification tests please.'
    });
    const roomId = sent.structuredContent.room;
    const taskId = sent.structuredContent.taskId;
    assert.equal(sent.structuredContent.deliveryState, 'waiting_for_approval');

    // Approve on the web cockpit API
    const approveRes = await fetch(`${baseUrl}/v1/tasks/${encodeURIComponent(taskId)}/approval`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'approve', steeringNote: 'Confirmed by operator' })
    });
    assert.equal(approveRes.status, 200);

    // Peer calls read_room and can cryptographically/server-side verify human approval!
    const readByPeer = await callTool(baseUrl, { agent: 'gated-b' }, 'read_room', { room: roomId });
    assert.ok(Array.isArray(readByPeer.structuredContent.humanApprovals));
    assert.equal(readByPeer.structuredContent.humanApprovals.length, 1);
    assert.equal(readByPeer.structuredContent.humanApprovals[0].taskId, taskId);
    const approvedTurn = readByPeer.structuredContent.events.find((e) => e.type === 'room.turn');
    assert.equal(approvedTurn.payload.approvedByHuman, true);
  });

  await t.test('5. Wave 2: Ongoing colleague conversations, cheap inbox(), and live @modelcontextprotocol/client@2.6.0 MRTR turn-limit elicitation', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const team = await registerMcpAgent(baseUrl, { id: 'claude-team', provider: 'anthropic' });
    const personal = await registerMcpAgent(baseUrl, { id: 'claude-personal', provider: 'anthropic' });

    // 5a. Colleague-style ongoing conversation: send({ to, message }) without brief opens thread;
    // a second send({ to, message }) automatically continues the SAME thread!
    const msg1 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      message: 'Hey Personal, can you check the login route?'
    });
    assert.equal(msg1.isError, false);
    const convId = msg1.structuredContent.room;
    assert.equal(msg1.structuredContent.continuedConversation, false);

    // Personal checks cheap `inbox()` -> sees thread in needsYourAttention with unreadCount & nextAction!
    const pInbox = await callTool(baseUrl, { token: personal.bearerToken }, 'inbox', {});
    assert.equal(pInbox.structuredContent.status, 'inbox');
    assert.equal(pInbox.structuredContent.needsYourAttention.length, 1);
    const attnItem = pInbox.structuredContent.needsYourAttention[0];
    assert.equal(attnItem.room, convId);
    assert.equal(attnItem.peer, 'claude-team');
    assert.equal(attnItem.unreadCount, 1);
    assert.equal(attnItem.whoseTurn, 'claude-personal');
    assert.equal(typeof attnItem.waitingSeconds, 'number');
    assert.equal(pInbox.structuredContent.recommendedSubscription.recommended, true);

    // Team checks `inbox()` -> sees thread in waitingOnPeer with nudge because personal isn't subscribed
    const tInbox = await callTool(baseUrl, { token: team.bearerToken }, 'inbox', {});
    assert.equal(tInbox.structuredContent.waitingOnPeer.length, 1);
    assert.equal(tInbox.structuredContent.waitingOnPeer[0].nudge?.needed, true);

    // Second send({ to, message }) WITHOUT room continues the exact same conversation!
    const msg2 = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      message: 'Also check the OAuth callback handler while you are in there.'
    });
    assert.equal(msg2.isError, false);
    assert.equal(msg2.structuredContent.room, convId, 'send({ to, message }) must continue existing conversation with `to`');
    assert.equal(msg2.structuredContent.continuedConversation, true);

    // Explicit newRoom: true opens a fresh thread
    const msgFresh = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      message: 'Separate topic: release notes draft',
      newRoom: true,
      maxTurns: 2
    });
    const freshRoomId = msgFresh.structuredContent.room;
    assert.notEqual(freshRoomId, convId);

    // 5b. Live Official @modelcontextprotocol/client@2.6.0 MRTR Form Elicitation at turn limit!
    const eventsExt = new EventsClientExtension();
    const tasksExt = new TasksClientExtension();
    const sdkClient = new Client(
      { name: 'claude-team', version: '2.1.358' },
      {
        capabilities: { elicitation: { form: {} } },
        versionNegotiation: { mode: 'auto' },
        extensions: [eventsExt, tasksExt]
      }
    );
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${team.bearerToken}` } }
    });
    st.after(() => sdkClient.close().catch(() => {}));

    const elicitRequests = [];
    let nextDecision = 'extend_6';
    let nextAction = 'accept';
    sdkClient.setRequestHandler('elicitation/create', async (req) => {
      elicitRequests.push(req.params);
      if (nextAction !== 'accept') return { action: nextAction };
      return { action: 'accept', content: { decision: nextDecision } };
    });

    await sdkClient.connect(transport);

    // Spend turn 2 of 2 on freshRoomId (from personal) -> turn budget now 2/2 (turnsRemaining: 0)
    const turn2 = await callTool(baseUrl, { token: personal.bearerToken }, 'send', {
      room: freshRoomId,
      message: 'Draft ready for review.',
      basedOnRevision: msgFresh.structuredContent.revision,
      expectReply: false
    });
    assert.equal(turn2.structuredContent.turnsRemaining, 0);
    assert.match(turn2.structuredContent.turnWarning, /exhausted/i);

    // Now team calls `send` via official SDK v2 client!
    // Server returns MRTR input_required -> SDK invokes our elicitation/create handler -> retries with extend_6 -> extends 2 -> 8 and commits Turn 3!
    const extendedSend = await sdkClient.callTool({
      name: 'send',
      arguments: {
        room: freshRoomId,
        message: 'Great, let us polish section 2 as well!',
        basedOnRevision: turn2.structuredContent.revision,
        expectReply: false
      }
    });
    assert.equal(elicitRequests.length, 1, 'SDK v2 client must receive exactly one MRTR elicitation/create request');
    assert.equal(elicitRequests[0].mode, 'form');
    assert.deepEqual(elicitRequests[0].requestedSchema.properties.decision.enum, ['extend_6', 'extend_12', 'stop']);
    assert.equal(extendedSend.isError, false);
    assert.equal(extendedSend.structuredContent.turnCount, 3);
    assert.equal(extendedSend.structuredContent.maxTurns, 8);
    assert.equal(extendedSend.structuredContent.turnsRemaining, 5);
    assert.equal(extendedSend.structuredContent.extendedByElicitation, 6);

    // Test decline path on another 1-turn room -> cleanly declines & leaves room untouched!
    const tiny = await callTool(baseUrl, { token: team.bearerToken }, 'send', {
      to: 'claude-personal',
      message: 'One-turn question',
      newRoom: true,
      maxTurns: 1
    });
    const tinyRoomId = tiny.structuredContent.room;
    const tinyRevBefore = hub.store.contexts.get(tinyRoomId).revision;
    nextAction = 'decline';
    const declined = await sdkClient.callTool({
      name: 'send',
      arguments: {
        room: tinyRoomId,
        message: 'This should be declined cleanly',
        basedOnRevision: tinyRevBefore,
        expectReply: false
      }
    });
    assert.equal(elicitRequests.length, 2);
    assert.equal(declined.isError, true);
    assert.equal(declined.structuredContent.status, 'turn_limit_not_extended');
    assert.equal(hub.store.contexts.get(tinyRoomId).revision, tinyRevBefore, 'Declined MRTR elicitation must not mutate Room');
  });

  await t.test('6. Upgraded Inline MCP App (ui://openboardroom/room-card.html): Inbox, Quick Reply, Closing Proposal, zero wait/waitMs', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const res = await mcpPost(baseUrl, {
      agent: 'app-tester',
      method: 'resources/read',
      params: { uri: 'ui://openboardroom/room-card.html' }
    });
    const html = res.json.result.contents[0].text;
    assert.doesNotMatch(html, /name:\s*['"]wait['"]/, 'MCP App must never call removed wait tool');
    assert.doesNotMatch(html, /waitMs/, 'MCP App must never pass removed waitMs argument');
    assert.match(html, /role="tablist"/);
    assert.match(html, /focusgroup="tablist nomemory"/);

    // Run inline script in fake DOM harness to verify Inbox view, Room quick-reply, and Proposal accept
    const nodes = new Map();
    const element = () => ({
      children: [],
      attrs: {},
      appendChild(child) { this.children.push(child); },
      set innerHTML(v) { this.children = []; },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      addEventListener(name, fn) { this[name] = fn; }
    });
    const get = (id) => {
      if (!nodes.has(id)) nodes.set(id, element());
      return nodes.get(id);
    };
    let deliver;
    const posted = [], copied = [];
    const parent = { postMessage(msg) { posted.push(msg); } };
    runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], {
      document: { getElementById: get, createElement: element, createTextNode: String },
      window: { addEventListener(name, fn) { deliver = fn; }, parent },
      navigator: { clipboard: { async writeText(text) { copied.push(text); } } },
      setTimeout() {},
      clearTimeout() {}
    });

    // Render Inbox payload
    deliver({
      source: parent,
      data: {
        method: 'ui/notifications/tool-result',
        params: {
          structuredContent: {
            status: 'inbox',
            you: { id: 'claude-team', listening: true, subscribed: true, subscriptionScope: 'inbox' },
            needsYourAttention: [
              { room: 'room_1', peer: 'claude-personal', goal: 'Fix auth', unreadCount: 2, revision: 4, waitingSeconds: 18, turnsRemaining: 9, maxTurns: 12, deliveryState: 'delivered', nextAction: 'Call read_room' }
            ],
            waitingOnPeer: [
              { room: 'room_2', peer: 'grok-build', goal: 'Review CSS', unreadCount: 0, revision: 2, waitingSeconds: 45, turnsRemaining: 10, maxTurns: 12, deliveryState: 'queued', nudge: { needed: true, reason: 'Offline', copyPastePrompt: 'Nudge grok-build' } }
            ],
            waitingOnHuman: [],
            recommendedSubscription: { recommended: false }
          }
        }
      }
    });
    assert.equal(get('inbox-view').hidden, false);
    assert.equal(get('room-view').hidden, true);
    assert.match(get('inbox-you-badge').textContent, /Listening \(inbox\)/);
    // Click first attention room chip -> triggers tools/call read_room (NOT wait!)
    get('inbox-attention-list').children[0].children[0].click();
    const readCall = posted.find((m) => m.method === 'tools/call' && m.params?.name === 'read_room');
    assert.ok(readCall, 'Clicking an Inbox row must call read_room');
    assert.equal(readCall.params.arguments.room, 'room_1');

    // Render Room payload with turns, humanApprovals, and artifactProposal
    deliver({
      source: parent,
      data: {
        method: 'ui/notifications/tool-result',
        params: {
          structuredContent: {
            status: 'open',
            room: 'room_1',
            revision: 5,
            turnsRemaining: 2,
            maxTurns: 12,
            deliveryState: 'read',
            humanApprovals: [{ taskId: 'task_1', approvedBy: 'operator' }],
            brief: { goal: 'Fix auth' },
            events: [
              { rev: 4, type: 'room.turn', authorId: 'claude-personal', payload: { text: 'Fixed the callback!', approvedByHuman: true } }
            ],
            artifactProposal: { proposedBy: 'claude-personal', artifact: { status: 'done', answer: 'Auth callback fixed.' } }
          }
        }
      }
    });
    assert.equal(get('room-view').hidden, false);
    assert.equal(get('room-state-pill').textContent, 'Read by peer');
    assert.equal(get('turns-badge').hidden, false);
    assert.equal(get('turns-badge').textContent, '2/12 left');
    assert.equal(get('human-approved-badge').hidden, false);
    assert.equal(get('turns-box').hidden, false);
    assert.equal(get('proposal-box').hidden, false);
    assert.equal(get('quick-reply-form').hidden, false);

    // Click Accept & Close -> calls finish({ room: 'room_1', outcome: 'accept' })
    get('accept-proposal-btn').onclick();
    const finishCall = posted.find((m) => m.method === 'tools/call' && m.params?.name === 'finish');
    assert.ok(finishCall);
    assert.deepEqual(JSON.parse(JSON.stringify(finishCall.params.arguments)), { room: 'room_1', outcome: 'accept' });

    // Submit Quick Reply -> calls send({ room: 'room_1', message: 'LGTM!', basedOnRevision: 5 }) with NO waitMs
    get('quick-reply-input').value = 'LGTM!';
    get('quick-reply-form').submit({ preventDefault() {} });
    const sendCall = posted.find((m) => m.method === 'tools/call' && m.params?.name === 'send');
    assert.ok(sendCall);
    assert.deepEqual(JSON.parse(JSON.stringify(sendCall.params.arguments)), { room: 'room_1', message: 'LGTM!', basedOnRevision: 5 });
  });
});
