import test from 'node:test';
import assert from 'node:assert/strict';
import { createSwitchboardServer } from '../server.js';
import { TASK_STATE } from '../src/store.js';

const DEFAULT_BRIEF = {
  goal: 'Verify OpenBoardroom v2.0.1 MCP protocol fixes',
  done_when: 'All assertions pass cleanly.'
};

test('OpenBoardroom v2.0.1 MCP Protocol Core Fixes (D1, D2, D4, D5, D6, D7, D8, D9, D10 schema)', async (t) => {
  const hub = createSwitchboardServer({ defaultMaxTurns: 10, connectDemoAgents: false });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    await hub.stop();
  });

  const rpc = async (agent, method, params = {}, { headers = {}, useQuery = true } = {}) => {
    const url = useQuery && agent ? `${baseUrl}/mcp?agent=${encodeURIComponent(agent)}` : `${baseUrl}/mcp`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: `${agent || 'anon'}_${method}_${Math.random().toString(16).slice(2, 6)}`,
        method,
        params
      })
    });
    const json = await res.json();
    return { status: res.status, headers: res.headers, json };
  };

  const callTool = async (agent, name, args = {}, opts = {}) => {
    const { status, headers, json } = await rpc(agent, 'tools/call', { name, arguments: args }, opts);
    const parsed = json.result?.structuredContent || (json.result?.content?.[0]?.text ? (() => {
      try { return JSON.parse(json.result.content[0].text); } catch { return null; }
    })() : null);
    return { status, headers, json, parsed };
  };

  await t.test('1. D10 Schema: tools/list exposes withdraw and resolve in send.boardOps enum', async () => {
    const { json } = await rpc('schema-check', 'tools/list', {});
    const sendTool = json.result.tools.find((tool) => tool.name === 'send');
    assert.ok(sendTool);
    assert.deepEqual(
      sendTool.inputSchema.properties.boardOps.items.properties.op.enum,
      ['propose', 'accept', 'dispute', 'withdraw', 'resolve']
    );
  });

  await t.test('2. D7: Path B & Path A commit room.turn BEFORE waking peer (no N-1 revision race or duplicate reply)', async () => {
    await callTool('sender-d7', 'list_agents');
    await callTool('peer-d7', 'list_agents');

    // Peer starts waiting BEFORE sender opens Room
    const peerWait1 = callTool('peer-d7', 'wait', { waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 40));

    // Path B: sender opens Room and waits for peer reply in one call
    const senderTurn1Promise = callTool('sender-d7', 'send', {
      to: 'peer-d7',
      brief: DEFAULT_BRIEF,
      boardOps: [{ op: 'propose', text: 'Lock D7 pre-wake revision ordering' }],
      message: 'Turn 1 from sender-d7',
      waitMs: 5000
    });

    const peerTurn1 = await peerWait1;
    assert.equal(peerTurn1.parsed.status, 'message_received');
    assert.equal(peerTurn1.parsed.revision, 1, 'peer MUST see committed rev 1 (never rev 0 / N-1) when woken by Path B');
    assert.match(peerTurn1.parsed.nextAction, /"basedOnRevision":1/);
    const roomId = peerTurn1.parsed.room;

    // Path A: peer replies to open inbound task while sender is waiting on the task
    const peerReply1 = await callTool('peer-d7', 'send', {
      room: roomId,
      basedOnRevision: peerTurn1.parsed.revision,
      boardOps: [{ op: 'accept', id: 'D1' }],
      message: 'Turn 2 reply from peer-d7',
      waitMs: 0
    });
    assert.equal(peerReply1.parsed.revision, 2);

    const senderTurn1 = await senderTurn1Promise;
    assert.equal(senderTurn1.parsed.state, TASK_STATE.COMPLETED);
    assert.equal(senderTurn1.parsed.revision, 2, 'sender sees rev 2 without duplicating peer reply event');

    const room = hub.store.contexts.get(roomId);
    const turnEvents = room.events.filter((e) => e.type === 'room.turn');
    assert.equal(turnEvents.length, 2, 'room.events must contain exactly 2 room.turn events (no duplicate reply)');
    assert.equal(turnEvents[0].authorId, 'sender-d7');
    assert.equal(turnEvents[0].rev, 1);
    assert.equal(turnEvents[1].authorId, 'peer-d7');
    assert.equal(turnEvents[1].rev, 2);

    // Now test Path A waking a peer blocked in wait() (not send())
    const senderSend2 = await callTool('sender-d7', 'send', {
      room: roomId,
      basedOnRevision: 2,
      message: 'Turn 3 async from sender-d7',
      waitMs: 0
    });
    assert.equal(senderSend2.parsed.revision, 3);

    const peerRecv3 = await callTool('peer-d7', 'wait', { room: roomId, cursor: peerTurn1.parsed.cursor, waitMs: 2000 });
    assert.equal(peerRecv3.parsed.status, 'message_received');
    assert.equal(peerRecv3.parsed.revision, 3);

    // sender-d7 blocks in wait() BEFORE peer-d7 replies via Path A
    const senderWait4 = callTool('sender-d7', 'wait', {
      room: roomId,
      cursor: senderSend2.parsed.cursor,
      waitMs: 5000
    });
    await new Promise((r) => setTimeout(r, 40));

    const peerReply4 = await callTool('peer-d7', 'send', {
      room: roomId,
      basedOnRevision: 3,
      message: 'Turn 4 reply via Path A',
      waitMs: 0
    });
    assert.equal(peerReply4.parsed.revision, 4);

    const senderGot4 = await senderWait4;
    assert.equal(senderGot4.parsed.status, 'reply_received');
    assert.equal(senderGot4.parsed.revision, 4, 'peer woken by Path A handleAgentReply MUST see rev 4 (never rev 3 / N-1)');
  });

  await t.test('3. D4 & D6: Zero-arg wait() auto-discovers open Room without fromRevision & returns openRooms', async () => {
    await callTool('alice-d4', 'list_agents');
    await callTool('bob-d4', 'list_agents');

    const opened = await callTool('alice-d4', 'send', {
      to: 'bob-d4',
      brief: DEFAULT_BRIEF,
      message: 'Opening room for D4 auto-discovery check',
      waitMs: 0
    });
    const roomId = opened.parsed.room;

    // Bob consumes Turn 1 so his inbox is caught up
    const firstPull = await callTool('bob-d4', 'wait', { waitMs: 0 });
    assert.equal(firstPull.parsed.status, 'message_received');
    assert.equal(firstPull.parsed.room, roomId);
    assert.equal(firstPull.parsed.revision, 1);
    assert.ok(Array.isArray(firstPull.parsed.openRooms));
    assert.ok(firstPull.parsed.openRooms.some((r) => r.room === roomId));

    // Bob calls zero-arg wait({ waitMs: 0 }) WITHOUT room or fromRevision -> MUST NOT return revision: null!
    const zeroArgInstant = await callTool('bob-d4', 'wait', { waitMs: 0 });
    assert.equal(zeroArgInstant.parsed.status, 'no_new_events');
    assert.equal(zeroArgInstant.parsed.room, roomId);
    assert.equal(zeroArgInstant.parsed.revision, 1);
    assert.equal(zeroArgInstant.parsed.brief.goal, DEFAULT_BRIEF.goal);
    assert.match(zeroArgInstant.parsed.roomUrl, new RegExp(roomId));
    assert.equal(zeroArgInstant.parsed.openRooms[0].room, roomId);
    assert.equal(zeroArgInstant.parsed.openRooms[0].waitingOn, 'bob-d4');

    // Bob calls zero-arg wait({ waitMs: 120 }) -> auto-attaches room metadata on slice timeout too
    const zeroArgSlice = await callTool('bob-d4', 'wait', { waitMs: 120 });
    assert.equal(zeroArgSlice.parsed.status, 'waiting');
    assert.equal(zeroArgSlice.parsed.room, roomId);
    assert.equal(zeroArgSlice.parsed.revision, 1);
    assert.equal(zeroArgSlice.parsed.brief.goal, DEFAULT_BRIEF.goal);

    // Even with Room 1 open, zero-arg wait() MUST still wake immediately if a brand-new Room 2 opens!
    const bobZeroArgWait = callTool('bob-d4', 'wait', { waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 40));
    const room2Open = await callTool('alice-d4', 'send', {
      to: 'bob-d4',
      brief: { goal: 'Second concurrent room', done_when: 'Bob wakes up' },
      message: 'Brand-new Room 2 ping',
      forceNew: true,
      waitMs: 0
    });
    const bobWokenRoom2 = await bobZeroArgWait;
    assert.equal(bobWokenRoom2.parsed.status, 'message_received');
    assert.equal(bobWokenRoom2.parsed.room, room2Open.parsed.room);
    assert.equal(bobWokenRoom2.parsed.openRooms.length >= 2, true);

    // Regression: two unread forceNew Rooms A then B to same peer + wait({ fromRevision: 0, waitMs: 0 })
    // MUST scope inbox consumption to the hydrated Room B (never mixing Room A's message with Room B's rehydration!)
    await callTool('alice-2r', 'list_agents');
    await callTool('bob-2r', 'list_agents');
    const roomA = await callTool('alice-2r', 'send', {
      to: 'bob-2r',
      brief: { goal: 'Room A secret scope', done_when: 'Done A' },
      boardOps: [{ op: 'propose', text: 'Decision only for Room A' }],
      message: 'Unread message in Room A',
      forceNew: true,
      waitMs: 0
    });
    await new Promise((r) => setTimeout(r, 15));
    const roomB = await callTool('alice-2r', 'send', {
      to: 'bob-2r',
      brief: { goal: 'Room B newer scope', done_when: 'Done B' },
      boardOps: [{ op: 'propose', text: 'Decision only for Room B' }],
      message: 'Unread message in Room B',
      forceNew: true,
      waitMs: 0
    });
    assert.notEqual(roomA.parsed.room, roomB.parsed.room);

    const hydrated = await callTool('bob-2r', 'wait', { fromRevision: 0, waitMs: 0 });
    assert.equal(hydrated.parsed.status, 'message_received');
    assert.equal(hydrated.parsed.rehydration.room, roomB.parsed.room);
    assert.equal(
      hydrated.parsed.room,
      roomB.parsed.room,
      'wait({ fromRevision: 0 }) MUST scope event delivery to the same Room it hydrated (never Room A + Room B mix)'
    );
    assert.equal(hydrated.parsed.text, 'Unread message in Room B');

    // Follow-up fromRevision wait on timeout/no_new_events also stays pinned to Room B
    const hydratedIdle = await callTool('bob-2r', 'wait', { fromRevision: 0, waitMs: 0 });
    assert.equal(hydratedIdle.parsed.status, 'no_new_events');
    assert.equal(hydratedIdle.parsed.rehydration.room, roomB.parsed.room);
    assert.equal(hydratedIdle.parsed.room, roomB.parsed.room);

    // Plain zero-arg wait({ waitMs: 0 }) WITHOUT fromRevision still consumes Room A's unread message!
    const plainCrossRoom = await callTool('bob-2r', 'wait', { waitMs: 0 });
    assert.equal(plainCrossRoom.parsed.status, 'message_received');
    assert.equal(plainCrossRoom.parsed.room, roomA.parsed.room);
    assert.equal(plainCrossRoom.parsed.text, 'Unread message in Room A');
  });

  await t.test('4. D2: Strict runtime additionalProperties: false validation with typo hints', async () => {
    const start = Date.now();
    const badWait = await callTool('val-d2', 'wait', { timeoutMs: 0 });
    const elapsed = Date.now() - start;
    assert.equal(badWait.json.result.isError, true, 'wait({ timeoutMs: 0 }) MUST fail immediately');
    assert.ok(elapsed < 1000, `unknown arg must not fall back to 25s wait (took ${elapsed}ms)`);
    assert.deepEqual(badWait.parsed.unknownKeys, ['timeoutMs']);
    assert.match(badWait.parsed.error, /'timeoutMs' -> 'waitMs'/);

    const badBrief = await callTool('val-d2', 'send', {
      to: 'peer-d7',
      brief: { goal: 'Test', doneWhen: 'Typo key' },
      message: 'Hi'
    });
    assert.equal(badBrief.json.result.isError, true);
    assert.match(badBrief.parsed.error, /brief\.doneWhen/);
    assert.match(badBrief.parsed.error, /brief\.done_when/);

    const badSendKey = await callTool('val-d2', 'send', { roomId: 'room_123', message: 'Hi' });
    assert.equal(badSendKey.json.result.isError, true);
    assert.match(badSendKey.parsed.error, /'roomId' -> 'room'/);

    const badListKey = await callTool('val-d2', 'list_agents', { unexpected: true });
    assert.equal(badListKey.json.result.isError, true);

    const badFinishKey = await callTool('val-d2', 'finish', { room: 'room_123', outcome: 'cancel', bogus: 1 });
    assert.equal(badFinishKey.json.result.isError, true);

    const badType = await callTool('val-d2', 'wait', { waitMs: 'fast' });
    assert.equal(badType.json.result.isError, true);
    assert.match(badType.parsed.error, /must be an integer/);
  });

  await t.test('5. D9 & D5: send() never falsely claims woken/working peer is not listening, and idle copy defaults to wait()', async () => {
    await callTool('sender-d9', 'list_agents');
    await callTool('listening-peer-d9', 'list_agents');
    await callTool('idle-peer-d5', 'list_agents');

    // Case A: Peer IS listening -> send({ waitMs: 200 }) wakes peer -> peer transitions task to WORKING -> send times out after 200ms
    const peerWait = callTool('listening-peer-d9', 'wait', { waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 40));

    const sentToListening = await callTool('sender-d9', 'send', {
      to: 'listening-peer-d9',
      brief: DEFAULT_BRIEF,
      message: 'Please think for a second before replying',
      waitMs: 180
    });
    await peerWait; // Peer received message and transitioned task to WORKING!

    assert.equal(sentToListening.parsed.state, TASK_STATE.WORKING);
    assert.doesNotMatch(
      sentToListening.parsed.nextAction,
      /not listening right now/i,
      'D9: send() must NEVER claim a woken/working peer is not listening'
    );
    assert.match(sentToListening.parsed.nextAction, /picked up|working|Delivered/i);

    // Case B: Peer is listening & sender passes waitMs: 0 (returns immediately right after waking peer)
    const peerWait2 = callTool('listening-peer-d9', 'wait', { room: sentToListening.parsed.room, waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 40));
    const sentInstantToListening = await callTool('sender-d9', 'send', {
      room: sentToListening.parsed.room,
      message: 'Follow-up turn with waitMs: 0',
      waitMs: 0
    });
    await peerWait2;
    assert.doesNotMatch(
      sentInstantToListening.parsed.nextAction || '',
      /not listening right now/i,
      'D9: send(waitMs:0) to a peer that WAS listening must not falsely say peer is not listening'
    );

    // Case C: Peer is genuinely NOT listening -> nextAction defaults to plain wait() (D5)
    const sentToIdle = await callTool('sender-d9', 'send', {
      to: 'idle-peer-d5',
      brief: DEFAULT_BRIEF,
      message: 'Hello idle peer',
      waitMs: 0
    });
    assert.match(sentToIdle.parsed.nextAction, /not listening right now/i);
    assert.match(sentToIdle.parsed.nextAction, /call wait\(\{"room":"/);
    assert.match(sentToIdle.parsed.nextAction, /if supported/i);
  });

  await t.test('6. D1 backend & D6: list_agents tags simulated agents and exposes active openRooms with waitingOn', async () => {
    hub.store.registerAgent({
      id: 'demo-sim-agent',
      name: 'Demo Sim Agent',
      provider: 'google',
      binding: 'websocket',
      simulated: true
    }, baseUrl);

    await callTool('real-a-d1', 'list_agents');
    await callTool('real-b-d1', 'list_agents');

    const opened = await callTool('real-a-d1', 'send', {
      to: 'real-b-d1',
      brief: DEFAULT_BRIEF,
      message: 'Testing openRooms discovery in list_agents',
      waitMs: 0
    });
    const roomId = opened.parsed.room;

    const listed = await callTool('real-a-d1', 'list_agents');
    const simEntry = listed.parsed.agents.find((a) => a.id === 'demo-sim-agent');
    const realEntry = listed.parsed.agents.find((a) => a.id === 'real-b-d1');
    assert.equal(simEntry.simulated, true);
    assert.equal(realEntry.simulated, false);
    assert.ok(Array.isArray(listed.parsed.openRooms));

    const openRoom = listed.parsed.openRooms.find((r) => r.room === roomId);
    assert.ok(openRoom);
    assert.deepEqual(openRoom.participants.sort(), ['real-a-d1', 'real-b-d1']);
    assert.equal(openRoom.revision, 1);
    assert.equal(openRoom.paused, false);
    assert.equal(openRoom.waitingOn, 'real-b-d1');
    assert.match(openRoom.roomUrl, new RegExp(roomId));

    // Closing the room removes it from openRooms
    await callTool('real-a-d1', 'finish', { room: roomId, outcome: 'cancel', reason: 'Done testing D6' });
    const afterClose = await callTool('real-a-d1', 'list_agents');
    assert.equal(afterClose.parsed.openRooms.some((r) => r.room === roomId), false);
  });

  await t.test('7. D8: hostSupportsUiCard reflects initialize capabilities (true | false | "unknown") on send/wait/finish', async () => {
    // 7a. Host WITH io.modelcontextprotocol/ui capability -> true
    const initUi = await rpc('ui-host-agent', 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {
        extensions: {
          'io.modelcontextprotocol/ui': { mimeTypes: ['text/html;profile=mcp-app'] }
        }
      },
      clientInfo: { name: 'ui-host', version: '1.0.0' }
    });
    const uiSid = initUi.headers.get('mcp-session-id');
    assert.ok(uiSid);

    // 7b. Host WITHOUT UI extension (like Cursor Cloud) -> false
    const initNoUi = await rpc('noui-host-agent', 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: { roots: { listChanged: true } },
      clientInfo: { name: 'cursor-cloud', version: '1.0.0' }
    });
    const noUiSid = initNoUi.headers.get('mcp-session-id');
    assert.ok(noUiSid);

    // 7c. Stateless caller with no initialize -> "unknown"
    const unknownWait = await callTool('stateless-unknown-agent', 'wait', { waitMs: 0 });
    assert.equal(unknownWait.parsed.hostSupportsUiCard, 'unknown');

    // Verify send, wait, finish for UI-capable host -> true
    const uiSend = await callTool(
      'ui-host-agent',
      'send',
      { to: 'noui-host-agent', brief: DEFAULT_BRIEF, message: 'UI host opening room', waitMs: 0 },
      { headers: { 'mcp-session-id': uiSid } }
    );
    assert.equal(uiSend.parsed.hostSupportsUiCard, true);

    const uiWait = await callTool(
      'ui-host-agent',
      'wait',
      { room: uiSend.parsed.room, waitMs: 0 },
      { headers: { 'mcp-session-id': uiSid } }
    );
    assert.equal(uiWait.parsed.hostSupportsUiCard, true);

    // Verify wait & send & finish for non-UI host -> false (even if session header omitted, falls back to agent capability!)
    const noUiWait = await callTool('noui-host-agent', 'wait', { room: uiSend.parsed.room, waitMs: 0 });
    assert.equal(noUiWait.parsed.hostSupportsUiCard, false);

    const noUiReply = await callTool(
      'noui-host-agent',
      'send',
      { room: uiSend.parsed.room, basedOnRevision: noUiWait.parsed.revision, message: 'No-UI host reply', waitMs: 0 },
      { headers: { 'mcp-session-id': noUiSid } }
    );
    assert.equal(noUiReply.parsed.hostSupportsUiCard, false);

    const uiFinish = await callTool(
      'ui-host-agent',
      'finish',
      { room: uiSend.parsed.room, outcome: 'cancel', reason: 'D8 verified' },
      { headers: { 'mcp-session-id': uiSid } }
    );
    assert.equal(uiFinish.parsed.hostSupportsUiCard, true);
  });
});
