import test from 'node:test';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';
import { createSwitchboardServer } from '../server.js';
import { TASK_STATE } from '../src/store.js';
import { appendRoomEvent } from '../src/rooms.js';

const DEFAULT_BRIEF = {
  goal: 'Verify OpenBoardroom v2.0.2 protocol and MCP Apps upgrades',
  done_when: 'All v2.0.2 protocol, liveness, start-room, and Studio card tests pass.'
};

test('OpenBoardroom v2.0.2 Protocol, Liveness, Start-Room Prompt & Studio MCP App', async (t) => {
  const hub = createSwitchboardServer({ defaultMaxTurns: 12, connectDemoAgents: false });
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

  await t.test('1. V1 Crossed-Reply Safety: revision-scoped inbound binding & missedPeerTurns[]', async () => {
    await callTool('alice-v1', 'list_agents');
    await callTool('bob-v1', 'list_agents');

    // Turn 1: Alice -> Bob (rev 1, taskA)
    const turn1 = await callTool('alice-v1', 'send', {
      to: 'bob-v1',
      brief: DEFAULT_BRIEF,
      message: 'Turn 1: please review auth middleware',
      waitMs: 0
    });
    const roomId = turn1.parsed.room;
    const taskAId = turn1.parsed.taskId;
    assert.equal(turn1.parsed.revision, 1);

    // Bob receives Turn 1 -> marks taskA delivered at rev 1 BEFORE broadcasting WORKING room.updated
    const observedPickups = [];
    const onObs = (ev) => {
      if (ev.event === 'room.updated' && ev.data?.id === roomId) observedPickups.push(ev.data);
    };
    hub.store.on('observer', onObs);
    const bobRecv1 = await callTool('bob-v1', 'wait', { room: roomId, waitMs: 0 });
    hub.store.off('observer', onObs);
    assert.equal(bobRecv1.parsed.status, 'message_received');
    assert.equal(bobRecv1.parsed.taskId, taskAId);
    assert.equal(bobRecv1.parsed.revision, 1);

    const taskARecord = hub.store.getTask(taskAId);
    assert.ok(taskARecord.deliveredAt, 'taskA.deliveredAt must be recorded on delivery');
    assert.equal(taskARecord.deliveredRev, 1, 'taskA.deliveredRev must be 1');
    assert.ok(taskARecord.seenAt, 'taskA.seenAt must be recorded');
    const broadcastTaskA = observedPickups.at(-1)?.tasks?.find((tk) => tk.id === taskAId);
    assert.equal(broadcastTaskA?.deliveredRev, 1, 'live room.updated observer event must already carry deliveredRev=1');

    // Before Bob replies, Alice sends a crossed Turn 2 (rev 2, taskB) that Bob has NOT seen yet
    const turn2 = await callTool('alice-v1', 'send', {
      room: roomId,
      basedOnRevision: 1,
      message: 'Turn 2: also check rate limiter',
      forceNew: true,
      waitMs: 0
    });
    const taskBId = turn2.parsed.taskId;
    assert.notEqual(taskBId, taskAId);
    assert.equal(turn2.parsed.revision, 2);
    assert.equal(hub.store.getTask(taskBId).deliveredAt, null);

    // Bob replies to Turn 1 with basedOnRevision: 1 (no explicit replyToTaskId)
    const bobReply1 = await callTool('bob-v1', 'send', {
      room: roomId,
      basedOnRevision: 1,
      message: 'Reply to Turn 1: auth middleware looks clean.',
      waitMs: 0
    });
    assert.equal(bobReply1.parsed.status, 'reply_sent');
    assert.equal(bobReply1.parsed.taskId, taskAId, 'MUST bind and complete only taskA (rev 1), NEVER unseen taskB (rev 2)');

    const taskAAfter = hub.store.getTask(taskAId);
    const taskBAfter = hub.store.getTask(taskBId);
    assert.equal(taskAAfter.status.state, TASK_STATE.COMPLETED);
    assert.ok(taskAAfter.repliedAt, 'taskA.repliedAt must be recorded on completion');
    assert.equal(taskBAfter.status.state, TASK_STATE.SUBMITTED, 'unseen taskB MUST stay open (never silently closed)');

    // missedPeerTurns surfaces Turn 2 cleanly
    assert.ok(Array.isArray(bobReply1.parsed.missedPeerTurns));
    assert.equal(bobReply1.parsed.missedPeerTurns.length, 1);
    assert.equal(bobReply1.parsed.missedPeerTurns[0].rev, 2);
    assert.equal(bobReply1.parsed.missedPeerTurns[0].taskId, taskBId);
    assert.equal(bobReply1.parsed.missedPeerTurns[0].authorId, 'alice-v1');
    assert.match(bobReply1.parsed.nextAction, /rev 2/);

    // If Bob sends AGAIN with stale basedOnRevision: 1 when only unseen taskB (rev 2) is open,
    // findOpenInboundTask MUST NOT silently close taskB either!
    const bobSecondSend = await callTool('bob-v1', 'send', {
      room: roomId,
      basedOnRevision: 1,
      message: 'Another note before reading Turn 2',
      waitMs: 0
    });
    assert.notEqual(bobSecondSend.parsed.taskId, taskBId);
    assert.equal(hub.store.getTask(taskBId).status.state, TASK_STATE.SUBMITTED, 'unseen taskB still MUST remain open');
    assert.equal(bobSecondSend.parsed.missedPeerTurns.length, 1);
    assert.equal(bobSecondSend.parsed.missedPeerTurns[0].rev, 2);

    // Strict D2 check: even if Bob passes basedOnRevision >= 2 (e.g. learned rev 2 via list_agents or send),
    // an undelivered SUBMITTED taskB (deliveredRev === null) MUST NOT be auto-closed without wait() delivery!
    const bobCrossedAtRev2 = await callTool('bob-v1', 'send', {
      room: roomId,
      basedOnRevision: 2,
      message: 'Crossed message without ever pulling taskB via wait()',
      waitMs: 0
    });
    assert.notEqual(bobCrossedAtRev2.parsed.taskId, taskBId);
    assert.equal(
      hub.store.getTask(taskBId).status.state,
      TASK_STATE.SUBMITTED,
      'undelivered SUBMITTED task MUST NOT be auto-closed by event revision alone'
    );
  });

  await t.test('2. V2 Explicit supersedesDraftId supersedes ONLY the named held draft', async () => {
    await callTool('alice-v2', 'list_agents');
    await callTool('bob-v2', 'list_agents');

    const opened = await callTool('alice-v2', 'send', {
      to: 'bob-v2',
      brief: DEFAULT_BRIEF,
      message: 'Initial question for draft superseding test',
      waitMs: 0
    });
    const roomId = opened.parsed.room;
    await callTool('bob-v2', 'wait', { room: roomId, waitMs: 0 });

    // Human steers the Room at rev 2
    const room = hub.store.contexts.get(roomId);
    appendRoomEvent(hub.store, room, {
      type: 'human.steer',
      authorId: 'human',
      authorRole: 'human',
      payload: { text: 'Keep response under 3 bullets.' }
    });
    assert.equal(room.revision, 2);

    // Bob submits TWO stale drafts based on rev 1 -> both held safely
    const held1 = await callTool('bob-v2', 'send', {
      room: roomId,
      basedOnRevision: 1,
      message: 'Stale draft #1',
      waitMs: 0
    });
    assert.equal(held1.parsed.status, 'draft_held');
    const draft1Id = held1.parsed.draftId;
    assert.match(held1.parsed.nextAction, new RegExp(`supersedesDraftId: "${draft1Id}"`));

    const held2 = await callTool('bob-v2', 'send', {
      room: roomId,
      basedOnRevision: 1,
      message: 'Stale draft #2 (separate)',
      waitMs: 0
    });
    assert.equal(held2.parsed.status, 'draft_held');
    const draft2Id = held2.parsed.draftId;
    assert.notEqual(draft1Id, draft2Id);

    // Bob sends revised turn explicitly superseding ONLY draft1Id
    const revised = await callTool('bob-v2', 'send', {
      room: roomId,
      basedOnRevision: 2,
      supersedesDraftId: draft1Id,
      message: 'Revised reply following human steer (under 3 bullets).',
      waitMs: 0
    });
    assert.equal(revised.parsed.status, 'reply_sent');
    assert.equal(revised.parsed.supersededDraftId, draft1Id);

    const d1 = room.heldDrafts.find((d) => d.id === draft1Id);
    const d2 = room.heldDrafts.find((d) => d.id === draft2Id);
    assert.equal(d1.status, 'superseded');
    assert.ok(d1.supersededAt);
    assert.equal(d1.supersededByRev, revised.parsed.revision);
    assert.equal(d2.status, 'held', 'unrelated held draft #2 MUST remain held');

    // Non-existent supersedesDraftId reports non-blocking supersedeDraftError without failing turn
    const badDraft = await callTool('alice-v2', 'send', {
      room: roomId,
      basedOnRevision: room.revision,
      supersedesDraftId: 'draft_does_not_exist',
      message: 'Follow-up with bogus draft ID',
      waitMs: 0
    });
    assert.equal(badDraft.json.result.isError, undefined);
    assert.match(badDraft.parsed.supersedeDraftError, /not found/i);
  });

  await t.test('3. V3 Non-turn kind="progress", aligned peerStatus, staleWorking, and resumable wait_budget_reached', async () => {
    await callTool('alice-v3', 'list_agents');
    await callTool('bob-v3', 'list_agents');
    await callTool('charlie-v3', 'list_agents');

    // Schema validation rejects unknown send.kind
    const badKind = await callTool('alice-v3', 'send', {
      to: 'bob-v3',
      kind: 'heartbeat',
      message: 'Invalid kind'
    });
    assert.equal(badKind.json.result.isError, true);
    assert.match(badKind.parsed.error, /turn, progress/);

    // kind="progress" without an existing room fails cleanly
    const noRoomProg = await callTool('alice-v3', 'send', {
      kind: 'progress',
      message: 'Working without a room'
    });
    assert.equal(noRoomProg.json.result.isError, true);
    assert.match(noRoomProg.parsed.error, /requires an existing open "room"/i);

    // Alignment test on SUBMITTED task to idle peer (charlie-v3)
    const idleRoomOpen = await callTool('alice-v3', 'send', {
      to: 'charlie-v3',
      brief: DEFAULT_BRIEF,
      message: 'Queued task for charlie',
      waitMs: 0
    });
    const roomWideIdle = await callTool('alice-v3', 'wait', { room: idleRoomOpen.parsed.room, waitMs: 0 });
    const taskScopedIdle = await callTool('alice-v3', 'wait', {
      room: idleRoomOpen.parsed.room,
      taskId: idleRoomOpen.parsed.taskId,
      waitMs: 0
    });
    assert.equal(roomWideIdle.parsed.peerStatus, 'queued');
    assert.equal(taskScopedIdle.parsed.peerStatus, 'queued');
    assert.equal(roomWideIdle.parsed.taskState, TASK_STATE.SUBMITTED);
    assert.equal(taskScopedIdle.parsed.taskState, TASK_STATE.SUBMITTED);

    // Active WORKING room between alice-v3 and bob-v3
    const opened = await callTool('alice-v3', 'send', {
      to: 'bob-v3',
      brief: DEFAULT_BRIEF,
      message: 'Please run the full verification suite',
      waitMs: 0
    });
    const roomId = opened.parsed.room;
    const taskId = opened.parsed.taskId;
    const room = hub.store.contexts.get(roomId);
    const initialTurns = room.turnCount;
    const initialRev = room.revision;

    // Bob picks up task -> WORKING
    const bobGot = await callTool('bob-v3', 'wait', { room: roomId, waitMs: 0 });
    assert.equal(bobGot.parsed.status, 'message_received');
    assert.equal(hub.store.getTask(taskId).status.state, TASK_STATE.WORKING);

    // V3 Alignment: Bob calling wait() MUST NOT see peerStatus="working" for his OWN inbound task!
    const bobIdleCheck = await callTool('bob-v3', 'wait', { room: roomId, waitMs: 0 });
    assert.notEqual(bobIdleCheck.parsed.peerStatus, 'working', 'caller holding an inbound WORKING task must not see peerStatus=working');

    // Bob sends lightweight kind="progress" heartbeat
    const prog = await callTool('bob-v3', 'send', {
      room: roomId,
      kind: 'progress',
      message: 'Running integration suite (3/4 green)'
    });
    assert.equal(prog.parsed.status, 'progress_recorded');
    assert.equal(prog.parsed.turnCount, initialTurns, 'progress MUST NOT increment turnCount');
    assert.equal(prog.parsed.revision, initialRev, 'progress MUST NOT increment revision');
    assert.equal(room.turnCount, initialTurns);
    assert.equal(room.revision, initialRev);
    assert.equal(hub.store.getTask(taskId).status.state, TASK_STATE.WORKING, 'progress MUST NOT close open task');
    assert.equal(room.agentProgress['bob-v3'].text, 'Running integration suite (3/4 green)');

    // Alice's wait({ waitMs: 0 }) sees NO inbox wake event, yet surfaces peerProgress + live working status
    const aliceCheck = await callTool('alice-v3', 'wait', { room: roomId, waitMs: 0 });
    assert.equal(aliceCheck.parsed.status, 'no_new_events', 'progress MUST NOT wake peer inbox');
    assert.equal(aliceCheck.parsed.peerStatus, 'working');
    assert.equal(aliceCheck.parsed.taskState, TASK_STATE.WORKING);
    assert.equal(aliceCheck.parsed.staleWorking, false);
    assert.ok(aliceCheck.parsed.lastActivityAt);
    assert.equal(aliceCheck.parsed.peerProgress.agentId, 'bob-v3');
    assert.equal(aliceCheck.parsed.peerProgress.text, 'Running integration suite (3/4 green)');

    // Zombie working detection: backdate Bob's task + Room progress > 5 minutes -> staleWorking: true
    // EVEN IF Bob performs fresh tool activity in ANOTHER Room (agent-global lastToolCallAt/lastSeenAt must not mask it!)
    const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    const bobTask = hub.store.getTask(taskId);
    bobTask.createdAt = tenMinAgo;
    bobTask.updatedAt = tenMinAgo;
    bobTask.status.timestamp = tenMinAgo;
    bobTask.deliveredAt = tenMinAgo;
    room.agentProgress['bob-v3'].updatedAt = tenMinAgo;

    // Fresh activity by bob-v3 in an unrelated Room
    await callTool('bob-v3', 'list_agents');
    await callTool('bob-v3', 'send', {
      to: 'charlie-v3',
      brief: { goal: 'Unrelated Room B', done_when: 'Done' },
      message: 'Activity in another Room must not hide stale working in Room A',
      forceNew: true,
      waitMs: 0
    });

    const aliceStale = await callTool('alice-v3', 'wait', { room: roomId, waitMs: 0 });
    assert.equal(aliceStale.parsed.peerStatus, 'working');
    assert.equal(
      aliceStale.parsed.staleWorking,
      true,
      'working peer silent >5m in THIS Room MUST set staleWorking=true even after activity in another Room'
    );

    // Fresh progress heartbeat in THIS Room clears staleWorking immediately
    await callTool('bob-v3', 'send', { room: roomId, kind: 'progress', message: 'Still alive, finishing final check' });
    const aliceFresh = await callTool('alice-v3', 'wait', { room: roomId, waitMs: 0 });
    assert.equal(aliceFresh.parsed.staleWorking, false);
    assert.equal(aliceFresh.parsed.peerProgress.text, 'Still alive, finishing final check');

    // Resumable wait_budget_reached returns explicit resumeArgs and embeds wait(...) in nextAction
    const budgetHit = await callTool('alice-v3', 'wait', {
      room: roomId,
      waitSlice: 2,
      maxWaitSlices: 2,
      waitMs: 110
    });
    assert.equal(budgetHit.parsed.status, 'wait_budget_reached');
    assert.ok(budgetHit.parsed.resumeArgs);
    assert.equal(budgetHit.parsed.resumeArgs.room, roomId);
    assert.equal(budgetHit.parsed.resumeArgs.waitSlice, 1);
    assert.equal(budgetHit.parsed.resumeArgs.maxWaitSlices, 2);
    assert.equal(budgetHit.parsed.resumeArgs.waitMs, 110);
    assert.ok(budgetHit.parsed.resumeArgs.cursor);
    assert.match(budgetHit.parsed.nextAction, /wait\(\{/);
    assert.match(budgetHit.parsed.nextAction, new RegExp(roomId));
  });

  await t.test('4. /openboardroom:start-room MCP Prompt, list_agents _meta.ui, and awaiting_peer_join + invitePrompt', async () => {
    const toolsResp = await rpc('schema-v202', 'tools/list', {});
    const listTool = toolsResp.json.result.tools.find((tool) => tool.name === 'list_agents');
    const sendTool = toolsResp.json.result.tools.find((tool) => tool.name === 'send');
    assert.equal(listTool._meta?.ui?.resourceUri, 'ui://openboardroom/room-card.html');
    assert.deepEqual(sendTool.inputSchema.properties.kind.enum, ['turn', 'progress']);
    assert.equal(sendTool.inputSchema.properties.supersedesDraftId.type, 'string');

    const promptsResp = await rpc('schema-v202', 'prompts/list', {});
    const promptNames = promptsResp.json.result.prompts.map((p) => p.name);
    assert.ok(promptNames.includes('start-room'), 'prompts/list must include start-room');
    assert.ok(promptNames.includes('join'));
    assert.ok(promptNames.includes('review'));

    const startNoArgs = await rpc('schema-v202', 'prompts/get', { name: 'start-room', arguments: {} });
    assert.equal(startNoArgs.status, 200);
    assert.match(startNoArgs.json.result.messages[0].content.text, /list_agents\(\{\}\)/);
    assert.match(startNoArgs.json.result.messages[0].content.text, /awaiting_peer_join/);

    const startWithArgs = await rpc('schema-v202', 'prompts/get', {
      name: 'start-room',
      arguments: { peer: 'cursor-agent', goal: 'Review v2.0.2 diff' }
    });
    assert.equal(startWithArgs.status, 200);
    assert.match(startWithArgs.json.result.messages[0].content.text, /cursor-agent/);
    assert.match(startWithArgs.json.result.messages[0].content.text, /Review v2\.0\.2 diff/);
    assert.match(startWithArgs.json.result.messages[0].content.text, /Copy join prompt/);

    // UI-capable host opening Room to non-listening peer -> awaiting_peer_join + Room Card copy hint
    const uiInit = await rpc('ui-starter', 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {
        extensions: { 'io.modelcontextprotocol/ui': { mimeTypes: ['text/html;profile=mcp-app'] } }
      },
      clientInfo: { name: 'antigravity', version: '1.0' }
    });
    const uiSid = uiInit.headers.get('mcp-session-id');

    // Non-UI host opening Room to non-listening peer -> awaiting_peer_join + blockquote invitePrompt hint
    const noUiInit = await rpc('cli-starter', 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: { roots: { listChanged: true } },
      clientInfo: { name: 'cursor-cloud', version: '1.0' }
    });
    const noUiSid = noUiInit.headers.get('mcp-session-id');

    await callTool('idle-peer-join', 'list_agents');

    const uiOpen = await callTool(
      'ui-starter',
      'send',
      { to: 'idle-peer-join', brief: DEFAULT_BRIEF, message: 'Let us review the schema', waitMs: 0 },
      { headers: { 'mcp-session-id': uiSid } }
    );
    assert.equal(uiOpen.parsed.status, 'awaiting_peer_join');
    assert.equal(
      uiOpen.parsed.invitePrompt,
      `Join OpenBoardroom room ${uiOpen.parsed.room} by calling wait({ room: "${uiOpen.parsed.room}" }) and collaborate with ui-starter.`
    );
    assert.match(uiOpen.parsed.nextAction, /Do NOT block in foreground wait\(\) yet/);
    assert.match(uiOpen.parsed.nextAction, /Copy join prompt/);

    const noUiOpen = await callTool(
      'cli-starter',
      'send',
      { to: 'idle-peer-join', brief: DEFAULT_BRIEF, message: 'Second room from CLI host', forceNew: true, waitMs: 0 },
      { headers: { 'mcp-session-id': noUiSid } }
    );
    assert.equal(noUiOpen.parsed.status, 'awaiting_peer_join');
    assert.equal(
      noUiOpen.parsed.invitePrompt,
      `Join OpenBoardroom room ${noUiOpen.parsed.room} by calling wait({ room: "${noUiOpen.parsed.room}" }) and collaborate with cli-starter.`
    );
    assert.match(noUiOpen.parsed.nextAction, /Do NOT block in foreground wait\(\) yet/);
    assert.match(noUiOpen.parsed.nextAction, /invitePrompt in a blockquote/);

    // When peer IS listening, status is NOT awaiting_peer_join
    await callTool('listening-peer-join', 'list_agents');
    const peerListening = callTool('listening-peer-join', 'wait', { waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 40));
    const liveOpen = await callTool('ui-starter', 'send', {
      to: 'listening-peer-join',
      brief: DEFAULT_BRIEF,
      message: 'Peer is already listening',
      waitMs: 0
    });
    await peerListening;
    assert.notEqual(liveOpen.parsed.status, 'awaiting_peer_join');
  });

  await t.test('5. Warm Modern Studio MCP App (ui://openboardroom/room-card.html) Launcher + Invite invariants', async () => {
    const resList = await rpc('studio-card', 'resources/list', {});
    assert.equal(resList.json.result.resources.length, 1);
    assert.equal(resList.json.result.resources[0].uri, 'ui://openboardroom/room-card.html');
    assert.equal(resList.json.result.resources[0].mimeType, 'text/html;profile=mcp-app');
    assert.deepEqual(resList.json.result.resources[0]._meta.ui.csp, {});

    const resRead = await rpc('studio-card', 'resources/read', { uri: 'ui://openboardroom/room-card.html' });
    const html = resRead.json.result.contents[0].text;
    assert.ok(html.includes('id="launcher-view"'), 'must include inline Room Launcher view');
    assert.ok(html.includes('id="peer-select"'), 'must include peer selector');
    assert.ok(html.includes('id="invite-box"'), 'must include 1-click invite prompt callout');
    assert.ok(html.includes('Copy join prompt'), 'must include 1-click Copy join prompt button');
    assert.ok(html.includes('id="progress-box"'), 'must include live peer progress indicator');
    assert.ok(html.includes('Review & Approve on Web'), 'must keep web-only approval button');
    assert.ok(html.includes('#faf9f7') && html.includes('#111113'), 'must use Warm Modern Studio tokens');
    assert.equal(html.includes('resolve_approval'), false, 'must NEVER include resolve_approval');

    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch, 'must include inline script');
    assert.doesNotThrow(() => new Function(scriptMatch[1]), 'inline MCP App JS must parse cleanly');

    // Executable transition test: Launcher -> awaiting_peer_join -> Refresh (wait: TASK_STATE_WORKING / peerStatus: working)
    const makeEl = (id = '') => {
      const el = {
        id,
        hidden: false,
        disabled: false,
        value: '',
        checked: false,
        className: '',
        textContent: '',
        offsetHeight: 200,
        children: [],
        listeners: {},
        style: { setProperty() {} },
        setAttribute() {},
        appendChild(child) { this.children.push(child); return child; },
        addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
        click() {
          if (typeof this.onclick === 'function') this.onclick();
          for (const fn of this.listeners.click || []) fn({ preventDefault() {} });
        }
      };
      Object.defineProperty(el, 'innerHTML', {
        get() { return ''; },
        set(v) { if (v === '') this.children = []; }
      });
      return el;
    };

    const byId = new Map();
    const getEl = (id) => {
      if (!byId.has(id)) byId.set(id, makeEl(id));
      return byId.get(id);
    };
    const posted = [];
    const winListeners = {};
    const timers = [];
    const sandbox = {
      document: {
        documentElement: { setAttribute() {}, style: { setProperty() {} } },
        body: makeEl('body'),
        getElementById: getEl,
        createElement: (tag) => makeEl(tag),
        createTextNode: (text) => ({ nodeType: 3, textContent: String(text) })
      },
      window: null,
      navigator: { clipboard: { writeText: async () => {} } },
      setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
      clearTimeout: () => {},
      console
    };
    sandbox.window = {
      addEventListener(type, fn) { (winListeners[type] ||= []).push(fn); },
      open() {},
      parent: {
        postMessage(msg) { posted.push(msg); }
      }
    };
    const deliverMessage = (data) => {
      for (const fn of winListeners.message || []) fn({ data });
    };

    runInNewContext(scriptMatch[1], sandbox);
    // Only ui/initialize should have been requested on boot — NEVER background polling wait()!
    assert.equal(posted.filter((m) => m.method === 'tools/call').length, 0, 'must not auto-poll tools/call on boot');

    // 1. list_agents -> Launcher view
    deliverMessage({
      jsonrpc: '2.0',
      method: 'ui/notifications/tool-result',
      params: {
        structuredContent: {
          callerIdentity: 'gemini',
          agents: [{ id: 'cursor-agent', name: 'Cursor Agent', presence: 'offline', simulated: false }],
          openRooms: []
        }
      }
    });
    assert.equal(getEl('launcher-view').hidden, false);
    assert.equal(getEl('room-view').hidden, true);

    // 2. send returns awaiting_peer_join (state=TASK_STATE_SUBMITTED, peerPresence=offline) -> Invite box visible
    deliverMessage({
      jsonrpc: '2.0',
      method: 'ui/notifications/tool-result',
      params: {
        structuredContent: {
          status: 'awaiting_peer_join',
          room: 'room_transition_1',
          revision: 1,
          fromAgent: 'gemini',
          toAgent: 'cursor-agent',
          state: TASK_STATE.SUBMITTED,
          peerPresence: 'offline',
          brief: { goal: 'Verify Studio card transition' },
          invitePrompt: 'Join OpenBoardroom room room_transition_1 by calling wait({ room: "room_transition_1" }) and collaborate with gemini.',
          roomUrl: 'https://example.test/#room/room_transition_1'
        }
      }
    });
    assert.equal(getEl('launcher-view').hidden, true);
    assert.equal(getEl('room-view').hidden, false);
    assert.equal(getEl('invite-box').hidden, false, 'awaiting_peer_join must show invite-box');
    assert.equal(getEl('room-state-pill').textContent, 'Awaiting peer join');

    // 3. User clicks Refresh -> host responds with wait snapshot { status: no_new_events, taskState: WORKING, peerStatus: working }
    const refreshBtn = getEl('actions').children.find((b) => b.textContent === 'Refresh');
    assert.ok(refreshBtn, 'Refresh button must be rendered');
    const beforeCalls = posted.length;
    refreshBtn.click();
    const waitCall = posted.slice(beforeCalls).find((m) => m.method === 'tools/call' && m.params?.name === 'wait');
    assert.ok(waitCall, 'clicking Refresh must invoke wait({ waitMs: 0 })');

    deliverMessage({
      jsonrpc: '2.0',
      id: waitCall.id,
      result: {
        structuredContent: {
          status: 'no_new_events',
          room: 'room_transition_1',
          revision: 1,
          taskState: TASK_STATE.WORKING,
          peerStatus: 'working',
          staleWorking: false,
          peerProgress: { agentId: 'cursor-agent', text: 'Running Studio tests', updatedAt: new Date().toISOString() },
          participants: [
            { id: 'gemini', presence: 'connected' },
            { id: 'cursor-agent', presence: 'connected' }
          ],
          invitePrompt: 'Join OpenBoardroom room room_transition_1 by calling wait({ room: "room_transition_1" }) and collaborate with gemini.'
        }
      }
    });
    await new Promise((r) => setImmediate(r));

    assert.equal(
      getEl('invite-box').hidden,
      true,
      'stale send.state=SUBMITTED + peerPresence=offline must NOT keep invite-box visible once wait reports WORKING/working'
    );
    assert.equal(getEl('room-state-pill').textContent, 'Peer working');
    assert.equal(getEl('progress-box').hidden, false);
    assert.equal(getEl('progress-text').textContent, 'Running Studio tests');
  });
});
