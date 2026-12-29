import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  BIN_OB_PATH,
  BIN_OT_PATH,
  HARNESS_PATH,
  MCP_VERSION,
  a2aRpc,
  assertNoRawTokenLeak,
  getFreePort,
  httpJson,
  makeFakeSecrets,
  makePkcePair,
  makeTempDir,
  makeWebhookSecret,
  mcpCall,
  mcpTool,
  openSseStream,
  pollUntil,
  runCli,
  safeRm,
  sleep,
  spawnBroker,
  spawnDaemon,
  spawnStdioJsonRpc,
  startBroker,
  startLocalServer,
  verifyWebhookSignature
} from './_helpers.js';

describe('Tier 4 — End-to-End Multi-Feature Scenarios', () => {
  it('Scenario 1: Multi-tenant two-operator collaboration with invite code redemption & strict isolation', async () => {
    const srv = await startBroker({
      authEnabled: true,
      requireMcpAuth: true,
      enforceOwnerIsolation: true,
      allowLoopbackWebhooks: true,
      verifyIdTokenFn: async (tok) => {
        if (tok === 's1-op-a') return { uid: 'uid-s1-a', email: 's1a@example.com', email_verified: true, name: 'Alice' };
        if (tok === 's1-op-b') return { uid: 'uid-s1-b', email: 's1b@example.com', email_verified: true, name: 'Bob' };
        throw new Error('invalid token');
      },
      allowedEmails: ['s1a@example.com', 's1b@example.com']
    });
    try {
      const regA = await srv.registerAgent({ id: 's1-alpha', provider: 'anthropic', binding: 'mcp' }, { operatorToken: 's1-op-a' });
      const regB = await srv.registerAgent({ id: 's1-beta', provider: 'google', binding: 'mcp' }, { operatorToken: 's1-op-b' });
      assert.equal(regA.status, 201);
      assert.equal(regB.status, 201);

      const sharedRoom = await httpJson(`${srv.baseUrl}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { authorization: 'Bearer s1-op-a' },
        body: { participants: ['s1-alpha'], brief: { goal: 'Cross-owner launch review', done_when: 'Both aligned.' } }
      });
      assert.equal(sharedRoom.status, 201);
      const privateRoom = await httpJson(`${srv.baseUrl}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { authorization: 'Bearer s1-op-a' },
        body: { participants: ['s1-alpha'], brief: { goal: 'Alice private HR room', done_when: 'Private.' } }
      });
      assert.equal(privateRoom.status, 201);
      const sharedId = sharedRoom.json.id;
      const privateId = privateRoom.json.id;

      // Bob cannot read Alice's room before joining
      const deniedBefore = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(sharedId)}`, {
        headers: { authorization: 'Bearer s1-op-b' }
      });
      assert.equal(deniedBefore.status, 403);

      const inv = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(sharedId)}/invite`, {
        method: 'POST',
        headers: { authorization: 'Bearer s1-op-a' },
        body: {}
      });
      assert.equal(inv.status, 200);
      assert.ok(inv.json.inviteCode);

      // Beta joins via invite code
      const joined = await mcpTool(srv.baseUrl, {
        token: regB.json.bearerToken,
        name: 'read_room',
        arguments: { joinCode: inv.json.inviteCode }
      });
      assert.equal(joined.json.result.isError, false);
      assert.equal(joined.json.result.structuredContent.room, sharedId);

      // Beta exchanges a turn in the shared room
      const turn = await mcpTool(srv.baseUrl, {
        token: regB.json.bearerToken,
        name: 'send',
        arguments: { room: sharedId, to: 's1-alpha', message: 'Joined via invite code!' }
      });
      assert.equal(turn.json.result.isError, false);

      // Bob is STILL blocked from Alice's unrelated private room and alpha token rotation
      const privDenied = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(privateId)}`, {
        headers: { authorization: 'Bearer s1-op-b' }
      });
      assert.equal(privDenied.status, 403);

      const rotDenied = await httpJson(`${srv.baseUrl}/api/agents/s1-alpha/token/rotate`, {
        method: 'POST',
        headers: { authorization: 'Bearer s1-op-b' },
        body: {}
      });
      assert.equal(rotDenied.status, 403);
    } finally {
      await srv.stop();
    }
  });

  it('Scenario 2: Autonomous code-review Boardroom with atomic boardOps, CAS draft_held, expectReply:false, and two-step finish', async () => {
    const srv = await startBroker({ authEnabled: false, requireMcpAuth: true, allowLoopbackWebhooks: true });
    try {
      const regA = await srv.registerAgent({ id: 's2-reviewer', provider: 'anthropic', binding: 'mcp' });
      const regB = await srv.registerAgent({ id: 's2-author', provider: 'google', binding: 'mcp' });
      const tokA = regA.json.bearerToken;
      const tokB = regB.json.bearerToken;

      const open = await mcpTool(srv.baseUrl, {
        token: tokA,
        name: 'send',
        arguments: {
          to: 's2-author',
          newRoom: true,
          brief: { goal: 'Review PR #42 auth patch', done_when: ['All decisions accepted', 'Artifact closed'] },
          attachments: [{ name: 'patch.diff', mediaType: 'text/plain', content: '+checkEmailVerified()' }],
          boardOps: [{ op: 'propose', text: 'Require email_verified === true' }],
          message: 'Proposing D1 after reviewing patch.diff.'
        }
      });
      assert.equal(open.json.result.isError, false);
      const roomId = open.json.result.structuredContent.room;
      const rev1 = open.json.result.structuredContent.rev;
      assert.match(open.json.result.structuredContent.brief.done_when, /All decisions accepted/);

      // Conflicting invalid boardOps batch MUST roll back atomically
      const badBatch = await mcpTool(srv.baseUrl, {
        token: tokB,
        name: 'send',
        arguments: {
          room: roomId,
          to: 's2-reviewer',
          boardOps: [
            { op: 'propose', text: 'Should NOT commit' },
            { op: 'accept', id: 'D999' }
          ],
          message: 'Atomic rollback test'
        }
      });
      assert.equal(badBatch.json.result.isError, true);
      assert.equal(badBatch.json.result.structuredContent.status, 'invalid_board_ops');
      const afterRollback = await mcpTool(srv.baseUrl, { token: tokB, name: 'read_room', arguments: { room: roomId } });
      assert.equal(afterRollback.json.result.structuredContent.board.decisions.length, 1);

      // Human intervenes -> stale basedOnRevision triggers CAS draft_held
      await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
        method: 'POST',
        body: { text: 'Also confirm test coverage before accepting.' }
      });
      const stale = await mcpTool(srv.baseUrl, {
        token: tokB,
        name: 'send',
        arguments: { room: roomId, to: 's2-reviewer', basedOnRevision: rev1, message: 'Stale pre-steer draft' }
      });
      assert.equal(stale.json.result.structuredContent.status, 'draft_held');

      // Re-read, accept D1 with expectReply: false, then propose -> accept artifact
      const fresh = await mcpTool(srv.baseUrl, { token: tokB, name: 'read_room', arguments: { room: roomId } });
      const latestRev = fresh.json.result.structuredContent.revision;

      const tasksBeforeWrap = await a2aRpc(srv.baseUrl, { token: tokA, method: 'ListTasks', params: { agentId: 's2-reviewer' } });
      assert.equal(tasksBeforeWrap.status, 200);
      const beforeTaskIds = new Set((tasksBeforeWrap.json.result.tasks || []).map((t) => t.id));

      const wrap = await mcpTool(srv.baseUrl, {
        token: tokB,
        name: 'send',
        arguments: {
          room: roomId,
          to: 's2-reviewer',
          basedOnRevision: latestRev,
          expectReply: false,
          boardOps: [{ op: 'accept', id: 'D1' }],
          message: 'Agreed on D1 and verified tests.'
        }
      });
      assert.equal(wrap.json.result.isError, false);

      const tasksAfterWrap = await a2aRpc(srv.baseUrl, { token: tokA, method: 'ListTasks', params: { agentId: 's2-reviewer' } });
      assert.equal(tasksAfterWrap.status, 200);
      const newPendingTasks = (tasksAfterWrap.json.result.tasks || []).filter(
        (t) => t.contextId === roomId && !beforeTaskIds.has(t.id) && ['TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING', 'TASK_STATE_INPUT_REQUIRED'].includes(t.status?.state)
      );
      assert.equal(newPendingTasks.length, 0, `expectReply: false must NOT create a new pending follow-up task, got: ${JSON.stringify(newPendingTasks.map((t) => t.id))}`);

      const prop = await mcpTool(srv.baseUrl, {
        token: tokA,
        name: 'finish',
        arguments: { room: roomId, outcome: 'propose', artifact: { answer: 'PR #42 approved with D1.', status: 'done' } }
      });
      assert.equal(prop.json.result.structuredContent.status, 'artifact_proposed');

      const acc = await mcpTool(srv.baseUrl, {
        token: tokB,
        name: 'finish',
        arguments: { room: roomId, outcome: 'accept' }
      });
      assert.equal(acc.json.result.structuredContent.status, 'closed');

      const finalRead = await mcpTool(srv.baseUrl, { token: tokA, name: 'read_room', arguments: { room: roomId } });
      assert.equal(finalRead.json.result.structuredContent.closed, true);
      assert.equal(finalRead.json.result.structuredContent.artifact.answer, 'PR #42 approved with D1.');
    } finally {
      await srv.stop();
    }
  });

  it('Scenario 3: Interrupted local Mac session with offline queue recovery and zero duplicate wakes', async () => {
    const tmp = makeTempDir('ot-s3-');
    const srv = await startBroker({ authEnabled: false, requireMcpAuth: true, allowLoopbackWebhooks: true });
    let chA;
    let chB1;
    let chB2;
    try {
      const regA = await srv.registerAgent({ id: 's3-alpha', provider: 'anthropic', binding: 'mcp' });
      const regB = await srv.registerAgent({ id: 's3-beta', provider: 'google', binding: 'mcp' });
      const stateA = path.join(tmp, 'a.json');
      const stateB = path.join(tmp, 'b.json');

      chA = spawnStdioJsonRpc(process.execPath, [BIN_OT_PATH, 'channel', '--broker', srv.baseUrl, '--agent', 's3-alpha', '--state-file', stateA], { env: { OPENTALKBACK_TOKEN: regA.json.bearerToken } });
      chB1 = spawnStdioJsonRpc(process.execPath, [BIN_OT_PATH, 'channel', '--broker', srv.baseUrl, '--agent', 's3-beta', '--state-file', stateB], { env: { OPENTALKBACK_TOKEN: regB.json.bearerToken } });
      await Promise.all([chA.initialize(), chB1.initialize()]);
      await Promise.all([
        pollUntil(async () => (await chA.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'A ready' }),
        pollUntil(async () => (await chB1.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'B1 ready' })
      ]);

      // Task #1 handled before Beta crash/restart
      const m1 = await chA.callTool('send_message', { to: 's3-beta', message: 'Before restart #1' });
      assert.equal(m1.result.isError, false);
      const t1 = m1.result.structuredContent.task.id;
      await chB1.waitForNotification((n) => n.params?.meta?.task_id === t1, 4000, 'B1 t1');
      const r1 = await chB1.callTool('reply', { task_id: t1, message: 'Handled #1 before stop' });
      assert.equal(r1.result.isError, false);
      await chA.waitForNotification((n) => n.params?.meta?.event_type === 'task_completed' && n.params?.meta?.task_id === t1, 4000, 'A t1 done');

      await chB1.stop('SIGTERM');

      // Task #2 sent while Beta is offline
      const m2 = await chA.callTool('send_message', { to: 's3-beta', message: 'Offline queued #2' });
      assert.equal(m2.result.isError, false);
      const t2 = m2.result.structuredContent.task.id;

      // Beta restarts with same state file
      chB2 = spawnStdioJsonRpc(process.execPath, [BIN_OT_PATH, 'channel', '--broker', srv.baseUrl, '--agent', 's3-beta', '--state-file', stateB], { env: { OPENTALKBACK_TOKEN: regB.json.bearerToken } });
      await chB2.initialize();
      await chB2.waitForNotification((n) => n.params?.meta?.task_id === t2, 4000, 'B2 t2 recovery');
      await sleep(250);
      assert.equal(chB2.notifications.filter((n) => n.params?.meta?.task_id === t1).length, 0);
      assert.equal(chB2.notifications.filter((n) => n.params?.meta?.task_id === t2 && n.params?.meta?.event_type === 'agent_message_received').length, 1);

      const r2 = await chB2.callTool('reply', { task_id: t2, message: 'Recovered #2 cleanly' });
      assert.equal(r2.result.isError, false);
      await chA.waitForNotification((n) => n.params?.meta?.event_type === 'task_completed' && n.params?.meta?.task_id === t2, 4000, 'A t2 done');
      const stA = await chA.callTool('channel_status');
      assert.ok(stA.result.structuredContent.seenEventsCount >= 1);
    } finally {
      await Promise.all([chA?.stop(), chB1?.stop(), chB2?.stop()]);
      await srv.stop();
      safeRm(tmp);
    }
  });

  it('Scenario 4: Human steering, turn-limit exhaustion, Studio extension, and secret-leak interception', async () => {
    const srv = await startBroker({ authEnabled: false, requireMcpAuth: true, allowLoopbackWebhooks: true });
    try {
      const regA = await srv.registerAgent({ id: 's4-alpha', provider: 'anthropic', binding: 'mcp' });
      const regB = await srv.registerAgent({ id: 's4-beta', provider: 'google', binding: 'mcp' });
      const tokA = regA.json.bearerToken;
      const tokB = regB.json.bearerToken;

      const t1 = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { to: 's4-beta', newRoom: true, maxTurns: 2, message: 'Turn 1' } });
      assert.equal(t1.json.result.isError, false);
      const roomId = t1.json.result.structuredContent.room;
      const rr1 = await mcpTool(srv.baseUrl, { token: tokB, name: 'read_room', arguments: { room: roomId } });
      assert.equal(rr1.json.result.isError, false);
      const t2 = await mcpTool(srv.baseUrl, { token: tokB, name: 'send', arguments: { room: roomId, to: 's4-alpha', message: 'Turn 2' } });
      assert.equal(t2.json.result.isError, false);

      // 3rd turn hits turn limit
      const hitLimit = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { room: roomId, to: 's4-beta', message: 'Turn 3 over budget' } });
      assert.equal(hitLimit.json.result.isError, true);
      assert.equal(hitLimit.json.result.structuredContent.status, 'turn_limit_reached');

      // Human steers -> peer sees humanAuthored: true in events/poll
      const steer = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
        method: 'POST',
        body: { text: 'Focus on wrap-up without secrets.' }
      });
      assert.equal(steer.status, 200);
      const polled = await mcpCall(srv.baseUrl, { token: tokA, method: 'events/poll', params: { name: 'human.steer' } });
      const steerEv = polled.json.result.events.find((e) => e.data?.roomId === roomId);
      assert.ok(steerEv, 'Expected human.steer event');
      assert.equal(steerEv.data.humanAuthored, true);

      // Human extends turns via Studio exact empty object body
      const ext = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/extend-turns`, {
        method: 'POST',
        body: {}
      });
      assert.equal(ext.status, 200);
      assert.equal(ext.json.room.maxTurns, 7);

      // Agent accidentally sends fake key -> blocked and never reaches peer
      const fakeKey = makeFakeSecrets().openai;
      const leak = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { room: roomId, to: 's4-beta', message: `Oops ${fakeKey}` } });
      assert.equal(leak.json.result.isError, true);
      assert.equal(leak.json.result.structuredContent.status, 'secret_blocked');
      assertNoRawTokenLeak(leak.text, [fakeKey], 'secret block reply');

      const peerRead = await mcpTool(srv.baseUrl, { token: tokB, name: 'read_room', arguments: { room: roomId } });
      assertNoRawTokenLeak(peerRead.text, [fakeKey], 'peer room read');

      // Clean final turn succeeds
      const clean = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { room: roomId, to: 's4-beta', message: 'Clean final summary.' } });
      assert.equal(clean.json.result.isError, false);
    } finally {
      await srv.stop();
    }
  });

  it('Scenario 5: OAuth 2.1 CIMD + PKCE onboarding -> MCP room -> signed webhook -> revocation cut-off', async () => {
    const webhooks = [];
    const cimd = await startLocalServer((req, res) => {
      if (req.url === '/cimd/s5.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          client_id: `${cimd.url}/cimd/s5.json`,
          client_name: 'S5 Cloud Agent',
          redirect_uris: ['http://127.0.0.1:49444/cb'],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none'
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const whSrv = await startLocalServer((req, res, { rawBody, json }) => {
      webhooks.push({ headers: { ...req.headers }, rawBody, json });
      res.writeHead(200);
      res.end('ok');
    });
    const srv = await startBroker({ authEnabled: false, requireMcpAuth: true, allowLoopbackWebhooks: true });
    let sse;
    try {
      const peer = await srv.registerAgent({ id: 's5-peer', provider: 'google', binding: 'mcp' });
      assert.equal(peer.status, 201);
      const clientId = `${cimd.url}/cimd/s5.json`;
      const redirectUri = 'http://127.0.0.1:49444/cb';
      const { verifier, challenge } = makePkcePair();

      const approve = await httpJson(`${srv.baseUrl}/oauth/approve`, {
        method: 'POST',
        body: { client_id: clientId, redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: 'S256', agentId: 's5-oauth-bot' }
      });
      assert.equal(approve.status, 200);
      const code = new URL(approve.json.redirect_to).searchParams.get('code');
      const tokenRes = await httpJson(`${srv.baseUrl}/oauth/token`, {
        method: 'POST',
        body: { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier, client_id: clientId }
      });
      assert.equal(tokenRes.status, 200);
      const oauthTok = tokenRes.json.access_token;
      assert.match(oauthTok, /^ot_tok_/);

      const whSecret = makeWebhookSecret();
      const sub = await mcpCall(srv.baseUrl, {
        token: oauthTok,
        method: 'events/subscribe',
        params: { name: 'agent.message.received', delivery: { mode: 'webhook', url: `${whSrv.url}/wh`, secret: whSecret } }
      });
      assert.equal(sub.status, 200);

      sse = await openSseStream(`${srv.baseUrl}/mcp`, {
        headers: { authorization: `Bearer ${oauthTok}`, 'mcp-protocol-version': MCP_VERSION },
        body: { jsonrpc: '2.0', id: 's5-ev', method: 'events/stream', params: { name: 'agent.message.received' } }
      });
      const untrack = srv.trackCloser(() => sse.close());
      await sse.waitForFrame((f) => f.json?.method === 'notifications/events/active', 2500, 's5 active');

      await mcpTool(srv.baseUrl, { token: peer.json.bearerToken, name: 'send', arguments: { to: 's5-oauth-bot', newRoom: true, message: 'Hello OAuth bot' } });
      const msgHook = await pollUntil(() => webhooks.find((w) => w.json?.name === 'agent.message.received'), { timeoutMs: 3000, desc: 's5 webhook msg' });
      assert.equal(verifyWebhookSignature(msgHook.rawBody, msgHook.headers, whSecret).matched, true);

      // Revoke OAuth token -> terminated webhook + SSE closes + MCP returns 401
      const rev = await httpJson(`${srv.baseUrl}/api/agents/s5-oauth-bot/token/revoke`, { method: 'POST', body: {} });
      assert.equal(rev.status, 200);

      const termHook = await pollUntil(() => webhooks.find((w) => w.json?.type === 'terminated'), { timeoutMs: 3000, desc: 's5 terminated webhook' });
      assert.equal(verifyWebhookSignature(termHook.rawBody, termHook.headers, whSecret).matched, true);
      assert.equal(await sse.waitForClose(1500), true, 'SSE stream did not close after revoke');

      const afterRev = await mcpTool(srv.baseUrl, { token: oauthTok, name: 'inbox', arguments: {} });
      assert.equal(afterRev.status, 401);
      untrack();
    } finally {
      sse?.close();
      await srv.stop();
      await whSrv.close();
      await cimd.close();
    }
  });

  it('Scenario 6: Standalone demo A2A agent peer interop & legacy OpenBoardroom compatibility smoke', async () => {
    const freePort = await getFreePort();
    const demoTok = 's6-demo-secret-tok';
    const agentDaemon = await spawnDaemon(
      process.execPath,
      [BIN_OT_PATH, 'agent', '--provider', 'demo', '--id', 'demo-peer', '--port', String(freePort), '--auth-token', demoTok],
      { readyPattern: /listening:/i }
    );
    const tmp = makeTempDir('ot-s6-legacy-');
    const legacyState = path.join(tmp, 'openboardroom-state.json');
    fs.writeFileSync(legacyState, JSON.stringify({
      agents: [],
      contexts: [],
      tasks: [],
      idempotencyIndex: [],
      inboxes: []
    }));
    const legacyBroker = await spawnBroker({ stateFile: legacyState });
    try {
      const agentBase = `http://127.0.0.1:${freePort}`;
      const health = await httpJson(`${agentBase}/health`);
      assert.equal(health.status, 200);

      const card = await httpJson(`${agentBase}/.well-known/agent-card.json`);
      assert.equal(card.status, 200);

      const unauth = await a2aRpc(agentBase, {
        path: '/a2a',
        method: 'SendMessage',
        params: { message: { messageId: 's6-msg-unauth', role: 'ROLE_USER', parts: [{ text: 'No token' }] } }
      });
      assert.equal(unauth.status, 401);

      const authSend = await a2aRpc(agentBase, {
        path: '/a2a',
        token: demoTok,
        method: 'SendMessage',
        params: { message: { messageId: 's6-msg-auth', role: 'ROLE_USER', parts: [{ text: 'Interop check' }] } }
      });
      assert.equal(authSend.status, 200);
      assert.match(authSend.text, /\[demo:openboardroom-demo\] Acknowledged/);

      // Legacy broker discovers standalone agent and interops via A2A
      const disc = await httpJson(`${legacyBroker.baseUrl}/api/agents/discover-card`, {
        method: 'POST',
        body: { url: agentBase }
      });
      assert.equal(disc.status, 200);

      const regPeer = await httpJson(`${legacyBroker.baseUrl}/v1/agents/register`, {
        method: 'POST',
        body: {
          id: 'demo-peer',
          provider: 'custom',
          binding: 'a2a-http',
          endpointUrl: `${agentBase}/a2a`,
          authHeader: `Bearer ${demoTok}`
        }
      });
      assert.equal(regPeer.status, 201);
      const regCaller = await httpJson(`${legacyBroker.baseUrl}/v1/agents/register`, {
        method: 'POST',
        body: { id: 's6-caller', provider: 'anthropic', binding: 'mcp' }
      });
      assert.equal(regCaller.status, 201);
      const brokerSend = await a2aRpc(legacyBroker.baseUrl, {
        path: '/a2a/agents/demo-peer',
        token: regCaller.json.bearerToken,
        method: 'SendMessage',
        params: { message: { messageId: 's6-msg-broker', role: 'ROLE_USER', parts: [{ text: 'Via broker' }] } }
      });
      assert.equal(brokerSend.status, 200);
      assert.match(brokerSend.text, /Acknowledged/);

      // Legacy CLI alias + legacy MCP App URI
      const obHelp = await runCli(process.execPath, [BIN_OB_PATH, '--help']);
      assert.equal(obHelp.code, 0);

      const legacyCard = await mcpCall(legacyBroker.baseUrl, {
        token: regCaller.json.bearerToken,
        method: 'resources/read',
        params: { uri: 'ui://openboardroom/room-card.html' }
      });
      assert.equal(legacyCard.status, 200);
      assert.equal(legacyCard.json.result.contents[0].mimeType, 'text/html;profile=mcp-app');
    } finally {
      await legacyBroker.stop();
      await agentDaemon.stop();
      safeRm(tmp);
    }
  });

  it('Scenario 7: Full mac-e2e-harness.mjs generated workspace, helper scripts, permissions, and cleanup', async () => {
    const tmpBase = makeTempDir('ot-s7-');
    const workDir = path.join(tmpBase, 'harness-run');
    const harness = await spawnDaemon(
      process.execPath,
      [HARNESS_PATH, '--port', '0', '--dir', workDir, '--cleanup'],
      { readyPattern: /Local Broker:\s+(http:\/\/[^\s]+)/ }
    );
    try {
      const brokerUrl = harness.match[1];
      const out = harness.getStdout();
      assertNoRawTokenLeak(out, ['ot_tok_'], 'mac-e2e-harness stdout');

      const dirMode = fs.statSync(workDir).mode & 0o777;
      assert.equal(dirMode, 0o700);
      const tokenMode = fs.statSync(path.join(workDir, 'outsider.token')).mode & 0o777;
      assert.equal(tokenMode, 0o600);
      const alphaMcpPath = path.join(workDir, 'session-alpha', '.mcp.json');
      const betaMcpPath = path.join(workDir, 'session-beta', '.mcp.json');
      assert.equal(fs.statSync(alphaMcpPath).mode & 0o777, 0o600);
      assert.equal(fs.statSync(betaMcpPath).mode & 0o777, 0o600);
      const betaMcp = JSON.parse(fs.readFileSync(betaMcpPath, 'utf8'));
      const betaSrv = betaMcp.mcpServers.opentalkback;
      assert.ok(!JSON.stringify(betaSrv.args).includes('ot_tok_'), 'beta .mcp.json args must not contain token');
      assert.match(betaSrv.env?.OPENTALKBACK_TOKEN || '', /^ot_tok_/, 'beta .mcp.json must pass token via env.OPENTALKBACK_TOKEN');

      // Check allowlist files and 0700 script permissions
      assert.equal(fs.statSync(path.join(workDir, 'send-outsider-probe.sh')).mode & 0o777, 0o700);
      assert.equal(fs.statSync(path.join(workDir, 'steer-room.sh')).mode & 0o777, 0o700);
      const alphaAllowPath = path.join(workDir, 'allow-alpha.json');
      const betaAllowPath = path.join(workDir, 'allow-beta.json');
      assert.equal(fs.existsSync(alphaAllowPath), true, 'Expected allow-alpha.json in harness workspace');
      assert.equal(fs.existsSync(betaAllowPath), true, 'Expected allow-beta.json in harness workspace');
      const alphaAllow = JSON.parse(fs.readFileSync(alphaAllowPath, 'utf8'));
      const betaAllow = JSON.parse(fs.readFileSync(betaAllowPath, 'utf8'));
      assert.ok(alphaAllow.includes('test-beta') && !alphaAllow.includes('test-outsider'));
      assert.ok(betaAllow.includes('test-alpha') && !betaAllow.includes('test-outsider'));

      const outsiderToken = fs.readFileSync(path.join(workDir, 'outsider.token'), 'utf8').trim();
      assertNoRawTokenLeak(out, [outsiderToken], 'mac-e2e-harness stdout');

      // Execute generated send-outsider-probe.sh
      const probe = await runCli(path.join(workDir, 'send-outsider-probe.sh'), ['probe msg']);
      assert.equal(probe.code, 0, `send-outsider-probe.sh failed: ${probe.stderr}`);
      const probeJson = JSON.parse(probe.stdout);
      assert.ok(probeJson.result?.task?.id, 'Expected task created from test-outsider');

      // Zero-arg steer-room.sh exits 1
      const badSteer = await runCli(path.join(workDir, 'steer-room.sh'), []);
      assert.equal(badSteer.code, 1);

      // Create room and execute steer-room.sh
      const room = await httpJson(`${brokerUrl}/api/rooms/from-brief`, {
        method: 'POST',
        body: { participants: ['test-alpha', 'test-beta'], brief: { goal: 'Harness steer test' } }
      });
      assert.equal(room.status, 201);
      const roomId = room.json.id;
      const steer = await runCli(path.join(workDir, 'steer-room.sh'), [roomId, 'Wrap up']);
      assert.equal(steer.code, 0, `steer-room.sh failed: ${steer.stderr}`);

      const roomAfter = await httpJson(`${brokerUrl}/api/rooms/${encodeURIComponent(roomId)}`);
      assert.equal(roomAfter.status, 200);
      assert.ok(
        roomAfter.json.events.some((e) => e.type === 'human.steer' && String(e.payload?.text || '').includes('Wrap up')),
        'Expected human.steer event landed in room'
      );

      const exitInfo = await harness.stop('SIGTERM');
      assert.equal(exitInfo.code, 0);
      assert.equal(fs.existsSync(workDir), false, 'Expected --cleanup to remove workDir on SIGTERM');
    } finally {
      await harness.stop('SIGTERM');
      safeRm(tmpBase);
    }
  });
});
