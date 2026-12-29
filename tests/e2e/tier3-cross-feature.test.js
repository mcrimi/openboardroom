import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  BIN_OT_PATH,
  a2aRpc,
  assertNoRawTokenLeak,
  httpJson,
  makeTempDir,
  mcpTool,
  pollUntil,
  safeRm,
  sleep,
  spawnBroker,
  spawnStdioJsonRpc,
  startBroker,
  wsConnect
} from './_helpers.js';

function spawnAdapter({ brokerUrl, agentId, token, stateFile, logFile, allowlistFile = null, strictAllowlist = false, retryMs = null, maxRetries = null }) {
  const args = [BIN_OT_PATH, 'channel', '--broker', brokerUrl, '--agent', agentId, '--state-file', stateFile];
  if (logFile) args.push('--log-file', logFile);
  if (allowlistFile) args.push('--allowlist-file', allowlistFile);
  if (strictAllowlist) args.push('--strict-allowlist');
  if (retryMs !== null) args.push('--retry-ms', String(retryMs));
  if (maxRetries !== null) args.push('--max-retries', String(maxRetries));
  return spawnStdioJsonRpc(process.execPath, args, { env: { OPENTALKBACK_TOKEN: token } });
}

describe('Tier 3 — Cross-Feature Pairwise Interactions', () => {
  let broker;
  let alpha;
  let beta;
  let gamma;

  before(async () => {
    broker = await startBroker({
      authEnabled: false,
      requireMcpAuth: true,
      allowLoopbackWebhooks: true
    });
    const rA = await broker.registerAgent({ id: 't3-alpha', provider: 'anthropic', binding: 'mcp' });
    const rB = await broker.registerAgent({ id: 't3-beta', provider: 'google', binding: 'mcp' });
    const rG = await broker.registerAgent({ id: 't3-gamma', provider: 'openai', binding: 'mcp' });
    alpha = { id: 't3-alpha', token: rA.json.bearerToken, jwt: rA.json.jwtToken };
    beta = { id: 't3-beta', token: rB.json.bearerToken, jwt: rB.json.jwtToken };
    gamma = { id: 't3-gamma', token: rG.json.bearerToken, jwt: rG.json.jwtToken };
  });

  after(async () => {
    await broker?.stop();
  });

  it('1. runs two real channel subprocesses (A <-> broker <-> B) with push, ack_status, reply, task_completed, and zero token leaks', async () => {
    const tmp = makeTempDir('ot-t3-pair-');
    const allowA = path.join(tmp, 'allow-a.json');
    const allowB = path.join(tmp, 'allow-b.json');
    const logA = path.join(tmp, 'a.log');
    const logB = path.join(tmp, 'b.log');
    fs.writeFileSync(allowA, JSON.stringify(['t3-beta']));
    fs.writeFileSync(allowB, JSON.stringify(['t3-alpha']));

    const chA = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: alpha.id, token: alpha.token, stateFile: path.join(tmp, 'a.json'), logFile: logA, allowlistFile: allowA, strictAllowlist: true });
    const chB = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: beta.id, token: beta.token, stateFile: path.join(tmp, 'b.json'), logFile: logB, allowlistFile: allowB, strictAllowlist: true });
    try {
      await chA.initialize();
      await chB.initialize();

      const [stA, stB] = await Promise.all([
        pollUntil(async () => { const r = await chA.callTool('channel_status'); return r.result?.structuredContent?.connected ? r.result.structuredContent : null; }, { timeoutMs: 4000, desc: 'A connected' }),
        pollUntil(async () => { const r = await chB.callTool('channel_status'); return r.result?.structuredContent?.connected ? r.result.structuredContent : null; }, { timeoutMs: 4000, desc: 'B connected' })
      ]);
      assert.equal(stA.allowlistActive, true);
      assert.equal(stB.allowlistActive, true);

      const sent = await chA.callTool('send_message', { to: beta.id, message: 'Pairwise E2E ping' });
      assert.equal(sent.result.isError, false);
      const taskId = sent.result.structuredContent.task.id;

      const pushB = await chB.waitForNotification(
        (n) => n.method === 'notifications/claude/channel' && n.params?.meta?.task_id === taskId,
        4000,
        'B inbound push'
      );
      assert.equal(pushB.params.meta.from_agent, alpha.id);
      assert.ok(pushB.params.meta.room_id);

      const ack = await chB.callTool('ack_status', { task_id: taskId, state: 'working', note: 'Handling now' });
      assert.equal(ack.result.isError, false);

      const workingTask = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: taskId } });
      assert.equal(workingTask.json.result.status.state, 'TASK_STATE_WORKING');
      assert.equal(workingTask.json.result.metadata.ackState, 'working');

      const rep = await chB.callTool('reply', { task_id: taskId, message: 'Pairwise E2E pong' });
      assert.equal(rep.result.isError, false);

      const donePushA = await chA.waitForNotification(
        (n) => n.method === 'notifications/claude/channel' && n.params?.meta?.event_type === 'task_completed' && n.params?.meta?.task_id === taskId,
        4000,
        'A task_completed push'
      );
      assert.match(donePushA.params.content, /Pairwise E2E pong/);

      const afterA = await chA.callTool('channel_status');
      assert.ok(afterA.result.structuredContent.seenEventsCount >= 1);

      const [exA, exB] = await Promise.all([chA.stop('SIGTERM'), chB.stop('SIGTERM')]);
      assert.equal(exA.code, 0);
      assert.equal(exB.code, 0);

      assert.equal(fs.existsSync(logA), true, `Expected adapter logA to exist at ${logA}`);
      assert.equal(fs.existsSync(logB), true, `Expected adapter logB to exist at ${logB}`);
      for (const content of [chA.getStderr(), chB.getStderr(), fs.readFileSync(logA, 'utf8'), fs.readFileSync(logB, 'utf8')]) {
        assertNoRawTokenLeak(content, [alpha.token, beta.token], 'adapter stderr/log');
      }
    } finally {
      await Promise.all([chA.stop(), chB.stop()]);
      safeRm(tmp);
    }
  });

  it('2. routes send_message(to + reply_to_task_id) through Boardroom MCP, completing t1 and halting retries (TEST-02)', async () => {
    const tmp = makeTempDir('ot-t3-rt-');
    const regB = await broker.registerAgent({ id: 't3-rt-beta', provider: 'google', binding: 'mcp' });
    const chB = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: 't3-rt-beta', token: regB.json.bearerToken, stateFile: path.join(tmp, 'b.json'), retryMs: 80, maxRetries: 2 });
    try {
      await chB.initialize();
      await pollUntil(async () => (await chB.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'rt-beta connected' });

      const sent = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: { to: 't3-rt-beta', newRoom: true, message: 'Complete via send_message reply_to_task_id' }
      });
      assert.equal(sent.json.result.isError, false);
      const t1 = sent.json.result.structuredContent.taskId;
      const room = sent.json.result.structuredContent.room;

      await chB.waitForNotification((n) => n.params?.meta?.task_id === t1, 4000, 't1 push');

      const rep = await chB.callTool('send_message', {
        to: alpha.id,
        room,
        reply_to_task_id: t1,
        message: 'Done via send_message'
      });
      assert.equal(rep.result.isError, false);

      const got = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: t1 } });
      assert.equal(got.status, 200);
      assert.equal(got.json.result.status.state, 'TASK_STATE_COMPLETED');

      await sleep(320);
      const gotLater = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: t1 } });
      assert.notEqual(gotLater.json.result.metadata.ackState, 'unacknowledged');

      // Also exercise omitting `room` (local roomId resolution fallback, PROJECT.md:81)
      const sent2 = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: { to: 't3-rt-beta', newRoom: true, message: 'Complete without explicit room arg' }
      });
      assert.equal(sent2.json.result.isError, false);
      const t2 = sent2.json.result.structuredContent.taskId;
      await chB.waitForNotification((n) => n.params?.meta?.task_id === t2, 4000, 't2 push');

      const repNoRoom = await chB.callTool('send_message', {
        to: alpha.id,
        reply_to_task_id: t2,
        message: 'Done via local roomId fallback'
      });
      assert.equal(repNoRoom.result.isError, false);
      const got2 = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: t2 } });
      assert.equal(got2.status, 200);
      assert.equal(got2.json.result.status.state, 'TASK_STATE_COMPLETED');
    } finally {
      await chB.stop();
      safeRm(tmp);
    }
  });

  it('3. supports send_message(stream: true) SSE buffering and rejects combining stream: true with reply_to_task_id (PM-12a)', async () => {
    const tmp = makeTempDir('ot-t3-stream-');
    const chA = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: alpha.id, token: alpha.token, stateFile: path.join(tmp, 'a.json') });
    try {
      await chA.initialize();
      await pollUntil(async () => (await chA.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'A connected' });

      const streamed = await chA.callTool('send_message', {
        to: beta.id,
        stream: true,
        message: 'Streamed via A2A SSE'
      });
      assert.equal(streamed.result.isError, false);
      assert.equal(streamed.result.structuredContent.streaming, true);
      assert.ok(streamed.result.structuredContent.task?.id);

      const badCombo = await chA.callTool('send_message', {
        to: beta.id,
        stream: true,
        reply_to_task_id: 'task_should_reject',
        message: 'Invalid combo'
      });
      assert.equal(badCombo.result.isError, true);
    } finally {
      await chA.stop();
      safeRm(tmp);
    }
  });

  it('4. live-reloads allowlist grants and stops retry ticks for newly revoked senders', async () => {
    const tmp = makeTempDir('ot-t3-allow-');
    const allowFile = path.join(tmp, 'allow.json');
    fs.writeFileSync(allowFile, JSON.stringify([beta.id]));
    const regTarget = await broker.registerAgent({ id: 't3-allow-target', provider: 'anthropic', binding: 'mcp' });
    const ch = spawnAdapter({
      brokerUrl: broker.baseUrl,
      agentId: 't3-allow-target',
      token: regTarget.json.bearerToken,
      stateFile: path.join(tmp, 'target.json'),
      allowlistFile: allowFile,
      strictAllowlist: true,
      retryMs: 80,
      maxRetries: 3
    });
    try {
      await ch.initialize();
      await pollUntil(async () => (await ch.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'target connected' });

      // Initially gamma is blocked
      await mcpTool(broker.baseUrl, { token: gamma.token, name: 'send', arguments: { to: 't3-allow-target', newRoom: true, message: 'Blocked outsider' } });
      await pollUntil(async () => (await ch.callTool('channel_status')).result?.structuredContent?.blockedCount >= 1, { timeoutMs: 3000, desc: 'blockedCount >= 1' });
      assert.equal(ch.notifications.filter((n) => n.params?.meta?.from_agent === gamma.id).length, 0);

      // Grant gamma live -> message pushes
      await sleep(30);
      fs.writeFileSync(allowFile, JSON.stringify([beta.id, gamma.id]));
      const gSend = await mcpTool(broker.baseUrl, { token: gamma.token, name: 'send', arguments: { to: 't3-allow-target', newRoom: true, message: 'Granted gamma turn' } });
      const gTaskId = gSend.json.result.structuredContent.taskId;
      await ch.waitForNotification((n) => n.params?.meta?.task_id === gTaskId, 4000, 'granted gamma push');

      // Immediately revoke gamma while task is unacked -> retry tick MUST stop re-pushing gamma!
      await sleep(30);
      fs.writeFileSync(allowFile, JSON.stringify([beta.id]));
      const countAtRevoke = ch.notifications.filter((n) => n.params?.meta?.task_id === gTaskId).length;
      await sleep(380);
      const countAfterRetries = ch.notifications.filter((n) => n.params?.meta?.task_id === gTaskId).length;
      assert.equal(countAfterRetries, countAtRevoke, `Retry tick re-pushed revoked sender (${countAtRevoke} -> ${countAfterRetries})`);
    } finally {
      await ch.stop();
      safeRm(tmp);
    }
  });

  it('5. recovers queued offline task once via ListTasks and never replays replied task', async () => {
    const tmp = makeTempDir('ot-t3-off-');
    const stateFile = path.join(tmp, 'off.json');
    const regB = await broker.registerAgent({ id: 't3-off-b', provider: 'google', binding: 'mcp' });

    // First session: receive & reply to task #1
    const ch1 = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: 't3-off-b', token: regB.json.bearerToken, stateFile });
    let t1;
    try {
      await ch1.initialize();
      await pollUntil(async () => (await ch1.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'ch1 connected' });
      const s1 = await mcpTool(broker.baseUrl, { token: alpha.token, name: 'send', arguments: { to: 't3-off-b', newRoom: true, message: 'Already handled #1' } });
      t1 = s1.json.result.structuredContent.taskId;
      await ch1.waitForNotification((n) => n.params?.meta?.task_id === t1, 4000, 't1 push');
      const rep1 = await ch1.callTool('reply', { task_id: t1, message: 'Replied #1' });
      assert.equal(rep1.result.isError, false);
      await ch1.stop('SIGTERM');
    } finally {
      await ch1.stop();
    }

    // While offline, alpha sends task #2
    const s2 = await mcpTool(broker.baseUrl, { token: alpha.token, name: 'send', arguments: { to: 't3-off-b', newRoom: true, message: 'Queued offline #2' } });
    const t2 = s2.json.result.structuredContent.taskId;

    // Second session restarts with same stateFile
    const ch2 = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: 't3-off-b', token: regB.json.bearerToken, stateFile });
    try {
      await ch2.initialize();
      await ch2.waitForNotification((n) => n.params?.meta?.task_id === t2, 4000, 't2 offline recovery');
      await sleep(250);
      const t1Replays = ch2.notifications.filter((n) => n.params?.meta?.task_id === t1);
      const t2Pushes = ch2.notifications.filter((n) => n.params?.meta?.task_id === t2 && n.params?.meta?.event_type === 'agent_message_received');
      assert.equal(t1Replays.length, 0, 'Already-replied task replayed after reconnect');
      assert.equal(t2Pushes.length, 1, `Expected t2 exactly once, got ${t2Pushes.length}`);
    } finally {
      await ch2.stop();
      safeRm(tmp);
    }
  });

  it('6. marks task unacknowledged after retry exhaustion when receiver never acks', async () => {
    const tmp = makeTempDir('ot-t3-unack-');
    const regB = await broker.registerAgent({ id: 't3-unack-b', provider: 'google', binding: 'mcp' });
    const ch = spawnAdapter({
      brokerUrl: broker.baseUrl,
      agentId: 't3-unack-b',
      token: regB.json.bearerToken,
      stateFile: path.join(tmp, 'u.json'),
      retryMs: 50,
      maxRetries: 2
    });
    try {
      await ch.initialize();
      await pollUntil(async () => (await ch.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'unack connected' });

      const sent = await mcpTool(broker.baseUrl, { token: alpha.token, name: 'send', arguments: { to: 't3-unack-b', newRoom: true, message: 'Never ack this' } });
      const taskId = sent.json.result.structuredContent.taskId;

      const finalTask = await pollUntil(async () => {
        const g = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: taskId } });
        return g.json?.result?.metadata?.ackState === 'unacknowledged' ? g.json.result : null;
      }, { timeoutMs: 3000, desc: 'ackState === unacknowledged' });
      assert.ok(finalTask.metadata.deliveryAttempts >= 2);
    } finally {
      await ch.stop();
      safeRm(tmp);
    }
  });

  it('7. correlates concurrent same-room tasks answered in reverse order', async () => {
    const tmp = makeTempDir('ot-t3-conc-');
    const regB = await broker.registerAgent({ id: 't3-conc-b', provider: 'google', binding: 'mcp' });
    const chB = spawnAdapter({ brokerUrl: broker.baseUrl, agentId: 't3-conc-b', token: regB.json.bearerToken, stateFile: path.join(tmp, 'b.json') });
    try {
      await chB.initialize();
      await pollUntil(async () => (await chB.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'conc-b connected' });

      const s1 = await mcpTool(broker.baseUrl, { token: alpha.token, name: 'send', arguments: { to: 't3-conc-b', newRoom: true, message: 'Task ONE' } });
      assert.equal(s1.json.result.isError, false);
      const room = s1.json.result.structuredContent.room;
      const t1 = s1.json.result.structuredContent.taskId;
      const s2 = await mcpTool(broker.baseUrl, { token: alpha.token, name: 'send', arguments: { room, to: 't3-conc-b', forceNew: true, message: 'Task TWO' } });
      assert.equal(s2.json.result.isError, false);
      const t2 = s2.json.result.structuredContent.taskId;

      await chB.waitForNotification((n) => n.params?.meta?.task_id === t1, 4000, 't1 push');
      await chB.waitForNotification((n) => n.params?.meta?.task_id === t2, 4000, 't2 push');

      const r2 = await chB.callTool('reply', { task_id: t2, message: 'Answer TWO' });
      assert.equal(r2.result.isError, false);
      const r1 = await chB.callTool('reply', { task_id: t1, message: 'Answer ONE' });
      assert.equal(r1.result.isError, false);

      const g1 = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: t1 } });
      const g2 = await a2aRpc(broker.baseUrl, { token: alpha.token, method: 'GetTask', params: { id: t2 } });
      assert.equal(g1.status, 200);
      assert.equal(g2.status, 200);
      assert.match(JSON.stringify(g1.json.result), /Answer ONE/);
      assert.match(JSON.stringify(g2.json.result), /Answer TWO/);
    } finally {
      await chB.stop();
      safeRm(tmp);
    }
  });

  it('8. delivers owner-filtered live Studio events over WS /ws/observer using first-frame auth', async () => {
    const authSrv = await startBroker({
      authEnabled: true,
      requireMcpAuth: true,
      enforceOwnerIsolation: true,
      verifyIdTokenFn: async (tok) => {
        if (tok === 'ws-op-a') return { uid: 'uid-ws-a', email: 'wsa@example.com', email_verified: true, name: 'WSA' };
        if (tok === 'ws-op-b') return { uid: 'uid-ws-b', email: 'wsb@example.com', email_verified: true, name: 'WSB' };
        throw new Error('bad tok');
      },
      allowedEmails: ['wsa@example.com', 'wsb@example.com']
    });
    let wsA;
    let wsB;
    try {
      wsA = await wsConnect(`ws://127.0.0.1:${authSrv.port}/ws/observer`, { headers: { Origin: `http://127.0.0.1:${authSrv.port}` } });
      wsB = await wsConnect(`ws://127.0.0.1:${authSrv.port}/ws/observer`, { headers: { Origin: `http://127.0.0.1:${authSrv.port}` } });
      assert.equal(wsA.upgraded, true, `Expected WS first-frame auth upgrade (101), got ${wsA.status}`);
      assert.equal(wsB.upgraded, true, `Expected WS first-frame auth upgrade (101), got ${wsB.status}`);

      wsA.sendJson({ type: 'auth', idToken: 'ws-op-a' });
      wsB.sendJson({ type: 'auth', idToken: 'ws-op-b' });

      await wsA.waitForJson((m) => m?.event === 'snapshot', 3000, 'wsA snapshot');
      await wsB.waitForJson((m) => m?.event === 'snapshot', 3000, 'wsB snapshot');

      const created = await httpJson(`${authSrv.baseUrl}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { authorization: 'Bearer ws-op-a' },
        body: { maxTurns: 2, brief: { goal: 'Owner A WS test' } }
      });
      assert.equal(created.status, 201);
      const roomId = created.json.id;

      const sRes = await httpJson(`${authSrv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, { method: 'POST', headers: { authorization: 'Bearer ws-op-a' }, body: { text: 'Steer A' } });
      assert.equal(sRes.status, 200);
      const pRes = await httpJson(`${authSrv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/pause`, { method: 'POST', headers: { authorization: 'Bearer ws-op-a' }, body: { reason: 'Pause A' } });
      assert.equal(pRes.status, 200);
      const rRes = await httpJson(`${authSrv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/resume`, { method: 'POST', headers: { authorization: 'Bearer ws-op-a' }, body: { steerNote: 'Resume A' } });
      assert.equal(rRes.status, 200);
      const eRes = await httpJson(`${authSrv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/extend-turns`, { method: 'POST', headers: { authorization: 'Bearer ws-op-a' }, body: {} });
      assert.equal(eRes.status, 200);

      await wsA.waitForJson((m) => m?.event === 'room.updated' && m?.data?.id === roomId && m?.data?.maxTurns === 7, 3000, 'wsA room.updated');
      await sleep(150);
      const bLeaked = wsB.messages.some((m) => JSON.stringify(m.json || {}).includes(roomId));
      assert.equal(bLeaked, false, 'opB WS observer received events for opA room');
    } finally {
      wsA?.close();
      wsB?.close();
      await authSrv.stop();
    }
  });

  it('9. settles open tasks on finish(propose->accept) and finish(cancel), blocks closed-room mutations, and correlates JSONL traces without leaking secrets', async () => {
    const tmp = makeTempDir('ot-t3-trace-');
    const srv = await spawnBroker({ traceInTest: true, stateFile: path.join(tmp, 'broker.json') });
    const adapterLog = path.join(tmp, 'adapter.log');
    let ch;
    try {
      const regA = await httpJson(`${srv.baseUrl}/v1/agents/register`, { method: 'POST', body: { id: 'tr-a', provider: 'anthropic', binding: 'mcp' } });
      const regB = await httpJson(`${srv.baseUrl}/v1/agents/register`, { method: 'POST', body: { id: 'tr-b', provider: 'google', binding: 'mcp' } });
      const tokA = regA.json.bearerToken;
      const tokB = regB.json.bearerToken;

      ch = spawnAdapter({ brokerUrl: srv.baseUrl, agentId: 'tr-b', token: tokB, stateFile: path.join(tmp, 'b.json'), logFile: adapterLog });
      await ch.initialize();
      await pollUntil(async () => (await ch.callTool('channel_status')).result?.structuredContent?.connected, { timeoutMs: 4000, desc: 'tr-b connected' });

      const sent = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { to: 'tr-b', newRoom: true, message: 'ConfidentialTraceBody987' } });
      const roomId = sent.json.result.structuredContent.room;
      const taskId = sent.json.result.structuredContent.taskId;
      await ch.waitForNotification((n) => n.params?.meta?.task_id === taskId, 4000, 'tr-b push');

      const prop1 = await mcpTool(srv.baseUrl, { token: tokA, name: 'finish', arguments: { room: roomId, outcome: 'propose', artifact: { answer: 'Closed cleanly', status: 'done' } } });
      assert.equal(prop1.json.result.isError, false);
      const acc = await mcpTool(srv.baseUrl, { token: tokB, name: 'finish', arguments: { room: roomId, outcome: 'accept' } });
      assert.equal(acc.json.result.isError, false);
      assert.equal(acc.json.result.structuredContent.status, 'closed');

      const settled = await a2aRpc(srv.baseUrl, { token: tokA, method: 'GetTask', params: { id: taskId } });
      assert.equal(settled.status, 200);
      assert.equal(settled.json.result.status.state, 'TASK_STATE_COMPLETED');

      const rr = await mcpTool(srv.baseUrl, { token: tokA, name: 'read_room', arguments: { room: roomId } });
      assert.equal(rr.json.result.isError, false);
      assert.equal(rr.json.result.structuredContent.whoseTurn, null);

      const postSend = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { room: roomId, message: 'Should fail on closed room' } });
      assert.equal(postSend.json.result.isError, true);
      assert.equal(postSend.json.result.structuredContent.status, 'room_closed');

      const patchClosed = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/brief`, {
        method: 'PATCH',
        body: { brief: { goal: 'Mutate closed room' } }
      });
      assert.ok(patchClosed.status >= 400, `Expected PATCH brief on closed room to fail, got ${patchClosed.status}`);

      const steerClosed = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
        method: 'POST',
        body: { text: 'Steer closed room' }
      });
      assert.ok(steerClosed.status >= 400, `Expected POST steer on closed room to fail, got ${steerClosed.status}`);

      const pauseClosed = await httpJson(`${srv.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/pause`, {
        method: 'POST',
        body: { reason: 'Pause closed room' }
      });
      assert.ok(pauseClosed.status >= 400, `Expected POST pause on closed room to fail, got ${pauseClosed.status}`);

      // Also check finish(cancel) settles open task as CANCELED
      const sent2 = await mcpTool(srv.baseUrl, { token: tokA, name: 'send', arguments: { to: 'tr-b', newRoom: true, message: 'Will cancel' } });
      assert.equal(sent2.json.result.isError, false);
      const room2 = sent2.json.result.structuredContent.room;
      const task2 = sent2.json.result.structuredContent.taskId;
      const cancRes = await mcpTool(srv.baseUrl, { token: tokA, name: 'finish', arguments: { room: room2, outcome: 'cancel', reason: 'Abort' } });
      assert.equal(cancRes.json.result.isError, false);
      const canc = await a2aRpc(srv.baseUrl, { token: tokA, method: 'GetTask', params: { id: task2 } });
      assert.equal(canc.json.result.status.state, 'TASK_STATE_CANCELED');

      const brokerLogs = srv.stdoutLines.join('\n');
      assert.ok(brokerLogs.includes(roomId), 'Expected broker JSONL traces to correlate roomId');
      assertNoRawTokenLeak(brokerLogs, [tokA, tokB, 'ConfidentialTraceBody987'], 'broker stdout JSONL');
      assert.equal(fs.existsSync(adapterLog), true, `Expected adapter JSONL log to exist at ${adapterLog}`);
      const aLog = fs.readFileSync(adapterLog, 'utf8');
      assert.ok(aLog.includes(roomId) && aLog.includes(taskId), 'Expected adapter JSONL log to correlate roomId & taskId');
      assertNoRawTokenLeak(aLog, [tokA, tokB, 'ConfidentialTraceBody987'], 'adapter JSONL log');
    } finally {
      await ch?.stop();
      await srv.stop();
      safeRm(tmp);
    }
  });

  it('10. rejects old JWT tokens on /mcp and /a2a after agent deletion', async () => {
    const reg = await broker.registerAgent({ id: 't3-doomed', provider: 'openai', binding: 'mcp' });
    const jwt = reg.json.jwtToken;
    assert.ok(jwt);

    const beforeDel = await mcpTool(broker.baseUrl, { token: jwt, name: 'inbox', arguments: {} });
    assert.equal(beforeDel.status, 200);

    const del = await httpJson(`${broker.baseUrl}/v1/agents/t3-doomed`, { method: 'DELETE' });
    assert.equal(del.status, 200);

    const mcpAfter = await mcpTool(broker.baseUrl, { token: jwt, name: 'inbox', arguments: {} });
    assert.ok([401, 403].includes(mcpAfter.status), `Expected 401/403 on /mcp for deleted agent JWT, got ${mcpAfter.status}`);

    const a2aAfter = await a2aRpc(broker.baseUrl, { token: jwt, method: 'ListTasks', params: {} });
    assert.ok([401, 403].includes(a2aAfter.status), `Expected 401/403 on /a2a for deleted agent JWT, got ${a2aAfter.status}`);
  });
});
