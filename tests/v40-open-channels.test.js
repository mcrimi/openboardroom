import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createSwitchboardServer } from '../server.js';
import { ClaudeChannelAdapter, sanitizeChannelMeta } from '../src/channel-adapter.js';
import { hashBearerToken } from '../src/security.js';
import { TASK_STATE } from '../src/store.js';
import * as legacyCli from '../bin/openboardroom.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

async function registerAgent(baseUrl, body) {
  const res = await fetch(`${baseUrl}/v1/agents/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ binding: 'mcp', provider: 'anthropic', ...body })
  });
  assert.equal(res.status, 201, `register failed for ${body.id}`);
  return await res.json();
}

async function waitUntil(fn, { timeoutMs = 4000, intervalMs = 20 } = {}) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return await fn();
}

function createStdioHarness(adapterOpts) {
  const input = new PassThrough();
  const output = new PassThrough();
  const stderr = new PassThrough();
  const messages = [];
  const stderrLines = [];
  const rlOut = readline.createInterface({ input: output });
  rlOut.on('line', (line) => {
    try { messages.push(JSON.parse(line)); } catch { /* ignore */ }
  });
  const rlErr = readline.createInterface({ input: stderr });
  rlErr.on('line', (line) => stderrLines.push(line));
  let nextId = 1;
  const adapter = new ClaudeChannelAdapter({ ...adapterOpts, input, output, stderr });

  const rpc = async (method, params = {}) => {
    const id = nextId++;
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    const hit = await waitUntil(() => messages.find((m) => m.id === id), { timeoutMs: 3000 });
    assert.ok(hit, `timed out waiting for stdio response to ${method}`);
    return hit;
  };
  const callTool = async (name, args = {}) => {
    const res = await rpc('tools/call', { name, arguments: args });
    assert.ok(res.result, `missing result for ${name}: ${JSON.stringify(res)}`);
    return res.result;
  };
  const channelNotifications = () => messages.filter((m) => m.method === 'notifications/claude/channel');
  const close = async () => {
    await adapter.stop();
    rlOut.close();
    rlErr.close();
    input.end();
    output.end();
    stderr.end();
  };
  return { adapter, rpc, callTool, messages, channelNotifications, stderrLines, close };
}

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'open-channels-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('Open Channels v4.0.0 — A2A v1.0 + Per-Session Claude Code Channel Adapter', async (t) => {
  await t.test('1. Two independent sessions exchange A2A v1.0 discovery/send/ack/reply via stdio adapter + real CLI child handshake', async (st) => {
    const dir = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'session-a', provider: 'anthropic' });
    const regB = await registerAgent(baseUrl, { id: 'session-b', provider: 'anthropic' });
    assert.ok(regA.bearerToken.startsWith('oc_tok_'), 'new tokens must use oc_tok_ prefix');

    const hA = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'session-a',
      bearerToken: regA.bearerToken,
      stateFile: path.join(dir, 'a.json')
    });
    const hB = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'session-b',
      bearerToken: regB.bearerToken,
      stateFile: path.join(dir, 'b.json')
    });
    st.after(async () => {
      await hA.close();
      await hB.close();
    });
    await hA.adapter.start();
    await hB.adapter.start();

    // Initialize verifies experimental claude/channel capability & STRICT omission of claude/channel/permission
    const initA = await hA.rpc('initialize', { protocolVersion: '2025-11-25' });
    assert.deepEqual(initA.result.capabilities.experimental, { 'claude/channel': {} });
    assert.equal(JSON.stringify(initA.result).includes('claude/channel/permission'), false);

    // Wait for both adapters to establish broker push streams
    await waitUntil(() => hA.adapter.connected && hB.adapter.connected, { timeoutMs: 3000 });
    assert.equal(hub.store.serializeAgent(hub.store.getAgent('session-b')).channelConnected, true);

    // Discover agents via GET /a2a/agents (signed Agent Cards with streaming: true)
    const disc = await hA.callTool('discover_agents', { provider: 'anthropic' });
    assert.equal(disc.isError, false);
    assert.ok(disc.structuredContent.agents.some((a) => a.id === 'session-b'));
    const cardB = disc.structuredContent.cards.find((c) => c.url.endsWith('/a2a/agents/session-b'));
    assert.ok(cardB);
    assert.equal(cardB.capabilities.streaming, true);
    assert.equal(cardB.version, '4.0.0');
    assert.equal(hub.trust.verifyAgentCard(cardB).valid, true);

    // Session A sends via A2A SendMessage -> pushed to Session B via notifications/claude/channel
    const sent = await hA.callTool('send_message', {
      to: 'session-b',
      message: 'Please inspect the auth diff and respond.',
      request_id: 'req_two_sess_1'
    });
    assert.equal(sent.isError, false);
    const taskId = sent.structuredContent.task.id;
    const roomId = sent.structuredContent.task.contextId;
    assert.ok(roomId);

    // Outbound A2A message appears in room timeline exactly once
    const outboundTurns = hub.store.contexts.get(roomId).events.filter((e) => e.type === 'room.turn');
    assert.equal(outboundTurns.length, 1);

    await waitUntil(() => hB.channelNotifications().length >= 1, { timeoutMs: 3000 });
    const notif = hB.channelNotifications()[0];
    assert.equal(notif.params.content, 'Please inspect the auth diff and respond.');
    assert.equal(notif.params.meta.task_id, taskId);
    assert.equal(notif.params.meta.from_agent, 'session-a');
    for (const k of Object.keys(notif.params.meta)) {
      assert.match(k, /^[a-zA-Z0-9_]+$/, `meta key '${k}' must match /^[a-zA-Z0-9_]+$/`);
    }

    // Session B explicitly acks working, then replies
    const ackRes = await hB.callTool('ack_status', { task_id: taskId, state: 'working', note: 'Reviewing diff' });
    assert.equal(ackRes.isError, false);
    assert.equal(hub.store.getTask(taskId).status.state, TASK_STATE.WORKING);
    assert.equal(hub.store.getTask(taskId).ackState, 'working');

    const repRes = await hB.callTool('reply', {
      task_id: taskId,
      message: 'Auth diff looks clean.',
      request_id: 'rep_two_sess_1'
    });
    assert.equal(repRes.isError, false);
    assert.equal(hub.store.getTask(taskId).status.state, TASK_STATE.COMPLETED);
    assert.equal(hub.store.getTask(taskId).ackState, 'completed');

    // Session A sees completed reply via get_task
    const taskView = await hA.callTool('get_task', { task_id: taskId });
    assert.equal(taskView.structuredContent.task.status.state, TASK_STATE.COMPLETED);
    assert.equal(taskView.structuredContent.task.metadata.ackState, 'completed');

    // Real child-process CLI handshake: `node bin/open-channels.mjs channel`
    const child = spawn(
      process.execPath,
      [path.join(REPO_ROOT, 'bin/open-channels.mjs'), 'channel', '--broker', baseUrl, '--agent', 'cli-probe', '--token', regA.bearerToken],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );
    st.after(() => child.kill('SIGTERM'));
    const childOut = [];
    const childRl = readline.createInterface({ input: child.stdout });
    childRl.on('line', (line) => {
      try { childOut.push(JSON.parse(line)); } catch { /* ignore */ }
    });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 101, method: 'initialize', params: { protocolVersion: '2025-11-25' } })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 102, method: 'tools/list', params: {} })}\n`);
    const cliInit = await waitUntil(() => childOut.find((m) => m.id === 101), { timeoutMs: 3000 });
    const cliTools = await waitUntil(() => childOut.find((m) => m.id === 102), { timeoutMs: 3000 });
    assert.deepEqual(cliInit.result.capabilities.experimental, { 'claude/channel': {} });
    assert.equal(JSON.stringify(cliInit.result).includes('claude/channel/permission'), false);
    assert.deepEqual(
      cliTools.result.tools.map((tool) => tool.name),
      ['discover_agents', 'send_message', 'reply', 'ack_status', 'get_task', 'channel_status']
    );
    childRl.close();
    child.stdin.end();
    await new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      const killTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }, 1000);
      killTimer.unref?.();
      child.once('exit', () => {
        clearTimeout(killTimer);
        resolve();
      });
      try { child.kill('SIGTERM'); } catch { resolve(); }
    });
  });

  await t.test('2. Offline message recovery via cursor + ListTasks without re-pushing replied items after restart', async (st) => {
    const dir = makeTempDir(st);
    const stateB = path.join(dir, 'b-offline.json');
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'sender-off' });
    const regB = await registerAgent(baseUrl, { id: 'receiver-off' });

    // Send while receiver-off is completely offline
    const hA = createStdioHarness({ brokerUrl: baseUrl, agentId: 'sender-off', bearerToken: regA.bearerToken });
    st.after(() => hA.close());
    await hA.adapter.start();
    const sent = await hA.callTool('send_message', { to: 'receiver-off', message: 'Offline queued payload' });
    const taskId = sent.structuredContent.task.id;

    // Start Session B -> reconciles via ListTasks and pushes once
    const hB1 = createStdioHarness({ brokerUrl: baseUrl, agentId: 'receiver-off', bearerToken: regB.bearerToken, stateFile: stateB });
    await hB1.adapter.start();
    await waitUntil(() => hB1.channelNotifications().length === 1, { timeoutMs: 3000 });
    assert.equal(hB1.channelNotifications()[0].params.meta.task_id, taskId);
    assert.equal(hB1.channelNotifications()[0].params.content, 'Offline queued payload');

    // Reply and shut down Session B
    await hB1.callTool('reply', { task_id: taskId, message: 'Recovered and replied!' });
    await hB1.close();

    // Restart Session B with same state file -> must NOT re-push replied item
    const hB2 = createStdioHarness({ brokerUrl: baseUrl, agentId: 'receiver-off', bearerToken: regB.bearerToken, stateFile: stateB });
    st.after(() => hB2.close());
    await hB2.adapter.start();
    await waitUntil(() => hB2.adapter.connected, { timeoutMs: 3000 });
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(hB2.channelNotifications().length, 0, 'restarted adapter must not re-push already-replied item');
  });

  await t.test('3. Duplicate suppression, bounded retries -> unacknowledged, ack_status halting retries, and idempotent reply', async (st) => {
    const dir = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'retry-sender' });
    const regB = await registerAgent(baseUrl, { id: 'retry-receiver' });

    const hA = createStdioHarness({ brokerUrl: baseUrl, agentId: 'retry-sender', bearerToken: regA.bearerToken });
    const hB = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'retry-receiver',
      bearerToken: regB.bearerToken,
      stateFile: path.join(dir, 'retry-b.json'),
      retryIntervalMs: 60,
      maxRetries: 2
    });
    st.after(async () => {
      await hA.close();
      await hB.close();
    });
    await hA.adapter.start();
    await hB.adapter.start();
    await waitUntil(() => hB.adapter.connected, { timeoutMs: 3000 });

    // 3a. Unacked message retries up to maxRetries (2 total pushes) then marks broker ackState: 'unacknowledged'
    const s1 = await hA.callTool('send_message', { to: 'retry-receiver', message: 'May be silently dropped' });
    const dropTaskId = s1.structuredContent.task.id;
    const dropMsgId = s1.structuredContent.messageId;

    await waitUntil(() => hub.store.getTask(dropTaskId)?.ackState === 'unacknowledged', { timeoutMs: 3000 });
    assert.equal(hB.channelNotifications().filter((n) => n.params.meta.task_id === dropTaskId).length, 2);
    assert.equal(hB.adapter.state.findByTaskId(dropTaskId).droppedSuspected, true);

    // Duplicate ingest must be suppressed
    const dupRes = await hB.adapter.ingestInbound({
      messageId: dropMsgId,
      taskId: dropTaskId,
      fromAgent: 'retry-sender',
      text: 'May be silently dropped'
    });
    assert.equal(dupRes.accepted, false);
    assert.equal(dupRes.reason, 'duplicate');

    // 3b. ack_status halts retries immediately & idempotent reply returns cleanly without duplicate room turn
    const s2 = await hA.callTool('send_message', { to: 'retry-receiver', message: 'Will ack quickly' });
    const ackTaskId = s2.structuredContent.task.id;
    const ackRoomId = s2.structuredContent.task.contextId;
    await waitUntil(() => hB.channelNotifications().some((n) => n.params.meta.task_id === ackTaskId), { timeoutMs: 3000 });
    await hB.callTool('ack_status', { task_id: ackTaskId, state: 'received' });
    await new Promise((r) => setTimeout(r, 220));
    assert.equal(hB.channelNotifications().filter((n) => n.params.meta.task_id === ackTaskId).length, 1, 'ack_status must halt retries');

    const rep1 = await hB.callTool('reply', { task_id: ackTaskId, message: 'First reply', request_id: 'idem_rep_1' });
    assert.equal(rep1.isError, false);
    const turnCountBefore = hub.store.contexts.get(ackRoomId).events.filter((e) => e.type === 'room.turn').length;
    const rep2 = await hB.callTool('reply', { task_id: ackTaskId, message: 'First reply', request_id: 'idem_rep_1' });
    assert.equal(rep2.isError, false);
    const turnCountAfter = hub.store.contexts.get(ackRoomId).events.filter((e) => e.type === 'room.turn').length;
    assert.equal(turnCountAfter, turnCountBefore, 'repeated reply with same request_id must not double-append room.turn');
  });

  await t.test('4. Out-of-order correlation for two concurrent pending tasks and sanitizeChannelMeta', async (st) => {
    const clean = sanitizeChannelMeta({
      'task-id': 't1',
      valid_key: 42,
      'bad key!': 'drop',
      nested_null: null,
      expect_reply: true
    });
    assert.deepEqual(clean, { task_id: 't1', valid_key: '42', expect_reply: 'true' });

    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'corr-a' });
    const regB = await registerAgent(baseUrl, { id: 'corr-b' });
    const hA = createStdioHarness({ brokerUrl: baseUrl, agentId: 'corr-a', bearerToken: regA.bearerToken });
    const hB = createStdioHarness({ brokerUrl: baseUrl, agentId: 'corr-b', bearerToken: regB.bearerToken });
    st.after(async () => {
      await hA.close();
      await hB.close();
    });
    await hA.adapter.start();
    await hB.adapter.start();
    await waitUntil(() => hB.adapter.connected, { timeoutMs: 3000 });

    const t1 = await hA.callTool('send_message', { to: 'corr-b', message: 'First concurrent query on SQL indexing.' });
    const t2 = await hA.callTool('send_message', { to: 'corr-b', message: 'Second unrelated query on TLS certificate rotation.' });
    const id1 = t1.structuredContent.task.id;
    const msg1 = t1.structuredContent.messageId;
    const id2 = t2.structuredContent.task.id;
    assert.notEqual(id1, id2);

    await waitUntil(() => hB.channelNotifications().length >= 2, { timeoutMs: 3000 });

    // Answer task 2 first by task_id, then task 1 by message_id
    await hB.callTool('reply', { task_id: id2, message: 'TLS answer' });
    assert.equal(hub.store.getTask(id2).status.state, TASK_STATE.COMPLETED);
    assert.equal(hub.store.getTask(id1).status.state, TASK_STATE.SUBMITTED);

    await hB.callTool('reply', { message_id: msg1, message: 'SQL answer' });
    assert.equal(hub.store.getTask(id1).status.state, TASK_STATE.COMPLETED);
    assert.match(hub.store.getTask(id2).artifacts[0].parts[0].text, /TLS answer/);
    assert.match(hub.store.getTask(id1).artifacts[0].parts[0].text, /SQL answer/);
  });

  await t.test('5. Auth 401, cross-owner 403, wrong-agent ack/reply 403, and sender allowlist gating (with live file reload)', async (st) => {
    const dir = makeTempDir(st);
    const allowFile = path.join(dir, 'allow.json');
    fs.writeFileSync(allowFile, JSON.stringify(['trusted-sender']), 'utf8');

    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true, enforceOwnerIsolation: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const regTrusted = await registerAgent(baseUrl, { id: 'trusted-sender', ownerUid: 'owner-1' });
    const regUntrusted = await registerAgent(baseUrl, { id: 'untrusted-sender', ownerUid: 'owner-1' });
    const regReceiver = await registerAgent(baseUrl, { id: 'guarded-receiver', ownerUid: 'owner-1' });
    const regOtherOwner = await registerAgent(baseUrl, { id: 'outsider', ownerUid: 'owner-2' });

    const hR = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'guarded-receiver',
      bearerToken: regReceiver.bearerToken,
      allowlistFile: allowFile
    });
    st.after(() => hR.close());
    await hR.adapter.start();
    await waitUntil(() => hR.adapter.connected, { timeoutMs: 3000 });

    // Create task from trusted-sender -> allowed
    const sendRes = await fetch(`${baseUrl}/a2a/agents/guarded-receiver`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${regTrusted.bearerToken}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'SendMessage',
        params: {
          configuration: { returnImmediately: true },
          message: { role: 'ROLE_USER', parts: [{ text: 'Hello trusted' }] }
        }
      })
    });
    assert.equal(sendRes.status, 200);
    const taskId = (await sendRes.json()).result.task.id;
    await waitUntil(() => hR.channelNotifications().length === 1, { timeoutMs: 3000 });

    // Unauthenticated ack/reply -> 401
    const unauthAck = await fetch(`${baseUrl}/a2a/agents/guarded-receiver/tasks/${taskId}/ack`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ state: 'received' })
    });
    assert.equal(unauthAck.status, 401);

    // Wrong agent (sender trying to ack/reply receiver's task) -> 403
    const wrongAck = await fetch(`${baseUrl}/a2a/agents/guarded-receiver/tasks/${taskId}/ack`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${regTrusted.bearerToken}` },
      body: JSON.stringify({ state: 'received' })
    });
    assert.equal(wrongAck.status, 403);
    const wrongReply = await fetch(`${baseUrl}/a2a/agents/guarded-receiver/tasks/${taskId}/reply`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${regTrusted.bearerToken}` },
      body: JSON.stringify({ message: 'Spoofed reply' })
    });
    assert.equal(wrongReply.status, 403);

    // Cross-owner discovery/card -> 403
    const crossCard = await fetch(`${baseUrl}/a2a/agents/guarded-receiver/.well-known/agent-card.json`, {
      headers: { authorization: `Bearer ${regOtherOwner.bearerToken}` }
    });
    assert.equal(crossCard.status, 403);
    const crossDir = await (await fetch(`${baseUrl}/a2a/agents`, {
      headers: { authorization: `Bearer ${regOtherOwner.bearerToken}` }
    })).json();
    assert.ok(!crossDir.agents.some((a) => a.id === 'guarded-receiver'));

    // Untrusted sender on same owner -> blocked by adapter allowlist (NOT pushed!)
    await fetch(`${baseUrl}/a2a/agents/guarded-receiver`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${regUntrusted.bearerToken}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'SendMessage',
        params: {
          configuration: { returnImmediately: true },
          message: { role: 'ROLE_USER', parts: [{ text: 'Blocked message' }] }
        }
      })
    });
    await waitUntil(() => hR.adapter.state.blockedCount >= 1, { timeoutMs: 3000 });
    assert.equal(hR.channelNotifications().length, 1, 'blocked sender must never push notifications/claude/channel');
    assert.equal(hR.channelNotifications().filter((n) => n.params.meta.from_agent === 'untrusted-sender').length, 0);
    const chStatus = await hR.callTool('channel_status', {});
    assert.equal(chStatus.structuredContent.blockedCount, 1);
  });

  await t.test('6. OpenBoardroom backward compatibility: ob_tok_/as_tok_, legacy JWT audience, legacy UI URI, and openboardroom CLI exports', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    // Legacy ob_tok_ and as_tok_ tokens authenticate cleanly
    for (const [id, rawTok] of [
      ['legacy-ob', 'ob_tok_1234567890abcdefghijklmnop'],
      ['legacy-as', 'as_tok_1234567890abcdefghijklmnop']
    ]) {
      hub.store.agents.set(id, {
        id,
        ownerUid: 'local-operator',
        provider: 'anthropic',
        binding: 'mcp',
        status: 'online',
        tokenHash: hashBearerToken(rawTok),
        tokenPrefix: rawTok.slice(0, 14),
        revoked: false,
        policy: {},
        card: { name: id, description: 'legacy', skills: [] }
      });
      const res = await fetch(`${baseUrl}/a2a/agents`, { headers: { authorization: `Bearer ${rawTok}` } });
      assert.equal(res.status, 200, `${id} token must remain accepted`);
    }

    // Legacy JWT minted with aud:'openboardroom' authenticates cleanly
    const legacyJwt = hub.trust.mintToken({ sub: 'legacy-ob', aud: 'openboardroom' });
    const jwtCheck = hub.trust.verifyToken(legacyJwt);
    assert.equal(jwtCheck.valid, true);
    const jwtRes = await fetch(`${baseUrl}/a2a/agents`, { headers: { authorization: `Bearer ${legacyJwt}` } });
    assert.equal(jwtRes.status, 200);

    // Legacy MCP App URI ui://openboardroom/room-card.html still resolves
    const mcpRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'mcp-protocol-version': '2026-07-28',
        authorization: `Bearer ${legacyJwt}`
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'resources/read',
        params: { uri: 'ui://openboardroom/room-card.html' }
      })
    });
    assert.equal(mcpRes.status, 200);
    const mcpJson = await mcpRes.json();
    assert.equal(mcpJson.result.contents[0].mimeType, 'text/html;profile=mcp-app');

    // Legacy bin/openboardroom.mjs preserves all exports
    assert.equal(typeof legacyCli.parseCliArgs, 'function');
    assert.equal(typeof legacyCli.formatHelpText, 'function');
    assert.equal(typeof legacyCli.runDemoMode, 'function');
    assert.equal(typeof legacyCli.runAgentMode, 'function');
    assert.equal(typeof legacyCli.runChannelMode, 'function');
    assert.match(legacyCli.formatHelpText(), /Open Channels v4\.0\.0/);
  });
});
