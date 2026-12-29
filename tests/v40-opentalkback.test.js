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
import { ClaudeChannelAdapter, negotiateChannelProtocolVersion, sanitizeChannelMeta } from '../src/channel-adapter.js';
import { StandardA2AAgentServer } from '../src/a2a-agent.js';
import { hashBearerToken } from '../src/security.js';
import { TASK_STATE } from '../src/store.js';
import { startMacE2EHarness } from '../scripts/mac-e2e-harness.mjs';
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opentalkback-test-'));
  const cleanups = [];
  t.after(async () => {
    for (let i = cleanups.length - 1; i >= 0; i -= 1) {
      try {
        await cleanups[i]();
      } catch {
        /* continue cleanup so temp dir is always removed */
      }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { dir, defer: (fn) => cleanups.push(fn) };
}

const EXPECTED_ADAPTER_TOOLS = [
  'discover_agents',
  'inbox',
  'send_message',
  'reply',
  'ack_status',
  'read_room',
  'finish',
  'get_task',
  'channel_status'
];

test('OpenTalkback v4.1.0 — Unified A2A v1.0 + MCP 2026-07-28 + Claude Code Channel Adapter', async (t) => {
  await t.test('1. Two independent sessions: stdio 2025-11-25 cap, discovery/send/ack/reply, two-way task_completed push, and real CLI child handshake', async (st) => {
    const { dir, defer } = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'session-a', provider: 'anthropic' });
    const regB = await registerAgent(baseUrl, { id: 'session-b', provider: 'anthropic' });
    assert.ok(regA.bearerToken.startsWith('ot_tok_'), 'new tokens must use ot_tok_ prefix');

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
    defer(async () => {
      await hA.close();
      await hB.close();
    });
    await hA.adapter.start();
    await hB.adapter.start();

    // Critical Claude Code Channels rule: stdio initialize MUST cap protocolVersion at 2025-11-25 (never 2026-07-28)
    assert.equal(negotiateChannelProtocolVersion('2026-07-28'), '2025-11-25');
    assert.equal(negotiateChannelProtocolVersion('2025-06-18'), '2025-06-18');
    const initA = await hA.rpc('initialize', { protocolVersion: '2026-07-28' });
    assert.equal(initA.result.protocolVersion, '2025-11-25', 'adapter must cap 2026-07-28 down to 2025-11-25');
    assert.deepEqual(initA.result.capabilities.experimental, { 'claude/channel': {} });
    assert.equal(JSON.stringify(initA.result).includes('claude/channel/permission'), false);
    assert.equal(initA.result.serverInfo.name, 'opentalkback');

    const initB = await hB.rpc('initialize', { protocolVersion: '2025-06-18' });
    assert.equal(initB.result.protocolVersion, '2025-06-18', 'adapter must echo supported older stdio versions');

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
    assert.equal(cardB.version, '4.1.0');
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
    assert.equal(notif.params.meta.event_type, 'agent_message_received');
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

    // Two-way push wake-up: Session A receives reply automatically via notifications/claude/channel
    await waitUntil(
      () => hA.channelNotifications().some((n) => n.params.meta.event_type === 'task_completed'),
      { timeoutMs: 3000 }
    );
    const replyPush = hA.channelNotifications().find((n) => n.params.meta.event_type === 'task_completed');
    assert.ok(replyPush, 'Session A must receive task_completed channel push when Session B replies');
    assert.equal(replyPush.params.meta.reply_to_task_id, taskId);
    assert.equal(replyPush.params.meta.from_agent, 'session-b');
    assert.equal(replyPush.params.content, 'Auth diff looks clean.');

    // Session A also sees completed reply via get_task
    const taskView = await hA.callTool('get_task', { task_id: taskId });
    assert.equal(taskView.structuredContent.task.status.state, TASK_STATE.COMPLETED);
    assert.equal(taskView.structuredContent.task.metadata.ackState, 'completed');

    // Real child-process CLI handshake: `node bin/opentalkback.mjs channel`
    const child = spawn(
      process.execPath,
      [path.join(REPO_ROOT, 'bin/opentalkback.mjs'), 'channel', '--broker', baseUrl, '--agent', 'cli-probe', '--token', regA.bearerToken],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );
    defer(() => {
      try { child.kill('SIGTERM'); } catch { /* ignore */ }
    });
    const childOut = [];
    const childRl = readline.createInterface({ input: child.stdout });
    childRl.on('line', (line) => {
      try { childOut.push(JSON.parse(line)); } catch { /* ignore */ }
    });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 101, method: 'initialize', params: { protocolVersion: '2026-07-28' } })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 102, method: 'tools/list', params: {} })}\n`);
    const cliInit = await waitUntil(() => childOut.find((m) => m.id === 101), { timeoutMs: 3000 });
    const cliTools = await waitUntil(() => childOut.find((m) => m.id === 102), { timeoutMs: 3000 });
    assert.equal(cliInit.result.protocolVersion, '2025-11-25');
    assert.deepEqual(cliInit.result.capabilities.experimental, { 'claude/channel': {} });
    assert.equal(JSON.stringify(cliInit.result).includes('claude/channel/permission'), false);
    assert.deepEqual(
      cliTools.result.tools.map((tool) => tool.name),
      EXPECTED_ADAPTER_TOOLS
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
    const { dir, defer } = makeTempDir(st);
    const stateB = path.join(dir, 'b-offline.json');
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'sender-off' });
    const regB = await registerAgent(baseUrl, { id: 'receiver-off' });

    // Send while receiver-off is completely offline
    const hA = createStdioHarness({ brokerUrl: baseUrl, agentId: 'sender-off', bearerToken: regA.bearerToken });
    defer(() => hA.close());
    await hA.adapter.start();
    const sent = await hA.callTool('send_message', { to: 'receiver-off', message: 'Offline queued payload' });
    const taskId = sent.structuredContent.task.id;

    // Start Session B -> reconciles via ListTasks and pushes once
    const hB1 = createStdioHarness({ brokerUrl: baseUrl, agentId: 'receiver-off', bearerToken: regB.bearerToken, stateFile: stateB });
    defer(() => hB1.close());
    await hB1.adapter.start();
    await waitUntil(() => hB1.channelNotifications().length === 1, { timeoutMs: 3000 });
    assert.equal(hB1.channelNotifications()[0].params.meta.task_id, taskId);
    assert.equal(hB1.channelNotifications()[0].params.content, 'Offline queued payload');

    // Reply and shut down Session B
    await hB1.callTool('reply', { task_id: taskId, message: 'Recovered and replied!' });
    await hB1.close();

    // Restart Session B with same state file -> must NOT re-push replied item
    const hB2 = createStdioHarness({ brokerUrl: baseUrl, agentId: 'receiver-off', bearerToken: regB.bearerToken, stateFile: stateB });
    defer(() => hB2.close());
    await hB2.adapter.start();
    await waitUntil(() => hB2.adapter.connected, { timeoutMs: 3000 });
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(hB2.channelNotifications().length, 0, 'restarted adapter must not re-push already-replied item');
  });

  await t.test('3. Duplicate suppression, bounded retries -> unacknowledged, ack_status halting retries, and idempotent reply', async (st) => {
    const { dir, defer } = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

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
    defer(async () => {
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
    const { dir, defer } = makeTempDir(st);
    const allowFile = path.join(dir, 'allow.json');
    fs.writeFileSync(allowFile, JSON.stringify(['trusted-sender']), 'utf8');

    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true, enforceOwnerIsolation: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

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
    defer(() => hR.close());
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

    // Live grant via atomic renameSync (no adapter restart)
    const allowGrantTmp = path.join(dir, 'allow.grant.tmp');
    fs.writeFileSync(allowGrantTmp, JSON.stringify(['trusted-sender', 'untrusted-sender']), 'utf8');
    fs.renameSync(allowGrantTmp, allowFile);

    const grantedSend = await fetch(`${baseUrl}/a2a/agents/guarded-receiver`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${regUntrusted.bearerToken}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'SendMessage',
        params: {
          configuration: { returnImmediately: true },
          message: { role: 'ROLE_USER', parts: [{ text: 'Granted after live reload' }] }
        }
      })
    });
    assert.equal(grantedSend.status, 200);
    await waitUntil(() => hR.channelNotifications().length === 2, { timeoutMs: 3000 });
    assert.equal(hR.channelNotifications().filter((n) => n.params.meta.from_agent === 'untrusted-sender').length, 1);

    // Live revoke via atomic renameSync (no adapter restart)
    const allowRevokeTmp = path.join(dir, 'allow.revoke.tmp');
    fs.writeFileSync(allowRevokeTmp, JSON.stringify(['trusted-sender']), 'utf8');
    fs.renameSync(allowRevokeTmp, allowFile);

    const revokedSend = await fetch(`${baseUrl}/a2a/agents/guarded-receiver`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${regUntrusted.bearerToken}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'SendMessage',
        params: {
          configuration: { returnImmediately: true },
          message: { role: 'ROLE_USER', parts: [{ text: 'Blocked again after live revoke' }] }
        }
      })
    });
    assert.equal(revokedSend.status, 200);
    await waitUntil(() => hR.adapter.state.blockedCount >= 2, { timeoutMs: 3000 });
    assert.equal(hR.channelNotifications().length, 2, 're-revoked sender must not push notifications/claude/channel');
    assert.equal(hR.channelNotifications().filter((n) => n.params.meta.from_agent === 'untrusted-sender').length, 1);

    const chStatus = await hR.callTool('channel_status', {});
    assert.equal(chStatus.structuredContent.blockedCount, 2);
  });

  await t.test('6. Backward compatibility: oc_tok_/ob_tok_/as_tok_, legacy JWT audience, legacy UI URI, and openboardroom CLI exports', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    // Legacy oc_tok_, ob_tok_, and as_tok_ tokens authenticate cleanly
    for (const [id, rawTok] of [
      ['legacy-oc', 'oc_tok_1234567890abcdefghijklmnop'],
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
        tokenVersion: 0,
        revoked: false,
        policy: {},
        card: { name: id, description: 'legacy', skills: [] }
      });
      const res = await fetch(`${baseUrl}/a2a/agents`, { headers: { authorization: `Bearer ${rawTok}` } });
      assert.equal(res.status, 200, `${id} token must remain accepted`);
    }

    // Legacy JWT minted with aud:'openboardroom' and aud:'open-channels' authenticate cleanly
    for (const legacyAud of ['openboardroom', 'open-channels']) {
      const legacyJwt = hub.trust.mintToken({ sub: 'legacy-ob', aud: legacyAud, tokenVersion: 0 });
      const jwtCheck = hub.trust.verifyToken(legacyJwt);
      assert.equal(jwtCheck.valid, true, `JWT aud '${legacyAud}' must remain accepted`);
      const jwtRes = await fetch(`${baseUrl}/a2a/agents`, { headers: { authorization: `Bearer ${legacyJwt}` } });
      assert.equal(jwtRes.status, 200);
    }

    // JWT missing tv claim must be rejected with 401 (SEC-13 / NEW-02)
    const missingTvJwt = hub.trust.mintToken({ sub: 'legacy-ob', aud: 'openboardroom' });
    const missingTvRes = await fetch(`${baseUrl}/a2a/agents`, { headers: { authorization: `Bearer ${missingTvJwt}` } });
    assert.equal(missingTvRes.status, 401, 'JWT missing tv claim must be rejected');

    const legacyJwt = hub.trust.mintToken({ sub: 'legacy-ob', aud: 'openboardroom', tokenVersion: 0 });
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
    assert.match(legacyCli.formatHelpText(), /OpenTalkback v4\.1\.0/);
  });

  await t.test('7. Unified Boardroom tools on Channel adapter (inbox, read_room, send_message brief/board_ops, finish) + human steer bypass', async (st) => {
    const { dir, defer } = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true, authEnabled: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'room-a', provider: 'anthropic' });
    const regB = await registerAgent(baseUrl, { id: 'room-b', provider: 'anthropic' });

    const hA = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'room-a',
      bearerToken: regA.bearerToken,
      stateFile: path.join(dir, 'room-a.json'),
      allowedSenders: ['room-b'],
      strictAllowlist: true
    });
    const hB = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'room-b',
      bearerToken: regB.bearerToken,
      stateFile: path.join(dir, 'room-b.json'),
      allowedSenders: ['room-a'],
      strictAllowlist: true
    });
    defer(async () => {
      await hA.close();
      await hB.close();
    });
    await hA.adapter.start();
    await hB.adapter.start();
    await waitUntil(() => hA.adapter.connected && hB.adapter.connected, { timeoutMs: 3000 });

    // Session A sends structured Room brief + proposed Decision D1 via unified send_message
    const opened = await hA.callTool('send_message', {
      to: 'room-b',
      message: 'Let us unify the tool surface under OpenTalkback.',
      brief: { goal: 'Ship OpenTalkback', done_when: 'Decision D1 agreed' },
      board_ops: [{ op: 'propose', text: 'Unify tools under OpenTalkback' }]
    });
    assert.equal(opened.isError, false);
    const roomId = opened.structuredContent.room;
    const taskId = opened.structuredContent.taskId;
    assert.ok(roomId && taskId);

    // Session B wakes via <channel>, calls inbox + read_room, replies with board_ops accept D1
    await waitUntil(() => hB.channelNotifications().some((n) => n.params.meta.task_id === taskId), { timeoutMs: 3000 });
    const inboxB = await hB.callTool('inbox', {});
    assert.equal(inboxB.isError, false);
    const inboxRooms = [
      ...(inboxB.structuredContent.needsYourAttention || []),
      ...(inboxB.structuredContent.waitingOnOthers || []),
      ...(inboxB.structuredContent.rooms || [])
    ];
    assert.ok(inboxRooms.some((r) => (r.room || r.id) === roomId && r.unreadCount >= 1));

    const readB = await hB.callTool('read_room', { room: roomId });
    assert.equal(readB.isError, false);
    assert.equal(readB.structuredContent.brief.goal, 'Ship OpenTalkback');
    assert.equal(readB.structuredContent.board.decisions[0].id, 'D1');

    const replyB = await hB.callTool('send_message', {
      room: roomId,
      reply_to_task_id: taskId,
      message: 'Agreed!',
      board_ops: [{ op: 'accept', id: 'D1' }]
    });
    assert.equal(replyB.isError, false);

    // Local retries halted on Session B; Board D1 is agreed; Session A wakes via task_completed push
    const statusB = await hB.callTool('channel_status', {});
    assert.equal(statusB.structuredContent.repliedCount, 1);
    assert.equal(statusB.structuredContent.pendingCount, 0);
    assert.equal(hub.store.contexts.get(roomId).board.decisions[0].status, 'agreed');

    await waitUntil(
      () => hA.channelNotifications().some((n) => n.params.meta.event_type === 'task_completed' && n.params.meta.reply_to_task_id === taskId),
      { timeoutMs: 3000 }
    );

    // Human operator steer bypasses strict peer allowlist on Session A
    const steerRes = await fetch(`${baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'Please finalize and close the room.' })
    });
    assert.equal(steerRes.status, 200);
    await waitUntil(
      () => hA.channelNotifications().some((n) => n.params.meta.event_type === 'human_steer'),
      { timeoutMs: 3000 }
    );
    const steerNotif = hA.channelNotifications().find((n) => n.params.meta.event_type === 'human_steer');
    assert.equal(steerNotif.params.meta.human_authored, 'true');
    assert.match(steerNotif.params.content, /finalize and close/i);

    // Session A proposes finish -> Session B receives artifact_proposed -> Session B accepts -> Room closed
    const propRes = await hA.callTool('finish', {
      room: roomId,
      outcome: 'propose',
      artifact: { answer: 'Unified!', status: 'done' }
    });
    assert.equal(propRes.isError, false);
    await waitUntil(
      () => hB.channelNotifications().some((n) => n.params.meta.event_type === 'artifact_proposed'),
      { timeoutMs: 3000 }
    );
    const accRes = await hB.callTool('finish', { room: roomId, outcome: 'accept' });
    assert.equal(accRes.isError, false);
    assert.equal(hub.store.contexts.get(roomId).closed, true);
  });

  await t.test('8. Cross-protocol E2E: Claude Channel Adapter <-> Remote MCP 2026-07-28 <-> Standalone A2A v1.0 Agent', async (st) => {
    const { dir, defer } = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true, authEnabled: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

    // 1. Standalone A2A v1.0 agent server
    const a2aServer = new StandardA2AAgentServer({
      id: 'a2a-peer',
      name: 'Standalone A2A Peer',
      provider: 'google',
      authToken: 'a2a-secret-token',
      responder: async ({ text }) => `A2A reply to: ${text}`
    });
    const a2aInfo = await a2aServer.start({ port: 0, host: '127.0.0.1' });
    defer(() => a2aServer.stop());

    // Discover card through broker and register external A2A peer
    const discRes = await fetch(`${baseUrl}/api/agents/discover-card`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: a2aInfo.cardUrl })
    });
    assert.equal(discRes.status, 200);
    await registerAgent(baseUrl, {
      id: 'a2a-peer',
      provider: 'google',
      binding: 'a2a-http',
      endpointUrl: a2aInfo.endpointUrl,
      authHeader: 'Bearer a2a-secret-token'
    });

    // 2. Local Channel adapter peer + 3. Remote MCP 2026-07-28 peer
    const regChan = await registerAgent(baseUrl, { id: 'chan-peer', provider: 'anthropic' });
    const regMcp = await registerAgent(baseUrl, { id: 'mcp-peer', provider: 'openai' });

    const hChan = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'chan-peer',
      bearerToken: regChan.bearerToken,
      stateFile: path.join(dir, 'chan-peer.json')
    });
    defer(() => hChan.close());
    await hChan.adapter.start();
    await waitUntil(() => hChan.adapter.connected, { timeoutMs: 3000 });

    // Channel adapter -> Standalone A2A v1.0 agent -> automatic task_completed <channel> reply
    const toA2a = await hChan.callTool('send_message', { to: 'a2a-peer', message: 'Ping over A2A v1.0' });
    assert.equal(toA2a.isError, false);
    const a2aTaskId = toA2a.structuredContent.task.id;

    await waitUntil(
      () => hChan.channelNotifications().some((n) => n.params.meta.event_type === 'task_completed' && n.params.meta.reply_to_task_id === a2aTaskId),
      { timeoutMs: 4000 }
    );
    const a2aReplyNotif = hChan.channelNotifications().find((n) => n.params.meta.reply_to_task_id === a2aTaskId);
    assert.match(a2aReplyNotif.params.content, /A2A reply to: Ping over A2A v1\.0/);

    // Remote MCP 2026-07-28 -> Channel adapter -> reply -> MCP reads reply via tasks/get + read_room
    const mcpRpc = async (method, params) => {
      const res = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'mcp-protocol-version': '2026-07-28',
          authorization: `Bearer ${regMcp.bearerToken}`
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
      });
      assert.equal(res.status, 200);
      return await res.json();
    };
    const mcpSend = await mcpRpc('tools/call', {
      name: 'send',
      arguments: { to: 'chan-peer', message: 'Ping from remote MCP 2026-07-28' }
    });
    const mcpTaskId = mcpSend.result.structuredContent.taskId;
    const mcpRoomId = mcpSend.result.structuredContent.room;

    await waitUntil(() => hChan.channelNotifications().some((n) => n.params.meta.task_id === mcpTaskId), { timeoutMs: 3000 });
    await hChan.callTool('reply', { task_id: mcpTaskId, message: 'Pong from Claude Channel!' });

    const mcpTask = await mcpRpc('tasks/get', { taskId: mcpTaskId });
    assert.equal(mcpTask.result.status, 'completed');
    const mcpRoom = await mcpRpc('tools/call', { name: 'read_room', arguments: { room: mcpRoomId } });
    assert.ok(JSON.stringify(mcpRoom.result.structuredContent).includes('Pong from Claude Channel!'));
  });

  await t.test('9. Isolated Mac E2E harness creates private .mcp.json configs, strict allowlists, helper scripts, and cleans up', async () => {
    const logged = [];
    const harness = await startMacE2EHarness({
      port: 0,
      cleanupOnStop: true,
      logger: (msg) => logged.push(String(msg))
    });
    const workDir = harness.workDir;
    try {
      const alphaCfg = JSON.parse(fs.readFileSync(harness.agents.alpha.mcpConfigPath, 'utf8'));
      const betaCfg = JSON.parse(fs.readFileSync(harness.agents.beta.mcpConfigPath, 'utf8'));
      for (const [label, cfg, allowPath, logPath] of [
        ['alpha', alphaCfg, harness.agents.alpha.allowlistFile, harness.agents.alpha.logFile],
        ['beta', betaCfg, harness.agents.beta.allowlistFile, harness.agents.beta.logFile]
      ]) {
        const srv = cfg.mcpServers.opentalkback;
        assert.ok(srv, `${label} .mcp.json must define opentalkback server`);
        assert.ok(srv.args.some((a) => a.endsWith(path.join('bin', 'opentalkback.mjs'))));
        assert.ok(srv.args.includes('--strict-allowlist'));
        assert.ok(srv.args.includes(allowPath));
        assert.ok(srv.args.includes('--log-file'), `${label} .mcp.json must configure --log-file`);
        assert.ok(srv.args.includes(logPath), `${label} .mcp.json must point to ${logPath}`);
        assert.equal(srv.args.includes('--token'), false, `${label} .mcp.json must not pass --token in args`);
        assert.ok(srv.env?.OPENTALKBACK_TOKEN?.startsWith('ot_tok_'), `${label} token must use ot_tok_ via OPENTALKBACK_TOKEN env`);
        // Never leak raw bearer tokens in printed instructions
        assert.equal(logged.join('\n').includes(srv.env.OPENTALKBACK_TOKEN), false, 'logger must not print raw tokens');
        const allowList = JSON.parse(fs.readFileSync(allowPath, 'utf8'));
        assert.equal(allowList.includes('test-outsider'), false, `${label} allowlist must exclude test-outsider`);
      }

      for (const scriptPath of [harness.helperScripts.outsiderProbe, harness.helperScripts.steerRoom]) {
        const stat = fs.statSync(scriptPath);
        assert.ok((stat.mode & 0o111) !== 0, `${scriptPath} must be executable`);
      }
      assert.ok(fs.existsSync(workDir));
    } finally {
      await harness.stop();
    }
    assert.equal(fs.existsSync(workDir), false, 'cleanupOnStop must remove temp workspace');
  });

  await t.test('10. v4.0.1 regressions: brief schema/coercion, ackState & deliveryAttempts sync, finish settlement, closed nextAction, seenEvents, JSONL tracing, and same-room concurrent tasks', async (st) => {
    const { dir, defer } = makeTempDir(st);
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true, authEnabled: false });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    defer(() => hub.stop());

    const regA = await registerAgent(baseUrl, { id: 'v401-a', provider: 'anthropic' });
    const regB = await registerAgent(baseUrl, { id: 'v401-b', provider: 'anthropic' });
    const alphaLogFile = path.join(dir, 'adapter-alpha.log');
    const betaLogFile = path.join(dir, 'adapter-beta.log');

    const hA = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'v401-a',
      bearerToken: regA.bearerToken,
      stateFile: path.join(dir, 'v401-a.json'),
      logFile: alphaLogFile,
      allowedSenders: ['v401-b'],
      strictAllowlist: true
    });
    const hB = createStdioHarness({
      brokerUrl: baseUrl,
      agentId: 'v401-b',
      bearerToken: regB.bearerToken,
      stateFile: path.join(dir, 'v401-b.json'),
      logFile: betaLogFile,
      allowedSenders: ['v401-a'],
      strictAllowlist: true
    });
    defer(async () => {
      await hA.close();
      await hB.close();
    });
    await hA.adapter.start();
    await hB.adapter.start();
    await waitUntil(() => hA.adapter.connected && hB.adapter.connected, { timeoutMs: 3000 });

    // 1. Nested brief schema advertises done_when as string
    const listed = await hA.rpc('tools/list', {});
    const sendTool = listed.result.tools.find((tool) => tool.name === 'send_message');
    assert.equal(sendTool.inputSchema.properties.brief.properties.done_when.type, 'string');
    assert.equal(sendTool.inputSchema.properties.board_ops.type, 'array');

    // 2. Secret inside done_when array is still blocked
    const fakeSecret = ['sk', 'ant', 'api03', '1234567890abcdefghijklmnop'].join('-');
    const blockedSend = await hA.callTool('send_message', {
      to: 'v401-b',
      message: 'Should be blocked',
      brief: { goal: 'Secret array check', done_when: ['ok', fakeSecret] }
    });
    assert.equal(blockedSend.isError, true);
    assert.equal(blockedSend.structuredContent.status, 'secret_blocked');

    // 3. Array done_when is coerced to "; "-joined string and D1 proposed
    const secretBodyMarker = 'PRIVATE-BODY-SENTINEL-401';
    const opened = await hA.callTool('send_message', {
      to: 'v401-b',
      message: `Start v4.0.1 check (${secretBodyMarker})`,
      brief: { goal: 'Verify v4.0.1 fixes', done_when: ['D1 agreed', 'Room closed'] },
      board_ops: [{ op: 'propose', text: 'Ship v4.0.1' }]
    });
    assert.equal(opened.isError, false);
    const roomId = opened.structuredContent.room;
    const origTaskId = opened.structuredContent.taskId;
    assert.equal(opened.structuredContent.brief.done_when, 'D1 agreed; Room closed');

    // Wait for B to receive push -> ack_status("working") -> reply via Boardroom send_message (default expect_reply: true)
    await waitUntil(() => hB.channelNotifications().some((n) => n.params.meta.task_id === origTaskId), { timeoutMs: 3000 });
    const ackRes = await hB.callTool('ack_status', { task_id: origTaskId, state: 'working', note: 'Reviewing' });
    assert.equal(ackRes.isError, false);
    assert.equal(hub.store.tasks.get(origTaskId).ackState, 'working');

    const replyB = await hB.callTool('send_message', {
      room: roomId,
      reply_to_task_id: origTaskId,
      message: `Accepted D1 (${secretBodyMarker})`,
      board_ops: [{ op: 'accept', id: 'D1' }]
    });
    assert.equal(replyB.isError, false);
    const followUpTaskId = replyB.structuredContent.taskId;
    assert.ok(followUpTaskId && followUpTaskId !== origTaskId);

    // Original task completed AND ackState synced to 'completed'
    const origTask = hub.store.tasks.get(origTaskId);
    assert.equal(origTask.status.state, TASK_STATE.COMPLETED);
    assert.equal(origTask.ackState, 'completed');

    // Follow-up task pushed to A -> deliveryAttempts incremented on SSE push
    await waitUntil(() => hA.channelNotifications().some((n) => n.params.meta.task_id === followUpTaskId), { timeoutMs: 3000 });
    assert.ok(hub.store.tasks.get(followUpTaskId).deliveryAttempts >= 1, 'SSE push must increment deliveryAttempts');

    // 4. Two-step finish settles open follow-up task and updates closed Room summary
    const propRes = await hA.callTool('finish', {
      room: roomId,
      outcome: 'propose',
      artifact: { answer: 'All v4.0.1 fixes verified.', status: 'done' }
    });
    assert.equal(propRes.isError, false);
    await waitUntil(() => hB.channelNotifications().some((n) => n.params.meta.event_type === 'artifact_proposed'), { timeoutMs: 3000 });

    const accRes = await hB.callTool('finish', { room: roomId, outcome: 'accept' });
    assert.equal(accRes.isError, false);
    assert.equal(hub.store.tasks.get(followUpTaskId).status.state, TASK_STATE.COMPLETED);
    assert.equal(hub.store.tasks.get(followUpTaskId).ackState, 'completed');

    await waitUntil(() => hA.channelNotifications().some((n) => n.params.meta.event_type === 'conversation_ended' && n.params.meta.room_id === roomId), { timeoutMs: 3000 });

    const closedRead = await hA.callTool('read_room', { room: roomId });
    assert.equal(closedRead.isError, false);
    assert.equal(closedRead.structuredContent.nextAction, 'Room is closed; no further action required.');
    assert.equal(closedRead.structuredContent.whoseTurn, null);
    assert.equal(closedRead.structuredContent.nudge || null, null);
    assert.equal(closedRead.structuredContent.turnWarning || null, null);
    assert.equal(closedRead.structuredContent.closeHint || null, null);

    // 5. channel_status exposes seenEventsCount and pendingCount settled to 0 on both adapters
    const statusA = await hA.callTool('channel_status', {});
    const statusB = await hB.callTool('channel_status', {});
    assert.equal(statusA.structuredContent.pendingCount, 0);
    assert.equal(statusB.structuredContent.pendingCount, 0);
    assert.ok(statusA.structuredContent.seenEventsCount >= 1);
    assert.match(statusA.content[0].text, /seenEvents=[1-9]\d*/);

    // 6. Structured JSONL adapter logs capture key lifecycle events without tokens or message bodies
    const readJsonl = (filePath) => fs.readFileSync(filePath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const alphaRaw = fs.readFileSync(alphaLogFile, 'utf8');
    const alphaEvents = readJsonl(alphaLogFile);
    for (const requiredEvent of ['stream_active', 'push', 'tool_call', 'room_resolved']) {
      assert.ok(alphaEvents.some((e) => e.event === requiredEvent), `alpha log must contain ${requiredEvent}`);
    }
    assert.equal(alphaRaw.includes(regA.bearerToken), false, 'log must never leak bearer token');
    assert.equal(alphaRaw.includes(regB.bearerToken), false, 'log must never leak peer bearer token');
    assert.equal(alphaRaw.includes(fakeSecret), false, 'log must never leak secret input');
    assert.equal(alphaRaw.includes(secretBodyMarker), false, 'log must never leak message bodies');

    // 7. Same-room concurrent tasks answered in reverse order correlate strictly by task_id
    const seedRoom = await hA.callTool('send_message', {
      to: 'v401-b',
      message: 'Open shared room for concurrency test',
      brief: { goal: 'Same-room concurrency', done_when: 'Both tasks completed' },
      expect_reply: false
    });
    assert.equal(seedRoom.isError, false);
    const sameRoomId = seedRoom.structuredContent.room;

    const [send1, send2] = await Promise.all([
      hA.callTool('send_message', { to: 'v401-b', room: sameRoomId, message: 'TASK-ONE-ALPHA' }),
      hA.callTool('send_message', { to: 'v401-b', room: sameRoomId, message: 'TASK-TWO-BRAVO' })
    ]);
    assert.equal(send1.isError, false);
    assert.equal(send2.isError, false);
    const task1Id = send1.structuredContent.task.id;
    const task2Id = send2.structuredContent.task.id;
    assert.equal(send1.structuredContent.task.contextId, sameRoomId);
    assert.equal(send2.structuredContent.task.contextId, sameRoomId);
    assert.notEqual(task1Id, task2Id);

    await waitUntil(
      () => {
        const notifs = hB.channelNotifications();
        return notifs.some((n) => n.params.meta.task_id === task1Id) && notifs.some((n) => n.params.meta.task_id === task2Id);
      },
      { timeoutMs: 3000 }
    );

    // Reply in reverse order (#2 first, #1 second)
    const r2 = await hB.callTool('reply', { task_id: task2Id, message: 'REPLY-TWO-BRAVO' });
    const r1 = await hB.callTool('reply', { task_id: task1Id, message: 'REPLY-ONE-ALPHA' });
    assert.equal(r2.isError, false);
    assert.equal(r1.isError, false);

    await waitUntil(
      () => {
        const notifs = hA.channelNotifications();
        return (
          notifs.some((n) => n.params.meta.event_type === 'task_completed' && n.params.meta.reply_to_task_id === task2Id) &&
          notifs.some((n) => n.params.meta.event_type === 'task_completed' && n.params.meta.reply_to_task_id === task1Id)
        );
      },
      { timeoutMs: 3000 }
    );

    const completedNotifs = hA.channelNotifications().filter((n) => n.params.meta.event_type === 'task_completed');
    const idx2 = completedNotifs.findIndex((n) => n.params.meta.reply_to_task_id === task2Id);
    const idx1 = completedNotifs.findIndex((n) => n.params.meta.reply_to_task_id === task1Id);
    assert.ok(idx2 !== -1 && idx1 !== -1 && idx2 < idx1, 'task #2 completion must arrive before task #1');
    assert.match(completedNotifs[idx2].params.content, /REPLY-TWO-BRAVO/);
    assert.match(completedNotifs[idx1].params.content, /REPLY-ONE-ALPHA/);

    const fetched1 = await hA.callTool('get_task', { task_id: task1Id });
    const fetched2 = await hA.callTool('get_task', { task_id: task2Id });
    assert.equal(fetched1.structuredContent.task.contextId, sameRoomId);
    assert.equal(fetched2.structuredContent.task.contextId, sameRoomId);
    assert.equal(fetched1.structuredContent.task.status.state, TASK_STATE.COMPLETED);
    assert.equal(fetched2.structuredContent.task.status.state, TASK_STATE.COMPLETED);
    assert.equal(fetched1.structuredContent.task.metadata.ackState, 'completed');
    assert.equal(fetched2.structuredContent.task.metadata.ackState, 'completed');
    assert.match(JSON.stringify(fetched1.structuredContent.task), /REPLY-ONE-ALPHA/);
    assert.match(JSON.stringify(fetched2.structuredContent.task), /REPLY-TWO-BRAVO/);
  });
});
