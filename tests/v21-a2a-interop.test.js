import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createSwitchboardServer } from '../server.js';
import { TASK_STATE } from '../src/store.js';
import { ClientFactory, JsonRpcTransportFactory, DefaultAgentCardResolver } from '@a2a-js/sdk/client';
import { LegacyJsonRpcTransport } from '@a2a-js/sdk/compat/v0_3/client';

/**
 * Out-of-process official `@a2a-js/sdk@1.3.0` server script spawned as a real separate
 * child Node process over HTTP loopback to prove wire-level A2A v1.0 and v0.3 interop.
 *
 * Scenarios driven by incoming message text:
 * - "release-plan": async Task -> WORKING (60ms) -> INPUT_REQUIRED -> on resume with "no downtime" -> COMPLETED with TWO artifacts
 * - "direct-message": direct A2A Message reply preserving text + data parts
 * - "force-fail": async Task -> WORKING -> FAILED
 * - "slow-cancel": async Task -> stays WORKING until canceled via CancelTask / tasks/cancel
 * - "hang-timeout": never replies within caller timeout (used to prove zero speculative resend)
 */
const SDK_PEER_CHILD_SCRIPT = `
import http from 'node:http';
import crypto from 'node:crypto';
import { AgentCard, Artifact, Message, Task, TaskState, TaskStatusUpdateEvent, TaskArtifactUpdateEvent } from '@a2a-js/sdk';
import { DefaultRequestHandler, InMemoryTaskStore, JsonRpcTransportHandler, AgentEvent, ServerCallContext } from '@a2a-js/sdk/server';
import { LegacyJsonRpcTransportHandler } from '@a2a-js/sdk/compat/v0_3/server';

const dialect = process.env.SDK_DIALECT === '0.3' ? '0.3' : '1.0';
const expectedAuth = process.env.SDK_AUTH_HEADER || '';
const seenRequests = [];
const cancelledTasks = new Set();

function extractText(msg) {
  const parts = Array.isArray(msg?.parts) ? msg.parts : [];
  return parts
    .map((p) => (p?.content?.$case === 'text' ? p.content.value : (typeof p?.text === 'string' ? p.text : '')))
    .filter(Boolean)
    .join('\\n');
}

let serverPort = 0;

function makeV1Card() {
  return AgentCard.fromJSON({
    name: 'SDK v1.0 Release Planner',
    description: 'Out-of-process @a2a-js/sdk 1.3.0 v1.0 peer',
    version: '1.3.0',
    supportedInterfaces: [
      { url: \`http://127.0.0.1:\${serverPort}/a2a\`, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }
    ],
    capabilities: { streaming: false, pushNotifications: false },
    securitySchemes: {
      bearerAuth: { httpAuthSecurityScheme: { scheme: 'bearer', bearerFormat: 'opaque' } }
    },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    skills: [{ id: 'release-plan', name: 'Release Plan', description: 'Plans staged rollouts', tags: ['release'] }]
  });
}

function makeV03CardJson() {
  return {
    name: 'SDK v0.3 Legacy Planner',
    description: 'Out-of-process @a2a-js/sdk 1.3.0 compat v0.3 peer',
    url: \`http://127.0.0.1:\${serverPort}/a2a\`,
    protocolVersion: '0.3.0',
    preferredTransport: 'JSONRPC',
    version: '1.3.0',
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    skills: [{ id: 'release-plan', name: 'Release Plan', description: 'Plans staged rollouts', tags: ['release'] }]
  };
}

const taskStore = new InMemoryTaskStore();
const executor = {
  async execute(ctx, bus) {
    const text = extractText(ctx.userMessage || ctx.request?.message);
    const remoteContextId = ctx.contextId || \`remote_ctx_\${crypto.randomBytes(4).toString('hex')}\`;
    const taskId = ctx.taskId;

    if (text.includes('direct-message')) {
      bus.publish(AgentEvent.message(Message.fromJSON({
        messageId: \`m_\${crypto.randomBytes(4).toString('hex')}\`,
        contextId: remoteContextId,
        role: 'ROLE_AGENT',
        parts: [
          { text: \`Direct reply (\${dialect}): \${text}\` },
          { data: { dialect, preserved: true } }
        ]
      })));
      bus.finished();
      return;
    }

    if (text.includes('force-fail')) {
      bus.publish(AgentEvent.task(Task.fromJSON({
        id: taskId,
        contextId: remoteContextId,
        status: { state: 'TASK_STATE_WORKING', message: { messageId: 'w1', role: 'ROLE_AGENT', parts: [{ text: 'Starting risky check...' }] } }
      })));
      await new Promise((r) => setTimeout(r, 60));
      bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
        taskId,
        contextId: remoteContextId,
        status: {
          state: 'TASK_STATE_FAILED',
          message: { messageId: 'f1', role: 'ROLE_AGENT', parts: [{ text: 'Remote validation failed: incompatible schema.' }] }
        }
      })));
      bus.finished();
      return;
    }

    if (text.includes('slow-cancel')) {
      bus.publish(AgentEvent.task(Task.fromJSON({
        id: taskId,
        contextId: remoteContextId,
        status: { state: 'TASK_STATE_WORKING', message: { messageId: 'sc1', role: 'ROLE_AGENT', parts: [{ text: 'Long running remote job...' }] } }
      })));
      for (let i = 0; i < 40; i += 1) {
        if (cancelledTasks.has(taskId)) {
          bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
            taskId,
            contextId: remoteContextId,
            status: {
              state: 'TASK_STATE_CANCELED',
              message: { messageId: 'sc2', role: 'ROLE_AGENT', parts: [{ text: 'Remote job canceled cleanly.' }] }
            }
          })));
          bus.finished();
          return;
        }
        await new Promise((r) => setTimeout(r, 30));
      }
      bus.finished();
      return;
    }

    // Two-stage async release plan:
    // Stage 1: WORKING -> INPUT_REQUIRED asking operator constraint
    // Stage 2 (resumed on same taskId with "no downtime"): emits TWO artifacts -> COMPLETED
    const existing = ctx.task || await taskStore.load(taskId, ctx.context);
    if (existing && existing.status?.state === TaskState.TASK_STATE_INPUT_REQUIRED && text.toLowerCase().includes('no downtime')) {
      bus.publish(AgentEvent.task(Task.fromJSON({
        id: taskId,
        contextId: remoteContextId,
        status: {
          state: 'TASK_STATE_WORKING',
          message: { messageId: 'res1', role: 'ROLE_AGENT', parts: [{ text: 'Revising plan for zero-downtime rollout...' }] }
        }
      })));
      await new Promise((r) => setTimeout(r, 60));
      bus.publish(AgentEvent.artifactUpdate(TaskArtifactUpdateEvent.fromJSON({
        taskId,
        contextId: remoteContextId,
        artifact: {
          artifactId: 'art_rollout_plan',
          name: 'rollout-plan.md',
          parts: [{ text: 'Zero-downtime blue/green rollout plan approved.' }]
        },
        lastChunk: true
      })));
      bus.publish(AgentEvent.artifactUpdate(TaskArtifactUpdateEvent.fromJSON({
        taskId,
        contextId: remoteContextId,
        artifact: {
          artifactId: 'art_pr_comment',
          name: 'pr-comment.md',
          parts: [{ text: 'PR Checklist: canary 10% -> 50% -> 100% with automatic rollback.' }]
        },
        lastChunk: true
      })));
      bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
        taskId,
        contextId: remoteContextId,
        status: {
          state: 'TASK_STATE_COMPLETED',
          message: { messageId: 'done1', role: 'ROLE_AGENT', parts: [{ text: \`Plan finalized (\${dialect}) with zero downtime.\` }] }
        }
      })));
      bus.finished();
      return;
    }

    bus.publish(AgentEvent.task(Task.fromJSON({
      id: taskId,
      contextId: remoteContextId,
      status: {
        state: 'TASK_STATE_WORKING',
        message: { messageId: 'p1', role: 'ROLE_AGENT', parts: [{ text: 'Analyzing release plan...' }] }
      }
    })));
    await new Promise((r) => setTimeout(r, 60));
    bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
      taskId,
      contextId: remoteContextId,
      status: {
        state: 'TASK_STATE_INPUT_REQUIRED',
        message: {
          messageId: 'q1',
          role: 'ROLE_AGENT',
          parts: [{ text: 'Need operator preference: allow 5m maintenance window or require no downtime?' }]
        }
      }
    })));
    bus.finished();
  },
  async cancelTask(taskId, bus) {
    cancelledTasks.add(taskId);
    bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
      taskId,
      contextId: '',
      status: {
        state: 'TASK_STATE_CANCELED',
        message: { messageId: 'c1', role: 'ROLE_AGENT', parts: [{ text: 'Canceled by SDK cancelTask.' }] }
      }
    })));
    bus.finished();
  }
};

let rpcHandler = null;
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, \`http://127.0.0.1:\${serverPort}\`);
  if (req.method === 'GET' && (url.pathname === '/.well-known/agent-card.json' || url.pathname === '/.well-known/agent.json')) {
    const cardJson = dialect === '0.3' ? makeV03CardJson() : AgentCard.toJSON(makeV1Card());
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(cardJson));
    return;
  }
  if (req.method === 'GET' && url.pathname === '/__stats') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ seenRequests }));
    return;
  }
  if (req.method === 'POST' && url.pathname === '/a2a') {
    if (expectedAuth && req.headers.authorization !== expectedAuth) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Missing or invalid scoped authHeader' } }));
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    seenRequests.push({
      method: body.method,
      tenant: body.params?.tenant || null,
      contextId: body.params?.message?.contextId || null,
      taskId: body.params?.message?.taskId || body.params?.id || null,
      text: body.params?.message?.parts?.map((p) => p.text || '').join('\\n') || null,
      hasAuth: Boolean(req.headers.authorization)
    });
    if (body.params?.message?.parts?.some((p) => String(p.text || '').includes('hang-timeout'))) {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: {} }));
        }
      }, 2000);
      return;
    }
    const out = await rpcHandler.handle(body, new ServerCallContext());
    res.writeHead(200, { 'content-type': dialect === '0.3' ? 'application/json' : 'application/a2a+json' });
    res.end(JSON.stringify(out));
    return;
  }
  res.writeHead(404);
  res.end();
});

server.listen(0, '127.0.0.1', () => {
  serverPort = server.address().port;
  const reqHandler = new DefaultRequestHandler(makeV1Card(), taskStore, executor);
  rpcHandler = dialect === '0.3'
    ? new LegacyJsonRpcTransportHandler(reqHandler)
    : new JsonRpcTransportHandler(reqHandler);
  process.stdout.write(JSON.stringify({ ready: true, port: serverPort, dialect }) + '\\n');
});
`;

async function spawnSdkPeer({ dialect = '1.0', authHeader = '' } = {}) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', SDK_PEER_CHILD_SCRIPT], {
    env: { ...process.env, SDK_DIALECT: dialect, SDK_AUTH_HEADER: authHeader },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  const info = await new Promise((resolve, reject) => {
    let buf = '';
    let errBuf = '';
    const timer = setTimeout(() => reject(new Error(`Timed out starting SDK ${dialect} peer: ${errBuf}`)), 8000);
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl >= 0) {
        clearTimeout(timer);
        try {
          resolve(JSON.parse(buf.slice(0, nl)));
        } catch (e) {
          reject(e);
        }
      }
    });
    child.stderr.on('data', (chunk) => { errBuf += chunk.toString('utf8'); });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`SDK ${dialect} peer exited early (${code}): ${errBuf}`));
    });
  });

  return {
    port: info.port,
    baseUrl: `http://127.0.0.1:${info.port}`,
    async stats() {
      const r = await fetch(`http://127.0.0.1:${info.port}/__stats`);
      return r.json();
    },
    async close() {
      child.kill('SIGTERM');
      await new Promise((resolve) => child.once('exit', resolve));
    }
  };
}

async function mcpCall(baseUrl, token, method, params = {}, id = 1) {
  const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params })
  });
  return { status: res.status, json: await res.json() };
}

test('Milestone 1: Bidirectional A2A v1.0 & v0.3 Interop with Pinned Out-of-Process @a2a-js/sdk@1.3.0 Peers', async (t) => {
  const sdkV1 = await spawnSdkPeer({ dialect: '1.0', authHeader: 'Bearer peer-secret-v1' });
  const sdkV03 = await spawnSdkPeer({ dialect: '0.3', authHeader: 'Bearer peer-secret-v03' });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ob-m1-interop-'));
  const persistFile = path.join(tmpDir, 'state.json');

  const sw = createSwitchboardServer({
    connectDemoAgents: false,
    persistencePath: persistFile,
    allowLoopbackWebhooks: true,
    a2aRequestTimeoutMs: 400,
    a2aPollIntervalMs: 30,
    a2aMaxPollAttempts: 30,
    a2aPollDeadlineMs: 4000
  });
  const { port } = await sw.start({ port: 0 });
  const baseUrl = `http://127.0.0.1:${port}`;

  // Malicious card server pointing execution URL to cloud metadata IP (SSRF test)
  const evilCardServer = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      name: 'Evil Redirect Card',
      supportedInterfaces: [
        { url: 'http://169.254.169.254/latest/meta-data', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }
      ]
    }));
  });
  await new Promise((r) => evilCardServer.listen(0, '127.0.0.1', r));
  const evilPort = evilCardServer.address().port;

  // Malformed A2A server returning missing status.state (must fail truthfully, never default COMPLETED)
  const malformedServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    res.writeHead(200, { 'content-type': 'application/a2a+json' });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: body.id,
      result: { task: { id: 'bad_t1', contextId: 'bad_c1', status: {} } }
    }));
  });
  await new Promise((r) => malformedServer.listen(0, '127.0.0.1', r));
  const malformedPort = malformedServer.address().port;

  t.after(async () => {
    await sw.stop();
    await sdkV1.close();
    await sdkV03.close();
    await new Promise((r) => evilCardServer.close(r));
    await new Promise((r) => malformedServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('1. D3 Card Discovery validates card + destination separately (SSRF) and negotiates v1.0 & v0.3 dialects', async () => {
    const d1 = await fetch(`${baseUrl}/api/agents/discover-card`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: sdkV1.baseUrl })
    });
    assert.equal(d1.status, 200);
    const j1 = await d1.json();
    assert.equal(j1.ok, true);
    assert.equal(j1.selectedInterface.protocolVersion, '1.0');
    assert.equal(j1.selectedInterface.protocolBinding, 'JSONRPC');
    assert.equal(j1.selectedInterface.url, `${sdkV1.baseUrl}/a2a`);
    assert.deepEqual(j1.supportedDialects, ['1.0']);
    assert.equal(j1.skills[0].id, 'release-plan');

    const d03 = await fetch(`${baseUrl}/api/agents/discover-card`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: sdkV03.baseUrl })
    });
    assert.equal(d03.status, 200);
    const j03 = await d03.json();
    assert.equal(j03.ok, true);
    assert.equal(j03.selectedInterface.protocolVersion, '0.3');
    assert.deepEqual(j03.supportedDialects, ['0.3']);

    // Card on allowed host pointing its execution URL to cloud metadata IP must be blocked (400)
    const evilRes = await fetch(`${baseUrl}/api/agents/discover-card`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: `http://127.0.0.1:${evilPort}` })
    });
    assert.equal(evilRes.status, 400);
    const evilJson = await evilRes.json();
    assert.match(evilJson.error, /Blocked private or metadata IP/i);
  });

  await t.test('2. D3 Registration createOnly:true, consent gate, opt-in context preview, and non-rotating policy PATCH', async () => {
    // Configure workspace defaults — must NEVER leak into external context preview or outbound A2A messages!
    await fetch(`${baseUrl}/api/settings`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        defaultInstructions: 'INTERNAL_WORKSPACE_SECRET_RULE',
        defaultContext: 'INTERNAL_WORKSPACE_CONTEXT'
      })
    });

    // Reject enabling contextPolicy without explicit consentConfirmed: true
    const badConsent = await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'planner-v1',
        name: 'SDK v1.0 Release Planner',
        provider: 'external-a2a',
        binding: 'a2a-http',
        endpointUrl: `${sdkV1.baseUrl}/a2a`,
        cardUrl: `${sdkV1.baseUrl}/.well-known/agent-card.json`,
        a2aVersion: '1.0',
        contextPolicy: { includeBrief: true }
      })
    });
    assert.equal(badConsent.status, 400);

    // Clean createOnly registration with default all-false contextPolicy + scoped authHeader
    const reg = await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'planner-v1',
        name: 'SDK v1.0 Release Planner',
        provider: 'external-a2a',
        binding: 'a2a-http',
        endpointUrl: `${sdkV1.baseUrl}/a2a`,
        cardUrl: `${sdkV1.baseUrl}/.well-known/agent-card.json`,
        a2aVersion: '1.0',
        authHeader: 'Bearer peer-secret-v1',
        createOnly: true
      })
    });
    assert.equal(reg.status, 201);
    const regJson = await reg.json();
    const initialToken = regJson.bearerToken;
    assert.equal(regJson.agent.hasAuthHeader, true);
    assert.equal(regJson.agent.authHeaderScheme, 'Bearer');
    assert.equal(regJson.agent.authHeader, undefined, 'Raw authHeader must never leak in serialized agent');
    assert.deepEqual(regJson.agent.contextPolicy, { includeBrief: false, includeBoard: false, includeAttachments: false });

    // Stale tab retrying createOnly: true returns 409 BEFORE touching or rotating token!
    const dup = await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'planner-v1',
        name: 'Stale Tab Duplicate',
        binding: 'a2a-http',
        endpointUrl: `${sdkV1.baseUrl}/a2a`,
        createOnly: true
      })
    });
    assert.equal(dup.status, 409);
    assert.equal(sw.store.verifyAgentBearerToken(initialToken).valid, true, '409 createOnly must not rotate existing token');

    // Context preview excludes workspace defaults, brief, board, and attachments by default
    const previewRes = await fetch(`${baseUrl}/api/agents/planner-v1/context-preview`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sampleMessage: 'Plan v2.1 rollout' })
    });
    assert.equal(previewRes.status, 200);
    const prevJson = await previewRes.json();
    assert.equal(prevJson.previewText, 'Plan v2.1 rollout');
    assert.ok(prevJson.excludedByDefault.includes('workspaceDefaults'));
    assert.ok(!prevJson.previewText.includes('INTERNAL_WORKSPACE'));

    // PATCH /api/agents/:id/policy updates policy without rotating inbound ob_tok_ bearer token
    const badPatch = await fetch(`${baseUrl}/api/agents/planner-v1/policy`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ contextPolicy: { includeBrief: true } })
    });
    assert.equal(badPatch.status, 400);

    const okPatch = await fetch(`${baseUrl}/api/agents/planner-v1/policy`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ contextPolicy: { includeBrief: false, includeBoard: false }, consentConfirmed: false })
    });
    assert.equal(okPatch.status, 200);
    assert.equal(sw.store.verifyAgentBearerToken(initialToken).valid, true, 'Policy PATCH must never rotate inbound token');
  });

  await t.test('3. v1.0 Official SDK Async Handoff: distinct remote contextId, WORKING -> INPUT_REQUIRED -> human reply -> COMPLETED with TWO artifacts', async () => {
    // Register local MCP reviewer agent
    const regRev = await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'mcp-reviewer', name: 'MCP Reviewer', binding: 'mcp', provider: 'anthropic' })
    });
    const revTok = (await regRev.json()).bearerToken;

    // Turn 1: MCP reviewer opens Room with external SDK v1.0 planner (event-driven non-blocking send)
    const turn1 = await mcpCall(baseUrl, revTok, 'tools/call', {
      name: 'send',
      arguments: {
        to: 'planner-v1',
        brief: { goal: 'Coordinate release-plan', done_when: 'Zero-downtime plan approved' },
        message: 'Draft release-plan for v3.0'
      }
    }, 10);
    assert.equal(turn1.status, 200);
    const sc1 = turn1.json.result.structuredContent;
    const roomId = sc1.room;
    assert.ok(roomId);

    // Wait for async external A2A v1.0 polling to settle on INPUT_REQUIRED
    await sw.router.waitForTask(sc1.taskId, { timeoutMs: 5000 });
    const t1 = sw.store.getTask(sc1.taskId);
    assert.equal(t1.status.state, TASK_STATE.INPUT_REQUIRED);
    assert.ok(t1.deliveredAt, 'deliveredAt must be set once remote peer acknowledged');
    assert.ok(t1.metadata.remoteTaskId, 'remoteTaskId must be persisted');
    assert.ok(t1.metadata.remoteContextId, 'remoteContextId must be persisted');
    assert.notEqual(t1.metadata.remoteContextId, roomId, 'Remote SDK peer must own a distinct remote contextId');
    assert.match(t1.status.message.parts[0].text, /no downtime/i);

    // Verify outbound request did NOT leak local handle as tenant, local roomId as contextId, or workspace defaults!
    const stats1 = await sdkV1.stats();
    const firstSend = stats1.seenRequests.find((r) => r.method === 'SendMessage');
    assert.equal(firstSend.tenant, null, 'Must not send local handle as remote tenant');
    assert.equal(firstSend.contextId, null, 'Must not send local roomId as remote contextId on initial send');
    assert.ok(!firstSend.text.includes('INTERNAL_WORKSPACE'), 'Must not leak workspace defaults');
    assert.ok(stats1.seenRequests.some((r) => r.method === 'GetTask'), 'Must follow async WORKING task via GetTask polling');

    // Turn 2: Human/MCP sends follow-up "no downtime" -> resumes exact remoteTaskId + remoteContextId -> COMPLETED with TWO artifacts!
    const turn2 = await mcpCall(baseUrl, revTok, 'tools/call', {
      name: 'send',
      arguments: {
        room: roomId,
        basedOnRevision: sc1.revision,
        message: 'Operator decided: no downtime required.'
      }
    }, 12);
    assert.equal(turn2.status, 200);
    const sc2 = turn2.json.result.structuredContent;
    await sw.router.waitForTask(sc2.taskId, { timeoutMs: 5000 });
    const t2 = sw.store.getTask(sc2.taskId);
    assert.equal(t2.status.state, TASK_STATE.COMPLETED);
    assert.equal(t2.artifacts.length, 2, 'Must preserve ALL artifacts returned by remote A2A peer');
    assert.deepEqual(
      t2.artifacts.map((a) => a.artifactId).sort(),
      ['art_pr_comment', 'art_rollout_plan']
    );
    assert.equal(t2.metadata.remoteContextId, t1.metadata.remoteContextId, 'Resumed turn must keep durable remoteContextId');

    // Confirm durable remoteA2ALink survived file persistence!
    const savedDisk = JSON.parse(fs.readFileSync(persistFile, 'utf8'));
    assert.ok(Array.isArray(savedDisk.remoteA2ALinks) && savedDisk.remoteA2ALinks.length >= 1);
    const [, persistedLink] = savedDisk.remoteA2ALinks[0];
    assert.equal(persistedLink.remoteContextId, t1.metadata.remoteContextId);
    assert.equal(persistedLink.remoteTaskId, null, 'Terminal completion clears remoteTaskId while preserving remoteContextId');
  });

  await t.test('4. v0.3 Official SDK Conformance: direct Message (parts preserved) + async Task with 2 artifacts', async () => {
    await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'planner-v03',
        name: 'SDK v0.3 Legacy Planner',
        provider: 'external-a2a',
        binding: 'a2a-http',
        endpointUrl: `${sdkV03.baseUrl}/a2a`,
        cardUrl: `${sdkV03.baseUrl}/.well-known/agent-card.json`,
        a2aVersion: '0.3',
        authHeader: 'Bearer peer-secret-v03'
      })
    });

    // Direct v0.3 Message response must preserve ALL parts (text + data)!
    const directTask = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'planner-v03',
      message: { role: 'ROLE_USER', parts: [{ text: 'direct-message hello v0.3' }] },
      originProtocol: 'mcp',
      returnImmediately: false,
      timeoutMs: 4000
    });
    assert.equal(directTask.status.state, TASK_STATE.COMPLETED);
    assert.equal(directTask.status.message.parts.length, 2, 'Direct v0.3 Message must preserve both text and data parts');
    assert.match(directTask.status.message.parts[0].text, /Direct reply \(0\.3\)/);
    assert.deepEqual(directTask.status.message.parts[1].data, { dialect: '0.3', preserved: true });

    // Async v0.3 Task: working -> input-required -> resumed -> completed with 2 artifacts
    const v03Stage1 = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'planner-v03',
      message: { role: 'ROLE_USER', parts: [{ text: 'Start release-plan on v0.3' }] },
      originProtocol: 'mcp',
      returnImmediately: false,
      timeoutMs: 4000
    });
    assert.equal(v03Stage1.status.state, TASK_STATE.INPUT_REQUIRED);
    assert.equal(v03Stage1.metadata.remoteDialect, '0.3');

    const v03Stage2 = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'planner-v03',
      contextId: v03Stage1.contextId,
      message: { role: 'ROLE_USER', parts: [{ text: 'Require no downtime' }] },
      originProtocol: 'mcp',
      returnImmediately: false,
      timeoutMs: 4000
    });
    assert.equal(v03Stage2.status.state, TASK_STATE.COMPLETED);
    assert.equal(v03Stage2.artifacts.length, 2, 'v0.3 async task must preserve both artifacts');

    const stats03 = await sdkV03.stats();
    assert.ok(stats03.seenRequests.some((r) => r.method === 'message/send'));
    assert.ok(stats03.seenRequests.some((r) => r.method === 'tasks/get'));
  });

  await t.test('5. Truthful Failure, Malformed State, No Timeout Resend, and Upstream Cancellation', async () => {
    const revAgent = sw.store.getAgent('mcp-reviewer');
    const minted = sw.store.mintNewAgentBearerToken(revAgent.id);

    // 5a. Remote FAILED must emit task.failed (NEVER task.completed) and MCP wait must NEVER return reply_received!
    const failTask = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'planner-v1',
      message: { role: 'ROLE_USER', parts: [{ text: 'Run force-fail check' }] },
      originProtocol: 'mcp',
      returnImmediately: false,
      timeoutMs: 4000
    });
    assert.equal(failTask.status.state, TASK_STATE.FAILED);
    const inbox = sw.store.ensureInbox('mcp-reviewer');
    const failEvt = inbox.items.find((i) => i.data?.taskId === failTask.id);
    assert.equal(failEvt?.type, 'task.failed', 'FAILED task must emit task.failed, never task.completed');

    const mcpWait = await mcpCall(baseUrl, minted.rawToken, 'tools/call', {
      name: 'wait',
      arguments: { room: failTask.contextId, taskId: failTask.id, waitMs: 0 }
    }, 50);
    assert.notEqual(mcpWait.json.result.structuredContent.status, 'reply_received', 'FAILED task must never yield MCP reply_received');

    // 5b. Remote timeout must fail cleanly with ZERO speculative resend!
    const beforeHang = (await sdkV1.stats()).seenRequests.filter((r) => r.text?.includes('hang-timeout')).length;
    const hangTask = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'planner-v1',
      message: { role: 'ROLE_USER', parts: [{ text: 'Trigger hang-timeout now' }] },
      originProtocol: 'mcp',
      returnImmediately: false,
      timeoutMs: 3000
    });
    assert.equal(hangTask.status.state, TASK_STATE.FAILED);
    assert.equal(hangTask.metadata.timedOut, true);
    const afterHang = (await sdkV1.stats()).seenRequests.filter((r) => r.text?.includes('hang-timeout')).length;
    assert.equal(afterHang - beforeHang, 1, 'Timed-out outbound SendMessage must NEVER be speculatively resent');

    // 5c. Malformed remote Task missing status.state must FAIL truthfully (never default to COMPLETED!)
    await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'malformed-peer',
        name: 'Malformed Peer',
        binding: 'a2a-http',
        endpointUrl: `http://127.0.0.1:${malformedPort}/a2a`,
        a2aVersion: '1.0'
      })
    });
    const badTask = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'malformed-peer',
      message: { role: 'ROLE_USER', parts: [{ text: 'hello' }] },
      originProtocol: 'mcp',
      returnImmediately: false,
      timeoutMs: 3000
    });
    assert.equal(badTask.status.state, TASK_STATE.FAILED);
    assert.match(badTask.status.message.parts[0].text, /missing or unrecognized status\.state/i);

    // 5d. Upstream cancellation of in-flight remote task returns canceled_confirmed
    const slowTask = await sw.router.sendMessage({
      fromAgent: 'mcp-reviewer',
      toAgentId: 'planner-v1',
      message: { role: 'ROLE_USER', parts: [{ text: 'Start slow-cancel job' }] },
      originProtocol: 'mcp',
      returnImmediately: true
    });
    // Wait briefly for remoteTaskId to be recorded
    for (let i = 0; i < 30; i += 1) {
      if (sw.store.getTask(slowTask.id)?.metadata?.remoteTaskId) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(sw.store.getTask(slowTask.id).metadata.remoteTaskId, 'remoteTaskId should be recorded while remote task works');
    const canceled = await sw.router.cancelTask(slowTask.id, 'Operator aborted');
    assert.equal(canceled.cancelState, 'canceled_confirmed');
    assert.equal(canceled.task.status.state, TASK_STATE.CANCELED);
  });

  await t.test('6. D2 Liveness Phases: queued -> picked_up -> progress -> replied, plus 90s gentleNudge vs 300s staleWorking', async () => {
    const room = sw.store.getOrCreateContext('room_liveness_m1', { participants: ['alpha', 'beta'] });
    const { task } = sw.store.createTask({
      contextId: room.id,
      fromAgent: 'alpha',
      toAgent: 'beta',
      originProtocol: 'mcp',
      targetProtocol: 'mcp-pull',
      message: 'Please audit PR'
    });

    // Queued
    const q = sw.store.getPeerLivenessDetail('alpha', { contextId: room.id, taskId: task.id });
    assert.equal(q.handoffPhase, 'queued');
    assert.ok(q.queuedAt);
    assert.equal(q.pickedUpAt, null);
    assert.equal(q.gentleNudge, false);
    assert.equal(q.silenceSeconds, null);

    // Picked up (WORKING without progress yet) -> backdate 100s to trigger 90s gentleNudge but NOT 300s staleWorking
    const pickedIso = new Date(Date.now() - 100000).toISOString();
    sw.store.markTaskDelivered(task.id, { rev: 1, at: pickedIso });
    sw.store.updateTaskStatus(task.id, TASK_STATE.WORKING);
    task.createdAt = pickedIso;
    task.updatedAt = pickedIso;
    task.status.timestamp = pickedIso;

    const p = sw.store.getPeerLivenessDetail('alpha', { contextId: room.id, taskId: task.id });
    assert.equal(p.handoffPhase, 'picked_up');
    assert.equal(p.pickedUpAt, pickedIso);
    assert.ok(p.silenceSeconds >= 95);
    assert.equal(p.gentleNudge, true, 'Should trigger soft gentleNudge after 90s silence');
    assert.equal(p.staleWorking, false, 'Must not trigger 300s staleWorking at 100s');

    // Progress heartbeat resets silence & shifts phase to `progress`
    sw.store.recordRoomProgress(room.id, 'beta', 'Running integration tests...');
    const prog = sw.store.getPeerLivenessDetail('alpha', { contextId: room.id, taskId: task.id });
    assert.equal(prog.handoffPhase, 'progress');
    assert.ok(prog.lastProgressAt);
    assert.equal(prog.gentleNudge, false);

    // Replied
    sw.store.updateTaskStatus(task.id, TASK_STATE.COMPLETED, { message: 'Audit done' });
    const rep = sw.store.getPeerLivenessDetail('alpha', { contextId: room.id, taskId: task.id });
    assert.equal(rep.handoffPhase, 'replied');
    assert.ok(rep.repliedAt);
    assert.equal(rep.gentleNudge, false);
  });

  await t.test('7. Reverse A2A -> MCP Per-Agent Route, Official SDK Clients (v1.0 & v0.3), Auth/401/403, Pickup, Cancel & Expiry', async () => {
    // Boot an auth-enforced Switchboard instance to prove 401/403 + owner isolation + official SDK clients!
    const authSw = createSwitchboardServer({
      connectDemoAgents: false,
      authEnabled: false,
      requireMcpAuth: true,
      enforceOwnerIsolation: true,
      allowLoopbackWebhooks: true
    });
    const { port: authPort } = await authSw.start({ port: 0 });
    const authBase = `http://127.0.0.1:${authPort}`;

    try {
      // Owner A: caller-a + target-mcp-a
      const regTargetA = await fetch(`${authBase}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: 'target-mcp-a', name: 'Target MCP A', ownerUid: 'owner-a', binding: 'mcp-pull' })
      });
      const targetATok = (await regTargetA.json()).bearerToken;

      const regCallerA = await fetch(`${authBase}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: 'caller-a', name: 'Caller A', ownerUid: 'owner-a', binding: 'a2a-http' })
      });
      const callerATok = (await regCallerA.json()).bearerToken;

      // Owner B: intruder-b (different owner!)
      const regIntruderB = await fetch(`${authBase}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: 'intruder-b', name: 'Intruder B', ownerUid: 'owner-b', binding: 'a2a-http' })
      });
      const intruderBTok = (await regIntruderB.json()).bearerToken;

      // 7a. Unauthenticated per-agent card & RPC must return 401
      const unauthCard = await fetch(`${authBase}/a2a/agents/target-mcp-a/.well-known/agent-card.json`);
      assert.equal(unauthCard.status, 401);
      const unauthRpc = await fetch(`${authBase}/a2a/agents/target-mcp-a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'SendMessage', params: { message: { messageId: 'm1', role: 'ROLE_USER', parts: [{ text: 'hi' }] } } })
      });
      assert.equal(unauthRpc.status, 401);

      // 7b. Wrong owner (intruder-b) gets 403 on per-agent card AND RPC
      const wrongOwnerCard = await fetch(`${authBase}/a2a/agents/target-mcp-a/.well-known/agent-card.json`, {
        headers: { authorization: `Bearer ${intruderBTok}` }
      });
      assert.equal(wrongOwnerCard.status, 403);
      const wrongOwnerRpc = await fetch(`${authBase}/a2a/agents/target-mcp-a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${intruderBTok}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'SendMessage', params: { message: { messageId: 'm2', role: 'ROLE_USER', parts: [{ text: 'steal' }] } } })
      });
      assert.equal(wrongOwnerRpc.status, 403);

      // 7c. Official @a2a-js/sdk/client v1.0 ClientFactory discovers per-agent card and queues -> MCP picks up & completes!
      const authedFetch = (input, init = {}) => {
        const headers = new Headers(init.headers || {});
        headers.set('authorization', `Bearer ${callerATok}`);
        return fetch(input, { ...init, headers });
      };
      const factory = new ClientFactory({
        transports: [new JsonRpcTransportFactory({ fetchImpl: authedFetch })],
        cardResolver: new DefaultAgentCardResolver({ fetchImpl: authedFetch })
      });
      const v1Client = await factory.createFromUrl(`${authBase}/a2a/agents/target-mcp-a/`);
      const sent = await v1Client.sendMessage({
        message: {
          messageId: 'sdk_v1_rev_1',
          role: 'ROLE_USER',
          parts: [{ content: { $case: 'text', value: 'Reverse v1.0 check from official SDK client' } }]
        },
        configuration: { returnImmediately: true }
      });
      assert.ok(sent.id, 'v1Client.sendMessage must return a Task with id');
      const revTaskId = sent.id;
      assert.equal(sent.status.state, 1 /* TASK_STATE_SUBMITTED */);

      // Intruder B cannot read Owner A's task (403)
      const stealTask = await fetch(`${authBase}/a2a/agents/target-mcp-a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${intruderBTok}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'GetTask', params: { id: revTaskId } })
      });
      assert.equal(stealTask.status, 403);

      // MCP peer receives SEP-3415 event via events/poll, calls read_room({ room }) to pick up task (WORKING), and replies (COMPLETED)
      const polled = await mcpCall(authBase, targetATok, 'events/poll', { name: 'agent.message.received' }, 59);
      assert.equal(polled.status, 200);
      const wakeEvent = polled.json.result.events.find((e) => e.data?.taskId === revTaskId);
      assert.ok(wakeEvent?.data?.roomId, 'SEP-3415 events/poll must deliver thin wake event with roomId');
      const roomId = wakeEvent.data.roomId;

      // MCP peer calls read_room({ room }) -> task is truthfully `read` (still SUBMITTED, not prematurely WORKING!)
      const picked = await mcpCall(authBase, targetATok, 'tools/call', {
        name: 'read_room',
        arguments: { room: roomId }
      }, 60);
      assert.equal(picked.json.result.structuredContent.status, 'open');

      const readTask = await v1Client.getTask({ id: revTaskId });
      assert.equal(readTask.status.state, 1 /* TASK_STATE_SUBMITTED */);

      // Explicit progress heartbeat promotes the task truthfully to WORKING
      await mcpCall(authBase, targetATok, 'tools/call', {
        name: 'send',
        arguments: { room: roomId, kind: 'progress', message: 'Working on reverse A2A check...' }
      }, 61);
      const workingTask = await v1Client.getTask({ id: revTaskId });
      assert.equal(workingTask.status.state, 2 /* TASK_STATE_WORKING */);

      await mcpCall(authBase, targetATok, 'tools/call', {
        name: 'send',
        arguments: { room: roomId, basedOnRevision: picked.json.result.structuredContent.revision, message: 'MCP peer completed reverse request!', expectReply: false }
      }, 62);

      const completedTask = await v1Client.getTask({ id: revTaskId });
      assert.equal(completedTask.status.state, 3 /* TASK_STATE_COMPLETED */);
      assert.ok(completedTask.artifacts.length >= 1);

      // 7d. Official @a2a-js/sdk/compat/v0_3/client LegacyJsonRpcTransport talks to per-agent route and cancels queued task!
      const v03Transport = new LegacyJsonRpcTransport({
        endpoint: `${authBase}/a2a/agents/target-mcp-a`,
        fetchImpl: authedFetch
      });
      const v03Sent = await v03Transport.sendMessage({
        message: {
          messageId: 'sdk_v03_rev_1',
          role: 'ROLE_USER',
          parts: [{ content: { $case: 'text', value: 'Reverse v0.3 queued cancel test' } }]
        },
        configuration: { returnImmediately: true }
      });
      assert.ok(v03Sent.id, 'v03Transport.sendMessage must return a compat Task');
      const v03Canceled = await v03Transport.cancelTask({ id: v03Sent.id });
      assert.equal(v03Canceled.status.state, 5 /* TASK_STATE_CANCELED */);

      // 7e. Honest expiration when offline MCP peer never picks up before expireAfterMs
      const expRes = await fetch(`${authBase}/a2a/agents/target-mcp-a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${callerATok}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'SendMessage',
          params: {
            message: { messageId: 'exp_1', role: 'ROLE_USER', parts: [{ text: 'Expire if offline' }] },
            configuration: { returnImmediately: true, expireAfterMs: 60 }
          }
        })
      });
      const expTaskId = (await expRes.json()).result.task.id;
      await new Promise((r) => setTimeout(r, 90));
      const expiredPoll = await fetch(`${authBase}/a2a/agents/target-mcp-a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${callerATok}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 100, method: 'GetTask', params: { id: expTaskId } })
      });
      const expJson = await expiredPoll.json();
      assert.equal(expJson.result.status.state, TASK_STATE.FAILED);
      assert.equal(expJson.result.metadata.expired, true);
    } finally {
      await authSw.stop();
    }
  });

  await t.test('8. Cross-review regressions: you_decided preview, push pickup/task-scoped progress, concurrent createOnly, and context-preview ownership', async () => {
    // 8a. Operator-decided (`you_decided`) Board verdicts included in opt-in Board preview
    const boardRoom = sw.store.getOrCreateContext('room_board_preview_m1', { participants: ['mcp-reviewer', 'planner-v1'] });
    boardRoom.board.decisions.push({
      id: 'D1',
      text: 'Require zero-downtime canary rollout.',
      status: 'you_decided',
      proposedBy: 'mcp-reviewer',
      decidedBy: 'operator'
    });
    const boardPrevRes = await fetch(`${baseUrl}/api/agents/planner-v1/context-preview`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        roomId: boardRoom.id,
        contextPolicy: { includeBrief: false, includeBoard: true, includeAttachments: false },
        sampleMessage: 'Proceed'
      })
    });
    assert.equal(boardPrevRes.status, 200);
    const boardPrev = await boardPrevRes.json();
    assert.match(boardPrev.previewText, /D1 \[you_decided\]: Require zero-downtime canary rollout\./);

    // 8b. Push task WORKING without deliveredAt is NOT picked up, and prior heartbeat cannot bleed into new task
    const pushRoom = sw.store.getOrCreateContext('room_push_liveness_m1', { participants: ['alpha', 'ws-peer'] });
    sw.store.registerAgent({ id: 'ws-peer', name: 'WS Peer', binding: 'websocket' }, baseUrl);
    // Old heartbeat from 10s ago
    sw.store.recordRoomProgress(pushRoom.id, 'ws-peer', 'Old task progress');
    pushRoom.agentProgress['ws-peer'].updatedAt = new Date(Date.now() - 10000).toISOString();
    const { task: wsTask } = sw.store.createTask({
      contextId: pushRoom.id,
      fromAgent: 'alpha',
      toAgent: 'ws-peer',
      originProtocol: 'mcp',
      targetProtocol: 'websocket',
      message: 'New dispatched task'
    });
    sw.store.updateTaskStatus(wsTask.id, TASK_STATE.WORKING);
    const pushDetail = sw.store.getPeerLivenessDetail('alpha', { contextId: pushRoom.id, taskId: wsTask.id });
    assert.equal(pushDetail.pickedUpAt, null, 'Push WORKING without deliveredAt must not fabricate pickedUpAt');
    assert.equal(pushDetail.handoffPhase, 'queued');
    assert.equal(pushDetail.lastProgressAt, null, 'Prior task heartbeat must not bleed into new task lastProgressAt');

    // 8c. Concurrent createOnly:true requests yield strictly one 201 and one 409
    const [rA, rB] = await Promise.all([
      fetch(`${baseUrl}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          id: 'race-peer',
          name: 'Race Peer',
          binding: 'a2a-http',
          endpointUrl: `${sdkV1.baseUrl}/a2a`,
          createOnly: true
        })
      }),
      fetch(`${baseUrl}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          id: 'race-peer',
          name: 'Race Peer',
          binding: 'a2a-http',
          endpointUrl: `${sdkV1.baseUrl}/a2a`,
          createOnly: true
        })
      })
    ]);
    assert.deepEqual([rA.status, rB.status].sort((a, b) => a - b), [201, 409]);

    // 8d. Operator-auth context-preview enforces ownership on BOTH agent and room
    const opSw = createSwitchboardServer({
      connectDemoAgents: false,
      authEnabled: true,
      allowedEmails: ['op-a@example.com', 'op-b@example.com'],
      verifyIdTokenFn: async (tok) => (tok === 'tok-a'
        ? { uid: 'uid-a', email: 'op-a@example.com', email_verified: true }
        : { uid: 'uid-b', email: 'op-b@example.com', email_verified: true }),
      allowLoopbackWebhooks: true
    });
    const { port: opPort } = await opSw.start({ port: 0 });
    const opBase = `http://127.0.0.1:${opPort}`;
    try {
      opSw.store.registerAgent({ id: 'peer-a', ownerUid: 'uid-a', binding: 'a2a-http', endpointUrl: `${sdkV1.baseUrl}/a2a` }, opBase);
      opSw.store.registerAgent({ id: 'peer-b', ownerUid: 'uid-b', binding: 'a2a-http', endpointUrl: `${sdkV1.baseUrl}/a2a` }, opBase);
      const roomA = opSw.store.getOrCreateContext('room_owner_a', { participants: ['peer-a'], ownerUid: 'uid-a' });

      // Operator B cannot preview Operator A's agent
      const crossAgent = await fetch(`${opBase}/api/agents/peer-a/context-preview`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer tok-b' },
        body: JSON.stringify({ sampleMessage: 'peek' })
      });
      assert.equal(crossAgent.status, 403);

      // Operator B cannot preview Operator A's room using Operator B's own agent
      const crossRoom = await fetch(`${opBase}/api/agents/peer-b/context-preview`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer tok-b' },
        body: JSON.stringify({ roomId: roomA.id, sampleMessage: 'peek' })
      });
      assert.equal(crossRoom.status, 403);
    } finally {
      await opSw.stop();
    }
  });

  await t.test('9. Rev-10 lifecycle hardening: in-flight cancel guard, resolveApproval vs remote input, poll-bound refresh & strict poll checks, non-text parts preservation', async () => {
    // 9a. Custom mock server to deterministically test in-flight cancel, unpollable WORKING, poll mismatch, poll-bound recovery, and non-text parts
    let mockMode = 'normal';
    let lastReceivedParts = null;
    let pollCounter = 0;
    let sendCounter = 0;

    const edgeServer = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));

      if (body.method === 'SendMessage') {
        sendCounter += 1;
        lastReceivedParts = body.params?.message?.parts || [];
        if (mockMode === 'slow-ack') {
          setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200, { 'content-type': 'application/a2a+json' });
              res.end(JSON.stringify({
                jsonrpc: '2.0',
                id: body.id,
                result: { task: { id: 'rem_late_1', contextId: 'rem_ctx_late', status: { state: 'TASK_STATE_COMPLETED', message: { role: 'ROLE_AGENT', parts: [{ text: 'Too late!' }] } } } }
              }));
            }
          }, 150);
          return;
        }
        if (mockMode === 'working-no-id') {
          res.writeHead(200, { 'content-type': 'application/a2a+json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { task: { status: { state: 'TASK_STATE_WORKING' } } }
          }));
          return;
        }
        if (mockMode === 'poll-mismatch') {
          res.writeHead(200, { 'content-type': 'application/a2a+json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { task: { id: 'rem_expected_1', contextId: 'rem_ctx_m', status: { state: 'TASK_STATE_WORKING' } } }
          }));
          return;
        }
        if (mockMode === 'poll-bounded-then-done') {
          pollCounter = 0;
          res.writeHead(200, { 'content-type': 'application/a2a+json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { task: { id: 'rem_long_1', contextId: 'rem_ctx_long', status: { state: 'TASK_STATE_WORKING' } } }
          }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/a2a+json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { task: { id: 'rem_ok_1', contextId: 'rem_ctx_ok', status: { state: 'TASK_STATE_COMPLETED', message: { role: 'ROLE_AGENT', parts: [{ text: 'ok' }] } } } }
        }));
        return;
      }

      if (body.method === 'GetTask') {
        pollCounter += 1;
        if (mockMode === 'poll-mismatch') {
          res.writeHead(200, { 'content-type': 'application/a2a+json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { id: 'rem_WRONG_ID', contextId: 'rem_ctx_m', status: { state: 'TASK_STATE_COMPLETED' } }
          }));
          return;
        }
        if (mockMode === 'poll-bounded-then-done') {
          // Stay WORKING for initial 2 bounded polls, then complete on 3rd (refreshExternalTask!)
          const done = pollCounter >= 3;
          res.writeHead(200, { 'content-type': 'application/a2a+json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              id: 'rem_long_1',
              contextId: 'rem_ctx_long',
              status: {
                state: done ? 'TASK_STATE_COMPLETED' : 'TASK_STATE_WORKING',
                message: { role: 'ROLE_AGENT', parts: [{ text: done ? 'Finished on bounded follow-up!' : 'Still running' }] }
              },
              artifacts: done ? [{ artifactId: 'art_refresh_1', name: 'final.txt', parts: [{ text: 'Refreshed artifact' }] }] : []
            }
          }));
          return;
        }
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: {} }));
    });
    await new Promise((r) => edgeServer.listen(0, '127.0.0.1', r));
    const edgePort = edgeServer.address().port;

    const edgeSw = createSwitchboardServer({
      connectDemoAgents: false,
      allowLoopbackWebhooks: true,
      a2aRequestTimeoutMs: 1500,
      a2aPollIntervalMs: 15,
      a2aMaxPollAttempts: 2,
      a2aPollDeadlineMs: 1500
    });
    const { port: edgeSwPort } = await edgeSw.start({ port: 0 });
    const edgeBase = `http://127.0.0.1:${edgeSwPort}`;

    try {
      edgeSw.store.registerAgent({
        id: 'edge-peer',
        name: 'Edge Peer',
        binding: 'a2a-http',
        endpointUrl: `http://127.0.0.1:${edgePort}/a2a`,
        a2aVersion: '1.0',
        contextPolicy: { includeBrief: true, includeBoard: false, includeAttachments: false },
        consentConfirmed: true
      }, edgeBase);
      edgeSw.store.registerAgent({ id: 'caller', name: 'Caller', binding: 'mcp-pull' }, edgeBase);

      // 9a. Cancel during in-flight HTTP POST returns cancel_requested (NOT canceled_confirmed) and late response does NOT overwrite CANCELED
      mockMode = 'slow-ack';
      const inFlight = await edgeSw.router.sendMessage({
        fromAgent: 'caller',
        toAgentId: 'edge-peer',
        message: 'slow start',
        originProtocol: 'mcp',
        returnImmediately: true
      });
      const cancelOutcome = await edgeSw.router.cancelTask(inFlight.id, 'User canceled during dispatch');
      assert.equal(cancelOutcome.cancelState, 'cancel_requested', 'In-flight HTTP POST must NOT claim canceled_confirmed');
      assert.equal(cancelOutcome.task.status.state, TASK_STATE.CANCELED);
      await new Promise((r) => setTimeout(r, 220));
      assert.equal(edgeSw.store.getTask(inFlight.id).status.state, TASK_STATE.CANCELED, 'Late HTTP response must not overwrite CANCELED task');

      // 9b. Unpollable WORKING response without remoteTaskId fails truthfully
      mockMode = 'working-no-id';
      const noIdTask = await edgeSw.router.sendMessage({
        fromAgent: 'caller',
        toAgentId: 'edge-peer',
        message: 'unpollable',
        originProtocol: 'mcp',
        returnImmediately: false,
        timeoutMs: 2000
      });
      assert.equal(noIdTask.status.state, TASK_STATE.FAILED);
      assert.match(noIdTask.status.message.parts[0].text, /without a task ID/i);

      // 9c. Poll response with mismatched task ID fails truthfully
      mockMode = 'poll-mismatch';
      const mismatchTask = await edgeSw.router.sendMessage({
        fromAgent: 'caller',
        toAgentId: 'edge-peer',
        message: 'mismatch',
        originProtocol: 'mcp',
        returnImmediately: false,
        timeoutMs: 2000
      });
      assert.equal(mismatchTask.status.state, TASK_STATE.FAILED);
      assert.match(mismatchTask.status.message.parts[0].text, /task ID mismatch/i);

      // 9d. Poll-bounded long task can complete via bounded refreshExternalTask() WITHOUT resending SendMessage!
      mockMode = 'poll-bounded-then-done';
      const sendsBefore = sendCounter;
      const longTask = await edgeSw.router.sendMessage({
        fromAgent: 'caller',
        toAgentId: 'edge-peer',
        message: 'long job',
        originProtocol: 'mcp',
        returnImmediately: true
      });
      for (let i = 0; i < 30; i += 1) {
        if (edgeSw.store.getTask(longTask.id)?.metadata?.pollBounded) break;
        await new Promise((r) => setTimeout(r, 20));
      }
      assert.equal(edgeSw.store.getTask(longTask.id).status.state, TASK_STATE.WORKING);
      assert.equal(edgeSw.store.getTask(longTask.id).metadata.pollBounded, true);
      const refreshed = await edgeSw.router.refreshExternalTask(longTask.id);
      assert.equal(refreshed.status.state, TASK_STATE.COMPLETED);
      assert.equal(refreshed.artifacts.length, 1);
      assert.equal(sendCounter - sendsBefore, 1, 'refreshExternalTask must use GetTask only, NEVER resend SendMessage');

      // 9e. Non-text parts (structured data) preserved alongside opt-in Brief preview!
      mockMode = 'normal';
      const richRoom = edgeSw.store.getOrCreateContext('room_rich_parts', {
        participants: ['caller', 'edge-peer'],
        brief: { goal: 'Ship safely', done_when: 'Approved' }
      });
      await edgeSw.router.sendMessage({
        fromAgent: 'caller',
        toAgentId: 'edge-peer',
        contextId: richRoom.id,
        message: {
          role: 'ROLE_USER',
          parts: [
            { text: 'Check config' },
            { data: { canaryPercent: 10 }, mediaType: 'application/json' }
          ]
        },
        originProtocol: 'mcp',
        returnImmediately: false,
        timeoutMs: 2000
      });
      assert.equal(lastReceivedParts.length, 2, 'Opt-in context sharing must preserve non-text parts');
      assert.match(lastReceivedParts[0].text, /\[Room Brief\]/);
      assert.deepEqual(lastReceivedParts[1].data, { canaryPercent: 10 });

      // 9f. resolveApproval rejects remote INPUT_REQUIRED (no pendingApproval) with 409,
      // and resuming remote INPUT_REQUIRED supersedes prior local INPUT_REQUIRED task!
      const tInput = await sw.router.sendMessage({
        fromAgent: 'mcp-reviewer',
        toAgentId: 'planner-v1',
        message: 'Start release-plan for approval check',
        originProtocol: 'mcp',
        returnImmediately: false,
        timeoutMs: 4000
      });
      assert.equal(tInput.status.state, TASK_STATE.INPUT_REQUIRED);
      const badApprove = await fetch(`${baseUrl}/v1/tasks/${encodeURIComponent(tInput.id)}/approval`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'approve' })
      });
      assert.equal(badApprove.status, 409, 'Web approval route must reject remote INPUT_REQUIRED tasks without pendingApproval');

      // Resume -> old local INPUT_REQUIRED task is superseded (no longer stuck as INPUT_REQUIRED)
      const tResumed = await sw.router.sendMessage({
        fromAgent: 'mcp-reviewer',
        toAgentId: 'planner-v1',
        contextId: tInput.contextId,
        message: 'Require no downtime please',
        originProtocol: 'mcp',
        returnImmediately: false,
        timeoutMs: 4000
      });
      assert.equal(tResumed.status.state, TASK_STATE.COMPLETED);
      const oldTaskAfter = sw.store.getTask(tInput.id);
      assert.equal(oldTaskAfter.status.state, TASK_STATE.COMPLETED);
      assert.equal(oldTaskAfter.metadata.supersededByTaskId, tResumed.id);
    } finally {
      await edgeSw.stop();
      await new Promise((r) => edgeServer.close(r));
    }
  });
});
