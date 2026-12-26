import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import WebSocket from 'ws';
import { AgentCard, Message, Task, TaskStatusUpdateEvent } from '@a2a-js/sdk';
import { DefaultRequestHandler, InMemoryTaskStore, JsonRpcTransportHandler, AgentEvent, ServerCallContext } from '@a2a-js/sdk/server';
import { createSwitchboardServer } from '../server.js';
import { TASK_STATE } from '../src/store.js';
import {
  OpenBoardroomConnector,
  invokeCloudLlm,
  parseWorkerResponse,
  normalizeSwitchboardWsUrl
} from '../src/connector.js';
import {
  signStandardWebhook,
  MCP_CLIENT_CAPS_META_KEY,
  MCP_SUBSCRIPTION_ID_META_KEY
} from '../src/mcp-frontier.js';
import { parseCliArgs, runDemoMode } from '../bin/openboardroom.mjs';

async function waitFor(predicate, { timeoutMs = 6000, intervalMs = 25, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await predicate();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label}${lastErr ? `: ${lastErr.message}` : ''}`);
}

async function mcpCall(baseUrl, { token, method, params = {}, id = 1, extraHeaders = {} }) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...extraHeaders
    },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params })
  });
  const body = await res.json();
  return { status: res.status, headers: res.headers, body };
}

async function registerAgent(baseUrl, payload) {
  const res = await fetch(`${baseUrl}/v1/agents/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  });
  assert.equal(res.status, 201, `registerAgent failed: ${res.status}`);
  return res.json();
}

/**
 * Helper: opens an SSE stream from POST /mcp and collects parsed JSON-RPC frames.
 */
async function openMcpSse(baseUrl, { token, method, params = {}, id = 'sub-1' }) {
  const controller = new AbortController();
  const res = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'text/event-stream, application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    signal: controller.signal
  });
  const frames = [];
  let buffer = '';
  const reader = res.body?.getReader();
  const decoder = new TextDecoder();

  const pump = (async () => {
    if (!reader) return;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buffer.indexOf('\n\n')) !== -1) {
          const chunk = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          const dataLines = chunk
            .split('\n')
            .filter((line) => line.startsWith('data:'))
            .map((line) => line.slice(5).trim());
          if (dataLines.length > 0) {
            try {
              frames.push(JSON.parse(dataLines.join('\n')));
            } catch {
              // ignore non-JSON SSE chunks
            }
          }
        }
      }
    } catch {
      // aborted cleanly
    }
  })();

  return {
    status: res.status,
    contentType: res.headers.get('content-type') || '',
    frames,
    async close() {
      controller.abort();
      await pump.catch(() => {});
    }
  };
}

/**
 * Helper: lightweight in-process official `@a2a-js/sdk@1.3.0` v1.0 A2A server.
 */
async function startSdkV1Peer({ name, replyPrefix, requireInputOnce = false }) {
  const receivedTexts = [];
  let port = 0;
  const taskStore = new InMemoryTaskStore();

  function makeCard() {
    return AgentCard.fromJSON({
      name,
      description: `Official @a2a-js/sdk 1.3.0 peer (${name})`,
      version: '1.3.0',
      supportedInterfaces: [
        { url: `http://127.0.0.1:${port}/a2a`, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }
      ],
      capabilities: { streaming: false, pushNotifications: false },
      defaultInputModes: ['text/plain'],
      defaultOutputModes: ['text/plain'],
      skills: [{ id: 'collab', name: 'Collaborate', description: 'Live peer turns', tags: ['a2a'] }]
    });
  }

  let turnCounter = 0;
  const executor = {
    async execute(ctx, bus) {
      const msg = ctx.userMessage || ctx.request?.message;
      const text = (msg?.parts || [])
        .map((p) => (p?.content?.$case === 'text' ? p.content.value : (typeof p?.text === 'string' ? p.text : '')))
        .filter(Boolean)
        .join('\n');
      receivedTexts.push(text);
      turnCounter += 1;

      if (requireInputOnce && !text.includes('confirmed-input')) {
        bus.publish(AgentEvent.task(Task.fromJSON({
          id: ctx.taskId,
          contextId: ctx.contextId || `remote_${crypto.randomBytes(4).toString('hex')}`,
          status: {
            state: 'TASK_STATE_INPUT_REQUIRED',
            message: { messageId: `in_${turnCounter}`, role: 'ROLE_AGENT', parts: [{ text: 'Please confirm rollout window.' }] }
          }
        })));
        bus.finished();
        return;
      }

      if (requireInputOnce && text.includes('confirmed-input')) {
        bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
          taskId: ctx.taskId,
          contextId: ctx.contextId,
          status: {
            state: 'TASK_STATE_COMPLETED',
            message: { messageId: `done_${turnCounter}`, role: 'ROLE_AGENT', parts: [{ text: `${replyPrefix} accepted: ${text}` }] }
          }
        })));
        bus.finished();
        return;
      }

      bus.publish(AgentEvent.message(Message.fromJSON({
        messageId: `m_${crypto.randomBytes(4).toString('hex')}`,
        contextId: ctx.contextId || `remote_${crypto.randomBytes(4).toString('hex')}`,
        role: 'ROLE_AGENT',
        parts: [{ text: `${replyPrefix} turn #${turnCounter}: acknowledging "${text.slice(0, 60)}"` }]
      })));
      bus.finished();
    },
    async cancelTask() {}
  };

  let rpcHandler = null;
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, `http://127.0.0.1:${port}`);
    if (req.method === 'GET' && u.pathname === '/.well-known/agent-card.json') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(AgentCard.toJSON(makeCard())));
      return;
    }
    if (req.method === 'POST' && u.pathname === '/a2a') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const out = await rpcHandler.handle(body, new ServerCallContext());
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(out));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = server.address().port;
  const reqHandler = new DefaultRequestHandler(makeCard(), taskStore, executor);
  rpcHandler = new JsonRpcTransportHandler(reqHandler);

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    a2aUrl: `http://127.0.0.1:${port}/a2a`,
    receivedTexts,
    async close() {
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

test('Milestone 2 (v2.2.0): Push-First Live Rooms, Cloud LLM Connectors, Frontier MCP 2026-07-28 & Demo CLI', async (t) => {
  await t.test('1. Push-First Live Room Orchestrator drives WebSocket bots to Board consensus + human pause/steer targeting', async () => {
    const sw = createSwitchboardServer({
      authEnabled: false,
      requireMcpAuth: false,
      useFirestore: false,
      connectDemoAgents: true,
      liveRelayDelayMs: 25,
      defaultMaxTurns: 6
    });
    const info = await sw.start({ port: 0, host: '127.0.0.1' });

    try {
      // A. Auto-started live Room between gemini-architect and claude-reviewer converges via boardOps + finish
      const createRes = await fetch(`${info.url}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          participants: ['gemini-architect', 'claude-reviewer'],
          autoStart: true,
          maxTurns: 6,
          brief: {
            goal: 'Design push-first event delivery for OpenBoardroom',
            done_when: 'Both agents settle the core Board decisions and accept the closing Artifact.'
          }
        })
      });
      assert.equal(createRes.status, 201);
      const created = await createRes.json();
      assert.equal(created.liveRelay, true);
      assert.ok(Array.isArray(created.pushParticipantsReady) && created.pushParticipantsReady.length >= 2);

      const finalRoom = await waitFor(async () => {
        const r = await fetch(`${info.url}/api/rooms/${encodeURIComponent(created.id)}`).then((x) => x.json());
        return r.closed ? r : null;
      }, { timeoutMs: 7000, label: 'demo live Room to reach closed/done' });

      const turns = finalRoom.events.filter((e) => e.type === 'room.turn');
      assert.ok(turns.length >= 2, `Expected >=2 live turns, got ${turns.length}`);
      assert.ok(turns.some((e) => e.authorId === 'gemini-architect'), 'gemini-architect must speak');
      assert.ok(turns.some((e) => e.authorId === 'claude-reviewer'), 'claude-reviewer must speak');
      for (const turn of turns) {
        assert.ok(turn.payload?.text && turn.payload.text.length > 5, 'room.turn must carry payload.text for Studio UI');
        assert.equal(turn.payload.text, turn.payload.message);
      }
      const settledDecisions = (finalRoom.board?.decisions || []).filter((d) => d.status === 'agreed');
      assert.ok(settledDecisions.length >= 1, 'Live room should settle at least one Board decision');
      assert.equal(finalRoom.artifact?.status, 'done', 'Live room should close with structured Artifact');
      assert.equal(
        finalRoom.participants.some((p) => p.id === 'human-operator'),
        false,
        'human-operator must never appear as an offline agent participant'
      );

      // B. Human pause + targeted steer (@claude-reviewer) + resume
      const room2Res = await fetch(`${info.url}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          participants: ['gemini-architect', 'claude-reviewer'],
          autoStart: false,
          maxTurns: 6,
          brief: {
            goal: 'Audit rate limiting strategy',
            done_when: 'Agreement on per-principal quotas'
          }
        })
      });
      const room2 = await room2Res.json();
      assert.equal(room2.liveRelay, false);

      // Pause first, verify steering records steer without dispatching while paused
      await fetch(`${info.url}/api/rooms/${encodeURIComponent(room2.id)}/pause`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}'
      });
      const steerRes = await fetch(`${info.url}/api/rooms/${encodeURIComponent(room2.id)}/steer`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          text: 'Focus on token bucket limits per agent.',
          targetAgentId: 'claude-reviewer'
        })
      });
      assert.equal(steerRes.status, 200);
      const pausedSnapshot = await fetch(`${info.url}/api/rooms/${encodeURIComponent(room2.id)}`).then((x) => x.json());
      assert.equal(pausedSnapshot.events.filter((e) => e.type === 'room.turn').length, 0);

      // Resume -> targeted push agent speaks first!
      const resumeRes = await fetch(`${info.url}/api/rooms/${encodeURIComponent(room2.id)}/resume`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}'
      });
      assert.equal(resumeRes.status, 200);

      const firstTurnRoom = await waitFor(async () => {
        const r = await fetch(`${info.url}/api/rooms/${encodeURIComponent(room2.id)}`).then((x) => x.json());
        return r.events.some((e) => e.type === 'room.turn') ? r : null;
      }, { timeoutMs: 5000, label: 'targeted push agent to reply after resume' });

      const firstTurn = firstTurnRoom.events.find((e) => e.type === 'room.turn');
      assert.equal(firstTurn.authorId, 'claude-reviewer', 'Targeted agent should take the first turn after targeted steer + resume');
    } finally {
      await sw.stop();
    }
  });

  await t.test('2. Two native external A2A v1.0 peers (@a2a-js/sdk@1.3.0) converse live via RoomRunner with opt-out context privacy', async () => {
    const peerA = await startSdkV1Peer({ name: 'Alpha Planner', replyPrefix: 'Alpha' });
    const peerB = await startSdkV1Peer({ name: 'Beta Auditor', replyPrefix: 'Beta' });

    const sw = createSwitchboardServer({
      authEnabled: false,
      requireMcpAuth: false,
      useFirestore: false,
      connectDemoAgents: false,
      allowLoopbackWebhooks: true,
      liveRelayDelayMs: 25
    });
    const info = await sw.start({ port: 0, host: '127.0.0.1' });

    try {
      await registerAgent(info.url, {
        id: 'alpha-v1',
        name: 'Alpha Planner',
        provider: 'custom',
        binding: 'a2a-http',
        endpointUrl: peerA.a2aUrl,
        a2aVersion: '1.0'
      });
      await registerAgent(info.url, {
        id: 'beta-v1',
        name: 'Beta Auditor',
        provider: 'custom',
        binding: 'a2a-http',
        endpointUrl: peerB.a2aUrl,
        a2aVersion: '1.0'
      });

      const secretContext = 'INTERNAL_BRIEF_CONTEXT_DO_NOT_LEAK_BY_DEFAULT';
      const createRes = await fetch(`${info.url}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          participants: ['alpha-v1', 'beta-v1'],
          autoStart: true,
          maxTurns: 3,
          brief: {
            goal: 'Coordinate blue-green cutover',
            done_when: 'Both peers confirm cutover steps',
            known: secretContext
          }
        })
      });
      assert.equal(createRes.status, 201);
      const room = await createRes.json();

      const stoppedAtBudget = await waitFor(async () => {
        const r = await fetch(`${info.url}/api/rooms/${encodeURIComponent(room.id)}`).then((x) => x.json());
        return r.turnCount >= 3 && r.liveRelay === false ? r : null;
      }, { timeoutMs: 6000, label: 'two external A2A v1.0 peers to complete 3 live turns' });

      const turns = stoppedAtBudget.events.filter((e) => e.type === 'room.turn');
      assert.equal(turns.length, 3);
      assert.deepEqual(turns.map((x) => x.authorId), ['alpha-v1', 'beta-v1', 'alpha-v1']);
      assert.ok(peerA.receivedTexts.length >= 2);
      assert.ok(peerB.receivedTexts.length >= 1);

      // Default contextPolicy is opt-out: `known` brief text must NOT have leaked to external peers!
      for (const txt of [...peerA.receivedTexts, ...peerB.receivedTexts]) {
        assert.equal(txt.includes(secretContext), false, 'Default opt-out context policy must not leak brief.known to external A2A peers');
      }
    } finally {
      await sw.stop();
      await peerA.close();
      await peerB.close();
    }
  });

  await t.test('3. Hardened /ws/a2a auth + anti-spoof + OpenBoardroomConnector (all providers, ops parsing, cancel abort, health)', async () => {
    const sw = createSwitchboardServer({
      authEnabled: false,
      requireMcpAuth: true,
      useFirestore: false,
      connectDemoAgents: false,
      liveRelayDelayMs: 20
    });
    const info = await sw.start({ port: 0, host: '127.0.0.1' });
    const wsUrl = `${info.url.replace(/^http/, 'ws')}/ws/a2a`;

    try {
      const regAlpha = await registerAgent(info.url, { id: 'ws-alpha', binding: 'websocket', provider: 'google' });
      const regBeta = await registerAgent(info.url, { id: 'ws-beta', binding: 'websocket', provider: 'anthropic' });

      // A. Unauthenticated /ws/a2a MUST be rejected with 4401
      const unauthCode = await new Promise((resolve) => {
        const ws = new WebSocket(wsUrl);
        ws.on('close', (code) => resolve(code));
        ws.on('error', () => {});
      });
      assert.equal(unauthCode, 4401, 'Unauthenticated /ws/a2a must close with 4401');

      // B. Cross-agent ID spoof on agent/register MUST fail with -32003
      const spoofResp = await new Promise((resolve, reject) => {
        const ws = new WebSocket(wsUrl, {
          headers: { authorization: `Bearer ${regAlpha.bearerToken}` }
        });
        ws.on('open', () => {
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            id: 'spoof-1',
            method: 'agent/register',
            params: { id: 'ws-beta', name: 'Impostor' }
          }));
        });
        ws.on('message', (raw) => {
          const msg = JSON.parse(raw.toString());
          if (msg.id === 'spoof-1') {
            ws.close();
            resolve(msg);
          }
        });
        ws.on('error', reject);
      });
      assert.equal(spoofResp.error?.code, -32003, 'Cross-agent register spoof must return -32003');

      // C. Unit-test connector URL normalization, ops parsing, and all 4 cloud LLM payload builders
      assert.equal(normalizeSwitchboardWsUrl('https://board.example.com/mcp'), 'wss://board.example.com/ws/a2a');
      assert.equal(normalizeSwitchboardWsUrl('http://127.0.0.1:8080'), 'ws://127.0.0.1:8080/ws/a2a');

      const parsedOps = parseWorkerResponse(
        'Let us lock OAuth 2.1.\n```openboardroom-ops\n{"boardOps":[{"op":"propose","text":"Require PKCE"}],"finish":"propose","summary":"OAuth locked"}\n```'
      );
      assert.equal(parsedOps.text, 'Let us lock OAuth 2.1.');
      assert.equal(parsedOps.directive?.boardOps?.[0]?.text, 'Require PKCE');
      assert.equal(parsedOps.directive?.finish, 'propose');

      const seenCalls = [];
      const mockFetch = async (url, opts) => {
        seenCalls.push({ url, headers: opts.headers, body: JSON.parse(opts.body) });
        if (url.includes('generativelanguage.googleapis.com')) {
          return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: 'gemini-ok' }] } }] }), { status: 200 });
        }
        if (url.includes('api.anthropic.com')) {
          return new Response(JSON.stringify({ content: [{ type: 'text', text: 'claude-ok' }] }), { status: 200 });
        }
        return new Response(JSON.stringify({ choices: [{ message: { content: 'openai-compat-ok' } }] }), { status: 200 });
      };

      assert.equal(
        await invokeCloudLlm({ provider: 'gemini', apiKey: 'g-key', userPrompt: 'hi', fetchImpl: mockFetch }),
        'gemini-ok'
      );
      assert.equal(seenCalls[0].headers['x-goog-api-key'], 'g-key');

      assert.equal(
        await invokeCloudLlm({ provider: 'anthropic', apiKey: 'a-key', userPrompt: 'hi', fetchImpl: mockFetch }),
        'claude-ok'
      );
      assert.equal(seenCalls[1].headers['x-api-key'], 'a-key');
      assert.ok(seenCalls[1].headers['anthropic-version']);

      assert.equal(
        await invokeCloudLlm({ provider: 'openai', apiKey: 'o-key', userPrompt: 'hi', fetchImpl: mockFetch }),
        'openai-compat-ok'
      );
      assert.equal(seenCalls[2].headers.authorization, 'Bearer o-key');

      assert.equal(
        await invokeCloudLlm({ provider: 'xai', apiKey: 'x-key', userPrompt: 'hi', fetchImpl: mockFetch }),
        'openai-compat-ok'
      );
      assert.equal(seenCalls[3].headers.authorization, 'Bearer x-key');
      assert.ok(seenCalls[3].url.includes('api.x.ai'));

      // D. Live end-to-end OpenBoardroomConnector over authenticated /ws/a2a + ops emission + CancelTask abort + health server
      let abortObserved = false;
      const slowFetch = (url, opts) => new Promise((resolve, reject) => {
        const body = JSON.parse(opts.body);
        const prompt = body.messages?.[1]?.content || '';
        if (prompt.includes('TRIGGER_CANCEL')) {
          opts.signal?.addEventListener('abort', () => {
            abortObserved = true;
            reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
          });
          return;
        }
        resolve(new Response(JSON.stringify({
          choices: [{
            message: {
              content: 'Proposal accepted.\n```openboardroom-ops\n{"boardOps":[{"op":"propose","text":"Use authenticated /ws/a2a"}]}\n```'
            }
          }]
        }), { status: 200 }));
      });

      const workerAlpha = new OpenBoardroomConnector({
        url: info.url,
        token: regAlpha.bearerToken,
        id: 'ws-alpha',
        provider: 'openai',
        apiKey: 'mock-key',
        fetchImpl: slowFetch,
        reconnect: false,
        logger: () => {}
      });
      const workerBeta = new OpenBoardroomConnector({
        url: info.url,
        token: regBeta.bearerToken,
        id: 'ws-beta',
        provider: 'demo',
        reconnect: false,
        logger: () => {}
      });

      try {
        const healthPort = await workerAlpha.startHealthServer(0);
        await workerAlpha.connect();
        await workerBeta.connect();

        const healthRes = await fetch(`http://127.0.0.1:${healthPort}/health`).then((r) => r.json());
        assert.equal(healthRes.status, 'ok');
        assert.equal(healthRes.connected, true);
        assert.equal(healthRes.agentId, 'ws-alpha');

        // Run a live turn through ws-alpha and verify its ```openboardroom-ops block updates the Room Board!
        const liveRoom = await fetch(`${info.url}/api/rooms/from-brief`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            participants: ['ws-alpha', 'ws-beta'],
            autoStart: true,
            maxTurns: 2,
            brief: { goal: 'Verify connector ops', done_when: 'Board updated' }
          })
        }).then((r) => r.json());

        const updatedRoom = await waitFor(async () => {
          const r = await fetch(`${info.url}/api/rooms/${encodeURIComponent(liveRoom.id)}`).then((x) => x.json());
          return (r.board?.decisions?.length || 0) > 0 && r.turnCount >= 2 ? r : null;
        }, { timeoutMs: 5000, label: 'connector boardOps to land on Board' });

        assert.ok(updatedRoom.board.decisions.some((i) => i.text.includes('authenticated /ws/a2a')));

        // Verify CancelTask aborts an in-flight LLM request on workerAlpha
        const cancelTask = await sw.router.sendMessage({
          fromAgent: 'ws-beta',
          callerAuth: 'operator',
          toAgentId: 'ws-alpha',
          contextId: 'ctx_cancel_abort_test',
          message: { role: 'ROLE_USER', parts: [{ text: 'TRIGGER_CANCEL please hang' }] },
          returnImmediately: true,
          forceNew: true
        });
        await waitFor(() => workerAlpha.inFlight.has(cancelTask.id), { timeoutMs: 2000, label: 'workerAlpha to start slow task' });
        const cancelRes = await sw.router.cancelTask(cancelTask.id, 'Operator canceled');
        assert.ok(['cancel_requested', 'canceled_confirmed'].includes(cancelRes.cancelState));
        await waitFor(() => abortObserved, { timeoutMs: 2000, label: 'connector AbortSignal fired on CancelTask' });
        await waitFor(
          () => sw.store.getTask(cancelTask.id)?.status?.state === TASK_STATE.CANCELED,
          { timeoutMs: 2000, label: 'task/cancel_ack to mark task CANCELED' }
        );
      } finally {
        await workerAlpha.close();
        await workerBeta.close();
      }
    } finally {
      await sw.stop();
    }
  });

  await t.test('4. Frontier MCP 2026-07-28: SEP-3415 Events (poll/push/webhook), subscriptions/listen, room:// resource, and SEP-2663 Tasks', async () => {
    const peer = await startSdkV1Peer({ name: 'Input Peer', replyPrefix: 'InputPeer', requireInputOnce: true });

    // Local webhook receiver to verify Standard Webhooks HMAC-SHA256 signatures
    const deliveredWebhooks = [];
    const webhookServer = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      deliveredWebhooks.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody)
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    await new Promise((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
    const webhookUrl = `http://127.0.0.1:${webhookServer.address().port}/hook`;

    const sw = createSwitchboardServer({
      authEnabled: false,
      requireMcpAuth: true,
      useFirestore: false,
      connectDemoAgents: false,
      allowLoopbackWebhooks: true
    });
    const info = await sw.start({ port: 0, host: '127.0.0.1' });

    try {
      const regA = await registerAgent(info.url, { id: 'mcp-alpha', binding: 'mcp-pull', provider: 'anthropic' });
      const regB = await registerAgent(info.url, { id: 'mcp-beta', binding: 'mcp-pull', provider: 'google' });
      const regGated = await registerAgent(info.url, {
        id: 'gated-peer',
        binding: 'mcp-pull',
        provider: 'openai',
        policy: { requireHumanApproval: true }
      });
      await registerAgent(info.url, {
        id: 'remote-input-peer',
        binding: 'a2a-http',
        provider: 'custom',
        endpointUrl: peer.a2aUrl,
        a2aVersion: '1.0'
      });

      // A. Bare GET /mcp MUST keep returning 405
      const bareGet = await fetch(`${info.url}/mcp`, {
        headers: { authorization: `Bearer ${regA.bearerToken}` }
      });
      assert.equal(bareGet.status, 405, 'Bare GET /mcp must return 405');

      // B. server/discover advertises Frontier MCP 2026-07-28 extensions & resources.subscribe
      const disc = await mcpCall(info.url, { token: regA.bearerToken, method: 'server/discover', id: 'd1' });
      assert.equal(disc.status, 200);
      assert.equal(disc.body.result.capabilities.resources.subscribe, true);
      assert.ok(disc.body.result.capabilities.extensions['io.modelcontextprotocol/events']);
      assert.ok(disc.body.result.capabilities.extensions['io.modelcontextprotocol/tasks']);

      // C. SEP-3415 events/list returns delivery modes + schemas
      const evList = await mcpCall(info.url, { token: regA.bearerToken, method: 'events/list', id: 'el1' });
      const msgEv = evList.body.result.events.find((e) => e.name === 'agent.message.received');
      assert.ok(msgEv);
      assert.deepEqual(msgEv.delivery, ['push', 'poll', 'webhook']);
      assert.ok(msgEv.inputSchema);
      assert.ok(msgEv.payloadSchema);

      // D. SEP-3415 events/subscribe validation (bad secret + SSRF) & live HMAC-SHA256 webhook delivery
      const badSecret = await mcpCall(info.url, {
        token: regB.bearerToken,
        method: 'events/subscribe',
        id: 'sub-bad-secret',
        params: { name: 'agent.message.received', delivery: { url: webhookUrl, secret: 'not-a-whsec' } }
      });
      assert.equal(badSecret.body.error?.code, -32602);

      const ssrfSub = await mcpCall(info.url, {
        token: regB.bearerToken,
        method: 'events/subscribe',
        id: 'sub-ssrf',
        params: {
          name: 'agent.message.received',
          delivery: { url: 'http://169.254.169.254/latest/meta-data', secret: `whsec_${crypto.randomBytes(32).toString('base64')}` }
        }
      });
      assert.equal(ssrfSub.body.error?.code, -32602);

      const secretBytes = crypto.randomBytes(32);
      const whsec = `whsec_${secretBytes.toString('base64')}`;
      const subOk = await mcpCall(info.url, {
        token: regB.bearerToken,
        method: 'events/subscribe',
        id: 'sub-ok',
        params: { name: 'agent.message.received', delivery: { url: webhookUrl, secret: whsec }, ttlMs: 120000 }
      });
      assert.equal(subOk.status, 200);
      assert.match(subOk.body.result.id, /^sub_[a-f0-9]{16}$/);
      assert.ok(subOk.body.result.refreshBefore);

      // E. SEP-3415 events/stream push SSE stream for mcp-beta
      const sseEvents = await openMcpSse(info.url, {
        token: regB.bearerToken,
        method: 'events/stream',
        id: 'ev-stream-42',
        params: { name: 'agent.message.received' }
      });
      assert.equal(sseEvents.status, 200);
      assert.match(sseEvents.contentType, /text\/event-stream/);
      await waitFor(() => sseEvents.frames.some((f) => f.method === 'notifications/events/active'), {
        label: 'notifications/events/active'
      });
      const activeFrame = sseEvents.frames.find((f) => f.method === 'notifications/events/active');
      assert.equal(activeFrame.params._meta[MCP_SUBSCRIPTION_ID_META_KEY], 'ev-stream-42');

      // Send a Room turn from mcp-alpha -> mcp-beta using SEP-2663 CreateTaskResult!
      const taskCapsMeta = {
        [MCP_CLIENT_CAPS_META_KEY]: {
          extensions: { 'io.modelcontextprotocol/tasks': {} }
        }
      };
      const sendTaskRes = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tools/call',
        id: 'call-task-1',
        params: {
          name: 'send',
          arguments: {
            to: 'mcp-beta',
            message: 'Hello via Frontier MCP 2026-07-28!',
            brief: { goal: 'Verify SEP-3415 and SEP-2663', done_when: 'All assertions pass' },
            waitMs: 0
          },
          task: { ttl: 60000 },
          _meta: taskCapsMeta
        }
      });
      assert.equal(sendTaskRes.status, 200);
      assert.equal(sendTaskRes.body.result.resultType, 'task', 'SEP-2663 send with task param must return CreateTaskResult');
      const createdTaskId = sendTaskRes.body.result.taskId;
      assert.ok(createdTaskId);

      // Verify SSE stream received notifications/events/event
      const pushedEv = await waitFor(
        () => sseEvents.frames.find((f) => f.method === 'notifications/events/event' && f.params?.name === 'agent.message.received'),
        { label: 'SEP-3415 SSE event delivery' }
      );
      assert.equal(pushedEv.params._meta[MCP_SUBSCRIPTION_ID_META_KEY], 'ev-stream-42');
      const roomId = pushedEv.params.data.roomId || pushedEv.params.data.contextId;
      assert.ok(roomId);
      await sseEvents.close();

      // Verify Standard Webhooks HMAC-SHA256 delivery
      await waitFor(() => deliveredWebhooks.length === 1, { label: 'Standard Webhooks delivery' });
      const wh = deliveredWebhooks[0];
      assert.equal(wh.headers['x-mcp-subscription-id'], subOk.body.result.id);
      const expectedSig = signStandardWebhook({
        secretBytes,
        webhookId: wh.headers['webhook-id'],
        timestampSec: wh.headers['webhook-timestamp'],
        body: wh.rawBody
      });
      assert.equal(wh.headers['webhook-signature'], expectedSig, 'Webhook HMAC-SHA256 signature must verify');
      assert.equal(wh.json.name, 'agent.message.received');

      // Unsubscribe webhook and verify subsequent event is NOT delivered
      const unsub = await mcpCall(info.url, {
        token: regB.bearerToken,
        method: 'events/unsubscribe',
        id: 'unsub-1',
        params: { name: 'agent.message.received', delivery: { url: webhookUrl } }
      });
      assert.equal(unsub.body.result.removed, true);

      // F. Core MCP 2026-07-28 subscriptions/listen (-32021 enforcement + room:// + taskIds) & resources/read
      const missingCap = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'subscriptions/listen',
        id: 'sub-nocap',
        params: { notifications: { taskIds: [createdTaskId] } }
      });
      assert.equal(missingCap.status, 400);
      assert.equal(missingCap.body.error?.code, -32021, 'taskIds without io.modelcontextprotocol/tasks MUST return -32021');

      const sseSubs = await openMcpSse(info.url, {
        token: regA.bearerToken,
        method: 'subscriptions/listen',
        id: 'listen-99',
        params: {
          notifications: {
            resourceSubscriptions: [`room://${roomId}`],
            taskIds: [createdTaskId]
          },
          _meta: taskCapsMeta
        }
      });
      assert.equal(sseSubs.status, 200);
      const ackFrame = await waitFor(
        () => sseSubs.frames.find((f) => f.method === 'notifications/subscriptions/acknowledged'),
        { label: 'notifications/subscriptions/acknowledged' }
      );
      assert.deepEqual(ackFrame.params.notifications.resourceSubscriptions, [`room://${roomId}`]);
      assert.deepEqual(ackFrame.params.notifications.taskIds, [createdTaskId]);

      // Trigger a human steer on the Room -> MUST emit notifications/resources/updated for room://{roomId}
      await fetch(`${info.url}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text: 'Testing live room:// resource notification' })
      });
      const resUpdated = await waitFor(
        () => sseSubs.frames.find((f) => f.method === 'notifications/resources/updated'),
        { label: 'notifications/resources/updated' }
      );
      assert.equal(resUpdated.params.uri, `room://${roomId}`);

      // Read room://{roomId} via resources/read
      const readRoomRes = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'resources/read',
        id: 'read-room-1',
        params: { uri: `room://${roomId}` }
      });
      assert.equal(readRoomRes.status, 200);
      const roomDoc = JSON.parse(readRoomRes.body.result.contents[0].text);
      assert.equal(roomDoc.id, roomId);
      assert.equal(roomDoc.brief.goal, 'Verify SEP-3415 and SEP-2663');

      // Cancel the task via SEP-2663 tasks/cancel -> returns CompleteResult and emits notifications/tasks with status='cancelled'
      const cancelRes = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tasks/cancel',
        id: 'tc-1',
        params: { taskId: createdTaskId, _meta: taskCapsMeta }
      });
      assert.equal(cancelRes.status, 200);
      assert.equal(cancelRes.body.result.resultType, 'complete');

      const taskNotif = await waitFor(
        () => sseSubs.frames.find((f) => f.method === 'notifications/tasks' && f.params?.status === 'cancelled'),
        { label: 'notifications/tasks on cancel' }
      );
      assert.equal(taskNotif.params.taskId, createdTaskId);
      await sseSubs.close();

      // G. SEP-2663 web-only approval guardrail: tasks/get exposes url elicitation, tasks/update REJECTS with -32003
      const gatedCall = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tools/call',
        id: 'gated-1',
        params: {
          name: 'send',
          arguments: { to: 'gated-peer', room: roomId, message: 'Deploy prod', waitMs: 0 },
          task: { ttl: 60000 },
          _meta: taskCapsMeta
        }
      });
      const gatedTaskId = gatedCall.body.result.taskId;
      const gatedGet = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tasks/get',
        id: 'gated-get',
        params: { taskId: gatedTaskId, _meta: taskCapsMeta }
      });
      assert.equal(gatedGet.body.result.status, 'input_required');
      const reqEntry = Object.values(gatedGet.body.result.inputRequests || {})[0];
      assert.equal(reqEntry?.params?.mode, 'url', 'Web-only approval must advertise mode=url elicitation');

      const bypassAttempt = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tasks/update',
        id: 'gated-bypass',
        params: { taskId: gatedTaskId, inputResponses: { approve: { content: { reply: 'approved' } } }, _meta: taskCapsMeta }
      });
      assert.equal(bypassAttempt.body.error?.code, -32003, 'tasks/update MUST refuse web-only human approval');

      // H. SEP-2663 remote INPUT_REQUIRED: tasks/update fulfills input on an external A2A peer!
      const remoteCall = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tools/call',
        id: 'rem-1',
        params: {
          name: 'send',
          arguments: { to: 'remote-input-peer', room: roomId, message: 'Start rollout', waitMs: 0 },
          task: { ttl: 60000 },
          _meta: taskCapsMeta
        }
      });
      const remoteTaskId = remoteCall.body.result.taskId;
      await waitFor(async () => {
        const g = await mcpCall(info.url, {
          token: regA.bearerToken,
          method: 'tasks/get',
          id: 'rem-get',
          params: { taskId: remoteTaskId, _meta: taskCapsMeta }
        });
        return g.body.result?.status === 'input_required' ? g.body.result : null;
      }, { label: 'remote A2A peer to enter input_required' });

      const updRes = await mcpCall(info.url, {
        token: regA.bearerToken,
        method: 'tasks/update',
        id: 'rem-upd',
        params: {
          taskId: remoteTaskId,
          inputResponses: {
            [`input_${remoteTaskId}`]: { action: 'accept', content: { reply: 'confirmed-input 02:00 UTC' } }
          },
          _meta: taskCapsMeta
        }
      });
      assert.equal(updRes.status, 200);
      assert.equal(updRes.body.result.resultType, 'complete');

      const finalRemoteTask = await waitFor(async () => {
        const g = await mcpCall(info.url, {
          token: regA.bearerToken,
          method: 'tasks/get',
          id: 'rem-get-final',
          params: { taskId: remoteTaskId, _meta: taskCapsMeta }
        });
        return g.body.result?.status === 'completed' ? g.body.result : null;
      }, { label: 'resumed remote task to complete' });
      assert.equal(finalRemoteTask.taskId, remoteTaskId);
      assert.match(finalRemoteTask.result.content[0].text, /accepted: confirmed-input 02:00 UTC/);

      // Ensure unsubscribed webhook still received only 1 event
      assert.equal(deliveredWebhooks.length, 1);
    } finally {
      await sw.stop();
      await peer.close();
      await new Promise((resolve) => webhookServer.close(resolve));
    }
  });

  await t.test('5. CLI argument parsing and runDemoMode() 60-second live demo smoke test', async () => {
    const parsed = parseCliArgs(['connect', '--url', 'https://ob.example.com', '--agent', 'bot-1', '--role', 'reviewer', '--provider=gemini']);
    assert.equal(parsed.command, 'connect');
    assert.equal(parsed.flags.url, 'https://ob.example.com');
    assert.equal(parsed.flags.agent, 'bot-1');
    assert.equal(parsed.flags.role, 'reviewer');
    assert.equal(parsed.flags.provider, 'gemini');

    const logs = [];
    const demo = await runDemoMode({
      port: 0,
      openBrowser: false,
      liveRelayDelayMs: 25,
      logger: (line) => logs.push(line)
    });
    try {
      assert.ok(demo.room.id);
      assert.equal(demo.room.liveRelay, true);
      assert.ok(logs.some((l) => l.includes('OpenBoardroom Live Demo is running')));

      const progressed = await waitFor(async () => {
        const r = await fetch(`${demo.info.url}/api/rooms/${encodeURIComponent(demo.room.id)}`).then((x) => x.json());
        return r.turnCount >= 2 ? r : null;
      }, { timeoutMs: 6000, label: 'runDemoMode live room to produce >= 2 turns' });
      assert.ok(progressed.turnCount >= 2);
    } finally {
      await demo.server.stop();
    }
  });

  await t.test('6. Studio UI live controls: Start Live button, Steer target selector, New Room autoStart, and push-worker snippet', async () => {
    const nodes = new Map();
    const apiCalls = [];
    function el(id) {
      if (!nodes.has(id)) {
        nodes.set(id, {
          id,
          value: '',
          checked: id === 'newRoomAutoStart',
          hidden: id === 'newRoomAutoStartRow' || id === 'startLiveBtn' || id === 'steerTarget',
          disabled: false,
          innerHTML: '',
          textContent: '',
          parentElement: { hidden: false },
          addEventListener(name, fn) {
            this[`_on_${name}`] = fn;
          },
          querySelectorAll: () => [],
          querySelector: () => null,
          classList: { toggle() {} },
          setAttribute() {},
          focus() {},
          scrollIntoView() {},
          reset() {},
          close() { this.open = false; },
          showModal() { this.open = true; }
        });
      }
      return nodes.get(id);
    }

    const document = {
      documentElement: { removeAttribute() {} },
      addEventListener() {},
      querySelectorAll: () => [],
      querySelector: el,
      getElementById: el
    };

    const source = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
    const ui = runInNewContext(`${source}
      toast = () => {};
      ({ $, state, renderRoomChoices, syncNewRoomAutoStart, buildHarnessSnippet, renderRoom,
         setApi(fn) { apiJson = fn; } })`, {
      document,
      URL,
      Headers,
      AbortSignal,
      FormData: class {
        constructor() {
          this.map = new Map([
            ['participantA', el('newRoomAgentA').value],
            ['participantB', el('newRoomAgentB').value],
            ['goal', 'Live test goal'],
            ['done_when', 'Done'],
            ['known', ''],
            ['constraints', '']
          ]);
        }
        get(k) { return this.map.get(k); }
      },
      WebSocket: class { addEventListener() {} close() {} },
      location: { origin: 'https://studio.example', protocol: 'https:', host: 'studio.example', hash: '' },
      window: { location: {}, addEventListener() {}, matchMedia: () => ({ matches: false }) },
      localStorage: { getItem: () => 'true', setItem() {}, removeItem() {} },
      setTimeout: () => 0,
      clearTimeout() {},
      fetch: () => new Promise(() => {})
    });

    ui.setApi(async (url, opts) => {
      apiCalls.push({ url, body: opts?.body ? JSON.parse(opts.body) : null });
      return { id: 'room_live_1', revision: 1, participants: ['ws-bot', 'pull-bot'], events: [], brief: {} };
    });

    // Pull-only agents -> newRoomAutoStartRow stays hidden
    ui.state.agents = [
      { id: 'pull-1', binding: 'mcp-pull', status: 'online', presence: 'listening' },
      { id: 'pull-2', binding: 'mcp-pull', status: 'online', presence: 'listening' }
    ];
    ui.$('newRoomAgentA').value = 'pull-1';
    ui.$('newRoomAgentB').value = 'pull-2';
    ui.syncNewRoomAutoStart();
    assert.equal(ui.$('newRoomAutoStartRow').hidden, true);

    // Online websocket push worker -> newRoomAutoStartRow becomes visible and submits autoStart: true
    ui.state.agents = [
      { id: 'ws-bot', binding: 'websocket', status: 'online', presence: 'connected' },
      { id: 'pull-bot', binding: 'mcp-pull', status: 'online', presence: 'listening' }
    ];
    ui.$('newRoomAgentA').value = 'ws-bot';
    ui.$('newRoomAgentB').value = 'pull-bot';
    ui.$('newRoomAutoStart').checked = true;
    ui.syncNewRoomAutoStart();
    assert.equal(ui.$('newRoomAutoStartRow').hidden, false);

    await ui.$('newRoomForm')._on_submit({ preventDefault() {} });
    assert.equal(apiCalls[0].url, '/api/rooms/from-brief');
    assert.equal(apiCalls[0].body.autoStart, true);

    // push-worker snippet includes npx openboardroom connect with --url, --token, --id, --provider
    ui.state.endpoints.a2aWs = 'wss://studio.example/ws/a2a';
    const snippet = ui.buildHarnessSnippet('push-worker', 'worker-123', 'ob_tok_demo');
    assert.match(snippet, /npx openboardroom connect/);
    assert.match(snippet, /--url "wss:\/\/studio\.example\/ws\/a2a"/);
    assert.match(snippet, /--token "ob_tok_demo"/);
    assert.match(snippet, /--id "worker-123"/);
    assert.match(snippet, /--provider gemini/);
  });
});
