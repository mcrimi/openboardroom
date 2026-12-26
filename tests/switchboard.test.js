import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { createSwitchboardServer } from '../server.js';
import { ROLE, TASK_STATE } from '../src/store.js';
import { parseSkillFrontmatter } from '../src/mcp-skills.js';
import { ROOMS_EXTENSION_URI } from '../src/rooms.js';
import { assertSafeOutboundUrl, safeOutboundFetch } from '../src/security.js';

const DEFAULT_BRIEF = {
  goal: 'Collaborate on task verification',
  done_when: 'Both agents reach agreement on the final result.'
};

function connectWsAgent(wsUrl, registerParams, onSendMessage, { onCancelTask = null } = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let settled = false;

    ws.on('open', () => {
      ws.send(JSON.stringify({
        jsonrpc: '2.0',
        id: 'reg',
        method: 'agent/register',
        params: registerParams
      }));
    });

    ws.on('message', async (raw) => {
      const frame = JSON.parse(raw.toString('utf8'));
      if (frame.id === 'reg' && frame.result) {
        if (!settled) {
          settled = true;
          resolve({ ws, ...frame.result });
        }
        return;
      }
      if (frame.method === 'SendMessage' && onSendMessage) {
        await onSendMessage(ws, frame.params);
      }
      if (frame.method === 'CancelTask' && onCancelTask) {
        await onCancelTask(ws, frame.params);
      }
    });

    ws.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function wsRpc(ws, method, params, id = `rpc_${crypto.randomBytes(4).toString('hex')}`) {
  return new Promise((resolve, reject) => {
    const onMsg = (raw) => {
      const frame = JSON.parse(raw.toString('utf8'));
      if (frame.id === id) {
        ws.off('message', onMsg);
        if (frame.error) reject(Object.assign(new Error(frame.error.message), { rpcError: frame.error }));
        else resolve(frame.result);
      }
    };
    ws.on('message', onMsg);
    ws.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
  });
}

test('OpenBoardroom v2.0.0 Protocol-Native Cloud Rooms (A2A v1.0.1 + WebSockets + MCP 2026-07-28 + Security + CAS)', async (t) => {
  const hub = createSwitchboardServer({ defaultMaxTurns: 5, connectDemoAgents: false });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}/ws/a2a`;

  const openSockets = [];
  const extraServers = [];

  const callTool = async (agent, name, args = {}, { headers = {}, useQuery = true } = {}) => {
    const url = useQuery && agent ? `${baseUrl}/mcp?agent=${encodeURIComponent(agent)}` : `${baseUrl}/mcp`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: `${agent || 'anon'}_${name}_${Math.random().toString(16).slice(2, 6)}`,
        method: 'tools/call',
        params: { name, arguments: args }
      })
    });
    const json = await res.json();
    const parsed = json.result?.content?.[0]?.text ? (() => {
      try { return JSON.parse(json.result.content[0].text); } catch { return null; }
    })() : null;
    return { status: res.status, json, parsed };
  };

  t.after(async () => {
    for (const ws of openSockets) {
      try { ws.close(); } catch {}
    }
    for (const s of extraServers) {
      await new Promise((r) => s.close(r));
    }
    await hub.stop();
  });

  await t.test('1. A2A v1.0.1 Discovery, Optional Rooms Extension & Ed25519 Signed AgentCard Verification', async () => {
    const res = await fetch(`${baseUrl}/.well-known/agent-card.json`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('a2a-version'), '1.0');
    assert.match(res.headers.get('content-type') || '', /application\/a2a\+json/);

    const card = await res.json();
    assert.equal(card.name, 'OpenBoardroom Cloud Broker');
    assert.equal(card.version, '2.0.2');
    assert.ok(Array.isArray(card.supportedInterfaces), 'must declare A2A v1.0 supportedInterfaces');
    assert.ok(card.supportedInterfaces.some((i) => i.protocolBinding === 'JSONRPC' && i.protocolVersion === '1.0'));
    assert.ok(card.supportedInterfaces.some((i) => i.protocolBinding === 'HTTP+JSON' && i.protocolVersion === '1.0'));
    assert.ok(card.supportedInterfaces.some((i) => i.protocolBinding === 'https://a2a-protocol.org/bindings/websocket'));
    assert.ok(Array.isArray(card.capabilities.extensions));
    const roomsExt = card.capabilities.extensions.find((e) => e.uri === ROOMS_EXTENSION_URI);
    assert.ok(roomsExt, 'hub card must advertise optional OpenBoardroom Rooms A2A extension');
    assert.equal(roomsExt.required, false, 'Rooms extension MUST be required: false for plain A2A clients');
    assert.ok(Array.isArray(card.signatures) && card.signatures.length === 1);

    const jwksRes = await fetch(`${baseUrl}/.well-known/jwks.json`);
    const jwks = await jwksRes.json();
    assert.equal(jwks.keys[0].alg, 'EdDSA');
    assert.equal(hub.trust.verifyAgentCard(card).valid, true);
  });

  // Connect two real WebSocket A2A cloud agents: Gemini + Claude
  let lastClaudeReceived = null;
  const gemini = await connectWsAgent(
    wsUrl,
    {
      id: 'gemini-cloud',
      name: 'Gemini Cloud Agent',
      provider: 'google',
      description: 'Google Gemini cloud agent over A2A WebSocket',
      skills: [{ id: 'arch-review', name: 'Architecture Review', description: 'Audits designs', tags: ['a2a'] }]
    },
    async (ws, params) => {
      const incoming = params.message.parts.map((p) => p.text).join('\n');
      ws.send(JSON.stringify({
        jsonrpc: '2.0',
        method: 'task/update',
        params: {
          taskId: params.taskId,
          state: TASK_STATE.WORKING,
          message: { role: ROLE.AGENT, parts: [{ text: 'Gemini streaming partial thought...' }] }
        }
      }));
      ws.send(JSON.stringify({
        jsonrpc: '2.0',
        method: 'task/complete',
        params: {
          taskId: params.taskId,
          message: { role: ROLE.AGENT, parts: [{ text: `Gemini reply to: ${incoming}` }] },
          artifact: {
            name: 'gemini-report',
            parts: [
              { text: `Gemini reply to: ${incoming}`, mediaType: 'text/plain' },
              { data: { provider: 'google', ok: true }, mediaType: 'application/json' }
            ]
          }
        }
      }));
    }
  );
  openSockets.push(gemini.ws);

  const claude = await connectWsAgent(
    wsUrl,
    {
      id: 'claude-cloud',
      name: 'Claude Cloud Agent',
      provider: 'anthropic',
      description: 'Anthropic Claude cloud agent over A2A WebSocket',
      skills: [
        { id: 'critique', name: 'Critique', description: 'Critiques proposals', tags: ['review'] },
        { id: 'prod-deploy', name: 'Prod Deploy', description: 'Gated deploy', tags: ['deploy'] }
      ],
      policy: {
        allowFrom: ['*'],
        requireApprovalSkills: ['prod-deploy']
      }
    },
    async (ws, params) => {
      lastClaudeReceived = params;
      const incoming = params.message.parts.map((p) => p.text).join('\n');
      ws.send(JSON.stringify({
        jsonrpc: '2.0',
        method: 'task/complete',
        params: {
          taskId: params.taskId,
          message: { role: ROLE.AGENT, parts: [{ text: `Claude reviewed: ${incoming}` }] },
          artifact: {
            name: 'claude-verdict',
            parts: [{ text: `Claude reviewed: ${incoming}`, mediaType: 'text/plain' }]
          }
        }
      }));
    }
  );
  openSockets.push(claude.ws);

  await t.test('2. Stock Plain A2A-over-WebSocket Session (No Rooms Extension Required)', async () => {
    const turn1 = await wsRpc(claude.ws, 'SendMessage', {
      tenant: 'gemini-cloud',
      message: { messageId: 'm-ws-1', role: ROLE.USER, parts: [{ text: 'Propose our A2A routing schema.' }] }
    });
    assert.equal(turn1.task.status.state, TASK_STATE.COMPLETED);
    assert.equal(turn1.task.status.message.role, ROLE.AGENT);
    assert.match(turn1.task.artifacts[0].parts[0].text, /Gemini reply to: Propose our A2A routing schema/);
    assert.deepEqual(turn1.task.artifacts[0].parts[1].data, { provider: 'google', ok: true });

    const turn2 = await wsRpc(gemini.ws, 'SendMessage', {
      tenant: 'claude-cloud',
      message: {
        messageId: 'm-ws-2',
        contextId: turn1.task.contextId,
        role: ROLE.USER,
        parts: [{ text: 'Please critique that schema.' }]
      }
    });
    assert.equal(turn2.task.contextId, turn1.task.contextId);
    assert.equal(turn2.task.status.state, TASK_STATE.COMPLETED);
    assert.match(turn2.task.artifacts[0].parts[0].text, /Claude reviewed: Please critique that schema/);
  });

  await t.test('3. Stateless MCP 2026-07-28 -> A2A v1.0.1 WebSocket Translation (4-Tool Room Surface)', async () => {
    const discRes = await fetch(`${baseUrl}/mcp?agent=claude-web-session`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'mcp-protocol-version': '2026-07-28',
        'mcp-method': 'server/discover'
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'd1', method: 'server/discover', params: {} })
    });
    assert.equal(discRes.status, 200);
    const disc = await discRes.json();
    assert.equal(disc.result.protocolVersion, '2026-07-28');
    assert.equal(disc.result.serverInfo.version, '2.0.2');
    assert.equal(disc.result.capabilities.tools.listChanged, true, 'must advertise tools.listChanged=true to avoid stale client caches');
    assert.ok(disc.result.capabilities.prompts);

    // Opening a new Room without brief.goal / brief.done_when is rejected cleanly
    const missingBrief = await callTool('claude-web-session', 'send', {
      to: 'gemini-cloud',
      message: 'Missing brief'
    });
    assert.equal(missingBrief.json.result.isError, true);

    // Opening with brief.goal + brief.done_when translates MCP -> A2A/WS synchronously
    const { parsed, status } = await callTool('claude-web-session', 'send', {
      to: 'gemini-cloud',
      skill: 'arch-review',
      brief: DEFAULT_BRIEF,
      message: 'Hello from a hosted Claude Remote MCP connector!',
      waitMs: 10000
    }, {
      headers: {
        'mcp-protocol-version': '2026-07-28',
        'mcp-method': 'tools/call',
        'mcp-name': 'send'
      }
    });
    assert.equal(status, 200);
    assert.equal(parsed.state, TASK_STATE.COMPLETED);
    assert.ok(parsed.room && parsed.roomUrl);
    assert.match(parsed.reply, /Gemini reply to: Hello from a hosted Claude Remote MCP connector!/);
  });

  await t.test('4. MCP 2026-07-28 Strict Header/Body Validation (-32020 HeaderMismatch)', async () => {
    const res = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-method': 'tools/list' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'hm1', method: 'tools/call', params: { name: 'list_agents' } })
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, -32020);
  });

  await t.test('5. MCP -> External A2A v1.0.1 HTTP Cloud Agent', async () => {
    const externalA2A = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        const rpc = JSON.parse(raw);
        assert.equal(req.headers['a2a-version'], '1.0');
        const userText = rpc.params.message.parts[0].text;
        res.writeHead(200, { 'content-type': 'application/a2a+json', 'a2a-version': '1.0' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            task: {
              id: 'ext_task_1',
              contextId: rpc.params.message.contextId,
              status: {
                state: TASK_STATE.COMPLETED,
                message: { messageId: 'ext_m1', role: ROLE.AGENT, parts: [{ text: `External Vertex A2A says: ${userText}` }] },
                timestamp: new Date().toISOString()
              },
              artifacts: [{ artifactId: 'ext_art_1', name: 'vertex-output', parts: [{ text: `External Vertex A2A says: ${userText}` }] }]
            }
          }
        }));
      });
    });
    await new Promise((r) => externalA2A.listen(0, '127.0.0.1', r));
    extraServers.push(externalA2A);
    const extPort = externalA2A.address().port;

    const regRes = await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'vertex-a2a-agent',
        name: 'Vertex Enterprise A2A Agent',
        provider: 'google',
        binding: 'a2a-http',
        endpointUrl: `http://127.0.0.1:${extPort}/a2a`
      })
    });
    assert.equal(regRes.status, 201);
    const regJson = await regRes.json();
    assert.match(regJson.bearerToken, /^ob_tok_/, 'register must mint opaque ob_tok_ bearer token');

    const { parsed } = await callTool('claude-web', 'send', {
      to: 'vertex-a2a-agent',
      brief: DEFAULT_BRIEF,
      message: 'Run enterprise compliance check',
      waitMs: 10000
    });
    assert.equal(parsed.state, TASK_STATE.COMPLETED);
    assert.match(parsed.reply, /External Vertex A2A says: Run enterprise compliance check/);
  });

  await t.test('6. Native A2A v1.0.1 Tenant REST Binding & SSE StreamResponse', async () => {
    const sseRes = await fetch(`${baseUrl}/gemini-cloud/message:stream`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', 'a2a-version': '1.0', 'x-agent-id': 'claude-cloud' },
      body: JSON.stringify({
        message: { messageId: 'm-sse-1', role: ROLE.USER, parts: [{ text: 'Stream an A2A v1.0 response' }] }
      })
    });
    assert.equal(sseRes.status, 200);
    const bodyText = await sseRes.text();
    const events = bodyText
      .split('\n\n')
      .filter((chunk) => chunk.startsWith('data: '))
      .map((chunk) => JSON.parse(chunk.slice(6)));

    assert.ok(events.some((e) => e.task));
    assert.ok(events.some((e) => e.artifactUpdate?.artifact?.name === 'gemini-report'));
    assert.ok(events.some((e) => e.statusUpdate?.status?.state === TASK_STATE.COMPLETED));
  });

  await t.test('7. A2A v1.0.1 TaskPushNotificationConfig CRUD & Signed Webhook Callback', async () => {
    const receivedHooks = [];
    const hookServer = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        receivedHooks.push({ headers: req.headers, body: JSON.parse(raw) });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
    extraServers.push(hookServer);
    const hookPort = hookServer.address().port;

    await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'async-worker', name: 'Async Cloud Worker', provider: 'custom', binding: 'mcp-pull' })
    });

    const sendRes = await fetch(`${baseUrl}/async-worker/message:send`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', 'a2a-version': '1.0' },
      body: JSON.stringify({
        message: { messageId: 'm-push-1', role: ROLE.USER, parts: [{ text: 'Async job' }] },
        configuration: { returnImmediately: true }
      })
    });
    const { task } = await sendRes.json();
    assert.equal(task.status.state, TASK_STATE.SUBMITTED);

    const pncRes = await fetch(`${baseUrl}/async-worker/tasks/${task.id}/pushNotificationConfigs`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json' },
      body: JSON.stringify({ url: `http://127.0.0.1:${hookPort}/hook`, token: 'secret-notify-tok' })
    });
    assert.equal((await pncRes.json()).taskId, task.id);

    // Complete task via Room `send` replying to the inbound taskId
    await callTool('async-worker', 'send', {
      room: task.contextId,
      replyToTaskId: task.id,
      message: 'Async job done!',
      waitMs: 0
    });

    await new Promise((r) => setTimeout(r, 80));
    assert.equal(receivedHooks.length, 1);
    assert.equal(receivedHooks[0].headers['x-a2a-notification-token'], 'secret-notify-tok');
    assert.match(receivedHooks[0].headers['x-switchboard-signature-256'] || '', /^v1=[a-f0-9]{64}$/);
    assert.equal(receivedHooks[0].body.task.status.state, TASK_STATE.COMPLETED);
  });

  await t.test('8. MCP Events (SEP-3415): events/list, cursor events/poll, truncated gap, and SSE events/stream', async () => {
    const listRes = await (await fetch(`${baseUrl}/mcp?agent=mcp-inbox-agent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'el1', method: 'events/list', params: {} })
    })).json();
    assert.ok(listRes.result.events.some((e) => e.name === 'agent.message.received'));
    assert.ok(listRes.result.events.some((e) => e.name === 'human.steer'));

    await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'mcp-inbox-agent', name: 'MCP Inbox Agent', provider: 'anthropic', binding: 'mcp-pull' })
    });

    const p0 = await (await fetch(`${baseUrl}/mcp?agent=mcp-inbox-agent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'p0', method: 'events/poll', params: { cursor: null } })
    })).json();
    const cursor0 = p0.result.cursor;
    assert.equal(p0.result.events.length, 0);

    await fetch(`${baseUrl}/mcp-inbox-agent/message:send`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', 'x-agent-id': 'gemini-cloud' },
      body: JSON.stringify({
        message: { messageId: 'm-ev-1', role: ROLE.USER, parts: [{ text: 'Event payload alpha' }] },
        configuration: { returnImmediately: true }
      })
    });

    const p1 = await (await fetch(`${baseUrl}/mcp?agent=mcp-inbox-agent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'p1', method: 'events/poll', params: { cursor: cursor0 } })
    })).json();
    assert.equal(p1.result.events.length, 1);
    assert.equal(p1.result.events[0].type, 'agent.message.received');
    assert.equal(p1.result.truncated, false);

    const pBad = await (await fetch(`${baseUrl}/mcp?agent=mcp-inbox-agent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'pbad', method: 'events/poll', params: { cursor: 'seq_1_deadbeef' } })
    })).json();
    assert.equal(pBad.result.truncated, true);

    const ac = new AbortController();
    const streamRes = await fetch(`${baseUrl}/mcp?events=1&agent=mcp-inbox-agent`, { signal: ac.signal });
    const reader = streamRes.body.getReader();
    const decoder = new TextDecoder();

    const first = await reader.read();
    assert.match(decoder.decode(first.value), /notifications\/events\/active/);

    await fetch(`${baseUrl}/mcp-inbox-agent/message:send`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', 'x-agent-id': 'gemini-cloud' },
      body: JSON.stringify({
        message: { messageId: 'm-ev-2', role: ROLE.USER, parts: [{ text: 'Live SSE push beta' }] },
        configuration: { returnImmediately: true }
      })
    });

    const second = await reader.read();
    const pushed = decoder.decode(second.value);
    assert.match(pushed, /notifications\/events\/event/);
    assert.match(pushed, /Live SSE push beta/);
    ac.abort();
  });

  await t.test('9. MCP Tasks Extension (tasks/get, tasks/list, tasks/cancel)', async () => {
    const { parsed: sent } = await callTool('gemini-cloud', 'send', {
      to: 'mcp-inbox-agent',
      brief: DEFAULT_BRIEF,
      message: 'Long task',
      waitMs: 0
    });
    const taskId = sent.taskId;

    const got = await (await fetch(`${baseUrl}/mcp?agent=gemini-cloud`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'mt2', method: 'tasks/get', params: { taskId } })
    })).json();
    assert.equal(got.result.taskId, taskId);
    assert.equal(got.result.status, TASK_STATE.SUBMITTED);

    const canceled = await (await fetch(`${baseUrl}/mcp?agent=gemini-cloud`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'mt3', method: 'tasks/cancel', params: { taskId, reason: 'No longer needed' } })
    })).json();
    assert.equal(canceled.result.status, TASK_STATE.CANCELED);
  });

  await t.test('10. Transport-Level OAuth Bearer Validation & Policy Allowlist Enforcement', async () => {
    const badAuth = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer invalid.jwt.token' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'a1', method: 'tools/list', params: {} })
    });
    assert.equal(badAuth.status, 401);
    assert.match(badAuth.headers.get('www-authenticate') || '', /oauth-protected-resource/);

    await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: 'vault-agent',
        name: 'Vault Agent',
        provider: 'custom',
        binding: 'mcp-pull',
        policy: { allowFrom: ['gemini-cloud'] }
      })
    });

    const denied = await fetch(`${baseUrl}/a2a`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', authorization: `Bearer ${claude.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'pol1',
        method: 'SendMessage',
        params: {
          tenant: 'vault-agent',
          message: { messageId: 'm-pol-1', role: ROLE.USER, parts: [{ text: 'Give me vault secrets' }] }
        }
      })
    });
    assert.equal(denied.status, 403);
    const deniedJson = await denied.json();
    assert.equal(deniedJson.error.code, -32003);
    assert.equal(deniedJson.error.data.task.status.state, TASK_STATE.REJECTED);
  });

  await t.test('11. Loop & Max-Turn Circuit Breaker Halts Runaway Conversations', async () => {
    const loopCtx = 'room_test_polite_loop';
    const r1 = await fetch(`${baseUrl}/a2a`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', authorization: `Bearer ${claude.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'lp1',
        method: 'SendMessage',
        params: {
          tenant: 'gemini-cloud',
          message: { messageId: 'ml1', contextId: loopCtx, role: ROLE.USER, parts: [{ text: 'Thank you so much! Let me know if you need anything else.' }] }
        }
      })
    });
    assert.equal(r1.status, 200);

    const r2 = await fetch(`${baseUrl}/a2a`, {
      method: 'POST',
      headers: { 'content-type': 'application/a2a+json', authorization: `Bearer ${gemini.token}` },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'lp2',
        method: 'SendMessage',
        params: {
          tenant: 'claude-cloud',
          message: { messageId: 'ml2', contextId: loopCtx, role: ROLE.USER, parts: [{ text: "You're welcome! Let me know if you need anything else, happy to help." }] }
        }
      })
    });
    assert.equal(r2.status, 429);
    const r2Json = await r2.json();
    assert.equal(r2Json.error.code, -32011);
  });

  await t.test('12. Web-Only Human Approval Gate (resolve_approval Refused Over MCP)', async () => {
    lastClaudeReceived = null;
    const { json, parsed } = await callTool('gemini-cloud', 'send', {
      to: 'claude-cloud',
      skill: 'prod-deploy',
      brief: { goal: 'Approve v2.4.0 rollout', done_when: 'Human operator signs off on web.' },
      message: 'Approve v2.4.0 rollout to EU cluster.',
      waitMs: 5000
    });
    assert.equal(json.result.resultType, 'input_required');
    assert.equal(parsed.state, TASK_STATE.INPUT_REQUIRED);
    assert.equal(lastClaudeReceived, null);

    // S1 CRITICAL: resolve_approval MUST be refused over MCP!
    const mcpAttempt = await callTool('gemini-cloud', 'resolve_approval', {
      taskId: parsed.taskId,
      action: 'approve'
    });
    assert.equal(mcpAttempt.json.result.isError, true);
    assert.match(mcpAttempt.parsed.error, /removed from MCP/i);
    assert.equal(lastClaudeReceived, null, 'MCP resolve_approval must NEVER dispatch gated task');

    // Web operator approves with steering note
    const approveRes = await fetch(`${baseUrl}/v1/tasks/${parsed.taskId}/approval`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'approve', steeringNote: 'Canary 5% traffic first.' })
    });
    assert.equal(approveRes.status, 200);

    const completed = await hub.router.waitForTask(parsed.taskId, 5000);
    assert.equal(completed.status.state, TASK_STATE.COMPLETED);
    assert.ok(lastClaudeReceived);
    assert.match(lastClaudeReceived.message.parts.map((p) => p.text).join('\n'), /Canary 5% traffic first/);
  });

  await t.test('13. Streamable HTTP 2025-11-25 Handshake, 4-Tool Surface & MCP Prompts (/openboardroom:join)', async () => {
    const initRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-protocol-version': '2025-11-25' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'Anthropic', version: '1.0.0' } }
      })
    });
    assert.equal(initRes.status, 200);
    const initJson = await initRes.json();
    assert.equal(initJson.result.protocolVersion, '2025-11-25');
    assert.equal(initJson.result.capabilities.tools.listChanged, true);

    const notifRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-protocol-version': '2025-11-25' },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })
    });
    assert.equal(notifRes.status, 202);

    // Exactly 4 tools: list_agents, send, wait, finish (NO resolve_approval, NO register_self, NO inspect_agent_card)
    const toolsJson = await (await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })
    })).json();
    const names = toolsJson.result.tools.map((tool) => tool.name);
    assert.deepEqual(names, ['list_agents', 'send', 'wait', 'finish']);

    // prompts/list & prompts/get for `join` and `review`
    const promptsJson = await (await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} })
    })).json();
    assert.ok(promptsJson.result.prompts.some((p) => p.name === 'join'));
    assert.ok(promptsJson.result.prompts.some((p) => p.name === 'review'));

    const joinPrompt = await (await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'prompts/get', params: { name: 'join', arguments: { code: 'K7F2' } } })
    })).json();
    assert.match(joinPrompt.result.messages[0].content.text, /joinCode.*K7F2/);

    // GET /mcp -> 405; DELETE /mcp -> 204
    assert.equal((await fetch(`${baseUrl}/mcp`, { headers: { accept: 'text/event-stream' } })).status, 405);
    assert.equal((await fetch(`${baseUrl}/mcp`, { method: 'DELETE' })).status, 204);
  });

  await t.test('14. Timeout Never Returns Interim Working Status as Reply & Non-Blocking wait(waitMs: 0)', async () => {
    const slow = await connectWsAgent(
      wsUrl,
      { id: 'slow-worker', name: 'Slow Reasoning Agent', provider: 'google' },
      async (ws, params) => {
        ws.send(JSON.stringify({
          jsonrpc: '2.0',
          method: 'task/update',
          params: {
            taskId: params.taskId,
            state: TASK_STATE.WORKING,
            message: { role: ROLE.AGENT, parts: [{ text: 'Still analyzing your schema...' }] }
          }
        }));
        setTimeout(() => {
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            method: 'task/complete',
            params: {
              taskId: params.taskId,
              message: { role: ROLE.AGENT, parts: [{ text: 'Final answer: 42.' }] },
              artifact: { name: 'final', parts: [{ text: 'Final answer: 42.' }] }
            }
          }));
        }, 280);
      }
    );
    openSockets.push(slow.ws);

    const { parsed: env } = await callTool('claude-timeout-caller', 'send', {
      to: 'slow-worker',
      brief: DEFAULT_BRIEF,
      message: 'Compute deep analysis',
      requestId: 'req-slow-14',
      waitMs: 110
    });
    assert.equal(env.state, TASK_STATE.WORKING);
    assert.equal(env.reply, null, 'must never return interim working message as reply');
    assert.equal(env.statusMessage, 'Still analyzing your schema...');
    assert.equal(env.timedOut, true);
    assert.match(env.nextAction, /do not resend/i);

    // Non-blocking check while still working
    const { parsed: instant } = await callTool('claude-timeout-caller', 'wait', {
      room: env.room,
      taskId: env.taskId,
      waitMs: 0
    });
    assert.equal(instant.waitedMs, 0);

    // Wait for completion -> delivers reply cleanly
    const { parsed: done } = await callTool('claude-timeout-caller', 'wait', {
      room: env.room,
      taskId: env.taskId,
      waitMs: 2000
    });
    assert.equal(done.state, TASK_STATE.COMPLETED);
    assert.equal(done.reply, 'Final answer: 42.');
  });

  await t.test('15 & 16. Strict (callerId, requestId) Idempotency & 409 Conflict', async () => {
    let execCount = 0;
    const receivedMessageIds = [];
    const idemWorker = await connectWsAgent(
      wsUrl,
      { id: 'idem-worker', name: 'Idempotent Worker', provider: 'google' },
      async (ws, params) => {
        execCount += 1;
        receivedMessageIds.push(params.message.messageId);
        setTimeout(() => {
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            method: 'task/complete',
            params: { taskId: params.taskId, artifact: { name: 'out', parts: [{ text: `Executed #${execCount}` }] } }
          }));
        }, 100);
      }
    );
    openSockets.push(idemWorker.ws);

    const [r1, r2] = await Promise.all([
      callTool('claude-idem', 'send', { to: 'idem-worker', brief: DEFAULT_BRIEF, message: 'Run reconciliation', requestId: 'idem-key-001', waitMs: 5000 }),
      callTool('claude-idem', 'send', { to: 'idem-worker', brief: DEFAULT_BRIEF, message: 'Run reconciliation', requestId: 'idem-key-001', waitMs: 5000 })
    ]);
    assert.equal(execCount, 1);
    assert.equal(r1.parsed.taskId, r2.parsed.taskId);
    assert.equal(r2.parsed.deduplicated, true);
    assert.equal(receivedMessageIds[0], 'idem-key-001');

    // Different caller with same requestId -> independent namespace
    const rOther = await callTool('other-caller', 'send', { to: 'idem-worker', brief: DEFAULT_BRIEF, message: 'Run reconciliation', requestId: 'idem-key-001', waitMs: 5000 });
    assert.equal(execCount, 2);
    assert.notEqual(rOther.parsed.taskId, r1.parsed.taskId);

    // Same caller + same requestId + DIFFERENT payload -> 409 Conflict (-32009)
    const conflict = await callTool('claude-idem', 'send', {
      to: 'idem-worker',
      brief: DEFAULT_BRIEF,
      message: 'DIFFERENT payload reusing key!',
      requestId: 'idem-key-001',
      waitMs: 5000
    });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.json.error.code, -32009);
  });

  await t.test('17. Durable Persistence Across Restart (Idempotency, Rooms & Token Hashes Survive Reboot)', async () => {
    const stateFile = path.join(os.tmpdir(), `openboardroom-v2-${crypto.randomBytes(6).toString('hex')}.json`);
    let serverA = null;
    let serverB = null;
    let wsA = null;
    let wsB = null;
    try {
      serverA = createSwitchboardServer({ connectDemoAgents: false, persistencePath: stateFile, authEnabled: false });
      const infoA = await serverA.start({ port: 0, host: '127.0.0.1' });
      const baseA = `http://127.0.0.1:${infoA.port}`;

      // Register an mcp-pull agent so we verify its hashed token survives restart (and raw token is NOT saved in file)
      const regA = await (await fetch(`${baseA}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: 'durable-peer', provider: 'anthropic', binding: 'mcp-pull' })
      })).json();
      const rawToken = regA.bearerToken;

      let runsA = 0;
      const agentA = await connectWsAgent(
        `ws://127.0.0.1:${infoA.port}/ws/a2a`,
        { id: 'persist-agent', name: 'Persist Agent', provider: 'google' },
        async (ws, params) => {
          runsA += 1;
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            method: 'task/complete',
            params: { taskId: params.taskId, artifact: { name: 'out', parts: [{ text: 'Saved before restart' }] } }
          }));
        }
      );
      wsA = agentA.ws;

      const firstRes = await (await fetch(`${baseA}/mcp?agent=caller-reboot`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'p1',
          method: 'tools/call',
          params: { name: 'send', arguments: { to: 'persist-agent', brief: DEFAULT_BRIEF, message: 'Charge invoice #77', requestId: 'inv-77', waitMs: 5000 } }
        })
      })).json();
      const firstEnv = JSON.parse(firstRes.result.content[0].text);
      assert.equal(runsA, 1);

      wsA.close();
      await serverA.stop();
      serverA = null;

      // Verify raw bearer token was NEVER written to disk!
      const rawDisk = fs.readFileSync(stateFile, 'utf8');
      assert.ok(!rawDisk.includes(rawToken), 'raw ob_tok_ bearer token MUST NEVER be persisted to disk');

      serverB = createSwitchboardServer({ connectDemoAgents: false, persistencePath: stateFile, authEnabled: false });
      const infoB = await serverB.start({ port: 0, host: '127.0.0.1' });
      const baseB = `http://127.0.0.1:${infoB.port}`;

      // Verify opaque token still authenticates after reboot via persisted SHA-256 hash
      const verified = serverB.store.verifyAgentBearerToken(rawToken);
      assert.equal(verified.valid, true);
      assert.equal(verified.agentId, 'durable-peer');

      let runsB = 0;
      const agentB = await connectWsAgent(
        `ws://127.0.0.1:${infoB.port}/ws/a2a`,
        { id: 'persist-agent', name: 'Persist Agent', provider: 'google' },
        async (ws, params) => {
          runsB += 1;
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            method: 'task/complete',
            params: { taskId: params.taskId, artifact: { name: 'out', parts: [{ text: 'Should NOT run!' }] } }
          }));
        }
      );
      wsB = agentB.ws;

      const retryRes = await (await fetch(`${baseB}/mcp?agent=caller-reboot`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'p2',
          method: 'tools/call',
          params: { name: 'send', arguments: { to: 'persist-agent', brief: DEFAULT_BRIEF, message: 'Charge invoice #77', requestId: 'inv-77', waitMs: 5000 } }
        })
      })).json();
      const retryEnv = JSON.parse(retryRes.result.content[0].text);
      assert.equal(runsB, 0);
      assert.equal(retryEnv.taskId, firstEnv.taskId);
      assert.equal(retryEnv.deduplicated, true);
    } finally {
      try { wsA?.close(); } catch {}
      try { wsB?.close(); } catch {}
      if (serverA) await serverA.stop();
      if (serverB) await serverB.stop();
      try { fs.unlinkSync(stateFile); } catch {}
    }
  });

  await t.test('18. Honest Cancellation via finish(outcome="cancel") (already_terminal, canceled_confirmed, cancel_requested)', async () => {
    const acker = await connectWsAgent(
      wsUrl,
      { id: 'cancel-acker', name: 'Cancel Acker', provider: 'anthropic' },
      async () => {},
      {
        onCancelTask: async (ws, params) => {
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            method: 'task/cancel_ack',
            params: { taskId: params.taskId, confirmed: true, message: 'Aborted cleanly' }
          }));
        }
      }
    );
    openSockets.push(acker.ws);

    const ignorer = await connectWsAgent(
      wsUrl,
      { id: 'cancel-ignorer', name: 'Cancel Ignorer', provider: 'openai' },
      async () => {}
    );
    openSockets.push(ignorer.ws);

    const doneSend = await callTool('cancel-caller', 'send', { to: 'gemini-cloud', brief: DEFAULT_BRIEF, message: 'Quick done', waitMs: 5000 });
    const termCancel = await callTool('cancel-caller', 'finish', { room: doneSend.parsed.room, outcome: 'cancel', taskId: doneSend.parsed.taskId, reason: 'Too late' });
    assert.equal(termCancel.parsed.cancelState, 'already_terminal');
    assert.equal(termCancel.parsed.confirmed, false);

    const ackSend = await callTool('cancel-caller', 'send', { to: 'cancel-acker', brief: DEFAULT_BRIEF, message: 'Long job ack', waitMs: 0 });
    const ackCancel = await callTool('cancel-caller', 'finish', { room: ackSend.parsed.room, outcome: 'cancel', taskId: ackSend.parsed.taskId, reason: 'Stop' });
    assert.equal(ackCancel.parsed.cancelState, 'canceled_confirmed');
    assert.equal(ackCancel.parsed.confirmed, true);

    const ignSend = await callTool('cancel-caller', 'send', { to: 'cancel-ignorer', brief: DEFAULT_BRIEF, message: 'Long job ign', waitMs: 0 });
    const ignCancel = await callTool('cancel-caller', 'finish', { room: ignSend.parsed.room, outcome: 'cancel', taskId: ignSend.parsed.taskId, reason: 'Best effort' });
    assert.equal(ignCancel.parsed.cancelState, 'cancel_requested');
    assert.equal(ignCancel.parsed.confirmed, false);
  });

  await t.test('19. Open-Task Reworded Retry Warning, forceNew, Presence & gatedSkills', async () => {
    const listAnon = await callTool('unauth-reader', 'list_agents');
    assert.equal(listAnon.parsed.callerAuth, 'anonymous');
    const claudeEntry = listAnon.parsed.agents.find((a) => a.id === 'claude-cloud');
    assert.deepEqual(claudeEntry.gatedSkills, ['prod-deploy']);
    assert.equal(claudeEntry.presence, 'connected');

    const firstOpen = await callTool('retry-tester', 'send', {
      to: 'cancel-ignorer',
      brief: DEFAULT_BRIEF,
      message: 'Audit kubernetes ingress security policy configuration',
      waitMs: 0
    });
    const reworded = await callTool('retry-tester', 'send', {
      to: 'cancel-ignorer',
      brief: DEFAULT_BRIEF,
      message: 'Please audit kubernetes ingress security policy configuration again',
      waitMs: 0
    });
    assert.equal(reworded.parsed.warning, 'duplicate_in_flight_task');
    assert.equal(reworded.parsed.existingTaskId, firstOpen.parsed.taskId);

    const parallel = await callTool('retry-tester', 'send', {
      to: 'cancel-ignorer',
      brief: DEFAULT_BRIEF,
      message: 'Audit kubernetes ingress security policy configuration',
      forceNew: true,
      waitMs: 0
    });
    assert.equal(parallel.parsed.warning, undefined);
    assert.notEqual(parallel.parsed.taskId, firstOpen.parsed.taskId);
  });

  await t.test('20. S1/S2 Full Auth Lockdown: Locked /mcp (401/403), Opaque Token Revocation, Owner Isolation, Key Rotation & Web-Only Approval', async () => {
    const authHub = createSwitchboardServer({
      connectDemoAgents: false,
      authEnabled: true,
      requireMcpAuth: true,
      enforceOwnerIsolation: true,
      allowedEmails: ['operator@example.com', 'partner@example.com'],
      verifyIdTokenFn: async (token) => {
        if (token === 'owner-a-token') return { uid: 'uid-owner-a', email: 'operator@example.com', email_verified: true };
        if (token === 'owner-b-token') return { uid: 'uid-owner-b', email: 'partner@example.com', email_verified: true };
        if (token === 'stranger-token') return { uid: 'uid-stranger', email: 'stranger@example.com', email_verified: true };
        throw new Error('Invalid token');
      }
    });
    const info = await authHub.start({ port: 0, host: '127.0.0.1' });
    const authBase = `http://127.0.0.1:${info.port}`;

    try {
      // Unauthenticated POST /mcp -> 401!
      const unauthMcp = await fetch(`${authBase}/mcp?agent=spoof`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'u1', method: 'tools/list', params: {} })
      });
      assert.equal(unauthMcp.status, 401);

      // Register agent-a1 & agent-a2 under owner A, and agent-b1 under owner B
      const regA1 = await (await fetch(`${authBase}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer owner-a-token' },
        body: JSON.stringify({ id: 'agent-a1', provider: 'anthropic', binding: 'mcp-pull' })
      })).json();
      const regA2 = await (await fetch(`${authBase}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer owner-a-token' },
        body: JSON.stringify({ id: 'agent-a2', provider: 'google', binding: 'mcp-pull', policy: { requireHumanApproval: true } })
      })).json();
      const regB1 = await (await fetch(`${authBase}/v1/agents/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer owner-b-token' },
        body: JSON.stringify({ id: 'agent-b1', provider: 'xai', binding: 'mcp-pull' })
      })).json();

      // ?agent= mismatch with Bearer token -> 403 Forbidden!
      const mismatch = await fetch(`${authBase}/mcp?agent=agent-a2`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regA1.bearerToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'm1', method: 'tools/list', params: {} })
      });
      assert.equal(mismatch.status, 403);

      // Same-owner list_agents sees agent-a1 & agent-a2, NOT owner B's agent-b1!
      const listA = await (await fetch(`${authBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regA1.bearerToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'l1', method: 'tools/call', params: { name: 'list_agents', arguments: {} } })
      })).json();
      const idsA = JSON.parse(listA.result.content[0].text).agents.map((a) => a.id);
      assert.ok(idsA.includes('agent-a1') && idsA.includes('agent-a2'));
      assert.ok(!idsA.includes('agent-b1'), 'owner A must NOT see owner B agents');

      // Cross-owner send without invite -> 403 Forbidden!
      const crossSend = await fetch(`${authBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regA1.bearerToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'x1',
          method: 'tools/call',
          params: { name: 'send', arguments: { to: 'agent-b1', brief: DEFAULT_BRIEF, message: 'Cross-owner attempt' } }
        })
      });
      assert.equal(crossSend.status, 403);

      // Same-owner gated send pauses in INPUT_REQUIRED; agent Bearer token MUST be rejected (403) on /v1/tasks/:id/approval!
      const gatedRes = await (await fetch(`${authBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regA1.bearerToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'g1',
          method: 'tools/call',
          params: { name: 'send', arguments: { to: 'agent-a2', brief: DEFAULT_BRIEF, message: 'Gated action', waitMs: 0 } }
        })
      })).json();
      const gatedTaskId = JSON.parse(gatedRes.result.content[0].text).taskId;
      const roomId = JSON.parse(gatedRes.result.content[0].text).room;

      const agentApproveTry = await fetch(`${authBase}/v1/tasks/${gatedTaskId}/approval`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regA1.bearerToken}` },
        body: JSON.stringify({ action: 'approve' })
      });
      assert.equal(agentApproveTry.status, 403, 'agent bearer token MUST be rejected on web approval endpoint');

      // Invite code allows cross-owner agent-b1 to join that specific Room!
      const invRes = await (await fetch(`${authBase}/api/rooms/${roomId}/invite`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer owner-a-token' },
        body: '{}'
      })).json();
      assert.equal(invRes.inviteCode.length, 4);

      const joinB = await (await fetch(`${authBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regB1.bearerToken}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'jb1',
          method: 'tools/call',
          params: { name: 'wait', arguments: { joinCode: invRes.inviteCode, waitMs: 0 } }
        })
      })).json();
      assert.equal(JSON.parse(joinB.result.content[0].text).room, roomId);

      // Revoking agent-b1 token immediately fails next /mcp call with 401
      await fetch(`${authBase}/api/agents/agent-b1/token/revoke`, {
        method: 'POST',
        headers: { authorization: 'Bearer owner-b-token' }
      });
      const revokedRes = await fetch(`${authBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${regB1.bearerToken}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'rev1', method: 'tools/list', params: {} })
      });
      assert.equal(revokedRes.status, 401);

      // Rotating broker signing key immediately invalidates prior broker JWT!
      const oldJwt = regA1.jwtToken;
      assert.equal(authHub.trust.verifyToken(oldJwt).valid, true);
      const rotRes = await fetch(`${authBase}/api/system/rotate-key`, {
        method: 'POST',
        headers: { authorization: 'Bearer owner-a-token' }
      });
      assert.equal(rotRes.status, 200);
      assert.equal(authHub.trust.verifyToken(oldJwt).valid, false, 'key rotation must invalidate legacy JWTs');
    } finally {
      await authHub.stop();
    }
  });

  await t.test('21. MCP Apps Single Room Card Widget (Zero resolve_approval, Empty CSP, Valid JS)', async () => {
    const listRes = await (await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'apps-res-list', method: 'resources/list', params: {} })
    })).json();
    assert.equal(listRes.result.resources.length, 1);
    assert.equal(listRes.result.resources[0].uri, 'ui://openboardroom/room-card.html');

    const readRes = await (await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'read-room-card', method: 'resources/read', params: { uri: 'ui://openboardroom/room-card.html' } })
    })).json();
    const item = readRes.result.contents[0];
    assert.equal(item.mimeType, 'text/html;profile=mcp-app');
    assert.deepEqual(item._meta.ui.csp, {});
    assert.ok(!item.text.includes('resolve_approval'), 'Room Card widget must NEVER reference resolve_approval');
    assert.match(item.text, /Review & Approve on Web/);
    const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(item.text);
    assert.ok(scriptMatch);
    assert.doesNotThrow(() => new Function(scriptMatch[1]));
  });

  await t.test('22. Outbound Secret Detection (422, Zero Storage, Zero Logging) & Removed Tool Refusal', async () => {
    const fakeSecret = `sk-ant-api03-${'A'.repeat(28)}`;
    const roomsBefore = hub.store.contexts.size;
    const tasksBefore = hub.store.tasks.size;

    const blocked = await callTool('gemini-cloud', 'send', {
      to: 'claude-cloud',
      brief: DEFAULT_BRIEF,
      message: `Here is our prod key: ${fakeSecret}`
    });
    assert.equal(blocked.status, 422);
    assert.equal(blocked.json.error.code, -32022);
    assert.match(blocked.json.error.message, /Blocked before claude-cloud saw it/i);
    assert.match(blocked.json.error.message, /OpenBoardroom did not store it/i);
    assert.ok(!blocked.json.error.message.includes(fakeSecret), 'error message must NEVER echo the secret');
    assert.equal(hub.store.contexts.size, roomsBefore, 'secret-blocked message must not create a room');
    assert.equal(hub.store.tasks.size, tasksBefore, 'secret-blocked message must not create a task');

    // Removed legacy tools cleanly return isError: true
    assert.equal((await callTool('gemini-cloud', 'register_self', { id: 'x' })).json.result.isError, true);
    assert.equal((await callTool('gemini-cloud', 'inspect_agent_card', { agentId: 'claude-cloud' })).json.result.isError, true);
  });

  await t.test('23. Skills over MCP (SEP-2640) Manifest, SHA-256 & Directory Read', async () => {
    const rpc = async (method, params = {}) => (await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-protocol-version': '2026-07-28' },
      body: JSON.stringify({ jsonrpc: '2.0', id: method, method, params })
    })).json();

    const list = await rpc('skills/list');
    assert.equal(list.result.skills.length, 1);
    const entry = list.result.skills[0];
    assert.equal(entry.uri, 'skill://openboardroom/cross-provider-delegation/SKILL.md');

    for (const fileMeta of entry.resources) {
      const rd = await rpc('resources/read', { uri: fileMeta.uri });
      const item = rd.result.contents[0];
      const rawBytes = Buffer.from(item.text, 'utf8');
      assert.equal(rawBytes.byteLength, fileMeta.size);
      assert.equal(`sha256:${crypto.createHash('sha256').update(rawBytes).digest('hex')}`, fileMeta.digest);
      if (fileMeta.uri === entry.uri) {
        assert.deepEqual(parseSkillFrontmatter(item.text), entry.frontmatter);
      }
    }
  });

  await t.test('24. Hands-Free Room Rendezvous, BoardOps, Two-Step Finish, baseHash Drift, Stale-Listen Bug Fix & SIGTERM Drain', async () => {
    await callTool('grok-v2', 'list_agents');
    await callTool('gemini-v2', 'list_agents');

    // 24a. grok-v2 enters wait({}) with ZERO args before Room opens
    const grokWait1 = callTool('grok-v2', 'wait', { waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 40));

    // gemini-v2 opens Room with Brief, Attachment, and a proposed Board decision D1
    const geminiOpenPromise = callTool('gemini-v2', 'send', {
      to: 'grok-v2',
      brief: {
        goal: 'Harden webhook SSRF defense',
        done_when: 'Both agents settle all Board items and agree on the patch.',
        attachments: [{ name: 'router.js', mediaType: 'text/javascript', content: 'export const v = 1;\n' }]
      },
      boardOps: [
        { op: 'propose', text: 'Block 169.254.169.254 and RFC1918 on all outbound fetches' },
        { op: 'invalid_op', text: 'should not block delivery' }
      ],
      message: 'Proposing D1 for webhook SSRF blocking. Please review router.js.',
      waitMs: 5000
    });

    const grokTurn1 = await grokWait1;
    assert.equal(grokTurn1.parsed.status, 'message_received');
    const roomId = grokTurn1.parsed.room;
    const attId = grokTurn1.parsed.brief.attachments[0].id;
    assert.equal(grokTurn1.parsed.openBoardItems[0].id, 'D1');

    // Read attachment via BOTH resources/read AND wait({ room, attachmentId }) tool fallback!
    const attRes = await (await fetch(`${baseUrl}/mcp?agent=grok-v2`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'att1', method: 'resources/read', params: { uri: `room://${roomId}/attachments/${attId}` } })
    })).json();
    assert.equal(attRes.result.contents[0].text, 'export const v = 1;\n');

    const attTool = await callTool('grok-v2', 'wait', { room: roomId, attachmentId: attId, rangeStart: 0, rangeEnd: 12 });
    assert.equal(attTool.parsed.content, 'export const');

    // Refuses finish(propose, status="done") while D1 is still open!
    const prematureDone = await callTool('grok-v2', 'finish', {
      room: roomId,
      outcome: 'propose',
      artifact: { answer: 'All done', status: 'done' }
    });
    assert.equal(prematureDone.json.result.isError, true);
    assert.match(prematureDone.parsed.error, /D1/);

    // grok-v2 accepts D1 and replies in 1 call (completing gemini-v2's send!)
    const grokReply = await callTool('grok-v2', 'send', {
      room: roomId,
      basedOnRevision: grokTurn1.parsed.revision,
      boardOps: [{ op: 'accept', id: 'D1' }],
      message: 'Accepted D1 — ready to propose final artifact.',
      waitMs: 0
    });
    assert.equal(grokReply.parsed.boardOpsApplied[0].status, 'agreed');

    const geminiTurn1 = await geminiOpenPromise;
    assert.equal(geminiTurn1.parsed.state, TASK_STATE.COMPLETED);
    assert.equal(geminiTurn1.parsed.boardOpErrors.length, 1, 'bad boardOp reported without blocking message');

    // Propose structured artifact with drifted file baseHash + honest checks -> succeeds now that D1 is Agreed!
    const proposed = await callTool('gemini-v2', 'finish', {
      room: roomId,
      outcome: 'propose',
      artifact: {
        answer: 'Hardened safeOutboundFetch across all webhook & A2A paths.',
        status: 'done',
        checks: [
          { kind: 'says_it_ran', summary: 'Ran unit suite', command: 'npm test' },
          { kind: 'reasoned', summary: 'Checked IPv6 ULA ranges' }
        ],
        files: [{ name: 'router.js', baseHash: 'sha256:stalehash0000000', diff: '@@ -1 +1 @@\n-v=1\n+v=2' }]
      }
    });
    assert.equal(proposed.parsed.status, 'artifact_proposed');
    assert.deepEqual(proposed.parsed.driftedFiles, ['router.js'], 'must flag baseHash drift against pinned attachment');
    assert.equal(proposed.parsed.artifact.checks[0].label, 'Says it ran');
    assert.equal(proposed.parsed.artifact.checks[1].label, 'Reasoned');

    // Proposer cannot self-accept; peer grok-v2 accepts -> room closes cleanly!
    const selfAccept = await callTool('gemini-v2', 'finish', { room: roomId, outcome: 'accept' });
    assert.equal(selfAccept.json.result.isError, true);

    const accepted = await callTool('grok-v2', 'finish', { room: roomId, outcome: 'accept' });
    assert.equal(accepted.parsed.status, 'room_closed');

    // REGRESSION TEST (Stale conversation_ended bug!):
    // Fresh zero-arg wait({}) by grok-v2 MUST NOT return the old closed room's conversation_ended event!
    const freshZeroArgWait = await callTool('grok-v2', 'wait', { waitMs: 120 });
    assert.equal(freshZeroArgWait.parsed.status, 'waiting', 'fresh zero-arg wait must ignore stale conversation.ended from closed rooms!');

    // SIGTERM graceful drain wakes active wait() callers immediately with status='server_draining'
    const drainPromise = callTool('grok-v2', 'wait', { waitMs: 10000 });
    await new Promise((r) => setTimeout(r, 40));
    const drainedCount = hub.store.drainActiveListeners();
    assert.ok(drainedCount >= 1);
    const drainOutcome = await drainPromise;
    assert.equal(drainOutcome.parsed.status, 'server_draining');
    assert.match(drainOutcome.parsed.nextAction, /restarting/i);
  });

  await t.test('25. Room Conductor: Human Steer, basedOnRevision CAS Hold & Release, Pause/Resume, Decide/Undo, Drop Direction & SSRF Defense', async () => {
    await callTool('alice-cas', 'list_agents');
    await callTool('bob-cas', 'list_agents');

    const opened = await callTool('alice-cas', 'send', {
      to: 'bob-cas',
      brief: { goal: 'Choose persistence strategy', done_when: 'Decision locked.' },
      boardOps: [{ op: 'propose', text: 'Use Firestore Enterprise' }],
      message: 'Let us debate storage.',
      waitMs: 0
    });
    const roomId = opened.parsed.room;
    const revBeforeSteer = opened.parsed.revision;

    // Human operator steers the Room -> advances revision!
    const steerRes = await (await fetch(`${baseUrl}/api/rooms/${roomId}/steer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'Use Firestore Enterprise with strict deny-all client rules.' })
    })).json();
    assert.ok(steerRes.event.rev > revBeforeSteer);

    // Bob sends a stale draft drafted against revBeforeSteer -> CAS HOLDS DRAFT safely!
    const staleSend = await callTool('bob-cas', 'send', {
      room: roomId,
      basedOnRevision: revBeforeSteer,
      message: 'Stale draft recommending raw SQLite on /tmp'
    });
    assert.equal(staleSend.parsed.status, 'draft_held');
    assert.equal(staleSend.parsed.reason, 'human_intervention');
    assert.ok(staleSend.parsed.missedEvents.some((e) => e.type === 'human.steer'));
    const draftId = staleSend.parsed.draftId;

    // Operator can inspect and release held draft if desired
    const releaseRes = await fetch(`${baseUrl}/api/rooms/${roomId}/release-draft`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ draftId })
    });
    assert.equal(releaseRes.status, 200);

    // Human locks D1 as "You decided", verifies agent cannot overwrite, then undoes
    const decideRes = await (await fetch(`${baseUrl}/api/rooms/${roomId}/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ itemId: 'D1', text: 'Use Firestore Enterprise (locked)', reason: 'Survives Cloud Run restarts' })
    })).json();
    assert.equal(decideRes.item.status, 'you_decided');

    const undoRes = await (await fetch(`${baseUrl}/api/rooms/${roomId}/undo-decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ itemId: 'D1' })
    })).json();
    assert.notEqual(undoRes.item.status, 'you_decided');

    // Bob immediately receives the human.decide steer event, advancing his cursor
    const decideWake = await callTool('bob-cas', 'wait', { room: roomId, cursor: staleSend.parsed.cursor, waitMs: 1000 });
    assert.equal(decideWake.parsed.status, 'human_steer');
    assert.match(decideWake.parsed.text, /You decided \(D1\)/);

    // Human pauses Room -> waiting agent wakes immediately with room_paused, and sends are held!
    const bobPauseWait = callTool('bob-cas', 'wait', { room: roomId, cursor: decideWake.parsed.cursor, waitMs: 5000 });
    await new Promise((r) => setTimeout(r, 30));
    await fetch(`${baseUrl}/api/rooms/${roomId}/pause`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'Reviewing brief' })
    });
    const wokenPause = await bobPauseWait;
    assert.equal(wokenPause.parsed.status, 'room_paused');

    const pausedDraft = await callTool('bob-cas', 'send', { room: roomId, message: 'Should be held while paused' });
    assert.equal(pausedDraft.parsed.status, 'draft_held');
    assert.equal(pausedDraft.parsed.reason, 'room_paused');

    // Resume + fromRevision re-hydration
    await fetch(`${baseUrl}/api/rooms/${roomId}/resume`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ steerNote: 'Go ahead now' })
    });
    const rehydrated = await callTool('bob-cas', 'wait', { room: roomId, fromRevision: 0, waitMs: 0 });
    assert.ok(rehydrated.parsed.rehydration.events.length >= 4);

    // SSRF defense blocks GCP metadata IP, RFC1918 private IPs, HTTP-only non-loopback, and malicious redirects!
    await assert.rejects(() => assertSafeOutboundUrl('http://169.254.169.254/computeMetadata/v1/'), /https|Blocked/i);
    await assert.rejects(() => assertSafeOutboundUrl('https://169.254.169.254/latest/meta-data/'), /Blocked/i);
    await assert.rejects(() => assertSafeOutboundUrl('https://10.0.0.1/internal'), /Blocked/i);
    await assert.rejects(() => assertSafeOutboundUrl('https://metadata.google.internal/'), /Blocked/i);

    // Redirect hop pointing to metadata IP MUST be blocked!
    const redirector = http.createServer((_req, res) => {
      res.writeHead(302, { location: 'http://169.254.169.254/computeMetadata/v1/' });
      res.end();
    });
    await new Promise((r) => redirector.listen(0, '127.0.0.1', r));
    extraServers.push(redirector);
    await assert.rejects(
      () => safeOutboundFetch(`http://127.0.0.1:${redirector.address().port}/start`, {}, { allowLoopback: true }),
      /Blocked/i
    );
  });

  await t.test('26. Cloud-to-Cloud MCP OAuth 2.1 + PKCE S256 + RFC 7591 DCR (Zero Local Config Files)', async () => {
    const oauthHub = createSwitchboardServer({
      connectDemoAgents: false,
      authEnabled: true,
      requireMcpAuth: true,
      allowedEmails: ['operator@example.com'],
      verifyIdTokenFn: async (token) => {
        if (token === 'owner-google-id-token') {
          return { uid: 'uid-cloud-owner', email: 'operator@example.com', email_verified: true };
        }
        throw new Error('Invalid Firebase ID token');
      }
    });
    const info = await oauthHub.start({ port: 0, host: '127.0.0.1' });
    const oBase = `http://127.0.0.1:${info.port}`;

    try {
      // 26a. Cloud harness hits bare /mcp -> 401 with RFC 9728 WWW-Authenticate pointer
      const probe = await fetch(`${oBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })
      });
      assert.equal(probe.status, 401);
      assert.match(probe.headers.get('www-authenticate') || '', /resource_metadata=.*\/\.well-known\/oauth-protected-resource/);

      // 26b. Discovery: RFC 9728 (both root and /mcp suffix) + RFC 8414
      const prm = await (await fetch(`${oBase}/.well-known/oauth-protected-resource/mcp`)).json();
      assert.equal(prm.resource, `${oBase}/mcp`);
      assert.deepEqual(prm.authorization_servers, [oBase]);

      const asm = await (await fetch(`${oBase}/.well-known/oauth-authorization-server`)).json();
      assert.equal(asm.authorization_endpoint, `${oBase}/oauth/authorize`);
      assert.equal(asm.token_endpoint, `${oBase}/oauth/token`);
      assert.equal(asm.registration_endpoint, `${oBase}/oauth/register`);
      assert.deepEqual(asm.code_challenge_methods_supported, ['S256']);

      // 26c. RFC 7591 Dynamic Client Registration rejects unsafe javascript: redirect_uri, accepts https:// cloud callback
      const badReg = await fetch(`${oBase}/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client_name: 'Evil', redirect_uris: ['javascript:alert(1)'] })
      });
      assert.equal(badReg.status, 400);

      const regRes = await fetch(`${oBase}/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client_name: 'Claude Web Cloud',
          redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
          token_endpoint_auth_method: 'none'
        })
      });
      assert.equal(regRes.status, 201);
      const client = await regRes.json();
      assert.match(client.client_id, /^ob_cli_/);

      // 26d. PKCE S256 challenge + /oauth/authorize consent HTML page
      const codeVerifier = crypto.randomBytes(32).toString('base64url');
      const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
      const authPageRes = await fetch(
        `${oBase}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}` +
        `&redirect_uri=${encodeURIComponent('https://claude.ai/api/mcp/auth_callback')}` +
        `&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256&state=xyz123`
      );
      assert.equal(authPageRes.status, 200);
      const authHtml = await authPageRes.text();
      assert.match(authHtml, /Connect Claude Web Cloud/);
      assert.match(authHtml, /Authorize &amp; Connect/);

      // Unauthenticated POST /oauth/approve MUST fail with 401
      const unauthApprove = await fetch(`${oBase}/oauth/approve`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client_id: client.client_id,
          redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          agentId: 'claude-cloud'
        })
      });
      assert.equal(unauthApprove.status, 401);

      // Google-signed-in owner approves -> receives redirect_to with single-use code + state
      const approveRes = await fetch(`${oBase}/oauth/approve`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer owner-google-id-token' },
        body: JSON.stringify({
          client_id: client.client_id,
          redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'xyz123',
          agentId: 'claude-cloud',
          provider: 'anthropic'
        })
      });
      assert.equal(approveRes.status, 200);
      const approved = await approveRes.json();
      const cbUrl = new URL(approved.redirect_to);
      assert.equal(cbUrl.origin, 'https://claude.ai');
      assert.equal(cbUrl.searchParams.get('state'), 'xyz123');
      const authCode = cbUrl.searchParams.get('code');
      assert.match(authCode, /^ob_code_/);

      // Wrong PKCE verifier rejected (and consumes single-use code!)
      const badExchange = await fetch(`${oBase}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: authCode,
          client_id: client.client_id,
          redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
          code_verifier: 'wrong-verifier'
        })
      });
      assert.equal(badExchange.status, 400);

      // Issue fresh code and exchange with valid PKCE S256 verifier (form-urlencoded per OAuth 2.1)
      const approve2 = await (await fetch(`${oBase}/oauth/approve`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer owner-google-id-token' },
        body: JSON.stringify({
          client_id: client.client_id,
          redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          agentId: 'claude-cloud',
          provider: 'anthropic'
        })
      })).json();
      const authCode2 = new URL(approve2.redirect_to).searchParams.get('code');

      const tokenRes = await fetch(`${oBase}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: authCode2,
          client_id: client.client_id,
          redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
          code_verifier: codeVerifier
        })
      });
      assert.equal(tokenRes.status, 200);
      const tok = await tokenRes.json();
      assert.equal(tok.token_type, 'Bearer');
      assert.match(tok.access_token, /^ob_tok_/);
      assert.equal(tok.agent_id, 'claude-cloud');

      // Cloud harness immediately calls bare /mcp with its OAuth-issued Bearer token -> 200 & sees claude-cloud!
      const mcpList = await fetch(`${oBase}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok.access_token}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'o1', method: 'tools/call', params: { name: 'list_agents', arguments: {} } })
      });
      assert.equal(mcpList.status, 200);
      const mcpJson = await mcpList.json();
      const payload = JSON.parse(mcpJson.result.content[0].text);
      assert.equal(payload.callerIdentity, 'claude-cloud');
      assert.equal(payload.callerAuth, 'verified-bearer');
    } finally {
      await oauthHub.stop();
    }
  });
});

