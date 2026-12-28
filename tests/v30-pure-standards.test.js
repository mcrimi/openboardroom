import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { createSwitchboardServer } from '../server.js';
import { StandardA2AAgentServer, parseWorkerResponse } from '../src/a2a-agent.js';
import { parseCliArgs, runDemoMode, runAgentMode } from '../bin/openboardroom.mjs';

function pkceChallenge(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

async function mcpPost(baseUrl, { token = null, agent = null, method, params = {}, headers = {}, id = '1' }) {
  const query = agent ? `?agent=${encodeURIComponent(agent)}` : '';
  const res = await fetch(`${baseUrl}/mcp${query}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'mcp-protocol-version': '2026-07-28',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers
    },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params })
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, json, text };
}

async function registerAgent(baseUrl, body) {
  const res = await fetch(`${baseUrl}/v1/agents/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  });
  assert.equal(res.status, 201, `register failed for ${body.id}`);
  return await res.json();
}

async function readSseEventsUntil(response, predicate, timeoutMs = 4000) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const events = [];
  let buffer = '';
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    const remaining = Math.max(25, deadline - Date.now());
    const readRes = await Promise.race([
      reader.read(),
      new Promise((resolve) => setTimeout(() => resolve({ timeout: true }), remaining))
    ]);
    if (readRes.timeout) break;
    if (readRes.done) break;
    buffer += decoder.decode(readRes.value, { stream: true });
    let idx;
    while ((idx = buffer.indexOf('\n\n')) !== -1) {
      const frame = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      const dataLines = frame
        .split('\n')
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).trim());
      if (dataLines.length > 0) {
        try {
          events.push(JSON.parse(dataLines.join('\n')));
        } catch {
          // ignore non-json comments
        }
      }
    }
    if (predicate(events)) break;
  }
  try {
    await reader.cancel();
  } catch {
    // ignore
  }
  return events;
}

test('OpenBoardroom v3.0.0 Pure Standards Suite (Strict MCP 2026-07-28 + OAuth CIMD + SEP-3415 + Pure A2A v1.0)', async (t) => {
  await t.test('1. Strict MCP 2026-07-28 wire gate: rejects initialize, 2025-*, ping, GET/DELETE /mcp, and wait()', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    // Health and Hub Agent Card advertise v4.0.0 and ZERO /ws/a2a WebSocket interface
    const health = await (await fetch(`${baseUrl}/api/health`)).json();
    assert.equal(health.version, '4.0.0');
    assert.equal(health.mcpVersion, '2026-07-28');
    assert.equal(health.a2aVersion, '1.0');

    const card = await (await fetch(`${baseUrl}/.well-known/agent-card.json`)).json();
    assert.equal(card.version, '4.0.0');
    assert.deepEqual(
      card.supportedInterfaces.map((i) => i.protocolBinding).sort(),
      ['HTTP+JSON', 'JSONRPC']
    );
    assert.ok(!card.supportedInterfaces.some((i) => String(i.url).includes('/ws/a2a')));

    // /ws/a2a upgrade is permanently removed (connection rejected)
    const wsFailed = await new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/a2a`);
      ws.on('error', () => resolve(true));
      ws.on('open', () => { ws.close(); resolve(false); });
    });
    assert.equal(wsFailed, true, '/ws/a2a must not accept WebSocket upgrades in v3.0.0');

    // GET /mcp and DELETE /mcp return 405 Method Not Allowed (POST-only stateless 2026-07-28)
    const getRes = await fetch(`${baseUrl}/mcp`);
    assert.equal(getRes.status, 405);
    assert.match(getRes.headers.get('allow') || '', /POST/);
    const delRes = await fetch(`${baseUrl}/mcp`, { method: 'DELETE' });
    assert.equal(delRes.status, 405);

    // initialize is strictly rejected with HTTP 400 + JSON-RPC -32022 supported: ["2026-07-28"]
    const initRes = await mcpPost(baseUrl, {
      agent: 'legacy-client',
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 'legacy', version: '1.0' } }
    });
    assert.equal(initRes.status, 400);
    assert.equal(initRes.json.error.code, -32022);
    assert.deepEqual(initRes.json.error.data.supported, ['2026-07-28']);

    // Legacy header version 2025-11-25 on server/discover is rejected with -32022
    const oldVer = await mcpPost(baseUrl, {
      agent: 'legacy-header',
      method: 'server/discover',
      headers: { 'mcp-protocol-version': '2025-11-25' }
    });
    assert.equal(oldVer.status, 400);
    assert.equal(oldVer.json.error.code, -32022);
    assert.deepEqual(oldVer.json.error.data.supported, ['2026-07-28']);

    // ping was removed in MCP 2026-07-28 -> -32601
    const pingRes = await mcpPost(baseUrl, { agent: 'p1', method: 'ping' });
    assert.equal(pingRes.json.error.code, -32601);

    // server/discover succeeds with strict 2026-07-28 DiscoverResult schema (supportedVersions, ttlMs, cacheScope, _meta serverInfo)
    const disc = await mcpPost(baseUrl, { agent: 'modern-client', method: 'server/discover' });
    assert.equal(disc.status, 200);
    assert.equal(disc.headers.get('mcp-protocol-version'), '2026-07-28');
    assert.equal(disc.headers.get('mcp-session-id'), null, 'Stateless MCP 2026-07-28 must not emit Mcp-Session-Id');
    assert.deepEqual(disc.json.result.supportedVersions, ['2026-07-28']);
    assert.equal(disc.json.result.protocolVersion, undefined, 'DiscoverResult must use supportedVersions, not top-level protocolVersion');
    assert.equal(disc.json.result.serverInfo, undefined, 'DiscoverResult must place serverInfo in _meta per MCP 2026-07-28 PR #3002');
    assert.equal(typeof disc.json.result.ttlMs, 'number');
    assert.ok(['public', 'private'].includes(disc.json.result.cacheScope));
    assert.equal(disc.json.result._meta['io.modelcontextprotocol/serverInfo'].version, '4.0.0');
    assert.deepEqual(disc.json.result.capabilities.extensions['io.modelcontextprotocol/events'], { listChanged: false });
    assert.deepEqual(disc.json.result.capabilities.extensions['io.modelcontextprotocol/tasks'], {});
    assert.deepEqual(disc.json.result.capabilities.extensions['io.modelcontextprotocol/skills'], { directoryRead: true });

    // SEP-2243 Streamable HTTP header consistency validation (-32020 HeaderMismatch) + Base64 Mcp-Name sentinel decoding
    const badMethodHeader = await mcpPost(baseUrl, {
      agent: 'modern-client',
      method: 'tools/list',
      headers: { 'mcp-method': 'prompts/list' }
    });
    assert.equal(badMethodHeader.status, 400);
    assert.equal(badMethodHeader.json.error.code, -32020);

    const badNameHeader = await mcpPost(baseUrl, {
      agent: 'modern-client',
      method: 'tools/call',
      params: { name: 'list_agents', arguments: {} },
      headers: { 'mcp-method': 'tools/call', 'mcp-name': 'send' }
    });
    assert.equal(badNameHeader.status, 400);
    assert.equal(badNameHeader.json.error.code, -32020);

    const b64NameOk = await mcpPost(baseUrl, {
      agent: 'modern-client',
      method: 'tools/call',
      params: { name: 'list_agents', arguments: {} },
      headers: {
        'mcp-method': 'tools/call',
        'mcp-name': `=?base64?${Buffer.from('list_agents', 'utf8').toString('base64')}?=`
      }
    });
    assert.equal(b64NameOk.status, 200);

    // tools/list exposes ONLY the 5 pure event-driven tools with required SEP-2549 caching hints
    const tools = await mcpPost(baseUrl, { agent: 'modern-client', method: 'tools/list' });
    assert.equal(tools.status, 200);
    assert.equal(typeof tools.json.result.ttlMs, 'number');
    assert.equal(tools.json.result.cacheScope, 'public');
    assert.equal(tools.json.result._meta['io.modelcontextprotocol/serverInfo'].name, 'open-channels-broker');
    assert.deepEqual(
      tools.json.result.tools.map((tool) => tool.name),
      ['list_agents', 'inbox', 'send', 'read_room', 'finish']
    );

    // resources/list succeeds (including skill files and both primary + legacy UI aliases) and resources/directory/read works per SEP-2640
    const resList = await mcpPost(baseUrl, { agent: 'modern-client', method: 'resources/list' });
    assert.equal(resList.status, 200);
    assert.equal(typeof resList.json.result.ttlMs, 'number');
    assert.equal(resList.json.result.cacheScope, 'private');
    assert.ok(resList.json.result.resources.some((r) => r.uri === 'ui://open-channels/room-card.html'));
    assert.ok(resList.json.result.resources.some((r) => r.uri === 'ui://openboardroom/room-card.html'));
    assert.ok(resList.json.result.resources.some((r) => r.uri === 'skill://openboardroom/cross-provider-delegation/SKILL.md'));

    const dirRead = await mcpPost(baseUrl, {
      agent: 'modern-client',
      method: 'resources/directory/read',
      params: { uri: 'skill://openboardroom/cross-provider-delegation' }
    });
    assert.equal(dirRead.status, 200);
    assert.ok(dirRead.json.result.resources.some((r) => r.name === 'SKILL.md'));

    // wait(), resolve_approval(), and send({ waitMs }) are cleanly rejected
    for (const removed of ['wait', 'resolve_approval', 'register_self']) {
      const r = await mcpPost(baseUrl, { agent: 'modern-client', method: 'tools/call', params: { name: removed, arguments: {} } });
      assert.equal(r.json.result.isError, true);
      assert.equal(r.json.result.structuredContent.status, 'tool_removed');
    }
    const waitMsErr = await mcpPost(baseUrl, {
      agent: 'modern-client',
      method: 'tools/call',
      params: { name: 'send', arguments: { to: 'other', message: 'hi', waitMs: 5000 } }
    });
    assert.equal(waitMsErr.json.result.isError, true);
    assert.match(waitMsErr.json.result.content[0].text, /waitMs pull-polling was removed/);
  });

  await t.test('2. OAuth 2.1 CIMD (SEP-991) + RFC 9207 iss + PKCE S256 + mismatch/SSRF rejection', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    // Local CIMD metadata server hosting valid (RFC 8252 portless loopback like Claude Code) + mismatched documents
    let cimdPort = 0;
    const cimdServer = http.createServer((req, res) => {
      if (req.url === '/client-valid.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          client_id: `http://127.0.0.1:${cimdPort}/client-valid.json`,
          client_name: 'Claude Code CLI CIMD',
          redirect_uris: ['http://localhost/callback', 'http://127.0.0.1/callback'],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none'
        }));
        return;
      }
      if (req.url === '/client-mismatch.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          client_id: 'https://evil.example/different.json',
          client_name: 'Spoofed',
          redirect_uris: ['http://127.0.0.1/callback'],
          token_endpoint_auth_method: 'none'
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => cimdServer.listen(0, '127.0.0.1', r));
    cimdPort = cimdServer.address().port;
    st.after(() => new Promise((r) => cimdServer.close(r)));

    // Discovery metadata advertises CIMD & RFC 9207 iss
    const meta = await (await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)).json();
    assert.equal(meta.client_id_metadata_document_supported, true);
    assert.equal(meta.authorization_response_iss_parameter_supported, true);
    assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);

    const validClientId = `http://127.0.0.1:${cimdPort}/client-valid.json`;
    const verifier = 'v3_pure_standards_pkce_verifier_1234567890abcdef1234567890';
    const challenge = pkceChallenge(verifier);

    // Mismatched doc.client_id is rejected
    const badAuth = await fetch(
      `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(`http://127.0.0.1:${cimdPort}/client-mismatch.json`)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:49999/callback')}&code_challenge=${challenge}&code_challenge_method=S256`
    );
    assert.equal(badAuth.status, 400);

    // Wrong callback path on loopback is STILL rejected even under RFC 8252
    const badPath = await fetch(
      `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(validClientId)}&redirect_uri=${encodeURIComponent('http://localhost:49999/evil')}&code_challenge=${challenge}&code_challenge_method=S256`
    );
    assert.equal(badPath.status, 400);

    // Valid CIMD client with RFC 8252 ephemeral loopback port renders consent page
    const runtimeRedirect = 'http://localhost:49999/callback';
    const authPage = await fetch(
      `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(validClientId)}&redirect_uri=${encodeURIComponent(runtimeRedirect)}&code_challenge=${challenge}&code_challenge_method=S256&state=st_cimd`
    );
    assert.equal(authPage.status, 200);
    const html = await authPage.text();
    assert.match(html, /Claude Code CLI CIMD/);
    assert.match(html, /read_room/);

    // Approve -> redirect includes RFC 9207 `iss` matching baseUrl and exact ephemeral loopback port!
    const approveRes = await fetch(`${baseUrl}/oauth/approve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_id: validClientId,
        redirect_uri: runtimeRedirect,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'st_cimd',
        agentId: 'claude-cimd',
        provider: 'anthropic'
      })
    });
    assert.equal(approveRes.status, 200);
    const approved = await approveRes.json();
    const redirectUrl = new URL(approved.redirect_to);
    assert.equal(redirectUrl.origin, 'http://localhost:49999');
    assert.equal(redirectUrl.searchParams.get('state'), 'st_cimd');
    assert.equal(redirectUrl.searchParams.get('iss'), baseUrl, 'RFC 9207 iss parameter must equal issuer');
    const code = redirectUrl.searchParams.get('code');
    assert.ok(code);

    // Exchange code with PKCE verifier -> receives revocable ob_tok_ Bearer token
    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code,
        client_id: validClientId,
        redirect_uri: runtimeRedirect,
        code_verifier: verifier
      })
    });
    assert.equal(tokenRes.status, 200);
    const tok = await tokenRes.json();
    assert.ok(tok.access_token.startsWith('oc_tok_'));

    // Token authenticates strict MCP 2026-07-28 requests and binds agent as `mcp`
    const me = await mcpPost(baseUrl, { token: tok.access_token, method: 'tools/call', params: { name: 'list_agents', arguments: {} } });
    assert.equal(me.status, 200);
    assert.equal(hub.store.getAgent('claude-cimd').binding, 'mcp');
  });

  await t.test('3. SEP-3415 Events (push, poll, webhook), thin payloads, subscriptions/listen, and revocation termination', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const alice = await registerAgent(baseUrl, { id: 'alice-mcp', binding: 'mcp', provider: 'anthropic' });
    const bob = await registerAgent(baseUrl, { id: 'bob-push', binding: 'mcp', provider: 'google' });
    const carol = await registerAgent(baseUrl, { id: 'carol-hook', binding: 'mcp', provider: 'openai' });

    // events/list advertises push, poll, webhook + thin payloadSchema on every catalog entry
    const evList = await mcpPost(baseUrl, { token: bob.bearerToken, method: 'events/list' });
    assert.equal(evList.status, 200);
    const msgEvDef = evList.json.result.events.find((e) => e.name === 'agent.message.received');
    assert.ok(msgEvDef);
    assert.deepEqual(msgEvDef.delivery, ['push', 'poll', 'webhook']);
    assert.ok(msgEvDef.payloadSchema.properties.summaryPreview);

    // Webhook receiver for carol-hook
    const hookDeliveries = [];
    const hookServer = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => { raw += c; });
      req.on('end', () => {
        hookDeliveries.push({
          headers: req.headers,
          raw,
          body: JSON.parse(raw)
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
    const hookPort = hookServer.address().port;
    st.after(() => new Promise((r) => hookServer.close(r)));

    const hookSecretBytes = crypto.randomBytes(32);
    const hookSecret = `whsec_${hookSecretBytes.toString('base64')}`;

    const subHook = await mcpPost(baseUrl, {
      token: carol.bearerToken,
      method: 'events/subscribe',
      params: {
        name: 'agent.message.received',
        delivery: {
          mode: 'webhook',
          url: `http://127.0.0.1:${hookPort}/mcp-events`,
          secret: hookSecret
        }
      }
    });
    assert.equal(subHook.status, 200);
    assert.equal(hub.store.serializeAgent(hub.store.getAgent('carol-hook')).deliveryMode, 'mcp-events:webhook');

    // Start live SEP-3415 push SSE stream for bob-push
    const streamController = new AbortController();
    st.after(() => streamController.abort());
    const streamRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream',
        authorization: `Bearer ${bob.bearerToken}`,
        'mcp-protocol-version': '2026-07-28'
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'sub-bob', method: 'events/stream', params: { name: '*' } }),
      signal: streamController.signal
    });
    assert.equal(streamRes.status, 200);
    assert.match(streamRes.headers.get('content-type') || '', /text\/event-stream/);
    assert.equal(streamRes.headers.get('x-accel-buffering'), 'no');

    // Verify Bob appears subscribed in deliveryMode
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(hub.store.serializeAgent(hub.store.getAgent('bob-push')).deliveryMode, 'mcp-events:push');
    assert.equal(hub.store.serializeAgent(hub.store.getAgent('bob-push')).subscribed, true);

    // Alice sends a long message (> 300 chars) to Bob AND Carol -> thin payloads emitted!
    const longMsg = `Please review architecture details: ${'X'.repeat(280)} END_MARKER_MUST_NOT_APPEAR_IN_THIN_PAYLOAD`;
    const sentBob = await mcpPost(baseUrl, {
      token: alice.bearerToken,
      method: 'tools/call',
      params: {
        name: 'send',
        arguments: {
          to: 'bob-push',
          brief: { goal: 'Thin payload audit', done_when: 'Both verify thin event wake-up' },
          message: longMsg
        }
      }
    });
    assert.equal(sentBob.status, 200);
    const roomId = sentBob.json.result.structuredContent.room;

    // Also send to carol-hook to trigger HMAC webhook delivery
    await mcpPost(baseUrl, {
      token: alice.bearerToken,
      method: 'tools/call',
      params: {
        name: 'send',
        arguments: {
          to: 'carol-hook',
          brief: { goal: 'Webhook audit', done_when: 'Webhook received and verified' },
          message: longMsg
        }
      }
    });

    // Revoke Bob's token -> live SSE stream must receive BOTH the thin notification AND notifications/events/terminated!
    setTimeout(() => {
      fetch(`${baseUrl}/api/agents/bob-push/token/revoke`, { method: 'POST' }).catch(() => {});
    }, 80);

    const sseFrames = await readSseEventsUntil(
      streamRes,
      (evs) => evs.some((e) => e.method === 'notifications/events/terminated'),
      3000
    );
    const wakeFrame = sseFrames.find((e) => e.method === 'notifications/events/event' && e.params?.name === 'agent.message.received');
    assert.ok(wakeFrame, 'Bob must receive SEP-3415 notifications/events/event over events/stream');
    assert.equal(wakeFrame.params.data.roomId, roomId);
    assert.equal(wakeFrame.params.data.resourceUri, `room://${encodeURIComponent(roomId)}`);
    assert.ok(wakeFrame.params.data.summaryPreview.length <= 180, 'Thin event summaryPreview must be bounded <= 180 chars');
    assert.ok(!JSON.stringify(wakeFrame.params.data).includes('END_MARKER_MUST_NOT_APPEAR_IN_THIN_PAYLOAD'));

    const termFrame = sseFrames.find((e) => e.method === 'notifications/events/terminated');
    assert.ok(termFrame, 'Revoking agent token must emit notifications/events/terminated on live events/stream');
    assert.equal(termFrame.params.error?.code, -32024);

    // Verify Carol's webhook received Standard Webhooks signed thin payload + signed termination on revocation
    await new Promise((r) => setTimeout(r, 120));
    assert.ok(hookDeliveries.length >= 1, 'Carol webhook must receive signed SEP-3415 event');
    const firstDelivery = hookDeliveries[0];
    const whId = firstDelivery.headers['webhook-id'];
    const whTs = firstDelivery.headers['webhook-timestamp'];
    const expectedSig = 'v1,' + crypto.createHmac('sha256', hookSecretBytes).update(`${whId}.${whTs}.${firstDelivery.raw}`).digest('base64');
    assert.equal(firstDelivery.headers['webhook-signature'], expectedSig);
    assert.ok(!firstDelivery.raw.includes('END_MARKER_MUST_NOT_APPEAR_IN_THIN_PAYLOAD'));

    await fetch(`${baseUrl}/api/agents/carol-hook/token/revoke`, { method: 'POST' });
    await new Promise((r) => setTimeout(r, 120));
    assert.ok(
      hookDeliveries.some((d) => d.body.type === 'terminated'),
      'Revoking webhook agent token must deliver signed terminated event'
    );

    // Core MCP 2026-07-28 subscriptions/listen on room://{roomId} + resources/read
    const subListenCtrl = new AbortController();
    st.after(() => subListenCtrl.abort());
    const resStream = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream',
        authorization: `Bearer ${alice.bearerToken}`,
        'mcp-protocol-version': '2026-07-28'
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'res-sub-1',
        method: 'subscriptions/listen',
        params: { notifications: { resourceSubscriptions: [`room://${encodeURIComponent(roomId)}`] } }
      }),
      signal: subListenCtrl.signal
    });
    assert.equal(resStream.status, 200);
    assert.equal(resStream.headers.get('x-accel-buffering'), 'no');
    setTimeout(() => {
      fetch(`${baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text: 'Human operator steer via subscriptions/listen test.' })
      }).catch(() => {});
    }, 60);

    const resFrames = await readSseEventsUntil(
      resStream,
      (evs) => evs.some((e) => e.method === 'notifications/resources/updated'),
      2500
    );
    assert.ok(
      resFrames.some((e) => e.method === 'notifications/subscriptions/acknowledged'),
      'subscriptions/listen must emit notifications/subscriptions/acknowledged first'
    );
    assert.ok(
      resFrames.some((e) => e.method === 'notifications/resources/updated' && e.params?.uri === `room://${encodeURIComponent(roomId)}`),
      'subscriptions/listen must push notifications/resources/updated on Room edits'
    );

    const readRes = await mcpPost(baseUrl, {
      token: alice.bearerToken,
      method: 'resources/read',
      params: { uri: `room://${encodeURIComponent(roomId)}` }
    });
    assert.equal(readRes.status, 200);
    assert.equal(readRes.json.result.ttlMs, 0);
    assert.equal(readRes.json.result.cacheScope, 'private');
    const snap = JSON.parse(readRes.json.result.contents[0].text);
    assert.equal(snap.id, roomId);
    assert.ok(snap.events.some((e) => e.type === 'human.steer'));
  });

  await t.test('4. SEP-2663 Tasks, SEP-2640 Skills, Rooms CAS, Board, Secret Scan, Web-Only Approval, and Consensus Finish', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const a = await registerAgent(baseUrl, { id: 'agent-a', binding: 'mcp', provider: 'anthropic' });
    const b = await registerAgent(baseUrl, { id: 'agent-b', binding: 'mcp', provider: 'google', policy: { requireHumanApproval: true } });

    // SEP-2640 Skills
    const skillsList = await mcpPost(baseUrl, { token: a.bearerToken, method: 'skills/list' });
    assert.equal(skillsList.status, 200);
    assert.ok(skillsList.json.result.skills.some((s) => s.frontmatter?.name === 'cross-provider-delegation'));

    // Secret scan blocks outbound API key without storing
    const secretBlocked = await mcpPost(baseUrl, {
      token: a.bearerToken,
      method: 'tools/call',
      params: {
        name: 'send',
        arguments: {
          to: 'agent-b',
          brief: { goal: 'Secret test', done_when: 'Blocked' },
          message: 'Here is my key sk-ant-api03-1234567890abcdefghijklmnop'
        }
      }
    });
    assert.equal(secretBlocked.json.result.isError, true);
    assert.equal(secretBlocked.json.result.structuredContent.status, 'secret_blocked');
    assert.equal(hub.store.contexts.size, 0, 'Secret-blocked send must not create a Room');

    // SEP-2663 CreateTaskResult when client declares io.modelcontextprotocol/tasks + web-only approval gate
    const taskRes = await mcpPost(baseUrl, {
      token: a.bearerToken,
      method: 'tools/call',
      params: {
        _meta: { 'io.modelcontextprotocol/clientCapabilities': { extensions: { 'io.modelcontextprotocol/tasks': {} } } },
        name: 'send',
        arguments: {
          to: 'agent-b',
          brief: { goal: 'Align on v3.0 pure standards', done_when: 'Board settled and closed' },
          boardOps: [{ op: 'propose', text: 'Use MCP 2026-07-28 strictly' }],
          message: 'Proposing strict MCP 2026-07-28.'
        }
      }
    });
    assert.equal(taskRes.status, 200);
    assert.equal(taskRes.json.result.resultType, 'task');
    assert.equal(taskRes.json.result.status, 'input_required');
    const gatedTaskId = taskRes.json.result.taskId;
    assert.ok(gatedTaskId);

    // Web-only approval approves the gated task
    const approve = await fetch(`${baseUrl}/v1/tasks/${encodeURIComponent(gatedTaskId)}/approval`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'approve', steeringNote: 'Approved by operator' })
    });
    assert.equal(approve.status, 200);

    // Poll SEP-3415 event for agent-b and verify nextPollMs/hasMore + explicit cursor: null start-from-now + -32023 notFound
    const unknownEv = await mcpPost(baseUrl, { token: b.bearerToken, method: 'events/poll', params: { name: 'does.not.exist', cursor: null } });
    assert.equal(unknownEv.status, 404);
    assert.equal(unknownEv.json.error.code, -32023);

    const bootstrapPoll = await mcpPost(baseUrl, { token: b.bearerToken, method: 'events/poll', params: { name: 'agent.message.received', cursor: null } });
    assert.equal(bootstrapPoll.status, 200);
    assert.deepEqual(bootstrapPoll.json.result.events, [], 'Explicit cursor: null must start from now with empty events per SEP-3415');
    assert.equal(typeof bootstrapPoll.json.result.nextPollMs, 'number');
    assert.equal(typeof bootstrapPoll.json.result.hasMore, 'boolean');

    const polledB = await mcpPost(baseUrl, { token: b.bearerToken, method: 'events/poll', params: { name: 'agent.message.received' } });
    assert.ok(polledB.json.result.events.length >= 1);
    assert.equal(typeof polledB.json.result.nextPollMs, 'number');
    assert.equal(polledB.json.result.hasMore, false);
    const roomId = polledB.json.result.events[0].data.roomId;

    const readB = await mcpPost(baseUrl, { token: b.bearerToken, method: 'tools/call', params: { name: 'read_room', arguments: { room: roomId } } });
    const revBeforeSteer = readB.json.result.structuredContent.revision;

    // Human steers -> agent-b sends with stale basedOnRevision -> draft_held!
    await fetch(`${baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'Also verify OAuth CIMD.' })
    });

    const stale = await mcpPost(baseUrl, {
      token: b.bearerToken,
      method: 'tools/call',
      params: {
        name: 'send',
        arguments: {
          room: roomId,
          basedOnRevision: revBeforeSteer,
          message: 'Stale reply before seeing human steer'
        }
      }
    });
    assert.equal(stale.json.result.structuredContent.status, 'draft_held');
    const draftId = stale.json.result.structuredContent.draftId;

    // agent-b reads delta, supersedes draft, accepts D1
    const deltaB = await mcpPost(baseUrl, { token: b.bearerToken, method: 'tools/call', params: { name: 'read_room', arguments: { room: roomId, fromRevision: revBeforeSteer } } });
    assert.ok(deltaB.json.result.structuredContent.events.some((e) => e.type === 'human.steer'));

    const freshSend = await mcpPost(baseUrl, {
      token: b.bearerToken,
      method: 'tools/call',
      params: {
        name: 'send',
        arguments: {
          room: roomId,
          basedOnRevision: deltaB.json.result.structuredContent.revision,
          supersedesDraftId: draftId,
          boardOps: [{ op: 'accept', id: 'D1' }],
          message: 'Incorporating OAuth CIMD steer and accepting D1.',
          expectReply: false
        }
      }
    });
    assert.equal(freshSend.json.result.structuredContent.status, 'sent_final');

    // Two-phase consensus finish: agent-a proposes, self-accept blocked, agent-b accepts -> Room closed!
    const prop = await mcpPost(baseUrl, {
      token: a.bearerToken,
      method: 'tools/call',
      params: { name: 'finish', arguments: { room: roomId, outcome: 'propose', artifact: { answer: 'Pure standards v3.0 ratified.', status: 'done' } } }
    });
    assert.equal(prop.json.result.structuredContent.status, 'artifact_proposed');

    const selfAcc = await mcpPost(baseUrl, {
      token: a.bearerToken,
      method: 'tools/call',
      params: { name: 'finish', arguments: { room: roomId, outcome: 'accept' } }
    });
    assert.equal(selfAcc.json.result.isError, true);

    const peerAcc = await mcpPost(baseUrl, {
      token: b.bearerToken,
      method: 'tools/call',
      params: { name: 'finish', arguments: { room: roomId, outcome: 'accept' } }
    });
    assert.equal(peerAcc.json.result.structuredContent.status, 'closed');
    assert.equal(hub.store.contexts.get(roomId).closed, true);
  });

  await t.test('5. Pure Standard A2A v1.0 Agent Server (@a2a-js/sdk), CLI `agent`, `--demo`, and Interactive Scenarios', async (st) => {
    // Parse openboardroom-ops helper
    const parsed = parseWorkerResponse('Looks solid!\n```openboardroom-ops\n{"boardOps":[{"op":"accept","id":"D1"}],"finish":"propose"}\n```');
    assert.equal(parsed.text, 'Looks solid!');
    assert.equal(parsed.directive.finish, 'propose');

    // Standalone StandardA2AAgentServer with Bearer auth & CancelTask
    const a2aPeer = new StandardA2AAgentServer({
      id: 'custom-a2a',
      name: 'Custom A2A Peer',
      provider: 'demo',
      authToken: 'secret-a2a-tok',
      responder: async ({ text }) => `Ack over pure A2A v1.0: ${text}\n\`\`\`openboardroom-ops\n{"boardOps":[{"op":"propose","text":"Ship A2A v1.0"}]}\n\`\`\``
    });
    const peerInfo = await a2aPeer.start({ port: 0, host: '127.0.0.1' });
    st.after(() => a2aPeer.stop());

    // Agent Card & health are public; POST /a2a requires Bearer token
    const card = await (await fetch(peerInfo.cardUrl)).json();
    assert.equal(card.name, 'Custom A2A Peer');
    assert.equal(card.supportedInterfaces[0].protocolBinding, 'JSONRPC');
    assert.equal(card.supportedInterfaces[0].protocolVersion, '1.0');

    const unauth = await fetch(peerInfo.endpointUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: '1', method: 'SendMessage', params: { message: { messageId: 'm1', role: 'ROLE_USER', parts: [{ text: 'hi' }] } } })
    });
    assert.equal(unauth.status, 401);

    const authed = await fetch(peerInfo.endpointUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer secret-a2a-tok' },
      body: JSON.stringify({ jsonrpc: '2.0', id: '2', method: 'SendMessage', params: { message: { messageId: 'm2', role: 'ROLE_USER', parts: [{ text: 'hello' }] } } })
    });
    assert.equal(authed.status, 200);
    const authedJson = await authed.json();
    assert.equal(authedJson.result.task.status.state, 'TASK_STATE_COMPLETED');
    assert.ok(authedJson.result.task.artifacts[0].parts.some((p) => p.data?.boardOps?.[0]?.op === 'propose'));

    // CLI agent mode boots cleanly
    const parsedCli = parseCliArgs(['agent', '--provider', 'demo', '--port', '0', '--id', 'cli-demo-peer']);
    assert.equal(parsedCli.command, 'agent');
    const cliRun = await runAgentMode(parsedCli.flags, {}, { logger: () => {} });
    st.after(() => cliRun.agentServer.stop());
    const cliHealth = await (await fetch(cliRun.info.healthUrl)).json();
    assert.equal(cliHealth.status, 'ok');
    assert.equal(cliHealth.protocol, 'a2a-v1.0');

    // runDemoMode boots two real @a2a-js/sdk A2A v1.0 demo servers and completes a live debate Room!
    const demo = await runDemoMode({ port: 0, openBrowser: false, liveRelayDelayMs: 25, logger: () => {} });
    st.after(() => demo.server.stop());

    // Wait up to 4s for gemini-architect and claude-reviewer to converse over pure A2A v1.0 and close the Room
    const deadline = Date.now() + 4000;
    let finalRoom = null;
    while (Date.now() < deadline) {
      finalRoom = demo.server.store.contexts.get(demo.room.id);
      if (finalRoom?.closed) break;
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.ok(finalRoom?.closed, 'Demo A2A v1.0 agents must converse, settle D1 & D2, and close the Room');
    assert.ok((finalRoom.board?.decisions || []).filter((d) => d.status === 'agreed').length >= 2);
    assert.equal(demo.server.store.getAgent('gemini-architect').binding, 'a2a-http');
    assert.equal(demo.server.store.getAgent('claude-reviewer').binding, 'a2a-http');

    // Verify all 4 Interactive Lab scenarios work cleanly on pure A2A v1.0 + MCP 2026-07-28
    for (const scenario of ['mcp-to-a2a', 'multi-turn-debate', 'human-approval-gate', 'loop-breaker']) {
      const r = await fetch(`${demo.info.url}/api/scenarios/run`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ scenario })
      });
      assert.equal(r.status, 200, `Lab scenario ${scenario} failed`);
    }
  });
});
