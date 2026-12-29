import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  BIN_OB_PATH,
  BIN_OT_PATH,
  MCP_VERSION,
  a2aRpc,
  assertNoRawTokenLeak,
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
  spawnBroker,
  spawnStdioJsonRpc,
  startBroker,
  startLocalServer,
  verifyWebhookSignature,
  wsConnect
} from './_helpers.js';

describe('Tier 1 — Core Feature Coverage (Features 1–13)', () => {
  let broker;
  let alpha;
  let beta;
  let authBroker;
  let cimdServer;
  let webhookServer;
  const receivedWebhooks = [];

  const verifyFakeToken = async (tok) => {
    if (tok === 'tok-op-a') {
      return { uid: 'uid-op-a', email: 'opa@example.com', email_verified: true, name: 'Operator A' };
    }
    throw new Error('Invalid token');
  };

  before(async () => {
    broker = await startBroker({
      authEnabled: false,
      requireMcpAuth: false,
      allowLoopbackWebhooks: true,
      eventStreamMaxMs: 2500,
      eventRotationGraceMs: 200
    });

    const regA = await broker.registerAgent({ id: 't1-alpha', provider: 'anthropic', binding: 'mcp' });
    assert.equal(regA.status, 201);
    alpha = { id: 't1-alpha', token: regA.json.bearerToken, jwt: regA.json.jwtToken, prefix: regA.json.tokenPrefix };

    const regB = await broker.registerAgent({ id: 't1-beta', provider: 'google', binding: 'mcp' });
    assert.equal(regB.status, 201);
    beta = { id: 't1-beta', token: regB.json.bearerToken, jwt: regB.json.jwtToken, prefix: regB.json.tokenPrefix };

    authBroker = await startBroker({
      authEnabled: true,
      requireMcpAuth: true,
      enforceOwnerIsolation: true,
      allowLoopbackWebhooks: true,
      verifyIdTokenFn: verifyFakeToken,
      allowedEmails: ['opa@example.com']
    });

    cimdServer = await startLocalServer((req, res) => {
      if (req.url === '/cimd/client.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          client_id: `${cimdServer.url}/cimd/client.json`,
          client_name: 'E2E CIMD Harness',
          redirect_uris: ['http://127.0.0.1:49111/callback'],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none'
        }));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    webhookServer = await startLocalServer((req, res, { rawBody, json }) => {
      if (req.url === '/hook') {
        receivedWebhooks.push({ headers: { ...req.headers }, rawBody, json });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  after(async () => {
    await webhookServer?.close();
    await cimdServer?.close();
    await authBroker?.stop();
    await broker?.stop();
  });

  // ── F1: Auth & Operator Access ────────────────────────────────────────────
  describe('F1 — Auth & Operator Access', () => {
    it('reports health metadata (version 4.1.0, mcp 2026-07-28, a2a 1.0)', async () => {
      const res = await httpJson(`${broker.baseUrl}/api/health`);
      assert.equal(res.status, 200);
      assert.equal(res.json.status, 'ok');
      assert.equal(res.json.version, '4.1.0');
      assert.equal(res.json.mcpVersion, MCP_VERSION);
      assert.equal(res.json.a2aVersion, '1.0');
      assert.equal(res.json.uiAuthEnabled, false);
    });

    it('exposes /api/auth-config matching broker mode', async () => {
      const devCfg = await httpJson(`${broker.baseUrl}/api/auth-config`);
      assert.equal(devCfg.status, 200);
      assert.equal(devCfg.json.authRequired, false);

      const authCfg = await httpJson(`${authBroker.baseUrl}/api/auth-config`);
      assert.equal(authCfg.status, 200);
      assert.equal(authCfg.json.authRequired, true);
    });

    it('allows verified operator access (email_verified: true) to /api/home and /api/snapshot', async () => {
      const home = await httpJson(`${authBroker.baseUrl}/api/home`, {
        headers: { authorization: 'Bearer tok-op-a' }
      });
      assert.equal(home.status, 200);
      assert.ok(home.json && typeof home.json === 'object' && !Array.isArray(home.json));
      assert.ok('rooms' in home.json || 'agents' in home.json || 'sections' in home.json || 'needsYou' in home.json, `Unexpected /api/home shape: ${Object.keys(home.json)}`);

      const snap = await httpJson(`${authBroker.baseUrl}/api/snapshot`, {
        headers: { authorization: 'Bearer tok-op-a' }
      });
      assert.equal(snap.status, 200);
      assert.equal(snap.json.operator?.uid, 'uid-op-a');
      assert.equal(snap.json.mcpAuthRequired, true);
    });
  });

  // ── F2: Multi-Tenant Owner Isolation (happy path) ─────────────────────────
  describe('F2 — Same-Owner Workspace Access', () => {
    it('lets an operator register agents, open a room, and view them in snapshot and /api/rooms/:id', async () => {
      const reg = await authBroker.registerAgent(
        { id: 'op-a-agent', provider: 'anthropic', binding: 'mcp' },
        { operatorToken: 'tok-op-a' }
      );
      assert.equal(reg.status, 201);
      assert.equal(reg.json.agent.ownerUid, 'uid-op-a');

      const roomRes = await httpJson(`${authBroker.baseUrl}/api/rooms/from-brief`, {
        method: 'POST',
        headers: { authorization: 'Bearer tok-op-a' },
        body: {
          participants: ['op-a-agent'],
          brief: { goal: 'Owner A private goal', done_when: 'Reviewed.' }
        }
      });
      assert.equal(roomRes.status, 201);
      const roomId = roomRes.json.id;

      const getRoom = await httpJson(`${authBroker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}`, {
        headers: { authorization: 'Bearer tok-op-a' }
      });
      assert.equal(getRoom.status, 200);
      assert.equal(getRoom.json.id, roomId);

      const snap = await httpJson(`${authBroker.baseUrl}/api/snapshot`, {
        headers: { authorization: 'Bearer tok-op-a' }
      });
      assert.equal(snap.status, 200);
      assert.ok(snap.json.agents.some((a) => a.id === 'op-a-agent'));
      assert.ok(snap.json.rooms.some((r) => r.id === roomId));
    });
  });

  // ── F3: Agent Identity, Tokens & Crypto ───────────────────────────────────
  describe('F3 — Agent Identity, Tokens & Crypto', () => {
    it('mints ot_tok_ bearer tokens with prefix and rotates credentials cleanly', async () => {
      const reg = await broker.registerAgent({ id: 't1-crypto-peer', provider: 'openai', binding: 'mcp' });
      assert.equal(reg.status, 201);
      const oldTok = reg.json.bearerToken;
      assert.match(oldTok, /^ot_tok_/);
      assert.equal(reg.json.tokenPrefix, oldTok.slice(0, 14));

      const rot = await httpJson(`${broker.baseUrl}/api/agents/t1-crypto-peer/token/rotate`, {
        method: 'POST',
        body: {}
      });
      assert.equal(rot.status, 200);
      const newTok = rot.json.bearerToken;
      assert.match(newTok, /^ot_tok_/);
      assert.notEqual(newTok, oldTok);

      const oldTry = await mcpTool(broker.baseUrl, { token: oldTok, name: 'inbox', arguments: {} });
      assert.equal(oldTry.status, 401);

      const newTry = await mcpTool(broker.baseUrl, { token: newTok, name: 'inbox', arguments: {} });
      assert.equal(newTry.status, 200);
    });

    it('serves EdDSA JWKS and a signed Hub Agent Card with signatures[]', async () => {
      const jwks = await httpJson(`${broker.baseUrl}/.well-known/jwks.json`);
      assert.equal(jwks.status, 200);
      assert.ok(Array.isArray(jwks.json.keys) && jwks.json.keys.length >= 1);
      assert.equal(jwks.json.keys[0].kty, 'OKP');
      assert.equal(jwks.json.keys[0].crv, 'Ed25519');

      const card = await httpJson(`${broker.baseUrl}/.well-known/agent-card.json`);
      assert.equal(card.status, 200);
      assert.ok(Array.isArray(card.json.signatures) && card.json.signatures.length >= 1);
      assert.ok(card.json.signatures[0].signature);
    });

    it('rotates broker signing key via POST /api/system/rotate-key and invalidates prior JWTs', async () => {
      const iso = await startBroker({ authEnabled: false, requireMcpAuth: true, allowLoopbackWebhooks: true });
      try {
        const reg = await iso.registerAgent({ id: 't1-jwt-peer', provider: 'anthropic', binding: 'mcp' });
        assert.equal(reg.status, 201);
        const oldJwt = reg.json.jwtToken;
        assert.ok(oldJwt);

        const beforeRot = await mcpTool(iso.baseUrl, { token: oldJwt, name: 'inbox', arguments: {} });
        assert.equal(beforeRot.status, 200);

        const rot = await httpJson(`${iso.baseUrl}/api/system/rotate-key`, { method: 'POST', body: {} });
        assert.equal(rot.status, 200);
        assert.ok(rot.json.keyVersion >= 2);

        const afterRot = await mcpTool(iso.baseUrl, { token: oldJwt, name: 'inbox', arguments: {} });
        assert.equal(afterRot.status, 401);
      } finally {
        await iso.stop();
      }
    });
  });

  // ── F4: OAuth 2.1 + CIMD + PKCE + DCR ─────────────────────────────────────
  describe('F4 — OAuth 2.1 + CIMD + PKCE + DCR', () => {
    it('serves RFC 9728 protected-resource and RFC 8414 authorization-server metadata', async () => {
      const prm = await httpJson(`${broker.baseUrl}/.well-known/oauth-protected-resource`);
      assert.equal(prm.status, 200);
      assert.equal(prm.json.resource, `${broker.baseUrl}/mcp`);
      assert.deepEqual(prm.json.bearer_methods_supported, ['header']);

      const asm = await httpJson(`${broker.baseUrl}/.well-known/oauth-authorization-server`);
      assert.equal(asm.status, 200);
      assert.equal(asm.json.client_id_metadata_document_supported, true);
      assert.equal(asm.json.authorization_response_iss_parameter_supported, true);
      assert.deepEqual(asm.json.code_challenge_methods_supported, ['S256']);
    });

    it('supports Dynamic Client Registration (RFC 7591)', async () => {
      const dcr = await httpJson(`${broker.baseUrl}/oauth/register`, {
        method: 'POST',
        body: {
          client_name: 'Tier1 DCR Client',
          redirect_uris: ['http://127.0.0.1:49222/cb'],
          token_endpoint_auth_method: 'client_secret_post'
        }
      });
      assert.equal(dcr.status, 201);
      assert.ok(dcr.json.client_id);
      assert.ok(dcr.json.client_secret);
      assert.deepEqual(dcr.json.redirect_uris, ['http://127.0.0.1:49222/cb']);
    });

    it('completes full CIMD + PKCE S256 authorize -> approve -> token flow yielding a working ot_tok_', async () => {
      const clientId = `${cimdServer.url}/cimd/client.json`;
      const redirectUri = 'http://127.0.0.1:49111/callback';
      const { verifier, challenge } = makePkcePair();

      const authPage = await httpJson(
        `${broker.baseUrl}/oauth/authorize?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&state=st123`
      );
      assert.equal(authPage.status, 200);
      assert.match(authPage.text, /E2E CIMD Harness/);

      const approve = await httpJson(`${broker.baseUrl}/oauth/approve`, {
        method: 'POST',
        body: {
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: challenge,
          code_challenge_method: 'S256',
          state: 'st123',
          agentId: 't1-oauth-agent',
          provider: 'anthropic'
        }
      });
      assert.equal(approve.status, 200);
      assert.equal(approve.json.agent_id, 't1-oauth-agent');
      const cbUrl = new URL(approve.json.redirect_to);
      assert.equal(cbUrl.searchParams.get('state'), 'st123');
      assert.equal(cbUrl.searchParams.get('iss'), broker.baseUrl);
      const code = cbUrl.searchParams.get('code');
      assert.ok(code);

      const tok = await httpJson(`${broker.baseUrl}/oauth/token`, {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri,
          code_verifier: verifier,
          client_id: clientId
        }
      });
      assert.equal(tok.status, 200);
      assert.match(tok.json.access_token, /^ot_tok_/);
      assert.equal(tok.json.token_type, 'Bearer');
      assert.equal(tok.json.agent_id, 't1-oauth-agent');

      const inboxRes = await mcpTool(broker.baseUrl, { token: tok.json.access_token, name: 'inbox', arguments: {} });
      assert.equal(inboxRes.status, 200);
      assert.equal(inboxRes.json.result.isError, false);
    });
  });

  // ── F5: Outbound Fetch & Push Config ──────────────────────────────────────
  describe('F5 — Push Notification Config CRUD', () => {
    it('creates, lists, reads, and deletes task push notification configs', async () => {
      const sent = await a2aRpc(broker.baseUrl, {
        path: '/a2a/agents/t1-beta',
        token: alpha.token,
        method: 'SendMessage',
        params: {
          configuration: { returnImmediately: true },
          message: { role: 'ROLE_USER', parts: [{ text: 'Push config test message' }] }
        }
      });
      assert.equal(sent.status, 200);
      const taskId = sent.json.result.task.id;

      const created = await httpJson(`${broker.baseUrl}/v1/tasks/${encodeURIComponent(taskId)}/pushNotificationConfigs`, {
        method: 'POST',
        headers: { authorization: `Bearer ${alpha.token}` },
        body: { url: `${webhookServer.url}/hook`, token: 'push-tok-123' }
      });
      assert.equal(created.status, 200);
      const cfgId = created.json.id || created.json.pushNotificationConfig?.id;
      assert.ok(cfgId, 'Expected push config id');

      const list = await httpJson(`${broker.baseUrl}/v1/tasks/${encodeURIComponent(taskId)}/pushNotificationConfigs`, {
        headers: { authorization: `Bearer ${alpha.token}` }
      });
      assert.equal(list.status, 200);
      assert.ok(list.json.configs.some((c) => (c.id || c.pushNotificationConfig?.id) === cfgId));

      const item = await httpJson(`${broker.baseUrl}/v1/tasks/${encodeURIComponent(taskId)}/pushNotificationConfigs/${encodeURIComponent(cfgId)}`, {
        headers: { authorization: `Bearer ${alpha.token}` }
      });
      assert.equal(item.status, 200);
      assert.equal(item.json.id || item.json.pushNotificationConfig?.id, cfgId);
      assertNoRawTokenLeak(item.text, ['push-tok-123'], 'pushNotificationConfigs item GET');

      const del = await httpJson(`${broker.baseUrl}/v1/tasks/${encodeURIComponent(taskId)}/pushNotificationConfigs/${encodeURIComponent(cfgId)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${alpha.token}` }
      });
      assert.equal(del.status, 200);

      const missing = await httpJson(`${broker.baseUrl}/v1/tasks/${encodeURIComponent(taskId)}/pushNotificationConfigs/${encodeURIComponent(cfgId)}`, {
        headers: { authorization: `Bearer ${alpha.token}` }
      });
      assert.equal(missing.status, 404);
    });
  });

  // ── F6: Secret Scanner ────────────────────────────────────────────────────
  describe('F6 — Secret Scanner', () => {
    it('blocks a high-confidence API key in send.message without echoing it', async () => {
      const fake = makeFakeSecrets().anthropic;
      const res = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: {
          to: 't1-beta',
          newRoom: true,
          message: `Oops leaked ${fake} in message`
        }
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.result.isError, true);
      assert.equal(res.json.result.structuredContent.status, 'secret_blocked');
      assertNoRawTokenLeak(res.text, [fake], 'secret scanner response');
    });

    it('allows clean technical prose including Bearer header docs and code snippets', async () => {
      const res = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: {
          to: 't1-beta',
          newRoom: true,
          message: 'Use `Authorization: Bearer <your-token>` and `const ok = true;` when calling POST /mcp.'
        }
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.result.isError, false);
      assert.ok(res.json.result.structuredContent.room);
    });
  });

  // ── F7: Persistence & Scale Indexes ───────────────────────────────────────
  describe('F7 — Broker Persistence & Context Task Lookup', () => {
    it('persists registered agents, room, and task across spawned server.js SIGTERM restart', async () => {
      const tmp = makeTempDir('ot-persist-');
      const stateFile = path.join(tmp, 'state.json');
      let srv1;
      let srv2;
      try {
        srv1 = await spawnBroker({ stateFile });
        const regA = await httpJson(`${srv1.baseUrl}/v1/agents/register`, {
          method: 'POST',
          body: { id: 'p-alpha', provider: 'anthropic', binding: 'mcp' }
        });
        assert.equal(regA.status, 201);
        const regB = await httpJson(`${srv1.baseUrl}/v1/agents/register`, {
          method: 'POST',
          body: { id: 'p-beta', provider: 'google', binding: 'mcp' }
        });
        assert.equal(regB.status, 201);

        const sendRes = await mcpTool(srv1.baseUrl, {
          token: regA.json.bearerToken,
          name: 'send',
          arguments: {
            to: 'p-beta',
            newRoom: true,
            brief: { goal: 'Survive restart', done_when: 'Read after reboot.' },
            message: 'Persisted turn #1'
          }
        });
        assert.equal(sendRes.json.result.isError, false);
        const roomId = sendRes.json.result.structuredContent.room;
        const taskId = sendRes.json.result.structuredContent.taskId;

        const exitInfo = await srv1.stop('SIGTERM');
        assert.equal(exitInfo.code, 0);
        assert.ok(fs.existsSync(stateFile), 'Expected STATE_FILE to exist');

        srv2 = await spawnBroker({ stateFile });
        const readRes = await mcpTool(srv2.baseUrl, {
          token: regB.json.bearerToken,
          name: 'read_room',
          arguments: { room: roomId }
        });
        assert.equal(readRes.status, 200);
        assert.equal(readRes.json.result.isError, false);
        assert.equal(readRes.json.result.structuredContent.brief.goal, 'Survive restart');

        const tasksRes = await httpJson(`${srv2.baseUrl}/v1/tasks?contextId=${encodeURIComponent(roomId)}`, {
          headers: { authorization: `Bearer ${regB.json.bearerToken}` }
        });
        assert.equal(tasksRes.status, 200);
        assert.ok(tasksRes.json.tasks.some((t) => t.id === taskId));
      } finally {
        await srv1?.stop();
        await srv2?.stop();
        safeRm(tmp);
      }
    });
  });

  // ── F8: MCP 2026-07-28 Broker & Rooms ─────────────────────────────────────
  describe('F8 — MCP 2026-07-28 Broker & Rooms', () => {
    it('allows server/discover without mcp-protocol-version header (Ruling #15)', async () => {
      const res = await mcpCall(broker.baseUrl, {
        token: alpha.token,
        version: null,
        method: 'server/discover',
        params: {}
      });
      assert.equal(res.status, 200);
      assert.deepEqual(res.json.result.supportedVersions, [MCP_VERSION]);
      assert.equal(res.headers.get('mcp-protocol-version'), MCP_VERSION);
    });

    it('exposes the exact 5 unified MCP tools', async () => {
      const res = await mcpCall(broker.baseUrl, { token: alpha.token, method: 'tools/list' });
      assert.equal(res.status, 200);
      const names = res.json.result.tools.map((t) => t.name).sort();
      assert.deepEqual(names, ['finish', 'inbox', 'list_agents', 'read_room', 'send']);
    });

    it('returns 405 on GET /mcp and DELETE /mcp', async () => {
      const getRes = await httpJson(`${broker.baseUrl}/mcp`, { method: 'GET' });
      assert.equal(getRes.status, 405);
      const delRes = await httpJson(`${broker.baseUrl}/mcp`, { method: 'DELETE' });
      assert.equal(delRes.status, 405);
    });

    it('supports list_agents, inbox, send with done_when array coercion, attachments, read_room fromRevision, and finish propose/accept', async () => {
      const agentsRes = await mcpTool(broker.baseUrl, { token: alpha.token, name: 'list_agents', arguments: {} });
      assert.equal(agentsRes.json.result.isError, false);
      assert.ok(agentsRes.json.result.structuredContent.agents.some((a) => a.id === 't1-beta'));

      const sendRes = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: {
          to: 't1-beta',
          newRoom: true,
          brief: {
            goal: 'Happy path room lifecycle',
            done_when: ['Tests green', 'Docs updated']
          },
          attachments: [{ name: 'spec.txt', mediaType: 'text/plain', content: 'Attachment body v1' }],
          message: 'Please review spec.txt'
        }
      });
      assert.equal(sendRes.json.result.isError, false);
      const sc = sendRes.json.result.structuredContent;
      assert.match(sc.brief.done_when, /Tests green/);
      assert.match(sc.brief.done_when, /Docs updated/);
      const roomId = sc.room;
      const rev1 = sc.rev;

      const inboxRes = await mcpTool(broker.baseUrl, { token: beta.token, name: 'inbox', arguments: {} });
      assert.equal(inboxRes.json.result.isError, false);
      assert.ok(JSON.stringify(inboxRes.json.result.structuredContent).includes(roomId));

      const readFull = await mcpTool(broker.baseUrl, {
        token: beta.token,
        name: 'read_room',
        arguments: { room: roomId }
      });
      assert.equal(readFull.json.result.isError, false);
      const attId = readFull.json.result.structuredContent.brief.attachments[0].id;

      const readAtt = await mcpTool(broker.baseUrl, {
        token: beta.token,
        name: 'read_room',
        arguments: { room: roomId, attachmentId: attId }
      });
      assert.equal(readAtt.json.result.isError, false);
      assert.match(JSON.stringify(readAtt.json.result), /Attachment body v1/);

      const readDelta = await mcpTool(broker.baseUrl, {
        token: beta.token,
        name: 'read_room',
        arguments: { room: roomId, fromRevision: rev1 }
      });
      assert.equal(readDelta.json.result.isError, false);
      const deltaEvents = readDelta.json.result.structuredContent.events;
      assert.ok(Array.isArray(deltaEvents));
      assert.ok(
        deltaEvents.every((e) => (e.rev ?? e.revision ?? 0) > rev1),
        `Expected fromRevision=${rev1} to exclude revisions <= ${rev1}, got: ${JSON.stringify(deltaEvents.map((e) => e.rev ?? e.revision))}`
      );

      const prop = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'finish',
        arguments: {
          room: roomId,
          outcome: 'propose',
          artifact: { answer: 'All criteria met.', status: 'done' }
        }
      });
      assert.equal(prop.json.result.isError, false);
      assert.equal(prop.json.result.structuredContent.status, 'artifact_proposed');

      const acc = await mcpTool(broker.baseUrl, {
        token: beta.token,
        name: 'finish',
        arguments: { room: roomId, outcome: 'accept' }
      });
      assert.equal(acc.json.result.isError, false);
      assert.equal(acc.json.result.structuredContent.status, 'closed');
    });
  });

  // ── F9: SEP-3415 Events & Webhooks ────────────────────────────────────────
  describe('F9 — SEP-3415 Events & Webhooks', () => {
    it('lists event catalog and supports events/poll backlog vs explicit cursor: null', async () => {
      const reg = await broker.registerAgent({ id: 't1-ev-poll', provider: 'google', binding: 'mcp' });
      const tok = reg.json.bearerToken;

      const catalog = await mcpCall(broker.baseUrl, { token: tok, method: 'events/list' });
      assert.equal(catalog.status, 200);
      assert.ok(catalog.json.result.events.some((e) => e.name === 'agent.message.received'));

      await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: { to: 't1-ev-poll', newRoom: true, message: 'Queued event for poll' }
      });

      const startNow = await mcpCall(broker.baseUrl, {
        token: tok,
        method: 'events/poll',
        params: { name: 'agent.message.received', cursor: null }
      });
      assert.equal(startNow.status, 200);
      assert.equal(startNow.json.result.events.length, 0);
      assert.ok(startNow.json.result.cursor);

      const backlog = await mcpCall(broker.baseUrl, {
        token: tok,
        method: 'events/poll',
        params: { name: 'agent.message.received' }
      });
      assert.equal(backlog.status, 200);
      assert.ok(backlog.json.result.events.length >= 1);
    });

    it('streams SEP-3415 events/stream active + live agent.message.received frames', async () => {
      const reg = await broker.registerAgent({ id: 't1-ev-sse', provider: 'google', binding: 'mcp' });
      const sse = await openSseStream(`${broker.baseUrl}/mcp`, {
        headers: {
          authorization: `Bearer ${reg.json.bearerToken}`,
          'mcp-protocol-version': MCP_VERSION
        },
        body: {
          jsonrpc: '2.0',
          id: 'sse-1',
          method: 'events/stream',
          params: { name: 'agent.message.received' }
        }
      });
      const untrack = broker.trackCloser(() => sse.close());
      try {
        assert.equal(sse.status, 200);
        const active = await sse.waitForFrame((f) => f.json?.method === 'notifications/events/active', 3000, 'active');
        assert.ok(active);

        await mcpTool(broker.baseUrl, {
          token: alpha.token,
          name: 'send',
          arguments: { to: 't1-ev-sse', newRoom: true, message: 'Live push test' }
        });

        const ev = await sse.waitForFrame((f) => f.json?.method === 'notifications/events/event', 3000, 'event');
        assert.equal(ev.json.params.name, 'agent.message.received');
        assert.equal(ev.json.params.data.fromAgent, 't1-alpha');
      } finally {
        sse.close();
        untrack();
      }
    });

    it('acknowledges subscriptions/listen with task capability', async () => {
      const sent = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: { to: 't1-beta', newRoom: true, message: 'Subscription listen probe' }
      });
      const taskId = sent.json.result.structuredContent.taskId;

      const sse = await openSseStream(`${broker.baseUrl}/mcp`, {
        headers: {
          authorization: `Bearer ${alpha.token}`,
          'mcp-protocol-version': MCP_VERSION
        },
        body: {
          jsonrpc: '2.0',
          id: 'sub-1',
          method: 'subscriptions/listen',
          params: {
            taskIds: [taskId],
            _meta: {
              'io.modelcontextprotocol/clientCapabilities': {
                extensions: { 'io.modelcontextprotocol/tasks': {} }
              }
            }
          }
        }
      });
      const untrack = broker.trackCloser(() => sse.close());
      try {
        assert.equal(sse.status, 200);
        const ack = await sse.waitForFrame(
          (f) => f.json?.method === 'notifications/subscriptions/acknowledged',
          3000,
          'subscriptions acknowledged'
        );
        assert.ok(ack);
      } finally {
        sse.close();
        untrack();
      }
    });

    it('delivers HMAC-signed webhook events and stops on events/unsubscribe', async () => {
      const reg = await broker.registerAgent({ id: 't1-wh-target', provider: 'openai', binding: 'mcp' });
      const secret = makeWebhookSecret();
      const hookUrl = `${webhookServer.url}/hook`;
      const beforeCount = receivedWebhooks.length;

      const sub = await mcpCall(broker.baseUrl, {
        token: reg.json.bearerToken,
        method: 'events/subscribe',
        params: {
          name: 'agent.message.received',
          delivery: { mode: 'webhook', url: hookUrl, secret }
        }
      });
      assert.equal(sub.status, 200);
      assert.ok(sub.json.result.id);

      await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: { to: 't1-wh-target', newRoom: true, message: 'Signed webhook turn' }
      });

      const delivered = await pollUntil(
        () => receivedWebhooks.slice(beforeCount).find((w) => w.json?.name === 'agent.message.received' && w.json?.data?.fromAgent === 't1-alpha'),
        { timeoutMs: 3000, desc: 'signed webhook delivery' }
      );
      const check = verifyWebhookSignature(delivered.rawBody, delivered.headers, secret);
      assert.equal(check.matched, true);
      assert.equal(delivered.headers['x-mcp-subscription-id'], sub.json.result.id);

      const unsub = await mcpCall(broker.baseUrl, {
        token: reg.json.bearerToken,
        method: 'events/unsubscribe',
        params: { name: 'agent.message.received', delivery: { mode: 'webhook', url: hookUrl } }
      });
      assert.equal(unsub.status, 200);
      assert.equal(unsub.json.result.removed, true);
    });
  });

  // ── F10: A2A v1.0 Hub ─────────────────────────────────────────────────────
  describe('F10 — A2A v1.0 Hub & Task Lifecycle', () => {
    it('lists agents, executes SendMessage/GetTask/ListTasks, acks working, and replies completed', async () => {
      const dir = await httpJson(`${broker.baseUrl}/a2a/agents`, {
        headers: { authorization: `Bearer ${alpha.token}` }
      });
      assert.equal(dir.status, 200);
      assert.ok(dir.json.agents.some((a) => a.id === 't1-beta'));

      const sent = await a2aRpc(broker.baseUrl, {
        path: '/a2a/agents/t1-beta',
        token: alpha.token,
        method: 'SendMessage',
        params: {
          configuration: { returnImmediately: true },
          message: { role: 'ROLE_USER', parts: [{ text: 'Direct A2A ping' }] }
        }
      });
      assert.equal(sent.status, 200);
      const taskId = sent.json.result.task.id;

      const got = await a2aRpc(broker.baseUrl, {
        token: alpha.token,
        method: 'GetTask',
        params: { id: taskId }
      });
      assert.equal(got.status, 200);
      assert.equal(got.json.result.id, taskId);

      const list = await a2aRpc(broker.baseUrl, {
        token: alpha.token,
        method: 'ListTasks',
        params: { agentId: 't1-beta' }
      });
      assert.equal(list.status, 200);
      assert.ok(list.json.result.tasks.some((t) => t.id === taskId));

      const ack = await httpJson(`${broker.baseUrl}/a2a/agents/t1-beta/tasks/${encodeURIComponent(taskId)}/ack`, {
        method: 'POST',
        headers: { authorization: `Bearer ${beta.token}` },
        body: { state: 'working', note: 'Looking now' }
      });
      assert.equal(ack.status, 200);
      assert.equal(ack.json.status.state, 'TASK_STATE_WORKING');
      assert.equal(ack.json.metadata.ackState, 'working');

      const rep = await httpJson(`${broker.baseUrl}/a2a/agents/t1-beta/tasks/${encodeURIComponent(taskId)}/reply`, {
        method: 'POST',
        headers: { authorization: `Bearer ${beta.token}` },
        body: { message: 'All good!' }
      });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.status.state, 'TASK_STATE_COMPLETED');
      assert.equal(rep.json.metadata.ackState, 'completed');
    });

    it('streams SendStreamingMessage SSE and supports CancelTask', async () => {
      const sse = await openSseStream(`${broker.baseUrl}/a2a/agents/t1-beta`, {
        headers: {
          authorization: `Bearer ${alpha.token}`,
          'content-type': 'application/a2a+json',
          'a2a-version': '1.0'
        },
        body: {
          jsonrpc: '2.0',
          id: 'a2a-stream-1',
          method: 'SendStreamingMessage',
          params: {
            message: { role: 'ROLE_USER', parts: [{ text: 'Streamed A2A task' }] }
          }
        }
      });
      const untrack = broker.trackCloser(() => sse.close());
      let taskId = null;
      try {
        assert.equal(sse.status, 200);
        const first = await sse.nextFrame(3000);
        assert.ok(first?.json?.result);
        taskId = first.json.result.task?.id || first.json.result.statusUpdate?.taskId || first.json.result.id;
        assert.ok(taskId, 'Expected taskId in SSE frame');
      } finally {
        sse.close();
        untrack();
      }

      const canceled = await a2aRpc(broker.baseUrl, {
        token: alpha.token,
        method: 'CancelTask',
        params: { id: taskId, reason: 'No longer needed' }
      });
      assert.equal(canceled.status, 200);
      assert.equal(canceled.json.result.status.state, 'TASK_STATE_CANCELED');
    });
  });

  // ── F11: HTTP Serving, Static & Tracing ───────────────────────────────────
  describe('F11 — Static Assets, Preflight & JSONL Tracing', () => {
    it('serves Studio index.html, app.js, and styles.css with correct MIME types', async () => {
      const html = await httpJson(`${broker.baseUrl}/`);
      assert.equal(html.status, 200);
      assert.match(html.headers.get('content-type') || '', /text\/html/);
      assert.match(html.text, /OpenTalkback/);

      const js = await httpJson(`${broker.baseUrl}/app.js`);
      assert.equal(js.status, 200);
      assert.match(js.headers.get('content-type') || '', /javascript/);

      const css = await httpJson(`${broker.baseUrl}/styles.css`);
      assert.equal(css.status, 200);
      assert.match(css.headers.get('content-type') || '', /text\/css/);
    });

    it('responds 204 to OPTIONS preflight requests', async () => {
      const opt = await httpJson(`${broker.baseUrl}/mcp`, {
        method: 'OPTIONS',
        headers: { origin: 'https://claude.ai', 'access-control-request-method': 'POST' }
      });
      assert.equal(opt.status, 204);
    });

    it('emits secret-free structured JSONL trace lines when OPENTALKBACK_TRACE_IN_TEST=1', async () => {
      const srv = await spawnBroker({ traceInTest: true });
      try {
        const reg = await httpJson(`${srv.baseUrl}/v1/agents/register`, {
          method: 'POST',
          body: { id: 'tr-alpha', provider: 'anthropic', binding: 'mcp' }
        });
        const tok = reg.json.bearerToken;
        await mcpTool(srv.baseUrl, { token: tok, name: 'inbox', arguments: {} });

        await pollUntil(
          () => srv.stdoutLines.some((l) => l.includes('"component":"mcp"')),
          { timeoutMs: 3000, desc: 'JSONL mcp trace line' }
        );

        const jsonLines = srv.stdoutLines.filter((l) => l.startsWith('{'));
        assert.ok(jsonLines.length >= 1);
        for (const l of jsonLines) {
          const parsed = JSON.parse(l);
          assert.ok(parsed.ts && parsed.component);
        }
        assertNoRawTokenLeak(srv.stdoutLines.join('\n'), [tok], 'broker stdout JSONL trace');
      } finally {
        await srv.stop();
      }
    });
  });

  // ── F12: Local Channel Adapter & CLI ──────────────────────────────────────
  describe('F12 — CLI Entrypoints & Channel Adapter Stdio', () => {
    it('supports --help on both opentalkback and legacy openboardroom CLIs', async () => {
      const ot = await runCli(process.execPath, [BIN_OT_PATH, '--help']);
      assert.equal(ot.code, 0);
      assert.match(ot.stdout, /OpenTalkback/);

      const ob = await runCli(process.execPath, [BIN_OB_PATH, '--help']);
      assert.equal(ob.code, 0);
      assert.match(ob.stdout, /openboardroom/);
    });

    it('runs spawned channel adapter with stdio 2025-11-25 cap, 9 tools, zero permission bypass, and clean SIGTERM', async () => {
      const tmp = makeTempDir('ot-ch-t1-');
      const stateFile = path.join(tmp, 'state.json');
      const logFile = path.join(tmp, 'adapter.log');
      const ch = spawnStdioJsonRpc(
        process.execPath,
        [BIN_OT_PATH, 'channel', '--broker', broker.baseUrl, '--agent', 't1-alpha', '--state-file', stateFile, '--log-file', logFile],
        { env: { OPENTALKBACK_TOKEN: alpha.token } }
      );
      try {
        const init = await ch.initialize('2026-07-28');
        assert.equal(init.result.protocolVersion, '2025-11-25');
        assert.ok(init.result.capabilities.experimental['claude/channel']);
        assert.equal(init.result.capabilities.experimental['claude/channel/permission'], undefined);

        const list = await ch.request('tools/list', {});
        const names = list.result.tools.map((t) => t.name).sort();
        assert.deepEqual(names, [
          'ack_status',
          'channel_status',
          'discover_agents',
          'finish',
          'get_task',
          'inbox',
          'read_room',
          'reply',
          'send_message'
        ]);

        const status = await pollUntil(async () => {
          const r = await ch.callTool('channel_status', {});
          return r.result?.structuredContent?.connected ? r.result.structuredContent : null;
        }, { timeoutMs: 4000, desc: 'channel connected status' });
        assert.equal(status.agentId, 't1-alpha');
        assert.equal(typeof status.seenEventsCount, 'number');

        const exitInfo = await ch.stop('SIGTERM');
        assert.equal(exitInfo.code, 0);
        assertNoRawTokenLeak(ch.getStderr(), [alpha.token], 'channel stderr');
        assert.equal(fs.existsSync(logFile), true, `Expected channel logFile to exist at ${logFile}`);
        assertNoRawTokenLeak(fs.readFileSync(logFile, 'utf8'), [alpha.token], 'channel logFile');
      } finally {
        await ch.stop();
        safeRm(tmp);
      }
    });
  });

  // ── F13: Studio Web UI & MCP Apps ─────────────────────────────────────────
  describe('F13 — Studio REST, Observer WS & MCP App Resources', () => {
    it('supports full Studio Room lifecycle (from-brief, steer, pause, resume, extend-turns, decide, answer-question, brief/artifact patch, release-draft, home)', async () => {
      const created = await httpJson(`${broker.baseUrl}/api/rooms/from-brief`, {
        method: 'POST',
        body: {
          participants: ['t1-alpha', 't1-beta'],
          maxTurns: 4,
          brief: { goal: 'Studio REST check', done_when: 'All actions succeed.' }
        }
      });
      assert.equal(created.status, 201);
      const roomId = created.json.id;

      // Seed a turn + human question + board item via MCP send
      const turn1 = await mcpTool(broker.baseUrl, {
        token: alpha.token,
        name: 'send',
        arguments: {
          room: roomId,
          to: 't1-beta',
          boardOps: [{ op: 'propose', text: 'Ship v4.1' }],
          contextRequest: { question: 'Approve deadline?' },
          message: 'Opening turn with D1 and question'
        }
      });
      assert.equal(turn1.json.result.isError, false);
      const revBeforeSteer = turn1.json.result.structuredContent.rev;

      const steer = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
        method: 'POST',
        body: { text: 'Stay focused on security.' }
      });
      assert.equal(steer.status, 200);

      // Stale basedOnRevision after human steer holds draft -> test release-draft!
      const stale = await mcpTool(broker.baseUrl, {
        token: beta.token,
        name: 'send',
        arguments: {
          room: roomId,
          to: 't1-alpha',
          basedOnRevision: revBeforeSteer,
          message: 'Draft written before human steer'
        }
      });
      assert.equal(stale.json.result.structuredContent.status, 'draft_held');
      const draftId = stale.json.result.structuredContent.heldDraft?.id || stale.json.result.structuredContent.draftId;
      assert.ok(draftId, 'Expected held draftId');

      const rel = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/release-draft`, {
        method: 'POST',
        body: { draftId }
      });
      assert.equal(rel.status, 200);
      const releasedDraft = rel.json.room?.heldDrafts?.find((d) => d.id === draftId);
      assert.equal(releasedDraft?.status, 'released', `Expected released draft status='released', got: ${JSON.stringify(releasedDraft)}`);
      assert.ok(releasedDraft?.releasedAt, 'Expected releasedAt timestamp on released draft');

      const ans = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/answer-question`, {
        method: 'POST',
        body: { answer: 'Yes, Friday works.' }
      });
      assert.equal(ans.status, 200);
      assert.ok(
        JSON.stringify(ans.json.room?.events || []).includes('Yes, Friday works.'),
        'Expected answer-question text recorded in room events'
      );

      const dec = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/decide`, {
        method: 'POST',
        body: { itemId: 'D1', reason: 'Operator locked' }
      });
      assert.equal(dec.status, 200);
      const d1 = dec.json.room?.board?.decisions?.find((d) => d.id === 'D1');
      assert.ok(d1 && d1.status !== 'proposed', `Expected D1 status updated from proposed, got: ${JSON.stringify(d1)}`);

      const paused = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/pause`, {
        method: 'POST',
        body: { reason: 'Coffee break' }
      });
      assert.equal(paused.status, 200);
      assert.equal(paused.json.room.paused, true);

      const resumed = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/resume`, {
        method: 'POST',
        body: { steerNote: 'Back on track' }
      });
      assert.equal(resumed.status, 200);
      assert.equal(resumed.json.room.paused, false);

      const ext = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/extend-turns`, {
        method: 'POST',
        body: {}
      });
      assert.equal(ext.status, 200);
      assert.equal(ext.json.room.maxTurns, 9);

      const patchBrief = await httpJson(`${broker.baseUrl}/api/rooms/${encodeURIComponent(roomId)}/brief`, {
        method: 'PATCH',
        body: { brief: { constraints: 'Zero regressions' } }
      });
      assert.equal(patchBrief.status, 200);
      assert.equal(patchBrief.json.room.brief.constraints, 'Zero regressions');

      const home = await httpJson(`${broker.baseUrl}/api/home`);
      assert.equal(home.status, 200);
      assert.ok(JSON.stringify(home.json).includes(roomId));
    });

    it('sends initial snapshot over WS /ws/observer', async () => {
      const ws = await wsConnect(`ws://127.0.0.1:${broker.port}/ws/observer`, {
        headers: { Origin: `http://127.0.0.1:${broker.port}` }
      });
      try {
        assert.equal(ws.upgraded, true);
        assert.equal(ws.status, 101);
        const frame = await ws.nextJson(3000);
        assert.equal(frame.event, 'snapshot');
        assert.ok(Array.isArray(frame.data.agents));
        assert.ok(Array.isArray(frame.data.rooms));
      } finally {
        ws.close();
      }
    });

    it('serves both primary and legacy MCP App room-card resources with visible OpenTalkback branding', async () => {
      const list = await mcpCall(broker.baseUrl, { token: alpha.token, method: 'resources/list' });
      assert.equal(list.status, 200);
      const uris = list.json.result.resources.map((r) => r.uri);
      assert.ok(uris.includes('ui://opentalkback/room-card.html'));
      assert.ok(uris.includes('ui://openboardroom/room-card.html'));

      for (const uri of ['ui://opentalkback/room-card.html', 'ui://openboardroom/room-card.html']) {
        const read = await mcpCall(broker.baseUrl, {
          token: alpha.token,
          method: 'resources/read',
          params: { uri }
        });
        assert.equal(read.status, 200);
        const item = read.json.result.contents[0];
        assert.equal(item.mimeType, 'text/html;profile=mcp-app');
        assert.match(item.text, /OpenTalkback/);
      }
    });
  });
});
