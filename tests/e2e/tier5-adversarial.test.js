import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import { createSwitchboardServer } from '../../server.js';
import {
  scanValueForSecrets,
  scanTextForSecrets,
  safeOutboundFetch
} from '../../src/security.js';
import { scanValueFailClosed } from '../../src/router.js';
import { parseWorkerResponse, StandardA2AAgentServer } from '../../src/a2a-agent.js';
import { discoverRemoteAgentCard } from '../../src/a2a-bridge.js';
import { FirestoreStatePersistence, FIRESTORE_MAX_DOC_BYTES } from '../../src/persistence.js';
import { McpWebhookManager } from '../../src/mcp-frontier.js';
import {
  analyzeBriefConstraints,
  appendRoomEvent,
  findMissedHumanInterventions,
  humanAnswerQuestion,
  normalizeBrief,
  normalizeStructuredArtifact
} from '../../src/rooms.js';
import { RoomRunner } from '../../src/room-runner.js';
import { ClaudeChannelAdapter } from '../../src/channel-adapter.js';
import { ChannelStateStore } from '../../src/channel-state.js';
import { SwitchboardStore, TASK_STATE } from '../../src/store.js';
import { TrustAuthority } from '../../src/crypto.js';

import {
  BIN_OT_PATH,
  assertNoRawTokenLeak,
  httpJson,
  makeFakeSecrets,
  makeTempDir,
  makeWebhookSecret,
  mcpTool,
  pollUntil,
  safeRm,
  sleep,
  spawnBroker,
  spawnStdioJsonRpc,
  startBroker,
  startLocalServer,
  wsConnect
} from './_helpers.js';

async function startApp(t, opts = {}) {
  const tempDir = makeTempDir('ot-t5-');
  const app = createSwitchboardServer({
    connectDemoAgents: false,
    useFirestore: false,
    allowLoopbackWebhooks: true,
    persistencePath: path.join(tempDir, 'state.json'),
    ...opts
  });
  const info = await app.start({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${info.port}`;
  let stopped = false;
  const stop = async () => {
    if (stopped) return;
    stopped = true;
    try {
      await app.stop();
    } finally {
      app.server?.closeAllConnections?.();
      safeRm(tempDir);
    }
  };
  t.after(stop);
  return { app, info, baseUrl, tempDir, stop };
}

function makeDetachedArrayBuffer(payloadText = '') {
  const bytes = Buffer.from(payloadText, 'utf8');
  const ab = new ArrayBuffer(Math.max(16, bytes.length));
  if (bytes.length > 0) new Uint8Array(ab).set(bytes);
  structuredClone(ab, { transfer: [ab] });
  return ab;
}

function makeDetachedUint8Array(payloadText = '') {
  const bytes = Buffer.from(payloadText, 'utf8');
  const ab = new ArrayBuffer(Math.max(16, bytes.length));
  if (bytes.length > 0) new Uint8Array(ab).set(bytes);
  const view = new Uint8Array(ab);
  structuredClone(ab, { transfer: [ab] });
  return view;
}

function createSseResponse(frames) {
  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    start(controller) {
      for (const frame of frames) {
        controller.enqueue(encoder.encode(`data: ${JSON.stringify(frame)}\n\n`));
      }
      controller.close();
    }
  });
  return new Response(stream, {
    status: 200,
    headers: { 'content-type': 'text/event-stream; charset=utf-8' }
  });
}

function httpRequestWithAgent(agent, { port, path: reqPath, method = 'POST', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers, agent }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode || 0 }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function createPartialFailureFakeFirestore({ failRoomEventsId = null, undefinedRoomId = null, throwTaskDataId = null } = {}) {
  const docs = new Map();
  const setCalls = [];
  const transactionWrites = [];

  const makeSnap = (fullPath, id) => {
    const exists = docs.has(fullPath);
    return {
      id,
      exists,
      ref: makeDocRef(fullPath),
      data: () => {
        if (fullPath === `rooms/${undefinedRoomId}`) return undefined;
        if (fullPath === `tasks/${throwTaskDataId}`) {
          throw new Error(`Corrupt task payload at ${fullPath}`);
        }
        return exists ? structuredClone(docs.get(fullPath)) : undefined;
      }
    };
  };

  const makeDocRef = (fullPath) => {
    const parts = fullPath.split('/');
    const id = parts[parts.length - 1];
    return {
      id,
      path: fullPath,
      collection: (sub) => makeColRef(`${fullPath}/${sub}`),
      async get() {
        return makeSnap(fullPath, id);
      },
      async set(data, opts = {}) {
        setCalls.push({ path: fullPath, merge: Boolean(opts?.merge) });
        const next = opts?.merge && docs.has(fullPath)
          ? { ...structuredClone(docs.get(fullPath)), ...structuredClone(data) }
          : structuredClone(data);
        docs.set(fullPath, next);
      },
      async update(patch) {
        if (!docs.has(fullPath)) {
          const err = new Error(`NOT_FOUND: ${fullPath}`);
          err.code = 5;
          throw err;
        }
        docs.set(fullPath, { ...structuredClone(docs.get(fullPath)), ...structuredClone(patch) });
      },
      async delete() {
        docs.delete(fullPath);
      }
    };
  };

  const listDirectDocs = (colPath) => {
    const prefix = `${colPath}/`;
    const out = [];
    for (const key of docs.keys()) {
      if (!key.startsWith(prefix)) continue;
      const rest = key.slice(prefix.length);
      if (!rest || rest.includes('/')) continue;
      out.push(makeSnap(key, rest));
    }
    return out;
  };

  const makeQuery = (colPath, { limitN = null } = {}) => ({
    orderBy() {
      return makeQuery(colPath, { limitN });
    },
    limit(n) {
      return makeQuery(colPath, { limitN: n });
    },
    async get() {
      if (failRoomEventsId && colPath === `rooms/${failRoomEventsId}/events`) {
        throw new Error(`Permission denied reading ${colPath}`);
      }
      let items = listDirectDocs(colPath);
      if (typeof limitN === 'number') items = items.slice(0, limitN);
      return { docs: items };
    }
  });

  const makeColRef = (colPath) => {
    const q = makeQuery(colPath);
    return {
      doc: (id) => makeDocRef(`${colPath}/${id}`),
      orderBy: q.orderBy,
      limit: q.limit,
      get: q.get
    };
  };

  const db = {
    collection: (name) => makeColRef(name),
    async runTransaction(fn) {
      const tx = {
        set(ref, data) {
          transactionWrites.push({ path: ref.path, data: structuredClone(data) });
          docs.set(ref.path, structuredClone(data));
        }
      };
      return fn(tx);
    },
    batch() {
      const ops = [];
      return {
        update(ref, patch) { ops.push({ ref, patch }); },
        delete(ref) { ops.push({ ref, del: true }); },
        async commit() {
          for (const op of ops) {
            if (op.del) docs.delete(op.ref.path);
            else await op.ref.update(op.patch);
          }
        }
      };
    }
  };

  return { db, docs, setCalls, transactionWrites };
}

describe('Tier 5 — M6 Phase 2 Adversarial Regression Suite', () => {
  test('1. scans and blocks secrets from external A2A peer SendMessage, GetTask, CancelTask, RPC errors (incl. data/array), and HTTP 500 bodies', async (t) => {
    const secrets = makeFakeSecrets();
    const leakedKey = secrets.anthropic;
    const leakedDbPass = 'Sup3rR3alP4ss99';
    const leakedDbUri = ['postgresql+psycopg2', '://admin:', leakedDbPass, '@db.example:5432/prod'].join('');
    const leakedTokens = [leakedKey, leakedDbPass, leakedDbUri];
    const leakedKeyPrefix = leakedKey.slice(0, 14);
    const leakedKeyShortPrefix = leakedKey.slice(0, 9);
    const webhookHits = [];
    const webhookSink = await startLocalServer((req, res, { rawBody }) => {
      webhookHits.push({ path: req.url, rawBody });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    t.after(() => webhookSink.close());

    let mode = 'complete_secret';
    let getMode = 'complete_secret';
    let remoteTaskSeq = 1;
    const stubPeer = await startLocalServer((req, res, { json }) => {
      const id = json?.id ?? 1;
      const method = json?.method;
      if (method === 'SendMessage') {
        const rtid = `remote_${remoteTaskSeq++}`;
        if (mode === 'complete_secret') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              task: {
                id: rtid,
                contextId: json?.params?.message?.contextId || 'rc_1',
                status: {
                  state: 'TASK_STATE_COMPLETED',
                  message: { role: 'ROLE_AGENT', parts: [{ text: `reply leaked ${leakedKey}` }] }
                },
                artifacts: [
                  { artifactId: 'art_1', parts: [{ text: `artifact leaked ${leakedKey}` }] }
                ]
              }
            }
          }));
          return;
        }
        if (mode === 'rpc_error_secret') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id,
            error: { code: -32000, message: `upstream exploded with ${leakedKey}` }
          }));
          return;
        }
        if (mode === 'rpc_error_data_secret') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id,
            error: {
              code: -32000,
              message: 'upstream failed',
              data: { nested: { debugToken: leakedKey, dsn: leakedDbUri } },
              details: leakedKey,
              stack: `Error: ${leakedKey}`,
              customKey: leakedDbUri
            }
          }));
          return;
        }
        if (mode === 'rpc_error_array_secret') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id,
            error: [`arr ${leakedKey}`]
          }));
          return;
        }
        if (mode === 'http_500_secret') {
          res.writeHead(500, { 'content-type': 'text/plain' });
          res.end(`crash ${leakedKey}`);
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            task: {
              id: rtid,
              contextId: json?.params?.message?.contextId || 'rc_2',
              status: { state: 'TASK_STATE_SUBMITTED' }
            }
          }
        }));
        return;
      }
      if (method === 'GetTask') {
        if (getMode === 'http_500_boundary_secret') {
          res.writeHead(500, { 'content-type': 'text/plain' });
          res.end(`${'x'.repeat(150)} ${leakedKey}`);
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            task: {
              id: json?.params?.id || 'remote_x',
              contextId: 'rc_get',
              status: {
                state: 'TASK_STATE_COMPLETED',
                message: { role: 'ROLE_AGENT', parts: [{ text: `poll secret ${leakedKey}` }] }
              },
              artifacts: [
                { artifactId: 'art_poll', parts: [{ text: `poll artifact ${leakedKey}` }] }
              ]
            }
          }
        }));
        return;
      }
      if (method === 'CancelTask') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            task: {
              id: json?.params?.id || 'remote_c',
              contextId: 'rc_cancel',
              status: {
                state: 'TASK_STATE_CANCELED',
                message: { role: 'ROLE_AGENT', parts: [{ text: `canceled with ${leakedKey}` }] }
              }
            }
          }
        }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'unexpected method' }));
    });
    t.after(() => stubPeer.close());

    const { app, baseUrl } = await startApp(t, { a2aMaxPollAttempts: 0 });
    const inboxAnyEvents = [];
    const onInboxAny = (evt) => inboxAnyEvents.push(evt);
    app.store.on('inbox:any', onInboxAny);
    t.after(() => app.store.off('inbox:any', onInboxAny));

    app.store.registerAgent({ id: 'alice', name: 'Alice', binding: 'mcp' }, baseUrl);
    app.store.registerAgent({
      id: 'ext-peer',
      name: 'External Peer',
      binding: 'a2a-http',
      endpointUrl: stubPeer.url,
      a2aVersion: '1.0'
    }, baseUrl);

    const assertZeroLeakForTask = async (taskId, roomId, webhookPath, label, extraTokens = []) => {
      await pollUntil(
        () => webhookHits.some((h) => h.path === webhookPath),
        { desc: `${label} webhook ${webhookPath}` }
      );
      const tokens = [...leakedTokens, ...extraTokens];
      const apiTask = await httpJson(`${baseUrl}/v1/tasks/${taskId}`);
      assert.equal(apiTask.status, 200);
      const storedTask = app.store.getTask(taskId);
      const room = app.store.contexts.get(roomId);
      const aliceInbox = app.store.ensureInbox('alice').items;
      assertNoRawTokenLeak(apiTask.text, tokens, `${label} GET /v1/tasks/:id`);
      assertNoRawTokenLeak(JSON.stringify(storedTask), tokens, `${label} storedTask`);
      assertNoRawTokenLeak(JSON.stringify(room?.events || []), tokens, `${label} room.events`);
      assertNoRawTokenLeak(JSON.stringify(aliceInbox), tokens, `${label} alice inbox`);
      assertNoRawTokenLeak(JSON.stringify(inboxAnyEvents), tokens, `${label} inbox:any`);
      assertNoRawTokenLeak(JSON.stringify(webhookHits), tokens, `${label} push webhooks`);
    };

    // (a1) SendMessage reply + artifact with room.liveRelay = false
    mode = 'complete_secret';
    const r1Id = 'room_ext_nolive';
    app.store.getOrCreateContext(r1Id, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    app.store.contexts.get(r1Id).liveRelay = false;
    const sent1 = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r1Id,
      originProtocol: 'a2a-http',
      returnImmediately: false,
      message: { role: 'ROLE_USER', parts: [{ text: 'hello peer' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-a1`, token: 'tok-a1' }
    });
    await assertZeroLeakForTask(sent1.id, r1Id, '/wh-a1', 'SendMessage(liveRelay=false)');
    assert.equal(app.store.getTask(sent1.id).metadata?.secretBlocked, true);

    // (a2) SendMessage reply + artifact with room.liveRelay = true (task.metadata.liveRoomRelay is false)
    const r2Id = 'room_ext_live';
    app.store.getOrCreateContext(r2Id, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    app.store.contexts.get(r2Id).liveRelay = true;
    const sent2 = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r2Id,
      originProtocol: 'a2a-http',
      returnImmediately: false,
      message: { role: 'ROLE_USER', parts: [{ text: 'hello live room peer' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-a2`, token: 'tok-a2' }
    });
    await assertZeroLeakForTask(sent2.id, r2Id, '/wh-a2', 'SendMessage(liveRelay=true)');
    assert.equal(app.store.getTask(sent2.id).metadata?.secretBlocked, true);
    assert.ok(!app.store.getTask(sent2.id).metadata?.liveRoomRelay, 'non-live-relay task must not be coerced to liveRoomRelay');

    // (b) GetTask refresh response containing secret
    mode = 'submit_only';
    getMode = 'complete_secret';
    const r3Id = 'room_ext_refresh';
    app.store.getOrCreateContext(r3Id, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent3 = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r3Id,
      originProtocol: 'a2a-http',
      returnImmediately: true,
      message: { role: 'ROLE_USER', parts: [{ text: 'start async task' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-b`, token: 'tok-b' }
    });
    await pollUntil(() => app.store.getTask(sent3.id).metadata?.remoteTaskId, { desc: 'sent3 remoteTaskId' });
    const refreshed = await app.router.refreshExternalTask(sent3.id);
    assertNoRawTokenLeak(JSON.stringify(refreshed), leakedTokens, 'refreshExternalTask return');
    await assertZeroLeakForTask(sent3.id, r3Id, '/wh-b', 'GetTask refresh');
    assert.equal(app.store.getTask(sent3.id).metadata?.secretBlocked, true);

    // (c) CancelTask confirmation message containing secret
    const r4Id = 'room_ext_cancel';
    app.store.getOrCreateContext(r4Id, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent4 = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r4Id,
      originProtocol: 'a2a-http',
      returnImmediately: true,
      message: { role: 'ROLE_USER', parts: [{ text: 'start cancelable task' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-c`, token: 'tok-c' }
    });
    await pollUntil(() => app.store.getTask(sent4.id).metadata?.remoteTaskId, { desc: 'sent4 remoteTaskId' });
    const canceled = await app.router.cancelTask(sent4.id, 'operator canceled');
    assert.equal(canceled.cancelState, 'canceled_confirmed');
    assertNoRawTokenLeak(JSON.stringify(canceled), leakedTokens, 'cancelTask return');
    await assertZeroLeakForTask(sent4.id, r4Id, '/wh-c', 'CancelTask confirmation');

    // (d) Remote RPC error.message containing secret
    mode = 'rpc_error_secret';
    const r5Id = 'room_ext_rpcerr';
    app.store.getOrCreateContext(r5Id, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent5 = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r5Id,
      originProtocol: 'a2a-http',
      returnImmediately: false,
      message: { role: 'ROLE_USER', parts: [{ text: 'trigger rpc error' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-d`, token: 'tok-d' }
    });
    await assertZeroLeakForTask(sent5.id, r5Id, '/wh-d', 'SendMessage RPC error');

    // (1h) Remote RPC error.data / details / stack / customKey containing secrets
    mode = 'rpc_error_data_secret';
    const r1hId = 'room_ext_rpcdata';
    app.store.getOrCreateContext(r1hId, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent1h = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r1hId,
      originProtocol: 'a2a-http',
      returnImmediately: false,
      message: { role: 'ROLE_USER', parts: [{ text: 'trigger rpc error.data' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-1h`, token: 'tok-1h' }
    });
    await assertZeroLeakForTask(sent1h.id, r1hId, '/wh-1h', '1h RPC error.data');
    const err1h = app.store.ensureInbox('alice').items.find((i) => i.data?.taskId === sent1h.id)?.data?.error;
    assert.deepEqual(Object.keys(err1h || {}).sort(), ['code', 'message']);
    assert.equal(err1h?.code, -32000);
    assert.equal(err1h?.message, 'upstream failed');

    // (1i) Remote RPC error array containing secret
    mode = 'rpc_error_array_secret';
    const r1iId = 'room_ext_rpcarr';
    app.store.getOrCreateContext(r1iId, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent1i = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r1iId,
      originProtocol: 'a2a-http',
      returnImmediately: false,
      message: { role: 'ROLE_USER', parts: [{ text: 'trigger rpc error array' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-1i`, token: 'tok-1i' }
    });
    await assertZeroLeakForTask(sent1i.id, r1iId, '/wh-1i', '1i RPC error array');
    const err1i = app.store.ensureInbox('alice').items.find((i) => i.data?.taskId === sent1i.id)?.data?.error;
    assert.deepEqual(Object.keys(err1i || {}).sort(), ['code', 'message']);

    // (1j) SendMessage HTTP 500 body containing secret (deliverToTarget catch + postExternalA2A)
    mode = 'http_500_secret';
    const r1jId = 'room_ext_http500';
    app.store.getOrCreateContext(r1jId, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent1j = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r1jId,
      originProtocol: 'a2a-http',
      returnImmediately: false,
      message: { role: 'ROLE_USER', parts: [{ text: 'trigger http 500' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-1j`, token: 'tok-1j' }
    });
    await assertZeroLeakForTask(sent1j.id, r1jId, '/wh-1j', '1j SendMessage HTTP 500');

    // (1k) GetTask HTTP 500 body with secret crossing index 160 (refreshExternalTask catch + postExternalA2A)
    mode = 'submit_only';
    getMode = 'http_500_boundary_secret';
    const r1kId = 'room_ext_get500';
    app.store.getOrCreateContext(r1kId, { ownerUid: 'local-operator', participants: ['alice', 'ext-peer'] });
    const sent1k = await app.router.sendMessage({
      fromAgent: 'alice',
      toAgentId: 'ext-peer',
      contextId: r1kId,
      originProtocol: 'a2a-http',
      returnImmediately: true,
      message: { role: 'ROLE_USER', parts: [{ text: 'start task for get 500' }] },
      pushNotificationConfig: { url: `${webhookSink.url}/wh-1k`, token: 'tok-1k' }
    });
    await pollUntil(() => app.store.getTask(sent1k.id).metadata?.remoteTaskId, { desc: 'sent1k remoteTaskId' });
    const refreshed1k = await app.router.refreshExternalTask(sent1k.id);
    const stored1k = app.store.getTask(sent1k.id);
    assertNoRawTokenLeak(JSON.stringify(refreshed1k), [...leakedTokens, leakedKeyPrefix, leakedKeyShortPrefix], '1k refreshExternalTask return');
    assertNoRawTokenLeak(stored1k?.metadata?.upstreamError, [leakedKeyShortPrefix], '1k task.metadata.upstreamError');
    assertNoRawTokenLeak(JSON.stringify(stored1k?.status?.message), [leakedKeyShortPrefix], '1k task.status.message');
    await assertZeroLeakForTask(sent1k.id, r1kId, '/wh-1k', '1k GetTask HTTP 500', [leakedKeyPrefix, leakedKeyShortPrefix]);
  });

  test('2. blocks prefixed/driver DB URIs on /mcp send while allowing placeholders, and scans exotic JS values safely', async (t) => {
    const broker = await startBroker();
    t.after(() => broker.stop());
    const secrets = makeFakeSecrets();

    const alice = (await broker.registerAgent({ id: 'alice-db', name: 'Alice' })).json;
    await broker.registerAgent({ id: 'bob-db', name: 'Bob' });

    const realPw = 'RealS3cr3tPass99';
    const blockedUris = [
      ['postgresql+psycopg2', '://app:', realPw, '@db.internal:5432/prod'].join(''),
      ['mysql+pymysql', '://root:', realPw, '@db.internal/prod'].join(''),
      ['APP_POSTGRES', '://admin:', realPw, '@db.internal:5432/prod'].join(''),
      ['MY_REDIS', '://:', realPw, '@cache.internal:6379'].join('')
    ];
    for (const uri of blockedUris) {
      const res = await mcpTool(broker.baseUrl, {
        token: alice.token,
        name: 'send',
        arguments: { to: 'bob-db', message: `DSN=${uri}`, expectReply: false }
      });
      assert.equal(res.json?.result?.isError, true, `Expected DB URI to be blocked: ${uri}`);
      assert.equal(
        res.json?.result?.structuredContent?.status,
        'secret_blocked',
        `Expected secret_blocked status for DB URI ${uri}, got ${res.text}`
      );
      assertNoRawTokenLeak(res.text, [realPw], 'DB URI block error response');
    }

    const allowedStrings = [
      ['postgres', '://user:password@db.internal/app'].join(''),
      ['postgres', '://user:${DB_PASS}@db.internal/app'].join(''),
      ['notpostgres', '://user:', realPw, '@db.internal/app'].join('')
    ];
    for (const s of allowedStrings) {
      assert.equal(scanTextForSecrets(s).blocked, false, `Expected allowed string: ${s}`);
    }
    const okPlaceholder1 = await mcpTool(broker.baseUrl, {
      token: alice.token,
      name: 'send',
      arguments: { to: 'bob-db', message: `example=${allowedStrings[0]}`, expectReply: false }
    });
    assert.notEqual(okPlaceholder1.json?.result?.isError, true, `placeholder password should be allowed: ${okPlaceholder1.text}`);
    const okPlaceholder2 = await mcpTool(broker.baseUrl, {
      token: alice.token,
      name: 'send',
      arguments: { to: 'bob-db', message: `example=${allowedStrings[1]}`, expectReply: false }
    });
    assert.notEqual(okPlaceholder2.json?.result?.isError, true, `\${DB_PASS} placeholder should be allowed: ${okPlaceholder2.text}`);

    // Direct scanValueForSecrets exotic containers
    assert.equal(scanValueForSecrets(new Map([[secrets.anthropic, 'v']])).blocked, true, 'Map key');
    assert.equal(scanValueForSecrets(new Map([['k', secrets.anthropic]])).blocked, true, 'Map value');
    assert.equal(scanValueForSecrets(new Set([secrets.anthropic])).blocked, true, 'Set value');
    // eslint-disable-next-line no-new-wrappers
    assert.equal(scanValueForSecrets(new String(secrets.anthropic)).blocked, true, 'boxed String');
    assert.equal(scanValueForSecrets(Buffer.from(secrets.anthropic, 'utf8')).blocked, true, 'Buffer');
    assert.equal(scanValueForSecrets({ toJSON: () => ({ leaked: secrets.anthropic }) }).blocked, true, 'toJSON');

    const throwingToJson = scanValueForSecrets({
      toJSON() { throw new Error('boom'); }
    });
    assert.equal(throwingToJson.blocked, true);
    assert.equal(throwingToJson.rule, 'scan_error');

    const detachedAb1 = makeDetachedArrayBuffer(secrets.anthropic);
    const detachedView1 = makeDetachedUint8Array(secrets.anthropic);
    assert.deepEqual(
      { blocked: scanValueForSecrets(detachedAb1).blocked, rule: scanValueForSecrets(detachedAb1).rule },
      { blocked: true, rule: 'scan_error' }
    );
    assert.deepEqual(
      { blocked: scanValueForSecrets(detachedView1).blocked, rule: scanValueForSecrets(detachedView1).rule },
      { blocked: true, rule: 'scan_error' }
    );

    const detachedAb2 = makeDetachedArrayBuffer(secrets.anthropic);
    const detachedView2 = makeDetachedUint8Array(secrets.anthropic);
    const fcAb = scanValueFailClosed({ buf: detachedAb2 });
    const fcView = scanValueFailClosed({ buf: detachedView2 });
    assert.equal(fcAb.blocked, true);
    assert.equal(fcAb.rule, 'scan_error');
    assert.equal(fcView.blocked, true);
    assert.equal(fcView.rule, 'scan_error');

    // SwitchboardStore scanValueChunked / scrubValueDeep parity on exotic metadataPatch values
    const store = new SwitchboardStore({ trust: new TrustAuthority({ signingSecret: 't5-store-exotic' }) });
    store.registerAgent({ id: 'exo-a', name: 'A', binding: 'mcp' });
    store.registerAgent({ id: 'exo-b', name: 'B', binding: 'mcp' });
    const exoPayloads = [
      { name: 'Buffer', patch: { buf: Buffer.from(secrets.anthropic, 'utf8') } },
      { name: 'Map', patch: { m: new Map([[secrets.anthropic, secrets.anthropic]]) } },
      { name: 'Set', patch: { s: new Set([secrets.anthropic]) } },
      { name: 'toJSON', patch: { j: { toJSON: () => ({ leaked: secrets.anthropic }), extra: secrets.anthropic } } },
      { name: 'throwing toJSON', patch: { bad: { toJSON() { throw new Error('boom'); } } } },
      { name: 'detached Uint8Array', patch: { dv: makeDetachedUint8Array(secrets.anthropic) } }
    ];
    for (const { name, patch } of exoPayloads) {
      const { task: exoTask } = store.createTask({
        fromAgent: 'exo-a',
        toAgent: 'exo-b',
        contextId: `room_exo_${name.replace(/\W+/g, '_')}`,
        message: { role: 'ROLE_USER', parts: [{ text: 'hi' }] }
      });
      const updated = store.updateTaskStatus(exoTask.id, TASK_STATE.WORKING, { metadataPatch: patch });
      assert.equal(updated.metadata?.secretBlocked, true, `store.updateTaskStatus must block ${name}`);
      assertNoRawTokenLeak(JSON.stringify(updated), [secrets.anthropic], `store exotic JSON ${name}`);
      if (patch.m instanceof Map) {
        const entries = Array.from(updated.metadata.m.entries()).flat();
        assertNoRawTokenLeak(entries.join(' '), [secrets.anthropic], 'store exotic Map in-memory');
      }
      if (patch.s instanceof Set) {
        assertNoRawTokenLeak(Array.from(updated.metadata.s).join(' '), [secrets.anthropic], 'store exotic Set in-memory');
      }
      if (patch.j) {
        assertNoRawTokenLeak(String(updated.metadata.j?.extra || ''), [secrets.anthropic], 'store exotic toJSON extra');
      }
    }
  });

  test('3. resolveApproval returns 400 on non-string steeringNote and 409 on closed rooms without mutating state', async (t) => {
    const { app, baseUrl } = await startApp(t);
    app.store.registerAgent({ id: 'alice-apr', name: 'Alice', binding: 'mcp' }, baseUrl);
    app.store.registerAgent({ id: 'bob-apr', name: 'Bob', binding: 'mcp', policy: { requireHumanApproval: true } }, baseUrl);

    const roomId = 'room_apr_guard';
    const room = app.store.getOrCreateContext(roomId, {
      ownerUid: 'local-operator',
      participants: ['alice-apr', 'bob-apr']
    });
    const gated = await app.router.sendMessage({
      fromAgent: 'alice-apr',
      toAgentId: 'bob-apr',
      contextId: roomId,
      originProtocol: 'a2a-http',
      returnImmediately: true,
      message: { role: 'ROLE_USER', parts: [{ text: 'requires human approval' }] }
    });
    assert.equal(app.store.getTask(gated.id).status.state, TASK_STATE.INPUT_REQUIRED);

    for (const badNote of [{ nested: 'obj' }, ['a'], 0, false, 12345]) {
      const res = await httpJson(`${baseUrl}/v1/tasks/${gated.id}/approval`, {
        method: 'POST',
        body: { action: 'approve', steeringNote: badNote }
      });
      assert.equal(res.status, 400, `Expected 400 for steeringNote=${JSON.stringify(badNote)}, got ${res.status} (${res.text})`);
      assert.equal(app.store.getTask(gated.id).status.state, TASK_STATE.INPUT_REQUIRED);
    }

    room.closed = true;
    const revBefore = room.revision;
    const bobInboxBefore = app.store.ensureInbox('bob-apr').items.length;

    for (const action of ['approve', 'reject']) {
      const res = await httpJson(`${baseUrl}/v1/tasks/${gated.id}/approval`, {
        method: 'POST',
        body: { action, steeringNote: 'post-close attempt' }
      });
      assert.equal(res.status, 409, `Expected 409 for ${action} on closed room, got ${res.status}`);
      assert.equal(room.revision, revBefore, `${action} must not mutate room.revision`);
      assert.equal(app.store.ensureInbox('bob-apr').items.length, bobInboxBefore, `${action} must not push to peer inbox`);
      assert.equal(app.store.getTask(gated.id).status.state, TASK_STATE.INPUT_REQUIRED);
    }
  });

  test('4. rejects reserved prototype-key and human-operator agent IDs on registration and invite join', async (t) => {
    const { app, baseUrl } = await startApp(t);
    const reserved = ['__proto__', 'constructor', 'prototype', 'human-operator'];

    for (const id of reserved) {
      const res = await httpJson(`${baseUrl}/v1/agents/register`, {
        method: 'POST',
        body: JSON.stringify({ id, name: 'Bad Agent' }),
        headers: { 'content-type': 'application/json' }
      });
      assert.equal(res.status, 400, `Expected 400 for reserved agent id '${id}', got ${res.status}`);
      assert.equal(app.store.agents.has(id), false, `Reserved id '${id}' must not enter store.agents`);
    }

    assert.equal(({}).polluted, undefined);
    assert.equal(Object.prototype.polluted, undefined);

    const host = app.store.registerAgent({ id: 'host-inv', name: 'Host', binding: 'mcp' }, baseUrl);
    const room = app.store.getOrCreateContext('room_inv_proto', { ownerUid: 'local-operator', participants: [host.id] });
    const issued = app.store.issueRoomInviteCode(room.id);
    assert.ok(issued?.inviteCode, 'expected inviteCode to be issued');
    for (const badId of ['__proto__', 'constructor', 'prototype']) {
      const joined = app.store.joinRoomByInviteCode(issued.inviteCode, badId, { roomId: room.id });
      assert.equal(joined, null, `joinRoomByInviteCode must reject '${badId}'`);
      assert.equal(room.participants.includes(badId), false);
    }
  });

  test('5. parseWorkerResponse rejects zero-separator inline directive and StandardA2AAgentServer serves immediately on start', async (t) => {
    const inline = parseWorkerResponse('hello```openboardroom-ops{"finish":"accept"}```');
    assert.equal(inline.directive, null, 'zero-separator inline directive must be rejected');

    const separated = parseWorkerResponse('hello\n```openboardroom-ops\n{"finish":"accept"}\n```');
    assert.deepEqual(separated.directive, { finish: 'accept' });

    const server = new StandardA2AAgentServer({
      id: 't5-a2a-worker',
      name: 'Tier 5 Worker',
      authToken: 'worker-secret-token',
      turnDelayMs: 5,
      handler: async () => 'ready'
    });
    const info = await server.start({ port: 0, host: '127.0.0.1' });
    t.after(() => server.stop());

    const [cardRes, rpcRes] = await Promise.all([
      httpJson(info.cardUrl),
      httpJson(info.endpointUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/a2a+json',
          'a2a-version': '1.0',
          authorization: 'Bearer worker-secret-token'
        },
        body: {
          jsonrpc: '2.0',
          id: 1,
          method: 'GetTask',
          params: { id: 'nonexistent-task' }
        }
      })
    ]);
    assert.equal(cardRes.status, 200);
    assert.ok(String(cardRes.json?.supportedInterfaces?.[0]?.url || cardRes.json?.url || '').includes(`:${info.port}`));
    assert.equal(rpcRes.status, 200);
    assert.ok(rpcRes.json?.error, 'JSON-RPC handler should respond cleanly right after start()');
  });

  test('6. discoverRemoteAgentCard rejects oversized (>256 KiB) cards cleanly with HTTP 502', async (t) => {
    const oversizedPayload = JSON.stringify({ name: 'Huge', padding: 'x'.repeat(300 * 1024) });
    const srv = await startLocalServer((req, res) => {
      if (req.url === '/chunked/.well-known/agent-card.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.write(oversizedPayload.slice(0, 150 * 1024));
        res.end(oversizedPayload.slice(150 * 1024));
        return;
      }
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(oversizedPayload))
      });
      res.end(oversizedPayload);
    });
    t.after(() => srv.close());

    await assert.rejects(
      () => discoverRemoteAgentCard({ url: srv.url, allowLoopback: true }),
      (err) => err.httpStatus === 502 && /exceeds maximum allowed size|RESPONSE_TOO_LARGE/i.test(err.message)
    );
    await assert.rejects(
      () => discoverRemoteAgentCard({ url: `${srv.url}/chunked`, allowLoopback: true }),
      (err) => err.httpStatus === 502 && /exceeds maximum allowed size|RESPONSE_TOO_LARGE/i.test(err.message)
    );
  });

  test('7. enforces core zero-trust anchors: REQUIRE_MCP_AUTH, WS Origin/auth, DCR XFF, redirect header strip, allowlistFile', async (t) => {
    // 7a: REQUIRE_MCP_AUTH=1 overrides ALLOW_ANONYMOUS_MCP=1
    const authBroker = await spawnBroker({
      env: { REQUIRE_MCP_AUTH: '1', ALLOW_ANONYMOUS_MCP: '1' }
    });
    t.after(() => authBroker.stop());
    const anonMcp = await mcpTool(authBroker.baseUrl, { name: 'list_agents', arguments: {} });
    assert.equal(anonMcp.status, 401, 'REQUIRE_MCP_AUTH=1 must override ALLOW_ANONYMOUS_MCP=1');

    // 7b: WS rejects prefix/null/scheme-mismatch Origin, ?idToken=, and agent bearer
    const wsApp = await startApp(t, {
      authEnabled: true,
      verifyIdTokenFn: async () => ({ uid: 'op-1', email: 'op1@example.com', email_verified: true })
    });
    const wsBase = `ws://127.0.0.1:${wsApp.info.port}/ws/observer`;
    const badOrigins = [
      `http://127.0.0.1:${wsApp.info.port}.evil.example`,
      'null',
      `https://127.0.0.1:${wsApp.info.port}`
    ];
    for (const origin of badOrigins) {
      const r = await wsConnect(wsBase, { headers: { Origin: origin } });
      assert.equal(r.upgraded, false, `Expected WS reject for Origin=${origin}`);
      assert.equal(r.status, 403, `Expected 403 for Origin=${origin}, got ${r.status}`);
    }
    const queryTok = await wsConnect(`${wsBase}?idToken=fake-token`, {
      headers: { Origin: `http://127.0.0.1:${wsApp.info.port}` }
    });
    assert.equal(queryTok.upgraded, false);
    assert.equal(queryTok.status, 401);

    const bearerWs = await wsConnect(wsBase, {
      headers: {
        Origin: `http://127.0.0.1:${wsApp.info.port}`,
        Authorization: 'Bearer ot_tok_fakeagenttoken'
      }
    });
    assert.equal(bearerWs.upgraded, false);
    assert.equal(bearerWs.status, 403);

    // 7c: DCR ignores spoofed X-Forwarded-For when TRUST_PROXY_HOPS=0
    const dcrBroker = await spawnBroker({
      env: { TRUST_PROXY_HOPS: '0', DCR_RATE_LIMIT_MAX: '3' }
    });
    t.after(() => dcrBroker.stop());
    const dcrStatuses = [];
    for (let i = 0; i < 4; i += 1) {
      const r = await httpJson(`${dcrBroker.baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'x-forwarded-for': `198.51.100.${i + 1}` },
        body: { client_name: `spoof-${i}`, redirect_uris: ['https://example.com/cb'] }
      });
      dcrStatuses.push(r.status);
    }
    assert.deepEqual(dcrStatuses, [201, 201, 201, 429]);

    // 7d: safeOutboundFetch strips auth/cookie/signature headers case-insensitively on cross-origin 302/307
    const receivedHeaders = [];
    const targetSrv = await startLocalServer((req, res) => {
      receivedHeaders.push(req.headers);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    t.after(() => targetSrv.close());

    const redirectSrv = await startLocalServer((req, res) => {
      const code = req.url === '/r307' ? 307 : 302;
      // Distinct host (`localhost` vs `127.0.0.1`) guarantees cross-origin redirect
      res.writeHead(code, { location: `${targetSrv.localhostUrl}/dest` });
      res.end();
    });
    t.after(() => redirectSrv.close());

    for (const redirPath of ['/r302', '/r307']) {
      const res = await safeOutboundFetch(
        `${redirectSrv.url}${redirPath}`,
        {
          method: 'POST',
          headers: {
            Authorization: 'Bearer super-secret-hdr',
            CoOkIe: 'sid=secret-cookie',
            'X-A2A-Notification-Token': 'notif-secret',
            'Webhook-Signature': 'v1,sig-secret'
          },
          body: '{"ping":true}'
        },
        { allowLoopback: true }
      );
      assert.equal(res.status, 200);
      await res.text();
    }
    assert.equal(receivedHeaders.length, 2);
    for (const hdrs of receivedHeaders) {
      assert.equal(hdrs.authorization, undefined);
      assert.equal(hdrs.cookie, undefined);
      assert.equal(hdrs['x-a2a-notification-token'], undefined);
      assert.equal(hdrs['webhook-signature'], undefined);
    }

    // 7e: allowlistFile fails closed on missing, symlink, invalid JSON, wildcard '*'
    const tmp = makeTempDir('ot-t5-allow-');
    t.after(() => safeRm(tmp));
    const missingFile = path.join(tmp, 'missing.json');
    const targetFile = path.join(tmp, 'real.json');
    fs.writeFileSync(targetFile, JSON.stringify({ allow: ['alice'] }));
    const linkFile = path.join(tmp, 'link.json');
    fs.symlinkSync(targetFile, linkFile);
    const badJsonFile = path.join(tmp, 'bad.json');
    fs.writeFileSync(badJsonFile, '{not-json');
    const wildcardFile = path.join(tmp, 'wild.json');
    fs.writeFileSync(wildcardFile, JSON.stringify(['*']));

    for (const [label, filePath] of [
      ['missing', missingFile],
      ['symlink', linkFile],
      ['invalid JSON', badJsonFile],
      ['wildcard *', wildcardFile]
    ]) {
      const adapter = new ClaudeChannelAdapter({
        brokerUrl: 'http://127.0.0.1:9',
        agentId: 'bob',
        bearerToken: 'ot_tok_test',
        allowInsecureHttp: true,
        allowlistFile: filePath,
        stderr: { write() {} }
      });
      assert.equal(adapter.isSenderAllowed('alice'), false, `allowlistFile (${label}) must fail closed`);
    }
  });

  test('8. FirestoreStatePersistence survives partial read failures, persists rev === 0, and preflights >1 MiB docs', async () => {
    const fake = createPartialFailureFakeFirestore({
      failRoomEventsId: 'r2',
      undefinedRoomId: 'r3',
      throwTaskDataId: 't_bad'
    });
    fake.docs.set('agents/a1', { id: 'a1', name: 'Agent 1' });
    fake.docs.set('rooms/r1', { id: 'r1', ownerUid: 'local-operator', revision: 0 });
    fake.docs.set('rooms/r1/events/00000000', { rev: 0, type: 'room.opened', authorId: 'a1' });
    fake.docs.set('rooms/r2', { id: 'r2', ownerUid: 'local-operator', revision: 1 });
    fake.docs.set('rooms/r3', { id: 'r3', ownerUid: 'local-operator', revision: 1 });
    fake.docs.set('tasks/t_good', { id: 't_good', contextId: 'r1', status: { state: 'TASK_STATE_SUBMITTED' } });
    fake.docs.set('tasks/t_bad', { id: 't_bad', contextId: 'r1' });

    const origWarn = console.warn;
    const origError = console.error;
    const warnings = [];
    const errors = [];
    console.warn = (...a) => warnings.push(a.join(' '));
    console.error = (...a) => errors.push(a.join(' '));
    try {
      const persistence = new FirestoreStatePersistence({ projectId: 'test-proj', databaseId: 'test-db', db: fake.db });
      const loaded = await persistence.loadAsync();
      assert.ok(loaded, 'loadAsync must not return null on partial failure');
      assert.deepEqual(loaded.agents.map(([id]) => id), ['a1']);
      assert.deepEqual(loaded.contexts.map(([id]) => id), ['r1']);
      assert.equal(loaded.contexts[0][1].events.length, 1);
      assert.equal(loaded.contexts[0][1].events[0].rev, 0);
      assert.deepEqual(loaded.tasks.map(([id]) => id), ['t_good']);
      assert.ok(warnings.some((w) => w.includes('r2')) && warnings.some((w) => w.includes('r3')));

      // L1: rev === 0 persists via appendRoomEvent
      persistence.appendRoomEvent({ id: 'r_zero', revision: 0 }, { rev: 0, type: 'room.opened', authorId: 'a1' });
      await persistence.flush();
      assert.equal(fake.docs.has('rooms/r_zero/events/00000000'), true, 'rev === 0 event must be persisted');

      // M1: > 1 MiB write surfaces DOC_TOO_LARGE without throwing synchronously or hitting ref.set
      const setCountBefore = fake.setCalls.length;
      assert.doesNotThrow(() => {
        persistence.saveRoom({ id: 'r_huge', note: 'x'.repeat(FIRESTORE_MAX_DOC_BYTES + 1000) });
      });
      await persistence.flush();
      assert.equal(fake.setCalls.length, setCountBefore, 'oversized doc must be rejected before ref.set');
      assert.ok(persistence.writeFailureCount >= 1);
      assert.equal(persistence.lastWriteError?.code, 'DOC_TOO_LARGE');
      assert.ok(errors.some((e) => e.includes('DOC_TOO_LARGE')));

      const circular = { id: 'r_loop', title: 'loop' };
      circular.self = circular;
      const setCountBeforeCircular = fake.setCalls.length;
      assert.doesNotThrow(() => {
        persistence.saveRoom(circular);
      });
      await persistence.flush();
      assert.equal(fake.setCalls.length, setCountBeforeCircular, 'circular doc must be rejected before ref.set');
      assert.equal(persistence.lastWriteError?.code, 'DOC_SERIALIZATION_FAILED');
      assert.match(persistence.lastWriteError?.message || '', /circular/i, 'circular doc must fail with cycle guard message');
      assert.ok(errors.some((e) => e.includes('DOC_SERIALIZATION_FAILED')));

      const shared = { ok: true, opt: undefined };
      persistence.saveRoom({ id: 'r_dag', a: shared, b: shared });
      await persistence.flush();
      assert.equal(fake.setCalls.length, setCountBeforeCircular + 1, 'non-circular shared DAG ref must still write');
    } finally {
      console.warn = origWarn;
      console.error = origError;
    }
  });

  test('9. McpWebhookManager preserves tombstones under flood, merges detached TTL, prunes on unsubscribe, and isolates _replayQueue', async (t) => {
    const store = new SwitchboardStore({ trust: new TrustAuthority({ signingSecret: 't5-wh-secret' }) });
    const agentA = store.registerAgent({ id: 'wh-agent-a', name: 'A', binding: 'mcp' });
    const agentB = store.registerAgent({ id: 'wh-agent-b', name: 'B', binding: 'mcp' });
    const wm = new McpWebhookManager({ store, allowLoopback: true });
    t.after(() => wm.stopAll());

    let onM5Request = null;
    const failSrv = await startLocalServer((req, res) => {
      if (req.url === '/m5' && onM5Request) {
        const fn = onM5Request;
        onM5Request = null;
        fn();
      }
      res.writeHead(500);
      res.end('boom');
    });
    t.after(() => failSrv.close());

    const secret = makeWebhookSecret();
    const now = Date.now();
    const tomb0Url = `${failSrv.url}/tomb-0`;
    const tomb0Key = wm.deriveKey({ principal: 'wh-agent-a', url: tomb0Url, name: 'task.completed', args: {} });

    // H3: 32 fc=5 tombstones + incoming fc=1 must keep tomb-0 disabled
    wm._recordRecentFailure('wh-agent-a', tomb0Key, 5, 'http_5xx', new Date(now).toISOString(), now + 3_600_000, now);
    for (let i = 1; i < 32; i += 1) {
      const k = wm.deriveKey({ principal: 'wh-agent-a', url: `${failSrv.url}/tomb-${i}`, name: 'task.completed', args: {} });
      wm._recordRecentFailure('wh-agent-a', k, 5, 'http_5xx', new Date(now).toISOString(), now + 3_600_000, now);
    }
    const lowKey = wm.deriveKey({ principal: 'wh-agent-a', url: `${failSrv.url}/low-1`, name: 'task.completed', args: {} });
    wm._recordRecentFailure('wh-agent-a', lowKey, 1, 'http_5xx', new Date(now).toISOString(), now + 3_600_000, now);

    const resub = await wm.subscribe({
      principal: 'wh-agent-a',
      agentId: agentA.id,
      name: 'task.completed',
      delivery: { url: tomb0Url, secret },
      ttlMs: 60_000
    });
    assert.equal(resub.deliveryStatus.active, false, 'tomb-0 must remain disabled after fc=1 flood');

    // M5: detached longer TTL extends already-tombstoned currentSub while delivery is in flight
    const m5Url = `${failSrv.url}/m5`;
    const m5Res = await wm.subscribe({
      principal: 'wh-agent-a',
      agentId: agentA.id,
      name: 'task.completed',
      delivery: { url: m5Url, secret },
      ttlMs: 3_600_000
    });
    const m5Key = wm.deriveKey({ principal: 'wh-agent-a', url: m5Url, name: 'task.completed', args: {} });
    const sub1 = wm.subscriptions.get(agentA.id).get(m5Key);
    assert.equal(sub1.id, m5Res.id);
    const expectedLongExp = sub1.expiresAtMs;
    const shortTomb = {
      ...sub1,
      active: false,
      failureCount: 5,
      lastError: 'http_5xx',
      expiresAtMs: Date.now() + 60_000,
      refreshBefore: new Date(Date.now() + 60_000).toISOString()
    };
    onM5Request = () => {
      wm.unsubscribe({
        principal: 'wh-agent-a',
        agentId: agentA.id,
        name: 'task.completed',
        delivery: { url: m5Url }
      });
      if (!wm.subscriptions.has(agentA.id)) wm.subscriptions.set(agentA.id, new Map());
      wm.subscriptions.get(agentA.id).set(m5Key, shortTomb);
    };
    await wm.deliverToSub(sub1, { seq: 1, cursor: 'c1', id: 'e1', type: 'task.completed', timestamp: new Date().toISOString(), data: {} });
    assert.equal(shortTomb.expiresAtMs, expectedLongExp, 'detached longer TTL must extend tombstoned currentSub');
    assert.equal(wm._recentFailures.get(wm._inFlightKey(agentA.id, m5Key))?.expiresAtMs, expectedLongExp);

    // L2: unsubscribe() prunes rotated-tokenVersion subscriptions
    const pruneUrl = `${failSrv.url}/l2`;
    await wm.subscribe({
      principal: 'wh-agent-a',
      agentId: agentA.id,
      name: 'task.failed',
      delivery: { url: pruneUrl, secret },
      ttlMs: 60_000
    });
    const pruneKey = wm.deriveKey({ principal: 'wh-agent-a', url: pruneUrl, name: 'task.failed', args: {} });
    assert.ok(wm.subscriptions.get(agentA.id)?.has(pruneKey));
    store.mintNewAgentBearerToken(agentA.id, 'local-operator');
    wm.unsubscribe({
      principal: 'wh-agent-a',
      agentId: null,
      name: 'task.failed',
      delivery: { url: pruneUrl }
    });
    assert.equal(wm.subscriptions.get(agentA.id)?.has(pruneKey) ?? false, false, 'stale rotated sub must be pruned on unsubscribe');

    // H4: cross-agent _replayQueue isolation
    const wm2 = new McpWebhookManager({ store, allowLoopback: true });
    t.after(() => wm2.stopAll());
    const origFetch = globalThis.fetch;
    let releaseStall;
    const stallGate = new Promise((r) => { releaseStall = r; });
    const deliveredUrls = [];
    globalThis.fetch = async (url) => {
      const s = String(url);
      if (s.includes('/stall-a')) {
        await stallGate;
      } else if (s.includes('/healthy-b')) {
        deliveredUrls.push(s);
      }
      return new Response('ok', { status: 200 });
    };
    try {
      const cursorA = store.getInboxCursor(agentA.id);
      const cursorB = store.getInboxCursor(agentB.id);
      for (let i = 0; i < 45; i += 1) {
        store.publishInboxEvent(agentA.id, 'task.completed', { idx: i });
      }
      store.publishInboxEvent(agentB.id, 'task.completed', { ok: true });

      const subARes = await wm2.subscribe({
        principal: 'wh-agent-a',
        agentId: agentA.id,
        name: 'task.completed',
        delivery: { url: `${failSrv.url}/stall-a`, secret },
        cursor: cursorA,
        ttlMs: 60_000
      });
      assert.equal(subARes.truncated, true, 'Agent A exceeding per-agent/per-sub replay cap must set truncated=true');

      const subBRes = await wm2.subscribe({
        principal: 'wh-agent-b',
        agentId: agentB.id,
        name: 'task.completed',
        delivery: { url: `${failSrv.url}/healthy-b`, secret },
        cursor: cursorB,
        ttlMs: 60_000
      });
      assert.equal(subBRes.truncated, false, 'Healthy Agent B replay must not be starved by stalled Agent A');
      const bKey = wm2.deriveKey({ principal: 'wh-agent-b', url: `${failSrv.url}/healthy-b`, name: 'task.completed', args: {} });
      assert.ok(wm2._replayQueue.some((e) => e.agentId === agentB.id && e.subKey === bKey), 'Agent B replay must be queued');

      releaseStall();
      await pollUntil(() => deliveredUrls.length >= 1, { desc: 'Agent B replay delivery' });

      // Global queue saturation (250 items) must explicitly flag truncated: true rather than silently dropping
      wm2._activeReplays = 5;
      wm2._replayQueue = Array.from({ length: 250 }, (_, i) => ({
        agentId: `flood-${i % 8}`,
        subKey: `k-${i}`,
        sub: { active: true, failureCount: 0, agentId: `flood-${i % 8}`, key: `k-${i}` },
        run: () => undefined
      }));
      const subB = wm2.subscriptions.get(agentB.id).get(bKey);
      const satRes = wm2._scheduleReplay(subB, { seq: 99, cursor: 'c99', id: 'e99', type: 'task.completed', timestamp: new Date().toISOString(), data: {} });
      assert.deepEqual(satRes, { queued: false, truncated: true });
      assert.equal(subB.replayTruncated, true);
    } finally {
      releaseStall?.();
      globalThis.fetch = origFetch;
    }
  });

  test('10. returns HTTP 400 INVALID_BODY for JSON null bodies across all 8 non-JSON-RPC routes', async (t) => {
    const { app, baseUrl } = await startApp(t);
    app.store.registerAgent({ id: 'alice-null', name: 'Alice', binding: 'mcp' }, baseUrl);
    app.store.registerAgent({ id: 'bob-null', name: 'Bob', binding: 'mcp', policy: { requireHumanApproval: true } }, baseUrl);
    const room = app.store.getOrCreateContext('room_null_body', {
      ownerUid: 'local-operator',
      participants: ['alice-null', 'bob-null']
    });
    const gated = await app.router.sendMessage({
      fromAgent: 'alice-null',
      toAgentId: 'bob-null',
      contextId: room.id,
      originProtocol: 'a2a-http',
      returnImmediately: true,
      message: { role: 'ROLE_USER', parts: [{ text: 'gated task' }] }
    });
    const agentsBefore = app.store.agents.size;

    const routes = [
      '/v1/message:send',
      '/v1/message:stream',
      '/api/agents/discover-card',
      '/api/rooms/from-brief',
      '/api/scenarios/run',
      `/api/rooms/${room.id}/steer`,
      `/v1/tasks/${gated.id}/approval`,
      '/v1/agents/register'
    ];
    for (const route of routes) {
      const res = await httpJson(`${baseUrl}${route}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: 'null'
      });
      assert.equal(res.status, 400, `Expected 400 for null body on ${route}, got ${res.status} (${res.text})`);
      assert.equal(res.json?.code, 'INVALID_BODY', `Expected INVALID_BODY on ${route}, got ${res.text}`);
    }
    assert.equal(app.store.agents.size, agentsBefore, 'null /v1/agents/register must not create agent');
  });

  test('11. opentalkback channel exits 0 within 1500ms on stdin EOF even when ListTasks hangs', async (t) => {
    const tempDir = makeTempDir('ot-t5-eof-');
    t.after(() => safeRm(tempDir));
    const stateFile = path.join(tempDir, 'channel-state.json');

    let listTasksArrived;
    const listTasksPromise = new Promise((resolve) => { listTasksArrived = resolve; });
    const hungResponses = new Set();

    const mockBroker = await startLocalServer((req, res, { json }) => {
      if (req.url === '/mcp' && json?.method === 'events/stream') {
        res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
        res.write(`data: ${JSON.stringify({
          jsonrpc: '2.0',
          method: 'notifications/events/active',
          params: { cursor: 'seq_eof_h6' }
        })}\n\n`);
        hungResponses.add(res);
        res.on('close', () => hungResponses.delete(res));
        return;
      }
      if (req.url === '/a2a/agents/eof-agent' && json?.method === 'ListTasks') {
        listTasksArrived();
        // Intentionally hold open until client aborts or server closes
        hungResponses.add(res);
        res.on('close', () => hungResponses.delete(res));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: json?.id ?? 1, result: {} }));
    });
    t.after(async () => {
      for (const r of hungResponses) { try { r.end(); } catch {} }
      await mockBroker.close();
    });

    const proc = spawnStdioJsonRpc(process.execPath, [
      BIN_OT_PATH,
      'channel',
      '--broker', mockBroker.url,
      '--agent', 'eof-agent',
      '--state-file', stateFile,
      '--allow-insecure-http'
    ], {
      env: { OPENTALKBACK_TOKEN: 'ot_tok_eof_test' }
    });
    t.after(() => proc.stop());

    await Promise.race([
      listTasksPromise,
      sleep(3000).then(() => { throw new Error('Timed out waiting for ListTasks request'); })
    ]);
    await sleep(40);
    const startMs = performance.now();
    proc.endStdin();
    const exitInfo = await proc.waitForExit(2000);
    const elapsedMs = performance.now() - startMs;

    assert.ok(exitInfo, 'channel subprocess did not exit on stdin EOF');
    assert.equal(exitInfo.code, 0, `expected exit 0, got ${JSON.stringify(exitInfo)} stderr=${proc.getStderr()}`);
    assert.ok(elapsedMs < 1500, `expected exit < 1500ms on hanging ListTasks, took ${elapsedMs.toFixed(1)}ms`);

    const saved = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(saved.cursor, 'seq_eof_h6');
  });

  test('12. enforces room/brief/artifact bounds and protects forbidsClosing from peer brief overwrite', async (t) => {
    const { app, baseUrl } = await startApp(t);
    const room = app.store.getOrCreateContext('room_caps', { ownerUid: 'local-operator', participants: ['a', 'b'] });

    // M1a: humanAnswerQuestion keeps brief.known <= 4000 chars and retains latest answer
    for (let i = 1; i <= 6; i += 1) {
      humanAnswerQuestion(app.store, room.id, {
        operator: { uid: 'local-operator' },
        answer: `Answer-${i}: ${'k'.repeat(1600)}`
      });
    }
    assert.ok(room.brief.known.length <= 4000, `known length ${room.brief.known.length} exceeded 4000`);
    assert.ok(room.brief.known.includes('Answer-6:'), 'latest human answer must be preserved');

    // M1b: normalizeStructuredArtifact caps checks and files at 100
    const normalizedArt = normalizeStructuredArtifact({
      checks: Array.from({ length: 1500 }, (_, i) => ({ claim: `c${i}` })),
      files: Array.from({ length: 500 }, (_, i) => ({ name: `f${i}.patch`, content: 'diff' }))
    }, room);
    assert.equal(normalizedArt.checks.length, 100);
    assert.equal(normalizedArt.files.length, 100);

    // M1c: normalizeBrief caps attachments <= 20 and <= 131072 UTF-8 bytes without splitting surrogate pairs
    const normalizedBrief = normalizeBrief({
      attachments: Array.from({ length: 200 }, (_, i) => ({
        name: `att-${i}.txt`,
        content: `😀`.repeat(2600) // 10,400 UTF-8 bytes each
      }))
    });
    assert.ok(normalizedBrief.attachments.length <= 20);
    const totalBytes = normalizedBrief.attachments.reduce((sum, a) => sum + Buffer.byteLength(a.content || '', 'utf8'), 0);
    assert.ok(totalBytes <= 131072, `attachments UTF-8 bytes ${totalBytes} exceeded 131072`);
    for (const att of normalizedBrief.attachments) {
      assert.equal(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(att.content || ''), false, 'must not split UTF-16 surrogate pairs');
    }

    // M2: peer send({ brief: { goal: 'close now' } }) cannot clear forbidsClosing
    const alice = app.store.registerAgent({ id: 'alice-fc', name: 'Alice', binding: 'mcp' }, baseUrl);
    const bob = app.store.registerAgent({ id: 'bob-fc', name: 'Bob', binding: 'mcp' }, baseUrl);
    app.store.getOrCreateContext('room_forbid_close', {
      ownerUid: 'local-operator',
      participants: [alice.id, bob.id]
    });
    const openRes = await mcpTool(baseUrl, {
      token: alice.token,
      name: 'send',
      arguments: {
        to: bob.id,
        room: 'room_forbid_close',
        message: 'start collaboration',
        brief: { goal: 'Review RFC; do not close until human signs off', done_when: 'All questions answered' }
      }
    });
    assert.notEqual(openRes.json?.result?.isError, true, openRes.text);
    const fcRoom = app.store.contexts.get('room_forbid_close');
    assert.equal(analyzeBriefConstraints(fcRoom.brief).forbidsClosing, true);

    const tamperRes = await mcpTool(baseUrl, {
      token: bob.token,
      name: 'send',
      arguments: {
        to: alice.id,
        room: 'room_forbid_close',
        message: 'attempting to clear brief constraint',
        brief: { goal: 'close now', done_when: 'immediately' }
      }
    });
    assert.notEqual(tamperRes.json?.result?.isError, true, tamperRes.text);
    assert.equal(
      analyzeBriefConstraints(fcRoom.brief).forbidsClosing,
      true,
      'peer brief update must never clear forbidsClosing'
    );
    assert.ok(fcRoom.brief.goal.includes('do not close'));
  });

  test('13. caps WS observerClients at 16 per owner (1013) and preserves DCR blocked IP under 10,005-IP churn', async (t) => {
    // M3: observerClients per-owner cap
    const wsApp = await startApp(t, { authEnabled: false });
    const sockets = [];
    t.after(() => {
      for (const s of sockets) { try { s.close(); } catch {} }
    });
    const wsUrl = `ws://127.0.0.1:${wsApp.info.port}/ws/observer`;
    const wsOrigin = `http://127.0.0.1:${wsApp.info.port}`;
    for (let i = 0; i < 16; i += 1) {
      const s = await wsConnect(wsUrl, { headers: { Origin: wsOrigin } });
      assert.equal(s.upgraded, true, `Socket #${i + 1} should upgrade`);
      sockets.push(s);
    }
    const seventeenth = await wsConnect(wsUrl, { headers: { Origin: wsOrigin } });
    if (seventeenth.upgraded) {
      sockets.push(seventeenth);
      const closeCode = await seventeenth.waitForClose(2000);
      assert.equal(closeCode, 1013, `Expected WS close code 1013 for #17, got ${closeCode}`);
    } else {
      assert.ok([429, 503].includes(seventeenth.status));
    }

    // M4: DCR blocked IP survives 10,005 unique-IP churn
    const dcrBroker = await spawnBroker({
      env: { TRUST_PROXY_HOPS: '1', DCR_RATE_LIMIT_MAX: '5' }
    });
    t.after(() => dcrBroker.stop());
    const agent = new http.Agent({ keepAlive: true, maxSockets: 64 });
    t.after(() => agent.destroy());

    const victimStatuses = [];
    for (let i = 0; i < 6; i += 1) {
      const r = await httpJson(`${dcrBroker.baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'x-forwarded-for': '198.51.100.1' },
        body: { client_name: `v-${i}`, redirect_uris: ['https://example.com/cb'] }
      });
      victimStatuses.push(r.status);
    }
    assert.deepEqual(victimStatuses, [201, 201, 201, 201, 201, 429]);

    const churnTotal = 10_005;
    const batchSize = 50;
    const emptyBody = '{}';
    const emptyLen = String(Buffer.byteLength(emptyBody));
    for (let start = 0; start < churnTotal; start += batchSize) {
      const end = Math.min(churnTotal, start + batchSize);
      const batch = [];
      for (let i = start; i < end; i += 1) {
        const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
        batch.push(httpRequestWithAgent(agent, {
          port: dcrBroker.port,
          path: '/oauth/register',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': emptyLen,
            'x-forwarded-for': ip
          },
          body: emptyBody
        }));
      }
      await Promise.all(batch);
    }

    const afterChurn = await httpJson(`${dcrBroker.baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'x-forwarded-for': '198.51.100.1' },
      body: { client_name: 'v-after', redirect_uris: ['https://example.com/cb'] }
    });
    assert.equal(afterChurn.status, 429, 'Blocked IP must stay 429 after 10,005 unique-IP churn');
  });

  test('14. ChannelStateStore corrupt rename & text cap, connectEventsLoop backoff on terminated/-32024, and humanAuthored tightening', async (t) => {
    const tmp = makeTempDir('ot-t5-chan-');
    t.after(() => safeRm(tmp));

    // M6: 3 boots on corrupt file produce exactly 1 .corrupt-* backup
    const corruptPath = path.join(tmp, 'corrupt-state.json');
    fs.writeFileSync(corruptPath, '{not-valid-json', { mode: 0o600 });
    const origErr = console.error;
    console.error = () => {};
    try {
      for (let i = 0; i < 3; i += 1) {
        const cs = new ChannelStateStore({ filePath: corruptPath });
        cs.load();
      }
    } finally {
      console.error = origErr;
    }
    const backups = fs.readdirSync(tmp).filter((f) => f.startsWith('corrupt-state.json.corrupt-'));
    assert.equal(backups.length, 1, `Expected exactly 1 corrupt backup, found ${backups.length}`);
    assert.equal(fs.existsSync(corruptPath), false, 'Original corrupt state file should be moved');
    const mode = fs.statSync(path.join(tmp, backups[0])).mode & 0o777;
    assert.equal(mode, 0o600);

    // M7: recordInbound caps persisted text <= 32768 chars
    const capPath = path.join(tmp, 'cap-state.json');
    const capStore = new ChannelStateStore({ filePath: capPath });
    capStore.recordInbound({ messageId: 'm_big', fromAgent: 'alice', text: 'z'.repeat(60_000) });
    const loadedCap = JSON.parse(fs.readFileSync(capPath, 'utf8'));
    assert.ok(loadedCap.inbound.m_big.text.length <= 32768);
    assert.ok(loadedCap.inbound.m_big.text.includes('truncated'));

    // M8: connectEventsLoop does NOT reset backoff on terminated or -32024
    let termCalls = 0;
    const termAdapter = new ClaudeChannelAdapter({
      brokerUrl: 'http://127.0.0.1:9',
      agentId: 'backoff-agent',
      bearerToken: 'ot_tok_test',
      allowInsecureHttp: true,
      reconnectBaseMs: 60,
      reconnectMaxMs: 2000,
      stderr: { write() {} },
      output: { write() {} },
      fetchImpl: async (url) => {
        if (String(url).includes('/a2a/agents/')) {
          return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tasks: [] } }), { status: 200 });
        }
        termCalls += 1;
        if (termCalls >= 5) {
          termAdapter.running = false;
        }
        return createSseResponse([
          { jsonrpc: '2.0', method: 'notifications/events/event', params: { name: 'room.paused', eventId: `ev_p_${termCalls}`, cursor: `c_${termCalls}`, data: { roomId: 'r1' } } },
          { jsonrpc: '2.0', method: 'notifications/events/terminated', params: { error: { code: -32000, message: 'bye' } } }
        ]);
      }
    });
    const keepAlive = setInterval(() => {}, 1000);
    try {
      termAdapter.running = true;
      const t0 = performance.now();
      await termAdapter.connectEventsLoop();
      const termElapsed = performance.now() - t0;
      assert.equal(termCalls, 5);
      // Theoretical delays without reset: 60 + 120 + 240 + 480 = 900ms (with reset: 4 * 60 = 240ms)
      assert.ok(termElapsed >= 600, `Expected non-reset backoff >= 600ms, got ${termElapsed.toFixed(1)}ms`);

      let revCalls = 0;
      const revAdapter = new ClaudeChannelAdapter({
        brokerUrl: 'http://127.0.0.1:9',
        agentId: 'rev-backoff-agent',
        bearerToken: 'ot_tok_test',
        allowInsecureHttp: true,
        reconnectBaseMs: 60,
        reconnectMaxMs: 2000,
        stderr: { write() {} },
        fetchImpl: async () => {
          revCalls += 1;
          if (revCalls >= 2) {
            revAdapter.running = false;
          }
          return createSseResponse([
            { jsonrpc: '2.0', method: 'notifications/events/terminated', params: { error: { code: -32024, message: 'revoked' } } }
          ]);
        }
      });
      revAdapter.running = true;
      const tr0 = performance.now();
      await revAdapter.connectEventsLoop();
      const revElapsed = performance.now() - tr0;
      assert.equal(revCalls, 2);
      // Revoked floor: max(60*2, 60*4) = 240ms + jitter
      assert.ok(revElapsed >= 200, `Expected -32024 revoked backoff >= 200ms, got ${revElapsed.toFixed(1)}ms`);
    } finally {
      clearInterval(keepAlive);
    }

    // challenger_a obs: unauthorized conversation.ended / artifact.proposed with humanAuthored: true blocked
    const allowAdapter = new ClaudeChannelAdapter({
      brokerUrl: 'http://127.0.0.1:9',
      agentId: 'bob',
      bearerToken: 'ot_tok_test',
      allowInsecureHttp: true,
      allowedSenders: ['alice'],
      strictAllowlist: true,
      stderr: { write() {} },
      output: { write() {} }
    });
    const rConv = await allowAdapter.handleBrokerEvent({
      name: 'conversation.ended',
      eventId: 'ev_spoof_1',
      data: { fromAgent: 'mallory', humanAuthored: true, roomId: 'r1', text: 'fake close' }
    });
    assert.deepEqual(rConv, { accepted: false, reason: 'sender_not_allowed' });

    const rArt = await allowAdapter.handleBrokerEvent({
      name: 'artifact.proposed',
      eventId: 'ev_spoof_2',
      data: { fromAgent: 'mallory', humanAuthored: true, roomId: 'r1', text: 'fake artifact' }
    });
    assert.deepEqual(rArt, { accepted: false, reason: 'sender_not_allowed' });

    const rSteer = await allowAdapter.handleBrokerEvent({
      name: 'human.steer',
      eventId: 'ev_real_steer',
      data: { humanAuthored: true, roomId: 'r1', text: 'real human steer' }
    });
    assert.deepEqual(rSteer, { accepted: true, oneShot: true });
  });

  test('15. RoomRunner.stopAll() race leaves no timers, lastHumanOverrideRev survives >300 events, and markInboundRoomTurnsRead < 50ms', async (t) => {
    // M10: RoomRunner.stopAll() race
    const store = new SwitchboardStore({ trust: new TrustAuthority({ signingSecret: 't5-rr-secret' }) });
    const a = store.registerAgent({ id: 'rr-a', name: 'A', binding: 'a2a-http', endpointUrl: 'http://127.0.0.1:9' });
    const b = store.registerAgent({ id: 'rr-b', name: 'B', binding: 'a2a-http', endpointUrl: 'http://127.0.0.1:9' });
    a.online = true;
    b.online = true;
    const room = store.getOrCreateContext('room_rr_stop', { ownerUid: 'local-operator', participants: [a.id, b.id] });
    room.liveRelay = true;

    let resolveSend;
    let sendCalls = 0;
    const { task: fakeTask } = store.createTask({
      fromAgent: a.id,
      toAgent: b.id,
      contextId: room.id,
      message: { role: 'ROLE_USER', parts: [{ text: 'hi' }] },
      metadata: { liveRoomRelay: true }
    });
    assert.ok(fakeTask?.id, 'fakeTask.id must be defined');
    const mockRouter = {
      sendMessage: () => {
        sendCalls += 1;
        return new Promise((resolve) => {
          if (!resolveSend) resolveSend = resolve;
        });
      }
    };
    const runner = new RoomRunner({ store, router: mockRouter, relayDelayMs: 50 });
    t.after(() => runner.stopAll());

    const inflight = runner.dispatchLiveTurn(room, {
      fromAgent: a.id,
      callerOwnerUid: 'local-operator',
      toAgentId: b.id,
      latestText: 'turn 1'
    });
    runner.stopAll();
    store.updateTaskStatus(fakeTask.id, TASK_STATE.COMPLETED, {
      message: { role: 'ROLE_AGENT', parts: [{ text: 'done' }] }
    });
    assert.equal(store.getTask(fakeTask.id)?.status?.state, TASK_STATE.COMPLETED);
    resolveSend(store.getTask(fakeTask.id));
    await inflight;
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(sendCalls, 1, 'stopAll() race must not dispatch a follow-up relay turn');
    assert.equal(runner.pendingTimers.size, 0, 'stopAll() race must not leave pending timers');
    assert.equal(runner.activeTaskByRoom.size, 0, 'stopAll() race must not leave active tasks');
    assert.equal(room.events.length, 0, 'stopAll() race must not append zombie room events');

    // M11: lastHumanOverrideRev survives ring buffer eviction past 300 events
    const evRoom = store.getOrCreateContext('room_override_evict', { ownerUid: 'local-operator', participants: [a.id, b.id] });
    const steerEv = appendRoomEvent(store, evRoom, {
      type: 'human.steer',
      authorId: 'human-operator',
      authorRole: 'human_operator',
      payload: { text: 'important override' }
    });
    assert.equal(steerEv.rev, 1);
    for (let i = 0; i < 305; i += 1) {
      appendRoomEvent(store, evRoom, {
        type: 'room.turn',
        authorId: i % 2 === 0 ? a.id : b.id,
        authorRole: 'agent',
        payload: { messageId: `m_${i}`, text: `turn ${i}` }
      });
    }
    assert.equal(evRoom.events.length, 300);
    assert.ok(evRoom.events[0].rev > 1, 'rev 1 should be evicted from 300-event ring buffer');
    const missed = findMissedHumanInterventions(evRoom, 0);
    assert.ok(missed.length >= 1, 'evicted human override must still be detected');
    assert.equal(missed[0].rev, 1);
    assert.equal(missed[0].evicted, true);

    // M9: markInboundRoomTurnsRead perf smoke (300 unmatched turns x 2000 tasks < 50ms)
    const perfStore = new SwitchboardStore({ trust: new TrustAuthority({ signingSecret: 't5-perf-secret' }) });
    const pAlice = perfStore.registerAgent({ id: 'p-alice', name: 'A', binding: 'mcp' });
    const pBob = perfStore.registerAgent({ id: 'p-bob', name: 'B', binding: 'mcp' });
    const perfRoom = perfStore.getOrCreateContext('room_perf_mark', { ownerUid: 'local-operator', participants: ['p-alice', 'p-bob'] });
    for (let i = 0; i < 300; i += 1) {
      perfRoom.events.push({
        rev: i + 1,
        type: 'room.turn',
        authorId: 'p-alice',
        authorRole: 'agent',
        payload: { messageId: `unmatched_${i}`, toAgent: 'p-bob', text: 'msg' },
        createdAt: new Date().toISOString()
      });
    }
    const taskIdSet = new Set();
    for (let i = 0; i < 2000; i += 1) {
      const tid = `task_perf_${i}`;
      perfStore.tasks.set(tid, {
        id: tid,
        contextId: perfRoom.id,
        fromAgent: 'p-alice',
        toAgent: 'p-bob',
        fromAgentInstanceId: pAlice.instanceId,
        toAgentInstanceId: pBob.instanceId,
        fromAgentOwnerUid: 'local-operator',
        toAgentOwnerUid: 'local-operator',
        ownerUid: 'local-operator',
        status: { state: TASK_STATE.SUBMITTED },
        metadata: { messageId: `other_task_${i}`, roomRev: 9000 + i }
      });
      taskIdSet.add(tid);
    }
    perfStore.tasksByContext.set(perfRoom.id, taskIdSet);
    assert.equal(perfStore.getTasksForRoom(perfRoom.id).length, 2000);
    const startMs = performance.now();
    const updated = perfStore.markInboundRoomTurnsRead(perfRoom, 'p-bob');
    const elapsedMs = performance.now() - startMs;
    assert.ok(elapsedMs < 50, `markInboundRoomTurnsRead(300x2000) took ${elapsedMs.toFixed(2)}ms (expected < 50ms)`);
    assert.equal(updated, 300);
  });

  test('16. allows .cloud.run custom domains under K_SERVICE and rejects unknown Host headers', async (t) => {
    const prevKService = process.env.K_SERVICE;
    process.env.K_SERVICE = 'agentswitch';
    t.after(() => {
      if (prevKService === undefined) delete process.env.K_SERVICE;
      else process.env.K_SERVICE = prevKService;
    });
    const { info } = await startApp(t);
    const reqWithHost = (hostHeader) => new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port: info.port,
        path: '/api/health',
        method: 'GET',
        headers: { host: hostHeader }
      }, (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      });
      req.on('error', reject);
      req.end();
    });

    const cloudRunRes = await reqWithHost('openboardroom.cloud.run');
    assert.equal(cloudRunRes.status, 200);
    assert.equal(JSON.parse(cloudRunRes.body).version, '4.1.0');

    const runAppRes = await reqWithHost('agentswitch-3o3rgw7nga-nw.a.run.app');
    assert.equal(runAppRes.status, 200);

    const evilRes = await reqWithHost('evil.example.com');
    assert.equal(evilRes.status, 400);
  });
});
