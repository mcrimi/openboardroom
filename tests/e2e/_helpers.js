import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createSwitchboardServer } from '../../server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '..', '..');
export const SERVER_PATH = path.join(REPO_ROOT, 'server.js');
export const BIN_OT_PATH = path.join(REPO_ROOT, 'bin', 'opentalkback.mjs');
export const BIN_OB_PATH = path.join(REPO_ROOT, 'bin', 'openboardroom.mjs');
export const HARNESS_PATH = path.join(REPO_ROOT, 'scripts', 'mac-e2e-harness.mjs');
export const MCP_VERSION = '2026-07-28';
export const A2A_VERSION = '1.0';
export const TEMP_PREFIX = 'ot-e2e-';

const SCRUBBED_ENV_KEYS = new Set([
  'FIRESTORE_PROJECT_ID',
  'GOOGLE_CLOUD_PROJECT',
  'FIRESTORE_DATABASE_ID',
  'K_SERVICE',
  'DISABLE_DCR',
  'REQUIRE_MCP_AUTH',
  'ALLOW_ANONYMOUS_MCP',
  'OPENTALKBACK_TOKEN',
  'OPENBOARDROOM_TOKEN',
  'OPENTALKBACK_STRICT_ALLOWLIST',
  'OPENTALKBACK_ALLOW_INSECURE_HTTP',
  'OPENTALKBACK_TRACE_IN_TEST',
  'DISABLE_UI_AUTH',
  'ALLOWED_OPERATOR_EMAILS',
  'ALLOW_MCP_CLIENT_EXTEND',
  'REQUIRE_OPERATOR_ALLOWLIST',
  'WEBHOOK_SECRET',
  'HOST',
  'STATE_FILE'
]);

export function cleanEnv(extra = {}) {
  const out = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (SCRUBBED_ENV_KEYS.has(k)) continue;
    out[k] = v;
  }
  out.NODE_ENV = 'test';
  for (const [k, v] of Object.entries(extra)) {
    if (v === undefined || v === null) {
      delete out[k];
    } else {
      out[k] = String(v);
    }
  }
  return out;
}

export function makeTempDir(prefix = TEMP_PREFIX) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function safeRm(targetPath) {
  if (!targetPath) return;
  try {
    fs.rmSync(targetPath, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup
  }
}

export function sleep(ms) {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

export async function pollUntil(fn, { timeoutMs = 3000, intervalMs = 25, desc = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  const suffix = lastErr ? ` (last error: ${lastErr.message})` : '';
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${desc}${suffix}`);
}

export function getFreePort(host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, host, () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

export function makeWebhookSecret(byteLen = 32) {
  return `whsec_${crypto.randomBytes(byteLen).toString('base64')}`;
}

export function verifyWebhookSignature(rawBody, headers, secret) {
  assert.ok(typeof secret === 'string' && secret.startsWith('whsec_'), 'Expected whsec_ secret');
  const keyBytes = Buffer.from(secret.slice(6), 'base64');
  const webhookId = headers['webhook-id'] || headers.get?.('webhook-id') || '';
  const webhookTs = headers['webhook-timestamp'] || headers.get?.('webhook-timestamp') || '';
  const sigHeader = headers['webhook-signature'] || headers.get?.('webhook-signature') || '';
  assert.ok(webhookId, 'Missing webhook-id header');
  assert.ok(webhookTs, 'Missing webhook-timestamp header');
  assert.ok(sigHeader, 'Missing webhook-signature header');
  const signed = `${webhookId}.${webhookTs}.${rawBody}`;
  const expected = crypto.createHmac('sha256', keyBytes).update(signed, 'utf8').digest('base64');
  const expectedBuf = Buffer.from(expected, 'utf8');
  const candidates = String(sigHeader).trim().split(/\s+/).filter(Boolean);
  const matched = candidates.some((part) => {
    if (!part.startsWith('v1,')) return false;
    const actualBuf = Buffer.from(part.slice(3), 'utf8');
    if (actualBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(actualBuf, expectedBuf);
  });
  return { matched, webhookId, webhookTs, sigHeader, expected: `v1,${expected}` };
}

export function makePkcePair() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier, 'utf8').digest('base64url');
  return { verifier, challenge };
}

/**
 * Dynamically assembles synthetic test fixtures matching high-confidence secret
 * regexes without embedding literal key patterns in source files.
 */
export function makeFakeSecrets() {
  return {
    anthropic: ['sk', 'ant', 'api03', 'A'.repeat(24)].join('-'),
    openai: ['sk', 'proj', 'B'.repeat(28)].join('-'),
    rkLive: ['rk', 'live', 'C'.repeat(26)].join('_'),
    huggingface: ['hf', 'D'.repeat(28)].join('_'),
    sendgrid: ['SG', 'E'.repeat(22) + '.' + 'F'.repeat(30)].join('.'),
    gitlab: ['glpat', 'G'.repeat(24)].join('-'),
    pemPrivate: ['-----BEGIN ', 'rsa private key', '-----\nMIIEfake\n-----END ', 'rsa private key', '-----'].join(''),
    postgresUri: ['postgres', '://appuser:', 'Sup3rFakePass99', '@db.internal.example:5432/prod'].join('')
  };
}

export function assertNoRawTokenLeak(text, tokens = [], context = 'output') {
  const hay = String(text || '');
  for (const tok of tokens) {
    if (!tok) continue;
    assert.ok(!hay.includes(tok), `Sensitive token leaked in ${context}`);
  }
}

export async function httpJson(url, {
  method = 'GET',
  headers = {},
  body = undefined,
  timeoutMs = 5000,
  redirect = 'manual'
} = {}) {
  const hdrs = { ...headers };
  let payload = body;
  if (body !== undefined && typeof body !== 'string' && !(body instanceof Buffer)) {
    if (!Object.keys(hdrs).some((k) => k.toLowerCase() === 'content-type')) {
      hdrs['content-type'] = 'application/json';
    }
    payload = JSON.stringify(body);
  }
  const res = await fetch(url, {
    method,
    headers: hdrs,
    body: payload,
    redirect,
    signal: AbortSignal.timeout(timeoutMs)
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

export function httpRaw({
  host = '127.0.0.1',
  port,
  path: reqPath = '/',
  method = 'GET',
  headers = {},
  body = null,
  timeoutMs = 5000
}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const req = http.request({ host, port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = text ? JSON.parse(text) : null;
        } catch {
          json = null;
        }
        done({ status: res.statusCode, statusMessage: res.statusMessage, headers: res.headers, body: text, json, socketError: null });
      });
      res.on('error', (err) => {
        done({ status: res.statusCode || 0, statusMessage: res.statusMessage || '', headers: res.headers || {}, body: '', json: null, socketError: err.code || err.message });
      });
    });
    const timer = setTimeout(() => {
      req.destroy(new Error('httpRaw timeout'));
      done({ status: 0, statusMessage: '', headers: {}, body: '', json: null, socketError: 'TIMEOUT' });
    }, timeoutMs);
    timer.unref?.();
    req.on('close', () => clearTimeout(timer));
    req.on('error', (err) => {
      done({ status: 0, statusMessage: '', headers: {}, body: '', json: null, socketError: err.code || err.message });
    });
    if (body !== null && body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

/**
 * Sends a raw HTTP/1.1 wire payload over TCP so tests can send malformed request
 * targets, invalid Host headers, or encoded traversal segments verbatim.
 */
export function rawTcpHttp({ host = '127.0.0.1', port, rawRequest, timeoutMs = 4000 }) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const chunks = [];
    let settled = false;
    const finish = (err = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      const raw = Buffer.concat(chunks).toString('utf8');
      const sepIdx = raw.indexOf('\r\n\r\n');
      const head = sepIdx >= 0 ? raw.slice(0, sepIdx) : raw;
      const body = sepIdx >= 0 ? raw.slice(sepIdx + 4) : '';
      const statusLine = head.split('\r\n')[0] || '';
      const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(statusLine);
      const errCode = err ? (err.code || err.message) : null;
      resolve({ status: errCode === 'TIMEOUT' ? 0 : (m ? Number(m[1]) : 0), statusLine, head, body, raw, error: errCode });
    };
    const timer = setTimeout(() => finish(new Error('TIMEOUT')), timeoutMs);
    timer.unref?.();
    socket.on('connect', () => socket.write(rawRequest));
    socket.on('data', (c) => chunks.push(c));
    socket.on('end', () => finish(null));
    socket.on('error', (err) => finish(err));
  });
}

export async function startBroker(opts = {}) {
  const ownsTempDir = !opts.tempDir && !opts.persistencePath;
  const tempDir = opts.tempDir || (ownsTempDir ? makeTempDir() : null);
  const persistencePath = opts.persistencePath !== undefined
    ? opts.persistencePath
    : (tempDir ? path.join(tempDir, 'broker-state.json') : null);

  const trackedClosers = new Set();

  let app;
  let info;
  try {
    app = createSwitchboardServer({
      connectDemoAgents: false,
      useFirestore: false,
      allowLoopbackWebhooks: true,
      persistencePath,
      ...opts
    });
    info = await app.start({ port: 0, host: '127.0.0.1' });
  } catch (err) {
    try { await app?.stop?.(); } catch { /* ignore */ }
    if (ownsTempDir && tempDir) safeRm(tempDir);
    throw err;
  }
  const baseUrl = `http://127.0.0.1:${info.port}`;

  const registerAgent = async (body, { operatorToken = null } = {}) => {
    const headers = { 'content-type': 'application/json' };
    if (operatorToken) headers.authorization = `Bearer ${operatorToken}`;
    const res = await httpJson(`${baseUrl}/v1/agents/register`, { method: 'POST', headers, body });
    return res;
  };

  let stopped = false;
  const stop = async () => {
    if (stopped) return;
    stopped = true;
    for (const closeFn of Array.from(trackedClosers)) {
      try { closeFn(); } catch { /* ignore */ }
    }
    trackedClosers.clear();
    const stopPromise = Promise.resolve()
      .then(() => app.stop())
      .catch(() => {});
    let settled = false;
    stopPromise.finally(() => { settled = true; });
    const timeoutPromise = sleep(2500).then(() => {
      app.server?.closeAllConnections?.();
    });
    await Promise.race([stopPromise, timeoutPromise]);
    if (!settled) {
      await Promise.race([stopPromise, sleep(500)]);
    }
    if (ownsTempDir && tempDir) {
      if (settled) {
        safeRm(tempDir);
      } else {
        stopPromise.finally(() => safeRm(tempDir));
      }
    }
  };

  return {
    port: info.port,
    host: info.host,
    url: baseUrl,
    baseUrl,
    tempDir,
    persistencePath,
    trackCloser(fn) {
      trackedClosers.add(fn);
      return () => trackedClosers.delete(fn);
    },
    registerAgent,
    stop
  };
}

export async function spawnBroker({
  env = {},
  stateFile = null,
  traceInTest = false,
  port = 0,
  timeoutMs = 8000
} = {}) {
  const ownsTemp = !stateFile;
  const tempDir = ownsTemp ? makeTempDir('ot-srv-') : null;
  const resolvedStateFile = stateFile || path.join(tempDir, 'state.json');

  const child = spawn(process.execPath, [SERVER_PATH], {
    cwd: REPO_ROOT,
    env: cleanEnv({
      PORT: String(port),
      DISABLE_DEMO_AGENTS: '1',
      STATE_FILE: resolvedStateFile,
      ...(traceInTest ? { OPENTALKBACK_TRACE_IN_TEST: '1' } : {}),
      ...env
    }),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  const stdoutLines = [];
  const stderrLines = [];
  let exited = false;
  let exitInfo = null;
  const exitPromise = new Promise((resolve) => {
    child.on('exit', (code, signal) => {
      exited = true;
      exitInfo = { code, signal };
      resolve(exitInfo);
    });
  });

  const rlOut = readline.createInterface({ input: child.stdout });
  const rlErr = readline.createInterface({ input: child.stderr });

  let readyPort = null;
  const readyPromise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`spawnBroker timed out. stdout=${stdoutLines.join('\n')} stderr=${stderrLines.join('\n')}`));
    }, timeoutMs);
    timer.unref?.();
    rlOut.on('line', (line) => {
      stdoutLines.push(line);
      const m = /listening at http:\/\/[^:]+:(\d+)/i.exec(line);
      if (m && readyPort === null) {
        readyPort = Number(m[1]);
        clearTimeout(timer);
        resolve(readyPort);
      }
    });
    rlErr.on('line', (line) => {
      stderrLines.push(line);
    });
    child.once('error', (err) => {
      if (readyPort === null) {
        clearTimeout(timer);
        reject(new Error(`Broker spawn error: ${err.message}`));
      }
    });
    child.once('exit', (code, signal) => {
      if (readyPort === null) {
        clearTimeout(timer);
        reject(new Error(`Broker exited early (${code}/${signal}). stdout=${stdoutLines.join('\n')} stderr=${stderrLines.join('\n')}`));
      }
    });
  });

  try {
    await readyPromise;
  } catch (err) {
    if (!exited) {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      await Promise.race([exitPromise, sleep(500)]);
    }
    rlOut.close();
    rlErr.close();
    if (ownsTemp && tempDir) safeRm(tempDir);
    throw err;
  }
  const baseUrl = `http://127.0.0.1:${readyPort}`;

  const stop = async (signal = 'SIGTERM') => {
    if (!exited) {
      try { child.kill(signal); } catch { /* ignore */ }
      const force = setTimeout(() => {
        if (!exited) {
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        }
      }, 1500);
      force.unref?.();
      await exitPromise;
      clearTimeout(force);
    }
    rlOut.close();
    rlErr.close();
    if (ownsTemp && tempDir) safeRm(tempDir);
    return exitInfo;
  };

  return {
    child,
    port: readyPort,
    baseUrl,
    url: baseUrl,
    stateFile: resolvedStateFile,
    stdoutLines,
    stderrLines,
    stop,
    getExitInfo: () => exitInfo
  };
}

let rpcSeq = 1;

export async function mcpCall(baseUrl, {
  token = null,
  method,
  params = {},
  id = rpcSeq++,
  version = MCP_VERSION,
  headers = {},
  timeoutMs = 5000
}) {
  const hdrs = {
    'content-type': 'application/json',
    ...(version !== null ? { 'mcp-protocol-version': version } : {}),
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...headers
  };
  return httpJson(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: hdrs,
    body: { jsonrpc: '2.0', ...(id !== undefined ? { id } : {}), method, params },
    timeoutMs
  });
}

export async function mcpTool(baseUrl, {
  token = null,
  name,
  arguments: args = {},
  _meta = undefined,
  requestState = undefined,
  inputResponses = undefined,
  id = rpcSeq++,
  version = MCP_VERSION,
  headers = {},
  timeoutMs = 5000
}) {
  const params = {
    name,
    arguments: args,
    ...(_meta !== undefined ? { _meta } : {}),
    ...(requestState !== undefined ? { requestState } : {}),
    ...(inputResponses !== undefined ? { inputResponses } : {})
  };
  return mcpCall(baseUrl, { token, method: 'tools/call', params, id, version, headers, timeoutMs });
}

export async function a2aRpc(baseUrl, {
  path: rpcPath = '/a2a',
  token = null,
  method,
  params = {},
  id = rpcSeq++,
  version = A2A_VERSION,
  headers = {},
  timeoutMs = 5000
}) {
  const hdrs = {
    'content-type': 'application/a2a+json',
    'a2a-version': version,
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...headers
  };
  return httpJson(`${baseUrl}${rpcPath}`, {
    method: 'POST',
    headers: hdrs,
    body: { jsonrpc: '2.0', id, method, params },
    timeoutMs
  });
}

export async function openSseStream(url, {
  method = 'POST',
  headers = {},
  body = undefined,
  timeoutMs = 5000
} = {}) {
  const controller = new AbortController();
  const payload = body !== undefined && typeof body !== 'string' ? JSON.stringify(body) : body;
  const connectTimer = setTimeout(() => controller.abort(), timeoutMs);
  connectTimer.unref?.();
  let res;
  try {
    res = await fetch(url, {
      method,
      headers: {
        accept: 'text/event-stream',
        ...(payload !== undefined ? { 'content-type': 'application/json' } : {}),
        ...headers
      },
      body: payload,
      signal: controller.signal
    });
  } finally {
    clearTimeout(connectTimer);
  }

  const frames = [];
  const waiters = [];
  let closed = false;
  let closeResolve;
  const closedPromise = new Promise((r) => { closeResolve = r; });

  const notifyWaiters = () => {
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const w = waiters[i];
      if (w.check()) {
        waiters.splice(i, 1);
      }
    }
  };

  const parseSseChunk = (chunk) => {
    const lines = chunk.split(/\r?\n/);
    const dataLines = [];
    let event;
    let id;
    for (const line of lines) {
      if (!line || line.startsWith(':')) continue;
      if (line.startsWith('data:')) {
        const val = line.slice(5);
        dataLines.push(val.startsWith(' ') ? val.slice(1) : val);
      } else if (line.startsWith('event:')) {
        const val = line.slice(6);
        event = val.startsWith(' ') ? val.slice(1) : val;
      } else if (line.startsWith('id:')) {
        const val = line.slice(3);
        id = val.startsWith(' ') ? val.slice(1) : val;
      }
    }
    if (dataLines.length === 0) return null;
    const raw = dataLines.join('\n');
    let json = null;
    try { json = JSON.parse(raw); } catch { json = null; }
    const frame = { raw, json };
    if (event !== undefined) frame.event = event;
    if (id !== undefined) frame.id = id;
    return frame;
  };

  const findSseDelimiter = (bufStr) => {
    const rn = bufStr.indexOf('\r\n\r\n');
    const nn = bufStr.indexOf('\n\n');
    if (rn === -1 && nn === -1) return null;
    if (rn === -1) return { idx: nn, len: 2 };
    if (nn === -1) return { idx: rn, len: 4 };
    return rn < nn ? { idx: rn, len: 4 } : { idx: nn, len: 2 };
  };

  const pump = async () => {
    try {
      if (!res.body) return;
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let delim;
        while ((delim = findSseDelimiter(buffer)) !== null) {
          const chunk = buffer.slice(0, delim.idx);
          buffer = buffer.slice(delim.idx + delim.len);
          const frame = parseSseChunk(chunk);
          if (frame) {
            frames.push(frame);
            notifyWaiters();
          }
        }
      }
      buffer += decoder.decode();
      if (buffer.trim()) {
        const trailing = parseSseChunk(buffer);
        if (trailing) {
          frames.push(trailing);
          notifyWaiters();
        }
      }
    } catch {
      // Aborted or stream closed
    } finally {
      closed = true;
      notifyWaiters();
      closeResolve(true);
    }
  };

  if (res.ok && res.headers.get('content-type')?.toLowerCase().includes('text/event-stream')) {
    pump();
  } else {
    try { await res.body?.cancel?.(); } catch { /* ignore */ }
    closed = true;
    closeResolve(true);
  }

  let readCursor = 0;
  const nextFrame = (waitMs = 3000) => new Promise((resolve, reject) => {
    if (readCursor < frames.length) {
      resolve(frames[readCursor++]);
      return;
    }
    if (closed) {
      resolve(null);
      return;
    }
    const timer = setTimeout(() => {
      const idx = waiters.indexOf(entry);
      if (idx >= 0) waiters.splice(idx, 1);
      reject(new Error(`Timed out after ${waitMs}ms waiting for SSE frame`));
    }, waitMs);
    timer.unref?.();
    const entry = {
      check() {
        if (readCursor < frames.length) {
          clearTimeout(timer);
          resolve(frames[readCursor++]);
          return true;
        }
        if (closed) {
          clearTimeout(timer);
          resolve(null);
          return true;
        }
        return false;
      }
    };
    waiters.push(entry);
  });

  const waitForFrame = (predicate, waitMs = 3000, desc = 'SSE frame') => new Promise((resolve, reject) => {
    let existing;
    try {
      existing = frames.find(predicate);
    } catch (err) {
      reject(err);
      return;
    }
    if (existing) {
      resolve(existing);
      return;
    }
    if (closed) {
      reject(new Error(`SSE closed before matching ${desc} (received ${frames.length} frames)`));
      return;
    }
    const timer = setTimeout(() => {
      const idx = waiters.indexOf(entry);
      if (idx >= 0) waiters.splice(idx, 1);
      reject(new Error(`Timed out after ${waitMs}ms waiting for ${desc}`));
    }, waitMs);
    timer.unref?.();
    const entry = {
      check() {
        let hit;
        try {
          hit = frames.find(predicate);
        } catch (err) {
          clearTimeout(timer);
          reject(err);
          return true;
        }
        if (hit) {
          clearTimeout(timer);
          resolve(hit);
          return true;
        }
        if (closed) {
          clearTimeout(timer);
          reject(new Error(`SSE closed before matching ${desc}`));
          return true;
        }
        return false;
      }
    };
    waiters.push(entry);
  });

  const close = () => {
    try { controller.abort(); } catch { /* ignore */ }
  };

  return {
    status: res.status,
    headers: res.headers,
    frames,
    nextFrame,
    waitForFrame,
    waitForClose: (waitMs = 2000) => Promise.race([
      closedPromise,
      sleep(waitMs).then(() => false)
    ]),
    isClosed: () => closed,
    close
  };
}

/**
 * Minimal zero-dependency RFC 6455 WebSocket client built on node:http + node:crypto.
 * Captures exact HTTP upgrade rejection statuses (401/403) without throwing.
 */
export function wsConnect(wsUrl, { headers = {}, timeoutMs = 4000 } = {}) {
  const parsed = new URL(wsUrl);
  const key = crypto.randomBytes(16).toString('base64');

  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: parsed.hostname,
      port: parsed.port || 80,
      path: `${parsed.pathname}${parsed.search}`,
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': key,
        ...headers
      }
    });

    const timer = setTimeout(() => {
      req.destroy();
      reject(new Error(`WebSocket connect timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();

    req.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    req.on('response', (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        clearTimeout(timer);
        resolve({
          upgraded: false,
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          close() {}
        });
      });
    });

    req.on('upgrade', (res, socket, head) => {
      clearTimeout(timer);
      const expectedAccept = crypto
        .createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`, 'utf8')
        .digest('base64');
      const actualAccept = res.headers['sec-websocket-accept'];
      if (actualAccept !== expectedAccept) {
        socket.destroy();
        reject(new Error(`Invalid Sec-WebSocket-Accept header: expected ${expectedAccept}, got ${actualAccept}`));
        return;
      }

      let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
      const messages = [];
      const waiters = [];
      let closed = false;
      let closeCode = null;
      let fragOpcode = null;
      let fragChunks = [];
      let closeResolve;
      const closedPromise = new Promise((r) => { closeResolve = r; });

      const notify = () => {
        for (let i = waiters.length - 1; i >= 0; i -= 1) {
          if (waiters[i].check()) waiters.splice(i, 1);
        }
      };

      const sendFrame = (opcode, payloadBuf, allowWhileClosing = false) => {
        if ((closed && !allowWhileClosing) || socket.destroyed) return;
        const mask = crypto.randomBytes(4);
        const len = payloadBuf.length;
        let header;
        if (len < 126) {
          header = Buffer.alloc(6);
          header[0] = 0x80 | opcode;
          header[1] = 0x80 | len;
          mask.copy(header, 2);
        } else if (len < 65536) {
          header = Buffer.alloc(8);
          header[0] = 0x80 | opcode;
          header[1] = 0x80 | 126;
          header.writeUInt16BE(len, 2);
          mask.copy(header, 4);
        } else {
          header = Buffer.alloc(14);
          header[0] = 0x80 | opcode;
          header[1] = 0x80 | 127;
          header.writeBigUInt64BE(BigInt(len), 2);
          mask.copy(header, 10);
        }
        const masked = Buffer.alloc(len);
        for (let i = 0; i < len; i += 1) {
          masked[i] = payloadBuf[i] ^ mask[i & 3];
        }
        socket.write(Buffer.concat([header, masked]));
      };

      const dispatchDataMessage = (opcode, dataBuf) => {
        if (opcode === 0x01) {
          const text = dataBuf.toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch { json = null; }
          messages.push({ text, json });
          notify();
        }
      };

      const parseFrames = () => {
        while (!closed && buf.length >= 2) {
          const b0 = buf[0];
          const b1 = buf[1];
          const fin = (b0 & 0x80) !== 0;
          const opcode = b0 & 0x0f;
          const masked = (b1 & 0x80) !== 0;
          let len = b1 & 0x7f;
          let offset = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            offset = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            const bigLen = buf.readBigUInt64BE(2);
            if (bigLen > BigInt(Number.MAX_SAFE_INTEGER)) {
              closed = true;
              socket.destroy();
              notify();
              break;
            }
            len = Number(bigLen);
            if (!Number.isSafeInteger(len) || len < 0) {
              closed = true;
              socket.destroy();
              notify();
              break;
            }
            offset = 10;
          }
          const maskLen = masked ? 4 : 0;
          if (buf.length < offset + maskLen + len) return;
          let payload = buf.subarray(offset + maskLen, offset + maskLen + len);
          if (masked) {
            const m = buf.subarray(offset, offset + 4);
            const unmasked = Buffer.alloc(len);
            for (let i = 0; i < len; i += 1) unmasked[i] = payload[i] ^ m[i & 3];
            payload = unmasked;
          }
          buf = buf.subarray(offset + maskLen + len);

          if (opcode === 0x09) {
            sendFrame(0x0a, payload);
          } else if (opcode === 0x08) {
            closeCode = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
            const echo = payload.length >= 2 ? payload.subarray(0, 2) : Buffer.alloc(0);
            try { sendFrame(0x08, echo, true); } catch { /* ignore */ }
            closed = true;
            socket.end();
            notify();
            break;
          } else if (opcode === 0x00) {
            if (fragOpcode !== null) {
              fragChunks.push(Buffer.from(payload));
              if (fin) {
                const full = Buffer.concat(fragChunks);
                const doneOp = fragOpcode;
                fragOpcode = null;
                fragChunks = [];
                dispatchDataMessage(doneOp, full);
              }
            }
          } else if (opcode === 0x01 || opcode === 0x02) {
            if (!fin) {
              fragOpcode = opcode;
              fragChunks = [Buffer.from(payload)];
            } else {
              fragOpcode = null;
              fragChunks = [];
              dispatchDataMessage(opcode, payload);
            }
          }
        }
      };

      socket.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        parseFrames();
      });
      socket.on('close', () => {
        closed = true;
        notify();
        closeResolve(closeCode);
      });
      socket.on('error', () => {
        closed = true;
        notify();
        closeResolve(closeCode);
      });
      parseFrames();

      let readCursor = 0;
      resolve({
        upgraded: true,
        status: res.statusCode,
        headers: res.headers,
        messages,
        sendText(text) {
          sendFrame(0x01, Buffer.from(String(text), 'utf8'));
        },
        sendJson(obj) {
          sendFrame(0x01, Buffer.from(JSON.stringify(obj), 'utf8'));
        },
        nextJson(waitMs = 3000) {
          return new Promise((resMsg, rejMsg) => {
            if (readCursor < messages.length) {
              resMsg(messages[readCursor++].json);
              return;
            }
            if (closed) {
              resMsg(null);
              return;
            }
            const t = setTimeout(() => {
              const i = waiters.indexOf(entry);
              if (i >= 0) waiters.splice(i, 1);
              rejMsg(new Error(`Timed out after ${waitMs}ms waiting for WS message`));
            }, waitMs);
            t.unref?.();
            const entry = {
              check() {
                if (readCursor < messages.length) {
                  clearTimeout(t);
                  resMsg(messages[readCursor++].json);
                  return true;
                }
                if (closed) {
                  clearTimeout(t);
                  resMsg(null);
                  return true;
                }
                return false;
              }
            };
            waiters.push(entry);
          });
        },
        waitForJson(predicate, waitMs = 3000, desc = 'WS message') {
          return new Promise((resMsg, rejMsg) => {
            let hit;
            try {
              hit = messages.find((m) => predicate(m.json));
            } catch (err) {
              rejMsg(err);
              return;
            }
            if (hit) {
              resMsg(hit.json);
              return;
            }
            if (closed) {
              rejMsg(new Error(`WS closed before matching ${desc}`));
              return;
            }
            const t = setTimeout(() => {
              const i = waiters.indexOf(entry);
              if (i >= 0) waiters.splice(i, 1);
              rejMsg(new Error(`Timed out after ${waitMs}ms waiting for ${desc}`));
            }, waitMs);
            t.unref?.();
            const entry = {
              check() {
                let found;
                try {
                  found = messages.find((m) => predicate(m.json));
                } catch (err) {
                  clearTimeout(t);
                  rejMsg(err);
                  return true;
                }
                if (found) {
                  clearTimeout(t);
                  resMsg(found.json);
                  return true;
                }
                if (closed) {
                  clearTimeout(t);
                  rejMsg(new Error(`WS closed before matching ${desc}`));
                  return true;
                }
                return false;
              }
            };
            waiters.push(entry);
          });
        },
        waitForClose(waitMs = 2000) {
          return Promise.race([closedPromise, sleep(waitMs).then(() => false)]);
        },
        isClosed: () => closed,
        close() {
          if (!closed && !socket.destroyed) {
            try { sendFrame(0x08, Buffer.alloc(0)); } catch { /* ignore */ }
            socket.end();
            const f = setTimeout(() => socket.destroy(), 200);
            f.unref?.();
          }
        }
      });
    });

    req.end();
  });
}

export function spawnStdioJsonRpc(cmd, args, { env = {}, cwd = REPO_ROOT } = {}) {
  const child = spawn(cmd, args, {
    cwd,
    env: cleanEnv(env),
    stdio: ['pipe', 'pipe', 'pipe']
  });
  child.stdin.on('error', () => {});

  const rawStdoutLines = [];
  const notifications = [];
  const pending = new Map();
  const notifWaiters = [];
  let stderr = '';
  let nextId = 1;
  let exited = false;
  let exitInfo = null;

  const failPendingAndWaiters = (reason) => {
    const err = new Error(reason);
    for (const [, p] of pending) p.reject(err);
    pending.clear();
    const waitersSnapshot = notifWaiters.splice(0, notifWaiters.length);
    for (const w of waitersSnapshot) w.reject(err);
  };

  const exitPromise = new Promise((resolve) => {
    child.on('exit', (code, signal) => {
      exited = true;
      exitInfo = { code, signal };
      failPendingAndWaiters(`Process exited (${code}/${signal}). stderr=${stderr}`);
      resolve(exitInfo);
    });
    child.on('close', (code, signal) => {
      if (!exited) {
        exited = true;
        exitInfo = { code, signal };
      }
      failPendingAndWaiters(`Process closed (${code}/${signal}). stderr=${stderr}`);
      resolve(exitInfo);
    });
    child.on('error', (err) => {
      if (!exited) {
        exited = true;
        exitInfo = { code: -1, signal: null };
      }
      failPendingAndWaiters(`Process error (${err.message}). stderr=${stderr}`);
      resolve(exitInfo);
    });
  });

  const rl = readline.createInterface({ input: child.stdout });
  rl.on('line', (line) => {
    rawStdoutLines.push(line);
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (msg.id !== undefined && msg.id !== null && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      p.resolve(msg);
      return;
    }
    if (msg.method) {
      notifications.push(msg);
      for (let i = notifWaiters.length - 1; i >= 0; i -= 1) {
        if (notifWaiters[i].check()) notifWaiters.splice(i, 1);
      }
    }
  });

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { stderr += chunk; });

  const request = (method, params = {}, timeoutMs = 6000) => new Promise((resolve, reject) => {
    if (exited || child.stdin.destroyed) {
      return reject(new Error(`Process already exited (${exitInfo?.code}/${exitInfo?.signal}). stderr=${stderr}`));
    }
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`stdio RPC '${method}' timed out after ${timeoutMs}ms. stderr=${stderr}`));
    }, timeoutMs);
    timer.unref?.();
    pending.set(id, {
      resolve(val) { clearTimeout(timer); resolve(val); },
      reject(err) { clearTimeout(timer); reject(err); }
    });
    try {
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    } catch (err) {
      pending.delete(id);
      clearTimeout(timer);
      reject(err);
    }
  });

  const initialize = (protocolVersion = '2025-11-25') => request('initialize', {
    protocolVersion,
    capabilities: {},
    clientInfo: { name: 'e2e-test-client', version: '1.0.0' }
  });

  const callTool = (name, argsObj = {}, timeoutMs = 6000) =>
    request('tools/call', { name, arguments: argsObj }, timeoutMs);

  const waitForNotification = (predicate, timeoutMs = 4000, desc = 'stdio notification') =>
    new Promise((resolve, reject) => {
      let hit;
      try {
        hit = notifications.find(predicate);
      } catch (err) {
        reject(err);
        return;
      }
      if (hit) return resolve(hit);
      if (exited) {
        return reject(new Error(`Process already exited before ${desc} (${exitInfo?.code}/${exitInfo?.signal}). stderr=${stderr}`));
      }
      const timer = setTimeout(() => {
        const idx = notifWaiters.indexOf(entry);
        if (idx >= 0) notifWaiters.splice(idx, 1);
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${desc} (got ${notifications.length} notifications). stderr=${stderr}`));
      }, timeoutMs);
      timer.unref?.();
      const entry = {
        check() {
          let found;
          try {
            found = notifications.find(predicate);
          } catch (err) {
            clearTimeout(timer);
            reject(err);
            return true;
          }
          if (found) {
            clearTimeout(timer);
            resolve(found);
            return true;
          }
          return false;
        },
        reject(err) {
          clearTimeout(timer);
          reject(err);
        }
      };
      notifWaiters.push(entry);
    });

  const endStdin = () => {
    try { child.stdin.end(); } catch { /* ignore */ }
  };

  const stop = async (signal = 'SIGTERM') => {
    if (!exited) {
      try { child.kill(signal); } catch { /* ignore */ }
      const force = setTimeout(() => {
        if (!exited) {
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        }
      }, 1500);
      force.unref?.();
      await exitPromise;
      clearTimeout(force);
    }
    rl.close();
    return exitInfo;
  };

  return {
    child,
    rawStdoutLines,
    notifications,
    getStderr: () => stderr,
    request,
    initialize,
    callTool,
    waitForNotification,
    endStdin,
    waitForExit: (waitMs = 2500) => Promise.race([
      exitPromise,
      sleep(waitMs).then(() => null)
    ]),
    isExited: () => exited,
    stop
  };
}

export function runCli(cmd, args, { env = {}, cwd = REPO_ROOT, timeoutMs = 5000 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      cwd,
      env: cleanEnv(env),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    let killFallback = null;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killFallback) clearTimeout(killFallback);
      resolve(result);
    };
    const timer = setTimeout(() => {
      if (!settled) {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        killFallback = setTimeout(() => {
          try { child.stdout?.destroy(); } catch { /* ignore */ }
          try { child.stderr?.destroy(); } catch { /* ignore */ }
          finish({ code: null, signal: 'SIGKILL', stdout, stderr });
        }, 500);
        killFallback.unref?.();
      }
    }, timeoutMs);
    timer.unref?.();
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('close', (code, signal) => {
      finish({ code, signal, stdout, stderr });
    });
    child.on('error', (err) => {
      finish({ code: -1, signal: null, stdout, stderr: `${stderr}\n${err.message}`.trim() });
    });
  });
}

export async function spawnDaemon(cmd, args, {
  env = {},
  cwd = REPO_ROOT,
  readyPattern,
  timeoutMs = 8000
} = {}) {
  const child = spawn(cmd, args, {
    cwd,
    env: cleanEnv(env),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const stdoutLines = [];
  const stderrLines = [];
  let exited = false;
  let exitInfo = null;
  const exitPromise = new Promise((resolve) => {
    child.on('exit', (code, signal) => {
      exited = true;
      exitInfo = { code, signal };
      resolve(exitInfo);
    });
  });
  const rlOut = readline.createInterface({ input: child.stdout });
  const rlErr = readline.createInterface({ input: child.stderr });

  let readyMatch = null;
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Daemon timed out waiting for ${readyPattern}. stdout=${stdoutLines.join('\n')} stderr=${stderrLines.join('\n')}`));
      }, timeoutMs);
      timer.unref?.();
      const check = (line) => {
        if (readyMatch) return;
        const m = readyPattern.exec(line);
        if (m) {
          readyMatch = m;
          clearTimeout(timer);
          resolve(m);
        }
      };
      rlOut.on('line', (l) => { stdoutLines.push(l); check(l); });
      rlErr.on('line', (l) => { stderrLines.push(l); check(l); });
      child.once('error', (err) => {
        if (!readyMatch) {
          clearTimeout(timer);
          reject(new Error(`Daemon spawn error: ${err.message}`));
        }
      });
      child.once('exit', (code, signal) => {
        if (!readyMatch) {
          clearTimeout(timer);
          reject(new Error(`Daemon exited early (${code}/${signal}). stdout=${stdoutLines.join('\n')} stderr=${stderrLines.join('\n')}`));
        }
      });
    });
  } catch (err) {
    if (!exited) {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      await Promise.race([exitPromise, sleep(500)]);
    }
    rlOut.close();
    rlErr.close();
    throw err;
  }

  const stop = async (signal = 'SIGTERM') => {
    if (!exited) {
      try { child.kill(signal); } catch { /* ignore */ }
      const force = setTimeout(() => {
        if (!exited) {
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        }
      }, 1500);
      force.unref?.();
      await exitPromise;
      clearTimeout(force);
    }
    rlOut.close();
    rlErr.close();
    return exitInfo;
  };

  return {
    child,
    match: readyMatch,
    stdoutLines,
    stderrLines,
    getStdout: () => stdoutLines.join('\n'),
    getStderr: () => stderrLines.join('\n'),
    stop
  };
}

export async function startLocalServer(handler) {
  const sockets = new Set();
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      let json = null;
      try { json = rawBody ? JSON.parse(rawBody) : null; } catch { json = null; }
      try {
        await handler(req, res, { rawBody, json });
      } catch (err) {
        if (!res.headersSent) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      }
    });
  });
  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const close = async () => {
    for (const s of sockets) s.destroy();
    await new Promise((resolve) => server.close(resolve));
  };
  return { server, port, url: `http://127.0.0.1:${port}`, localhostUrl: `http://localhost:${port}`, close };
}
