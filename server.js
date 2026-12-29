import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { TrustAuthority } from './src/crypto.js';
import { FileStatePersistence, FirestoreStatePersistence, loadFirestoreConfig } from './src/persistence.js';
import { OperatorAuth, parseBearerToken } from './src/auth.js';
import {
  CURRENT_MCP_SERVER_VERSION,
  ROLE,
  SwitchboardStore,
  TASK_STATE,
  TERMINAL_STATES,
  sanitizeAgentId
} from './src/store.js';
import { SwitchboardRouter, scanValueFailClosed } from './src/router.js';
import { RoomRunner } from './src/room-runner.js';
import {
  A2A_VERSION,
  buildHubAgentCard,
  buildPerAgentCard,
  canCallerAccessTask,
  canCallerMutateTask,
  handleA2AJsonRpc,
  resolveCallerIdentity,
  sendA2AJson,
  sendJson,
  streamTaskAsSse
} from './src/a2a.js';
import {
  buildExternalContextPreview,
  discoverRemoteAgentCard
} from './src/a2a-bridge.js';
import { startDemoA2AAgents } from './src/a2a-agent.js';
import { handleMcpRequest } from './src/mcp.js';
import { McpWebhookManager } from './src/mcp-frontier.js';
import { McpOAuthServer, renderOAuthAuthorizePage } from './src/oauth.js';
import { assertSafeOutboundUrl, isAgentBearerToken } from './src/security.js';
import {
  appendRoomEvent,
  buildHomeSummary,
  ensureRoomFields,
  humanAnswerQuestion,
  humanDecideBoardItem,
  humanDropDirection,
  humanExtendRoomTurns,
  humanPauseRoom,
  humanResumeRoom,
  humanSteerRoom,
  humanUndoDecideBoardItem,
  humanUpdateArtifact,
  humanUpdateBrief,
  normalizeBrief,
  serializeRoomForUi
} from './src/rooms.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const PUBLIC_DIR_REAL = (() => {
  try {
    return fs.realpathSync(PUBLIC_DIR);
  } catch {
    return PUBLIC_DIR;
  }
})();

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function emitTrace(component, fields = {}) {
  if (process.env.NODE_ENV === 'test' && process.env.OPENTALKBACK_TRACE_IN_TEST !== '1') return;
  console.info(JSON.stringify({
    ts: new Date().toISOString(),
    component,
    ...fields
  }));
}

function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    const err = new Error('Invalid percent-encoding.');
    err.httpStatus = 400;
    err.code = 'INVALID_ENCODING';
    throw err;
  }
}

function clampLimit(raw, fallback = 50, min = 1, max = 200) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function getConfiguredPublicBaseUrl() {
  const raw = (
    process.env.OPENTALKBACK_PUBLIC_URL ||
    process.env.OPENBOARDROOM_PUBLIC_URL ||
    process.env.PUBLIC_BASE_URL ||
    ''
  ).trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function parseAndValidateHostHeader(rawHost) {
  if (typeof rawHost !== 'string') {
    const err = new Error('Invalid Host header.');
    err.httpStatus = 400;
    throw err;
  }
  const trimmed = rawHost.trim();
  if (!trimmed || /[\s\\@/?#\u0000-\u001f\u007f]/.test(trimmed)) {
    const err = new Error('Invalid Host header.');
    err.httpStatus = 400;
    throw err;
  }
  const portCheck = trimmed.startsWith('[')
    ? /^\[\S+\](?::(\d+))?$/.exec(trimmed)
    : /^[^:]+(?::(\d+))?$/.exec(trimmed);
  if (!portCheck) {
    const err = new Error('Invalid Host header.');
    err.httpStatus = 400;
    throw err;
  }
  if (portCheck[1] !== undefined) {
    const portNum = Number(portCheck[1]);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      const err = new Error('Invalid port in Host header.');
      err.httpStatus = 400;
      throw err;
    }
  }
  let parsed;
  try {
    parsed = new URL(`http://${trimmed}`);
  } catch {
    const err = new Error('Invalid Host header.');
    err.httpStatus = 400;
    throw err;
  }
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    const err = new Error('Invalid Host header.');
    err.httpStatus = 400;
    throw err;
  }
  return { hostHeader: parsed.host, hostname: parsed.hostname.toLowerCase() };
}

function isAllowedHost(hostname, bindHost, publicBaseUrl) {
  const lower = String(hostname || '').toLowerCase();
  if (!lower) return false;
  if (lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]') {
    return true;
  }
  if (bindHost && bindHost !== '0.0.0.0' && bindHost !== '::') {
    const cleanBind = bindHost.toLowerCase().replace(/^\[|\]$/g, '');
    if (lower === cleanBind || lower === `[${cleanBind}]`) return true;
  }
  if (publicBaseUrl) {
    try {
      if (lower === new URL(publicBaseUrl).hostname.toLowerCase()) return true;
    } catch {
      // ignore invalid public URL
    }
  }
  const extraHosts = String(process.env.ALLOWED_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (extraHosts.includes(lower)) return true;
  if (process.env.K_SERVICE && (lower.endsWith('.run.app') || lower.endsWith('.cloud.run'))) return true;
  return false;
}

function getTrustProxyHops() {
  const rawHops = process.env.TRUST_PROXY_HOPS;
  return rawHops !== undefined && String(rawHops).trim() !== ''
    ? Math.max(0, Math.floor(Number(rawHops) || 0))
    : (process.env.K_SERVICE ? 1 : 0);
}

function parseRequestContext(req, bindHost) {
  const rawProto = req.headers['x-forwarded-proto'];
  let proto = 'http';
  if (rawProto !== undefined) {
    const first = String(rawProto).split(',')[0].trim().toLowerCase();
    if (first !== 'http' && first !== 'https') {
      const err = new Error('Invalid x-forwarded-proto header.');
      err.httpStatus = 400;
      throw err;
    }
    if (getTrustProxyHops() > 0) {
      proto = first;
    }
  }
  const rawHost = req.headers.host !== undefined ? req.headers.host : 'localhost:8080';
  const { hostHeader, hostname } = parseAndValidateHostHeader(rawHost);
  const configuredPublic = getConfiguredPublicBaseUrl();
  if (!isAllowedHost(hostname, bindHost, configuredPublic)) {
    const err = new Error('Disallowed Host header.');
    err.httpStatus = 400;
    throw err;
  }
  const baseUrl = `${proto}://${hostHeader}`;
  const publicBaseUrl = configuredPublic || baseUrl;
  let url;
  try {
    url = new URL(req.url || '/', baseUrl);
  } catch {
    const err = new Error('Malformed request URL.');
    err.httpStatus = 400;
    throw err;
  }
  const rawUrlStr = String(req.url || '/');
  const qIdx = rawUrlStr.indexOf('?');
  const rawPathname = qIdx >= 0 ? rawUrlStr.slice(0, qIdx) : rawUrlStr;
  return { proto, baseUrl, publicBaseUrl, url, pathname: url.pathname, rawPathname };
}

function getClientIp(req) {
  const hops = getTrustProxyHops();
  if (hops > 0) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length > 0) {
        return parts[Math.max(0, parts.length - hops)];
      }
    }
  }
  return req.socket?.remoteAddress || 'unknown';
}

function isProtocolCorsPath(pathname) {
  return (
    pathname === '/mcp' ||
    pathname === '/a2a' ||
    pathname.startsWith('/a2a/') ||
    pathname.startsWith('/.well-known/')
  );
}

function setSecurityHeaders(res, proto) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('content-security-policy', "frame-ancestors 'none'");
  if (proto === 'https') {
    res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
  }
}

function applyCorsHeaders(req, res, pathname, baseUrl) {
  if (isProtocolCorsPath(pathname)) {
    res.setHeader('access-control-allow-origin', '*');
  } else {
    const reqOrigin = req.headers.origin;
    if (typeof reqOrigin === 'string' && reqOrigin.trim()) {
      try {
        if (new URL(reqOrigin).origin === baseUrl) {
          res.setHeader('access-control-allow-origin', reqOrigin);
          res.setHeader('vary', 'Origin');
        }
      } catch {
        // omit CORS header for malformed Origin
      }
    }
  }
  res.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader(
    'access-control-allow-headers',
    'content-type, accept, authorization, x-agent-id, a2a-version, mcp-protocol-version, mcp-method, mcp-name'
  );
  res.setHeader('access-control-expose-headers', 'mcp-protocol-version, a2a-version, x-cancel-state');
}

function sendTooLarge(req, res) {
  if (res.headersSent) {
    req.destroy();
    return;
  }
  req.resume();
  const payload = JSON.stringify({ error: 'Request body too large' });
  res.writeHead(413, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    connection: 'close',
    'content-length': String(Buffer.byteLength(payload))
  });
  res.once('finish', () => req.destroy());
  res.end(payload);
}

export function createSwitchboardServer({
  signingSecret = process.env.SWITCHBOARD_SECRET,
  defaultMaxTurns = 12,
  connectDemoAgents = false,
  persistencePath = null,
  persistence: customPersistence = null,
  useFirestore = undefined,
  authEnabled = process.env.NODE_ENV === 'test' ? false : undefined,
  allowedEmails = undefined,
  verifyIdTokenFn = null,
  requireMcpAuth = undefined,
  allowLoopbackWebhooks = process.env.NODE_ENV === 'test',
  enforceOwnerIsolation = undefined,
  a2aRequestTimeoutMs = undefined,
  a2aPollIntervalMs = undefined,
  a2aMaxPollAttempts = undefined,
  a2aPollDeadlineMs = undefined,
  liveRelayDelayMs = undefined,
  eventStreamMaxMs = undefined,
  eventRotationGraceMs = undefined
} = {}) {
  const trust = new TrustAuthority({ signingSecret });
  const operatorAuth = new OperatorAuth({
    enabled: authEnabled,
    allowedEmails,
    verifyIdTokenFn
  });

  const envRequireMcpAuth = process.env.REQUIRE_MCP_AUTH === '1';
  const envAllowAnonymousMcp = process.env.ALLOW_ANONYMOUS_MCP === '1';
  if (envRequireMcpAuth && envAllowAnonymousMcp) {
    console.warn('[OpenTalkback] Both REQUIRE_MCP_AUTH=1 and ALLOW_ANONYMOUS_MCP=1 are set — REQUIRE_MCP_AUTH=1 takes precedence (fail-closed).');
  }
  const effectiveRequireMcpAuth = requireMcpAuth !== undefined
    ? Boolean(requireMcpAuth)
    : (envRequireMcpAuth ? true : (operatorAuth.enabled && !envAllowAnonymousMcp));
  const effectiveOwnerIsolation = enforceOwnerIsolation !== undefined
    ? Boolean(enforceOwnerIsolation)
    : effectiveRequireMcpAuth;

  const shouldUseFirestore = useFirestore !== undefined
    ? Boolean(useFirestore)
    : (!customPersistence && !persistencePath && process.env.NODE_ENV !== 'test' && Boolean(loadFirestoreConfig()));

  const persistence = customPersistence
    || (persistencePath ? new FileStatePersistence(persistencePath) : null)
    || (shouldUseFirestore ? new FirestoreStatePersistence() : null);

  const store = new SwitchboardStore({
    trust,
    persistence,
    operatorAuth,
    enforceOwnerIsolation: effectiveOwnerIsolation,
    defaultMaxTurns
  });
  const oauth = new McpOAuthServer({
    store,
    persistence,
    allowLoopback: allowLoopbackWebhooks,
    operatorAuth
  });
  const router = new SwitchboardRouter({
    store,
    trust,
    allowLoopbackWebhooks,
    enforceOwnerIsolation: effectiveOwnerIsolation,
    ...(a2aRequestTimeoutMs !== undefined ? { a2aRequestTimeoutMs } : {}),
    ...(a2aPollIntervalMs !== undefined ? { a2aPollIntervalMs } : {}),
    ...(a2aMaxPollAttempts !== undefined ? { a2aMaxPollAttempts } : {}),
    ...(a2aPollDeadlineMs !== undefined ? { a2aPollDeadlineMs } : {})
  });
  const roomRunner = new RoomRunner({
    store,
    router,
    ...(liveRelayDelayMs !== undefined ? { relayDelayMs: liveRelayDelayMs } : {})
  });
  const webhookManager = new McpWebhookManager({
    store,
    allowLoopback: allowLoopbackWebhooks
  });

  const observerWss = new WebSocketServer({ noServer: true, maxPayload: 65536 });
  const observerClients = new Map(); // ws -> operator user
  const pendingWsSockets = new Set(); // ws awaiting first-frame auth
  const MAX_OBSERVER_CLIENTS = 256;
  const MAX_OBSERVER_CLIENTS_PER_OWNER = 16;
  const MAX_OBSERVER_BUFFERED_BYTES = 1024 * 1024;
  const roomOwners = new Map(); // roomId -> ownerUid
  const agentOwners = new Map(); // agentId -> ownerUid

  function countObserverClientsForOwner(ownerUid) {
    let count = 0;
    for (const user of observerClients.values()) {
      if ((user?.uid || 'local-operator') === ownerUid) count += 1;
    }
    return count;
  }

  const DCR_WINDOW_MS = 60_000;
  const DCR_MAX_ENTRIES = 10_000;
  const dcrRateLimits = new Map(); // ip -> { count, resetAt }

  function pruneDcrRateLimits(now = Date.now()) {
    for (const [ip, entry] of dcrRateLimits.entries()) {
      if (entry.resetAt <= now) {
        dcrRateLimits.delete(ip);
      }
    }
  }

  function checkDcrRateLimit(ip) {
    const now = Date.now();
    const parsedMax = Number(process.env.DCR_RATE_LIMIT_MAX || 10);
    const maxPerWindow = Number.isFinite(parsedMax) && parsedMax > 0 ? Math.floor(parsedMax) : 10;
    let entry = dcrRateLimits.get(ip);
    if (!entry || entry.resetAt <= now) {
      if (!entry && dcrRateLimits.size >= DCR_MAX_ENTRIES) {
        // Entries are inserted/refreshed at the tail with monotonic resetAt; prune expired from head.
        // The 15-min maintenanceTimer runs full pruneDcrRateLimits(now) for NTP backward-step safety.
        for (const [k, v] of dcrRateLimits.entries()) {
          if (v.resetAt <= now) {
            dcrRateLimits.delete(k);
          } else {
            break;
          }
        }
        if (dcrRateLimits.size >= DCR_MAX_ENTRIES) {
          let victimIp = undefined;
          let oldestIp = undefined;
          for (const [k, v] of dcrRateLimits.entries()) {
            if (oldestIp === undefined) oldestIp = k;
            if (v.count <= maxPerWindow) {
              victimIp = k;
              break;
            }
          }
          const evictIp = victimIp !== undefined ? victimIp : oldestIp;
          if (evictIp !== undefined) dcrRateLimits.delete(evictIp);
        }
      }
      if (entry) dcrRateLimits.delete(ip);
      entry = { count: 0, resetAt: now + DCR_WINDOW_MS };
      dcrRateLimits.set(ip, entry);
    }
    entry.count += 1;
    if (entry.count > maxPerWindow) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
      };
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  function seedObserverOwnerCaches() {
    roomOwners.clear();
    agentOwners.clear();
    for (const r of store.contexts.values()) {
      if (r?.id) roomOwners.set(r.id, r.ownerUid || 'local-operator');
    }
    for (const a of store.agents.values()) {
      if (a?.id) agentOwners.set(a.id, a.ownerUid || 'local-operator');
    }
  }

  function resolveObserverEventAndOwner(eventPayload) {
    const event = eventPayload?.event;
    const data = eventPayload?.data;
    if (event === 'room.updated' && data?.id) {
      const owner = store.contexts.get(data.id)?.ownerUid || data.ownerUid || roomOwners.get(data.id) || null;
      if (owner) roomOwners.set(data.id, owner);
      return { owner, allowSimulated: false, deleteKey: null };
    }
    if (event === 'room.deleted' && data?.id) {
      const owner = roomOwners.get(data.id) || null;
      return { owner, allowSimulated: false, deleteKey: { map: roomOwners, key: data.id } };
    }
    if (event === 'agent.updated' && data?.id) {
      const agent = store.agents.get(data.id);
      const owner = agent?.ownerUid || data.ownerUid || agentOwners.get(data.id) || null;
      if (owner) agentOwners.set(data.id, owner);
      const allowSimulated = Boolean(data.simulated === true && (!owner || owner === 'local-operator'));
      return { owner, allowSimulated, deleteKey: null };
    }
    if (event === 'agent.removed' && data?.id) {
      const owner = agentOwners.get(data.id) || null;
      return { owner, allowSimulated: false, deleteKey: { map: agentOwners, key: data.id } };
    }
    if (event === 'settings.updated') {
      return { owner: 'local-operator', allowSimulated: false, deleteKey: null };
    }
    if (event === 'task.updated' && data) {
      const owner = (data.contextId ? (store.contexts.get(data.contextId)?.ownerUid || roomOwners.get(data.contextId)) : null)
        || (data.id ? store.getTask(data.id)?.ownerUid : null)
        || null;
      return { owner, allowSimulated: false, deleteKey: null };
    }
    if (event === 'guardrail.tripped' && data?.contextId) {
      const owner = store.contexts.get(data.contextId)?.ownerUid || roomOwners.get(data.contextId) || null;
      return { owner, allowSimulated: false, deleteKey: null };
    }
    if (event === 'trace.event' && data) {
      const owner = data.ownerUid
        || (data.contextId ? (store.contexts.get(data.contextId)?.ownerUid || roomOwners.get(data.contextId)) : null)
        || null;
      return { owner, allowSimulated: false, deleteKey: null };
    }
    return { owner: data?.ownerUid || null, allowSimulated: false, deleteKey: null };
  }

  store.on('observer', (eventPayload) => {
    const { owner, allowSimulated, deleteKey } = resolveObserverEventAndOwner(eventPayload);
    if (deleteKey) {
      deleteKey.map.delete(deleteKey.key);
    }
    if (observerClients.size === 0) return;

    let serialized = null;
    for (const [client, user] of observerClients.entries()) {
      if (client.readyState !== 1) continue;
      if (client.bufferedAmount > MAX_OBSERVER_BUFFERED_BYTES) {
        observerClients.delete(client);
        try { client.terminate(); } catch {}
        continue;
      }
      if (operatorAuth.enabled) {
        if (!allowSimulated) {
          if (!owner || !operatorAuth.canAccessOwner(user, owner)) continue;
        }
      }
      if (serialized === null) {
        if (eventPayload?.event === 'room.updated' && eventPayload.data && 'inviteCode' in eventPayload.data) {
          const { inviteCode: _inv, ...safeRoom } = eventPayload.data;
          serialized = JSON.stringify({ ...eventPayload, data: safeRoom });
        } else {
          serialized = JSON.stringify(eventPayload);
        }
      }
      client.send(serialized);
    }
  });

  let currentBindHost = process.env.HOST?.trim() || (process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1');
  let boundPort = null;

  const server = http.createServer(async (req, res) => {
    let ctx;
    try {
      ctx = parseRequestContext(req, currentBindHost);
    } catch (err) {
      setSecurityHeaders(res, 'http');
      return sendJson(res, err.httpStatus || 400, { error: err.message });
    }
    const { proto, baseUrl, publicBaseUrl, url, pathname, rawPathname } = ctx;

    setSecurityHeaders(res, proto);
    applyCorsHeaders(req, res, pathname, baseUrl);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // --- Public Control Plane Auth Config ---
      if (req.method === 'GET' && pathname === '/api/auth-config') {
        return sendJson(res, 200, operatorAuth.getClientAuthInfo());
      }

      // --- Discovery & Trust Metadata ---
      if (req.method === 'GET' && pathname === '/healthz') {
        return sendJson(res, 200, {
          status: 'ok',
          version: CURRENT_MCP_SERVER_VERSION
        });
      }

      if (req.method === 'GET' && pathname === '/api/health') {
        const allAgents = Array.from(store.agents.values());
        return sendJson(res, 200, {
          status: 'ok',
          version: CURRENT_MCP_SERVER_VERSION,
          a2aVersion: A2A_VERSION,
          mcpVersion: '2026-07-28',
          persistence: persistence?.kind || 'memory',
          agentsOnline: allAgents.filter((a) => a.status === 'online').length,
          totalAgents: allAgents.length,
          rooms: store.contexts.size,
          tasks: store.tasks.size,
          uiAuthEnabled: operatorAuth.enabled,
          mcpAuthRequired: effectiveRequireMcpAuth,
          oauthEnabled: true
        });
      }

      if (req.method === 'GET' && pathname === '/.well-known/agent-card.json') {
        const cardAgents = effectiveOwnerIsolation ? [] : Array.from(store.agents.values());
        return sendA2AJson(res, 200, buildHubAgentCard({ trust, baseUrl, agents: cardAgents }));
      }

      if (req.method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, trust.getJwks());
      }

      // --- MCP OAuth 2.1 Discovery (RFC 9728 + RFC 8414 + CIMD SEP-991 + RFC 9207) ---
      if (req.method === 'GET' && (pathname === '/.well-known/oauth-protected-resource' || pathname === '/.well-known/oauth-protected-resource/mcp')) {
        return sendJson(res, 200, oauth.buildProtectedResourceMetadata(publicBaseUrl, '/mcp'));
      }

      if (req.method === 'GET' && (pathname === '/.well-known/oauth-authorization-server' || pathname === '/.well-known/openid-configuration')) {
        return sendJson(res, 200, oauth.buildAuthorizationServerMetadata(publicBaseUrl));
      }

      // --- MCP OAuth 2.1 Dynamic Client Registration (RFC 7591) ---
      if (req.method === 'POST' && pathname === '/oauth/register') {
        const rl = checkDcrRateLimit(getClientIp(req));
        if (!rl.allowed) {
          return sendJson(
            res,
            429,
            {
              error: 'too_many_requests',
              error_description: 'Too many dynamic client registration requests. Please retry later.'
            },
            { 'retry-after': String(rl.retryAfterSec) }
          );
        }
        const body = await readJsonObjectBody(req);
        try {
          const client = oauth.registerClient(body);
          return sendJson(res, 201, client);
        } catch (err) {
          return sendJson(res, err.httpStatus || 400, {
            error: err.oauthError || 'invalid_client_metadata',
            error_description: err.message
          });
        }
      }

      // --- MCP 2026-07-28 OAuth 2.1 Authorization Consent Page (CIMD + PKCE S256 + RFC 9207 iss) ---
      if (req.method === 'GET' && pathname === '/oauth/authorize') {
        const params = Object.fromEntries(url.searchParams.entries());
        const validated = await oauth.validateAuthorizeParams(params);
        if (!validated.ok) {
          return sendJson(res, 400, { error: validated.error, error_description: validated.description });
        }
        const html = renderOAuthAuthorizePage({
          client: validated.client,
          request: validated.request,
          authInfo: operatorAuth.getClientAuthInfo()
        });
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(html);
        return;
      }

      if (req.method === 'POST' && pathname === '/oauth/approve') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonObjectBody(req);
        try {
          const issued = await oauth.issueAuthorizationCode({
            clientId: body.client_id,
            redirectUri: body.redirect_uri,
            codeChallenge: body.code_challenge,
            codeChallengeMethod: body.code_challenge_method || 'S256',
            state: body.state || '',
            scope: body.scope || 'agent:send agent:receive a2a:task',
            resource: body.resource || '',
            issuer: publicBaseUrl,
            agentId: body.agentId,
            ownerUid: auth.user.uid,
            operator: auth.user,
            provider: body.provider || 'custom',
            model: body.model || null,
            requireHumanApproval: Boolean(body.requireHumanApproval)
          });
          return sendJson(res, 200, { redirect_to: issued.redirectTo, agent_id: issued.agentId });
        } catch (err) {
          return sendJson(res, err.httpStatus || 400, {
            error: err.oauthError || 'invalid_request',
            error_description: err.message
          });
        }
      }

      // --- MCP OAuth 2.1 Token Endpoint (PKCE S256 Exchange -> Revocable ob_tok_ Bearer Token) ---
      if (req.method === 'POST' && pathname === '/oauth/token') {
        const body = await readFormOrJsonBody(req);
        const basicAuth = parseBasicAuthHeader(req.headers.authorization);
        try {
          const tokenResp = oauth.exchangeToken({ body, basicAuth, baseUrl });
          return sendJson(res, 200, tokenResp, { pragma: 'no-cache' });
        } catch (err) {
          return sendJson(res, err.httpStatus || 400, {
            error: err.oauthError || 'invalid_grant',
            error_description: err.message
          });
        }
      }

      // --- Strict Stateless MCP 2026-07-28 Endpoint (POST only; SEP-3415 Events + SEP-2663 Tasks + SEP-2640 Skills) ---
      if (pathname === '/mcp') {
        if (req.method === 'POST') {
          let body;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            if (err?.code === 'INVALID_JSON') {
              return sendJson(
                res,
                400,
                { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: Invalid JSON' } },
                { 'mcp-protocol-version': '2026-07-28' }
              );
            }
            throw err;
          }
          return await handleMcpRequest({
            body,
            req,
            res,
            store,
            router,
            trust,
            baseUrl,
            requireMcpAuth: effectiveRequireMcpAuth,
            webhookManager,
            eventStreamMaxMs,
            eventRotationGraceMs
          });
        }
        res.writeHead(405, {
          allow: 'POST, OPTIONS',
          'mcp-protocol-version': '2026-07-28'
        });
        res.end();
        return;
      }

      // --- Per-Agent A2A Directory, Reverse Card & JSON-RPC Routes (/a2a/agents) ---
      if (req.method === 'GET' && (pathname === '/a2a/agents' || pathname === '/a2a/agents/')) {
        let authorizedOwner = null;
        let authorizedAgentId = null;
        let authorizedOperator = null;
        if (effectiveRequireMcpAuth) {
          const caller = resolveCallerIdentity(req, trust, null, store);
          if (!caller.error && caller.authMethod === 'verified-bearer') {
            authorizedOwner = caller.ownerUid;
            authorizedAgentId = caller.agentId;
          } else if (operatorAuth.enabled) {
            const opAuth = await operatorAuth.verifyHttpRequest(req);
            if (!opAuth.ok) {
              return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token or operator sign-in required for A2A agent directory.' });
            }
            authorizedOwner = opAuth.user.uid;
            authorizedOperator = opAuth.user;
          } else {
            return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token required for A2A agent directory.' });
          }
        }
        let visibleAgents;
        if (!effectiveRequireMcpAuth && !effectiveOwnerIsolation) {
          visibleAgents = Array.from(store.agents.values()).map((a) => store.serializeAgent(a));
        } else if (authorizedAgentId) {
          visibleAgents = Array.from(store.agents.values())
            .filter((a) => a.id === authorizedAgentId || store.canAgentAccessPeer(authorizedAgentId, a.id, { callerOwnerUid: authorizedOwner }))
            .map((a) => store.serializeAgent(a));
        } else {
          visibleAgents = store.listAgents({ ownerUid: authorizedOwner, operator: authorizedOperator });
        }
        const cards = visibleAgents.map((a) => {
          const full = store.getAgent(a.id);
          return buildPerAgentCard({ trust, baseUrl, agent: full || a });
        });
        emitTrace('a2a', {
          method: 'GET /a2a/agents',
          agentId: authorizedAgentId || null,
          count: visibleAgents.length,
          status: 200
        });
        return sendA2AJson(res, 200, { agents: visibleAgents, cards });
      }

      const perAgentCardMatch = /^\/(?:a2a\/)?agents\/([^/]+)\/\.well-known\/agent(?:-card)?\.json$/.exec(pathname);
      if (req.method === 'GET' && perAgentCardMatch) {
        const targetId = safeDecodeURIComponent(perAgentCardMatch[1]);
        let authorizedOwner = null;
        let authorizedAgentId = null;
        let authorizedOpAuth = null;
        if (effectiveRequireMcpAuth) {
          const caller = resolveCallerIdentity(req, trust, null, store);
          if (!caller.error && caller.authMethod === 'verified-bearer') {
            authorizedOwner = caller.ownerUid;
            authorizedAgentId = caller.agentId;
          } else if (operatorAuth.enabled) {
            const opAuth = await operatorAuth.verifyHttpRequest(req);
            if (!opAuth.ok) {
              return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token or operator sign-in required for per-agent Agent Card.' });
            }
            authorizedOwner = opAuth.user.uid;
            authorizedOpAuth = opAuth;
          } else {
            return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token required for per-agent Agent Card.' });
          }
        }
        const targetAgent = store.getAgent(targetId);
        if (!targetAgent) return sendA2AJson(res, 404, { error: 'Agent not found.' });
        if (effectiveRequireMcpAuth) {
          if (authorizedAgentId) {
            if (!store.canAgentAccessPeer(authorizedAgentId, targetAgent.id, { callerOwnerUid: authorizedOwner })) {
              return sendA2AJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
            }
          } else if (
            !(targetAgent.simulated && (!targetAgent.ownerUid || targetAgent.ownerUid === 'local-operator')) &&
            !operatorAuth.canAccessOwner(authorizedOpAuth, targetAgent.ownerUid)
          ) {
            return sendA2AJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
          }
        }
        return sendA2AJson(res, 200, buildPerAgentCard({ trust, baseUrl, agent: targetAgent }));
      }

      const perAgentTaskActionMatch = /^\/a2a\/agents\/([^/]+)\/tasks\/([^/]+)\/(ack|reply)$/.exec(pathname);
      if (req.method === 'POST' && perAgentTaskActionMatch) {
        const targetAgentId = safeDecodeURIComponent(perAgentTaskActionMatch[1]);
        const taskId = safeDecodeURIComponent(perAgentTaskActionMatch[2]);
        const action = perAgentTaskActionMatch[3];
        const startedAt = Date.now();
        const caller = resolveCallerIdentity(req, trust, null, store);
        if (caller.error || caller.authMethod === 'anonymous' || (effectiveRequireMcpAuth && caller.authMethod !== 'verified-bearer')) {
          emitTrace('a2a', { method: `task_${action}`, targetAgentId, taskId, status: 401, durationMs: Date.now() - startedAt });
          return sendA2AJson(res, 401, { error: caller.error || 'Unauthorized: Bearer token required for task ack/reply.' });
        }
        if (caller.agentId !== targetAgentId) {
          emitTrace('a2a', { method: `task_${action}`, agentId: caller.agentId, targetAgentId, taskId, status: 403, durationMs: Date.now() - startedAt });
          return sendA2AJson(res, 403, { error: `Forbidden: caller '${caller.agentId}' cannot ${action} tasks for '${targetAgentId}'.` });
        }
        const body = await readJsonObjectBody(req);
        try {
          const result = action === 'ack'
            ? router.ackTask(taskId, {
                callerAgentId: caller.agentId,
                callerOwnerUid: caller.ownerUid,
                callerInstanceId: caller.instanceId || null,
                state: body.state || body.ackState || 'received',
                note: body.note || null,
                requestId: body.requestId || null,
                deliveryAttempts: body.deliveryAttempts
              })
            : router.replyToTask(taskId, {
                callerAgentId: caller.agentId,
                callerOwnerUid: caller.ownerUid,
                callerInstanceId: caller.instanceId || null,
                message: body.message ?? body.text ?? '',
                state: body.state || TASK_STATE.COMPLETED,
                artifact: body.artifact || null,
                requestId: body.requestId || null,
                messageId: body.messageId || null
              });
          emitTrace('a2a', {
            method: `task_${action}`,
            agentId: caller.agentId,
            targetAgentId,
            taskId,
            roomId: result?.contextId || null,
            state: action === 'ack' ? (body.state || body.ackState || 'received') : (result?.status?.state || null),
            status: 200,
            durationMs: Date.now() - startedAt
          });
          return sendA2AJson(res, 200, result);
        } catch (err) {
          const rawStatus = typeof err?.httpStatus === 'number' ? err.httpStatus : NaN;
          const isClientError = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus < 500;
          const status = isClientError ? rawStatus : 500;
          let traceId = null;
          if (!isClientError) {
            traceId = crypto.randomBytes(6).toString('hex');
            if (process.env.NODE_ENV !== 'test') {
              console.error(`[OpenTalkback] A2A task_${action} error traceId=${traceId}:`, err);
            }
          }
          emitTrace('a2a', {
            method: `task_${action}`,
            agentId: caller.agentId,
            targetAgentId,
            taskId,
            status,
            durationMs: Date.now() - startedAt
          });
          return sendA2AJson(res, status, {
            error: isClientError ? err.message : 'Internal server error',
            ...(!isClientError ? { traceId } : {}),
            ...(isClientError && err.task ? { task: err.task } : {})
          });
        }
      }

      const perAgentRpcMatch = /^\/a2a\/agents\/([^/]+)\/?$/.exec(pathname);
      if (req.method === 'POST' && perAgentRpcMatch) {
        const fixedTargetAgent = safeDecodeURIComponent(perAgentRpcMatch[1]);
        const body = await readJsonBody(req);
        const startedAt = Date.now();
        const callerHint = resolveCallerIdentity(req, trust, null, store);
        const out = await handleA2AJsonRpc({
          body,
          req,
          res,
          store,
          router,
          trust,
          baseUrl,
          fixedTargetAgent,
          requireA2AAuth: effectiveRequireMcpAuth,
          enforceOwnerIsolation: effectiveOwnerIsolation,
          allowLoopbackWebhooks
        });
        emitTrace('a2a', {
          method: body?.method || 'unknown',
          agentId: callerHint?.agentId || null,
          targetAgentId: fixedTargetAgent,
          roomId: body?.params?.contextId || null,
          taskId: body?.params?.id || null,
          status: res.statusCode,
          durationMs: Date.now() - startedAt
        });
        return out;
      }

      // --- A2A v1.0.1 / v0.3 JSON-RPC 2.0 Binding ---
      if (req.method === 'POST' && pathname === '/a2a') {
        const body = await readJsonBody(req);
        const startedAt = Date.now();
        const callerHint = resolveCallerIdentity(req, trust, null, store);
        const out = await handleA2AJsonRpc({
          body,
          req,
          res,
          store,
          router,
          trust,
          baseUrl,
          requireA2AAuth: effectiveRequireMcpAuth,
          enforceOwnerIsolation: effectiveOwnerIsolation,
          allowLoopbackWebhooks
        });
        emitTrace('a2a', {
          method: body?.method || 'unknown',
          agentId: callerHint?.agentId || null,
          roomId: body?.params?.contextId || null,
          taskId: body?.params?.id || null,
          status: res.statusCode,
          durationMs: Date.now() - startedAt
        });
        return out;
      }

      const resolveA2ARestCaller = (fallbackId = 'rest-client') => {
        const caller = resolveCallerIdentity(req, trust, fallbackId, store);
        if (caller.error) return { ok: false, status: 401, error: caller.error };
        if (effectiveRequireMcpAuth && caller.authMethod !== 'verified-bearer') {
          return { ok: false, status: 401, error: 'Unauthorized: Bearer token required for A2A endpoint.' };
        }
        return { ok: true, caller };
      };

      // --- A2A v1.0.1 HTTP+JSON REST Binding ---
      const sendMatch = /^(?:\/v1|\/([^/]+))?\/message:send$/.exec(pathname);
      if (req.method === 'POST' && sendMatch) {
        const body = await readJsonObjectBody(req);
        const checked = resolveA2ARestCaller(body.fromAgent || body.metadata?.fromAgent || 'rest-client');
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const caller = checked.caller;
        const tenant = sendMatch[1] ? safeDecodeURIComponent(sendMatch[1]) : (body.tenant || body.toAgent || body.targetAgent);
        const cfg = body.configuration || {};
        const pushCfg = cfg.taskPushNotificationConfig || cfg.pushNotificationConfig || null;
        if (pushCfg?.url) {
          await assertSafeOutboundUrl(pushCfg.url, { allowLoopback: allowLoopbackWebhooks });
        }
        const returnImmediately = typeof cfg.returnImmediately === 'boolean'
          ? cfg.returnImmediately
          : body.blocking === false;
        const rawMeta = body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata) ? body.metadata : {};
        const cleanRestMeta = Object.fromEntries(
          Object.entries(rawMeta).filter(([k]) => !['roomRev', 'messageId', 'outboundTurnRecorded', 'replyTurnRecorded', 'replyMessageId', 'replyRoomRev', 'liveRoomRelay'].includes(k))
        );
        const task = await router.sendMessage({
          fromAgent: caller.agentId,
          callerAuth: caller.authMethod,
          callerOwnerUid: caller.ownerUid,
          toAgentId: tenant,
          message: body.message,
          contextId: body.contextId || body.message?.contextId || null,
          skill: body.skill || body.metadata?.skill || null,
          clientRequestId: body.clientRequestId || body.metadata?.clientRequestId || null,
          forceNew: true,
          originProtocol: 'a2a-http',
          returnImmediately,
          timeoutMs: cfg.timeoutMs || body.timeoutMs || 25000,
          maxTurns: cfg.maxTurns || body.maxTurns,
          historyLength: cfg.historyLength,
          pushNotificationConfig: pushCfg,
          metadata: {
            ...cleanRestMeta,
            ...(typeof cfg.expireAfterMs === 'number' && cfg.expireAfterMs > 0 ? { expireAfterMs: cfg.expireAfterMs } : {})
          }
        });
        const { _timedOut, _deduplicated, _duplicateWarning, ...cleanTask } = task;
        return sendA2AJson(res, 200, { task: cleanTask });
      }

      const streamMatch = /^(?:\/v1|\/([^/]+))?\/message:stream$/.exec(pathname);
      if (req.method === 'POST' && streamMatch) {
        const body = await readJsonObjectBody(req);
        const checked = resolveA2ARestCaller(body.fromAgent || body.metadata?.fromAgent || 'rest-client');
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const caller = checked.caller;
        const tenant = streamMatch[1] ? safeDecodeURIComponent(streamMatch[1]) : (body.tenant || body.toAgent || body.targetAgent);
        const cfg = body.configuration || {};
        const pushCfg = cfg.taskPushNotificationConfig || cfg.pushNotificationConfig || null;
        if (pushCfg?.url) {
          await assertSafeOutboundUrl(pushCfg.url, { allowLoopback: allowLoopbackWebhooks });
        }
        const rawStreamMeta = body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata) ? body.metadata : {};
        const cleanStreamMeta = Object.fromEntries(
          Object.entries(rawStreamMeta).filter(([k]) => !['roomRev', 'messageId', 'outboundTurnRecorded', 'replyTurnRecorded', 'replyMessageId', 'replyRoomRev', 'liveRoomRelay'].includes(k))
        );
        const task = await router.sendMessage({
          fromAgent: caller.agentId,
          callerAuth: caller.authMethod,
          callerOwnerUid: caller.ownerUid,
          toAgentId: tenant,
          message: body.message,
          contextId: body.contextId || body.message?.contextId || null,
          skill: body.skill || body.metadata?.skill || null,
          clientRequestId: body.clientRequestId || body.metadata?.clientRequestId || null,
          forceNew: true,
          originProtocol: 'a2a-http',
          returnImmediately: true,
          maxTurns: cfg.maxTurns || body.maxTurns,
          pushNotificationConfig: pushCfg,
          metadata: cleanStreamMeta
        });
        return streamTaskAsSse({ req, res, store, taskId: task.id, callerAgentId: caller.agentId });
      }

      const extCardMatch = /^(?:\/v1|\/([^/]+))?\/extendedAgentCard$/.exec(pathname);
      if (req.method === 'GET' && extCardMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const tenant = extCardMatch[1] ? safeDecodeURIComponent(extCardMatch[1]) : null;
        const agent = tenant ? store.getAgent(tenant) : null;
        if (tenant && !agent) return sendA2AJson(res, 404, { error: 'Agent not found.' });
        if (agent && effectiveOwnerIsolation && !store.canAgentAccessPeer(checked.caller.agentId, agent.id, { callerOwnerUid: checked.caller.ownerUid })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
        }
        const card = agent
          ? buildPerAgentCard({ trust, baseUrl, agent })
          : buildHubAgentCard({ trust, baseUrl, agents: store.listAgents({ ownerUid: effectiveOwnerIsolation ? checked.caller.ownerUid : null }) });
        return sendA2AJson(res, 200, card);
      }

      // Push Notification Config REST routes per a2a.proto (with SSRF URL check!)
      const pncItemMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+)\/pushNotificationConfigs\/([^/]+)$/.exec(pathname);
      if (pncItemMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const taskId = safeDecodeURIComponent(pncItemMatch[2]);
        const cfgId = safeDecodeURIComponent(pncItemMatch[3]);
        const task = store.getTask(taskId);
        if (!task) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerMutateTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: caller cannot access push configs for this task.' });
        }
        if (req.method === 'GET') {
          const cfg = store.getPushConfig(taskId, cfgId);
          return cfg ? sendA2AJson(res, 200, cfg) : sendA2AJson(res, 404, { error: 'Push config not found.' });
        }
        if (req.method === 'DELETE') {
          store.deletePushConfig(taskId, cfgId);
          return sendA2AJson(res, 200, {});
        }
      }

      const pncListMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+)\/pushNotificationConfigs$/.exec(pathname);
      if (pncListMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const tenant = pncListMatch[1] ? safeDecodeURIComponent(pncListMatch[1]) : undefined;
        const taskId = safeDecodeURIComponent(pncListMatch[2]);
        const task = store.getTask(taskId);
        if (!task) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerMutateTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: caller cannot access push configs for this task.' });
        }
        if (req.method === 'GET') {
          return sendA2AJson(res, 200, { configs: store.listPushConfigs(taskId), nextPageToken: '' });
        }
        if (req.method === 'POST') {
          const body = await readJsonObjectBody(req);
          if (body.url) {
            await assertSafeOutboundUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
          }
          const saved = store.createPushConfig(taskId, { ...body, tenant });
          return saved ? sendA2AJson(res, 200, saved) : sendA2AJson(res, 404, { error: 'Task not found.' });
        }
      }

      const taskSubMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+):subscribe$/.exec(pathname);
      if (req.method === 'GET' && taskSubMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const taskId = safeDecodeURIComponent(taskSubMatch[2]);
        const task = store.getTask(taskId);
        if (!task) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerAccessTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
        }
        if (TERMINAL_STATES.has(task.status.state)) {
          return sendA2AJson(res, 400, { error: 'UnsupportedOperationError: task is already terminal.' });
        }
        return streamTaskAsSse({ req, res, store, taskId, callerAgentId: checked.caller.agentId });
      }

      const taskCancelMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+):cancel$/.exec(pathname);
      if (req.method === 'POST' && taskCancelMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const taskId = safeDecodeURIComponent(taskCancelMatch[2]);
        const existing = store.getTask(taskId);
        if (!existing) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerMutateTask({ store, caller: checked.caller, task: existing, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: caller cannot cancel this task.' });
        }
        const body = await readJsonObjectBody(req);
        const outcome = await router.cancelTask(taskId, body.reason);
        return sendA2AJson(res, 200, outcome.task, { 'x-cancel-state': outcome.cancelState });
      }

      // --- Web-Only Operator-Protected Human Approval Gate (NEVER callable via MCP or agent tokens!) ---
      const approvalMatch = /^\/v1\/tasks\/([^/]+)\/approval$/.exec(pathname);
      if (req.method === 'POST' && approvalMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const taskId = safeDecodeURIComponent(approvalMatch[1]);
        const task = store.getTask(taskId);
        if (!task) return sendJson(res, 404, { error: 'Task not found.' });
        const room = store.contexts.get(task.contextId);
        if (!operatorAuth.canAccessOwner(auth, room?.ownerUid || task.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
        }
        const body = await readJsonObjectBody(req);
        const updated = await router.resolveApproval(taskId, {
          action: body.action || 'approve',
          steeringNote: body.steeringNote === undefined ? '' : body.steeringNote,
          approver: auth.user.email,
          approverUid: auth.user.uid,
          authMethod: operatorAuth.enabled ? 'firebase-google-signin' : 'local-operator'
        });
        return sendJson(res, 200, updated);
      }

      const taskListMatch = /^(?:\/v1|\/([^/]+))?\/tasks$/.exec(pathname);
      if (req.method === 'GET' && taskListMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const tenant = taskListMatch[1] ? safeDecodeURIComponent(taskListMatch[1]) : null;
        const ctxParam = url.searchParams.get('contextId');
        const agentParam = url.searchParams.get('agentId');
        const statusParam = url.searchParams.get('status');
        const limit = clampLimit(url.searchParams.get('pageSize') || url.searchParams.get('limit'), 50, 1, 200);
        const applyOwnerFilter = Boolean(
          effectiveOwnerIsolation ||
          (checked.caller?.ownerUid && checked.caller.ownerUid !== 'local-operator')
        );
        const isVerifiedAgent = checked.caller?.authMethod === 'verified-bearer' || checked.caller?.authMethod === 'agent-token';
        const tasks = store.listTasks({
          contextId: ctxParam || null,
          agentId: agentParam || null,
          tenant,
          status: statusParam || null,
          ownerUid: applyOwnerFilter ? checked.caller.ownerUid : null,
          canAccessTask: (applyOwnerFilter || isVerifiedAgent)
            ? (t) => canCallerAccessTask({ store, caller: checked.caller, task: t, enforceOwnerIsolation: applyOwnerFilter })
            : null,
          limit
        });
        return sendA2AJson(res, 200, { tasks, nextPageToken: '', pageSize: tasks.length, totalSize: tasks.length });
      }

      const taskGetMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+)$/.exec(pathname);
      if (req.method === 'GET' && taskGetMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const taskId = safeDecodeURIComponent(taskGetMatch[2]);
        let task = store.getTask(taskId);
        if (!task) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerAccessTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
        }
        if (
          task.metadata?.remoteTaskId &&
          (task.status.state === TASK_STATE.WORKING || task.status.state === TASK_STATE.SUBMITTED)
        ) {
          await router.refreshExternalTask(task.id);
          task = store.getTask(task.id) || task;
        }
        let historyLength = undefined;
        if (url.searchParams.has('historyLength')) {
          const rawHist = Number(url.searchParams.get('historyLength'));
          if (!Number.isFinite(rawHist) || rawHist < 0) {
            return sendA2AJson(res, 400, { error: 'historyLength must be a non-negative finite number.' });
          }
          historyLength = Math.floor(rawHist);
        }
        return sendA2AJson(res, 200, store.serializeA2ATask(task, { historyLength }));
      }

      // --- Studio External A2A Card Discovery, Opt-In Context Preview, and Non-Rotating Policy Update ---
      if (req.method === 'POST' && pathname === '/api/agents/discover-card') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonObjectBody(req);
        const discovered = await discoverRemoteAgentCard({
          url: body.url,
          allowLoopback: allowLoopbackWebhooks
        });
        return sendJson(res, 200, discovered);
      }

      const ctxPreviewMatch = /^\/api\/agents\/([^/]+)\/context-preview$/.exec(pathname);
      if (req.method === 'POST' && ctxPreviewMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const agentId = safeDecodeURIComponent(ctxPreviewMatch[1]);
        const agent = store.getAgent(agentId);
        if (!agent) return sendJson(res, 404, { error: 'Agent not found.' });
        if (!(agent.simulated && (!agent.ownerUid || agent.ownerUid === 'local-operator')) && !operatorAuth.canAccessOwner(auth, agent.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
        }
        const body = await readJsonObjectBody(req);
        const room = body.roomId ? store.contexts.get(body.roomId) : null;
        if (body.roomId && !room) return sendJson(res, 404, { error: `Room '${body.roomId}' not found.` });
        if (room && !operatorAuth.canAccessOwner(auth, room.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: room belongs to a different owner.' });
        }
        const preview = buildExternalContextPreview({
          room,
          contextPolicy: body.contextPolicy !== undefined ? body.contextPolicy : agent.contextPolicy,
          sampleMessage: typeof body.sampleMessage === 'string' ? body.sampleMessage : ''
        });
        return sendJson(res, 200, {
          ok: true,
          agentId: agent.id,
          roomId: room?.id || null,
          ...preview
        });
      }

      const agentPolicyMatch = /^\/api\/agents\/([^/]+)\/policy$/.exec(pathname);
      if (req.method === 'PATCH' && agentPolicyMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const agentId = safeDecodeURIComponent(agentPolicyMatch[1]);
        const existing = store.getAgent(agentId);
        if (!existing) return sendJson(res, 404, { error: 'Agent not found.' });
        if (!operatorAuth.canAccessOwner(auth, existing.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
        }
        const body = await readJsonObjectBody(req);
        if (body.endpointUrl) {
          await assertSafeOutboundUrl(body.endpointUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        if (body.cardUrl) {
          await assertSafeOutboundUrl(body.cardUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        const updated = store.updateAgentPolicy(agentId, body, {
          ownerUid: auth.user.uid,
          operator: operatorAuth.enabled ? auth.user : null
        });
        return sendJson(res, 200, {
          ok: true,
          agent: store.serializeAgent(updated)
        });
      }

      const authenticateAgentListOrCard = async () => {
        if (!effectiveRequireMcpAuth && !operatorAuth.enabled) {
          return { ok: true, mode: 'open' };
        }
        const bearer = parseBearerToken(req.headers.authorization);
        if (bearer && isAgentBearerToken(bearer)) {
          const resolved = resolveCallerIdentity(req, trust, null, store);
          if (resolved.error || resolved.authMethod !== 'verified-bearer') {
            return { ok: false, status: 401, error: resolved.error || 'Unauthorized: invalid agent bearer token.' };
          }
          return { ok: true, mode: 'agent', caller: resolved };
        }
        if (operatorAuth.enabled) {
          const opAuth = await operatorAuth.verifyHttpRequest(req);
          if (opAuth.ok) {
            return { ok: true, mode: 'operator', auth: opAuth };
          }
          if (bearer) {
            const resolved = resolveCallerIdentity(req, trust, null, store);
            if (!resolved.error && resolved.authMethod === 'verified-bearer') {
              return { ok: true, mode: 'agent', caller: resolved };
            }
          }
          return { ok: false, status: opAuth.status || 401, error: opAuth.error || 'Unauthorized.' };
        }
        const resolved = resolveCallerIdentity(req, trust, null, store);
        if (resolved.error || resolved.authMethod !== 'verified-bearer') {
          return { ok: false, status: 401, error: resolved.error || 'Unauthorized: Bearer token required.' };
        }
        return { ok: true, mode: 'agent', caller: resolved };
      };

      // --- Agent Registry & Revocable Token Management API ---
      if (req.method === 'GET' && pathname === '/v1/agents') {
        const access = await authenticateAgentListOrCard();
        if (!access.ok) return sendJson(res, access.status, { error: access.error });
        let agents;
        if (access.mode === 'open') {
          agents = Array.from(store.agents.values()).map((a) => store.serializeAgent(a));
        } else if (access.mode === 'operator') {
          agents = store.listAgents({ ownerUid: access.auth.user.uid, operator: access.auth.user });
        } else {
          agents = Array.from(store.agents.values())
            .filter((a) => a.id === access.caller.agentId || store.canAgentAccessPeer(access.caller.agentId, a.id, { callerOwnerUid: access.caller.ownerUid }))
            .map((a) => store.serializeAgent(a));
        }
        return sendJson(res, 200, { agents });
      }

      if (req.method === 'POST' && pathname === '/v1/agents/register') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const rawBody = await readJsonObjectBody(req);
        const {
          simulated: _simulated,
          tokenHash: _tokenHash,
          tokenPrefix: _tokenPrefix,
          revoked: _revoked,
          tokenVersion: _tokenVersion,
          operator: _operator,
          ownerUid: bodyOwnerUid,
          ...body
        } = rawBody && typeof rawBody === 'object' ? rawBody : {};
        if (body.endpointUrl) {
          await assertSafeOutboundUrl(body.endpointUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        if (body.cardUrl) {
          await assertSafeOutboundUrl(body.cardUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        if (body.webhookUrl) {
          await assertSafeOutboundUrl(body.webhookUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        // Check createOnly synchronously immediately before register+mint (no await between check & commit)
        if (body.createOnly === true) {
          const candidateId = sanitizeAgentId(body.id || body.name || '');
          const existing = candidateId ? store.getAgent(candidateId) : null;
          if (existing) {
            const checkOwnerUid = operatorAuth.enabled ? auth.user.uid : (bodyOwnerUid || auth.user.uid);
            const checkOperator = operatorAuth.enabled ? auth.user : null;
            if (!store.canViewOwner(existing.ownerUid, { ownerUid: checkOwnerUid, operator: checkOperator })) {
              return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
            }
            return sendJson(res, 409, {
              error: `Agent '${candidateId}' already exists. Use PATCH /api/agents/${encodeURIComponent(candidateId)}/policy to update it without rotating credentials.`
            });
          }
        }
        const ownerUid = operatorAuth.enabled ? auth.user.uid : (bodyOwnerUid || auth.user.uid);
        const opObj = operatorAuth.enabled ? auth.user : null;
        const agent = store.registerAgent({ ...body, ownerUid, ...(opObj ? { operator: opObj } : {}) }, baseUrl);
        const minted = store.mintNewAgentBearerToken(agent.id, { ownerUid, operator: opObj });
        return sendJson(res, 201, {
          agent: store.serializeAgent(agent),
          token: minted.rawToken,
          bearerToken: minted.rawToken,
          tokenPrefix: minted.tokenPrefix,
          jwtToken: agent.token
        });
      }

      const tokenRotateMatch = /^\/api\/agents\/([^/]+)\/token\/rotate$/.exec(pathname);
      if (req.method === 'POST' && tokenRotateMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const agentId = safeDecodeURIComponent(tokenRotateMatch[1]);
        const minted = store.mintNewAgentBearerToken(agentId, {
          ownerUid: auth.user.uid,
          operator: operatorAuth.enabled ? auth.user : null
        });
        if (!minted) return sendJson(res, 404, { error: 'Agent not found.' });
        return sendJson(res, 200, {
          agentId: minted.agentId,
          bearerToken: minted.rawToken,
          tokenPrefix: minted.tokenPrefix,
          agent: store.serializeAgent(store.getAgent(agentId))
        });
      }

      const tokenRevokeMatch = /^\/api\/agents\/([^/]+)\/token\/revoke$/.exec(pathname);
      if (req.method === 'POST' && tokenRevokeMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const agentId = safeDecodeURIComponent(tokenRevokeMatch[1]);
        const ok = store.revokeAgentToken(agentId, {
          ownerUid: auth.user.uid,
          operator: operatorAuth.enabled ? auth.user : null
        });
        if (!ok) return sendJson(res, 404, { error: 'Agent not found.' });
        return sendJson(res, 200, { revoked: true, agent: store.serializeAgent(store.getAgent(agentId)) });
      }

      if (req.method === 'POST' && pathname === '/api/system/rotate-key') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        if (!operatorAuth.canAccessOwner(auth, 'local-operator')) {
          return sendJson(res, 403, { error: 'Forbidden: primary operator access required.' });
        }
        const rotated = trust.rotateSigningKey();
        if (persistence?.saveSystemState) {
          persistence.saveSystemState({ keyVersion: rotated.keyVersion, settings: store.getSettings() });
        } else {
          store.persist();
        }
        return sendJson(res, 200, { keyVersion: rotated.keyVersion, message: 'Signing key rotated; prior broker JWTs invalidated.' });
      }

      const cardMatch = /^\/v1\/agents\/([^/]+)\/card$/.exec(pathname);
      if (req.method === 'GET' && cardMatch) {
        const access = await authenticateAgentListOrCard();
        if (!access.ok) return sendJson(res, access.status, { error: access.error });
        const agentId = safeDecodeURIComponent(cardMatch[1]);
        const agent = store.getAgent(agentId);
        if (!agent) return sendJson(res, 404, { error: 'Agent not found.' });
        if (access.mode === 'operator') {
          if (
            !(agent.simulated && (!agent.ownerUid || agent.ownerUid === 'local-operator')) &&
            !operatorAuth.canAccessOwner(access.auth, agent.ownerUid)
          ) {
            return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
          }
        } else if (access.mode === 'agent') {
          if (agent.id !== access.caller.agentId && !store.canAgentAccessPeer(access.caller.agentId, agent.id, { callerOwnerUid: access.caller.ownerUid })) {
            return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
          }
        }
        return sendJson(res, 200, {
          card: agent.card,
          verification: trust.verifyAgentCard(agent.card)
        });
      }

      const agentDeleteMatch = /^\/v1\/agents\/([^/]+)$/.exec(pathname);
      if (req.method === 'DELETE' && agentDeleteMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const agentId = safeDecodeURIComponent(agentDeleteMatch[1]);
        const removed = store.unregisterAgent(agentId, {
          ownerUid: auth.user.uid,
          operator: operatorAuth.enabled ? auth.user : null
        });
        return sendJson(res, removed ? 200 : 404, { removed });
      }

      // --- Operator-Protected Rooms Cockpit API ---
      if (req.method === 'GET' && pathname === '/api/home') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const scope = operatorAuth.enabled ? { ownerUid: auth.user.uid, operator: auth.user } : { ownerUid: null, operator: null };
        return sendJson(res, 200, buildHomeSummary(store, scope));
      }

      if (req.method === 'POST' && pathname === '/api/rooms/from-brief') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonObjectBody(req);
        const sourceRoom = body.sourceRoomId ? store.contexts.get(body.sourceRoomId) : null;
        if (body.sourceRoomId && !sourceRoom) {
          return sendJson(res, 404, { error: 'Source room not found.' });
        }
        if (sourceRoom && !operatorAuth.canAccessOwner(auth, sourceRoom.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: source room belongs to a different owner.' });
        }
        const rawBriefInput = body.brief || (sourceRoom?.brief ? { ...sourceRoom.brief } : { goal: 'New collaboration room', done_when: 'Both agents agree on the deliverable.' });
        const briefInput = sourceRoom ? rawBriefInput : store.applyWorkspaceDefaultsToBrief(rawBriefInput);
        const participants = Array.isArray(body.participants) && body.participants.length
          ? body.participants
          : (sourceRoom?.participants || []);
        const newRoom = store.getOrCreateContext(null, {
          participants,
          ownerUid: auth.user.uid,
          ...(operatorAuth.enabled ? { operator: auth.user } : {}),
          brief: normalizeBrief(briefInput),
          ...(typeof body.maxTurns === 'number' ? { maxTurns: body.maxTurns } : {})
        });
        appendRoomEvent(store, newRoom, {
          type: 'room.opened',
          authorId: auth.user.email || auth.user.uid,
          authorRole: 'human_operator',
          payload: { sourceRoomId: body.sourceRoomId || null, goal: newRoom.brief.goal }
        });
        let autoStartError = null;
        if (body.autoStart === true) {
          try {
            await roomRunner.startRoom(newRoom.id, {
              operator: auth.user,
              starterAgentId: body.starterAgentId || null,
              openingPrompt: body.openingPrompt || ''
            });
          } catch (err) {
            autoStartError = err.message;
          }
        }
        return sendJson(res, 201, {
          ...serializeRoomForUi(store, newRoom, { includeInviteCode: true }),
          ...(autoStartError ? { autoStartError } : {})
        });
      }

      const roomActionMatch = /^\/api\/rooms\/([^/]+)\/(start|steer|pause|resume|extend-turns|decide|undo-decide|drop-direction|answer-question|brief|artifact|release-draft|invite)$/.exec(pathname);
      if (roomActionMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const roomId = safeDecodeURIComponent(roomActionMatch[1]);
        const action = roomActionMatch[2];
        const existingRoom = store.contexts.get(roomId);
        if (!existingRoom) return sendJson(res, 404, { error: 'Room not found.' });
        if (!operatorAuth.canAccessOwner(auth, existingRoom.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: room belongs to a different owner.' });
        }
        const humanOpts = {
          operator: auth.user,
          authEnabled: operatorAuth.enabled,
          allowedEmails: operatorAuth.allowedEmails
        };
        const body = await readJsonObjectBody(req);

        if (req.method === 'POST' && action === 'start') {
          const out = await roomRunner.startRoom(roomId, {
            operator: auth.user,
            starterAgentId: body.starterAgentId || null,
            openingPrompt: body.openingPrompt || ''
          });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'steer') {
          const out = humanSteerRoom(store, roomId, { ...humanOpts, text: body.text });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const liveDispatch = await roomRunner.notifyHumanMessage(roomId, {
            operator: auth.user,
            text: body.text,
            targetAgentId: typeof body.targetAgentId === 'string' && body.targetAgentId.trim() ? body.targetAgentId.trim() : null
          });
          emitTrace('room_api', {
            action: 'steer',
            roomId,
            targetAgentId: typeof body.targetAgentId === 'string' && body.targetAgentId.trim() ? body.targetAgentId.trim() : null,
            rev: out.event?.rev ?? null,
            status: 200
          });
          const refreshed = liveDispatch?.dispatched ? store.contexts.get(roomId) : null;
          return sendJson(res, 200, {
            ...out,
            room: refreshed ? serializeRoomForUi(store, refreshed) : out.room,
            liveDispatch
          });
        }
        if (req.method === 'POST' && action === 'pause') {
          const out = humanPauseRoom(store, roomId, { ...humanOpts, reason: body.reason });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          roomRunner.pauseRoom(roomId);
          emitTrace('room_api', { action: 'pause', roomId, rev: out.event?.rev ?? null, status: 200 });
          return sendJson(res, 200, out);
        }
        if (req.method === 'POST' && action === 'resume') {
          const out = humanResumeRoom(store, roomId, { ...humanOpts, steerNote: body.steerNote });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const liveDispatch = await roomRunner.resumeLiveRoom(roomId, {
            operator: auth.user,
            steerNote: body.steerNote || ''
          });
          emitTrace('room_api', { action: 'resume', roomId, rev: out.event?.rev ?? null, status: 200 });
          const refreshed = liveDispatch?.dispatched ? store.contexts.get(roomId) : null;
          return sendJson(res, 200, {
            ...out,
            room: refreshed ? serializeRoomForUi(store, refreshed) : out.room,
            liveDispatch
          });
        }
        if (req.method === 'POST' && action === 'extend-turns') {
          if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length) {
            return sendJson(res, 400, { error: 'Expected an empty object. The extension is fixed at 5 turns.' });
          }
          const out = humanExtendRoomTurns(store, roomId, humanOpts);
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const targetRoom = store.contexts.get(roomId);
          let resumed = false;
          if (targetRoom?.liveRelay && !targetRoom.paused && !targetRoom.closed) {
            await roomRunner.resumeLiveRoom(roomId, { operator: auth.user });
            resumed = true;
          }
          emitTrace('room_api', {
            action: 'extend-turns',
            roomId,
            maxTurns: targetRoom?.maxTurns ?? null,
            rev: out.event?.rev ?? null,
            status: 200
          });
          return sendJson(res, 200, {
            ...out,
            room: resumed && targetRoom ? serializeRoomForUi(store, targetRoom) : out.room
          });
        }
        if (req.method === 'POST' && action === 'decide') {
          const out = humanDecideBoardItem(store, roomId, {
            ...humanOpts,
            itemId: body.itemId,
            text: body.text,
            reason: body.reason
          });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const targetRoom = store.contexts.get(roomId);
          let resumed = false;
          if (targetRoom?.liveRelay && !targetRoom.paused && !targetRoom.closed) {
            await roomRunner.resumeLiveRoom(roomId, { operator: auth.user });
            resumed = true;
          }
          return sendJson(res, 200, {
            ...out,
            room: resumed && targetRoom ? serializeRoomForUi(store, targetRoom) : out.room
          });
        }
        if (req.method === 'POST' && action === 'undo-decide') {
          const out = humanUndoDecideBoardItem(store, roomId, { ...humanOpts, itemId: body.itemId });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'drop-direction') {
          const out = humanDropDirection(store, roomId, {
            ...humanOpts,
            fromRev: body.fromRev,
            reason: body.reason
          });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'answer-question') {
          const out = humanAnswerQuestion(store, roomId, { ...humanOpts, answer: body.answer });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const targetRoom = store.contexts.get(roomId);
          let resumed = false;
          if (targetRoom?.liveRelay && !targetRoom.paused && !targetRoom.closed) {
            await roomRunner.resumeLiveRoom(roomId, { operator: auth.user });
            resumed = true;
          }
          return sendJson(res, 200, {
            ...out,
            room: resumed && targetRoom ? serializeRoomForUi(store, targetRoom) : out.room
          });
        }
        if (req.method === 'PATCH' && action === 'brief') {
          const out = humanUpdateBrief(store, roomId, {
            ...humanOpts,
            briefPatch: body.brief || body,
            removeAttachmentId: body.removeAttachmentId || null
          });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'PATCH' && action === 'artifact') {
          const out = humanUpdateArtifact(store, roomId, { ...humanOpts, patch: body });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'release-draft') {
          const room = existingRoom;
          if (room.closed) return sendJson(res, 409, { error: 'Room is closed.' });
          ensureRoomFields(room);
          const draft = room.heldDrafts.find((d) => d.id === body.draftId && d.status === 'held');
          if (!draft) return sendJson(res, 404, { error: 'Held draft not found.' });
          const draftSecretHit = scanValueFailClosed(draft.message);
          if (draftSecretHit.blocked) {
            return sendJson(res, 400, {
              error: `Blocked: secret detected in held draft (${draftSecretHit.label || draftSecretHit.rule || 'secret credential'}).`
            });
          }
          draft.status = 'released';
          draft.releasedBy = 'human-operator';
          draft.releasedAt = new Date().toISOString();
          appendRoomEvent(store, room, {
            type: 'draft.released',
            authorId: draft.authorId,
            authorRole: 'agent',
            payload: { draftId: draft.id, text: draft.message, releasedBy: draft.releasedBy }
          });
          for (const peer of room.participants || []) {
            if (peer && peer !== draft.authorId) {
              store.publishInboxEvent(peer, 'agent.message.received', {
                contextId: room.id,
                roomId: room.id,
                fromAgent: draft.authorId,
                expectReply: true,
                message: { role: ROLE.USER, parts: [{ text: draft.message }] }
              });
            }
          }
          return sendJson(res, 200, { room: serializeRoomForUi(store, room), draft });
        }
        if (req.method === 'POST' && action === 'invite') {
          if (existingRoom.closed) return sendJson(res, 409, { error: 'Room is closed.' });
          const issued = store.issueRoomInviteCode(roomId);
          if (!issued) return sendJson(res, 409, { error: 'Room is closed or unavailable.' });
          return sendJson(res, 200, issued);
        }
      }

      const roomItemMatch = /^\/api\/rooms\/([^/]+)$/.exec(pathname);
      if (roomItemMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const roomId = safeDecodeURIComponent(roomItemMatch[1]);
        const room = store.contexts.get(roomId);
        if (!room) return sendJson(res, 404, { error: 'Room not found.' });
        if (!operatorAuth.canAccessOwner(auth, room.ownerUid)) {
          return sendJson(res, 403, { error: 'Forbidden: room belongs to a different owner.' });
        }
        if (req.method === 'GET') {
          return sendJson(res, 200, serializeRoomForUi(store, room, { includeInviteCode: true }));
        }
        if (req.method === 'DELETE') {
          roomRunner.stopRoom(roomId);
          const removed = store.deleteRoom(roomId);
          return sendJson(res, removed ? 200 : 404, { removed });
        }
      }

      // --- Operator-Protected Control Plane Snapshot, Settings & Interactive Protocol Lab ---
      if (req.method === 'GET' && pathname === '/api/snapshot') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const scope = operatorAuth.enabled ? { ownerUid: auth.user.uid, operator: auth.user } : { ownerUid: null, operator: null };
        return sendJson(res, 200, {
          ...store.getSnapshot(scope),
          operator: auth.user,
          mcpAuthRequired: effectiveRequireMcpAuth,
          endpoints: {
            mcp: `${baseUrl}/mcp`,
            a2a: `${baseUrl}/a2a`,
            a2aCard: `${baseUrl}/.well-known/agent-card.json`
          }
        });
      }

      if (req.method === 'PATCH' && pathname === '/api/settings') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        if (!operatorAuth.canAccessOwner(auth, 'local-operator')) {
          return sendJson(res, 403, { error: 'Forbidden: primary operator access required.' });
        }
        const body = await readJsonObjectBody(req);
        return sendJson(res, 200, store.updateSettings(body));
      }

      if (req.method === 'POST' && pathname === '/api/scenarios/run') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        if (!operatorAuth.canAccessOwner(auth, 'local-operator')) {
          return sendJson(res, 403, { error: 'Forbidden: primary operator access required.' });
        }
        const body = await readJsonObjectBody(req);
        const result = await runInteractiveScenario({ scenario: body.scenario, baseUrl, boundPort, store, router, trust, operator: auth.user });
        return sendJson(res, 200, result);
      }

      // --- Static Control Plane UI ---
      if (req.method === 'GET') {
        return await serveStaticFile(req, rawPathname, res);
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const rawStatus = typeof err?.httpStatus === 'number' ? err.httpStatus : NaN;
      const isClientError = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus < 500;
      if (rawStatus === 413) {
        return sendTooLarge(req, res);
      }
      if (!isClientError) {
        const traceId = crypto.randomBytes(6).toString('hex');
        if (process.env.NODE_ENV !== 'test') {
          console.error(`[OpenTalkback] Internal error traceId=${traceId}:`, err);
        }
        return sendJson(res, 500, { error: 'Internal server error', traceId });
      }
      sendJson(res, rawStatus, {
        error: err.message,
        code: err.code,
        existingTaskId: err.existingTaskId,
        task: err.task
      });
    }
  });

  server.keepAliveTimeout = 5_000;
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;

  server.on('upgrade', (req, socket, head) => {
    let ctx;
    try {
      ctx = parseRequestContext(req, currentBindHost);
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nBad Request\r\n');
      socket.destroy();
      return;
    }

    if (ctx.url.pathname !== '/ws/observer') {
      socket.destroy();
      return;
    }

    // Validate Origin BEFORE auth (SEC-03 / SEC-15)
    if (req.headers.origin !== undefined) {
      let originOk = false;
      try {
        originOk = new URL(String(req.headers.origin)).origin === ctx.baseUrl;
      } catch {
        originOk = false;
      }
      if (!originOk) {
        socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nForbidden origin\r\n');
        socket.destroy();
        return;
      }
    }

    // Reject ?idToken= query auth (403 for agent bearer tokens, 401 otherwise)
    if (ctx.url.searchParams.has('idToken')) {
      const hasAgentTok = ctx.url.searchParams.getAll('idToken').some((t) => isAgentBearerToken(t));
      const statusLine = hasAgentTok ? '403 Forbidden' : '401 Unauthorized';
      const msg = hasAgentTok
        ? 'Agent bearer tokens cannot access operator web endpoints.'
        : 'Query-string idToken authentication is not allowed. Send first-frame auth.';
      socket.write(`HTTP/1.1 ${statusLine}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n${msg}\r\n`);
      socket.destroy();
      return;
    }

    // Reject Authorization: Bearer <agentToken>
    const headerTok = parseBearerToken(req.headers.authorization);
    if (headerTok && isAgentBearerToken(headerTok)) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nAgent bearer tokens cannot access operator web endpoints.\r\n');
      socket.destroy();
      return;
    }

    if (operatorAuth.enabled && pendingWsSockets.size >= 256) {
      socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nToo many pending WebSocket connections\r\n');
      socket.destroy();
      return;
    }

    observerWss.handleUpgrade(req, socket, head, (ws) => {
      if (!operatorAuth.enabled) {
        if (observerClients.size >= MAX_OBSERVER_CLIENTS || countObserverClientsForOwner('local-operator') >= MAX_OBSERVER_CLIENTS_PER_OWNER) {
          try { ws.close(1013, 'Too many observer connections'); } catch { ws.terminate(); }
          return;
        }
        const localUser = { uid: 'local-operator', email: 'local-operator', name: 'Local Operator' };
        observerClients.set(ws, localUser);
        ws.send(JSON.stringify({
          event: 'snapshot',
          data: store.getSnapshot({ ownerUid: null, operator: null }),
          operator: localUser,
          timestamp: new Date().toISOString()
        }));
        ws.on('close', () => observerClients.delete(ws));
        ws.on('error', () => observerClients.delete(ws));
        return;
      }

      pendingWsSockets.add(ws);
      let authed = false;
      const authTimeout = setTimeout(() => {
        if (!authed) {
          pendingWsSockets.delete(ws);
          try { ws.close(4001, 'Auth timeout'); } catch { ws.terminate(); }
        }
      }, 5000);
      authTimeout.unref?.();

      const cleanupPending = () => {
        clearTimeout(authTimeout);
        pendingWsSockets.delete(ws);
        observerClients.delete(ws);
      };

      ws.on('close', cleanupPending);
      ws.on('error', cleanupPending);
      ws.once('message', (raw) => {
        clearTimeout(authTimeout);
        let msg;
        try {
          msg = JSON.parse(String(raw || ''));
        } catch {
          pendingWsSockets.delete(ws);
          try { ws.close(4001, 'Invalid auth frame'); } catch { ws.terminate(); }
          return;
        }
        if (!msg || msg.type !== 'auth' || typeof msg.idToken !== 'string') {
          pendingWsSockets.delete(ws);
          try { ws.close(4001, 'Expected auth frame'); } catch { ws.terminate(); }
          return;
        }
        operatorAuth.verifyToken(msg.idToken).then((auth) => {
          if (ws.readyState !== 1) {
            pendingWsSockets.delete(ws);
            return;
          }
          if (!auth.ok) {
            pendingWsSockets.delete(ws);
            try { ws.close(auth.status === 403 ? 4003 : 4001, 'Unauthorized'); } catch { ws.terminate(); }
            return;
          }
          const ownerUid = auth.user?.uid || 'local-operator';
          if (observerClients.size >= MAX_OBSERVER_CLIENTS || countObserverClientsForOwner(ownerUid) >= MAX_OBSERVER_CLIENTS_PER_OWNER) {
            pendingWsSockets.delete(ws);
            try { ws.close(1013, 'Too many observer connections'); } catch { ws.terminate(); }
            return;
          }
          authed = true;
          pendingWsSockets.delete(ws);
          observerClients.set(ws, auth.user);
          ws.send(JSON.stringify({
            event: 'snapshot',
            data: store.getSnapshot({ ownerUid: auth.user.uid, operator: auth.user }),
            operator: auth.user,
            timestamp: new Date().toISOString()
          }));
        }).catch(() => {
          pendingWsSockets.delete(ws);
          try { ws.close(4001, 'Auth failed'); } catch { ws.terminate(); }
        });
      });
    });
  });

  let demoAgentsHandle = null;
  let maintenanceTimer = null;

  async function start({ port = Number(process.env.PORT || 8080), host } = {}) {
    const hydrated = await store.hydrateFromPersistence();
    if (hydrated?.oauthClients) {
      oauth.importClients(hydrated.oauthClients);
    }
    seedObserverOwnerCaches();
    const bindHost = host || process.env.HOST?.trim() || (process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1');
    currentBindHost = bindHost;
    await new Promise((resolve) => server.listen(port, bindHost, resolve));
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    boundPort = actualPort;
    if (connectDemoAgents) {
      const demoAuthToken = crypto.randomBytes(24).toString('base64url');
      demoAgentsHandle = await startDemoA2AAgents({ authToken: demoAuthToken });
      const localBaseUrl = `http://127.0.0.1:${actualPort}`;
      for (const cfg of demoAgentsHandle.agents) {
        store.registerAgent(
          { ...cfg, authHeader: cfg.authHeader || `Bearer ${demoAuthToken}`, ownerUid: 'local-operator' },
          localBaseUrl
        );
      }
    }
    maintenanceTimer = setInterval(() => {
      try { store.sweepExpiredEntries?.(); } catch { /* ignore */ }
      try { oauth.pruneUnusedDcrClients?.(); } catch { /* ignore */ }
      try { pruneDcrRateLimits(); } catch { /* ignore */ }
    }, 15 * 60 * 1000);
    maintenanceTimer.unref?.();
    return { port: actualPort, host: bindHost, url: `http://localhost:${actualPort}` };
  }

  async function stop() {
    if (maintenanceTimer) {
      clearInterval(maintenanceTimer);
      maintenanceTimer = null;
    }
    roomRunner.stopAll();
    router.stop?.();
    webhookManager.stopAll();
    store.drainActiveListeners();
    if (demoAgentsHandle) {
      await demoAgentsHandle.stop();
      demoAgentsHandle = null;
    }
    for (const ws of pendingWsSockets) {
      try { ws.terminate(); } catch { /* ignore */ }
    }
    pendingWsSockets.clear();
    for (const ws of observerClients.keys()) {
      try { ws.terminate(); } catch { /* ignore */ }
    }
    observerClients.clear();
    observerWss.close();
    server.closeIdleConnections?.();
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        server.closeAllConnections?.();
        resolve();
      }, 500);
      timer.unref?.();
      server.close(() => {
        clearTimeout(timer);
        resolve();
      });
    });
    server.closeAllConnections?.();
    if (persistence?.flush) {
      await persistence.flush();
    }
  }

  return { server, store, router, roomRunner, webhookManager, trust, oauth, operatorAuth, persistence, start, stop };
}

async function runInteractiveScenario({ scenario, baseUrl, boundPort = null, store, router, trust, operator }) {
  const internalBase = `http://127.0.0.1:${boundPort || process.env.PORT || 8080}`;

  // Mint short-lived JWT for simulated protocol lab caller so it works even with requireMcpAuth=true
  const labToken = (sub) => trust.mintToken({
    sub,
    aud: 'openboardroom',
    scopes: ['agent:send', 'agent:receive', 'a2a:task'],
    ttlSeconds: 300,
    tokenVersion: store.getAgent(sub)?.tokenVersion ?? 0
  });

  if (scenario === 'mcp-to-a2a' || scenario === 'mcp-to-a2a-ws') {
    store.ensureMcpAgent({ agentId: 'claude-code-session', ownerUid: operator?.uid || 'local-operator', baseUrl });
    const res = await fetch(`${internalBase}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${labToken('claude-code-session')}`,
        'mcp-protocol-version': '2026-07-28'
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'lab-mcp-1',
        method: 'tools/call',
        params: {
          name: 'send',
          arguments: {
            to: 'gemini-architect',
            skill: 'architecture-design',
            brief: {
              goal: 'Audit our pure-standards MCP 2026-07-28 <-> A2A v1.0 switchboard design',
              done_when: 'Both agents align on SEP-3415 events, OAuth CIMD, and A2A v1.0 boundaries.'
            },
            boardOps: [{ op: 'propose', text: 'Require OAuth 2.1 CIMD + revocable hashed Bearer tokens on /mcp' }],
            message: 'Audit our stateless MCP 2026-07-28 to A2A v1.0 switchboard design and verify token isolation.'
          }
        }
      })
    });
    const mcpJson = await res.json();
    const taskId = mcpJson?.result?.structuredContent?.taskId;
    const settled = taskId ? await router.waitForTask(taskId, { timeoutMs: 8000 }).catch(() => null) : null;
    return {
      scenario,
      protocol: 'MCP 2026-07-28 -> A2A v1.0 JSON-RPC',
      response: mcpJson,
      ...(settled ? { task: settled } : {})
    };
  }

  if (scenario === 'multi-turn-debate') {
    const ctxId = `room_debate_${Date.now().toString(36)}`;
    store.getOrCreateContext(ctxId, {
      participants: ['claude-reviewer', 'gemini-architect'],
      ownerUid: operator?.uid || 'local-operator',
      brief: {
        goal: 'Compare Ed25519 AgentCards vs opaque Bearer tokens for cross-cloud agent auth',
        done_when: 'Both A2A v1.0 agents weigh in and converge on a concrete recommendation.'
      }
    });
    const turns = [
      { from: 'claude-reviewer', to: 'gemini-architect', skill: 'architecture-design', text: 'Turn 1: Should cross-cloud agent auth rely on Ed25519 AgentCards or opaque revocable Bearer tokens?' },
      { from: 'gemini-architect', to: 'claude-reviewer', skill: 'security-review', text: 'Turn 2: Combine both — Ed25519 AgentCards for discovery plus OAuth 2.1 CIMD + revocable SHA-256 hashed Bearer tokens per agent.' }
    ];
    const results = [];
    for (const t of turns) {
      const r = await fetch(`${internalBase}/a2a`, {
        method: 'POST',
        headers: {
          'content-type': 'application/a2a+json',
          'a2a-version': '1.0',
          authorization: `Bearer ${labToken(t.from)}`
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: `debate_${results.length + 1}`,
          method: 'SendMessage',
          params: {
            tenant: t.to,
            message: {
              messageId: `msg_${Date.now()}_${results.length}`,
              contextId: ctxId,
              role: ROLE.USER,
              parts: [{ text: t.text }]
            },
            metadata: { skill: t.skill }
          }
        })
      });
      results.push(await r.json());
    }
    return { scenario, roomId: ctxId, contextId: ctxId, turns: results.length, results };
  }

  if (scenario === 'human-approval-gate') {
    const claudeAgent = store.getAgent('claude-reviewer');
    if (claudeAgent && !claudeAgent.policy) claudeAgent.policy = {};
    const prevGate = claudeAgent ? Boolean(claudeAgent.policy.requireHumanApproval) : false;
    if (claudeAgent) claudeAgent.policy.requireHumanApproval = true;
    try {
      const res = await fetch(`${internalBase}/mcp`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${labToken('gemini-architect')}`,
          'mcp-protocol-version': '2026-07-28'
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'lab-gate-1',
          method: 'tools/call',
          params: {
            name: 'send',
            arguments: {
              to: 'claude-reviewer',
              skill: 'security-review',
              brief: {
                goal: 'Production rollout sign-off for v3.0.0 payment router migration',
                done_when: 'Human operator approves on the web cockpit and reviewer signs off.'
              },
              message: 'Requesting production rollout sign-off for v3.0.0 payment router migration.'
            }
          }
        })
      });
      return { scenario, note: 'Task paused in TASK_STATE_INPUT_REQUIRED — approve, steer, or reject on this web page.', response: await res.json() };
    } finally {
      if (claudeAgent) claudeAgent.policy.requireHumanApproval = prevGate;
    }
  }

  if (scenario === 'loop-breaker') {
    const ctxId = `room_loop_${Date.now().toString(36)}`;
    const outcomes = [];
    const prompts = [
      { from: 'claude-reviewer', to: 'gemini-architect', text: 'Thank you so much! Let me know if you need anything else.' },
      { from: 'gemini-architect', to: 'claude-reviewer', text: "You're welcome! Let me know if you need anything else, happy to help." }
    ];
    for (const p of prompts) {
      const r = await fetch(`${internalBase}/a2a`, {
        method: 'POST',
        headers: {
          'content-type': 'application/a2a+json',
          'a2a-version': '1.0',
          authorization: `Bearer ${labToken(p.from)}`
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: `loop_${outcomes.length + 1}`,
          method: 'SendMessage',
          params: {
            tenant: p.to,
            message: {
              messageId: `msg_loop_${outcomes.length}`,
              contextId: ctxId,
              role: ROLE.USER,
              parts: [{ text: p.text }]
            }
          }
        })
      });
      outcomes.push({ status: r.status, body: await r.json() });
    }
    return { scenario, roomId: ctxId, contextId: ctxId, outcomes, context: store.contexts.get(ctxId) };
  }

  const err = new Error(`Unknown scenario '${scenario}'.`);
  err.httpStatus = 400;
  throw err;
}

function readRawBody(req, maxBytes = 524288) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      req.resume();
      const err = new Error('Request body too large');
      err.httpStatus = 413;
      reject(err);
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        chunks.length = 0;
        req.resume();
        const err = new Error('Request body too large');
        err.httpStatus = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

async function readJsonBody(req, maxBytes = 524288) {
  const raw = (await readRawBody(req, maxBytes)).trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error('Invalid JSON request body');
    err.httpStatus = 400;
    err.code = 'INVALID_JSON';
    throw err;
  }
}

async function readJsonObjectBody(req, maxBytes = 524288) {
  const parsed = await readJsonBody(req, maxBytes);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const err = new Error('Request body must be a JSON object.');
    err.httpStatus = 400;
    err.code = 'INVALID_BODY';
    throw err;
  }
  return parsed;
}

async function readFormOrJsonBody(req, maxBytes = 65536) {
  const raw = (await readRawBody(req, maxBytes)).trim();
  if (!raw) return {};
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/json') || raw.startsWith('{')) {
    try {
      return JSON.parse(raw);
    } catch {
      const err = new Error('Invalid JSON request body');
      err.httpStatus = 400;
      err.code = 'INVALID_JSON';
      throw err;
    }
  }
  return Object.fromEntries(new URLSearchParams(raw).entries());
}

function parseBasicAuthHeader(header) {
  if (typeof header !== 'string') return null;
  const m = /^basic\s+(.+)$/i.exec(header.trim());
  if (!m) return null;
  try {
    const decoded = Buffer.from(m[1].trim(), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx < 0) return null;
    return {
      clientId: safeDecodeURIComponent(decoded.slice(0, idx)),
      clientSecret: safeDecodeURIComponent(decoded.slice(idx + 1))
    };
  } catch {
    return null;
  }
}

async function serveStaticFile(req, rawPathname, res) {
  let decoded;
  try {
    decoded = safeDecodeURIComponent(rawPathname || '/');
  } catch {
    return sendJson(res, 400, { error: 'Invalid percent-encoding' });
  }
  if (decoded.includes('\0')) {
    return sendJson(res, 400, { error: 'Invalid path' });
  }
  const normalizedSlash = decoded.replace(/\\/g, '/');
  const safePath = normalizedSlash === '/' ? '/index.html' : normalizedSlash;
  const relative = safePath.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relative);
  if (resolved !== PUBLIC_DIR && !resolved.startsWith(PUBLIC_DIR + path.sep)) {
    return sendJson(res, 403, { error: 'Forbidden' });
  }
  let real;
  try {
    real = await fs.promises.realpath(resolved);
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      return sendJson(res, 404, { error: 'Not found' });
    }
    return sendJson(res, 500, { error: 'Internal server error' });
  }
  if (!real.startsWith(PUBLIC_DIR_REAL + path.sep)) {
    return sendJson(res, 403, { error: 'Forbidden' });
  }
  let stat;
  try {
    stat = await fs.promises.stat(real);
  } catch {
    return sendJson(res, 404, { error: 'Not found' });
  }
  if (stat.isDirectory()) {
    return sendJson(res, 404, { error: 'Not found' });
  }
  const etag = `W/"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`;
  const ext = path.extname(real).toLowerCase();
  const cacheControl = (ext === '.html' || ext === '.js' || ext === '.css')
    ? 'no-cache'
    : 'public, max-age=300';
  if (req.headers['if-none-match'] === etag) {
    res.writeHead(304, { etag, 'cache-control': cacheControl });
    res.end();
    return;
  }
  res.writeHead(200, {
    'content-type': MIME_TYPES[ext] || 'application/octet-stream',
    etag,
    'cache-control': cacheControl
  });
  const stream = fs.createReadStream(real);
  stream.on('error', () => {
    if (!res.headersSent) sendJson(res, 500, { error: 'Internal server error' });
    else res.destroy();
  });
  stream.pipe(res);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const isProd = process.env.NODE_ENV === 'production' || Boolean(process.env.K_SERVICE);
  const enableDemo = isProd
    ? process.env.CONNECT_DEMO_AGENTS === '1'
    : (process.env.DISABLE_DEMO_AGENTS !== '1' && process.env.CONNECT_DEMO_AGENTS !== '0');
  const explicitFile = process.env.STATE_FILE || null;
  const hasFirestore = Boolean(loadFirestoreConfig());
  const defaultStateFile = (() => {
    const stateHome = process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state');
    const nextFile = path.join(stateHome, 'opentalkback', 'state.json');
    if (fs.existsSync(nextFile)) return nextFile;
    const tmpNext = '/tmp/opentalkback-state.json';
    if (fs.existsSync(tmpNext)) {
      console.warn(`[OpenTalkback] Using legacy state file '${tmpNext}'; consider migrating to '${nextFile}' (or set STATE_FILE).`);
      return tmpNext;
    }
    const tmpLegacy = '/tmp/openboardroom-state.json';
    if (fs.existsSync(tmpLegacy)) {
      console.warn(`[OpenTalkback] Using legacy state file '${tmpLegacy}'; consider migrating to '${nextFile}' (or set STATE_FILE).`);
      return tmpLegacy;
    }
    return nextFile;
  })();
  const app = createSwitchboardServer({
    connectDemoAgents: enableDemo,
    persistencePath: explicitFile || (hasFirestore ? null : defaultStateFile),
    useFirestore: !explicitFile && hasFirestore
  });

  let shuttingDown = false;
  const gracefulShutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[OpenTalkback] Received ${signal} — draining active listeners and flushing persistence...`);
    try {
      await app.stop();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));

  app.start().then(({ port }) => {
    console.log(
      `OpenTalkback v${CURRENT_MCP_SERVER_VERSION} listening at http://localhost:${port} ` +
      `(uiAuth=${app.operatorAuth.enabled ? 'google-signin' : 'disabled'}, ` +
      `persistence=${app.persistence?.kind || 'memory'})`
    );
  });
}
