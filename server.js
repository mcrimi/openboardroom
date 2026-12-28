import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { TrustAuthority } from './src/crypto.js';
import { FileStatePersistence, FirestoreStatePersistence, loadFirestoreConfig } from './src/persistence.js';
import { OperatorAuth } from './src/auth.js';
import {
  CURRENT_MCP_SERVER_VERSION,
  ROLE,
  SwitchboardStore,
  TASK_STATE,
  TERMINAL_STATES,
  sanitizeAgentId
} from './src/store.js';
import { SwitchboardRouter } from './src/router.js';
import { RoomRunner } from './src/room-runner.js';
import {
  A2A_VERSION,
  buildHubAgentCard,
  buildPerAgentCard,
  canCallerAccessTask,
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
import { assertSafeOutboundUrl } from './src/security.js';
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

  const effectiveRequireMcpAuth = requireMcpAuth !== undefined
    ? Boolean(requireMcpAuth)
    : (operatorAuth.enabled && process.env.ALLOW_ANONYMOUS_MCP !== '1');
  const effectiveOwnerIsolation = enforceOwnerIsolation !== undefined
    ? Boolean(enforceOwnerIsolation)
    : effectiveRequireMcpAuth;

  const shouldUseFirestore = useFirestore !== undefined
    ? Boolean(useFirestore)
    : (!customPersistence && !persistencePath && process.env.NODE_ENV !== 'test' && Boolean(loadFirestoreConfig()));

  const persistence = customPersistence
    || (persistencePath ? new FileStatePersistence(persistencePath) : null)
    || (shouldUseFirestore ? new FirestoreStatePersistence() : null);

  const store = new SwitchboardStore({ trust, persistence, defaultMaxTurns });
  const oauth = new McpOAuthServer({ store, persistence, allowLoopback: allowLoopbackWebhooks });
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

  const observerWss = new WebSocketServer({ noServer: true });
  const observerClients = new Set();

  store.on('observer', (eventPayload) => {
    const serialized = JSON.stringify(eventPayload);
    for (const client of observerClients) {
      if (client.readyState === 1) {
        client.send(serialized);
      }
    }
  });

  const server = http.createServer(async (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || 'http';
    const hostHeader = req.headers.host || 'localhost:8080';
    const baseUrl = `${proto}://${hostHeader}`;
    const url = new URL(req.url, baseUrl);
    const pathname = url.pathname;

    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader(
      'access-control-allow-headers',
      'content-type, accept, authorization, x-agent-id, a2a-version, mcp-protocol-version, mcp-method, mcp-name'
    );
    res.setHeader('access-control-expose-headers', 'mcp-protocol-version, a2a-version, x-cancel-state');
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
      if (req.method === 'GET' && (pathname === '/healthz' || pathname === '/api/health')) {
        return sendJson(res, 200, {
          status: 'ok',
          version: CURRENT_MCP_SERVER_VERSION,
          a2aVersion: A2A_VERSION,
          mcpVersion: '2026-07-28',
          persistence: persistence?.kind || 'memory',
          agentsOnline: store.listAgents().filter((a) => a.status === 'online').length,
          totalAgents: store.listAgents().length,
          rooms: store.contexts.size,
          tasks: store.tasks.size,
          uiAuthEnabled: operatorAuth.enabled,
          mcpAuthRequired: effectiveRequireMcpAuth,
          oauthEnabled: true
        });
      }

      if (req.method === 'GET' && pathname === '/.well-known/agent-card.json') {
        return sendA2AJson(res, 200, buildHubAgentCard({ trust, baseUrl, agents: store.listAgents() }));
      }

      if (req.method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, trust.getJwks());
      }

      // --- MCP OAuth 2.1 Discovery (RFC 9728 + RFC 8414 + CIMD SEP-991 + RFC 9207) ---
      if (req.method === 'GET' && (pathname === '/.well-known/oauth-protected-resource' || pathname === '/.well-known/oauth-protected-resource/mcp')) {
        return sendJson(res, 200, oauth.buildProtectedResourceMetadata(baseUrl, '/mcp'));
      }

      if (req.method === 'GET' && (pathname === '/.well-known/oauth-authorization-server' || pathname === '/.well-known/openid-configuration')) {
        return sendJson(res, 200, oauth.buildAuthorizationServerMetadata(baseUrl));
      }

      // --- MCP OAuth 2.1 Dynamic Client Registration (RFC 7591) ---
      if (req.method === 'POST' && pathname === '/oauth/register') {
        const body = await readJsonBody(req);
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
        const body = await readJsonBody(req);
        try {
          const issued = await oauth.issueAuthorizationCode({
            clientId: body.client_id,
            redirectUri: body.redirect_uri,
            codeChallenge: body.code_challenge,
            codeChallengeMethod: body.code_challenge_method || 'S256',
            state: body.state || '',
            scope: body.scope || 'agent:send agent:receive a2a:task',
            resource: body.resource || '',
            issuer: baseUrl,
            agentId: body.agentId,
            ownerUid: auth.user.uid,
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
          const body = await readJsonBody(req);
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
          } else {
            return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token required for A2A agent directory.' });
          }
        }
        const visibleAgents = store.listAgents().filter((a) => {
          if (!effectiveRequireMcpAuth && !effectiveOwnerIsolation) return true;
          if (authorizedAgentId) {
            return a.id === authorizedAgentId || store.canAgentAccessPeer(authorizedAgentId, a.id, { callerOwnerUid: authorizedOwner });
          }
          return a.simulated || !a.ownerUid || a.ownerUid === 'local-operator' || a.ownerUid === authorizedOwner;
        });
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
        const targetId = decodeURIComponent(perAgentCardMatch[1]);
        const targetAgent = store.getAgent(targetId);
        if (effectiveRequireMcpAuth) {
          const caller = resolveCallerIdentity(req, trust, null, store);
          let authorizedOwner = null;
          let authorizedAgentId = null;
          if (!caller.error && caller.authMethod === 'verified-bearer') {
            authorizedOwner = caller.ownerUid;
            authorizedAgentId = caller.agentId;
          } else if (operatorAuth.enabled) {
            const opAuth = await operatorAuth.verifyHttpRequest(req);
            if (!opAuth.ok) {
              return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token or operator sign-in required for per-agent Agent Card.' });
            }
            authorizedOwner = opAuth.user.uid;
          } else {
            return sendA2AJson(res, 401, { error: 'Unauthorized: Bearer token required for per-agent Agent Card.' });
          }
          if (!targetAgent) return sendA2AJson(res, 404, { error: 'Agent not found.' });
          if (authorizedAgentId) {
            if (!store.canAgentAccessPeer(authorizedAgentId, targetAgent.id, { callerOwnerUid: authorizedOwner })) {
              return sendA2AJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
            }
          } else if (
            !targetAgent.simulated &&
            targetAgent.ownerUid &&
            targetAgent.ownerUid !== 'local-operator' &&
            targetAgent.ownerUid !== authorizedOwner
          ) {
            return sendA2AJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
          }
        } else if (!targetAgent) {
          return sendA2AJson(res, 404, { error: 'Agent not found.' });
        }
        return sendA2AJson(res, 200, buildPerAgentCard({ trust, baseUrl, agent: targetAgent }));
      }

      const perAgentTaskActionMatch = /^\/a2a\/agents\/([^/]+)\/tasks\/([^/]+)\/(ack|reply)$/.exec(pathname);
      if (req.method === 'POST' && perAgentTaskActionMatch) {
        const targetAgentId = decodeURIComponent(perAgentTaskActionMatch[1]);
        const taskId = decodeURIComponent(perAgentTaskActionMatch[2]);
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
        const body = await readJsonBody(req);
        try {
          const result = action === 'ack'
            ? router.ackTask(taskId, {
                callerAgentId: caller.agentId,
                state: body.state || body.ackState || 'received',
                note: body.note || null,
                requestId: body.requestId || null,
                deliveryAttempts: body.deliveryAttempts
              })
            : router.replyToTask(taskId, {
                callerAgentId: caller.agentId,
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
          emitTrace('a2a', {
            method: `task_${action}`,
            agentId: caller.agentId,
            targetAgentId,
            taskId,
            status: err.httpStatus || 500,
            durationMs: Date.now() - startedAt
          });
          return sendA2AJson(res, err.httpStatus || 500, {
            error: err.message,
            ...(err.task ? { task: err.task } : {})
          });
        }
      }

      const perAgentRpcMatch = /^\/a2a\/agents\/([^/]+)\/?$/.exec(pathname);
      if (req.method === 'POST' && perAgentRpcMatch) {
        const fixedTargetAgent = decodeURIComponent(perAgentRpcMatch[1]);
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
          enforceOwnerIsolation: effectiveOwnerIsolation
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
          enforceOwnerIsolation: effectiveOwnerIsolation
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
        const body = await readJsonBody(req);
        const checked = resolveA2ARestCaller(body.fromAgent || body.metadata?.fromAgent || 'rest-client');
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const caller = checked.caller;
        const tenant = sendMatch[1] ? decodeURIComponent(sendMatch[1]) : (body.tenant || body.toAgent || body.targetAgent);
        const cfg = body.configuration || {};
        const returnImmediately = typeof cfg.returnImmediately === 'boolean'
          ? cfg.returnImmediately
          : body.blocking === false;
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
          pushNotificationConfig: cfg.taskPushNotificationConfig || null,
          metadata: {
            ...(body.metadata || {}),
            ...(typeof cfg.expireAfterMs === 'number' && cfg.expireAfterMs > 0 ? { expireAfterMs: cfg.expireAfterMs } : {})
          }
        });
        const { _timedOut, _deduplicated, _duplicateWarning, ...cleanTask } = task;
        return sendA2AJson(res, 200, { task: cleanTask });
      }

      const streamMatch = /^(?:\/v1|\/([^/]+))?\/message:stream$/.exec(pathname);
      if (req.method === 'POST' && streamMatch) {
        const body = await readJsonBody(req);
        const checked = resolveA2ARestCaller(body.fromAgent || body.metadata?.fromAgent || 'rest-client');
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const caller = checked.caller;
        const tenant = streamMatch[1] ? decodeURIComponent(streamMatch[1]) : (body.tenant || body.toAgent || body.targetAgent);
        const cfg = body.configuration || {};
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
          pushNotificationConfig: cfg.taskPushNotificationConfig || null,
          metadata: body.metadata || {}
        });
        return streamTaskAsSse({ req, res, store, taskId: task.id });
      }

      const extCardMatch = /^(?:\/v1|\/([^/]+))?\/extendedAgentCard$/.exec(pathname);
      if (req.method === 'GET' && extCardMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const tenant = extCardMatch[1] ? decodeURIComponent(extCardMatch[1]) : null;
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
        const taskId = decodeURIComponent(pncItemMatch[2]);
        const cfgId = decodeURIComponent(pncItemMatch[3]);
        const task = store.getTask(taskId);
        if (task && !canCallerAccessTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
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
        const tenant = pncListMatch[1] ? decodeURIComponent(pncListMatch[1]) : undefined;
        const taskId = decodeURIComponent(pncListMatch[2]);
        const task = store.getTask(taskId);
        if (task && !canCallerAccessTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
        }
        if (req.method === 'GET') {
          return sendA2AJson(res, 200, { configs: store.listPushConfigs(taskId), nextPageToken: '' });
        }
        if (req.method === 'POST') {
          const body = await readJsonBody(req);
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
        const taskId = decodeURIComponent(taskSubMatch[2]);
        const task = store.getTask(taskId);
        if (!task) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerAccessTask({ store, caller: checked.caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
        }
        if (TERMINAL_STATES.has(task.status.state)) {
          return sendA2AJson(res, 400, { error: 'UnsupportedOperationError: task is already terminal.' });
        }
        return streamTaskAsSse({ req, res, store, taskId });
      }

      const taskCancelMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+):cancel$/.exec(pathname);
      if (req.method === 'POST' && taskCancelMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        const taskId = decodeURIComponent(taskCancelMatch[2]);
        const existing = store.getTask(taskId);
        if (!existing) return sendA2AJson(res, 404, { error: 'Task not found.' });
        if (!canCallerAccessTask({ store, caller: checked.caller, task: existing, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return sendA2AJson(res, 403, { error: 'Forbidden: task belongs to a different owner.' });
        }
        const body = await readJsonBody(req);
        const outcome = await router.cancelTask(taskId, body.reason);
        return sendA2AJson(res, 200, outcome.task, { 'x-cancel-state': outcome.cancelState });
      }

      // --- Web-Only Operator-Protected Human Approval Gate (NEVER callable via MCP or agent tokens!) ---
      const approvalMatch = /^\/v1\/tasks\/([^/]+)\/approval$/.exec(pathname);
      if (req.method === 'POST' && approvalMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonBody(req);
        const updated = await router.resolveApproval(decodeURIComponent(approvalMatch[1]), {
          action: body.action || 'approve',
          steeringNote: body.steeringNote || '',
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
        const tenant = taskListMatch[1] ? decodeURIComponent(taskListMatch[1]) : null;
        let rawTasks = Array.from(store.tasks.values()).map((t) => store.checkTaskExpiration(t)).filter(Boolean);
        if (tenant) rawTasks = rawTasks.filter((t) => t.toAgent === tenant);
        const ctxParam = url.searchParams.get('contextId');
        const agentParam = url.searchParams.get('agentId');
        const statusParam = url.searchParams.get('status');
        if (ctxParam) rawTasks = rawTasks.filter((t) => t.contextId === ctxParam);
        if (agentParam) rawTasks = rawTasks.filter((t) => t.fromAgent === agentParam || t.toAgent === agentParam);
        if (statusParam) rawTasks = rawTasks.filter((t) => t.status.state === statusParam);
        if (effectiveOwnerIsolation) {
          rawTasks = rawTasks.filter((t) => canCallerAccessTask({ store, caller: checked.caller, task: t, enforceOwnerIsolation: true }));
        }
        rawTasks.sort((a, b) => b.createdAtMs - a.createdAtMs);
        const limit = Number(url.searchParams.get('pageSize') || url.searchParams.get('limit') || 50);
        const tasks = rawTasks.slice(0, limit).map((t) => store.serializeA2ATask(t));
        return sendA2AJson(res, 200, { tasks, nextPageToken: '', pageSize: tasks.length, totalSize: tasks.length });
      }

      const taskGetMatch = /^(?:\/v1|\/([^/]+))?\/tasks\/([^/]+)$/.exec(pathname);
      if (req.method === 'GET' && taskGetMatch) {
        const checked = resolveA2ARestCaller();
        if (!checked.ok) return sendA2AJson(res, checked.status, { error: checked.error });
        let task = store.getTask(decodeURIComponent(taskGetMatch[2]));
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
        const historyLength = url.searchParams.has('historyLength')
          ? Number(url.searchParams.get('historyLength'))
          : undefined;
        return sendA2AJson(res, 200, store.serializeA2ATask(task, { historyLength }));
      }

      // --- Studio External A2A Card Discovery, Opt-In Context Preview, and Non-Rotating Policy Update ---
      if (req.method === 'POST' && pathname === '/api/agents/discover-card') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonBody(req);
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
        const agentId = decodeURIComponent(ctxPreviewMatch[1]);
        const agent = store.getAgent(agentId);
        if (!agent) return sendJson(res, 404, { error: 'Agent not found.' });
        if (
          operatorAuth.enabled &&
          !agent.simulated &&
          agent.ownerUid &&
          agent.ownerUid !== 'local-operator' &&
          agent.ownerUid !== auth.user.uid
        ) {
          return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
        }
        const body = await readJsonBody(req);
        const room = body.roomId ? store.contexts.get(body.roomId) : null;
        if (body.roomId && !room) return sendJson(res, 404, { error: `Room '${body.roomId}' not found.` });
        if (
          room &&
          operatorAuth.enabled &&
          room.ownerUid &&
          room.ownerUid !== 'local-operator' &&
          room.ownerUid !== auth.user.uid
        ) {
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
        const agentId = decodeURIComponent(agentPolicyMatch[1]);
        const existing = store.getAgent(agentId);
        if (!existing) return sendJson(res, 404, { error: 'Agent not found.' });
        if (
          operatorAuth.enabled &&
          existing.ownerUid &&
          existing.ownerUid !== 'local-operator' &&
          existing.ownerUid !== auth.user.uid
        ) {
          return sendJson(res, 403, { error: 'Forbidden: agent belongs to a different owner.' });
        }
        const body = await readJsonBody(req);
        if (body.endpointUrl) {
          await assertSafeOutboundUrl(body.endpointUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        if (body.cardUrl) {
          await assertSafeOutboundUrl(body.cardUrl, { allowLoopback: allowLoopbackWebhooks });
        }
        const updated = store.updateAgentPolicy(agentId, body);
        return sendJson(res, 200, {
          ok: true,
          agent: store.serializeAgent(updated)
        });
      }

      // --- Agent Registry & Revocable Token Management API ---
      if (req.method === 'GET' && pathname === '/v1/agents') {
        return sendJson(res, 200, { agents: store.listAgents() });
      }

      if (req.method === 'POST' && pathname === '/v1/agents/register') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonBody(req);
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
          if (candidateId && store.getAgent(candidateId)) {
            return sendJson(res, 409, {
              error: `Agent '${candidateId}' already exists. Use PATCH /api/agents/${encodeURIComponent(candidateId)}/policy to update it without rotating credentials.`
            });
          }
        }
        const ownerUid = operatorAuth.enabled ? auth.user.uid : (body.ownerUid || auth.user.uid);
        const agent = store.registerAgent({ ...body, ownerUid }, baseUrl);
        const minted = store.mintNewAgentBearerToken(agent.id, { ownerUid });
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
        const agentId = decodeURIComponent(tokenRotateMatch[1]);
        const minted = store.mintNewAgentBearerToken(agentId, { ownerUid: operatorAuth.enabled ? auth.user.uid : null });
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
        const agentId = decodeURIComponent(tokenRevokeMatch[1]);
        const ok = store.revokeAgentToken(agentId);
        if (!ok) return sendJson(res, 404, { error: 'Agent not found.' });
        return sendJson(res, 200, { revoked: true, agent: store.serializeAgent(store.getAgent(agentId)) });
      }

      if (req.method === 'POST' && pathname === '/api/system/rotate-key') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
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
        const agent = store.getAgent(decodeURIComponent(cardMatch[1]));
        if (!agent) return sendJson(res, 404, { error: 'Agent not found.' });
        return sendJson(res, 200, {
          card: agent.card,
          verification: trust.verifyAgentCard(agent.card)
        });
      }

      const agentDeleteMatch = /^\/v1\/agents\/([^/]+)$/.exec(pathname);
      if (req.method === 'DELETE' && agentDeleteMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const removed = store.unregisterAgent(decodeURIComponent(agentDeleteMatch[1]));
        return sendJson(res, removed ? 200 : 404, { removed });
      }

      // --- Operator-Protected Rooms Cockpit API ---
      if (req.method === 'GET' && pathname === '/api/home') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const ownerFilter = operatorAuth.enabled ? auth.user.uid : null;
        return sendJson(res, 200, buildHomeSummary(store, { ownerUid: ownerFilter }));
      }

      if (req.method === 'POST' && pathname === '/api/rooms/from-brief') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonBody(req);
        const sourceRoom = body.sourceRoomId ? store.contexts.get(body.sourceRoomId) : null;
        const rawBriefInput = body.brief || (sourceRoom?.brief ? { ...sourceRoom.brief } : { goal: 'New collaboration room', done_when: 'Both agents agree on the deliverable.' });
        const briefInput = sourceRoom ? rawBriefInput : store.applyWorkspaceDefaultsToBrief(rawBriefInput);
        const participants = Array.isArray(body.participants) && body.participants.length
          ? body.participants
          : (sourceRoom?.participants || []);
        const newRoom = store.getOrCreateContext(null, {
          participants,
          ownerUid: auth.user.uid,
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
          ...serializeRoomForUi(store, newRoom),
          ...(autoStartError ? { autoStartError } : {})
        });
      }

      const roomActionMatch = /^\/api\/rooms\/([^/]+)\/(start|steer|pause|resume|extend-turns|decide|undo-decide|drop-direction|answer-question|brief|artifact|release-draft|invite)$/.exec(pathname);
      if (roomActionMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const roomId = decodeURIComponent(roomActionMatch[1]);
        const action = roomActionMatch[2];
        const body = await readJsonBody(req);

        if (req.method === 'POST' && action === 'start') {
          const out = await roomRunner.startRoom(roomId, {
            operator: auth.user,
            starterAgentId: body.starterAgentId || null,
            openingPrompt: body.openingPrompt || ''
          });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'steer') {
          const out = humanSteerRoom(store, roomId, { operator: auth.user, text: body.text });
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
          const refreshed = store.contexts.get(roomId);
          return sendJson(res, 200, {
            ...out,
            room: refreshed ? serializeRoomForUi(store, refreshed) : out.room,
            liveDispatch
          });
        }
        if (req.method === 'POST' && action === 'pause') {
          roomRunner.pauseRoom(roomId);
          const out = humanPauseRoom(store, roomId, { operator: auth.user, reason: body.reason });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          emitTrace('room_api', { action: 'pause', roomId, rev: out.event?.rev ?? null, status: 200 });
          return sendJson(res, 200, out);
        }
        if (req.method === 'POST' && action === 'resume') {
          const out = humanResumeRoom(store, roomId, { operator: auth.user, steerNote: body.steerNote });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const liveDispatch = await roomRunner.resumeLiveRoom(roomId, {
            operator: auth.user,
            steerNote: body.steerNote || ''
          });
          emitTrace('room_api', { action: 'resume', roomId, rev: out.event?.rev ?? null, status: 200 });
          const refreshed = store.contexts.get(roomId);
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
          const out = humanExtendRoomTurns(store, roomId, { operator: auth.user });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const targetRoom = store.contexts.get(roomId);
          if (targetRoom?.liveRelay && !targetRoom.paused && !targetRoom.closed) {
            await roomRunner.resumeLiveRoom(roomId, { operator: auth.user });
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
            room: targetRoom ? serializeRoomForUi(store, targetRoom) : out.room
          });
        }
        if (req.method === 'POST' && action === 'decide') {
          const out = humanDecideBoardItem(store, roomId, {
            operator: auth.user,
            itemId: body.itemId,
            text: body.text,
            reason: body.reason
          });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const targetRoom = store.contexts.get(roomId);
          if (targetRoom?.liveRelay && !targetRoom.paused && !targetRoom.closed) {
            await roomRunner.resumeLiveRoom(roomId, { operator: auth.user });
          }
          return sendJson(res, 200, {
            ...out,
            room: targetRoom ? serializeRoomForUi(store, targetRoom) : out.room
          });
        }
        if (req.method === 'POST' && action === 'undo-decide') {
          const out = humanUndoDecideBoardItem(store, roomId, { operator: auth.user, itemId: body.itemId });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'drop-direction') {
          const out = humanDropDirection(store, roomId, {
            operator: auth.user,
            fromRev: body.fromRev,
            reason: body.reason
          });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'answer-question') {
          const out = humanAnswerQuestion(store, roomId, { operator: auth.user, answer: body.answer });
          if (!out) return sendJson(res, 404, { error: 'Room not found.' });
          const targetRoom = store.contexts.get(roomId);
          if (targetRoom?.liveRelay && !targetRoom.paused && !targetRoom.closed) {
            await roomRunner.resumeLiveRoom(roomId, { operator: auth.user });
          }
          return sendJson(res, 200, {
            ...out,
            room: targetRoom ? serializeRoomForUi(store, targetRoom) : out.room
          });
        }
        if (req.method === 'PATCH' && action === 'brief') {
          const out = humanUpdateBrief(store, roomId, {
            operator: auth.user,
            briefPatch: body.brief || body,
            removeAttachmentId: body.removeAttachmentId || null
          });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'PATCH' && action === 'artifact') {
          const out = humanUpdateArtifact(store, roomId, { operator: auth.user, patch: body });
          return out ? sendJson(res, 200, out) : sendJson(res, 404, { error: 'Room not found.' });
        }
        if (req.method === 'POST' && action === 'release-draft') {
          const room = store.contexts.get(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found.' });
          ensureRoomFields(room);
          const draft = room.heldDrafts.find((d) => d.id === body.draftId && d.status === 'held');
          if (!draft) return sendJson(res, 404, { error: 'Held draft not found.' });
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
          const room = store.contexts.get(roomId);
          if (!room) return sendJson(res, 404, { error: 'Room not found.' });
          ensureRoomFields(room);
          const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
          let code = '';
          const bytes = crypto.randomBytes(4);
          for (let i = 0; i < 4; i += 1) code += alphabet[bytes[i] % alphabet.length];
          room.inviteCode = code;
          room.inviteExpiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
          store.persistRoom(room);
          store.emitObserver('room.updated', serializeRoomForUi(store, room));
          return sendJson(res, 200, { inviteCode: code, expiresAt: room.inviteExpiresAt });
        }
      }

      const roomItemMatch = /^\/api\/rooms\/([^/]+)$/.exec(pathname);
      if (roomItemMatch) {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const roomId = decodeURIComponent(roomItemMatch[1]);
        if (req.method === 'GET') {
          const room = store.contexts.get(roomId);
          return room ? sendJson(res, 200, serializeRoomForUi(store, room)) : sendJson(res, 404, { error: 'Room not found.' });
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
        const ownerFilter = operatorAuth.enabled ? auth.user.uid : null;
        return sendJson(res, 200, {
          ...store.getSnapshot({ ownerUid: ownerFilter }),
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
        const body = await readJsonBody(req);
        return sendJson(res, 200, store.updateSettings(body));
      }

      if (req.method === 'POST' && pathname === '/api/scenarios/run') {
        const auth = await operatorAuth.verifyHttpRequest(req);
        if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
        const body = await readJsonBody(req);
        const result = await runInteractiveScenario({ scenario: body.scenario, baseUrl, store, router, trust, operator: auth.user });
        return sendJson(res, 200, result);
      }

      // --- Static Control Plane UI ---
      if (req.method === 'GET') {
        return serveStaticFile(pathname, res);
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      sendJson(res, err.httpStatus || 500, {
        error: err.message,
        code: err.code,
        existingTaskId: err.existingTaskId,
        task: err.task
      });
    }
  });

  server.on('upgrade', (req, socket, head) => {
    const hostHeader = req.headers.host || 'localhost:8080';
    const baseUrl = `http://${hostHeader}`;
    const url = new URL(req.url, baseUrl);

    if (url.pathname === '/ws/observer') {
      operatorAuth.verifyWebSocketRequest(req, baseUrl).then((auth) => {
        if (!auth.ok) {
          const statusLine = auth.status === 403 ? '403 Forbidden' : '401 Unauthorized';
          socket.write(`HTTP/1.1 ${statusLine}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n${auth.error}\r\n`);
          socket.destroy();
          return;
        }
        observerWss.handleUpgrade(req, socket, head, (ws) => {
          observerClients.add(ws);
          ws.send(JSON.stringify({
            event: 'snapshot',
            data: store.getSnapshot({ ownerUid: operatorAuth.enabled ? auth.user.uid : null }),
            operator: auth.user,
            timestamp: new Date().toISOString()
          }));
          ws.on('close', () => observerClients.delete(ws));
        });
      }).catch(() => {
        socket.write('HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n');
        socket.destroy();
      });
      return;
    }

    socket.destroy();
  });

  let demoAgentsHandle = null;

  async function start({ port = Number(process.env.PORT || 8080), host } = {}) {
    const hydrated = await store.hydrateFromPersistence();
    if (hydrated?.oauthClients) {
      oauth.importClients(hydrated.oauthClients);
    }
    const bindHost = host || (process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1');
    await new Promise((resolve) => server.listen(port, bindHost, resolve));
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    if (connectDemoAgents) {
      demoAgentsHandle = await startDemoA2AAgents();
      const localBaseUrl = `http://127.0.0.1:${actualPort}`;
      for (const cfg of demoAgentsHandle.agents) {
        store.registerAgent({ ...cfg, ownerUid: 'local-operator' }, localBaseUrl);
      }
    }
    return { port: actualPort, host: bindHost, url: `http://localhost:${actualPort}` };
  }

  async function stop() {
    roomRunner.stopAll();
    webhookManager.stopAll();
    store.drainActiveListeners();
    if (demoAgentsHandle) {
      await demoAgentsHandle.stop();
      demoAgentsHandle = null;
    }
    for (const ws of observerClients) {
      ws.close();
    }
    observerWss.close();
    await new Promise((resolve) => server.close(resolve));
    if (persistence?.flush) {
      await persistence.flush();
    }
  }

  return { server, store, router, roomRunner, webhookManager, trust, oauth, operatorAuth, persistence, start, stop };
}

async function runInteractiveScenario({ scenario, baseUrl, store, router, trust, operator }) {
  const internalBase = baseUrl.includes('localhost') || baseUrl.includes('127.0.0.1')
    ? baseUrl
    : `http://127.0.0.1:${process.env.PORT || 8080}`;

  // Mint short-lived JWT for simulated protocol lab caller so it works even with requireMcpAuth=true
  const labToken = (sub) => trust.mintToken({ sub, aud: 'openboardroom', scopes: ['agent:send', 'agent:receive', 'a2a:task'], ttlSeconds: 300 });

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
    const prevGate = claudeAgent ? claudeAgent.requireHumanApproval : false;
    if (claudeAgent) claudeAgent.requireHumanApproval = true;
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
      if (claudeAgent) claudeAgent.requireHumanApproval = prevGate;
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
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request body too large');
        err.httpStatus = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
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
    throw err;
  }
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
      throw err;
    }
  }
  return Object.fromEntries(new URLSearchParams(raw).entries());
}

function parseBasicAuthHeader(header) {
  if (typeof header !== 'string' || !header.startsWith('Basic ')) return null;
  try {
    const decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx < 0) return null;
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx)),
      clientSecret: decodeURIComponent(decoded.slice(idx + 1))
    };
  } catch {
    return null;
  }
}

function serveStaticFile(pathname, res) {
  const safePath = pathname === '/' ? '/index.html' : pathname;
  const resolved = path.normalize(path.join(PUBLIC_DIR, safePath));
  if (!resolved.startsWith(PUBLIC_DIR)) {
    return sendJson(res, 403, { error: 'Forbidden' });
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    return sendJson(res, 404, { error: 'Not found' });
  }
  const ext = path.extname(resolved);
  res.writeHead(200, { 'content-type': MIME_TYPES[ext] || 'application/octet-stream' });
  fs.createReadStream(resolved).pipe(res);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const enableDemo = process.env.DISABLE_DEMO_AGENTS !== '1';
  const explicitFile = process.env.STATE_FILE || null;
  const hasFirestore = Boolean(loadFirestoreConfig());
  const defaultStateFile = (() => {
    const nextFile = '/tmp/opentalkback-state.json';
    const legacyFile = '/tmp/openboardroom-state.json';
    if (!fs.existsSync(nextFile) && fs.existsSync(legacyFile)) return legacyFile;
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
