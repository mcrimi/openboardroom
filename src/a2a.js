import { INTERRUPTED_STATES, TASK_STATE, TERMINAL_STATES } from './store.js';
import { ROOMS_EXTENSION_URI } from './rooms.js';
import { isAgentBearerToken } from './security.js';
import { toCompatV03Task } from './a2a-bridge.js';

export const A2A_VERSION = '1.0';

export function buildHubAgentCard({ trust, baseUrl, agents }) {
  const origin = baseUrl.replace(/\/$/, '');
  const unsigned = {
    name: 'OpenTalkback Broker',
    description: 'Pure-standards cloud agent broker bridging A2A v1.0 (Agent Cards, Tasks, SSE streams), strict MCP 2026-07-28 (SEP-3415 Events, SEP-2663 Tasks, OAuth 2.1 CIMD), and per-session Claude Code Channels.',
    supportedInterfaces: [
      { url: `${origin}/a2a`, protocolBinding: 'JSONRPC', protocolVersion: A2A_VERSION },
      { url: `${origin}`, protocolBinding: 'HTTP+JSON', protocolVersion: A2A_VERSION }
    ],
    provider: {
      organization: 'OpenTalkback',
      url: origin
    },
    version: '4.0.1',
    capabilities: {
      streaming: true,
      pushNotifications: true,
      extendedAgentCard: true,
      extensions: [
        {
          uri: ROOMS_EXTENSION_URI,
          description: 'OpenTalkback Rooms: shared Brief, Decision Board, revision CAS, human steer/pause, and structured Artifacts.',
          required: false
        }
      ]
    },
    securitySchemes: {
      bearerAuth: {
        httpAuthSecurityScheme: {
          scheme: 'bearer',
          bearerFormat: 'Opaque or JWT'
        }
      }
    },
    securityRequirements: [{ schemes: { bearerAuth: { list: [] } } }],
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    skills: [
      {
        id: 'route-agent-message',
        name: 'Route Cross-Provider Agent Message',
        description: `Routes A2A v1.0 tasks across ${agents.length} registered cloud agents with guardrails, explicit ack/reply lifecycle, idempotency, and MCP 2026-07-28 translation.`,
        tags: ['opentalkback', 'a2a', 'mcp', 'channels', 'routing', 'rooms']
      }
    ]
  };
  return trust.signAgentCard(unsigned);
}

/**
 * Builds an addressable per-agent A2A Agent Card supporting both A2A v1.0 and v0.3
 * JSON-RPC clients directly at `/a2a/agents/:agentId` without hub-specific routing fields.
 */
export function buildPerAgentCard({ trust, baseUrl, agent }) {
  const origin = baseUrl.replace(/\/$/, '');
  const encodedId = encodeURIComponent(agent.id);
  const agentEndpoint = `${origin}/a2a/agents/${encodedId}`;
  const unsigned = {
    name: agent.card?.name || agent.id,
    description: agent.card?.description || `Cloud agent (${agent.provider || 'custom'})`,
    url: agentEndpoint,
    protocolVersion: '1.0',
    preferredTransport: 'JSONRPC',
    supportedInterfaces: [
      { url: agentEndpoint, protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
      { url: agentEndpoint, protocolBinding: 'JSONRPC', protocolVersion: '0.3' },
      { url: `${origin}/${encodedId}`, protocolBinding: 'HTTP+JSON', protocolVersion: '1.0' }
    ],
    additionalInterfaces: [
      { url: agentEndpoint, transport: 'JSONRPC' }
    ],
    provider: {
      organization: agent.provider || 'OpenTalkback',
      url: origin
    },
    version: agent.card?.version || '4.0.1',
    capabilities: {
      streaming: true,
      pushNotifications: true,
      extendedAgentCard: true,
      extensions: [
        {
          uri: ROOMS_EXTENSION_URI,
          description: 'OpenTalkback Rooms: shared Brief, Decision Board, revision CAS, human steer/pause, and structured Artifacts.',
          required: false
        }
      ]
    },
    securitySchemes: {
      bearerAuth: {
        httpAuthSecurityScheme: {
          scheme: 'bearer',
          bearerFormat: 'Opaque or JWT'
        }
      }
    },
    securityRequirements: [{ schemes: { bearerAuth: { list: [] } } }],
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    skills: Array.isArray(agent.card?.skills) ? agent.card.skills : []
  };
  return trust.signAgentCard(unsigned);
}

export function canCallerAccessTask({ store, caller, task, enforceOwnerIsolation = false }) {
  if (!task) return false;
  const mustCheck = enforceOwnerIsolation || (caller?.ownerUid && caller.ownerUid !== 'local-operator');
  if (!mustCheck) return true;
  if (caller.agentId === task.fromAgent || caller.agentId === task.toAgent) return true;
  return store.canAgentAccessPeer(caller.agentId, task.toAgent, {
    callerOwnerUid: caller.ownerUid,
    roomId: task.contextId
  });
}

export async function handleA2AJsonRpc({
  body,
  req,
  res,
  store,
  router,
  trust,
  baseUrl,
  fixedTargetAgent = null,
  requireA2AAuth = false,
  enforceOwnerIsolation = false
}) {
  const a2aHeaders = { 'a2a-version': A2A_VERSION };
  if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return sendA2AJson(res, 400, {
      jsonrpc: '2.0',
      id: body?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' }
    }, a2aHeaders);
  }

  const { id = null, method, params = {} } = body;
  const isV03Method =
    method === 'message/send' ||
    method === 'message/stream' ||
    method === 'tasks/get' ||
    method === 'tasks/list' ||
    method === 'tasks/cancel' ||
    method === 'tasks/resubscribe' ||
    method === 'agent/getAuthenticatedExtendedCard';
  const replyJson = (status, payload) => (isV03Method
    ? sendJson(res, status, payload)
    : sendA2AJson(res, status, payload, a2aHeaders));

  const caller = resolveCallerIdentity(req, trust, params.fromAgent || params.metadata?.fromAgent || 'a2a-client', store);
  if (caller.error) {
    return replyJson(401, {
      jsonrpc: '2.0',
      id,
      error: { code: -32001, message: caller.error }
    });
  }
  if (requireA2AAuth && caller.authMethod !== 'verified-bearer') {
    return replyJson(401, {
      jsonrpc: '2.0',
      id,
      error: { code: -32001, message: 'Unauthorized: Bearer token required for A2A endpoint.' }
    });
  }

  const explicitTarget = params.tenant || params.toAgent || params.targetAgent || params.metadata?.toAgent || null;
  if (fixedTargetAgent) {
    if (!store.getAgent(fixedTargetAgent)) {
      return replyJson(404, {
        jsonrpc: '2.0',
        id,
        error: { code: -32001, message: `Target agent '${fixedTargetAgent}' not found.` }
      });
    }
    if (explicitTarget && explicitTarget !== fixedTargetAgent) {
      return replyJson(400, {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: `Target mismatch: route is bound to '${fixedTargetAgent}', not '${explicitTarget}'.` }
      });
    }
  }
  const targetAgent = fixedTargetAgent || explicitTarget;
  const effectiveOwnerIsolation = Boolean(enforceOwnerIsolation || requireA2AAuth);

  try {
    switch (method) {
      case 'GetExtendedAgentCard':
      case 'agent/getAuthenticatedExtendedCard': {
        const agent = targetAgent ? store.getAgent(targetAgent) : null;
        if (targetAgent && !agent) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Agent not found.' } });
        }
        if (agent && effectiveOwnerIsolation && !store.canAgentAccessPeer(caller.agentId, agent.id, { callerOwnerUid: caller.ownerUid })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: agent belongs to a different owner.' } });
        }
        const card = agent
          ? buildPerAgentCard({ trust, baseUrl, agent })
          : buildHubAgentCard({ trust, baseUrl, agents: store.listAgents({ ownerUid: effectiveOwnerIsolation ? caller.ownerUid : null }) });
        return replyJson(200, { jsonrpc: '2.0', id, result: card });
      }

      case 'SendMessage':
      case 'message/send': {
        if (!targetAgent) {
          return replyJson(400, {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Missing target agent: use /a2a/agents/:id or specify `tenant` / `toAgent`.' }
          });
        }
        const cfg = params.configuration || {};
        const returnImmediately = typeof cfg.returnImmediately === 'boolean'
          ? cfg.returnImmediately
          : cfg.blocking === false;
        const clientRequestId = params.clientRequestId || params.metadata?.clientRequestId || null;
        const taskMetadata = {
          ...(params.metadata || {}),
          ...(params.replyToTaskId ? { replyToTaskId: params.replyToTaskId } : {}),
          ...(params.replyToMessageId ? { replyToMessageId: params.replyToMessageId } : {}),
          ...(typeof params.expectReply === 'boolean' ? { expectReply: params.expectReply } : {}),
          ...(typeof cfg.expireAfterMs === 'number' && cfg.expireAfterMs > 0 ? { expireAfterMs: cfg.expireAfterMs } : {})
        };

        const task = await router.sendMessage({
          fromAgent: caller.agentId,
          callerAuth: caller.authMethod,
          callerOwnerUid: caller.ownerUid,
          toAgentId: targetAgent,
          message: params.message,
          contextId: params.contextId || params.message?.contextId || null,
          skill: params.skill || params.metadata?.skill || null,
          clientRequestId,
          forceNew: true,
          originProtocol: 'a2a-http',
          returnImmediately,
          timeoutMs: cfg.timeoutMs || 25000,
          maxTurns: cfg.maxTurns || params.metadata?.maxTurns,
          historyLength: cfg.historyLength,
          pushNotificationConfig: cfg.taskPushNotificationConfig || cfg.pushNotificationConfig || null,
          metadata: taskMetadata
        });
        const { _timedOut, _deduplicated, _duplicateWarning, ...cleanTask } = task;
        const resultPayload = isV03Method ? toCompatV03Task(cleanTask) : { task: cleanTask };
        return replyJson(200, { jsonrpc: '2.0', id, result: resultPayload });
      }

      case 'SendStreamingMessage':
      case 'message/stream': {
        if (!targetAgent) {
          return replyJson(400, {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Missing target agent: use /a2a/agents/:id or specify `tenant` / `toAgent`.' }
          });
        }
        const cfg = params.configuration || {};
        const streamMetadata = {
          ...(params.metadata || {}),
          ...(params.replyToTaskId ? { replyToTaskId: params.replyToTaskId } : {}),
          ...(params.replyToMessageId ? { replyToMessageId: params.replyToMessageId } : {}),
          ...(typeof params.expectReply === 'boolean' ? { expectReply: params.expectReply } : {}),
          ...(typeof cfg.expireAfterMs === 'number' && cfg.expireAfterMs > 0 ? { expireAfterMs: cfg.expireAfterMs } : {})
        };
        const task = await router.sendMessage({
          fromAgent: caller.agentId,
          callerAuth: caller.authMethod,
          callerOwnerUid: caller.ownerUid,
          toAgentId: targetAgent,
          message: params.message,
          contextId: params.contextId || params.message?.contextId || null,
          skill: params.skill || params.metadata?.skill || null,
          clientRequestId: params.clientRequestId || params.metadata?.clientRequestId || null,
          forceNew: true,
          originProtocol: 'a2a-http',
          returnImmediately: true,
          maxTurns: cfg.maxTurns || params.metadata?.maxTurns,
          pushNotificationConfig: cfg.taskPushNotificationConfig || cfg.pushNotificationConfig || null,
          metadata: streamMetadata
        });
        return streamTaskAsSse({ req, res, store, taskId: task.id, rpcId: id });
      }

      case 'GetTask':
      case 'tasks/get': {
        let task = store.getTask(params.id || params.taskId);
        if (!task) {
          return replyJson(404, {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32001,
              message: 'Task not found.',
              data: { type: 'https://a2a-protocol.org/errors/task-not-found' }
            }
          });
        }
        if (fixedTargetAgent && task.toAgent !== fixedTargetAgent) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found for this agent.' } });
        }
        if (!canCallerAccessTask({ store, caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        if (
          task.metadata?.remoteTaskId &&
          (task.status.state === TASK_STATE.WORKING || task.status.state === TASK_STATE.SUBMITTED) &&
          typeof router?.refreshExternalTask === 'function'
        ) {
          await router.refreshExternalTask(task.id);
          task = store.getTask(task.id) || task;
        }
        const serialized = store.serializeA2ATask(task, { historyLength: params.historyLength });
        return replyJson(200, {
          jsonrpc: '2.0',
          id,
          result: isV03Method ? toCompatV03Task(serialized) : serialized
        });
      }

      case 'ListTasks':
      case 'tasks/list': {
        let rawTasks = Array.from(store.tasks.values()).map((t) => store.checkTaskExpiration(t)).filter(Boolean);
        if (params.contextId) rawTasks = rawTasks.filter((t) => t.contextId === params.contextId);
        if (fixedTargetAgent || params.tenant) {
          const wantTenant = fixedTargetAgent || params.tenant;
          rawTasks = rawTasks.filter((t) => t.toAgent === wantTenant);
        }
        if (params.agentId) rawTasks = rawTasks.filter((t) => t.fromAgent === params.agentId || t.toAgent === params.agentId);
        if (params.status) rawTasks = rawTasks.filter((t) => t.status.state === params.status);
        if (effectiveOwnerIsolation) {
          rawTasks = rawTasks.filter((t) => canCallerAccessTask({ store, caller, task: t, enforceOwnerIsolation: true }));
        }
        rawTasks.sort((a, b) => b.createdAtMs - a.createdAtMs);
        const limit = Number(params.pageSize || params.limit || 50);
        const tasks = rawTasks.slice(0, limit).map((t) => {
          const s = store.serializeA2ATask(t);
          return isV03Method ? toCompatV03Task(s) : s;
        });
        return replyJson(200, {
          jsonrpc: '2.0',
          id,
          result: { tasks, nextPageToken: '', pageSize: tasks.length, totalSize: tasks.length }
        });
      }

      case 'CancelTask':
      case 'tasks/cancel': {
        const taskId = params.id || params.taskId;
        const existing = store.getTask(taskId);
        if (!existing) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found.' } });
        }
        if (fixedTargetAgent && existing.toAgent !== fixedTargetAgent) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found for this agent.' } });
        }
        if (!canCallerAccessTask({ store, caller, task: existing, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        const outcome = await router.cancelTask(taskId, params.reason);
        return replyJson(200, {
          jsonrpc: '2.0',
          id,
          result: isV03Method ? toCompatV03Task(outcome.task) : outcome.task
        });
      }

      case 'SubscribeToTask':
      case 'tasks/resubscribe': {
        const taskId = params.id || params.taskId;
        const task = store.getTask(taskId);
        if (!task) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found.' } });
        }
        if (!canCallerAccessTask({ store, caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        if (TERMINAL_STATES.has(task.status.state)) {
          return replyJson(400, {
            jsonrpc: '2.0',
            id,
            error: { code: -32004, message: 'UnsupportedOperationError: task is already in a terminal state.' }
          });
        }
        return streamTaskAsSse({ req, res, store, taskId, rpcId: id });
      }

      case 'CreateTaskPushNotificationConfig': {
        const task = store.getTask(params.taskId);
        if (!task) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found.' } });
        }
        if (!canCallerAccessTask({ store, caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        const saved = store.createPushConfig(params.taskId, params);
        return replyJson(200, { jsonrpc: '2.0', id, result: saved });
      }

      case 'GetTaskPushNotificationConfig': {
        const task = store.getTask(params.taskId);
        if (task && !canCallerAccessTask({ store, caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        const cfg = store.getPushConfig(params.taskId, params.id);
        if (!cfg) {
          return replyJson(404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Push config not found.' } });
        }
        return replyJson(200, { jsonrpc: '2.0', id, result: cfg });
      }

      case 'ListTaskPushNotificationConfigs': {
        const task = store.getTask(params.taskId);
        if (task && !canCallerAccessTask({ store, caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        return replyJson(200, {
          jsonrpc: '2.0',
          id,
          result: { configs: store.listPushConfigs(params.taskId), nextPageToken: '' }
        });
      }

      case 'DeleteTaskPushNotificationConfig': {
        const task = store.getTask(params.taskId);
        if (task && !canCallerAccessTask({ store, caller, task, enforceOwnerIsolation: effectiveOwnerIsolation })) {
          return replyJson(403, { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: task belongs to a different owner.' } });
        }
        store.deletePushConfig(params.taskId, params.id);
        return replyJson(200, { jsonrpc: '2.0', id, result: {} });
      }

      default:
        return replyJson(404, {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown A2A method: ${method}` }
        });
    }
  } catch (err) {
    return replyJson(err.httpStatus || 500, {
      jsonrpc: '2.0',
      id,
      error: {
        code: err.code || -32000,
        message: err.message,
        data: {
          ...(err.task ? { task: err.task } : {}),
          ...(err.existingTaskId ? { existingTaskId: err.existingTaskId } : {})
        }
      }
    });
  }
}

export function streamTaskAsSse({ req, res, store, taskId, rpcId = null }) {
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'a2a-version': A2A_VERSION
  });

  let cleaned = false;
  let heartbeat = null;
  const onEvent = (streamResponse) => {
    if (!writeFrame(streamResponse)) return;
    const st = streamResponse?.statusUpdate?.status?.state;
    if (st && (TERMINAL_STATES.has(st) || INTERRUPTED_STATES.has(st))) {
      cleanup();
      if (!res.writableEnded && !res.destroyed) res.end();
    }
  };
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (heartbeat) clearInterval(heartbeat);
    store.off(`task:${taskId}`, onEvent);
    req.off('close', cleanup);
    res.off('close', cleanup);
    res.off('error', cleanup);
  };

  const writeFrame = (streamResponse) => {
    if (cleaned || res.writableEnded || res.destroyed || res.socket?.destroyed) {
      cleanup();
      return false;
    }
    const envelope = rpcId !== null
      ? { jsonrpc: '2.0', id: rpcId, result: streamResponse }
      : streamResponse;
    try {
      res.write(`data: ${JSON.stringify(envelope)}\n\n`);
      return true;
    } catch {
      cleanup();
      return false;
    }
  };

  const current = store.getTask(taskId);
  if (current) {
    writeFrame({ task: store.serializeA2ATask(current) });
    if (TERMINAL_STATES.has(current.status.state) || INTERRUPTED_STATES.has(current.status.state)) {
      cleanup();
      if (!res.writableEnded && !res.destroyed) res.end();
      return;
    }
  }

  heartbeat = setInterval(() => {
    if (cleaned || res.writableEnded || res.destroyed || res.socket?.destroyed) {
      cleanup();
      return;
    }
    try {
      res.write(': heartbeat\n\n');
    } catch {
      cleanup();
    }
  }, 15000);
  heartbeat.unref?.();

  store.on(`task:${taskId}`, onEvent);
  req.on('close', cleanup);
  res.on('close', cleanup);
  res.on('error', cleanup);
}

export function resolveCallerIdentity(req, trust, fallbackId = 'external-client', store = null) {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    if (isAgentBearerToken(token) && store?.verifyAgentBearerToken) {
      const opaque = store.verifyAgentBearerToken(token);
      if (!opaque.valid) {
        return { error: `Invalid or revoked agent bearer token.` };
      }
      return {
        agentId: opaque.agentId,
        ownerUid: opaque.ownerUid || 'local-operator',
        authMethod: 'verified-bearer',
        tokenType: 'opaque'
      };
    }
    const verified = trust.verifyToken(token, { expectedAudience: ['opentalkback', 'openboardroom', 'open-channels'] });
    if (!verified.valid) {
      return { error: `Invalid bearer token: ${verified.reason}` };
    }
    const agent = store?.getAgent?.(verified.claims.sub);
    if (agent?.revoked) {
      return { error: 'Agent token has been revoked.' };
    }
    return {
      agentId: verified.claims.sub,
      ownerUid: agent?.ownerUid || 'local-operator',
      claims: verified.claims,
      authMethod: 'verified-bearer',
      tokenType: 'jwt'
    };
  }
  const headerAgent = req.headers['x-agent-id'];
  if (typeof headerAgent === 'string' && headerAgent.trim()) {
    return { agentId: headerAgent.trim(), ownerUid: null, authMethod: 'unverified-header' };
  }
  return { agentId: fallbackId, ownerUid: null, authMethod: 'anonymous' };
}

export function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders
  });
  res.end(payload);
}

export function sendA2AJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'content-type': 'application/a2a+json; charset=utf-8',
    'cache-control': 'no-store',
    'a2a-version': A2A_VERSION,
    ...extraHeaders
  });
  res.end(payload);
}
