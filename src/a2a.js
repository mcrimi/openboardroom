import { INTERRUPTED_STATES, TASK_STATE, TERMINAL_STATES } from './store.js';
import { ROOMS_EXTENSION_URI } from './rooms.js';
import { isAgentBearerToken } from './security.js';

export const A2A_VERSION = '1.0';

export function buildHubAgentCard({ trust, baseUrl, agents }) {
  const origin = baseUrl.replace(/\/$/, '');
  const wsOrigin = origin.replace(/^http/, 'ws');
  const unsigned = {
    name: 'OpenBoardroom Cloud Broker',
    description: 'Protocol-native cloud agent switchboard translating A2A v1.0, WebSockets, and stateless MCP 2026-07-28 with optional Rooms extension.',
    supportedInterfaces: [
      { url: `${origin}/a2a`, protocolBinding: 'JSONRPC', protocolVersion: A2A_VERSION },
      { url: `${origin}`, protocolBinding: 'HTTP+JSON', protocolVersion: A2A_VERSION },
      { url: `${wsOrigin}/ws/a2a`, protocolBinding: 'https://a2a-protocol.org/bindings/websocket', protocolVersion: A2A_VERSION }
    ],
    provider: {
      organization: 'OpenBoardroom',
      url: origin
    },
    version: '2.0.1',
    capabilities: {
      streaming: true,
      pushNotifications: true,
      extendedAgentCard: true,
      extensions: [
        {
          uri: ROOMS_EXTENSION_URI,
          description: 'OpenBoardroom Rooms: shared Brief, Decision Board, revision CAS, human steer/pause, and structured Artifacts.',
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
        description: `Routes A2A v1.0 tasks across ${agents.length} registered cloud agents with guardrails, idempotency, and protocol translation.`,
        tags: ['a2a', 'mcp', 'websocket', 'routing', 'rooms']
      }
    ]
  };
  return trust.signAgentCard(unsigned);
}

export async function handleA2AJsonRpc({ body, req, res, store, router, trust, baseUrl }) {
  const a2aHeaders = { 'a2a-version': A2A_VERSION };
  if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return sendA2AJson(res, 400, {
      jsonrpc: '2.0',
      id: body?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' }
    }, a2aHeaders);
  }

  const { id = null, method, params = {} } = body;
  const caller = resolveCallerIdentity(req, trust, params.fromAgent || params.metadata?.fromAgent || 'a2a-client', store);
  if (caller.error) {
    return sendA2AJson(res, 401, {
      jsonrpc: '2.0',
      id,
      error: { code: -32001, message: caller.error }
    }, a2aHeaders);
  }

  const targetAgent = params.tenant || params.toAgent || params.targetAgent || params.metadata?.toAgent;

  try {
    switch (method) {
      case 'GetExtendedAgentCard':
      case 'agent/getAuthenticatedExtendedCard': {
        const card = targetAgent
          ? store.getAgent(targetAgent)?.card
          : buildHubAgentCard({ trust, baseUrl, agents: store.listAgents() });
        if (!card) {
          return sendA2AJson(res, 404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Agent not found.' } }, a2aHeaders);
        }
        return sendA2AJson(res, 200, { jsonrpc: '2.0', id, result: card }, a2aHeaders);
      }

      case 'SendMessage':
      case 'message/send': {
        if (!targetAgent) {
          return sendA2AJson(res, 400, {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Missing target agent: specify `tenant` (A2A v1.0) or `toAgent`.' }
          }, a2aHeaders);
        }
        const cfg = params.configuration || {};
        const returnImmediately = typeof cfg.returnImmediately === 'boolean'
          ? cfg.returnImmediately
          : cfg.blocking === false;
        const clientRequestId = params.clientRequestId || params.metadata?.clientRequestId || null;

        const task = await router.sendMessage({
          fromAgent: caller.agentId,
          callerAuth: caller.authMethod,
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
          pushNotificationConfig: cfg.taskPushNotificationConfig || null,
          metadata: params.metadata || {}
        });
        const { _timedOut, _deduplicated, _duplicateWarning, ...cleanTask } = task;
        return sendA2AJson(res, 200, { jsonrpc: '2.0', id, result: { task: cleanTask } }, a2aHeaders);
      }

      case 'SendStreamingMessage':
      case 'message/stream': {
        if (!targetAgent) {
          return sendA2AJson(res, 400, {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Missing target agent: specify `tenant` (A2A v1.0) or `toAgent`.' }
          }, a2aHeaders);
        }
        const cfg = params.configuration || {};
        const task = await router.sendMessage({
          fromAgent: caller.agentId,
          callerAuth: caller.authMethod,
          toAgentId: targetAgent,
          message: params.message,
          contextId: params.contextId || params.message?.contextId || null,
          skill: params.skill || params.metadata?.skill || null,
          clientRequestId: params.clientRequestId || params.metadata?.clientRequestId || null,
          forceNew: true,
          originProtocol: 'a2a-http',
          returnImmediately: true,
          maxTurns: cfg.maxTurns || params.metadata?.maxTurns,
          pushNotificationConfig: cfg.taskPushNotificationConfig || null,
          metadata: params.metadata || {}
        });
        return streamTaskAsSse({ req, res, store, taskId: task.id, rpcId: id });
      }

      case 'GetTask':
      case 'tasks/get': {
        const task = store.getTask(params.id || params.taskId);
        if (!task) {
          return sendA2AJson(res, 404, {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32001,
              message: 'Task not found.',
              data: { type: 'https://a2a-protocol.org/errors/task-not-found' }
            }
          }, a2aHeaders);
        }
        return sendA2AJson(
          res,
          200,
          { jsonrpc: '2.0', id, result: store.serializeA2ATask(task, { historyLength: params.historyLength }) },
          a2aHeaders
        );
      }

      case 'ListTasks':
      case 'tasks/list': {
        const tasks = store.listTasks({
          contextId: params.contextId || null,
          tenant: params.tenant || null,
          agentId: params.agentId || null,
          status: params.status || null,
          limit: params.pageSize || params.limit || 50
        });
        return sendA2AJson(res, 200, {
          jsonrpc: '2.0',
          id,
          result: { tasks, nextPageToken: '', pageSize: tasks.length, totalSize: tasks.length }
        }, a2aHeaders);
      }

      case 'CancelTask':
      case 'tasks/cancel': {
        const outcome = await router.cancelTask(params.id || params.taskId, params.reason);
        return sendA2AJson(res, 200, { jsonrpc: '2.0', id, result: outcome.task }, a2aHeaders);
      }

      case 'SubscribeToTask':
      case 'tasks/resubscribe': {
        const taskId = params.id || params.taskId;
        const task = store.getTask(taskId);
        if (!task) {
          return sendA2AJson(res, 404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found.' } }, a2aHeaders);
        }
        if (TERMINAL_STATES.has(task.status.state)) {
          return sendA2AJson(res, 400, {
            jsonrpc: '2.0',
            id,
            error: { code: -32004, message: 'UnsupportedOperationError: task is already in a terminal state.' }
          }, a2aHeaders);
        }
        return streamTaskAsSse({ req, res, store, taskId, rpcId: id });
      }

      case 'CreateTaskPushNotificationConfig': {
        const saved = store.createPushConfig(params.taskId, params);
        if (!saved) {
          return sendA2AJson(res, 404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found.' } }, a2aHeaders);
        }
        return sendA2AJson(res, 200, { jsonrpc: '2.0', id, result: saved }, a2aHeaders);
      }

      case 'GetTaskPushNotificationConfig': {
        const cfg = store.getPushConfig(params.taskId, params.id);
        if (!cfg) {
          return sendA2AJson(res, 404, { jsonrpc: '2.0', id, error: { code: -32001, message: 'Push config not found.' } }, a2aHeaders);
        }
        return sendA2AJson(res, 200, { jsonrpc: '2.0', id, result: cfg }, a2aHeaders);
      }

      case 'ListTaskPushNotificationConfigs': {
        return sendA2AJson(res, 200, {
          jsonrpc: '2.0',
          id,
          result: { configs: store.listPushConfigs(params.taskId), nextPageToken: '' }
        }, a2aHeaders);
      }

      case 'DeleteTaskPushNotificationConfig': {
        store.deletePushConfig(params.taskId, params.id);
        return sendA2AJson(res, 200, { jsonrpc: '2.0', id, result: {} }, a2aHeaders);
      }

      default:
        return sendA2AJson(res, 404, {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown A2A method: ${method}` }
        }, a2aHeaders);
    }
  } catch (err) {
    return sendA2AJson(res, err.httpStatus || 500, {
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
    }, a2aHeaders);
  }
}

export function streamTaskAsSse({ req, res, store, taskId, rpcId = null }) {
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'a2a-version': A2A_VERSION
  });

  const writeFrame = (streamResponse) => {
    const envelope = rpcId !== null
      ? { jsonrpc: '2.0', id: rpcId, result: streamResponse }
      : streamResponse;
    res.write(`data: ${JSON.stringify(envelope)}\n\n`);
  };

  const current = store.getTask(taskId);
  if (current) {
    writeFrame({ task: store.serializeA2ATask(current) });
    if (TERMINAL_STATES.has(current.status.state) || INTERRUPTED_STATES.has(current.status.state)) {
      res.end();
      return;
    }
  }

  const onEvent = (streamResponse) => {
    writeFrame(streamResponse);
    const st = streamResponse?.statusUpdate?.status?.state;
    if (st && (TERMINAL_STATES.has(st) || INTERRUPTED_STATES.has(st))) {
      cleanup();
      res.end();
    }
  };

  const heartbeat = setInterval(() => {
    res.write(': heartbeat\n\n');
  }, 15000);

  const cleanup = () => {
    clearInterval(heartbeat);
    store.off(`task:${taskId}`, onEvent);
  };

  store.on(`task:${taskId}`, onEvent);
  req.on('close', cleanup);
}

export function attachA2AWebSocket({ ws, req, store, router, trust, baseUrl }) {
  const url = new URL(req.url, baseUrl);
  const queryAgentId = url.searchParams.get('agentId');
  const queryToken = url.searchParams.get('token');
  const authHeader = req.headers.authorization;
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : queryToken;

  let boundAgentId = null;
  let boundAuthMethod = 'ws-session';

  if (bearerToken) {
    let verifiedAgentId = null;
    if (isAgentBearerToken(bearerToken) && store?.verifyAgentBearerToken) {
      const opaque = store.verifyAgentBearerToken(bearerToken);
      if (!opaque.valid) {
        ws.send(JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32001, message: `Unauthorized WebSocket token: ${opaque.reason}` }
        }));
        ws.close(4401, 'unauthorized');
        return;
      }
      verifiedAgentId = opaque.agentId;
    } else {
      const verified = trust.verifyToken(bearerToken, { expectedAudience: 'openboardroom' });
      if (!verified.valid) {
        ws.send(JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32001, message: `Unauthorized WebSocket token: ${verified.reason}` }
        }));
        ws.close(4401, 'unauthorized');
        return;
      }
      verifiedAgentId = verified.claims.sub;
    }
    boundAgentId = verifiedAgentId;
    boundAuthMethod = 'verified-bearer';
    if (store.getAgent(boundAgentId)) {
      store.setAgentSocket(boundAgentId, ws);
      ws.send(JSON.stringify({
        jsonrpc: '2.0',
        method: 'agent/connected',
        params: {
          agentId: boundAgentId,
          protocolBinding: 'https://a2a-protocol.org/bindings/websocket',
          protocolVersion: A2A_VERSION,
          card: store.getAgent(boundAgentId).card
        }
      }));
    }
  } else if (queryAgentId && store.getAgent(queryAgentId)) {
    boundAgentId = queryAgentId;
    store.setAgentSocket(boundAgentId, ws);
    ws.send(JSON.stringify({
      jsonrpc: '2.0',
      method: 'agent/connected',
      params: {
        agentId: boundAgentId,
        protocolBinding: 'https://a2a-protocol.org/bindings/websocket',
        protocolVersion: A2A_VERSION,
        card: store.getAgent(boundAgentId).card
      }
    }));
  }

  ws.on('message', async (raw) => {
    let frame;
    try {
      frame = JSON.parse(raw.toString('utf8'));
    } catch {
      ws.send(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      return;
    }

    const { id = null, method, params = {} } = frame;

    try {
      if (method === 'ping') {
        ws.send(JSON.stringify({ jsonrpc: '2.0', id, result: { pong: Date.now() } }));
        return;
      }

      if (method === 'agent/register') {
        const agent = store.registerAgent({
          ...params,
          binding: 'websocket',
          status: 'online'
        }, baseUrl);
        boundAgentId = agent.id;
        store.setAgentSocket(agent.id, ws);
        ws.send(JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            agentId: agent.id,
            token: agent.token,
            card: agent.card
          }
        }));
        return;
      }

      if (!boundAgentId) {
        ws.send(JSON.stringify({
          jsonrpc: '2.0',
          id,
          error: { code: -32001, message: 'Socket not bound to an agent. Send agent/register first.' }
        }));
        return;
      }

      if (method === 'SendMessage' || method === 'message/send') {
        const toAgentId = params.tenant || params.toAgent || params.targetAgent;
        const cfg = params.configuration || {};
        const returnImmediately = typeof cfg.returnImmediately === 'boolean'
          ? cfg.returnImmediately
          : params.waitForReply === false;

        const task = await router.sendMessage({
          fromAgent: boundAgentId,
          callerAuth: boundAuthMethod,
          toAgentId,
          message: params.message,
          contextId: params.contextId || params.message?.contextId || null,
          skill: params.skill || params.metadata?.skill || null,
          clientRequestId: params.clientRequestId || params.metadata?.clientRequestId || null,
          forceNew: true,
          originProtocol: 'a2a-ws',
          returnImmediately,
          timeoutMs: cfg.timeoutMs || params.timeoutMs || 25000,
          maxTurns: cfg.maxTurns || params.maxTurns,
          metadata: params.metadata || {}
        });

        const { _timedOut, _deduplicated, _duplicateWarning, ...cleanTask } = task;
        if (returnImmediately && !TERMINAL_STATES.has(cleanTask.status.state)) {
          const forward = (streamResponse) => {
            if (ws.readyState === 1) {
              ws.send(JSON.stringify({
                jsonrpc: '2.0',
                method: streamResponse.artifactUpdate ? 'task/artifact' : 'task/status',
                params: streamResponse
              }));
            }
            const st = streamResponse?.statusUpdate?.status?.state;
            if (st && TERMINAL_STATES.has(st)) {
              store.off(`task:${cleanTask.id}`, forward);
            }
          };
          store.on(`task:${cleanTask.id}`, forward);
        }

        ws.send(JSON.stringify({ jsonrpc: '2.0', id, result: { task: cleanTask } }));
        return;
      }

      if (method === 'task/cancel_ack') {
        router.handleCancelAck(params.taskId || params.id, {
          confirmed: params.confirmed !== false,
          message: params.message || null
        });
        ws.send(JSON.stringify({ jsonrpc: '2.0', id, result: { ok: true } }));
        return;
      }

      if (method === 'task/update' || method === 'task/complete' || method === 'task/fail') {
        const state = method === 'task/complete'
          ? TASK_STATE.COMPLETED
          : method === 'task/fail'
            ? TASK_STATE.FAILED
            : (params.state || TASK_STATE.WORKING);
        const updated = router.handleAgentReply(params.taskId, {
          state,
          message: params.message || null,
          artifact: params.artifact || null
        });
        ws.send(JSON.stringify({ jsonrpc: '2.0', id, result: { task: updated } }));
        return;
      }

      ws.send(JSON.stringify({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown WebSocket A2A method: ${method}` }
      }));
    } catch (err) {
      ws.send(JSON.stringify({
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
      }));
    }
  });

  ws.on('close', () => {
    if (boundAgentId) {
      const current = store.getAgent(boundAgentId);
      if (current && current.ws === ws) {
        store.setAgentSocket(boundAgentId, null);
      }
    }
  });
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
    const verified = trust.verifyToken(token, { expectedAudience: 'openboardroom' });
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
