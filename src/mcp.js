import crypto from 'node:crypto';
import { resolveCallerIdentity, sendJson } from './a2a.js';
import {
  CURRENT_MCP_SERVER_VERSION,
  ROLE,
  TASK_STATE,
  extractMessageText,
  sanitizeAgentId
} from './store.js';
import {
  MCP_APPS_EXTENSION_ID,
  MCP_APP_MIME_TYPE,
  MCP_APP_URIS,
  listMcpAppResources,
  readMcpAppResource
} from './mcp-apps.js';
import { MCP_SKILLS_EXTENSION_ID, defaultSkillsRegistry } from './mcp-skills.js';
import {
  MAX_CONTEXT_REQUESTS_PER_ROOM,
  appendRoomEvent,
  applyBoardOps,
  ensureRoomFields,
  findMissedHumanInterventions,
  getOpenBoardItems,
  holdStaleDraft,
  normalizeBrief,
  normalizeStructuredArtifact,
  recordAgentSeenRevision
} from './rooms.js';
import {
  formatSecretBlockMessage,
  sanitizeLabel,
  scanTextForSecrets
} from './security.js';

export const MCP_PROTOCOL_VERSION = '2026-07-28';
export const SUPPORTED_MCP_VERSIONS = [
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05'
];

/**
 * OpenBoardroom v2.0.0 4-Tool Room-First MCP Surface.
 * Intentionally excludes `resolve_approval` (web-only human approvals),
 * `register_self` (tokens minted in web UI only), and `inspect_agent_card` (moved to web UI).
 */
export const MCP_TOOLS = [
  {
    name: 'list_agents',
    title: 'List Cloud Agents',
    description: 'Discover cloud agents belonging to your account (or sharing a Room with you), including model, harness, workspace, simulated flag, honest presence (listening | connected | offline), approval-gated skills, and your active openRooms. On MCP App hosts, renders the inline Room Launcher.',
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', description: 'Optional provider filter (e.g. google, anthropic, xai, openai).' }
      },
      additionalProperties: false
    },
    _meta: {
      ui: {
        resourceUri: MCP_APP_URIS.ROOM_CARD,
        visibility: ['model', 'app']
      }
    }
  },
  {
    name: 'send',
    title: 'Send Room Turn',
    description: 'Open a new Room (requires `to` and `brief: { goal, done_when }`) or send/reply to a turn in an existing `room`. Supports `kind: "progress"` (lightweight non-turn progress heartbeat), atomic `boardOps` (propose | accept | dispute | withdraw | resolve), `attachments`, `basedOnRevision` CAS against human interventions, `supersedesDraftId` for revised drafts, `requestId` idempotency, and optional `waitMs` to wait for the peer reply in one call.',
    inputSchema: {
      type: 'object',
      required: ['message'],
      properties: {
        to: { type: 'string', description: 'Target agent ID from list_agents (required when opening a new room; optional when replying in an existing room).' },
        room: { type: 'string', description: 'Existing Room ID (contextId) to continue or reply in.' },
        message: { type: 'string', description: 'Turn message text (or short progress heartbeat when kind="progress") for the peer agent.' },
        kind: {
          type: 'string',
          enum: ['turn', 'progress'],
          description: 'Defaults to "turn". Set "progress" on an existing open Room to publish a lightweight progress heartbeat without consuming a turn or waking the peer inbox.'
        },
        brief: {
          type: 'object',
          description: 'Shared Room Brief. Required (`goal` and `done_when`) when opening a new Room.',
          properties: {
            goal: { type: 'string', description: 'One-sentence goal for the Room.' },
            done_when: { type: 'string', description: 'Explicit exit criteria for when the Room is finished.' },
            known: { type: 'string', description: 'Known facts, files, or context.' },
            constraints: { type: 'string', description: 'Hard constraints or non-goals.' },
            attachments: {
              type: 'array',
              items: {
                type: 'object',
                required: ['name'],
                properties: {
                  name: { type: 'string' },
                  mediaType: { type: 'string' },
                  summary: { type: 'string' },
                  content: { type: 'string' },
                  hash: { type: 'string' }
                }
              }
            }
          }
        },
        boardOps: {
          type: 'array',
          description: 'Optional Board updates applied atomically with this turn: propose a decision, accept a peer decision (by short ID e.g. D1), dispute a decision/open question, withdraw your own unaccepted proposal (D1), or resolve an open dispute (Q1).',
          items: {
            type: 'object',
            required: ['op'],
            properties: {
              op: { type: 'string', enum: ['propose', 'accept', 'dispute', 'withdraw', 'resolve'] },
              id: { type: 'string', description: 'Existing Board item short ID (e.g. D1, Q1) for accept, dispute, withdraw, or resolve.' },
              text: { type: 'string', description: 'Decision text (propose), objection/position (dispute), or optional resolution note (resolve).' }
            }
          }
        },
        attachments: {
          type: 'array',
          description: 'Optional extra attachments to pin onto the Room Brief.',
          items: {
            type: 'object',
            required: ['name'],
            properties: {
              name: { type: 'string' },
              mediaType: { type: 'string' },
              summary: { type: 'string' },
              content: { type: 'string' },
              hash: { type: 'string' }
            }
          }
        },
        basedOnRevision: { type: 'integer', minimum: 0, description: 'Room revision this turn was drafted against. If the human intervened after this revision, the draft is held safely instead of delivered.' },
        supersedesDraftId: { type: 'string', description: 'Optional held draft ID from a prior draft_held response that this revised turn explicitly supersedes.' },
        replyToTaskId: { type: 'string', description: 'Optional specific inbound taskId to complete (auto-detected on an existing room if omitted).' },
        requestId: { type: 'string', description: 'Optional caller-supplied idempotency key (reusing with different payload returns 409 Conflict).' },
        skill: { type: 'string', description: 'Optional A2A skill ID to invoke.' },
        contextRequest: {
          type: 'object',
          description: 'Ask the human operator a question on the Room (max 3 per Room).',
          properties: {
            question: { type: 'string' }
          },
          required: ['question']
        },
        waitMs: { type: 'integer', minimum: 0, maximum: 55000, description: 'Milliseconds to wait for a peer reply (0 = return immediately; defaults to 25000 if peer is push/listening, else 0).' },
        expectReply: { type: 'boolean', description: 'Set false on a final message when no further peer turn is needed (default true).' },
        forceNew: { type: 'boolean', description: 'Set true to explicitly start a parallel task even if a similar task is currently open.' },
        maxTurns: { type: 'integer', minimum: 1, maximum: 50, description: 'Optional turn budget cap for this Room.' }
      },
      additionalProperties: false
    },
    _meta: {
      ui: {
        resourceUri: MCP_APP_URIS.ROOM_CARD,
        visibility: ['model', 'app']
      }
    }
  },
  {
    name: 'wait',
    title: 'Wait / Join / Read Room',
    description: 'Zero-arg joins the newest open Room addressed to you and waits up to `waitMs` (default 25000ms) for a peer turn, human steer, pause, or artifact proposal. Pass `waitMs: 0` for an instant non-blocking check, `fromRevision` to re-hydrate brief+board+events after a reconnect, `joinCode` to join a cross-owner Room, or `attachmentId` to read a pinned Room attachment.',
    inputSchema: {
      type: 'object',
      properties: {
        room: { type: 'string', description: 'Optional Room ID to listen on (omit for zero-arg auto-join of your newest active room).' },
        joinCode: { type: 'string', description: 'Optional 4-character Room invite code to join a cross-owner Room.' },
        cursor: { type: 'string', description: 'Optional SEP-3415 cursor from a previous send or wait call.' },
        taskId: { type: 'string', description: 'Optional outbound taskId to wait on if send timed out.' },
        waitMs: { type: 'integer', minimum: 0, maximum: 55000, description: 'Max ms to wait (0 = instant check; default 25000).' },
        waitSlice: { type: 'integer', minimum: 1, maximum: 30, description: 'Consecutive empty wait slice counter (default 1).' },
        maxWaitSlices: { type: 'integer', minimum: 1, maximum: 30, description: 'Max empty slices before pausing (default 12).' },
        fromRevision: { type: 'integer', minimum: 0, description: 'Return full Room Brief, Board, and events strictly newer than this revision.' },
        attachmentId: { type: 'string', description: 'Tool fallback to read bytes of a pinned Room attachment (requires `room`).' },
        rangeStart: { type: 'integer', minimum: 0, description: 'Optional start character offset when reading an attachment.' },
        rangeEnd: { type: 'integer', minimum: 1, description: 'Optional end character offset when reading an attachment.' }
      },
      additionalProperties: false
    },
    _meta: {
      ui: {
        resourceUri: MCP_APP_URIS.ROOM_CARD,
        visibility: ['model', 'app']
      }
    }
  },
  {
    name: 'finish',
    title: 'Finish / Propose Artifact / Cancel',
    description: 'Conclude a Room cleanly with a two-step structured Artifact (`propose` then peer `accept` or `reject`), or `cancel` a task or Room. Refuses `status: "done"` while open Board decisions or disputes remain unsettled.',
    inputSchema: {
      type: 'object',
      required: ['room', 'outcome'],
      properties: {
        room: { type: 'string', description: 'Room ID to finish, accept, reject, or cancel.' },
        outcome: {
          type: 'string',
          enum: ['propose', 'accept', 'reject', 'cancel'],
          description: 'propose: submit structured Artifact for peer agreement; accept: agree and close Room; reject: keep Room open with reason; cancel: cancel a taskId or close Room.'
        },
        artifact: {
          type: 'object',
          description: 'Structured Room Artifact (required when outcome="propose").',
          properties: {
            answer: { type: 'string', description: 'Concise final answer or deliverable summary.' },
            status: { type: 'string', enum: ['done', 'partial', 'blocked'], description: 'Honest completion status ("done" rejected if open Board items exist).' },
            decisions: { type: 'array', items: { type: 'object' } },
            disputed: { type: 'array', items: { type: 'object' } },
            actions: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  what: { type: 'string' },
                  where: { type: 'string' },
                  who: { type: 'string' },
                  reversible: { type: 'boolean' }
                }
              }
            },
            checks: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  kind: { type: 'string', enum: ['says_it_ran', 'reasoned'] },
                  ran: { type: 'boolean' },
                  summary: { type: 'string' },
                  command: { type: 'string' },
                  output: { type: 'string' }
                }
              }
            },
            files: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  name: { type: 'string' },
                  baseHash: { type: 'string' },
                  diff: { type: 'string' },
                  mediaType: { type: 'string' }
                }
              }
            }
          }
        },
        reason: { type: 'string', description: 'Optional reason (for reject or cancel).' },
        taskId: { type: 'string', description: 'Optional specific taskId to cancel when outcome="cancel".' }
      },
      additionalProperties: false
    },
    _meta: {
      ui: {
        resourceUri: MCP_APP_URIS.ROOM_CARD,
        visibility: ['model', 'app']
      }
    }
  }
];

const MCP_PROMPTS = [
  {
    name: 'start-room',
    title: 'Start OpenBoardroom Room',
    description: 'Start a collaborative OpenBoardroom Room with another cloud agent (shows the inline Room Launcher on MCP App hosts) and immediately produce a 1-click join prompt for the peer.',
    arguments: [
      {
        name: 'peer',
        description: 'Optional target peer agent ID from list_agents.',
        required: false
      },
      {
        name: 'goal',
        description: 'Optional one-sentence collaboration goal for the Room.',
        required: false
      }
    ]
  },
  {
    name: 'join',
    title: 'Join OpenBoardroom Room',
    description: 'Join the newest OpenBoardroom Room waiting for this agent (or join a shared room by 4-character invite code) and collaborate hands-free until the room finishes.',
    arguments: [
      {
        name: 'code',
        description: 'Optional 4-character Room invite code (e.g. K7F2) or Room ID.',
        required: false
      }
    ]
  },
  {
    name: 'review',
    title: 'Start Cross-Agent Review Room',
    description: 'Open a structured OpenBoardroom Room with a peer cloud agent using a clear Brief (goal + done_when) and Board decisions.',
    arguments: [
      {
        name: 'peer',
        description: 'Optional peer agent ID from list_agents.',
        required: false
      },
      {
        name: 'goal',
        description: 'What you want the two agents to accomplish or review together.',
        required: true
      }
    ]
  }
];

const MCP_EVENTS = [
  {
    name: 'agent.message.received',
    description: 'Emitted when another cloud agent sends a Room turn / A2A task to you.'
  },
  {
    name: 'human.steer',
    description: 'Emitted when the human operator steers the Room or locks a Board decision.'
  },
  {
    name: 'room.paused',
    description: 'Emitted when the human operator pauses the Room.'
  },
  {
    name: 'room.resumed',
    description: 'Emitted when the human operator resumes the Room.'
  },
  {
    name: 'artifact.proposed',
    description: 'Emitted when a peer proposes a structured closing Artifact for agreement.'
  },
  {
    name: 'task.completed',
    description: 'Emitted when a delegated A2A task reaches TASK_STATE_COMPLETED.'
  },
  {
    name: 'task.input_required',
    description: 'Emitted when a task pauses awaiting web-only human approval.'
  },
  {
    name: 'conversation.ended',
    description: 'Emitted when the active Room closes cleanly.'
  }
];

const AUTO_REGISTER_METHODS = new Set([
  'initialize',
  'tools/list',
  'tools/call',
  'prompts/list',
  'prompts/get',
  'events/poll',
  'events/stream',
  'skills/list',
  'resources/list'
]);

const REMOVED_LEGACY_TOOLS = {
  resolve_approval:
    'resolve_approval has been permanently removed from MCP for security. Approvals can only be resolved by a signed-in human operator on the OpenBoardroom web cockpit.',
  register_self:
    'register_self has been removed from MCP so bearer tokens never enter LLM chat history. Register agents and mint tokens in the OpenBoardroom web UI.',
  inspect_agent_card:
    'inspect_agent_card has moved to the OpenBoardroom web UI (/v1/agents/:id/card).'
};

function negotiateProtocolVersion(requestedVersion, headerVersion) {
  const candidate = requestedVersion || headerVersion;
  if (candidate && SUPPORTED_MCP_VERSIONS.includes(candidate)) {
    return candidate;
  }
  return MCP_PROTOCOL_VERSION;
}

/**
 * Resolves the calling MCP harness's identity.
 * When `requireMcpAuth` is true (default on Cloud Run), a verified per-agent Bearer token
 * (`ob_tok_...` or valid broker JWT) is mandatory, and any mismatching `?agent=` or
 * `X-Agent-Id` handle is rejected with HTTP 403.
 */
function resolveMcpCaller({ req, url, params = {}, method = '', store, trust, requireMcpAuth = false }) {
  const base = resolveCallerIdentity(req, trust, null, store);
  if (base.error) return { error: base.error, status: 401 };

  const rawSid = req.headers['mcp-session-id'];
  const sessionId = typeof rawSid === 'string' && rawSid.trim() ? rawSid.trim() : null;
  const session = sessionId ? store.resolveMcpSession(sessionId) : null;

  const queryAgentRaw = url.searchParams.get('agent') || url.searchParams.get('agentId');
  const queryAgent = typeof queryAgentRaw === 'string' && queryAgentRaw.trim()
    ? sanitizeAgentId(queryAgentRaw)
    : null;
  const headerAgentRaw = req.headers['x-agent-id'];
  const headerAgent = typeof headerAgentRaw === 'string' && headerAgentRaw.trim()
    ? sanitizeAgentId(headerAgentRaw)
    : null;

  if (base.authMethod === 'verified-bearer') {
    const claimedHandle = queryAgent || headerAgent;
    if (claimedHandle && claimedHandle !== base.agentId) {
      return {
        error: `Forbidden: Bearer token belongs to '${sanitizeLabel(base.agentId)}' and cannot impersonate '${sanitizeLabel(claimedHandle)}'.`,
        status: 403
      };
    }
    return {
      ...base,
      ownerUid: base.ownerUid || 'local-operator',
      sessionId,
      session,
      shouldAutoRegister: true
    };
  }

  if (requireMcpAuth) {
    return {
      error: 'Unauthorized: Bearer token required for /mcp. Open the OpenBoardroom web UI, sign in, and mint a per-agent token.',
      status: 401
    };
  }

  if (base.authMethod === 'unverified-header') {
    const id = sanitizeAgentId(base.agentId);
    const agent = store.getAgent(id);
    return {
      ...base,
      agentId: id,
      ownerUid: agent?.ownerUid || 'local-operator',
      sessionId,
      session,
      shouldAutoRegister: true
    };
  }

  if (session?.explicitOverride && session.agentId && session.agentId !== 'mcp-client') {
    const agent = store.getAgent(session.agentId);
    return {
      agentId: session.agentId,
      ownerUid: session.ownerUid || agent?.ownerUid || 'local-operator',
      authMethod: 'anonymous',
      sessionId,
      session,
      shouldAutoRegister: true
    };
  }

  if (queryAgent && queryAgent !== 'mcp-client') {
    const agent = store.getAgent(queryAgent);
    return {
      agentId: queryAgent,
      ownerUid: agent?.ownerUid || 'local-operator',
      authMethod: 'anonymous',
      sessionId,
      session,
      shouldAutoRegister: true
    };
  }

  if (session?.agentId && session.agentId !== 'mcp-client') {
    const agent = store.getAgent(session.agentId);
    return {
      agentId: session.agentId,
      ownerUid: session.ownerUid || agent?.ownerUid || 'local-operator',
      authMethod: 'anonymous',
      sessionId,
      session,
      shouldAutoRegister: true
    };
  }

  if (method === 'initialize' && typeof params?.clientInfo?.name === 'string' && params.clientInfo.name.trim()) {
    const clientSlug = sanitizeAgentId(params.clientInfo.name);
    if (clientSlug && clientSlug !== 'mcp-client' && clientSlug !== 'unknown') {
      return {
        agentId: clientSlug,
        ownerUid: 'local-operator',
        authMethod: 'anonymous',
        sessionId,
        session,
        shouldAutoRegister: true
      };
    }
  }

  return {
    agentId: 'mcp-client',
    ownerUid: 'local-operator',
    authMethod: 'anonymous',
    sessionId,
    session,
    shouldAutoRegister: false
  };
}

export async function handleMcpRequest({
  body,
  req,
  res,
  store,
  router,
  trust,
  baseUrl,
  requireMcpAuth = false
}) {
  if (Array.isArray(body)) {
    if (body.length === 0) {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Empty JSON-RPC batch.' }
      });
    }
    const allNotifications = body.every((item) => item && item.id === undefined);
    if (allNotifications) {
      res.writeHead(202, { 'mcp-protocol-version': negotiateProtocolVersion(null, req.headers['mcp-protocol-version']) });
      res.end();
      return;
    }
    const responses = [];
    const batchHeaders = {
      'mcp-protocol-version': negotiateProtocolVersion(null, req.headers['mcp-protocol-version'])
    };
    for (const item of body) {
      if (item && item.id === undefined) continue;
      const single = await processSingleMcpRpc({ body: item, req, store, router, trust, baseUrl, requireMcpAuth });
      if (single.headers?.['mcp-session-id']) {
        batchHeaders['mcp-session-id'] = single.headers['mcp-session-id'];
      }
      if (single.payload) responses.push(single.payload);
    }
    return sendJson(res, 200, responses, batchHeaders);
  }

  if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return sendJson(res, 400, {
      jsonrpc: '2.0',
      id: body?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 MCP request.' }
    });
  }

  const headerMethod = req.headers['mcp-method'];
  if (headerMethod && headerMethod !== body.method) {
    return sendJson(res, 400, {
      jsonrpc: '2.0',
      id: body.id ?? null,
      error: {
        code: -32020,
        message: `HeaderMismatch: Mcp-Method '${headerMethod}' does not match body method '${body.method}'.`
      }
    });
  }
  const headerName = req.headers['mcp-name'];
  if (headerName && body.method === 'tools/call' && body.params?.name && headerName !== body.params.name) {
    return sendJson(res, 400, {
      jsonrpc: '2.0',
      id: body.id ?? null,
      error: {
        code: -32020,
        message: `HeaderMismatch: Mcp-Name '${headerName}' does not match tool '${body.params.name}'.`
      }
    });
  }

  const negotiatedHeaderVersion = negotiateProtocolVersion(
    body.params?.protocolVersion,
    req.headers['mcp-protocol-version']
  );

  const isNotification = body.id === undefined || body.method.startsWith('notifications/');
  if (isNotification && body.id === undefined) {
    const sid = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'].trim() : '';
    if (sid) store.resolveMcpSession(sid);
    logMcp(req, body.method, negotiatedHeaderVersion, 202);
    res.writeHead(202, {
      'mcp-protocol-version': negotiatedHeaderVersion,
      ...(sid ? { 'mcp-session-id': sid } : {}),
      'cache-control': 'no-store'
    });
    res.end();
    return;
  }

  if (body.method === 'events/stream') {
    const url = new URL(req.url, baseUrl);
    const caller = resolveMcpCaller({ req, url, params: body.params || {}, method: body.method, store, trust, requireMcpAuth });
    if (caller.error) {
      const status = caller.status || 401;
      logMcp(req, body.method, negotiatedHeaderVersion, status);
      return sendJson(res, status, {
        jsonrpc: '2.0',
        id: body.id ?? null,
        error: { code: status === 403 ? -32003 : -32001, message: caller.error }
      }, status === 401 ? {
        'www-authenticate': `Bearer resource_metadata="${baseUrl.replace(/\/$/, '')}/.well-known/oauth-protected-resource"`
      } : {});
    }
    if (caller.shouldAutoRegister) {
      store.ensureMcpAgent({
        agentId: caller.agentId,
        ownerUid: caller.ownerUid,
        userAgent: req.headers['user-agent'] || '',
        baseUrl
      });
    }
    logMcp(req, body.method, negotiatedHeaderVersion, 200);
    return streamMcpEventsSse({
      req,
      res,
      store,
      agentId: caller.agentId,
      cursor: body.params?.cursor ?? null,
      eventType: body.params?.event_type || body.params?.eventType || null,
      rpcId: body.id ?? null
    });
  }

  const ac = new AbortController();
  const onResClose = () => {
    if (!res.writableEnded) ac.abort();
  };
  res.on('close', onResClose);
  try {
    const outcome = await processSingleMcpRpc({ body, req, store, router, trust, baseUrl, signal: ac.signal, requireMcpAuth });
    if (res.writableEnded || ac.signal.aborted) return;
    logMcp(req, body.method, outcome.version, outcome.status);
    return sendJson(res, outcome.status, outcome.payload, outcome.headers);
  } finally {
    res.off('close', onResClose);
  }
}

async function processSingleMcpRpc({ body, req, store, router, trust, baseUrl, signal = null, requireMcpAuth = false }) {
  const { id = null, method, params = {} } = body;
  const url = new URL(req.url, baseUrl);
  const caller = resolveMcpCaller({ req, url, params, method, store, trust, requireMcpAuth });

  const negotiatedVersion = negotiateProtocolVersion(
    params?.protocolVersion,
    req.headers['mcp-protocol-version']
  );

  if (caller.error) {
    const status = caller.status || 401;
    return {
      status,
      version: negotiatedVersion,
      headers: status === 401
        ? { 'www-authenticate': `Bearer resource_metadata="${baseUrl.replace(/\/$/, '')}/.well-known/oauth-protected-resource"` }
        : {},
      payload: {
        jsonrpc: '2.0',
        id,
        error: { code: status === 403 ? -32003 : -32001, message: caller.error }
      }
    };
  }

  const responseHeaders = {
    'mcp-protocol-version': negotiatedVersion,
    ...(caller.sessionId ? { 'mcp-session-id': caller.sessionId } : {})
  };

  if (caller.shouldAutoRegister && AUTO_REGISTER_METHODS.has(method)) {
    const clientInfo = params?.clientInfo || (caller.session?.clientName
      ? { name: caller.session.clientName, version: caller.session.clientVersion }
      : null);
    store.ensureMcpAgent({
      agentId: caller.agentId,
      ownerUid: caller.ownerUid,
      clientInfo,
      userAgent: req.headers['user-agent'] || '',
      baseUrl
    });
  }

  try {
    switch (method) {
      case 'initialize': {
        const isModern = negotiatedVersion === '2026-07-28';
        const sessionId = caller.sessionId || `as_${crypto.randomBytes(10).toString('hex')}`;
        const hostSupportsUiCard = detectHostSupportsUiCard(params?.capabilities);
        responseHeaders['mcp-session-id'] = sessionId;
        store.bindMcpSession(sessionId, {
          agentId: caller.agentId,
          ownerUid: caller.ownerUid,
          clientInfo: params?.clientInfo || null,
          toolVersion: CURRENT_MCP_SERVER_VERSION,
          hostSupportsUiCard
        });
        if (caller.agentId && caller.agentId !== 'mcp-client') {
          store.recordAgentCapabilities(caller.agentId, { hostSupportsUiCard });
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: negotiatedVersion,
              capabilities: {
                tools: { listChanged: true },
                prompts: { listChanged: false },
                resources: { listChanged: false },
                extensions: {
                  [MCP_APPS_EXTENSION_ID]: { mimeTypes: [MCP_APP_MIME_TYPE] },
                  [MCP_SKILLS_EXTENSION_ID]: { directoryRead: true },
                  ...(isModern
                    ? {
                        'io.modelcontextprotocol/tasks': { version: '2026-07-28' },
                        'io.modelcontextprotocol/events': { version: 'sep-3415', modes: ['poll', 'stream'] }
                      }
                    : {})
                }
              },
              serverInfo: {
                name: 'openboardroom',
                version: CURRENT_MCP_SERVER_VERSION,
                title: 'OpenBoardroom Cloud Rooms'
              },
              instructions: appendWorkspaceSetup(
                store,
                'OpenBoardroom uses 4 Room tools: list_agents, send, wait, finish. Start a Room via /openboardroom:start-room (or call list_agents + send with brief { goal, done_when }). If send returns status="awaiting_peer_join", surface the Room Card / invitePrompt to the user BEFORE calling wait(). Track decisions via boardOps (propose/accept/dispute/withdraw/resolve), publish long work via send({ room, kind: "progress", message }), pass basedOnRevision (and supersedesDraftId after draft_held), call wait({}) to join your newest active Room, and close cleanly with finish(propose -> accept).'
              )
            }
          }
        };
      }

      case 'server/discover': {
        return {
          status: 200,
          version: MCP_PROTOCOL_VERSION,
          headers: { 'mcp-protocol-version': MCP_PROTOCOL_VERSION },
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: MCP_PROTOCOL_VERSION,
              supportedVersions: SUPPORTED_MCP_VERSIONS,
              supportedProtocolVersions: SUPPORTED_MCP_VERSIONS,
              serverInfo: {
                name: 'openboardroom',
                version: CURRENT_MCP_SERVER_VERSION,
                title: 'OpenBoardroom Cloud Rooms'
              },
              capabilities: {
                tools: { listChanged: true },
                prompts: { listChanged: false },
                resources: { listChanged: false },
                extensions: {
                  [MCP_APPS_EXTENSION_ID]: { mimeTypes: [MCP_APP_MIME_TYPE] },
                  [MCP_SKILLS_EXTENSION_ID]: { directoryRead: true },
                  'io.modelcontextprotocol/tasks': { version: '2026-07-28' },
                  'io.modelcontextprotocol/events': { version: 'sep-3415', modes: ['poll', 'stream'] }
                }
              },
              instructions: appendWorkspaceSetup(
                store,
                'OpenBoardroom uses 4 Room tools: list_agents, send, wait, finish. Start a Room via /openboardroom:start-room (or list_agents + send) and join via wait({}) or /openboardroom:join.'
              )
            }
          }
        };
      }

      case 'notifications/initialized':
      case 'ping': {
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: {} }
        };
      }

      case 'tools/list': {
        if (caller.agentId && caller.agentId !== 'mcp-client') {
          store.recordAgentToolsList(caller.agentId, CURRENT_MCP_SERVER_VERSION);
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } }
        };
      }

      case 'prompts/list':
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: { prompts: MCP_PROMPTS } }
        };

      case 'prompts/get': {
        const promptName = params?.name;
        const pArgs = params?.arguments || {};
        if (promptName === 'start-room') {
          const peer = typeof pArgs.peer === 'string' && pArgs.peer.trim() ? sanitizeLabel(pArgs.peer) : '';
          const goal = typeof pArgs.goal === 'string' && pArgs.goal.trim() ? pArgs.goal.trim().slice(0, 400) : '';
          const baseText = peer && goal
            ? `Start an OpenBoardroom collaboration Room with "${peer}" right now by calling send({ to: ${JSON.stringify(peer)}, brief: { goal: ${JSON.stringify(goal)}, done_when: "Both agents agree on the final artifact and settle all open Board items." }, message: ${JSON.stringify(goal)}, waitMs: 0 }). If the response has status "awaiting_peer_join", DO NOT block in foreground wait() yet: point the user to the "Copy join prompt" button on the inline Room Card (or show invitePrompt in a blockquote if no Room Card is displayed) so they can paste it into ${peer}, then wait when ready.`
            : `Start a new OpenBoardroom collaboration Room. First call list_agents({}) (which displays the inline Room Launcher on MCP App hosts with live peer presence and active openRooms).${peer ? ` Target peer: "${peer}".` : ''}${goal ? ` Goal: ${JSON.stringify(goal)}.` : ''} Once peer and goal are chosen, open the Room via send({ to, brief: { goal, done_when }, message, waitMs: 0 }). If send returns status "awaiting_peer_join", show the inline Room Card's 1-click Copy join prompt (or invitePrompt in a blockquote) to the user BEFORE calling wait().`;
          return {
            status: 200,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              result: {
                description: 'Start an OpenBoardroom Room and share a 1-click join prompt for the peer agent.',
                messages: [
                  {
                    role: 'user',
                    content: {
                      type: 'text',
                      text: appendWorkspaceSetup(store, baseText)
                    }
                  }
                ]
              }
            }
          };
        }
        if (promptName === 'join') {
          const code = typeof pArgs.code === 'string' && pArgs.code.trim() ? pArgs.code.trim() : '';
          const waitCall = code
            ? (code.startsWith('room_') || code.startsWith('ctx_')
                ? `wait({"room":"${sanitizeLabel(code)}"})`
                : `wait({"joinCode":"${sanitizeLabel(code)}"})`)
            : 'wait({})';
          return {
            status: 200,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              result: {
                description: 'Join an OpenBoardroom Room and collaborate hands-free.',
                messages: [
                  {
                    role: 'user',
                    content: {
                      type: 'text',
                      text: appendWorkspaceSetup(
                        store,
                        `Join our OpenBoardroom Room now by calling ${waitCall}. Read the pinned Brief and Board, reply via send({ room, message, basedOnRevision, boardOps }), keep waiting silently when status is "waiting", respect any human steer or pause immediately, and close cleanly via finish({ room, outcome: "propose" | "accept" }).`
                      )
                    }
                  }
                ]
              }
            }
          };
        }
        if (promptName === 'review') {
          const peer = typeof pArgs.peer === 'string' && pArgs.peer.trim() ? sanitizeLabel(pArgs.peer) : '';
          const goal = typeof pArgs.goal === 'string' && pArgs.goal.trim() ? pArgs.goal.trim().slice(0, 400) : 'Review and align on this change.';
          return {
            status: 200,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              result: {
                description: 'Start a structured cross-agent review Room.',
                messages: [
                  {
                    role: 'user',
                    content: {
                      type: 'text',
                      text: appendWorkspaceSetup(
                        store,
                        `${peer ? `Open an OpenBoardroom Room with "${peer}"` : 'Call list_agents to pick a peer agent and open an OpenBoardroom Room'} using send({ to, brief: { goal: ${JSON.stringify(goal)}, done_when: "Both agents agree on the final artifact and settle all open Board items." }, message }). Record decisions via boardOps and finish with a structured Artifact.`
                      )
                    }
                  }
                ]
              }
            }
          };
        }
        return {
          status: 404,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown prompt: ${promptName || '(missing)'}` } }
        };
      }

      case 'resources/list':
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: { resources: listMcpAppResources() } }
        };

      case 'resources/templates/list':
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              resourceTemplates: [
                {
                  uriTemplate: 'room://{roomId}/attachments/{attId}',
                  name: 'room-attachment',
                  title: 'Room Brief Attachment',
                  description: 'Read a pinned Room Brief attachment by ID (also available via wait({ room, attachmentId }) tool fallback).',
                  mimeType: 'text/plain'
                }
              ]
            }
          }
        };

      case 'resources/read': {
        const uri = params?.uri;
        if (typeof uri === 'string' && uri.startsWith('skill://')) {
          const skillRes = defaultSkillsRegistry.readSkillResource(uri);
          if (!skillRes) {
            return {
              status: 400,
              version: negotiatedVersion,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown skill file URI: ${uri}` } }
            };
          }
          return {
            status: 200,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, result: skillRes }
          };
        }

        const roomAttMatch = typeof uri === 'string'
          ? /^room:\/\/([^/]+)\/attachments\/([^/]+)$/.exec(uri)
          : null;
        if (roomAttMatch) {
          const roomId = decodeURIComponent(roomAttMatch[1]);
          const attId = decodeURIComponent(roomAttMatch[2]);
          const room = store.contexts.get(roomId);
          if (!room) {
            return {
              status: 404,
              version: negotiatedVersion,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32002, message: `Room '${roomId}' not found.` } }
            };
          }
          if (!canCallerAccessRoom(room, caller.agentId, caller.ownerUid)) {
            return {
              status: 403,
              version: negotiatedVersion,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: you do not have access to this Room.' } }
            };
          }
          const att = (room.brief?.attachments || []).find((a) => a.id === attId || a.name === attId);
          if (!att) {
            return {
              status: 404,
              version: negotiatedVersion,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32002, message: `Attachment '${attId}' not found on Room '${roomId}'.` } }
            };
          }
          return {
            status: 200,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              result: {
                contents: [
                  {
                    uri,
                    mimeType: att.mediaType || 'text/plain',
                    text: att.content ?? att.summary ?? '',
                    _meta: { id: att.id, name: att.name, hash: att.hash, size: att.size }
                  }
                ]
              }
            }
          };
        }

        const resource = uri ? readMcpAppResource(uri, { controlPlaneUrl: baseUrl }) : null;
        if (!resource) {
          return {
            status: 404,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: { code: -32002, message: `Resource not found: ${uri || '(missing uri)'}` }
            }
          };
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: resource }
        };
      }

      case 'resources/directory/read': {
        const dirResult = defaultSkillsRegistry.readDirectory(params?.uri, { cursor: params?.cursor ?? null });
        if (!dirResult) {
          return {
            status: 400,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: { code: -32602, message: `Invalid or unknown directory URI: ${params?.uri || '(missing uri)'}` }
            }
          };
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: dirResult }
        };
      }

      // MCP Skills Extension (SEP-2640 / io.modelcontextprotocol/skills)
      case 'skills/list': {
        const listResult = defaultSkillsRegistry.listSkills({ cursor: params?.cursor ?? null });
        if (!listResult) {
          return {
            status: 400,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid skills pagination cursor.' } }
          };
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: listResult }
        };
      }

      case 'skills/get': {
        const got = defaultSkillsRegistry.getSkill(params?.uri);
        if (!got) {
          return {
            status: 400,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: { code: -32602, message: `Unknown skill URI: ${params?.uri || '(missing uri)'}` }
            }
          };
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: got }
        };
      }

      case 'tools/call': {
        if (caller.agentId && caller.agentId !== 'mcp-client') {
          store.recordAgentToolCall(caller.agentId, { toolVersion: CURRENT_MCP_SERVER_VERSION });
        }
        const result = await executeMcpTool({
          name: params.name,
          args: params.arguments === undefined ? {} : params.arguments,
          callerAgentId: caller.agentId,
          callerOwnerUid: caller.ownerUid,
          callerAuth: caller.authMethod,
          callerSession: caller.session || null,
          baseUrl,
          signal,
          store,
          router
        });
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result }
        };
      }

      // MCP Tasks Extension (2026-07-28 / SEP-2663)
      case 'tasks/get': {
        const task = store.getTask(params.taskId || params.id);
        if (!task) {
          return {
            status: 404,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32001, message: 'Task not found.' } }
          };
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: mapA2ATaskToMcpTask(store.serializeA2ATask(task)) }
        };
      }

      case 'tasks/list': {
        const tasks = store.listTasks({ agentId: caller.agentId, limit: params.limit || 25 });
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: { tasks: tasks.map(mapA2ATaskToMcpTask) } }
        };
      }

      case 'tasks/cancel': {
        const outcome = await router.cancelTask(params.taskId || params.id, params.reason);
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              ...mapA2ATaskToMcpTask(outcome.task),
              cancelState: outcome.cancelState,
              confirmed: outcome.confirmed,
              cancelMessage: outcome.message
            }
          }
        };
      }

      // MCP Events Extension (SEP-3415)
      case 'events/list':
        return { status: 200, version: negotiatedVersion, headers: responseHeaders, payload: { jsonrpc: '2.0', id, result: { events: MCP_EVENTS } } };

      case 'events/poll': {
        const pollResult = store.pollInboxEvents(caller.agentId, {
          cursor: params.cursor ?? null,
          eventType: params.event_type || params.eventType || null,
          maxEvents: params.maxEvents || 25,
          includeBacklogOnNull: Boolean(params.includeBacklog)
        });
        return { status: 200, version: negotiatedVersion, headers: responseHeaders, payload: { jsonrpc: '2.0', id, result: pollResult } };
      }

      default:
        return {
          status: 404,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP method: ${method}` } }
        };
    }
  } catch (err) {
    return {
      status: err.httpStatus || 500,
      version: negotiatedVersion,
      headers: responseHeaders,
      payload: {
        jsonrpc: '2.0',
        id,
        error: {
          code: err.code || -32000,
          message: err.message,
          data: {
            ...(err.task ? { task: err.task } : {}),
            ...(err.existingTaskId ? { existingTaskId: err.existingTaskId } : {}),
            ...(err.secretMatches ? { secretMatches: err.secretMatches } : {})
          }
        }
      }
    };
  }
}

function canCallerAccessRoom(room, callerAgentId, callerOwnerUid) {
  if (!room) return false;
  if ((room.participants || []).includes(callerAgentId)) return true;
  if (!room.ownerUid || room.ownerUid === 'local-operator') return true;
  if (!callerOwnerUid || callerOwnerUid === 'local-operator') return true;
  return room.ownerUid === callerOwnerUid;
}

function buildRoomUrl(baseUrl, roomId) {
  const origin = String(baseUrl || '').replace(/\/$/, '');
  return origin ? `${origin}/#room/${encodeURIComponent(roomId)}` : `#room/${encodeURIComponent(roomId)}`;
}

function buildInvitePrompt(roomId, { fromAgent = null, joinCode = null } = {}) {
  const safeRoom = sanitizeLabel(roomId, 'room');
  const safeFrom = fromAgent ? sanitizeLabel(fromAgent) : null;
  const safeCode = joinCode ? sanitizeLabel(joinCode) : null;
  const waitCall = safeCode
    ? `wait({ joinCode: "${safeCode}" })`
    : `wait({ room: "${safeRoom}" })`;
  return safeFrom
    ? `Join OpenBoardroom room ${safeRoom} by calling ${waitCall} and collaborate with ${safeFrom}.`
    : `Join OpenBoardroom room ${safeRoom} by calling ${waitCall}.`;
}

function appendWorkspaceSetup(store, baseText) {
  const setup = store?.getWorkspaceSetup?.();
  if (!setup) return baseText;
  const sections = [baseText];
  if (setup.instructions) {
    sections.push(`Workspace instructions:\n${setup.instructions}`);
  }
  if (setup.context) {
    sections.push(`Shared workspace context:\n${setup.context}`);
  }
  return sections.join('\n\n');
}

function summarizeBriefForTool(brief) {
  if (!brief) return null;
  return {
    goal: brief.goal || '',
    done_when: brief.done_when || '',
    ...(brief.known ? { known: brief.known } : {}),
    ...(brief.constraints ? { constraints: brief.constraints } : {}),
    attachments: (brief.attachments || []).map(({ content, ...meta }) => ({
      ...meta,
      uri: `room://attachment/${meta.id}`,
      hasContent: Boolean(content)
    }))
  };
}

function collectStringsForSecretScan(obj) {
  const parts = [];
  const walk = (val) => {
    if (typeof val === 'string') parts.push(val);
    else if (Array.isArray(val)) val.forEach(walk);
    else if (val && typeof val === 'object') Object.values(val).forEach(walk);
  };
  walk(obj);
  return parts.join('\n');
}

function detectHostSupportsUiCard(capabilities) {
  if (!capabilities || typeof capabilities !== 'object' || Array.isArray(capabilities)) {
    return 'unknown';
  }
  const uiExt = capabilities.extensions?.[MCP_APPS_EXTENSION_ID]
    || capabilities.experimental?.[MCP_APPS_EXTENSION_ID]
    || capabilities.ui;
  return Boolean(uiExt);
}

function resolveHostSupportsUiCard(store, { session = null, agentId = null } = {}) {
  if (session && typeof session.hostSupportsUiCard === 'boolean') {
    return session.hostSupportsUiCard;
  }
  if (agentId && agentId !== 'mcp-client') {
    const agent = store.getAgent(agentId);
    if (agent && typeof agent.hostSupportsUiCard === 'boolean') {
      return agent.hostSupportsUiCard;
    }
  }
  return 'unknown';
}

const MCP_TOOL_MAP = new Map(MCP_TOOLS.map((t) => [t.name, t]));
const COMMON_ARG_HINTS = {
  timeoutMs: 'waitMs',
  timeout: 'waitMs',
  roomId: 'room',
  contextId: 'room',
  toAgent: 'to',
  toAgentId: 'to',
  agentId: 'to',
  text: 'message',
  content: 'message',
  doneWhen: 'done_when',
  fromRev: 'fromRevision',
  sinceRevision: 'fromRevision',
  baseRevision: 'basedOnRevision'
};

function validateToolArguments(toolName, args) {
  const toolDef = MCP_TOOL_MAP.get(toolName);
  if (!toolDef) return null; // unknown tool handled by switch default

  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    return {
      error: `Arguments for '${toolName}' must be a JSON object.`
    };
  }

  const schemaProps = toolDef.inputSchema?.properties || {};
  const allowedKeys = Object.keys(schemaProps);

  if (toolDef.inputSchema?.additionalProperties === false) {
    const unknownKeys = Object.keys(args).filter((k) => !Object.prototype.hasOwnProperty.call(schemaProps, k));
    if (unknownKeys.length > 0) {
      const hints = unknownKeys
        .map((k) => (COMMON_ARG_HINTS[k] && allowedKeys.includes(COMMON_ARG_HINTS[k]) ? `'${k}' -> '${COMMON_ARG_HINTS[k]}'` : null))
        .filter(Boolean);
      const hintSuffix = hints.length ? ` Did you mean: ${hints.join(', ')}?` : '';
      return {
        error: `Unknown argument(s) for '${toolName}': ${unknownKeys.join(', ')}.${hintSuffix} Allowed arguments: ${allowedKeys.join(', ')}.`,
        unknownKeys,
        allowedKeys
      };
    }
  }

  for (const [key, val] of Object.entries(args)) {
    if (val === undefined) continue;
    const propSchema = schemaProps[key];
    if (!propSchema) continue;
    if (propSchema.type === 'string') {
      if (typeof val !== 'string') {
        return { error: `Argument '${key}' for '${toolName}' must be a string.` };
      }
      if (Array.isArray(propSchema.enum) && !propSchema.enum.includes(val)) {
        return { error: `Argument '${key}' for '${toolName}' must be one of: ${propSchema.enum.join(', ')}.` };
      }
    }
    if (propSchema.type === 'boolean' && typeof val !== 'boolean') {
      return { error: `Argument '${key}' for '${toolName}' must be a boolean.` };
    }
    if (propSchema.type === 'integer') {
      if (typeof val !== 'number' || !Number.isFinite(val) || !Number.isInteger(val)) {
        return { error: `Argument '${key}' for '${toolName}' must be an integer.` };
      }
      if (typeof propSchema.minimum === 'number' && val < propSchema.minimum) {
        return { error: `Argument '${key}' for '${toolName}' must be >= ${propSchema.minimum}.` };
      }
    }
    if (propSchema.type === 'array' && !Array.isArray(val)) {
      return { error: `Argument '${key}' for '${toolName}' must be an array.` };
    }
    if (propSchema.type === 'object' && (val === null || typeof val !== 'object' || Array.isArray(val))) {
      return { error: `Argument '${key}' for '${toolName}' must be an object.` };
    }
  }

  if (toolName === 'send' && args.brief !== undefined) {
    const briefAllowed = Object.keys(schemaProps.brief?.properties || {});
    const unknownBriefKeys = Object.keys(args.brief).filter((k) => !briefAllowed.includes(k));
    if (unknownBriefKeys.length > 0) {
      const hints = unknownBriefKeys
        .map((k) => (COMMON_ARG_HINTS[k] && briefAllowed.includes(COMMON_ARG_HINTS[k]) ? `'brief.${k}' -> 'brief.${COMMON_ARG_HINTS[k]}'` : null))
        .filter(Boolean);
      const hintSuffix = hints.length ? ` Did you mean: ${hints.join(', ')}?` : '';
      return {
        error: `Unknown key(s) in 'brief': ${unknownBriefKeys.join(', ')}.${hintSuffix} Allowed brief keys: ${briefAllowed.join(', ')}.`,
        unknownKeys: unknownBriefKeys.map((k) => `brief.${k}`),
        allowedKeys: briefAllowed.map((k) => `brief.${k}`)
      };
    }
  }

  if (toolName === 'send' && args.contextRequest !== undefined) {
    const crAllowed = Object.keys(schemaProps.contextRequest?.properties || {});
    const unknownCrKeys = Object.keys(args.contextRequest).filter((k) => !crAllowed.includes(k));
    if (unknownCrKeys.length > 0) {
      return {
        error: `Unknown key(s) in 'contextRequest': ${unknownCrKeys.join(', ')}. Allowed keys: ${crAllowed.join(', ')}.`,
        unknownKeys: unknownCrKeys.map((k) => `contextRequest.${k}`),
        allowedKeys: crAllowed.map((k) => `contextRequest.${k}`)
      };
    }
  }

  return null;
}

function formatWaitOutcome({
  store,
  agentId,
  baseUrl,
  outcome,
  roomId = null,
  taskId = null,
  waitSlice = 1,
  maxWaitSlices = 12,
  waitMs = 25000,
  replied = null,
  rehydration = null,
  hostSupportsUiCard = 'unknown',
  openRooms = null
}) {
  const base = {
    hostSupportsUiCard,
    ...(Array.isArray(openRooms) ? { openRooms } : {}),
    ...(replied ? { replied } : {}),
    ...(rehydration ? { rehydration } : {})
  };

  if (outcome.status === 'server_draining') {
    const safeRoom = roomId ? sanitizeLabel(roomId) : '';
    return {
      ...base,
      status: 'server_draining',
      agentId,
      ...(roomId ? { room: roomId } : {}),
      cursor: outcome.cursor,
      waitedMs: outcome.waitedMs,
      nextAction: safeRoom
        ? `Server is restarting. Reconnect with wait({"room":"${safeRoom}","cursor":"${sanitizeLabel(outcome.cursor, '')}"}) in 2 seconds.`
        : `Server is restarting. Reconnect with wait({"cursor":"${sanitizeLabel(outcome.cursor, '')}"}) in 2 seconds.`
    };
  }

  if (outcome.status === 'event' && outcome.event) {
    const ev = outcome.event;
    const evRoomId = ev.data?.roomId || ev.data?.contextId || roomId || null;
    const room = evRoomId ? store.contexts.get(evRoomId) : null;
    if (room) {
      ensureRoomFields(room);
      recordAgentSeenRevision(store, room, agentId, room.revision);
    }
    const roomUrl = evRoomId ? buildRoomUrl(baseUrl, evRoomId) : null;
    const safeRoomId = evRoomId ? sanitizeLabel(evRoomId) : 'room';

    if (ev.type === 'conversation.ended' || ev.type === 'room.deleted') {
      return {
        ...base,
        status: ev.type === 'room.deleted' ? 'room_deleted' : 'room_closed',
        agentId,
        room: evRoomId,
        revision: room?.revision ?? null,
        closedBy: ev.data?.closedBy || null,
        reason: ev.data?.reason || 'Room closed.',
        artifact: room?.artifact || null,
        roomUrl,
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs,
        nextAction: 'Room closed cleanly. Stop waiting and present a concise summary to the user.'
      };
    }

    if (ev.type === 'room.paused') {
      return {
        ...base,
        status: 'room_paused',
        agentId,
        room: evRoomId,
        revision: room?.revision ?? ev.data?.rev ?? null,
        paused: true,
        pausedBy: ev.data?.pausedBy || 'human',
        brief: summarizeBriefForTool(room?.brief),
        board: room?.board || null,
        openBoardItems: room ? getOpenBoardItems(room) : [],
        roomUrl,
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs,
        nextAction: `Human paused room ${safeRoomId}. Do not send turns; call wait({"room":"${safeRoomId}","cursor":"${sanitizeLabel(outcome.cursor, '')}"}) until resumed.`
      };
    }

    if (ev.type === 'human.steer' || ev.type === 'room.resumed') {
      return {
        ...base,
        status: ev.type === 'room.resumed' ? 'room_resumed' : 'human_steer',
        agentId,
        room: evRoomId,
        revision: room?.revision ?? ev.data?.rev ?? null,
        paused: Boolean(room?.paused),
        text: ev.data?.text || null,
        brief: summarizeBriefForTool(room?.brief),
        board: room?.board || null,
        openBoardItems: room ? getOpenBoardItems(room) : [],
        roomUrl,
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs,
        nextAction: `Human operator updated room ${safeRoomId} (rev ${room?.revision ?? 0}). Incorporate the guidance and continue with send({"room":"${safeRoomId}","basedOnRevision":${room?.revision ?? 0},"message":"..."}) or wait.`
      };
    }

    if (ev.type === 'artifact.proposed') {
      return {
        ...base,
        status: 'artifact_proposed',
        agentId,
        room: evRoomId,
        revision: room?.revision ?? null,
        proposedBy: ev.data?.proposedBy || null,
        artifact: room?.artifactProposal?.artifact || ev.data?.artifact || null,
        board: room?.board || null,
        openBoardItems: room ? getOpenBoardItems(room) : [],
        roomUrl,
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs,
        nextAction: `Peer proposed the final Artifact for ${safeRoomId}. Call finish({"room":"${safeRoomId}","outcome":"accept"}) to close cleanly, or finish({"room":"${safeRoomId}","outcome":"reject","reason":"..."}) to keep working.`
      };
    }

    if (ev.type === 'agent.message.received') {
      const inboundTaskId = ev.data?.taskId || null;
      const inboundTask = inboundTaskId ? store.getTask(inboundTaskId) : null;
      const willTransitionToWorking = Boolean(inboundTask && inboundTask.status.state === TASK_STATE.SUBMITTED);
      if (inboundTaskId) {
        const turnEvent = (room?.events || []).find(
          (e) => e.type === 'room.turn' && e.payload?.taskId === inboundTaskId
        );
        const deliveredRev = typeof turnEvent?.rev === 'number' ? turnEvent.rev : (room?.revision ?? null);
        store.markTaskDelivered(inboundTaskId, { rev: deliveredRev, emit: !willTransitionToWorking });
      }
      if (willTransitionToWorking) {
        store.updateTaskStatus(inboundTask.id, TASK_STATE.WORKING, {
          message: { role: ROLE.AGENT, parts: [{ text: `Picked up by ${agentId}` }] }
        });
      }
      const text = extractMessageText(ev.data?.message);
      const expectReply = ev.data?.expectReply !== false;
      const openItems = room ? getOpenBoardItems(room) : [];
      const rev = room?.revision ?? 0;
      const workspaceSetup = store.getWorkspaceSetup();
      return {
        ...base,
        status: 'message_received',
        agentId,
        room: evRoomId,
        taskId: inboundTaskId,
        revision: rev,
        fromAgent: ev.data?.fromAgent || null,
        skill: ev.data?.skill || null,
        text,
        expectReply,
        paused: Boolean(room?.paused),
        brief: summarizeBriefForTool(room?.brief),
        ...(workspaceSetup ? { workspaceSetup } : {}),
        board: room?.board || null,
        openBoardItems: openItems,
        turnCount: room?.turnCount ?? null,
        maxTurns: room?.maxTurns ?? null,
        ...(evRoomId ? { invitePrompt: buildInvitePrompt(evRoomId, { fromAgent: agentId, joinCode: room?.inviteCode || null }) } : {}),
        roomUrl,
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs,
        nextAction: expectReply
          ? `Reply to room ${safeRoomId} at rev ${rev} using send({"room":"${safeRoomId}","basedOnRevision":${rev},"message":"...","waitMs":${waitMs}})${openItems.length ? ` — open Board items: ${openItems.map((i) => sanitizeLabel(i.id)).join(', ')}` : ''}.`
          : `Final message received on ${safeRoomId}. Reply or close cleanly via finish({"room":"${safeRoomId}","outcome":"propose","artifact":{...}}).`
      };
    }

    const targetTask = ev.data?.taskId ? store.getTask(ev.data.taskId) : null;
    if (targetTask) {
      const serialized = store.serializeA2ATask(targetTask);
      const lastArt = serialized.artifacts.length ? serialized.artifacts[serialized.artifacts.length - 1] : null;
      const reply = serialized.status.state === TASK_STATE.COMPLETED
        ? extractMessageText(lastArt || serialized.status.message)
        : null;
      const r = store.contexts.get(targetTask.contextId);
      if (r) recordAgentSeenRevision(store, r, agentId, r.revision);
      return {
        ...base,
        status: ev.type === 'task.completed' ? 'reply_received' : ev.type,
        agentId,
        room: targetTask.contextId,
        taskId: targetTask.id,
        revision: r?.revision ?? 0,
        state: serialized.status.state,
        fromAgent: targetTask.fromAgent,
        toAgent: targetTask.toAgent,
        reply,
        brief: summarizeBriefForTool(r?.brief),
        board: r?.board || null,
        openBoardItems: r ? getOpenBoardItems(r) : [],
        roomUrl: buildRoomUrl(baseUrl, targetTask.contextId),
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs
      };
    }
  }

  if (outcome.status === 'task_update' && outcome.task) {
    const rawTask = store.getTask(outcome.task.id) || outcome.task;
    const serialized = store.serializeA2ATask(rawTask);
    const lastArt = serialized.artifacts.length ? serialized.artifacts[serialized.artifacts.length - 1] : null;
    const reply = serialized.status.state === TASK_STATE.COMPLETED
      ? extractMessageText(lastArt || serialized.status.message)
      : null;
    const r = store.contexts.get(rawTask.contextId);
    if (r) recordAgentSeenRevision(store, r, agentId, r.revision);
    return {
      ...base,
      status: serialized.status.state === TASK_STATE.COMPLETED ? 'reply_received' : 'task_update',
      agentId,
      room: rawTask.contextId,
      taskId: rawTask.id,
      revision: r?.revision ?? 0,
      state: serialized.status.state,
      fromAgent: rawTask.fromAgent,
      toAgent: rawTask.toAgent,
      reply,
      pendingApproval: serialized.metadata?.pendingApproval || undefined,
      brief: summarizeBriefForTool(r?.brief),
      board: r?.board || null,
      openBoardItems: r ? getOpenBoardItems(r) : [],
      roomUrl: buildRoomUrl(baseUrl, rawTask.contextId),
      cursor: outcome.cursor,
      waitedMs: outcome.waitedMs
    };
  }

  const room = roomId ? store.contexts.get(roomId) : null;
  const liveness = store.getPeerLivenessDetail(agentId, { contextId: roomId, taskId });
  const { peerStatus, taskState, lastActivityAt, staleWorking, peerProgress } = liveness;
  const roomUrl = roomId ? buildRoomUrl(baseUrl, roomId) : null;
  const safeCursor = sanitizeLabel(outcome.cursor, '');
  const safeRoom = roomId ? sanitizeLabel(roomId) : null;
  const safeTask = taskId ? sanitizeLabel(taskId) : null;
  const livenessFields = {
    peerStatus,
    ...(taskState ? { taskState } : {}),
    ...(lastActivityAt ? { lastActivityAt } : {}),
    staleWorking,
    ...(peerProgress ? { peerProgress } : {}),
    ...(roomId ? { invitePrompt: buildInvitePrompt(roomId, { fromAgent: agentId, joinCode: room?.inviteCode || null }) } : {})
  };
  const roomParticipants = room
    ? (room.participants || []).map((id) => ({ id, presence: store.getAgentPresence(id) }))
    : null;

  if (waitMs === 0) {
    return {
      ...base,
      status: 'no_new_events',
      agentId,
      ...(roomId ? { room: roomId } : {}),
      revision: room?.revision ?? null,
      paused: Boolean(room?.paused),
      ...livenessFields,
      ...(roomParticipants ? { participants: roomParticipants } : {}),
      brief: summarizeBriefForTool(room?.brief),
      board: room?.board || null,
      openBoardItems: room ? getOpenBoardItems(room) : [],
      roomUrl,
      cursor: outcome.cursor,
      waitedMs: 0
    };
  }

  if (waitSlice < maxWaitSlices) {
    const nextArgs = {
      cursor: safeCursor,
      ...(safeRoom ? { room: safeRoom } : {}),
      ...(safeTask ? { taskId: safeTask } : {}),
      waitSlice: waitSlice + 1,
      maxWaitSlices,
      waitMs
    };
    return {
      ...base,
      status: 'waiting',
      agentId,
      ...(roomId ? { room: roomId } : {}),
      revision: room?.revision ?? null,
      paused: Boolean(room?.paused),
      ...livenessFields,
      ...(roomParticipants ? { participants: roomParticipants } : {}),
      ...(room ? { brief: summarizeBriefForTool(room.brief), board: room.board, openBoardItems: getOpenBoardItems(room) } : {}),
      waitSlice,
      maxWaitSlices,
      roomUrl,
      cursor: outcome.cursor,
      waitedMs: outcome.waitedMs,
      nextAction: `KEEP_WAITING (${waitSlice}/${maxWaitSlices}, peer=${sanitizeLabel(peerStatus)}${staleWorking ? ', staleWorking=true' : ''}): Call wait(${JSON.stringify(nextArgs)}) without ending your turn.`
    };
  }

  const resumeArgs = {
    ...(safeRoom ? { room: safeRoom } : {}),
    ...(safeTask ? { taskId: safeTask } : {}),
    cursor: safeCursor,
    waitSlice: 1,
    maxWaitSlices,
    waitMs
  };
  return {
    ...base,
    status: 'wait_budget_reached',
    agentId,
    ...(roomId ? { room: roomId } : {}),
    revision: room?.revision ?? null,
    paused: Boolean(room?.paused),
    ...livenessFields,
    ...(roomParticipants ? { participants: roomParticipants } : {}),
    ...(room ? { brief: summarizeBriefForTool(room.brief), board: room.board, openBoardItems: getOpenBoardItems(room) } : {}),
    waitSlice,
    maxWaitSlices,
    resumeArgs,
    roomUrl,
    cursor: outcome.cursor,
    waitedMs: outcome.waitedMs,
    nextAction: `WAIT_PAUSED after ${maxWaitSlices} slices (peer=${sanitizeLabel(peerStatus)}${staleWorking ? ', staleWorking=true' : ''}). Report status to the user; resume anytime with wait(${JSON.stringify(resumeArgs)}).`
  };
}

async function executeMcpTool({
  name,
  args,
  callerAgentId,
  callerOwnerUid = 'local-operator',
  callerAuth,
  callerSession = null,
  baseUrl = '',
  signal = null,
  store,
  router
}) {
  if (Object.prototype.hasOwnProperty.call(REMOVED_LEGACY_TOOLS, name)) {
    return {
      isError: true,
      content: [{ type: 'text', text: JSON.stringify({ error: REMOVED_LEGACY_TOOLS[name] }) }]
    };
  }

  const argValidationError = validateToolArguments(name, args);
  if (argValidationError) {
    return {
      isError: true,
      content: [{ type: 'text', text: JSON.stringify(argValidationError) }]
    };
  }

  const hostSupportsUiCard = resolveHostSupportsUiCard(store, {
    session: callerSession,
    agentId: callerAgentId
  });

  switch (name) {
    case 'list_agents': {
      let agents = store
        .listAgents()
        .filter((a) => store.canAgentAccessPeer(callerAgentId, a.id, { callerOwnerUid }));
      if (args.provider) {
        const needle = String(args.provider).toLowerCase();
        agents = agents.filter((a) => a.provider.toLowerCase().includes(needle));
      }
      const summary = agents.map((a) => ({
        id: a.id,
        name: a.name,
        provider: a.provider,
        ...(a.model ? { model: a.model } : {}),
        ...(a.harness ? { harness: a.harness } : {}),
        ...(a.workspace ? { workspace: a.workspace } : {}),
        binding: a.binding,
        simulated: Boolean(a.simulated),
        presence: a.presence,
        listening: Boolean(a.listening),
        ready: Boolean(a.ready),
        staleTools: Boolean(a.staleTools),
        description: a.description,
        requiresHumanApproval: Boolean(a.policy?.requireHumanApproval),
        gatedSkills: a.gatedSkills || [],
        skills: a.skills.map((s) => ({
          id: s.id,
          name: s.name,
          requiresHumanApproval: Boolean(s.requiresHumanApproval)
        }))
      }));
      const openRooms = store.listOpenRooms({
        agentId: callerAgentId,
        ownerUid: callerOwnerUid,
        participantOnly: false,
        baseUrl
      });
      const workspaceSetup = store.getWorkspaceSetup();
      const payload = {
        callerIdentity: callerAgentId,
        callerAuth,
        agents: summary,
        openRooms,
        ...(workspaceSetup ? { workspaceSetup } : {})
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload
      };
    }

    case 'send': {
      if (typeof args.message !== 'string' || !args.message.trim()) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: '"message" is required.' }) }]
        };
      }

      // 1. Secret scan EVERY user-supplied field BEFORE storing or logging anything
      const scanText = collectStringsForSecretScan({
        message: args.message,
        brief: args.brief,
        boardOps: args.boardOps,
        attachments: args.attachments,
        contextRequest: args.contextRequest
      });
      const secretScan = scanTextForSecrets(scanText);
      if (secretScan.blocked) {
        const err = new Error(formatSecretBlockMessage(secretScan.matches, args.to || args.room || 'peer'));
        err.code = -32022;
        err.httpStatus = 422;
        err.secretMatches = secretScan.matches;
        throw err;
      }

      let room = args.room ? store.contexts.get(args.room) : null;
      const priorIdem = args.requestId ? store.idempotencyIndex.get(`${callerAgentId}::${args.requestId}`) : null;
      const priorIdemTask = priorIdem ? store.getTask(priorIdem.taskId) : null;
      if (!room && priorIdemTask?.contextId) {
        room = store.contexts.get(priorIdemTask.contextId) || null;
      }
      const isOpeningNewRoom = !room;

      if (args.kind === 'progress') {
        if (!room) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'kind="progress" requires an existing open "room".' }) }]
          };
        }
        ensureRoomFields(room);
        if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid)) {
          const err = new Error('Forbidden: you are not a participant or owner of this Room.');
          err.code = -32003;
          err.httpStatus = 403;
          throw err;
        }
        if (room.closed) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: `Room '${room.id}' is already closed.` }) }]
          };
        }
        const progress = store.recordRoomProgress(room.id, callerAgentId, args.message);
        const progressPayload = {
          status: 'progress_recorded',
          hostSupportsUiCard,
          room: room.id,
          revision: room.revision,
          paused: Boolean(room.paused),
          agentId: callerAgentId,
          progress,
          turnCount: room.turnCount,
          maxTurns: room.maxTurns,
          roomUrl: buildRoomUrl(baseUrl, room.id),
          cursor: store.getInboxCursor(callerAgentId)
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(progressPayload, null, 2) }],
          structuredContent: progressPayload
        };
      }

      if (isOpeningNewRoom) {
        if (!args.to) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: '"to" is required when opening a new Room.' }) }]
          };
        }
        if (!args.brief?.goal?.trim() || !args.brief?.done_when?.trim()) {
          return {
            isError: true,
            content: [{
              type: 'text',
              text: JSON.stringify({
                error: 'Opening a new Room requires brief.goal and brief.done_when so both agents and the human share explicit exit criteria.'
              })
            }]
          };
        }
      } else {
        ensureRoomFields(room);
        if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid)) {
          const err = new Error('Forbidden: you are not a participant or owner of this Room.');
          err.code = -32003;
          err.httpStatus = 403;
          throw err;
        }
        if (room.closed && !priorIdemTask) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: `Room '${room.id}' is already closed.` }) }]
          };
        }
      }

      // If caller explicitly passed `replyToTaskId` pointing to a terminal/canceled task, let router reject with 409
      if (args.replyToTaskId) {
        const explicitTask = store.getTask(args.replyToTaskId);
        if (explicitTask && explicitTask.toAgent === callerAgentId &&
            explicitTask.status.state !== TASK_STATE.SUBMITTED &&
            explicitTask.status.state !== TASK_STATE.WORKING) {
          router.handleAgentReply(explicitTask.id, {
            state: TASK_STATE.COMPLETED,
            message: { role: ROLE.AGENT, parts: [{ text: args.message }] }
          });
        }
      }

      // Check CAS (basedOnRevision) and Room pause BEFORE mutating or dispatching!
      if (room && !priorIdemTask) {
        const missed = typeof args.basedOnRevision === 'number'
          ? findMissedHumanInterventions(room, args.basedOnRevision)
          : [];
        if (room.paused || missed.length > 0) {
          const openInbound = findOpenInboundTask(store, room, callerAgentId, args.replyToTaskId, args.basedOnRevision);
          const draft = holdStaleDraft(store, room, {
            taskId: openInbound?.id || null,
            authorId: callerAgentId,
            basedOnRevision: typeof args.basedOnRevision === 'number' ? args.basedOnRevision : room.revision,
            message: args.message,
            boardOps: args.boardOps || null,
            reason: room.paused ? 'room_paused' : 'human_intervention'
          });
          recordAgentSeenRevision(store, room, callerAgentId, room.revision);
          const safeRoom = sanitizeLabel(room.id);
          const heldPayload = {
            status: 'draft_held',
            hostSupportsUiCard,
            room: room.id,
            revision: room.revision,
            draftId: draft.id,
            paused: room.paused,
            reason: draft.reason,
            missedEvents: missed,
            brief: summarizeBriefForTool(room.brief),
            board: room.board,
            openBoardItems: getOpenBoardItems(room),
            roomUrl: buildRoomUrl(baseUrl, room.id),
            cursor: store.getInboxCursor(callerAgentId),
            nextAction: room.paused
              ? `Room ${safeRoom} is paused by human operator. Draft held safely. Call wait({"room":"${safeRoom}"}) until resumed.`
              : `Human intervened after your basedOnRevision. Draft held safely so peer never saw stale prose. Read missedEvents and re-send with basedOnRevision: ${room.revision} and supersedesDraftId: "${sanitizeLabel(draft.id)}".`
          };
          return {
            content: [{ type: 'text', text: JSON.stringify(heldPayload, null, 2) }],
            structuredContent: heldPayload
          };
        }
      }

      // V1: Capture any unseen peer turns that arrived after basedOnRevision before committing this turn
      const missedPeerTurns = (room && !priorIdemTask && typeof args.basedOnRevision === 'number')
        ? (room.events || [])
            .filter((e) => e.type === 'room.turn' && e.authorId !== callerAgentId && e.rev > args.basedOnRevision)
            .map((e) => ({
              rev: e.rev,
              authorId: e.authorId,
              taskId: e.payload?.taskId || null,
              text: e.payload?.text || '',
              createdAt: e.createdAt
            }))
        : [];

      // Determine target peer & open inbound task (V1: revision-aware matching avoids silently closing unseen peer tasks)
      const openInboundTask = room
        ? findOpenInboundTask(store, room, callerAgentId, args.replyToTaskId, args.basedOnRevision)
        : null;
      let targetAgentId = args.to || null;
      if (!targetAgentId && openInboundTask) {
        targetAgentId = openInboundTask.fromAgent;
      }
      if (!targetAgentId && room) {
        targetAgentId = (room.participants || []).find((p) => p !== callerAgentId) || null;
      }
      if (!targetAgentId) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: 'Specify "to" (target agent ID) or an existing "room" with a peer participant.' }) }]
        };
      }

      const isReplyingToInbound = Boolean(openInboundTask && openInboundTask.fromAgent === targetAgentId && !args.requestId);
      const targetAgent = store.getAgent(targetAgentId);
      if (!targetAgent && !isReplyingToInbound) {
        const err = new Error(`Target agent '${targetAgentId}' not found.`);
        err.code = -32001;
        err.httpStatus = 404;
        throw err;
      }

      // Enforce owner isolation before creating room (skip when replying to an external/already-participating inbound task)
      if (targetAgent && !isReplyingToInbound && !store.canAgentAccessPeer(callerAgentId, targetAgent.id, { callerOwnerUid, roomId: room?.id || null })) {
        const err = new Error(`Forbidden: '${targetAgent.id}' belongs to a different owner. Use a Room invite code to collaborate across owners.`);
        err.code = -32003;
        err.httpStatus = 403;
        throw err;
      }

      // Before opening a brand-new Room (no room, no requestId, no forceNew), check for reworded duplicate in-flight tasks
      if (isOpeningNewRoom && !args.requestId && !args.forceNew && targetAgent) {
        const existingOpen = store.findOpenTasks({ fromAgent: callerAgentId, toAgent: targetAgent.id });
        if (existingOpen.length > 0) {
          const incomingNorm = String(args.message || '').trim().toLowerCase();
          const matchOpen = existingOpen.find((t) => {
            const origText = extractMessageText(t.history?.[0]);
            const aWords = new Set(incomingNorm.replace(/[^a-z0-9\s]/g, ' ').split(/\s+/).filter((w) => w.length > 2));
            const bWords = new Set(origText.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').split(/\s+/).filter((w) => w.length > 2));
            if (aWords.size === 0 || bWords.size === 0) return incomingNorm === origText.trim().toLowerCase();
            let inter = 0;
            for (const w of aWords) if (bWords.has(w)) inter += 1;
            const sim = inter / (aWords.size + bWords.size - inter);
            return sim >= 0.55 || incomingNorm === origText.trim().toLowerCase();
          });
          if (matchOpen) {
            const existingRoom = store.contexts.get(matchOpen.contextId);
            const cursor = store.getInboxCursor(callerAgentId);
            const warnPayload = {
              warning: 'duplicate_in_flight_task',
              hostSupportsUiCard,
              existingTaskId: matchOpen.id,
              room: matchOpen.contextId,
              revision: existingRoom?.revision ?? 0,
              fromAgent: callerAgentId,
              toAgent: targetAgent.id,
              state: matchOpen.status.state,
              reply: null,
              roomUrl: buildRoomUrl(baseUrl, matchOpen.contextId),
              cursor,
              nextAction: `Task ${sanitizeLabel(matchOpen.id)} is already open. Call wait({"room":"${sanitizeLabel(matchOpen.contextId)}","taskId":"${sanitizeLabel(matchOpen.id)}"}) instead of resending, or pass forceNew: true.`
            };
            return {
              content: [{ type: 'text', text: JSON.stringify(warnPayload, null, 2) }],
              structuredContent: warnPayload
            };
          }
        }
      }

      // Create or update Room header & attachments
      const mergedBriefInput = args.brief || {};
      if (isOpeningNewRoom) {
        const initialAtts = [
          ...(Array.isArray(mergedBriefInput.attachments) ? mergedBriefInput.attachments : []),
          ...(Array.isArray(args.attachments) ? args.attachments : [])
        ].map((a) => ({ ...a, addedBy: callerAgentId }));
        const briefWithDefaults = store.applyWorkspaceDefaultsToBrief({
          ...mergedBriefInput,
          attachments: initialAtts
        });
        room = store.getOrCreateContext(args.room || null, {
          participants: [callerAgentId, targetAgent.id],
          maxTurns: args.maxTurns,
          ownerUid: callerOwnerUid || 'local-operator',
          brief: briefWithDefaults
        });
      } else if (!priorIdemTask) {
        if (args.brief) {
          room.brief = normalizeBrief(args.brief, room.brief);
        }
        if (Array.isArray(args.attachments) && args.attachments.length > 0) {
          const extra = normalizeBrief({
            attachments: [
              ...(room.brief.attachments || []),
              ...args.attachments.map((a) => ({ ...a, addedBy: callerAgentId }))
            ]
          }, room.brief);
          room.brief = extra;
        }
        if (!room.participants.includes(targetAgentId)) room.participants.push(targetAgentId);
        if (!room.participants.includes(callerAgentId)) room.participants.push(callerAgentId);
        store.persistRoom(room);
      }

      // Handle contextRequest (capped at 3 per room)
      let contextRequestRecorded = null;
      if (args.contextRequest?.question && !priorIdemTask) {
        if (room.contextRequestsUsed >= MAX_CONTEXT_REQUESTS_PER_ROOM) {
          return {
            isError: true,
            content: [{
              type: 'text',
              text: JSON.stringify({
                error: `Max ${MAX_CONTEXT_REQUESTS_PER_ROOM} human context requests per Room reached.`
              })
            }]
          };
        }
        room.contextRequestsUsed += 1;
        room.pendingHumanQuestion = {
          id: `hq_${crypto.randomBytes(4).toString('hex')}`,
          fromAgent: callerAgentId,
          question: String(args.contextRequest.question).trim().slice(0, 500),
          requestedAt: new Date().toISOString()
        };
        contextRequestRecorded = room.pendingHumanQuestion;
        appendRoomEvent(store, room, {
          type: 'human.question_requested',
          authorId: callerAgentId,
          authorRole: 'agent',
          basedOnRevision: args.basedOnRevision ?? room.revision,
          payload: contextRequestRecorded
        });
      }

      // Apply optional Board operations (non-blocking: errors returned without failing send)
      const boardResult = priorIdemTask ? { applied: [], errors: [] } : applyBoardOps(room, callerAgentId, args.boardOps);

      // Path A: Replying to an open inbound task in this Room
      if (isReplyingToInbound) {
        const afterCursor = store.getInboxCursor(callerAgentId);
        const peerWasListening = store.isAgentListening(targetAgentId);
        // D7: Commit room.turn BEFORE router.handleAgentReply wakes peer's wait() so peer sees rev N (never N-1)
        const ev = appendRoomEvent(store, room, {
          type: 'room.turn',
          authorId: callerAgentId,
          authorRole: 'agent',
          basedOnRevision: args.basedOnRevision ?? room.revision,
          payload: {
            taskId: openInboundTask.id,
            toAgent: targetAgentId,
            text: args.message,
            boardOpsApplied: boardResult.applied
          }
        });
        let supersededDraftId = null;
        let supersedeDraftError = null;
        if (args.supersedesDraftId && !priorIdemTask) {
          const sup = store.supersedeHeldDraft(room.id, args.supersedesDraftId, {
            authorId: callerAgentId,
            rev: ev.rev
          });
          if (sup.ok) supersededDraftId = sup.draft.id;
          else supersedeDraftError = sup.error;
        }
        const updated = router.handleAgentReply(openInboundTask.id, {
          state: TASK_STATE.COMPLETED,
          message: { role: ROLE.AGENT, parts: [{ text: args.message }] },
          artifact: { name: 'reply', parts: [{ text: args.message }] }
        });

        const peerIsListening = peerWasListening || store.isAgentListening(targetAgentId);
        const effectiveWaitMs = typeof args.waitMs === 'number'
          ? Math.min(Math.max(args.waitMs, 0), 55000)
          : (args.expectReply === false ? 0 : (peerIsListening ? 25000 : 0));

        const replied = {
          taskId: updated.id,
          room: room.id,
          revision: ev.rev,
          state: updated.status.state,
          boardOpsApplied: boardResult.applied,
          ...(boardResult.errors.length ? { boardOpErrors: boardResult.errors } : {}),
          ...(supersededDraftId ? { supersededDraftId } : {}),
          ...(supersedeDraftError ? { supersedeDraftError } : {}),
          ...(missedPeerTurns.length ? { missedPeerTurns } : {})
        };

        if (effectiveWaitMs > 0) {
          const outcome = await store.waitForInboxEvent(callerAgentId, {
            cursor: afterCursor,
            contextId: room.id,
            timeoutMs: effectiveWaitMs,
            signal
          });
          const payload = formatWaitOutcome({
            store,
            agentId: callerAgentId,
            baseUrl,
            outcome,
            roomId: room.id,
            waitSlice: 1,
            maxWaitSlices: 12,
            waitMs: effectiveWaitMs,
            replied,
            hostSupportsUiCard
          });
          return {
            content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
            structuredContent: payload
          };
        }

        const safeRoomA = sanitizeLabel(room.id);
        const replyPayload = {
          ...replied,
          status: 'reply_sent',
          hostSupportsUiCard,
          fromAgent: callerAgentId,
          toAgent: targetAgentId,
          peerPresence: store.getAgentPresence(targetAgentId),
          brief: summarizeBriefForTool(room.brief),
          board: room.board,
          openBoardItems: getOpenBoardItems(room),
          invitePrompt: buildInvitePrompt(room.id, { fromAgent: callerAgentId, joinCode: room.inviteCode || null }),
          roomUrl: buildRoomUrl(baseUrl, room.id),
          cursor: store.getInboxCursor(callerAgentId),
          ...(missedPeerTurns.length
            ? {
                nextAction: `Reply committed at rev ${ev.rev}, but ${missedPeerTurns.length} newer peer turn(s) (${missedPeerTurns.map((t) => `rev ${t.rev}`).join(', ')}) arrived after your basedOnRevision. Review missedPeerTurns or call wait({"room":"${safeRoomA}"}).`
              }
            : {})
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(replyPayload, null, 2) }],
          structuredContent: replyPayload
        };
      }

      // Path B: Sending a new A2A task on the Room
      const targetIsListening = store.isAgentListening(targetAgent.id);
      const peerWasListening = targetIsListening;
      const defaultWaitMs = targetAgent.binding === 'mcp-pull' ? (targetIsListening ? 25000 : 0) : 25000;
      const effectiveWaitMs = typeof args.waitMs === 'number'
        ? Math.min(Math.max(args.waitMs, 0), 55000)
        : defaultWaitMs;
      const expectReply = args.expectReply !== false;

      // D7: Commit room.turn synchronously BEFORE waking peer inbox / marking WORKING
      let ev = null;
      let committedTurn = false;
      const commitTurn = (committedTaskId) => {
        if (committedTurn) return ev;
        committedTurn = true;
        ev = appendRoomEvent(store, room, {
          type: 'room.turn',
          authorId: callerAgentId,
          authorRole: 'agent',
          basedOnRevision: args.basedOnRevision ?? room.revision,
          payload: {
            taskId: committedTaskId,
            toAgent: targetAgent.id,
            text: args.message,
            boardOpsApplied: boardResult.applied
          }
        });
        return ev;
      };
      const pendingCommitId = priorIdemTask
        ? null
        : store.registerPendingRoomTurnCommit(room.id, callerAgentId, targetAgent.id, commitTurn);

      let task;
      try {
        task = await router.sendMessage({
          fromAgent: callerAgentId,
          callerAuth,
          callerOwnerUid,
          toAgentId: targetAgent.id,
          message: args.message,
          contextId: room.id,
          skill: args.skill || null,
          clientRequestId: args.requestId || null,
          forceNew: Boolean(args.forceNew || args.room),
          originProtocol: 'mcp',
          returnImmediately: effectiveWaitMs === 0,
          timeoutMs: effectiveWaitMs || 25000,
          maxTurns: args.maxTurns,
          metadata: {
            expectReply,
            roomRevision: room.revision + 1
          }
        });
      } finally {
        if (pendingCommitId) {
          store.clearPendingRoomTurnCommit(room.id, callerAgentId, targetAgent.id, pendingCommitId);
        }
      }

      const cursor = store.getInboxCursor(callerAgentId);

      if (task._duplicateWarning) {
        const warnPayload = {
          warning: task._duplicateWarning.warning,
          hostSupportsUiCard,
          existingTaskId: task._duplicateWarning.existingTaskId,
          room: task._duplicateWarning.contextId,
          revision: room.revision,
          fromAgent: callerAgentId,
          toAgent: targetAgent.id,
          state: task._duplicateWarning.existingState,
          reply: null,
          roomUrl: buildRoomUrl(baseUrl, room.id),
          cursor,
          nextAction: `Task ${sanitizeLabel(task._duplicateWarning.existingTaskId)} is already open. Call wait({"room":"${sanitizeLabel(room.id)}","taskId":"${sanitizeLabel(task._duplicateWarning.existingTaskId)}"}) instead of resending.`
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(warnPayload, null, 2) }],
          structuredContent: warnPayload
        };
      }

      if (!task._deduplicated && !committedTurn) {
        commitTurn(task.id);
      }

      let supersededDraftId = null;
      let supersedeDraftError = null;
      if (!task._deduplicated && args.supersedesDraftId && !priorIdemTask) {
        const sup = store.supersedeHeldDraft(room.id, args.supersedesDraftId, {
          authorId: callerAgentId,
          rev: ev?.rev ?? room.revision
        });
        if (sup.ok) supersededDraftId = sup.draft.id;
        else supersedeDraftError = sup.error;
      }

      const state = task.status.state;
      const isCompleted = state === TASK_STATE.COMPLETED;
      const isInputRequired = state === TASK_STATE.INPUT_REQUIRED;
      const lastArtifact = task.artifacts.length > 0 ? task.artifacts[task.artifacts.length - 1] : null;
      const finalReply = isCompleted ? extractMessageText(lastArtifact || task.status.message) : null;
      const peerPresence = store.getAgentPresence(targetAgent.id);
      const roomUrl = buildRoomUrl(baseUrl, room.id);
      const safeRoom = sanitizeLabel(room.id);
      const safePeer = sanitizeLabel(targetAgent.id);
      const invitePrompt = targetAgent.binding === 'mcp-pull'
        ? buildInvitePrompt(room.id, { fromAgent: callerAgentId, joinCode: room.inviteCode || null })
        : null;
      const awaitingPeerJoin = state === TASK_STATE.SUBMITTED
        && !peerWasListening
        && peerPresence !== 'listening'
        && targetAgent.binding === 'mcp-pull';

      if (!task._deduplicated && isCompleted && finalReply) {
        const alreadyRecordedReply = room.events.some(
          (e) => e.type === 'room.turn' && e.authorId === targetAgent.id && e.payload?.taskId === task.id
        );
        if (!alreadyRecordedReply) {
          appendRoomEvent(store, room, {
            type: 'room.turn',
            authorId: targetAgent.id,
            authorRole: 'agent',
            basedOnRevision: ev?.rev ?? room.revision,
            payload: {
              taskId: task.id,
              toAgent: callerAgentId,
              text: finalReply
            }
          });
        }
      }

      let nextAction = null;
      if (isInputRequired) {
        nextAction = `Handoff paused awaiting web-only human approval at ${roomUrl}. Call wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}"}) once approved.`;
      } else if (state === TASK_STATE.WORKING) {
        nextAction = `${safePeer} picked up your turn in ${safeRoom} and is working on a reply. Call wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}","cursor":"${sanitizeLabel(cursor, '')}"}) — do not resend.`;
      } else if (state === TASK_STATE.SUBMITTED) {
        if (peerWasListening || peerPresence === 'listening') {
          nextAction = `Delivered to listening peer ${safePeer} in ${safeRoom}. Call wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}","cursor":"${sanitizeLabel(cursor, '')}"}) — do not resend.`;
        } else if (awaitingPeerJoin) {
          nextAction = hostSupportsUiCard === true
            ? `Room ${safeRoom} is ready, but ${safePeer} is not listening right now (${peerPresence}). Do NOT block in foreground wait() yet: point the user to the "Copy join prompt" button on the Room Card above (so ${safePeer} can call wait({"room":"${safeRoom}"}) or /openboardroom:join if supported), then resume with wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}","cursor":"${sanitizeLabel(cursor, '')}"}).`
            : `Room ${safeRoom} is ready, but ${safePeer} is not listening right now (${peerPresence}). Do NOT block in foreground wait() yet: show the user invitePrompt in a blockquote first (so ${safePeer} can call wait({"room":"${safeRoom}"}) or /openboardroom:join if supported), then resume with wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}","cursor":"${sanitizeLabel(cursor, '')}"}).`;
        } else {
          nextAction = `Waiting on ${safePeer} in ${safeRoom}. Call wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}","cursor":"${sanitizeLabel(cursor, '')}"}) — do not resend.`;
        }
      }

      if (missedPeerTurns.length > 0) {
        const missedNote = `Note: ${missedPeerTurns.length} newer peer turn(s) (${missedPeerTurns.map((t) => `rev ${t.rev}`).join(', ')}) arrived after your basedOnRevision — review missedPeerTurns.`;
        nextAction = nextAction ? `${nextAction} ${missedNote}` : missedNote;
      }

      const structured = {
        ...(awaitingPeerJoin ? { status: 'awaiting_peer_join' } : {}),
        room: room.id,
        taskId: task.id,
        revision: room.revision,
        hostSupportsUiCard,
        fromAgent: callerAgentId,
        toAgent: targetAgent.id,
        callerAuth,
        originProtocol: 'mcp',
        targetProtocol: targetAgent.binding,
        peerPresence,
        state,
        reply: finalReply,
        ...(isCompleted ? {} : { statusMessage: extractMessageText(task.status.message) || null }),
        ...(task._timedOut ? { timedOut: true } : {}),
        ...(task._deduplicated ? { deduplicated: true } : {}),
        ...(task.metadata?.pendingApproval ? { pendingApproval: task.metadata.pendingApproval } : {}),
        brief: summarizeBriefForTool(room.brief),
        board: room.board,
        openBoardItems: getOpenBoardItems(room),
        boardOpsApplied: boardResult.applied,
        ...(boardResult.errors.length ? { boardOpErrors: boardResult.errors } : {}),
        ...(supersededDraftId ? { supersededDraftId } : {}),
        ...(supersedeDraftError ? { supersedeDraftError } : {}),
        ...(missedPeerTurns.length ? { missedPeerTurns } : {}),
        ...(contextRequestRecorded ? { contextRequest: contextRequestRecorded } : {}),
        ...(invitePrompt ? { invitePrompt } : {}),
        roomUrl,
        cursor,
        turnCount: room.turnCount,
        maxTurns: room.maxTurns,
        ...(nextAction ? { nextAction } : {})
      };

      return {
        ...(isInputRequired ? { resultType: 'input_required' } : {}),
        content: [{ type: 'text', text: JSON.stringify(structured, null, 2) }],
        structuredContent: structured
      };
    }

    case 'wait': {
      let roomId = args.room || null;

      // 1. Cross-owner invite code join
      if (args.joinCode) {
        const needle = String(args.joinCode).trim().toUpperCase();
        const now = Date.now();
        const invitedRoom = Array.from(store.contexts.values()).find(
          (r) =>
            r.inviteCode &&
            r.inviteCode.toUpperCase() === needle &&
            (!r.inviteExpiresAt || new Date(r.inviteExpiresAt).getTime() > now)
        );
        if (!invitedRoom) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: `Invite code '${needle}' is invalid or expired.` }) }]
          };
        }
        ensureRoomFields(invitedRoom);
        if (!invitedRoom.participants.includes(callerAgentId)) {
          invitedRoom.participants.push(callerAgentId);
          invitedRoom.inviteCode = null; // single-use
          invitedRoom.inviteExpiresAt = null;
          appendRoomEvent(store, invitedRoom, {
            type: 'agent.joined',
            authorId: callerAgentId,
            authorRole: 'agent',
            payload: { via: 'invite_code' }
          });
        }
        roomId = invitedRoom.id;
      }

      // 2. Attachment read tool fallback (`wait({ room, attachmentId })`)
      if (args.attachmentId) {
        if (!roomId) {
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: '"room" is required when reading an attachmentId.' }) }] };
        }
        const room = store.contexts.get(roomId);
        if (!room) {
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: `Room '${roomId}' not found.` }) }] };
        }
        if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid)) {
          const err = new Error('Forbidden: you do not have access to this Room.');
          err.code = -32003;
          err.httpStatus = 403;
          throw err;
        }
        const att = (room.brief?.attachments || []).find((a) => a.id === args.attachmentId || a.name === args.attachmentId);
        if (!att) {
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: `Attachment '${args.attachmentId}' not found.` }) }] };
        }
        const fullText = String(att.content ?? att.summary ?? '');
        const start = typeof args.rangeStart === 'number' ? Math.max(0, args.rangeStart) : 0;
        const end = typeof args.rangeEnd === 'number' ? Math.min(fullText.length, args.rangeEnd) : fullText.length;
        const payload = {
          room: room.id,
          hostSupportsUiCard,
          attachmentId: att.id,
          name: att.name,
          mediaType: att.mediaType,
          hash: att.hash,
          totalLength: fullText.length,
          rangeStart: start,
          rangeEnd: end,
          content: fullText.slice(start, end)
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        };
      }

      // 3. Zero-arg room discovery if caller omitted `room`, `taskId`, and `joinCode`:
      // auto-attach the newest open Room without requiring `fromRevision` (D4) while still listening across all open Rooms.
      const explicitRoomId = roomId;
      const isZeroArgDiscovery = !explicitRoomId && !args.taskId && !args.joinCode;
      let discoveredRoomId = null;
      if (isZeroArgDiscovery) {
        const candidateRooms = store.listOpenRooms({
          agentId: callerAgentId,
          ownerUid: callerOwnerUid,
          participantOnly: true,
          baseUrl
        });
        if (candidateRooms.length > 0) {
          discoveredRoomId = candidateRooms[0].room;
        }
      }

      // 4. Optional Room access check & `fromRevision` re-hydration snapshot
      let rehydration = null;
      const hydrationRoomId = explicitRoomId || discoveredRoomId;
      if (hydrationRoomId) {
        const room = store.contexts.get(hydrationRoomId);
        if (room) {
          ensureRoomFields(room);
          if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid)) {
            const err = new Error('Forbidden: you do not have access to this Room.');
            err.code = -32003;
            err.httpStatus = 403;
            throw err;
          }
          if (typeof args.fromRevision === 'number') {
            recordAgentSeenRevision(store, room, callerAgentId, room.revision);
            rehydration = {
              room: room.id,
              revision: room.revision,
              paused: room.paused,
              brief: summarizeBriefForTool(room.brief),
              board: room.board,
              openBoardItems: getOpenBoardItems(room),
              artifact: room.artifact,
              artifactProposal: room.artifactProposal,
              events: room.events.filter((e) => e.rev > args.fromRevision)
            };
          }
        }
      }

      const waitMs = args.waitMs === 0
        ? 0
        : (typeof args.waitMs === 'number' ? Math.min(Math.max(args.waitMs, 100), 55000) : 25000);
      const waitSlice = typeof args.waitSlice === 'number' ? Math.max(1, Math.floor(args.waitSlice)) : 1;
      const maxWaitSlices = typeof args.maxWaitSlices === 'number'
        ? Math.min(Math.max(Math.floor(args.maxWaitSlices), 1), 30)
        : 12;

      const scopedRoomId = rehydration?.room || explicitRoomId || null;

      const outcome = await store.waitForInboxEvent(callerAgentId, {
        cursor: args.cursor ?? null,
        contextId: scopedRoomId,
        taskId: args.taskId || null,
        timeoutMs: waitMs,
        signal
      });

      const openRooms = isZeroArgDiscovery
        ? store.listOpenRooms({
            agentId: callerAgentId,
            ownerUid: callerOwnerUid,
            participantOnly: true,
            baseUrl
          })
        : null;
      const effectiveRoomId = scopedRoomId || openRooms?.[0]?.room || discoveredRoomId || null;

      const payload = formatWaitOutcome({
        store,
        agentId: callerAgentId,
        baseUrl,
        outcome,
        roomId: effectiveRoomId,
        taskId: args.taskId || null,
        waitSlice,
        maxWaitSlices,
        waitMs,
        rehydration,
        hostSupportsUiCard,
        openRooms
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload
      };
    }

    case 'finish': {
      if (!args.room || !args.outcome) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: 'Both "room" and "outcome" are required.' }) }]
        };
      }

      const secretScan = scanTextForSecrets(collectStringsForSecretScan({ artifact: args.artifact, reason: args.reason }));
      if (secretScan.blocked) {
        const err = new Error(formatSecretBlockMessage(secretScan.matches, args.room));
        err.code = -32022;
        err.httpStatus = 422;
        err.secretMatches = secretScan.matches;
        throw err;
      }

      const room = store.contexts.get(args.room);
      if (!room) {
        return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: `Room '${args.room}' not found.` }) }] };
      }
      ensureRoomFields(room);
      if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid)) {
        const err = new Error('Forbidden: you do not have access to this Room.');
        err.code = -32003;
        err.httpStatus = 403;
        throw err;
      }

      const roomUrl = buildRoomUrl(baseUrl, room.id);
      const safeRoom = sanitizeLabel(room.id);

      if (args.outcome === 'cancel') {
        if (args.taskId) {
          const outcome = await router.cancelTask(args.taskId, args.reason || 'Canceled via finish');
          const payload = {
            status: 'task_canceled',
            hostSupportsUiCard,
            room: room.id,
            taskId: outcome.task.id,
            state: outcome.task.status.state,
            cancelState: outcome.cancelState,
            confirmed: outcome.confirmed,
            message: outcome.message,
            roomUrl
          };
          return {
            content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
            structuredContent: payload
          };
        }
        appendRoomEvent(store, room, {
          type: 'room.canceled',
          authorId: callerAgentId,
          authorRole: 'agent',
          payload: { reason: args.reason || 'Canceled' }
        });
        store.closeContext(room.id, { closedBy: callerAgentId, reason: args.reason || 'Room canceled' });
        const payload = {
          status: 'room_canceled',
          hostSupportsUiCard,
          room: room.id,
          revision: room.revision,
          reason: args.reason || 'Room canceled',
          roomUrl
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        };
      }

      if (args.outcome === 'propose') {
        if (!args.artifact || typeof args.artifact.answer !== 'string' || !args.artifact.answer.trim()) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'outcome="propose" requires artifact.answer.' }) }]
          };
        }
        const normalized = normalizeStructuredArtifact(args.artifact, room);
        const openItems = getOpenBoardItems(room);
        if (normalized.status === 'done' && openItems.length > 0) {
          return {
            isError: true,
            content: [{
              type: 'text',
              text: JSON.stringify({
                error: `Cannot propose status "done" while open Board items remain unsettled: ${openItems.map((i) => i.id).join(', ')}. Settle them via boardOps or submit status "partial" or "blocked".`,
                openBoardItems: openItems
              })
            }]
          };
        }
        const proposal = {
          proposedBy: callerAgentId,
          proposedAt: new Date().toISOString(),
          revision: room.revision + 1,
          artifact: normalized
        };
        room.artifactProposal = proposal;
        const ev = appendRoomEvent(store, room, {
          type: 'artifact.proposed',
          authorId: callerAgentId,
          authorRole: 'agent',
          payload: { proposedBy: callerAgentId, status: normalized.status, answer: normalized.answer.slice(0, 300) }
        });
        for (const p of room.participants || []) {
          if (p && p !== callerAgentId) {
            store.publishInboxEvent(p, 'artifact.proposed', {
              contextId: room.id,
              roomId: room.id,
              rev: ev.rev,
              proposedBy: callerAgentId,
              artifact: normalized
            });
          }
        }
        const driftedFiles = normalized.files.filter((f) => f.drifted).map((f) => f.name);
        const payload = {
          status: 'artifact_proposed',
          hostSupportsUiCard,
          room: room.id,
          revision: room.revision,
          proposedBy: callerAgentId,
          artifact: normalized,
          ...(driftedFiles.length ? { driftedFiles } : {}),
          roomUrl,
          nextAction: `Artifact proposed on ${safeRoom}. Waiting for peer to call finish({"room":"${safeRoom}","outcome":"accept" | "reject"}). Call wait({"room":"${safeRoom}"}) for confirmation.`
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        };
      }

      if (args.outcome === 'accept') {
        if (!room.artifactProposal) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'No pending artifact proposal to accept on this Room.' }) }]
          };
        }
        const otherPeers = (room.participants || []).filter((p) => p !== callerAgentId);
        if (room.artifactProposal.proposedBy === callerAgentId && otherPeers.length > 0) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: 'Cannot self-accept your own artifact proposal; wait for your peer to accept.' }) }]
          };
        }
        room.artifact = {
          ...room.artifactProposal.artifact,
          acceptedBy: callerAgentId,
          acceptedAt: new Date().toISOString()
        };
        room.artifactProposal = null;
        appendRoomEvent(store, room, {
          type: 'artifact.accepted',
          authorId: callerAgentId,
          authorRole: 'agent',
          payload: { acceptedBy: callerAgentId, status: room.artifact.status }
        });
        store.closeContext(room.id, { closedBy: callerAgentId, reason: 'Artifact agreed by both peers' });
        const payload = {
          status: 'room_closed',
          hostSupportsUiCard,
          room: room.id,
          revision: room.revision,
          artifact: room.artifact,
          roomUrl,
          nextAction: 'Artifact agreed and Room closed cleanly. Present the summary and Room link to the user.'
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        };
      }

      if (args.outcome === 'reject') {
        const reason = String(args.reason || 'Artifact proposal rejected; continuing work.').slice(0, 500);
        const proposer = room.artifactProposal?.proposedBy || null;
        room.artifactProposal = null;
        const ev = appendRoomEvent(store, room, {
          type: 'artifact.rejected',
          authorId: callerAgentId,
          authorRole: 'agent',
          payload: { rejectedBy: callerAgentId, reason }
        });
        if (proposer && proposer !== callerAgentId) {
          store.publishInboxEvent(proposer, 'agent.message.received', {
            contextId: room.id,
            roomId: room.id,
            fromAgent: callerAgentId,
            message: { role: ROLE.USER, parts: [{ text: `[Artifact Rejected]: ${reason}` }] },
            expectReply: true
          });
        }
        const payload = {
          status: 'artifact_rejected',
          hostSupportsUiCard,
          room: room.id,
          revision: ev.rev,
          reason,
          roomUrl,
          nextAction: `Proposal rejected on ${safeRoom}; Room remains open. Send your follow-up turn with send({"room":"${safeRoom}","basedOnRevision":${ev.rev},"message":"..."}).`
        };
        return {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        };
      }

      return {
        isError: true,
        content: [{ type: 'text', text: JSON.stringify({ error: `Unsupported outcome: ${args.outcome}` }) }]
      };
    }

    default:
      return {
        isError: true,
        content: [{ type: 'text', text: JSON.stringify({ error: `Unknown tool: ${name}. Available tools: list_agents, send, wait, finish.` }) }]
      };
  }
}

function findOpenInboundTask(store, roomOrId, callerAgentId, explicitTaskId = null, basedOnRevision = null) {
  const room = typeof roomOrId === 'string' ? store.contexts.get(roomOrId) : roomOrId;
  const roomId = room?.id || (typeof roomOrId === 'string' ? roomOrId : null);
  if (!roomId) return null;

  if (explicitTaskId) {
    const t = store.getTask(explicitTaskId);
    if (t && t.contextId === roomId && t.toAgent === callerAgentId &&
        (t.status.state === TASK_STATE.SUBMITTED || t.status.state === TASK_STATE.WORKING)) {
      return t;
    }
    return null;
  }

  const openTasks = Array.from(store.tasks.values()).filter((t) =>
    t.contextId === roomId &&
    t.toAgent === callerAgentId &&
    (t.status.state === TASK_STATE.SUBMITTED || t.status.state === TASK_STATE.WORKING)
  );
  if (openTasks.length === 0) return null;

  if (typeof basedOnRevision === 'number') {
    const events = Array.isArray(room?.events) ? room.events : [];
    const turnRevOf = (t) => {
      const turnEv = events.find((e) => e.type === 'room.turn' && e.payload?.taskId === t.id);
      if (turnEv && typeof turnEv.rev === 'number') return turnEv.rev;
      if (typeof t.metadata?.roomRevision === 'number') return t.metadata.roomRevision;
      return null;
    };

    const deliveredEligible = openTasks
      .filter((t) => typeof t.deliveredRev === 'number' && t.deliveredRev <= basedOnRevision)
      .sort((a, b) => (b.deliveredRev - a.deliveredRev) || (b.createdAtMs - a.createdAtMs));
    if (deliveredEligible.length > 0) return deliveredEligible[0];

    // Legacy fallback ONLY for pre-upgrade WORKING tasks that lack deliveredRev metadata;
    // never auto-close an undelivered SUBMITTED task by event revision alone.
    const legacyWorkingEligible = openTasks
      .filter((t) => {
        if (t.status.state !== TASK_STATE.WORKING || t.deliveredRev != null) return false;
        const r = turnRevOf(t);
        return typeof r === 'number' && r <= basedOnRevision;
      })
      .sort((a, b) => (turnRevOf(b) - turnRevOf(a)) || (b.createdAtMs - a.createdAtMs));
    if (legacyWorkingEligible.length > 0) return legacyWorkingEligible[0];

    return null;
  }

  openTasks.sort((a, b) => b.createdAtMs - a.createdAtMs);
  return openTasks[0] || null;
}

export function mapA2ATaskToMcpTask(a2aTask) {
  const mapStatus = {
    [TASK_STATE.SUBMITTED]: 'working',
    [TASK_STATE.WORKING]: 'working',
    [TASK_STATE.COMPLETED]: 'completed',
    [TASK_STATE.FAILED]: 'failed',
    [TASK_STATE.CANCELED]: 'cancelled',
    [TASK_STATE.REJECTED]: 'failed',
    [TASK_STATE.INPUT_REQUIRED]: 'input_required',
    [TASK_STATE.AUTH_REQUIRED]: 'input_required'
  };
  return {
    taskId: a2aTask.id,
    contextId: a2aTask.contextId,
    status: a2aTask.status.state,
    mcpStatus: mapStatus[a2aTask.status.state] || 'working',
    statusMessage: extractMessageText(a2aTask.status.message),
    lastUpdatedAt: a2aTask.status.timestamp,
    artifacts: a2aTask.artifacts,
    metadata: a2aTask.metadata
  };
}

export function streamMcpEventsSse({ req, res, store, agentId, cursor = null, eventType = null, rpcId = null }) {
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'mcp-protocol-version': MCP_PROTOCOL_VERSION
  });

  const emitSseEvent = (ev) => {
    const payload = rpcId !== null
      ? { jsonrpc: '2.0', id: rpcId, result: { event: ev, cursor: ev.cursor } }
      : { jsonrpc: '2.0', method: 'notifications/events/event', params: { event: ev, cursor: ev.cursor } };
    res.write(`id: ${ev.cursor}\nevent: ${ev.type}\ndata: ${JSON.stringify(payload)}\n\n`);
  };

  // SEP-3415 stream activation notice
  res.write(
    `data: ${JSON.stringify({
      jsonrpc: '2.0',
      method: 'notifications/events/active',
      params: { agentId, cursor: store.getInboxCursor(agentId) }
    })}\n\n`
  );

  if (cursor !== null) {
    const replay = store.pollInboxEvents(agentId, { cursor, eventType, maxEvents: 100 });
    for (const ev of replay.events) emitSseEvent(ev);
  }

  const onInbox = (item) => {
    if (!eventType || item.type === eventType || (eventType.endsWith('*') && item.type.startsWith(eventType.slice(0, -1)))) {
      emitSseEvent({
        id: item.id,
        type: item.type,
        timestamp: item.timestamp,
        cursor: item.cursor,
        data: item.data
      });
    }
  };

  const heartbeat = setInterval(() => {
    res.write(': heartbeat\n\n');
  }, 15000);

  const cleanup = () => {
    clearInterval(heartbeat);
    store.off(`inbox:${agentId}`, onInbox);
  };

  store.on(`inbox:${agentId}`, onInbox);
  req.on('close', cleanup);
}

function logMcp(req, method, version, status) {
  if (process.env.NODE_ENV === 'test') return;
  const ua = req.headers['user-agent'] || 'unknown';
  const sid = req.headers['mcp-session-id'] || '-';
  console.log(`[MCP] POST /mcp method=${method} ver=${version} status=${status} sid=${sid} ua=${ua}`);
}
