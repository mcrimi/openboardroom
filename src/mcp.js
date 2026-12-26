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
  recordAgentSeenRevision,
  serializeRoomForUi
} from './rooms.js';
import {
  formatSecretBlockMessage,
  sanitizeLabel,
  scanTextForSecrets
} from './security.js';
import {
  MCP_EVENTS_CATALOG,
  VALID_EVENT_NAMES,
  clientDeclaresExtension,
  formatSep2663Task,
  matchesEventFilter,
  streamMcpSubscriptions,
  streamSep3415Events,
  toEventOccurrence
} from './mcp-frontier.js';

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
    description: 'Join the newest OpenBoardroom Room waiting for this agent (or use an invite code) and collaborate within the Room and wait budgets.',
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

const MCP_EVENTS = MCP_EVENTS_CATALOG;

// The store's legacy default omits newer interruption and poll-bound events.
const WAIT_EVENT_TYPES = [...MCP_EVENTS.map(({ name }) => name), 'room.deleted'];

const AUTO_REGISTER_METHODS = new Set([
  'initialize',
  'tools/list',
  'tools/call',
  'prompts/list',
  'prompts/get',
  'events/poll',
  'events/stream',
  'subscriptions/listen',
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
  requireMcpAuth = false,
  webhookManager = null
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
      const single = await processSingleMcpRpc({ body: item, req, store, router, trust, baseUrl, requireMcpAuth, webhookManager });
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
  if (
    headerName &&
    (body.method === 'tasks/get' || body.method === 'tasks/update' || body.method === 'tasks/cancel') &&
    body.params?.taskId &&
    headerName !== body.params.taskId
  ) {
    return sendJson(res, 400, {
      jsonrpc: '2.0',
      id: body.id ?? null,
      error: {
        code: -32020,
        message: `HeaderMismatch: Mcp-Name '${headerName}' does not match taskId '${body.params.taskId}'.`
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
    const requestedName = body.params?.name || body.params?.event_type || body.params?.eventType || null;
    if (requestedName && !requestedName.endsWith('*') && !VALID_EVENT_NAMES.has(requestedName)) {
      return sendJson(res, 404, {
        jsonrpc: '2.0',
        id: body.id ?? null,
        error: { code: -32002, message: `Unknown MCP event type: '${requestedName}'.`, data: { kind: 'event' } }
      }, { 'mcp-protocol-version': negotiatedHeaderVersion });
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
    return streamSep3415Events({
      req,
      res,
      store,
      agentId: caller.agentId,
      eventName: requestedName,
      args: body.params?.arguments || null,
      cursor: body.params?.cursor ?? null,
      maxAgeMs: body.params?.maxAgeMs ?? null,
      heartbeatMs: body.params?.heartbeatMs ?? 20000,
      rpcId: body.id ?? null,
      protocolVersion: negotiatedHeaderVersion
    });
  }

  if (body.method === 'subscriptions/listen') {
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
    return streamMcpSubscriptions({
      req,
      res,
      store,
      caller,
      params: body.params || {},
      rpcId: body.id ?? null,
      baseUrl,
      canCallerAccessRoom,
      canCallerAccessTaskFn: (task) => canCallerAccessTaskForMcp(caller, task, store),
      protocolVersion: negotiatedHeaderVersion
    });
  }

  const ac = new AbortController();
  const onResClose = () => {
    if (!res.writableEnded) ac.abort();
  };
  res.on('close', onResClose);
  try {
    const outcome = await processSingleMcpRpc({ body, req, store, router, trust, baseUrl, signal: ac.signal, requireMcpAuth, webhookManager });
    if (res.writableEnded || ac.signal.aborted) return;
    logMcp(req, body.method, outcome.version, outcome.status);
    return sendJson(res, outcome.status, outcome.payload, outcome.headers);
  } finally {
    res.off('close', onResClose);
  }
}

async function processSingleMcpRpc({ body, req, store, router, trust, baseUrl, signal = null, requireMcpAuth = false, webhookManager = null }) {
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
                resources: { subscribe: true, listChanged: false },
                extensions: {
                  [MCP_APPS_EXTENSION_ID]: { mimeTypes: [MCP_APP_MIME_TYPE] },
                  [MCP_SKILLS_EXTENSION_ID]: { directoryRead: true },
                  ...(isModern
                    ? {
                        'io.modelcontextprotocol/tasks': {},
                        'io.modelcontextprotocol/events': { listChanged: false }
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
                'OpenBoardroom uses 4 Room tools: list_agents, send, wait, finish. Start a Room via /openboardroom:start-room (or call list_agents + send with brief { goal, done_when }). If send returns status="awaiting_peer_join", surface the Room Card / collaborationPrompt to the user BEFORE calling wait(). Join your newest active Room with wait({}). Use supersedesDraftId for revised drafts after draft_held.'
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
                resources: { subscribe: true, listChanged: false },
                extensions: {
                  [MCP_APPS_EXTENSION_ID]: { mimeTypes: [MCP_APP_MIME_TYPE] },
                  [MCP_SKILLS_EXTENSION_ID]: { directoryRead: true },
                  'io.modelcontextprotocol/tasks': {},
                  'io.modelcontextprotocol/events': { listChanged: false }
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
            ? `Start an OpenBoardroom collaboration Room with "${peer}" by calling send({ to: ${JSON.stringify(peer)}, brief: { goal: ${JSON.stringify(goal)}, done_when: "Both agents agree on the final artifact and settle all open Board items." }, message: ${JSON.stringify(goal)}, waitMs: 0 }).`
            : `Start a new OpenBoardroom collaboration Room. First call list_agents({}) (which displays the inline Room Launcher on MCP App hosts with live peer presence and active openRooms).${peer ? ` Target peer: "${peer}".` : ''}${goal ? ` Goal: ${JSON.stringify(goal)}.` : ''} Once peer and goal are chosen, open the Room via send({ to, brief: { goal, done_when }, message, waitMs: 0 }).`;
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
                      text: appendWorkspaceSetup(store, `${baseText} ${INVITE_GUIDE}`)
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
                description: 'Join an OpenBoardroom Room for a bounded collaboration.',
                messages: [
                  {
                    role: 'user',
                    content: {
                      type: 'text',
                      text: appendWorkspaceSetup(
                        store,
                        `Join our OpenBoardroom Room by calling ${waitCall}. Use the returned room ID for subsequent turns.`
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
                        `${peer ? `Open an OpenBoardroom Room with "${peer}"` : 'Call list_agents to pick a peer agent and open an OpenBoardroom Room'} using send({ to, brief: { goal: ${JSON.stringify(goal)}, done_when: "Both agents agree on the final artifact and settle all open Board items." }, message, waitMs: 0 }). ${INVITE_GUIDE}`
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
                  uriTemplate: 'room://{roomId}',
                  name: 'room-state',
                  title: 'Live Room Brief, Board & Transcript',
                  description: 'Read live Room state and subscribe to updates via MCP 2026-07-28 subscriptions/listen.',
                  mimeType: 'application/json'
                },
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

        const roomStateMatch = typeof uri === 'string'
          ? /^room:\/\/([^/]+)$/.exec(uri)
          : null;
        if (roomStateMatch) {
          const roomId = decodeURIComponent(roomStateMatch[1]);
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
          const snapshot = serializeRoomForUi(store, room);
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
                    mimeType: 'application/json',
                    text: JSON.stringify(snapshot, null, 2),
                    _meta: { roomId: room.id, revision: room.revision, closed: Boolean(room.closed) }
                  }
                ]
              }
            }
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
        const rawArgs = params.arguments === undefined ? {} : params.arguments;
        const supportsSep2663Tasks = clientDeclaresExtension(params, 'io.modelcontextprotocol/tasks');
        const result = await executeMcpTool({
          name: params.name,
          args: rawArgs,
          callerAgentId: caller.agentId,
          callerOwnerUid: caller.ownerUid,
          callerAuth: caller.authMethod,
          callerSession: caller.session || null,
          baseUrl,
          signal,
          store,
          router
        });

        // SEP-2663 server-directed async CreateTaskResult ONLY when client explicitly declared io.modelcontextprotocol/tasks
        // AND the send call created an open non-terminal task with waitMs === 0
        if (
          supportsSep2663Tasks &&
          params.name === 'send' &&
          rawArgs?.waitMs === 0 &&
          result?.structuredContent?.taskId
        ) {
          const createdTask = store.getTask(result.structuredContent.taskId);
          if (
            createdTask &&
            (createdTask.status.state === TASK_STATE.SUBMITTED ||
              createdTask.status.state === TASK_STATE.WORKING ||
              createdTask.status.state === TASK_STATE.INPUT_REQUIRED)
          ) {
            const detailed = formatSep2663Task(
              { ...store.serializeA2ATask(createdTask), createdAt: createdTask.createdAt },
              { baseUrl, includeResultType: false }
            );
            return {
              status: 200,
              version: negotiatedVersion,
              headers: responseHeaders,
              payload: {
                jsonrpc: '2.0',
                id,
                result: {
                  resultType: 'task',
                  taskId: detailed.taskId,
                  status: detailed.status,
                  ...(detailed.statusMessage ? { statusMessage: detailed.statusMessage } : {}),
                  createdAt: detailed.createdAt,
                  lastUpdatedAt: detailed.lastUpdatedAt,
                  ttlMs: detailed.ttlMs,
                  pollIntervalMs: detailed.pollIntervalMs
                }
              }
            };
          }
        }

        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result }
        };
      }

      // MCP Tasks Extension (2026-07-28 / SEP-2663 + backward-compatible projection)
      case 'tasks/get': {
        const sep2663 = clientDeclaresExtension(params, 'io.modelcontextprotocol/tasks');
        let task = store.getTask(params.taskId || params.id);
        if (!task || !canCallerAccessTaskForMcp(caller, task, store)) {
          return {
            status: 404,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: sep2663 ? -32602 : -32001, message: 'Task not found.' } }
          };
        }
        let resolvedTask = task;
        if (sep2663 && task.metadata?.supersededByTaskId) {
          const followUp = store.getTask(task.metadata.supersededByTaskId);
          if (followUp) resolvedTask = followUp;
        }
        if (
          resolvedTask.metadata?.remoteTaskId &&
          (resolvedTask.status.state === TASK_STATE.WORKING || resolvedTask.status.state === TASK_STATE.SUBMITTED) &&
          router?.refreshExternalTask
        ) {
          await router.refreshExternalTask(resolvedTask.id);
          resolvedTask = store.getTask(resolvedTask.id) || resolvedTask;
        }
        const serialized = store.serializeA2ATask(resolvedTask);
        const sepTask = sep2663
          ? {
              ...formatSep2663Task({ ...serialized, createdAt: task.createdAt }, { baseUrl, includeResultType: true }),
              taskId: task.id
            }
          : null;
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: sep2663 ? sepTask : mapA2ATaskToMcpTask(serialized)
          }
        };
      }

      case 'tasks/update': {
        const task = store.getTask(params.taskId || params.id);
        if (!task || !canCallerAccessTaskForMcp(caller, task, store)) {
          return {
            status: 404,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Task not found.' } }
          };
        }
        if (task.pendingApproval) {
          return {
            status: 403,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: {
                code: -32003,
                message: 'Web-only human approval cannot be fulfilled via MCP tasks/update. Resolve it on the OpenBoardroom Studio page.'
              }
            }
          };
        }
        if (task.status.state === TASK_STATE.INPUT_REQUIRED && params.inputResponses && typeof params.inputResponses === 'object') {
          const expectedKey = `input_${task.id}`;
          const entry = params.inputResponses[expectedKey] || Object.values(params.inputResponses)[0];
          const textReply = typeof entry?.content?.reply === 'string'
            ? entry.content.reply
            : (typeof entry?.content?.input === 'string'
                ? entry.content.input
                : (typeof entry === 'string' ? entry : ''));
          if (textReply.trim()) {
            await router.sendMessage({
              fromAgent: caller.agentId,
              callerAuth: caller.authMethod,
              callerOwnerUid: caller.ownerUid,
              toAgentId: task.toAgent,
              contextId: task.contextId,
              message: { role: ROLE.USER, parts: [{ text: textReply.trim() }] },
              originProtocol: 'mcp',
              returnImmediately: true,
              forceNew: true
            });
          }
        }
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: { resultType: 'complete' } }
        };
      }

      case 'tasks/list': {
        const sep2663 = clientDeclaresExtension(params, 'io.modelcontextprotocol/tasks');
        const tasks = store.listTasks({ agentId: caller.agentId, limit: params.limit || 25 });
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              ...(sep2663 ? { resultType: 'complete' } : {}),
              tasks: tasks.map((t) => (sep2663 ? formatSep2663Task(t, { baseUrl, includeResultType: false }) : mapA2ATaskToMcpTask(t)))
            }
          }
        };
      }

      case 'tasks/cancel': {
        const sep2663 = clientDeclaresExtension(params, 'io.modelcontextprotocol/tasks');
        const existing = store.getTask(params.taskId || params.id);
        if (!existing || !canCallerAccessTaskForMcp(caller, existing, store)) {
          return {
            status: 404,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: sep2663 ? -32602 : -32001, message: 'Task not found.' } }
          };
        }
        const outcome = await router.cancelTask(existing.id, params.reason);
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: sep2663
              ? { resultType: 'complete' }
              : {
                  ...mapA2ATaskToMcpTask(outcome.task),
                  cancelState: outcome.cancelState,
                  confirmed: outcome.confirmed,
                  cancelMessage: outcome.message
                }
          }
        };
      }

      // MCP Events Extension (SEP-3415 — Poll, Push, and Webhook)
      case 'events/list':
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: { resultType: 'complete', events: MCP_EVENTS }
          }
        };

      case 'events/poll': {
        const eventName = params.name || params.event_type || params.eventType || null;
        if (eventName && !eventName.endsWith('*') && !VALID_EVENT_NAMES.has(eventName)) {
          return {
            status: 404,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: { code: -32002, message: `Unknown MCP event type: '${eventName}'.`, data: { kind: 'event' } }
            }
          };
        }
        const maxEvents = Math.max(1, Math.min(100, Number(params.maxEvents) || 25));
        const pollResult = store.pollInboxEvents(caller.agentId, {
          cursor: params.cursor ?? null,
          eventType: eventName,
          maxEvents: maxEvents + 1,
          includeBacklogOnNull: Boolean(params.includeBacklog)
        });
        const filtered = pollResult.events.filter((ev) =>
          matchesEventFilter(ev, { eventName, args: params.arguments || null, maxAgeMs: params.maxAgeMs ?? null })
        );
        const hasMore = filtered.length > maxEvents;
        const page = hasMore ? filtered.slice(0, maxEvents) : filtered;
        const pageCursor = hasMore && page.length > 0 ? page[page.length - 1].cursor : pollResult.cursor;
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: {
              resultType: 'complete',
              events: page.map((ev) => toEventOccurrence(ev, { includeCursor: false })),
              cursor: pageCursor,
              truncated: pollResult.truncated,
              hasMore,
              nextPollMs: page.length > 0 ? 3000 : 10000
            }
          }
        };
      }

      case 'events/subscribe': {
        if (!webhookManager) {
          return {
            status: 501,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32601, message: 'Webhook event subscriptions are not configured on this server.' } }
          };
        }
        const principal = caller.authMethod === 'verified-bearer'
          ? `${caller.ownerUid || 'local'}:${caller.agentId}`
          : (requireMcpAuth ? null : (caller.agentId && caller.agentId !== 'mcp-client' ? `local:${caller.agentId}` : null));
        const subResult = await webhookManager.subscribe({
          principal,
          agentId: caller.agentId,
          name: params.name,
          args: params.arguments || {},
          delivery: params.delivery || {},
          cursor: params.cursor ?? null,
          maxAgeMs: params.maxAgeMs ?? null,
          ttlMs: params.ttlMs
        });
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: subResult }
        };
      }

      case 'events/unsubscribe': {
        if (!webhookManager) {
          return {
            status: 501,
            version: negotiatedVersion,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32601, message: 'Webhook event subscriptions are not configured on this server.' } }
          };
        }
        const principal = caller.authMethod === 'verified-bearer'
          ? `${caller.ownerUid || 'local'}:${caller.agentId}`
          : (requireMcpAuth ? null : (caller.agentId && caller.agentId !== 'mcp-client' ? `local:${caller.agentId}` : null));
        const unsubResult = webhookManager.unsubscribe({
          principal,
          name: params.name,
          args: params.arguments || {},
          delivery: params.delivery || {}
        });
        return {
          status: 200,
          version: negotiatedVersion,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: unsubResult }
        };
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

function canCallerAccessTaskForMcp(caller, task, store) {
  if (!task) return false;
  if (task.fromAgent === caller.agentId || task.toAgent === caller.agentId) return true;
  if (!caller.ownerUid || caller.ownerUid === 'local-operator') return true;
  const fromAgent = store.getAgent(task.fromAgent);
  const toAgent = store.getAgent(task.toAgent);
  const taskOwner = task.metadata?.callerOwnerUid || fromAgent?.ownerUid || toAgent?.ownerUid || 'local-operator';
  return taskOwner === caller.ownerUid;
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

const INVITE_GUIDE = 'If send returns "awaiting_peer_join", show the Room Card’s "Copy join prompt" button or quote collaborationPrompt in full BEFORE calling wait().';
const COLLABORATION_LIMITS = 'Stop at agreement, a need for operator input, pause, room closure, failure, or the turn/wait budget (wait_budget_reached). Respect human steers. Do not implement unilaterally. Implementation and external actions require separate authorization.';
const COLLABORATION_GUIDE = `Read the Brief and Board. If expectReply:false, stop without replying or waiting. Otherwise keep collaborating in the same Room beyond one reply: send({ room, message, basedOnRevision, boardOps }) when a turn is needed, then wait using the returned nextAction while awaiting the peer. For long work use send({ room, kind: "progress", message }). Settle open items and use finish(propose → accept) for mutual agreement. ${COLLABORATION_LIMITS}`;
const FINAL_TURN = 'Final turn (expectReply:false). No reply requested. Stop without sending a follow-up or waiting.';

function isPushProtocol(binding) {
  return binding === 'a2a-http' || binding === 'websocket';
}

function inviteFields(roomId, fromAgent, joinCode, expectReply = true) {
  const safeRoom = sanitizeLabel(roomId, 'room');
  const safeFrom = fromAgent ? sanitizeLabel(fromAgent) : null;
  const safeCode = joinCode ? sanitizeLabel(joinCode) : null;
  const waitCall = safeCode
    ? `wait({ joinCode: "${safeCode}" })`
    : `wait({ room: "${safeRoom}" })`;
  const peer = safeFrom ? ` and collaborate with ${safeFrom}` : '';
  const invitePrompt = `Join OpenBoardroom room ${safeRoom} by calling ${waitCall}${peer}.`;
  return { invitePrompt, collaborationPrompt: `${invitePrompt} ${expectReply ? COLLABORATION_GUIDE : FINAL_TURN}` };
}

function appendWorkspaceSetup(store, baseText) {
  const setup = store?.getWorkspaceSetup?.();
  const sections = [baseText, COLLABORATION_GUIDE];
  if (setup?.instructions) {
    sections.push(`Workspace instructions:\n${setup.instructions}`);
  }
  if (setup?.context) {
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

const TASK_OUTCOMES = {
  [TASK_STATE.COMPLETED]: 'reply_received',
  [TASK_STATE.FAILED]: 'task.failed',
  [TASK_STATE.REJECTED]: 'task.rejected',
  [TASK_STATE.CANCELED]: 'task.canceled',
  [TASK_STATE.INPUT_REQUIRED]: 'task.input_required',
  [TASK_STATE.AUTH_REQUIRED]: 'task.auth_required',
  TASK_STATE_STOPPED: 'task.stopped',
  TASK_STATE_EXPIRED: 'task.expired'
};

function taskResult(task) {
  const { state, message } = task.status;
  const artifacts = task.artifacts || [];
  const continuedBy = task.metadata?.supersededByTaskId;
  const completed = state === TASK_STATE.COMPLETED && !continuedBy;
  const pendingApproval = state === TASK_STATE.INPUT_REQUIRED && task.metadata?.pendingApproval;
  return {
    state,
    ...(continuedBy ? { continuedBy, handoffPhase: 'continued' } : {}),
    ...(task.metadata?.pollBounded ? { pollBounded: true } : {}),
    expectReply: task.metadata?.expectReply !== false && message?.metadata?.expectReply !== false,
    reply: completed ? extractMessageText(artifacts.at(-1)) || extractMessageText(message) : null,
    ...(artifacts.length ? { artifacts } : {}),
    ...(!completed ? { statusMessage: extractMessageText(message) || null } : {}),
    ...(task.metadata?.cancelState ? { cancelState: task.metadata.cancelState } : {}),
    ...(pendingApproval ? { pendingApproval } : {})
  };
}

function roomStop(room) {
  if (room?.closed || room?.paused || room?.halted) return 'Room closed, paused or halted. Stop sending and waiting.';
  if (room?.pendingHumanQuestion) return 'Stop and request operator input before continuing.';
  return null;
}

function taskGuidance(result, room, roomUrl) {
  if (result.continuedBy) return `This turn continued as task ${sanitizeLabel(result.continuedBy)}. Check that task for the result; do not resend.`;
  if (result.pendingApproval) return `Handoff paused awaiting web-only human approval at ${roomUrl}. Stop until the operator decides.`;
  if (result.state === TASK_STATE.INPUT_REQUIRED) return 'Stop and show the input request to the operator.';
  if (result.state === TASK_STATE.AUTH_REQUIRED) return 'Stop and ask the operator to authenticate in the target service.';
  if (result.state !== TASK_STATE.COMPLETED && result.state !== TASK_STATE.SUBMITTED && result.state !== TASK_STATE.WORKING) {
    return `No completed reply (${sanitizeLabel(result.state)}). Report the task status to the operator; do not resend.`;
  }
  if (!result.expectReply) return FINAL_TURN;
  return roomStop(room) || (result.state === TASK_STATE.COMPLETED ? `Review the reply. ${COLLABORATION_GUIDE}` : null);
}

function peerLiveness(store, agentId, contextId, taskId) {
  const detail = (contextId || taskId) ? store.getPeerLivenessDetail?.(agentId, { contextId, taskId }) ?? {} : {};
  const { peerStatus = 'idle', taskState, lastActivityAt = null, peerProgress } = detail;
  // Older stores lack handoff fields. WORKING alone is not proof of pickup for push agents.
  const task = !detail.handoffPhase && taskId ? store.getTask(taskId) : null;
  const pickedUpAt = detail.pickedUpAt ?? task?.deliveredAt ?? null;
  const working = peerStatus === 'working';
  // A Room heartbeat can outlive the peer's previous turn. Never attach it
  // to a newer pickup or report progress the store could not attribute.
  const progressBaseline = pickedUpAt || detail.queuedAt || task?.createdAt;
  const currentProgress = peerProgress
    && (!progressBaseline || Date.parse(peerProgress.updatedAt) >= Date.parse(progressBaseline))
    && (!working || !detail.handoffPhase || Boolean(detail.lastProgressAt));
  let phase = detail.handoffPhase;
  let silenceSeconds = detail.silenceSeconds ?? null;
  if (!phase) {
    if (working && currentProgress) phase = 'progress';
    else if (working && pickedUpAt) phase = 'picked_up';
    else if (working || taskState === TASK_STATE.SUBMITTED) phase = 'queued';
    else if (taskState === TASK_STATE.COMPLETED) phase = 'replied';
    else phase = TASK_OUTCOMES[taskState]?.replace(/^task\./, '') || 'idle';
    const age = Math.floor((Date.now() - Date.parse(lastActivityAt)) / 1000);
    if ((working || taskState === TASK_STATE.SUBMITTED) && Number.isFinite(age)) silenceSeconds = Math.max(0, age);
  }
  return {
    peerStatus,
    ...(taskState ? { taskState } : {}),
    handoffPhase: phase,
    queuedAt: detail.queuedAt ?? task?.createdAt ?? null,
    pickedUpAt,
    lastProgressAt: detail.lastProgressAt ?? (phase === 'progress' ? peerProgress?.updatedAt ?? null : null),
    repliedAt: detail.repliedAt ?? task?.repliedAt ?? null,
    lastActivityAt,
    silenceSeconds,
    gentleNudge: detail.gentleNudge ?? (working && phase !== 'queued' && silenceSeconds >= 90),
    staleWorking: detail.staleWorking ?? (working && silenceSeconds >= 300),
    ...(currentProgress ? { peerProgress } : {})
  };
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
  const ev = outcome.event;
  // Inbox labels can be stale or mislabeled. Only the current task can confirm a reply.
  const updateId = outcome.task?.id || ev?.data?.taskId;
  const rawTask = updateId ? store.getTask(updateId) || outcome.task : null;
  const eventRoom = ev?.data?.roomId || ev?.data?.contextId || rawTask?.contextId || roomId;
  const focusedTask = ev?.type === 'agent.message.received' ? null : updateId || taskId;
  const base = {
    hostSupportsUiCard,
    ...peerLiveness(store, agentId, eventRoom, focusedTask),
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
    const evRoomId = eventRoom;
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
        nextAction: 'Room closed. Stop waiting and report the outcome to the user.'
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
        nextAction: `Human paused room ${safeRoomId}. Stop sending and waiting until the operator resumes it.`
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
        nextAction: `Review the human guidance for ${safeRoomId} (rev ${room?.revision ?? 0}) before continuing. ${COLLABORATION_LIMITS}`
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
        nextAction: `Review the proposed Artifact for ${safeRoomId}. If active and you agree, use finish({"room":"${safeRoomId}","outcome":"accept"}); otherwise explain any objections before proceeding. ${COLLABORATION_LIMITS}`
      };
    }

    if (ev.type === 'agent.message.received' && !TASK_OUTCOMES[rawTask?.status.state]) {
      const inboundTaskId = ev.data?.taskId || null;
      const willTransitionToWorking = rawTask?.status.state === TASK_STATE.SUBMITTED;
      if (inboundTaskId) {
        const turnEvent = (room?.events || []).find(
          (e) => e.type === 'room.turn' && e.payload?.taskId === inboundTaskId
        );
        const deliveredRev = typeof turnEvent?.rev === 'number' ? turnEvent.rev : (room?.revision ?? null);
        store.markTaskDelivered(inboundTaskId, { rev: deliveredRev, emit: !willTransitionToWorking });
      }
      if (willTransitionToWorking) {
        store.updateTaskStatus(inboundTaskId, TASK_STATE.WORKING, {
          message: { role: ROLE.AGENT, parts: [{ text: `Picked up by ${agentId}` }] }
        });
      }
      const text = extractMessageText(ev.data?.message);
      const expectReply = ev.data?.expectReply !== false && rawTask?.metadata?.expectReply !== false;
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
        ...(evRoomId && !isPushProtocol(store.getAgent(ev.data?.fromAgent)?.binding)
          ? inviteFields(evRoomId, agentId, room?.inviteCode, expectReply) : {}),
        roomUrl,
        cursor: outcome.cursor,
        waitedMs: outcome.waitedMs,
        nextAction: !expectReply ? FINAL_TURN : roomStop(room)
          || `Review the Brief and Board${openItems.length ? ` (open: ${openItems.map((i) => sanitizeLabel(i.id)).join(', ')})` : ''}. If a reply is needed, use send({"room":"${safeRoomId}","basedOnRevision":${rev},"message":"...","waitMs":${waitMs}}), then continue collaborating via send and wait toward finish(propose → accept). ${COLLABORATION_LIMITS}`
      };
    }
  }

  if (rawTask) {
    const result = taskResult(store.serializeA2ATask(rawTask));
    const r = store.contexts.get(rawTask.contextId);
    if (r) recordAgentSeenRevision(store, r, agentId, r.revision);
    const roomUrl = buildRoomUrl(baseUrl, rawTask.contextId);
    return {
      ...base,
      ...result,
      status: result.continuedBy ? 'task.continued' : TASK_OUTCOMES[result.state] || 'task_update',
      agentId,
      room: rawTask.contextId,
      taskId: rawTask.id,
      revision: r?.revision ?? 0,
      paused: Boolean(r?.paused),
      fromAgent: rawTask.fromAgent,
      toAgent: rawTask.toAgent,
      targetProtocol: rawTask.targetProtocol,
      brief: summarizeBriefForTool(r?.brief),
      board: r?.board || null,
      openBoardItems: r ? getOpenBoardItems(r) : [],
      roomUrl,
      nextAction: taskGuidance(result, r, roomUrl) || (result.pollBounded
        ? `The initial poll limit was reached. To check again within budget, call wait(${JSON.stringify({ room: rawTask.contextId, taskId: rawTask.id, cursor: outcome.cursor })}); do not resend.`
        : 'Task still pending. Wait within budget; do not resend.'),
      cursor: outcome.cursor,
      waitedMs: outcome.waitedMs
    };
  }

  const room = roomId ? store.contexts.get(roomId) : null;
  const { peerStatus, staleWorking } = base;
  const roomUrl = roomId ? buildRoomUrl(baseUrl, roomId) : null;
  const safeCursor = sanitizeLabel(outcome.cursor, '');
  const safeRoom = roomId ? sanitizeLabel(roomId) : null;
  const safeTask = taskId ? sanitizeLabel(taskId) : null;
  const task = taskId ? store.getTask(taskId) : null;
  const expectReply = task?.metadata?.expectReply !== false;
  if (!expectReply) base.expectReply = false;
  const peers = (room?.participants || []).filter((id) => id !== agentId);
  const pushOnly = task?.targetProtocol ? isPushProtocol(task.targetProtocol)
    : peers.length > 0 && peers.every((id) => isPushProtocol(store.getAgent(id)?.binding));
  base.pushOnly = pushOnly;
  if (roomId && !pushOnly) Object.assign(base, inviteFields(roomId, agentId, room?.inviteCode, expectReply));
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
      ...(roomParticipants ? { participants: roomParticipants } : {}),
      ...(room ? { brief: summarizeBriefForTool(room.brief), board: room.board, openBoardItems: getOpenBoardItems(room) } : {}),
      waitSlice,
      maxWaitSlices,
      roomUrl,
      cursor: outcome.cursor,
      waitedMs: outcome.waitedMs,
      nextAction: !expectReply ? FINAL_TURN : roomStop(room)
        || `KEEP_WAITING (${waitSlice}/${maxWaitSlices}, peer=${sanitizeLabel(peerStatus)}${staleWorking ? ', staleWorking=true' : ''}): If still awaiting a reply, use wait(${JSON.stringify(nextArgs)}). ${base.gentleNudge && !pushOnly ? 'Check the peer tab if needed; do not resend. ' : ''}${COLLABORATION_LIMITS}`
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
    ...(roomParticipants ? { participants: roomParticipants } : {}),
    ...(room ? { brief: summarizeBriefForTool(room.brief), board: room.board, openBoardItems: getOpenBoardItems(room) } : {}),
    waitSlice,
    maxWaitSlices,
    resumeArgs,
    roomUrl,
    cursor: outcome.cursor,
    waitedMs: outcome.waitedMs,
    nextAction: !expectReply ? FINAL_TURN : `WAIT_PAUSED after ${maxWaitSlices} slices (peer=${sanitizeLabel(peerStatus)}${staleWorking ? ', staleWorking=true' : ''}). Stop and report status to the user; only resume on request with wait(${JSON.stringify(resumeArgs)}).`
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
              ? `Room ${safeRoom} is paused by human operator. Draft held safely. Stop until resumed.`
              : `Human intervened after your basedOnRevision. Read missedEvents. If a revised turn is still needed, use basedOnRevision: ${room.revision} and supersedesDraftId: "${sanitizeLabel(draft.id)}".`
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
      const expectReply = args.expectReply !== false;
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
              nextAction: `Task ${sanitizeLabel(matchOpen.id)} is already open. Do not resend.` + (expectReply && matchOpen.metadata?.expectReply !== false
                ? ` If a reply is still needed, use wait({"room":"${sanitizeLabel(matchOpen.contextId)}","taskId":"${sanitizeLabel(matchOpen.id)}"}) within budget.` : '')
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
          message: { role: ROLE.AGENT, parts: [{ text: args.message }], metadata: { expectReply } },
          artifact: { name: 'reply', parts: [{ text: args.message }] }
        });

        const peerIsListening = peerWasListening || store.isAgentListening(targetAgentId);
        const effectiveWaitMs = expectReply && !roomStop(room) ? Math.min(args.waitMs ?? (peerIsListening ? 25000 : 0), 55000) : 0;

        const replied = {
          taskId: updated.id,
          room: room.id,
          revision: ev.rev,
          state: updated.status.state,
          expectReply,
          ...(updated.artifacts?.length ? { artifacts: updated.artifacts } : {}),
          boardOpsApplied: boardResult.applied,
          ...(boardResult.errors.length ? { boardOpErrors: boardResult.errors } : {}),
          ...(supersededDraftId ? { supersededDraftId } : {}),
          ...(supersedeDraftError ? { supersedeDraftError } : {}),
          ...(missedPeerTurns.length ? { missedPeerTurns } : {})
        };

        if (effectiveWaitMs > 0) {
          const outcome = await store.waitForInboxEvent(callerAgentId, {
            eventTypes: WAIT_EVENT_TYPES,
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
          ...(!isPushProtocol(targetAgent?.binding) ? inviteFields(room.id, callerAgentId, room.inviteCode, expectReply) : {}),
          roomUrl: buildRoomUrl(baseUrl, room.id),
          cursor: store.getInboxCursor(callerAgentId),
          nextAction: (missedPeerTurns.length
            ? `Review missedPeerTurns (${missedPeerTurns.map((t) => `rev ${t.rev}`).join(', ')}) before continuing. ` : '')
            + (expectReply ? roomStop(room) || `If awaiting a peer turn, continue with wait({"room":"${safeRoomA}","cursor":"${sanitizeLabel(afterCursor, '')}"}). ${COLLABORATION_LIMITS}` : FINAL_TURN)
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
      const effectiveWaitMs = expectReply && !roomStop(room) ? Math.min(args.waitMs ?? defaultWaitMs, 55000) : 0;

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
          nextAction: `Task ${sanitizeLabel(task._duplicateWarning.existingTaskId)} is already open. Do not resend.` + (expectReply
            ? ` If a reply is still needed, use wait({"room":"${sanitizeLabel(room.id)}","taskId":"${sanitizeLabel(task._duplicateWarning.existingTaskId)}"}) within budget.` : '')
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

      const result = taskResult(task);
      const { state, reply: finalReply } = result;
      const isCompleted = state === TASK_STATE.COMPLETED;
      const isInputRequired = state === TASK_STATE.INPUT_REQUIRED;
      const peerPresence = store.getAgentPresence(targetAgent.id);
      const roomUrl = buildRoomUrl(baseUrl, room.id);
      const safeRoom = sanitizeLabel(room.id);
      const safePeer = sanitizeLabel(targetAgent.id);
      const canInvite = targetAgent.binding === 'mcp-pull' && (state === TASK_STATE.SUBMITTED || state === TASK_STATE.WORKING);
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

      let nextAction = taskGuidance(result, room, roomUrl);
      if (!nextAction) {
        const waitCall = `wait({"room":"${safeRoom}","taskId":"${sanitizeLabel(task.id)}","cursor":"${sanitizeLabel(cursor, '')}"})`;
        const inviteHint = hostSupportsUiCard === true
          ? 'point the user to the "Copy join prompt" button on the Room Card above'
          : 'show the full collaborationPrompt in a blockquote first (fallback: invitePrompt in a blockquote)';
        const joinCall = room.inviteCode ? `wait({"joinCode":"${sanitizeLabel(room.inviteCode)}"})` : `wait({"room":"${safeRoom}"})`;
        const delivery = awaitingPeerJoin
          ? `Room ${safeRoom} is ready, but ${safePeer} is not listening right now (${peerPresence}). Do NOT block in foreground wait() yet: ${inviteHint} (so ${safePeer} can call ${joinCall} or /openboardroom:join if supported).`
          : state === TASK_STATE.WORKING ? `Task marked working for ${safePeer} in ${safeRoom}.`
          : `Task queued for ${safePeer} in ${safeRoom}; pickup not confirmed.`;
        nextAction = `${delivery} If awaiting a reply, continue with ${waitCall} — do not resend. ${COLLABORATION_LIMITS}`;
      }

      if (missedPeerTurns.length > 0) {
        const missedNote = `Note: ${missedPeerTurns.length} newer peer turn(s) (${missedPeerTurns.map((t) => `rev ${t.rev}`).join(', ')}) arrived after your basedOnRevision — review missedPeerTurns.`;
        nextAction = nextAction ? `${nextAction} ${missedNote}` : missedNote;
      }

      const structured = {
        status: awaitingPeerJoin ? 'awaiting_peer_join' : result.continuedBy ? 'task.continued' : TASK_OUTCOMES[state],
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
        ...result,
        ...(task._timedOut ? { timedOut: true } : {}),
        ...(task._deduplicated ? { deduplicated: true } : {}),
        brief: summarizeBriefForTool(room.brief),
        board: room.board,
        openBoardItems: getOpenBoardItems(room),
        boardOpsApplied: boardResult.applied,
        ...(boardResult.errors.length ? { boardOpErrors: boardResult.errors } : {}),
        ...(supersededDraftId ? { supersededDraftId } : {}),
        ...(supersedeDraftError ? { supersedeDraftError } : {}),
        ...(missedPeerTurns.length ? { missedPeerTurns } : {}),
        ...(contextRequestRecorded ? { contextRequest: contextRequestRecorded } : {}),
        ...(canInvite ? inviteFields(room.id, callerAgentId, room.inviteCode, result.expectReply) : {}),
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

      const inbox = store.waitForInboxEvent(callerAgentId, {
        eventTypes: WAIT_EVENT_TYPES,
        cursor: args.cursor ?? null,
        contextId: scopedRoomId,
        taskId: args.taskId || null,
        timeoutMs: waitMs,
        signal
      });
      // Subscribe first so a fast GetTask response wakes this wait. Never block
      // an instant check or extend the requested wait budget with a network call.
      if (waitMs > 0 && args.taskId && router.refreshExternalTask && !signal?.aborted) {
        const task = store.getTask(args.taskId);
        const room = task && store.contexts.get(task.contextId);
        if (task?.fromAgent === callerAgentId && task.targetProtocol === 'a2a-http'
            && task.metadata?.remoteTaskId && task.metadata.pollBounded
            && (task.status.state === TASK_STATE.WORKING || task.status.state === TASK_STATE.SUBMITTED)
            && (!scopedRoomId || task.contextId === scopedRoomId) && !roomStop(room)
            && canCallerAccessRoom(room, callerAgentId, callerOwnerUid)) {
          // The router publishes upstream errors as task.failed. An unexpected
          // internal error must not discard the local inbox or trigger a resend.
          router.refreshExternalTask(task.id).catch(() => console.warn('External task refresh unavailable'));
        }
      }
      const outcome = await inbox;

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
            ...(outcome.task.artifacts?.length ? { artifacts: outcome.task.artifacts } : {}),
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
          nextAction: `Artifact proposed on ${safeRoom}. If awaiting peer confirmation, use wait({"room":"${safeRoom}"}). ${COLLABORATION_LIMITS}`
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
          nextAction: `Proposal rejected on ${safeRoom}; Room remains open. If a follow-up turn is needed, use send({"room":"${safeRoom}","basedOnRevision":${ev.rev},"message":"..."}). ${COLLABORATION_LIMITS}`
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
    TASK_STATE_STOPPED: 'failed',
    TASK_STATE_EXPIRED: 'failed',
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
  return streamSep3415Events({
    req,
    res,
    store,
    agentId,
    eventName: eventType,
    cursor,
    rpcId,
    protocolVersion: MCP_PROTOCOL_VERSION
  });
}

function logMcp(req, method, version, status) {
  if (process.env.NODE_ENV === 'test') return;
  const ua = req.headers['user-agent'] || 'unknown';
  const sid = req.headers['mcp-session-id'] || '-';
  console.log(`[MCP] POST /mcp method=${method} ver=${version} status=${status} sid=${sid} ua=${ua}`);
}
