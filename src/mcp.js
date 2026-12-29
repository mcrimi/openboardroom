import crypto from 'node:crypto';
import { resolveCallerIdentity, sendJson } from './a2a.js';
import {
  CURRENT_MCP_SERVER_VERSION,
  OPEN_STATES,
  ROLE,
  TASK_STATE,
  computeTaskDeliveryState,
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
  analyzeBriefConstraints,
  appendRoomEvent,
  applyBoardOps,
  briefForbidsExtending,
  coerceBriefText,
  ensureRoomFields,
  findMissedHumanInterventions,
  getOpenBoardItems,
  holdStaleDraft,
  normalizeBrief,
  normalizeStructuredArtifact,
  recordAgentSeenRevision,
  serializeRoomForUi,
  turnExtensionBlocker
} from './rooms.js';
import {
  formatSecretBlockMessage,
  sanitizeLabel
} from './security.js';
import { scanValueFailClosed } from './router.js';
import {
  signExtendTurnsState,
  verifyExtendTurnsState
} from './crypto.js';
import {
  MCP_CLIENT_INFO_META_KEY,
  MCP_EVENTS_CATALOG,
  MCP_EVENTS_ERROR_CODES,
  MCP_PROTOCOL_VERSION_META_KEY,
  VALID_EVENT_NAMES,
  clientDeclaresExtension,
  clientSupportsFormElicitation,
  formatSep2663Task,
  matchesEventFilter,
  streamMcpSubscriptions,
  streamSep3415Events,
  toEventOccurrence,
  withServerInfoMeta
} from './mcp-frontier.js';

export const MCP_PROTOCOL_VERSION = '2026-07-28';
export const SUPPORTED_MCP_VERSIONS = ['2026-07-28'];

/**
 * OpenTalkback v4.1.0 Pure Event-Driven 5-Tool MCP 2026-07-28 Surface.
 * Zero pull-polling (`wait` removed — use SEP-3415 Events `events/stream` / `events/subscribe` / `events/poll`,
 * `subscriptions/listen`, SEP-2663 Tasks, and MRTR Elicitation).
 */
export const MCP_TOOLS = [
  {
    name: 'list_agents',
    title: 'List Cloud Agents',
    description: 'Discover cloud MCP 2026-07-28 harnesses and A2A v1.0 peers belonging to your account (or sharing a Room with you), including truthful presence (listening, connected, offline), deliveryMode, subscriptionScope, isSelf marker, skills, approval policies, and active openRooms.',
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
    name: 'inbox',
    title: 'Check OpenTalkback Inbox',
    description: 'Cheap, read-only inbox summary of Rooms where you are a participant: unread counts, whose turn it is, how long each thread has waited, truthful delivery states (queued, delivered, read, working, waiting_for_approval), copy-paste nudges when a peer is not listening, and the exact next action. Each Room appears once.',
    inputSchema: {
      type: 'object',
      properties: {
        includeAll: { type: 'boolean', description: 'Include idle/settled open conversations where no reply is pending and unreadCount is 0 (default false returns only actionable threads and idleRoomCount).' }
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
    title: 'Send Message / Room Turn',
    description: 'Message a peer colleague or reply in a Room. When `room` and `brief.goal` are omitted (and `newRoom` is not true), automatically continues the most recently updated open Room containing both you and `to` (preferring 2-participant direct conversations over multi-party rooms and skipping paused/halted rooms), or opens a new Room if none exists. Pass `room` to reply in a specific thread, `brief: { goal, done_when }` or `newRoom: true` to open a fresh scoped Room, or `replyToTaskId`/`replyToMessageId` to complete a specific inbound task (omitting `room` will NOT auto-complete an unanswered inbound task; invalid reply targets are rejected cleanly, and 2+ open inbound tasks require explicit disambiguation). Non-blocking and event-driven: notifies the peer via SEP-3415 Events, room://{roomId} updates, or A2A v1.0 SendMessage (returning a SEP-2663 Task handle when io.modelcontextprotocol/tasks is declared, and pausing via MRTR elicitation when a turn budget is reached). Supports `kind: "progress"` (explicit working signal), strictly atomic `boardOps` (any invalid op rejects the send cleanly with zero mutation), `attachments`, `basedOnRevision` CAS (holds on human intervention, warns on missed peer turns), `supersedesDraftId`, and `requestId` idempotency.',
    inputSchema: {
      type: 'object',
      required: ['message'],
      properties: {
        to: { type: 'string', description: 'Target agent ID from list_agents (required when `room` is omitted; optional when replying in an existing `room`).' },
        room: { type: 'string', description: 'Existing Room / conversation ID to reply in. Omit (without `newRoom` or `brief.goal`) to auto-continue your latest open direct conversation with `to` (skipping paused/halted rooms).' },
        newRoom: { type: 'boolean', description: 'Set true to force opening a brand-new Room instead of continuing an existing open conversation with `to`.' },
        message: { type: 'string', description: 'Turn message text (or short working heartbeat when kind="progress").' },
        kind: {
          type: 'string',
          enum: ['turn', 'progress'],
          description: 'Defaults to "turn". Set "progress" on an existing open Room to publish a non-turn working heartbeat (marks inbound task as working).'
        },
        brief: {
          type: 'object',
          description: 'Optional shared Task/Room Brief (`goal` and `done_when`). Passing a new `brief.goal` without `room` opens a fresh scoped Room; passing `brief` on an existing `room` updates the current task goal inside that ongoing conversation.',
          properties: {
            goal: { type: 'string', description: 'One-sentence goal for the task or Room.' },
            done_when: { type: 'string', description: 'Explicit exit criteria for when the task or Room is finished.' },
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
          description: 'Optional Board updates validated and applied atomically with this turn: propose, accept (D1), dispute, withdraw, or resolve (Q1). If any op is invalid, the entire send is rejected with zero Room/Board mutation.',
          items: {
            type: 'object',
            required: ['op'],
            properties: {
              op: { type: 'string', enum: ['propose', 'accept', 'dispute', 'withdraw', 'resolve'] },
              id: { type: 'string', description: 'Existing Board item short ID (e.g. D1, Q1).' },
              text: { type: 'string', description: 'Decision text, objection/position, or resolution note.' }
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
        basedOnRevision: { type: 'integer', minimum: 0, description: 'Room revision this turn was drafted against. Holds draft safely if the human intervened since; attaches staleRevisionWarning if a peer agent posted since.' },
        supersedesDraftId: { type: 'string', description: 'Optional held draft ID from a prior draft_held response that this revised turn supersedes.' },
        replyToTaskId: { type: 'string', description: 'Optional specific open inbound taskId to complete. Rejected with invalid_reply_target if not found/open on this Room. Auto-detected only when `room` is explicit, exactly one inbound task is open, and you have seen it.' },
        replyToMessageId: { type: 'string', description: 'Optional specific inbound messageId (`msg_*`) to correlate and complete its open inbound task. Rejected with invalid_reply_target if not found/open on this Room.' },
        requestId: { type: 'string', description: 'Optional caller-supplied idempotency key (applies to ALL sends including expectReply: false; reusing with different payload returns 409 Conflict).' },
        skill: { type: 'string', description: 'Optional A2A skill ID to invoke.' },
        contextRequest: {
          type: 'object',
          description: 'Ask the human operator a question on the Room (max 3 per Room).',
          properties: { question: { type: 'string' } },
          required: ['question']
        },
        expectReply: { type: 'boolean', description: 'Set false on a final/informational message when no reply is needed (default true). Counts toward turnCount, tracks per-message delivery/read timestamps, leaves whoseTurn null, and honors requestId idempotency.' },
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
    name: 'read_room',
    title: 'Read / Join Room State',
    description: 'Non-blocking, permissioned read of a Room (Brief, Decision Board, turns since `fromRevision`, held drafts, human approval receipts, and closing Artifact) — the canonical companion to thin-payload SEP-3415 Events and `room://{roomId}` resources. Marks inbound messages as `read` (distinct from `working`). Omit `room` to list your enriched openRooms, pass `joinCode` to join an invited cross-owner Room, or pass `attachmentId` to read a pinned attachment.',
    inputSchema: {
      type: 'object',
      properties: {
        room: { type: 'string', description: 'Room ID to read. Omit to list your enriched openRooms.' },
        joinCode: { type: 'string', description: 'Optional 8-character Room invite code to join a cross-owner Room.' },
        fromRevision: { type: 'integer', minimum: 0, description: 'Return only events strictly newer than this revision.' },
        attachmentId: { type: 'string', description: 'Read bytes of a pinned Room attachment (requires `room`).' },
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
          description: 'propose: submit structured Artifact; accept: agree and close Room; reject: keep Room open with reason; cancel: cancel a taskId or close Room.'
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
    title: 'Start OpenTalkback Room',
    description: 'Start an event-driven OpenTalkback Room with another MCP 2026-07-28 harness or A2A v1.0 agent.',
    arguments: [
      { name: 'peer', description: 'Optional target peer agent ID from list_agents.', required: false },
      { name: 'goal', description: 'Optional one-sentence collaboration goal for the Room.', required: false }
    ]
  },
  {
    name: 'join',
    title: 'Join OpenTalkback Room',
    description: 'Read and join an OpenTalkback Room (optionally with an invite code) using event-driven SEP-3415 subscriptions.',
    arguments: [
      { name: 'code', description: 'Optional 8-character Room invite code or Room ID.', required: false }
    ]
  },
  {
    name: 'review',
    title: 'Start Cross-Agent Review Room',
    description: 'Open a structured OpenTalkback Room with a peer agent using a Brief (goal + done_when) and Board decisions.',
    arguments: [
      { name: 'peer', description: 'Optional peer agent ID from list_agents.', required: false },
      { name: 'goal', description: 'What the two agents should accomplish or review together.', required: true }
    ]
  }
];

const AUTO_REGISTER_METHODS = new Set([
  'server/discover',
  'tools/list',
  'tools/call',
  'prompts/list',
  'prompts/get',
  'events/list',
  'events/poll',
  'events/stream',
  'events/subscribe',
  'subscriptions/listen',
  'skills/list',
  'skills/get',
  'resources/list',
  'resources/read',
  'resources/directory/read'
]);

const REMOVED_LEGACY_TOOLS = {
  wait:
    'wait() pull-polling has been removed in OpenTalkback (v3.0+). Subscribe to SEP-3415 Events (events/stream, events/subscribe, or events/poll) or subscriptions/listen for wake-ups, and call read_room({ room }) or resources/read("room://{roomId}") to fetch full authorized Room state.',
  resolve_approval:
    'resolve_approval has been permanently removed from MCP for security. Approvals can only be resolved by a signed-in human operator on the OpenTalkback Studio web UI.',
  register_self:
    'register_self has been removed from MCP so bearer tokens never enter LLM chat history. Register agents via OAuth 2.1 CIMD or the OpenTalkback Studio web UI.',
  inspect_agent_card:
    'inspect_agent_card has moved to the OpenTalkback Studio web UI and /.well-known/agent-card.json.'
};

const MCP_NAME_SOURCE_FIELD = {
  'tools/call': 'name',
  'prompts/get': 'name',
  'resources/read': 'uri',
  'resources/directory/read': 'uri',
  'skills/get': 'uri',
  'events/poll': 'name',
  'events/stream': 'name',
  'events/subscribe': 'name',
  'events/unsubscribe': 'name',
  'tasks/get': 'taskId',
  'tasks/update': 'taskId',
  'tasks/cancel': 'taskId'
};

function extractRequestedProtocolVersion(req, params) {
  const fromMeta = params?._meta?.[MCP_PROTOCOL_VERSION_META_KEY];
  if (typeof fromMeta === 'string' && fromMeta.trim()) return fromMeta.trim();
  const fromHeader = req.headers['mcp-protocol-version'];
  if (typeof fromHeader === 'string' && fromHeader.trim()) return fromHeader.trim();
  if (typeof params?.protocolVersion === 'string' && params.protocolVersion.trim()) {
    return params.protocolVersion.trim();
  }
  return null;
}

function decodeMcpHeaderValue(raw) {
  if (typeof raw !== 'string') return { ok: false };
  if (raw.startsWith('=?base64?') && raw.endsWith('?=')) {
    const inner = raw.slice('=?base64?'.length, -2);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(inner)) return { ok: false };
    return { ok: true, value: Buffer.from(inner, 'base64').toString('utf8') };
  }
  return { ok: true, value: raw };
}

function headerMismatchError(id, message) {
  return {
    status: 400,
    headers: { 'mcp-protocol-version': MCP_PROTOCOL_VERSION },
    payload: {
      jsonrpc: '2.0',
      id: id ?? null,
      error: {
        code: -32020,
        message
      }
    }
  };
}

/**
 * Validates Streamable HTTP mirrored headers against the JSON-RPC body per MCP 2026-07-28 (SEP-2243).
 */
function validateStreamableHttpHeaders(req, body) {
  const params = body?.params;
  const headerProto = typeof req.headers['mcp-protocol-version'] === 'string'
    ? req.headers['mcp-protocol-version'].trim()
    : '';
  const metaProto = typeof params?._meta?.[MCP_PROTOCOL_VERSION_META_KEY] === 'string'
    ? params._meta[MCP_PROTOCOL_VERSION_META_KEY].trim()
    : '';
  if (headerProto && metaProto && headerProto !== metaProto) {
    return headerMismatchError(
      body?.id,
      `Header mismatch: MCP-Protocol-Version header '${headerProto}' does not match _meta protocolVersion '${metaProto}'.`
    );
  }

  const headerMethod = typeof req.headers['mcp-method'] === 'string'
    ? req.headers['mcp-method'].trim()
    : '';
  if (headerMethod && headerMethod !== body.method) {
    return headerMismatchError(
      body?.id,
      `Header mismatch: Mcp-Method header '${headerMethod}' does not match body method '${body.method}'.`
    );
  }

  const headerNameRaw = typeof req.headers['mcp-name'] === 'string'
    ? req.headers['mcp-name']
    : '';
  if (headerNameRaw) {
    const decoded = decodeMcpHeaderValue(headerNameRaw);
    if (!decoded.ok) {
      return headerMismatchError(body?.id, 'Header mismatch: malformed Base64 sentinel in Mcp-Name header.');
    }
    const sourceKey = MCP_NAME_SOURCE_FIELD[body.method];
    if (sourceKey) {
      const bodyTarget = sourceKey === 'taskId'
        ? (params?.taskId || params?.id)
        : params?.[sourceKey];
      if (typeof bodyTarget === 'string' && decoded.value !== bodyTarget) {
        return headerMismatchError(
          body?.id,
          `Header mismatch: Mcp-Name header '${decoded.value}' does not match body params.${sourceKey} '${bodyTarget}'.`
        );
      }
    }
  }

  return null;
}

function logMcpDiagnostic({
  method,
  requestedVersion = null,
  status,
  errorCode = null,
  agentId = null,
  tool = null,
  roomId = null,
  taskId = null,
  durationMs = null
}) {
  if (process.env.NODE_ENV === 'test' && process.env.OPENTALKBACK_TRACE_IN_TEST !== '1') return;
  const shouldLog =
    status >= 400 ||
    method === 'server/discover' ||
    method === 'initialize' ||
    method === 'events/stream' ||
    method === 'subscriptions/listen' ||
    method === 'tools/call' ||
    method === 'tasks/get' ||
    method === 'tasks/update' ||
    method === 'tasks/cancel';
  if (!shouldLog) return;
  console.info(
    JSON.stringify({
      ts: new Date().toISOString(),
      component: 'mcp',
      method: method || 'unknown',
      requestedVersion: requestedVersion || null,
      status,
      ...(agentId ? { agentId } : {}),
      ...(tool ? { tool } : {}),
      ...(roomId ? { roomId } : {}),
      ...(taskId ? { taskId } : {}),
      ...(typeof durationMs === 'number' ? { durationMs } : {}),
      ...(errorCode !== null ? { errorCode } : {})
    })
  );
}

function unsupportedVersionError(id, requested) {
  return {
    status: 400,
    headers: { 'mcp-protocol-version': MCP_PROTOCOL_VERSION },
    payload: {
      jsonrpc: '2.0',
      id: id ?? null,
      error: {
        code: -32022,
        message: 'Unsupported protocol version',
        data: {
          supported: SUPPORTED_MCP_VERSIONS,
          requested: requested || 'legacy'
        }
      }
    }
  };
}

function finalizeResult(result) {
  if (!result || typeof result !== 'object') {
    return { resultType: 'complete', _meta: withServerInfoMeta() };
  }
  return {
    ...(result.resultType ? {} : { resultType: 'complete' }),
    ...result,
    _meta: withServerInfoMeta(result._meta)
  };
}

/**
 * Resolves the calling MCP 2026-07-28 harness identity (stateless per-request).
 */
function resolveMcpCaller({ req, url, params = {}, store, trust, requireMcpAuth = false }) {
  const base = resolveCallerIdentity(req, trust, null, store);
  if (base.error) return { error: base.error, status: 401 };

  const queryAgentRaw = url.searchParams.get('agent') || url.searchParams.get('agentId');
  const queryAgent = typeof queryAgentRaw === 'string' && queryAgentRaw.trim()
    ? sanitizeAgentId(queryAgentRaw)
    : null;
  const headerAgentRaw = req.headers['x-agent-id'];
  const headerAgent = typeof headerAgentRaw === 'string' && headerAgentRaw.trim()
    ? sanitizeAgentId(headerAgentRaw)
    : null;
  const clientInfo = params?._meta?.[MCP_CLIENT_INFO_META_KEY] || params?.clientInfo || null;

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
      clientInfo,
      ownerUid: base.ownerUid || 'local-operator',
      shouldAutoRegister: true
    };
  }

  if (requireMcpAuth) {
    return {
      error: 'Unauthorized: Bearer token required for /mcp. Authenticate via MCP 2026-07-28 OAuth 2.1 (CIMD / PKCE) or mint a per-agent token in OpenTalkback Studio.',
      status: 401
    };
  }

  if (base.authMethod === 'unverified-header') {
    const id = sanitizeAgentId(base.agentId);
    const agent = store.getAgent(id);
    return {
      ...base,
      clientInfo,
      agentId: id,
      ownerUid: agent?.ownerUid || 'local-operator',
      shouldAutoRegister: true
    };
  }

  if (queryAgent && queryAgent !== 'mcp-client') {
    const agent = store.getAgent(queryAgent);
    return {
      agentId: queryAgent,
      clientInfo,
      ownerUid: agent?.ownerUid || 'local-operator',
      authMethod: 'anonymous',
      shouldAutoRegister: true
    };
  }

  if (typeof clientInfo?.name === 'string' && clientInfo.name.trim()) {
    const slug = sanitizeAgentId(clientInfo.name);
    if (slug && slug !== 'mcp-client' && slug !== 'unknown') {
      const agent = store.getAgent(slug);
      return {
        agentId: slug,
        clientInfo,
        ownerUid: agent?.ownerUid || 'local-operator',
        authMethod: 'anonymous',
        shouldAutoRegister: true
      };
    }
  }

  return {
    agentId: 'mcp-client',
    clientInfo,
    ownerUid: 'local-operator',
    authMethod: 'anonymous',
    shouldAutoRegister: false
  };
}

function safeDecodeUriPart(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function isMcpClientExtendEnabled() {
  const raw = process.env.ALLOW_MCP_CLIENT_EXTEND;
  if (raw === '1') return true;
  if (raw === '0') return false;
  return !(process.env.NODE_ENV === 'production' || Boolean(process.env.K_SERVICE));
}

const MAX_MCP_BATCH_SIZE = 20;

export async function handleMcpRequest({
  body,
  req,
  res,
  store,
  router,
  trust,
  baseUrl,
  requireMcpAuth = false,
  webhookManager = null,
  eventStreamMaxMs = undefined,
  eventRotationGraceMs = undefined
}) {
  if (Array.isArray(body)) {
    if (body.length === 0) {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Empty JSON-RPC batch.' }
      }, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
    }
    if (body.length > MAX_MCP_BATCH_SIZE) {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: `JSON-RPC batch exceeds maximum size of ${MAX_MCP_BATCH_SIZE}.` }
      }, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
    }
    const isValidJsonRpcItem = (item) => Boolean(
      item && typeof item === 'object' && !Array.isArray(item) && item.jsonrpc === '2.0' && typeof item.method === 'string'
    );
    const hasStreamingInBatch = body.some((item) => item && typeof item === 'object' && !Array.isArray(item) && (item.method === 'events/stream' || item.method === 'subscriptions/listen'));
    if (!hasStreamingInBatch && body.every((item) => isValidJsonRpcItem(item) && item.id === undefined)) {
      for (const item of body) {
        const itemVersion = extractRequestedProtocolVersion(req, item.params);
        const headerErr = validateStreamableHttpHeaders(req, item);
        if (headerErr) {
          logMcpDiagnostic({ method: item.method, requestedVersion: itemVersion, status: headerErr.status, errorCode: -32020 });
          return sendJson(res, headerErr.status, headerErr.payload, headerErr.headers);
        }
        if (itemVersion && itemVersion !== MCP_PROTOCOL_VERSION) {
          const errOut = unsupportedVersionError(null, itemVersion);
          logMcpDiagnostic({ method: item.method, requestedVersion: itemVersion, status: errOut.status, errorCode: -32022 });
          return sendJson(res, errOut.status, errOut.payload, errOut.headers);
        }
      }
      res.writeHead(202, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
      res.end();
      return;
    }
    const responses = [];
    for (const item of body) {
      if (!isValidJsonRpcItem(item)) {
        responses.push({
          jsonrpc: '2.0',
          id: item && typeof item === 'object' && !Array.isArray(item) && item.id !== undefined ? item.id : null,
          error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request item.' }
        });
        continue;
      }
      if (item.method === 'events/stream' || item.method === 'subscriptions/listen') {
        responses.push({
          jsonrpc: '2.0',
          id: item.id ?? null,
          error: { code: -32600, message: `Streaming method '${item.method}' is not allowed inside a JSON-RPC batch.` }
        });
        continue;
      }
      if (item.id === undefined) continue;
      const itemStartedAt = Date.now();
      const single = await processSingleMcpRpc({ body: item, req, store, router, trust, baseUrl, requireMcpAuth, webhookManager });
      const sc = single.payload?.result?.structuredContent || null;
      logMcpDiagnostic({
        method: item.method,
        requestedVersion: extractRequestedProtocolVersion(req, item.params),
        status: single.status,
        errorCode: single.payload?.error?.code ?? null,
        agentId: single.caller?.agentId || null,
        tool: item.method === 'tools/call' ? (item.params?.name || null) : null,
        roomId: sc?.room || item.params?.arguments?.room || null,
        taskId: sc?.taskId || item.params?.taskId || item.params?.arguments?.taskId || item.params?.arguments?.task_id || null,
        durationMs: Date.now() - itemStartedAt
      });
      if (single.payload) responses.push(single.payload);
    }
    return sendJson(res, 200, responses, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
  }

  if (!body || typeof body !== 'object' || Array.isArray(body) || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return sendJson(res, 400, {
      jsonrpc: '2.0',
      id: body && typeof body === 'object' && !Array.isArray(body) ? (body.id ?? null) : null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 MCP request.' }
    }, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
  }

  // Strict MCP 2026-07-28 version & Streamable HTTP header gate BEFORE streaming or RPC dispatch
  const requestedVersion = extractRequestedProtocolVersion(req, body.params);
  if (body.method === 'initialize') {
    const errOut = unsupportedVersionError(body.id, requestedVersion || '2025-11-25');
    logMcpDiagnostic({ method: body.method, requestedVersion: requestedVersion || '2025-11-25', status: errOut.status, errorCode: -32022 });
    return sendJson(res, errOut.status, errOut.payload, errOut.headers);
  }
  const headerErr = validateStreamableHttpHeaders(req, body);
  if (headerErr) {
    logMcpDiagnostic({ method: body.method, requestedVersion, status: headerErr.status, errorCode: -32020 });
    return sendJson(res, headerErr.status, headerErr.payload, headerErr.headers);
  }
  if (requestedVersion && requestedVersion !== MCP_PROTOCOL_VERSION) {
    const errOut = unsupportedVersionError(body.id, requestedVersion);
    logMcpDiagnostic({ method: body.method, requestedVersion, status: errOut.status, errorCode: -32022 });
    return sendJson(res, errOut.status, errOut.payload, errOut.headers);
  }

  // JSON-RPC notifications (no id) -> 202 Accepted (with immediate stream cancel eviction)
  if (body.id === undefined) {
    if (body.method === 'notifications/cancelled' && body.params?.requestId !== undefined) {
      let url;
      try {
        url = new URL(req.url, baseUrl);
      } catch {
        return sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Malformed request URL.' }
        }, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
      }
      const caller = resolveMcpCaller({ req, url, params: body.params || {}, store, trust, requireMcpAuth });
      if (!caller.error && caller.agentId) {
        store.emit('stream:cancel', { agentId: caller.agentId, requestId: body.params.requestId });
      }
    }
    res.writeHead(202, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
    res.end();
    return;
  }

  // Long-lived SSE streams under MCP 2026-07-28: SEP-3415 `events/stream` & Core `subscriptions/listen`
  if (body.method === 'events/stream' || body.method === 'subscriptions/listen') {
    let url;
    try {
      url = new URL(req.url, baseUrl);
    } catch {
      return sendJson(res, 400, {
        jsonrpc: '2.0',
        id: body.id,
        error: { code: -32600, message: 'Malformed request URL.' }
      }, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
    }
    const params = body.params || {};
    const caller = resolveMcpCaller({ req, url, params, store, trust, requireMcpAuth });
    if (caller.error) {
      const status = caller.status || 401;
      const errorCode = status === 403 ? -32003 : -32001;
      logMcpDiagnostic({ method: body.method, requestedVersion, status, errorCode });
      return sendJson(
        res,
        status,
        {
          jsonrpc: '2.0',
          id: body.id,
          error: { code: errorCode, message: caller.error }
        },
        status === 401
          ? {
              'mcp-protocol-version': MCP_PROTOCOL_VERSION,
              'www-authenticate': `Bearer resource_metadata="${baseUrl.replace(/\/$/, '')}/.well-known/oauth-protected-resource"`
            }
          : { 'mcp-protocol-version': MCP_PROTOCOL_VERSION }
      );
    }

    if (caller.shouldAutoRegister) {
      store.ensureMcpAgent({
        agentId: caller.agentId,
        ownerUid: caller.ownerUid,
        clientInfo: caller.clientInfo,
        userAgent: req.headers['user-agent'] || '',
        baseUrl
      });
    }

    if (body.method === 'events/stream') {
      const eventName = params.name || null;
      if (eventName && !eventName.endsWith('*') && !VALID_EVENT_NAMES.has(eventName)) {
        logMcpDiagnostic({ method: body.method, requestedVersion, status: 404, errorCode: MCP_EVENTS_ERROR_CODES.NOT_FOUND, agentId: caller.agentId });
        return sendJson(res, 404, {
          jsonrpc: '2.0',
          id: body.id,
          error: { code: MCP_EVENTS_ERROR_CODES.NOT_FOUND, message: `Unknown MCP event type: '${eventName}'.`, data: { kind: 'event' } }
        }, { 'mcp-protocol-version': MCP_PROTOCOL_VERSION });
      }
      logMcpDiagnostic({ method: body.method, requestedVersion, status: 200, agentId: caller.agentId });
      const effectiveMaxStreamMs = eventStreamMaxMs ?? (Number(process.env.OPENTALKBACK_EVENT_STREAM_MAX_MS || process.env.OPENBOARDROOM_EVENT_STREAM_MAX_MS) || 60_000);
      const effectiveGraceMs = eventRotationGraceMs ?? 3_000;
      return streamSep3415Events({
        req,
        res,
        store,
        agentId: caller.agentId,
        eventName,
        args: params.arguments || params.args || null,
        cursor: params.cursor ?? null,
        maxAgeMs: typeof params.maxAgeMs === 'number' ? params.maxAgeMs : null,
        heartbeatMs: typeof params.heartbeatMs === 'number' ? params.heartbeatMs : 20000,
        maxStreamMs: effectiveMaxStreamMs,
        rotationGraceMs: effectiveGraceMs,
        rpcId: body.id,
        protocolVersion: MCP_PROTOCOL_VERSION,
        onLifecycle: ({ event, reason, durationMs }) => {
          if (process.env.NODE_ENV === 'test' && process.env.OPENTALKBACK_TRACE_IN_TEST !== '1') return;
          console.info(JSON.stringify({
            ts: new Date().toISOString(),
            component: 'mcp_stream',
            method: 'events/stream',
            agentId: caller.agentId,
            event,
            reason,
            durationMs
          }));
        }
      });
    }

    logMcpDiagnostic({ method: body.method, requestedVersion, status: 200, agentId: caller.agentId });
    return streamMcpSubscriptions({
      req,
      res,
      store,
      caller,
      params,
      rpcId: body.id,
      baseUrl,
      canCallerAccessRoom: (room, agentId, ownerUid) => canCallerAccessRoom(room, agentId, ownerUid, store, caller.authMethod),
      canCallerAccessTaskFn: (task) => canCallerAccessTaskForMcp(caller, task, store),
      ...(eventStreamMaxMs !== undefined ? { maxStreamMs: eventStreamMaxMs } : {}),
      protocolVersion: MCP_PROTOCOL_VERSION
    });
  }

  const ac = new AbortController();
  const onResClose = () => {
    if (!res.writableEnded) ac.abort();
  };
  res.on('close', onResClose);
  const startedAt = Date.now();
  try {
    const outcome = await processSingleMcpRpc({ body, req, store, router, trust, baseUrl, signal: ac.signal, requireMcpAuth, webhookManager });
    if (res.writableEnded || ac.signal.aborted) return;
    const sc = outcome.payload?.result?.structuredContent || null;
    logMcpDiagnostic({
      method: body.method,
      requestedVersion,
      status: outcome.status,
      errorCode: outcome.payload?.error?.code ?? null,
      agentId: outcome.caller?.agentId || null,
      tool: body.method === 'tools/call' ? (body.params?.name || null) : null,
      roomId: sc?.room || body.params?.arguments?.room || null,
      taskId: sc?.taskId || body.params?.taskId || body.params?.arguments?.taskId || body.params?.arguments?.task_id || null,
      durationMs: Date.now() - startedAt
    });
    return sendJson(res, outcome.status, outcome.payload, outcome.headers);
  } finally {
    res.off('close', onResClose);
  }
}

async function processSingleMcpRpc({ body, req, store, router, trust, baseUrl, signal = null, requireMcpAuth = false, webhookManager = null }) {
  const { id = null, method, params = {} } = body;
  const responseHeaders = { 'mcp-protocol-version': MCP_PROTOCOL_VERSION };

  // Strict 2026-07-28 protocol version & header enforcement inside batches too
  const requestedVersion = extractRequestedProtocolVersion(req, params);
  if (method === 'initialize') {
    return unsupportedVersionError(id, requestedVersion || '2025-11-25');
  }
  const headerErr = validateStreamableHttpHeaders(req, body);
  if (headerErr) {
    return headerErr;
  }
  if (requestedVersion && requestedVersion !== MCP_PROTOCOL_VERSION) {
    return unsupportedVersionError(id, requestedVersion);
  }

  let url;
  try {
    url = new URL(req.url, baseUrl);
  } catch {
    return {
      status: 400,
      headers: responseHeaders,
      payload: { jsonrpc: '2.0', id, error: { code: -32600, message: 'Malformed request URL.' } }
    };
  }
  const caller = resolveMcpCaller({ req, url, params, store, trust, requireMcpAuth });
  if (caller.error) {
    const status = caller.status || 401;
    return {
      status,
      headers: status === 401
        ? {
            ...responseHeaders,
            'www-authenticate': `Bearer resource_metadata="${baseUrl.replace(/\/$/, '')}/.well-known/oauth-protected-resource"`
          }
        : responseHeaders,
      payload: {
        jsonrpc: '2.0',
        id,
        error: { code: status === 403 ? -32003 : -32001, message: caller.error }
      }
    };
  }

  if (caller.shouldAutoRegister && AUTO_REGISTER_METHODS.has(method)) {
    store.ensureMcpAgent({
      agentId: caller.agentId,
      ownerUid: caller.ownerUid,
      clientInfo: caller.clientInfo,
      userAgent: req.headers['user-agent'] || '',
      baseUrl
    });
  }

  const hostSupportsUiCard = clientDeclaresExtension(params, MCP_APPS_EXTENSION_ID);
  if (hostSupportsUiCard && caller.agentId && caller.agentId !== 'mcp-client') {
    store.recordAgentCapabilities(caller.agentId, { hostSupportsUiCard: true });
  }

  try {
    switch (method) {
      case 'server/discover': {
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              supportedVersions: SUPPORTED_MCP_VERSIONS,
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
              instructions: buildMcpInstructions(store),
              ttlMs: 60000,
              cacheScope: 'private'
            })
          }
        };
      }

      case 'tools/list': {
        if (caller.agentId && caller.agentId !== 'mcp-client') {
          store.recordAgentToolsList(caller.agentId, CURRENT_MCP_SERVER_VERSION);
        }
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              tools: MCP_TOOLS,
              ttlMs: 300000,
              cacheScope: 'public'
            })
          }
        };
      }

      case 'prompts/list':
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              prompts: MCP_PROMPTS,
              ttlMs: 300000,
              cacheScope: 'public'
            })
          }
        };

      case 'prompts/get': {
        const promptName = params?.name;
        const promptArgs = params?.arguments || {};
        const prompt = buildMcpPrompt(promptName, promptArgs, { store, caller, baseUrl });
        if (!prompt) {
          return {
            status: 404,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown MCP prompt: '${promptName || ''}'.` } }
          };
        }
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(prompt) }
        };
      }

      case 'resources/list': {
        const openRooms = store.listOpenRoomsForAgent(caller.agentId, { ownerUid: caller.ownerUid });
        const roomResources = openRooms.map((r) => ({
          uri: `room://${encodeURIComponent(r.room)}`,
          name: `room-${r.room}`,
          title: r.goal || `Room ${r.room}`,
          description: `Live Room Brief, Decision Board, and Transcript (rev ${r.revision}, ${r.participants.join(' <-> ')}).`,
          mimeType: 'application/json'
        }));
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              resources: [
                ...roomResources,
                ...listMcpAppResources(),
                ...defaultSkillsRegistry.listSkillFileResources()
              ],
              ttlMs: 30000,
              cacheScope: 'private'
            })
          }
        };
      }

      case 'resources/templates/list':
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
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
                  description: 'Read a pinned Room Brief attachment by ID (also available via read_room({ room, attachmentId })).',
                  mimeType: 'text/plain'
                }
              ],
              ttlMs: 300000,
              cacheScope: 'public'
            })
          }
        };

      case 'resources/read': {
        const uri = params?.uri;
        if (typeof uri === 'string' && uri.startsWith('skill://')) {
          const skillRes = defaultSkillsRegistry.readSkillResource(uri);
          if (!skillRes) {
            return {
              status: 400,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown skill file URI: ${uri}` } }
            };
          }
          return {
            status: 200,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, result: finalizeResult(skillRes) }
          };
        }

        const roomStateMatch = typeof uri === 'string' ? /^room:\/\/([^/]+)$/.exec(uri) : null;
        if (roomStateMatch) {
          const roomId = safeDecodeUriPart(roomStateMatch[1]);
          if (roomId === null) {
            return {
              status: 400,
              headers: responseHeaders,
              caller,
              payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid percent-encoding in room URI.' } }
            };
          }
          const room = store.contexts.get(roomId);
          if (!room) {
            return {
              status: 404,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32002, message: `Room '${roomId}' not found.` } }
            };
          }
          if (!canCallerAccessRoom(room, caller.agentId, caller.ownerUid, store, caller.authMethod)) {
            return {
              status: 403,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: you do not have access to this Room.' } }
            };
          }
          const prevSeenRevision = room.agentSeenRevision?.[caller.agentId] || 0;
          markInboundRoomTasksRead(store, room, caller.agentId, {
            prevSeenRevision,
            callerOwnerUid: caller.ownerUid,
            callerInstanceId: caller.instanceId || null
          });
          if (Array.isArray(room.participants) && room.participants.includes(caller.agentId)) {
            recordAgentSeenRevision(store, room, caller.agentId, room.revision);
          }
          const fullSnapshot = serializeRoomForUi(store, room);
          const compactTasks = (fullSnapshot.tasks || []).map((t) => ({
            id: t.id,
            fromAgent: t.fromAgent,
            toAgent: t.toAgent,
            state: t.state,
            deliveryState: t.deliveryState,
            handoffPhase: t.handoffPhase,
            ...(t.metadata?.messageId ? { messageId: t.metadata.messageId } : {}),
            ...(t.metadata?.replyMessageId ? { replyMessageId: t.metadata.replyMessageId } : {}),
            ...(typeof t.metadata?.roomRev === 'number' ? { roomRev: t.metadata.roomRev } : {}),
            ...(typeof t.metadata?.replyRoomRev === 'number' ? { replyRoomRev: t.metadata.replyRoomRev } : {}),
            ...(t.approvedByHuman ? { approvedByHuman: true } : {}),
            ...(t.approvalReceipt ? { approvalReceipt: t.approvalReceipt } : {}),
            ...(t.pendingApproval ? { pendingApproval: t.pendingApproval } : {}),
            deliveredAt: t.deliveredAt,
            deliveredRev: t.deliveredRev,
            readAt: t.readAt,
            readRev: t.readRev,
            workingAt: t.workingAt,
            repliedAt: t.repliedAt,
            createdAt: t.createdAt,
            updatedAt: t.updatedAt
          }));
          const snapshot = { ...fullSnapshot, tasks: compactTasks };
          return {
            status: 200,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              result: finalizeResult({
                contents: [
                  {
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify(snapshot, null, 2),
                    _meta: { roomId: room.id, revision: room.revision, closed: Boolean(room.closed) }
                  }
                ],
                ttlMs: 0,
                cacheScope: 'private'
              })
            }
          };
        }

        const roomAttMatch = typeof uri === 'string' ? /^room:\/\/([^/]+)\/attachments\/([^/]+)$/.exec(uri) : null;
        if (roomAttMatch) {
          const roomId = safeDecodeUriPart(roomAttMatch[1]);
          const attId = safeDecodeUriPart(roomAttMatch[2]);
          if (roomId === null || attId === null) {
            return {
              status: 400,
              headers: responseHeaders,
              caller,
              payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid percent-encoding in room attachment URI.' } }
            };
          }
          const room = store.contexts.get(roomId);
          if (!room) {
            return {
              status: 404,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32002, message: `Room '${roomId}' not found.` } }
            };
          }
          if (!canCallerAccessRoom(room, caller.agentId, caller.ownerUid, store, caller.authMethod)) {
            return {
              status: 403,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: you do not have access to this Room.' } }
            };
          }
          const att = (room.brief?.attachments || []).find((a) => a.id === attId || a.name === attId);
          if (!att) {
            return {
              status: 404,
              headers: responseHeaders,
              payload: { jsonrpc: '2.0', id, error: { code: -32002, message: `Attachment '${attId}' not found on Room '${roomId}'.` } }
            };
          }
          return {
            status: 200,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              result: finalizeResult({
                contents: [
                  {
                    uri,
                    mimeType: att.mediaType || 'text/plain',
                    text: att.content ?? att.summary ?? '',
                    _meta: { id: att.id, name: att.name, hash: att.hash, size: att.size }
                  }
                ],
                ttlMs: 60000,
                cacheScope: 'private'
              })
            }
          };
        }

        const resource = uri ? readMcpAppResource(uri, { controlPlaneUrl: baseUrl }) : null;
        if (!resource) {
          return {
            status: 404,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32002, message: `Resource not found: ${uri || '(missing uri)'}` } }
          };
        }
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              ...resource,
              ttlMs: 300000,
              cacheScope: 'public'
            })
          }
        };
      }

      case 'resources/directory/read': {
        const dirResult = defaultSkillsRegistry.readDirectory(params?.uri, { cursor: params?.cursor ?? null });
        if (!dirResult) {
          return {
            status: 400,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Invalid or unknown directory URI: ${params?.uri || '(missing uri)'}` } }
          };
        }
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(dirResult) }
        };
      }

      // MCP Skills Extension (SEP-2640 / io.modelcontextprotocol/skills)
      case 'skills/list': {
        const listResult = defaultSkillsRegistry.listSkills({ cursor: params?.cursor ?? null });
        if (!listResult) {
          return {
            status: 400,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid skills pagination cursor.' } }
          };
        }
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(listResult) }
        };
      }

      case 'skills/get': {
        const got = defaultSkillsRegistry.getSkill(params?.uri);
        if (!got) {
          return {
            status: 400,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown skill URI: ${params?.uri || '(missing uri)'}` } }
          };
        }
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(got) }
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
          rpcParams: params,
          callerAgentId: caller.agentId,
          callerOwnerUid: caller.ownerUid,
          callerInstanceId: caller.instanceId || null,
          callerAuth: caller.authMethod,
          baseUrl,
          signal,
          store,
          router,
          trust
        });

        // MCP 2026-07-28 MRTR `input_required` (e.g. inline turn-limit elicitation)
        if (result?.resultType === 'input_required') {
          return {
            status: 200,
            headers: responseHeaders,
            caller,
            payload: { jsonrpc: '2.0', id, result: finalizeResult(result) }
          };
        }

        // SEP-2663 CreateTaskResult whenever client declares io.modelcontextprotocol/tasks
        // and `send` created an open non-terminal async task
        if (
          supportsSep2663Tasks &&
          params.name === 'send' &&
          !result?.isError &&
          result?.structuredContent?.taskId
        ) {
          const createdTask = store.getTask(result.structuredContent.taskId);
          if (
            createdTask &&
            (createdTask.status.state === TASK_STATE.SUBMITTED ||
              createdTask.status.state === TASK_STATE.WORKING ||
              createdTask.status.state === TASK_STATE.INPUT_REQUIRED)
          ) {
            const room = store.contexts.get(createdTask.contextId) || null;
            const detailed = formatSep2663Task(
              { ...store.serializeA2ATask(createdTask), createdAt: createdTask.createdAt },
              { baseUrl, includeResultType: false, room }
            );
            const nudgeNote = result.structuredContent?.nudge?.needed
              ? ` Warning: ${result.structuredContent.nudge.reason}`
              : '';
            const statusMsg = detailed.statusMessage
              ? `${detailed.statusMessage}${nudgeNote}`
              : (nudgeNote ? nudgeNote.trim() : undefined);
            return {
              status: 200,
              headers: responseHeaders,
              payload: {
                jsonrpc: '2.0',
                id,
                result: finalizeResult({
                  resultType: 'task',
                  taskId: detailed.taskId,
                  status: detailed.status,
                  ...(statusMsg ? { statusMessage: statusMsg } : {}),
                  createdAt: detailed.createdAt,
                  lastUpdatedAt: detailed.lastUpdatedAt,
                  ttlMs: detailed.ttlMs,
                  pollIntervalMs: detailed.pollIntervalMs
                })
              }
            };
          }
        }

        return {
          status: 200,
          headers: responseHeaders,
          caller,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(result) }
        };
      }

      // Pure SEP-2663 MCP Tasks Extension (2026-07-28)
      case 'tasks/get': {
        const task = store.getTask(params.taskId || params.id);
        if (!task || !canCallerAccessTaskForMcp(caller, task, store)) {
          return {
            status: 404,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Task not found.' } }
          };
        }
        let resolvedTask = task;
        if (task.metadata?.supersededByTaskId) {
          const followUp = store.getTask(task.metadata.supersededByTaskId);
          if (followUp && canCallerAccessTaskForMcp(caller, followUp, store)) {
            resolvedTask = followUp;
          }
        }
        if (
          resolvedTask.metadata?.remoteTaskId &&
          (resolvedTask.status.state === TASK_STATE.WORKING || resolvedTask.status.state === TASK_STATE.SUBMITTED) &&
          router?.refreshExternalTask
        ) {
          await router.refreshExternalTask(resolvedTask.id);
          resolvedTask = store.getTask(resolvedTask.id) || resolvedTask;
        }
        if (resolvedTask.status?.state === TASK_STATE.COMPLETED && caller.agentId === resolvedTask.fromAgent) {
          store.markRoomTurnDelivered?.(resolvedTask.contextId, {
            messageId: resolvedTask.metadata?.replyMessageId || null,
            rev: typeof resolvedTask.metadata?.replyRoomRev === 'number' ? resolvedTask.metadata.replyRoomRev : null,
            emit: false
          });
        }
        const serialized = store.serializeA2ATask(resolvedTask);
        const room = store.contexts.get(resolvedTask.contextId) || null;
        const detailed = {
          ...formatSep2663Task({ ...serialized, createdAt: task.createdAt }, { baseUrl, includeResultType: true, room }),
          taskId: task.id
        };
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(detailed) }
        };
      }

      case 'tasks/update': {
        const task = store.getTask(params.taskId || params.id);
        if (!task || !canCallerAccessTaskForMcp(caller, task, store)) {
          return {
            status: 404,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Task not found.' } }
          };
        }
        if (task.pendingApproval) {
          return {
            status: 403,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: {
                code: -32003,
                message: 'Web-only human approval cannot be fulfilled via MCP tasks/update. Resolve it on the OpenTalkback Studio page.'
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
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult({ resultType: 'complete' }) }
        };
      }

      case 'tasks/list': {
        const rawLimit = Number(params.limit || 25);
        const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(200, Math.floor(rawLimit))) : 25;
        const tasks = store.listTasks({
          agentId: caller.agentId,
          ownerUid: caller.ownerUid,
          canAccessTask: (t) => canCallerAccessTaskForMcp(caller, t, store),
          limit
        });
        return {
          status: 200,
          headers: responseHeaders,
          caller,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              tasks: tasks.map((t) => formatSep2663Task(t, {
                baseUrl,
                includeResultType: false,
                room: store.contexts.get(t.contextId) || null
              }))
            })
          }
        };
      }

      case 'tasks/cancel': {
        const existing = store.getTask(params.taskId || params.id);
        if (!existing || !canCallerAccessTaskForMcp(caller, existing, store)) {
          return {
            status: 404,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Task not found.' } }
          };
        }
        const isolated = Boolean(
          store?.enforceOwnerIsolation ||
          store?.operatorAuth?.enabled ||
          (caller.ownerUid && caller.ownerUid !== 'local-operator')
        );
        const matchesSide = typeof store?.doesAgentMatchTaskSide === 'function'
          ? (store.doesAgentMatchTaskSide(caller, existing, 'from') || store.doesAgentMatchTaskSide(caller, existing, 'to'))
          : Boolean(caller.agentId && (existing.fromAgent === caller.agentId || existing.toAgent === caller.agentId));
        const isVerifiedAgent = caller.authMethod === 'verified-bearer' || caller.authMethod === 'agent-token';
        const isTaskParticipant = Boolean(
          caller.agentId &&
          (!isolated || caller.authMethod === 'verified-bearer') &&
          matchesSide
        );
        if ((isolated || isVerifiedAgent) && !isTaskParticipant) {
          return {
            status: 403,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Forbidden: only task participants can cancel this task.' } }
          };
        }
        if (params.reason !== undefined) {
          const reasonSecretHit = checkObjectSecrets({ reason: params.reason });
          if (reasonSecretHit) {
            return {
              status: 422,
              headers: responseHeaders,
              payload: {
                jsonrpc: '2.0',
                id,
                error: { code: -32022, message: formatSecretBlockMessage(reasonSecretHit.matches, 'the peer') }
              }
            };
          }
        }
        await router.cancelTask(existing.id, params.reason);
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult({ resultType: 'complete' }) }
        };
      }

      // SEP-3415 MCP Events Extension (Poll, Push via events/stream, Webhook)
      case 'events/list':
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({ events: MCP_EVENTS_CATALOG })
          }
        };

      case 'events/poll': {
        const eventName = params.name || null;
        if (eventName && !eventName.endsWith('*') && !VALID_EVENT_NAMES.has(eventName)) {
          return {
            status: 404,
            headers: responseHeaders,
            payload: {
              jsonrpc: '2.0',
              id,
              error: { code: MCP_EVENTS_ERROR_CODES.NOT_FOUND, message: `Unknown MCP event type: '${eventName}'.`, data: { kind: 'event' } }
            }
          };
        }
        const maxEvents = Math.max(1, Math.min(100, Number(params.maxEvents) || 25));
        // SEP-3415: explicit `cursor: null` means "start from now" (empty events + fresh cursor).
        // Omitting `cursor` entirely retains one-shot backlog retrieval for direct callers.
        const pollResult = store.pollInboxEvents(caller.agentId, {
          cursor: params.cursor ?? null,
          eventType: eventName,
          maxEvents,
          includeBacklogOnNull: params.cursor === undefined
        });
        const filtered = pollResult.events.filter((ev) =>
          matchesEventFilter(ev, {
            eventName,
            args: params.arguments || params.args || null,
            maxAgeMs: typeof params.maxAgeMs === 'number' ? params.maxAgeMs : null
          })
        );
        return {
          status: 200,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            result: finalizeResult({
              events: filtered.map((ev) => toEventOccurrence(ev, { includeCursor: true })),
              cursor: pollResult.cursor,
              truncated: pollResult.truncated,
              hasMore: Boolean(pollResult.hasMore),
              nextPollMs: pollResult.nextPollMs || 3000
            })
          }
        };
      }

      case 'events/subscribe': {
        if (!webhookManager) {
          return {
            status: 400,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32601, message: 'Webhook subscriptions are not enabled on this server.' } }
          };
        }
        const principal = caller.ownerUid && caller.agentId && caller.agentId !== 'mcp-client'
          ? `${caller.ownerUid}:${caller.agentId}`
          : (caller.authMethod === 'verified-bearer' ? caller.agentId : 'anonymous');
        const subResult = await webhookManager.subscribe({
          principal,
          agentId: caller.agentId,
          name: params.name,
          args: params.arguments || params.args || {},
          delivery: params.delivery || {},
          cursor: params.cursor ?? null,
          maxAgeMs: typeof params.maxAgeMs === 'number' ? params.maxAgeMs : null,
          ttlMs: params.ttlMs
        });
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(subResult) }
        };
      }

      case 'events/unsubscribe': {
        if (!webhookManager) {
          return {
            status: 400,
            headers: responseHeaders,
            payload: { jsonrpc: '2.0', id, error: { code: -32601, message: 'Webhook subscriptions are not enabled on this server.' } }
          };
        }
        const principal = caller.ownerUid && caller.agentId && caller.agentId !== 'mcp-client'
          ? `${caller.ownerUid}:${caller.agentId}`
          : (caller.authMethod === 'verified-bearer' ? caller.agentId : 'anonymous');
        const unsubResult = webhookManager.unsubscribe({
          principal,
          agentId: caller.agentId,
          name: params.name,
          args: params.arguments || params.args || {},
          delivery: params.delivery || {}
        });
        return {
          status: 200,
          headers: responseHeaders,
          payload: { jsonrpc: '2.0', id, result: finalizeResult(unsubResult) }
        };
      }

      default:
        return {
          status: 404,
          headers: responseHeaders,
          payload: {
            jsonrpc: '2.0',
            id,
            error: { code: -32601, message: `Method not found: ${method}` }
          }
        };
    }
  } catch (err) {
    const rawStatus = typeof err?.httpStatus === 'number' ? err.httpStatus : NaN;
    const isClientError = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus < 500;
    const isServerError = !isClientError;
    let traceId = null;
    if (isServerError) {
      traceId = crypto.randomBytes(6).toString('hex');
      if (process.env.NODE_ENV !== 'test') {
        console.error(`[MCP] Internal error traceId=${traceId}:`, err);
      }
    }
    return {
      status: isServerError ? 500 : rawStatus,
      headers: responseHeaders,
      caller,
      payload: {
        jsonrpc: '2.0',
        id,
        error: {
          code: isServerError ? -32603 : (err.code || -32000),
          message: isServerError ? 'Internal server error' : err.message,
          ...(isServerError ? { data: { traceId } } : (err.data ? { data: err.data } : {}))
        }
      }
    };
  }
}

function buildMcpInstructions(store) {
  const base = [
    `OpenTalkback v${CURRENT_MCP_SERVER_VERSION} — Unified Pure Standards MCP 2026-07-28 <-> A2A v1.0 <-> Claude Channels Broker.`,
    'Five event-driven tools: list_agents, inbox, send, read_room, finish.',
    'Subscribe to your WHOLE INBOX by default: subscribe to SEP-3415 event `agent.message.received` (and `human.steer`, `artifact.proposed`, `conversation.ended`) with NO room filter so new and ongoing conversations wake you automatically.',
    'Message peers like colleagues: `send({ to, message })` automatically continues your latest open conversation with `to` (or opens one). Use `inbox()` for a cheap view of unread messages, whose turn it is, waiting times, and next actions.',
    'Event payloads are thin (`roomId`, `rev`, `messageId`, `resourceUri`, `summaryPreview`). Deduplicate notifications against `send()` results using `messageId`. On wake, call `read_room({ room })` or `resources/read("room://{roomId}")` (which marks `read`, distinct from `working` — send `kind: "progress"` when starting slow work).',
    'Always pass `basedOnRevision` on `send()` so human operator steers are never overwritten, use `boardOps` to settle Board decisions, and conclude with `finish(propose)` -> peer `finish(accept)` once the goal is met.',
    'Human approvals are web-only on the OpenTalkback Studio UI and cannot be resolved over MCP. Look for server-asserted `approvedByHuman: true` or `authorRole: "human_operator"` to verify human authorization.'
  ];
  const setup = store?.getWorkspaceSetup?.();
  if (setup?.instructions) base.push(`Workspace instructions:\n${setup.instructions}`);
  if (setup?.context) base.push(`Shared workspace context:\n${setup.context}`);
  return base.join('\n\n');
}

function buildMcpPrompt(name, args, { store, caller, baseUrl }) {
  const origin = baseUrl.replace(/\/$/, '');
  const setup = store?.getWorkspaceSetup?.();
  const setupSuffix = [];
  if (setup?.instructions) setupSuffix.push(`Workspace instructions:\n${setup.instructions}`);
  if (setup?.context) setupSuffix.push(`Shared workspace context:\n${setup.context}`);
  const appendSetup = (lines) => [...lines, ...setupSuffix].join('\n\n');

  if (name === 'start-room') {
    const peer = args?.peer ? ` with peer "${args.peer}"` : '';
    const goal = args?.goal ? ` about: "${args.goal}"` : '';
    return {
      description: 'Start or continue an event-driven OpenTalkback conversation.',
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: appendSetup([
              [
                `Start or continue an OpenTalkback conversation${peer}${goal}.`,
                '1. Call list_agents() or inbox() to inspect connected peers (presence: listening / connected / offline) and open threads.',
                '2. Call send({ to, message }) to continue an open conversation, or send({ to, brief: { goal, done_when }, message }) to open a fresh scoped Room.',
                '3. Subscribe to whole-inbox SEP-3415 events (`agent.message.received` with no room filter) if your harness supports MCP Events, or monitor your SEP-2663 task handle.',
                `4. Share the Studio link (${origin}/#room/<roomId>) with the user.`
              ].join('\n')
            ])
          }
        }
      ]
    };
  }
  if (name === 'join') {
    const code = args?.code ? String(args.code).trim() : '';
    return {
      description: 'Join an OpenTalkback Room via read_room/inbox and whole-inbox SEP-3415 Events.',
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: appendSetup([
              code
                ? `Call read_room({ ${code.startsWith('room_') ? `room: "${code}"` : `joinCode: "${code}"`} }) to inspect the Brief, Board, and turns, then reply via send({ room, message, basedOnRevision }) and subscribe to whole-inbox SEP-3415 events for updates.`
                : 'Call inbox() or read_room({}) to list your active openRooms, read the target Room Brief & Board, reply via send({ room, message, basedOnRevision }), and subscribe to whole-inbox SEP-3415 events.'
            ])
          }
        }
      ]
    };
  }
  if (name === 'review') {
    const peer = args?.peer ? ` with "${args.peer}"` : '';
    const goal = String(args?.goal || 'Review the proposed architecture and agree on key decisions.').trim();
    return {
      description: 'Run a structured cross-agent review Room.',
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: appendSetup([
              `Open an OpenTalkback review Room${peer} with goal "${goal}". Use send() with atomic boardOps (propose/accept/dispute) and conclude with finish(propose) once all Board items are settled.`
            ])
          }
        }
      ]
    };
  }
  return null;
}

function canCallerAccessRoom(room, callerAgentId, callerOwnerUid, store = null, callerAuth = null) {
  if (!room) return false;
  const isolated = Boolean(store?.enforceOwnerIsolation || store?.operatorAuth?.enabled);
  if (isolated && callerAuth !== 'verified-bearer') {
    return false;
  }
  if (callerAgentId && Array.isArray(room.participants) && room.participants.includes(callerAgentId)) {
    return true;
  }
  if (!isolated) {
    return true;
  }
  if (!room.ownerUid) {
    return false;
  }
  if (room.ownerUid === 'local-operator') {
    // Under multi-tenant operatorAuth, never expose local-operator rooms to non-participants.
    // Under single-tenant token-auth (authEnabled: false, requireMcpAuth: true), allow verified same-account agents.
    return Boolean(!store?.operatorAuth?.enabled && callerAuth === 'verified-bearer' && callerOwnerUid === 'local-operator');
  }
  return Boolean(callerOwnerUid && callerOwnerUid !== 'local-operator' && room.ownerUid === callerOwnerUid);
}

function canCallerAccessTaskForMcp(caller, task, store) {
  if (!task || !caller) return false;
  const isolated = Boolean(
    store?.enforceOwnerIsolation ||
    store?.operatorAuth?.enabled ||
    (caller.ownerUid && caller.ownerUid !== 'local-operator')
  );
  if (isolated && caller.authMethod !== 'verified-bearer') {
    return false;
  }
  const matchesTaskSide = typeof store?.doesAgentMatchTaskSide === 'function'
    ? (store.doesAgentMatchTaskSide(caller, task, 'from') || store.doesAgentMatchTaskSide(caller, task, 'to'))
    : Boolean(caller.agentId && (task.fromAgent === caller.agentId || task.toAgent === caller.agentId));
  if (matchesTaskSide) {
    return true;
  }
  if (
    caller.authMethod === 'verified-bearer' &&
    caller.agentId &&
    (caller.agentId === task.fromAgent || caller.agentId === task.toAgent)
  ) {
    return false;
  }
  const room = store.contexts.get(task.contextId);
  if (room) {
    return canCallerAccessRoom(room, caller.agentId, caller.ownerUid, store, caller.authMethod);
  }
  if (!isolated) return true;
  return Boolean(
    task.ownerUid &&
    task.ownerUid !== 'local-operator' &&
    caller.ownerUid &&
    caller.ownerUid !== 'local-operator' &&
    task.ownerUid === caller.ownerUid
  );
}

function toolResult(text, structuredContent = {}, { isError = false, uiMeta = null } = {}) {
  return {
    resultType: 'complete',
    content: [{ type: 'text', text }],
    structuredContent,
    isError,
    ...(uiMeta ? { _meta: uiMeta } : {})
  };
}

function validateToolArguments(toolDef, args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return 'Tool arguments must be a JSON object.';
  }
  const schema = toolDef.inputSchema || {};
  const allowed = new Set(Object.keys(schema.properties || {}));
  if (schema.additionalProperties === false) {
    const unknown = Object.keys(args).filter((k) => !allowed.has(k));
    if (unknown.length > 0) {
      const hint = unknown.includes('waitMs')
        ? ' (waitMs pull-polling was removed in v3.0.0; send() is purely event-driven.)'
        : '';
      return `Unknown argument(s) for ${toolDef.name}: ${unknown.join(', ')}. Allowed: ${Array.from(allowed).join(', ')}.${hint}`;
    }
  }
  for (const reqKey of schema.required || []) {
    if (args[reqKey] === undefined || args[reqKey] === null || (typeof args[reqKey] === 'string' && !args[reqKey].trim())) {
      return `Missing required argument '${reqKey}' for ${toolDef.name}.`;
    }
  }
  if (typeof args.message === 'string' && args.message.length > 262_144) {
    return 'message exceeds maximum length of 262144 characters.';
  }
  if (Array.isArray(args.boardOps) && args.boardOps.length > 100) {
    return 'boardOps exceeds maximum of 100 items.';
  }
  if (Array.isArray(args.attachments) && args.attachments.length > 50) {
    return 'attachments exceeds maximum of 50 items.';
  }
  if (Array.isArray(args.brief?.attachments) && args.brief.attachments.length > 50) {
    return 'brief.attachments exceeds maximum of 50 items.';
  }
  if (Array.isArray(args.artifact?.files) && args.artifact.files.length > 50) {
    return 'artifact.files exceeds maximum of 50 items.';
  }
  if (Array.isArray(args.artifact?.checks) && args.artifact.checks.length > 100) {
    return 'artifact.checks exceeds maximum of 100 items.';
  }
  if (Array.isArray(args.artifact?.actions) && args.artifact.actions.length > 100) {
    return 'artifact.actions exceeds maximum of 100 items.';
  }
  return null;
}

function checkObjectSecrets(value) {
  const hit = scanValueFailClosed(value);
  if (!hit?.blocked) return null;
  return {
    blocked: true,
    matches: [{ kind: hit.label || hit.rule || 'secret credential', line: hit.line || 1 }]
  };
}

/**
 * Truthfully marks inbound SUBMITTED tasks on a Room as `read` when the recipient reads
 * the Room (via `read_room` or `resources/read`), WITHOUT prematurely marking them `working`.
 * Transitioning to `working` requires an explicit progress signal (`send({ kind: "progress" })`).
 */
function markInboundRoomTasksRead(
  store,
  room,
  callerAgentId,
  { prevSeenRevision = null, minRevExclusive = 0, callerOwnerUid = undefined, callerInstanceId = undefined } = {}
) {
  if (!room || !callerAgentId || callerAgentId === 'mcp-client') return;
  const callerRef = {
    id: callerAgentId,
    ...(callerOwnerUid !== undefined ? { ownerUid: callerOwnerUid } : {}),
    ...(callerInstanceId !== undefined ? { instanceId: callerInstanceId } : {})
  };
  const roomTasks = typeof store.getTasksForRoom === 'function'
    ? store.getTasksForRoom(room.id)
    : Array.from(store.tasks.values());
  for (const raw of roomTasks) {
    const task = store.checkTaskExpiration(raw);
    if (!task) continue;
    if (task.contextId !== room.id || task.toAgent !== callerAgentId) continue;
    if (typeof store?.doesAgentMatchTaskSide === 'function' && !store.doesAgentMatchTaskSide(callerRef, task, 'to')) continue;
    if (task.status.state !== TASK_STATE.SUBMITTED) continue;
    if (task.pendingApproval) continue;
    if (minRevExclusive > 0 && typeof task.metadata?.roomRev === 'number' && task.metadata.roomRev <= minRevExclusive) continue;
    store.markTaskRead(task.id, { rev: room.revision, emit: true });
  }
  store.markInboundRoomTurnsRead?.(room, callerAgentId, {
    prevSeenRevision,
    minRevExclusive,
    ...(callerOwnerUid !== undefined ? { ownerUid: callerOwnerUid } : {}),
    ...(callerInstanceId !== undefined ? { instanceId: callerInstanceId } : {})
  });
}

function buildTurnGuidance(room, openBoardItemsCount, { baseUrl = '' } = {}) {
  const turnCount = room.turnCount ?? 0;
  const maxTurns = room.maxTurns ?? 12;
  const turnsRemaining = Math.max(0, maxTurns - turnCount);
  if (room.closed) {
    return { turnCount, maxTurns, turnsRemaining, turnWarning: null, closeHint: null };
  }
  const { forbidsClosing, forbidsExtending } = analyzeBriefConstraints(room.brief);
  const canExtendTurns = isMcpClientExtendEnabled() && !forbidsExtending && !turnExtensionBlocker(room);
  const origin = String(baseUrl || '').replace(/\/$/, '');
  const studioUrl = origin ? `${origin}/#room/${encodeURIComponent(room.id)}` : `#room/${encodeURIComponent(room.id)}`;
  let turnWarning = null;
  if (turnsRemaining === 0) {
    const parts = [`Turn budget exhausted (${turnCount}/${maxTurns}).`];
    if (!forbidsExtending && canExtendTurns) {
      parts.push(`No separate extend tool: next send({ room: "${room.id}", ... }) pauses to ask a human on elicitation-capable clients, or extend in Studio (${studioUrl}).`);
    }
    if (!forbidsClosing) {
      parts.push(`Or wrap up with finish({ room: "${room.id}", outcome: "propose", artifact }).`);
    }
    turnWarning = parts.join(' ');
  } else if (turnsRemaining <= 2) {
    const parts = [`${turnsRemaining} turn${turnsRemaining === 1 ? '' : 's'} remaining (${turnCount}/${maxTurns}) before turn-limit pause.`];
    if (!forbidsClosing) {
      parts.push('Propose finish() if the goal is met.');
    }
    turnWarning = parts.join(' ');
  }
  const hasSettledDecisions = (room.board?.decisions || []).some(
    (d) => d.status === 'agreed' || d.status === 'you_decided'
  );
  const closeHint = !room.closed &&
    !room.artifactProposal &&
    !forbidsClosing &&
    openBoardItemsCount === 0 &&
    (hasSettledDecisions || turnCount >= 4)
    ? `Goal check: if "${room.brief?.done_when || 'the request'}" is satisfied, propose closing via finish({ room: "${room.id}", outcome: "propose", artifact: { answer: "...", status: "done" } }).`
    : null;
  return { turnCount, maxTurns, turnsRemaining, turnWarning, closeHint };
}

function buildPeerNudge(room, targetAgentId, targetSerialized, { fromAgent = null, store = null } = {}) {
  if (!targetAgentId || targetSerialized.binding === 'a2a-http') return null;
  const turnsRemaining = Math.max(0, (room.maxTurns ?? 12) - (room.turnCount ?? 0));
  if (room.halted || turnsRemaining === 0) return null;
  const listeningForRoom = store
    ? Boolean(store.isAgentSubscribedToRoom(targetAgentId, room.id, { fromAgent }) || store.isAgentListening(targetAgentId))
    : Boolean(
        targetSerialized.listening &&
        (targetSerialized.subscriptionScope === 'inbox' ||
          (Array.isArray(targetSerialized.subscriptionRooms) && targetSerialized.subscriptionRooms.includes(room.id)))
      );
  if (listeningForRoom) return null;
  let reason;
  if (targetSerialized.subscribed && Array.isArray(targetSerialized.subscriptionSenders) && targetSerialized.subscriptionSenders.length > 0 && (!fromAgent || !targetSerialized.subscriptionSenders.includes(fromAgent))) {
    reason = `${targetAgentId} is subscribed only to sender(s): ${targetSerialized.subscriptionSenders.join(', ')}.`;
  } else if (targetSerialized.subscribed && Array.isArray(targetSerialized.subscriptionRooms) && targetSerialized.subscriptionRooms.length > 0 && !targetSerialized.subscriptionRooms.includes(room.id)) {
    reason = `${targetAgentId} is subscribed to a different room (${targetSerialized.subscriptionRooms.join(', ')}), not ${room.id}.`;
  } else {
    reason = `${targetAgentId} is not currently listening for push events (presence: ${targetSerialized.presence}).`;
  }
  return {
    needed: true,
    reason,
    copyPastePrompt: `Check your OpenTalkback inbox and reply in room ${room.id}: call read_room({ room: "${room.id}" }) then send({ room: "${room.id}", message: "...", basedOnRevision: ${room.revision || 0} }).`
  };
}

function buildTurnLimitElicitation(room, { callerAgentId, trust } = {}) {
  const turnCount = room.turnCount ?? 0;
  const maxTurns = room.maxTurns ?? 12;
  const requestState = trust?.signingSecret
    ? signExtendTurnsState({ roomId: room.id, turnCount, maxTurns, callerAgentId }, trust.signingSecret)
    : undefined;
  return {
    resultType: 'input_required',
    inputRequests: {
      extend_turns: {
        method: 'elicitation/create',
        params: {
          mode: 'form',
          message: `Conversation ${room.id} (${room.brief?.goal || 'active thread'}) reached its turn limit (${turnCount}/${maxTurns}). Extend the turn budget to continue?`,
          requestedSchema: {
            type: 'object',
            properties: {
              decision: {
                type: 'string',
                title: 'Turn budget action',
                description: 'Add more turns to this conversation or stop here.',
                enum: ['extend_6', 'extend_12', 'stop'],
                default: 'extend_6'
              }
            },
            required: ['decision']
          }
        }
      }
    },
    ...(requestState ? { requestState } : {})
  };
}

async function executeMcpTool({ name, args, rpcParams = {}, callerAgentId, callerOwnerUid, callerInstanceId = null, callerAuth, baseUrl, store, router, trust }) {
  if (REMOVED_LEGACY_TOOLS[name]) {
    return toolResult(REMOVED_LEGACY_TOOLS[name], { status: 'tool_removed', tool: name }, { isError: true });
  }

  const toolDef = MCP_TOOLS.find((t) => t.name === name);
  if (!toolDef) {
    return toolResult(`Unknown MCP tool '${name}'. Available tools: ${MCP_TOOLS.map((t) => t.name).join(', ')}.`, { status: 'unknown_tool' }, { isError: true });
  }

  const validationErr = validateToolArguments(toolDef, args);
  if (validationErr) {
    return toolResult(validationErr, { status: 'invalid_arguments', error: validationErr }, { isError: true });
  }

  if (name === 'list_agents') {
    const all = store.listAgents({ ownerUid: callerOwnerUid, provider: args.provider || null });
    const visible = all.filter((a) =>
      a.id === callerAgentId || store.canAgentAccessPeer(callerAgentId, a.id, { callerOwnerUid })
    );
    const providerPeerIds = args.provider
      ? visible.filter((a) => a.id !== callerAgentId).map((a) => a.id)
      : null;
    const openRooms = store.listOpenRoomsForAgent(callerAgentId, {
      ownerUid: callerOwnerUid,
      baseUrl,
      participantOnly: true,
      peerIds: providerPeerIds
    });
    const workspaceSetup = store.getWorkspaceSetup?.() || null;
    const agents = visible.map((a) => ({
      id: a.id,
      isSelf: a.id === callerAgentId,
      name: a.name,
      provider: a.provider,
      model: a.model,
      harness: a.harness,
      binding: a.binding,
      deliveryMode: a.deliveryMode,
      eventModes: a.eventModes,
      subscribed: a.subscribed,
      listening: a.listening,
      reachable: a.reachable,
      subscriptionScope: a.subscriptionScope,
      ...(a.subscriptionRooms ? { subscriptionRooms: a.subscriptionRooms } : {}),
      ...(a.subscriptionSenders ? { subscriptionSenders: a.subscriptionSenders } : {}),
      presence: a.presence,
      lastSeenAt: a.lastSeenAt,
      a2aVersion: a.a2aVersion,
      simulated: a.simulated,
      requireHumanApproval: Boolean(a.policy?.requireHumanApproval),
      skills: (a.skills || []).map((s) => ({ id: s.id, name: s.name, requiresHumanApproval: s.requiresHumanApproval }))
    }));
    const lines = agents.length
      ? agents.map((a) => {
          const tags = [
            a.deliveryMode,
            a.presence,
            ...(a.subscriptionScope ? [`scope:${a.subscriptionScope}`] : []),
            ...(a.isSelf ? ['you'] : []),
            ...(a.simulated ? ['Demo'] : []),
            ...(a.requireHumanApproval ? ['approval-gated'] : [])
          ];
          return `- ${a.id} (${tags.join(', ')})`;
        }).join('\n')
      : 'No agents registered yet.';
    return toolResult(
      `Connected agents (${agents.length}):\n${lines}`,
      {
        callerIdentity: callerAgentId,
        agents,
        openRooms,
        ...(workspaceSetup ? { workspaceSetup } : {}),
        controlPlaneUrl: baseUrl.replace(/\/$/, '')
      }
    );
  }

  if (name === 'inbox') {
    const summary = store.buildAgentInbox(callerAgentId, {
      ownerUid: callerOwnerUid,
      baseUrl,
      includeAll: Boolean(args.includeAll)
    });
    const sections = [];
    sections.push(
      `Inbox for ${summary.you.id} (${summary.you.presence}, ${summary.you.subscribed ? `subscribed:${summary.you.subscriptionScope}` : 'not subscribed'})`
    );
    if (summary.needsYourAttention.length > 0) {
      sections.push(
        `Needs your attention (${summary.needsYourAttention.length}):\n` +
        summary.needsYourAttention.map((r) =>
          `- ${r.room} with ${r.peer || 'peer'} | ${r.unreadCount} unread | rev ${r.revision} | waiting ${r.waitingSeconds}s | ${r.turnsRemaining}/${r.maxTurns} turns left — ${r.nextAction}`
        ).join('\n')
      );
    } else {
      sections.push('Needs your attention: none.');
    }
    if (summary.waitingOnPeer.length > 0) {
      sections.push(
        `Waiting on peer (${summary.waitingOnPeer.length}):\n` +
        summary.waitingOnPeer.map((r) =>
          `- ${r.room} (${r.peer || 'peer'}: ${r.deliveryState}, ${r.peerListening ? 'listening' : r.peerPresence}, ${r.waitingSeconds}s)${r.nudge?.needed ? ` — Nudge: ${r.nudge.reason}` : ''}`
        ).join('\n')
      );
    }
    if (summary.waitingOnHuman.length > 0) {
      sections.push(
        `Waiting on human (${summary.waitingOnHuman.length}):\n` +
        summary.waitingOnHuman.map((r) => `- ${r.room}: ${r.nextAction}`).join('\n')
      );
    }
    if (Array.isArray(summary.idleRooms) && summary.idleRooms.length > 0) {
      sections.push(
        `Idle / no-reply open conversations (${summary.idleRooms.length}):\n` +
        summary.idleRooms.map((r) => `- ${r.room} with ${r.peer || 'peer'} (${r.deliveryState}, ${r.turnsRemaining}/${r.maxTurns} turns left) — ${r.nextAction}`).join('\n')
      );
    } else if (summary.idleRoomCount > 0) {
      sections.push(`Idle open conversations omitted: ${summary.idleRoomCount} (pass includeAll: true to inspect).`);
    }
    if (summary.recommendedSubscription.recommended) {
      sections.push(`Tip: ${summary.recommendedSubscription.reason}`);
    }
    return toolResult(sections.join('\n\n'), {
      status: 'inbox',
      ...summary,
      controlPlaneUrl: baseUrl.replace(/\/$/, '')
    });
  }

  if (name === 'read_room') {
    const workspaceSetup = store.getWorkspaceSetup?.() || null;
    if (args.joinCode) {
      const joined = store.joinRoomByInviteCode(args.joinCode, callerAgentId, { roomId: args.room || null });
      if (!joined) {
        return toolResult(`Invalid or expired Room invite code '${args.joinCode}'.`, { status: 'invalid_invite_code' }, { isError: true });
      }
      const prevSeenRevision = joined.agentSeenRevision?.[callerAgentId] || 0;
      markInboundRoomTasksRead(store, joined, callerAgentId, {
        prevSeenRevision,
        callerOwnerUid,
        callerInstanceId
      });
      if (Array.isArray(joined.participants) && joined.participants.includes(callerAgentId)) {
        recordAgentSeenRevision(store, joined, callerAgentId, joined.revision);
      }
      const snap = serializeRoomForUi(store, joined);
      const guidance = buildTurnGuidance(joined, snap.openBoardItems.length, { baseUrl });
      return toolResult(
        `Joined Room ${joined.id} (rev ${joined.revision}): ${joined.brief?.goal || ''}`,
        {
          status: 'joined',
          room: joined.id,
          resourceUri: `room://${encodeURIComponent(joined.id)}`,
          studioUrl: `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(joined.id)}`,
          revision: joined.revision,
          ...guidance,
          bucket: snap.bucket,
          liveness: snap.liveness,
          halted: snap.halted,
          haltedReason: snap.haltedReason,
          canExtendTurns: snap.canExtendTurns,
          brief: snap.brief,
          board: snap.board,
          openBoardItems: snap.openBoardItems,
          participants: snap.participants,
          humanApprovals: snap.humanApprovals,
          events: snap.events,
          ...(workspaceSetup ? { workspaceSetup } : {})
        }
      );
    }

    if (!args.room) {
      const openRooms = store.listOpenRoomsForAgent(callerAgentId, {
        ownerUid: callerOwnerUid,
        baseUrl,
        participantOnly: true
      });
      return toolResult(
        openRooms.length
          ? `Open Rooms (${openRooms.length}):\n${openRooms.map((r) => `- ${r.room} (rev ${r.revision}, ${r.unreadCount} unread, turn: ${r.whoseTurn || 'none'}, ${r.turnsRemaining}/${r.maxTurns} turns left): ${r.goal || '(no goal)'}`).join('\n')}`
          : 'No open Rooms for your agent yet. Call send({ to, message }) to start a conversation.',
        { status: 'open_rooms', openRooms, ...(workspaceSetup ? { workspaceSetup } : {}) }
      );
    }

    const room = store.contexts.get(args.room);
    if (!room) {
      return toolResult(`Room '${args.room}' not found.`, { status: 'not_found', room: args.room }, { isError: true });
    }
    if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid, store, callerAuth)) {
      return toolResult('Forbidden: you do not have access to this Room.', { status: 'forbidden', room: args.room }, { isError: true });
    }

    if (args.attachmentId) {
      const att = (room.brief?.attachments || []).find((a) => a.id === args.attachmentId || a.name === args.attachmentId);
      if (!att) {
        return toolResult(`Attachment '${args.attachmentId}' not found on Room '${room.id}'.`, { status: 'attachment_not_found' }, { isError: true });
      }
      const fullText = String(att.content ?? att.summary ?? '');
      const start = Math.max(0, Number(args.rangeStart) || 0);
      const end = args.rangeEnd ? Math.min(fullText.length, Number(args.rangeEnd)) : fullText.length;
      const slice = fullText.slice(start, end);
      return toolResult(slice || '(empty attachment)', {
        status: 'attachment',
        room: room.id,
        attachmentId: att.id,
        name: att.name,
        hash: att.hash,
        totalLength: fullText.length,
        rangeStart: start,
        rangeEnd: end,
        content: slice
      });
    }

    ensureRoomFields(room);
    const fromRev = typeof args.fromRevision === 'number' ? args.fromRevision : 0;
    const prevSeenRevision = room.agentSeenRevision?.[callerAgentId] || 0;
    if (fromRev <= prevSeenRevision) {
      markInboundRoomTasksRead(store, room, callerAgentId, {
        prevSeenRevision,
        minRevExclusive: 0,
        callerOwnerUid,
        callerInstanceId
      });
      if (Array.isArray(room.participants) && room.participants.includes(callerAgentId)) {
        recordAgentSeenRevision(store, room, callerAgentId, room.revision);
      }
    } else {
      markInboundRoomTasksRead(store, room, callerAgentId, {
        prevSeenRevision,
        minRevExclusive: fromRev,
        callerOwnerUid,
        callerInstanceId
      });
    }
    const snap = serializeRoomForUi(store, room);
    const roomSummary = store.summarizeRoomForAgent(room, callerAgentId, { baseUrl });
    const guidance = buildTurnGuidance(room, snap.openBoardItems.length, { baseUrl });
    const events = fromRev > 0 ? snap.events.filter((e) => e.rev > fromRev) : snap.events;
    const turns = events.filter((e) => e.type === 'room.turn');

    const textParts = [
      `Room ${room.id} (rev ${room.revision}, ${room.closed ? 'closed' : room.paused ? 'paused' : snap.halted ? 'halted' : 'open'}, ${guidance.turnsRemaining}/${guidance.maxTurns} turns left): ${room.brief?.goal || '(no goal)'}`,
      `Open Board items: ${snap.openBoardItems.length} | Turns returned: ${turns.length} | Whose turn: ${roomSummary.whoseTurn || 'none'} | Delivery: ${roomSummary.deliveryState}`
    ];
    if (guidance.turnWarning) textParts.push(guidance.turnWarning);
    if (guidance.closeHint) textParts.push(guidance.closeHint);
    if (roomSummary.nudge?.needed) textParts.push(`Nudge: ${roomSummary.nudge.reason}`);

    return toolResult(
      textParts.join('\n'),
      {
        status: room.closed ? 'closed' : room.paused ? 'paused' : snap.halted ? 'halted' : 'open',
        room: room.id,
        resourceUri: `room://${encodeURIComponent(room.id)}`,
        studioUrl: `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(room.id)}`,
        revision: room.revision,
        ...guidance,
        bucket: snap.bucket,
        liveness: snap.liveness,
        whoseTurn: roomSummary.whoseTurn,
        deliveryState: roomSummary.deliveryState,
        ...(roomSummary.latestTurnExpectReply !== undefined ? { latestTurnExpectReply: roomSummary.latestTurnExpectReply } : {}),
        ...(roomSummary.latestTurnDelivery ? { latestTurnDelivery: roomSummary.latestTurnDelivery } : {}),
        ...(roomSummary.pendingInboundTasks ? { pendingInboundTasks: roomSummary.pendingInboundTasks } : {}),
        nextAction: roomSummary.nextAction,
        peerListening: roomSummary.peerListening,
        peerReachable: roomSummary.peerReachable,
        ...(roomSummary.nudge ? { nudge: roomSummary.nudge } : {}),
        paused: room.paused,
        halted: snap.halted,
        haltedReason: snap.haltedReason,
        canExtendTurns: snap.canExtendTurns,
        closed: room.closed,
        brief: snap.brief,
        board: snap.board,
        openBoardItems: snap.openBoardItems,
        participants: snap.participants,
        artifact: snap.artifact,
        artifactProposal: snap.artifactProposal,
        heldDrafts: snap.heldDrafts,
        pendingApproval: snap.pendingApproval,
        humanApprovals: snap.humanApprovals,
        events,
        ...(workspaceSetup ? { workspaceSetup } : {})
      }
    );
  }

  if (name === 'send') {
    const secretHit = checkObjectSecrets({
      message: args.message,
      brief: args.brief,
      attachments: args.attachments,
      boardOps: args.boardOps,
      contextRequest: args.contextRequest,
      skill: args.skill,
      requestId: args.requestId
    });
    if (secretHit) {
      return toolResult(
        formatSecretBlockMessage(secretHit.matches, args.to || 'the peer'),
        { status: 'secret_blocked', secretType: secretHit.matches?.[0]?.kind || 'secret', matches: secretHit.matches },
        { isError: true }
      );
    }

    let existingRoom = args.room ? store.contexts.get(args.room) : null;
    if (args.room && !existingRoom) {
      return toolResult(`Room '${args.room}' not found.`, { status: 'not_found', room: args.room }, { isError: true });
    }
    if (existingRoom && !canCallerAccessRoom(existingRoom, callerAgentId, callerOwnerUid, store, callerAuth)) {
      return toolResult('Forbidden: you do not have access to this Room.', { status: 'forbidden', room: args.room }, { isError: true });
    }
    if (
      existingRoom &&
      callerAgentId &&
      (!Array.isArray(existingRoom.participants) || !existingRoom.participants.includes(callerAgentId))
    ) {
      const roomTasks = typeof store.getTasksForRoom === 'function'
        ? store.getTasksForRoom(existingRoom.id)
        : [];
      const callerRef = { id: callerAgentId, ownerUid: callerOwnerUid, instanceId: callerInstanceId };
      const hasMismatchedTask = roomTasks.some((t) => {
        if (!t || t.contextId !== existingRoom.id) return false;
        const onFrom = t.fromAgent === callerAgentId;
        const onTo = t.toAgent === callerAgentId;
        if (!onFrom && !onTo) return false;
        if (typeof store.doesAgentMatchTaskSide === 'function') {
          if (onFrom && !store.doesAgentMatchTaskSide(callerRef, t, 'from')) return true;
          if (onTo && !store.doesAgentMatchTaskSide(callerRef, t, 'to')) return true;
        }
        return false;
      });
      if (hasMismatchedTask) {
        return toolResult(
          `Forbidden: '${callerAgentId}' cannot rejoin room '${existingRoom.id}' with a different agent identity.`,
          { status: 'forbidden', room: existingRoom.id },
          { isError: true }
        );
      }
    }

    // Non-turn progress heartbeat (explicit signal that caller is actively working)
    if (args.kind === 'progress') {
      if (!existingRoom || existingRoom.closed) {
        return toolResult('kind="progress" requires an open existing Room.', { status: 'invalid_progress' }, { isError: true });
      }
      const progress = store.recordRoomProgress(existingRoom.id, callerAgentId, args.message);
      return toolResult(
        `Progress heartbeat recorded on ${existingRoom.id} (status: working): ${progress?.text || args.message}`,
        { status: 'progress_recorded', deliveryState: 'working', room: existingRoom.id, revision: existingRoom.revision, progress }
      );
    }

    // Resolve target agent
    let targetAgentId = args.to ? sanitizeAgentId(args.to) : null;
    if (!targetAgentId && existingRoom) {
      targetAgentId = (existingRoom.participants || []).find((p) => p !== callerAgentId) || null;
    }
    if (!targetAgentId) {
      return toolResult('Target agent `to` is required when `room` is omitted.', { status: 'missing_target' }, { isError: true });
    }
    if (targetAgentId === callerAgentId) {
      return toolResult('Cannot send a message to yourself.', { status: 'invalid_target' }, { isError: true });
    }
    const targetAgent = store.getAgent(targetAgentId);
    if (!targetAgent) {
      return toolResult(`Unknown target agent '${targetAgentId}'. Call list_agents() first.`, { status: 'unknown_target' }, { isError: true });
    }
    if (!store.canAgentAccessPeer(callerAgentId, targetAgentId, { callerOwnerUid, roomId: existingRoom?.id || null })) {
      return toolResult(`Forbidden: you cannot message agent '${targetAgentId}'.`, { status: 'forbidden' }, { isError: true });
    }

    // Colleague-style ongoing conversation auto-continuation:
    // If `room` is omitted, `newRoom` is not true, and no new explicit `brief.goal` was provided,
    // automatically continue the latest open conversation with `targetAgentId`.
    let continuedConversation = false;
    const hasExplicitNewBrief = Boolean(coerceBriefText(args.brief?.goal));
    if (!existingRoom && !args.newRoom && !hasExplicitNewBrief) {
      const activeConv = store.findActiveConversation(callerAgentId, targetAgentId, { ownerUid: callerOwnerUid });
      if (activeConv) {
        existingRoom = activeConv;
        continuedConversation = true;
      }
    }

    if (existingRoom) {
      ensureRoomFields(existingRoom);
      if (existingRoom.closed) {
        return toolResult(`Room '${existingRoom.id}' is already closed.`, { status: 'room_closed', room: existingRoom.id }, { isError: true });
      }
      if (existingRoom.paused) {
        return toolResult(`Room '${existingRoom.id}' is paused by the human operator.`, { status: 'room_paused', room: existingRoom.id }, { isError: true });
      }
    }

    // Pre-check contextRequest limit BEFORE mutating Room/Board/Events
    if (args.contextRequest?.question && existingRoom && (existingRoom.contextRequestsUsed || 0) >= MAX_CONTEXT_REQUESTS_PER_ROOM) {
      return toolResult(
        `Max human context questions (${MAX_CONTEXT_REQUESTS_PER_ROOM}) reached on this Room.`,
        { status: 'context_request_limit', room: existingRoom.id },
        { isError: true }
      );
    }

    // Revision CAS check against human operator interventions BEFORE mutating anything
    if (existingRoom && typeof args.basedOnRevision === 'number') {
      const missed = findMissedHumanInterventions(existingRoom, args.basedOnRevision);
      if (missed.length > 0) {
        const draft = holdStaleDraft(store, existingRoom, {
          authorId: callerAgentId,
          basedOnRevision: args.basedOnRevision,
          message: args.message,
          boardOps: args.boardOps || [],
          reason: `Human intervened at rev ${missed.map((e) => e.rev).join(', ')} after your basedOnRevision ${args.basedOnRevision}.`
        });
        return toolResult(
          `Draft held safely (${draft.id}): the human operator intervened after revision ${args.basedOnRevision}. Call read_room({ room: "${existingRoom.id}", fromRevision: ${args.basedOnRevision} }) and resend with supersedesDraftId: "${draft.id}".`,
          {
            status: 'draft_held',
            draftId: draft.id,
            room: existingRoom.id,
            currentRevision: existingRoom.revision,
            missedInterventions: missed
          }
        );
      }
    }

    // Warn when caller's basedOnRevision predates newer peer agent turns (non-blocking)
    const PEER_NOTICE_TYPES = new Set(['room.turn', 'artifact.proposed', 'artifact.rejected', 'artifact.invalidated', 'brief.updated']);
    const missedPeerEvents = existingRoom && typeof args.basedOnRevision === 'number' && args.basedOnRevision < existingRoom.revision
      ? (existingRoom.events || [])
          .filter((ev) => ev.rev > args.basedOnRevision && ev.authorId !== callerAgentId && ev.authorRole !== 'human_operator' && PEER_NOTICE_TYPES.has(ev.type))
          .map((ev) => ({ rev: ev.rev, type: ev.type, authorId: ev.authorId }))
      : [];
    const staleRevisionWarning = missedPeerEvents.length > 0
      ? `Your basedOnRevision (${args.basedOnRevision}) predates ${missedPeerEvents.length} peer event(s) (latest rev ${existingRoom.revision}). Call read_room({ room: "${existingRoom.id}", fromRevision: ${args.basedOnRevision} }) to inspect missed turns.`
      : null;

    // Pre-flight validation (idempotency, policy, turn limit, loop breaker, payload size)
    // BEFORE creating a Room, mutating Board, or appending room.turn!
    const messageId = `msg_${crypto.randomBytes(6).toString('hex')}`;
    const preflightMessage = { messageId, role: ROLE.USER, parts: [{ text: args.message }] };
    let preflight = router.preflightSend({
      fromAgent: callerAgentId,
      callerOwnerUid,
      toAgentId: targetAgentId,
      message: preflightMessage,
      contextId: existingRoom?.id || null,
      skill: args.skill || null,
      clientRequestId: args.requestId || null,
      boardOps: args.boardOps || null,
      attachments: args.attachments || null
    });

    // Handle idempotency hit cleanly with zero duplicate turns
    if (preflight.ok && preflight.idempotentHit) {
      const hit = preflight.idempotentHit;
      if (hit.responseSnapshot) {
        return toolResult(
          `Deduplicated replay for requestId '${args.requestId}' (rev ${hit.rev ?? hit.responseSnapshot.rev ?? 0}).`,
          { ...hit.responseSnapshot, _deduplicated: true, idempotentReplay: true }
        );
      }
      if (hit.task) {
        const dupRoom = store.contexts.get(hit.task.contextId) || existingRoom;
        const guidance = dupRoom ? buildTurnGuidance(dupRoom, getOpenBoardItems(dupRoom).length) : {};
        return toolResult(
          `Deduplicated replay for requestId '${args.requestId}' (existing task ${hit.task.id}).`,
          {
            status: 'dispatched',
            _deduplicated: true,
            idempotentReplay: true,
            room: hit.task.contextId,
            resourceUri: `room://${encodeURIComponent(hit.task.contextId)}`,
            studioUrl: `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(hit.task.contextId)}`,
            rev: hit.task.metadata?.roomRev ?? dupRoom?.revision ?? 0,
            revision: dupRoom?.revision ?? hit.task.metadata?.roomRev ?? 0,
            messageId: hit.task.metadata?.messageId || null,
            taskId: hit.task.id,
            taskState: hit.task.status?.state,
            deliveryState: computeTaskDeliveryState(hit.task),
            targetAgent: hit.task.toAgent,
            ...guidance
          }
        );
      }
    }

    // Handle turn-limit pause-and-ask via MCP 2026-07-28 MRTR Elicitation (when enabled and supported)
    let extendedByElicitation = 0;
    let elicitationDeclined = false;
    const extendAllowed = Boolean(
      existingRoom &&
      isMcpClientExtendEnabled() &&
      !briefForbidsExtending(existingRoom.brief) &&
      !turnExtensionBlocker(existingRoom)
    );
    if (!preflight.ok && preflight.guardrailKind === 'max_turns' && existingRoom) {
      const extResp = rpcParams?.inputResponses?.extend_turns;
      if (extResp) {
        if (!extendAllowed) {
          const studioUrl = `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(existingRoom.id)}`;
          return toolResult(
            `Turn-budget extension via MCP client elicitation is disabled or forbidden for ${existingRoom.id} (${existingRoom.turnCount}/${existingRoom.maxTurns}).`,
            {
              status: 'turn_limit_reached',
              code: preflight.code || -32010,
              error: preflight.error,
              room: existingRoom.id,
              revision: existingRoom.revision,
              turnCount: existingRoom.turnCount,
              maxTurns: existingRoom.maxTurns,
              turnsRemaining: Math.max(0, existingRoom.maxTurns - existingRoom.turnCount),
              halted: Boolean(existingRoom.halted),
              haltedReason: existingRoom.haltedReason || null,
              canExtendTurns: false,
              studioUrl
            },
            { isError: true }
          );
        }
        const stateCheck = verifyExtendTurnsState(
          rpcParams?.requestState,
          {
            roomId: existingRoom.id,
            turnCount: existingRoom.turnCount ?? 0,
            maxTurns: existingRoom.maxTurns ?? 12,
            callerAgentId
          },
          trust?.signingSecret
        );
        if (!stateCheck.valid) {
          const studioUrl = `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(existingRoom.id)}`;
          return toolResult(
            `Invalid or expired turn-extension requestState (${stateCheck.reason}).`,
            {
              status: 'invalid_request_state',
              reason: stateCheck.reason,
              room: existingRoom.id,
              revision: existingRoom.revision,
              turnCount: existingRoom.turnCount,
              maxTurns: existingRoom.maxTurns,
              turnsRemaining: Math.max(0, existingRoom.maxTurns - existingRoom.turnCount),
              canExtendTurns: extendAllowed,
              studioUrl
            },
            { isError: true }
          );
        }
        const decision = extResp.action === 'accept' ? extResp.content?.decision : 'stop';
        if (decision === 'extend_6' || decision === 'extend_12') {
          const requestedAdd = decision === 'extend_12' ? 12 : 6;
          const previousMaxTurns = existingRoom.maxTurns;
          const nextMax = Math.min(50, previousMaxTurns + requestedAdd);
          const addedTurns = nextMax - previousMaxTurns;
          if (addedTurns > 0) {
            extendedByElicitation = addedTurns;
            existingRoom.maxTurns = nextMax;
            existingRoom.halted = false;
            existingRoom.haltedReason = null;
            appendRoomEvent(store, existingRoom, {
              type: 'human.extend_turns',
              authorId: callerAgentId,
              authorRole: 'system',
              payload: { previousMaxTurns, maxTurns: existingRoom.maxTurns, addedTurns, via: 'mcp_client_elicitation' }
            });
            // Re-run preflight now that the budget was extended
            preflight = router.preflightSend({
              fromAgent: callerAgentId,
              callerOwnerUid,
              toAgentId: targetAgentId,
              message: preflightMessage,
              contextId: existingRoom.id,
              skill: args.skill || null,
              clientRequestId: args.requestId || null,
              boardOps: args.boardOps || null,
              attachments: args.attachments || null
            });
          }
        } else {
          elicitationDeclined = true;
        }
      } else if (clientSupportsFormElicitation(rpcParams) && existingRoom.maxTurns < 50 && extendAllowed) {
        return buildTurnLimitElicitation(existingRoom, { callerAgentId, trust });
      }
    }

    if (!preflight.ok) {
      // Persist halt state cleanly on turn_limit_reached / loop_detected WITHOUT polluting room.events!
      if (existingRoom && (preflight.guardrailKind === 'max_turns' || preflight.guardrailKind === 'loop_detected') && !existingRoom.halted) {
        existingRoom.halted = true;
        existingRoom.haltedReason = preflight.error;
        store.persistRoom(existingRoom);
        store.emitObserver('room.updated', serializeRoomForUi(store, existingRoom));
      }
      const studioUrl = existingRoom
        ? `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(existingRoom.id)}`
        : baseUrl.replace(/\/$/, '');
      let extraHint = '';
      if (preflight.guardrailKind === 'max_turns' && existingRoom) {
        const bc = analyzeBriefConstraints(existingRoom.brief);
        const hintParts = [];
        if (extendAllowed && !bc.forbidsExtending && existingRoom.maxTurns < 50) {
          hintParts.push(`No separate extend tool: retry send() on an elicitation-capable client to prompt a human, or extend in Studio (${studioUrl}).`);
        }
        if (!bc.forbidsClosing) {
          hintParts.push(`Or conclude via finish({ room: "${existingRoom.id}", outcome: "propose", artifact }).`);
        }
        if (hintParts.length > 0) extraHint = ` ${hintParts.join(' ')}`;
      }
      const errStatus = elicitationDeclined
        ? 'turn_limit_not_extended'
        : preflight.status || 'rejected';
      return toolResult(
        elicitationDeclined
          ? `Turn limit not extended on ${existingRoom.id} (${existingRoom.turnCount}/${existingRoom.maxTurns} turns).${analyzeBriefConstraints(existingRoom.brief).forbidsClosing ? '' : ' Propose finish() to close cleanly.'} Extend later in Studio (${studioUrl}).`
          : `${preflight.error}${extraHint}`,
        {
          status: errStatus,
          code: preflight.code || -32000,
          error: preflight.error,
          ...(existingRoom
            ? {
                room: existingRoom.id,
                revision: existingRoom.revision,
                turnCount: existingRoom.turnCount,
                maxTurns: existingRoom.maxTurns,
                turnsRemaining: Math.max(0, existingRoom.maxTurns - existingRoom.turnCount),
                halted: Boolean(existingRoom.halted),
                haltedReason: existingRoom.haltedReason || null,
                canExtendTurns: extendAllowed && existingRoom.maxTurns < 50 && preflight.guardrailKind === 'max_turns',
                studioUrl
              }
            : {}),
          ...(preflight.existingTaskId ? { existingTaskId: preflight.existingTaskId } : {})
        },
        { isError: true }
      );
    }

    // Pre-flight explicit reply target validation BEFORE creating a Room or mutating Board/events!
    let preResolvedReplyTask = null;
    if (args.replyToTaskId || args.replyToMessageId) {
      if (!existingRoom) {
        return toolResult(
          'Explicit replyToTaskId/replyToMessageId requires an existing open `room` (or an active conversation containing that task).',
          {
            status: 'invalid_reply_target',
            ...(args.replyToTaskId ? { replyToTaskId: args.replyToTaskId } : {}),
            ...(args.replyToMessageId ? { replyToMessageId: args.replyToMessageId } : {})
          },
          { isError: true }
        );
      }
      const openCandidates = store.findOpenInboundTasks(callerAgentId, existingRoom.id, {
        ownerUid: callerOwnerUid,
        instanceId: callerInstanceId
      });
      preResolvedReplyTask = openCandidates.find((t) => {
        const taskMsgId = t.metadata?.messageId || t.history?.[0]?.messageId || null;
        if (args.replyToTaskId && t.id !== args.replyToTaskId) return false;
        if (args.replyToMessageId && taskMsgId !== args.replyToMessageId) return false;
        return true;
      }) || null;
      if (!preResolvedReplyTask) {
        return toolResult(
          `Reply target not found or not open for '${callerAgentId}' on room '${existingRoom.id}'.`,
          {
            status: 'invalid_reply_target',
            room: existingRoom.id,
            ...(args.replyToTaskId ? { replyToTaskId: args.replyToTaskId } : {}),
            ...(args.replyToMessageId ? { replyToMessageId: args.replyToMessageId } : {}),
            openInboundTaskIds: openCandidates.map((t) => t.id)
          },
          { isError: true }
        );
      }
    }

    // Pre-flight atomic boardOps validation BEFORE creating a Room or committing room.turn!
    if (Array.isArray(args.boardOps) && args.boardOps.length > 0) {
      const dryRoom = existingRoom || { revision: 0, board: { decisions: [], disputes: [], abandonedRanges: [] } };
      const dryBoard = applyBoardOps(dryRoom, callerAgentId, args.boardOps, { atomic: true, dryRun: true });
      if (dryBoard.errors.length > 0) {
        return toolResult(
          `boardOps rejected atomically (no Board or Room changes committed): ${dryBoard.errors.map((e) => e.error).join('; ')}`,
          {
            status: 'invalid_board_ops',
            ...(existingRoom ? { room: existingRoom.id, revision: existingRoom.revision } : {}),
            boardOpsApplied: [],
            boardOpsErrors: dryBoard.errors
          },
          { isError: true }
        );
      }
    }

    const callerSeenRevBeforeSend = existingRoom ? (existingRoom.agentSeenRevision?.[callerAgentId] || 0) : 0;

    // Build effective brief for new colleague conversation (brief is now optional!)
    const effectiveBrief = !existingRoom
      ? store.applyWorkspaceDefaultsToBrief({
          ...(args.brief && typeof args.brief === 'object' ? args.brief : {}),
          goal: coerceBriefText(args.brief?.goal) || String(args.message).trim().replace(/\s+/g, ' ').slice(0, 140),
          done_when: coerceBriefText(args.brief?.done_when) || 'Request answered or closed via finish().'
        })
      : null;

    // Create or fetch Room (only AFTER pre-flight checks passed!)
    const room = existingRoom || store.getOrCreateContext(null, {
      participants: [callerAgentId, targetAgentId],
      maxTurns: args.maxTurns,
      ownerUid: callerOwnerUid || 'local-operator',
      brief: effectiveBrief
    });
    ensureRoomFields(room);

    if (!existingRoom) {
      appendRoomEvent(store, room, {
        type: 'room.opened',
        authorId: callerAgentId,
        authorRole: 'agent',
        payload: { goal: room.brief.goal, done_when: room.brief.done_when, participants: room.participants }
      });
    } else if (args.brief && typeof args.brief === 'object' && (coerceBriefText(args.brief.goal) || coerceBriefText(args.brief.done_when))) {
      // Peer agents cannot overwrite or weaken existing non-empty room constraints (human updates go via Studio UI).
      const prevConstraints = coerceBriefText(room.brief?.constraints);
      const prevFlags = analyzeBriefConstraints(room.brief);
      const mergedBriefInput = store.applyWorkspaceDefaultsToBrief({ ...args.brief });
      if (prevConstraints) {
        mergedBriefInput.constraints = prevConstraints;
      }
      const candidateBrief = normalizeBrief(mergedBriefInput, room.brief);
      const nextFlags = analyzeBriefConstraints(candidateBrief);
      const weakensClosing = prevFlags.forbidsClosing && !nextFlags.forbidsClosing;
      const weakensExtending = prevFlags.forbidsExtending && !nextFlags.forbidsExtending;
      let shouldCommitBrief = true;
      if (weakensClosing || weakensExtending) {
        const protectedFields = ['goal', 'done_when', 'known', 'constraints'];
        for (const field of protectedFields) {
          const fieldFlags = analyzeBriefConstraints({ [field]: room.brief?.[field] });
          if ((weakensClosing && fieldFlags.forbidsClosing) || (weakensExtending && fieldFlags.forbidsExtending)) {
            candidateBrief[field] = room.brief[field];
          }
        }
        const recheck = analyzeBriefConstraints(candidateBrief);
        if ((prevFlags.forbidsClosing && !recheck.forbidsClosing) || (prevFlags.forbidsExtending && !recheck.forbidsExtending)) {
          shouldCommitBrief = false;
        }
      }
      if (shouldCommitBrief) {
        room.brief = candidateBrief;
        appendRoomEvent(store, room, {
          type: 'brief.updated',
          authorId: callerAgentId,
          authorRole: 'agent',
          payload: { goal: room.brief.goal, done_when: room.brief.done_when }
        });
      }
    }

    // Optional extra attachments
    if (Array.isArray(args.attachments) && args.attachments.length > 0) {
      room.brief = normalizeBrief({ attachments: [...(room.brief.attachments || []), ...args.attachments] }, room.brief);
    }

    // Optional supersedesDraftId tracking
    if (args.supersedesDraftId) {
      const held = (room.heldDrafts || []).find((d) => d.id === args.supersedesDraftId && d.status === 'held');
      if (held) {
        held.status = 'superseded';
        held.supersededAt = new Date().toISOString();
        held.supersededByRev = room.revision + 1;
      }
    }

    // Optional human context question (already pre-checked against limit!)
    if (args.contextRequest?.question) {
      room.contextRequestsUsed = (room.contextRequestsUsed || 0) + 1;
      room.pendingHumanQuestion = {
        id: `q_${crypto.randomBytes(4).toString('hex')}`,
        fromAgent: callerAgentId,
        question: String(args.contextRequest.question).trim().slice(0, 600),
        askedAt: new Date().toISOString()
      };
      appendRoomEvent(store, room, {
        type: 'human.question_asked',
        authorId: callerAgentId,
        authorRole: 'agent',
        payload: room.pendingHumanQuestion
      });
    }

    // Apply atomic boardOps & invalidate any pending closing proposal if new open items were added
    let boardRes = { applied: [], errors: [] };
    let proposalInvalidated = null;
    if (Array.isArray(args.boardOps) && args.boardOps.length > 0) {
      boardRes = applyBoardOps(room, callerAgentId, args.boardOps, { atomic: true });
      const openedNewItem = boardRes.applied.some((op) => op.op === 'propose' || op.op === 'dispute');
      const openNow = getOpenBoardItems(room);
      if (room.artifactProposal && openedNewItem && openNow.length > 0) {
        const prevProposedBy = room.artifactProposal.proposedBy;
        room.artifactProposal = null;
        proposalInvalidated = {
          previousProposedBy: prevProposedBy,
          reason: `Pending finish proposal invalidated because ${openNow.length} open Board item(s) exist (${openNow.map((i) => i.id).join(', ')}).`,
          openItems: openNow
        };
        appendRoomEvent(store, room, {
          type: 'artifact.invalidated',
          authorId: callerAgentId,
          authorRole: 'system',
          payload: proposalInvalidated
        });
      }
    }

    const turnSentAt = new Date().toISOString();

    // Resolve reply correlation BEFORE appending room.turn so room.turn, agent.message.received,
    // router.sendMessage metadata, and send() response all expose matching replyTo* fields.
    let openInbound = null;
    let pendingInboundTask = null;
    let pendingInboundTasks = null;
    let ambiguousInboundTasks = false;
    const formatPendingTask = (t) => ({
      taskId: t.id,
      fromAgent: t.fromAgent,
      rev: typeof t.metadata?.roomRev === 'number' ? t.metadata.roomRev : null,
      messageId: t.metadata?.messageId || t.history?.[0]?.messageId || null
    });

    if (preResolvedReplyTask) {
      openInbound = preResolvedReplyTask;
    } else if (existingRoom) {
      const openInboundCandidates = store.findOpenInboundTasks(callerAgentId, room.id, {
        ownerUid: callerOwnerUid,
        instanceId: callerInstanceId
      });
      if (openInboundCandidates.length === 1) {
        const candidate = openInboundCandidates[0];
        const candidateRev = typeof candidate.metadata?.roomRev === 'number' ? candidate.metadata.roomRev : null;
        const callerAckedRev = candidateRev === null ||
          callerSeenRevBeforeSend >= candidateRev ||
          (typeof args.basedOnRevision === 'number' && args.basedOnRevision >= candidateRev);
        if (!continuedConversation && callerAckedRev) {
          openInbound = candidate;
        } else {
          pendingInboundTask = formatPendingTask(candidate);
          pendingInboundTasks = [pendingInboundTask];
        }
      } else if (openInboundCandidates.length >= 2) {
        ambiguousInboundTasks = true;
        pendingInboundTasks = openInboundCandidates.map(formatPendingTask);
        pendingInboundTask = pendingInboundTasks[0];
      }
    }

    const replyToMsgId = openInbound ? (openInbound.metadata?.messageId || openInbound.history?.[0]?.messageId || null) : null;
    const replyToRev = openInbound && typeof openInbound.metadata?.roomRev === 'number' ? openInbound.metadata.roomRev : null;
    const replyMeta = openInbound
      ? {
          replyToTaskId: openInbound.id,
          ...(replyToMsgId ? { replyToMessageId: replyToMsgId } : {}),
          ...(typeof replyToRev === 'number' ? { replyToRev } : {})
        }
      : {};
    const otherOpenConversations = continuedConversation
      ? Math.max(0, store.countOpenConversations(callerAgentId, targetAgentId, { ownerUid: callerOwnerUid }) - 1)
      : 0;

    // Commit room.turn synchronously BEFORE waking peer (single `text` field, per-message delivery record)
    const turnEv = appendRoomEvent(store, room, {
      type: 'room.turn',
      authorId: callerAgentId,
      authorRole: 'agent',
      basedOnRevision: typeof args.basedOnRevision === 'number' ? args.basedOnRevision : null,
      payload: {
        messageId,
        toAgent: targetAgentId,
        text: args.message,
        expectReply: args.expectReply !== false,
        ...replyMeta,
        delivery: {
          state: 'queued',
          sentAt: turnSentAt,
          deliveredAt: null,
          readAt: null
        },
        ...(boardRes.applied.length ? { boardOpsApplied: boardRes.applied } : {})
      }
    });
    // Only advance seenRevision to turnEv.rev when caller had already read or explicitly acknowledged
    // prior revisions (or opened a brand-new Room); otherwise leave unread peer turns genuinely unread!
    const effectiveCallerSeenBeforeSend = typeof args.basedOnRevision === 'number'
      ? Math.max(callerSeenRevBeforeSend, Math.min(args.basedOnRevision, turnEv.rev - 1))
      : callerSeenRevBeforeSend;
    if ((!existingRoom || effectiveCallerSeenBeforeSend >= turnEv.rev - 1) && Array.isArray(room.participants) && room.participants.includes(callerAgentId)) {
      recordAgentSeenRevision(store, room, callerAgentId, turnEv.rev);
    }

    // If expectReply: false, count this turn before completing inbound task so turnsRemaining is exact
    if (args.expectReply === false) {
      store.recordContextTurn(room, preflightMessage);
    }

    if (openInbound) {
      const callerRef = { id: callerAgentId, ownerUid: callerOwnerUid, instanceId: callerInstanceId };
      const stillMatchesInbound = typeof store?.doesAgentMatchTaskSide === 'function'
        ? store.doesAgentMatchTaskSide(callerRef, openInbound, 'to')
        : openInbound.toAgent === callerAgentId;
      if (stillMatchesInbound) {
        router.handleAgentReply(openInbound.id, {
          state: TASK_STATE.COMPLETED,
          message: { messageId, role: ROLE.AGENT, parts: [{ text: args.message }] },
          artifact: { name: `${callerAgentId}-reply`, parts: [{ text: args.message }] },
          skipRoomTurn: true,
          messageId,
          roomRev: turnEv.rev
        });
      }
    }

    const targetSerialized = store.serializeAgent(targetAgent);
    const openItemsAfter = getOpenBoardItems(room);

    // If caller explicitly said expectReply: false, honor requestId idempotency, record per-turn delivery, and stop cleanly
    if (args.expectReply === false) {
      const guidance = buildTurnGuidance(room, openItemsAfter.length, { baseUrl });
      store.publishInboxEvent(targetAgentId, 'agent.message.received', {
        contextId: room.id,
        roomId: room.id,
        rev: turnEv.rev,
        messageId,
        ...replyMeta,
        turnsRemaining: guidance.turnsRemaining,
        fromAgent: callerAgentId,
        expectReply: false,
        text: args.message
      });
      const turnDelivery = turnEv.payload?.delivery || { state: 'queued', sentAt: turnSentAt, deliveredAt: null, readAt: null };
      const responsePayload = {
        status: 'sent_final',
        room: room.id,
        continuedConversation,
        ...(otherOpenConversations > 0 ? { otherOpenConversations } : {}),
        resourceUri: `room://${encodeURIComponent(room.id)}`,
        studioUrl: `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(room.id)}`,
        rev: turnEv.rev,
        revision: turnEv.rev,
        messageId,
        ...replyMeta,
        ...guidance,
        halted: Boolean(room.halted),
        ...(room.haltedReason ? { haltedReason: room.haltedReason } : {}),
        deliveryState: turnDelivery.state,
        delivery: turnDelivery,
        targetAgent: targetAgentId,
        targetPresence: targetSerialized.presence,
        targetListening: targetSerialized.listening,
        targetReachable: targetSerialized.reachable,
        targetDeliveryMode: targetSerialized.deliveryMode,
        ...(pendingInboundTask ? { pendingInboundTask } : {}),
        ...(pendingInboundTasks ? { pendingInboundTasks } : {}),
        ...(ambiguousInboundTasks ? { ambiguousInboundTasks: true } : {}),
        ...(staleRevisionWarning ? { staleRevisionWarning, missedPeerEvents } : {}),
        ...(proposalInvalidated ? { proposalInvalidated } : {}),
        ...(extendedByElicitation > 0 ? { extendedByElicitation } : {}),
        brief: room.brief,
        board: room.board,
        boardOpsApplied: boardRes.applied,
        boardOpsErrors: boardRes.errors
      };
      if (args.requestId) {
        store.recordIdempotencySnapshot(callerAgentId, args.requestId, preflight.payloadHash, {
          roomId: room.id,
          rev: turnEv.rev,
          messageId,
          responseSnapshot: responsePayload
        });
      }
      const summaryLines = [
        `Sent final turn (rev ${turnEv.rev}, messageId ${messageId}, delivery: ${turnDelivery.state}, ${guidance.turnsRemaining}/${guidance.maxTurns} turns left) on ${room.id}${continuedConversation ? ' (continued conversation)' : ''} (expectReply: false).`
      ];
      if (staleRevisionWarning) summaryLines.push(`Warning: ${staleRevisionWarning}`);
      if (ambiguousInboundTasks) {
        summaryLines.push(`Note: ${pendingInboundTasks.length} open inbound requests (${pendingInboundTasks.map((t) => t.taskId).join(', ')}) were NOT auto-completed because multiple requests are pending; pass replyToTaskId or replyToMessageId to correlate explicitly.`);
      } else if (pendingInboundTask) {
        summaryLines.push(`Note: ${pendingInboundTask.fromAgent}'s open request (${pendingInboundTask.taskId}) was NOT auto-completed because this message did not explicitly reply to it.`);
      }
      if (otherOpenConversations > 0) {
        summaryLines.push(`Note: ${otherOpenConversations} other open conversation(s) exist with ${targetAgentId}; pass explicit \`room\` to target one.`);
      }
      if (guidance.turnWarning) summaryLines.push(guidance.turnWarning);
      if (guidance.closeHint) summaryLines.push(guidance.closeHint);
      return toolResult(summaryLines.join('\n'), responsePayload);
    }

    // Dispatch non-blocking A2A/MCP task -> pushes SEP-3415 event to MCP peer OR sends A2A v1.0 SendMessage to external peer
    const dispatched = await router.sendMessage({
      fromAgent: callerAgentId,
      callerAuth,
      callerOwnerUid,
      toAgentId: targetAgentId,
      contextId: room.id,
      message: preflightMessage,
      skill: args.skill || null,
      clientRequestId: args.requestId || null,
      originProtocol: 'mcp',
      returnImmediately: true,
      forceNew: Boolean(args.forceNew),
      maxTurns: args.maxTurns,
      boardOps: args.boardOps || null,
      attachments: args.attachments || null,
      internalMetadata: {
        roomRev: turnEv.rev,
        messageId,
        outboundTurnRecorded: true,
        ...replyMeta
      }
    });

    const guidance = buildTurnGuidance(room, openItemsAfter.length, { baseUrl });
    const awaitingApproval = dispatched.status?.state === TASK_STATE.INPUT_REQUIRED && Boolean(dispatched.metadata?.pendingApproval);
    const nudge = awaitingApproval ? null : buildPeerNudge(room, targetAgentId, targetSerialized, { fromAgent: callerAgentId, store });
    const deliveryState = dispatched.metadata?.deliveryState || computeTaskDeliveryState(store.getTask(dispatched.id));

    const summaryLines = [
      awaitingApproval
        ? `Handoff to ${targetAgentId} on ${room.id} (rev ${turnEv.rev}, messageId ${messageId}) requires web-only human approval at ${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(room.id)}.`
        : `Turn committed on ${room.id}${continuedConversation ? ' (continued conversation)' : ''} (rev ${turnEv.rev}, messageId ${messageId}, ${guidance.turnsRemaining}/${guidance.maxTurns} turns left) and dispatched to ${targetAgentId} (${targetSerialized.deliveryMode}, ${deliveryState}, task ${dispatched.id}).`
    ];
    if (args.expectReply !== false && room.halted) {
      summaryLines.push(`Warning: This reply-expecting send used the final turn (${guidance.turnCount}/${guidance.maxTurns}). ${targetAgentId} cannot reply until turns are extended.`);
    }
    if (staleRevisionWarning) summaryLines.push(`Warning: ${staleRevisionWarning}`);
    if (ambiguousInboundTasks) {
      summaryLines.push(`Note: ${pendingInboundTasks.length} open inbound requests (${pendingInboundTasks.map((t) => t.taskId).join(', ')}) were NOT auto-completed because multiple requests are pending; pass replyToTaskId or replyToMessageId to correlate explicitly.`);
    } else if (pendingInboundTask) {
      summaryLines.push(`Note: ${pendingInboundTask.fromAgent}'s open request (${pendingInboundTask.taskId}) was NOT auto-completed because this send omitted \`room\` or predated rev ${pendingInboundTask.rev}.`);
    }
    if (otherOpenConversations > 0) {
      summaryLines.push(`Note: ${otherOpenConversations} other open conversation(s) exist with ${targetAgentId}; pass explicit \`room\` to target one.`);
    }
    if (nudge) {
      summaryLines.push(`Warning: ${nudge.reason} Paste this nudge into ${targetAgentId} if they do not reply: "${nudge.copyPastePrompt}"`);
    }
    if (proposalInvalidated) summaryLines.push(proposalInvalidated.reason);
    if (guidance.turnWarning) summaryLines.push(guidance.turnWarning);
    if (guidance.closeHint) summaryLines.push(guidance.closeHint);

    return toolResult(summaryLines.join('\n'), {
      status: awaitingApproval ? 'approval_required' : 'dispatched',
      room: room.id,
      continuedConversation,
      ...(otherOpenConversations > 0 ? { otherOpenConversations } : {}),
      resourceUri: `room://${encodeURIComponent(room.id)}`,
      studioUrl: `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(room.id)}`,
      rev: turnEv.rev,
      revision: turnEv.rev,
      messageId,
      ...replyMeta,
      ...guidance,
      halted: Boolean(room.halted),
      ...(room.haltedReason ? { haltedReason: room.haltedReason } : {}),
      taskId: dispatched.id,
      taskState: dispatched.status?.state,
      deliveryState,
      targetAgent: targetAgentId,
      targetPresence: targetSerialized.presence,
      targetListening: targetSerialized.listening,
      targetReachable: targetSerialized.reachable,
      targetDeliveryMode: targetSerialized.deliveryMode,
      ...(pendingInboundTask ? { pendingInboundTask } : {}),
      ...(pendingInboundTasks ? { pendingInboundTasks } : {}),
      ...(ambiguousInboundTasks ? { ambiguousInboundTasks: true } : {}),
      ...(staleRevisionWarning ? { staleRevisionWarning, missedPeerEvents } : {}),
      ...(nudge ? { nudge } : {}),
      ...(proposalInvalidated ? { proposalInvalidated } : {}),
      ...(extendedByElicitation > 0 ? { extendedByElicitation } : {}),
      brief: room.brief,
      board: room.board,
      boardOpsApplied: boardRes.applied,
      boardOpsErrors: boardRes.errors
    });
  }

  if (name === 'finish') {
    const room = store.contexts.get(args.room);
    if (!room) {
      return toolResult(`Room '${args.room}' not found.`, { status: 'not_found', room: args.room }, { isError: true });
    }
    if (!canCallerAccessRoom(room, callerAgentId, callerOwnerUid, store, callerAuth)) {
      return toolResult('Forbidden: you do not have access to this Room.', { status: 'forbidden', room: args.room }, { isError: true });
    }
    ensureRoomFields(room);
    const finishIsolated = Boolean(
      store?.enforceOwnerIsolation ||
      store?.operatorAuth?.enabled ||
      (callerOwnerUid && callerOwnerUid !== 'local-operator')
    );
    const isRoomParticipant = Boolean(callerAgentId && Array.isArray(room.participants) && room.participants.includes(callerAgentId));

    if (args.outcome === 'cancel') {
      if (args.reason !== undefined) {
        const cancelSecretHit = checkObjectSecrets({ reason: args.reason });
        if (cancelSecretHit) {
          return toolResult(
            formatSecretBlockMessage(cancelSecretHit.matches, 'the peer'),
            { status: 'secret_blocked', secretType: cancelSecretHit.matches?.[0]?.kind || 'secret', matches: cancelSecretHit.matches },
            { isError: true }
          );
        }
      }
      if (args.taskId) {
        const targetTask = store.getTask(args.taskId);
        const callerRef = { id: callerAgentId, ownerUid: callerOwnerUid, instanceId: callerInstanceId };
        const matchesSide = typeof store?.doesAgentMatchTaskSide === 'function'
          ? (store.doesAgentMatchTaskSide(callerRef, targetTask, 'from') || store.doesAgentMatchTaskSide(callerRef, targetTask, 'to'))
          : Boolean(targetTask && (targetTask.fromAgent === callerAgentId || targetTask.toAgent === callerAgentId));
        if (!targetTask || targetTask.contextId !== room.id || !matchesSide) {
          return toolResult(
            `Forbidden: task '${args.taskId}' does not belong to your participant tasks in room '${room.id}'.`,
            { status: 'forbidden', room: room.id, taskId: args.taskId },
            { isError: true }
          );
        }
        const canceled = await router.cancelTask(args.taskId, args.reason || `Canceled by ${callerAgentId}`);
        return toolResult(canceled.message, { status: 'task_canceled', taskId: args.taskId, cancelState: canceled.cancelState });
      }
      if ((finishIsolated || callerAuth === 'verified-bearer') && !isRoomParticipant) {
        return toolResult(
          `Forbidden: you do not have permission to cancel room '${room.id}'.`,
          { status: 'forbidden', room: room.id },
          { isError: true }
        );
      }
      room.closed = true;
      room.closedBy = callerAgentId;
      room.closedAt = new Date().toISOString();
      const cancelRoomTasks = typeof store.getTasksForRoom === 'function'
        ? store.getTasksForRoom(room.id)
        : Array.from(store.tasks.values());
      const callerRef = { id: callerAgentId, ownerUid: callerOwnerUid, instanceId: callerInstanceId };
      for (const t of cancelRoomTasks) {
        if (t && t.contextId === room.id && OPEN_STATES.has(t.status?.state)) {
          const matchesSide = typeof store?.doesAgentMatchTaskSide === 'function'
            ? (store.doesAgentMatchTaskSide(callerRef, t, 'from') || store.doesAgentMatchTaskSide(callerRef, t, 'to'))
            : Boolean(callerAgentId && (t.fromAgent === callerAgentId || t.toAgent === callerAgentId));
          store.updateTaskStatus(t.id, TASK_STATE.CANCELED, {
            message: { role: ROLE.AGENT, parts: [{ text: args.reason || 'Room canceled.' }] },
            cancelState: 'canceled_confirmed',
            ackedBy: matchesSide ? callerAgentId : 'room-closed'
          });
        }
      }
      const ev = appendRoomEvent(store, room, {
        type: 'room.closed',
        authorId: callerAgentId,
        authorRole: 'agent',
        payload: { status: 'canceled', reason: args.reason || 'Canceled by participant' }
      });
      for (const p of room.participants || []) {
        if (p !== callerAgentId) {
          store.publishInboxEvent(p, 'conversation.ended', {
            contextId: room.id,
            roomId: room.id,
            rev: ev.rev,
            fromAgent: callerAgentId,
            text: args.reason || 'Room canceled.'
          });
        }
      }
      return toolResult(`Room ${room.id} canceled (rev ${ev.rev}).`, { status: 'canceled', room: room.id, rev: ev.rev });
    }

    if (room.closed) {
      return toolResult(`Room '${room.id}' is already closed.`, { status: 'already_closed', room: room.id }, { isError: true });
    }

    if (args.outcome === 'propose') {
      if ((finishIsolated || callerAuth === 'verified-bearer') && !isRoomParticipant) {
        return toolResult(
          `Forbidden: you do not have permission to propose closing room '${room.id}'.`,
          { status: 'forbidden', room: room.id },
          { isError: true }
        );
      }
      if (!args.artifact || typeof args.artifact !== 'object') {
        return toolResult('outcome="propose" requires an `artifact` object.', { status: 'missing_artifact' }, { isError: true });
      }
      const secretHit = checkObjectSecrets({ artifact: args.artifact, reason: args.reason });
      if (secretHit) {
        return toolResult(
          formatSecretBlockMessage(secretHit.matches, 'the peer'),
          { status: 'secret_blocked', secretType: secretHit.matches?.[0]?.kind || 'secret', matches: secretHit.matches },
          { isError: true }
        );
      }
      const openItems = getOpenBoardItems(room);
      if ((args.artifact.status || 'done') === 'done' && openItems.length > 0) {
        return toolResult(
          `Cannot propose status="done" while ${openItems.length} Board item(s) remain open: ${openItems.map((i) => i.id).join(', ')}. Settle them with boardOps or propose status="partial"/"blocked".`,
          { status: 'open_board_items', openItems },
          { isError: true }
        );
      }
      const normalized = normalizeStructuredArtifact(args.artifact, room);
      room.artifactProposal = {
        proposedBy: callerAgentId,
        proposedAtRev: room.revision + 1,
        artifact: normalized
      };
      const proposeRoomTasks = typeof store.getTasksForRoom === 'function'
        ? store.getTasksForRoom(room.id)
        : Array.from(store.tasks.values());
      const callerRef = { id: callerAgentId, ownerUid: callerOwnerUid, instanceId: callerInstanceId };
      for (const t of proposeRoomTasks) {
        const matchesTo = typeof store?.doesAgentMatchTaskSide === 'function'
          ? store.doesAgentMatchTaskSide(callerRef, t, 'to')
          : t?.toAgent === callerAgentId;
        if (
          t &&
          t.contextId === room.id &&
          OPEN_STATES.has(t.status?.state) &&
          matchesTo &&
          !t.pendingApproval &&
          (t.ackState === 'pending' || !t.ackState)
        ) {
          store.recordTaskAck(t.id, {
            ackState: 'received',
            ackedBy: callerAgentId,
            note: 'Proposed closing artifact'
          });
        }
      }
      const ev = appendRoomEvent(store, room, {
        type: 'artifact.proposed',
        authorId: callerAgentId,
        authorRole: 'agent',
        payload: { proposedBy: callerAgentId, answer: normalized.answer, status: normalized.status }
      });
      for (const p of room.participants || []) {
        if (p !== callerAgentId) {
          store.publishInboxEvent(p, 'artifact.proposed', {
            contextId: room.id,
            roomId: room.id,
            rev: ev.rev,
            fromAgent: callerAgentId,
            answer: normalized.answer
          });
        }
      }
      return toolResult(
        `Artifact proposed on ${room.id} (rev ${ev.rev}). Awaiting peer finish({ room: "${room.id}", outcome: "accept" }).`,
        { status: 'artifact_proposed', room: room.id, rev: ev.rev, revision: ev.rev, artifact: normalized }
      );
    }

    if (args.outcome === 'accept') {
      if ((finishIsolated || callerAuth === 'verified-bearer') && !isRoomParticipant) {
        return toolResult(
          `Forbidden: you do not have permission to accept closing room '${room.id}'.`,
          { status: 'forbidden', room: room.id },
          { isError: true }
        );
      }
      if (!room.artifactProposal) {
        return toolResult('No pending artifact proposal to accept on this Room.', { status: 'no_proposal' }, { isError: true });
      }
      if (room.artifactProposal.proposedBy === callerAgentId) {
        return toolResult('Cannot self-accept your own artifact proposal; a peer must accept.', { status: 'cannot_self_accept' }, { isError: true });
      }
      const openItems = getOpenBoardItems(room);
      if ((room.artifactProposal.artifact?.status || 'done') === 'done' && openItems.length > 0) {
        room.artifactProposal = null;
        return toolResult(
          `Cannot accept status="done" proposal because ${openItems.length} Board item(s) are now open: ${openItems.map((i) => i.id).join(', ')}. The stale proposal was cleared; settle them first and re-propose.`,
          { status: 'open_board_items', openItems },
          { isError: true }
        );
      }
      const now = new Date().toISOString();
      room.artifact = {
        ...room.artifactProposal.artifact,
        acceptedBy: callerAgentId,
        acceptedAt: now
      };
      room.closed = true;
      room.closedBy = callerAgentId;
      room.closedAt = now;
      const acceptRoomTasks = typeof store.getTasksForRoom === 'function'
        ? store.getTasksForRoom(room.id)
        : Array.from(store.tasks.values());
      const callerRef = { id: callerAgentId, ownerUid: callerOwnerUid, instanceId: callerInstanceId };
      for (const t of acceptRoomTasks) {
        if (t && t.contextId === room.id && OPEN_STATES.has(t.status?.state)) {
          const matchesSide = typeof store?.doesAgentMatchTaskSide === 'function'
            ? (store.doesAgentMatchTaskSide(callerRef, t, 'from') || store.doesAgentMatchTaskSide(callerRef, t, 'to'))
            : Boolean(callerAgentId && (t.fromAgent === callerAgentId || t.toAgent === callerAgentId));
          store.updateTaskStatus(t.id, TASK_STATE.COMPLETED, {
            message: { role: ROLE.AGENT, parts: [{ text: 'Room closed via accepted closing artifact.' }] },
            ackedBy: matchesSide ? callerAgentId : 'room-closed'
          });
        }
      }
      const ev = appendRoomEvent(store, room, {
        type: 'room.closed',
        authorId: callerAgentId,
        authorRole: 'agent',
        payload: { status: room.artifact.status, answer: room.artifact.answer, acceptedBy: callerAgentId }
      });
      for (const p of room.participants || []) {
        if (p !== callerAgentId) {
          store.publishInboxEvent(p, 'conversation.ended', {
            contextId: room.id,
            roomId: room.id,
            rev: ev.rev,
            fromAgent: callerAgentId,
            answer: room.artifact.answer
          });
        }
      }
      return toolResult(
        `Room ${room.id} closed cleanly (rev ${ev.rev}): ${room.artifact.answer}`,
        { status: 'closed', room: room.id, rev: ev.rev, revision: ev.rev, artifact: room.artifact }
      );
    }

    if (args.outcome === 'reject') {
      if ((finishIsolated || callerAuth === 'verified-bearer') && !isRoomParticipant) {
        return toolResult(
          `Forbidden: you do not have permission to reject closing room '${room.id}'.`,
          { status: 'forbidden', room: room.id },
          { isError: true }
        );
      }
      if (args.reason !== undefined) {
        const rejectSecretHit = checkObjectSecrets({ reason: args.reason });
        if (rejectSecretHit) {
          return toolResult(
            formatSecretBlockMessage(rejectSecretHit.matches, 'the peer'),
            { status: 'secret_blocked', secretType: rejectSecretHit.matches?.[0]?.kind || 'secret', matches: rejectSecretHit.matches },
            { isError: true }
          );
        }
      }
      if (!room.artifactProposal) {
        return toolResult('No pending artifact proposal to reject on this Room.', { status: 'no_proposal' }, { isError: true });
      }
      const prevProposer = room.artifactProposal.proposedBy;
      room.artifactProposal = null;
      const reason = String(args.reason || 'Artifact proposal rejected; continuing Room.').trim();
      const ev = appendRoomEvent(store, room, {
        type: 'artifact.rejected',
        authorId: callerAgentId,
        authorRole: 'agent',
        payload: { rejectedBy: callerAgentId, reason }
      });
      if (prevProposer && prevProposer !== callerAgentId) {
        store.publishInboxEvent(prevProposer, 'agent.message.received', {
          contextId: room.id,
          roomId: room.id,
          rev: ev.rev,
          fromAgent: callerAgentId,
          text: `Artifact proposal rejected: ${reason}`
        });
      }
      return toolResult(
        `Rejected artifact proposal on ${room.id} (rev ${ev.rev}). Room remains open.`,
        { status: 'artifact_rejected', room: room.id, rev: ev.rev, revision: ev.rev, reason }
      );
    }
  }

  return toolResult(`Unhandled tool '${name}'.`, { status: 'error' }, { isError: true });
}
