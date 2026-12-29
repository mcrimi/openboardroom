import crypto from 'node:crypto';
import {
  CURRENT_MCP_SERVER_VERSION,
  TASK_STATE,
  extractMessageText
} from './store.js';
import {
  assertSafeOutboundUrl,
  safeOutboundFetch
} from './security.js';

export const MCP_SUBSCRIPTION_ID_META_KEY = 'io.modelcontextprotocol/subscriptionId';
export const MCP_CLIENT_CAPS_META_KEY = 'io.modelcontextprotocol/clientCapabilities';
export const MCP_CLIENT_INFO_META_KEY = 'io.modelcontextprotocol/clientInfo';
export const MCP_PROTOCOL_VERSION_META_KEY = 'io.modelcontextprotocol/protocolVersion';
export const MCP_SERVER_INFO_META_KEY = 'io.modelcontextprotocol/serverInfo';

/**
 * SEP-3415 Events extension JSON-RPC error codes (`io.modelcontextprotocol/events`).
 */
export const MCP_EVENTS_ERROR_CODES = {
  INVALID_PARAMS: -32602,
  NOT_FOUND: -32023,
  FORBIDDEN: -32024,
  RESOURCE_EXHAUSTED: -32025,
  UNSUPPORTED: -32026,
  CALLBACK_ENDPOINT_ERROR: -32027
};

export function getServerInfo() {
  return {
    name: 'opentalkback-broker',
    version: CURRENT_MCP_SERVER_VERSION
  };
}

export function withServerInfoMeta(meta = {}) {
  return {
    ...(meta && typeof meta === 'object' ? meta : {}),
    [MCP_SERVER_INFO_META_KEY]: getServerInfo()
  };
}

const DEFAULT_EVENT_INPUT_SCHEMA = {
  type: 'object',
  properties: {
    room: { type: 'string', description: 'Optional Room ID to filter events.' },
    fromAgent: { type: 'string', description: 'Optional sender agent ID to filter events.' }
  },
  additionalProperties: false
};

const DEFAULT_EVENT_PAYLOAD_SCHEMA = {
  type: 'object',
  properties: {
    roomId: { type: 'string' },
    taskId: { type: 'string' },
    messageId: { type: 'string', description: 'Stable message identifier shared between events, read_room, and send() task completions for deduplication.' },
    fromAgent: { type: 'string' },
    rev: { type: 'integer' },
    turnsRemaining: { type: 'integer' },
    state: { type: 'string' },
    approvedByHuman: { type: 'boolean', description: 'Server-asserted flag proving a signed-in human operator approved this request.' },
    humanAuthored: { type: 'boolean', description: 'Server-asserted flag proving a human operator authored this event.' },
    resourceUri: { type: 'string', description: 'Canonical room://{roomId} MCP resource URI to fetch full authorized context.' },
    summaryPreview: { type: 'string', description: 'Thin preview (<= 180 chars); fetch full Brief, Board, and turns via read_room or resources/read.' }
  },
  additionalProperties: false
};

/**
 * SEP-3415 (`io.modelcontextprotocol/events`) catalog supporting all 3 official delivery modes:
 * - `push` (`events/stream`)
 * - `poll` (`events/poll`)
 * - `webhook` (`events/subscribe` / `events/unsubscribe`)
 */
export const MCP_EVENTS_CATALOG = [
  {
    name: 'agent.message.received',
    description: 'Emitted when another cloud agent sends a Room turn or A2A task to you. Subscribe with NO room filter to wake automatically on any new or ongoing conversation.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'human.steer',
    description: 'Emitted when the human operator steers the Room or locks a Board decision.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'room.paused',
    description: 'Emitted when the human operator pauses the Room.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'room.resumed',
    description: 'Emitted when the human operator resumes the Room.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'artifact.proposed',
    description: 'Emitted when a peer proposes a structured closing Artifact for agreement.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.completed',
    description: 'Emitted when a delegated A2A or MCP task reaches TASK_STATE_COMPLETED.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.input_required',
    description: 'Emitted when a task needs input, including web-only human approval.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.auth_required',
    description: 'Emitted when a delegated task requires authentication.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.failed',
    description: 'Emitted when a delegated task fails or expires.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.rejected',
    description: 'Emitted when a delegated task is rejected by policy or human approval.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.canceled',
    description: 'Emitted when a delegated task is canceled.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'task.status.updated',
    description: 'Emitted when a delegated task updates status.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  },
  {
    name: 'conversation.ended',
    description: 'Emitted when the active Room closes cleanly.',
    delivery: ['push', 'poll', 'webhook'],
    inputSchema: DEFAULT_EVENT_INPUT_SCHEMA,
    payloadSchema: DEFAULT_EVENT_PAYLOAD_SCHEMA
  }
];

export const VALID_EVENT_NAMES = new Set(MCP_EVENTS_CATALOG.map((e) => e.name));

export function getClientCapabilities(params) {
  const meta = params?._meta;
  return meta?.[MCP_CLIENT_CAPS_META_KEY] || params?.capabilities || null;
}

export function getClientExtensions(params) {
  const caps = getClientCapabilities(params);
  return caps?.extensions && typeof caps.extensions === 'object' ? caps.extensions : {};
}

export function clientDeclaresExtension(params, extensionId) {
  const exts = getClientExtensions(params);
  return Object.prototype.hasOwnProperty.call(exts, extensionId);
}

export function clientSupportsFormElicitation(params) {
  const caps = getClientCapabilities(params);
  if (!caps || !caps.elicitation || typeof caps.elicitation !== 'object') return false;
  if (caps.elicitation.form === false) return false;
  // MCP 2026-07-28: `{ elicitation: {} }` or `{ elicitation: { form: {} } }` enables form elicitation
  return caps.elicitation.form !== undefined || Object.keys(caps.elicitation).length === 0;
}

export function matchesEventFilter(item, { eventName = null, args = null, maxAgeMs = null } = {}) {
  if (!item) return false;
  if (eventName) {
    if (eventName.endsWith('*')) {
      if (!item.type.startsWith(eventName.slice(0, -1))) return false;
    } else if (item.type !== eventName) {
      return false;
    }
  }
  if (args && typeof args === 'object') {
    const roomFilter = args.room || args.roomId || args.contextId || null;
    if (roomFilter) {
      const itemRoom = item.data?.roomId || item.data?.contextId || null;
      if (itemRoom !== roomFilter) return false;
    }
    const fromFilter = args.fromAgent || args.from || null;
    if (fromFilter && item.data?.fromAgent !== fromFilter) {
      return false;
    }
  }
  if (typeof maxAgeMs === 'number' && maxAgeMs > 0) {
    const ts = Date.parse(item.timestamp);
    if (Number.isFinite(ts) && Date.now() - ts > maxAgeMs) return false;
  }
  return true;
}

/**
 * Builds a SEP-3415 thin-payload occurrence envelope so waking agents fetch full
 * Room Brief/Board/Transcript through permissioned `read_room` or `resources/read`.
 */
export function buildThinEventData(raw = {}) {
  const roomId = raw.roomId || raw.contextId || null;
  const rawPreview = raw.summaryPreview || raw.text || raw.answer || extractMessageText(raw.message) || '';
  const summaryPreview = String(rawPreview).replace(/\s+/g, ' ').trim().slice(0, 180);
  const out = {};
  if (roomId) {
    out.roomId = roomId;
    out.resourceUri = `room://${encodeURIComponent(roomId)}`;
  }
  if (raw.taskId) out.taskId = raw.taskId;
  if (raw.messageId) out.messageId = raw.messageId;
  if (raw.replyToTaskId) out.replyToTaskId = raw.replyToTaskId;
  if (raw.replyToMessageId) out.replyToMessageId = raw.replyToMessageId;
  if (typeof raw.replyToRev === 'number') out.replyToRev = raw.replyToRev;
  if (raw.fromAgent) out.fromAgent = raw.fromAgent;
  if (typeof raw.rev === 'number') out.rev = raw.rev;
  if (typeof raw.turnsRemaining === 'number') out.turnsRemaining = raw.turnsRemaining;
  if (raw.state) out.state = raw.state;
  if (raw.approvedByHuman === true) out.approvedByHuman = true;
  if (raw.authorRole === 'human_operator' || raw.humanAuthored === true) out.humanAuthored = true;
  if (summaryPreview) out.summaryPreview = summaryPreview;
  return out;
}

export function toEventOccurrence(item, { includeCursor = true } = {}) {
  return {
    eventId: item.id,
    name: item.type,
    timestamp: item.timestamp,
    data: buildThinEventData(item.data || {}),
    ...(includeCursor ? { cursor: item.cursor ?? null } : {})
  };
}

export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

/**
 * Validates a Standard Webhooks signing secret (`whsec_<base64 of 24..64 bytes>`).
 */
export function parseStandardWebhookSecret(secret) {
  if (typeof secret !== 'string' || !secret.startsWith('whsec_')) {
    return { valid: false, reason: 'delivery.secret must start with "whsec_" followed by base64 of 24-64 random bytes.' };
  }
  const b64 = secret.slice(6);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return { valid: false, reason: 'delivery.secret is not valid base64.' };
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 24 || buf.length > 64) {
    return { valid: false, reason: `delivery.secret must decode to 24..64 bytes (got ${buf.length}).` };
  }
  return { valid: true, keyBytes: buf };
}

export function signStandardWebhook({ secretBytes, webhookId, timestampSec, body }) {
  const toSign = `${webhookId}.${timestampSec}.${body}`;
  const sig = crypto.createHmac('sha256', secretBytes).update(toSign, 'utf8').digest('base64');
  return `v1,${sig}`;
}

/**
 * Maps an internal A2A Task to the official MCP `2026-07-28` SEP-2663 `DetailedTask` shape.
 */
export function formatSep2663Task(a2aTask, { baseUrl = '', includeResultType = true, room = null } = {}) {
  const statusMap = {
    [TASK_STATE.SUBMITTED]: 'working',
    [TASK_STATE.WORKING]: 'working',
    [TASK_STATE.COMPLETED]: 'completed',
    [TASK_STATE.FAILED]: 'failed',
    [TASK_STATE.REJECTED]: 'failed',
    [TASK_STATE.CANCELED]: 'cancelled',
    [TASK_STATE.INPUT_REQUIRED]: 'input_required',
    [TASK_STATE.AUTH_REQUIRED]: 'input_required'
  };
  const mcpStatus = statusMap[a2aTask.status?.state] || 'working';
  const deliveryState = a2aTask.metadata?.deliveryState || null;
  let statusMessage = extractMessageText(a2aTask.status?.message) || undefined;
  if (mcpStatus === 'working' && deliveryState && deliveryState !== 'working') {
    const labelMap = {
      queued: 'Queued in peer inbox (not yet delivered or read).',
      delivered: 'Push event delivered to peer (not yet read or started).',
      read: 'Peer read the room (no active work progress reported yet).'
    };
    if (labelMap[deliveryState]) {
      statusMessage = labelMap[deliveryState];
    }
  }
  const createdAt = a2aTask.createdAt || a2aTask.status?.timestamp || new Date().toISOString();
  const lastUpdatedAt = a2aTask.status?.timestamp || createdAt;
  const revision = typeof room?.revision === 'number'
    ? room.revision
    : (typeof a2aTask.metadata?.roomRevision === 'number' ? a2aTask.metadata.roomRevision : null);
  const turnCount = typeof room?.turnCount === 'number'
    ? room.turnCount
    : (typeof a2aTask.metadata?.turnCount === 'number' ? a2aTask.metadata.turnCount : null);
  const maxTurns = typeof room?.maxTurns === 'number'
    ? room.maxTurns
    : (typeof a2aTask.metadata?.maxTurns === 'number' ? a2aTask.metadata.maxTurns : null);
  const turnsRemaining = typeof turnCount === 'number' && typeof maxTurns === 'number'
    ? Math.max(0, maxTurns - turnCount)
    : null;
  const messageId = a2aTask.metadata?.replyMessageId || a2aTask.metadata?.messageId || null;
  const hasTopLevelReceipt = Object.hasOwn(a2aTask, 'approvalReceipt');
  const rawReceipt = hasTopLevelReceipt ? a2aTask.approvalReceipt : a2aTask.metadata?.approvalReceipt;
  const rawReceiptProto = rawReceipt && typeof rawReceipt === 'object' && !Array.isArray(rawReceipt)
    ? Object.getPrototypeOf(rawReceipt)
    : undefined;
  const isPlainReceipt =
    (rawReceiptProto === Object.prototype || rawReceiptProto === null) &&
    Object.prototype.hasOwnProperty.call(rawReceipt, 'decision');
  const approvalReceipt = isPlainReceipt ? rawReceipt : null;
  const approvedByHuman = Boolean(approvalReceipt?.decision === 'approved');

  const base = {
    ...(includeResultType ? { resultType: 'complete' } : {}),
    taskId: a2aTask.id,
    status: mcpStatus,
    ...(statusMessage ? { statusMessage } : {}),
    createdAt,
    lastUpdatedAt,
    ttlMs: 3600000,
    pollIntervalMs: mcpStatus === 'working' ? 2000 : 5000
  };

  if (mcpStatus === 'completed') {
    const replyText = extractMessageText(a2aTask.artifacts?.[a2aTask.artifacts.length - 1]) || statusMessage || '';
    const metaParts = [];
    if (a2aTask.contextId) metaParts.push(`room: ${a2aTask.contextId}`);
    if (typeof revision === 'number') metaParts.push(`rev: ${revision}`);
    if (typeof turnsRemaining === 'number') metaParts.push(`turnsRemaining: ${turnsRemaining}`);
    if (messageId) metaParts.push(`messageId: ${messageId}`);
    const contentText = metaParts.length > 0 && replyText
      ? `${replyText}\n\n[${metaParts.join(' | ')}]`
      : replyText;
    return {
      ...base,
      result: {
        content: [{ type: 'text', text: contentText }],
        structuredContent: {
          status: 'reply_received',
          taskId: a2aTask.id,
          room: a2aTask.contextId,
          resourceUri: `room://${encodeURIComponent(a2aTask.contextId)}`,
          ...(a2aTask.metadata?.toAgent ? { fromAgent: a2aTask.metadata.toAgent } : {}),
          ...(messageId ? { messageId } : {}),
          replyToTaskId: a2aTask.id,
          ...(a2aTask.metadata?.messageId ? { replyToMessageId: a2aTask.metadata.messageId } : {}),
          ...(typeof a2aTask.metadata?.roomRev === 'number' ? { replyToRev: a2aTask.metadata.roomRev } : {}),
          ...(typeof revision === 'number' ? { revision, rev: revision } : {}),
          ...(typeof turnCount === 'number' ? { turnCount } : {}),
          ...(typeof maxTurns === 'number' ? { maxTurns } : {}),
          ...(typeof turnsRemaining === 'number' ? { turnsRemaining } : {}),
          ...(approvedByHuman ? { approvedByHuman: true } : {}),
          ...(approvalReceipt
            ? {
                approvalReceipt: {
                  id: approvalReceipt.id,
                  decision: approvalReceipt.decision,
                  decidedAt: approvalReceipt.decidedAt,
                  authMethod: approvalReceipt.authMethod,
                  steeringNote: approvalReceipt.steeringNote || null
                }
              }
            : {}),
          reply: replyText,
          artifacts: a2aTask.artifacts || []
        },
        isError: false
      }
    };
  }

  if (mcpStatus === 'failed') {
    return {
      ...base,
      error: {
        code: -32000,
        message: statusMessage || `Task ended in ${a2aTask.status?.state || 'failed'}`
      }
    };
  }

  if (mcpStatus === 'input_required') {
    const meta = a2aTask.metadata;
    const metaProto = meta && typeof meta === 'object' ? Object.getPrototypeOf(meta) : null;
    const isPlainMeta = Boolean(meta && typeof meta === 'object' && !Array.isArray(meta) && (metaProto === Object.prototype || metaProto === null));
    const isWebApproval = Boolean(isPlainMeta && Object.hasOwn(meta, 'pendingApproval') && meta.pendingApproval);
    const roomUrl = baseUrl
      ? `${baseUrl.replace(/\/$/, '')}/#room/${encodeURIComponent(a2aTask.contextId)}`
      : `#room/${encodeURIComponent(a2aTask.contextId)}`;
    return {
      ...base,
      inputRequests: isWebApproval
        ? {
            [`approval_${a2aTask.id}`]: {
              method: 'elicitation/create',
              params: {
                mode: 'url',
                message: `Human approval required on OpenBoardroom Studio (${roomUrl}): ${statusMessage || 'approve or reject handoff'}`,
                url: roomUrl
              }
            }
          }
        : {
            [`input_${a2aTask.id}`]: {
              method: 'elicitation/create',
              params: {
                mode: 'form',
                message: statusMessage || 'Target agent requires additional input to continue.',
                requestedSchema: {
                  type: 'object',
                  properties: {
                    reply: { type: 'string', description: 'Follow-up input for the target agent.' }
                  },
                  required: ['reply']
                }
              }
            }
          }
    };
  }

  return base;
}

/**
 * SEP-3415 Webhook Subscription Registry (`events/subscribe` & `events/unsubscribe`).
 * Validates HTTPS + SSRF + Standard Webhooks `whsec_` secrets, computes deterministic
 * subscription IDs, enforces finite TTLs, performs delivery-time auth re-checks,
 * sends signed `terminated` envelopes on revocation, and delivers signed event POSTs.
 */
const MAX_SUBS_PER_AGENT = 16;
const MAX_CONCURRENT_REPLAYS = 5;
const MAX_FAILURES = 5;
const MAX_RECENT_FAILURES = 1000;
const MAX_RECENT_FAILURES_PER_AGENT = 32;
const MAX_REPLAY_QUEUE = 250;
const MAX_REPLAY_QUEUE_PER_AGENT = 32;
const MAX_REPLAY_QUEUE_PER_SUB = 16;
const MAX_SSE_FRAME_BYTES = 1024 * 1024;

export class McpWebhookManager {
  constructor({ store, allowLoopback = process.env.NODE_ENV === 'test', timeoutMs = 8000 } = {}) {
    this.store = store;
    this.allowLoopback = Boolean(allowLoopback);
    this.timeoutMs = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Number(timeoutMs) : 8000;
    this.subscriptions = new Map(); // agentId -> Map<subKey, sub record>
    this._activeReplays = 0;
    this._inFlightByKey = new Map(); // "${agentId}\0${key}" -> in-flight delivery count (replay + live)
    this._recentFailures = new Map(); // "${agentId}\0${key}" -> { agentId, failureCount, lastError, failedSince, expiresAtMs }
    this._replayQueue = [];
    this._stopped = false;
    this.onInboxAny = ({ agentId, item }) => {
      this.dispatchMatching(agentId, item);
    };
    this.onAgentRevoked = (agentId) => {
      this.terminateForAgent(agentId, 'Agent credentials revoked.').catch(() => {});
    };
    this.store.on('inbox:any', this.onInboxAny);
    this.store.on('agent:revoked', this.onAgentRevoked);
  }

  deriveKey({ principal, url, name, args }) {
    return JSON.stringify([principal, url, name, canonicalJson(args || {})]);
  }

  deriveId(key) {
    return `sub_${crypto.createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 16)}`;
  }

  _inFlightKey(agentId, key) {
    return `${agentId}\0${key}`;
  }

  _getInFlightCount(agentId, key) {
    return this._inFlightByKey.get(this._inFlightKey(agentId, key)) || 0;
  }

  _incInFlight(agentId, key) {
    const k = this._inFlightKey(agentId, key);
    this._inFlightByKey.set(k, (this._inFlightByKey.get(k) || 0) + 1);
  }

  _decInFlight(agentId, key) {
    const k = this._inFlightKey(agentId, key);
    const current = this._inFlightByKey.get(k) || 0;
    if (current <= 1) {
      this._inFlightByKey.delete(k);
    } else {
      this._inFlightByKey.set(k, current - 1);
    }
  }

  _recordRecentFailure(agentId, key, failureCount, lastError, failedSince, expiresAtMs, now = Date.now()) {
    if (this._stopped || !(failureCount > 0) || !(expiresAtMs > now)) return;
    const k = this._inFlightKey(agentId, key);
    const existing = this._recentFailures.get(k);
    const validPrev = existing && existing.expiresAtMs > now ? existing : null;
    if (validPrev) {
      const mergedCount = Math.min(MAX_FAILURES, Math.max(validPrev.failureCount, failureCount));
      const mergedExp = Math.max(validPrev.expiresAtMs, expiresAtMs);
      const mergedSince = validPrev.failedSince || failedSince || new Date(now).toISOString();
      const mergedError = lastError || validPrev.lastError || null;
      this._recentFailures.delete(k);
      this._recentFailures.set(k, {
        agentId,
        failureCount: mergedCount,
        lastError: mergedError,
        failedSince: mergedSince,
        expiresAtMs: mergedExp
      });
      return;
    }
    if (existing) {
      this._recentFailures.delete(k);
    }
    let agentCount = 0;
    for (const [ek, entry] of this._recentFailures.entries()) {
      if (!(entry.expiresAtMs > now)) {
        this._recentFailures.delete(ek);
      } else if (entry.agentId === agentId) {
        agentCount += 1;
      }
    }
    const incomingIsTombstone = failureCount >= MAX_FAILURES;
    if (!incomingIsTombstone) {
      if (agentCount >= MAX_RECENT_FAILURES_PER_AGENT) {
        let hasAgentNonTombstone = false;
        for (const [, entry] of this._recentFailures.entries()) {
          if (entry.agentId === agentId && entry.failureCount < MAX_FAILURES) {
            hasAgentNonTombstone = true;
            break;
          }
        }
        if (!hasAgentNonTombstone) return;
      }
      if (this._recentFailures.size >= MAX_RECENT_FAILURES) {
        let hasGlobalNonTombstone = false;
        for (const [, entry] of this._recentFailures.entries()) {
          if (entry.failureCount < MAX_FAILURES) {
            hasGlobalNonTombstone = true;
            break;
          }
        }
        if (!hasGlobalNonTombstone) return;
      }
    }
    while (agentCount >= MAX_RECENT_FAILURES_PER_AGENT) {
      let victimKey = undefined;
      let oldestAgentKey = undefined;
      for (const [ek, entry] of this._recentFailures.entries()) {
        if (entry.agentId !== agentId) continue;
        if (oldestAgentKey === undefined) oldestAgentKey = ek;
        if (entry.failureCount < MAX_FAILURES) {
          victimKey = ek;
          break;
        }
      }
      if (victimKey === undefined && !incomingIsTombstone) return;
      const evictKey = victimKey !== undefined ? victimKey : oldestAgentKey;
      if (evictKey === undefined) break;
      this._recentFailures.delete(evictKey);
      agentCount -= 1;
    }
    while (this._recentFailures.size >= MAX_RECENT_FAILURES) {
      let victimKey = undefined;
      let oldestKey = undefined;
      for (const [ek, entry] of this._recentFailures.entries()) {
        if (oldestKey === undefined) oldestKey = ek;
        if (entry.failureCount < MAX_FAILURES) {
          victimKey = ek;
          break;
        }
      }
      if (victimKey === undefined && !incomingIsTombstone) return;
      const evictKey = victimKey !== undefined ? victimKey : oldestKey;
      if (evictKey === undefined) break;
      this._recentFailures.delete(evictKey);
    }
    this._recentFailures.set(k, {
      agentId,
      failureCount: Math.min(MAX_FAILURES, failureCount),
      lastError: lastError ?? null,
      failedSince: failedSince || new Date(now).toISOString(),
      expiresAtMs
    });
  }

  _pruneQueueForSub(agentId, key, sub = null) {
    this._replayQueue = this._replayQueue.filter(
      (entry) => !(entry.agentId === agentId && entry.subKey === key && (!sub || entry.sub === sub))
    );
  }

  _pruneAgentExpired(agentId, agentMap, now = Date.now()) {
    if (!agentMap) return;
    const agent = this.store.getAgent(agentId);
    const currentTv = Number.isInteger(agent?.tokenVersion) ? agent.tokenVersion : 0;
    for (const [key, sub] of agentMap.entries()) {
      const expired = !(sub.expiresAtMs > now);
      const staleIdentity =
        !agent ||
        agent.revoked ||
        (sub.agentRef && agent !== sub.agentRef) ||
        (Number.isInteger(sub.tokenVersion) && currentTv !== sub.tokenVersion);
      if (expired || staleIdentity) {
        if (!expired && sub.failureCount > 0) {
          this._recordRecentFailure(
            agentId,
            key,
            sub.failureCount,
            sub.lastError,
            sub.failedSince,
            sub.expiresAtMs,
            now
          );
        }
        sub.active = false;
        this._pruneQueueForSub(agentId, key);
        agentMap.delete(key);
        this.store.unregisterEventSubscription?.(sub.agentId, sub.id);
      }
    }
    if (agentMap.size === 0) {
      this.subscriptions.delete(agentId);
    }
  }

  _isReplaySubDeliverable(sub, now = Date.now()) {
    if (this._stopped || !sub?.active || !(sub.expiresAtMs > now)) return false;
    const agent = this.store.getAgent(sub.agentId);
    if (!agent || agent.revoked) return false;
    if (sub.agentRef && agent !== sub.agentRef) return false;
    if (Number.isInteger(sub.tokenVersion)) {
      const currentTv = Number.isInteger(agent.tokenVersion) ? agent.tokenVersion : 0;
      if (currentTv !== sub.tokenVersion) return false;
    }
    return true;
  }

  _pumpReplayQueue() {
    let idx = 0;
    const now = Date.now();
    while (this._activeReplays < MAX_CONCURRENT_REPLAYS && idx < this._replayQueue.length) {
      const entry = this._replayQueue[idx];
      const sub = entry?.sub;
      if (!sub || !this._isReplaySubDeliverable(sub, now)) {
        this._replayQueue.splice(idx, 1);
        continue;
      }
      const inFlight = this._getInFlightCount(entry.agentId, entry.subKey);
      if ((sub.failureCount + inFlight) >= MAX_FAILURES) {
        idx += 1;
        continue;
      }
      this._replayQueue.splice(idx, 1);
      this._activeReplays += 1;
      this._incInFlight(entry.agentId, entry.subKey);
      Promise.resolve()
        .then(() => entry.run())
        .catch(() => {})
        .finally(() => {
          this._activeReplays = Math.max(0, this._activeReplays - 1);
          this._decInFlight(entry.agentId, entry.subKey);
          this._pumpReplayQueue();
        });
    }
  }

  _scheduleReplay(sub, ev) {
    if (!this._isReplaySubDeliverable(sub)) return { queued: false, truncated: false };
    const inFlight = this._getInFlightCount(sub.agentId, sub.key);
    const canLaunchNow =
      this._activeReplays < MAX_CONCURRENT_REPLAYS &&
      (sub.failureCount + inFlight) < MAX_FAILURES;
    if (!canLaunchNow) {
      let agentQueued = 0;
      let subQueued = 0;
      for (let i = 0; i < this._replayQueue.length; i += 1) {
        const entry = this._replayQueue[i];
        if (entry?.agentId === sub.agentId) {
          agentQueued += 1;
          if (entry.subKey === sub.key) subQueued += 1;
        }
      }
      if (
        subQueued >= MAX_REPLAY_QUEUE_PER_SUB ||
        agentQueued >= MAX_REPLAY_QUEUE_PER_AGENT ||
        this._replayQueue.length >= MAX_REPLAY_QUEUE
      ) {
        sub.replayTruncated = true;
        return { queued: false, truncated: true };
      }
    }
    this._replayQueue.push({
      agentId: sub.agentId,
      subKey: sub.key,
      sub,
      run: () => {
        if (!this._isReplaySubDeliverable(sub)) return undefined;
        return this.deliverToSub(sub, ev, { inFlightReserved: true });
      }
    });
    this._pumpReplayQueue();
    return { queued: true, truncated: false };
  }

  async subscribe({ principal, agentId, name, args = {}, delivery = {}, cursor = null, maxAgeMs = null, ttlMs = undefined }) {
    if (this._stopped) {
      const err = new Error('Webhook manager stopped.');
      err.code = -32000;
      err.httpStatus = 503;
      throw err;
    }
    if (!principal || principal === 'anonymous') {
      const err = new Error('Forbidden: events/subscribe requires an authenticated principal.');
      err.code = MCP_EVENTS_ERROR_CODES.FORBIDDEN;
      err.httpStatus = 403;
      throw err;
    }
    if (!name || !VALID_EVENT_NAMES.has(name)) {
      const err = new Error(`Event type '${name || ''}' not found.`);
      err.code = MCP_EVENTS_ERROR_CODES.NOT_FOUND;
      err.data = { kind: 'event' };
      err.httpStatus = 404;
      throw err;
    }
    const url = typeof delivery?.url === 'string' ? delivery.url.trim() : '';
    if (!url) {
      const err = new Error('delivery.url is required for webhook subscriptions.');
      err.code = -32602;
      err.httpStatus = 400;
      throw err;
    }
    const preAgent = this.store.getAgent(agentId);
    const preTokenVersion = Number.isInteger(preAgent?.tokenVersion) ? preAgent.tokenVersion : 0;
    if (!preAgent || preAgent.revoked) {
      const err = new Error('Agent credentials revoked.');
      err.code = -32001;
      err.httpStatus = 401;
      throw err;
    }
    try {
      await assertSafeOutboundUrl(url, { allowLoopback: this.allowLoopback });
    } catch (ssrfErr) {
      const err = new Error(`Invalid webhook callback URL: ${ssrfErr.message}`);
      err.code = -32602;
      err.httpStatus = 400;
      throw err;
    }

    if (this._stopped) {
      const err = new Error('Webhook manager stopped.');
      err.code = -32000;
      err.httpStatus = 503;
      throw err;
    }
    const currentAgent = this.store.getAgent(agentId);
    const currentTokenVersion = Number.isInteger(currentAgent?.tokenVersion) ? currentAgent.tokenVersion : 0;
    if (!currentAgent || currentAgent.revoked || currentAgent !== preAgent || currentTokenVersion !== preTokenVersion) {
      const err = new Error('Agent credentials revoked.');
      err.code = -32001;
      err.httpStatus = 401;
      throw err;
    }

    const secretCheck = parseStandardWebhookSecret(delivery?.secret);
    if (!secretCheck.valid) {
      const err = new Error(secretCheck.reason);
      err.code = -32602;
      err.httpStatus = 400;
      throw err;
    }

    const now = Date.now();
    const minTtl = 60_000;
    const maxTtl = 86_400_000;
    const defaultTtl = 3_600_000;
    const requestedTtl = typeof ttlMs === 'number' && Number.isFinite(ttlMs) ? ttlMs : defaultTtl;
    const grantedTtl = Math.max(minTtl, Math.min(maxTtl, Math.floor(requestedTtl)));
    const expiresAtMs = now + grantedTtl;
    const refreshBefore = new Date(expiresAtMs).toISOString();

    const key = this.deriveKey({ principal, url, name, args });
    const id = this.deriveId(key);
    let agentMap = this.subscriptions.get(agentId);
    if (agentMap) {
      this._pruneAgentExpired(agentId, agentMap, now);
      agentMap = this.subscriptions.get(agentId);
    }
    const existing = agentMap?.get(key) || null;
    if (!existing && agentMap && agentMap.size >= MAX_SUBS_PER_AGENT) {
      const err = new Error(`Too many webhook subscriptions for agent '${agentId}' (max ${MAX_SUBS_PER_AGENT}).`);
      err.code = MCP_EVENTS_ERROR_CODES.RESOURCE_EXHAUSTED;
      err.httpStatus = 429;
      throw err;
    }
    if (!agentMap) {
      agentMap = new Map();
      this.subscriptions.set(agentId, agentMap);
    }
    const roomFilter = args?.room || args?.roomId || args?.contextId || null;
    const fromAgentFilter = args?.fromAgent || args?.from || null;
    let sub;
    if (existing && existing.expiresAtMs > now) {
      sub = existing;
      const preserveTombstone = existing.active === false;
      if (!preserveTombstone) {
        sub.expiresAtMs = sub.failureCount > 0 ? Math.max(sub.expiresAtMs, expiresAtMs) : expiresAtMs;
        sub.refreshBefore = new Date(sub.expiresAtMs).toISOString();
        sub.principal = principal;
        sub.args = args || {};
        if (!sub.secretBytes?.equals?.(secretCheck.keyBytes)) {
          sub.prevSecretBytes = sub.secretBytes;
          sub.secretBytes = secretCheck.keyBytes;
        }
      }
    } else {
      sub = {
        id,
        key,
        principal,
        agentId,
        agentRef: currentAgent,
        tokenVersion: currentTokenVersion,
        name,
        args: args || {},
        url,
        secretBytes: secretCheck.keyBytes,
        prevSecretBytes: null,
        expiresAtMs,
        refreshBefore,
        active: true,
        lastDeliveryAt: null,
        lastError: null,
        failedSince: null,
        failureCount: 0
      };
      const failKey = this._inFlightKey(agentId, key);
      const prevFail = this._recentFailures.get(failKey);
      if (prevFail && prevFail.expiresAtMs > now) {
        this._recentFailures.delete(failKey);
        this._recentFailures.set(failKey, prevFail);
        sub.failureCount = prevFail.failureCount;
        sub.lastError = prevFail.lastError;
        sub.failedSince = prevFail.failedSince;
        sub.expiresAtMs = prevFail.failureCount >= MAX_FAILURES
          ? prevFail.expiresAtMs
          : Math.max(sub.expiresAtMs, prevFail.expiresAtMs);
        sub.refreshBefore = new Date(sub.expiresAtMs).toISOString();
        if (prevFail.failureCount >= MAX_FAILURES) {
          sub.active = false;
        }
      } else if (prevFail) {
        this._recentFailures.delete(failKey);
      }
      agentMap.set(key, sub);
    }
    if (sub.active) {
      this.store.registerEventSubscription?.(agentId, {
        id: sub.id,
        mode: 'webhook',
        eventName: name,
        roomFilter,
        fromAgentFilter,
        expiresAtMs: sub.expiresAtMs
      });
    }

    let watermark = this.store.getInboxCursor(agentId);
    let truncated = false;
    if (sub.active && cursor !== null && cursor !== undefined) {
      const replay = this.store.pollInboxEvents(agentId, { cursor, eventType: name, maxEvents: 50 });
      truncated = replay.truncated;
      watermark = replay.cursor || watermark;
      const toReplay = replay.events.filter((ev) => matchesEventFilter(ev, { eventName: name, args, maxAgeMs }));
      for (const ev of toReplay) {
        const scheduled = this._scheduleReplay(sub, ev);
        if (scheduled?.truncated) {
          truncated = true;
        }
      }
    }

    return {
      resultType: 'complete',
      id: sub.id,
      refreshBefore: sub.refreshBefore,
      cursor: watermark,
      truncated,
      deliveryStatus: {
        active: sub.active,
        lastDeliveryAt: sub.lastDeliveryAt,
        lastError: sub.lastError,
        ...(sub.failedSince ? { failedSince: sub.failedSince } : {})
      }
    };
  }

  unsubscribe({ principal, agentId = null, name, args = {}, delivery = {} }) {
    if (!principal || principal === 'anonymous') {
      const err = new Error('Forbidden: events/unsubscribe requires an authenticated principal.');
      err.code = MCP_EVENTS_ERROR_CODES.FORBIDDEN;
      err.httpStatus = 403;
      throw err;
    }
    const url = typeof delivery?.url === 'string' ? delivery.url.trim() : '';
    const key = this.deriveKey({ principal, url, name, args });
    let existing = null;
    let removed = false;
    let resolvedAgentId = agentId;
    const now = Date.now();
    if (agentId && this.subscriptions.has(agentId)) {
      this._pruneAgentExpired(agentId, this.subscriptions.get(agentId), now);
      const agentMap = this.subscriptions.get(agentId);
      if (agentMap) {
        existing = agentMap.get(key) || null;
        if (existing && existing.active === false && existing.expiresAtMs > now) {
          return { resultType: 'complete', removed: false };
        }
        removed = agentMap.delete(key);
        if (agentMap.size === 0) this.subscriptions.delete(agentId);
      }
    } else if (!agentId) {
      for (const [aid, rawAgentMap] of Array.from(this.subscriptions.entries())) {
        this._pruneAgentExpired(aid, rawAgentMap, now);
        const agentMap = this.subscriptions.get(aid);
        if (!agentMap) continue;
        if (agentMap.has(key)) {
          existing = agentMap.get(key);
          if (existing && existing.active === false && existing.expiresAtMs > now) {
            return { resultType: 'complete', removed: false };
          }
          resolvedAgentId = aid;
          removed = agentMap.delete(key);
          if (agentMap.size === 0) this.subscriptions.delete(aid);
          break;
        }
      }
    }
    if (existing) {
      if (removed) {
        const wasActive = existing.active === true;
        existing.active = false;
        const targetAgentId = existing.agentId || resolvedAgentId;
        if (wasActive && existing.expiresAtMs > now) {
          existing._unsubscribed = true;
          if (existing.failureCount > 0) {
            this._recordRecentFailure(
              targetAgentId,
              key,
              existing.failureCount,
              existing.lastError,
              existing.failedSince,
              existing.expiresAtMs,
              now
            );
          }
        }
        this._pruneQueueForSub(targetAgentId, key);
      }
      this.store.unregisterEventSubscription?.(existing.agentId || resolvedAgentId, existing.id);
    }
    return { resultType: 'complete', removed };
  }

  async terminateForAgent(agentId, reason = 'Agent credentials revoked.') {
    this._replayQueue = this._replayQueue.filter((entry) => entry.agentId !== agentId);
    const agentMap = this.subscriptions.get(agentId);
    if (!agentMap) return;
    this.subscriptions.delete(agentId);
    const now = Date.now();
    const posts = [];
    for (const [key, sub] of agentMap.entries()) {
      if (sub.expiresAtMs > now && (sub.active ? sub.failureCount > 0 : sub.failureCount >= MAX_FAILURES)) {
        this._recordRecentFailure(
          agentId,
          key,
          sub.failureCount,
          sub.lastError,
          sub.failedSince,
          sub.expiresAtMs,
          now
        );
      }
      this.store.unregisterEventSubscription?.(sub.agentId, sub.id);
      if (sub.active === false) continue;
      sub.active = false;
      if (!(sub.expiresAtMs > now)) continue;
      posts.push(
        this.postSignedPayload(sub, {
          type: 'terminated',
          subscriptionId: sub.id,
          error: { code: MCP_EVENTS_ERROR_CODES.FORBIDDEN, message: reason }
        }).then((r) => r?.body?.cancel?.().catch?.(() => {})).catch(() => {})
      );
    }
    if (posts.length > 0) {
      await Promise.allSettled(posts);
    }
  }

  dispatchMatching(agentId, item) {
    const agentMap = this.subscriptions.get(agentId);
    if (!agentMap || agentMap.size === 0) return;
    const now = Date.now();
    this._pruneAgentExpired(agentId, agentMap, now);
    const liveMap = this.subscriptions.get(agentId);
    if (!liveMap || liveMap.size === 0) return;
    for (const sub of liveMap.values()) {
      if (!sub.active) continue;
      if (!matchesEventFilter(item, { eventName: sub.name, args: sub.args })) continue;
      this.deliverToSub(sub, item).catch(() => {});
    }
  }

  async postSignedPayload(sub, payloadObj) {
    const webhookId = `msg_${crypto.randomBytes(12).toString('hex')}`;
    const timestampSec = Math.floor(Date.now() / 1000);
    const body = JSON.stringify(payloadObj);
    const primarySig = signStandardWebhook({
      secretBytes: sub.secretBytes,
      webhookId,
      timestampSec,
      body
    });
    const sigHeader = sub.prevSecretBytes
      ? `${primarySig} ${signStandardWebhook({ secretBytes: sub.prevSecretBytes, webhookId, timestampSec, body })}`
      : primarySig;

    return safeOutboundFetch(
      sub.url,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'webhook-id': webhookId,
          'webhook-timestamp': String(timestampSec),
          'webhook-signature': sigHeader,
          'x-mcp-subscription-id': sub.id
        },
        body,
        signal: AbortSignal.timeout(this.timeoutMs)
      },
      { allowLoopback: this.allowLoopback }
    );
  }

  async deliverToSub(sub, item, { inFlightReserved = false } = {}) {
    if (!this._isReplaySubDeliverable(sub)) return;
    if (!inFlightReserved) {
      if ((sub.failureCount + this._getInFlightCount(sub.agentId, sub.key)) >= MAX_FAILURES) {
        return;
      }
      this._incInFlight(sub.agentId, sub.key);
    }
    let res = null;
    let fetchErr = null;
    try {
      res = await this.postSignedPayload(sub, toEventOccurrence(item, { includeCursor: true }));
    } catch (err) {
      fetchErr = err;
    }
    try {
      try {
        res?.body?.cancel?.()?.catch?.(() => {});
      } catch {}
      const now = Date.now();
      let failureLabel = null;
      if (fetchErr) {
        const msg = String(fetchErr?.message || '').toLowerCase();
        if (fetchErr?.name === 'TimeoutError' || msg.includes('timeout') || msg.includes('aborted')) {
          failureLabel = 'timeout';
        } else if (fetchErr?.httpStatus === 400 || /blocked|ssrf|redirect|unsafe|private|metadata|forbidden|must use https/i.test(msg)) {
          failureLabel = 'ssrf_blocked';
        } else if (msg.includes('tls') || msg.includes('cert') || msg.includes('ssl')) {
          failureLabel = 'tls_error';
        } else {
          failureLabel = 'connection_refused';
        }
      } else if (!res?.ok) {
        failureLabel = res?.status >= 500 ? 'http_5xx' : 'http_4xx';
      }
      if (!this._isReplaySubDeliverable(sub, now)) {
        if (!this._stopped && failureLabel && sub._unsubscribed && sub.expiresAtMs > now) {
          const agent = this.store.getAgent(sub.agentId);
          const currentTokenVersion = Number.isInteger(agent?.tokenVersion) ? agent.tokenVersion : 0;
          if (agent && !agent.revoked && agent === sub.agentRef && currentTokenVersion === sub.tokenVersion) {
            const currentSub = this.subscriptions.get(sub.agentId)?.get(sub.key);
            if (currentSub && currentSub !== sub && currentSub.active && currentSub.expiresAtMs > now) {
              const prevExpiresAtMs = currentSub.expiresAtMs;
              currentSub.expiresAtMs = Math.max(currentSub.expiresAtMs, sub.expiresAtMs);
              currentSub.refreshBefore = new Date(currentSub.expiresAtMs).toISOString();
              currentSub.failureCount += 1;
              currentSub.lastError = failureLabel;
              if (!currentSub.failedSince) currentSub.failedSince = new Date(now).toISOString();
              if (currentSub.failureCount >= MAX_FAILURES) {
                currentSub.active = false;
                this._pruneQueueForSub(currentSub.agentId, currentSub.key);
                this.store.unregisterEventSubscription?.(currentSub.agentId, currentSub.id);
                this._recordRecentFailure(
                  currentSub.agentId,
                  currentSub.key,
                  MAX_FAILURES,
                  currentSub.lastError,
                  currentSub.failedSince,
                  currentSub.expiresAtMs,
                  now
                );
              } else if (currentSub.expiresAtMs > prevExpiresAtMs) {
                const roomFilter = currentSub.args?.room || currentSub.args?.roomId || currentSub.args?.contextId || null;
                const fromAgentFilter = currentSub.args?.fromAgent || currentSub.args?.from || null;
                this.store.registerEventSubscription?.(currentSub.agentId, {
                  id: currentSub.id,
                  mode: 'webhook',
                  eventName: currentSub.name,
                  roomFilter,
                  fromAgentFilter,
                  expiresAtMs: currentSub.expiresAtMs
                });
              }
            } else if (currentSub && currentSub !== sub && currentSub.active === false && sub.expiresAtMs > currentSub.expiresAtMs) {
              currentSub.expiresAtMs = sub.expiresAtMs;
              currentSub.refreshBefore = new Date(currentSub.expiresAtMs).toISOString();
              this._recordRecentFailure(
                currentSub.agentId,
                currentSub.key,
                Math.min(MAX_FAILURES, Math.max(currentSub.failureCount || 0, 1)),
                currentSub.lastError || failureLabel,
                currentSub.failedSince || new Date(now).toISOString(),
                currentSub.expiresAtMs,
                now
              );
            } else if (!currentSub || !(currentSub.expiresAtMs > now)) {
              const k = this._inFlightKey(sub.agentId, sub.key);
              const prev = this._recentFailures.get(k);
              const validPrev = prev && prev.expiresAtMs > now ? prev : null;
              const nextCount = Math.min(MAX_FAILURES, (validPrev ? validPrev.failureCount : 0) + 1);
              const failedSince = validPrev ? (validPrev.failedSince || new Date(now).toISOString()) : new Date(now).toISOString();
              const expiresAtMs = validPrev ? Math.max(validPrev.expiresAtMs, sub.expiresAtMs) : sub.expiresAtMs;
              this._recordRecentFailure(sub.agentId, sub.key, nextCount, failureLabel, failedSince, expiresAtMs, now);
            }
          }
        }
        return;
      }
      if (failureLabel) {
        sub.failureCount += 1;
        sub.lastError = failureLabel;
        if (!sub.failedSince) sub.failedSince = new Date(now).toISOString();
        if (sub.failureCount >= MAX_FAILURES) {
          sub.active = false;
          this._pruneQueueForSub(sub.agentId, sub.key);
          if (this.subscriptions.get(sub.agentId)?.get(sub.key) === sub) {
            this.store.unregisterEventSubscription?.(sub.agentId, sub.id);
          }
          this._recordRecentFailure(
            sub.agentId,
            sub.key,
            MAX_FAILURES,
            sub.lastError,
            sub.failedSince,
            sub.expiresAtMs,
            now
          );
        }
      } else {
        sub.lastDeliveryAt = new Date(now).toISOString();
        sub.lastError = null;
        sub.failedSince = null;
        sub.failureCount = 0;
        this._recentFailures.delete(this._inFlightKey(sub.agentId, sub.key));
        if (item?.type === 'agent.message.received') {
          try {
            if (item?.data?.taskId) {
              this.store.markTaskDelivered?.(item.data.taskId, { rev: item.data.rev ?? null, emit: true });
            }
            const rId = item?.data?.roomId || item?.data?.contextId;
            if (rId) {
              this.store.markRoomTurnDelivered?.(rId, {
                messageId: item.data.messageId || null,
                rev: typeof item.data.rev === 'number' ? item.data.rev : null,
                emit: true
              });
            }
          } catch {
            // Ignore non-HTTP store bookkeeping errors after HTTP 200.
          }
        }
      }
    } finally {
      if (!inFlightReserved) {
        this._decInFlight(sub.agentId, sub.key);
        this._pumpReplayQueue();
      }
    }
  }

  stopAll() {
    this._stopped = true;
    for (const agentMap of this.subscriptions.values()) {
      for (const sub of agentMap.values()) {
        sub.active = false;
        this.store.unregisterEventSubscription?.(sub.agentId, sub.id);
      }
    }
    this._replayQueue.length = 0;
    this.subscriptions.clear();
    this._recentFailures.clear();
    this.store.off('inbox:any', this.onInboxAny);
    this.store.off('agent:revoked', this.onAgentRevoked);
  }
}

/**
 * SEP-3415 `events/stream` SSE handler (MCP 2026-07-28 pure push mode).
 * Sends `notifications/events/active` first, thin-payload `notifications/events/event` frames,
 * cursor-carrying `notifications/events/heartbeat` frames, and `notifications/events/terminated`
 * on credential revocation. Cleans up truthfully on `res` close/error/finish and renews TTL on heartbeat.
 */
export function streamSep3415Events({
  req,
  res,
  store,
  agentId,
  eventName = null,
  args = null,
  cursor = null,
  maxAgeMs = null,
  heartbeatMs = 20000,
  maxStreamMs = 60_000,
  rotationGraceMs = 3_000,
  rpcId = null,
  protocolVersion = '2026-07-28',
  onLifecycle = null
}) {
  const grantedHeartbeatMs = Math.max(2000, Math.min(45000, Number(heartbeatMs) || 20000));
  const effectiveMaxStreamMs = Math.max(200, Math.min(240_000, Number(maxStreamMs) || 60_000));
  const subTtlMs = Math.max(grantedHeartbeatMs * 3, 60_000);
  const subKey = `push_${rpcId ?? crypto.randomBytes(6).toString('hex')}_${crypto.randomBytes(4).toString('hex')}`;
  const roomFilter = args?.room || args?.roomId || args?.contextId || null;
  const fromAgentFilter = args?.fromAgent || args?.from || null;
  const subMeta = rpcId !== null && rpcId !== undefined
    ? { [MCP_SUBSCRIPTION_ID_META_KEY]: rpcId }
    : undefined;
  const startedAtMs = Date.now();

  let truncated = false;
  let replayEvents = [];
  if (cursor !== null && cursor !== undefined) {
    const replay = store.pollInboxEvents(agentId, { cursor, eventType: eventName, maxEvents: 100 });
    truncated = replay.truncated;
    replayEvents = replay.events.filter((ev) => matchesEventFilter(ev, { eventName, args, maxAgeMs }));
  }

  store.registerEventSubscription?.(agentId, {
    id: subKey,
    mode: 'push',
    eventName: eventName || '*',
    roomFilter,
    fromAgentFilter,
    ttlMs: subTtlMs
  });

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    'x-accel-buffering': 'no',
    connection: 'keep-alive',
    'mcp-protocol-version': protocolVersion
  });

  let cleaned = false;
  let backpressured = false;
  let heartbeat = null;
  let rotationTimer = null;
  let onInbox = null;
  let onRevoked = null;
  let onDrain = null;
  let onCancel = null;
  const onResDrain = () => { backpressured = false; };
  const onResClose = () => cleanup('res_close');
  const onResError = () => cleanup('error');
  const onResFinish = () => cleanup('finish');
  const onReqAborted = () => cleanup('aborted');
  const onReqError = () => cleanup('error');
  const onSocketClose = () => cleanup('socket_close');
  const reqSock = req.socket || null;
  const resSock = res.socket && res.socket !== reqSock ? res.socket : null;

  const cleanup = (reason = 'closed') => {
    if (cleaned) return;
    cleaned = true;
    if (heartbeat) clearInterval(heartbeat);
    if (rotationTimer) clearTimeout(rotationTimer);
    if (reason === 'max_stream_rotate' && store.markEventSubscriptionRotating) {
      store.markEventSubscriptionRotating(agentId, subKey, { graceMs: rotationGraceMs });
    } else {
      store.unregisterEventSubscription?.(agentId, subKey);
    }
    if (onInbox) store.off(`inbox:${agentId}`, onInbox);
    if (onRevoked) store.off('agent:revoked', onRevoked);
    if (onDrain) store.off('drain', onDrain);
    if (onCancel) store.off('stream:cancel', onCancel);
    res.off('drain', onResDrain);
    res.off('close', onResClose);
    res.off('error', onResError);
    res.off('finish', onResFinish);
    req.off('aborted', onReqAborted);
    req.off('error', onReqError);
    reqSock?.off('close', onSocketClose);
    resSock?.off('close', onSocketClose);
    if (typeof onLifecycle === 'function') {
      try {
        onLifecycle({ event: 'closed', reason, durationMs: Date.now() - startedAtMs });
      } catch {
        // ignore diagnostic hook errors
      }
    }
  };

  const writeFrame = (obj) => {
    if (
      cleaned ||
      res.writableEnded ||
      res.writableFinished ||
      res.destroyed ||
      res.socket?.destroyed ||
      req.socket?.destroyed
    ) {
      cleanup('socket_closed');
      return false;
    }
    try {
      if (res.writableLength > MAX_SSE_FRAME_BYTES) {
        cleanup('backpressure_overflow');
        if (!res.destroyed) res.destroy();
        return false;
      }
      const frame = `data: ${JSON.stringify(obj)}\n\n`;
      if (Buffer.byteLength(frame, 'utf8') > MAX_SSE_FRAME_BYTES) {
        cleanup('frame_too_large');
        if (!res.writableEnded && !res.destroyed) res.destroy();
        return false;
      }
      const ok = res.write(frame, (err) => {
        if (err) cleanup('write_error');
      });
      if (ok === false && !backpressured) {
        backpressured = true;
        res.once('drain', onResDrain);
      }
      return true;
    } catch {
      cleanup('write_error');
      return false;
    }
  };

  // 1. Spec-exact SEP-3415 confirmation notification
  writeFrame({
    jsonrpc: '2.0',
    method: 'notifications/events/active',
    params: {
      cursor: store.getInboxCursor(agentId),
      truncated,
      heartbeatMs: grantedHeartbeatMs,
      ...(subMeta ? { _meta: subMeta } : {})
    }
  });

  const emitOccurrence = (item) => {
    const occurrence = toEventOccurrence(item, { includeCursor: true });
    const wrote = writeFrame({
      jsonrpc: '2.0',
      method: 'notifications/events/event',
      params: {
        ...occurrence,
        ...(subMeta ? { _meta: subMeta } : {})
      }
    });
    if (wrote && item?.type === 'agent.message.received') {
      if (item?.data?.taskId) {
        store.markTaskDelivered?.(item.data.taskId, { rev: item.data.rev ?? null, emit: true, incrementAttempt: true });
      }
      const rId = item?.data?.roomId || item?.data?.contextId;
      if (rId) {
        store.markRoomTurnDelivered?.(rId, {
          messageId: item.data.messageId || null,
          rev: typeof item.data.rev === 'number' ? item.data.rev : null,
          emit: true
        });
      }
    }
  };

  for (const ev of replayEvents) {
    if (cleaned) break;
    emitOccurrence(ev);
  }

  onInbox = (item) => {
    if (matchesEventFilter(item, { eventName, args })) {
      emitOccurrence(item);
    }
  };

  if (!cleaned) {
    heartbeat = setInterval(() => {
      if (backpressured) {
        cleanup('backpressure_timeout');
        if (!res.destroyed) res.destroy();
        return;
      }
      const ok = writeFrame({
        jsonrpc: '2.0',
        method: 'notifications/events/heartbeat',
        params: {
          cursor: store.getInboxCursor(agentId),
          ...(subMeta ? { _meta: subMeta } : {})
        }
      });
      if (ok && !cleaned && !backpressured) {
        store.touchEventSubscription?.(agentId, subKey, { ttlMs: subTtlMs });
      }
    }, grantedHeartbeatMs);
    heartbeat.unref?.();

    rotationTimer = setTimeout(() => {
      if (cleaned) return;
      if (!res.writableEnded && !res.destroyed && rpcId !== null && rpcId !== undefined) {
        writeFrame({
          jsonrpc: '2.0',
          id: rpcId,
          result: {
            resultType: 'complete',
            _meta: withServerInfoMeta(subMeta)
          }
        });
      }
      cleanup('max_stream_rotate');
      if (!res.writableEnded && !res.destroyed) res.end();
    }, effectiveMaxStreamMs);
    rotationTimer.unref?.();
  }

  onCancel = (payload) => {
    if (
      payload?.agentId === agentId &&
      rpcId !== null &&
      rpcId !== undefined &&
      String(payload.requestId) === String(rpcId)
    ) {
      cleanup('client_cancelled');
      if (!res.writableEnded && !res.destroyed) res.end();
    }
  };

  onRevoked = (revokedId) => {
    if (revokedId !== agentId) return;
    if (!res.writableEnded && !res.destroyed) {
      writeFrame({
        jsonrpc: '2.0',
        method: 'notifications/events/terminated',
        params: {
          error: { code: MCP_EVENTS_ERROR_CODES.FORBIDDEN, message: 'Agent credentials revoked.' },
          ...(subMeta ? { _meta: subMeta } : {})
        }
      });
      if (rpcId !== null && rpcId !== undefined) {
        writeFrame({
          jsonrpc: '2.0',
          id: rpcId,
          result: {
            resultType: 'complete',
            _meta: withServerInfoMeta(subMeta)
          }
        });
      }
    }
    cleanup('revoked');
    if (!res.writableEnded && !res.destroyed) res.end();
  };

  onDrain = () => {
    if (!res.writableEnded && !res.destroyed && rpcId !== null && rpcId !== undefined) {
      writeFrame({
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          resultType: 'complete',
          _meta: withServerInfoMeta(subMeta)
        }
      });
    }
    cleanup('drain');
    if (!res.writableEnded && !res.destroyed) res.end();
  };

  if (!cleaned) {
    store.on(`inbox:${agentId}`, onInbox);
    store.on('agent:revoked', onRevoked);
    store.on('drain', onDrain);
    store.on('stream:cancel', onCancel);
    res.on('close', onResClose);
    res.on('error', onResError);
    res.on('finish', onResFinish);
    req.on('aborted', onReqAborted);
    req.on('error', onReqError);
    reqSock?.on('close', onSocketClose);
    resSock?.on('close', onSocketClose);
  }
}

/**
 * MCP `2026-07-28` Core `subscriptions/listen` SSE stream handler.
 * Supports `resourceSubscriptions` (`room://{roomId}`), `toolsListChanged`,
 * and SEP-2663 `taskIds` (`notifications/tasks`).
 */
export function streamMcpSubscriptions({
  req,
  res,
  store,
  caller,
  params,
  rpcId,
  baseUrl = '',
  canCallerAccessRoom,
  canCallerAccessTaskFn,
  maxStreamMs = 240_000,
  protocolVersion = '2026-07-28'
}) {
  const effectiveMaxStreamMs = Math.max(200, Math.min(240_000, Number(maxStreamMs) || 240_000));
  const requested = params?.notifications && typeof params.notifications === 'object'
    ? params.notifications
    : {};

  // SEP-2663 rule: requesting taskIds without declaring io.modelcontextprotocol/tasks MUST return -32021
  if (Array.isArray(requested.taskIds) && requested.taskIds.length > 0 && !clientDeclaresExtension(params, 'io.modelcontextprotocol/tasks')) {
    res.writeHead(400, {
      'content-type': 'application/json; charset=utf-8',
      'mcp-protocol-version': protocolVersion
    });
    res.end(JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId ?? null,
      error: {
        code: -32021,
        message: 'Missing required client capability',
        data: { requiredCapabilities: { extensions: { 'io.modelcontextprotocol/tasks': {} } } }
      }
    }));
    return;
  }

  const subscribedRooms = [];
  const subscribedResourceUris = [];
  if (Array.isArray(requested.resourceSubscriptions)) {
    for (const uri of requested.resourceSubscriptions.slice(0, 50)) {
      if (typeof uri !== 'string') continue;
      const m = /^room:\/\/([^/]+)$/.exec(uri.trim());
      if (!m) continue;
      let roomId;
      try {
        roomId = decodeURIComponent(m[1]);
      } catch {
        continue;
      }
      const room = store.contexts.get(roomId);
      if (room && canCallerAccessRoom(room, caller.agentId, caller.ownerUid)) {
        subscribedRooms.push({ roomId, uri: `room://${roomId}` });
        subscribedResourceUris.push(`room://${roomId}`);
      }
    }
  }

  const subscribedTaskIds = [];
  const seenTaskIds = new Set();
  if (Array.isArray(requested.taskIds)) {
    for (const tid of requested.taskIds.slice(0, 50)) {
      if (typeof tid !== 'string' || seenTaskIds.has(tid)) continue;
      const task = store.getTask(tid);
      if (task && canCallerAccessTaskFn(task)) {
        seenTaskIds.add(task.id);
        subscribedTaskIds.push(task.id);
      }
    }
  }

  const acknowledged = {};
  if (requested.toolsListChanged === true) acknowledged.toolsListChanged = true;
  if (subscribedResourceUris.length > 0) acknowledged.resourceSubscriptions = subscribedResourceUris;
  if (subscribedTaskIds.length > 0) acknowledged.taskIds = subscribedTaskIds;

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    'x-accel-buffering': 'no',
    connection: 'keep-alive',
    'mcp-protocol-version': protocolVersion
  });

  const subMeta = { [MCP_SUBSCRIPTION_ID_META_KEY]: rpcId };
  let cleaned = false;
  let backpressured = false;
  let keepalive = null;
  let rotationTimer = null;
  let onRevoked = null;
  let onDrain = null;
  let onCancel = null;
  const roomHandlers = [];
  const taskHandlers = [];
  const reqSock = req.socket || null;
  const resSock = res.socket && res.socket !== reqSock ? res.socket : null;
  const onResDrain = () => { backpressured = false; };

  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (keepalive) clearInterval(keepalive);
    if (rotationTimer) clearTimeout(rotationTimer);
    for (const { eventName, handler } of roomHandlers) {
      store.off(eventName, handler);
    }
    for (const { eventName, handler } of taskHandlers) {
      store.off(eventName, handler);
    }
    if (onRevoked) store.off('agent:revoked', onRevoked);
    if (onDrain) store.off('drain', onDrain);
    if (onCancel) store.off('stream:cancel', onCancel);
    res.off('drain', onResDrain);
    res.off('close', cleanup);
    res.off('error', cleanup);
    res.off('finish', cleanup);
    req.off('aborted', cleanup);
    req.off('error', cleanup);
    reqSock?.off('close', cleanup);
    resSock?.off('close', cleanup);
  };

  const writeFrame = (obj) => {
    if (cleaned || res.writableEnded || res.writableFinished || res.destroyed || res.socket?.destroyed || req.socket?.destroyed) {
      cleanup();
      return false;
    }
    try {
      if (res.writableLength > MAX_SSE_FRAME_BYTES) {
        cleanup();
        if (!res.destroyed) res.destroy();
        return false;
      }
      const frame = `data: ${JSON.stringify(obj)}\n\n`;
      if (Buffer.byteLength(frame, 'utf8') > MAX_SSE_FRAME_BYTES) {
        cleanup();
        if (!res.writableEnded && !res.destroyed) res.destroy();
        return false;
      }
      const ok = res.write(frame, (err) => {
        if (err) cleanup();
      });
      if (ok === false && !backpressured) {
        backpressured = true;
        res.once('drain', onResDrain);
      }
      return true;
    } catch {
      cleanup();
      return false;
    }
  };

  // 1. MUST send notifications/subscriptions/acknowledged FIRST
  writeFrame({
    jsonrpc: '2.0',
    method: 'notifications/subscriptions/acknowledged',
    params: {
      _meta: subMeta,
      notifications: acknowledged
    }
  });

  if (cleaned) return;

  for (const { roomId, uri } of subscribedRooms) {
    const handler = () => {
      writeFrame({
        jsonrpc: '2.0',
        method: 'notifications/resources/updated',
        params: {
          _meta: subMeta,
          uri
        }
      });
    };
    store.on(`room:${roomId}`, handler);
    roomHandlers.push({ eventName: `room:${roomId}`, handler });
  }

  for (const tid of subscribedTaskIds) {
    const eventName = `task:${tid}`;
    const handler = (evt) => {
      if (!evt?.statusUpdate) return;
      const task = store.getTask(tid);
      if (!task) return;
      const serialized = store.serializeA2ATask(task);
      const room = store.contexts.get(task.contextId) || null;
      const detailed = formatSep2663Task({ ...serialized, createdAt: task.createdAt }, { baseUrl, includeResultType: false, room });
      const wrote = writeFrame({
        jsonrpc: '2.0',
        method: 'notifications/tasks',
        params: {
          _meta: subMeta,
          ...detailed
        }
      });
      if (wrote && task.status?.state === TASK_STATE.COMPLETED && caller.agentId === task.fromAgent) {
        store.markRoomTurnDelivered?.(task.contextId, {
          messageId: task.metadata?.replyMessageId || null,
          rev: typeof task.metadata?.replyRoomRev === 'number' ? task.metadata.replyRoomRev : null,
          emit: false
        });
      }
    };
    store.on(eventName, handler);
    taskHandlers.push({ eventName, handler });
  }

  keepalive = setInterval(() => {
    if (cleaned || res.writableEnded || res.destroyed || req.socket?.destroyed) {
      cleanup();
      return;
    }
    if (backpressured || res.writableLength > MAX_SSE_FRAME_BYTES) {
      cleanup();
      if (!res.destroyed) res.destroy();
      return;
    }
    try {
      const ok = res.write(': keepalive\n\n');
      if (ok === false && !backpressured) {
        backpressured = true;
        res.once('drain', onResDrain);
      }
    } catch {
      cleanup();
    }
  }, 20000);
  keepalive.unref?.();

  rotationTimer = setTimeout(() => {
    if (cleaned) return;
    if (!res.writableEnded && !res.destroyed && rpcId !== null && rpcId !== undefined) {
      writeFrame({
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          resultType: 'complete',
          _meta: withServerInfoMeta(subMeta)
        }
      });
    }
    cleanup();
    if (!res.writableEnded && !res.destroyed) res.end();
  }, effectiveMaxStreamMs);
  rotationTimer.unref?.();

  onCancel = (payload) => {
    if (
      payload?.agentId === caller.agentId &&
      rpcId !== null &&
      rpcId !== undefined &&
      String(payload.requestId) === String(rpcId)
    ) {
      cleanup();
      if (!res.writableEnded && !res.destroyed) res.end();
    }
  };

  onRevoked = (revokedId) => {
    if (revokedId !== caller.agentId) return;
    if (!res.writableEnded && !res.destroyed) {
      writeFrame({
        jsonrpc: '2.0',
        method: 'notifications/events/terminated',
        params: {
          error: { code: MCP_EVENTS_ERROR_CODES.FORBIDDEN, message: 'Agent credentials revoked.' },
          ...(subMeta ? { _meta: subMeta } : {})
        }
      });
      if (rpcId !== null && rpcId !== undefined) {
        writeFrame({
          jsonrpc: '2.0',
          id: rpcId,
          result: {
            resultType: 'complete',
            _meta: withServerInfoMeta(subMeta)
          }
        });
      }
    }
    cleanup();
    if (!res.writableEnded && !res.destroyed) res.end();
  };

  onDrain = () => {
    if (!res.writableEnded && !res.destroyed) {
      writeFrame({
        jsonrpc: '2.0',
        id: rpcId,
        result: {
          resultType: 'complete',
          _meta: withServerInfoMeta(subMeta)
        }
      });
    }
    cleanup();
    if (!res.writableEnded && !res.destroyed) res.end();
  };

  store.on('agent:revoked', onRevoked);
  store.on('drain', onDrain);
  store.on('stream:cancel', onCancel);
  res.on('close', cleanup);
  res.on('error', cleanup);
  res.on('finish', cleanup);
  req.on('aborted', cleanup);
  req.on('error', cleanup);
  reqSock?.on('close', cleanup);
  resSock?.on('close', cleanup);
}
