import crypto from 'node:crypto';
import {
  INTERRUPTED_STATES,
  ROLE,
  TASK_STATE,
  TERMINAL_STATES,
  computePayloadHash,
  extractMessageText,
  normalizeA2AMessage,
  normalizeTaskState,
  textSimilarity
} from './store.js';
import {
  formatSecretBlockMessage,
  readTextWithLimit,
  safeOutboundFetch,
  scanTextForSecrets
} from './security.js';
import { appendRoomEvent } from './rooms.js';
import {
  buildExternalContextPreview,
  decodeOutboundResponse,
  encodeOutboundCancelTaskRequest,
  encodeOutboundGetTaskRequest,
  encodeOutboundSendRequest,
  hasEnabledContextSharing,
  normalizeDialect
} from './a2a-bridge.js';

const RESERVED_SECRET_METADATA_KEYS = new Set([
  'secretBlocked',
  'secretRule',
  'secretLabel',
  'secretBlockedAt',
  'secretEventLogged',
  'approvedByHuman',
  'approvalReceipt'
]);
const RESERVED_CORRELATION_METADATA_KEYS = new Set([
  'roomRev',
  'messageId',
  'outboundTurnRecorded',
  'replyTurnRecorded',
  'replyMessageId',
  'replyRoomRev',
  'liveRoomRelay',
  'callerOwnerUid'
]);
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const REDACTED_SECRET_TEXT = '[Blocked: secret credential removed]';

function sanitizeInboundText(value) {
  if (value === null || value === undefined) return '';
  const str = typeof value === 'string' ? value : String(value);
  if (!str) return '';
  return scanValueFailClosed(str).blocked ? REDACTED_SECRET_TEXT : str;
}

function stripReservedSecretMetadata(meta, { stripCorrelation = false, allowLiveRoomRelay = false } = {}) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return {};
  const out = {};
  for (const key of Object.keys(meta)) {
    if (RESERVED_SECRET_METADATA_KEYS.has(key) || FORBIDDEN_PROTO_KEYS.has(key)) continue;
    if (stripCorrelation && RESERVED_CORRELATION_METADATA_KEYS.has(key)) {
      if (!(allowLiveRoomRelay && key === 'liveRoomRelay')) continue;
    }
    Object.defineProperty(out, key, {
      value: meta[key],
      enumerable: true,
      configurable: true,
      writable: true
    });
  }
  return out;
}

function redactApprovalReceiptForOutbound(receipt) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return null;
  const proto = Object.getPrototypeOf(receipt);
  if (proto !== Object.prototype && proto !== null) return null;
  const out = {};
  for (const key of Object.keys(receipt)) {
    if (key === 'approver' || key === 'approverUid' || FORBIDDEN_PROTO_KEYS.has(key)) continue;
    Object.defineProperty(out, key, {
      value: receipt[key],
      enumerable: true,
      configurable: true,
      writable: true
    });
  }
  return out;
}

/**
 * Fail-closed recursive secret scanner with overlapping chunk windows for long strings
 * and strict depth/node safety limits. Never echoes matched secret values.
 */
export function scanValueFailClosed(
  value,
  {
    maxDepth = 64,
    maxNodes = 50000,
    chunkChars = 65536,
    overlapChars = 4096
  } = {}
) {
  const effectiveMaxDepth = typeof maxDepth === 'number' && Number.isFinite(maxDepth) && maxDepth >= 0
    ? Math.floor(maxDepth)
    : 64;
  const effectiveMaxNodes = typeof maxNodes === 'number' && Number.isFinite(maxNodes) && maxNodes >= 1
    ? Math.floor(maxNodes)
    : 50000;
  const effectiveChunkChars = typeof chunkChars === 'number' && Number.isFinite(chunkChars) && chunkChars >= 128
    ? Math.floor(chunkChars)
    : 65536;
  const effectiveOverlapChars = typeof overlapChars === 'number' && Number.isFinite(overlapChars) && overlapChars >= 0
    ? Math.min(Math.floor(overlapChars), effectiveChunkChars - 1)
    : Math.min(4096, effectiveChunkChars - 1);
  const step = Math.max(1, effectiveChunkChars - effectiveOverlapChars);

  const seen = new WeakMap();
  let visitedNodes = 0;

  const limitExceeded = () => ({
    blocked: true,
    rule: 'scan_limit_exceeded',
    label: 'Payload exceeded secret-scan safety limit'
  });

  const MAX_URI_LINE_CHARS = 524_288;
  const MAX_BINARY_BYTES = 1024 * 1024;
  const MIN_SECRET_LINE_CHARS = 11;

  const scanLongLine = (line, lineNo) => {
    if (line.includes('://')) {
      if (line.length > MAX_URI_LINE_CHARS) {
        return limitExceeded();
      }
      const hit = scanTextForSecrets(line);
      if (hit?.blocked) {
        return {
          blocked: true,
          rule: 'secret_detected',
          label: hit.matches?.[0]?.kind || 'secret credential',
          line: lineNo
        };
      }
      return null;
    }
    for (let offset = 0; offset < line.length; offset += step) {
      const end = Math.min(line.length, offset + effectiveChunkChars);
      const chunk = line.slice(offset, end);
      const hit = scanTextForSecrets(chunk);
      if (hit?.blocked) {
        return {
          blocked: true,
          rule: 'secret_detected',
          label: hit.matches?.[0]?.kind || 'secret credential',
          line: lineNo
        };
      }
      if (end >= line.length) break;
    }
    return null;
  };

  const scanString = (str) => {
    if (typeof str !== 'string' || str.length < MIN_SECRET_LINE_CHARS) return null;
    let lineStart = 0;
    let lineNo = 1;
    while (lineStart < str.length) {
      const nlIdx = str.indexOf('\n', lineStart);
      const lineEnd = nlIdx === -1 ? str.length : nlIdx;
      let start = lineStart;
      let end = lineEnd;
      if (end > start && str.charCodeAt(end - 1) === 13) end -= 1;
      while (start < end && str.charCodeAt(start) <= 0x20) start += 1;
      while (end > start && str.charCodeAt(end - 1) <= 0x20) end -= 1;
      const trimmedLen = end - start;
      if (trimmedLen >= MIN_SECRET_LINE_CHARS) {
        const line = (start === 0 && end === str.length) ? str : str.slice(start, end);
        if (line.length <= effectiveChunkChars) {
          const hit = scanTextForSecrets(line);
          if (hit?.blocked) {
            return {
              blocked: true,
              rule: 'secret_detected',
              label: hit.matches?.[0]?.kind || 'secret credential',
              line: lineNo
            };
          }
        } else {
          const hit = scanLongLine(line, lineNo);
          if (hit) return hit;
        }
      }
      if (nlIdx === -1) break;
      lineStart = nlIdx + 1;
      lineNo += 1;
    }
    return null;
  };

  const visit = (node, depth) => {
    visitedNodes += 1;
    if (depth > effectiveMaxDepth || visitedNodes > effectiveMaxNodes) {
      return limitExceeded();
    }
    if (node === null || node === undefined) {
      return null;
    }
    if (typeof node === 'string') {
      return scanString(node);
    }
    if (typeof node !== 'object') {
      return null;
    }
    if (node instanceof Date || node instanceof RegExp) {
      return null;
    }
    if (node instanceof String) {
      try {
        return scanString(String.prototype.valueOf.call(node));
      } catch {
        return limitExceeded();
      }
    }
    if (Buffer.isBuffer(node) || ArrayBuffer.isView(node)) {
      try {
        if (node.buffer?.detached) {
          return {
            blocked: true,
            rule: 'scan_error',
            label: 'Payload failed secret-scan serialization'
          };
        }
        if (node.byteLength > MAX_BINARY_BYTES) {
          return limitExceeded();
        }
        const buf = Buffer.from(node.buffer, node.byteOffset, node.byteLength);
        return scanString(buf.toString('utf8'));
      } catch {
        return {
          blocked: true,
          rule: 'scan_error',
          label: 'Payload failed secret-scan serialization'
        };
      }
    }
    if (node instanceof ArrayBuffer) {
      try {
        if (node.detached) {
          return {
            blocked: true,
            rule: 'scan_error',
            label: 'Payload failed secret-scan serialization'
          };
        }
        if (node.byteLength > MAX_BINARY_BYTES) {
          return limitExceeded();
        }
        return scanString(Buffer.from(node).toString('utf8'));
      } catch {
        return {
          blocked: true,
          rule: 'scan_error',
          label: 'Payload failed secret-scan serialization'
        };
      }
    }
    const prevDepth = seen.get(node);
    if (prevDepth !== undefined && prevDepth <= depth) {
      return null;
    }
    seen.set(node, depth);

    if (typeof node.toJSON === 'function') {
      let jsonVal;
      try {
        jsonVal = node.toJSON();
      } catch {
        return {
          blocked: true,
          rule: 'scan_error',
          label: 'Payload failed secret-scan serialization'
        };
      }
      const jsonHit = visit(jsonVal, depth + 1);
      if (jsonHit) return jsonHit;
    }

    if (node instanceof Map) {
      for (const [k, v] of node.entries()) {
        const keyHit = visit(k, depth + 1);
        if (keyHit) return keyHit;
        const valHit = visit(v, depth + 1);
        if (valHit) return valHit;
      }
      return null;
    }

    if (node instanceof Set) {
      for (const v of node.values()) {
        const valHit = visit(v, depth + 1);
        if (valHit) return valHit;
      }
      return null;
    }

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        const hit = visit(node[i], depth + 1);
        if (hit) return hit;
      }
      return null;
    }

    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const keyHit = scanString(key);
      if (keyHit) return keyHit;
      const valHit = visit(node[key], depth + 1);
      if (valHit) return valHit;
    }
    return null;
  };

  return visit(value, 0) || { blocked: false };
}

export function eventTypeForTaskState(state) {
  switch (state) {
    case TASK_STATE.COMPLETED:
      return 'task.completed';
    case TASK_STATE.FAILED:
      return 'task.failed';
    case TASK_STATE.REJECTED:
      return 'task.rejected';
    case TASK_STATE.CANCELED:
      return 'task.canceled';
    case TASK_STATE.INPUT_REQUIRED:
      return 'task.input_required';
    case TASK_STATE.AUTH_REQUIRED:
      return 'task.auth_required';
    default:
      return 'task.status.updated';
  }
}

function sleepMs(ms, signal = null) {
  if (signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    timer.unref?.();
  });
}

/**
 * Protocol-native dispatch and translation engine.
 * Features:
 * - Outbound secret detection (HTTP 422, zero storage, zero logging)
 * - Same-owner isolation with room-invite exceptions
 * - SSRF-hardened outbound A2A v1.0/v0.3 & webhook delivery (blocks private/link-local/metadata IPs & redirects)
 * - Strict `(callerId, clientRequestId)` idempotency coalescing + 409 Conflict check
 * - Honest cancellation semantics (`canceled_confirmed`, `cancel_requested`, `already_terminal`)
 * - Immutable per-action web-only human approval receipts
 */
export class SwitchboardRouter {
  constructor({
    store,
    trust,
    allowLoopbackWebhooks = process.env.NODE_ENV === 'test',
    enforceOwnerIsolation = false,
    a2aRequestTimeoutMs = 20000,
    a2aPollIntervalMs = process.env.NODE_ENV === 'test' ? 40 : 400,
    a2aMaxPollAttempts = 20,
    a2aPollDeadlineMs = 20000
  }) {
    this.store = store;
    this.trust = trust;
    this.allowLoopbackWebhooks = Boolean(allowLoopbackWebhooks);
    this.enforceOwnerIsolation = Boolean(enforceOwnerIsolation);
    this.a2aRequestTimeoutMs = a2aRequestTimeoutMs;
    this.a2aPollIntervalMs = a2aPollIntervalMs;
    this.a2aMaxPollAttempts = a2aMaxPollAttempts;
    this.a2aPollDeadlineMs = a2aPollDeadlineMs;
    this.pendingDispatches = new Map();
    this.inFlightExternalSends = new Set(); // taskIds whose initial external HTTP POST is in flight
    this.activeExternalPolls = new Set(); // taskIds currently executing an external GetTask poll
    this._shutdownController = new AbortController();
    this._onRoomDeleted = ({ taskIds = [] } = {}) => {
      for (const tid of taskIds) {
        this.pendingDispatches.delete(tid);
      }
    };
    this.store.on('room:deleted', this._onRoomDeleted);
  }

  stop() {
    this._shutdownController.abort();
    this.store.off('room:deleted', this._onRoomDeleted);
  }

  /**
   * Non-mutating pre-flight validation used by MCP `send()` so rejected messages
   * (idempotency conflicts, turn limits, loop breakers, policy denies, secrets)
   * NEVER pollute `room.events`, `room.board`, or `room.turnCount`.
   */
  preflightSend({
    fromAgent = 'external-client',
    callerOwnerUid = null,
    toAgentId,
    message,
    contextId = null,
    skill = null,
    clientRequestId = null,
    boardOps = null,
    attachments = null
  }) {
    const toAgent = this.store.getAgent(toAgentId);
    if (!toAgent) {
      return { ok: false, status: 'unknown_target', code: -32001, httpStatus: 404, error: `Target agent '${toAgentId}' not found.` };
    }

    const effectiveContextId = contextId || message?.contextId || null;

    if (this.enforceOwnerIsolation || (callerOwnerUid && callerOwnerUid !== 'local-operator')) {
      const allowed = this.store.canAgentAccessPeer(fromAgent, toAgent.id, {
        callerOwnerUid,
        roomId: effectiveContextId
      });
      if (!allowed) {
        return {
          ok: false,
          status: 'forbidden',
          code: -32003,
          httpStatus: 403,
          error: `Forbidden: '${toAgent.id}' belongs to a different owner. Use a Room invite code to collaborate across owners.`
        };
      }
    }

    const secretHit = scanValueFailClosed({ message, boardOps, attachments, skill, clientRequestId });
    if (secretHit.blocked) {
      const matches = [{ kind: secretHit.label || secretHit.rule || 'secret credential', line: secretHit.line || 1 }];
      return {
        ok: false,
        status: 'secret_blocked',
        code: -32022,
        httpStatus: 422,
        error: formatSecretBlockMessage(matches, toAgent.id),
        secretMatches: matches
      };
    }

    const payloadHash = computePayloadHash({
      fromAgent,
      toAgentId: toAgent.id,
      skill,
      contextId: effectiveContextId,
      message,
      boardOps,
      attachments
    });

    if (clientRequestId) {
      const idem = this.store.lookupIdempotency(fromAgent, clientRequestId, payloadHash);
      if (idem.status === 'conflict') {
        return {
          ok: false,
          status: 'idempotency_conflict',
          code: -32009,
          httpStatus: 409,
          existingTaskId: idem.existingTaskId,
          error: `IdempotencyConflict: clientRequestId '${clientRequestId}' was already used for '${idem.existingTaskId}' with a different payload.`
        };
      }
      if (idem.status === 'hit') {
        return {
          ok: true,
          idempotentHit: idem,
          payloadHash
        };
      }
    }

    const existingContext = effectiveContextId ? this.store.contexts.get(effectiveContextId) : null;
    const check = this.store.evaluateGuardrails({
      fromAgentId: fromAgent,
      toAgent,
      message,
      context: existingContext,
      skill,
      dryRun: true
    });

    if (check.decision === 'deny' || check.decision === 'halt') {
      return {
        ok: false,
        status: check.guardrailKind === 'max_turns'
          ? 'turn_limit_reached'
          : check.guardrailKind === 'loop_detected'
            ? 'loop_detected'
            : check.decision === 'deny'
              ? 'policy_denied'
              : 'halted',
        guardrailKind: check.guardrailKind || null,
        decision: check.decision,
        code: check.code,
        httpStatus: check.decision === 'deny' ? 403 : 429,
        error: check.reason
      };
    }

    return { ok: true, payloadHash, guardrail: check };
  }

  async sendMessage({
    fromAgent = 'external-client',
    callerAuth = 'anonymous',
    callerOwnerUid = null,
    toAgentId,
    message,
    contextId = null,
    skill = null,
    clientRequestId = null,
    singleFlight = false,
    forceNew = false,
    originProtocol = 'a2a-http',
    returnImmediately = false,
    timeoutMs = 25000,
    maxTurns = undefined,
    historyLength = undefined,
    pushNotificationConfig = null,
    boardOps = null,
    attachments = null,
    metadata = {},
    internalMetadata = null
  }) {
    const normalizedFrom = typeof fromAgent === 'string' ? fromAgent.trim().toLowerCase() : '';
    const normalizedToInput = typeof toAgentId === 'string' ? toAgentId.trim().toLowerCase() : '';
    if (
      FORBIDDEN_PROTO_KEYS.has(fromAgent) ||
      FORBIDDEN_PROTO_KEYS.has(normalizedFrom) ||
      FORBIDDEN_PROTO_KEYS.has(toAgentId) ||
      FORBIDDEN_PROTO_KEYS.has(normalizedToInput) ||
      (normalizedFrom === 'human-operator' && fromAgent !== 'human-operator') ||
      normalizedToInput === 'human-operator'
    ) {
      const err = new Error('Forbidden: invalid agent identifier.');
      err.httpStatus = 403;
      err.code = -32003;
      throw err;
    }

    const toAgent = this.store.getAgent(toAgentId);
    if (!toAgent) {
      const err = new Error(`Target agent '${toAgentId}' not found.`);
      err.code = -32001;
      err.httpStatus = 404;
      throw err;
    }
    const normalizedTo = typeof toAgent.id === 'string' ? toAgent.id.trim().toLowerCase() : '';
    if (
      FORBIDDEN_PROTO_KEYS.has(toAgent.id) ||
      FORBIDDEN_PROTO_KEYS.has(normalizedTo) ||
      normalizedTo === 'human-operator'
    ) {
      const err = new Error('Forbidden: invalid agent identifier.');
      err.httpStatus = 403;
      err.code = -32003;
      throw err;
    }

    const effectiveContextId = contextId || message?.contextId || null;

    // 0a. Same-owner isolation check (when enforced or non-local owner present)
    if (this.enforceOwnerIsolation || (callerOwnerUid && callerOwnerUid !== 'local-operator')) {
      const allowed = this.store.canAgentAccessPeer(fromAgent, toAgent.id, {
        callerOwnerUid,
        roomId: effectiveContextId
      });
      if (!allowed) {
        const err = new Error(
          `Forbidden: '${toAgent.id}' belongs to a different owner. Use a Room invite code to collaborate across owners.`
        );
        err.code = -32003;
        err.httpStatus = 403;
        throw err;
      }
    }

    const allowLiveRoomRelay =
      originProtocol === 'studio-live' &&
      (callerAuth === 'live-relay' || callerAuth === 'operator');
    const cleanMetadata = {
      ...stripReservedSecretMetadata(metadata, { stripCorrelation: true, allowLiveRoomRelay }),
      ...stripReservedSecretMetadata(internalMetadata, { stripCorrelation: false })
    };

    // 0b. Secret scan BEFORE storing, logging, or dispatching anything
    const secretHit = scanValueFailClosed({ message, boardOps, attachments, metadata: cleanMetadata, skill, clientRequestId });
    if (secretHit.blocked) {
      const matches = [{ kind: secretHit.label || secretHit.rule || 'secret credential', line: secretHit.line || 1 }];
      const err = new Error(formatSecretBlockMessage(matches, toAgent.id));
      err.code = -32022;
      err.httpStatus = 422;
      err.secretMatches = matches;
      throw err;
    }

    const payloadHash = computePayloadHash({
      fromAgent,
      toAgentId: toAgent.id,
      skill,
      contextId: effectiveContextId,
      message,
      boardOps,
      attachments
    });

    // 1. Strict (callerId, clientRequestId) idempotency lookup — payloadHash only checks for 409 Conflict
    if (clientRequestId) {
      const idem = this.store.lookupIdempotency(fromAgent, clientRequestId, payloadHash);
      if (idem.status === 'conflict') {
        const err = new Error(
          `IdempotencyConflict: clientRequestId '${clientRequestId}' was already used for task '${idem.existingTaskId}' with a different payload.`
        );
        err.code = -32009;
        err.httpStatus = 409;
        err.existingTaskId = idem.existingTaskId;
        throw err;
      }
      if (idem.status === 'hit' && idem.task) {
        const existing = idem.task;
        if (!returnImmediately && !TERMINAL_STATES.has(existing.status.state) && !INTERRUPTED_STATES.has(existing.status.state)) {
          const waited = await this.waitForTask(existing.id, { timeoutMs, historyLength });
          return { ...waited, _deduplicated: true };
        }
        return {
          ...this.store.serializeA2ATask(existing, { historyLength }),
          _deduplicated: true,
          _timedOut: false
        };
      }
    }

    // 2. When no clientRequestId is supplied, catch probable reworded retries on an in-flight task
    if (!clientRequestId && !forceNew) {
      const openTasks = this.store.findOpenTasks({
        fromAgent,
        toAgent: toAgent.id,
        contextId: effectiveContextId || undefined
      }).filter((t) => !(t.status.state === TASK_STATE.INPUT_REQUIRED && !t.pendingApproval));
      if (openTasks.length > 0) {
        const incomingText = extractMessageText(message);
        const matchingOpen = singleFlight
          ? openTasks[0]
          : openTasks.find((t) => {
              const origText = extractMessageText(t.history?.[0]);
              const sim = textSimilarity(incomingText, origText);
              return sim >= 0.55 || (incomingText.trim().toLowerCase() === origText.trim().toLowerCase());
            });
        if (matchingOpen) {
          return {
            ...this.store.serializeA2ATask(matchingOpen, { historyLength }),
            _duplicateWarning: {
              warning: 'duplicate_in_flight_task',
              existingTaskId: matchingOpen.id,
              existingState: matchingOpen.status.state,
              contextId: matchingOpen.contextId,
              message: `An open task (${matchingOpen.id}) is already ${matchingOpen.status.state} with '${toAgent.id}'. Poll get_task instead of resending, or pass forceNew: true / a distinct clientRequestId to start a parallel task.`
            }
          };
        }
      }
    }

    const existingCtx = effectiveContextId ? this.store.contexts.get(effectiveContextId) : null;
    if (existingCtx && existingCtx.closed) {
      const isolateOwners = Boolean(this.enforceOwnerIsolation || this.store.operatorAuth?.enabled);
      const ctxOwner = existingCtx.ownerUid || 'local-operator';
      const fromAgentObj = this.store.agents.get(fromAgent);
      const effectiveCallerOwner = callerOwnerUid || fromAgentObj?.ownerUid || 'local-operator';
      if (
        (isolateOwners && effectiveCallerOwner !== ctxOwner) ||
        (!isolateOwners && callerOwnerUid && ctxOwner !== effectiveCallerOwner && ctxOwner !== 'local-operator' && effectiveCallerOwner !== 'local-operator')
      ) {
        const err = new Error(`Forbidden: caller cannot access room '${existingCtx.id}' across owner boundaries.`);
        err.httpStatus = 403;
        err.code = -32003;
        throw err;
      }
      const err = new Error(`Room '${existingCtx.id}' is closed and cannot accept new tasks.`);
      err.httpStatus = 409;
      err.code = -32009;
      throw err;
    }
    if (
      existingCtx &&
      !existingCtx.closed &&
      typeof fromAgent === 'string' &&
      fromAgent.length > 0 &&
      normalizedFrom !== 'human-operator' &&
      !FORBIDDEN_PROTO_KEYS.has(fromAgent) &&
      !FORBIDDEN_PROTO_KEYS.has(normalizedFrom) &&
      (!Array.isArray(existingCtx.participants) || !existingCtx.participants.includes(fromAgent))
    ) {
      const roomTasks = typeof this.store.getTasksForRoom === 'function'
        ? this.store.getTasksForRoom(existingCtx.id)
        : [];
      const fromAgentObj = this.store.agents.get(fromAgent) || null;
      const callerRef = {
        id: fromAgent,
        ...(callerOwnerUid !== null && callerOwnerUid !== undefined
          ? { ownerUid: callerOwnerUid }
          : (fromAgentObj?.ownerUid !== undefined ? { ownerUid: fromAgentObj.ownerUid } : {})),
        ...(fromAgentObj?.instanceId !== undefined ? { instanceId: fromAgentObj.instanceId } : {})
      };
      const hasMismatchedTask = roomTasks.some((t) => {
        if (!t || t.contextId !== existingCtx.id) return false;
        const onFrom = t.fromAgent === fromAgent;
        const onTo = t.toAgent === fromAgent;
        if (!onFrom && !onTo) return false;
        if (typeof this.store.doesAgentMatchTaskSide === 'function') {
          if (onFrom && !this.store.doesAgentMatchTaskSide(callerRef, t, 'from')) return true;
          if (onTo && !this.store.doesAgentMatchTaskSide(callerRef, t, 'to')) return true;
        }
        return false;
      });
      if (hasMismatchedTask) {
        const err = new Error(`Forbidden: '${fromAgent}' cannot rejoin room '${existingCtx.id}' with a different agent identity.`);
        err.httpStatus = 403;
        err.code = -32003;
        throw err;
      }
    }
    const context = (
      existingCtx &&
      !existingCtx.closed &&
      typeof fromAgent === 'string' &&
      fromAgent.length > 0 &&
      normalizedFrom !== 'human-operator' &&
      !FORBIDDEN_PROTO_KEYS.has(fromAgent) &&
      !FORBIDDEN_PROTO_KEYS.has(normalizedFrom) &&
      typeof toAgent?.id === 'string' &&
      toAgent.id.length > 0 &&
      normalizedTo !== 'human-operator' &&
      !FORBIDDEN_PROTO_KEYS.has(toAgent.id) &&
      !FORBIDDEN_PROTO_KEYS.has(normalizedTo) &&
      Array.isArray(existingCtx.participants) &&
      existingCtx.participants.includes(fromAgent) &&
      existingCtx.participants.includes(toAgent.id)
    )
      ? existingCtx
      : this.store.getOrCreateContext(effectiveContextId, {
          participants: normalizedFrom === 'human-operator' ? [toAgent.id] : [fromAgent, toAgent.id],
          ownerUid: callerOwnerUid || undefined,
          maxTurns
        });
    const normalizedMessage = normalizeA2AMessage(message, {
      defaultRole: ROLE.USER,
      contextId: context.id,
      sender: fromAgent,
      forcedMessageId: clientRequestId || undefined
    });

    const check = this.store.evaluateGuardrails({
      fromAgentId: fromAgent,
      toAgent,
      message: normalizedMessage,
      context,
      skill
    });

    if (check.decision === 'deny' || check.decision === 'halt') {
      const { task } = this.store.createTask({
        contextId: context.id,
        fromAgent,
        callerAuth,
        callerOwnerUid: callerOwnerUid || null,
        toAgent: toAgent.id,
        originProtocol,
        targetProtocol: toAgent.binding,
        message: normalizedMessage,
        skill,
        clientRequestId,
        payloadHash,
        metadata: cleanMetadata,
        maxTurns,
        pushNotificationConfig
      });
      const finalState = check.decision === 'deny' ? TASK_STATE.REJECTED : TASK_STATE.FAILED;
      this.store.updateTaskStatus(task.id, finalState, {
        message: { role: ROLE.AGENT, parts: [{ text: check.reason }] }
      });
      this.deliverPushNotifications(task.id);
      const err = new Error(check.reason);
      err.code = check.code;
      err.httpStatus = check.decision === 'deny' ? 403 : 429;
      err.task = this.store.serializeA2ATask(task, { historyLength });
      throw err;
    }

    let outboundRoomRev = typeof cleanMetadata?.roomRev === 'number' ? cleanMetadata.roomRev : null;
    let outboundMessageId = cleanMetadata?.messageId || normalizedMessage.messageId;
    const recordingOutboundTurn = originProtocol === 'a2a-http' && !cleanMetadata?.outboundTurnRecorded && fromAgent !== 'human-operator';
    const checkMsgIdCollision = recordingOutboundTurn || (!cleanMetadata?.outboundTurnRecorded && !allowLiveRoomRelay);
    if (checkMsgIdCollision) {
      const hasMsgIdCollision = Boolean(
        outboundMessageId &&
        Array.isArray(context.events) &&
        context.events.some((ev) => ev?.payload?.messageId === outboundMessageId)
      );
      if (hasMsgIdCollision || !outboundMessageId) {
        outboundMessageId = `msg_${crypto.randomBytes(6).toString('hex')}`;
        normalizedMessage.messageId = outboundMessageId;
      }
    }

    this.store.recordContextTurn(context, normalizedMessage);

    if (recordingOutboundTurn) {
      const nowIso = new Date().toISOString();
      const outboundEv = appendRoomEvent(this.store, context, {
        type: 'room.turn',
        authorId: fromAgent,
        authorRole: 'agent',
        payload: {
          messageId: outboundMessageId,
          toAgent: toAgent.id,
          text: extractMessageText(normalizedMessage),
          expectReply: cleanMetadata?.expectReply !== false,
          ...(cleanMetadata?.replyToTaskId ? { replyToTaskId: cleanMetadata.replyToTaskId } : {}),
          ...(cleanMetadata?.replyToMessageId ? { replyToMessageId: cleanMetadata.replyToMessageId } : {}),
          ...(typeof cleanMetadata?.replyToRev === 'number' ? { replyToRev: cleanMetadata.replyToRev } : {}),
          delivery: {
            state: 'queued',
            sentAt: nowIso,
            deliveredAt: null,
            readAt: null
          }
        }
      });
      outboundRoomRev = outboundEv.rev;
    }

    const effectiveExpireMs = typeof cleanMetadata?.expireAfterMs === 'number' && cleanMetadata.expireAfterMs > 0
      ? cleanMetadata.expireAfterMs
      : null;
    const enrichedMetadata = {
      ...cleanMetadata,
      ...(outboundMessageId && !cleanMetadata?.messageId ? { messageId: outboundMessageId } : {}),
      ...(typeof outboundRoomRev === 'number' && typeof cleanMetadata?.roomRev !== 'number' ? { roomRev: outboundRoomRev } : {}),
      ...(effectiveExpireMs && !cleanMetadata?.expiresAt
        ? { expiresAt: new Date(Date.now() + effectiveExpireMs).toISOString() }
        : {})
    };

    const { task } = this.store.createTask({
      contextId: context.id,
      fromAgent,
      callerAuth,
      callerOwnerUid: callerOwnerUid || null,
      toAgent: toAgent.id,
      originProtocol,
      targetProtocol: toAgent.binding,
      message: normalizedMessage,
      skill,
      clientRequestId,
      payloadHash,
      metadata: enrichedMetadata,
      maxTurns,
      pushNotificationConfig
    });

    if (task.metadata?.secretBlocked) {
      const err = new Error(formatSecretBlockMessage([{ kind: task.metadata.secretLabel || task.metadata.secretRule || 'secret credential', line: 1 }], toAgent.id));
      err.code = -32022;
      err.httpStatus = 422;
      err.task = this.store.serializeA2ATask(task, { historyLength });
      throw err;
    }

    if (check.decision === 'require_approval') {
      const approval = {
        id: `apr_${crypto.randomBytes(5).toString('hex')}`,
        reason: check.reason,
        requestedAt: new Date().toISOString(),
        fromAgent,
        callerAuth,
        toAgent: toAgent.id,
        skill,
        actionHash: payloadHash,
        preview: task.metadata?.secretBlocked ? '[redacted secret]' : extractMessageText(normalizedMessage)
      };
      this.pendingDispatches.set(task.id, { toAgentId: toAgent.id, message: normalizedMessage });
      this.store.updateTaskStatus(task.id, TASK_STATE.INPUT_REQUIRED, {
        message: {
          role: ROLE.AGENT,
          parts: [{ text: `Human approval required: ${check.reason}` }]
        },
        pendingApproval: approval
      });
      this.notifyCallerInbox(task, 'task.input_required', {
        state: TASK_STATE.INPUT_REQUIRED,
        approval
      });
      this.deliverPushNotifications(task.id);

      // Interrupted state (INPUT_REQUIRED) always returns immediately per A2A v1.0
      return {
        ...this.store.serializeA2ATask(task, { historyLength }),
        _timedOut: false
      };
    }

    if (!task.metadata?.secretBlocked) {
      await this.deliverToTarget(task, toAgent, normalizedMessage);
    }

    if (!returnImmediately && !TERMINAL_STATES.has(task.status.state) && !INTERRUPTED_STATES.has(task.status.state)) {
      return this.waitForTask(task.id, { timeoutMs, historyLength });
    }
    return {
      ...this.store.serializeA2ATask(task, { historyLength }),
      _timedOut: false
    };
  }

  /**
   * Resolves a human-in-the-loop `TASK_STATE_INPUT_REQUIRED` gate and mints an
   * immutable per-action approval receipt bound to approver identity, actionHash, and expiry.
   */
  async resolveApproval(
    taskId,
    {
      action = 'approve',
      steeringNote = '',
      approver = 'operator',
      approverUid = null,
      authMethod = 'operator',
      ttlSeconds = 3600
    } = {}
  ) {
    if (steeringNote !== undefined && steeringNote !== null && typeof steeringNote !== 'string') {
      const err = new Error('steeringNote must be a string.');
      err.httpStatus = 400;
      err.code = 'INVALID_STEERING_NOTE';
      throw err;
    }
    const normalizedSteeringNote = typeof steeringNote === 'string' ? steeringNote : '';
    const trimmedSteeringNote = normalizedSteeringNote.trim();

    const noteHit = scanValueFailClosed(normalizedSteeringNote);
    if (noteHit.blocked) {
      const matches = [{ kind: noteHit.label || noteHit.rule || 'secret credential', line: noteHit.line || 1 }];
      const err = new Error(formatSecretBlockMessage(matches, 'approval'));
      err.httpStatus = 422;
      err.code = -32022;
      throw err;
    }

    const task = this.store.getTask(taskId);
    if (!task || task.status.state !== TASK_STATE.INPUT_REQUIRED || !task.pendingApproval) {
      const err = new Error(`Task '${taskId}' is not awaiting web-only human approval.`);
      err.httpStatus = 409;
      throw err;
    }

    const room = this.store.contexts.get(task.contextId);
    if (room?.closed) {
      const err = new Error(`Room '${room.id}' is closed; cannot resolve approval.`);
      err.httpStatus = 409;
      throw err;
    }

    const pending = this.pendingDispatches.get(taskId);
    this.pendingDispatches.delete(taskId);

    const nowMs = Date.now();
    const receipt = {
      id: task.pendingApproval?.id || `apr_${crypto.randomBytes(5).toString('hex')}`,
      decision: action === 'reject' ? 'rejected' : 'approved',
      approver,
      approverUid,
      authMethod,
      actionHash: task.pendingApproval?.actionHash || task.payloadHash,
      scope: {
        fromAgent: task.fromAgent,
        toAgent: task.toAgent,
        skill: task.skill || null
      },
      steeringNote: trimmedSteeringNote || null,
      decidedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString()
    };

    if (action === 'reject') {
      const reason = normalizedSteeringNote
        ? `Human (human-operator) rejected handoff: ${normalizedSteeringNote}`
        : `Human (human-operator) rejected handoff at switchboard gate.`;
      this.store.updateTaskStatus(taskId, TASK_STATE.REJECTED, {
        message: { role: ROLE.AGENT, parts: [{ text: reason }] },
        pendingApproval: null,
        approvalReceipt: receipt
      });
      if (room) {
        appendRoomEvent(this.store, room, {
          type: 'human.approval_resolved',
          authorId: 'human-operator',
          authorRole: 'human_operator',
          payload: { taskId, decision: 'rejected', steeringNote: trimmedSteeringNote || null }
        });
      }
      this.notifyCallerInbox(task, 'task.rejected', { reason, approvalReceipt: redactApprovalReceiptForOutbound(receipt) });
      this.deliverPushNotifications(taskId);
      return this.store.serializeTaskForUi(task);
    }

    const toAgent = this.store.getAgent(pending?.toAgentId || task.toAgent);
    if (!toAgent) {
      this.store.updateTaskStatus(taskId, TASK_STATE.FAILED, {
        message: { role: ROLE.AGENT, parts: [{ text: 'Target agent disconnected while awaiting approval.' }] },
        pendingApproval: null,
        approvalReceipt: receipt
      });
      this.deliverPushNotifications(taskId);
      return this.store.serializeTaskForUi(task);
    }

    let finalMessage = pending?.message || task.history[0];
    if (trimmedSteeringNote) {
      finalMessage = {
        ...finalMessage,
        parts: [
          ...finalMessage.parts,
          { text: `[Human Steering Note]: ${trimmedSteeringNote}`, mediaType: 'text/plain' }
        ]
      };
    }

    this.store.updateTaskStatus(taskId, TASK_STATE.WORKING, {
      message: {
        role: ROLE.AGENT,
        parts: [
          {
            text: normalizedSteeringNote
              ? `Approved by human-operator with steering note: "${trimmedSteeringNote}"`
              : `Approved by human-operator. Dispatching to target agent.`
          }
        ]
      },
      pendingApproval: null,
      approvalReceipt: receipt
    });

    if (room) {
      const events = Array.isArray(room.events) ? room.events : [];
      let originTurn = null;
      const hasRoomRev = task.metadata?.roomRev !== undefined && task.metadata?.roomRev !== null;
      if (hasRoomRev) {
        if (Number.isFinite(task.metadata.roomRev)) {
          originTurn = events.find((ev) =>
            ev.type === 'room.turn' &&
            ev.rev === task.metadata.roomRev &&
            (!ev.payload?.toAgent || ev.payload.toAgent === task.toAgent) &&
            (!ev.authorId || ev.authorId === task.fromAgent)
          ) || null;
        }
      } else if (task.metadata?.messageId) {
        const matches = events.filter((ev) =>
          ev.type === 'room.turn' &&
          ev.payload?.messageId === task.metadata.messageId &&
          (!ev.payload?.toAgent || ev.payload.toAgent === task.toAgent) &&
          (!ev.authorId || ev.authorId === task.fromAgent)
        );
        if (matches.length === 1) {
          const roomTasks = typeof this.store.getTasksForRoom === 'function'
            ? this.store.getTasksForRoom(room.id)
            : [];
          const claimedByOtherTask = roomTasks.some((t) =>
            t &&
            t.id !== task.id &&
            (
              t.metadata?.roomRev === matches[0].rev ||
              t.metadata?.messageId === task.metadata.messageId ||
              t.metadata?.replyRoomRev === matches[0].rev ||
              t.metadata?.replyMessageId === task.metadata.messageId
            )
          );
          if (!claimedByOtherTask) {
            originTurn = matches[0];
          }
        }
      }
      if (originTurn && originTurn.payload) {
        originTurn.payload.approvedByHuman = true;
        originTurn.payload.approvedBy = 'human-operator';
      }
      appendRoomEvent(this.store, room, {
        type: 'human.approval_resolved',
        authorId: 'human-operator',
        authorRole: 'human_operator',
        payload: { taskId, decision: 'approved', steeringNote: trimmedSteeringNote || null }
      });
    }

    await this.deliverToTarget(task, toAgent, finalMessage);
    return this.store.serializeTaskForUi(task);
  }

  async deliverToTarget(task, toAgent, message) {
    if (toAgent.binding === 'a2a-http' && toAgent.endpointUrl) {
      // Stay SUBMITTED (deliveredAt: null) until the remote A2A server actually acknowledges receipt
      this.inFlightExternalSends.add(task.id);
      this.dispatchExternalA2A(task, toAgent, message).catch((err) => {
        const fresh = this.store.getTask(task.id);
        if (!fresh || TERMINAL_STATES.has(fresh.status.state)) return;
        const isTimeout = err?.name === 'TimeoutError' || err?.name === 'AbortError';
        const safeErrMsg = sanitizeInboundText(err?.message || String(err));
        const reason = isTimeout
          ? `Upstream A2A request timed out (${toAgent.endpointUrl}); not automatically resent.`
          : `Upstream A2A call failed: ${safeErrMsg}`;
        const safeReason = sanitizeInboundText(reason);
        this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: safeReason }] },
          metadataPatch: {
            ...(isTimeout ? { timedOut: true } : {}),
            upstreamError: safeErrMsg
          }
        });
        const failedTask = this.store.getTask(task.id);
        if (failedTask) {
          this.notifyCallerInbox(failedTask, 'task.failed', {
            state: TASK_STATE.FAILED,
            timedOut: isTimeout,
            error: { message: safeReason },
            message: failedTask.status.message
          });
        }
        this.deliverPushNotifications(task.id);
      }).finally(() => {
        this.inFlightExternalSends.delete(task.id);
      });
      return;
    }

    const room = this.store.contexts.get(task.contextId) || null;
    const turnsRemaining = room
      ? Math.max(0, (room.maxTurns ?? this.store.settings.defaultMaxTurns) - (room.turnCount ?? 0))
      : undefined;
    this.store.publishInboxEvent(toAgent.id, 'agent.message.received', {
      taskId: task.id,
      contextId: task.contextId,
      roomId: task.contextId,
      ...(typeof task.metadata?.roomRev === 'number' ? { rev: task.metadata.roomRev } : (room ? { rev: room.revision } : {})),
      ...(task.metadata?.messageId ? { messageId: task.metadata.messageId } : {}),
      ...(task.metadata?.replyToTaskId ? { replyToTaskId: task.metadata.replyToTaskId } : {}),
      ...(task.metadata?.replyToMessageId ? { replyToMessageId: task.metadata.replyToMessageId } : {}),
      ...(typeof task.metadata?.replyToRev === 'number' ? { replyToRev: task.metadata.replyToRev } : {}),
      ...(typeof turnsRemaining === 'number' ? { turnsRemaining } : {}),
      ...(task.approvalReceipt?.decision === 'approved' ? { approvedByHuman: true } : {}),
      fromAgent: task.fromAgent,
      skill: task.skill,
      expectReply: task.metadata?.expectReply !== false,
      message
    });
  }

  resolveTaskOwnerUid(task, toAgent) {
    if (task?.metadata?.callerOwnerUid) return task.metadata.callerOwnerUid;
    const fromAgentObj = this.store.getAgent(task?.fromAgent);
    if (fromAgentObj?.ownerUid) return fromAgentObj.ownerUid;
    return toAgent?.ownerUid || 'local-operator';
  }

  isTaskTerminated(taskId) {
    const fresh = this.store.getTask(taskId);
    return !fresh || TERMINAL_STATES.has(fresh.status.state);
  }

  async postExternalA2A(toAgent, encodedReq, timeoutMs = this.a2aRequestTimeoutMs) {
    const headers = { ...encodedReq.headers };
    if (toAgent.authHeader) {
      headers.authorization = toAgent.authHeader;
    }
    const res = await safeOutboundFetch(
      toAgent.endpointUrl,
      {
        method: 'POST',
        headers,
        body: encodedReq.body,
        signal: AbortSignal.timeout(timeoutMs)
      },
      { allowLoopback: this.allowLoopbackWebhooks || Boolean(toAgent.simulated) }
    );
    if (!res.ok) {
      const errText = await readTextWithLimit(res, 16384).catch(() => '');
      const safeErrText = errText
        ? (scanValueFailClosed(errText).blocked ? REDACTED_SECRET_TEXT : errText.slice(0, 160))
        : '';
      const err = new Error(`HTTP ${res.status} from ${toAgent.endpointUrl}${safeErrText ? `: ${safeErrText}` : ''}`);
      err.httpStatus = res.status;
      throw err;
    }
    const bodyText = await readTextWithLimit(res, 1024 * 1024);
    return JSON.parse(bodyText);
  }

  /**
   * Executes one bounded `GetTask`/`tasks/get` refresh for a still-open external A2A task
   * (e.g. after hitting initial poll bounds) without EVER resending `SendMessage`.
   * Safe for MCP `tasks/get`, `read_room`, A2A `GetTask`, and `GET /v1/tasks/:id` to invoke.
   */
  async refreshExternalTask(taskId) {
    const task = this.store.getTask(taskId);
    if (!task || TERMINAL_STATES.has(task.status.state) || INTERRUPTED_STATES.has(task.status.state)) {
      return task ? this.store.serializeA2ATask(task) : null;
    }
    const toAgent = this.store.getAgent(task.toAgent);
    const remoteTaskId = task.metadata?.remoteTaskId;
    if (!toAgent || toAgent.binding !== 'a2a-http' || !toAgent.endpointUrl || !remoteTaskId) {
      return this.store.serializeA2ATask(task);
    }
    if (this.inFlightExternalSends.has(taskId) || this.activeExternalPolls.has(taskId)) {
      return this.store.serializeA2ATask(task);
    }

    const dialect = normalizeDialect(task.metadata?.remoteDialect || toAgent.a2aVersion) || '1.0';
    const ownerUid = this.resolveTaskOwnerUid(task, toAgent);
    const baseMetadataPatch = {
      remoteDialect: dialect,
      remoteTaskId,
      ...(task.metadata?.remoteContextId ? { remoteContextId: task.metadata.remoteContextId } : {})
    };

    this.activeExternalPolls.add(taskId);
    try {
      const getReq = encodeOutboundGetTaskRequest({
        dialect,
        rpcId: `${taskId}_refresh_${Date.now()}`,
        remoteTaskId,
        remoteTenant: toAgent.remoteTenant || null
      });

      let pollJson;
      try {
        pollJson = await this.postExternalA2A(toAgent, getReq, Math.min(this.a2aRequestTimeoutMs, 10000));
      } catch (pollErr) {
        if (this.isTaskTerminated(taskId)) return this.store.serializeA2ATask(this.store.getTask(taskId));
        const safePollErrMsg = sanitizeInboundText(pollErr?.message || String(pollErr));
        const safeStatusText = sanitizeInboundText(`Upstream A2A status refresh failed: ${safePollErrMsg}`);
        this.store.updateTaskStatus(taskId, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: safeStatusText }] },
          metadataPatch: { ...baseMetadataPatch, pollBounded: false, upstreamError: safePollErrMsg }
        });
        const failedTask = this.store.getTask(taskId);
        this.notifyCallerInbox(failedTask, 'task.failed', {
          state: TASK_STATE.FAILED,
          error: { message: safePollErrMsg },
          message: failedTask.status.message
        });
        this.deliverPushNotifications(taskId);
        return this.store.serializeA2ATask(failedTask);
      }

      if (this.isTaskTerminated(taskId)) return this.store.serializeA2ATask(this.store.getTask(taskId));

      const polled = decodeOutboundResponse({ dialect, json: pollJson });
      const invalidPollShape =
        polled.kind === 'rpc_error' ||
        polled.kind === 'protocol_error' ||
        polled.kind !== 'task' ||
        (polled.remoteTaskId && polled.remoteTaskId !== remoteTaskId);

      if (invalidPollShape) {
        const errMsg = polled.kind === 'message'
          ? 'Malformed remote A2A GetTask response: expected Task, received direct Message.'
          : (polled.remoteTaskId && polled.remoteTaskId !== remoteTaskId)
            ? `Malformed remote A2A GetTask response: task ID mismatch (expected '${remoteTaskId}', got '${polled.remoteTaskId}').`
            : (polled.error?.message || extractMessageText(polled.message) || 'Remote A2A poll error');
        this.store.updateTaskStatus(taskId, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: errMsg }] },
          metadataPatch: { ...baseMetadataPatch, pollBounded: false, upstreamError: errMsg }
        });
        const failedTask = this.store.getTask(taskId);
        this.notifyCallerInbox(failedTask, 'task.failed', {
          state: TASK_STATE.FAILED,
          error: { message: sanitizeInboundText(errMsg) },
          message: failedTask.status.message
        });
        this.deliverPushNotifications(taskId);
        return this.store.serializeA2ATask(failedTask);
      }

      const currentLink = this.store.getRemoteA2ALink({ ownerUid, peerAgentId: toAgent.id, roomId: task.contextId });
      if (!currentLink || currentLink.localTaskId === taskId) {
        this.store.setRemoteA2ALink({
          ownerUid,
          peerAgentId: toAgent.id,
          roomId: task.contextId,
          remoteContextId: polled.remoteContextId || task.metadata?.remoteContextId || null,
          remoteTaskId: TERMINAL_STATES.has(polled.state) ? null : remoteTaskId,
          remoteTaskState: polled.state,
          localTaskId: taskId,
          a2aVersion: dialect
        });
      }

      const settled = TERMINAL_STATES.has(polled.state) || INTERRUPTED_STATES.has(polled.state);
      this.store.updateTaskStatus(taskId, polled.state, {
        message: polled.message,
        artifacts: polled.artifacts,
        metadataPatch: {
          ...baseMetadataPatch,
          ...(polled.remoteContextId ? { remoteContextId: polled.remoteContextId } : {}),
          pollBounded: !settled
        }
      });

      const updated = this.store.getTask(taskId);
      if (settled && updated) {
        const replyMeta = updated.status.state === TASK_STATE.COMPLETED
          ? this.recordReplyTurnToRoom(updated)
          : null;
        this.notifyCallerInbox(updated, eventTypeForTaskState(updated.status.state), {
          state: updated.status.state,
          message: updated.status.message,
          artifact: updated.artifacts.length > 0 ? updated.artifacts[updated.artifacts.length - 1] : null,
          artifacts: updated.artifacts,
          ...(replyMeta || {})
        });
        this.deliverPushNotifications(taskId);
      }
      return updated ? this.store.serializeA2ATask(updated) : null;
    } finally {
      this.activeExternalPolls.delete(taskId);
    }
  }

  async dispatchExternalA2A(task, toAgent, message) {
    if (task?.metadata?.secretBlocked) return;
    const dialect = normalizeDialect(toAgent.a2aVersion) || '1.0';
    const ownerUid = this.resolveTaskOwnerUid(task, toAgent);
    const existingLink = this.store.getRemoteA2ALink({
      ownerUid,
      peerAgentId: toAgent.id,
      roomId: task.contextId
    });

    // Only resume an open/interrupted remote taskId; never send our local Room ID as remote contextId
    const resumeRemoteTaskId = existingLink?.remoteTaskId &&
      (existingLink.remoteTaskState === TASK_STATE.INPUT_REQUIRED ||
        existingLink.remoteTaskState === TASK_STATE.AUTH_REQUIRED ||
        existingLink.remoteTaskState === TASK_STATE.WORKING)
      ? existingLink.remoteTaskId
      : null;
    const resumedLocalTaskId = resumeRemoteTaskId && existingLink?.localTaskId && existingLink.localTaskId !== task.id
      ? existingLink.localTaskId
      : null;
    const remoteContextId = existingLink?.remoteContextId || null;

    let outboundMessage = message;
    if (hasEnabledContextSharing(toAgent.contextPolicy)) {
      const room = this.store.contexts.get(task.contextId) || null;
      const preview = buildExternalContextPreview({
        room,
        contextPolicy: toAgent.contextPolicy,
        sampleMessage: extractMessageText(message)
      });
      // Preserve non-text parts (structured data, files) alongside opt-in text preview!
      const nonTextParts = Array.isArray(message?.parts)
        ? message.parts.filter((p) => p && (p.data !== undefined || p.url || p.raw))
        : [];
      const previewHit = scanValueFailClosed({ previewText: preview.previewText, nonTextParts });
      if (previewHit.blocked) {
        if (this.isTaskTerminated(task.id)) return;
        const blockMsg = formatSecretBlockMessage([{ kind: previewHit.label || previewHit.rule || 'secret credential', line: previewHit.line || 1 }], toAgent.id);
        this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: blockMsg }] }
        });
        this.notifyCallerInbox(this.store.getTask(task.id), 'task.failed', {
          state: TASK_STATE.FAILED,
          error: { message: blockMsg },
          message: { role: ROLE.AGENT, parts: [{ text: blockMsg }] }
        });
        this.deliverPushNotifications(task.id);
        return;
      }
      outboundMessage = {
        ...message,
        parts: [{ text: preview.previewText, mediaType: 'text/plain' }, ...nonTextParts]
      };
    }

    const encodedSend = encodeOutboundSendRequest({
      dialect,
      rpcId: task.id,
      message: outboundMessage,
      remoteContextId,
      remoteTaskId: resumeRemoteTaskId,
      remoteTenant: toAgent.remoteTenant || null,
      returnImmediately: true,
      metadata: {
        via: 'openboardroom',
        ...(task.skill ? { skill: task.skill } : {}),
        ...(task.approvalReceipt ? { approvalReceipt: redactApprovalReceiptForOutbound(task.approvalReceipt) } : {})
      }
    });

    const json = await this.postExternalA2A(toAgent, encodedSend);
    const decoded = decodeOutboundResponse({ dialect, json });

    // Post-await guard: if local task was canceled/expired while HTTP POST was in flight,
    // never overwrite local terminal state or restore remoteA2ALink (best-effort cancel upstream if taskId returned)
    if (this.isTaskTerminated(task.id)) {
      const lateRemoteId = decoded.remoteTaskId || null;
      if (lateRemoteId && !TERMINAL_STATES.has(decoded.state)) {
        const cancelReq = encodeOutboundCancelTaskRequest({
          dialect,
          rpcId: `${task.id}_late_cancel`,
          remoteTaskId: lateRemoteId,
          remoteTenant: toAgent.remoteTenant || null
        });
        this.postExternalA2A(toAgent, cancelReq, 5000).catch(() => {});
      }
      return;
    }

    if (decoded.kind === 'rpc_error' || decoded.kind === 'protocol_error') {
      const rawErr = decoded.error;
      const isPlainErrObj = Boolean(rawErr && typeof rawErr === 'object' && !Array.isArray(rawErr));
      const fallbackMsg = extractMessageText(decoded.message) || 'Remote A2A error';
      const safeErrMsg = isPlainErrObj
        ? sanitizeInboundText(rawErr.message !== undefined && rawErr.message !== null ? rawErr.message : fallbackMsg)
        : Array.isArray(rawErr)
          ? (scanValueFailClosed(rawErr).blocked
              ? REDACTED_SECRET_TEXT
              : sanitizeInboundText(rawErr.map((item) => {
                  if (item === null || item === undefined) return '';
                  if (typeof item === 'string') return item;
                  try { return JSON.stringify(item); } catch { return String(item); }
                }).filter(Boolean).join(' ') || fallbackMsg))
          : sanitizeInboundText(rawErr !== undefined && rawErr !== null ? rawErr : fallbackMsg);
      const safeCode = isPlainErrObj && typeof rawErr.code === 'number' && Number.isFinite(rawErr.code)
        ? rawErr.code
        : isPlainErrObj && typeof rawErr.code === 'string'
          ? sanitizeInboundText(rawErr.code)
          : -32000;
      const safeErr = {
        code: safeCode,
        message: safeErrMsg,
        ...(isPlainErrObj && rawErr.data !== undefined && !scanValueFailClosed(rawErr.data).blocked
          ? { data: rawErr.data }
          : {})
      };
      this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
        message: decoded.message,
        metadataPatch: {
          remoteDialect: dialect,
          ...(decoded.remoteTaskId ? { remoteTaskId: decoded.remoteTaskId } : {}),
          ...(decoded.remoteContextId ? { remoteContextId: decoded.remoteContextId } : {}),
          upstreamError: safeErrMsg
        }
      });
      const failedTask = this.store.getTask(task.id);
      this.notifyCallerInbox(failedTask, 'task.failed', {
        state: TASK_STATE.FAILED,
        error: safeErr,
        message: failedTask.status.message
      });
      this.deliverPushNotifications(task.id);
      return;
    }

    const effectiveRemoteTaskId = decoded.remoteTaskId || resumeRemoteTaskId || null;
    const effectiveRemoteContextId = decoded.remoteContextId || remoteContextId || null;

    // Reject unpollable non-terminal SUBMITTED/WORKING response that carries no remoteTaskId
    if (
      (decoded.state === TASK_STATE.SUBMITTED || decoded.state === TASK_STATE.WORKING) &&
      !effectiveRemoteTaskId
    ) {
      const errMsg = `Malformed remote A2A response: returned non-terminal state '${decoded.state}' without a task ID to poll.`;
      this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
        message: { role: ROLE.AGENT, parts: [{ text: errMsg }] },
        metadataPatch: { remoteDialect: dialect, upstreamError: errMsg }
      });
      const failedTask = this.store.getTask(task.id);
      this.notifyCallerInbox(failedTask, 'task.failed', {
        state: TASK_STATE.FAILED,
        error: { message: errMsg },
        message: failedTask.status.message
      });
      this.deliverPushNotifications(task.id);
      return;
    }

    // Remote peer acknowledged receipt — record deliveredAt, supersede prior interrupted local task if resuming, and persist remote IDs
    const room = this.store.contexts.get(task.contextId);
    this.store.markTaskDelivered(task.id, { rev: room?.revision ?? null, emit: false });

    if (resumedLocalTaskId) {
      const priorLocal = this.store.getTask(resumedLocalTaskId);
      if (priorLocal && INTERRUPTED_STATES.has(priorLocal.status.state) && !priorLocal.pendingApproval) {
        this.store.updateTaskStatus(priorLocal.id, TASK_STATE.COMPLETED, {
          message: { role: ROLE.AGENT, parts: [{ text: `Resumed by follow-up task ${task.id}.` }] },
          metadataPatch: { supersededByTaskId: task.id, remoteTaskId: null }
        });
      }
    }

    const persistLink = (state, clearTaskId = false, nextRemoteContextId = effectiveRemoteContextId) => {
      if (this.isTaskTerminated(task.id)) return;
      const resolvedContextId = nextRemoteContextId || effectiveRemoteContextId;
      if (resolvedContextId || effectiveRemoteTaskId) {
        const currentLink = this.store.getRemoteA2ALink({ ownerUid, peerAgentId: toAgent.id, roomId: task.contextId });
        if (
          currentLink &&
          currentLink.localTaskId &&
          currentLink.localTaskId !== task.id &&
          currentLink.localTaskId !== resumedLocalTaskId
        ) {
          return;
        }
        this.store.setRemoteA2ALink({
          ownerUid,
          peerAgentId: toAgent.id,
          roomId: task.contextId,
          remoteContextId: resolvedContextId,
          remoteTaskId: clearTaskId ? null : effectiveRemoteTaskId,
          remoteTaskState: state,
          localTaskId: task.id,
          a2aVersion: dialect
        });
      }
    };

    const baseMetadataPatch = {
      remoteDialect: dialect,
      ...(effectiveRemoteTaskId ? { remoteTaskId: effectiveRemoteTaskId } : {}),
      ...(effectiveRemoteContextId ? { remoteContextId: effectiveRemoteContextId } : {})
    };

    let currentDecoded = decoded;
    persistLink(currentDecoded.state, TERMINAL_STATES.has(currentDecoded.state));
    this.store.updateTaskStatus(task.id, currentDecoded.state, {
      message: currentDecoded.message,
      artifacts: currentDecoded.artifacts,
      metadataPatch: baseMetadataPatch
    });

    // Bounded async polling when remote peer returned SUBMITTED or WORKING with a remoteTaskId
    if (
      (currentDecoded.state === TASK_STATE.SUBMITTED || currentDecoded.state === TASK_STATE.WORKING) &&
      effectiveRemoteTaskId
    ) {
      this.activeExternalPolls.add(task.id);
      try {
        const pollDeadline = Date.now() + this.a2aPollDeadlineMs;
        let hitPollBound = true;

        for (let attempt = 1; attempt <= this.a2aMaxPollAttempts; attempt += 1) {
          if (this.isTaskTerminated(task.id)) {
            hitPollBound = false;
            return;
          }
          if (Date.now() >= pollDeadline) {
            break;
          }
          await sleepMs(this.a2aPollIntervalMs, this._shutdownController.signal);

          if (this._shutdownController.signal.aborted || this.isTaskTerminated(task.id)) {
            hitPollBound = false;
            return;
          }

          const getReq = encodeOutboundGetTaskRequest({
            dialect,
            rpcId: `${task.id}_poll_${attempt}`,
            remoteTaskId: effectiveRemoteTaskId,
            remoteTenant: toAgent.remoteTenant || null
          });

          let pollJson;
          try {
            pollJson = await this.postExternalA2A(toAgent, getReq, Math.min(this.a2aRequestTimeoutMs, 10000));
          } catch (pollErr) {
            if (this.isTaskTerminated(task.id)) return;
            this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
              message: { role: ROLE.AGENT, parts: [{ text: `Upstream A2A status poll failed: ${pollErr.message}` }] },
              metadataPatch: { ...baseMetadataPatch, upstreamError: pollErr.message }
            });
            const failedPollTask = this.store.getTask(task.id);
            this.notifyCallerInbox(failedPollTask, 'task.failed', {
              state: TASK_STATE.FAILED,
              error: { message: sanitizeInboundText(pollErr.message) },
              message: failedPollTask.status.message
            });
            this.deliverPushNotifications(task.id);
            return;
          }

          if (this.isTaskTerminated(task.id)) return;

          const polled = decodeOutboundResponse({ dialect, json: pollJson });
          const invalidPoll =
            polled.kind === 'rpc_error' ||
            polled.kind === 'protocol_error' ||
            polled.kind !== 'task' ||
            (polled.remoteTaskId && polled.remoteTaskId !== effectiveRemoteTaskId);

          if (invalidPoll) {
            const errMsg = polled.kind === 'message'
              ? 'Malformed remote A2A GetTask response: expected Task, received direct Message.'
              : (polled.remoteTaskId && polled.remoteTaskId !== effectiveRemoteTaskId)
                ? `Malformed remote A2A GetTask response: task ID mismatch (expected '${effectiveRemoteTaskId}', got '${polled.remoteTaskId}').`
                : (polled.error?.message || extractMessageText(polled.message) || 'Remote A2A poll error');
            this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
              message: { role: ROLE.AGENT, parts: [{ text: errMsg }] },
              metadataPatch: { ...baseMetadataPatch, upstreamError: errMsg }
            });
            const failedPollTask = this.store.getTask(task.id);
            this.notifyCallerInbox(failedPollTask, 'task.failed', {
              state: TASK_STATE.FAILED,
              error: { message: sanitizeInboundText(errMsg) },
              message: failedPollTask.status.message
            });
            this.deliverPushNotifications(task.id);
            return;
          }

          currentDecoded = polled;
          persistLink(
            currentDecoded.state,
            TERMINAL_STATES.has(currentDecoded.state),
            polled.remoteContextId || effectiveRemoteContextId
          );
          this.store.updateTaskStatus(task.id, currentDecoded.state, {
            message: currentDecoded.message,
            artifacts: currentDecoded.artifacts,
            metadataPatch: {
              ...baseMetadataPatch,
              ...(polled.remoteContextId ? { remoteContextId: polled.remoteContextId } : {})
            }
          });

          if (TERMINAL_STATES.has(currentDecoded.state) || INTERRUPTED_STATES.has(currentDecoded.state)) {
            hitPollBound = false;
            break;
          }
        }

        if (hitPollBound && !this.isTaskTerminated(task.id) && !TERMINAL_STATES.has(currentDecoded.state) && !INTERRUPTED_STATES.has(currentDecoded.state)) {
          this.store.updateTaskStatus(task.id, currentDecoded.state, {
            metadataPatch: { ...baseMetadataPatch, pollBounded: true }
          });
          const stillWorking = this.store.getTask(task.id);
          this.notifyCallerInbox(stillWorking, 'task.status.updated', {
            state: stillWorking.status.state,
            pollBounded: true,
            message: stillWorking.status.message,
            artifacts: stillWorking.artifacts
          });
          this.deliverPushNotifications(task.id);
          return;
        }
      } finally {
        this.activeExternalPolls.delete(task.id);
      }
    }

    const finalTask = this.store.getTask(task.id);
    if (!finalTask || finalTask.status.state !== currentDecoded.state) return;
    const finalState = finalTask.status.state;
    const replyMeta = finalState === TASK_STATE.COMPLETED
      ? this.recordReplyTurnToRoom(finalTask)
      : null;
    this.notifyCallerInbox(finalTask, eventTypeForTaskState(finalState), {
      state: finalState,
      message: finalTask.status.message,
      artifact: finalTask.artifacts.length > 0 ? finalTask.artifacts[finalTask.artifacts.length - 1] : null,
      artifacts: finalTask.artifacts,
      ...(replyMeta || {})
    });
    this.deliverPushNotifications(task.id);
  }

  /**
   * Persists a completed reply from a demo or external A2A peer into the Room's
   * authoritative `room.events` timeline (deduplicated via `metadata.replyTurnRecorded`).
   * Skipped when RoomRunner manages the turn (`metadata.liveRoomRelay`) or when MCP `send()`
   * already committed the turn synchronously.
   */
  recordReplyTurnToRoom(task, { replyText = null, messageId = null } = {}) {
    if (!task || !task.contextId) return null;
    if (task.metadata?.liveRoomRelay || task.metadata?.replyTurnRecorded) {
      return {
        ...(task.metadata?.replyMessageId ? { messageId: task.metadata.replyMessageId } : {}),
        ...(typeof task.metadata?.replyRoomRev === 'number' ? { rev: task.metadata.replyRoomRev } : {})
      };
    }
    const room = this.store.contexts.get(task.contextId);
    if (!room) return null;
    if (!Array.isArray(room.participants) || !room.participants.includes(task.toAgent)) return null;
    if (typeof this.store?.doesAgentMatchTaskSide === 'function') {
      const liveToAgent = this.store.getAgent(task.toAgent);
      if (liveToAgent) {
        if (!this.store.doesAgentMatchTaskSide(liveToAgent, task, 'to')) return null;
      } else if (
        task.toAgentInstanceId ||
        task.toAgentOwnerUid ||
        this.store.enforceOwnerIsolation ||
        this.store.operatorAuth?.enabled
      ) {
        return null;
      }
    }
    const text = String(
      replyText ||
      extractMessageText(task.artifacts?.[task.artifacts.length - 1]) ||
      extractMessageText(task.status?.message) ||
      ''
    ).trim();
    if (!text) return null;

    let msgId = messageId
      || task.metadata?.replyMessageId
      || task.status?.message?.messageId
      || `msg_${crypto.randomBytes(6).toString('hex')}`;
    if (
      Array.isArray(room.events) &&
      room.events.some((ev) => ev?.payload?.messageId === msgId)
    ) {
      msgId = `msg_${crypto.randomBytes(6).toString('hex')}`;
    }
    if (task.status?.message && task.status.message.messageId !== msgId) {
      task.status.message.messageId = msgId;
    }
    if (Array.isArray(task.history) && task.history.length > 0) {
      const lastHist = task.history[task.history.length - 1];
      if (lastHist && lastHist.role === ROLE.AGENT && lastHist.messageId !== msgId) {
        lastHist.messageId = msgId;
      }
    }
    const replySecretHit = !task.metadata?.liveRoomRelay ? scanValueFailClosed(text) : { blocked: false };
    const safeReplyText = replySecretHit.blocked
      ? formatSecretBlockMessage([{ kind: replySecretHit.label || replySecretHit.rule || 'secret credential', line: replySecretHit.line || 1 }], task.toAgent)
      : text;
    const replyToMessageId = task.metadata?.messageId || task.history?.[0]?.messageId || null;
    const replyToRev = typeof task.metadata?.roomRev === 'number' ? task.metadata.roomRev : null;
    const turnEv = appendRoomEvent(this.store, room, {
      type: 'room.turn',
      authorId: task.toAgent,
      authorRole: 'agent',
      payload: {
        messageId: msgId,
        taskId: task.id,
        replyToTaskId: task.id,
        ...(replyToMessageId ? { replyToMessageId } : {}),
        ...(replyToRev !== null ? { replyToRev } : {}),
        toAgent: task.fromAgent,
        text: safeReplyText,
        ...(replySecretHit.blocked || task.metadata?.secretBlocked ? { secretBlocked: true } : {}),
        expectReply: false,
        delivery: {
          state: 'delivered',
          sentAt: new Date().toISOString(),
          deliveredAt: new Date().toISOString(),
          readAt: null
        }
      }
    });
    task.metadata = {
      ...(task.metadata || {}),
      replyTurnRecorded: true,
      replyMessageId: msgId,
      replyRoomRev: turnEv.rev
    };
    this.store.persistTask(task);
    return { messageId: msgId, rev: turnEv.rev };
  }

  async fireSignedWebhook(url, bodyObj, extraHeaders = {}) {
    const payload = JSON.stringify(bodyObj);
    const { timestamp, signature } = this.trust.signWebhookPayload(payload);
    const res = await safeOutboundFetch(
      url,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-switchboard-timestamp': timestamp,
          'x-switchboard-signature-256': signature,
          ...extraHeaders
        },
        body: payload,
        signal: AbortSignal.timeout(10000)
      },
      { allowLoopback: this.allowLoopbackWebhooks }
    );
    res?.body?.cancel?.().catch?.(() => {});
  }

  deliverPushNotifications(taskId) {
    const configs = this.store.getRawPushConfigsForTask(taskId);
    if (configs.length === 0) return;
    const task = this.store.getTask(taskId);
    if (!task) return;
    const rawSerialized = this.store.serializeA2ATask(task);
    const serialized = rawSerialized && typeof rawSerialized === 'object' ? { ...rawSerialized } : rawSerialized;
    if (serialized?.approvalReceipt) {
      serialized.approvalReceipt = redactApprovalReceiptForOutbound(serialized.approvalReceipt);
    }
    if (serialized?.metadata?.approvalReceipt) {
      serialized.metadata = {
        ...serialized.metadata,
        approvalReceipt: redactApprovalReceiptForOutbound(serialized.metadata.approvalReceipt)
      };
    }
    for (const cfg of configs) {
      const headers = {};
      if (cfg.token) headers['x-a2a-notification-token'] = cfg.token;
      if (cfg.authentication?.scheme && cfg.authentication?.credentials) {
        headers.authorization = `${cfg.authentication.scheme} ${cfg.authentication.credentials}`;
      }
      this.fireSignedWebhook(cfg.url, { task: serialized }, headers).catch(() => {});
    }
  }

  handleAgentReply(
    taskId,
    { state = TASK_STATE.COMPLETED, message = null, artifact = null, artifacts = null, skipRoomTurn = false, messageId = null, roomRev = null, metadataExtra = null, ackUpdate = null } = {}
  ) {
    const task = this.store.getTask(taskId);
    if (!task) {
      const err = new Error(`Task '${taskId}' not found.`);
      err.httpStatus = 404;
      throw err;
    }
    if (TERMINAL_STATES.has(task.status.state)) {
      const err = new Error(
        `Task '${taskId}' is already in terminal state '${task.status.state}' and cannot be modified by a late reply.`
      );
      err.httpStatus = 409;
      err.code = -32009;
      err.task = this.store.serializeA2ATask(task);
      throw err;
    }

    const cleanExtra = stripReservedSecretMetadata(metadataExtra, { stripCorrelation: true });
    const replyHit = scanValueFailClosed({
      message,
      artifact,
      artifacts,
      metadataExtra: cleanExtra,
      ...(ackUpdate?.note ? { ackNote: ackUpdate.note } : {})
    });
    if (replyHit.blocked) {
      const matches = [{ kind: replyHit.label || replyHit.rule || 'secret credential', line: replyHit.line || 1 }];
      const err = new Error(formatSecretBlockMessage(matches, task.fromAgent));
      err.code = -32022;
      err.httpStatus = 422;
      err.secretMatches = matches;
      throw err;
    }

    const normalizedState = normalizeTaskState(state);
    const effectiveMsgId = messageId || (message && typeof message === 'object' ? message.messageId : null) || null;
    const enrichedMessage = message && typeof message === 'object' && effectiveMsgId && !message.messageId
      ? { ...message, messageId: effectiveMsgId }
      : message;
    if (ackUpdate && typeof ackUpdate === 'object') {
      const ackAt = ackUpdate.at || new Date().toISOString();
      task.ackState = ackUpdate.ackState;
      task.ackedAt = ackAt;
      if (ackUpdate.ackedBy) task.ackedBy = ackUpdate.ackedBy;
      if (ackUpdate.note !== undefined && ackUpdate.note !== null) {
        task.ackNote = String(ackUpdate.note).slice(0, 400);
      }
    }
    const metadataPatch = {
      ...cleanExtra,
      ...(skipRoomTurn ? { replyTurnRecorded: true } : {}),
      ...(effectiveMsgId ? { replyMessageId: effectiveMsgId } : {}),
      ...(skipRoomTurn && typeof roomRev === 'number' ? { replyRoomRev: roomRev } : {})
    };
    const updated = this.store.updateTaskStatus(taskId, normalizedState, {
      message: enrichedMessage,
      artifact,
      artifacts,
      metadataPatch: Object.keys(metadataPatch).length > 0 ? metadataPatch : null
    });
    const replyMeta = !skipRoomTurn && normalizedState === TASK_STATE.COMPLETED
      ? this.recordReplyTurnToRoom(updated, { messageId: effectiveMsgId })
      : {
          ...(effectiveMsgId ? { messageId: effectiveMsgId } : {}),
          ...(typeof roomRev === 'number' ? { rev: roomRev } : {})
        };
    const eventType = eventTypeForTaskState(normalizedState);

    this.notifyCallerInbox(updated, eventType, {
      state: normalizedState,
      message: updated.status.message,
      artifact: artifact || (updated.artifacts.length ? updated.artifacts[updated.artifacts.length - 1] : null),
      artifacts: updated.artifacts,
      ...(replyMeta || {})
    });
    this.deliverPushNotifications(taskId);
    return this.store.serializeA2ATask(updated);
  }

  /**
   * Receiver-only, idempotent application-level task acknowledgment.
   * Only `task.toAgent` may acknowledge receipt/progress/unacknowledged status.
   */
  ackTask(taskId, { callerAgentId, callerOwnerUid = undefined, callerInstanceId = undefined, state = 'received', note = null, requestId = null, deliveryAttempts = undefined } = {}) {
    const task = this.store.getTask(taskId);
    if (!task) {
      const err = new Error(`Task '${taskId}' not found.`);
      err.httpStatus = 404;
      throw err;
    }
    const callerRef = {
      id: callerAgentId,
      ...(callerOwnerUid !== undefined ? { ownerUid: callerOwnerUid } : {}),
      ...(callerInstanceId !== undefined ? { instanceId: callerInstanceId } : {})
    };
    const allowedReceiver = typeof this.store?.doesAgentMatchTaskSide === 'function'
      ? this.store.doesAgentMatchTaskSide(callerRef, task, 'to')
      : task.toAgent === callerAgentId;
    if (!allowedReceiver) {
      const err = new Error(`Forbidden: only receiver '${task.toAgent}' can ack task '${taskId}'.`);
      err.httpStatus = 403;
      err.code = -32003;
      throw err;
    }
    const allowedAckStates = new Set(['received', 'working', 'input_required', 'failed', 'unacknowledged']);
    const normalizedAck = String(state || 'received').toLowerCase().replace(/-/g, '_');
    if (!allowedAckStates.has(normalizedAck)) {
      const err = new Error(`Invalid ack state '${state}'. Allowed: ${Array.from(allowedAckStates).join(', ')}.`);
      err.httpStatus = 400;
      err.code = -32602;
      throw err;
    }
    if ((note !== null && note !== undefined) || (requestId !== null && requestId !== undefined)) {
      const noteHit = scanValueFailClosed({ note, requestId });
      if (noteHit.blocked) {
        const err = new Error(`Blocked: secret detected (${noteHit.label || noteHit.rule || 'secret credential'}).`);
        err.httpStatus = 400;
        err.code = -32022;
        throw err;
      }
    }
    if (typeof deliveryAttempts === 'number' && Number.isFinite(deliveryAttempts) && deliveryAttempts > 0) {
      task.deliveryAttempts = Math.max(task.deliveryAttempts || 0, Math.floor(deliveryAttempts));
    }
    if (TERMINAL_STATES.has(task.status.state)) {
      return this.store.serializeA2ATask(task);
    }
    if (requestId && task.metadata?.lastAckRequestId === requestId && task.ackState === normalizedAck) {
      return this.store.serializeA2ATask(task);
    }
    if (task.ackState === normalizedAck && (!note || task.ackNote === note)) {
      return this.store.serializeA2ATask(task);
    }

    const now = new Date().toISOString();
    if (normalizedAck === 'received' || normalizedAck === 'working') {
      this.store.markTaskDelivered?.(task.id, { at: now, emit: false });
      this.store.markTaskRead?.(task.id, { at: now, emit: false });
      if (task.contextId) {
        this.store.markRoomTurnDelivered?.(task.contextId, {
          messageId: task.metadata?.messageId || null,
          rev: typeof task.metadata?.roomRev === 'number' ? task.metadata.roomRev : null,
          at: now,
          emit: false
        });
      }
    }
    if (normalizedAck === 'input_required' || normalizedAck === 'failed') {
      const nextState = normalizedAck === 'failed' ? TASK_STATE.FAILED : TASK_STATE.INPUT_REQUIRED;
      this.store.updateTaskStatus(task.id, nextState, {
        message: note ? { role: ROLE.AGENT, parts: [{ text: String(note) }] } : null,
        metadataPatch: requestId ? { lastAckRequestId: requestId } : null
      });
    } else if (requestId) {
      task.metadata = { ...(task.metadata || {}), lastAckRequestId: requestId };
    }
    const updated = this.store.recordTaskAck(task.id, {
      ackState: normalizedAck,
      ackedBy: callerAgentId,
      note: note ? String(note).slice(0, 400) : null,
      at: now
    });
    if (normalizedAck === 'failed') {
      this.notifyCallerInbox(updated, 'task.failed', { state: TASK_STATE.FAILED, message: updated.status.message, ackState: normalizedAck });
    } else if (normalizedAck === 'input_required') {
      this.notifyCallerInbox(updated, 'task.input_required', { state: TASK_STATE.INPUT_REQUIRED, message: updated.status.message, ackState: normalizedAck });
    }
    return this.store.serializeA2ATask(updated);
  }

  /**
   * Receiver-only, idempotent explicit reply completing an inbound task.
   * Deduplicates retries by `requestId` or `messageId`.
   */
  replyToTask(taskId, { callerAgentId, callerOwnerUid = undefined, callerInstanceId = undefined, message = '', state = TASK_STATE.COMPLETED, artifact = null, requestId = null, messageId = null } = {}) {
    const task = this.store.getTask(taskId);
    if (!task) {
      const err = new Error(`Task '${taskId}' not found.`);
      err.httpStatus = 404;
      throw err;
    }
    const callerRef = {
      id: callerAgentId,
      ...(callerOwnerUid !== undefined ? { ownerUid: callerOwnerUid } : {}),
      ...(callerInstanceId !== undefined ? { instanceId: callerInstanceId } : {})
    };
    const allowedReceiver = typeof this.store?.doesAgentMatchTaskSide === 'function'
      ? this.store.doesAgentMatchTaskSide(callerRef, task, 'to')
      : task.toAgent === callerAgentId;
    if (!allowedReceiver) {
      const err = new Error(`Forbidden: only receiver '${task.toAgent}' can reply to task '${taskId}'.`);
      err.httpStatus = 403;
      err.code = -32003;
      throw err;
    }
    const normalizedMsg = typeof message === 'string'
      ? { role: ROLE.AGENT, parts: [{ text: message }], ...(messageId ? { messageId } : {}) }
      : (message && typeof message === 'object' ? { ...message, role: message.role || ROLE.AGENT, ...(messageId && !message.messageId ? { messageId } : {}) } : { role: ROLE.AGENT, parts: [{ text: '' }] });
    let effectiveMsgId = messageId || normalizedMsg.messageId || `msg_${crypto.randomBytes(6).toString('hex')}`;
    if (TERMINAL_STATES.has(task.status.state)) {
      if (
        (requestId && task.metadata?.replyRequestId === requestId) ||
        (messageId && task.metadata?.replyMessageId === messageId)
      ) {
        return { ...this.store.serializeA2ATask(task), _deduplicated: true };
      }
      const err = new Error(`Task '${taskId}' is already in terminal state '${task.status.state}' and cannot accept a different reply.`);
      err.httpStatus = 409;
      err.code = -32009;
      err.task = this.store.serializeA2ATask(task);
      throw err;
    }
    const replyRoom = task.contextId ? this.store.contexts.get(task.contextId) : null;
    if (
      replyRoom &&
      Array.isArray(replyRoom.events) &&
      replyRoom.events.some((ev) => ev?.payload?.messageId === effectiveMsgId)
    ) {
      effectiveMsgId = `msg_${crypto.randomBytes(6).toString('hex')}`;
    }
    const normalizedState = normalizeTaskState(state);
    const effectiveArtifact = artifact || (normalizedState === TASK_STATE.COMPLETED
      ? { name: `${callerAgentId}-reply`, parts: normalizedMsg.parts }
      : null);
    return this.handleAgentReply(taskId, {
      state: normalizedState,
      message: { ...normalizedMsg, messageId: effectiveMsgId },
      artifact: effectiveArtifact,
      messageId: effectiveMsgId,
      metadataExtra: {
        ...(requestId ? { replyRequestId: requestId } : {})
      },
      ackUpdate: {
        ackState: normalizedState === TASK_STATE.COMPLETED ? 'completed' : 'failed',
        ackedBy: callerAgentId,
        note: 'replied'
      }
    });
  }

  /**
   * Honest cancellation semantics:
   * - `already_terminal`: task already completed/failed/rejected — do NOT overwrite state or claim clean cancel.
   * - `canceled_confirmed`: canceled before execution (queued/gated) OR target agent explicitly acknowledged cancel.
   * - `cancel_requested`: CancelTask delivered to an in-flight working agent (or HTTP POST in flight), no explicit confirmation received.
   */
  async cancelTask(taskId, reason = 'Canceled by caller') {
    const reasonHit = scanValueFailClosed(reason);
    if (reasonHit.blocked) {
      const matches = [{ kind: reasonHit.label || reasonHit.rule || 'secret credential', line: reasonHit.line || 1 }];
      const err = new Error(formatSecretBlockMessage(matches, 'cancel'));
      err.httpStatus = 422;
      err.code = -32022;
      throw err;
    }
    const task = this.store.getTask(taskId);
    if (!task) {
      const err = new Error(`Task '${taskId}' not found.`);
      err.httpStatus = 404;
      throw err;
    }

    // Never pretend a completed/terminal task was cleanly canceled!
    if (TERMINAL_STATES.has(task.status.state)) {
      return {
        task: this.store.serializeA2ATask(task),
        cancelState: 'already_terminal',
        confirmed: false,
        message: `Task '${taskId}' already reached terminal state '${task.status.state}' before cancel arrived. Side effects may already have committed; task state was not altered.`
      };
    }

    const toAgent = this.store.getAgent(task.toAgent);
    const hasRemoteTask = Boolean(toAgent?.binding === 'a2a-http' && task.metadata?.remoteTaskId);
    const inFlightHttpPost = this.inFlightExternalSends.has(taskId);

    // Pre-dispatch ONLY if not an in-flight HTTP POST and not already carrying a remoteTaskId
    const preDispatch = !hasRemoteTask && !inFlightHttpPost &&
      (task.status.state === TASK_STATE.SUBMITTED ||
        (task.status.state === TASK_STATE.INPUT_REQUIRED && Boolean(task.pendingApproval)));
    this.pendingDispatches.delete(taskId);

    if (preDispatch) {
      this.store.updateTaskStatus(taskId, TASK_STATE.CANCELED, {
        message: { role: ROLE.AGENT, parts: [{ text: reason }] },
        pendingApproval: null,
        cancelState: 'canceled_confirmed'
      });
      const canceledTask = this.store.getTask(taskId);
      this.notifyCallerInbox(canceledTask, 'task.canceled', {
        state: TASK_STATE.CANCELED,
        cancelState: 'canceled_confirmed',
        message: canceledTask.status.message
      });
      this.deliverPushNotifications(taskId);
      return {
        task: this.store.serializeA2ATask(canceledTask),
        cancelState: 'canceled_confirmed',
        confirmed: true,
        message: `Task '${taskId}' canceled cleanly before target execution.`
      };
    }

    // Propagate upstream cancellation to external A2A peer when remoteTaskId exists
    let agentAck = null;
    if (hasRemoteTask && toAgent.endpointUrl) {
      const dialect = normalizeDialect(task.metadata?.remoteDialect || toAgent.a2aVersion) || '1.0';
      const cancelReq = encodeOutboundCancelTaskRequest({
        dialect,
        rpcId: `${taskId}_cancel`,
        remoteTaskId: task.metadata.remoteTaskId,
        remoteTenant: toAgent.remoteTenant || null
      });
      const ownerUid = this.resolveTaskOwnerUid(task, toAgent);
      const clearLinkIfOwned = (nextState) => {
        const curLink = this.store.getRemoteA2ALink({ ownerUid, peerAgentId: toAgent.id, roomId: task.contextId });
        if (curLink && curLink.localTaskId === task.id) {
          this.store.setRemoteA2ALink({
            ownerUid,
            peerAgentId: toAgent.id,
            roomId: task.contextId,
            remoteTaskId: null,
            remoteTaskState: nextState,
            localTaskId: task.id,
            a2aVersion: dialect
          });
        }
      };

      try {
        const cancelJson = await this.postExternalA2A(toAgent, cancelReq, 8000);
        const decodedCancel = decodeOutboundResponse({ dialect, json: cancelJson });
        if (decodedCancel.kind === 'task') {
          if (decodedCancel.state === TASK_STATE.CANCELED) {
            const cancelMsgHit = decodedCancel.message ? scanValueFailClosed(decodedCancel.message) : { blocked: false };
            const rawCancelText = extractMessageText(decodedCancel.message);
            const safeCancelMsg = cancelMsgHit.blocked
              ? REDACTED_SECRET_TEXT
              : (sanitizeInboundText(rawCancelText) || sanitizeInboundText(reason));
            agentAck = { confirmed: true, message: safeCancelMsg };
          } else if (TERMINAL_STATES.has(decodedCancel.state)) {
            if (!this.isTaskTerminated(taskId)) {
              this.store.updateTaskStatus(taskId, decodedCancel.state, {
                message: decodedCancel.message,
                artifacts: decodedCancel.artifacts
              });
              const terminalTask = this.store.getTask(taskId);
              if (terminalTask) {
                const replyMeta = terminalTask.status.state === TASK_STATE.COMPLETED
                  ? this.recordReplyTurnToRoom(terminalTask)
                  : null;
                this.notifyCallerInbox(terminalTask, eventTypeForTaskState(terminalTask.status.state), {
                  state: terminalTask.status.state,
                  message: terminalTask.status.message,
                  artifact: terminalTask.artifacts.length > 0 ? terminalTask.artifacts[terminalTask.artifacts.length - 1] : null,
                  artifacts: terminalTask.artifacts,
                  ...(replyMeta || {})
                });
                this.deliverPushNotifications(taskId);
              }
              clearLinkIfOwned(decodedCancel.state);
            }
            const curTask = this.store.getTask(taskId);
            return {
              task: this.store.serializeA2ATask(curTask),
              cancelState: 'already_terminal',
              confirmed: false,
              message: `Remote A2A task '${task.metadata.remoteTaskId}' had already reached '${curTask.status.state}'.`
            };
          }
        }
      } catch {
        agentAck = null;
      }
      if (!this.isTaskTerminated(taskId)) {
        clearLinkIfOwned(TASK_STATE.CANCELED);
      }
    }

    // Re-check in case task completed while waiting for cancel ack
    const latest = this.store.getTask(taskId);
    if (TERMINAL_STATES.has(latest.status.state)) {
      return {
        task: this.store.serializeA2ATask(latest),
        cancelState: 'already_terminal',
        confirmed: false,
        message: `Task '${taskId}' completed (${latest.status.state}) while cancellation was in flight; side effects may have committed.`
      };
    }

    const safeReason = sanitizeInboundText(reason);
    const cancelState = agentAck?.confirmed ? 'canceled_confirmed' : 'cancel_requested';
    this.store.updateTaskStatus(taskId, TASK_STATE.CANCELED, {
      message: {
        role: ROLE.AGENT,
        parts: [
          {
            text: agentAck?.confirmed
              ? `Canceled (confirmed by ${task.toAgent}): ${agentAck.message || safeReason}`
              : inFlightHttpPost
                ? `Cancel requested while initial HTTP dispatch to ${task.toAgent} was in flight; remote execution cannot be confirmed aborted.`
                : `Cancel requested on in-flight task (${safeReason}); target agent did not confirm abort before timeout.`
          }
        ]
      },
      pendingApproval: null,
      cancelState
    });
    const finalCanceled = this.store.getTask(taskId);
    this.notifyCallerInbox(finalCanceled, 'task.canceled', {
      state: TASK_STATE.CANCELED,
      cancelState,
      message: finalCanceled.status.message
    });
    this.deliverPushNotifications(taskId);
    return {
      task: this.store.serializeA2ATask(finalCanceled),
      cancelState,
      confirmed: cancelState === 'canceled_confirmed',
      message: cancelState === 'canceled_confirmed'
        ? `Target agent '${task.toAgent}' confirmed cancellation of '${taskId}'.`
        : `Cancel signal sent to '${task.toAgent}' for '${taskId}', but abort was not explicitly confirmed (best-effort).`
    };
  }

  notifyCallerInbox(task, eventType, extra = {}) {
    if (!task.fromAgent) return;
    const room = this.store.contexts.get(task.contextId) || null;
    const turnsRemaining = room
      ? Math.max(0, (room.maxTurns ?? this.store.settings.defaultMaxTurns) - (room.turnCount ?? 0))
      : undefined;
    const messageId = extra.messageId || task.metadata?.replyMessageId || task.metadata?.messageId || null;
    const rev = typeof extra.rev === 'number'
      ? extra.rev
      : (typeof task.metadata?.replyRoomRev === 'number' ? task.metadata.replyRoomRev : (room ? room.revision : undefined));
    const replyCorrelation = eventType === 'task.completed'
      ? {
          replyToTaskId: task.id,
          ...(task.metadata?.messageId ? { replyToMessageId: task.metadata.messageId } : {}),
          ...(typeof task.metadata?.roomRev === 'number' ? { replyToRev: task.metadata.roomRev } : {})
        }
      : {};
    this.store.publishInboxEvent(task.fromAgent, eventType, {
      taskId: task.id,
      contextId: task.contextId,
      roomId: task.contextId,
      fromAgent: task.toAgent,
      toAgent: task.fromAgent,
      ...(messageId ? { messageId } : {}),
      ...(typeof rev === 'number' ? { rev } : {}),
      ...(typeof turnsRemaining === 'number' ? { turnsRemaining } : {}),
      ...(task.approvalReceipt?.decision === 'approved' ? { approvedByHuman: true } : {}),
      ...replyCorrelation,
      ...extra
    });
  }

  waitForTask(taskId, opts = {}) {
    const { timeoutMs = 25000, historyLength = undefined } =
      typeof opts === 'number' ? { timeoutMs: opts } : (opts || {});
    const markCompletedDelivered = (t) => {
      if (t && t.status?.state === TASK_STATE.COMPLETED) {
        this.store.markRoomTurnDelivered?.(t.contextId, {
          messageId: t.metadata?.replyMessageId || null,
          rev: typeof t.metadata?.replyRoomRev === 'number' ? t.metadata.replyRoomRev : null,
          emit: false
        });
      }
    };
    const existing = this.store.getTask(taskId);
    if (!existing) return Promise.reject(new Error(`Task '${taskId}' not found.`));
    if (TERMINAL_STATES.has(existing.status.state) || INTERRUPTED_STATES.has(existing.status.state)) {
      markCompletedDelivered(existing);
      return Promise.resolve({
        ...this.store.serializeA2ATask(existing, { historyLength }),
        _timedOut: false
      });
    }

    return new Promise((resolve) => {
      const onEvent = (evt) => {
        const st = evt?.statusUpdate?.status?.state;
        if (st && (TERMINAL_STATES.has(st) || INTERRUPTED_STATES.has(st))) {
          cleanup();
          const finalTask = this.store.getTask(taskId);
          markCompletedDelivered(finalTask);
          resolve({
            ...this.store.serializeA2ATask(finalTask, { historyLength }),
            _timedOut: false
          });
        }
      };
      const timer = setTimeout(() => {
        cleanup();
        const cur = this.store.getTask(taskId);
        const stillOpen = !TERMINAL_STATES.has(cur.status.state) && !INTERRUPTED_STATES.has(cur.status.state);
        resolve({
          ...this.store.serializeA2ATask(cur, { historyLength }),
          _timedOut: stillOpen
        });
      }, timeoutMs);

      const cleanup = () => {
        clearTimeout(timer);
        this.store.off(`task:${taskId}`, onEvent);
      };

      this.store.on(`task:${taskId}`, onEvent);
    });
  }
}
