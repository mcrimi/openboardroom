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

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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
    clientRequestId = null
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

    const rawText = extractMessageText(message);
    const secretScan = scanTextForSecrets(rawText);
    if (secretScan.blocked) {
      return {
        ok: false,
        status: 'secret_blocked',
        code: -32022,
        httpStatus: 422,
        error: formatSecretBlockMessage(secretScan.matches, toAgent.id),
        secretMatches: secretScan.matches
      };
    }

    const payloadHash = computePayloadHash({
      toAgentId: toAgent.id,
      skill,
      contextId: effectiveContextId,
      message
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
    metadata = {}
  }) {
    const toAgent = this.store.getAgent(toAgentId);
    if (!toAgent) {
      const err = new Error(`Target agent '${toAgentId}' not found.`);
      err.code = -32001;
      err.httpStatus = 404;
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

    // 0b. Secret scan BEFORE storing, logging, or dispatching anything
    const rawText = extractMessageText(message);
    const secretScan = scanTextForSecrets(rawText);
    if (secretScan.blocked) {
      const err = new Error(formatSecretBlockMessage(secretScan.matches, toAgent.id));
      err.code = -32022;
      err.httpStatus = 422;
      err.secretMatches = secretScan.matches;
      throw err;
    }

    const payloadHash = computePayloadHash({
      toAgentId: toAgent.id,
      skill,
      contextId: effectiveContextId,
      message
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

    const context = this.store.getOrCreateContext(effectiveContextId, {
      participants: fromAgent === 'human-operator' ? [toAgent.id] : [fromAgent, toAgent.id],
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
        toAgent: toAgent.id,
        originProtocol,
        targetProtocol: toAgent.binding,
        message: normalizedMessage,
        skill,
        clientRequestId,
        payloadHash,
        metadata,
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

    this.store.recordContextTurn(context, normalizedMessage);

    let outboundRoomRev = typeof metadata?.roomRev === 'number' ? metadata.roomRev : null;
    const outboundMessageId = metadata?.messageId || normalizedMessage.messageId;
    if (originProtocol === 'a2a-http' && !metadata?.outboundTurnRecorded && fromAgent !== 'human-operator') {
      const nowIso = new Date().toISOString();
      const outboundEv = appendRoomEvent(this.store, context, {
        type: 'room.turn',
        authorId: fromAgent,
        authorRole: 'agent',
        payload: {
          messageId: outboundMessageId,
          toAgent: toAgent.id,
          text: extractMessageText(normalizedMessage),
          expectReply: metadata?.expectReply !== false,
          ...(metadata?.replyToTaskId ? { replyToTaskId: metadata.replyToTaskId } : {}),
          ...(metadata?.replyToMessageId ? { replyToMessageId: metadata.replyToMessageId } : {}),
          ...(typeof metadata?.replyToRev === 'number' ? { replyToRev: metadata.replyToRev } : {}),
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

    const effectiveExpireMs = typeof metadata?.expireAfterMs === 'number' && metadata.expireAfterMs > 0
      ? metadata.expireAfterMs
      : null;
    const enrichedMetadata = {
      ...metadata,
      ...(outboundMessageId && !metadata?.messageId ? { messageId: outboundMessageId } : {}),
      ...(typeof outboundRoomRev === 'number' && typeof metadata?.roomRev !== 'number' ? { roomRev: outboundRoomRev } : {}),
      ...(callerOwnerUid ? { callerOwnerUid } : {}),
      ...(effectiveExpireMs && !metadata?.expiresAt
        ? { expiresAt: new Date(Date.now() + effectiveExpireMs).toISOString() }
        : {})
    };

    const { task } = this.store.createTask({
      contextId: context.id,
      fromAgent,
      callerAuth,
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
        preview: extractMessageText(normalizedMessage)
      };
      this.pendingDispatches.set(task.id, { toAgentId: toAgent.id, message: normalizedMessage });
      this.store.updateTaskStatus(task.id, TASK_STATE.INPUT_REQUIRED, {
        message: {
          role: ROLE.AGENT,
          parts: [{ text: `Human approval required: ${check.reason}` }]
        },
        pendingApproval: approval
      });
      this.store.publishInboxEvent(fromAgent, 'task.input_required', {
        taskId: task.id,
        contextId: task.contextId,
        approval
      });
      this.deliverPushNotifications(task.id);

      // Interrupted state (INPUT_REQUIRED) always returns immediately per A2A v1.0
      return {
        ...this.store.serializeA2ATask(task, { historyLength }),
        _timedOut: false
      };
    }

    await this.deliverToTarget(task, toAgent, normalizedMessage);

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
    const task = this.store.getTask(taskId);
    if (!task || task.status.state !== TASK_STATE.INPUT_REQUIRED || !task.pendingApproval) {
      const err = new Error(`Task '${taskId}' is not awaiting web-only human approval.`);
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
      steeringNote: steeringNote?.trim() || null,
      decidedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString()
    };

    if (action === 'reject') {
      const reason = steeringNote
        ? `Human (${approver}) rejected handoff: ${steeringNote}`
        : `Human (${approver}) rejected handoff at switchboard gate.`;
      this.store.updateTaskStatus(taskId, TASK_STATE.REJECTED, {
        message: { role: ROLE.AGENT, parts: [{ text: reason }] },
        pendingApproval: null,
        approvalReceipt: receipt
      });
      const room = this.store.contexts.get(task.contextId);
      if (room) {
        appendRoomEvent(this.store, room, {
          type: 'human.approval_resolved',
          authorId: approver,
          authorRole: 'human_operator',
          payload: { taskId, decision: 'rejected', steeringNote: steeringNote?.trim() || null }
        });
      }
      this.notifyCallerInbox(task, 'task.rejected', { reason, approvalReceipt: receipt });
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
    if (steeringNote && steeringNote.trim()) {
      finalMessage = {
        ...finalMessage,
        parts: [
          ...finalMessage.parts,
          { text: `[Human Steering Note]: ${steeringNote.trim()}`, mediaType: 'text/plain' }
        ]
      };
    }

    this.store.updateTaskStatus(taskId, TASK_STATE.WORKING, {
      message: {
        role: ROLE.AGENT,
        parts: [
          {
            text: steeringNote
              ? `Approved by ${approver} with steering note: "${steeringNote.trim()}"`
              : `Approved by ${approver}. Dispatching to target agent.`
          }
        ]
      },
      pendingApproval: null,
      approvalReceipt: receipt
    });

    const room = this.store.contexts.get(task.contextId);
    if (room) {
      const originTurn = (room.events || []).find((ev) =>
        ev.type === 'room.turn' &&
        (
          (task.metadata?.messageId && ev.payload?.messageId === task.metadata.messageId) ||
          (typeof task.metadata?.roomRev === 'number' && ev.rev === task.metadata.roomRev)
        )
      );
      if (originTurn && originTurn.payload) {
        originTurn.payload.approvedByHuman = true;
        originTurn.payload.approvedBy = approver;
      }
      appendRoomEvent(this.store, room, {
        type: 'human.approval_resolved',
        authorId: approver,
        authorRole: 'human_operator',
        payload: { taskId, decision: 'approved', steeringNote: steeringNote?.trim() || null }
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
        const reason = isTimeout
          ? `Upstream A2A request timed out (${toAgent.endpointUrl}); not automatically resent.`
          : `Upstream A2A call failed: ${err.message}`;
        this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: reason }] },
          metadataPatch: {
            ...(isTimeout ? { timedOut: true } : {}),
            upstreamError: err.message
          }
        });
        const failedTask = this.store.getTask(task.id);
        if (failedTask) {
          this.notifyCallerInbox(failedTask, 'task.failed', {
            state: TASK_STATE.FAILED,
            timedOut: isTimeout,
            error: { message: reason },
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
      const errText = await res.text().catch(() => '');
      const err = new Error(`HTTP ${res.status} from ${toAgent.endpointUrl}${errText ? `: ${errText.slice(0, 160)}` : ''}`);
      err.httpStatus = res.status;
      throw err;
    }
    return await res.json();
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
        this.store.updateTaskStatus(taskId, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: `Upstream A2A status refresh failed: ${pollErr.message}` }] },
          metadataPatch: { ...baseMetadataPatch, pollBounded: false, upstreamError: pollErr.message }
        });
        const failedTask = this.store.getTask(taskId);
        this.notifyCallerInbox(failedTask, 'task.failed', {
          state: TASK_STATE.FAILED,
          error: { message: pollErr.message },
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
          error: { message: errMsg },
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
      const previewScan = scanTextForSecrets(preview.previewText);
      if (previewScan.blocked) {
        if (this.isTaskTerminated(task.id)) return;
        const blockMsg = formatSecretBlockMessage(previewScan.matches, toAgent.id);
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
      // Preserve non-text parts (structured data, files) alongside opt-in text preview!
      const nonTextParts = Array.isArray(message?.parts)
        ? message.parts.filter((p) => p && (p.data !== undefined || p.url || p.raw))
        : [];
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
        ...(task.approvalReceipt ? { approvalReceipt: task.approvalReceipt } : {})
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
      this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
        message: decoded.message,
        metadataPatch: {
          remoteDialect: dialect,
          ...(decoded.remoteTaskId ? { remoteTaskId: decoded.remoteTaskId } : {}),
          ...(decoded.remoteContextId ? { remoteContextId: decoded.remoteContextId } : {}),
          upstreamError: decoded.error?.message || 'Remote A2A error'
        }
      });
      const failedTask = this.store.getTask(task.id);
      this.notifyCallerInbox(failedTask, 'task.failed', {
        state: TASK_STATE.FAILED,
        error: decoded.error || { message: extractMessageText(decoded.message) },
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
          await sleepMs(this.a2aPollIntervalMs);

          if (this.isTaskTerminated(task.id)) {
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
              error: { message: pollErr.message },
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
              error: { message: errMsg },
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
    const text = String(
      replyText ||
      extractMessageText(task.artifacts?.[task.artifacts.length - 1]) ||
      extractMessageText(task.status?.message) ||
      ''
    ).trim();
    if (!text) return null;

    const msgId = messageId
      || task.metadata?.replyMessageId
      || task.status?.message?.messageId
      || `msg_${crypto.randomBytes(6).toString('hex')}`;
    if (task.status?.message && task.status.message.messageId !== msgId) {
      task.status.message.messageId = msgId;
    }
    if (Array.isArray(task.history) && task.history.length > 0) {
      const lastHist = task.history[task.history.length - 1];
      if (lastHist && lastHist.role === ROLE.AGENT && lastHist.messageId !== msgId) {
        lastHist.messageId = msgId;
      }
    }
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
        text,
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
    await safeOutboundFetch(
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
  }

  deliverPushNotifications(taskId) {
    const configs = this.store.listPushConfigs(taskId);
    if (configs.length === 0) return;
    const task = this.store.getTask(taskId);
    if (!task) return;
    const serialized = this.store.serializeA2ATask(task);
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
    { state = TASK_STATE.COMPLETED, message = null, artifact = null, artifacts = null, skipRoomTurn = false, messageId = null, roomRev = null, metadataExtra = null } = {}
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

    const replyScan = scanTextForSecrets(`${extractMessageText(message)}\n${extractMessageText(artifact)}`);
    if (replyScan.blocked) {
      const err = new Error(formatSecretBlockMessage(replyScan.matches, task.fromAgent));
      err.code = -32022;
      err.httpStatus = 422;
      err.secretMatches = replyScan.matches;
      throw err;
    }

    const normalizedState = normalizeTaskState(state);
    const effectiveMsgId = messageId || (message && typeof message === 'object' ? message.messageId : null) || null;
    const enrichedMessage = message && typeof message === 'object' && effectiveMsgId && !message.messageId
      ? { ...message, messageId: effectiveMsgId }
      : message;
    const metadataPatch = {
      ...(metadataExtra && typeof metadataExtra === 'object' ? metadataExtra : {}),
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
  ackTask(taskId, { callerAgentId, state = 'received', note = null, requestId = null, deliveryAttempts = undefined } = {}) {
    const task = this.store.getTask(taskId);
    if (!task) {
      const err = new Error(`Task '${taskId}' not found.`);
      err.httpStatus = 404;
      throw err;
    }
    if (task.toAgent !== callerAgentId) {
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
  replyToTask(taskId, { callerAgentId, message = '', state = TASK_STATE.COMPLETED, artifact = null, requestId = null, messageId = null } = {}) {
    const task = this.store.getTask(taskId);
    if (!task) {
      const err = new Error(`Task '${taskId}' not found.`);
      err.httpStatus = 404;
      throw err;
    }
    if (task.toAgent !== callerAgentId) {
      const err = new Error(`Forbidden: only receiver '${task.toAgent}' can reply to task '${taskId}'.`);
      err.httpStatus = 403;
      err.code = -32003;
      throw err;
    }
    const normalizedMsg = typeof message === 'string'
      ? { role: ROLE.AGENT, parts: [{ text: message }], ...(messageId ? { messageId } : {}) }
      : (message && typeof message === 'object' ? { ...message, role: message.role || ROLE.AGENT, ...(messageId && !message.messageId ? { messageId } : {}) } : { role: ROLE.AGENT, parts: [{ text: '' }] });
    const effectiveMsgId = messageId || normalizedMsg.messageId || `msg_${crypto.randomBytes(6).toString('hex')}`;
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
    const normalizedState = normalizeTaskState(state);
    const effectiveArtifact = artifact || (normalizedState === TASK_STATE.COMPLETED
      ? { name: `${callerAgentId}-reply`, parts: normalizedMsg.parts }
      : null);
    const serialized = this.handleAgentReply(taskId, {
      state: normalizedState,
      message: { ...normalizedMsg, messageId: effectiveMsgId },
      artifact: effectiveArtifact,
      messageId: effectiveMsgId,
      metadataExtra: {
        ...(requestId ? { replyRequestId: requestId } : {})
      }
    });
    this.store.recordTaskAck(taskId, {
      ackState: normalizedState === TASK_STATE.COMPLETED ? 'completed' : 'failed',
      ackedBy: callerAgentId,
      note: 'replied'
    });
    const fresh = this.store.getTask(taskId);
    return this.store.serializeA2ATask(fresh || serialized);
  }

  /**
   * Honest cancellation semantics:
   * - `already_terminal`: task already completed/failed/rejected — do NOT overwrite state or claim clean cancel.
   * - `canceled_confirmed`: canceled before execution (queued/gated) OR target agent explicitly acknowledged cancel.
   * - `cancel_requested`: CancelTask delivered to an in-flight working agent (or HTTP POST in flight), no explicit confirmation received.
   */
  async cancelTask(taskId, reason = 'Canceled by caller') {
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
            agentAck = { confirmed: true, message: extractMessageText(decodedCancel.message) || reason };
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

    const cancelState = agentAck?.confirmed ? 'canceled_confirmed' : 'cancel_requested';
    this.store.updateTaskStatus(taskId, TASK_STATE.CANCELED, {
      message: {
        role: ROLE.AGENT,
        parts: [
          {
            text: agentAck?.confirmed
              ? `Canceled (confirmed by ${task.toAgent}): ${agentAck.message || reason}`
              : inFlightHttpPost
                ? `Cancel requested while initial HTTP dispatch to ${task.toAgent} was in flight; remote execution cannot be confirmed aborted.`
                : `Cancel requested on in-flight task (${reason}); target agent did not confirm abort before timeout.`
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
