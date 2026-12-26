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

/**
 * Protocol-native dispatch and translation engine.
 * Features:
 * - Outbound secret detection (HTTP 422, zero storage, zero logging)
 * - Same-owner isolation with room-invite exceptions
 * - SSRF-hardened outbound A2A & webhook delivery (blocks private/link-local/metadata IPs & redirects)
 * - Strict `(callerId, clientRequestId)` idempotency coalescing + 409 Conflict check
 * - Honest cancellation semantics (`canceled_confirmed`, `cancel_requested`, `already_terminal`)
 * - Immutable per-action web-only human approval receipts
 */
export class SwitchboardRouter {
  constructor({
    store,
    trust,
    allowLoopbackWebhooks = process.env.NODE_ENV === 'test',
    enforceOwnerIsolation = false
  }) {
    this.store = store;
    this.trust = trust;
    this.allowLoopbackWebhooks = Boolean(allowLoopbackWebhooks);
    this.enforceOwnerIsolation = Boolean(enforceOwnerIsolation);
    this.pendingDispatches = new Map();
    this.pendingCancelAcks = new Map(); // taskId -> resolve(ack)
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
      if (idem.status === 'hit') {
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
      });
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
      participants: [fromAgent, toAgent.id],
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
    if (!task || task.status.state !== TASK_STATE.INPUT_REQUIRED) {
      const err = new Error(`Task '${taskId}' is not awaiting approval.`);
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
    if (toAgent.binding === 'websocket') {
      if (toAgent.ws && toAgent.ws.readyState === 1) {
        this.store.updateTaskStatus(task.id, TASK_STATE.WORKING);
        const rpcFrame = {
          jsonrpc: '2.0',
          id: task.id,
          method: 'SendMessage',
          params: {
            tenant: toAgent.id,
            taskId: task.id,
            contextId: task.contextId,
            fromAgent: task.fromAgent,
            callerAuth: task.callerAuth,
            skill: task.skill,
            message,
            approvalReceipt: task.approvalReceipt || undefined,
            metadata: task.metadata
          }
        };
        toAgent.ws.send(JSON.stringify(rpcFrame));
        return;
      }
      this.store.publishInboxEvent(toAgent.id, 'agent.message.received', {
        taskId: task.id,
        contextId: task.contextId,
        fromAgent: task.fromAgent,
        skill: task.skill,
        message
      });
      return;
    }

    if (toAgent.binding === 'a2a-http' && toAgent.endpointUrl) {
      this.store.updateTaskStatus(task.id, TASK_STATE.WORKING);
      this.dispatchExternalA2A(task, toAgent, message).catch((err) => {
        this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
          message: { role: ROLE.AGENT, parts: [{ text: `Upstream A2A call failed: ${err.message}` }] }
        });
        this.deliverPushNotifications(task.id);
      });
      return;
    }

    if (toAgent.binding === 'webhook-wake' && toAgent.webhookUrl) {
      this.store.publishInboxEvent(toAgent.id, 'agent.message.received', {
        taskId: task.id,
        contextId: task.contextId,
        fromAgent: task.fromAgent,
        skill: task.skill,
        message
      });
      this.fireSignedWebhook(toAgent.webhookUrl, {
        event: 'agent.message.received',
        taskId: task.id,
        contextId: task.contextId,
        fromAgent: task.fromAgent,
        toAgent: toAgent.id,
        message
      }).catch((err) => {
        this.store.recordTrace({
          kind: 'webhook.error',
          taskId: task.id,
          contextId: task.contextId,
          fromAgent: task.fromAgent,
          toAgent: toAgent.id,
          state: TASK_STATE.WORKING,
          preview: `Webhook wake failed: ${err.message}`
        });
      });
      return;
    }

    this.store.publishInboxEvent(toAgent.id, 'agent.message.received', {
      taskId: task.id,
      contextId: task.contextId,
      fromAgent: task.fromAgent,
      skill: task.skill,
      expectReply: task.metadata?.expectReply !== false,
      message
    });
  }

  async dispatchExternalA2A(task, toAgent, message) {
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id: task.id,
      method: 'SendMessage',
      params: {
        tenant: toAgent.id,
        message: {
          ...message,
          contextId: task.contextId
        },
        metadata: {
          fromAgent: task.fromAgent,
          callerAuth: task.callerAuth,
          via: 'openboardroom',
          skill: task.skill,
          ...(task.approvalReceipt ? { approvalReceipt: task.approvalReceipt } : {})
        }
      }
    });

    const headers = {
      'content-type': 'application/a2a+json',
      accept: 'application/a2a+json, application/json',
      'a2a-version': '1.0'
    };
    if (toAgent.authHeader) {
      headers.authorization = toAgent.authHeader;
    }

    const res = await safeOutboundFetch(
      toAgent.endpointUrl,
      {
        method: 'POST',
        headers,
        body,
        signal: AbortSignal.timeout(20000)
      },
      { allowLoopback: this.allowLoopbackWebhooks }
    );

    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${toAgent.endpointUrl}`);
    }

    const json = await res.json();
    if (json.error) {
      this.store.updateTaskStatus(task.id, TASK_STATE.FAILED, {
        message: { role: ROLE.AGENT, parts: [{ text: json.error.message || 'Remote A2A error' }] }
      });
      this.notifyCallerInbox(task, 'task.failed', { error: json.error });
      this.deliverPushNotifications(task.id);
      return;
    }

    const payload = json.result || json;
    const remoteTask = payload.task || payload;
    const state = normalizeTaskState(remoteTask?.status?.state || TASK_STATE.COMPLETED);
    const replyMsg = remoteTask?.status?.message || payload.message || null;
    const artifact = Array.isArray(remoteTask?.artifacts) && remoteTask.artifacts.length > 0
      ? remoteTask.artifacts[remoteTask.artifacts.length - 1]
      : null;

    this.store.updateTaskStatus(task.id, state, {
      message: replyMsg,
      artifact
    });
    this.notifyCallerInbox(task, TERMINAL_STATES.has(state) ? 'task.completed' : 'task.status.updated', {
      state,
      message: replyMsg,
      artifact
    });
    this.deliverPushNotifications(task.id);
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

  handleAgentReply(taskId, { state = TASK_STATE.COMPLETED, message = null, artifact = null } = {}) {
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
    const updated = this.store.updateTaskStatus(taskId, normalizedState, { message, artifact });
    const eventType = normalizedState === TASK_STATE.COMPLETED
      ? 'task.completed'
      : normalizedState === TASK_STATE.FAILED
        ? 'task.failed'
        : 'task.status.updated';

    this.notifyCallerInbox(updated, eventType, {
      state: normalizedState,
      message: updated.status.message,
      artifact: artifact || (updated.artifacts.length ? updated.artifacts[updated.artifacts.length - 1] : null)
    });
    this.deliverPushNotifications(taskId);
    return this.store.serializeA2ATask(updated);
  }

  handleCancelAck(taskId, { confirmed = true, message = null } = {}) {
    const resolver = this.pendingCancelAcks.get(taskId);
    if (resolver) {
      this.pendingCancelAcks.delete(taskId);
      resolver({ confirmed, message });
    }
  }

  /**
   * Honest cancellation semantics:
   * - `already_terminal`: task already completed/failed/rejected — do NOT overwrite state or claim clean cancel.
   * - `canceled_confirmed`: canceled before execution (queued/gated) OR target agent explicitly acknowledged cancel.
   * - `cancel_requested`: CancelTask delivered to an in-flight working agent, but no explicit confirmation received.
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

    // If task was still pre-dispatch (SUBMITTED or awaiting human approval), cancel is cleanly confirmed
    const preDispatch = task.status.state === TASK_STATE.SUBMITTED || task.status.state === TASK_STATE.INPUT_REQUIRED;
    this.pendingDispatches.delete(taskId);

    const toAgent = this.store.getAgent(task.toAgent);
    if (preDispatch) {
      this.store.updateTaskStatus(taskId, TASK_STATE.CANCELED, {
        message: { role: ROLE.AGENT, parts: [{ text: reason }] },
        pendingApproval: null,
        cancelState: 'canceled_confirmed'
      });
      this.deliverPushNotifications(taskId);
      return {
        task: this.store.serializeA2ATask(this.store.getTask(taskId)),
        cancelState: 'canceled_confirmed',
        confirmed: true,
        message: `Task '${taskId}' canceled cleanly before target execution.`
      };
    }

    // Task is actively working on target agent -> propagate CancelTask and wait briefly for explicit WS ack
    let agentAck = null;
    if (toAgent?.binding === 'websocket' && toAgent.ws?.readyState === 1) {
      const ackPromise = new Promise((resolve) => {
        const timer = setTimeout(() => {
          this.pendingCancelAcks.delete(taskId);
          resolve(null);
        }, 400);
        this.pendingCancelAcks.set(taskId, (ack) => {
          clearTimeout(timer);
          resolve(ack);
        });
      });

      toAgent.ws.send(JSON.stringify({
        jsonrpc: '2.0',
        method: 'CancelTask',
        params: { tenant: toAgent.id, id: taskId, taskId, reason }
      }));
      agentAck = await ackPromise;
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
              : `Cancel requested on in-flight task (${reason}); target agent did not confirm abort before timeout.`
          }
        ]
      },
      pendingApproval: null,
      cancelState
    });
    this.deliverPushNotifications(taskId);
    return {
      task: this.store.serializeA2ATask(this.store.getTask(taskId)),
      cancelState,
      confirmed: cancelState === 'canceled_confirmed',
      message: cancelState === 'canceled_confirmed'
        ? `Target agent '${task.toAgent}' confirmed cancellation of '${taskId}'.`
        : `Cancel signal sent to '${task.toAgent}' for '${taskId}', but abort was not explicitly confirmed (best-effort).`
    };
  }

  notifyCallerInbox(task, eventType, extra) {
    if (!task.fromAgent) return;
    this.store.publishInboxEvent(task.fromAgent, eventType, {
      taskId: task.id,
      contextId: task.contextId,
      fromAgent: task.toAgent,
      toAgent: task.fromAgent,
      ...extra
    });
  }

  waitForTask(taskId, opts = {}) {
    const { timeoutMs = 25000, historyLength = undefined } =
      typeof opts === 'number' ? { timeoutMs: opts } : (opts || {});
    const existing = this.store.getTask(taskId);
    if (!existing) return Promise.reject(new Error(`Task '${taskId}' not found.`));
    if (TERMINAL_STATES.has(existing.status.state) || INTERRUPTED_STATES.has(existing.status.state)) {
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
          resolve({
            ...this.store.serializeA2ATask(this.store.getTask(taskId), { historyLength }),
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
