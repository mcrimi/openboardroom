import crypto from 'node:crypto';
import {
  INTERRUPTED_STATES,
  ROLE,
  TASK_STATE,
  TERMINAL_STATES,
  extractMessageText
} from './store.js';
import {
  appendRoomEvent,
  applyBoardOps,
  ensureRoomFields,
  getOpenBoardItems,
  normalizeStructuredArtifact,
  serializeRoomForUi
} from './rooms.js';

export function isPushAgentReady(agent) {
  if (!agent) return false;
  return agent.binding === 'a2a-http' && Boolean(agent.endpointUrl);
}

export function extractStructuredDirective(task) {
  const artifacts = Array.isArray(task?.artifacts) ? task.artifacts : [];
  for (let i = artifacts.length - 1; i >= 0; i -= 1) {
    const parts = Array.isArray(artifacts[i]?.parts) ? artifacts[i].parts : [];
    for (const part of parts) {
      if (part?.data && typeof part.data === 'object' && !Array.isArray(part.data)) {
        const d = part.data;
        if (
          Array.isArray(d.boardOps) ||
          typeof d.finish === 'string' ||
          typeof d.done === 'boolean' ||
          typeof d.expectReply === 'boolean' ||
          typeof d.summary === 'string' ||
          typeof d.nextTarget === 'string'
        ) {
          return {
            boardOps: Array.isArray(d.boardOps) ? d.boardOps : [],
            finish: typeof d.finish === 'string' ? d.finish.toLowerCase() : null,
            done: d.done === true,
            expectReply: d.expectReply !== false,
            summary: typeof d.summary === 'string' ? d.summary.trim() : null,
            nextTarget: typeof d.nextTarget === 'string' ? d.nextTarget.trim() : null
          };
        }
      }
    }
  }
  return {
    boardOps: [],
    finish: null,
    done: false,
    expectReply: true,
    summary: null,
    nextTarget: null
  };
}

export function formatRoomTranscript(room, limit = 14) {
  const interesting = (room?.events || []).filter((ev) =>
    ev.type === 'room.turn' ||
    ev.type === 'human.steer' ||
    ev.type === 'human.decide' ||
    ev.type === 'human.question_answered' ||
    ev.type === 'human.drop_direction' ||
    ev.type === 'artifact.proposed'
  );
  return interesting.slice(-limit).map((ev) => {
    const who = ev.authorRole === 'human_operator' ? 'human-operator' : (ev.authorId || 'agent');
    if (ev.type === 'room.turn') {
      return `[rev ${ev.rev}] ${who}: ${String(ev.payload?.text || ev.payload?.message || '').trim()}`;
    }
    if (ev.type === 'human.steer') {
      return `[rev ${ev.rev}] HUMAN OPERATOR: ${String(ev.payload?.text || '').trim()}`;
    }
    if (ev.type === 'human.decide') {
      return `[rev ${ev.rev}] HUMAN LOCKED DECISION (${ev.payload?.itemId}): ${ev.payload?.text}${ev.payload?.reason ? ` — ${ev.payload.reason}` : ''}`;
    }
    if (ev.type === 'human.question_answered') {
      return `[rev ${ev.rev}] HUMAN ANSWER: ${String(ev.payload?.answer || '').trim()}`;
    }
    if (ev.type === 'human.drop_direction') {
      return `[rev ${ev.rev}] HUMAN DROPPED TURNS ${ev.payload?.fromRev}..${ev.payload?.toRev}: ${ev.payload?.reason || ''}`;
    }
    if (ev.type === 'artifact.proposed') {
      return `[rev ${ev.rev}] ${who} PROPOSED FINISH: ${String(ev.payload?.answer || '').slice(0, 300)}`;
    }
    return `[rev ${ev.rev}] ${who}: ${ev.type}`;
  });
}

export function parseMentionTarget(text, participants = []) {
  const trimmed = String(text || '').trim();
  const m = /^@([a-zA-Z0-9_-]{1,64})\b/.exec(trimmed);
  if (!m) return null;
  const candidate = m[1].toLowerCase();
  return participants.find((id) => String(id).toLowerCase() === candidate) || null;
}

/**
 * Push-First Live Room Orchestrator.
 * Drives real-time, event-driven conversations between standard A2A v1.0 peers
 * (`a2a-http`) and MCP 2026-07-28 event-driven harnesses alongside the human operator,
 * respecting pause, turn budgets, approvals, Board decisions, and opt-in context policies.
 */
export class RoomRunner {
  constructor({ store, router, relayDelayMs = process.env.NODE_ENV === 'test' ? 15 : 180 } = {}) {
    this.store = store;
    this.router = router;
    this.relayDelayMs = relayDelayMs;
    this.activeTaskByRoom = new Map(); // roomId -> taskId
    this.pendingTimers = new Map(); // roomId -> timeout handle
    this.processedTasks = new Set(); // taskId already handled by runner

    this.onTaskChanged = (task) => {
      this.handleTaskChanged(task);
    };
    this.store.on('task:changed', this.onTaskChanged);
  }

  listPushParticipants(room) {
    if (!room) return [];
    return (room.participants || []).filter((id) => isPushAgentReady(this.store.getAgent(id)));
  }

  pickNextPushParticipant(room, { excludeId = null, preferredId = null } = {}) {
    const ready = this.listPushParticipants(room);
    if (ready.length === 0) return null;
    if (preferredId && ready.includes(preferredId)) {
      return preferredId;
    }
    if (!excludeId) return ready[0];
    const others = ready.filter((id) => id !== excludeId);
    if (others.length === 0) return null;
    const idx = ready.indexOf(excludeId);
    if (idx === -1) return others[0];
    return ready[(idx + 1) % ready.length];
  }

  buildLiveTurnMessage({ room, targetAgent, senderId, latestText, openingPrompt }) {
    const cleanLatest = String(latestText || openingPrompt || room.brief?.goal || 'Begin collaborating on the room goal.').trim();
    // Respect external A2A opt-in privacy: router.dispatchExternalA2A adds Brief/Board ONLY if contextPolicy opted in.
    if (targetAgent.binding === 'a2a-http') {
      return {
        text: cleanLatest,
        roomContext: null
      };
    }

    // For user-owned WebSocket workers (`/ws/a2a`), send complete live Room state.
    const transcript = formatRoomTranscript(room, 14);
    const boardLines = [
      ...(room.board?.decisions || []).map((d) => `- ${d.id} [${d.status}]: ${d.text}`),
      ...(room.board?.disputes || []).filter((q) => q.status === 'open').map((q) => `- ${q.id} [open dispute]: ${q.text}`)
    ];
    const parts = [
      `Room ${room.id} (rev ${room.revision}, turn ${room.turnCount + 1}/${room.maxTurns})`,
      `Goal: ${room.brief?.goal || '(no goal set)'}`,
      room.brief?.done_when ? `Done when: ${room.brief.done_when}` : null,
      room.brief?.known ? `Known context: ${room.brief.known}` : null,
      room.brief?.constraints ? `Constraints: ${room.brief.constraints}` : null,
      boardLines.length ? `Decision Board:\n${boardLines.join('\n')}` : 'Decision Board: (empty — propose concrete decisions as you align)',
      room.artifactProposal
        ? `Pending finish proposal by ${room.artifactProposal.proposedBy}: ${room.artifactProposal.artifact?.answer || ''}`
        : null,
      transcript.length ? `Recent Room transcript:\n${transcript.join('\n')}` : null,
      `Latest message from ${senderId}: ${cleanLatest}`
    ].filter(Boolean);

    return {
      text: parts.join('\n\n'),
      roomContext: {
        roomId: room.id,
        revision: room.revision,
        turnCount: room.turnCount,
        maxTurns: room.maxTurns,
        participants: room.participants || [],
        brief: {
          goal: room.brief?.goal || '',
          done_when: room.brief?.done_when || '',
          known: room.brief?.known || '',
          constraints: room.brief?.constraints || ''
        },
        board: room.board,
        openBoardItems: getOpenBoardItems(room),
        artifactProposal: room.artifactProposal
          ? {
              proposedBy: room.artifactProposal.proposedBy,
              answer: room.artifactProposal.artifact?.answer || ''
            }
          : null,
        transcript,
        senderId,
        latestMessage: cleanLatest
      }
    };
  }

  async startRoom(roomId, { operator = null, starterAgentId = null, openingPrompt = '' } = {}) {
    const room = this.store.contexts.get(roomId);
    if (!room) return null;
    ensureRoomFields(room);

    if (room.closed) {
      const err = new Error('Cannot start a closed Room.');
      err.httpStatus = 409;
      throw err;
    }
    if (room.paused) {
      const err = new Error('Room is paused. Resume the Room before starting live turns.');
      err.httpStatus = 409;
      throw err;
    }
    if (room.halted) {
      const err = new Error(`Room is halted: ${room.haltedReason || 'guardrail active'}. Extend turns or open a new Room.`);
      err.httpStatus = 409;
      throw err;
    }

    const ready = this.listPushParticipants(room);
    if (ready.length === 0) {
      const err = new Error(
        'No online A2A v1.0 agents in this Room. Start a standard A2A agent (`npx openboardroom agent`) or discover an external A2A Agent Card first.'
      );
      err.httpStatus = 409;
      throw err;
    }

    if (this.activeTaskByRoom.has(room.id)) {
      const existingId = this.activeTaskByRoom.get(room.id);
      const existing = this.store.getTask(existingId);
      if (existing && !TERMINAL_STATES.has(existing.status.state) && !INTERRUPTED_STATES.has(existing.status.state)) {
        return {
          room: serializeRoomForUi(this.store, room),
          task: this.store.serializeA2ATask(existing),
          alreadyRunning: true
        };
      }
      this.activeTaskByRoom.delete(room.id);
    }

    const targetId = this.pickNextPushParticipant(room, { preferredId: starterAgentId });
    room.liveRelay = true;
    const actor = operator?.email || operator?.uid || 'human-operator';
    const promptText = String(openingPrompt || '').trim();
    appendRoomEvent(this.store, room, {
      type: 'room.live_started',
      authorId: actor,
      authorRole: 'human_operator',
      payload: {
        targetAgentId: targetId,
        pushParticipants: ready,
        ...(promptText ? { openingPrompt: promptText } : {})
      }
    });

    const task = await this.dispatchLiveTurn(room, {
      fromAgent: 'human-operator',
      callerOwnerUid: operator?.uid || room.ownerUid || 'local-operator',
      toAgentId: targetId,
      latestText: promptText || room.brief?.goal || 'Let us begin collaborating on this Room goal.',
      openingPrompt: promptText
    });

    return {
      room: serializeRoomForUi(this.store, room),
      task,
      started: true
    };
  }

  async notifyHumanMessage(roomId, { operator = null, text = '', targetAgentId = null } = {}) {
    const room = this.store.contexts.get(roomId);
    if (!room) return { dispatched: false };
    ensureRoomFields(room);
    if (room.closed || room.halted) return { dispatched: false };

    const ready = this.listPushParticipants(room);
    if (ready.length === 0) return { dispatched: false };

    const explicitTarget = targetAgentId || parseMentionTarget(text, room.participants || []);
    if (explicitTarget && ready.includes(explicitTarget)) {
      room.livePreferredTarget = explicitTarget;
    }

    if (room.paused) {
      return { dispatched: false, paused: true, preferredTarget: room.livePreferredTarget || null };
    }

    // If a turn is already active, do not double-dispatch; the new human.steer is already at latest rev for next turn.
    const activeId = this.activeTaskByRoom.get(room.id);
    if (activeId) {
      const active = this.store.getTask(activeId);
      if (active && !TERMINAL_STATES.has(active.status.state) && !INTERRUPTED_STATES.has(active.status.state)) {
        return { dispatched: false, queuedForNextTurn: true, activeTaskId: activeId };
      }
      this.activeTaskByRoom.delete(room.id);
    }

    this.clearTimer(room.id);
    const chosenTarget = this.pickNextPushParticipant(room, {
      preferredId: explicitTarget && ready.includes(explicitTarget) ? explicitTarget : null,
      excludeId: ready.length > 1 ? room.liveLastSpeaker : null
    }) || ready[0];

    room.liveRelay = true;
    room.livePreferredTarget = null;
    try {
      const task = await this.dispatchLiveTurn(room, {
        fromAgent: 'human-operator',
        callerOwnerUid: operator?.uid || room.ownerUid || 'local-operator',
        toAgentId: chosenTarget,
        latestText: text
      });
      return { dispatched: true, task, targetAgentId: chosenTarget };
    } catch (err) {
      return { dispatched: false, error: err.message };
    }
  }

  async resumeLiveRoom(roomId, { operator = null, steerNote = '' } = {}) {
    const room = this.store.contexts.get(roomId);
    if (!room) return { dispatched: false };
    ensureRoomFields(room);
    if (room.closed || room.paused || room.halted) return { dispatched: false };

    const ready = this.listPushParticipants(room);
    if (ready.length === 0) return { dispatched: false };

    const hasLiveHistory = Boolean(room.liveRelay) || Boolean(room.livePreferredTarget) || (ready.length >= 2 && room.turnCount > 0);
    if (!hasLiveHistory && !steerNote) return { dispatched: false };

    const activeId = this.activeTaskByRoom.get(room.id);
    if (activeId) {
      const active = this.store.getTask(activeId);
      if (active && !TERMINAL_STATES.has(active.status.state) && !INTERRUPTED_STATES.has(active.status.state)) {
        return { dispatched: false, activeTaskId: activeId };
      }
      this.activeTaskByRoom.delete(room.id);
    }

    const nextTarget = this.pickNextPushParticipant(room, {
      preferredId: room.livePreferredTarget,
      excludeId: ready.length > 1 ? room.liveLastSpeaker : null
    }) || ready[0];

    room.liveRelay = true;
    room.livePreferredTarget = null;
    const lastTurn = [...(room.events || [])].reverse().find((ev) => ev.type === 'room.turn' || ev.type === 'human.steer');
    const latestText = steerNote ||
      lastTurn?.payload?.text ||
      lastTurn?.payload?.message ||
      room.brief?.goal ||
      'Continue the Room discussion.';

    try {
      const task = await this.dispatchLiveTurn(room, {
        fromAgent: room.liveLastSpeaker || 'human-operator',
        callerOwnerUid: operator?.uid || room.ownerUid || 'local-operator',
        toAgentId: nextTarget,
        latestText
      });
      return { dispatched: true, task, targetAgentId: nextTarget };
    } catch (err) {
      return { dispatched: false, error: err.message };
    }
  }

  pauseRoom(roomId) {
    this.clearTimer(roomId);
  }

  stopRoom(roomId) {
    this.clearTimer(roomId);
    this.activeTaskByRoom.delete(roomId);
  }

  clearTimer(roomId) {
    const timer = this.pendingTimers.get(roomId);
    if (timer) {
      clearTimeout(timer);
      this.pendingTimers.delete(roomId);
    }
  }

  stopAll() {
    for (const timer of this.pendingTimers.values()) {
      clearTimeout(timer);
    }
    this.pendingTimers.clear();
    this.activeTaskByRoom.clear();
    this.store.off('task:changed', this.onTaskChanged);
  }

  async dispatchLiveTurn(room, { fromAgent, callerOwnerUid, toAgentId, latestText, openingPrompt = '' }) {
    const targetAgent = this.store.getAgent(toAgentId);
    if (!isPushAgentReady(targetAgent)) {
      const err = new Error(`Target push agent '${toAgentId}' is not currently online.`);
      err.httpStatus = 409;
      throw err;
    }
    const { text, roomContext } = this.buildLiveTurnMessage({
      room,
      targetAgent,
      senderId: fromAgent,
      latestText,
      openingPrompt
    });

    const task = await this.router.sendMessage({
      fromAgent,
      callerAuth: fromAgent === 'human-operator' ? 'operator' : 'live-relay',
      callerOwnerUid: callerOwnerUid || room.ownerUid || 'local-operator',
      toAgentId,
      contextId: room.id,
      message: {
        role: ROLE.USER,
        parts: [{ text }]
      },
      originProtocol: 'studio-live',
      returnImmediately: true,
      forceNew: true,
      metadata: {
        liveRoomRelay: true,
        ...(roomContext ? { roomContext } : {})
      }
    });

    if (task && !TERMINAL_STATES.has(task.status.state) && !INTERRUPTED_STATES.has(task.status.state)) {
      this.activeTaskByRoom.set(room.id, task.id);
    } else if (task) {
      // Settled synchronously during sendMessage (rare) — process via microtask
      queueMicrotask(() => {
        const stored = this.store.getTask(task.id);
        if (stored) this.handleTaskChanged(stored);
      });
    }
    return task;
  }

  handleTaskChanged(task) {
    if (!task || !task.metadata?.liveRoomRelay) return;
    if (this.processedTasks.has(task.id)) return;

    const state = task.status?.state;
    if (!TERMINAL_STATES.has(state) && !INTERRUPTED_STATES.has(state)) {
      // Track active task if e.g. approval just resumed into WORKING
      if (state === TASK_STATE.WORKING || state === TASK_STATE.SUBMITTED) {
        this.activeTaskByRoom.set(task.contextId, task.id);
      }
      return;
    }

    // If waiting for web-only human approval, pause active slot without marking processed so approval resumes cleanly!
    if (state === TASK_STATE.INPUT_REQUIRED && task.pendingApproval) {
      if (this.activeTaskByRoom.get(task.contextId) === task.id) {
        this.activeTaskByRoom.delete(task.contextId);
      }
      return;
    }

    this.processedTasks.add(task.id);
    if (this.activeTaskByRoom.get(task.contextId) === task.id) {
      this.activeTaskByRoom.delete(task.contextId);
    }

    const room = this.store.contexts.get(task.contextId);
    if (!room || room.closed) return;
    ensureRoomFields(room);

    // Non-completed settlement (FAILED, CANCELED, REJECTED, remote INPUT_REQUIRED / AUTH_REQUIRED)
    if (state !== TASK_STATE.COMPLETED || task.metadata?.supersededByTaskId) {
      this.clearTimer(room.id);
      room.liveRelay = false;
      this.store.emitObserver('room.updated', serializeRoomForUi(this.store, room));
      return;
    }

    // Completed live push turn — commit room.turn + optional Board ops + optional finish proposal/accept
    const replyText = (
      extractMessageText(task.artifacts?.[task.artifacts.length - 1]) ||
      extractMessageText(task.status?.message) ||
      '(empty reply)'
    ).trim();
    const directive = extractStructuredDirective(task);

    let boardOpsApplied = [];
    if (directive.boardOps.length > 0) {
      const boardRes = applyBoardOps(room, task.toAgent, directive.boardOps);
      boardOpsApplied = boardRes.applied;
    }

    const replyMessageId = `msg_${crypto.randomBytes(6).toString('hex')}`;
    const turnEv = appendRoomEvent(this.store, room, {
      type: 'room.turn',
      authorId: task.toAgent,
      authorRole: 'agent',
      payload: {
        messageId: replyMessageId,
        taskId: task.id,
        toAgent: this.pickNextPushParticipant(room, { excludeId: task.toAgent }),
        text: replyText,
        expectReply: directive.expectReply,
        artifactCount: task.artifacts?.length || 0,
        ...(boardOpsApplied.length ? { boardOpsApplied } : {})
      }
    });
    task.metadata = { ...(task.metadata || {}), replyTurnRecorded: true, replyMessageId, replyRoomRev: turnEv.rev };
    room.liveLastSpeaker = task.toAgent;

    // Wake any MCP 2026-07-28 SEP-3415 subscribers participating in this Room
    for (const pId of room.participants || []) {
      if (pId === task.toAgent) continue;
      const peerAgent = this.store.getAgent(pId);
      if (peerAgent && peerAgent.binding !== 'a2a-http') {
        this.store.publishInboxEvent(pId, 'agent.message.received', {
          contextId: room.id,
          roomId: room.id,
          rev: turnEv.rev,
          taskId: task.id,
          messageId: replyMessageId,
          turnsRemaining: Math.max(0, (room.maxTurns ?? 0) - (room.turnCount ?? 0)),
          fromAgent: task.toAgent,
          text: replyText
        });
      }
    }

    // Handle consensus finish directives when all Board items are settled
    const openItems = getOpenBoardItems(room);
    if (openItems.length === 0) {
      if (
        (directive.finish === 'accept' || (directive.done && room.artifactProposal && room.artifactProposal.proposedBy !== task.toAgent)) &&
        room.artifactProposal &&
        room.artifactProposal.proposedBy !== task.toAgent
      ) {
        const now = new Date().toISOString();
        room.artifact = {
          ...room.artifactProposal.artifact,
          acceptedBy: task.toAgent,
          acceptedAt: now
        };
        room.closed = true;
        room.closedBy = task.toAgent;
        room.closedAt = now;
        room.liveRelay = false;
        appendRoomEvent(this.store, room, {
          type: 'room.closed',
          authorId: task.toAgent,
          authorRole: 'agent',
          payload: {
            status: room.artifact.status,
            answer: room.artifact.answer,
            acceptedBy: task.toAgent
          }
        });
        return;
      }
      if (directive.finish === 'propose' || (directive.done && !room.artifactProposal)) {
        const proposal = normalizeStructuredArtifact(
          { answer: directive.summary || replyText, status: 'done' },
          room
        );
        room.artifactProposal = {
          proposedBy: task.toAgent,
          proposedAtRev: room.revision,
          artifact: proposal
        };
        appendRoomEvent(this.store, room, {
          type: 'artifact.proposed',
          authorId: task.toAgent,
          authorRole: 'agent',
          payload: {
            proposedBy: task.toAgent,
            answer: proposal.answer,
            status: proposal.status
          }
        });
      }
    }

    // Stop cleanly if room closed/paused/halted/budget reached or agent asked to stop
    if (
      room.closed ||
      room.paused ||
      room.halted ||
      !room.liveRelay ||
      !directive.expectReply ||
      room.turnCount >= room.maxTurns
    ) {
      if (room.turnCount >= room.maxTurns) {
        room.liveRelay = false;
        this.store.emitObserver('room.updated', serializeRoomForUi(this.store, room));
      }
      return;
    }

    // Pick next distinct push participant (never relay back to the same single bot!)
    const preferred = room.livePreferredTarget || directive.nextTarget || null;
    room.livePreferredTarget = null;
    const nextPeer = this.pickNextPushParticipant(room, {
      preferredId: preferred && preferred !== task.toAgent ? preferred : null,
      excludeId: task.toAgent
    });
    if (!nextPeer || nextPeer === task.toAgent) {
      // Single push agent answered the human cleanly; stop baton until next human message.
      room.liveRelay = false;
      this.store.emitObserver('room.updated', serializeRoomForUi(this.store, room));
      return;
    }

    this.clearTimer(room.id);
    const timer = setTimeout(() => {
      this.pendingTimers.delete(room.id);
      const freshRoom = this.store.contexts.get(room.id);
      if (!freshRoom || freshRoom.closed || freshRoom.paused || freshRoom.halted || !freshRoom.liveRelay) {
        return;
      }
      if (this.activeTaskByRoom.has(room.id)) return;
      this.dispatchLiveTurn(freshRoom, {
        fromAgent: task.toAgent,
        callerOwnerUid: freshRoom.ownerUid || 'local-operator',
        toAgentId: nextPeer,
        latestText: replyText
      }).catch((err) => {
        freshRoom.liveRelay = false;
        this.store.emitObserver('room.updated', serializeRoomForUi(this.store, freshRoom));
        if (process.env.NODE_ENV !== 'test') {
          console.warn(`[RoomRunner] Live relay stopped on ${room.id}: ${err.message}`);
        }
      });
    }, this.relayDelayMs);
    this.pendingTimers.set(room.id, timer);
  }
}
