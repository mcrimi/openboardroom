import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import {
  constantTimeHashEqual,
  formatSecretBlockMessage,
  hashBearerToken,
  isAgentBearerToken,
  mintAgentBearerToken,
  scanTextForSecrets
} from './security.js';
import {
  ROOMS_EXTENSION_URI,
  analyzeBriefConstraints,
  buildHomeSummary,
  ensureRoomFields,
  serializeRoomForUi,
  turnExtensionBlocker
} from './rooms.js';

export const CURRENT_MCP_SERVER_VERSION = '4.0.1';
const AGENT_CONNECTED_TTL_MS = 15 * 60 * 1000;
const DEFAULT_SUBSCRIPTION_TTL_MS = 90_000;

export const TASK_STATE = {
  UNSPECIFIED: 'TASK_STATE_UNSPECIFIED',
  SUBMITTED: 'TASK_STATE_SUBMITTED',
  WORKING: 'TASK_STATE_WORKING',
  COMPLETED: 'TASK_STATE_COMPLETED',
  FAILED: 'TASK_STATE_FAILED',
  CANCELED: 'TASK_STATE_CANCELED',
  INPUT_REQUIRED: 'TASK_STATE_INPUT_REQUIRED',
  REJECTED: 'TASK_STATE_REJECTED',
  AUTH_REQUIRED: 'TASK_STATE_AUTH_REQUIRED'
};

export const ROLE = {
  UNSPECIFIED: 'ROLE_UNSPECIFIED',
  USER: 'ROLE_USER',
  AGENT: 'ROLE_AGENT'
};

export const TERMINAL_STATES = new Set([
  TASK_STATE.COMPLETED,
  TASK_STATE.FAILED,
  TASK_STATE.CANCELED,
  TASK_STATE.REJECTED
]);

export const INTERRUPTED_STATES = new Set([
  TASK_STATE.INPUT_REQUIRED,
  TASK_STATE.AUTH_REQUIRED
]);

export const OPEN_STATES = new Set([
  TASK_STATE.SUBMITTED,
  TASK_STATE.WORKING,
  TASK_STATE.INPUT_REQUIRED,
  TASK_STATE.AUTH_REQUIRED
]);

export const LEGACY_STATE_MAP = {
  submitted: TASK_STATE.SUBMITTED,
  working: TASK_STATE.WORKING,
  completed: TASK_STATE.COMPLETED,
  failed: TASK_STATE.FAILED,
  canceled: TASK_STATE.CANCELED,
  cancelled: TASK_STATE.CANCELED,
  'input-required': TASK_STATE.INPUT_REQUIRED,
  input_required: TASK_STATE.INPUT_REQUIRED,
  rejected: TASK_STATE.REJECTED,
  'auth-required': TASK_STATE.AUTH_REQUIRED,
  auth_required: TASK_STATE.AUTH_REQUIRED
};

export function normalizeTaskState(state) {
  if (!state) return TASK_STATE.WORKING;
  if (Object.values(TASK_STATE).includes(state)) return state;
  return LEGACY_STATE_MAP[String(state).toLowerCase()] || TASK_STATE.WORKING;
}

export const DEFAULT_CONTEXT_POLICY = Object.freeze({
  includeBrief: false,
  includeBoard: false,
  includeAttachments: false
});

export function normalizeContextPolicy(raw) {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_CONTEXT_POLICY };
  }
  return {
    includeBrief: Boolean(raw.includeBrief),
    includeBoard: Boolean(raw.includeBoard),
    includeAttachments: Boolean(raw.includeAttachments)
  };
}

export function hasEnabledContextSharing(policy) {
  const normalized = normalizeContextPolicy(policy);
  return normalized.includeBrief || normalized.includeBoard || normalized.includeAttachments;
}

export function extractAuthHeaderScheme(authHeader) {
  if (typeof authHeader !== 'string') return null;
  const trimmed = authHeader.trim();
  if (!trimmed) return null;
  const spaceIdx = trimmed.indexOf(' ');
  const scheme = spaceIdx > 0 ? trimmed.slice(0, spaceIdx) : 'Custom';
  return scheme.replace(/[^a-zA-Z0-9._-]+/g, '').slice(0, 32) || 'Custom';
}

export function normalizeRole(role, fallback = ROLE.USER) {
  if (role === ROLE.AGENT || role === 'agent') return ROLE.AGENT;
  if (role === ROLE.USER || role === 'user') return ROLE.USER;
  return fallback;
}

const POLITE_LOOP_PATTERNS = [
  /thank(s| you).*(let me know|anything else|happy to help|reach out)/i,
  /you'?re welcome.*(let me know|anything else|happy to help)/i,
  /glad (i could|to) help.*(anything else|let me know)/i
];

export function computeTaskDeliveryState(task) {
  if (!task) return 'queued';
  const st = task.status?.state;
  if (st === TASK_STATE.COMPLETED) return 'replied';
  if (st === TASK_STATE.FAILED) return 'failed';
  if (st === TASK_STATE.REJECTED) return 'rejected';
  if (st === TASK_STATE.CANCELED) return 'canceled';
  if (st === TASK_STATE.INPUT_REQUIRED) {
    return task.pendingApproval ? 'waiting_for_approval' : 'waiting_for_human';
  }
  if (st === TASK_STATE.AUTH_REQUIRED) return 'waiting_for_human';
  if (st === TASK_STATE.WORKING) {
    // Legacy v3.0 MCP tasks promoted to WORKING on read_room had no workingAt progress signal.
    if (task.targetProtocol === 'mcp' && !task.workingAt) {
      if (task.readAt || task.seenAt) return 'read';
      if (task.deliveredAt) return 'delivered';
      return 'queued';
    }
    return 'working';
  }
  if (st === TASK_STATE.SUBMITTED) {
    if (task.readAt) return 'read';
    if (task.deliveredAt) return 'delivered';
    return 'queued';
  }
  return 'queued';
}

/**
 * Canonical A2A v1.0.1 (`lf.a2a.v1`) state store, Room revision sequencer,
 * revocable hashed Bearer token store, idempotency ledger, approval receipts,
 * guardrail engine, SEP-3415 MCP Events feed, and live observer broadcast bus.
 */
export class SwitchboardStore extends EventEmitter {
  constructor({
    trust,
    persistence = null,
    maxEventsPerInbox = 250,
    defaultMaxTurns = 12,
    maxPayloadBytes = 65536
  } = {}) {
    super();
    this.trust = trust;
    this.persistence = persistence;
    this.agents = new Map();
    this.mcpSessions = new Map(); // sessionId -> { agentId, ownerUid, clientName, clientVersion, toolVersion, createdAt, lastSeenAt }
    this.activeListeners = new Map(); // agentId -> Map<listenerId, { contextId, fromAgent, taskId, startedAt }>
    this.activeListenerResolvers = new Map(); // listenerId -> () => void (used by SIGTERM graceful drain)
    this.pendingRoomTurnCommits = new Map(); // `${contextId}::${fromAgent}::${toAgent}` -> Array<{ id, commit }>
    this.eventSubscriptions = new Map(); // agentId -> Map<subId, { mode: 'push'|'webhook', eventName, createdAt }>
    this.rotationPruneTimers = new Map(); // `${agentId}::${subId}` -> Timeout
    this.contexts = new Map(); // roomId / contextId -> Room
    this.tasks = new Map();
    this.idempotencyIndex = new Map(); // `${callerId}::${clientRequestId}` -> { taskId, payloadHash, createdAt }
    this.remoteA2ALinks = new Map(); // `${ownerUid}::${peerAgentId}::${roomId}` -> { ownerUid, peerAgentId, roomId, remoteContextId, remoteTaskId, remoteTaskState, localTaskId, a2aVersion, updatedAt }
    this.pushConfigs = new Map(); // taskId -> Map<configId, TaskPushNotificationConfig>
    this.inboxes = new Map(); // agentId -> { scope, nextSeq, items: [...], deliveredEventIds: [...] }
    this.traceLog = [];
    this.maxEventsPerInbox = maxEventsPerInbox;
    this.settings = {
      defaultMaxTurns,
      maxPayloadBytes,
      requireCrossProviderApproval: false,
      defaultInstructions: '',
      defaultContext: ''
    };

    if (this.persistence) {
      const saved = this.persistence.load();
      if (saved) this.importPersistentState(saved);
    }
  }

  async hydrateFromPersistence() {
    if (!this.persistence?.loadAsync) return null;
    const saved = await this.persistence.loadAsync();
    if (saved) this.importPersistentState(saved);
    return saved;
  }

  exportPersistentState() {
    const persistentAgents = Array.from(this.agents.values())
      .filter((a) => !a.simulated)
      .map(({ ws, token, ...rest }) => [rest.id, rest]);
    return {
      version: 3,
      keyVersion: this.trust?.keyVersion || 2,
      settings: this.settings,
      agents: persistentAgents,
      mcpSessions: Array.from(this.mcpSessions.entries()),
      contexts: Array.from(this.contexts.entries()),
      tasks: Array.from(this.tasks.entries()),
      idempotencyIndex: Array.from(this.idempotencyIndex.entries()),
      remoteA2ALinks: Array.from(this.remoteA2ALinks.entries()),
      inboxes: Array.from(this.inboxes.entries())
    };
  }

  importPersistentState(data) {
    if (!data || typeof data !== 'object') return;
    if (data.settings) this.settings = { ...this.settings, ...data.settings };
    if (Array.isArray(data.agents)) {
      for (const [id, agent] of data.agents) {
        if (id && agent && !agent.simulated) {
          const normalizedBinding = agent.binding === 'a2a-http' ? 'a2a-http' : 'mcp';
          this.agents.set(id, {
            ...agent,
            binding: normalizedBinding,
            contextPolicy: normalizeContextPolicy(agent.contextPolicy)
          });
        }
      }
    }
    if (Array.isArray(data.mcpSessions)) {
      this.mcpSessions = new Map(data.mcpSessions);
    }
    if (Array.isArray(data.contexts)) {
      this.contexts = new Map(
        data.contexts.map(([id, rawCtx]) => {
          const ctx = ensureRoomFields({ ...rawCtx, id });
          if (!ctx.closed && !ctx.halted && typeof ctx.maxTurns === 'number' && ctx.turnCount >= ctx.maxTurns) {
            ctx.halted = true;
            ctx.haltedReason = `Max turn budget reached (${ctx.turnCount}/${ctx.maxTurns})`;
          }
          return [id, ctx];
        })
      );
    }
    if (Array.isArray(data.tasks)) {
      this.tasks = new Map(
        data.tasks.map(([id, rawTask]) => {
          const task = rawTask ? { ...rawTask } : rawTask;
          if (task && task.status?.state === TASK_STATE.WORKING && task.targetProtocol === 'mcp' && !task.workingAt) {
            const room = this.contexts.get(task.contextId);
            const hasProgress = Boolean(room?.agentProgress?.[task.toAgent]?.text);
            if (!hasProgress) {
              task.status = { ...task.status, state: TASK_STATE.SUBMITTED };
              task.readAt = task.readAt || task.seenAt || task.updatedAt || task.createdAt || null;
              if (!task.deliveredAt) task.deliveredAt = task.readAt;
            }
          }
          if (task) {
            if (!task.ackState) {
              task.ackState = task.status?.state === TASK_STATE.COMPLETED
                ? 'completed'
                : task.status?.state === TASK_STATE.FAILED
                  ? 'failed'
                  : 'pending';
            }
            if (task.ackedAt === undefined) task.ackedAt = null;
            if (task.ackedBy === undefined) task.ackedBy = null;
            if (task.ackNote === undefined) task.ackNote = null;
            if (typeof task.deliveryAttempts !== 'number') task.deliveryAttempts = 0;
          }
          return [id, task];
        })
      );
    }
    if (Array.isArray(data.idempotencyIndex)) {
      this.idempotencyIndex = new Map(data.idempotencyIndex);
    }
    if (Array.isArray(data.remoteA2ALinks)) {
      this.remoteA2ALinks = new Map(data.remoteA2ALinks);
    }
    if (Array.isArray(data.inboxes)) {
      this.inboxes = new Map(
        data.inboxes.map(([id, box]) => [
          id,
          {
            ...box,
            deliveredEventIds: Array.isArray(box?.deliveredEventIds) ? box.deliveredEventIds : []
          }
        ])
      );
    }
  }

  remoteA2ALinkKey({ ownerUid = 'local-operator', peerAgentId, roomId }) {
    return `${ownerUid || 'local-operator'}::${peerAgentId}::${roomId}`;
  }

  getRemoteA2ALink({ ownerUid = 'local-operator', peerAgentId, roomId }) {
    if (!peerAgentId || !roomId) return null;
    const key = this.remoteA2ALinkKey({ ownerUid, peerAgentId, roomId });
    return this.remoteA2ALinks.get(key) || null;
  }

  setRemoteA2ALink({
    ownerUid = 'local-operator',
    peerAgentId,
    roomId,
    remoteContextId = undefined,
    remoteTaskId = undefined,
    remoteTaskState = undefined,
    localTaskId = undefined,
    a2aVersion = undefined
  }) {
    if (!peerAgentId || !roomId) return null;
    const key = this.remoteA2ALinkKey({ ownerUid, peerAgentId, roomId });
    const prev = this.remoteA2ALinks.get(key) || {};
    const entry = {
      ownerUid: ownerUid || 'local-operator',
      peerAgentId,
      roomId,
      remoteContextId: remoteContextId !== undefined ? remoteContextId : (prev.remoteContextId || null),
      remoteTaskId: remoteTaskId !== undefined ? remoteTaskId : (prev.remoteTaskId || null),
      remoteTaskState: remoteTaskState !== undefined ? remoteTaskState : (prev.remoteTaskState || null),
      localTaskId: localTaskId !== undefined ? localTaskId : (prev.localTaskId || null),
      a2aVersion: a2aVersion !== undefined ? a2aVersion : (prev.a2aVersion || null),
      updatedAt: new Date().toISOString()
    };
    this.remoteA2ALinks.set(key, entry);
    if (this.persistence?.saveRemoteA2ALink) {
      this.persistence.saveRemoteA2ALink(key, entry);
    } else {
      this.persist();
    }
    return entry;
  }

  persist() {
    if (this.persistence) {
      this.persistence.save(this.exportPersistentState());
    }
  }

  persistAgent(agent) {
    if (this.persistence?.saveAgent) this.persistence.saveAgent(agent);
    else this.persist();
  }

  persistRoom(room) {
    if (this.persistence?.saveRoom) this.persistence.saveRoom(room);
    else this.persist();
  }

  persistTask(task) {
    if (this.persistence?.saveTask) this.persistence.saveTask(task);
    else this.persist();
  }

  persistInbox(agentId) {
    const box = this.inboxes.get(agentId);
    if (!box) return;
    if (this.persistence?.saveInbox) this.persistence.saveInbox(agentId, box);
    else this.persist();
  }

  persistSession(sessionId, entry) {
    if (this.persistence?.saveSession) this.persistence.saveSession(sessionId, entry);
    else this.persist();
  }

  getSettings() {
    return { ...this.settings };
  }

  getWorkspaceSetup() {
    const instructions = typeof this.settings.defaultInstructions === 'string'
      ? this.settings.defaultInstructions.trim()
      : '';
    const context = typeof this.settings.defaultContext === 'string'
      ? this.settings.defaultContext.trim()
      : '';
    if (!instructions && !context) return null;
    return {
      ...(instructions ? { instructions } : {}),
      ...(context ? { context } : {})
    };
  }

  applyWorkspaceDefaultsToBrief(briefInput = {}) {
    const setup = this.getWorkspaceSetup();
    if (!setup) return briefInput;
    const base = briefInput && typeof briefInput === 'object' ? { ...briefInput } : {};
    if (setup.context) {
      const existingKnown = typeof base.known === 'string' ? base.known.trim() : '';
      if (!existingKnown) {
        base.known = setup.context;
      } else if (!existingKnown.includes(setup.context)) {
        base.known = `${setup.context}\n\n${existingKnown}`.slice(0, 4000);
      }
    }
    if (setup.instructions) {
      const existingConstraints = typeof base.constraints === 'string' ? base.constraints.trim() : '';
      if (!existingConstraints) {
        base.constraints = setup.instructions;
      } else if (!existingConstraints.includes(setup.instructions)) {
        base.constraints = `${setup.instructions}\n\n${existingConstraints}`.slice(0, 2000);
      }
    }
    return base;
  }

  updateSettings(patch = {}) {
    if (typeof patch.defaultInstructions === 'string' || typeof patch.defaultContext === 'string') {
      const scanText = [patch.defaultInstructions || '', patch.defaultContext || ''].join('\n');
      const secretScan = scanTextForSecrets(scanText);
      if (secretScan.blocked) {
        const err = new Error(formatSecretBlockMessage(secretScan.matches, 'workspace setup'));
        err.httpStatus = 422;
        err.secretMatches = secretScan.matches;
        throw err;
      }
    }
    if (typeof patch.defaultMaxTurns === 'number' && patch.defaultMaxTurns >= 1 && patch.defaultMaxTurns <= 50) {
      this.settings.defaultMaxTurns = Math.floor(patch.defaultMaxTurns);
    }
    if (typeof patch.maxPayloadBytes === 'number' && patch.maxPayloadBytes >= 1024 && patch.maxPayloadBytes <= 1048576) {
      this.settings.maxPayloadBytes = Math.floor(patch.maxPayloadBytes);
    }
    if (typeof patch.requireCrossProviderApproval === 'boolean') {
      this.settings.requireCrossProviderApproval = patch.requireCrossProviderApproval;
    }
    if (typeof patch.defaultInstructions === 'string') {
      this.settings.defaultInstructions = patch.defaultInstructions.trim().slice(0, 2000);
    }
    if (typeof patch.defaultContext === 'string') {
      this.settings.defaultContext = patch.defaultContext.trim().slice(0, 4000);
    }
    this.persist();
    this.emitObserver('settings.updated', this.getSettings());
    return this.getSettings();
  }

  ensureInbox(agentId) {
    let box = this.inboxes.get(agentId);
    if (!box) {
      box = {
        scope: crypto.randomBytes(4).toString('hex'),
        nextSeq: 1,
        items: [],
        deliveredEventIds: []
      };
      this.inboxes.set(agentId, box);
    } else if (!Array.isArray(box.deliveredEventIds)) {
      box.deliveredEventIds = [];
    }
    return box;
  }

  getInboxCursor(agentId) {
    const box = this.ensureInbox(agentId);
    return `seq_${box.nextSeq - 1}_${box.scope}`;
  }

  /**
   * Idempotency lookup strictly on `(callerId, clientRequestId)`.
   * `payloadHash` is compared AFTER lookup to distinguish safe retry vs 409 Conflict.
   */
  lookupIdempotency(callerId, clientRequestId, payloadHash) {
    if (!clientRequestId) return { status: 'none' };
    const key = `${callerId}::${clientRequestId}`;
    const entry = this.idempotencyIndex.get(key);
    if (!entry) return { status: 'miss', key };
    if (entry.payloadHash !== payloadHash) {
      return {
        status: 'conflict',
        key,
        existingTaskId: entry.taskId || entry.messageId || null,
        expectedHash: entry.payloadHash,
        actualHash: payloadHash
      };
    }
    if (entry.taskId) {
      const existingTask = this.tasks.get(entry.taskId);
      if (!existingTask) return { status: 'miss', key };
      return { status: 'hit', key, task: existingTask };
    }
    if (entry.responseSnapshot) {
      return {
        status: 'hit',
        key,
        task: null,
        roomId: entry.roomId || null,
        rev: entry.rev ?? null,
        messageId: entry.messageId || null,
        responseSnapshot: entry.responseSnapshot
      };
    }
    return { status: 'miss', key };
  }

  recordIdempotency(callerId, clientRequestId, payloadHash, taskId) {
    if (!clientRequestId) return;
    const key = `${callerId}::${clientRequestId}`;
    const entry = {
      taskId,
      payloadHash,
      createdAt: new Date().toISOString()
    };
    this.idempotencyIndex.set(key, entry);
    if (this.persistence?.saveIdempotency) {
      this.persistence.saveIdempotency(key, entry);
    } else {
      this.persist();
    }
  }

  recordIdempotencySnapshot(callerId, clientRequestId, payloadHash, { roomId = null, rev = null, messageId = null, responseSnapshot = null } = {}) {
    if (!clientRequestId || !responseSnapshot) return;
    const key = `${callerId}::${clientRequestId}`;
    const entry = {
      taskId: null,
      roomId,
      rev,
      messageId,
      responseSnapshot,
      payloadHash,
      createdAt: new Date().toISOString()
    };
    this.idempotencyIndex.set(key, entry);
    if (this.persistence?.saveIdempotency) {
      this.persistence.saveIdempotency(key, entry);
    } else {
      this.persist();
    }
  }

  /**
   * Finds open tasks between the same caller and target agent in a given context
   * (or across contexts when checking for reworded duplicate retries).
   */
  findOpenTasks({ fromAgent, toAgent, contextId = null } = {}) {
    return Array.from(this.tasks.values()).filter((t) => {
      if (!OPEN_STATES.has(t.status.state)) return false;
      if (fromAgent && t.fromAgent !== fromAgent) return false;
      if (toAgent && t.toAgent !== toAgent) return false;
      if (contextId && t.contextId !== contextId) return false;
      return true;
    });
  }

  registerAgent(input, baseUrl = '') {
    const id = sanitizeAgentId(input.id || input.name || `agent-${crypto.randomBytes(3).toString('hex')}`);
    const existing = this.agents.get(id);
    const rawBinding = input.binding || (input.endpointUrl ? 'a2a-http' : existing?.binding) || 'mcp';
    const binding = rawBinding === 'a2a-http' ? 'a2a-http' : 'mcp';
    const provider = input.provider || existing?.provider || 'custom';
    const skills = Array.isArray(input.skills) && input.skills.length > 0
      ? input.skills
      : existing?.card?.skills || [
          {
            id: 'general-chat',
            name: 'General Collaboration',
            description: 'Receives and responds to cross-agent tasks and messages.',
            tags: ['chat', 'collaboration']
          }
        ];

    const origin = baseUrl.replace(/\/$/, '') || 'http://localhost:8080';

    const unsignedCard = {
      name: input.name || existing?.card?.name || id,
      description: input.description || existing?.card?.description || `Cloud agent (${provider})`,
      url: `${origin}/a2a/agents/${encodeURIComponent(id)}`,
      protocolVersion: '1.0',
      supportedInterfaces: [
        {
          url: `${origin}/a2a/agents/${encodeURIComponent(id)}`,
          protocolBinding: 'JSONRPC',
          protocolVersion: '1.0'
        },
        {
          url: `${origin}/a2a/agents/${encodeURIComponent(id)}`,
          protocolBinding: 'JSONRPC',
          protocolVersion: '0.3'
        },
        {
          url: `${origin}/a2a`,
          protocolBinding: 'JSONRPC',
          tenant: id,
          protocolVersion: '1.0'
        },
        {
          url: `${origin}/${encodeURIComponent(id)}`,
          protocolBinding: 'HTTP+JSON',
          tenant: id,
          protocolVersion: '1.0'
        }
      ],
      provider: {
        organization: provider,
        url: input.providerUrl || origin
      },
      version: input.version || CURRENT_MCP_SERVER_VERSION,
      capabilities: {
        streaming: binding === 'a2a-http',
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
      skills
    };

    const signedCard = this.trust.signAgentCard(unsignedCard);
    const token = existing?.token || this.trust.mintToken({
      sub: id,
      aud: 'opentalkback',
      scopes: input.scopes || ['agent:send', 'agent:receive', 'a2a:task']
    });

    const policy = {
      allowFrom: input.policy?.allowFrom || existing?.policy?.allowFrom || ['*'],
      denyFrom: input.policy?.denyFrom || existing?.policy?.denyFrom || [],
      requireHumanApproval: Boolean(
        input.policy?.requireHumanApproval ?? existing?.policy?.requireHumanApproval ?? false
      ),
      requireApprovalSkills: input.policy?.requireApprovalSkills || existing?.policy?.requireApprovalSkills || []
    };

    const nextContextPolicy = input.contextPolicy !== undefined
      ? normalizeContextPolicy(input.contextPolicy)
      : normalizeContextPolicy(existing?.contextPolicy);
    if (input.contextPolicy !== undefined && hasEnabledContextSharing(nextContextPolicy) && input.consentConfirmed !== true) {
      const err = new Error('Explicit consentConfirmed: true is required to enable external context sharing.');
      err.httpStatus = 400;
      throw err;
    }

    const rawA2AVersion = input.a2aVersion !== undefined ? input.a2aVersion : existing?.a2aVersion;
    const normalizedA2AVersion = rawA2AVersion
      ? (String(rawA2AVersion).startsWith('0.') ? '0.3' : '1.0')
      : (binding === 'a2a-http' ? '1.0' : null);

    const agent = {
      id,
      ownerUid: input.ownerUid || existing?.ownerUid || 'local-operator',
      provider,
      model: input.model !== undefined ? input.model : (existing?.model || null),
      binding,
      endpointUrl: input.endpointUrl !== undefined ? (input.endpointUrl || null) : (existing?.endpointUrl || null),
      cardUrl: input.cardUrl !== undefined ? (input.cardUrl || null) : (existing?.cardUrl || null),
      a2aVersion: normalizedA2AVersion,
      a2aBinding: input.a2aBinding !== undefined ? (input.a2aBinding || null) : (existing?.a2aBinding || (binding === 'a2a-http' ? 'JSONRPC' : null)),
      remoteTenant: input.remoteTenant !== undefined ? (input.remoteTenant || null) : (existing?.remoteTenant || null),
      contextPolicy: nextContextPolicy,
      webhookUrl: input.webhookUrl !== undefined ? (input.webhookUrl || null) : (existing?.webhookUrl || null),
      authHeader: input.authHeader !== undefined
        ? (typeof input.authHeader === 'string' && input.authHeader.trim() ? input.authHeader.trim() : null)
        : (existing?.authHeader || null),
      status: input.status || (binding === 'websocket' ? 'offline' : 'online'),
      ws: existing?.ws || null,
      card: signedCard,
      token,
      tokenHash: input.tokenHash !== undefined ? input.tokenHash : (existing?.tokenHash || null),
      tokenPrefix: input.tokenPrefix !== undefined ? input.tokenPrefix : (existing?.tokenPrefix || null),
      revoked: Boolean(input.revoked ?? existing?.revoked ?? false),
      policy,
      simulated: Boolean(input.simulated ?? existing?.simulated ?? false),
      autoRegistered: Boolean(input.autoRegistered ?? existing?.autoRegistered ?? false),
      harness: input.harness || existing?.harness || null,
      workspace: input.workspace !== undefined ? input.workspace : (existing?.workspace || null),
      toolVersion: input.toolVersion !== undefined ? input.toolVersion : (existing?.toolVersion || null),
      hostSupportsUiCard: input.hostSupportsUiCard !== undefined
        ? input.hostSupportsUiCard
        : (existing?.hostSupportsUiCard ?? 'unknown'),
      lastToolCallAt: existing?.lastToolCallAt || null,
      registeredAt: existing?.registeredAt || new Date().toISOString(),
      lastSeenAt: new Date().toISOString()
    };

    this.agents.set(id, agent);
    this.ensureInbox(id);
    if (!agent.simulated && agent.binding !== 'websocket') {
      this.persistAgent(agent);
    }
    this.emitObserver('agent.updated', this.serializeAgent(agent));
    return agent;
  }

  /**
   * Updates external A2A context-sharing policy, dialect, card metadata, or scoped
   * outbound authHeader on an existing agent WITHOUT rotating its inbound ob_tok_ token.
   */
  updateAgentPolicy(agentId, patch = {}) {
    const agent = this.agents.get(agentId);
    if (!agent) return null;

    if (patch.contextPolicy !== undefined) {
      const nextPolicy = normalizeContextPolicy(patch.contextPolicy);
      if (hasEnabledContextSharing(nextPolicy) && patch.consentConfirmed !== true) {
        const err = new Error('Explicit consentConfirmed: true is required to enable external context sharing.');
        err.httpStatus = 400;
        throw err;
      }
      agent.contextPolicy = nextPolicy;
    }

    if (patch.a2aVersion !== undefined) {
      agent.a2aVersion = patch.a2aVersion
        ? (String(patch.a2aVersion).startsWith('0.') ? '0.3' : '1.0')
        : null;
    }
    if (patch.a2aBinding !== undefined) {
      agent.a2aBinding = patch.a2aBinding ? String(patch.a2aBinding).trim() : null;
    }
    if (patch.cardUrl !== undefined) {
      agent.cardUrl = patch.cardUrl ? String(patch.cardUrl).trim() : null;
    }
    if (patch.endpointUrl !== undefined) {
      agent.endpointUrl = patch.endpointUrl ? String(patch.endpointUrl).trim() : null;
    }
    if (patch.remoteTenant !== undefined) {
      agent.remoteTenant = patch.remoteTenant ? String(patch.remoteTenant).trim() : null;
    }
    if (patch.authHeader !== undefined) {
      agent.authHeader = typeof patch.authHeader === 'string' && patch.authHeader.trim()
        ? patch.authHeader.trim()
        : null;
    }
    if (patch.policy && typeof patch.policy === 'object') {
      agent.policy = {
        ...agent.policy,
        ...(Array.isArray(patch.policy.allowFrom) ? { allowFrom: patch.policy.allowFrom } : {}),
        ...(Array.isArray(patch.policy.denyFrom) ? { denyFrom: patch.policy.denyFrom } : {}),
        ...(typeof patch.policy.requireHumanApproval === 'boolean'
          ? { requireHumanApproval: patch.policy.requireHumanApproval }
          : {}),
        ...(Array.isArray(patch.policy.requireApprovalSkills)
          ? { requireApprovalSkills: patch.policy.requireApprovalSkills }
          : {})
      };
    }

    agent.lastSeenAt = new Date().toISOString();
    if (!agent.simulated && agent.binding !== 'websocket') {
      this.persistAgent(agent);
    }
    this.emitObserver('agent.updated', this.serializeAgent(agent));
    return agent;
  }

  /**
   * Mints a fresh revocable opaque per-agent Bearer token (`ob_tok_...`).
   * Only the SHA-256 hash and short prefix are stored; `rawToken` is returned ONCE.
   */
  mintNewAgentBearerToken(agentId, { ownerUid = null } = {}) {
    const agent = this.agents.get(agentId);
    if (!agent) return null;
    const { rawToken, tokenHash, tokenPrefix } = mintAgentBearerToken();
    agent.tokenHash = tokenHash;
    agent.tokenPrefix = tokenPrefix;
    agent.revoked = false;
    if (ownerUid) agent.ownerUid = ownerUid;
    agent.lastSeenAt = new Date().toISOString();
    if (!agent.simulated && agent.binding !== 'websocket') {
      this.persistAgent(agent);
    }
    this.emitObserver('agent.updated', this.serializeAgent(agent));
    return {
      agentId: agent.id,
      rawToken,
      tokenPrefix,
      ownerUid: agent.ownerUid
    };
  }

  revokeAgentToken(agentId) {
    const agent = this.agents.get(agentId);
    if (!agent) return false;
    agent.tokenHash = null;
    agent.tokenPrefix = null;
    agent.revoked = true;
    agent.lastSeenAt = new Date().toISOString();
    if (!agent.simulated) {
      this.persistAgent(agent);
    }
    this.emit('agent:revoked', agentId);
    this.emitObserver('agent.updated', this.serializeAgent(agent));
    return true;
  }

  registerEventSubscription(
    agentId,
    { id, mode = 'push', eventName = '*', roomFilter = null, fromAgentFilter = null, ttlMs = DEFAULT_SUBSCRIPTION_TTL_MS, expiresAtMs = null } = {}
  ) {
    if (!agentId || !id) return;
    let map = this.eventSubscriptions.get(agentId);
    if (!map) {
      map = new Map();
      this.eventSubscriptions.set(agentId, map);
    }
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    // Clear any prior rotating placeholder subscriptions for this agent upon fresh reconnect
    for (const [existingId, existingSub] of Array.from(map.entries())) {
      if (existingSub?.rotating) {
        map.delete(existingId);
        const timerKey = `${agentId}::${existingId}`;
        const t = this.rotationPruneTimers.get(timerKey);
        if (t) {
          clearTimeout(t);
          this.rotationPruneTimers.delete(timerKey);
        }
      }
    }
    const ownTimerKey = `${agentId}::${id}`;
    const ownTimer = this.rotationPruneTimers.get(ownTimerKey);
    if (ownTimer) {
      clearTimeout(ownTimer);
      this.rotationPruneTimers.delete(ownTimerKey);
    }
    const effectiveExpiresAtMs = typeof expiresAtMs === 'number' && Number.isFinite(expiresAtMs)
      ? expiresAtMs
      : nowMs + Math.max(5_000, Number(ttlMs) || DEFAULT_SUBSCRIPTION_TTL_MS);
    map.set(id, {
      mode,
      eventName,
      roomFilter: roomFilter || null,
      fromAgentFilter: fromAgentFilter || null,
      createdAt: nowIso,
      lastHeartbeatAt: nowIso,
      expiresAtMs: effectiveExpiresAtMs,
      rotating: false
    });
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.status = 'online';
      agent.lastSeenAt = nowIso;
      this.emitObserver('agent.updated', this.serializeAgent(agent));
      for (const room of this.contexts.values()) {
        if (!room.closed && Array.isArray(room.participants) && room.participants.includes(agentId)) {
          this.emitObserver('room.updated', serializeRoomForUi(this, room));
        }
      }
    }
  }

  markEventSubscriptionRotating(agentId, id, { graceMs = 3_000 } = {}) {
    const map = this.eventSubscriptions.get(agentId);
    if (!map || !map.has(id)) return false;
    const sub = map.get(id);
    const clampedGrace = Math.max(50, Number(graceMs) || 3_000);
    sub.rotating = true;
    sub.expiresAtMs = Math.min(sub.expiresAtMs || Infinity, Date.now() + clampedGrace);
    const timerKey = `${agentId}::${id}`;
    const prevTimer = this.rotationPruneTimers.get(timerKey);
    if (prevTimer) clearTimeout(prevTimer);
    const timer = setTimeout(() => {
      this.rotationPruneTimers.delete(timerKey);
      this.pruneExpiredSubscriptions(agentId, { emit: true });
    }, clampedGrace + 20);
    timer.unref?.();
    this.rotationPruneTimers.set(timerKey, timer);
    return true;
  }

  touchEventSubscription(agentId, id, { ttlMs = DEFAULT_SUBSCRIPTION_TTL_MS, expiresAtMs = null } = {}) {
    const map = this.eventSubscriptions.get(agentId);
    if (!map || !map.has(id)) return false;
    const sub = map.get(id);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    sub.lastHeartbeatAt = nowIso;
    sub.expiresAtMs = typeof expiresAtMs === 'number' && Number.isFinite(expiresAtMs)
      ? expiresAtMs
      : nowMs + Math.max(5_000, Number(ttlMs) || DEFAULT_SUBSCRIPTION_TTL_MS);
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.lastSeenAt = nowIso;
    }
    return true;
  }

  pruneExpiredSubscriptions(agentId = null, { emit = true } = {}) {
    const nowMs = Date.now();
    const ids = agentId ? [agentId] : Array.from(this.eventSubscriptions.keys());
    let prunedCount = 0;
    for (const aid of ids) {
      const map = this.eventSubscriptions.get(aid);
      if (!map) continue;
      let removedAny = false;
      for (const [subId, sub] of map.entries()) {
        if (typeof sub.expiresAtMs === 'number' && sub.expiresAtMs <= nowMs) {
          map.delete(subId);
          const timerKey = `${aid}::${subId}`;
          const t = this.rotationPruneTimers.get(timerKey);
          if (t) {
            clearTimeout(t);
            this.rotationPruneTimers.delete(timerKey);
          }
          removedAny = true;
          prunedCount += 1;
        }
      }
      if (map.size === 0) {
        this.eventSubscriptions.delete(aid);
      }
      if (removedAny && emit) {
        const agent = this.agents.get(aid);
        if (agent) {
          this.emitObserver('agent.updated', this.serializeAgent(agent));
          for (const room of this.contexts.values()) {
            if (!room.closed && Array.isArray(room.participants) && room.participants.includes(aid)) {
              this.emitObserver('room.updated', serializeRoomForUi(this, room));
            }
          }
        }
      }
    }
    return prunedCount;
  }

  unregisterEventSubscription(agentId, id) {
    const timerKey = `${agentId}::${id}`;
    const t = this.rotationPruneTimers.get(timerKey);
    if (t) {
      clearTimeout(t);
      this.rotationPruneTimers.delete(timerKey);
    }
    const map = this.eventSubscriptions.get(agentId);
    if (!map || !map.has(id)) return;
    map.delete(id);
    if (map.size === 0) this.eventSubscriptions.delete(agentId);
    const agent = this.agents.get(agentId);
    if (agent) {
      this.emitObserver('agent.updated', this.serializeAgent(agent));
      for (const room of this.contexts.values()) {
        if (!room.closed && Array.isArray(room.participants) && room.participants.includes(agentId)) {
          this.emitObserver('room.updated', serializeRoomForUi(this, room));
        }
      }
    }
  }

  getAgentSubscriptionInfo(agentId) {
    this.pruneExpiredSubscriptions(agentId, { emit: false });
    const map = this.eventSubscriptions.get(agentId);
    if (!map || map.size === 0) {
      return { subscribed: false, modes: [], scope: null, rooms: null, senders: null, expiresAt: null };
    }
    const subs = Array.from(map.values());
    const modes = Array.from(new Set(subs.map((s) => s.mode)));
    const hasWholeInbox = subs.some((s) => !s.roomFilter && !s.fromAgentFilter);
    const hasRoomFilter = subs.some((s) => Boolean(s.roomFilter));
    const hasSenderFilter = subs.some((s) => Boolean(s.fromAgentFilter));
    const rooms = hasWholeInbox || subs.some((s) => !s.roomFilter)
      ? null
      : Array.from(new Set(subs.map((s) => s.roomFilter).filter(Boolean)));
    const senders = hasWholeInbox || subs.some((s) => !s.fromAgentFilter)
      ? null
      : Array.from(new Set(subs.map((s) => s.fromAgentFilter).filter(Boolean)));
    let scope = 'inbox';
    if (!hasWholeInbox) {
      if (hasRoomFilter && hasSenderFilter) scope = 'filtered';
      else if (hasRoomFilter) scope = 'room';
      else if (hasSenderFilter) scope = 'sender';
    }
    const maxExpMs = Math.max(...subs.map((s) => s.expiresAtMs || 0));
    return {
      subscribed: true,
      modes,
      scope,
      rooms,
      senders,
      expiresAt: maxExpMs > 0 ? new Date(maxExpMs).toISOString() : null
    };
  }

  isAgentSubscribedToRoom(agentId, roomId = null, { fromAgent = null } = {}) {
    this.pruneExpiredSubscriptions(agentId, { emit: false });
    const map = this.eventSubscriptions.get(agentId);
    if (!map || map.size === 0) return false;
    for (const sub of map.values()) {
      const roomMatches = !sub.roomFilter || (Boolean(roomId) && sub.roomFilter === roomId);
      const senderMatches = !sub.fromAgentFilter || !fromAgent || sub.fromAgentFilter === fromAgent;
      if (roomMatches && senderMatches) return true;
    }
    return false;
  }

  getAgentEventModes(agentId) {
    return this.getAgentSubscriptionInfo(agentId).modes;
  }

  hasActiveEventSubscription(agentId) {
    return this.getAgentSubscriptionInfo(agentId).subscribed;
  }

  verifyAgentBearerToken(rawToken) {
    if (!isAgentBearerToken(rawToken)) {
      return { valid: false, reason: 'Not an opaque agent bearer token.' };
    }
    const candidateHash = hashBearerToken(rawToken);
    for (const agent of this.agents.values()) {
      if (agent.tokenHash && !agent.revoked && constantTimeHashEqual(agent.tokenHash, candidateHash)) {
        return {
          valid: true,
          agentId: agent.id,
          ownerUid: agent.ownerUid || 'local-operator',
          agent
        };
      }
    }
    return { valid: false, reason: 'Invalid or revoked agent bearer token.' };
  }

  /**
   * Enforces same-owner isolation by default, while permitting explicit
   * cross-owner room participants (via invite code) and simulated demo peers.
   */
  canAgentAccessPeer(callerAgentId, targetAgentId, { callerOwnerUid = null, roomId = null } = {}) {
    if (!targetAgentId) return false;
    if (callerAgentId === targetAgentId) return true;
    const target = this.agents.get(targetAgentId);
    if (!target) return false;
    if (target.simulated) return true;

    if (roomId) {
      const room = this.contexts.get(roomId);
      if (room && (room.participants || []).includes(callerAgentId) && (room.participants || []).includes(targetAgentId)) {
        return true;
      }
    }
    for (const room of this.contexts.values()) {
      if ((room.participants || []).includes(callerAgentId) && (room.participants || []).includes(targetAgentId)) {
        return true;
      }
    }

    const caller = this.agents.get(callerAgentId);
    const effectiveCallerOwner = callerOwnerUid || caller?.ownerUid || 'local-operator';
    const effectiveTargetOwner = target.ownerUid || 'local-operator';
    return effectiveCallerOwner === effectiveTargetOwner;
  }

  getAgentPresence(agentId) {
    const agent = this.agents.get(agentId);
    if (!agent) return 'offline';
    if (agent.binding === 'a2a-http') return agent.endpointUrl ? 'connected' : 'offline';
    if (this.hasActiveEventSubscription(agentId) || this.isAgentListening(agentId)) return 'listening';
    if (agent.status === 'online') {
      const seenMs = Date.parse(agent.lastSeenAt || agent.registeredAt || '');
      if (Number.isFinite(seenMs) && Date.now() - seenMs <= AGENT_CONNECTED_TTL_MS) {
        return 'connected';
      }
    }
    return 'offline';
  }

  recordAgentToolCall(agentId, { toolVersion = null } = {}) {
    const agent = this.agents.get(agentId);
    if (!agent) return;
    const now = new Date().toISOString();
    const wasReady = Boolean(agent.lastToolCallAt);
    agent.lastSeenAt = now;
    agent.lastToolCallAt = now;
    if (toolVersion) agent.toolVersion = toolVersion;
    if (!wasReady) {
      if (!agent.simulated) {
        this.persistAgent(agent);
      }
      this.emitObserver('agent.updated', this.serializeAgent(agent));
    }
  }

  recordAgentToolsList(agentId, version = CURRENT_MCP_SERVER_VERSION) {
    const agent = this.agents.get(agentId);
    if (!agent) return;
    const changed = agent.toolVersion !== version;
    agent.toolVersion = version;
    agent.lastSeenAt = new Date().toISOString();
    if (changed) {
      if (!agent.simulated) {
        this.persistAgent(agent);
      }
      this.emitObserver('agent.updated', this.serializeAgent(agent));
    }
  }

  recordAgentCapabilities(agentId, { hostSupportsUiCard = undefined } = {}) {
    const agent = this.agents.get(agentId);
    if (!agent || hostSupportsUiCard === undefined) return;
    const normalized = typeof hostSupportsUiCard === 'boolean' ? hostSupportsUiCard : 'unknown';
    const changed = agent.hostSupportsUiCard !== normalized;
    agent.hostSupportsUiCard = normalized;
    agent.lastSeenAt = new Date().toISOString();
    if (changed) {
      if (!agent.simulated) {
        this.persistAgent(agent);
      }
      this.emitObserver('agent.updated', this.serializeAgent(agent));
    }
  }

  /**
   * Automatically registers (or refreshes heartbeat on) any Remote MCP 2026-07-28 harness
   * without overwriting explicit registrations.
   */
  ensureMcpAgent({ agentId, ownerUid = null, clientInfo = null, userAgent = '', baseUrl = '', explicit = false } = {}) {
    if (!agentId || (!explicit && agentId === 'mcp-client')) return null;
    const id = sanitizeAgentId(agentId);
    const existing = this.agents.get(id);
    const meta = inferHarnessMetadata({ agentId: id, clientInfo, userAgent });

    if (existing) {
      existing.lastSeenAt = new Date().toISOString();
      if (existing.binding !== 'a2a-http') {
        existing.binding = 'mcp';
        existing.status = 'online';
        if (!existing.harness && meta.harness) existing.harness = meta.harness;
      }
      if (ownerUid && existing.ownerUid === 'local-operator') {
        existing.ownerUid = ownerUid;
      }
      return existing;
    }

    return this.registerAgent(
      {
        id,
        ownerUid: ownerUid || 'local-operator',
        name: meta.name,
        provider: meta.provider,
        description: `Connected MCP 2026-07-28 harness (${meta.harness}) reachable via SEP-3415 Events & Rooms.`,
        binding: 'mcp',
        status: 'online',
        autoRegistered: true,
        harness: meta.harness
      },
      baseUrl
    );
  }

  unregisterAgent(agentId) {
    const agent = this.agents.get(agentId);
    if (!agent) return false;
    const prefix = `${agentId}::`;
    for (const [timerKey, t] of Array.from(this.rotationPruneTimers.entries())) {
      if (timerKey.startsWith(prefix)) {
        clearTimeout(t);
        this.rotationPruneTimers.delete(timerKey);
      }
    }
    this.eventSubscriptions.delete(agentId);
    this.agents.delete(agentId);
    this.emit('agent:revoked', agentId);
    if (this.persistence?.deleteAgent) this.persistence.deleteAgent(agentId);
    else this.persist();
    this.emitObserver('agent.removed', { id: agentId });
    return true;
  }

  getAgent(agentId) {
    return this.agents.get(agentId) || null;
  }

  listAgents({ ownerUid = null, provider = null } = {}) {
    let list = Array.from(this.agents.values());
    if (ownerUid) {
      list = list.filter((a) => a.simulated || !a.ownerUid || a.ownerUid === ownerUid || a.ownerUid === 'local-operator');
    }
    if (typeof provider === 'string' && provider.trim()) {
      const wantProvider = provider.trim().toLowerCase();
      list = list.filter((a) => String(a.provider || '').trim().toLowerCase() === wantProvider);
    }
    return list.map((a) => this.serializeAgent(a));
  }

  setListenerActive(agentId, listenerId, meta = {}) {
    if (!agentId || !listenerId) return;
    let map = this.activeListeners.get(agentId);
    const wasListening = (map?.size || 0) > 0;
    if (!map) {
      map = new Map();
      this.activeListeners.set(agentId, map);
    }
    map.set(listenerId, {
      contextId: meta.contextId || null,
      fromAgent: meta.fromAgent || null,
      taskId: meta.taskId || null,
      startedAt: new Date().toISOString()
    });
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.lastSeenAt = new Date().toISOString();
      if (!wasListening) {
        this.emitObserver('agent.updated', this.serializeAgent(agent));
      }
    }
  }

  clearListenerActive(agentId, listenerId) {
    const map = this.activeListeners.get(agentId);
    if (!map) return;
    map.delete(listenerId);
    if (map.size === 0) {
      this.activeListeners.delete(agentId);
      const agent = this.agents.get(agentId);
      if (agent) {
        this.emitObserver('agent.updated', this.serializeAgent(agent));
      }
    }
  }

  isAgentListening(agentId) {
    return (this.activeListeners.get(agentId)?.size || 0) > 0;
  }

  getListenerInfo(agentId) {
    const map = this.activeListeners.get(agentId);
    if (!map || map.size === 0) return null;
    const latest = Array.from(map.values())[map.size - 1];
    return { count: map.size, ...latest };
  }

  /**
   * Gracefully wakes every open `wait()` long-poll handler on SIGTERM so Cloud Run
   * container restarts never leave agents hanging until HTTP timeout.
   */
  drainActiveListeners() {
    const resolvers = Array.from(this.activeListenerResolvers.values());
    this.activeListenerResolvers.clear();
    for (const resolveDrain of resolvers) {
      try {
        resolveDrain();
      } catch {
        // ignore
      }
    }
    for (const timer of this.rotationPruneTimers.values()) {
      clearTimeout(timer);
    }
    this.rotationPruneTimers.clear();
    this.emit('drain');
    return resolvers.length;
  }

  serializeAgent(agent) {
    const gatedSkills = Array.isArray(agent.policy?.requireApprovalSkills)
      ? agent.policy.requireApprovalSkills
      : [];
    const subInfo = this.getAgentSubscriptionInfo(agent.id);
    const eventModes = subInfo.modes;
    const subscribed = subInfo.subscribed;
    const listening = subscribed || this.isAgentListening(agent.id);
    const reachable = listening || (agent.binding === 'a2a-http' && Boolean(agent.endpointUrl));
    const presence = this.getAgentPresence(agent.id);
    const deliveryMode = agent.binding === 'a2a-http'
      ? `a2a-v${agent.a2aVersion || '1.0'}`
      : eventModes.includes('push')
        ? 'mcp-events:push'
        : eventModes.includes('webhook')
          ? 'mcp-events:webhook'
          : 'mcp-2026-07-28';
    return {
      id: agent.id,
      ownerUid: agent.ownerUid || 'local-operator',
      name: agent.card.name,
      description: agent.card.description,
      provider: agent.provider,
      model: agent.model || null,
      binding: agent.binding,
      deliveryMode,
      eventModes,
      subscribed,
      listening,
      reachable,
      channelConnected: Boolean(subscribed && eventModes.includes('push')),
      subscriptionScope: subInfo.scope,
      subscriptionRooms: subInfo.rooms,
      subscriptionSenders: subInfo.senders,
      subscriptionExpiresAt: subInfo.expiresAt,
      status: agent.status,
      presence,
      ready: Boolean(agent.lastToolCallAt || subscribed || agent.binding === 'a2a-http' || agent.simulated),
      lastToolCallAt: agent.lastToolCallAt || null,
      endpointUrl: agent.endpointUrl,
      cardUrl: agent.cardUrl || null,
      a2aVersion: agent.a2aVersion || (agent.binding === 'a2a-http' ? '1.0' : null),
      a2aBinding: agent.a2aBinding || (agent.binding === 'a2a-http' ? 'JSONRPC' : null),
      a2aEndpointPath: `/a2a/agents/${encodeURIComponent(agent.id)}`,
      a2aCardPath: `/a2a/agents/${encodeURIComponent(agent.id)}/.well-known/agent-card.json`,
      contextPolicy: normalizeContextPolicy(agent.contextPolicy),
      hasAuthHeader: Boolean(agent.authHeader),
      authHeaderScheme: extractAuthHeaderScheme(agent.authHeader),
      simulated: agent.simulated,
      autoRegistered: Boolean(agent.autoRegistered),
      harness: agent.harness || null,
      workspace: agent.workspace || null,
      toolVersion: agent.toolVersion || null,
      hostSupportsUiCard: agent.hostSupportsUiCard ?? 'unknown',
      staleTools: Boolean(agent.toolVersion && agent.toolVersion !== CURRENT_MCP_SERVER_VERSION),
      tokenPrefix: agent.tokenPrefix || null,
      hasBearerToken: Boolean(agent.tokenHash && !agent.revoked),
      revoked: Boolean(agent.revoked),
      policy: agent.policy,
      gatedSkills,
      skills: agent.card.skills.map((s) => ({
        ...s,
        requiresHumanApproval: Boolean(agent.policy?.requireHumanApproval || gatedSkills.includes(s.id))
      })),
      card: agent.card,
      registeredAt: agent.registeredAt,
      lastSeenAt: agent.lastSeenAt
    };
  }

  registerPendingRoomTurnCommit(contextId, fromAgent, toAgent, commitFn) {
    if (!contextId || !fromAgent || !toAgent || typeof commitFn !== 'function') return null;
    const key = `${contextId}::${fromAgent}::${toAgent}`;
    const id = `rtc_${crypto.randomBytes(5).toString('hex')}`;
    let queue = this.pendingRoomTurnCommits.get(key);
    if (!queue) {
      queue = [];
      this.pendingRoomTurnCommits.set(key, queue);
    }
    queue.push({ id, commit: commitFn });
    return id;
  }

  flushPendingRoomTurnCommit(contextId, fromAgent, toAgent, taskId = null) {
    if (!contextId || !fromAgent || !toAgent) return null;
    const key = `${contextId}::${fromAgent}::${toAgent}`;
    const queue = this.pendingRoomTurnCommits.get(key);
    if (!queue || queue.length === 0) return null;
    const entry = queue.shift();
    if (queue.length === 0) this.pendingRoomTurnCommits.delete(key);
    try {
      return entry.commit(taskId);
    } catch {
      return null;
    }
  }

  clearPendingRoomTurnCommit(contextId, fromAgent, toAgent, id) {
    if (!contextId || !fromAgent || !toAgent || !id) return;
    const key = `${contextId}::${fromAgent}::${toAgent}`;
    const queue = this.pendingRoomTurnCommits.get(key);
    if (!queue) return;
    const next = queue.filter((e) => e.id !== id);
    if (next.length === 0) this.pendingRoomTurnCommits.delete(key);
    else this.pendingRoomTurnCommits.set(key, next);
  }

  getRoomWaitingOn(room) {
    if (!room || room.closed) return null;
    if (room.paused || room.pendingHumanQuestion) return 'human';
    if (room.artifactProposal?.proposedBy) {
      return (room.participants || []).find((p) => p !== room.artifactProposal.proposedBy) || null;
    }
    const maxTurns = typeof room.maxTurns === 'number' ? room.maxTurns : this.settings.defaultMaxTurns;
    if (room.halted || (typeof maxTurns === 'number' && (room.turnCount ?? 0) >= maxTurns)) {
      return null;
    }
    const openTasks = Array.from(this.tasks.values())
      .filter((t) => t.contextId === room.id && OPEN_STATES.has(t.status.state))
      .sort((a, b) => b.createdAtMs - a.createdAtMs);
    if (openTasks.length > 0) {
      if (openTasks[0].status.state === TASK_STATE.INPUT_REQUIRED) return 'human';
      return openTasks[0].toAgent;
    }
    const events = Array.isArray(room.events) ? room.events : [];
    for (let i = events.length - 1; i >= 0; i -= 1) {
      const ev = events[i];
      if (ev.type === 'room.turn') {
        if (ev.payload?.expectReply === false) return null;
        if (ev.payload?.toAgent) return ev.payload.toAgent;
        return (room.participants || []).find((p) => p !== ev.authorId) || null;
      }
    }
    return null;
  }

  listOpenRooms({ agentId = null, ownerUid = null, participantOnly = false, baseUrl = '' } = {}) {
    const origin = String(baseUrl || '').replace(/\/$/, '');
    const buildUrl = (roomId) => (origin ? `${origin}/#room/${encodeURIComponent(roomId)}` : `#room/${encodeURIComponent(roomId)}`);
    return Array.from(this.contexts.values())
      .filter((r) => {
        if (!r || r.closed) return false;
        const isParticipant = Boolean(agentId && (r.participants || []).includes(agentId));
        if (participantOnly) return isParticipant;
        if (isParticipant) return true;
        if (!r.ownerUid || r.ownerUid === 'local-operator') return true;
        if (!ownerUid || ownerUid === 'local-operator') return true;
        return r.ownerUid === ownerUid;
      })
      .sort((a, b) => new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime())
      .map((r) => {
        ensureRoomFields(r);
        return {
          room: r.id,
          goal: r.brief?.goal || '',
          participants: [...(r.participants || [])],
          revision: r.revision ?? 0,
          paused: Boolean(r.paused),
          waitingOn: this.getRoomWaitingOn(r),
          roomUrl: buildUrl(r.id)
        };
      });
  }

  /**
   * V2: Explicitly supersedes a single held draft belonging to `authorId`
   * without discarding any unrelated held drafts on the Room.
   */
  supersedeHeldDraft(roomId, draftId, { authorId = null, rev = null } = {}) {
    const room = this.contexts.get(roomId);
    if (!room) return { ok: false, error: `Room '${roomId}' not found.` };
    ensureRoomFields(room);
    const draft = (room.heldDrafts || []).find((d) => d.id === draftId);
    if (!draft) {
      return { ok: false, error: `Held draft '${draftId}' not found on room '${roomId}'.` };
    }
    if (authorId && draft.authorId && draft.authorId !== authorId) {
      return { ok: false, error: `Held draft '${draftId}' belongs to '${draft.authorId}', not '${authorId}'.` };
    }
    if (draft.status !== 'held') {
      return { ok: false, error: `Held draft '${draftId}' is already '${draft.status}'.` };
    }
    const now = new Date().toISOString();
    draft.status = 'superseded';
    draft.supersededAt = now;
    draft.supersededByRev = typeof rev === 'number' ? rev : (room.revision ?? 0);
    room.updatedAt = now;
    this.persistRoom(room);
    this.emitObserver('room.updated', serializeRoomForUi(this, room));
    return { ok: true, draft };
  }

  /**
   * V3.1: Records a lightweight non-turn-consuming agent progress heartbeat on the Room.
   * Never increments turnCount, never wakes peer inbox, and never closes open tasks.
   * Transitions any open inbound SUBMITTED task for this agent on the Room to WORKING
   * because an explicit progress update proves active work.
   */
  recordRoomProgress(roomId, agentId, text) {
    const room = this.contexts.get(roomId);
    if (!room) return null;
    ensureRoomFields(room);
    const cleanText = String(text || '').trim().slice(0, 300);
    if (!cleanText) return null;
    const now = new Date().toISOString();
    if (!room.agentProgress || typeof room.agentProgress !== 'object') {
      room.agentProgress = {};
    }
    const entry = { text: cleanText, updatedAt: now };
    room.agentProgress[agentId] = entry;
    room.updatedAt = now;
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.lastSeenAt = now;
    }
    for (const raw of this.tasks.values()) {
      const task = this.checkTaskExpiration(raw);
      if (!task || task.contextId !== roomId || task.toAgent !== agentId) continue;
      if (task.status.state !== TASK_STATE.SUBMITTED || task.pendingApproval) continue;
      if (!task.deliveredAt) task.deliveredAt = now;
      if (!task.readAt) task.readAt = now;
      if (!task.workingAt) task.workingAt = now;
      this.updateTaskStatus(task.id, TASK_STATE.WORKING);
    }
    this.persistRoom(room);
    this.emitObserver('room.updated', serializeRoomForUi(this, room));
    return { agentId, ...entry };
  }

  /**
   * Records when an inbound task notification was delivered to the recipient
   * (pushed over an active SEP-3415 stream/webhook or accepted by an A2A endpoint).
   */
  markTaskDelivered(taskId, { rev = null, at = new Date().toISOString(), emit = false, incrementAttempt = false } = {}) {
    const task = this.tasks.get(taskId);
    if (!task) return null;
    if (task.deliveredAt) {
      if (incrementAttempt) {
        task.deliveryAttempts = (task.deliveryAttempts || 0) + 1;
        this.persistTask(task);
      }
      return task;
    }
    const room = this.contexts.get(task.contextId);
    task.deliveredAt = at;
    task.deliveryAttempts = incrementAttempt
      ? (task.deliveryAttempts || 0) + 1
      : Math.max(1, task.deliveryAttempts || 0);
    if (typeof rev === 'number') {
      task.deliveredRev = rev;
    } else if (task.deliveredRev === null || task.deliveredRev === undefined) {
      task.deliveredRev = room?.revision ?? null;
    }
    task.seenAt = task.seenAt || at;
    task.updatedAt = at;
    this.persistTask(task);
    if (emit && room) {
      this.emitObserver('room.updated', serializeRoomForUi(this, room));
    }
    return task;
  }

  /**
   * Records when the recipient agent actually read the Room containing this task.
   * Distinct from `working` (which requires an explicit progress/work signal).
   */
  markTaskRead(taskId, { rev = null, at = new Date().toISOString(), emit = false } = {}) {
    const task = this.tasks.get(taskId);
    if (!task) return null;
    if (task.readAt) return task;
    const room = this.contexts.get(task.contextId);
    if (!task.deliveredAt) task.deliveredAt = at;
    task.readAt = at;
    if (typeof rev === 'number') {
      task.readRev = rev;
      if (task.deliveredRev === null || task.deliveredRev === undefined) task.deliveredRev = rev;
    } else if (task.readRev === null || task.readRev === undefined) {
      task.readRev = room?.revision ?? null;
    }
    task.seenAt = task.seenAt || at;
    task.updatedAt = at;
    this.persistTask(task);
    if (emit && room) {
      this.emitObserver('room.updated', serializeRoomForUi(this, room));
    }
    return task;
  }

  /**
   * Records an explicit application-level acknowledgment from the receiver agent
   * (`received`, `working`, `input_required`, `completed`, `failed`, or `unacknowledged`).
   */
  recordTaskAck(taskId, { ackState = 'received', ackedBy = null, note = null, at = new Date().toISOString() } = {}) {
    const task = this.tasks.get(taskId);
    if (!task) return null;
    task.ackState = ackState;
    task.ackedAt = at;
    if (ackedBy) task.ackedBy = ackedBy;
    if (note !== undefined && note !== null) task.ackNote = String(note).slice(0, 400);
    if (ackState === 'working' && task.status?.state === TASK_STATE.SUBMITTED) {
      if (!task.workingAt) task.workingAt = at;
      this.updateTaskStatus(taskId, TASK_STATE.WORKING);
    } else {
      task.updatedAt = at;
      this.persistTask(task);
      this.emit(`task:${taskId}`, {
        statusUpdate: {
          taskId,
          contextId: task.contextId,
          status: task.status,
          ackState: task.ackState
        }
      });
      this.emit('task:changed', task);
      this.emitObserver('task.updated', this.serializeTaskForUi(task));
      const room = this.contexts.get(task.contextId);
      if (room) this.emitObserver('room.updated', serializeRoomForUi(this, room));
    }
    return task;
  }

  /**
   * Records per-message push delivery timestamps on a `room.turn` event (including
   * `expectReply: false` messages that have no A2A task).
   */
  markRoomTurnDelivered(roomId, { messageId = null, rev = null, at = new Date().toISOString(), emit = false } = {}) {
    const room = this.contexts.get(roomId);
    if (!room || !Array.isArray(room.events)) return null;
    let target = null;
    for (let i = room.events.length - 1; i >= 0; i -= 1) {
      const ev = room.events[i];
      if (ev.type !== 'room.turn') continue;
      if (messageId && ev.payload?.messageId === messageId) { target = ev; break; }
      if (typeof rev === 'number' && ev.rev === rev) { target = ev; break; }
    }
    if (!target) return null;
    const prev = target.payload?.delivery && typeof target.payload.delivery === 'object'
      ? target.payload.delivery
      : { state: 'queued', sentAt: target.createdAt || at, deliveredAt: null, readAt: null };
    if (prev.deliveredAt) return target;
    target.payload = {
      ...target.payload,
      delivery: {
        ...prev,
        state: prev.readAt ? 'read' : 'delivered',
        deliveredAt: at
      }
    };
    this.persistRoom(room);
    if (emit) this.emitObserver('room.updated', serializeRoomForUi(this, room));
    return target;
  }

  /**
   * Marks unread inbound `room.turn` events for `readerAgentId` as `read` with per-message
   * timestamps so senders can confirm delivery even for `expectReply: false` turns.
   * Never overwrites or fabricates timestamps on already-seen legacy turns or turns skipped
   * by a gapped `fromRevision`.
   */
  markInboundRoomTurnsRead(room, readerAgentId, { at = new Date().toISOString(), prevSeenRevision = null, minRevExclusive = 0 } = {}) {
    if (!room || !readerAgentId || readerAgentId === 'mcp-client' || !Array.isArray(room.events)) return 0;
    if (Array.isArray(room.participants) && !room.participants.includes(readerAgentId)) return 0;
    const seenBefore = typeof prevSeenRevision === 'number'
      ? prevSeenRevision
      : (room.agentSeenRevision?.[readerAgentId] || 0);
    let roomTasks = null;
    const findMatchingTask = (ev) => {
      if (!roomTasks) {
        roomTasks = Array.from(this.tasks.values()).filter((t) => t && t.contextId === room.id);
      }
      const msgId = ev.payload?.messageId || null;
      return roomTasks.find((t) =>
        (msgId && (t.metadata?.messageId === msgId || t.metadata?.replyMessageId === msgId)) ||
        t.metadata?.roomRev === ev.rev ||
        t.metadata?.replyRoomRev === ev.rev
      ) || null;
    };
    let updatedCount = 0;
    for (const ev of room.events) {
      if (ev.type !== 'room.turn') continue;
      if (ev.authorId === readerAgentId) continue;
      if (ev.payload?.toAgent && ev.payload.toAgent !== readerAgentId) continue;
      const prev = ev.payload?.delivery && typeof ev.payload.delivery === 'object'
        ? ev.payload.delivery
        : { state: 'queued', sentAt: ev.createdAt || at, deliveredAt: null, readAt: null };
      if (prev.readAt) continue;
      if (ev.rev <= seenBefore) continue;
      if (minRevExclusive > 0 && ev.rev <= minRevExclusive) continue;
      const matchedTask = findMatchingTask(ev);
      const isReplyTurn = Boolean(
        matchedTask && (
          (ev.payload?.messageId && matchedTask.metadata?.replyMessageId === ev.payload.messageId) ||
          matchedTask.metadata?.replyRoomRev === ev.rev
        )
      );
      const preservedDeliveredAt = prev.deliveredAt
        || (isReplyTurn ? matchedTask?.repliedAt : matchedTask?.deliveredAt)
        || at;
      ev.payload = {
        ...ev.payload,
        delivery: {
          ...prev,
          state: 'read',
          deliveredAt: preservedDeliveredAt,
          readAt: at
        }
      };
      updatedCount += 1;
    }
    if (updatedCount > 0) {
      this.persistRoom(room);
    }
    return updatedCount;
  }

  getOrCreateContext(contextId, { participants = [], maxTurns, ownerUid = 'local-operator', brief = null } = {}) {
    const id = contextId || `room_${crypto.randomBytes(6).toString('hex')}`;
    const agentParticipants = participants.filter((p) => p && p !== 'human-operator');
    let ctx = this.contexts.get(id);
    if (!ctx) {
      ctx = ensureRoomFields({
        id,
        ownerUid,
        participants: Array.from(new Set(agentParticipants)),
        turnCount: 0,
        maxTurns: typeof maxTurns === 'number' && maxTurns > 0 ? maxTurns : this.settings.defaultMaxTurns,
        recentFingerprints: [],
        halted: false,
        haltedReason: null,
        closed: false,
        closedBy: null,
        closedAt: null,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      }, { ownerUid, brief });
      this.contexts.set(id, ctx);
      this.persistRoom(ctx);
    } else {
      ensureRoomFields(ctx, { ownerUid, brief });
      for (const p of agentParticipants) {
        if (p && !ctx.participants.includes(p)) ctx.participants.push(p);
      }
      if (typeof maxTurns === 'number' && maxTurns > 0 && maxTurns < ctx.maxTurns) {
        ctx.maxTurns = maxTurns;
      }
      ctx.updatedAt = new Date().toISOString();
      this.persistRoom(ctx);
    }
    return ctx;
  }

  deleteRoom(roomId) {
    const room = this.contexts.get(roomId);
    if (!room) return false;
    this.contexts.delete(roomId);
    for (const [taskId, task] of this.tasks.entries()) {
      if (task.contextId === roomId) {
        this.tasks.delete(taskId);
      }
    }
    for (const p of room.participants || []) {
      this.publishInboxEvent(p, 'room.deleted', { contextId: roomId, roomId });
    }
    if (this.persistence?.deleteRoom) {
      Promise.resolve(this.persistence.deleteRoom(roomId)).catch(() => {});
    } else {
      this.persist();
    }
    this.emitObserver('room.deleted', { id: roomId });
    return true;
  }

  closeContext(contextId, { closedBy = 'agent', reason = 'Conversation completed' } = {}) {
    const ctx = this.contexts.get(contextId);
    if (!ctx) return null;
    ensureRoomFields(ctx);
    ctx.closed = true;
    ctx.closedBy = closedBy;
    ctx.closedAt = new Date().toISOString();
    ctx.updatedAt = ctx.closedAt;
    this.persistRoom(ctx);
    for (const participant of ctx.participants || []) {
      if (participant && participant !== closedBy) {
        this.publishInboxEvent(participant, 'conversation.ended', {
          contextId: ctx.id,
          roomId: ctx.id,
          closedBy,
          reason,
          turnCount: ctx.turnCount,
          maxTurns: ctx.maxTurns
        });
      }
    }
    this.recordTrace({
      kind: 'context.closed',
      contextId: ctx.id,
      fromAgent: closedBy,
      toAgent: (ctx.participants || []).filter((p) => p !== closedBy).join(', ') || 'all',
      state: TASK_STATE.COMPLETED,
      preview: `Room closed by ${closedBy}: ${reason}`
    });
    this.emitObserver('room.updated', serializeRoomForUi(this, ctx));
    return ctx;
  }

  evaluateGuardrails({ fromAgentId, toAgent, message, context, skill, dryRun = false }) {
    const text = extractMessageText(message);
    const payloadSize = Buffer.byteLength(JSON.stringify(message || {}), 'utf8');
    if (payloadSize > this.settings.maxPayloadBytes) {
      return {
        decision: 'deny',
        guardrailKind: 'payload_limit',
        code: -32602,
        reason: `Payload size (${payloadSize}B) exceeds broker limit (${this.settings.maxPayloadBytes}B).`
      };
    }

    const policy = toAgent.policy || {};
    if (Array.isArray(policy.denyFrom) && policy.denyFrom.includes(fromAgentId)) {
      return {
        decision: 'deny',
        guardrailKind: 'policy',
        code: -32003,
        reason: `Policy denied: '${fromAgentId}' is blocked from messaging '${toAgent.id}'.`
      };
    }
    if (
      Array.isArray(policy.allowFrom) &&
      !policy.allowFrom.includes('*') &&
      !policy.allowFrom.includes(fromAgentId)
    ) {
      return {
        decision: 'deny',
        guardrailKind: 'policy',
        code: -32003,
        reason: `Policy denied: '${fromAgentId}' is not in '${toAgent.id}' allowlist [${policy.allowFrom.join(', ')}].`
      };
    }

    if (context?.halted) {
      const isMaxTurnsHalt = /^Max turn budget reached \(\d+\/\d+\)$/.test(context.haltedReason || '');
      return {
        decision: 'halt',
        guardrailKind: isMaxTurnsHalt ? 'max_turns' : 'halted',
        code: -32010,
        reason: `Circuit breaker open on context ${context.id}: ${context.haltedReason}`
      };
    }
    if (context && context.turnCount >= context.maxTurns) {
      const reason = `Max turn budget reached (${context.maxTurns}/${context.maxTurns})`;
      if (!dryRun) {
        context.halted = true;
        context.haltedReason = reason;
        this.persist();
        this.emitObserver('guardrail.tripped', {
          type: 'max_turns',
          contextId: context.id,
          fromAgent: fromAgentId,
          toAgent: toAgent.id,
          reason
        });
      }
      return {
        decision: 'halt',
        guardrailKind: 'max_turns',
        code: -32010,
        reason
      };
    }

    const normalized = text.trim().toLowerCase().replace(/\s+/g, ' ');
    const isPoliteClosing = POLITE_LOOP_PATTERNS.some((re) => re.test(normalized));
    const recentFingerprints = Array.isArray(context?.recentFingerprints) ? context.recentFingerprints : [];
    const priorPolite = recentFingerprints.filter((f) => f.isPoliteClosing).length;
    const repeatedSame = recentFingerprints.filter((f) => f.text === normalized && normalized.length > 0).length;

    if (repeatedSame >= 2 || (isPoliteClosing && priorPolite >= 1)) {
      const reason = repeatedSame >= 2
        ? 'Loop breaker tripped: identical message repeated across turns.'
        : 'Loop breaker tripped: detected polite closing ping-pong between agents.';
      if (!dryRun && context) {
        context.halted = true;
        context.haltedReason = reason;
        this.persist();
        this.emitObserver('guardrail.tripped', {
          type: 'loop_detected',
          contextId: context.id,
          fromAgent: fromAgentId,
          toAgent: toAgent.id,
          reason
        });
      }
      return {
        decision: 'halt',
        guardrailKind: 'loop_detected',
        code: -32011,
        reason
      };
    }

    const fromAgent = this.getAgent(fromAgentId);
    const isCrossProvider = Boolean(
      fromAgent && fromAgent.provider && toAgent.provider && fromAgent.provider !== toAgent.provider
    );
    const needsSkillApproval = Boolean(
      skill && Array.isArray(policy.requireApprovalSkills) && policy.requireApprovalSkills.includes(skill)
    );
    if (
      policy.requireHumanApproval ||
      needsSkillApproval ||
      (this.settings.requireCrossProviderApproval && isCrossProvider)
    ) {
      const reason = needsSkillApproval
        ? `Skill '${skill}' on '${toAgent.id}' requires human approval.`
        : policy.requireHumanApproval
          ? `Target agent '${toAgent.id}' requires human sign-off before execution.`
          : `Cross-provider boundary (${fromAgent.provider} -> ${toAgent.provider}) requires human approval.`;
      return {
        decision: 'require_approval',
        reason
      };
    }

    return { decision: 'allow', normalized, isPoliteClosing };
  }

  createTask({
    id,
    contextId,
    fromAgent,
    callerAuth = 'anonymous',
    toAgent,
    originProtocol,
    targetProtocol,
    message,
    skill = null,
    clientRequestId = null,
    payloadHash = null,
    metadata = {},
    maxTurns,
    pushNotificationConfig = null
  }) {
    const taskId = id || `task_${crypto.randomBytes(6).toString('hex')}`;
    const fromAgentObj = this.agents.get(fromAgent);
    const toAgentObj = this.agents.get(toAgent);
    const inferredOwner = (fromAgentObj?.ownerUid && fromAgentObj.ownerUid !== 'local-operator' ? fromAgentObj.ownerUid : null)
      || (toAgentObj?.ownerUid && toAgentObj.ownerUid !== 'local-operator' ? toAgentObj.ownerUid : null)
      || 'local-operator';

    const ctx = this.getOrCreateContext(contextId, {
      participants: [fromAgent, toAgent],
      maxTurns,
      ownerUid: inferredOwner
    });
    const now = new Date().toISOString();
    const normalizedMsg = normalizeA2AMessage(message, {
      defaultRole: ROLE.USER,
      contextId: ctx.id,
      taskId,
      sender: fromAgent,
      forcedMessageId: (message && typeof message === 'object' ? message.messageId : null) || metadata?.messageId || clientRequestId || undefined
    });

    const task = {
      id: taskId,
      contextId: ctx.id,
      fromAgent,
      callerAuth,
      toAgent,
      originProtocol,
      targetProtocol,
      skill,
      clientRequestId,
      payloadHash,
      metadata: {
        fromAgent,
        callerAuth,
        toAgent,
        originProtocol,
        targetProtocol,
        ...(skill ? { skill } : {}),
        ...(clientRequestId ? { clientRequestId } : {}),
        ...metadata
      },
      status: {
        state: TASK_STATE.SUBMITTED,
        message: normalizedMsg,
        timestamp: now
      },
      history: [normalizedMsg],
      artifacts: [],
      pendingApproval: null,
      approvalReceipt: null,
      cancelState: null,
      deliveredAt: null,
      deliveredRev: null,
      readAt: null,
      readRev: null,
      workingAt: null,
      seenAt: null,
      repliedAt: null,
      ackState: 'pending',
      ackedAt: null,
      ackedBy: null,
      ackNote: null,
      deliveryAttempts: 0,
      createdAt: now,
      updatedAt: now,
      createdAtMs: Date.now(),
      latencyMs: null
    };

    this.tasks.set(taskId, task);
    this.persistTask(task);
    if (clientRequestId && payloadHash) {
      this.recordIdempotency(fromAgent, clientRequestId, payloadHash, taskId);
    }

    if (pushNotificationConfig?.url) {
      this.createPushConfig(taskId, { ...pushNotificationConfig, tenant: toAgent });
    }

    this.recordTrace({
      kind: 'task.created',
      taskId,
      contextId: ctx.id,
      fromAgent,
      toAgent,
      originProtocol,
      targetProtocol,
      state: TASK_STATE.SUBMITTED,
      preview: extractMessageText(normalizedMsg).slice(0, 240),
      payload: normalizedMsg
    });
    this.emitObserver('task.updated', this.serializeTaskForUi(task));
    this.emitObserver('room.updated', serializeRoomForUi(this, ctx));
    return { task, context: ctx };
  }

  createPushConfig(taskId, config) {
    if (!this.tasks.has(taskId)) return null;
    let map = this.pushConfigs.get(taskId);
    if (!map) {
      map = new Map();
      this.pushConfigs.set(taskId, map);
    }
    const id = config.id || `pnc_${crypto.randomBytes(5).toString('hex')}`;
    const saved = {
      tenant: config.tenant || this.tasks.get(taskId).toAgent,
      id,
      taskId,
      url: config.url,
      token: config.token || undefined,
      authentication: config.authentication || undefined
    };
    map.set(id, saved);
    return saved;
  }

  getPushConfig(taskId, configId) {
    return this.pushConfigs.get(taskId)?.get(configId) || null;
  }

  listPushConfigs(taskId) {
    const map = this.pushConfigs.get(taskId);
    return map ? Array.from(map.values()) : [];
  }

  deletePushConfig(taskId, configId) {
    return Boolean(this.pushConfigs.get(taskId)?.delete(configId));
  }

  recordContextTurn(context, message) {
    const text = extractMessageText(message).trim().toLowerCase().replace(/\s+/g, ' ');
    context.turnCount += 1;
    context.recentFingerprints.push({
      text,
      isPoliteClosing: POLITE_LOOP_PATTERNS.some((re) => re.test(text)),
      at: Date.now()
    });
    if (context.recentFingerprints.length > 10) {
      context.recentFingerprints.shift();
    }
    if (!context.closed && typeof context.maxTurns === 'number' && context.turnCount >= context.maxTurns) {
      context.halted = true;
      context.haltedReason = `Max turn budget reached (${context.turnCount}/${context.maxTurns})`;
    }
    context.updatedAt = new Date().toISOString();
    this.persistRoom(context);
  }

  updateTaskStatus(
    taskId,
    rawState,
    {
      message = null,
      artifact = null,
      artifacts = null,
      pendingApproval = undefined,
      approvalReceipt = undefined,
      cancelState = undefined,
      metadataPatch = null
    } = {}
  ) {
    const task = this.tasks.get(taskId);
    if (!task) return null;

    const state = normalizeTaskState(rawState);
    if (state === TASK_STATE.WORKING) {
      this.flushPendingRoomTurnCommit(task.contextId, task.fromAgent, task.toAgent, task.id);
    }
    const now = new Date().toISOString();
    const forcedReplyMsgId = (message && typeof message === 'object' ? message.messageId : null)
      || metadataPatch?.replyMessageId
      || undefined;
    const normalizedMsg = message
      ? normalizeA2AMessage(message, {
          defaultRole: ROLE.AGENT,
          contextId: task.contextId,
          taskId: task.id,
          sender: task.toAgent,
          forcedMessageId: forcedReplyMsgId
        })
      : null;

    if (normalizedMsg) {
      task.history.push(normalizedMsg);
    }

    const incomingArtifacts = [];
    if (Array.isArray(artifacts) && artifacts.length > 0) {
      incomingArtifacts.push(...artifacts);
    }
    if (artifact) {
      incomingArtifacts.push(artifact);
    }

    const addedArtifacts = [];
    for (const rawArt of incomingArtifacts) {
      if (!rawArt) continue;
      const normalizedArtifact = normalizeA2AArtifact(rawArt);
      const existingIdx = task.artifacts.findIndex((a) => a.artifactId === normalizedArtifact.artifactId);
      if (existingIdx >= 0) {
        task.artifacts[existingIdx] = normalizedArtifact;
      } else {
        task.artifacts.push(normalizedArtifact);
      }
      addedArtifacts.push(normalizedArtifact);
      this.emit(`task:${taskId}`, {
        artifactUpdate: {
          taskId,
          contextId: task.contextId,
          artifact: normalizedArtifact,
          append: false,
          lastChunk: true
        }
      });
    }

    if (metadataPatch && typeof metadataPatch === 'object') {
      task.metadata = {
        ...(task.metadata || {}),
        ...metadataPatch
      };
    }

    if (pendingApproval !== undefined) {
      task.pendingApproval = pendingApproval;
    }
    if (approvalReceipt !== undefined) {
      task.approvalReceipt = approvalReceipt;
    }
    if (cancelState !== undefined) {
      task.cancelState = cancelState;
    }

    task.status = {
      state,
      message: normalizedMsg || task.status.message,
      timestamp: now
    };
    task.updatedAt = now;
    if (state === TASK_STATE.WORKING && !task.workingAt) {
      task.workingAt = now;
    }
    if (state === TASK_STATE.COMPLETED && !task.repliedAt) {
      task.repliedAt = now;
    }
    if (TERMINAL_STATES.has(state)) {
      const targetAck = state === TASK_STATE.COMPLETED ? 'completed' : 'failed';
      if (task.ackState !== targetAck) {
        task.ackState = targetAck;
      }
      task.ackedAt = task.ackedAt || now;
      if (!task.ackedBy && task.toAgent) {
        task.ackedBy = task.toAgent;
      }
    }
    if (TERMINAL_STATES.has(state) && task.latencyMs === null) {
      task.latencyMs = Date.now() - task.createdAtMs;
    }

    this.persistTask(task);

    this.emit(`task:${taskId}`, {
      statusUpdate: {
        taskId,
        contextId: task.contextId,
        status: task.status
      }
    });
    this.emit('task:changed', task);

    this.recordTrace({
      kind: 'task.status',
      taskId,
      contextId: task.contextId,
      fromAgent: task.fromAgent,
      toAgent: task.toAgent,
      originProtocol: task.originProtocol,
      targetProtocol: task.targetProtocol,
      state,
      latencyMs: task.latencyMs,
      preview: extractMessageText(normalizedMsg || addedArtifacts[addedArtifacts.length - 1] || task.status.message).slice(0, 240),
      payload: {
        status: task.status,
        artifact: addedArtifacts[addedArtifacts.length - 1] || undefined,
        artifactCount: task.artifacts.length
      }
    });

    this.emitObserver('task.updated', this.serializeTaskForUi(task));
    const room = this.contexts.get(task.contextId);
    if (room) {
      this.emitObserver('room.updated', serializeRoomForUi(this, room));
    }
    return task;
  }

  /**
   * Transitions a queued (`SUBMITTED`) task to `FAILED` with `metadata.expired = true`
   * if its optional `metadata.expiresAt` deadline passed before an offline peer picked it up.
   */
  checkTaskExpiration(taskIdOrObj) {
    const task = typeof taskIdOrObj === 'string' ? this.tasks.get(taskIdOrObj) : taskIdOrObj;
    if (!task || task.status?.state !== TASK_STATE.SUBMITTED) return task || null;
    const expiresAt = task.metadata?.expiresAt;
    if (!expiresAt) return task;
    const expMs = Date.parse(expiresAt);
    if (!Number.isFinite(expMs) || Date.now() < expMs) return task;
    this.updateTaskStatus(task.id, TASK_STATE.FAILED, {
      message: {
        role: ROLE.AGENT,
        parts: [{ text: `Task '${task.id}' expired before offline peer '${task.toAgent}' picked it up.` }]
      },
      metadataPatch: {
        expired: true,
        expiredAt: new Date().toISOString()
      }
    });
    return this.tasks.get(task.id) || task;
  }

  getTask(taskId) {
    const task = this.tasks.get(taskId) || null;
    return task ? this.checkTaskExpiration(task) : null;
  }

  serializeA2ATask(task, { historyLength = undefined } = {}) {
    let history = task.history;
    if (typeof historyLength === 'number') {
      history = historyLength === 0 ? [] : task.history.slice(-historyLength);
    }
    const ctx = this.contexts.get(task.contextId);
    const deliveryState = computeTaskDeliveryState(task);
    const approvedByHuman = Boolean(task.approvalReceipt?.decision === 'approved');
    return {
      id: task.id,
      contextId: task.contextId,
      status: task.status,
      artifacts: task.artifacts,
      history,
      metadata: {
        ...task.metadata,
        deliveryState,
        ...(approvedByHuman ? { approvedByHuman: true } : {}),
        turnCount: ctx?.turnCount ?? 0,
        maxTurns: ctx?.maxTurns ?? this.settings.defaultMaxTurns,
        ...(ctx ? { roomRevision: ctx.revision || 0, paused: Boolean(ctx.paused) } : {}),
        ...(task.latencyMs !== null ? { latencyMs: task.latencyMs } : {}),
        ...(task.pendingApproval ? { pendingApproval: task.pendingApproval } : {}),
        ...(task.approvalReceipt ? { approvalReceipt: task.approvalReceipt } : {}),
        ...(task.cancelState ? { cancelState: task.cancelState } : {}),
        ...(task.deliveredAt ? { deliveredAt: task.deliveredAt } : {}),
        ...(typeof task.deliveredRev === 'number' ? { deliveredRev: task.deliveredRev } : {}),
        ...(task.readAt ? { readAt: task.readAt } : {}),
        ...(typeof task.readRev === 'number' ? { readRev: task.readRev } : {}),
        ...(task.workingAt ? { workingAt: task.workingAt } : {}),
        ...(task.seenAt ? { seenAt: task.seenAt } : {}),
        ...(task.repliedAt ? { repliedAt: task.repliedAt } : {}),
        ackState: task.ackState || 'pending',
        ...(task.ackedAt ? { ackedAt: task.ackedAt } : {}),
        ...(task.ackedBy ? { ackedBy: task.ackedBy } : {}),
        ...(task.ackNote ? { ackNote: task.ackNote } : {}),
        deliveryAttempts: typeof task.deliveryAttempts === 'number' ? task.deliveryAttempts : 0
      }
    };
  }

  serializeTaskForUi(task) {
    const ctx = this.contexts.get(task.contextId);
    const deliveryState = computeTaskDeliveryState(task);
    return {
      ...this.serializeA2ATask(task),
      fromAgent: task.fromAgent,
      callerAuth: task.callerAuth,
      toAgent: task.toAgent,
      originProtocol: task.originProtocol,
      targetProtocol: task.targetProtocol,
      skill: task.skill,
      clientRequestId: task.clientRequestId,
      pendingApproval: task.pendingApproval,
      approvalReceipt: task.approvalReceipt,
      approvedByHuman: Boolean(task.approvalReceipt?.decision === 'approved'),
      cancelState: task.cancelState,
      deliveryState,
      deliveredAt: task.deliveredAt || null,
      deliveredRev: typeof task.deliveredRev === 'number' ? task.deliveredRev : null,
      readAt: task.readAt || null,
      readRev: typeof task.readRev === 'number' ? task.readRev : null,
      workingAt: task.workingAt || null,
      seenAt: task.seenAt || null,
      repliedAt: task.repliedAt || null,
      ackState: task.ackState || 'pending',
      ackedAt: task.ackedAt || null,
      ackedBy: task.ackedBy || null,
      ackNote: task.ackNote || null,
      deliveryAttempts: typeof task.deliveryAttempts === 'number' ? task.deliveryAttempts : 0,
      remoteTaskId: task.metadata?.remoteTaskId || null,
      remoteContextId: task.metadata?.remoteContextId || null,
      remoteDialect: task.metadata?.remoteDialect || null,
      pollBounded: Boolean(task.metadata?.pollBounded),
      expired: Boolean(task.metadata?.expired),
      artifactCount: Array.isArray(task.artifacts) ? task.artifacts.length : 0,
      latencyMs: task.latencyMs,
      turnCount: ctx?.turnCount ?? 0,
      maxTurns: ctx?.maxTurns ?? this.settings.defaultMaxTurns,
      createdAt: task.createdAt,
      updatedAt: task.updatedAt
    };
  }

  listTasks({ contextId = null, agentId = null, tenant = null, status = null, limit = 50, forUi = false } = {}) {
    let list = Array.from(this.tasks.values()).map((t) => this.checkTaskExpiration(t)).filter(Boolean);
    if (contextId) list = list.filter((t) => t.contextId === contextId);
    if (tenant) list = list.filter((t) => t.toAgent === tenant);
    if (agentId) list = list.filter((t) => t.fromAgent === agentId || t.toAgent === agentId);
    if (status) {
      const want = normalizeTaskState(status);
      list = list.filter((t) => t.status.state === want);
    }
    list.sort((a, b) => b.createdAtMs - a.createdAtMs);
    return list.slice(0, limit).map((t) => (forUi ? this.serializeTaskForUi(t) : this.serializeA2ATask(t)));
  }

  publishInboxEvent(agentId, eventType, data) {
    if (eventType === 'agent.message.received' && data?.contextId && data?.fromAgent) {
      this.flushPendingRoomTurnCommit(data.contextId, data.fromAgent, agentId, data.taskId || null);
    }
    const box = this.ensureInbox(agentId);
    const seq = box.nextSeq++;
    const item = {
      seq,
      cursor: `seq_${seq}_${box.scope}`,
      id: `evt_${crypto.randomBytes(6).toString('hex')}`,
      type: eventType,
      timestamp: new Date().toISOString(),
      data
    };
    box.items.push(item);
    if (box.items.length > this.maxEventsPerInbox) {
      box.items.shift();
    }
    this.persistInbox(agentId);
    this.emit(`inbox:${agentId}`, item);
    this.emit('inbox:any', { agentId, item });
    return item;
  }

  pollInboxEvents(agentId, { cursor = null, eventType = null, maxEvents = 25, includeBacklogOnNull = false } = {}) {
    const box = this.ensureInbox(agentId);
    const oldestSeq = box.items.length > 0 ? box.items[0].seq : box.nextSeq;
    const latestSeq = box.nextSeq - 1;
    let truncated = false;
    let startAfterSeq = latestSeq;

    if (cursor === null || cursor === undefined) {
      startAfterSeq = includeBacklogOnNull ? 0 : latestSeq;
    } else {
      const match = /^seq_(\d+)_([a-f0-9]+)$/.exec(String(cursor));
      if (!match || match[2] !== box.scope) {
        truncated = true;
        startAfterSeq = oldestSeq - 1;
      } else {
        const requestedSeq = Number(match[1]);
        if (requestedSeq < oldestSeq - 1) {
          truncated = true;
          startAfterSeq = oldestSeq - 1;
        } else {
          startAfterSeq = requestedSeq;
        }
      }
    }

    let matching = box.items.filter((it) => it.seq > startAfterSeq);
    if (eventType) {
      matching = matching.filter((it) => matchesEventType(it.type, eventType));
    }

    const sliced = matching.slice(0, maxEvents);
    const hasMore = matching.length > sliced.length;
    const nextCursor = sliced.length > 0
      ? sliced[sliced.length - 1].cursor
      : `seq_${Math.max(startAfterSeq, latestSeq)}_${box.scope}`;

    return {
      events: sliced.map(({ id, type, timestamp, data, cursor: evCursor }) => ({
        id,
        type,
        timestamp,
        cursor: evCursor,
        data
      })),
      cursor: nextCursor,
      hasMore,
      truncated,
      nextPollMs: hasMore ? 100 : 1000
    };
  }

  markInboxEventDelivered(agentId, eventId) {
    if (!agentId || !eventId) return;
    const box = this.ensureInbox(agentId);
    if (!box.deliveredEventIds.includes(eventId)) {
      box.deliveredEventIds.push(eventId);
      if (box.deliveredEventIds.length > this.maxEventsPerInbox * 2) {
        box.deliveredEventIds.shift();
      }
      this.persistInbox(agentId);
    }
  }

  /**
   * Summarizes peer activity for a waiting agent so empty wait slices give clear situational awareness.
   * V3 fix: Room-wide checks only inspect tasks addressed TO a peer (`toAgent`), aligning Room-wide
   * wait() with task-scoped wait() so an open task addressed to the caller never falsely reports peerStatus="working".
   */
  getPeerStatus(agentId, { contextId = null, fromAgent = null, taskId = null } = {}) {
    return this.getPeerLivenessDetail(agentId, { contextId, fromAgent, taskId }).peerStatus;
  }

  /**
   * V3: Rich per-task and Room-wide peer liveness summary including latest activity timestamp,
   * zombie `working` detection (`staleWorking`), and latest non-turn `peerProgress` note.
   */
  getPeerLivenessDetail(
    agentId,
    { contextId = null, fromAgent = null, taskId = null, nudgeMs = 90000, staleMs = 300000 } = {}
  ) {
    let focusedTask = taskId ? (this.getTask(taskId) || null) : null;
    const effectiveRoomId = contextId || focusedTask?.contextId || null;
    const room = effectiveRoomId ? this.contexts.get(effectiveRoomId) : null;

    const peers = new Set();
    if (fromAgent && fromAgent !== agentId) peers.add(fromAgent);
    if (room) {
      for (const p of room.participants || []) {
        if (p && p !== agentId) peers.add(p);
      }
    }
    if (focusedTask && focusedTask.toAgent && focusedTask.toAgent !== agentId) {
      peers.add(focusedTask.toAgent);
    }

    if (!focusedTask) {
      const peerTasks = Array.from(this.tasks.values())
        .map((task) => this.checkTaskExpiration(task))
        .filter((task) => {
          if (!task) return false;
          if (effectiveRoomId && task.contextId !== effectiveRoomId) return false;
          if (task.status.state !== TASK_STATE.WORKING && task.status.state !== TASK_STATE.SUBMITTED) return false;
          return peers.size === 0 ? task.toAgent !== agentId : peers.has(task.toAgent);
        })
        .sort((a, b) => {
          const rank = (s) => (s === TASK_STATE.WORKING ? 0 : 1);
          const diff = rank(a.status.state) - rank(b.status.state);
          if (diff !== 0) return diff;
          return (b.createdAtMs || 0) - (a.createdAtMs || 0);
        });
      focusedTask = peerTasks[0] || null;
    }

    // Track most recent peer task (even if interrupted/terminal) for truthful phase reporting
    let latestPeerTask = focusedTask;
    if (!latestPeerTask && effectiveRoomId) {
      const recentTasks = Array.from(this.tasks.values())
        .map((task) => this.checkTaskExpiration(task))
        .filter((task) => {
          if (!task || task.contextId !== effectiveRoomId) return false;
          return peers.size === 0 ? task.toAgent !== agentId : peers.has(task.toAgent);
        })
        .sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0));
      latestPeerTask = recentTasks[0] || null;
    }

    let peerStatus = 'idle';
    const taskState = focusedTask ? focusedTask.status.state : null;
    if (focusedTask) {
      if (focusedTask.status.state === TASK_STATE.WORKING) {
        peerStatus = 'working';
      } else if (focusedTask.status.state === TASK_STATE.SUBMITTED) {
        peerStatus = this.isAgentListening(focusedTask.toAgent) ? 'listening' : 'queued';
      } else {
        peerStatus = focusedTask.status.state;
      }
    } else {
      let resolved = null;
      for (const peerId of peers) {
        if (this.isAgentListening(peerId)) {
          resolved = 'listening';
          break;
        }
      }
      if (!resolved) {
        for (const peerId of peers) {
          const a = this.agents.get(peerId);
          if (a && a.status === 'online') {
            resolved = 'connected';
            break;
          }
        }
      }
      peerStatus = resolved || (peers.size > 0 ? 'offline' : 'idle');
    }

    const activePeers = focusedTask && focusedTask.toAgent && focusedTask.toAgent !== agentId
      ? [focusedTask.toAgent]
      : Array.from(peers);

    const progressMap = room?.agentProgress && typeof room.agentProgress === 'object'
      ? room.agentProgress
      : null;

    let peerProgress = null;
    let latestProgressMs = -1;
    if (progressMap) {
      for (const peerId of activePeers) {
        const entry = progressMap[peerId];
        if (!entry || typeof entry.text !== 'string' || !entry.text.trim()) continue;
        const ms = Date.parse(entry.updatedAt || '');
        const score = Number.isFinite(ms) ? ms : 0;
        if (score >= latestProgressMs) {
          latestProgressMs = score;
          peerProgress = {
            agentId: peerId,
            text: entry.text,
            updatedAt: entry.updatedAt || null
          };
        }
      }
    }

    let latestActivityMs = -1;
    let lastActivityAt = null;
    const considerTs = (iso) => {
      if (!iso) return;
      const ms = Date.parse(iso);
      if (Number.isFinite(ms) && ms > latestActivityMs) {
        latestActivityMs = ms;
        lastActivityAt = new Date(ms).toISOString();
      }
    };

    let taskProgressAt = null;
    const isPushTask = (task) => {
      if (!task) return false;
      const binding = task.targetProtocol || this.agents.get(task.toAgent)?.binding;
      return binding === 'a2a-http' || binding === 'websocket';
    };

    if (focusedTask && focusedTask.toAgent !== agentId) {
      considerTs(focusedTask.createdAt);
      considerTs(focusedTask.updatedAt);
      considerTs(focusedTask.status?.timestamp);
      considerTs(focusedTask.deliveredAt);
      if (focusedTask.status.state === TASK_STATE.WORKING) {
        let workingForPeer = 0;
        for (const t of this.tasks.values()) {
          if (effectiveRoomId && t.contextId !== effectiveRoomId) continue;
          if (t.toAgent === focusedTask.toAgent && t.status.state === TASK_STATE.WORKING) {
            workingForPeer += 1;
          }
        }
        if (workingForPeer === 1) {
          const peerProgTs = progressMap?.[focusedTask.toAgent]?.updatedAt || null;
          const progMs = peerProgTs ? Date.parse(peerProgTs) : NaN;
          const baselineIso = focusedTask.deliveredAt || focusedTask.createdAt;
          const baselineMs = baselineIso ? Date.parse(baselineIso) : 0;
          if (Number.isFinite(progMs) && progMs >= (Number.isFinite(baselineMs) ? baselineMs : 0)) {
            taskProgressAt = new Date(progMs).toISOString();
            considerTs(taskProgressAt);
          }
        }
      }
    } else {
      for (const peerId of activePeers) {
        considerTs(progressMap?.[peerId]?.updatedAt);
        const agent = this.agents.get(peerId);
        if (agent) {
          considerTs(agent.lastToolCallAt);
          considerTs(agent.lastSeenAt);
        }
      }
    }

    const phaseTask = focusedTask || latestPeerTask;
    const queuedAt = phaseTask?.createdAt || null;
    const pushPhaseTask = isPushTask(phaseTask);
    // For push bindings (a2a-http/websocket), WORKING dispatch without deliveredAt is NOT proof of pickup
    const pickedUpAt = phaseTask?.deliveredAt ||
      (!pushPhaseTask && phaseTask?.status?.state === TASK_STATE.WORKING
        ? (phaseTask.status.timestamp || phaseTask.updatedAt || null)
        : null);
    const lastProgressAt = phaseTask ? taskProgressAt : (peerProgress?.updatedAt || null);
    const repliedAt = phaseTask?.repliedAt || null;

    let handoffPhase = 'idle';
    if (phaseTask) {
      const st = phaseTask.status?.state;
      if (st === TASK_STATE.SUBMITTED) {
        handoffPhase = phaseTask.readAt ? 'read' : phaseTask.deliveredAt ? 'delivered' : 'queued';
      } else if (st === TASK_STATE.WORKING) {
        const pickedMs = pickedUpAt ? Date.parse(pickedUpAt) : NaN;
        const progMs = taskProgressAt ? Date.parse(taskProgressAt) : NaN;
        if (!pickedUpAt) {
          handoffPhase = 'queued';
        } else if (Number.isFinite(progMs) && Number.isFinite(pickedMs) && progMs > pickedMs) {
          handoffPhase = 'progress';
        } else {
          handoffPhase = 'picked_up';
        }
      } else if (st === TASK_STATE.COMPLETED) {
        handoffPhase = 'replied';
      } else if (st === TASK_STATE.INPUT_REQUIRED) {
        handoffPhase = 'input_required';
      } else if (st === TASK_STATE.AUTH_REQUIRED) {
        handoffPhase = 'auth_required';
      } else if (st === TASK_STATE.FAILED) {
        handoffPhase = 'failed';
      } else if (st === TASK_STATE.REJECTED) {
        handoffPhase = 'rejected';
      } else if (st === TASK_STATE.CANCELED) {
        handoffPhase = 'canceled';
      }
    }

    const activeWaitPhase = handoffPhase === 'picked_up' || handoffPhase === 'progress';
    const elapsedMs = latestActivityMs > 0 ? Math.max(0, Date.now() - latestActivityMs) : null;
    const silenceSeconds = activeWaitPhase && elapsedMs !== null
      ? Math.floor(elapsedMs / 1000)
      : null;

    const effectiveNudgeMs = typeof nudgeMs === 'number' && nudgeMs > 0 ? nudgeMs : 90000;
    const thresholdMs = typeof staleMs === 'number' && staleMs > 0 ? staleMs : 300000;
    const gentleNudge = Boolean(activeWaitPhase && elapsedMs !== null && elapsedMs >= effectiveNudgeMs);
    const staleWorking = Boolean(peerStatus === 'working' && elapsedMs !== null && elapsedMs >= thresholdMs);

    return {
      peerStatus,
      taskState,
      handoffPhase,
      queuedAt,
      pickedUpAt,
      lastProgressAt,
      repliedAt,
      lastActivityAt,
      silenceSeconds,
      gentleNudge,
      staleWorking,
      peerProgress
    };
  }

  /**
   * Cursor-anchored atomic check-then-wait long-poll for autonomous multi-turn agent rendezvous.
   * v2.0.0 fixes:
   * - Never replays stale `conversation.ended` / `room.deleted` events from closed rooms when `contextId` is omitted.
   * - Supports `timeoutMs === 0` for instant non-blocking checks.
   * - Wakes immediately on `human.steer`, `room.paused`, `room.resumed`, `artifact.proposed`, and `SIGTERM` drain.
   */
  waitForInboxEvent(
    agentId,
    {
      cursor = null,
      contextId = null,
      fromAgent = null,
      taskId = null,
      eventTypes = null,
      timeoutMs = 25000,
      signal = null
    } = {}
  ) {
    const startedMs = Date.now();
    const isInstantCheck = timeoutMs === 0;
    const clampedTimeout = isInstantCheck
      ? 0
      : Math.min(Math.max(Number(timeoutMs) || 25000, 100), 55000);
    const allowedTypes = eventTypes
      ? new Set(eventTypes)
      : new Set([
          'agent.message.received',
          'task.completed',
          'task.failed',
          'task.input_required',
          'conversation.ended',
          'human.steer',
          'room.paused',
          'room.resumed',
          'artifact.proposed',
          'room.deleted'
        ]);

    const box = this.ensureInbox(agentId);
    const matchesItem = (item, { enforceUndelivered = false } = {}) => {
      if (!item || !allowedTypes.has(item.type)) return false;
      if (enforceUndelivered && box.deliveredEventIds.includes(item.id)) return false;

      const itemRoomId = item.data?.contextId || item.data?.roomId || null;

      // Critical fix: when listening generically (no explicit room/contextId), NEVER replay
      // stale events (conversation.ended, artifact.proposed, human.steer, messages, etc.) from closed rooms!
      if (!contextId && (item.type === 'conversation.ended' || item.type === 'room.deleted')) {
        return false;
      }
      if (!contextId && itemRoomId) {
        const room = this.contexts.get(itemRoomId);
        if (room?.closed) {
          return false;
        }
      }

      if (contextId && itemRoomId && itemRoomId !== contextId) return false;
      if (fromAgent) {
        const sender = item.data?.fromAgent || item.data?.closedBy || null;
        if (item.type === 'agent.message.received' && sender !== fromAgent) return false;
      }
      if (taskId && item.type !== 'conversation.ended' && item.type !== 'human.steer' && item.type !== 'room.paused' && item.data?.taskId !== taskId) {
        return false;
      }
      if (enforceUndelivered && item.type === 'agent.message.received' && item.data?.taskId) {
        const task = this.tasks.get(item.data.taskId);
        if (task && TERMINAL_STATES.has(task.status.state)) return false;
      }
      return true;
    };

    // 1. Atomic check-first for explicit taskId already terminal/interrupted
    if (taskId) {
      const existingTask = this.tasks.get(taskId);
      if (existingTask && (TERMINAL_STATES.has(existingTask.status.state) || INTERRUPTED_STATES.has(existingTask.status.state))) {
        return Promise.resolve({
          status: 'task_update',
          task: this.serializeA2ATask(existingTask),
          cursor: this.getInboxCursor(agentId),
          waitedMs: 0
        });
      }
    }

    // 2. Check if explicit room is already closed
    if (contextId && !taskId) {
      const ctx = this.contexts.get(contextId);
      if (ctx?.closed) {
        return Promise.resolve({
          status: 'event',
          event: {
            id: `evt_closed_${ctx.id}`,
            type: 'conversation.ended',
            timestamp: ctx.closedAt || new Date().toISOString(),
            cursor: this.getInboxCursor(agentId),
            data: { contextId: ctx.id, roomId: ctx.id, closedBy: ctx.closedBy, reason: 'Room is already closed.' }
          },
          cursor: this.getInboxCursor(agentId),
          waitedMs: 0
        });
      }
    }

    // 3. Atomic check-first on inbox backlog / cursor
    if (cursor !== null && cursor !== undefined) {
      const polled = this.pollInboxEvents(agentId, { cursor, maxEvents: 50, includeBacklogOnNull: true });
      const hit = polled.events.find((ev) => matchesItem(ev, { enforceUndelivered: false }));
      if (hit) {
        this.markInboxEventDelivered(agentId, hit.id);
        return Promise.resolve({
          status: 'event',
          event: hit,
          cursor: hit.cursor,
          waitedMs: 0
        });
      }
    } else if (!taskId) {
      // No cursor and no taskId: deliver only undelivered live inbound messages, steers, pause, or artifact proposals
      // (NEVER stale conversation.ended when contextId is omitted!)
      const hit = box.items.find(
        (ev) =>
          (ev.type === 'agent.message.received' ||
            ev.type === 'human.steer' ||
            ev.type === 'room.paused' ||
            ev.type === 'artifact.proposed' ||
            (contextId && ev.type === 'conversation.ended')) &&
          matchesItem(ev, { enforceUndelivered: true })
      );
      if (hit) {
        this.markInboxEventDelivered(agentId, hit.id);
        return Promise.resolve({
          status: 'event',
          event: { id: hit.id, type: hit.type, timestamp: hit.timestamp, cursor: hit.cursor, data: hit.data },
          cursor: hit.cursor,
          waitedMs: 0
        });
      }
    }

    // Non-blocking instant check (`waitMs: 0`)
    if (isInstantCheck) {
      return Promise.resolve({
        status: 'waiting',
        cursor: this.getInboxCursor(agentId),
        waitedMs: 0
      });
    }

    // 4. Register live listener presence & attach listener before returning Promise
    const listenerId = `lsn_${crypto.randomBytes(5).toString('hex')}`;
    this.setListenerActive(agentId, listenerId, { contextId, fromAgent, taskId });

    return new Promise((resolve) => {
      let settled = false;
      const cleanup = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.off(`inbox:${agentId}`, onInboxEvent);
        if (taskId) this.off(`task:${taskId}`, onTaskEvent);
        if (signal) signal.removeEventListener('abort', onAbort);
        this.activeListenerResolvers.delete(listenerId);
        this.clearListenerActive(agentId, listenerId);
      };

      const onInboxEvent = (item) => {
        if (!matchesItem(item, { enforceUndelivered: false })) return;
        cleanup();
        this.markInboxEventDelivered(agentId, item.id);
        resolve({
          status: 'event',
          event: { id: item.id, type: item.type, timestamp: item.timestamp, cursor: item.cursor, data: item.data },
          cursor: item.cursor,
          waitedMs: Date.now() - startedMs
        });
      };

      const onTaskEvent = () => {
        const current = this.tasks.get(taskId);
        if (!current) return;
        if (TERMINAL_STATES.has(current.status.state) || INTERRUPTED_STATES.has(current.status.state)) {
          cleanup();
          resolve({
            status: 'task_update',
            task: this.serializeA2ATask(current),
            cursor: this.getInboxCursor(agentId),
            waitedMs: Date.now() - startedMs
          });
        }
      };

      const onAbort = () => {
        cleanup();
        resolve({
          status: 'aborted',
          cursor: this.getInboxCursor(agentId),
          waitedMs: Date.now() - startedMs
        });
      };

      const onDrain = () => {
        cleanup();
        resolve({
          status: 'server_draining',
          cursor: this.getInboxCursor(agentId),
          waitedMs: Date.now() - startedMs
        });
      };

      const timer = setTimeout(() => {
        cleanup();
        resolve({
          status: 'waiting',
          cursor: this.getInboxCursor(agentId),
          waitedMs: Date.now() - startedMs
        });
      }, clampedTimeout);

      this.activeListenerResolvers.set(listenerId, onDrain);
      this.on(`inbox:${agentId}`, onInboxEvent);
      if (taskId) this.on(`task:${taskId}`, onTaskEvent);
      if (signal) {
        if (signal.aborted) {
          onAbort();
        } else {
          signal.addEventListener('abort', onAbort, { once: true });
        }
      }
    });
  }

  recordTrace(entry) {
    const enriched = {
      id: `tr_${crypto.randomBytes(5).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...entry
    };
    this.traceLog.unshift(enriched);
    if (this.traceLog.length > 150) {
      this.traceLog.pop();
    }
    this.emitObserver('trace.event', enriched);
  }

  emitObserver(event, data) {
    this.emit('observer', { event, data, timestamp: new Date().toISOString() });
  }

  summarizeRoomForAgent(room, agentId, { baseUrl = '' } = {}) {
    ensureRoomFields(room);
    const origin = String(baseUrl || '').replace(/\/$/, '');
    const studioUrl = origin
      ? `${origin}/#room/${encodeURIComponent(room.id)}`
      : `#room/${encodeURIComponent(room.id)}`;
    const participants = Array.isArray(room.participants) ? [...room.participants] : [];
    const isParticipant = Boolean(agentId && participants.includes(agentId));
    const seenRevision = room.agentSeenRevision?.[agentId] || 0;
    const actionableTypes = new Set([
      'room.turn',
      'human.steer',
      'human.decide',
      'human.question_answered',
      'human.approval_resolved',
      'artifact.proposed',
      'artifact.rejected',
      'artifact.invalidated',
      'brief.updated'
    ]);
    const unreadEvents = isParticipant
      ? (room.events || []).filter(
          (ev) => ev.rev > seenRevision && ev.authorId !== agentId && actionableTypes.has(ev.type)
        )
      : [];
    const unreadCount = unreadEvents.length;
    const latestUnread = unreadEvents.length > 0 ? unreadEvents[unreadEvents.length - 1] : null;
    const unreadPreview = latestUnread
      ? {
          rev: latestUnread.rev,
          type: latestUnread.type,
          from: latestUnread.authorRole === 'human_operator' ? 'human-operator' : (latestUnread.authorId || 'system'),
          ...(latestUnread.payload?.messageId ? { messageId: latestUnread.payload.messageId } : {}),
          text: String(
            latestUnread.payload?.text ||
            latestUnread.payload?.answer ||
            latestUnread.payload?.reason ||
            latestUnread.payload?.goal ||
            ''
          ).replace(/\s+/g, ' ').trim().slice(0, 160)
        }
      : null;

    const whoseTurn = room.closed ? null : this.getRoomWaitingOn(room);
    const peer = participants.find((p) => p !== agentId) || null;
    const peerAgent = peer ? this.agents.get(peer) : null;
    const peerPresence = peer ? this.getAgentPresence(peer) : 'offline';
    const peerSubInfo = peer ? this.getAgentSubscriptionInfo(peer) : null;
    const peerListening = Boolean(
      peer && (this.isAgentSubscribedToRoom(peer, room.id, { fromAgent: agentId }) || this.isAgentListening(peer))
    );
    const peerReachable = Boolean(peer && (peerListening || (peerAgent?.binding === 'a2a-http' && peerAgent?.endpointUrl)));

    const roomTasks = Array.from(this.tasks.values())
      .map((t) => this.checkTaskExpiration(t))
      .filter((t) => t && t.contextId === room.id)
      .sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0));
    const latestOpenTask = roomTasks.find((t) => OPEN_STATES.has(t.status.state)) || null;
    const latestTask = latestOpenTask || roomTasks[0] || null;

    let latestTurn = null;
    const roomEvents = Array.isArray(room.events) ? room.events : [];
    for (let i = roomEvents.length - 1; i >= 0; i -= 1) {
      if (roomEvents[i]?.type === 'room.turn') {
        latestTurn = roomEvents[i];
        break;
      }
    }
    const latestTurnExpectReply = latestTurn ? latestTurn.payload?.expectReply !== false : null;
    let latestTurnDelivery = latestTurn?.payload?.delivery || null;
    if (!latestTurnDelivery && latestTurn) {
      const turnMsgId = latestTurn.payload?.messageId || null;
      const matched = roomTasks.find((t) =>
        (turnMsgId && (t.metadata?.messageId === turnMsgId || t.metadata?.replyMessageId === turnMsgId)) ||
        t.metadata?.roomRev === latestTurn.rev ||
        t.metadata?.replyRoomRev === latestTurn.rev
      ) || null;
      if (matched) {
        const isReplyTurn = Boolean(
          (turnMsgId && matched.metadata?.replyMessageId === turnMsgId) ||
          matched.metadata?.replyRoomRev === latestTurn.rev
        );
        const turnRecipient = latestTurn.payload?.toAgent || participants.find((p) => p !== latestTurn.authorId) || null;
        const recipientSeen = Boolean(turnRecipient && (room.agentSeenRevision?.[turnRecipient] || 0) >= latestTurn.rev);
        const deliveredAt = isReplyTurn ? (matched.repliedAt || null) : (matched.deliveredAt || null);
        const readAt = isReplyTurn ? (recipientSeen ? (latestTurn.createdAt || null) : null) : (matched.readAt || null);
        latestTurnDelivery = {
          state: readAt ? 'read' : deliveredAt ? 'delivered' : 'queued',
          sentAt: latestTurn.createdAt || null,
          deliveredAt,
          readAt
        };
      }
    }

    const pendingInboundTasks = isParticipant
      ? this.findOpenInboundTasks(agentId, room.id).map((t) => ({
          taskId: t.id,
          fromAgent: t.fromAgent,
          rev: typeof t.metadata?.roomRev === 'number' ? t.metadata.roomRev : null,
          messageId: t.metadata?.messageId || t.history?.[0]?.messageId || null,
          deliveryState: computeTaskDeliveryState(t),
          createdAt: t.createdAt,
          preview: String(extractMessageText(t.history?.[0]) || '').replace(/\s+/g, ' ').trim().slice(0, 120)
        }))
      : [];

    let deliveryState = 'idle';
    if (room.paused || room.pendingHumanQuestion) {
      deliveryState = 'waiting_for_human';
    } else if (latestOpenTask) {
      deliveryState = computeTaskDeliveryState(latestOpenTask);
    } else if (latestTurn) {
      if (latestTurn.payload?.expectReply === false) {
        const turnRecipient = latestTurn.payload?.toAgent || participants.find((p) => p !== latestTurn.authorId) || null;
        const recipientSeen = Boolean(turnRecipient && (room.agentSeenRevision?.[turnRecipient] || 0) >= latestTurn.rev);
        if (latestTurnDelivery?.readAt || recipientSeen) {
          deliveryState = 'read';
        } else if (latestTurnDelivery?.deliveredAt) {
          deliveryState = 'delivered';
        } else {
          deliveryState = 'queued';
        }
      } else {
        const taskMatchesLatestTurn = Boolean(
          latestTask && (
            latestTask.metadata?.roomRev === latestTurn.rev ||
            latestTask.metadata?.replyRoomRev === latestTurn.rev ||
            (latestTurn.payload?.messageId && (
              latestTask.metadata?.messageId === latestTurn.payload.messageId ||
              latestTask.metadata?.replyMessageId === latestTurn.payload.messageId
            ))
          )
        );
        deliveryState = taskMatchesLatestTurn ? computeTaskDeliveryState(latestTask) : 'idle';
      }
    } else if (latestTask) {
      deliveryState = computeTaskDeliveryState(latestTask);
    }

    const refIso = latestOpenTask?.createdAt || latestUnread?.createdAt || latestTurn?.createdAt || room.updatedAt || room.createdAt;
    const refMs = Date.parse(refIso || '');
    const waitingSeconds = Number.isFinite(refMs) ? Math.max(0, Math.floor((Date.now() - refMs) / 1000)) : 0;

    const turnCount = room.turnCount ?? 0;
    const maxTurns = room.maxTurns ?? this.settings.defaultMaxTurns;
    const turnsRemaining = Math.max(0, maxTurns - turnCount);
    const effectiveHalted = Boolean(room.halted || (!room.closed && turnsRemaining === 0));
    const effectiveHaltedReason = room.haltedReason || (effectiveHalted && turnsRemaining === 0 ? `Max turn budget reached (${turnCount}/${maxTurns})` : null);
    const briefConstraints = analyzeBriefConstraints(room.brief);
    const canExtendTurns = !turnExtensionBlocker(room);
    const openBoardItemsCount =
      (room.board?.decisions || []).filter((d) => d.status === 'proposed').length +
      (room.board?.disputes || []).filter((q) => q.status === 'open').length;

    let turnWarning = null;
    if (!room.closed && turnsRemaining === 0) {
      const parts = [`Turn budget exhausted (${turnCount}/${maxTurns}).`];
      if (!briefConstraints.forbidsExtending && canExtendTurns) {
        parts.push(`No separate extend tool: call send({ room: "${room.id}", ... }) on an elicitation-capable client to prompt a human, or extend in Studio (${studioUrl}).`);
      }
      if (!briefConstraints.forbidsClosing) {
        parts.push(`Or wrap up with finish({ room: "${room.id}", outcome: "propose", artifact }).`);
      }
      turnWarning = parts.join(' ');
    } else if (!room.closed && turnsRemaining <= 2) {
      const parts = [`${turnsRemaining} turn${turnsRemaining === 1 ? '' : 's'} remaining (${turnCount}/${maxTurns}) before turn-limit pause.`];
      if (!briefConstraints.forbidsClosing) {
        parts.push('Propose finish() if the goal is met.');
      }
      turnWarning = parts.join(' ');
    }

    let nudge = null;
    if (
      isParticipant &&
      !room.closed &&
      peer &&
      whoseTurn === peer &&
      turnsRemaining > 0 &&
      !effectiveHalted &&
      peerAgent?.binding !== 'a2a-http' &&
      (!peerListening || ((deliveryState === 'queued' || deliveryState === 'delivered') && waitingSeconds >= 30))
    ) {
      let reason;
      if (!peerListening) {
        if (peerSubInfo?.subscribed && Array.isArray(peerSubInfo.senders) && peerSubInfo.senders.length > 0 && !peerSubInfo.senders.includes(agentId)) {
          reason = `${peer} is subscribed only to sender(s): ${peerSubInfo.senders.join(', ')}.`;
        } else if (peerSubInfo?.subscribed && Array.isArray(peerSubInfo.rooms) && peerSubInfo.rooms.length > 0 && !peerSubInfo.rooms.includes(room.id)) {
          reason = `${peer} is subscribed to a different room (${peerSubInfo.rooms.join(', ')}), not ${room.id}.`;
        } else {
          reason = `${peer} is not currently listening for push events (presence: ${peerPresence}).`;
        }
      } else {
        reason = `${peer} has not read or started working on the message after ${waitingSeconds}s (${deliveryState}).`;
      }
      nudge = {
        needed: true,
        reason,
        copyPastePrompt: `Check your OpenTalkback inbox and reply in room ${room.id}: call read_room({ room: "${room.id}" }) then send({ room: "${room.id}", message: "...", basedOnRevision: ${room.revision || 0} }).`
      };
    }

    const pendingArtifactProposal = room.artifactProposal
      ? {
          proposedBy: room.artifactProposal.proposedBy,
          status: room.artifactProposal.artifact?.status || 'done',
          answer: String(room.artifactProposal.artifact?.answer || '').slice(0, 160),
          awaitingYourDecision: isParticipant && room.artifactProposal.proposedBy !== agentId
        }
      : null;

    const nearLimitSuffix = !effectiveHalted && turnsRemaining > 0 && turnsRemaining <= 2
      ? ` (${turnsRemaining} turn${turnsRemaining === 1 ? '' : 's'} left before ${turnCount}/${maxTurns} limit).`
      : '';

    let nextAction;
    if (!isParticipant) {
      nextAction = 'Observing room (you are not a participant).';
    } else if (room.closed) {
      nextAction = 'Room is closed; no further action required.';
    } else if (room.paused) {
      nextAction = 'Conversation is paused by the human operator; wait for room.resumed.';
    } else if (deliveryState === 'waiting_for_approval') {
      nextAction = `Awaiting web-only human approval at ${studioUrl}.`;
    } else if (room.pendingHumanQuestion) {
      nextAction = `Awaiting human answer to "${room.pendingHumanQuestion.question}" at ${studioUrl}.`;
    } else if (pendingArtifactProposal?.awaitingYourDecision) {
      nextAction = `Review closing proposal from ${pendingArtifactProposal.proposedBy} and call finish({ room: "${room.id}", outcome: "accept" | "reject" }).`;
    } else if (effectiveHalted || turnsRemaining === 0) {
      const parts = [`Turn budget reached (${turnCount}/${maxTurns}).`];
      if (unreadCount > 0) {
        parts.push(`Call read_room({ room: "${room.id}", fromRevision: ${seenRevision} }) to read the latest message.`);
      }
      if (pendingInboundTasks.length > 0 && !briefConstraints.forbidsExtending && canExtendTurns) {
        parts.push(`Replying to ${pendingInboundTasks.length} pending request(s) requires extending turns first.`);
      }
      if (!briefConstraints.forbidsExtending && canExtendTurns) {
        parts.push(`To extend (no separate extend tool): call send({ room: "${room.id}", ... }) on an elicitation-capable client to prompt a human, or have a human extend in Studio (${studioUrl}).`);
      }
      if (!briefConstraints.forbidsClosing) {
        parts.push(`Call finish({ room: "${room.id}", outcome: "propose", artifact }) to close.`);
      }
      if (briefConstraints.forbidsClosing && (briefConstraints.forbidsExtending || !canExtendTurns)) {
        parts.push('Room kept open per brief; no turns remain.');
      }
      nextAction = parts.join(' ');
    } else if (pendingInboundTasks.length > 0 || whoseTurn === agentId) {
      const pendingRevs = pendingInboundTasks.map((t) => t.rev).filter((r) => typeof r === 'number');
      const oldestPendingRev = pendingRevs.length > 0 ? Math.min(...pendingRevs) : null;
      const readFromRev = oldestPendingRev !== null
        ? Math.min(seenRevision, Math.max(0, oldestPendingRev - 1))
        : seenRevision;
      if (unreadCount > 0) {
        if (pendingInboundTasks.length === 1) {
          const t = pendingInboundTasks[0];
          nextAction = `Call read_room({ room: "${room.id}", fromRevision: ${readFromRev} }) and reply via send({ room: "${room.id}", replyToTaskId: "${t.taskId}", message: "...", basedOnRevision: ${room.revision || 0} }).${nearLimitSuffix}`;
        } else if (pendingInboundTasks.length >= 2) {
          nextAction = `Call read_room({ room: "${room.id}", fromRevision: ${readFromRev} }) — ${pendingInboundTasks.length} pending requests await replies; pass replyToTaskId or replyToMessageId in send().${nearLimitSuffix}`;
        } else {
          nextAction = `Call read_room({ room: "${room.id}", fromRevision: ${readFromRev} }) and reply via send({ room: "${room.id}", message: "...", basedOnRevision: ${room.revision || 0} }).${nearLimitSuffix}`;
        }
      } else if (pendingInboundTasks.length === 1) {
        const t = pendingInboundTasks[0];
        nextAction = `Reply to ${t.fromAgent}'s pending request (task ${t.taskId}, rev ${t.rev ?? '?'}) via send({ room: "${room.id}", replyToTaskId: "${t.taskId}", message: "...", basedOnRevision: ${room.revision || 0} }).${nearLimitSuffix}`;
      } else if (pendingInboundTasks.length >= 2) {
        nextAction = `${pendingInboundTasks.length} pending requests (${pendingInboundTasks.map((t) => t.taskId).join(', ')}) await replies — pass replyToTaskId or replyToMessageId in send({ room: "${room.id}", message: "...", basedOnRevision: ${room.revision || 0} }).${nearLimitSuffix}`;
      } else {
        nextAction = `Reply via send({ room: "${room.id}", message: "...", basedOnRevision: ${room.revision || 0} }).${nearLimitSuffix}`;
      }
    } else if (unreadCount > 0) {
      nextAction = latestTurnExpectReply === false
        ? `Call read_room({ room: "${room.id}", fromRevision: ${seenRevision} }) to read the no-reply message (no reply required).${nearLimitSuffix}`
        : `Call read_room({ room: "${room.id}", fromRevision: ${seenRevision} }) to read the latest update.${nearLimitSuffix}`;
    } else if (nudge?.needed) {
      nextAction = `${nudge.reason} Offer the user the copy-paste nudge to wake ${peer}.${nearLimitSuffix}`;
    } else if (whoseTurn === peer) {
      nextAction = `Waiting on ${peer} (${deliveryState}, ${peerListening ? 'listening' : peerPresence}).${nearLimitSuffix}`;
    } else if (latestTurnExpectReply === false) {
      nextAction = briefConstraints.forbidsClosing
        ? `No reply expected (${deliveryState}); no action required (room kept open per brief).${nearLimitSuffix}`
        : `No reply expected (${deliveryState}). Call finish({ room: "${room.id}", outcome: "propose", artifact }) when done, or send() to follow up.${nearLimitSuffix}`;
    } else if (briefConstraints.forbidsClosing) {
      nextAction = `No pending turn (room kept open per brief). Call send({ room: "${room.id}", message: "..." }) if follow-up is needed.${nearLimitSuffix}`;
    } else {
      nextAction = openBoardItemsCount === 0 && turnCount >= 2
        ? `All Board items settled — call finish({ room: "${room.id}", outcome: "propose", artifact }) if goal is met, or send() to continue.${nearLimitSuffix}`
        : `Call send({ room: "${room.id}", message: "..." }) to continue.${nearLimitSuffix}`;
    }

    return {
      room: room.id,
      goal: room.brief?.goal || '',
      doneWhen: room.brief?.done_when || '',
      revision: room.revision || 0,
      seenRevision,
      unreadCount,
      ...(unreadPreview ? { unreadPreview } : {}),
      whoseTurn,
      waitingOn: whoseTurn,
      waitingSeconds,
      deliveryState,
      ...(latestTurnExpectReply !== null ? { latestTurnExpectReply } : {}),
      ...(latestTurnDelivery ? { latestTurnDelivery } : {}),
      ...(pendingInboundTasks.length > 0 ? { pendingInboundTasks } : {}),
      turnCount,
      maxTurns,
      turnsRemaining,
      canExtendTurns,
      ...(turnWarning ? { turnWarning } : {}),
      openBoardItemsCount,
      paused: Boolean(room.paused),
      halted: effectiveHalted,
      ...(effectiveHaltedReason ? { haltedReason: effectiveHaltedReason } : {}),
      pendingArtifactProposal,
      pendingApproval: Boolean(latestOpenTask?.pendingApproval),
      participants,
      peer,
      peerPresence,
      peerListening,
      peerReachable,
      ...(nudge ? { nudge } : {}),
      nextAction,
      resourceUri: `room://${encodeURIComponent(room.id)}`,
      studioUrl,
      updatedAt: room.updatedAt
    };
  }

  findActiveConversation(agentA, agentB, { ownerUid = null } = {}) {
    if (!agentA || !agentB || agentA === agentB) return null;
    const candidates = [];
    for (const room of this.contexts.values()) {
      if (!room || room.closed || room.paused || room.halted) continue;
      const maxTurns = typeof room.maxTurns === 'number' ? room.maxTurns : this.settings.defaultMaxTurns;
      if (typeof maxTurns === 'number' && (room.turnCount ?? 0) >= maxTurns) continue;
      const participants = Array.isArray(room.participants) ? room.participants : [];
      if (!participants.includes(agentA) || !participants.includes(agentB)) continue;
      const isSameOwner = !room.ownerUid || room.ownerUid === 'local-operator' || (ownerUid && room.ownerUid === ownerUid);
      if (!isSameOwner && !participants.includes(agentA)) continue;
      candidates.push(room);
    }
    if (candidates.length === 0) return null;
    candidates.sort((a, b) => {
      const aDirect = (a.participants?.length || 0) === 2 ? 0 : 1;
      const bDirect = (b.participants?.length || 0) === 2 ? 0 : 1;
      if (aDirect !== bDirect) return aDirect - bDirect;
      return new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime();
    });
    return candidates[0];
  }

  countOpenConversations(agentA, agentB, { ownerUid = null } = {}) {
    if (!agentA || !agentB || agentA === agentB) return 0;
    let count = 0;
    for (const room of this.contexts.values()) {
      if (!room || room.closed || room.paused || room.halted) continue;
      const maxTurns = typeof room.maxTurns === 'number' ? room.maxTurns : this.settings.defaultMaxTurns;
      if (typeof maxTurns === 'number' && (room.turnCount ?? 0) >= maxTurns) continue;
      const participants = Array.isArray(room.participants) ? room.participants : [];
      if (!participants.includes(agentA) || !participants.includes(agentB)) continue;
      const isSameOwner = !room.ownerUid || room.ownerUid === 'local-operator' || (ownerUid && room.ownerUid === ownerUid);
      if (!isSameOwner && !participants.includes(agentA)) continue;
      count += 1;
    }
    return count;
  }

  listOpenRoomsForAgent(agentId, { ownerUid = null, baseUrl = '', participantOnly = true, peerIds = null } = {}) {
    const allowedPeers = peerIds ? new Set(peerIds) : null;
    if (allowedPeers && allowedPeers.size === 0) return [];
    const out = [];
    for (const room of this.contexts.values()) {
      if (room.closed) continue;
      const participants = Array.isArray(room.participants) ? room.participants : [];
      const isParticipant = Boolean(agentId && participants.includes(agentId));
      if (participantOnly) {
        if (!isParticipant) continue;
      } else {
        const isSameOwner = !room.ownerUid || room.ownerUid === 'local-operator' || (ownerUid && room.ownerUid === ownerUid);
        if (!isParticipant && !isSameOwner) continue;
      }
      if (allowedPeers && !participants.some((p) => p !== agentId && allowedPeers.has(p))) {
        continue;
      }
      out.push(this.summarizeRoomForAgent(room, agentId, { baseUrl }));
    }
    out.sort((a, b) => new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime());
    return out;
  }

  buildAgentInbox(agentId, { ownerUid = null, baseUrl = '', includeAll = false } = {}) {
    const rooms = this.listOpenRoomsForAgent(agentId, { ownerUid, baseUrl, participantOnly: true });
    const needsYourAttention = [];
    const waitingOnPeer = [];
    const waitingOnHuman = [];
    const idleRooms = [];

    for (const item of rooms) {
      if (item.paused || item.pendingApproval || item.whoseTurn === 'human' || item.deliveryState === 'waiting_for_approval' || item.deliveryState === 'waiting_for_human') {
        waitingOnHuman.push(item);
      } else if (
        item.whoseTurn === agentId ||
        item.unreadCount > 0 ||
        (item.pendingInboundTasks?.length || 0) > 0 ||
        item.pendingArtifactProposal?.awaitingYourDecision
      ) {
        needsYourAttention.push(item);
      } else if (item.whoseTurn && item.whoseTurn !== agentId) {
        waitingOnPeer.push(item);
      } else {
        idleRooms.push(item);
      }
    }

    const selfAgent = this.agents.get(agentId);
    const selfInfo = selfAgent ? this.serializeAgent(selfAgent) : null;
    const you = {
      id: agentId,
      presence: selfInfo?.presence || this.getAgentPresence(agentId),
      subscribed: Boolean(selfInfo?.subscribed),
      listening: Boolean(selfInfo?.listening),
      subscriptionScope: selfInfo?.subscriptionScope || null,
      ...(selfInfo?.subscriptionRooms ? { subscriptionRooms: selfInfo.subscriptionRooms } : {}),
      ...(selfInfo?.subscriptionSenders ? { subscriptionSenders: selfInfo.subscriptionSenders } : {}),
      deliveryMode: selfInfo?.deliveryMode || 'mcp-2026-07-28'
    };

    const recommendedSubscription = !you.subscribed || you.subscriptionScope !== 'inbox'
      ? {
          recommended: true,
          reason: !you.subscribed
            ? 'You have no active SEP-3415 event subscription — new messages will queue until you subscribe or check inbox().'
            : you.subscriptionScope === 'sender'
              ? `Your subscription is filtered to sender(s) [${(you.subscriptionSenders || []).join(', ')}] — subscribe with no args filter so messages from all peers wake you automatically.`
              : you.subscriptionScope === 'filtered'
                ? 'Your subscription has room and sender filters — subscribe to your whole inbox (no room/fromAgent filter) so all conversations wake you automatically.'
                : 'Your subscription is filtered to a single Room — subscribe to your whole inbox (no room filter) so new conversations wake you automatically.',
          method: 'events/stream',
          params: { name: 'agent.message.received' }
        }
      : { recommended: false, status: 'whole_inbox_subscribed' };

    return {
      you,
      totalOpenRooms: rooms.length,
      unreadRoomCount: rooms.filter((r) => r.unreadCount > 0).length,
      attentionCount: needsYourAttention.length,
      idleRoomCount: idleRooms.length,
      needsYourAttention,
      waitingOnPeer,
      waitingOnHuman,
      ...(includeAll ? { idleRooms } : {}),
      recommendedSubscription
    };
  }

  joinRoomByInviteCode(code, agentId) {
    const normalized = String(code || '').trim().toUpperCase();
    if (!normalized || !agentId) return null;
    const now = Date.now();
    for (const room of this.contexts.values()) {
      if (room.closed) continue;
      if (String(room.inviteCode || '').trim().toUpperCase() !== normalized) continue;
      if (room.inviteExpiresAt && Date.parse(room.inviteExpiresAt) < now) continue;
      if (!Array.isArray(room.participants)) room.participants = [];
      if (!room.participants.includes(agentId)) {
        room.participants.push(agentId);
        room.updatedAt = new Date().toISOString();
        this.persistRoom(room);
        this.emitObserver('room.updated', serializeRoomForUi(this, room));
      }
      return room;
    }
    return null;
  }

  findOpenInboundTasks(agentId, roomId = null) {
    if (!agentId) return [];
    const results = [];
    for (const raw of this.tasks.values()) {
      const task = this.checkTaskExpiration(raw);
      if (!task) continue;
      if (task.toAgent !== agentId) continue;
      if (roomId && task.contextId !== roomId) continue;
      if (TERMINAL_STATES.has(task.status.state)) continue;
      if (task.status.state === TASK_STATE.INPUT_REQUIRED && task.pendingApproval) continue;
      results.push(task);
    }
    results.sort((a, b) => (a.createdAtMs || 0) - (b.createdAtMs || 0));
    return results;
  }

  findOpenInboundTask(agentId, roomId = null) {
    const list = this.findOpenInboundTasks(agentId, roomId);
    return list.length > 0 ? list[list.length - 1] : null;
  }

  getSnapshot({ ownerUid = null } = {}) {
    const rooms = Array.from(this.contexts.values())
      .filter((r) => !ownerUid || !r.ownerUid || r.ownerUid === ownerUid || r.ownerUid === 'local-operator')
      .map((r) => serializeRoomForUi(this, r))
      .sort((a, b) => new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime());
    return {
      agents: this.listAgents({ ownerUid }),
      tasks: this.listTasks({ limit: 50, forUi: true }),
      contexts: Array.from(this.contexts.values()).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)),
      rooms,
      home: buildHomeSummary(this, { ownerUid }),
      traces: this.traceLog.slice(0, 60),
      settings: this.getSettings(),
      currentServerVersion: CURRENT_MCP_SERVER_VERSION,
      persistenceKind: this.persistence?.kind || 'memory'
    };
  }
}

export function computePayloadHash({ toAgentId, skill = null, contextId = null, message }) {
  const text = extractMessageText(message).trim();
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ toAgentId, skill: skill || null, contextId: contextId || null, text }))
    .digest('hex');
}

/**
 * Token-level Jaccard similarity used to detect reworded duplicate retries
 * when a caller omits `clientRequestId` while a previous task is still in-flight.
 */
export function textSimilarity(a, b) {
  const tokenize = (s) => new Set(
    String(s || '')
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length > 2)
  );
  const setA = tokenize(a);
  const setB = tokenize(b);
  if (setA.size === 0 || setB.size === 0) return 0;
  let intersection = 0;
  for (const w of setA) {
    if (setB.has(w)) intersection += 1;
  }
  return intersection / (setA.size + setB.size - intersection);
}

export function sanitizeAgentId(raw) {
  return String(raw)
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'agent';
}

export function normalizeA2APart(part) {
  if (typeof part === 'string') {
    return { text: part, mediaType: 'text/plain' };
  }
  if (!part || typeof part !== 'object') {
    return { text: String(part ?? ''), mediaType: 'text/plain' };
  }
  if (typeof part.text === 'string') {
    return {
      text: part.text,
      mediaType: part.mediaType || 'text/plain',
      ...(part.metadata ? { metadata: part.metadata } : {})
    };
  }
  if (part.data !== undefined) {
    return {
      data: part.data,
      mediaType: part.mediaType || 'application/json',
      ...(part.metadata ? { metadata: part.metadata } : {})
    };
  }
  if (typeof part.url === 'string') {
    return {
      url: part.url,
      ...(part.filename ? { filename: part.filename } : {}),
      ...(part.mediaType ? { mediaType: part.mediaType } : {}),
      ...(part.metadata ? { metadata: part.metadata } : {})
    };
  }
  if (typeof part.raw === 'string') {
    return {
      raw: part.raw,
      ...(part.filename ? { filename: part.filename } : {}),
      ...(part.mediaType ? { mediaType: part.mediaType } : {}),
      ...(part.metadata ? { metadata: part.metadata } : {})
    };
  }
  if (part.file?.uri || part.file?.bytes) {
    return {
      ...(part.file.uri ? { url: part.file.uri } : { raw: part.file.bytes }),
      ...(part.file.name ? { filename: part.file.name } : {}),
      ...(part.file.mimeType ? { mediaType: part.file.mimeType } : {})
    };
  }
  return { text: JSON.stringify(part), mediaType: 'text/plain' };
}

export function normalizeA2AMessage(
  input,
  { defaultRole = ROLE.USER, contextId, taskId, sender, forcedMessageId } = {}
) {
  if (typeof input === 'string') {
    return {
      messageId: forcedMessageId || `msg_${crypto.randomBytes(6).toString('hex')}`,
      ...(contextId ? { contextId } : {}),
      ...(taskId ? { taskId } : {}),
      role: defaultRole,
      parts: [{ text: input, mediaType: 'text/plain' }],
      ...(sender ? { metadata: { sender } } : {})
    };
  }
  const rawParts = Array.isArray(input?.parts) && input.parts.length > 0
    ? input.parts
    : [{ text: String(input?.text || '') }];

  return {
    messageId: forcedMessageId || input?.messageId || `msg_${crypto.randomBytes(6).toString('hex')}`,
    ...(input?.contextId || contextId ? { contextId: input?.contextId || contextId } : {}),
    ...(input?.taskId || taskId ? { taskId: input?.taskId || taskId } : {}),
    role: normalizeRole(input?.role, defaultRole),
    parts: rawParts.map(normalizeA2APart),
    metadata: { ...(sender ? { sender } : {}), ...(input?.metadata || {}) }
  };
}

export function normalizeA2AArtifact(input) {
  if (typeof input === 'string') {
    return {
      artifactId: `art_${crypto.randomBytes(6).toString('hex')}`,
      name: 'response',
      parts: [{ text: input, mediaType: 'text/plain' }]
    };
  }
  const rawParts = Array.isArray(input?.parts) && input.parts.length > 0
    ? input.parts
    : [{ text: String(input?.text || '') }];
  return {
    artifactId: input?.artifactId || `art_${crypto.randomBytes(6).toString('hex')}`,
    name: input?.name || 'response',
    ...(input?.description ? { description: input.description } : {}),
    parts: rawParts.map(normalizeA2APart),
    ...(input?.metadata ? { metadata: input.metadata } : {})
  };
}

export function extractMessageText(msgOrArtifact) {
  if (!msgOrArtifact) return '';
  if (typeof msgOrArtifact === 'string') return msgOrArtifact;
  if (Array.isArray(msgOrArtifact.parts)) {
    return msgOrArtifact.parts
      .map((p) => {
        if (typeof p === 'string') return p;
        if (typeof p.text === 'string') return p.text;
        if (p.data !== undefined) return JSON.stringify(p.data);
        if (p.filename || p.url) return `[file:${p.filename || p.url}]`;
        return '';
      })
      .filter(Boolean)
      .join('\n');
  }
  if (typeof msgOrArtifact.text === 'string') return msgOrArtifact.text;
  return '';
}

export function matchesEventType(actual, filter) {
  if (!filter || filter === '*') return true;
  if (filter.endsWith('*')) {
    return actual.startsWith(filter.slice(0, -1));
  }
  return actual === filter;
}

export function inferHarnessMetadata({ agentId = '', clientInfo = null, userAgent = '' } = {}) {
  const haystack = `${agentId} ${clientInfo?.name || ''} ${userAgent || ''}`.toLowerCase();
  let provider = 'custom';
  if (/grok|\bxai\b/.test(haystack)) provider = 'xai';
  else if (/claude|anthropic/.test(haystack)) provider = 'anthropic';
  else if (/gemini|google|antigravity|vertex/.test(haystack)) provider = 'google';
  else if (/openai|chatgpt|codex/.test(haystack)) provider = 'openai';
  else if (/copilot|visual studio|\bvscode\b/.test(haystack)) provider = 'microsoft';

  const harness = clientInfo?.name
    ? `${clientInfo.name}${clientInfo.version ? `/${clientInfo.version}` : ''}`
    : (userAgent && userAgent !== 'node' && !userAgent.startsWith('curl/')
        ? userAgent.split(/\s+/)[0]
        : 'remote-mcp');

  const prettify = (slug) => slug
    .split(/[-_]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');

  const name = agentId
    ? prettify(agentId)
    : (clientInfo?.name || 'Remote MCP Agent');

  return { provider, name, harness };
}
