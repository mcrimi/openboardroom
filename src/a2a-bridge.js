import crypto from 'node:crypto';
import {
  assertSafeOutboundUrl,
  readTextWithLimit,
  safeOutboundFetch
} from './security.js';
import {
  DEFAULT_CONTEXT_POLICY,
  LEGACY_STATE_MAP,
  ROLE,
  TASK_STATE,
  extractAuthHeaderScheme,
  extractMessageText,
  hasEnabledContextSharing,
  normalizeA2AArtifact,
  normalizeA2AMessage,
  normalizeA2APart,
  normalizeContextPolicy
} from './store.js';

export {
  DEFAULT_CONTEXT_POLICY,
  extractAuthHeaderScheme,
  hasEnabledContextSharing,
  normalizeContextPolicy
};

const MAX_CARD_BYTES = 262144; // 256 KiB cap for remote Agent Card fetches

const V1_TO_V03_STATE = {
  [TASK_STATE.SUBMITTED]: 'submitted',
  [TASK_STATE.WORKING]: 'working',
  [TASK_STATE.INPUT_REQUIRED]: 'input-required',
  [TASK_STATE.AUTH_REQUIRED]: 'auth-required',
  [TASK_STATE.COMPLETED]: 'completed',
  [TASK_STATE.FAILED]: 'failed',
  [TASK_STATE.CANCELED]: 'canceled',
  [TASK_STATE.REJECTED]: 'rejected',
  [TASK_STATE.UNSPECIFIED]: 'unknown'
};

const VALID_V1_STATES = new Set(Object.values(TASK_STATE).filter((s) => s !== TASK_STATE.UNSPECIFIED));

export function normalizeDialect(version) {
  const raw = String(version || '').trim();
  if (!raw) return '1.0';
  if (raw.startsWith('0.')) return '0.3';
  if (raw.startsWith('1.')) return '1.0';
  return null;
}

/**
 * Strictly parses an A2A task state without fabricating completion on missing/unknown values.
 */
export function parseStrictTaskState(rawState) {
  if (typeof rawState !== 'string' || !rawState.trim()) return null;
  const trimmed = rawState.trim();
  if (VALID_V1_STATES.has(trimmed)) return trimmed;
  const mapped = LEGACY_STATE_MAP[trimmed.toLowerCase()];
  return mapped || null;
}

function normalizeBindingName(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (!s || s === 'JSONRPC' || s === 'JSON-RPC' || s === 'JSON_RPC') return 'JSONRPC';
  if (s === 'HTTP+JSON' || s === 'HTTP_JSON' || s === 'REST') return 'HTTP+JSON';
  if (s === 'GRPC') return 'GRPC';
  return s;
}

function normalizeCardSkills(rawSkills) {
  if (!Array.isArray(rawSkills)) return [];
  return rawSkills
    .filter((s) => s && typeof s === 'object')
    .map((s, idx) => ({
      id: String(s.id || `skill-${idx + 1}`).trim(),
      name: String(s.name || s.id || `Skill ${idx + 1}`).trim(),
      ...(typeof s.description === 'string' && s.description.trim()
        ? { description: s.description.trim() }
        : {}),
      ...(Array.isArray(s.tags) ? { tags: s.tags.map((t) => String(t)) } : {})
    }));
}

/**
 * Parses both A2A v1.0 (`supportedInterfaces`) and v0.3 (`url` / `additionalInterfaces`) Agent Cards
 * and selects a verified JSON-RPC interface/dialect before dispatch.
 */
export function parseAgentCardSummary(card, cardUrl = '') {
  if (!card || typeof card !== 'object' || Array.isArray(card)) {
    const err = new Error('Remote Agent Card must be a JSON object.');
    err.httpStatus = 502;
    throw err;
  }

  const warnings = [];
  const rawInterfaces = [];

  if (Array.isArray(card.supportedInterfaces) && card.supportedInterfaces.length > 0) {
    for (const iface of card.supportedInterfaces) {
      if (!iface || typeof iface !== 'object' || typeof iface.url !== 'string' || !iface.url.trim()) continue;
      rawInterfaces.push({
        url: iface.url.trim(),
        protocolBinding: normalizeBindingName(iface.protocolBinding || 'JSONRPC'),
        protocolVersion: String(iface.protocolVersion || card.protocolVersion || '1.0').trim(),
        ...(typeof iface.tenant === 'string' && iface.tenant.trim() ? { tenant: iface.tenant.trim() } : {})
      });
    }
  }

  // A2A v0.3 cards expose top-level `url` + `preferredTransport` + `additionalInterfaces`
  if (typeof card.url === 'string' && card.url.trim()) {
    const legacyVersion = String(card.protocolVersion || '0.3.0').trim();
    const preferredBinding = normalizeBindingName(card.preferredTransport || 'JSONRPC');
    const alreadyPresent = rawInterfaces.some(
      (i) => i.url === card.url.trim() && i.protocolBinding === preferredBinding
    );
    if (!alreadyPresent) {
      rawInterfaces.push({
        url: card.url.trim(),
        protocolBinding: preferredBinding,
        protocolVersion: legacyVersion
      });
    }
  }

  if (Array.isArray(card.additionalInterfaces)) {
    for (const iface of card.additionalInterfaces) {
      if (!iface || typeof iface !== 'object' || typeof iface.url !== 'string' || !iface.url.trim()) continue;
      const binding = normalizeBindingName(iface.transport || iface.protocolBinding || 'JSONRPC');
      const version = String(iface.protocolVersion || card.protocolVersion || '0.3.0').trim();
      if (!rawInterfaces.some((i) => i.url === iface.url.trim() && i.protocolBinding === binding)) {
        rawInterfaces.push({
          url: iface.url.trim(),
          protocolBinding: binding,
          protocolVersion: version
        });
      }
    }
  }

  const jsonRpcCandidates = [];
  const dialectsSet = new Set();

  for (const iface of rawInterfaces) {
    if (iface.protocolBinding !== 'JSONRPC') continue;
    const dialect = normalizeDialect(iface.protocolVersion);
    if (!dialect) {
      warnings.push(`Unsupported JSON-RPC A2A protocol version '${iface.protocolVersion}' on ${iface.url}.`);
      continue;
    }
    dialectsSet.add(dialect);
    jsonRpcCandidates.push({
      url: iface.url,
      protocolBinding: 'JSONRPC',
      protocolVersion: dialect,
      declaredProtocolVersion: iface.protocolVersion,
      ...(iface.tenant ? { tenant: iface.tenant } : {})
    });
  }

  const supportedDialects = Array.from(dialectsSet).sort((a, b) => (a === '1.0' ? -1 : b === '1.0' ? 1 : 0));
  const selectedInterface =
    jsonRpcCandidates.find((c) => c.protocolVersion === '1.0') ||
    jsonRpcCandidates.find((c) => c.protocolVersion === '0.3') ||
    null;

  if (!selectedInterface) {
    const foundBindings = Array.from(new Set(rawInterfaces.map((i) => `${i.protocolBinding}@${i.protocolVersion}`)));
    const err = new Error(
      foundBindings.length > 0
        ? `Remote Agent Card does not advertise a supported JSON-RPC A2A v1.0 or v0.3 interface (found: ${foundBindings.join(', ')}).`
        : 'Remote Agent Card does not advertise any valid A2A interface URL.'
    );
    err.httpStatus = 422;
    throw err;
  }

  if (cardUrl) {
    try {
      const cardOrigin = new URL(cardUrl).origin;
      const destOrigin = new URL(selectedInterface.url).origin;
      if (cardOrigin !== destOrigin) {
        warnings.push(`Card host (${cardOrigin}) differs from execution endpoint (${destOrigin}); verify before attaching credentials.`);
      }
    } catch {
      // Destination URL will be strictly validated separately by assertSafeOutboundUrl
    }
  }

  const authSchemes = card.securitySchemes && typeof card.securitySchemes === 'object'
    ? Object.keys(card.securitySchemes)
    : [];

  if (card.capabilities?.streaming && !supportedDialects.length) {
    warnings.push('Streaming advertised without a supported JSON-RPC dialect.');
  }

  return {
    card: {
      name: String(card.name || 'Remote A2A Agent').trim(),
      description: String(card.description || '').trim(),
      version: String(card.version || '1.0.0').trim(),
      ...(card.provider ? { provider: card.provider } : {})
    },
    selectedInterface: {
      url: selectedInterface.url,
      protocolBinding: selectedInterface.protocolBinding,
      protocolVersion: selectedInterface.protocolVersion,
      ...(selectedInterface.tenant ? { tenant: selectedInterface.tenant } : {})
    },
    supportedDialects,
    skills: normalizeCardSkills(card.skills),
    capabilities: {
      streaming: Boolean(card.capabilities?.streaming),
      pushNotifications: Boolean(card.capabilities?.pushNotifications)
    },
    authSchemes,
    warnings
  };
}

function buildCandidateCardUrls(rawUrl) {
  const parsed = new URL(String(rawUrl || '').trim());
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  if (trimmedPath.endsWith('.json')) {
    return [parsed.toString()];
  }
  const base = `${parsed.origin}${trimmedPath}`;
  return [
    `${base}/.well-known/agent-card.json`,
    `${base}/.well-known/agent.json`
  ];
}

/**
 * SSRF-hardened Agent Card discovery. Validates BOTH the card URL and the card's
 * advertised destination endpoint URL separately before returning a parsed summary.
 */
export async function discoverRemoteAgentCard({ url, allowLoopback = false, timeoutMs = 10000 } = {}) {
  if (typeof url !== 'string' || !url.trim()) {
    const err = new Error('Missing `url` for remote Agent Card discovery.');
    err.httpStatus = 400;
    throw err;
  }

  await assertSafeOutboundUrl(url.trim(), { allowLoopback });
  const candidates = buildCandidateCardUrls(url.trim());

  let lastErr = null;
  let fetchedCard = null;
  let resolvedCardUrl = null;

  for (const candidateUrl of candidates) {
    try {
      const res = await safeOutboundFetch(
        candidateUrl,
        {
          method: 'GET',
          headers: {
            accept: 'application/a2a+json, application/json'
          },
          signal: AbortSignal.timeout(timeoutMs)
        },
        { allowLoopback }
      );
      if (res.status === 404 && candidates.length > 1) {
        lastErr = Object.assign(new Error(`Agent Card not found at ${candidateUrl} (HTTP 404).`), { httpStatus: 502 });
        continue;
      }
      if (!res.ok) {
        lastErr = Object.assign(new Error(`Agent Card fetch failed with HTTP ${res.status} at ${candidateUrl}.`), { httpStatus: 502 });
        continue;
      }
      let rawText;
      try {
        rawText = await readTextWithLimit(res, MAX_CARD_BYTES);
      } catch (err) {
        const wrapped = err?.code === 'RESPONSE_TOO_LARGE'
          ? new Error(`Remote Agent Card exceeds maximum allowed size (${MAX_CARD_BYTES} bytes).`)
          : new Error(`Failed reading remote Agent Card at ${candidateUrl}: ${err?.message || err}`);
        wrapped.httpStatus = 502;
        throw wrapped;
      }
      try {
        fetchedCard = JSON.parse(rawText);
      } catch {
        const err = new Error(`Remote Agent Card at ${candidateUrl} did not return valid JSON.`);
        err.httpStatus = 502;
        throw err;
      }
      resolvedCardUrl = candidateUrl;
      break;
    } catch (err) {
      if (err.httpStatus === 400) throw err; // Propagate SSRF / URL validation failures immediately
      lastErr = err;
    }
  }

  if (!fetchedCard) {
    const err = lastErr || new Error('Failed to fetch remote Agent Card.');
    if (!err.httpStatus) err.httpStatus = 502;
    throw err;
  }

  const parsed = parseAgentCardSummary(fetchedCard, resolvedCardUrl);

  // Independently validate the execution destination URL advertised inside the card!
  await assertSafeOutboundUrl(parsed.selectedInterface.url, { allowLoopback });

  return {
    ok: true,
    cardUrl: resolvedCardUrl,
    ...parsed
  };
}

/**
 * Converts internal canonical parts to A2A v1.0 wire parts.
 */
export function toV1WirePart(part) {
  const p = normalizeA2APart(part);
  if (typeof p.text === 'string') {
    return { text: p.text, ...(p.metadata ? { metadata: p.metadata } : {}) };
  }
  if (p.data !== undefined) {
    return { data: p.data, ...(p.metadata ? { metadata: p.metadata } : {}) };
  }
  if (typeof p.url === 'string') {
    return {
      url: p.url,
      ...(p.filename ? { filename: p.filename } : {}),
      ...(p.mediaType ? { mediaType: p.mediaType } : {}),
      ...(p.metadata ? { metadata: p.metadata } : {})
    };
  }
  if (typeof p.raw === 'string') {
    return {
      raw: p.raw,
      ...(p.filename ? { filename: p.filename } : {}),
      ...(p.mediaType ? { mediaType: p.mediaType } : {}),
      ...(p.metadata ? { metadata: p.metadata } : {})
    };
  }
  return { text: JSON.stringify(p) };
}

/**
 * Converts internal canonical parts to A2A v0.3 compat wire parts (`kind: "text" | "data" | "file"`).
 */
export function toCompatV03Part(part) {
  const p = normalizeA2APart(part);
  if (typeof p.text === 'string') {
    return { kind: 'text', text: p.text, ...(p.metadata ? { metadata: p.metadata } : {}) };
  }
  if (p.data !== undefined) {
    return { kind: 'data', data: p.data, ...(p.metadata ? { metadata: p.metadata } : {}) };
  }
  if (typeof p.url === 'string' || typeof p.raw === 'string') {
    return {
      kind: 'file',
      file: {
        ...(typeof p.url === 'string' ? { uri: p.url } : { bytes: p.raw }),
        ...(p.filename ? { name: p.filename } : {}),
        ...(p.mediaType ? { mimeType: p.mediaType } : {})
      },
      ...(p.metadata ? { metadata: p.metadata } : {})
    };
  }
  return { kind: 'text', text: JSON.stringify(p) };
}

export function toCompatV03State(v1State) {
  return V1_TO_V03_STATE[v1State] || 'working';
}

export function toCompatV03Role(v1Role) {
  return v1Role === ROLE.AGENT || v1Role === 'agent' ? 'agent' : 'user';
}

export function toCompatV03Message(msg) {
  if (!msg) return undefined;
  const normalized = normalizeA2AMessage(msg);
  return {
    kind: 'message',
    messageId: normalized.messageId,
    role: toCompatV03Role(normalized.role),
    parts: normalized.parts.map(toCompatV03Part),
    ...(normalized.contextId ? { contextId: normalized.contextId } : {}),
    ...(normalized.taskId ? { taskId: normalized.taskId } : {}),
    ...(normalized.metadata && Object.keys(normalized.metadata).length > 0 ? { metadata: normalized.metadata } : {})
  };
}

export function toCompatV03Artifact(art) {
  const normalized = normalizeA2AArtifact(art);
  return {
    artifactId: normalized.artifactId,
    ...(normalized.name ? { name: normalized.name } : {}),
    ...(normalized.description ? { description: normalized.description } : {}),
    parts: normalized.parts.map(toCompatV03Part),
    ...(normalized.metadata ? { metadata: normalized.metadata } : {})
  };
}

export function toCompatV03Task(serializedV1Task) {
  if (!serializedV1Task) return null;
  return {
    kind: 'task',
    id: serializedV1Task.id,
    contextId: serializedV1Task.contextId,
    status: {
      state: toCompatV03State(serializedV1Task.status?.state),
      ...(serializedV1Task.status?.message ? { message: toCompatV03Message(serializedV1Task.status.message) } : {}),
      ...(serializedV1Task.status?.timestamp ? { timestamp: serializedV1Task.status.timestamp } : {})
    },
    ...(Array.isArray(serializedV1Task.artifacts) && serializedV1Task.artifacts.length > 0
      ? { artifacts: serializedV1Task.artifacts.map(toCompatV03Artifact) }
      : {}),
    ...(Array.isArray(serializedV1Task.history) && serializedV1Task.history.length > 0
      ? { history: serializedV1Task.history.map(toCompatV03Message) }
      : {}),
    ...(serializedV1Task.metadata ? { metadata: serializedV1Task.metadata } : {})
  };
}

/**
 * Separated outbound JSON-RPC encoder for A2A v1.0 (`SendMessage`) and A2A v0.3 (`message/send`).
 * Never leaks local hub handles as `tenant` or local Room IDs as remote `contextId`.
 */
export function encodeOutboundSendRequest({
  dialect = '1.0',
  rpcId = `rpc_${crypto.randomBytes(5).toString('hex')}`,
  message,
  remoteContextId = null,
  remoteTaskId = null,
  remoteTenant = null,
  returnImmediately = true,
  metadata = null
}) {
  const mode = normalizeDialect(dialect) || '1.0';
  const normalized = normalizeA2AMessage(message, { defaultRole: ROLE.USER });
  const msgId = normalized.messageId || `msg_${crypto.randomBytes(6).toString('hex')}`;

  if (mode === '0.3') {
    const wireMsg = {
      kind: 'message',
      messageId: msgId,
      role: 'user',
      parts: normalized.parts.map(toCompatV03Part),
      ...(remoteContextId ? { contextId: remoteContextId } : {}),
      ...(remoteTaskId ? { taskId: remoteTaskId } : {})
    };
    const params = {
      message: wireMsg,
      configuration: { blocking: !returnImmediately },
      ...(metadata && Object.keys(metadata).length > 0 ? { metadata } : {})
    };
    return {
      dialect: '0.3',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json'
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: rpcId,
        method: 'message/send',
        params
      })
    };
  }

  const wireMsg = {
    messageId: msgId,
    role: ROLE.USER,
    parts: normalized.parts.map(toV1WirePart),
    ...(remoteContextId ? { contextId: remoteContextId } : {}),
    ...(remoteTaskId ? { taskId: remoteTaskId } : {})
  };
  const params = {
    ...(remoteTenant ? { tenant: remoteTenant } : {}),
    message: wireMsg,
    configuration: { returnImmediately: Boolean(returnImmediately) },
    ...(metadata && Object.keys(metadata).length > 0 ? { metadata } : {})
  };
  return {
    dialect: '1.0',
    headers: {
      'content-type': 'application/json',
      accept: 'application/a2a+json, application/json',
      'a2a-version': '1.0'
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId,
      method: 'SendMessage',
      params
    })
  };
}

export function encodeOutboundGetTaskRequest({
  dialect = '1.0',
  rpcId = `rpc_${crypto.randomBytes(5).toString('hex')}`,
  remoteTaskId,
  remoteTenant = null,
  historyLength = undefined
}) {
  const mode = normalizeDialect(dialect) || '1.0';
  if (mode === '0.3') {
    return {
      dialect: '0.3',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json'
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: rpcId,
        method: 'tasks/get',
        params: {
          id: remoteTaskId,
          ...(typeof historyLength === 'number' ? { historyLength } : {})
        }
      })
    };
  }
  return {
    dialect: '1.0',
    headers: {
      'content-type': 'application/json',
      accept: 'application/a2a+json, application/json',
      'a2a-version': '1.0'
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId,
      method: 'GetTask',
      params: {
        id: remoteTaskId,
        ...(remoteTenant ? { tenant: remoteTenant } : {}),
        ...(typeof historyLength === 'number' ? { historyLength } : {})
      }
    })
  };
}

export function encodeOutboundCancelTaskRequest({
  dialect = '1.0',
  rpcId = `rpc_${crypto.randomBytes(5).toString('hex')}`,
  remoteTaskId,
  remoteTenant = null
}) {
  const mode = normalizeDialect(dialect) || '1.0';
  if (mode === '0.3') {
    return {
      dialect: '0.3',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json'
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: rpcId,
        method: 'tasks/cancel',
        params: { id: remoteTaskId }
      })
    };
  }
  return {
    dialect: '1.0',
    headers: {
      'content-type': 'application/json',
      accept: 'application/a2a+json, application/json',
      'a2a-version': '1.0'
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId,
      method: 'CancelTask',
      params: {
        id: remoteTaskId,
        ...(remoteTenant ? { tenant: remoteTenant } : {})
      }
    })
  };
}

function isDirectMessageObject(obj) {
  if (!obj || typeof obj !== 'object') return false;
  if (obj.kind === 'message') return true;
  if (typeof obj.messageId === 'string' && Array.isArray(obj.parts) && !obj.status) return true;
  return false;
}

/**
 * Decodes JSON-RPC responses from both A2A v1.0 and v0.3 servers into one canonical
 * internal result model. Handles direct `Message` vs `Task`, preserves ALL artifacts,
 * and refuses to default missing/unknown states to `COMPLETED`.
 */
export function decodeOutboundResponse({ dialect = '1.0', json }) {
  const mode = normalizeDialect(dialect) || '1.0';
  if (!json || typeof json !== 'object') {
    return {
      kind: 'protocol_error',
      dialect: mode,
      state: TASK_STATE.FAILED,
      message: { role: ROLE.AGENT, parts: [{ text: 'Malformed remote A2A response: empty or non-JSON payload.' }] },
      artifacts: [],
      remoteTaskId: null,
      remoteContextId: null,
      error: { message: 'Empty or non-JSON payload.' }
    };
  }

  if (json.error) {
    return {
      kind: 'rpc_error',
      dialect: mode,
      state: TASK_STATE.FAILED,
      message: {
        role: ROLE.AGENT,
        parts: [{ text: json.error.message || `Remote A2A JSON-RPC error (${json.error.code ?? 'unknown'})` }]
      },
      artifacts: [],
      remoteTaskId: null,
      remoteContextId: null,
      error: json.error
    };
  }

  const payload = json.result !== undefined ? json.result : json;
  if (!payload || typeof payload !== 'object') {
    return {
      kind: 'protocol_error',
      dialect: mode,
      state: TASK_STATE.FAILED,
      message: { role: ROLE.AGENT, parts: [{ text: 'Malformed remote A2A response: missing result object.' }] },
      artifacts: [],
      remoteTaskId: null,
      remoteContextId: null,
      error: { message: 'Missing result object.' }
    };
  }

  // Direct Message response: v1.0 `{ message: {...} }` or v0.3 `{ kind: "message", ... }`
  const directMsg = (payload.message && isDirectMessageObject(payload.message))
    ? payload.message
    : (isDirectMessageObject(payload) ? payload : null);
  if (directMsg) {
    const normalizedMsg = normalizeA2AMessage(directMsg, { defaultRole: ROLE.AGENT });
    return {
      kind: 'message',
      dialect: mode,
      state: TASK_STATE.COMPLETED,
      message: normalizedMsg,
      artifacts: [],
      remoteTaskId: typeof directMsg.taskId === 'string' ? directMsg.taskId : null,
      remoteContextId: typeof directMsg.contextId === 'string' ? directMsg.contextId : null
    };
  }

  // Task response: v1.0 `{ task: {...} }` or bare Task (GetTask/CancelTask/v0.3)
  const remoteTask = (payload.task && typeof payload.task === 'object') ? payload.task : payload;
  const parsedState = parseStrictTaskState(remoteTask?.status?.state);
  if (!parsedState) {
    return {
      kind: 'protocol_error',
      dialect: mode,
      state: TASK_STATE.FAILED,
      message: {
        role: ROLE.AGENT,
        parts: [{ text: `Malformed remote A2A Task: missing or unrecognized status.state (${String(remoteTask?.status?.state ?? 'undefined')}).` }]
      },
      artifacts: [],
      remoteTaskId: typeof remoteTask?.id === 'string' ? remoteTask.id : null,
      remoteContextId: typeof remoteTask?.contextId === 'string' ? remoteTask.contextId : null,
      error: { message: 'Missing or unrecognized status.state.' }
    };
  }

  const artifacts = Array.isArray(remoteTask.artifacts)
    ? remoteTask.artifacts.map((art) => normalizeA2AArtifact(art))
    : [];

  let statusMessage = remoteTask.status?.message
    ? normalizeA2AMessage(remoteTask.status.message, { defaultRole: ROLE.AGENT })
    : null;

  if (!statusMessage && Array.isArray(remoteTask.history) && remoteTask.history.length > 0) {
    const lastAgentMsg = [...remoteTask.history]
      .reverse()
      .find((m) => m && (m.role === ROLE.AGENT || m.role === 'agent'));
    if (lastAgentMsg) {
      statusMessage = normalizeA2AMessage(lastAgentMsg, { defaultRole: ROLE.AGENT });
    }
  }

  return {
    kind: 'task',
    dialect: mode,
    state: parsedState,
    message: statusMessage,
    artifacts,
    remoteTaskId: typeof remoteTask.id === 'string' ? remoteTask.id : null,
    remoteContextId: typeof remoteTask.contextId === 'string' ? remoteTask.contextId : null
  };
}

/**
 * Builds an explicit opt-in outbound context preview / payload for an external A2A peer.
 * NEVER auto-exports workspace defaults (`defaultInstructions`/`defaultContext`), attachments,
 * or the Decision Board unless explicitly enabled in `contextPolicy`.
 */
export function buildExternalContextPreview({ room = null, contextPolicy = null, sampleMessage = '' } = {}) {
  const policy = normalizeContextPolicy(contextPolicy);
  const sections = [];
  const includedSections = [];
  const excludedByDefault = ['workspaceDefaults'];

  if (policy.includeBrief && room?.brief) {
    const lines = [];
    if (room.brief.goal) lines.push(`Goal: ${room.brief.goal}`);
    if (room.brief.done_when) lines.push(`Done when: ${room.brief.done_when}`);
    if (lines.length > 0) {
      sections.push(`[Room Brief]\n${lines.join('\n')}`);
      includedSections.push('brief');
    }
  } else {
    excludedByDefault.push('brief');
  }

  if (policy.includeBoard && room?.board) {
    const settled = (room.board.decisions || []).filter(
      (d) => d.status === 'agreed' || d.status === 'you_decided' || d.status === 'decided'
    );
    const open = (room.board.decisions || []).filter((d) => d.status === 'proposed' || d.status === 'disputed');
    const lines = [];
    for (const d of settled) lines.push(`- ${d.id} [${d.status}]: ${d.text}`);
    for (const d of open) lines.push(`- ${d.id} [${d.status}]: ${d.text}`);
    if (lines.length > 0) {
      sections.push(`[Decision Board]\n${lines.join('\n')}`);
      includedSections.push('board');
    }
  } else {
    excludedByDefault.push('board');
  }

  if (policy.includeAttachments && Array.isArray(room?.brief?.attachments) && room.brief.attachments.length > 0) {
    const lines = room.brief.attachments.map((a) => `- ${a.name || a.id} (${a.mediaType || 'text/plain'}, ${a.bytes || 0} bytes)`);
    sections.push(`[Attachments]\n${lines.join('\n')}`);
    includedSections.push('attachments');
  } else {
    excludedByDefault.push('attachments');
  }

  const cleanMsg = typeof sampleMessage === 'string'
    ? sampleMessage.trim()
    : extractMessageText(sampleMessage).trim();
  if (cleanMsg) {
    sections.push(cleanMsg);
    includedSections.push('message');
  }

  const previewText = sections.join('\n\n');
  return {
    contextPolicy: policy,
    previewText,
    bytes: Buffer.byteLength(previewText, 'utf8'),
    includedSections,
    excludedByDefault
  };
}
