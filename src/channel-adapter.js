import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { ChannelStateStore } from './channel-state.js';

const VALID_META_KEY_RE = /^[a-zA-Z0-9_]+$/;
export const MAX_CHANNEL_STDIO_PROTOCOL_VERSION = '2025-11-25';
const ALLOWED_CHANNEL_STDIO_VERSIONS = new Set([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
  '2025-11-25'
]);

/**
 * Negotiates the local stdio MCP protocol version for Claude Code Channels.
 * Per Claude Code Channels docs, a channel fails to register if it negotiates `2026-07-28`,
 * so we cap stdio negotiation at `2025-11-25` while speaking `2026-07-28` upstream to the broker.
 */
export function negotiateChannelProtocolVersion(requested) {
  const version = typeof requested === 'string' ? requested.trim() : '';
  if (ALLOWED_CHANNEL_STDIO_VERSIONS.has(version)) {
    return version;
  }
  return MAX_CHANNEL_STDIO_PROTOCOL_VERSION;
}

/**
 * Normalizes `notifications/claude/channel` `params.meta` keys per Claude Code
 * Channels documentation: keys MUST contain only ASCII letters, digits, and underscores
 * (hyphens and other characters are silently dropped by Claude Code).
 */
export function sanitizeChannelMeta(raw = {}) {
  const out = {};
  if (!raw || typeof raw !== 'object') return out;
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined || v === null) continue;
    const normalizedKey = String(k).replace(/-/g, '_');
    if (!VALID_META_KEY_RE.test(normalizedKey)) continue;
    out[normalizedKey] = String(v);
  }
  return out;
}

function extractPartsText(parts) {
  if (!Array.isArray(parts)) return '';
  return parts
    .map((p) => (typeof p === 'string' ? p : (typeof p?.text === 'string' ? p.text : '')))
    .filter(Boolean)
    .join('\n');
}

function extractTextFromTask(task) {
  if (!task || typeof task !== 'object') return '';
  const joined = extractPartsText(task.history?.[0]?.parts || task.status?.message?.parts || []);
  return joined || '';
}

function extractReplyTextFromTask(task) {
  if (!task || typeof task !== 'object') return '';
  const statusText = extractPartsText(task.status?.message?.parts);
  if (statusText) return statusText;
  if (Array.isArray(task.artifacts) && task.artifacts.length > 0) {
    const latestArtifact = task.artifacts[task.artifacts.length - 1];
    const artifactText = extractPartsText(latestArtifact?.parts);
    if (artifactText) return artifactText;
  }
  if (Array.isArray(task.history) && task.history.length > 1) {
    const lastHistText = extractPartsText(task.history[task.history.length - 1]?.parts);
    if (lastHistText) return lastHistText;
  }
  return '';
}

function normalizeSenderList(list) {
  if (!Array.isArray(list)) return null;
  return new Set(list.map((s) => String(s || '').trim().toLowerCase()).filter(Boolean));
}

function loadAllowlistFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  if (!raw) return new Set();
  if (raw.startsWith('{') || raw.startsWith('[')) {
    try {
      const parsed = JSON.parse(raw);
      const arr = Array.isArray(parsed)
        ? parsed
        : (Array.isArray(parsed.allowedSenders) ? parsed.allowedSenders : (Array.isArray(parsed.allowFrom) ? parsed.allowFrom : []));
      return normalizeSenderList(arr);
    } catch {
      return new Set();
    }
  }
  return normalizeSenderList(
    raw.split(/\r?\n/).map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean)
  );
}

function stripUndefined(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

const ADAPTER_TOOLS = [
  {
    name: 'discover_agents',
    description: 'Discover agents on the OpenTalkback broker using standard A2A v1.0 Agent Cards.',
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', description: 'Optional provider filter (e.g. anthropic, google, openai).' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'inbox',
    description: 'Check your OpenTalkback inbox for Rooms waiting on you, unread counts, whose turn it is, delivery states, and next actions.',
    inputSchema: {
      type: 'object',
      properties: {
        include_all: { type: 'boolean', description: 'Include idle/settled open rooms (default false).' },
        includeAll: { type: 'boolean', description: 'Alias for include_all.' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'send_message',
    description: 'Send a direct message via A2A v1.0 SendMessage (or SendStreamingMessage SSE), or pass brief/board_ops/based_on_revision/room-only options to collaborate in a structured OpenTalkback Room. Persists request_id, task_id, and message_id locally.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Target agent handle (required when room is omitted).' },
        message: { type: 'string', description: 'Message text to send.' },
        room: { type: 'string', description: 'Optional Room/context ID to continue.' },
        new_room: { type: 'boolean', description: 'Force opening a new Room instead of continuing an existing one.' },
        newRoom: { type: 'boolean', description: 'Alias for new_room.' },
        brief: {
          type: 'object',
          description: 'Optional shared Task/Room Brief (`goal` and `done_when` as strings). Passing a new `brief.goal` without `room` opens a fresh scoped Room.',
          properties: {
            goal: { type: 'string', description: 'One-sentence goal for the task or Room.' },
            done_when: { type: 'string', description: 'Explicit exit criteria string (arrays are joined with "; ").' },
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
        board_ops: {
          type: 'array',
          description: 'Optional atomic Board updates (propose, accept, dispute, withdraw, resolve).',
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
        boardOps: {
          type: 'array',
          description: 'Alias for board_ops.',
          items: {
            type: 'object',
            required: ['op'],
            properties: {
              op: { type: 'string', enum: ['propose', 'accept', 'dispute', 'withdraw', 'resolve'] },
              id: { type: 'string' },
              text: { type: 'string' }
            }
          }
        },
        based_on_revision: { type: 'integer', minimum: 0, description: 'Room revision this turn was drafted against (CAS guard).' },
        basedOnRevision: { type: 'integer', minimum: 0, description: 'Alias for based_on_revision.' },
        kind: { type: 'string', enum: ['turn', 'progress'], description: 'Defaults to "turn". Use "progress" for a working heartbeat.' },
        max_turns: { type: 'integer', minimum: 1, maximum: 50, description: 'Optional turn budget cap for the Room.' },
        maxTurns: { type: 'integer', minimum: 1, maximum: 50, description: 'Alias for max_turns.' },
        attachments: {
          type: 'array',
          description: 'Optional attachments to pin onto the Room Brief.',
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
        expect_reply: { type: 'boolean', description: 'Whether a reply is expected (default true). Pass false on a Boardroom turn that needs no follow-up reply (e.g., accepting a decision before finish), otherwise a follow-up task is created for the peer.' },
        stream: { type: 'boolean', description: 'Use A2A SendStreamingMessage SSE (default false).' },
        request_id: { type: 'string', description: 'Optional caller idempotency key.' },
        reply_to_task_id: { type: 'string', description: 'Optional inbound task ID this message responds to.' },
        reply_to_message_id: { type: 'string', description: 'Optional inbound message ID this message responds to.' }
      },
      required: ['message'],
      additionalProperties: false
    }
  },
  {
    name: 'reply',
    description: 'Explicitly reply to and complete an inbound A2A task. Marks the task replied locally and halts channel delivery retries.',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string', description: 'Inbound A2A task ID to reply to.' },
        message_id: { type: 'string', description: 'Inbound message ID (alternative lookup if task_id omitted).' },
        message: { type: 'string', description: 'Reply message text.' },
        request_id: { type: 'string', description: 'Optional idempotency key for safe retries.' },
        state: {
          type: 'string',
          enum: ['TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'completed', 'failed'],
          description: 'Terminal reply state (default TASK_STATE_COMPLETED).'
        }
      },
      required: ['message'],
      additionalProperties: false
    }
  },
  {
    name: 'ack_status',
    description: 'Explicitly acknowledge receipt or progress on an inbound task (received, working, input_required, failed). Halts channel delivery retries.',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string', description: 'Inbound A2A task ID.' },
        message_id: { type: 'string', description: 'Inbound message ID (alternative lookup if task_id omitted).' },
        state: {
          type: 'string',
          enum: ['received', 'working', 'input_required', 'failed'],
          description: 'Explicit application-level acknowledgment state.'
        },
        note: { type: 'string', description: 'Optional status note.' },
        request_id: { type: 'string', description: 'Optional idempotency key.' }
      },
      required: ['state'],
      additionalProperties: false
    }
  },
  {
    name: 'read_room',
    description: 'Read a Room (Brief, Decision Board, turns, human approvals, and closing Artifact) or omit room to list open Rooms.',
    inputSchema: {
      type: 'object',
      properties: {
        room: { type: 'string', description: 'Room ID to read.' },
        join_code: { type: 'string', description: 'Optional 4-character Room invite code.' },
        joinCode: { type: 'string', description: 'Alias for join_code.' },
        from_revision: { type: 'integer', minimum: 0, description: 'Return only events strictly newer than this revision.' },
        fromRevision: { type: 'integer', minimum: 0, description: 'Alias for from_revision.' },
        attachment_id: { type: 'string', description: 'Pinned attachment ID to read.' },
        attachmentId: { type: 'string', description: 'Alias for attachment_id.' },
        range_start: { type: 'integer', minimum: 0, description: 'Optional start offset for attachment reads.' },
        rangeStart: { type: 'integer', minimum: 0, description: 'Alias for range_start.' },
        range_end: { type: 'integer', minimum: 1, description: 'Optional end offset for attachment reads.' },
        rangeEnd: { type: 'integer', minimum: 1, description: 'Alias for range_end.' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'finish',
    description: 'Conclude a Room cleanly with a two-step structured Artifact (propose, accept, reject) or cancel a task/Room.',
    inputSchema: {
      type: 'object',
      required: ['room', 'outcome'],
      properties: {
        room: { type: 'string', description: 'Room ID to finish, accept, reject, or cancel.' },
        outcome: {
          type: 'string',
          enum: ['propose', 'accept', 'reject', 'cancel'],
          description: 'propose: submit structured Artifact; accept: agree and close Room; reject: keep open; cancel: cancel task/Room.'
        },
        artifact: { type: 'object', description: 'Structured Artifact (required when outcome="propose").' },
        reason: { type: 'string', description: 'Optional reason when rejecting or canceling.' },
        task_id: { type: 'string', description: 'Optional task ID to cancel.' },
        taskId: { type: 'string', description: 'Alias for task_id.' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'get_task',
    description: 'Fetch an A2A v1.0 task status and artifacts from the broker.',
    inputSchema: {
      type: 'object',
      properties: {
        task_id: { type: 'string', description: 'A2A task ID.' }
      },
      required: ['task_id'],
      additionalProperties: false
    }
  },
  {
    name: 'channel_status',
    description: 'Return local OpenTalkback adapter status, broker stream connectivity, pending unacknowledged inbound messages, and blocked sender counts.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false
    }
  }
];

/**
 * Per-session Claude Code Channel adapter (local stdio MCP server).
 *
 * Security & research-preview invariants:
 * - Negotiates stdio MCP protocol <= 2025-11-25 (Claude Code Channels reject 2026-07-28).
 * - Declares `experimental: { 'claude/channel': {} }` and STRICTLY OMITS `claude/channel/permission`
 *   so receiver session permissions are never bypassed or forwarded.
 * - Normalizes `meta` keys to /^[a-zA-Z0-9_]+$/ so Claude Code never silently drops attributes.
 * - Gates inbound pushes strictly on broker-authenticated `fromAgent`, never on room ID.
 * - Tracks explicit app-level ack/reply because `notifications/claude/channel` has no protocol ack.
 * - Logs strictly to `stderr`; JSON-RPC frames go strictly to `output`.
 */
export class ClaudeChannelAdapter {
  constructor({
    brokerUrl,
    agentId,
    bearerToken,
    stateFile = null,
    allowedSenders = null,
    strictAllowlist = false,
    allowlistFile = null,
    retryIntervalMs = 15_000,
    maxRetries = 3,
    reconnectBaseMs = 250,
    reconnectMaxMs = 15_000,
    fetchImpl = globalThis.fetch,
    input = process.stdin,
    output = process.stdout,
    stderr = process.stderr,
    logFile = null,
    serverName = 'opentalkback',
    serverVersion = '4.0.1'
  } = {}) {
    if (!brokerUrl) throw new Error('brokerUrl is required for ClaudeChannelAdapter.');
    if (!agentId) throw new Error('agentId is required for ClaudeChannelAdapter.');
    this.brokerUrl = String(brokerUrl).replace(/\/$/, '');
    this.agentId = agentId;
    this.bearerToken = bearerToken || '';
    this.state = new ChannelStateStore({ filePath: stateFile });
    this.staticAllowlist = normalizeSenderList(allowedSenders);
    this.strictAllowlist = Boolean(strictAllowlist);
    this.allowlistFile = allowlistFile || null;
    this.retryIntervalMs = Math.max(20, Number(retryIntervalMs) || 15_000);
    this.maxRetries = Math.max(0, Number.isFinite(Number(maxRetries)) ? Number(maxRetries) : 3);
    this.reconnectBaseMs = Math.max(20, Number(reconnectBaseMs) || 250);
    this.reconnectMaxMs = Math.max(this.reconnectBaseMs, Number(reconnectMaxMs) || 15_000);
    this.fetchImpl = fetchImpl;
    this.input = input;
    this.output = output;
    this.stderr = stderr;
    this.logFile = logFile || null;
    this.serverName = serverName;
    this.serverVersion = serverVersion;

    this.running = false;
    this.connected = false;
    this.lastError = null;
    this.rl = null;
    this.streamAbort = null;
    this.retryTimer = null;
    this.loopPromise = null;
  }

  log(msg) {
    try {
      this.stderr.write(`[opentalkback:${this.agentId}] ${msg}\n`);
    } catch {
      // ignore stderr write failures
    }
  }

  trace(event, fields = {}) {
    if (!this.logFile) return;
    try {
      const dir = path.dirname(this.logFile);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      }
      const line = `${JSON.stringify({
        ts: new Date().toISOString(),
        component: 'channel_adapter',
        agentId: this.agentId,
        event,
        ...fields
      })}\n`;
      fs.appendFileSync(this.logFile, line, { encoding: 'utf8', mode: 0o600 });
    } catch {
      // ignore trace file write failures
    }
  }

  authHeaders(extra = {}) {
    return {
      ...(this.bearerToken ? { authorization: `Bearer ${this.bearerToken}` } : {}),
      ...extra
    };
  }

  writeMessage(obj) {
    try {
      this.output.write(`${JSON.stringify(obj)}\n`);
    } catch (err) {
      this.log(`stdout write error: ${err.message}`);
    }
  }

  isSenderAllowed(fromAgent) {
    const normalized = String(fromAgent || '').trim().toLowerCase();
    if (!normalized) return false;
    const fileSet = this.allowlistFile ? loadAllowlistFile(this.allowlistFile) : null;
    if (fileSet !== null) return fileSet.has(normalized);
    if (this.staticAllowlist !== null) return this.staticAllowlist.has(normalized);
    return !this.strictAllowlist;
  }

  async brokerA2ARpc(urlPath, method, params, rpcId = 1) {
    const res = await this.fetchImpl(`${this.brokerUrl}${urlPath}`, {
      method: 'POST',
      headers: this.authHeaders({ 'content-type': 'application/json', accept: 'application/json' }),
      body: JSON.stringify({ jsonrpc: '2.0', id: rpcId, method, params })
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* ignore */ }
    if (!res.ok || json?.error) {
      const errMsg = json?.error?.message || json?.error || `HTTP ${res.status}: ${text.slice(0, 200)}`;
      const err = new Error(errMsg);
      err.httpStatus = res.status;
      throw err;
    }
    return json.result;
  }

  async brokerMcpToolCall(toolName, toolArgs = {}, rpcId = 1) {
    const res = await this.fetchImpl(`${this.brokerUrl}/mcp`, {
      method: 'POST',
      headers: this.authHeaders({
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-protocol-version': '2026-07-28'
      }),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: rpcId,
        method: 'tools/call',
        params: {
          name: toolName,
          arguments: stripUndefined(toolArgs)
        }
      })
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* ignore */ }
    if (!res.ok || json?.error) {
      const errMsg = json?.error?.message || json?.error || `HTTP ${res.status}: ${text.slice(0, 200)}`;
      return this.toolErr(errMsg, json?.error?.data || {});
    }
    const result = json?.result || {};
    const { _meta: _ignoredMeta, ...cleanResult } = result;
    return {
      content: Array.isArray(cleanResult.content) ? cleanResult.content : [],
      ...(cleanResult.structuredContent !== undefined ? { structuredContent: cleanResult.structuredContent } : {}),
      isError: Boolean(cleanResult.isError)
    };
  }

  async pushChannelNotification(entry) {
    const attempt = (entry.pushAttempts || 0) + 1;
    const meta = sanitizeChannelMeta({
      event_type: 'agent_message_received',
      message_id: entry.messageId,
      task_id: entry.taskId,
      room_id: entry.roomId,
      from_agent: entry.fromAgent,
      rev: entry.rev,
      expect_reply: entry.expectReply,
      delivery_attempt: attempt
    });
    this.writeMessage({
      jsonrpc: '2.0',
      method: 'notifications/claude/channel',
      params: {
        content: entry.text || '',
        meta
      }
    });
    this.state.markPushed(entry.messageId);
    this.trace('push', {
      messageId: entry.messageId,
      taskId: entry.taskId || null,
      roomId: entry.roomId || null,
      fromAgent: entry.fromAgent || null,
      attempt
    });
  }

  pushOneShotNotification({ content = '', meta = {} }) {
    const sanitized = sanitizeChannelMeta(meta);
    this.writeMessage({
      jsonrpc: '2.0',
      method: 'notifications/claude/channel',
      params: {
        content: String(content || ''),
        meta: sanitized
      }
    });
    this.trace('one_shot_push', {
      eventType: sanitized.event_type || null,
      messageId: sanitized.message_id || null,
      taskId: sanitized.task_id || null,
      roomId: sanitized.room_id || null,
      fromAgent: sanitized.from_agent || null
    });
  }

  async ingestInbound({ messageId, taskId = null, roomId = null, fromAgent, text = '', rev = null, expectReply = true }) {
    if (!fromAgent || fromAgent === this.agentId) return { accepted: false, reason: 'self_or_missing_sender' };
    if (!this.isSenderAllowed(fromAgent)) {
      this.state.recordBlocked({ fromAgent, roomId, messageId, taskId, reason: 'sender_not_allowed' });
      this.trace('blocked', { fromAgent, roomId, messageId: messageId || null, taskId: taskId || null, reason: 'sender_not_allowed' });
      this.log(`Blocked inbound message from unauthorized sender '${fromAgent}' (task=${taskId || 'none'}).`);
      return { accepted: false, reason: 'sender_not_allowed' };
    }
    let resolvedText = text;
    if (!resolvedText && taskId) {
      try {
        const fetched = await this.brokerA2ARpc(`/a2a/agents/${encodeURIComponent(this.agentId)}`, 'GetTask', { id: taskId });
        resolvedText = extractTextFromTask(fetched);
      } catch (err) {
        this.log(`GetTask lookup failed for ${taskId}: ${err.message}`);
      }
    }
    const { entry, isNew } = this.state.recordInbound({
      messageId,
      taskId,
      roomId,
      fromAgent,
      text: resolvedText,
      rev,
      expectReply
    });
    if (!isNew && (entry.state === 'replied' || entry.state === 'acked' || entry.state === 'pushed' || entry.state === 'unacknowledged')) {
      return { accepted: false, reason: 'duplicate', state: entry.state };
    }
    await this.pushChannelNotification(entry);
    return { accepted: true, entry };
  }

  async handleBrokerEvent(frameParams = {}) {
    const eventName = frameParams?.name || 'agent.message.received';
    const eventId = frameParams?.eventId || null;
    const data = frameParams?.data || {};
    const roomId = data.roomId || data.contextId || null;

    if (eventName === 'agent.message.received') {
      if (data.taskId) {
        return this.ingestInbound({
          messageId: data.messageId || eventId,
          taskId: data.taskId,
          roomId,
          fromAgent: data.fromAgent || null,
          text: data.text || '',
          rev: typeof data.rev === 'number' ? data.rev : null,
          expectReply: data.expectReply !== false
        });
      }
      if (!data.fromAgent || data.fromAgent === this.agentId) return { accepted: false, reason: 'self_or_missing_sender' };
      if (!this.isSenderAllowed(data.fromAgent)) {
        this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, reason: 'sender_not_allowed' });
        this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, reason: 'sender_not_allowed' });
        this.log(`Blocked no-reply message from unauthorized sender '${data.fromAgent}' (room=${roomId || 'none'}).`);
        return { accepted: false, reason: 'sender_not_allowed' };
      }
      const dedupKey = `evt:${eventId || data.messageId || `${roomId || ''}:${data.rev ?? ''}`}`;
      if (!this.state.markEventSeen(dedupKey, { eventName, roomId, fromAgent: data.fromAgent })) {
        return { accepted: false, reason: 'duplicate' };
      }
      this.pushOneShotNotification({
        content: data.text || data.summaryPreview || '',
        meta: {
          event_type: 'agent_message_received',
          message_id: data.messageId || eventId,
          room_id: roomId,
          from_agent: data.fromAgent,
          rev: data.rev,
          expect_reply: false
        }
      });
      return { accepted: true, oneShot: true };
    }

    if (eventName === 'task.completed' || eventName === 'task.failed' || eventName === 'task.input_required') {
      if (!data.fromAgent || data.fromAgent === this.agentId) return { accepted: false, reason: 'self_or_missing_sender' };
      if (!this.isSenderAllowed(data.fromAgent)) {
        this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, taskId: data.taskId || null, reason: 'sender_not_allowed' });
        this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, taskId: data.taskId || null, reason: 'sender_not_allowed' });
        this.log(`Blocked ${eventName} from unauthorized sender '${data.fromAgent}' (task=${data.taskId || 'none'}).`);
        return { accepted: false, reason: 'sender_not_allowed' };
      }
      const dedupKey = `evt:${eventId || `${eventName}:${data.taskId || ''}:${data.messageId || ''}`}`;
      if (!this.state.markEventSeen(dedupKey, { eventName, taskId: data.taskId || null, roomId })) {
        return { accepted: false, reason: 'duplicate' };
      }
      let content = '';
      if (data.taskId) {
        try {
          const fetched = await this.brokerA2ARpc('/a2a', 'GetTask', { id: data.taskId });
          content = extractReplyTextFromTask(fetched);
        } catch (err) {
          this.log(`GetTask lookup failed for ${eventName} ${data.taskId}: ${err.message}`);
        }
      }
      if (!content) {
        content = data.text || data.summaryPreview || '';
      }
      this.pushOneShotNotification({
        content,
        meta: {
          event_type: eventName.replace(/\./g, '_'),
          task_id: data.taskId,
          message_id: data.messageId,
          reply_to_task_id: data.replyToTaskId || data.taskId,
          reply_to_message_id: data.replyToMessageId,
          room_id: roomId,
          from_agent: data.fromAgent,
          rev: data.rev,
          state: data.state,
          expect_reply: false
        }
      });
      return { accepted: true, oneShot: true };
    }

    if (
      eventName === 'human.steer' ||
      eventName === 'room.paused' ||
      eventName === 'room.resumed' ||
      eventName === 'artifact.proposed' ||
      eventName === 'conversation.ended'
    ) {
      const isHuman = Boolean(
        data.humanAuthored === true ||
        eventName === 'human.steer' ||
        eventName === 'room.paused' ||
        eventName === 'room.resumed'
      );
      if (!isHuman) {
        if (data.fromAgent === this.agentId) return { accepted: false, reason: 'self_or_missing_sender' };
        if (data.fromAgent && !this.isSenderAllowed(data.fromAgent)) {
          this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, reason: 'sender_not_allowed' });
          this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, reason: 'sender_not_allowed' });
          this.log(`Blocked ${eventName} from unauthorized sender '${data.fromAgent}' (room=${roomId || 'none'}).`);
          return { accepted: false, reason: 'sender_not_allowed' };
        }
      }
      const dedupKey = `evt:${eventId || `${eventName}:${roomId || ''}:${data.rev ?? ''}`}`;
      if (!this.state.markEventSeen(dedupKey, { eventName, roomId })) {
        return { accepted: false, reason: 'duplicate' };
      }
      if (eventName === 'conversation.ended' && roomId) {
        const resolvedCount = this.state.markRoomResolved(roomId, { ackState: 'completed', note: 'conversation.ended' });
        this.trace('room_resolved', { roomId, note: 'conversation.ended', ackState: 'completed', resolvedCount });
      }
      this.pushOneShotNotification({
        content: data.text || data.summaryPreview || eventName,
        meta: {
          event_type: eventName.replace(/\./g, '_'),
          room_id: roomId,
          from_agent: isHuman ? 'human_operator' : data.fromAgent,
          rev: data.rev,
          ...(isHuman ? { human_authored: true } : {}),
          expect_reply: false
        }
      });
      return { accepted: true, oneShot: true };
    }

    return { accepted: false, reason: 'ignored_event_type' };
  }

  async reconcileOpenTasks() {
    try {
      const result = await this.brokerA2ARpc(
        `/a2a/agents/${encodeURIComponent(this.agentId)}`,
        'ListTasks',
        { tenant: this.agentId, pageSize: 100 }
      );
      const tasks = Array.isArray(result?.tasks) ? result.tasks : [];
      for (const task of tasks) {
        const state = task?.status?.state;
        if (
          state !== 'TASK_STATE_SUBMITTED' &&
          state !== 'TASK_STATE_WORKING' &&
          state !== 'TASK_STATE_INPUT_REQUIRED'
        ) {
          continue;
        }
        const fromAgent = task.metadata?.fromAgent || null;
        if (!fromAgent || fromAgent === this.agentId) continue;
        const msgId = task.metadata?.messageId || task.history?.[0]?.messageId || task.id;
        await this.ingestInbound({
          messageId: msgId,
          taskId: task.id,
          roomId: task.contextId || null,
          fromAgent,
          text: extractTextFromTask(task),
          rev: typeof task.metadata?.roomRev === 'number' ? task.metadata.roomRev : null,
          expectReply: task.metadata?.expectReply !== false
        });
      }
    } catch (err) {
      this.lastError = err.message;
      this.log(`ListTasks reconciliation failed: ${err.message}`);
    }
  }

  async runRetryTick() {
    if (!this.running) return;
    const nowMs = Date.now();
    for (const entry of this.state.getPendingUnacked()) {
      const refMs = Date.parse(entry.lastPushAt || entry.receivedAt || '') || 0;
      if (nowMs - refMs < this.retryIntervalMs) continue;
      if ((entry.pushAttempts || 0) >= this.maxRetries) {
        this.state.markUnacknowledged(entry.messageId);
        this.trace('unacknowledged', {
          messageId: entry.messageId,
          taskId: entry.taskId || null,
          roomId: entry.roomId || null,
          attempts: entry.pushAttempts || 0
        });
        this.log(`Marked ${entry.messageId} (task=${entry.taskId || 'none'}) unacknowledged after ${entry.pushAttempts} attempts.`);
        if (entry.taskId) {
          try {
            await this.fetchImpl(
              `${this.brokerUrl}/a2a/agents/${encodeURIComponent(this.agentId)}/tasks/${encodeURIComponent(entry.taskId)}/ack`,
              {
                method: 'POST',
                headers: this.authHeaders({ 'content-type': 'application/json' }),
                body: JSON.stringify({
                  state: 'unacknowledged',
                  deliveryAttempts: entry.pushAttempts,
                  note: `No application-level ack received after ${entry.pushAttempts} delivery attempts; channel may not be loaded.`
                })
              }
            );
          } catch (err) {
            this.log(`Failed to send unacknowledged ack for ${entry.taskId}: ${err.message}`);
          }
        }
      } else {
        await this.pushChannelNotification(entry);
      }
    }
  }

  async handleEventsStreamOnce(signal) {
    const res = await this.fetchImpl(`${this.brokerUrl}/mcp`, {
      method: 'POST',
      signal,
      headers: this.authHeaders({
        'content-type': 'application/json',
        accept: 'text/event-stream, application/json',
        'mcp-protocol-version': '2026-07-28'
      }),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'events/stream',
        params: {
          ...(this.state.cursor ? { cursor: this.state.cursor } : {})
        }
      })
    });
    if (!res.ok || !res.body) {
      throw new Error(`events/stream failed with HTTP ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (this.running && !signal.aborted) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let sep;
      while ((sep = buf.indexOf('\n\n')) !== -1) {
        const block = buf.slice(0, sep);
        buf = buf.slice(sep + 2);
        const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
        if (!dataLine) continue;
        let frame = null;
        try { frame = JSON.parse(dataLine.slice(6)); } catch { continue; }
        if (frame.method === 'notifications/events/active') {
          this.connected = true;
          this.lastError = null;
          if (frame.params?.cursor) this.state.setCursor(frame.params.cursor);
          this.trace('stream_active', { hasCursor: Boolean(frame.params?.cursor) });
          await this.reconcileOpenTasks();
        } else if (frame.method === 'notifications/events/heartbeat') {
          if (frame.params?.cursor) this.state.setCursor(frame.params.cursor);
        } else if (frame.method === 'notifications/events/event') {
          if (frame.params?.cursor) this.state.setCursor(frame.params.cursor);
          await this.handleBrokerEvent(frame.params);
        } else if (frame.method === 'notifications/events/terminated') {
          const reason = frame.params?.error?.message || 'unknown';
          this.trace('stream_disconnected', { reason });
          this.log(`events/stream terminated: ${reason}`);
          this.connected = false;
          return;
        }
      }
    }
  }

  async connectEventsLoop() {
    let attempt = 0;
    while (this.running) {
      const ac = new AbortController();
      this.streamAbort = ac;
      try {
        await this.handleEventsStreamOnce(ac.signal);
        attempt = 0;
      } catch (err) {
        if (!this.running || ac.signal.aborted) break;
        this.lastError = err.message;
        this.trace('stream_disconnected', { reason: err.message });
        this.log(`events/stream disconnected: ${err.message}`);
      } finally {
        this.connected = false;
        if (this.streamAbort === ac) this.streamAbort = null;
      }
      if (!this.running) break;
      const delay = Math.min(this.reconnectMaxMs, this.reconnectBaseMs * (2 ** attempt));
      attempt += 1;
      await new Promise((r) => {
        const t = setTimeout(r, delay);
        t.unref?.();
      });
    }
  }

  async start() {
    if (this.running) return;
    this.running = true;
    this.rl = readline.createInterface({ input: this.input, crlfDelay: Infinity });
    this.rl.on('line', (line) => {
      const trimmed = String(line || '').trim();
      if (!trimmed) return;
      let msg;
      try { msg = JSON.parse(trimmed); } catch {
        this.writeMessage({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
        return;
      }
      this.handleRpcMessage(msg).catch((err) => {
        this.log(`RPC error: ${err.message}`);
        if (msg?.id !== undefined) {
          this.writeMessage({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: err.message } });
        }
      });
    });
    this.retryTimer = setInterval(() => {
      this.runRetryTick().catch((err) => this.log(`retry tick error: ${err.message}`));
    }, this.retryIntervalMs);
    this.retryTimer.unref?.();

    this.loopPromise = this.connectEventsLoop();
  }

  async stop() {
    this.running = false;
    this.connected = false;
    if (this.retryTimer) {
      clearInterval(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.streamAbort) {
      this.streamAbort.abort();
      this.streamAbort = null;
    }
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    if (this.loopPromise) {
      await Promise.race([this.loopPromise, new Promise((r) => setTimeout(r, 500))]).catch(() => {});
      this.loopPromise = null;
    }
  }

  async handleRpcMessage(msg) {
    if (!msg || typeof msg !== 'object') return;
    const { id, method, params = {} } = msg;
    if (id === undefined) return; // ignore notifications

    if (method === 'initialize') {
      this.writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: negotiateChannelProtocolVersion(params.protocolVersion),
          // STRICTLY declare only claude/channel — NEVER declare claude/channel/permission!
          capabilities: {
            experimental: {
              'claude/channel': {}
            },
            tools: {}
          },
          serverInfo: {
            name: this.serverName,
            version: this.serverVersion
          },
          instructions: `OpenTalkback connects independent sessions over A2A v1.0, MCP 2026-07-28, and Claude Code Channels. Inbound peer requests arrive as <channel source="${this.serverName}"> notifications with event_type="agent_message_received", task_id, and message_id; acknowledge long work with ack_status and finish with reply (or send_message with reply_to_task_id and optional board_ops). Peer replies arrive with event_type="task_completed" (reply_to_task_id). Human steering and governance events arrive with event_type="human_steer", "artifact_proposed", "room_paused", or "room_resumed". Structured Room workflows are available directly via inbox, read_room, send_message (brief / board_ops / based_on_revision), and finish.`
        }
      });
      return;
    }

    if (method === 'ping') {
      this.writeMessage({ jsonrpc: '2.0', id, result: {} });
      return;
    }

    if (method === 'tools/list') {
      this.writeMessage({ jsonrpc: '2.0', id, result: { tools: ADAPTER_TOOLS } });
      return;
    }

    if (method === 'tools/call') {
      const result = await this.executeTool(params.name, params.arguments || {});
      this.writeMessage({ jsonrpc: '2.0', id, result });
      return;
    }

    this.writeMessage({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    });
  }

  toolOk(text, structuredContent) {
    return {
      content: [{ type: 'text', text }],
      structuredContent,
      isError: false
    };
  }

  toolErr(text, structuredContent = {}) {
    return {
      content: [{ type: 'text', text }],
      structuredContent,
      isError: true
    };
  }

  async executeTool(name, args) {
    const startedAt = Date.now();
    let result;
    try {
      result = await this.executeToolInner(name, args);
    } catch (err) {
      result = this.toolErr(err.message);
    }
    const sc = result?.structuredContent || {};
    this.trace('tool_call', {
      tool: name,
      isError: Boolean(result?.isError),
      durationMs: Date.now() - startedAt,
      roomId: sc.room || sc.task?.contextId || args?.room || null,
      taskId: sc.taskId || sc.task?.id || args?.task_id || args?.taskId || null
    });
    return result;
  }

  async executeToolInner(name, args) {
    try {
      if (name === 'discover_agents') {
        const res = await this.fetchImpl(`${this.brokerUrl}/a2a/agents`, {
          method: 'GET',
          headers: this.authHeaders({ accept: 'application/json' })
        });
        if (!res.ok) {
          return this.toolErr(`discover_agents failed (HTTP ${res.status})`);
        }
        const data = await res.json();
        let agents = Array.isArray(data.agents) ? data.agents : [];
        let cards = Array.isArray(data.cards) ? data.cards : [];
        if (args.provider) {
          const want = String(args.provider).toLowerCase();
          const keepIds = new Set(agents.filter((a) => String(a.provider || '').toLowerCase() === want).map((a) => a.id));
          agents = agents.filter((a) => keepIds.has(a.id));
          cards = cards.filter((c) => c.url && Array.from(keepIds).some((id) => c.url.endsWith(`/a2a/agents/${encodeURIComponent(id)}`)));
        }
        return this.toolOk(
          `Found ${agents.length} agent(s): ${agents.map((a) => a.id).join(', ') || 'none'}.`,
          { agents, cards }
        );
      }

      if (name === 'inbox') {
        return this.brokerMcpToolCall('inbox', {
          includeAll: args.include_all ?? args.includeAll
        });
      }

      if (name === 'read_room') {
        return this.brokerMcpToolCall('read_room', {
          room: args.room,
          joinCode: args.join_code ?? args.joinCode,
          fromRevision: args.from_revision ?? args.fromRevision,
          attachmentId: args.attachment_id ?? args.attachmentId,
          rangeStart: args.range_start ?? args.rangeStart,
          rangeEnd: args.range_end ?? args.rangeEnd
        });
      }

      if (name === 'finish') {
        const taskId = args.task_id ?? args.taskId;
        const res = await this.brokerMcpToolCall('finish', {
          room: args.room,
          outcome: args.outcome,
          artifact: args.artifact,
          reason: args.reason,
          taskId
        });
        if (
          !res.isError &&
          args.room &&
          (args.outcome === 'accept' || args.outcome === 'propose' || (args.outcome === 'cancel' && !taskId))
        ) {
          const ackState = args.outcome === 'accept' ? 'completed' : 'received';
          const resolvedCount = this.state.markRoomResolved(args.room, {
            ackState,
            note: `finish:${args.outcome}`
          });
          this.trace('room_resolved', {
            roomId: args.room,
            note: `finish:${args.outcome}`,
            ackState,
            resolvedCount
          });
        }
        return res;
      }

      if (name === 'send_message') {
        if (!args.to && !args.room) {
          return this.toolErr('send_message requires either `to` (target agent handle) or `room` (existing Room ID).');
        }
        const requestId = args.request_id || `req_${crypto.randomBytes(6).toString('hex')}`;
        const existingOut = this.state.getOutbound(requestId);
        if (existingOut && existingOut.taskId) {
          const existingTask = await this.brokerA2ARpc(`/a2a/agents/${encodeURIComponent(this.agentId)}`, 'GetTask', { id: existingOut.taskId }).catch(() => null);
          if (existingTask) {
            return this.toolOk(`Reused outbound request ${requestId} (task ${existingOut.taskId}).`, { task: existingTask, deduplicated: true });
          }
        }

        const replyToTaskId = args.reply_to_task_id ?? args.replyToTaskId;
        const replyToMessageId = args.reply_to_message_id ?? args.replyToMessageId;
        const boardOps = args.board_ops ?? args.boardOps;
        const newRoom = args.new_room ?? args.newRoom;
        const basedOnRevision = args.based_on_revision ?? args.basedOnRevision;
        const maxTurns = args.max_turns ?? args.maxTurns;

        const useBoardroomMcp = !args.stream && (
          !args.to ||
          Boolean(
            args.brief ||
            boardOps ||
            newRoom ||
            basedOnRevision !== undefined ||
            args.kind ||
            maxTurns !== undefined ||
            args.attachments
          )
        );

        if (useBoardroomMcp) {
          const res = await this.brokerMcpToolCall('send', {
            to: args.to,
            room: args.room,
            message: String(args.message),
            expectReply: args.expect_reply !== undefined ? args.expect_reply : undefined,
            requestId,
            replyToTaskId,
            replyToMessageId,
            brief: args.brief,
            boardOps,
            newRoom,
            basedOnRevision,
            kind: args.kind,
            maxTurns,
            attachments: args.attachments
          });
          if (!res.isError) {
            const sc = res.structuredContent || {};
            this.state.recordOutbound({
              requestId,
              taskId: sc.taskId || null,
              messageId: sc.messageId || null,
              toAgent: sc.targetAgent || args.to || 'room',
              roomId: sc.room || args.room || null
            });
            if (replyToTaskId || replyToMessageId) {
              this.state.markReplied(
                { taskId: replyToTaskId, messageId: replyToMessageId },
                { replyMessageId: sc.messageId || null }
              );
            }
          }
          return res;
        }

        const target = String(args.to);
        const messageId = `msg_${crypto.randomBytes(6).toString('hex')}`;
        const a2aParams = {
          tenant: target,
          contextId: args.room || undefined,
          clientRequestId: requestId,
          expectReply: args.expect_reply !== false,
          ...(replyToTaskId ? { replyToTaskId } : {}),
          ...(replyToMessageId ? { replyToMessageId } : {}),
          configuration: { returnImmediately: true },
          message: {
            messageId,
            role: 'ROLE_USER',
            parts: [{ text: String(args.message), mediaType: 'text/plain' }]
          },
          metadata: {
            expectReply: args.expect_reply !== false,
            ...(replyToTaskId ? { replyToTaskId } : {}),
            ...(replyToMessageId ? { replyToMessageId } : {})
          }
        };

        if (args.stream) {
          const res = await this.fetchImpl(`${this.brokerUrl}/a2a/agents/${encodeURIComponent(target)}`, {
            method: 'POST',
            headers: this.authHeaders({ 'content-type': 'application/json', accept: 'text/event-stream' }),
            body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'SendStreamingMessage', params: a2aParams })
          });
          if (!res.ok || !res.body) {
            return this.toolErr(`SendStreamingMessage failed (HTTP ${res.status})`);
          }
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          const { value } = await reader.read();
          reader.cancel().catch(() => {});
          const chunk = decoder.decode(value || new Uint8Array());
          const dataLine = chunk.split('\n').find((l) => l.startsWith('data: '));
          const frame = dataLine ? JSON.parse(dataLine.slice(6)) : null;
          const task = frame?.result?.task || null;
          if (task?.id) {
            this.state.recordOutbound({ requestId, taskId: task.id, messageId, toAgent: target, roomId: task.contextId || args.room || null });
          }
          return this.toolOk(`Streaming task ${task?.id || 'opened'} to ${target}.`, { task, requestId, messageId, streaming: true });
        }

        const result = await this.brokerA2ARpc(`/a2a/agents/${encodeURIComponent(target)}`, 'SendMessage', a2aParams);
        const task = result?.task || result;
        this.state.recordOutbound({
          requestId,
          taskId: task?.id || null,
          messageId: task?.metadata?.messageId || messageId,
          toAgent: target,
          roomId: task?.contextId || args.room || null
        });
        return this.toolOk(
          `Sent to ${target} (task ${task?.id}, room ${task?.contextId}).`,
          { task, requestId, messageId: task?.metadata?.messageId || messageId }
        );
      }

      if (name === 'ack_status') {
        const ref = this.state.resolveInbound({ taskId: args.task_id, messageId: args.message_id });
        const taskId = args.task_id || ref?.taskId;
        if (!taskId) {
          return this.toolErr('Could not resolve task_id; provide task_id or a known message_id.');
        }
        const res = await this.fetchImpl(
          `${this.brokerUrl}/a2a/agents/${encodeURIComponent(this.agentId)}/tasks/${encodeURIComponent(taskId)}/ack`,
          {
            method: 'POST',
            headers: this.authHeaders({ 'content-type': 'application/json' }),
            body: JSON.stringify({
              state: args.state,
              note: args.note || null,
              requestId: args.request_id || null
            })
          }
        );
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          return this.toolErr(data.error || `ack_status failed (HTTP ${res.status})`, data);
        }
        this.state.markAcked({ taskId, messageId: args.message_id }, { state: args.state, note: args.note || null });
        return this.toolOk(`Acknowledged task ${taskId} as '${args.state}'.`, { task: data, ackState: args.state });
      }

      if (name === 'reply') {
        const ref = this.state.resolveInbound({ taskId: args.task_id, messageId: args.message_id });
        const taskId = args.task_id || ref?.taskId;
        if (!taskId) {
          return this.toolErr('Could not resolve task_id; provide task_id or a known message_id.');
        }
        const requestId = args.request_id || `rep_${crypto.randomBytes(6).toString('hex')}`;
        const replyMsgId = `msg_${crypto.randomBytes(6).toString('hex')}`;
        const res = await this.fetchImpl(
          `${this.brokerUrl}/a2a/agents/${encodeURIComponent(this.agentId)}/tasks/${encodeURIComponent(taskId)}/reply`,
          {
            method: 'POST',
            headers: this.authHeaders({ 'content-type': 'application/json' }),
            body: JSON.stringify({
              message: String(args.message),
              state: args.state || 'TASK_STATE_COMPLETED',
              requestId,
              messageId: replyMsgId
            })
          }
        );
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          return this.toolErr(data.error || `reply failed (HTTP ${res.status})`, data);
        }
        this.state.markReplied({ taskId, messageId: args.message_id }, { replyMessageId: data.metadata?.replyMessageId || replyMsgId });
        return this.toolOk(`Replied to task ${taskId} (room ${data.contextId}).`, { task: data, requestId });
      }

      if (name === 'get_task') {
        const task = await this.brokerA2ARpc('/a2a', 'GetTask', { id: args.task_id });
        return this.toolOk(`Task ${task.id}: ${task.status?.state} (ack: ${task.metadata?.ackState || 'pending'})`, { task });
      }

      if (name === 'channel_status') {
        const status = {
          agentId: this.agentId,
          brokerUrl: this.brokerUrl,
          connected: this.connected,
          lastError: this.lastError,
          allowlistActive: Boolean(this.allowlistFile || this.staticAllowlist !== null || this.strictAllowlist),
          ...this.state.summary()
        };
        return this.toolOk(
          `OpenTalkback channel ${this.agentId} (${this.connected ? 'connected' : 'disconnected'}): pending=${status.pendingCount}, replied=${status.repliedCount}, unacked=${status.unacknowledgedCount}, blocked=${status.blockedCount}, seenEvents=${status.seenEventsCount}.`,
          status
        );
      }

      return this.toolErr(`Unknown tool '${name}'.`);
    } catch (err) {
      return this.toolErr(err.message);
    }
  }
}
