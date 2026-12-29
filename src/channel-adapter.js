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
const MAX_SSE_BUFFER_BYTES = 1024 * 1024;
const MAX_IGNORED_SSE_BLOCKS = 256;
const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
const MIN_HEALTHY_STREAM_MS = 1_000;
const MAX_META_VALUE_LEN = 256;
const MAX_TRACE_STRING_LEN = 128;
const MAX_STDERR_LINE_LEN = 1024;
const MAX_CURSOR_LEN = 512;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const IGNORED_EVENT_REASONS = new Set([
  'invalid_event_data',
  'ignored_event_type',
  'unverified_human_steer',
  'self_or_missing_sender',
  'invalid_identifier'
]);
const COMMITTED_SEND_STATUSES = new Set(['dispatched', 'sent_final', 'approval_required']);
const COMMITTED_FINISH_STATUSES = new Set(['closed', 'artifact_proposed', 'canceled']);
const EXPECTED_FINISH_RESOLVE_STATUS = {
  accept: 'closed',
  propose: 'artifact_proposed',
  cancel: 'canceled'
};
const JSON_SCALAR_RE = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|"(?:[^"\\]|\\.)*")$/;
const REDACTED_TRACE_KEY_RE = /authorization|auth[_-]?header|bearer|token|api[_-]?key|secret|password|passwd|passphrase|credential|private[_-]?key|access[_-]?key|signing[_-]?key|jwt|session[_-]?id|cookie|headers?|body|content|message|text|prompt/i;
const SAFE_TRACE_KEY_RE = /^(?:(?:message|task|request|room|event|reply[_-]?to[_-]?task|reply[_-]?to[_-]?message|reply[_-]?message|context|client[_-]?request|thread|draft|attachment|agent|peer|owner|item|skill)[_-]?id|(?:message|pending|acked|replied|unacknowledged|seen[_-]?events|blocked|resolved|inbound|outbound)[_-]?count)$/i;
const NUMERIC_SAFE_TRACE_KEY_RE = /^token[_-]?count$/i;

function isTruthyEnv(val) {
  if (typeof val !== 'string') return false;
  const norm = val.trim().toLowerCase();
  return norm === '1' || norm === 'true' || norm === 'yes';
}

function extractErrorMessage(errVal, fallback) {
  if (typeof errVal === 'string' && errVal.trim().length > 0) return errVal;
  if (errVal && typeof errVal === 'object' && typeof errVal.message === 'string' && errVal.message.trim().length > 0) {
    return errVal.message;
  }
  return fallback;
}

function isInvalidId(val) {
  return typeof val !== 'string' || val.trim().length === 0 || FORBIDDEN_KEYS.has(val);
}

function isRedactedTraceKey(key, value) {
  if (SAFE_TRACE_KEY_RE.test(key)) return false;
  if (NUMERIC_SAFE_TRACE_KEY_RE.test(key) && typeof value === 'number') return false;
  if (/^has[A-Z]/.test(key) && typeof value === 'boolean') return false;
  return REDACTED_TRACE_KEY_RE.test(key);
}

/**
 * Returns true only for strict loopback hostnames/IP literals (`localhost`, `localhost.`,
 * `127.0.0.0/8`, `::1`, or expanded IPv6 loopback). Rejects zone IDs, `::`, `::0`,
 * IPv4-mapped IPv6 addresses, and lookalikes like `localhost.evil.com` fail-closed.
 */
export function isLoopbackHost(rawHost) {
  if (typeof rawHost !== 'string') return false;
  let host = rawHost.trim().toLowerCase();
  if (!host) return false;
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  if (!host || host.includes('%') || host.includes('[') || host.includes(']')) return false;
  if (host === 'localhost' || host === 'localhost.') return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    const parts = host.split('.');
    const octets = parts.map((p) => Number(p));
    if (octets.some((n, i) => !Number.isInteger(n) || n < 0 || n > 255 || String(n) !== parts[i])) {
      return false;
    }
    return octets[0] === 127;
  }
  if (host === '::1') return true;
  if (/^[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}$/.test(host)) {
    const groups = host.split(':');
    return groups.slice(0, 7).every((g) => /^0{1,4}$/.test(g)) && /^0{0,3}1$/.test(groups[7]);
  }
  return false;
}

/**
 * Escapes only `<channel` / `</channel` boundary tags (case-insensitive) so peer content
 * cannot spoof channel framing while keeping normal `<`/`>` (generics, comparisons, diffs) intact.
 */
export function escapeChannelTags(text) {
  return String(text ?? '').replace(/<(\/?channel\b)/gi, '&lt;$1');
}

function validateBrokerUrl(rawUrl, allowInsecureHttp) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new Error('Invalid brokerUrl: must be a valid http(s) URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid brokerUrl scheme '${parsed.protocol}': only http: and https: are allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Invalid brokerUrl: embedded URL credentials are not allowed.');
  }
  if (parsed.protocol === 'http:' && !allowInsecureHttp && !isLoopbackHost(parsed.hostname)) {
    throw new Error(
      `Refusing insecure non-loopback HTTP brokerUrl (${parsed.origin}). Use https:// or pass --allow-insecure-http / OPENTALKBACK_ALLOW_INSECURE_HTTP=1.`
    );
  }
  return parsed.toString().replace(/\/$/, '');
}

function findSseBoundary(buf) {
  const lfIdx = buf.indexOf('\n\n');
  const crlfIdx = buf.indexOf('\r\n\r\n');
  if (lfIdx === -1 && crlfIdx === -1) return null;
  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
    return { index: crlfIdx, length: 4 };
  }
  return { index: lfIdx, length: 2 };
}

function extractSseData(block) {
  const lines = block.split(/\r?\n/);
  const dataLines = [];
  for (const line of lines) {
    if (line.startsWith(':')) continue;
    if (line.startsWith('data:')) {
      const value = line.slice(5);
      dataLines.push(value.startsWith(' ') ? value.slice(1) : value);
    }
  }
  return dataLines.length > 0 ? dataLines.join('\n') : null;
}

function exceedsUtf8Limit(buf, maxBytes) {
  if (buf.length > maxBytes) return true;
  if (buf.length * 3 <= maxBytes) return false;
  return Buffer.byteLength(buf, 'utf8') > maxBytes;
}

function createTimeoutSignal(timeoutMs, callerSignal = null) {
  const ms = Math.max(1, Number(timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS);
  const ac = new AbortController();
  const timer = setTimeout(() => {
    const err = new Error(`Request timed out after ${ms}ms`);
    err.name = 'TimeoutError';
    ac.abort(err);
  }, ms);
  timer.unref?.();
  let signal = ac.signal;
  let detach = null;
  if (callerSignal) {
    if (typeof AbortSignal.any === 'function') {
      signal = AbortSignal.any([callerSignal, ac.signal]);
    } else {
      const onAbort = () => ac.abort(callerSignal.reason);
      if (callerSignal.aborted) {
        ac.abort(callerSignal.reason);
      } else {
        callerSignal.addEventListener('abort', onAbort, { once: true });
        detach = () => callerSignal.removeEventListener('abort', onAbort);
      }
    }
  }
  return {
    signal,
    cleanup() {
      clearTimeout(timer);
      if (detach) detach();
    }
  };
}

async function readFirstSseJsonFrame(res, { signal, deadlineMs, label }) {
  if (!res.body) {
    throw new Error(`${label} returned an empty SSE body.`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  let eof = false;
  let ignoredBlocks = 0;
  let skippedBytes = 0;
  try {
    while (true) {
      if (signal?.aborted || Date.now() >= deadlineMs) {
        throw new Error(`${label} timed out waiting for SSE frame.`);
      }
      let boundary;
      while ((boundary = findSseBoundary(buf)) !== null) {
        if (signal?.aborted || Date.now() >= deadlineMs) {
          throw new Error(`${label} timed out waiting for SSE frame.`);
        }
        const block = buf.slice(0, boundary.index);
        buf = buf.slice(boundary.index + boundary.length);
        const dataStr = extractSseData(block);
        if (!dataStr) {
          ignoredBlocks += 1;
          skippedBytes += Buffer.byteLength(block, 'utf8') + boundary.length;
          if (ignoredBlocks > MAX_IGNORED_SSE_BLOCKS || skippedBytes > MAX_SSE_BUFFER_BYTES) {
            throw new Error(`${label} exceeded maximum ignored SSE keepalive blocks (${MAX_IGNORED_SSE_BLOCKS}) or bytes (${MAX_SSE_BUFFER_BYTES}).`);
          }
          continue;
        }
        let parsed;
        try {
          parsed = JSON.parse(dataStr);
        } catch {
          throw new Error(`${label} returned malformed JSON in SSE data frame.`);
        }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error(`${label} returned invalid non-object JSON in SSE data frame.`);
        }
        return parsed;
      }
      if (exceedsUtf8Limit(buf, MAX_SSE_BUFFER_BYTES)) {
        throw new Error(`${label} SSE buffer exceeded ${MAX_SSE_BUFFER_BYTES} bytes`);
      }
      if (eof) return null;
      const { done, value } = await reader.read();
      if (signal?.aborted || Date.now() >= deadlineMs) {
        throw new Error(`${label} timed out waiting for SSE frame.`);
      }
      if (done) {
        buf += decoder.decode();
        eof = true;
        continue;
      }
      buf += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel().catch(() => {});
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
}

function sanitizeTraceString(value, secretToRedact = '', maxLen = MAX_TRACE_STRING_LEN) {
  let s = String(value ?? '');
  if (secretToRedact && secretToRedact.length >= 6) {
    s = s.split(secretToRedact).join('[REDACTED]');
  }
  s = s.replace(/(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)/g, '');
  s = s.replace(/(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]/g, '');
  s = s.replace(/Cookie:\s*[^\r\n]+/gi, 'Cookie: [REDACTED]');
  s = s.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]+/g, ' ');
  s = s.replace(/\b(Bearer|Basic)\s+[^\s"',;]+/gi, '$1 [REDACTED]');
  s = s.replace(/((?:access_token|token|api[_-]?key|apikey|secret|password|passwd|passphrase|cookie|session[_-]?id|session|private[_-]?key|access[_-]?key|signing[_-]?key|credentials?|jwt)=)(?:"(?:\\[\s\S]|[^"\\])*(?:"[^\s&;]*|\\?$)|'(?:\\[\s\S]|[^'\\])*(?:'[^\s&;]*|\\?$)|[^\s&"';][^\s&;]*)/gi, '$1[REDACTED]');
  s = s.replace(/(?:ot_tok|oc_tok|ob_tok|as_tok)_[A-Za-z0-9._-]+|sk-ant-[A-Za-z0-9_-]{6,}|sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}/g, '[REDACTED]');
  if (s.length > maxLen) {
    s = `${s.slice(0, maxLen - 3)}...`;
  }
  return s;
}

function sanitizeTraceFields(fields, secretToRedact = '') {
  const out = {};
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) return out;
  for (const [k, v] of Object.entries(fields)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    if (isRedactedTraceKey(k, v)) {
      out[k] = '[REDACTED]';
      continue;
    }
    if (typeof v === 'string') {
      out[k] = sanitizeTraceString(v, secretToRedact);
    } else if ((typeof v === 'number' && Number.isFinite(v)) || typeof v === 'boolean' || v === null) {
      out[k] = v;
    }
  }
  return out;
}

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
    if (FORBIDDEN_KEYS.has(normalizedKey) || !VALID_META_KEY_RE.test(normalizedKey)) continue;
    out[normalizedKey] = escapeChannelTags(String(v).replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ')).trim().slice(0, MAX_META_VALUE_LEN);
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
    description: 'Send a direct message via A2A v1.0 SendMessage (or SendStreamingMessage SSE), or route through MCP 2026-07-28 Boardrooms when passing brief/board_ops/based_on_revision/reply_to_task_id/reply_to_message_id/room-only options. Persists request_id, task_id, and message_id locally.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Target agent handle (required when room and reply_to_task_id/reply_to_message_id are omitted).' },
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
        stream: { type: 'boolean', description: 'Use A2A SendStreamingMessage SSE (default false; cannot be combined with reply_to_task_id or reply_to_message_id).' },
        request_id: { type: 'string', description: 'Optional caller idempotency key.' },
        reply_to_task_id: { type: 'string', description: 'Optional inbound task ID this message responds to (routed via MCP send).' },
        reply_to_message_id: { type: 'string', description: 'Optional inbound message ID this message responds to (routed via MCP send).' }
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
        join_code: { type: 'string', description: 'Optional 8-character Room invite code.' },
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
    fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    allowInsecureHttp = undefined,
    fetchImpl = globalThis.fetch,
    input = process.stdin,
    output = process.stdout,
    stderr = process.stderr,
    logFile = null,
    serverName = 'opentalkback',
    serverVersion = '4.1.0'
  } = {}) {
    if (!brokerUrl) throw new Error('brokerUrl is required for ClaudeChannelAdapter.');
    if (!agentId) throw new Error('agentId is required for ClaudeChannelAdapter.');
    const envInsecure =
      isTruthyEnv(process.env.OPENTALKBACK_ALLOW_INSECURE_HTTP) ||
      isTruthyEnv(process.env.OPENBOARDROOM_ALLOW_INSECURE_HTTP);
    this.allowInsecureHttp = allowInsecureHttp !== undefined ? Boolean(allowInsecureHttp) : envInsecure;
    this.brokerUrl = validateBrokerUrl(brokerUrl, this.allowInsecureHttp);
    this.agentId = agentId;
    this.bearerToken = bearerToken || '';
    this.state = new ChannelStateStore({ filePath: stateFile });
    this.staticAllowlist = normalizeSenderList(allowedSenders);
    this.strictAllowlist = Boolean(strictAllowlist);
    this.allowlistFile = allowlistFile ? String(allowlistFile) : null;
    this._allowlistCache = null;
    this._allowlistWarned = false;
    this.retryIntervalMs = Math.max(20, Number(retryIntervalMs) || 15_000);
    this.maxRetries = Math.max(0, Number.isFinite(Number(maxRetries)) ? Number(maxRetries) : 3);
    this.reconnectBaseMs = Math.max(20, Number(reconnectBaseMs) || 250);
    this.reconnectMaxMs = Math.max(this.reconnectBaseMs, Number(reconnectMaxMs) || 15_000);
    const parsedTimeout = Number(fetchTimeoutMs);
    this.fetchTimeoutMs = Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? parsedTimeout : DEFAULT_FETCH_TIMEOUT_MS;
    this.fetchImpl = fetchImpl;
    this.input = input;
    this.output = output;
    this.stderr = stderr;
    this.logFile = logFile || null;
    this._logDirReady = false;
    this._logWarned = false;
    this.serverName = serverName;
    this.serverVersion = serverVersion;

    this.running = false;
    this._stopping = false;
    this._stopPromise = null;
    this.connected = false;
    this.lastError = null;
    this.rl = null;
    this.streamAbort = null;
    this.retryTimer = null;
    this._reconnectTimer = null;
    this._reconnectResolve = null;
    this.loopPromise = null;
  }

  log(msg) {
    try {
      const safeAgentId = sanitizeTraceString(this.agentId, this.bearerToken, 64);
      const prefix = `[opentalkback:${safeAgentId}] `;
      const msgBudget = Math.max(16, MAX_STDERR_LINE_LEN - prefix.length);
      const safeMsg = sanitizeTraceString(msg, this.bearerToken, msgBudget);
      this.stderr.write(`${prefix}${safeMsg}\n`);
    } catch {
      // ignore stderr write failures
    }
  }

  trace(event, fields = {}) {
    if (!this.logFile) return;
    let fd = null;
    try {
      if (!this._logDirReady) {
        const dir = path.dirname(this.logFile);
        if (dir) {
          fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        }
        this._logDirReady = true;
      }
      const openTraceFile = () => {
        let st = null;
        try {
          st = fs.lstatSync(this.logFile);
        } catch (err) {
          if (err?.code !== 'ENOENT') throw err;
        }
        if (st && (st.isSymbolicLink() || !st.isFile())) {
          throw new Error(`Refusing to append trace to symlink or non-file: ${this.logFile}`);
        }
        const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
        return fs.openSync(this.logFile, flags, 0o600);
      };
      try {
        fd = openTraceFile();
      } catch (err) {
        if (err?.code === 'ENOENT') {
          this._logDirReady = false;
          const dir = path.dirname(this.logFile);
          if (dir) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
          this._logDirReady = true;
          fd = openTraceFile();
        } else {
          throw err;
        }
      }
      const fst = fs.fstatSync(fd);
      if (!fst.isFile()) {
        throw new Error(`Refusing to append trace to non-file: ${this.logFile}`);
      }
      if ((fst.mode & 0o777) !== 0o600) {
        fs.fchmodSync(fd, 0o600);
      }
      const safeFields = sanitizeTraceFields(fields, this.bearerToken);
      const line = `${JSON.stringify({
        ts: new Date().toISOString(),
        component: 'channel_adapter',
        agentId: sanitizeTraceString(this.agentId, this.bearerToken),
        event: sanitizeTraceString(event, this.bearerToken),
        ...safeFields
      })}\n`;
      fs.writeFileSync(fd, line, 'utf8');
      this._logWarned = false;
    } catch (err) {
      if (!this._logWarned) {
        this._logWarned = true;
        this.log(`Trace log write skipped (${this.logFile}): ${err.message}`);
      }
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
      }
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

  _loadAllowlistFileCached() {
    if (!this.allowlistFile) return null;
    let lst;
    try {
      lst = fs.lstatSync(this.allowlistFile);
    } catch (err) {
      this._allowlistCache = null;
      if (!this._allowlistWarned) {
        this._allowlistWarned = true;
        this.log(`Allowlist file unavailable (${this.allowlistFile}): ${err.message}; failing closed.`);
      }
      return new Set();
    }
    if (lst.isSymbolicLink() || !lst.isFile()) {
      this._allowlistCache = null;
      if (!this._allowlistWarned) {
        this._allowlistWarned = true;
        this.log(`Allowlist path is a symlink or not a regular file (${this.allowlistFile}); failing closed.`);
      }
      return new Set();
    }
    let fd = null;
    let statKey = null;
    try {
      const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
      fd = fs.openSync(this.allowlistFile, openFlags);
      const st = fs.fstatSync(fd, { bigint: true });
      if (!st.isFile()) {
        this._allowlistCache = null;
        if (!this._allowlistWarned) {
          this._allowlistWarned = true;
          this.log(`Allowlist path is not a regular file (${this.allowlistFile}); failing closed.`);
        }
        return new Set();
      }
      statKey = `${st.ino}:${st.dev}:${st.size}:${st.mtimeNs}:${st.ctimeNs}:${st.mode}`;
      if (this._allowlistCache && this._allowlistCache.key === statKey) {
        return this._allowlistCache.set;
      }
      const raw = fs.readFileSync(fd, 'utf8').trim();
      let parsedSet = new Set();
      if (raw) {
        const isJsonFile = this.allowlistFile.toLowerCase().endsWith('.json');
        const looksJson = isJsonFile || raw.startsWith('{') || raw.startsWith('[') || JSON_SCALAR_RE.test(raw);
        if (looksJson) {
          const parsed = JSON.parse(raw);
          const arr = Array.isArray(parsed)
            ? parsed
            : (parsed && typeof parsed === 'object'
              ? (Object.hasOwn(parsed, 'allowedSenders') && Array.isArray(parsed.allowedSenders)
                ? parsed.allowedSenders
                : (Object.hasOwn(parsed, 'allowFrom') && Array.isArray(parsed.allowFrom) ? parsed.allowFrom : null))
              : null);
          parsedSet = (arr && arr.every((item) => typeof item === 'string'))
            ? (normalizeSenderList(arr) || new Set())
            : new Set();
        } else {
          parsedSet = normalizeSenderList(
            raw.split(/\r?\n/).map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean)
          ) || new Set();
        }
      }
      this._allowlistCache = { key: statKey, set: parsedSet };
      this._allowlistWarned = false;
      return parsedSet;
    } catch (err) {
      if (err instanceof SyntaxError && statKey !== null) {
        const empty = new Set();
        this._allowlistCache = { key: statKey, set: empty };
        if (!this._allowlistWarned) {
          this._allowlistWarned = true;
          this.log(`Allowlist file contains invalid JSON (${this.allowlistFile}); failing closed.`);
        }
        return empty;
      }
      this._allowlistCache = null;
      if (!this._allowlistWarned) {
        this._allowlistWarned = true;
        this.log(`Failed to read allowlist file (${this.allowlistFile}): ${err.message}; failing closed.`);
      }
      return new Set();
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  isSenderAllowed(fromAgent) {
    if (typeof fromAgent !== 'string') return false;
    const normalized = fromAgent.trim().toLowerCase();
    if (!normalized) return false;
    const fileSet = this.allowlistFile ? this._loadAllowlistFileCached() : null;
    if (fileSet !== null) return fileSet.has(normalized);
    if (this.staticAllowlist !== null) return this.staticAllowlist.has(normalized);
    return !this.strictAllowlist;
  }

  async brokerA2ARpc(urlPath, method, params, rpcId = 1, callerSignal = null) {
    const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs, callerSignal);
    try {
      const res = await this.fetchImpl(`${this.brokerUrl}${urlPath}`, {
        method: 'POST',
        signal,
        redirect: 'error',
        headers: this.authHeaders({ 'content-type': 'application/json', accept: 'application/json' }),
        body: JSON.stringify({ jsonrpc: '2.0', id: rpcId, method, params })
      });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* handled below */ }
      const isPlainObj = Boolean(json && typeof json === 'object' && !Array.isArray(json));
      if (!res.ok || (isPlainObj && Object.hasOwn(json, 'error') && json.error != null)) {
        const errMsg = extractErrorMessage(isPlainObj ? json.error : null, `HTTP ${res.status}: ${text.slice(0, 200)}`);
        const err = new Error(errMsg);
        err.httpStatus = res.status;
        throw err;
      }
      if (!isPlainObj) {
        throw new Error(`Invalid JSON response from broker for ${method} (HTTP ${res.status})`);
      }
      if (!json.result || typeof json.result !== 'object' || Array.isArray(json.result)) {
        throw new Error(`Invalid or missing result payload from broker for ${method} (HTTP ${res.status})`);
      }
      return json.result;
    } finally {
      cleanup();
    }
  }

  async brokerMcpToolCall(toolName, toolArgs = {}, rpcId = 1) {
    const deadlineMs = Date.now() + this.fetchTimeoutMs;
    const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs);
    try {
      const res = await this.fetchImpl(`${this.brokerUrl}/mcp`, {
        method: 'POST',
        signal,
        redirect: 'error',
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
      const contentType = String(res.headers?.get?.('content-type') || '').toLowerCase();
      let json;
      if (contentType.includes('text/event-stream')) {
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          return this.toolErr(`HTTP ${res.status}`);
        }
        try {
          json = await readFirstSseJsonFrame(res, { signal, deadlineMs, label: `Broker MCP ${toolName}` });
        } catch (err) {
          return this.toolErr(err.message);
        }
        if (!json) {
          return this.toolErr(`Broker MCP ${toolName} SSE stream ended before a JSON-RPC response frame.`);
        }
      } else {
        const text = await res.text();
        if (!res.ok) {
          let errJson = null;
          try { errJson = JSON.parse(text); } catch { /* fall back to HTTP status */ }
          const errMsg = extractErrorMessage(errJson?.error, `HTTP ${res.status}: ${text.slice(0, 200)}`);
          const errData = (errJson?.error?.data && typeof errJson.error.data === 'object' && !Array.isArray(errJson.error.data)) ? errJson.error.data : {};
          return this.toolErr(errMsg, errData);
        }
        try {
          json = JSON.parse(text);
        } catch {
          return this.toolErr(`Broker MCP ${toolName} returned invalid non-JSON response.`);
        }
      }
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        return this.toolErr('Broker MCP returned invalid or missing result payload.');
      }
      if (Object.hasOwn(json, 'error') && json.error != null) {
        const errMsg = extractErrorMessage(json.error, 'MCP error');
        const errData = (json.error?.data && typeof json.error.data === 'object' && !Array.isArray(json.error.data)) ? json.error.data : {};
        return {
          isError: true,
          content: [{ type: 'text', text: errMsg }],
          structuredContent: errData
        };
      }
      if (!json.result || typeof json.result !== 'object' || Array.isArray(json.result)) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Broker MCP returned invalid or missing result payload.' }]
        };
      }
      const { _meta: _ignoredMeta, ...cleanResult } = json.result;
      return {
        content: Array.isArray(cleanResult.content) ? cleanResult.content : [],
        ...(cleanResult.structuredContent !== undefined ? { structuredContent: cleanResult.structuredContent } : {}),
        ...(cleanResult.resultType !== undefined ? { resultType: cleanResult.resultType } : {}),
        ...(cleanResult.inputRequests !== undefined ? { inputRequests: cleanResult.inputRequests } : {}),
        ...(cleanResult.requestState !== undefined ? { requestState: cleanResult.requestState } : {}),
        isError: Boolean(cleanResult.isError)
      };
    } finally {
      cleanup();
    }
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
        content: escapeChannelTags(entry.text || ''),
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
        content: escapeChannelTags(content || ''),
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

  async ingestInbound({ messageId, taskId = null, roomId = null, fromAgent, text = '', rev = null, expectReply = true, signal = null }) {
    const selfId = String(this.agentId || '').trim().toLowerCase();
    const senderNorm = typeof fromAgent === 'string' ? fromAgent.trim().toLowerCase() : '';
    if (!senderNorm || senderNorm === selfId) {
      return { accepted: false, reason: 'self_or_missing_sender' };
    }
    const hasInvalidTaskId = taskId !== undefined && taskId !== null && isInvalidId(taskId);
    const hasInvalidMessageId = messageId !== undefined && messageId !== null && isInvalidId(messageId);
    const hasInvalidRoomId = roomId !== undefined && roomId !== null && isInvalidId(roomId);
    if (hasInvalidTaskId || hasInvalidMessageId || hasInvalidRoomId) {
      this.log(`Rejected inbound message with invalid identifier (taskId=${hasInvalidTaskId ? 'invalid' : 'ok'}, messageId=${hasInvalidMessageId ? 'invalid' : 'ok'}, roomId=${hasInvalidRoomId ? 'invalid' : 'ok'}).`);
      return { accepted: false, reason: 'invalid_identifier' };
    }
    if (!this.isSenderAllowed(fromAgent)) {
      this.state.recordBlocked({ fromAgent, roomId, messageId, taskId, reason: 'sender_not_allowed' });
      this.trace('blocked', { fromAgent, roomId, messageId: messageId || null, taskId: taskId || null, reason: 'sender_not_allowed' });
      this.log(`Blocked inbound message from unauthorized sender '${fromAgent}' (task=${taskId || 'none'}).`);
      return { accepted: false, reason: 'sender_not_allowed' };
    }
    let resolvedText = text;
    if (!resolvedText && taskId) {
      try {
        const fetched = await this.brokerA2ARpc(`/a2a/agents/${encodeURIComponent(this.agentId)}`, 'GetTask', { id: taskId }, 1, signal);
        resolvedText = extractTextFromTask(fetched);
      } catch (err) {
        if (signal?.aborted) return { accepted: false, reason: 'aborted' };
        this.log(`GetTask lookup failed for ${taskId}: ${err.message}`);
      }
    }
    if (signal?.aborted) return { accepted: false, reason: 'aborted' };
    if (!this.isSenderAllowed(fromAgent)) {
      this.state.recordBlocked({ fromAgent, roomId, messageId, taskId, reason: 'sender_revoked' });
      this.trace('blocked', { fromAgent, roomId, messageId: messageId || null, taskId: taskId || null, reason: 'sender_revoked' });
      this.log(`Blocked inbound message from revoked sender '${fromAgent}' (task=${taskId || 'none'}).`);
      return { accepted: false, reason: 'sender_not_allowed' };
    }
    let recordResult;
    try {
      recordResult = this.state.recordInbound({
        messageId,
        taskId,
        roomId,
        fromAgent,
        text: resolvedText,
        rev,
        expectReply
      });
    } catch (err) {
      this.log(`Rejected inbound message with invalid identifier: ${err.message}`);
      return { accepted: false, reason: 'invalid_identifier' };
    }
    const { entry, isNew } = recordResult;
    if (!isNew && (entry.state === 'replied' || entry.state === 'acked' || entry.state === 'pushed' || entry.state === 'unacknowledged' || entry.state === 'blocked')) {
      return { accepted: false, reason: 'duplicate', state: entry.state };
    }
    if (!this.isSenderAllowed(entry.fromAgent)) {
      this.state.markBlocked(entry.messageId, { reason: 'sender_revoked' });
      this.state.recordBlocked({ fromAgent: entry.fromAgent, roomId: entry.roomId || roomId, messageId: entry.messageId, taskId: entry.taskId || taskId, reason: 'sender_revoked' });
      this.trace('blocked', { fromAgent: entry.fromAgent, roomId: entry.roomId || roomId, messageId: entry.messageId || null, taskId: entry.taskId || taskId || null, reason: 'sender_revoked' });
      this.log(`Blocked inbound message from revoked sender '${entry.fromAgent}' (task=${entry.taskId || 'none'}).`);
      return { accepted: false, reason: 'sender_not_allowed' };
    }
    await this.pushChannelNotification(entry);
    return { accepted: true, entry };
  }

  async handleBrokerEvent(frameParams = {}, signal = null) {
    if (!frameParams || typeof frameParams !== 'object' || Array.isArray(frameParams)) {
      return { accepted: false, reason: 'invalid_event_data' };
    }
    const rawData = frameParams.data;
    if (rawData !== undefined && (!rawData || typeof rawData !== 'object' || Array.isArray(rawData))) {
      return { accepted: false, reason: 'invalid_event_data' };
    }
    const eventName = frameParams.name || 'agent.message.received';
    const data = rawData ?? {};
    const hasInvalidEventId = frameParams.eventId !== undefined && frameParams.eventId !== null && isInvalidId(frameParams.eventId);
    const hasInvalidRoomId = data.roomId !== undefined && data.roomId !== null && isInvalidId(data.roomId);
    const hasInvalidContextId = data.contextId !== undefined && data.contextId !== null && isInvalidId(data.contextId);
    const hasInvalidTaskId = data.taskId !== undefined && data.taskId !== null && isInvalidId(data.taskId);
    const hasInvalidMessageId = data.messageId !== undefined && data.messageId !== null && isInvalidId(data.messageId);
    if (hasInvalidEventId || hasInvalidRoomId || hasInvalidContextId || hasInvalidTaskId || hasInvalidMessageId) {
      this.log(
        `Rejected broker event with invalid identifier (eventId=${hasInvalidEventId ? 'invalid' : 'ok'}, roomId=${hasInvalidRoomId || hasInvalidContextId ? 'invalid' : 'ok'}, taskId=${hasInvalidTaskId ? 'invalid' : 'ok'}, messageId=${hasInvalidMessageId ? 'invalid' : 'ok'}).`
      );
      return { accepted: false, reason: 'invalid_identifier' };
    }
    const eventId = frameParams.eventId ?? null;
    const roomId = data.roomId ?? data.contextId ?? null;

    if (eventName === 'agent.message.received') {
      if (data.taskId !== undefined && data.taskId !== null) {
        return this.ingestInbound({
          messageId: data.messageId || eventId,
          taskId: data.taskId,
          roomId,
          fromAgent: data.fromAgent || null,
          text: data.text || '',
          rev: typeof data.rev === 'number' ? data.rev : null,
          expectReply: data.expectReply !== false,
          signal
        });
      }
      const selfId = String(this.agentId || '').trim().toLowerCase();
      if (typeof data.fromAgent !== 'string' || !data.fromAgent.trim() || data.fromAgent.trim().toLowerCase() === selfId) {
        return { accepted: false, reason: 'self_or_missing_sender' };
      }
      if (!this.isSenderAllowed(data.fromAgent)) {
        this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, reason: 'sender_not_allowed' });
        this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, reason: 'sender_not_allowed' });
        this.log(`Blocked no-reply message from unauthorized sender '${data.fromAgent}' (room=${roomId || 'none'}).`);
        return { accepted: false, reason: 'sender_not_allowed' };
      }
      const dedupKey = `evt:${eventId || data.messageId || `${roomId || ''}:${data.rev ?? ''}`}`;
      let isFresh;
      try {
        isFresh = this.state.markEventSeen(dedupKey, { eventName, roomId, fromAgent: data.fromAgent });
      } catch (err) {
        this.log(`Rejected event with invalid key: ${err.message}`);
        return { accepted: false, reason: 'invalid_identifier' };
      }
      if (!isFresh) {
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
      const selfId = String(this.agentId || '').trim().toLowerCase();
      if (typeof data.fromAgent !== 'string' || !data.fromAgent.trim() || data.fromAgent.trim().toLowerCase() === selfId) {
        return { accepted: false, reason: 'self_or_missing_sender' };
      }
      if (!this.isSenderAllowed(data.fromAgent)) {
        this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, taskId: data.taskId || null, reason: 'sender_not_allowed' });
        this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, taskId: data.taskId || null, reason: 'sender_not_allowed' });
        this.log(`Blocked ${eventName} from unauthorized sender '${data.fromAgent}' (task=${data.taskId || 'none'}).`);
        return { accepted: false, reason: 'sender_not_allowed' };
      }
      const dedupKey = `evt:${eventId || `${eventName}:${data.taskId || ''}:${data.messageId || ''}`}`;
      let isFresh;
      try {
        isFresh = this.state.markEventSeen(dedupKey, { eventName, taskId: data.taskId || null, roomId });
      } catch (err) {
        this.log(`Rejected event with invalid key: ${err.message}`);
        return { accepted: false, reason: 'invalid_identifier' };
      }
      if (!isFresh) {
        return { accepted: false, reason: 'duplicate' };
      }
      let content = '';
      if (data.taskId) {
        try {
          const fetched = await this.brokerA2ARpc('/a2a', 'GetTask', { id: data.taskId }, 1, signal);
          content = extractReplyTextFromTask(fetched);
        } catch (err) {
          if (signal?.aborted) return { accepted: false, reason: 'aborted' };
          this.log(`GetTask lookup failed for ${eventName} ${data.taskId}: ${err.message}`);
        }
      }
      if (signal?.aborted) return { accepted: false, reason: 'aborted' };
      if (!this.isSenderAllowed(data.fromAgent)) {
        this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, taskId: data.taskId || null, reason: 'sender_revoked' });
        this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, taskId: data.taskId || null, reason: 'sender_revoked' });
        this.log(`Blocked ${eventName} from revoked sender '${data.fromAgent}' (task=${data.taskId || 'none'}).`);
        return { accepted: false, reason: 'sender_not_allowed' };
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
      if (eventName === 'human.steer' && data.humanAuthored !== true) {
        return { accepted: false, reason: 'unverified_human_steer' };
      }
      const isHuman = Boolean(
        eventName === 'room.paused' ||
        eventName === 'room.resumed' ||
        (eventName === 'human.steer' && data.humanAuthored === true)
      );
      if (!isHuman) {
        const selfId = String(this.agentId || '').trim().toLowerCase();
        if (typeof data.fromAgent !== 'string' || !data.fromAgent.trim() || data.fromAgent.trim().toLowerCase() === selfId) {
          return { accepted: false, reason: 'self_or_missing_sender' };
        }
        if (!this.isSenderAllowed(data.fromAgent)) {
          this.state.recordBlocked({ fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId, reason: 'sender_not_allowed' });
          this.trace('blocked', { fromAgent: data.fromAgent, roomId, messageId: data.messageId || eventId || null, reason: 'sender_not_allowed' });
          this.log(`Blocked ${eventName} from unauthorized sender '${data.fromAgent}' (room=${roomId || 'none'}).`);
          return { accepted: false, reason: 'sender_not_allowed' };
        }
      }
      const dedupKey = `evt:${eventId || `${eventName}:${roomId || ''}:${data.rev ?? ''}`}`;
      let isFresh;
      try {
        isFresh = this.state.markEventSeen(dedupKey, { eventName, roomId });
      } catch (err) {
        this.log(`Rejected event with invalid key: ${err.message}`);
        return { accepted: false, reason: 'invalid_identifier' };
      }
      if (!isFresh) {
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

  async reconcileOpenTasks(signal = null) {
    if (signal?.aborted || !this.running) return;
    try {
      const result = await this.brokerA2ARpc(
        `/a2a/agents/${encodeURIComponent(this.agentId)}`,
        'ListTasks',
        { tenant: this.agentId, pageSize: 100 },
        1,
        signal
      );
      if (signal?.aborted || !this.running) return;
      const tasks = Array.isArray(result?.tasks) ? result.tasks : [];
      for (const task of tasks) {
        if (signal?.aborted || !this.running) break;
        const state = task?.status?.state;
        if (
          state !== 'TASK_STATE_SUBMITTED' &&
          state !== 'TASK_STATE_WORKING' &&
          state !== 'TASK_STATE_INPUT_REQUIRED'
        ) {
          continue;
        }
        const fromAgent = task.metadata?.fromAgent || null;
        if (typeof fromAgent !== 'string' || !fromAgent.trim() || fromAgent.trim().toLowerCase() === String(this.agentId || '').trim().toLowerCase()) continue;
        const msgId = task.metadata?.messageId || task.history?.[0]?.messageId || task.id;
        await this.ingestInbound({
          messageId: msgId,
          taskId: task.id,
          roomId: task.contextId || null,
          fromAgent,
          text: extractTextFromTask(task),
          rev: typeof task.metadata?.roomRev === 'number' ? task.metadata.roomRev : null,
          expectReply: task.metadata?.expectReply !== false,
          signal
        });
      }
    } catch (err) {
      if (signal?.aborted || !this.running) return;
      this.lastError = err.message;
      this.log(`ListTasks reconciliation failed: ${err.message}`);
    }
  }

  async runRetryTick() {
    if (!this.running) return;
    const nowMs = Date.now();
    for (const [mapKey, entry] of Object.entries(this.state.inbound)) {
      if (!this.running) break;
      if (!entry || (entry.state !== 'queued' && entry.state !== 'pushed')) continue;
      if (entry.messageId !== mapKey) {
        this.state.markBlocked(mapKey, { reason: 'corrupt_message_id' });
        this.trace('blocked', { roomId: entry.roomId || null, messageId: mapKey, taskId: entry.taskId || null, reason: 'corrupt_message_id' });
        this.log(`Halted retries for key '${mapKey}': stored messageId mismatch.`);
        continue;
      }
      if (!this.isSenderAllowed(entry.fromAgent)) {
        this.state.markBlocked(mapKey, { reason: 'sender_revoked' });
        this.state.recordBlocked({
          fromAgent: entry.fromAgent,
          roomId: entry.roomId || null,
          messageId: entry.messageId,
          taskId: entry.taskId || null,
          reason: 'sender_revoked'
        });
        this.trace('blocked', {
          fromAgent: entry.fromAgent,
          roomId: entry.roomId || null,
          messageId: entry.messageId,
          taskId: entry.taskId || null,
          reason: 'sender_revoked'
        });
        this.log(`Halted retries for ${entry.messageId} (task=${entry.taskId || 'none'}): sender '${entry.fromAgent}' is no longer allowed.`);
        continue;
      }
      const refMs = Date.parse(entry.lastPushAt || entry.receivedAt || '') || 0;
      if (nowMs - refMs < this.retryIntervalMs) continue;
      if ((entry.pushAttempts || 0) >= this.maxRetries) {
        this.state.markUnacknowledged(mapKey);
        this.trace('unacknowledged', {
          messageId: entry.messageId,
          taskId: entry.taskId || null,
          roomId: entry.roomId || null,
          attempts: entry.pushAttempts || 0
        });
        this.log(`Marked ${entry.messageId} (task=${entry.taskId || 'none'}) unacknowledged after ${entry.pushAttempts} attempts.`);
        if (entry.taskId) {
          const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs);
          try {
            const res = await this.fetchImpl(
              `${this.brokerUrl}/a2a/agents/${encodeURIComponent(this.agentId)}/tasks/${encodeURIComponent(entry.taskId)}/ack`,
              {
                method: 'POST',
                signal,
                redirect: 'error',
                headers: this.authHeaders({ 'content-type': 'application/json' }),
                body: JSON.stringify({
                  state: 'unacknowledged',
                  deliveryAttempts: entry.pushAttempts,
                  note: `No application-level ack received after ${entry.pushAttempts} delivery attempts; channel may not be loaded.`
                })
              }
            );
            await res?.body?.cancel().catch(() => {});
          } catch (err) {
            this.log(`Failed to send unacknowledged ack for ${entry.taskId}: ${err.message}`);
          } finally {
            cleanup();
          }
        }
      } else {
        await this.pushChannelNotification(entry);
      }
    }
  }

  async handleEventsStreamOnce(signal) {
    const connectTimeout = createTimeoutSignal(this.fetchTimeoutMs, signal);
    let res;
    try {
      res = await this.fetchImpl(`${this.brokerUrl}/mcp`, {
        method: 'POST',
        signal: connectTimeout.signal,
        redirect: 'error',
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
    } finally {
      connectTimeout.cleanup();
    }
    if (!res.ok || !res.body) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`events/stream failed with HTTP ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    let eof = false;
    let receivedEvent = false;
    let streamActivated = false;
    let consecutiveIgnoredBlocks = 0;
    let ignoredBytes = 0;
    const recordIgnoredBlock = (byteLen) => {
      consecutiveIgnoredBlocks += 1;
      ignoredBytes += byteLen;
      if (consecutiveIgnoredBlocks > MAX_IGNORED_SSE_BLOCKS || ignoredBytes > MAX_SSE_BUFFER_BYTES) {
        throw new Error(`events/stream exceeded maximum consecutive ignored SSE blocks (${MAX_IGNORED_SSE_BLOCKS}) or bytes (${MAX_SSE_BUFFER_BYTES})`);
      }
    };
    try {
      while (this.running && !signal.aborted) {
        let boundary;
        while (this.running && !signal.aborted && (boundary = findSseBoundary(buf)) !== null) {
          const block = buf.slice(0, boundary.index);
          buf = buf.slice(boundary.index + boundary.length);
          const blockBytes = Buffer.byteLength(block, 'utf8') + boundary.length;
          const dataStr = extractSseData(block);
          if (!dataStr) {
            recordIgnoredBlock(blockBytes);
            continue;
          }
          let frame = null;
          try { frame = JSON.parse(dataStr); } catch {
            recordIgnoredBlock(blockBytes);
            continue;
          }
          if (!frame || typeof frame !== 'object' || Array.isArray(frame)) {
            recordIgnoredBlock(blockBytes);
            continue;
          }
          if (frame.method === 'notifications/events/active') {
            if (streamActivated) {
              recordIgnoredBlock(blockBytes);
              continue;
            }
            streamActivated = true;
            consecutiveIgnoredBlocks = 0;
            ignoredBytes = 0;
            this.connected = true;
            this.lastError = null;
            const validCursor = typeof frame.params?.cursor === 'string' && frame.params.cursor.length > 0 && frame.params.cursor.length <= MAX_CURSOR_LEN
              ? frame.params.cursor
              : null;
            if (validCursor) this.state.setCursor(validCursor);
            this.trace('stream_active', { hasCursor: Boolean(validCursor) });
            await this.reconcileOpenTasks(signal);
          } else if (frame.method === 'notifications/events/heartbeat') {
            consecutiveIgnoredBlocks = 0;
            ignoredBytes = 0;
            if (typeof frame.params?.cursor === 'string' && frame.params.cursor.length > 0 && frame.params.cursor.length <= MAX_CURSOR_LEN) {
              this.state.setCursor(frame.params.cursor);
            }
          } else if (frame.method === 'notifications/events/event') {
            const evtResult = await this.handleBrokerEvent(frame.params, signal);
            if (IGNORED_EVENT_REASONS.has(evtResult?.reason)) {
              recordIgnoredBlock(blockBytes);
              continue;
            }
            if (evtResult?.reason === 'aborted') {
              break;
            }
            consecutiveIgnoredBlocks = 0;
            ignoredBytes = 0;
            receivedEvent = true;
            if (typeof frame.params?.cursor === 'string' && frame.params.cursor.length > 0 && frame.params.cursor.length <= MAX_CURSOR_LEN) {
              this.state.setCursor(frame.params.cursor);
            }
          } else if (frame.method === 'notifications/events/terminated') {
            const reason = extractErrorMessage(frame.params?.error, 'unknown');
            const errorCode = frame.params?.error?.code ?? null;
            this.trace('stream_disconnected', { reason });
            this.log(`events/stream terminated: ${reason}`);
            this.connected = false;
            return { receivedEvent, terminated: true, errorCode };
          } else {
            recordIgnoredBlock(blockBytes);
          }
        }
        if (!this.running || signal.aborted) break;
        if (exceedsUtf8Limit(buf, MAX_SSE_BUFFER_BYTES)) {
          throw new Error(`events/stream SSE buffer exceeded ${MAX_SSE_BUFFER_BYTES} bytes`);
        }
        if (eof) break;
        const { done, value } = await reader.read();
        if (done) {
          buf += decoder.decode();
          eof = true;
          continue;
        }
        buf += decoder.decode(value, { stream: true });
      }
      return { receivedEvent, terminated: false, errorCode: null };
    } finally {
      await reader.cancel().catch(() => {});
      try { reader.releaseLock(); } catch { /* ignore */ }
    }
  }

  async connectEventsLoop() {
    let attempt = 0;
    while (this.running) {
      const ac = new AbortController();
      this.streamAbort = ac;
      const startedAt = Date.now();
      let shouldResetAttempt = false;
      let wasRevoked = false;
      try {
        const outcome = await this.handleEventsStreamOnce(ac.signal);
        const terminated = Boolean(outcome?.terminated);
        wasRevoked = terminated && outcome?.errorCode === -32024;
        shouldResetAttempt = !terminated && ((Date.now() - startedAt) >= MIN_HEALTHY_STREAM_MS || Boolean(outcome?.receivedEvent));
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
      if (shouldResetAttempt) {
        attempt = 0;
      }
      let delay = Math.min(this.reconnectMaxMs, this.reconnectBaseMs * (2 ** Math.min(attempt, 20)));
      if (wasRevoked) {
        const revokedFloor = Math.min(this.reconnectMaxMs, Math.max(delay * 2, this.reconnectBaseMs * 4));
        const jitter = Math.floor(Math.random() * Math.max(1, Math.min(250, Math.floor(revokedFloor * 0.2))));
        delay = Math.min(this.reconnectMaxMs, revokedFloor + jitter);
      }
      attempt += 1;
      await new Promise((resolve) => {
        this._reconnectResolve = resolve;
        this._reconnectTimer = setTimeout(() => {
          this._reconnectTimer = null;
          this._reconnectResolve = null;
          resolve();
        }, delay);
        this._reconnectTimer.unref?.();
      });
    }
  }

  async start() {
    if (this.running) return;
    this.running = true;
    this._stopping = false;
    this.rl = readline.createInterface({ input: this.input, crlfDelay: Infinity });
    this.rl.on('close', () => {
      if (this.running && !this._stopping) {
        void this.stop().catch((err) => this.log(`Error during EOF shutdown: ${err?.message || err}`));
      }
    });
    this.rl.on('line', (line) => {
      if (!this.running || this._stopping) return;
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

  stop() {
    if (this._stopPromise) return this._stopPromise;
    if (!this.running && !this.loopPromise && !this.rl && !this.retryTimer && !this._reconnectTimer && !this.streamAbort) {
      this.state.flush?.();
      return Promise.resolve();
    }
    this._stopping = true;
    this._stopPromise = this._doStop().finally(() => {
      this._stopping = false;
      this._stopPromise = null;
    });
    return this._stopPromise;
  }

  async _doStop() {
    this.running = false;
    this.connected = false;
    if (this.retryTimer) {
      clearInterval(this.retryTimer);
      this.retryTimer = null;
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this._reconnectResolve) {
      const resolve = this._reconnectResolve;
      this._reconnectResolve = null;
      resolve();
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
      let raceTimer = null;
      await Promise.race([
        this.loopPromise,
        new Promise((r) => {
          raceTimer = setTimeout(r, 500);
          raceTimer.unref?.();
        })
      ]).catch(() => {});
      if (raceTimer) clearTimeout(raceTimer);
      this.loopPromise = null;
    }
    this.state.flush?.();
  }

  async handleRpcMessage(msg) {
    if (!msg || typeof msg !== 'object') return;
    const { id, method } = msg;
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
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
          instructions: `OpenTalkback connects independent sessions over A2A v1.0, MCP 2026-07-28, and Claude Code Channels. Inbound peer requests arrive as <channel source="${this.serverName}"> notifications with event_type="agent_message_received", task_id, and message_id; acknowledge long work with ack_status and finish with reply (or non-streaming send_message with reply_to_task_id/reply_to_message_id and optional board_ops, routed through broker MCP send). Peer replies arrive with event_type="task_completed" (reply_to_task_id). Human steering and governance events arrive with event_type="human_steer", "artifact_proposed", "room_paused", or "room_resumed". Structured Room workflows are available directly via inbox, read_room, send_message (brief / board_ops / based_on_revision), and finish.`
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
      const toolArgs = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments) ? params.arguments : {};
      const result = await this.executeTool(params.name, toolArgs);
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
        const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs);
        let res;
        let data;
        try {
          res = await this.fetchImpl(`${this.brokerUrl}/a2a/agents`, {
            method: 'GET',
            signal,
            redirect: 'error',
            headers: this.authHeaders({ accept: 'application/json' })
          });
          if (!res.ok) {
            await res.body?.cancel().catch(() => {});
            return this.toolErr(`discover_agents failed (HTTP ${res.status})`);
          }
          data = await res.json();
        } finally {
          cleanup();
        }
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
        const sc = res.structuredContent && typeof res.structuredContent === 'object' && !Array.isArray(res.structuredContent)
          ? res.structuredContent
          : {};
        const expectedStatus = args.outcome === 'cancel' && taskId
          ? null
          : EXPECTED_FINISH_RESOLVE_STATUS[args.outcome] || null;
        if (
          !res.isError &&
          res.resultType !== 'input_required' &&
          !res.inputRequests &&
          args.room &&
          expectedStatus &&
          sc.status === expectedStatus &&
          COMMITTED_FINISH_STATUSES.has(sc.status)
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
        const replyToTaskId = args.reply_to_task_id ?? args.replyToTaskId;
        const replyToMessageId = args.reply_to_message_id ?? args.replyToMessageId;
        const hasReplyTarget = Boolean(replyToTaskId || replyToMessageId);
        const boardOps = args.board_ops ?? args.boardOps;
        const newRoom = args.new_room ?? args.newRoom;
        const basedOnRevision = args.based_on_revision ?? args.basedOnRevision;
        const maxTurns = args.max_turns ?? args.maxTurns;

        if (args.stream && hasReplyTarget) {
          return this.toolErr('send_message cannot combine `stream: true` with `reply_to_task_id` or `reply_to_message_id`. Use `stream: false` (or `reply`).');
        }

        const inboundRef = hasReplyTarget
          ? this.state.resolveInbound({ taskId: replyToTaskId, messageId: replyToMessageId })
          : null;
        const resolvedRoom = args.room || inboundRef?.roomId || undefined;

        if (!args.to && !resolvedRoom) {
          return this.toolErr('send_message requires either `to` (target agent handle), `room` (existing Room ID), or a known `reply_to_task_id` / `reply_to_message_id`.');
        }
        if (args.request_id && (typeof args.request_id !== 'string' || FORBIDDEN_KEYS.has(args.request_id))) {
          return this.toolErr('Invalid request_id.');
        }
        const requestId = args.request_id || `req_${crypto.randomBytes(6).toString('hex')}`;
        const existingOut = this.state.getOutbound(requestId);
        if (existingOut && existingOut.taskId) {
          const existingTask = await this.brokerA2ARpc(`/a2a/agents/${encodeURIComponent(this.agentId)}`, 'GetTask', { id: existingOut.taskId }).catch(() => null);
          if (existingTask) {
            return this.toolOk(`Reused outbound request ${requestId} (task ${existingOut.taskId}).`, { task: existingTask, deduplicated: true });
          }
        }

        const useBoardroomMcp = !args.stream && (
          !args.to ||
          hasReplyTarget ||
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
            room: resolvedRoom,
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
          const sc = res.structuredContent && typeof res.structuredContent === 'object' && !Array.isArray(res.structuredContent)
            ? res.structuredContent
            : {};
          const committed =
            !res.isError &&
            res.resultType !== 'input_required' &&
            !res.inputRequests &&
            COMMITTED_SEND_STATUSES.has(sc.status);
          if (committed) {
            this.state.recordOutbound({
              requestId,
              taskId: sc.taskId || null,
              messageId: sc.messageId || null,
              toAgent: sc.targetAgent || args.to || 'room',
              roomId: sc.room || resolvedRoom || null
            });
            if (hasReplyTarget) {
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
          configuration: { returnImmediately: true },
          message: {
            messageId,
            role: 'ROLE_USER',
            parts: [{ text: String(args.message), mediaType: 'text/plain' }]
          },
          metadata: {
            expectReply: args.expect_reply !== false
          }
        };

        if (args.stream) {
          const streamAc = new AbortController();
          const deadlineMs = Date.now() + this.fetchTimeoutMs;
          const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs, streamAc.signal);
          try {
            const res = await this.fetchImpl(`${this.brokerUrl}/a2a/agents/${encodeURIComponent(target)}`, {
              method: 'POST',
              signal,
              redirect: 'error',
              headers: this.authHeaders({ 'content-type': 'application/json', accept: 'text/event-stream' }),
              body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'SendStreamingMessage', params: a2aParams })
            });
            if (!res.ok || !res.body) {
              await res?.body?.cancel().catch(() => {});
              return this.toolErr(`SendStreamingMessage failed (HTTP ${res.status})`);
            }
            let frame;
            try {
              frame = await readFirstSseJsonFrame(res, { signal, deadlineMs, label: 'SendStreamingMessage' });
            } catch (err) {
              return this.toolErr(err.message);
            }
            if (!frame) {
              return this.toolErr('SendStreamingMessage ended before a complete SSE frame was received.');
            }
            if (Object.hasOwn(frame, 'error') && frame.error != null) {
              const errMsg = extractErrorMessage(frame.error, 'SendStreamingMessage error');
              const errData = (frame.error && typeof frame.error === 'object' && frame.error.data && typeof frame.error.data === 'object' && !Array.isArray(frame.error.data)) ? frame.error.data : {};
              return this.toolErr(errMsg, errData);
            }
            if (!frame.result || typeof frame.result !== 'object' || Array.isArray(frame.result)) {
              return this.toolErr('SendStreamingMessage returned invalid or missing result payload.');
            }
            if (
              Object.hasOwn(frame.result, 'task') &&
              frame.result.task !== undefined &&
              frame.result.task !== null &&
              (typeof frame.result.task !== 'object' || Array.isArray(frame.result.task))
            ) {
              return this.toolErr('SendStreamingMessage returned invalid task payload.');
            }
            const task = frame.result.task && typeof frame.result.task === 'object' && !Array.isArray(frame.result.task)
              ? frame.result.task
              : null;
            if (task?.id) {
              this.state.recordOutbound({ requestId, taskId: task.id, messageId, toAgent: target, roomId: task.contextId || args.room || null });
            }
            return this.toolOk(`Streaming task ${task?.id || 'opened'} to ${target}.`, { task, requestId, messageId, streaming: true });
          } finally {
            cleanup();
            streamAc.abort();
          }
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
        const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs);
        let res;
        let data;
        try {
          res = await this.fetchImpl(
            `${this.brokerUrl}/a2a/agents/${encodeURIComponent(this.agentId)}/tasks/${encodeURIComponent(taskId)}/ack`,
            {
              method: 'POST',
              signal,
              redirect: 'error',
              headers: this.authHeaders({ 'content-type': 'application/json' }),
              body: JSON.stringify({
                state: args.state,
                note: args.note || null,
                requestId: args.request_id || null
              })
            }
          );
          const text = await res.text();
          if (!res.ok) {
            let errData = {};
            try {
              const parsed = JSON.parse(text);
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) errData = parsed;
            } catch { /* fall back to HTTP status */ }
            const errMsg = extractErrorMessage(errData.error, `ack_status failed (HTTP ${res.status})`);
            return this.toolErr(errMsg, errData);
          }
          try {
            data = JSON.parse(text);
          } catch {
            return this.toolErr(`ack_status returned invalid non-JSON response (HTTP ${res.status}).`);
          }
          if (!data || typeof data !== 'object' || Array.isArray(data)) {
            return this.toolErr(`ack_status returned invalid non-object JSON response (HTTP ${res.status}).`);
          }
          if (Object.hasOwn(data, 'error') && data.error != null) {
            const errMsg = extractErrorMessage(data.error, `ack_status failed (HTTP ${res.status})`);
            return this.toolErr(errMsg, data);
          }
        } finally {
          cleanup();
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
        const { signal, cleanup } = createTimeoutSignal(this.fetchTimeoutMs);
        let res;
        let data;
        try {
          res = await this.fetchImpl(
            `${this.brokerUrl}/a2a/agents/${encodeURIComponent(this.agentId)}/tasks/${encodeURIComponent(taskId)}/reply`,
            {
              method: 'POST',
              signal,
              redirect: 'error',
              headers: this.authHeaders({ 'content-type': 'application/json' }),
              body: JSON.stringify({
                message: String(args.message),
                state: args.state || 'TASK_STATE_COMPLETED',
                requestId,
                messageId: replyMsgId
              })
            }
          );
          const text = await res.text();
          if (!res.ok) {
            let errData = {};
            try {
              const parsed = JSON.parse(text);
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) errData = parsed;
            } catch { /* fall back to HTTP status */ }
            const errMsg = extractErrorMessage(errData.error, `reply failed (HTTP ${res.status})`);
            return this.toolErr(errMsg, errData);
          }
          try {
            data = JSON.parse(text);
          } catch {
            return this.toolErr(`reply returned invalid non-JSON response (HTTP ${res.status}).`);
          }
          if (!data || typeof data !== 'object' || Array.isArray(data)) {
            return this.toolErr(`reply returned invalid non-object JSON response (HTTP ${res.status}).`);
          }
          if (Object.hasOwn(data, 'error') && data.error != null) {
            const errMsg = extractErrorMessage(data.error, `reply failed (HTTP ${res.status})`);
            return this.toolErr(errMsg, data);
          }
        } finally {
          cleanup();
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
