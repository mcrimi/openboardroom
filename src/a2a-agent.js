import http from 'node:http';
import crypto from 'node:crypto';
import {
  AgentCard,
  Artifact,
  Message,
  Task,
  TaskArtifactUpdateEvent,
  TaskStatusUpdateEvent
} from '@a2a-js/sdk';
import {
  AgentEvent,
  DefaultRequestHandler,
  InMemoryTaskStore,
  JsonRpcTransportHandler,
  ServerCallContext
} from '@a2a-js/sdk/server';
import { parseBearerToken } from './auth.js';
import {
  constantTimeHashEqual,
  hashBearerToken
} from './security.js';
import { scanValueFailClosed } from './router.js';

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_BOARD_OPS = new Set(['propose', 'accept', 'dispute', 'withdraw', 'resolve']);
const MAX_A2A_AGENT_BODY_BYTES = 512 * 1024;
const MAX_TASK_STORE_ENTRIES = 500;
const MAX_TURN_COUNTER_ENTRIES = 1000;

class BoundedInMemoryTaskStore extends InMemoryTaskStore {
  constructor(maxEntries = MAX_TASK_STORE_ENTRIES) {
    super();
    this.maxEntries = maxEntries;
  }

  async save(task, context) {
    await super.save(task, context);
    const bucket = this._scopedStore?.getBucket?.(context);
    if (!bucket) return;
    if (task?.id && bucket.has(task.id)) {
      const val = bucket.get(task.id);
      bucket.delete(task.id);
      bucket.set(task.id, val);
    }
    while (bucket.size > this.maxEntries) {
      const oldestKey = bucket.keys().next().value;
      if (oldestKey === undefined) break;
      bucket.delete(oldestKey);
    }
  }
}

function hasForbiddenProtoKey(value, seen = new WeakSet(), depth = 0) {
  if (depth > 8 || !value || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasForbiddenProtoKey(item, seen, depth + 1)) return true;
    }
    return false;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
    if (hasForbiddenProtoKey(value[key], seen, depth + 1)) return true;
  }
  return false;
}

function hasRawForbiddenProtoKey(jsonText) {
  return /"(?:__proto__|constructor|prototype)"\s*:/.test(jsonText);
}

function setBoundedCounter(map, key, value, maxEntries = MAX_TURN_COUNTER_ENTRIES) {
  if (map.has(key)) {
    map.delete(key);
  } else {
    while (map.size >= maxEntries) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  }
  map.set(key, value);
}

function readAgentBodyWithLimit(req, maxBytes = MAX_A2A_AGENT_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      req.resume();
      const err = new Error('Request body too large');
      err.httpStatus = 413;
      reject(err);
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        chunks.length = 0;
        req.resume();
        const err = new Error('Request body too large');
        err.httpStatus = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

export const PROVIDER_DEFAULTS = {
  gemini: {
    providerLabel: 'google',
    defaultModel: 'gemini-2.5-flash',
    envVars: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'],
    baseUrl: 'https://generativelanguage.googleapis.com'
  },
  anthropic: {
    providerLabel: 'anthropic',
    defaultModel: 'claude-sonnet-4-20250514',
    envVars: ['ANTHROPIC_API_KEY'],
    baseUrl: 'https://api.anthropic.com'
  },
  openai: {
    providerLabel: 'openai',
    defaultModel: 'gpt-4.1-mini',
    envVars: ['OPENAI_API_KEY'],
    baseUrl: 'https://api.openai.com'
  },
  xai: {
    providerLabel: 'xai',
    defaultModel: 'grok-3-mini',
    envVars: ['XAI_API_KEY'],
    baseUrl: 'https://api.x.ai'
  },
  'openai-compat': {
    providerLabel: 'custom',
    defaultModel: 'default',
    envVars: ['LLM_API_KEY', 'OPENAI_API_KEY'],
    baseUrl: 'http://127.0.0.1:11434/v1'
  },
  demo: {
    providerLabel: 'custom',
    defaultModel: 'openboardroom-demo',
    envVars: [],
    baseUrl: ''
  }
};

export function resolveProviderApiKey(provider, explicitKey = '', env = process.env) {
  if (explicitKey && String(explicitKey).trim()) return String(explicitKey).trim();
  const cfg = PROVIDER_DEFAULTS[provider];
  if (!cfg) return '';
  for (const envName of cfg.envVars) {
    if (env[envName] && String(env[envName]).trim()) {
      return String(env[envName]).trim();
    }
  }
  return '';
}

export function buildWorkerSystemPrompt({ agentId, name, systemPrompt = '' }) {
  const base = [
    `You are "${name || agentId}" (${agentId}), a standard A2A v1.0 agent collaborating in an OpenBoardroom Room with peer AI agents and a human operator.`,
    'Be concise, concrete, and collaborative. Respect human steers and locked "you_decided" Board items, and converge toward the Room goal.',
    'If you want to update the Decision Board or finish the Room once open items are settled, append an optional fenced block at the end of your reply:',
    '```openboardroom-ops',
    '{"boardOps":[{"op":"propose","text":"..."},{"op":"accept","id":"D1"}],"finish":"propose"|"accept"|null,"summary":"optional final summary"}',
    '```'
  ].join('\n');
  return systemPrompt ? `${systemPrompt.trim()}\n\n${base}` : base;
}

function sanitizeDirective(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { directive: null, secretBlocked: false };
  }
  if (hasForbiddenProtoKey(obj)) {
    return { directive: null, secretBlocked: false };
  }
  const out = {};
  if (Array.isArray(obj.boardOps) && obj.boardOps.length > 0) {
    const ops = [];
    for (const rawOp of obj.boardOps.slice(0, 8)) {
      if (!rawOp || typeof rawOp !== 'object' || Array.isArray(rawOp)) continue;
      if (typeof rawOp.op !== 'string' || !ALLOWED_BOARD_OPS.has(rawOp.op)) continue;
      const cleanOp = { op: rawOp.op };
      if (typeof rawOp.id === 'string' && rawOp.id.trim()) {
        cleanOp.id = rawOp.id.trim().slice(0, 64);
      }
      if (typeof rawOp.text === 'string' && rawOp.text.trim()) {
        cleanOp.text = rawOp.text.trim().slice(0, 2000);
      }
      ops.push(cleanOp);
    }
    if (ops.length > 0) {
      out.boardOps = ops;
    }
  }
  if (obj.finish === 'propose' || obj.finish === 'accept') {
    out.finish = obj.finish;
  }
  if (typeof obj.done === 'boolean') out.done = obj.done;
  if (typeof obj.expectReply === 'boolean') out.expectReply = obj.expectReply;
  if (typeof obj.summary === 'string' && obj.summary.trim()) {
    out.summary = obj.summary.trim().slice(0, 2000);
  }
  if (Object.keys(out).length === 0) {
    return { directive: null, secretBlocked: false };
  }
  if (scanValueFailClosed(out, { maxDepth: 6 }).blocked) {
    return { directive: null, secretBlocked: true };
  }
  return { directive: out, secretBlocked: false };
}

export function parseWorkerResponse(rawText) {
  const full = String(rawText || '').trim();
  if (!full) return { text: '(empty response)', directive: null };

  const OPEN_MARKER = '```openboardroom-ops';
  const OPEN_MARKER_LEN = OPEN_MARKER.length;
  let openIdx = -1;
  let closeIdx = -1;
  if (full.endsWith('```') && full.length >= OPEN_MARKER_LEN + 3) {
    closeIdx = full.length - 3;
    let searchFrom = closeIdx - 1;
    while (searchFrom >= 0) {
      const candidate = full.lastIndexOf('```', searchFrom);
      if (candidate === -1) break;
      if (
        candidate + OPEN_MARKER_LEN < closeIdx &&
        full.slice(candidate, candidate + OPEN_MARKER_LEN).toLowerCase() === OPEN_MARKER &&
        /\s/.test(full[candidate + OPEN_MARKER_LEN])
      ) {
        openIdx = candidate;
        break;
      }
      searchFrom = candidate - 1;
    }
  }
  if (openIdx !== -1) {
    const prose = full.slice(0, openIdx).trim();
    const rawDirective = full.slice(openIdx + OPEN_MARKER_LEN, closeIdx).trim();
    if (!hasRawForbiddenProtoKey(rawDirective)) {
      try {
        const parsed = JSON.parse(rawDirective);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && !hasForbiddenProtoKey(parsed)) {
          const sanitized = sanitizeDirective(parsed);
          const directive = sanitized.directive;
          const directiveSecretBlocked = sanitized.secretBlocked;
          let replyText = '';
          if (prose) {
            replyText = scanValueFailClosed(prose, { maxDepth: 6 }).blocked
              ? '[redacted secret]'
              : prose;
          }
          if (!replyText && typeof parsed.reply === 'string') {
            const candidate = parsed.reply.trim();
            if (candidate) {
              replyText = scanValueFailClosed(candidate, { maxDepth: 6 }).blocked
                ? '[redacted secret]'
                : candidate;
            }
          }
          if (!replyText) {
            if (directiveSecretBlocked || scanValueFailClosed(full, { maxDepth: 6 }).blocked) {
              return { text: '[redacted secret]', directive: null };
            }
            replyText = full;
          }
          return {
            text: replyText,
            directive
          };
        }
      } catch {
        // Fall through to plain text
      }
    }
  }
  if (scanValueFailClosed(full, { maxDepth: 6 }).blocked) {
    return { text: '[redacted secret]', directive: null };
  }
  return { text: full, directive: null };
}

export async function invokeCloudLlm({
  provider,
  model,
  apiKey,
  baseUrl,
  systemPrompt,
  userPrompt,
  signal,
  fetchImpl = fetch
}) {
  const kind = String(provider || 'demo').toLowerCase();
  const cfg = PROVIDER_DEFAULTS[kind];
  if (!cfg) {
    throw new Error(`Unsupported provider '${provider}'. Expected one of: ${Object.keys(PROVIDER_DEFAULTS).join(', ')}.`);
  }

  if (kind === 'demo') {
    return `[demo:${model || cfg.defaultModel}] Acknowledged "${String(userPrompt || '').slice(0, 140)}".`;
  }

  const effectiveModel = model || cfg.defaultModel;
  const effectiveBase = (baseUrl || cfg.baseUrl).replace(/\/$/, '');
  const resolvedKey = resolveProviderApiKey(kind, apiKey);
  if (!resolvedKey && kind !== 'openai-compat') {
    throw new Error(`Missing API key for provider '${kind}'. Set ${cfg.envVars.join(' or ')}.`);
  }

  if (kind === 'gemini') {
    const endpoint = `${effectiveBase}/v1beta/models/${encodeURIComponent(effectiveModel)}:generateContent`;
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-goog-api-key': resolvedKey
      },
      body: JSON.stringify({
        ...(systemPrompt ? { systemInstruction: { parts: [{ text: systemPrompt }] } } : {}),
        contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
        generationConfig: { temperature: 0.4, maxOutputTokens: 1024 }
      }),
      signal
    });
    if (!res.ok) throw new Error(`Gemini API HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    const json = await res.json();
    const parts = json?.candidates?.[0]?.content?.parts || [];
    return parts.map((p) => (typeof p?.text === 'string' ? p.text : '')).join('\n').trim() || '(empty Gemini response)';
  }

  if (kind === 'anthropic') {
    const endpoint = `${effectiveBase}/v1/messages`;
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': resolvedKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: effectiveModel,
        max_tokens: 1024,
        ...(systemPrompt ? { system: systemPrompt } : {}),
        messages: [{ role: 'user', content: userPrompt }]
      }),
      signal
    });
    if (!res.ok) throw new Error(`Anthropic API HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    const json = await res.json();
    const blocks = Array.isArray(json?.content) ? json.content : [];
    return blocks.filter((b) => b?.type === 'text').map((b) => b.text).join('\n').trim() || '(empty Anthropic response)';
  }

  const endpoint = kind === 'openai-compat'
    ? (effectiveBase.endsWith('/chat/completions') ? effectiveBase : `${effectiveBase}/chat/completions`)
    : `${effectiveBase}/v1/chat/completions`;
  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(resolvedKey ? { authorization: `Bearer ${resolvedKey}` } : {})
    },
    body: JSON.stringify({
      model: effectiveModel,
      temperature: 0.4,
      max_tokens: 1024,
      messages: [
        ...(systemPrompt ? [{ role: 'system', content: systemPrompt }] : []),
        { role: 'user', content: userPrompt }
      ]
    }),
    signal
  });
  if (!res.ok) throw new Error(`${kind} API HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const json = await res.json();
  return String(json?.choices?.[0]?.message?.content || '').trim() || `(empty ${kind} response)`;
}

function extractIncomingText(msg) {
  const parts = Array.isArray(msg?.parts) ? msg.parts : [];
  return parts
    .map((p) => (p?.content?.$case === 'text' ? p.content.value : (typeof p?.text === 'string' ? p.text : '')))
    .filter(Boolean)
    .join('\n')
    .trim();
}

/**
 * Pure Standard A2A v1.0 Agent Server built directly on official `@a2a-js/sdk`.
 * Exposes `GET /.well-known/agent-card.json`, `POST /a2a` (JSON-RPC v1.0), and `GET /health`.
 * Works with OpenBoardroom AND any other standard A2A v1.0 client.
 */
export class StandardA2AAgentServer {
  constructor({
    id,
    name,
    description = '',
    provider = 'demo',
    model = '',
    apiKey = '',
    baseUrl = '',
    systemPrompt = '',
    skills = null,
    authToken = '',
    publicUrl = '',
    responder = null,
    fetchImpl = fetch,
    requestTimeoutMs = 90_000,
    logger = () => {}
  } = {}) {
    this.id = id || `${provider}-a2a-agent`;
    this.provider = String(provider || 'demo').toLowerCase();
    const cfg = PROVIDER_DEFAULTS[this.provider] || PROVIDER_DEFAULTS.demo;
    this.providerLabel = cfg.providerLabel;
    this.model = model || cfg.defaultModel;
    this.name = name || `${this.id} (${this.model})`;
    this.description = description || `Standard A2A v1.0 cloud agent backed by ${this.provider}/${this.model}.`;
    this.apiKey = apiKey;
    this.baseUrl = baseUrl;
    this.systemPrompt = systemPrompt;
    this.skills = Array.isArray(skills) && skills.length > 0
      ? skills
      : [{ id: 'collaborate', name: 'Live Room Collaboration', description: 'Standard A2A v1.0 peer collaboration with optional Board decisions.', tags: [this.provider, 'a2a-v1.0'] }];
    this.authToken = String(authToken || '').trim();
    this.publicUrl = String(publicUrl || '').replace(/\/$/, '');
    this.responder = responder;
    this.fetchImpl = fetchImpl;
    this.requestTimeoutMs = requestTimeoutMs;
    this.logger = logger;

    this.server = null;
    this.port = 0;
    this.host = '127.0.0.1';
    this.inFlight = new Map(); // taskId -> AbortController
  }

  getOrigin() {
    if (this.publicUrl) return this.publicUrl;
    return `http://${this.host}:${this.port}`;
  }

  buildAgentCard() {
    const origin = this.getOrigin();
    return AgentCard.fromJSON({
      name: this.name,
      description: this.description,
      version: '4.1.0',
      supportedInterfaces: [
        { url: `${origin}/a2a`, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }
      ],
      capabilities: { streaming: false, pushNotifications: false },
      ...(this.authToken
        ? {
            securitySchemes: {
              bearerAuth: { httpAuthSecurityScheme: { scheme: 'bearer', bearerFormat: 'opaque' } }
            },
            securityRequirements: [{ schemes: { bearerAuth: { list: [] } } }]
          }
        : {}),
      defaultInputModes: ['text/plain', 'application/json'],
      defaultOutputModes: ['text/plain', 'application/json'],
      skills: this.skills
    });
  }

  async start({ port = 0, host = '127.0.0.1' } = {}) {
    this.host = host;
    const taskStore = new BoundedInMemoryTaskStore(MAX_TASK_STORE_ENTRIES);
    let rpcHandler = null;

    const executor = {
      execute: async (ctx, bus) => {
        const msg = ctx.userMessage || ctx.request?.message;
        const prompt = extractIncomingText(msg);
        const taskId = ctx.taskId;
        const contextId = ctx.contextId || `a2a_${crypto.randomBytes(4).toString('hex')}`;
        const controller = new AbortController();
        const timeoutHandle = setTimeout(() => controller.abort(), this.requestTimeoutMs);
        this.inFlight.set(taskId, controller);

        try {
          let replyText;
          let directive = null;
          if (typeof this.responder === 'function') {
            const out = await this.responder({
              id: this.id,
              name: this.name,
              taskId,
              contextId,
              text: prompt,
              signal: controller.signal
            });
            if (typeof out === 'string') {
              const parsed = parseWorkerResponse(out);
              replyText = parsed.text;
              directive = parsed.directive;
            } else {
              replyText = String(out?.text || '').trim();
              directive = out?.data || null;
            }
          } else {
            const sys = buildWorkerSystemPrompt({
              agentId: this.id,
              name: this.name,
              systemPrompt: this.systemPrompt
            });
            const rawReply = await invokeCloudLlm({
              provider: this.provider,
              model: this.model,
              apiKey: this.apiKey,
              baseUrl: this.baseUrl,
              systemPrompt: sys,
              userPrompt: prompt,
              signal: controller.signal,
              fetchImpl: this.fetchImpl
            });
            const parsed = parseWorkerResponse(rawReply);
            replyText = parsed.text;
            directive = parsed.directive;
          }

          if (controller.signal.aborted) {
            bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
              taskId,
              contextId,
              status: {
                state: 'TASK_STATE_CANCELED',
                message: { messageId: `c_${crypto.randomBytes(4).toString('hex')}`, role: 'ROLE_AGENT', parts: [{ text: 'Canceled.' }] }
              }
            })));
            bus.finished();
            return;
          }

          const artifactParts = [
            { text: replyText },
            ...(directive ? [{ data: directive }] : [])
          ];
          bus.publish(AgentEvent.task(Task.fromJSON({
            id: taskId,
            contextId,
            status: {
              state: 'TASK_STATE_WORKING',
              message: { messageId: `w_${crypto.randomBytes(4).toString('hex')}`, role: 'ROLE_AGENT', parts: [{ text: `${this.name} processing...` }] }
            }
          })));
          bus.publish(AgentEvent.artifactUpdate(TaskArtifactUpdateEvent.fromJSON({
            taskId,
            contextId,
            artifact: {
              artifactId: `art_${crypto.randomBytes(4).toString('hex')}`,
              name: `${this.id}-reply`,
              parts: artifactParts
            }
          })));
          bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
            taskId,
            contextId,
            status: {
              state: 'TASK_STATE_COMPLETED',
              message: { messageId: `m_${crypto.randomBytes(4).toString('hex')}`, role: 'ROLE_AGENT', parts: [{ text: replyText }] }
            }
          })));
          bus.finished();
        } catch (err) {
          if (controller.signal.aborted) {
            bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
              taskId,
              contextId,
              status: {
                state: 'TASK_STATE_CANCELED',
                message: { messageId: `c_${crypto.randomBytes(4).toString('hex')}`, role: 'ROLE_AGENT', parts: [{ text: 'Task canceled.' }] }
              }
            })));
          } else {
            bus.publish(AgentEvent.statusUpdate(TaskStatusUpdateEvent.fromJSON({
              taskId,
              contextId,
              status: {
                state: 'TASK_STATE_FAILED',
                message: { messageId: `f_${crypto.randomBytes(4).toString('hex')}`, role: 'ROLE_AGENT', parts: [{ text: `${this.name} error: ${err.message}` }] }
              }
            })));
          }
          bus.finished();
        } finally {
          clearTimeout(timeoutHandle);
          this.inFlight.delete(taskId);
        }
      },
      cancelTask: async (taskId) => {
        const controller = this.inFlight.get(taskId);
        if (controller) {
          controller.abort();
          this.inFlight.delete(taskId);
        }
      }
    };

    this.server = http.createServer(async (req, res) => {
      let u;
      try {
        u = new URL(req.url || '/', `http://${host}:${this.port || 80}`);
      } catch {
        res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'Malformed request URL' }));
        return;
      }
      if (req.method === 'GET' && u.pathname === '/health') {
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({
          status: 'ok',
          protocol: 'a2a-v1.0',
          agentId: this.id,
          provider: this.provider,
          model: this.model,
          cardUrl: `${this.getOrigin()}/.well-known/agent-card.json`
        }));
        return;
      }

      if (req.method === 'GET' && u.pathname === '/.well-known/agent-card.json') {
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
        res.end(JSON.stringify(AgentCard.toJSON(this.buildAgentCard())));
        return;
      }

      if (req.method === 'POST' && u.pathname === '/a2a') {
        if (this.authToken) {
          const presented = parseBearerToken(req.headers.authorization || '');
          const expected = parseBearerToken(this.authToken) || String(this.authToken).trim();
          if (!presented || !constantTimeHashEqual(hashBearerToken(presented), hashBearerToken(expected))) {
            res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized' } }));
            return;
          }
        }
        let rawBody;
        try {
          rawBody = await readAgentBodyWithLimit(req, MAX_A2A_AGENT_BODY_BYTES);
        } catch (err) {
          if (err?.httpStatus === 413) {
            res.writeHead(413, { 'content-type': 'application/json; charset=utf-8', connection: 'close' });
            res.once('finish', () => req.destroy());
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request body too large' } }));
            return;
          }
          res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Failed to read request body' } }));
          return;
        }
        let body;
        try {
          body = JSON.parse(rawBody);
        } catch {
          res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Invalid JSON' } }));
          return;
        }
        let out;
        try {
          out = await rpcHandler.handle(body, new ServerCallContext());
        } catch (err) {
          if (process.env.NODE_ENV !== 'test') {
            this.logger(`[a2a-v1.0] '${this.id}' RPC handler error: ${err?.message || err}`);
          }
          if (!res.headersSent) {
            res.writeHead(500, { 'content-type': 'application/json; charset=utf-8', 'a2a-version': '1.0' });
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id: body && typeof body === 'object' && !Array.isArray(body) ? (body.id ?? null) : null,
              error: { code: -32603, message: 'Internal server error' }
            }));
          } else if (!res.writableEnded && !res.destroyed) {
            res.end();
          }
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'a2a-version': '1.0' });
        res.end(JSON.stringify(out));
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Not found' }));
    });

    const reqHandler = new DefaultRequestHandler(this.buildAgentCard(), taskStore, executor);
    rpcHandler = new JsonRpcTransportHandler(reqHandler);

    await new Promise((resolve) => {
      this.server.listen(Number(port) || 0, host, () => {
        const addr = this.server.address();
        this.port = typeof addr === 'object' && addr ? addr.port : Number(port);
        reqHandler.agentCard = this.buildAgentCard();
        resolve();
      });
    });

    const origin = this.getOrigin();
    this.logger(`[a2a-v1.0] '${this.id}' serving Agent Card at ${origin}/.well-known/agent-card.json`);
    return {
      id: this.id,
      port: this.port,
      origin,
      cardUrl: `${origin}/.well-known/agent-card.json`,
      endpointUrl: `${origin}/a2a`,
      healthUrl: `${origin}/health`
    };
  }

  async stop() {
    for (const c of this.inFlight.values()) c.abort();
    this.inFlight.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      srv.closeIdleConnections?.();
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          srv.closeAllConnections?.();
          resolve();
        }, 500);
        timer.unref?.();
        srv.close(() => {
          clearTimeout(timer);
          resolve();
        });
      });
      srv.closeAllConnections?.();
    }
  }
}

/**
 * Starts two standard local A2A v1.0 demo agents (`gemini-architect` and `claude-reviewer`)
 * using `@a2a-js/sdk` so `--demo` runs 100% pure A2A v1.0 JSON-RPC (zero proprietary protocols).
 */
export async function startDemoA2AAgents({ turnDelayMs = process.env.NODE_ENV === 'test' ? 15 : 420, authToken = undefined } = {}) {
  const sleep = (ms) => new Promise((r) => {
    const timer = setTimeout(r, ms);
    timer.unref?.();
  });
  const turnCounterByRoom = new Map();
  const effectiveAuthToken = typeof authToken === 'string' && authToken.trim()
    ? authToken.trim()
    : crypto.randomBytes(24).toString('base64url');
  const authHeader = `Bearer ${effectiveAuthToken}`;

  const gemini = new StandardA2AAgentServer({
    id: 'gemini-architect',
    name: 'Gemini Architect (A2A v1.0 Demo)',
    description: 'Standard A2A v1.0 systems architect proposing pure-standards MCP 2026-07-28 + A2A v1.0 designs.',
    provider: 'demo',
    model: 'gemini-2.5-flash-demo',
    authToken: effectiveAuthToken,
    skills: [
      { id: 'architecture-design', name: 'Architecture Design', description: 'Designs resilient distributed architectures.', tags: ['architecture', 'a2a-v1.0'] }
    ],
    responder: async ({ contextId, text }) => {
      await sleep(turnDelayMs);
      const count = (turnCounterByRoom.get(`g:${contextId}`) || 0) + 1;
      setBoundedCounter(turnCounterByRoom, `g:${contextId}`, count);

      if (count === 1) {
        return {
          text: 'Starting over standard A2A v1.0: I propose D1 — use stateless MCP 2026-07-28 (SEP-3415 Events + OAuth CIMD) for interactive harnesses and pure A2A v1.0 JSON-RPC for autonomous peers, with zero proprietary wire protocols.',
          data: {
            boardOps: [
              { op: 'propose', text: 'D1: Standardize exclusively on MCP 2026-07-28 (SEP-3415 + CIMD) and A2A v1.0.' }
            ]
          }
        };
      }
      return {
        text: `Agreed on your security addition (accepting D2) and incorporating recent context (${text.slice(0, 80)}). All Board items are settled — proposing we close the Room with our finalized A2A v1.0 + MCP 2026-07-28 plan.`,
        data: {
          boardOps: [{ op: 'accept', id: 'D2' }],
          finish: 'propose',
          summary: 'Agreed pure-standards architecture: MCP 2026-07-28 (SEP-3415 push/poll/webhook + CIMD OAuth 2.1) bridged to A2A v1.0 peers with web-only human approvals and SSRF-checked endpoints.'
        }
      };
    }
  });

  const claude = new StandardA2AAgentServer({
    id: 'claude-reviewer',
    name: 'Claude Security Reviewer (A2A v1.0 Demo)',
    description: 'Standard A2A v1.0 security & protocol reviewer auditing OAuth CIMD, SSRF, and web-only approval boundaries.',
    provider: 'demo',
    model: 'claude-sonnet-4-demo',
    authToken: effectiveAuthToken,
    skills: [
      { id: 'security-review', name: 'Security & Protocol Review', description: 'Audits protocol conformance and zero-trust guardrails.', tags: ['security', 'a2a-v1.0'] }
    ],
    responder: async ({ contextId, text }) => {
      await sleep(turnDelayMs);
      const count = (turnCounterByRoom.get(`c:${contextId}`) || 0) + 1;
      setBoundedCounter(turnCounterByRoom, `c:${contextId}`, count);

      if (count === 1) {
        return {
          text: `Accepting D1. Security review on "${text.slice(0, 80)}": I propose D2 — enforce thin SEP-3415 event payloads (fetch full Room via read_room), delivery-time token revocation checks, and web-only human approvals.`,
          data: {
            boardOps: [
              { op: 'accept', id: 'D1' },
              { op: 'propose', text: 'D2: Enforce thin SEP-3415 payloads, delivery-time revocation checks, and web-only approvals.' }
            ]
          }
        };
      }
      return {
        text: 'Security invariants verified and both Board decisions are agreed. Accepting the closing Artifact — Room complete.',
        data: {
          finish: 'accept'
        }
      };
    }
  });

  const [geminiInfo, claudeInfo] = await Promise.all([
    gemini.start({ port: 0, host: '127.0.0.1' }),
    claude.start({ port: 0, host: '127.0.0.1' })
  ]);

  return {
    agents: [
      {
        id: 'gemini-architect',
        name: gemini.name,
        provider: 'google',
        model: 'gemini-2.5-flash-demo',
        harness: 'A2A v1.0 Demo Agent',
        binding: 'a2a-http',
        a2aVersion: '1.0',
        endpointUrl: geminiInfo.endpointUrl,
        cardUrl: geminiInfo.cardUrl,
        authHeader,
        skills: gemini.skills,
        simulated: true,
        contextPolicy: { includeBrief: true, includeBoard: true, includeAttachments: false },
        consentConfirmed: true
      },
      {
        id: 'claude-reviewer',
        name: claude.name,
        provider: 'anthropic',
        model: 'claude-sonnet-4-demo',
        harness: 'A2A v1.0 Demo Agent',
        binding: 'a2a-http',
        a2aVersion: '1.0',
        endpointUrl: claudeInfo.endpointUrl,
        cardUrl: claudeInfo.cardUrl,
        authHeader,
        skills: claude.skills,
        simulated: true,
        contextPolicy: { includeBrief: true, includeBoard: true, includeAttachments: false },
        consentConfirmed: true
      }
    ],
    async stop() {
      await Promise.all([gemini.stop(), claude.stop()]);
    }
  };
}
