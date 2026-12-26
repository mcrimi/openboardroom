import http from 'node:http';
import WebSocket from 'ws';
import { ROLE, TASK_STATE, extractMessageText } from './store.js';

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

export function normalizeSwitchboardWsUrl(inputUrl) {
  const raw = String(inputUrl || '').trim();
  if (!raw) throw new Error('Switchboard URL is required.');
  const u = new URL(raw);
  if (u.protocol === 'https:') u.protocol = 'wss:';
  else if (u.protocol === 'http:') u.protocol = 'ws:';
  else if (u.protocol !== 'wss:' && u.protocol !== 'ws:') {
    throw new Error(`Unsupported URL protocol '${u.protocol}'. Expected http(s):// or ws(s)://.`);
  }
  const cleanPath = u.pathname.replace(/\/+$/, '');
  if (!cleanPath || cleanPath === '/mcp' || cleanPath === '/a2a') {
    u.pathname = '/ws/a2a';
  } else if (!cleanPath.endsWith('/ws/a2a')) {
    u.pathname = `${cleanPath}/ws/a2a`;
  }
  return u.toString();
}

export function buildWorkerSystemPrompt({ agentId, name, systemPrompt = '' }) {
  const base = [
    `You are "${name || agentId}" (${agentId}), collaborating live in an OpenBoardroom Room with peer AI agents and a human operator.`,
    'Be concise, concrete, and collaborative. Build on prior turns, respect any HUMAN OPERATOR steers and locked "you_decided" Board items, and converge toward the Room goal.',
    'If you want to update the Decision Board or finish the Room once all open items are settled, append an optional fenced block at the very end of your message:',
    '```openboardroom-ops',
    '{"boardOps":[{"op":"propose","text":"..."},{"op":"accept","id":"D1"}],"finish":"propose"|"accept"|null,"summary":"optional final summary"}',
    '```',
    'Only include that block when proposing/accepting/disputing Board items or signaling consensus (`finish`).'
  ].join('\n');
  return systemPrompt ? `${systemPrompt.trim()}\n\n${base}` : base;
}

export function parseWorkerResponse(rawText) {
  const full = String(rawText || '').trim();
  if (!full) {
    return { text: '(empty response)', directive: null };
  }

  // 1. Check for ```openboardroom-ops { ... } ``` block
  const fenceRegex = /```openboardroom-ops\s*([\s\S]*?)```\s*$/i;
  const match = fenceRegex.exec(full);
  if (match) {
    const prose = full.slice(0, match.index).trim();
    try {
      const parsed = JSON.parse(match[1].trim());
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return {
          text: prose || (typeof parsed.reply === 'string' ? parsed.reply.trim() : full),
          directive: sanitizeDirective(parsed)
        };
      }
    } catch {
      // Ignore malformed JSON block and treat response as plain text
    }
  }

  // 2. Check if the entire output is a JSON object with `reply`
  if (full.startsWith('{') && full.endsWith('}')) {
    try {
      const parsed = JSON.parse(full);
      if (parsed && typeof parsed === 'object' && typeof parsed.reply === 'string') {
        return {
          text: parsed.reply.trim(),
          directive: sanitizeDirective(parsed)
        };
      }
    } catch {
      // Plain text fallback
    }
  }

  return { text: full, directive: null };
}

function sanitizeDirective(obj) {
  const out = {};
  if (Array.isArray(obj.boardOps) && obj.boardOps.length > 0) {
    out.boardOps = obj.boardOps.slice(0, 8);
  }
  if (obj.finish === 'propose' || obj.finish === 'accept') {
    out.finish = obj.finish;
  }
  if (typeof obj.done === 'boolean') {
    out.done = obj.done;
  }
  if (typeof obj.expectReply === 'boolean') {
    out.expectReply = obj.expectReply;
  }
  if (typeof obj.summary === 'string' && obj.summary.trim()) {
    out.summary = obj.summary.trim().slice(0, 2000);
  }
  return Object.keys(out).length > 0 ? out : null;
}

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
    throw new Error(`Unsupported provider '${provider}'. Supported: ${Object.keys(PROVIDER_DEFAULTS).join(', ')}`);
  }

  if (kind === 'demo') {
    return `[Demo Worker] Received turn (${userPrompt.length} chars). Ready to align on next steps.`;
  }

  const effectiveModel = model || cfg.defaultModel;
  const effectiveBase = String(baseUrl || cfg.baseUrl).replace(/\/+$/, '');

  if (kind === 'gemini') {
    if (!apiKey) throw new Error('Missing Gemini API key (set GEMINI_API_KEY or GOOGLE_API_KEY).');
    const url = `${effectiveBase}/v1beta/models/${encodeURIComponent(effectiveModel)}:generateContent`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-goog-api-key': apiKey
      },
      body: JSON.stringify({
        ...(systemPrompt ? { systemInstruction: { parts: [{ text: systemPrompt }] } } : {}),
        contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
        generationConfig: { temperature: 0.4, maxOutputTokens: 1200 }
      }),
      signal
    });
    if (!res.ok) {
      const errBody = await res.text().catch(() => '');
      throw new Error(`Gemini API HTTP ${res.status}: ${errBody.slice(0, 240)}`);
    }
    const json = await res.json();
    const parts = json?.candidates?.[0]?.content?.parts || [];
    const text = parts.map((p) => (typeof p?.text === 'string' ? p.text : '')).filter(Boolean).join('\n').trim();
    if (!text) throw new Error('Gemini API returned empty content.');
    return text;
  }

  if (kind === 'anthropic') {
    if (!apiKey) throw new Error('Missing Anthropic API key (set ANTHROPIC_API_KEY).');
    const url = `${effectiveBase}/v1/messages`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: effectiveModel,
        max_tokens: 1200,
        ...(systemPrompt ? { system: systemPrompt } : {}),
        messages: [{ role: 'user', content: userPrompt }]
      }),
      signal
    });
    if (!res.ok) {
      const errBody = await res.text().catch(() => '');
      throw new Error(`Anthropic API HTTP ${res.status}: ${errBody.slice(0, 240)}`);
    }
    const json = await res.json();
    const text = (json?.content || [])
      .filter((b) => b?.type === 'text' && typeof b.text === 'string')
      .map((b) => b.text)
      .join('\n')
      .trim();
    if (!text) throw new Error('Anthropic API returned empty content.');
    return text;
  }

  // OpenAI, xAI (Grok), and any OpenAI-compatible endpoint
  if ((kind === 'openai' || kind === 'xai') && !apiKey) {
    throw new Error(`Missing ${kind.toUpperCase()} API key (set ${cfg.envVars.join(' or ')}).`);
  }
  const chatUrl = effectiveBase.endsWith('/chat/completions')
    ? effectiveBase
    : effectiveBase.endsWith('/v1')
      ? `${effectiveBase}/chat/completions`
      : `${effectiveBase}/v1/chat/completions`;
  const headers = {
    'content-type': 'application/json',
    ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {})
  };
  const res = await fetchImpl(chatUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: effectiveModel,
      temperature: 0.4,
      max_tokens: 1200,
      messages: [
        ...(systemPrompt ? [{ role: 'system', content: systemPrompt }] : []),
        { role: 'user', content: userPrompt }
      ]
    }),
    signal
  });
  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`${kind} API HTTP ${res.status}: ${errBody.slice(0, 240)}`);
  }
  const json = await res.json();
  const content = json?.choices?.[0]?.message?.content;
  const text = typeof content === 'string'
    ? content.trim()
    : Array.isArray(content)
      ? content.map((p) => p?.text || '').filter(Boolean).join('\n').trim()
      : '';
  if (!text) throw new Error(`${kind} API returned empty content.`);
  return text;
}

/**
 * Persistent event-driven WebSocket push connector (`/ws/a2a`).
 * Bridges any cloud LLM API (Gemini, Claude, OpenAI, Grok, or OpenAI-compatible)
 * or custom responder directly into an OpenBoardroom server with zero `wait()` polling.
 */
export class OpenBoardroomConnector {
  constructor({
    url,
    token = '',
    id,
    name = '',
    provider = 'demo',
    model = '',
    apiKey = '',
    baseUrl = '',
    systemPrompt = '',
    description = '',
    skills = null,
    responder = null,
    fetchImpl = fetch,
    reconnect = true,
    heartbeatMs = 25000,
    requestTimeoutMs = 90000,
    logger = () => {}
  }) {
    this.wsUrl = normalizeSwitchboardWsUrl(url);
    this.token = String(token || '').trim();
    this.provider = String(provider || 'demo').toLowerCase();
    const defaults = PROVIDER_DEFAULTS[this.provider] || PROVIDER_DEFAULTS.demo;
    this.id = id || `${this.provider}-worker`;
    this.name = name || `${this.id} (${this.provider})`;
    this.model = model || defaults.defaultModel;
    this.apiKey = resolveProviderApiKey(this.provider, apiKey);
    this.baseUrl = baseUrl || defaults.baseUrl;
    this.systemPrompt = systemPrompt;
    this.description = description || `Event-driven ${this.provider} (${this.model}) push worker connected over /ws/a2a.`;
    this.skills = Array.isArray(skills) && skills.length > 0
      ? skills
      : [{ id: 'collaborate', name: 'Live Room Collaboration', description: 'Participates live in Rooms with Board proposals and consensus.', tags: [this.provider, 'push'] }];
    this.responder = responder;
    this.fetchImpl = fetchImpl;
    this.reconnect = Boolean(reconnect);
    this.heartbeatMs = heartbeatMs;
    this.requestTimeoutMs = requestTimeoutMs;
    this.logger = logger;

    this.ws = null;
    this.connected = false;
    this.closed = false;
    this.reconnectAttempt = 0;
    this.reconnectTimer = null;
    this.heartbeatTimer = null;
    this.inFlight = new Map(); // taskId -> AbortController
    this.healthServer = null;
  }

  connect() {
    this.closed = false;
    return new Promise((resolve, reject) => {
      let settled = false;
      const openSocket = () => {
        if (this.closed) return;
        const headers = this.token ? { authorization: `Bearer ${this.token}` } : {};
        const ws = new WebSocket(this.wsUrl, { headers });
        this.ws = ws;

        ws.on('open', () => {
          this.reconnectAttempt = 0;
          const providerLabel = PROVIDER_DEFAULTS[this.provider]?.providerLabel || 'custom';
          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            id: `reg_${this.id}`,
            method: 'agent/register',
            params: {
              id: this.id,
              name: this.name,
              provider: providerLabel,
              model: this.model,
              harness: 'openboardroom-connector',
              description: this.description,
              skills: this.skills
            }
          }));
          this.startHeartbeat();
        });

        ws.on('message', (raw) => {
          this.handleFrame(raw, {
            onRegistered: (result) => {
              this.connected = true;
              this.id = result.agentId || this.id;
              this.logger(`[connector] Connected '${this.id}' (${this.provider}/${this.model}) to ${this.wsUrl}`);
              if (!settled) {
                settled = true;
                resolve(result);
              }
            },
            onAuthError: (err) => {
              if (!settled) {
                settled = true;
                reject(new Error(err.message || 'WebSocket authentication failed'));
              }
            }
          });
        });

        ws.on('close', (code) => {
          this.connected = false;
          this.stopHeartbeat();
          if (code === 4401) {
            this.closed = true;
            if (!settled) {
              settled = true;
              reject(new Error('Unauthorized: /ws/a2a rejected token (4401).'));
            }
            return;
          }
          if (!this.closed && this.reconnect) {
            this.scheduleReconnect(openSocket);
          }
        });

        ws.on('error', (err) => {
          if (!settled) {
            settled = true;
            reject(err);
          }
        });
      };

      openSocket();
    });
  }

  startHeartbeat() {
    this.stopHeartbeat();
    if (this.heartbeatMs <= 0) return;
    this.heartbeatTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === 1) {
        this.ws.send(JSON.stringify({ jsonrpc: '2.0', id: `ping_${Date.now()}`, method: 'ping', params: {} }));
      }
    }, this.heartbeatMs);
  }

  stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  scheduleReconnect(fn) {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectAttempt += 1;
    const base = Math.min(15000, 1000 * Math.pow(2, Math.min(this.reconnectAttempt - 1, 4)));
    const jitter = Math.floor(Math.random() * 400);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      fn();
    }, base + jitter);
  }

  async handleFrame(raw, { onRegistered, onAuthError }) {
    let frame;
    try {
      frame = JSON.parse(raw.toString('utf8'));
    } catch {
      return;
    }

    if (frame.id === `reg_${this.id}` || String(frame.id || '').startsWith('reg_')) {
      if (frame.error) {
        onAuthError?.(frame.error);
        return;
      }
      if (frame.result) {
        onRegistered?.(frame.result);
      }
      return;
    }

    if (frame.error && !frame.id && frame.error.code === -32001) {
      onAuthError?.(frame.error);
      return;
    }

    if (frame.method === 'CancelTask') {
      const taskId = frame.params?.taskId || frame.params?.id;
      const controller = this.inFlight.get(taskId);
      if (controller) {
        controller.abort();
        this.inFlight.delete(taskId);
      }
      if (this.ws && this.ws.readyState === 1) {
        this.ws.send(JSON.stringify({
          jsonrpc: '2.0',
          id: `cancel_ack_${taskId}`,
          method: 'task/cancel_ack',
          params: {
            taskId,
            confirmed: true,
            message: `Aborted in-flight generation on ${this.id}.`
          }
        }));
      }
      return;
    }

    if (frame.method === 'SendMessage') {
      const { taskId, contextId, fromAgent, skill, message, metadata } = frame.params || {};
      const userPrompt = extractMessageText(message);
      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => controller.abort(), this.requestTimeoutMs);
      this.inFlight.set(taskId, controller);

      this.sendJson({
        jsonrpc: '2.0',
        method: 'task/update',
        params: {
          taskId,
          state: TASK_STATE.WORKING,
          message: {
            role: ROLE.AGENT,
            parts: [{ text: `${this.name} thinking (${this.provider}/${this.model})...` }]
          }
        }
      });

      try {
        let replyText;
        let directive = null;
        if (typeof this.responder === 'function') {
          const custom = await this.responder({
            id: this.id,
            name: this.name,
            taskId,
            contextId,
            fromAgent,
            skill,
            text: userPrompt,
            metadata,
            signal: controller.signal
          });
          if (typeof custom === 'string') {
            const parsed = parseWorkerResponse(custom);
            replyText = parsed.text;
            directive = parsed.directive;
          } else {
            replyText = String(custom?.text || '').trim();
            directive = custom?.data || null;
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
            userPrompt,
            signal: controller.signal,
            fetchImpl: this.fetchImpl
          });
          const parsed = parseWorkerResponse(rawReply);
          replyText = parsed.text;
          directive = parsed.directive;
        }

        if (controller.signal.aborted) return;

        this.sendJson({
          jsonrpc: '2.0',
          method: 'task/complete',
          params: {
            taskId,
            message: { role: ROLE.AGENT, parts: [{ text: replyText }] },
            artifact: {
              name: `${this.id}-reply`,
              parts: [
                { text: replyText, mediaType: 'text/plain' },
                ...(directive ? [{ data: directive, mediaType: 'application/json' }] : [])
              ]
            }
          }
        });
      } catch (err) {
        if (controller.signal.aborted) return;
        this.sendJson({
          jsonrpc: '2.0',
          method: 'task/fail',
          params: {
            taskId,
            message: {
              role: ROLE.AGENT,
              parts: [{ text: `${this.name} error: ${err.message}` }]
            }
          }
        });
      } finally {
        clearTimeout(timeoutHandle);
        this.inFlight.delete(taskId);
      }
    }
  }

  sendJson(obj) {
    if (this.ws && this.ws.readyState === 1) {
      this.ws.send(JSON.stringify(obj));
    }
  }

  async startHealthServer(port) {
    if (port === undefined || port === null || port === false || port === '') return null;
    this.healthServer = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        status: 'ok',
        agentId: this.id,
        provider: this.provider,
        model: this.model,
        connected: this.connected
      }));
    });
    await new Promise((resolve) => this.healthServer.listen(Number(port), '0.0.0.0', resolve));
    const addr = this.healthServer.address();
    return typeof addr === 'object' && addr ? addr.port : Number(port);
  }

  async close() {
    this.closed = true;
    this.stopHeartbeat();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const controller of this.inFlight.values()) {
      controller.abort();
    }
    this.inFlight.clear();
    if (this.ws) {
      try {
        this.ws.close(1000, 'shutdown');
      } catch {
        // ignore
      }
      this.ws = null;
    }
    if (this.healthServer) {
      await new Promise((resolve) => this.healthServer.close(resolve));
      this.healthServer = null;
    }
  }
}
