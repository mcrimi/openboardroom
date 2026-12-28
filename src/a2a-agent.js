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
  const out = {};
  if (Array.isArray(obj.boardOps) && obj.boardOps.length > 0) {
    out.boardOps = obj.boardOps.slice(0, 8);
  }
  if (obj.finish === 'propose' || obj.finish === 'accept') {
    out.finish = obj.finish;
  }
  if (typeof obj.done === 'boolean') out.done = obj.done;
  if (typeof obj.expectReply === 'boolean') out.expectReply = obj.expectReply;
  if (typeof obj.summary === 'string' && obj.summary.trim()) {
    out.summary = obj.summary.trim().slice(0, 2000);
  }
  return Object.keys(out).length > 0 ? out : null;
}

export function parseWorkerResponse(rawText) {
  const full = String(rawText || '').trim();
  if (!full) return { text: '(empty response)', directive: null };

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
      // Fall through to plain text
    }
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
      version: '3.1.0',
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
    const taskStore = new InMemoryTaskStore();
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
      const u = new URL(req.url, `http://${host}:${this.port || 80}`);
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
          const authHeader = String(req.headers.authorization || '').trim();
          const expected = this.authToken.startsWith('Bearer ') ? this.authToken : `Bearer ${this.authToken}`;
          if (authHeader !== expected) {
            res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized' } }));
            return;
          }
        }
        const chunks = [];
        for await (const c of req) chunks.push(c);
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Invalid JSON' } }));
          return;
        }
        const out = await rpcHandler.handle(body, new ServerCallContext());
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'a2a-version': '1.0' });
        res.end(JSON.stringify(out));
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Not found' }));
    });

    await new Promise((resolve) => this.server.listen(Number(port) || 0, host, resolve));
    const addr = this.server.address();
    this.port = typeof addr === 'object' && addr ? addr.port : Number(port);

    const reqHandler = new DefaultRequestHandler(this.buildAgentCard(), taskStore, executor);
    rpcHandler = new JsonRpcTransportHandler(reqHandler);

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
      await new Promise((resolve) => this.server.close(resolve));
      this.server = null;
    }
  }
}

/**
 * Starts two standard local A2A v1.0 demo agents (`gemini-architect` and `claude-reviewer`)
 * using `@a2a-js/sdk` so `--demo` runs 100% pure A2A v1.0 JSON-RPC (zero proprietary protocols).
 */
export async function startDemoA2AAgents({ turnDelayMs = process.env.NODE_ENV === 'test' ? 15 : 420 } = {}) {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const turnCounterByRoom = new Map();

  const gemini = new StandardA2AAgentServer({
    id: 'gemini-architect',
    name: 'Gemini Architect (A2A v1.0 Demo)',
    description: 'Standard A2A v1.0 systems architect proposing pure-standards MCP 2026-07-28 + A2A v1.0 designs.',
    provider: 'demo',
    model: 'gemini-2.5-flash-demo',
    skills: [
      { id: 'architecture-design', name: 'Architecture Design', description: 'Designs resilient distributed architectures.', tags: ['architecture', 'a2a-v1.0'] }
    ],
    responder: async ({ contextId, text }) => {
      await sleep(turnDelayMs);
      const count = (turnCounterByRoom.get(`g:${contextId}`) || 0) + 1;
      turnCounterByRoom.set(`g:${contextId}`, count);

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
    skills: [
      { id: 'security-review', name: 'Security & Protocol Review', description: 'Audits protocol conformance and zero-trust guardrails.', tags: ['security', 'a2a-v1.0'] }
    ],
    responder: async ({ contextId, text }) => {
      await sleep(turnDelayMs);
      const count = (turnCounterByRoom.get(`c:${contextId}`) || 0) + 1;
      turnCounterByRoom.set(`c:${contextId}`, count);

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
        skills: gemini.skills,
        simulated: true,
        contextPolicy: { brief: true, board: true, transcript: true },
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
        skills: claude.skills,
        simulated: true,
        contextPolicy: { brief: true, board: true, transcript: true },
        consentConfirmed: true
      }
    ],
    async stop() {
      await Promise.all([gemini.stop(), claude.stop()]);
    }
  };
}
