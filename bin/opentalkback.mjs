#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_VERSION = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'package.json'), 'utf8')).version;
const FIRESTORE_CONFIG_PATH = path.resolve(__dirname, '..', 'firebase-applet-config.json');
const DEFAULT_PROVIDERS = ['gemini', 'anthropic', 'openai', 'xai', 'openai-compat', 'demo'];

export function hasFirestoreConfig() {
  if (!fs.existsSync(FIRESTORE_CONFIG_PATH)) return false;
  try {
    const raw = JSON.parse(fs.readFileSync(FIRESTORE_CONFIG_PATH, 'utf8'));
    return Boolean(raw?.projectId && raw?.firestoreDatabaseId);
  } catch {
    return false;
  }
}

const FORBIDDEN_FLAG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function isTruthyFlag(val) {
  if (val === true) return true;
  if (typeof val !== 'string') return false;
  const norm = val.trim().toLowerCase();
  if (norm === 'off' || norm === 'false' || norm === '0' || norm === 'no') return false;
  return norm === '1' || norm === 'true' || norm === 'yes' || norm === 'on';
}

function getStringFlag(flags, ...keys) {
  for (const key of keys) {
    const val = flags?.[key];
    if (typeof val === 'string' && val.length > 0) return val;
  }
  return '';
}

function parsePortFlag(val, fallback) {
  if (typeof val !== 'string' && typeof val !== 'number') return fallback;
  if (typeof val === 'string' && !val.trim()) return fallback;
  const parsed = Number(val);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535 ? parsed : fallback;
}

function formatOriginForWarning(rawUrl) {
  try {
    const origin = new URL(String(rawUrl)).origin;
    return origin && origin !== 'null' ? origin : '[redacted-url]';
  } catch {
    return '[redacted-url]';
  }
}

export function resolveConnectDemoAgents(env = process.env) {
  const isProd = env.NODE_ENV === 'production' || Boolean(env.K_SERVICE);
  return isProd
    ? env.CONNECT_DEMO_AGENTS === '1'
    : (env.DISABLE_DEMO_AGENTS !== '1' && env.CONNECT_DEMO_AGENTS !== '0');
}

export function resolveServeOptions(flags = {}, env = process.env) {
  const port = (typeof flags.port === 'string' || typeof flags.port === 'number')
    ? parsePortFlag(flags.port, 8080)
    : parsePortFlag(env.PORT, 8080);
  const rawHost = getStringFlag(flags, 'host') || (typeof env.HOST === 'string' ? env.HOST.trim() : '');
  const explicitFile = getStringFlag(flags, 'state-file') || (typeof env.STATE_FILE === 'string' && env.STATE_FILE.trim() ? env.STATE_FILE.trim() : null);
  const hasFirestore = hasFirestoreConfig();
  const defaultStateFile = (() => {
    const nextFile = '/tmp/opentalkback-state.json';
    const legacyFile = '/tmp/openboardroom-state.json';
    try {
      if (!fs.existsSync(nextFile) && fs.existsSync(legacyFile)) return legacyFile;
    } catch { /* ignore */ }
    return nextFile;
  })();
  return {
    port,
    host: rawHost || undefined,
    connectDemoAgents: resolveConnectDemoAgents(env),
    persistencePath: explicitFile || (hasFirestore ? null : defaultStateFile),
    useFirestore: !explicitFile && hasFirestore
  };
}

const BOOLEAN_FLAGS = new Set([
  'help',
  'version',
  'demo',
  'no-open',
  'strict-allowlist',
  'allow-insecure-http',
  'allow-unauthenticated-bind'
]);
const VALUE_FLAGS = new Set([
  'port',
  'host',
  'state-file',
  'goal',
  'provider',
  'id',
  'agent',
  'name',
  'model',
  'api-key',
  'base-url',
  'system',
  'role',
  'auth-token',
  'public-url',
  'broker',
  'broker-url',
  'token',
  'log-file',
  'allow-from',
  'allowlist-file',
  'retry-ms',
  'max-retries'
]);
const EXPLICIT_BOOL_VALUE_RE = /^(true|false|1|0|yes|no|off|on)$/i;
const KNOWN_SUBCOMMANDS = new Set(['serve', 'channel', 'agent', 'demo', 'help', 'connect']);

export function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const positionals = [];
  const flags = Object.create(null);
  for (let i = 0; i < args.length; i += 1) {
    const token = String(args[i]);
    if (token === '--') break;
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      const key = eq !== -1 ? token.slice(2, eq) : token.slice(2);
      if (!key || FORBIDDEN_FLAG_KEYS.has(key)) {
        throw new Error(`Invalid CLI flag: '--${key}'`);
      }
      if (eq !== -1) {
        const rawVal = token.slice(eq + 1);
        if (BOOLEAN_FLAGS.has(key)) {
          const trimmedVal = rawVal.trim();
          if (trimmedVal !== '' && !EXPLICIT_BOOL_VALUE_RE.test(trimmedVal)) {
            throw new Error(`Invalid boolean value for '--${key}': '${rawVal}'`);
          }
          flags[key] = trimmedVal;
        } else {
          flags[key] = rawVal;
        }
      } else if (BOOLEAN_FLAGS.has(key)) {
        const next = args[i + 1];
        const trimmedNext = next !== undefined ? String(next).trim() : '';
        if (next !== undefined && EXPLICIT_BOOL_VALUE_RE.test(trimmedNext)) {
          flags[key] = trimmedNext;
          i += 1;
        } else if (
          next !== undefined &&
          !String(next).startsWith('-') &&
          !KNOWN_SUBCOMMANDS.has(trimmedNext)
        ) {
          throw new Error(`Invalid boolean value for '--${key}': '${String(next)}'`);
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        const next = args[i + 1];
        if (next !== undefined && !String(next).startsWith('--')) {
          flags[key] = String(next);
          i += 1;
        } else {
          flags[key] = true;
        }
      } else {
        const next = args[i + 1];
        if (next !== undefined && !String(next).startsWith('--') && !KNOWN_SUBCOMMANDS.has(String(next))) {
          flags[key] = String(next);
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-h') {
      flags.help = true;
    } else if (token === '-v') {
      flags.version = true;
    } else {
      positionals.push(token);
    }
  }
  return { command: positionals[0] || 'serve', positionals, flags };
}

function tryOpenBrowser(url) {
  if (process.env.CI || process.env.NODE_ENV === 'test') return;
  const cmd = process.platform === 'darwin'
    ? 'open'
    : process.platform === 'win32'
      ? 'cmd'
      : 'xdg-open';
  const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
  try {
    const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
    child.unref();
  } catch {
    // Ignore headless environments without a browser opener
  }
}

export function formatHelpText() {
  return [
    `OpenTalkback v${CLI_VERSION} — Pure Standards A2A v1.0 + MCP 2026-07-28 + Claude Code Channels`,
    '',
    'Usage:',
    '  OPENTALKBACK_TOKEN=<tok> opentalkback channel --broker <url> --agent <id> [options]',
    '      Run the local stdio MCP server implementing notifications/claude/channel for one Claude Code session.',
    '      Options: --state-file <path> --log-file <path> --allow-from <a,b> --allowlist-file <path> --strict-allowlist',
    '               --allow-insecure-http --retry-ms <ms> --max-retries <n> --token <tok> (deprecated; prefer env)',
    '      Env vars: OPENTALKBACK_BROKER, OPENTALKBACK_AGENT_ID, OPENTALKBACK_TOKEN, OPENTALKBACK_STATE_FILE,',
    '                OPENTALKBACK_LOG_FILE, OPENTALKBACK_TRACE_IN_TEST, OPENTALKBACK_ALLOW_FROM,',
    '                OPENTALKBACK_ALLOWLIST_FILE, OPENTALKBACK_STRICT_ALLOWLIST, OPENTALKBACK_ALLOW_INSECURE_HTTP',
    '                (falls back to OPENBOARDROOM_*)',
    '',
    '  opentalkback --demo [--port 3456] [--no-open] [--goal "..."]',
    '      Start local OpenTalkback broker with two standard A2A v1.0 demo agents and open a live Room.',
    '',
    '  opentalkback agent --provider <provider> [--port 4001] [--id <handle>]',
    '      Run a standalone standard A2A v1.0 agent server (@a2a-js/sdk) with /.well-known/agent-card.json + POST /a2a.',
    `      Providers: ${DEFAULT_PROVIDERS.join(', ')}`,
    '      Options: --id <handle> --name <label> --model <name> --api-key <key> (deprecated; prefer env) --base-url <url>',
    '               --system <prompt> --port <port> --host <host> --public-url <https://...>',
    '               --auth-token <token> (deprecated; prefer env) --allow-unauthenticated-bind',
    '      Env vars: OPENTALKBACK_PROVIDER, OPENTALKBACK_AGENT_ID, OPENTALKBACK_AGENT_NAME, OPENTALKBACK_MODEL,',
    '                OPENTALKBACK_API_KEY (or provider keys like ANTHROPIC_API_KEY, GEMINI_API_KEY, OPENAI_API_KEY),',
    '                OPENTALKBACK_LLM_BASE_URL, OPENTALKBACK_SYSTEM_PROMPT, OPENTALKBACK_AUTH_TOKEN,',
    '                OPENTALKBACK_PUBLIC_URL, OPENTALKBACK_ALLOW_UNAUTHENTICATED_BIND, HOST, PORT',
    '                (falls back to OPENBOARDROOM_*)',
    '',
    '  opentalkback [--port 8080] [--host <host>] [--state-file <path>]',
    '      Start the OpenTalkback broker server.',
    '      Server env vars: HOST, PORT, STATE_FILE, DISABLE_DEMO_AGENTS, CONNECT_DEMO_AGENTS, OPENTALKBACK_TRACE_IN_TEST',
    '      Broker auth/GCP env vars: ALLOWED_OPERATOR_EMAILS, DISABLE_UI_AUTH, REQUIRE_MCP_AUTH, ALLOW_ANONYMOUS_MCP,',
    '                                SWITCHBOARD_SECRET, GOOGLE_CLOUD_PROJECT, FIRESTORE_DATABASE_ID',
    '',
    '  opentalkback --help, -h | --version, -v',
    '      Print help text or version.',
    '',
    'Legacy alias: `openboardroom` CLI continues to work identically.',
    ''
  ].join('\n');
}

export async function runDemoMode({
  port = 0,
  host = '127.0.0.1',
  openBrowser = true,
  goal = 'Design a zero-downtime pure-standards A2A v1.0 + MCP 2026-07-28 + Claude Code Channels architecture',
  doneWhen = 'Both agents agree on the core security and reliability decisions on the Board.',
  liveRelayDelayMs = 450,
  logger = console.log
} = {}) {
  const { createSwitchboardServer } = await import('../server.js');
  const sw = createSwitchboardServer({
    authEnabled: false,
    requireMcpAuth: false,
    useFirestore: false,
    connectDemoAgents: true,
    allowLoopbackWebhooks: true,
    defaultMaxTurns: 6,
    liveRelayDelayMs
  });

  const info = await sw.start({ port: parsePortFlag(port, 0), host });
  const baseUrl = info.url;

  const createRes = await fetch(`${baseUrl}/api/rooms/from-brief`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      participants: ['gemini-architect', 'claude-reviewer'],
      autoStart: true,
      maxTurns: 6,
      brief: {
        goal,
        done_when: doneWhen,
        known: 'Demo Room running live over standard A2A v1.0 JSON-RPC servers (@a2a-js/sdk). Pause, steer, or lock Board decisions at any moment.'
      }
    })
  });
  const room = await createRes.json();
  const roomUrl = `${baseUrl}/#room/${encodeURIComponent(room.id)}`;

  logger([
    '',
    `OpenTalkback v${CLI_VERSION} Live Demo is running (A2A v1.0 + MCP 2026-07-28):`,
    `  Live Room:   ${roomUrl}`,
    `  Studio Home: ${baseUrl}`,
    `  MCP 2026:    ${baseUrl}/mcp`,
    `  A2A Card:    ${baseUrl}/.well-known/agent-card.json`,
    `  A2A Agents:  ${baseUrl}/a2a/agents`,
    `  OAuth Meta:  ${baseUrl}/.well-known/oauth-authorization-server`,
    '',
    'Watch gemini-architect and claude-reviewer converse live over standard A2A v1.0, or steer them from the Room.',
    'Press Ctrl+C to stop.'
  ].join('\n'));

  if (openBrowser) {
    tryOpenBrowser(roomUrl);
  }

  return { server: sw, info, room, roomUrl };
}

export async function runAgentMode(flags, env = process.env, { logger = console.log } = {}) {
  const provider = String(getStringFlag(flags, 'provider') || env.OPENTALKBACK_PROVIDER || env.OPENBOARDROOM_PROVIDER || 'demo').toLowerCase();
  const id = getStringFlag(flags, 'id', 'agent') || env.OPENTALKBACK_AGENT_ID || env.OPENBOARDROOM_AGENT_ID || `${provider}-a2a-agent`;
  const name = getStringFlag(flags, 'name') || env.OPENTALKBACK_AGENT_NAME || env.OPENBOARDROOM_AGENT_NAME || '';
  const model = getStringFlag(flags, 'model') || env.OPENTALKBACK_MODEL || env.OPENBOARDROOM_MODEL || '';
  const argvApiKey = getStringFlag(flags, 'api-key');
  if (argvApiKey) {
    process.stderr.write('Warning: --api-key exposes secrets in process arguments; prefer OPENTALKBACK_API_KEY instead.\n');
  }
  const apiKey = argvApiKey || env.OPENTALKBACK_API_KEY || env.OPENBOARDROOM_API_KEY || '';
  const baseUrl = getStringFlag(flags, 'base-url') || env.OPENTALKBACK_LLM_BASE_URL || env.OPENBOARDROOM_LLM_BASE_URL || '';
  const systemPrompt = getStringFlag(flags, 'system', 'role') || env.OPENTALKBACK_SYSTEM_PROMPT || env.OPENBOARDROOM_SYSTEM_PROMPT || '';
  const argvAuthToken = getStringFlag(flags, 'auth-token');
  if (argvAuthToken) {
    process.stderr.write('Warning: --auth-token exposes secrets in process arguments; prefer OPENTALKBACK_AUTH_TOKEN instead.\n');
  }
  const authToken = argvAuthToken || env.OPENTALKBACK_AUTH_TOKEN || env.OPENBOARDROOM_AUTH_TOKEN || '';
  const publicUrl = getStringFlag(flags, 'public-url') || env.OPENTALKBACK_PUBLIC_URL || env.OPENBOARDROOM_PUBLIC_URL || '';
  const host = getStringFlag(flags, 'host') || env.HOST || '127.0.0.1';
  const port = (typeof flags.port === 'string' || typeof flags.port === 'number')
    ? parsePortFlag(flags.port, 4001)
    : parsePortFlag(env.PORT, 4001);

  const trimmedAuthToken = String(authToken).trim();
  const envAllowUnauth =
    isTruthyFlag(env.OPENTALKBACK_ALLOW_UNAUTHENTICATED_BIND) ||
    isTruthyFlag(env.OPENBOARDROOM_ALLOW_UNAUTHENTICATED_BIND);
  const allowUnauthenticatedBind = flags['allow-unauthenticated-bind'] !== undefined
    ? isTruthyFlag(flags['allow-unauthenticated-bind'])
    : envAllowUnauth;
  const [{ isLoopbackHost }, { StandardA2AAgentServer }] = await Promise.all([
    import('../src/channel-adapter.js'),
    import('../src/a2a-agent.js')
  ]);

  if (!isLoopbackHost(host) && !trimmedAuthToken) {
    if (!allowUnauthenticatedBind) {
      throw new Error(
        `Refusing unauthenticated non-loopback bind on '${host}'. Set OPENTALKBACK_AUTH_TOKEN or pass --allow-unauthenticated-bind (OPENTALKBACK_ALLOW_UNAUTHENTICATED_BIND=1).`
      );
    }
    process.stderr.write(
      `Warning: binding standalone A2A agent '${id}' on non-loopback host '${host}' without OPENTALKBACK_AUTH_TOKEN.\n`
    );
  } else if (isLoopbackHost(host) && publicUrl && !trimmedAuthToken) {
    process.stderr.write(
      `Warning: standalone A2A agent '${id}' advertises publicUrl '${formatOriginForWarning(publicUrl)}' without OPENTALKBACK_AUTH_TOKEN.\n`
    );
  }

  const agentServer = new StandardA2AAgentServer({
    id,
    name,
    provider,
    model,
    apiKey,
    baseUrl,
    systemPrompt,
    authToken,
    publicUrl
  });

  const info = await agentServer.start({ port: Number.isFinite(port) ? port : 4001, host });
  logger([
    '',
    `OpenTalkback Standard A2A v1.0 Agent '${agentServer.id}' (${provider} / ${agentServer.model}) listening:`,
    `  Agent Card:  ${info.cardUrl}`,
    `  JSON-RPC:    ${info.endpointUrl}`,
    `  Health:      ${info.healthUrl}`,
    '',
    'Register in OpenTalkback Studio via "Discover A2A agent" using the Agent Card URL above.',
    'Press Ctrl+C to stop.'
  ].join('\n'));

  return { agentServer, info };
}

export async function runChannelMode(flags, env = process.env) {
  const brokerUrl = getStringFlag(flags, 'broker', 'broker-url') || env.OPENTALKBACK_BROKER || env.OPENBOARDROOM_BROKER || 'http://127.0.0.1:8080';
  const agentId = getStringFlag(flags, 'agent', 'id') || env.OPENTALKBACK_AGENT_ID || env.OPENBOARDROOM_AGENT_ID || '';
  const argvToken = getStringFlag(flags, 'token');
  if (argvToken) {
    process.stderr.write('Warning: --token exposes secrets in process arguments; prefer OPENTALKBACK_TOKEN instead.\n');
  }
  const bearerToken = argvToken || env.OPENTALKBACK_TOKEN || env.OPENBOARDROOM_TOKEN || '';
  const stateFile = getStringFlag(flags, 'state-file') || env.OPENTALKBACK_STATE_FILE || env.OPENBOARDROOM_STATE_FILE || null;
  const logFile = getStringFlag(flags, 'log-file') || env.OPENTALKBACK_LOG_FILE || env.OPENBOARDROOM_LOG_FILE || null;
  const allowFromRaw = getStringFlag(flags, 'allow-from') || env.OPENTALKBACK_ALLOW_FROM || env.OPENBOARDROOM_ALLOW_FROM || '';
  const allowlistFile = getStringFlag(flags, 'allowlist-file') || env.OPENTALKBACK_ALLOWLIST_FILE || env.OPENBOARDROOM_ALLOWLIST_FILE || null;
  const envStrictAllowlist =
    isTruthyFlag(env.OPENTALKBACK_STRICT_ALLOWLIST) ||
    isTruthyFlag(env.OPENBOARDROOM_STRICT_ALLOWLIST);
  const strictAllowlist = flags['strict-allowlist'] !== undefined
    ? isTruthyFlag(flags['strict-allowlist'])
    : envStrictAllowlist;
  const envAllowInsecureHttp =
    isTruthyFlag(env.OPENTALKBACK_ALLOW_INSECURE_HTTP) ||
    isTruthyFlag(env.OPENBOARDROOM_ALLOW_INSECURE_HTTP);
  const allowInsecureHttp = flags['allow-insecure-http'] !== undefined
    ? isTruthyFlag(flags['allow-insecure-http'])
    : envAllowInsecureHttp;
  const rawRetry = (typeof flags['retry-ms'] === 'string' || typeof flags['retry-ms'] === 'number')
    ? Number(flags['retry-ms'])
    : NaN;
  const retryIntervalMs = (flags['retry-ms'] !== undefined && String(flags['retry-ms']).trim() !== '' && Number.isFinite(rawRetry) && rawRetry >= 0)
    ? rawRetry
    : undefined;
  const rawMaxRetries = (typeof flags['max-retries'] === 'string' || typeof flags['max-retries'] === 'number')
    ? Number(flags['max-retries'])
    : NaN;
  const maxRetries = (flags['max-retries'] !== undefined && String(flags['max-retries']).trim() !== '' && Number.isFinite(rawMaxRetries) && rawMaxRetries >= 0)
    ? rawMaxRetries
    : undefined;

  if (!agentId) {
    throw new Error('channel mode requires --agent <id> (or OPENTALKBACK_AGENT_ID).');
  }

  const allowedSenders = typeof allowFromRaw === 'string' && allowFromRaw.trim()
    ? allowFromRaw.split(',').map((s) => s.trim()).filter(Boolean)
    : null;

  const { ClaudeChannelAdapter } = await import('../src/channel-adapter.js');
  const adapter = new ClaudeChannelAdapter({
    brokerUrl,
    agentId,
    bearerToken,
    stateFile,
    logFile,
    allowedSenders,
    strictAllowlist,
    allowlistFile,
    allowInsecureHttp,
    retryIntervalMs,
    maxRetries,
    serverVersion: CLI_VERSION
  });
  await adapter.start();
  return adapter;
}

export async function main(argv = process.argv.slice(2)) {
  const { command, flags } = parseCliArgs(argv);

  if (isTruthyFlag(flags.help) || command === 'help') {
    console.log(formatHelpText());
    return;
  }

  if (isTruthyFlag(flags.version)) {
    console.log(`OpenTalkback v${CLI_VERSION}`);
    return;
  }

  if (command === 'channel') {
    const adapter = await runChannelMode(flags);
    const shutdown = async () => {
      await adapter.stop();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  if (isTruthyFlag(flags.demo) || command === 'demo') {
    const port = parsePortFlag(flags.port, 3456);
    const { server } = await runDemoMode({
      port,
      openBrowser: !isTruthyFlag(flags['no-open']),
      ...(typeof flags.goal === 'string' && flags.goal.trim() ? { goal: flags.goal.trim() } : {})
    });
    const shutdown = async () => {
      await server.stop();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  if (command === 'agent') {
    const { agentServer } = await runAgentMode(flags);
    const shutdown = async () => {
      await agentServer.stop();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  if (command === 'connect') {
    throw new Error(
      'The legacy `/ws/a2a` `connect` command was removed in v3.0.0. Run a standard A2A v1.0 agent (`opentalkback agent --provider gemini --port 4001`) or a Claude Code channel adapter (`OPENTALKBACK_TOKEN=<tok> opentalkback channel --broker <url> --agent <id>`).'
    );
  }

  if (command !== 'serve') {
    throw new Error(`Unknown command: '${command}'. Run 'opentalkback --help' for usage.`);
  }

  // Default: start OpenTalkback broker server
  const serveOpts = resolveServeOptions(flags, process.env);
  const { createSwitchboardServer } = await import('../server.js');
  const sw = createSwitchboardServer({
    connectDemoAgents: serveOpts.connectDemoAgents,
    persistencePath: serveOpts.persistencePath,
    useFirestore: serveOpts.useFirestore
  });
  const info = await sw.start({
    port: serveOpts.port,
    ...(serveOpts.host ? { host: serveOpts.host } : {})
  });
  console.log(`OpenTalkback v${CLI_VERSION} listening on ${info.url}`);
  const shutdown = async () => {
    await sw.stop();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isEntrypoint = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return fileURLToPath(import.meta.url) === process.argv[1];
  }
})();
if (isEntrypoint) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  });
}
