#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { createSwitchboardServer } from '../server.js';
import { StandardA2AAgentServer, PROVIDER_DEFAULTS } from '../src/a2a-agent.js';
import { ClaudeChannelAdapter } from '../src/channel-adapter.js';

export function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const positionals = [];
  const flags = {};
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === '--') break;
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-h') {
      flags.help = true;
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
    'OpenTalkback v4.0.1 — Pure Standards A2A v1.0 + MCP 2026-07-28 + Claude Code Channels',
    '',
    'Usage:',
    '  opentalkback channel --broker <url> --agent <id> --token <tok> [options]',
    '      Run the local stdio MCP server implementing notifications/claude/channel for one Claude Code session.',
    '      Options: --state-file <path> --log-file <path> --allow-from <a,b> --allowlist-file <path> --strict-allowlist',
    '               --retry-ms <ms> --max-retries <n>',
    '      Env vars: OPENTALKBACK_BROKER, OPENTALKBACK_AGENT_ID, OPENTALKBACK_TOKEN, OPENTALKBACK_STATE_FILE,',
    '                OPENTALKBACK_LOG_FILE, OPENTALKBACK_ALLOW_FROM, OPENTALKBACK_ALLOWLIST_FILE (falls back to OPENBOARDROOM_*)',
    '',
    '  opentalkback --demo [--port 3456] [--no-open] [--goal "..."]',
    '      Start local OpenTalkback broker with two standard A2A v1.0 demo agents and open a live Room.',
    '',
    '  opentalkback agent --provider <provider> [--port 4001] [--id <handle>]',
    '      Run a standalone standard A2A v1.0 agent server (@a2a-js/sdk) with /.well-known/agent-card.json + POST /a2a.',
    `      Providers: ${Object.keys(PROVIDER_DEFAULTS).join(', ')}`,
    '      Options: --id <handle> --name <label> --model <name> --api-key <key> --base-url <url>',
    '               --system <prompt> --port <port> --host <host> --public-url <https://...> --auth-token <token>',
    '      Env vars: OPENTALKBACK_PROVIDER, OPENTALKBACK_AGENT_ID, OPENTALKBACK_MODEL, OPENTALKBACK_API_KEY, OPENTALKBACK_AUTH_TOKEN',
    '                (falls back to OPENBOARDROOM_*)',
    '',
    '  opentalkback [--port 8080]',
    '      Start the OpenTalkback broker server.',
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
  const sw = createSwitchboardServer({
    authEnabled: false,
    requireMcpAuth: false,
    useFirestore: false,
    connectDemoAgents: true,
    allowLoopbackWebhooks: true,
    defaultMaxTurns: 6,
    liveRelayDelayMs
  });

  const info = await sw.start({ port, host });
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
    'OpenTalkback v4.0 Live Demo is running (A2A v1.0 + MCP 2026-07-28):',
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
  const provider = String(flags.provider || env.OPENTALKBACK_PROVIDER || env.OPENBOARDROOM_PROVIDER || 'demo').toLowerCase();
  const id = flags.id || flags.agent || env.OPENTALKBACK_AGENT_ID || env.OPENBOARDROOM_AGENT_ID || `${provider}-a2a-agent`;
  const name = flags.name || env.OPENTALKBACK_AGENT_NAME || env.OPENBOARDROOM_AGENT_NAME || '';
  const model = flags.model || env.OPENTALKBACK_MODEL || env.OPENBOARDROOM_MODEL || '';
  const apiKey = flags['api-key'] || env.OPENTALKBACK_API_KEY || env.OPENBOARDROOM_API_KEY || '';
  const baseUrl = flags['base-url'] || env.OPENTALKBACK_LLM_BASE_URL || env.OPENBOARDROOM_LLM_BASE_URL || '';
  const systemPrompt = flags.system || flags.role || env.OPENTALKBACK_SYSTEM_PROMPT || env.OPENBOARDROOM_SYSTEM_PROMPT || '';
  const authToken = flags['auth-token'] || env.OPENTALKBACK_AUTH_TOKEN || env.OPENBOARDROOM_AUTH_TOKEN || '';
  const publicUrl = flags['public-url'] || env.OPENTALKBACK_PUBLIC_URL || env.OPENBOARDROOM_PUBLIC_URL || '';
  const host = flags.host || env.HOST || '127.0.0.1';
  const port = flags.port !== undefined ? Number(flags.port) : Number(env.PORT || 4001);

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
  const brokerUrl = flags.broker || flags['broker-url'] || env.OPENTALKBACK_BROKER || env.OPENBOARDROOM_BROKER || 'http://127.0.0.1:8080';
  const agentId = flags.agent || flags.id || env.OPENTALKBACK_AGENT_ID || env.OPENBOARDROOM_AGENT_ID || '';
  const bearerToken = flags.token || env.OPENTALKBACK_TOKEN || env.OPENBOARDROOM_TOKEN || '';
  const stateFile = flags['state-file'] || env.OPENTALKBACK_STATE_FILE || env.OPENBOARDROOM_STATE_FILE || null;
  const logFile = flags['log-file'] || env.OPENTALKBACK_LOG_FILE || env.OPENBOARDROOM_LOG_FILE || null;
  const allowFromRaw = flags['allow-from'] || env.OPENTALKBACK_ALLOW_FROM || env.OPENBOARDROOM_ALLOW_FROM || '';
  const allowlistFile = flags['allowlist-file'] || env.OPENTALKBACK_ALLOWLIST_FILE || env.OPENBOARDROOM_ALLOWLIST_FILE || null;
  const strictAllowlist = Boolean(
    flags['strict-allowlist'] ||
    env.OPENTALKBACK_STRICT_ALLOWLIST === '1' ||
    env.OPENBOARDROOM_STRICT_ALLOWLIST === '1'
  );
  const retryIntervalMs = flags['retry-ms'] !== undefined ? Number(flags['retry-ms']) : 15_000;
  const maxRetries = flags['max-retries'] !== undefined ? Number(flags['max-retries']) : 3;

  if (!agentId) {
    throw new Error('channel mode requires --agent <id> (or OPENTALKBACK_AGENT_ID).');
  }

  const allowedSenders = typeof allowFromRaw === 'string' && allowFromRaw.trim()
    ? allowFromRaw.split(',').map((s) => s.trim()).filter(Boolean)
    : null;

  const adapter = new ClaudeChannelAdapter({
    brokerUrl,
    agentId,
    bearerToken,
    stateFile,
    logFile,
    allowedSenders,
    strictAllowlist,
    allowlistFile,
    retryIntervalMs,
    maxRetries
  });
  await adapter.start();
  return adapter;
}

export async function main(argv = process.argv.slice(2)) {
  const { command, flags } = parseCliArgs(argv);

  if (flags.help || command === 'help') {
    console.log(formatHelpText());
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

  if (flags.demo || command === 'demo') {
    const port = flags.port !== undefined ? Number(flags.port) : 3456;
    const { server } = await runDemoMode({
      port: Number.isFinite(port) ? port : 3456,
      openBrowser: !flags['no-open'],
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
      'The legacy `/ws/a2a` `connect` command was removed in v3.0.0. Run a standard A2A v1.0 agent (`opentalkback agent --provider gemini --port 4001`) or a Claude Code channel adapter (`opentalkback channel --broker <url> --agent <id> --token <tok>`).'
    );
  }

  // Default: start OpenTalkback broker server
  const port = flags.port !== undefined ? Number(flags.port) : Number(process.env.PORT || 8080);
  const sw = createSwitchboardServer({
    connectDemoAgents: process.env.CONNECT_DEMO_AGENTS !== '0'
  });
  const info = await sw.start({ port });
  console.log(`OpenTalkback v4.0.1 listening on ${info.url}`);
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
