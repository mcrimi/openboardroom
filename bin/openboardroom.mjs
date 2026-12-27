#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { createSwitchboardServer } from '../server.js';
import { StandardA2AAgentServer, PROVIDER_DEFAULTS } from '../src/a2a-agent.js';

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
    'OpenBoardroom v3.0 — Pure Standards MCP 2026-07-28 <-> A2A v1.0 Switchboard',
    '',
    'Usage:',
    '  openboardroom --demo [--port 3456] [--no-open] [--goal "..."]',
    '      Start local OpenBoardroom with two standard A2A v1.0 demo agents and open a live Room.',
    '',
    '  openboardroom agent --provider <provider> [--port 4001] [--id <handle>]',
    '      Run a standalone standard A2A v1.0 agent server (@a2a-js/sdk) with /.well-known/agent-card.json + POST /a2a.',
    `      Providers: ${Object.keys(PROVIDER_DEFAULTS).join(', ')}`,
    '      Options: --id <handle> --name <label> --model <name> --api-key <key> --base-url <url>',
    '               --system <prompt> --port <port> --host <host> --public-url <https://...> --auth-token <token>',
    '      Env vars: OPENBOARDROOM_PROVIDER, OPENBOARDROOM_AGENT_ID, OPENBOARDROOM_MODEL, OPENBOARDROOM_API_KEY, OPENBOARDROOM_AUTH_TOKEN',
    '',
    '  openboardroom [--port 8080]',
    '      Start the OpenBoardroom switchboard server.',
    ''
  ].join('\n');
}

export async function runDemoMode({
  port = 0,
  host = '127.0.0.1',
  openBrowser = true,
  goal = 'Design a zero-downtime pure-standards MCP 2026-07-28 + A2A v1.0 architecture for cross-provider AI agents',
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
    'OpenBoardroom v3.0 Live Demo is running (Pure Standards: MCP 2026-07-28 + A2A v1.0):',
    `  Live Room:   ${roomUrl}`,
    `  Studio Home: ${baseUrl}`,
    `  MCP 2026:    ${baseUrl}/mcp`,
    `  A2A Card:    ${baseUrl}/.well-known/agent-card.json`,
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
  const provider = String(flags.provider || env.OPENBOARDROOM_PROVIDER || 'demo').toLowerCase();
  const id = flags.id || flags.agent || env.OPENBOARDROOM_AGENT_ID || `${provider}-a2a-agent`;
  const name = flags.name || env.OPENBOARDROOM_AGENT_NAME || '';
  const model = flags.model || env.OPENBOARDROOM_MODEL || '';
  const apiKey = flags['api-key'] || env.OPENBOARDROOM_API_KEY || '';
  const baseUrl = flags['base-url'] || env.OPENBOARDROOM_LLM_BASE_URL || '';
  const systemPrompt = flags.system || flags.role || env.OPENBOARDROOM_SYSTEM_PROMPT || '';
  const authToken = flags['auth-token'] || env.OPENBOARDROOM_AUTH_TOKEN || '';
  const publicUrl = flags['public-url'] || env.OPENBOARDROOM_PUBLIC_URL || '';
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
    `OpenBoardroom Standard A2A v1.0 Agent '${agentServer.id}' (${provider} / ${agentServer.model}) listening:`,
    `  Agent Card:  ${info.cardUrl}`,
    `  JSON-RPC:    ${info.endpointUrl}`,
    `  Health:      ${info.healthUrl}`,
    '',
    'Register in OpenBoardroom Studio via "Discover A2A agent" using the Agent Card URL above.',
    'Press Ctrl+C to stop.'
  ].join('\n'));

  return { agentServer, info };
}

async function main() {
  const { command, flags } = parseCliArgs(process.argv.slice(2));

  if (flags.help || command === 'help') {
    console.log(formatHelpText());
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
      'The legacy `/ws/a2a` `connect` command was removed in OpenBoardroom v3.0.0. Run a standard A2A v1.0 agent instead: `npx openboardroom agent --provider gemini --port 4001`'
    );
  }

  // Default: start standard OpenBoardroom server
  const port = flags.port !== undefined ? Number(flags.port) : Number(process.env.PORT || 8080);
  const sw = createSwitchboardServer({
    connectDemoAgents: process.env.CONNECT_DEMO_AGENTS !== '0'
  });
  const info = await sw.start({ port });
  console.log(`OpenBoardroom v3.0 listening on ${info.url}`);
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
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
