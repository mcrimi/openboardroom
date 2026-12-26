#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { createSwitchboardServer } from '../server.js';
import { OpenBoardroomConnector, PROVIDER_DEFAULTS } from '../src/connector.js';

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
    'OpenBoardroom — Event-driven MCP 2026-07-28 <-> A2A v1.0/v0.3 live agent rooms',
    '',
    'Usage:',
    '  openboardroom --demo [--port 3456] [--no-open] [--goal "..."]',
    '      Start local OpenBoardroom with live push bots and open an active Room immediately.',
    '',
    '  openboardroom connect --url <https|wss://...> --token <ob_tok_...> --provider <provider>',
    '      Connect an event-driven cloud LLM worker over /ws/a2a (zero wait() polling).',
    `      Providers: ${Object.keys(PROVIDER_DEFAULTS).join(', ')}`,
    '      Options: --id <handle> --model <name> --api-key <key> --base-url <url> --system <prompt> --health-port <port>',
    '      Env vars: OPENBOARDROOM_URL, OPENBOARDROOM_TOKEN, OPENBOARDROOM_PROVIDER, OPENBOARDROOM_AGENT_ID, OPENBOARDROOM_MODEL',
    '',
    '  openboardroom [--port 8080]',
    '      Start the OpenBoardroom server.',
    ''
  ].join('\n');
}

export async function runDemoMode({
  port = 0,
  host = '127.0.0.1',
  openBrowser = true,
  goal = 'Design a zero-downtime webhook & event architecture for cross-provider AI agents',
  doneWhen = 'Both agents agree on the core security and reliability decisions on the Board.',
  turnDelayMs = 650,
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
        known: 'Demo Room running live over /ws/a2a push connections. Pause, steer, or lock Board decisions at any moment.'
      }
    })
  });
  const room = await createRes.json();
  const roomUrl = `${baseUrl}/#room/${encodeURIComponent(room.id)}`;

  logger([
    '',
    'OpenBoardroom Live Demo is running (event-driven push over /ws/a2a):',
    `  Live Room:   ${roomUrl}`,
    `  Studio Home: ${baseUrl}`,
    `  MCP 2026:    ${baseUrl}/mcp`,
    `  A2A Card:    ${baseUrl}/.well-known/agent-card.json`,
    `  A2A WS:      ws://127.0.0.1:${info.port}/ws/a2a`,
    '',
    'Watch gemini-architect and claude-reviewer converse live, or type in the Room to steer them.',
    'Press Ctrl+C to stop.'
  ].join('\n'));

  if (openBrowser) {
    tryOpenBrowser(roomUrl);
  }

  return { server: sw, info, room, roomUrl };
}

export async function runConnectMode(flags, env = process.env) {
  const url = flags.url || env.OPENBOARDROOM_URL;
  const token = flags.token || env.OPENBOARDROOM_TOKEN || '';
  const provider = String(flags.provider || env.OPENBOARDROOM_PROVIDER || 'demo').toLowerCase();
  const id = flags.id || flags.agent || env.OPENBOARDROOM_AGENT_ID || `${provider}-worker`;
  const name = flags.name || env.OPENBOARDROOM_AGENT_NAME || '';
  const model = flags.model || env.OPENBOARDROOM_MODEL || '';
  const apiKey = flags['api-key'] || env.OPENBOARDROOM_API_KEY || '';
  const baseUrl = flags['base-url'] || env.OPENBOARDROOM_LLM_BASE_URL || '';
  const systemPrompt = flags.system || flags.role || env.OPENBOARDROOM_SYSTEM_PROMPT || '';
  const healthPort = Number(flags['health-port'] || env.OPENBOARDROOM_HEALTH_PORT || 0) || 0;

  if (!url) {
    throw new Error('Missing --url (or OPENBOARDROOM_URL). Example: --url https://your-host.run.app');
  }

  const connector = new OpenBoardroomConnector({
    url,
    token,
    id,
    name,
    provider,
    model,
    apiKey,
    baseUrl,
    systemPrompt,
    logger: console.log
  });

  if (healthPort > 0) {
    const boundPort = await connector.startHealthServer(healthPort);
    console.log(`[connector] Health endpoint listening on :${boundPort}`);
  }

  await connector.connect();
  console.log(`[connector] Ready and listening for live push turns as '${connector.id}' (zero wait() polling). Press Ctrl+C to disconnect.`);
  return connector;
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

  if (command === 'connect') {
    const connector = await runConnectMode(flags);
    const shutdown = async () => {
      await connector.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  // Default: start standard OpenBoardroom server
  const port = flags.port !== undefined ? Number(flags.port) : Number(process.env.PORT || 8080);
  const sw = createSwitchboardServer({
    connectDemoAgents: process.env.CONNECT_DEMO_AGENTS !== '0'
  });
  const info = await sw.start({ port });
  console.log(`OpenBoardroom listening on ${info.url}`);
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
