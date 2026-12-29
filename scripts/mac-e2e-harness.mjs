#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSwitchboardServer } from '../server.js';
import { parseCliArgs, isTruthyFlag } from '../bin/opentalkback.mjs';
import { CURRENT_MCP_SERVER_VERSION } from '../src/store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 'opentalkback.mjs');

function shellQuote(value) {
  const str = String(value ?? '');
  if (str.includes('\0')) {
    throw new Error('Refusing to shell-quote string containing NUL byte.');
  }
  return `'${str.replace(/'/g, "'\\''")}'`;
}

function writePrivateFile(filePath, content, mode = 0o600) {
  let st = null;
  try {
    st = fs.lstatSync(filePath);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  if (st && (st.isSymbolicLink() || !st.isFile())) {
    throw new Error(`Refusing to write private file to symlink or non-file: ${filePath}`);
  }
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  const fd = fs.openSync(filePath, flags, mode);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`Refusing to write private file to non-file: ${filePath}`);
    }
    try {
      fs.fchmodSync(fd, mode);
    } catch (err) {
      process.stderr.write(`Warning: failed to fchmod ${filePath}: ${err?.message || err}\n`);
    }
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    try { fs.closeSync(fd); } catch { /* ignore */ }
  }
}

function ensurePrivateDir(dirPath, label = 'directory') {
  let st = null;
  let existed = false;
  try {
    st = fs.lstatSync(dirPath);
    existed = true;
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  if (st) {
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing to use symlink or non-directory ${label}: ${dirPath}`);
    }
  } else {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing to use symlink or non-directory ${label}: ${dirPath}`);
    }
  }
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch (err) {
    process.stderr.write(`Warning: failed to set mode 0700 on ${label} '${dirPath}': ${err?.message || err}\n`);
  }
  return { created: !existed };
}

function formatHelp() {
  return [
    `OpenTalkback v${CURRENT_MCP_SERVER_VERSION} — Isolated Local Mac E2E Harness for Claude Code Channels`,
    '',
    'Usage:',
    '  npm run mac-e2e [-- --port 3941 --dir /tmp/my-e2e --cleanup]',
    '  node scripts/mac-e2e-harness.mjs [--port <n>] [--dir <path>] [--cleanup]',
    '',
    'Options:',
    '  --port <n>     Local broker port (default: 3941; pass 0 for ephemeral)',
    '  --dir <path>   Explicit temp workspace directory (default: mkdtemp under os.tmpdir())',
    '  --cleanup      Delete the temporary workspace directory when stopped',
    '  --help, -h     Show this help message',
    ''
  ].join('\n');
}

function buildMcpConfig({ baseUrl, agentId, bearerToken, stateFile, allowlistFile, logFile }) {
  return {
    mcpServers: {
      opentalkback: {
        command: process.execPath,
        args: [
          BIN_PATH,
          'channel',
          '--broker', baseUrl,
          '--agent', agentId,
          '--state-file', stateFile,
          '--allowlist-file', allowlistFile,
          ...(logFile ? ['--log-file', logFile] : []),
          '--strict-allowlist'
        ],
        env: {
          OPENTALKBACK_TOKEN: bearerToken
        }
      }
    }
  };
}

function buildOutsiderProbeScript({ baseUrl, tokenFile }) {
  const qTokenFile = shellQuote(tokenFile);
  const qUrl = shellQuote(`${baseUrl}/a2a/agents/test-beta`);
  const qNode = shellQuote(process.execPath);
  return `#!/usr/bin/env bash
set -euo pipefail
TOKEN="$(cat -- ${qTokenFile})"
if [ -z "\${TOKEN}" ] || [[ "\${TOKEN}" == *$'\\r'* || "\${TOKEN}" == *$'\\n'* ]]; then
  echo "Error: token file is empty or contains invalid CR/LF characters." >&2
  exit 2
fi
MSG="\${1:-Unauthorized probe from test-outsider}"
BODY="$(${qNode} -e 'const text = process.argv[1]; console.log(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "SendMessage", params: { configuration: { returnImmediately: true }, message: { role: "ROLE_USER", parts: [{ text }] } } }));' -- "\${MSG}")"
printf 'authorization: Bearer %s\\n' "\${TOKEN}" | curl -sf -g -H @- -X POST ${qUrl} \\
  -H "content-type: application/json" \\
  -d "\${BODY}"
echo ""
`;
}

function buildSteerScript({ baseUrl }) {
  const qBaseUrl = shellQuote(baseUrl);
  const qNode = shellQuote(process.execPath);
  return `#!/usr/bin/env bash
set -euo pipefail
if [ $# -lt 1 ]; then
  echo "Usage: $0 <roomId> [steering note]" >&2
  exit 1
fi
ROOM_ID="$1"
if [ -z "\${ROOM_ID}" ] || [ "\${ROOM_ID}" = "." ] || [ "\${ROOM_ID}" = ".." ]; then
  echo "Error: ROOM_ID must be non-empty and cannot be '.' or '..'." >&2
  exit 2
fi
NOTE="\${2:-Human operator steer: confirm receipt and wrap up cleanly.}"
BASE_URL=${qBaseUrl}
ENCODED_ROOM_ID="$(${qNode} -e 'process.stdout.write(encodeURIComponent(process.argv[1] || ""))' -- "\${ROOM_ID}")"
BODY="$(${qNode} -e 'console.log(JSON.stringify({ text: process.argv[1] }));' -- "\${NOTE}")"
curl -sf -g --path-as-is -X POST "\${BASE_URL}/api/rooms/\${ENCODED_ROOM_ID}/steer" \\
  -H "content-type: application/json" \\
  -d "\${BODY}"
echo ""
`;
}

/**
 * Starts an isolated local OpenTalkback broker with three registered test agents
 * (`test-alpha`, `test-beta`, `test-outsider`), strict per-session allowlists,
 * isolated `.mcp.json` files pointing at `bin/opentalkback.mjs channel`, and
 * helper scripts for outsider gating and human steering verification.
 *
 * Raw bearer tokens are written only into mode-0600 files inside `workDir` and
 * are NEVER printed to stdout.
 */
export async function startMacE2EHarness({
  port = 3941,
  host = '127.0.0.1',
  workDir = null,
  cleanupOnStop = false,
  logger = console.log
} = {}) {
  let dir;
  let createdDir = false;
  if (workDir) {
    dir = path.resolve(workDir);
    createdDir = ensurePrivateDir(dir, 'workspace directory').created;
  } else {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opentalkback-mac-e2e-'));
    createdDir = true;
    ensurePrivateDir(dir, 'workspace directory');
  }

  const alphaDir = path.join(dir, 'session-alpha');
  const betaDir = path.join(dir, 'session-beta');
  ensurePrivateDir(alphaDir, 'session-alpha directory');
  ensurePrivateDir(betaDir, 'session-beta directory');

  const server = createSwitchboardServer({
    connectDemoAgents: false,
    allowLoopbackWebhooks: true,
    requireMcpAuth: true,
    authEnabled: false,
    useFirestore: false,
    persistencePath: path.join(dir, 'broker-state.json')
  });

  const info = await server.start({ port, host });
  const baseUrl = info.url;

  const register = async (id) => {
    const res = await fetch(`${baseUrl}/v1/agents/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id, provider: 'anthropic', binding: 'mcp' })
    });
    if (!res.ok) {
      throw new Error(`Failed to register test agent '${id}' (HTTP ${res.status})`);
    }
    return await res.json();
  };

  const alphaReg = await register('test-alpha');
  const betaReg = await register('test-beta');
  const outsiderReg = await register('test-outsider');

  const allowAlphaFile = path.join(dir, 'allow-alpha.json');
  const allowBetaFile = path.join(dir, 'allow-beta.json');
  writePrivateFile(allowAlphaFile, `${JSON.stringify(['test-beta'], null, 2)}\n`, 0o600);
  writePrivateFile(allowBetaFile, `${JSON.stringify(['test-alpha'], null, 2)}\n`, 0o600);

  const alphaStateFile = path.join(dir, 'state-alpha.json');
  const betaStateFile = path.join(dir, 'state-beta.json');
  const alphaLogFile = path.join(dir, 'adapter-alpha.log');
  const betaLogFile = path.join(dir, 'adapter-beta.log');
  const alphaMcpPath = path.join(alphaDir, '.mcp.json');
  const betaMcpPath = path.join(betaDir, '.mcp.json');

  writePrivateFile(
    alphaMcpPath,
    `${JSON.stringify(buildMcpConfig({
      baseUrl,
      agentId: 'test-alpha',
      bearerToken: alphaReg.bearerToken,
      stateFile: alphaStateFile,
      allowlistFile: allowAlphaFile,
      logFile: alphaLogFile
    }), null, 2)}\n`,
    0o600
  );
  writePrivateFile(
    betaMcpPath,
    `${JSON.stringify(buildMcpConfig({
      baseUrl,
      agentId: 'test-beta',
      bearerToken: betaReg.bearerToken,
      stateFile: betaStateFile,
      allowlistFile: allowBetaFile,
      logFile: betaLogFile
    }), null, 2)}\n`,
    0o600
  );

  const outsiderTokenFile = path.join(dir, 'outsider.token');
  writePrivateFile(outsiderTokenFile, `${outsiderReg.bearerToken}\n`, 0o600);

  const outsiderProbeScript = path.join(dir, 'send-outsider-probe.sh');
  const steerRoomScript = path.join(dir, 'steer-room.sh');
  writePrivateFile(outsiderProbeScript, buildOutsiderProbeScript({ baseUrl, tokenFile: outsiderTokenFile }), 0o700);
  writePrivateFile(steerRoomScript, buildSteerScript({ baseUrl }), 0o700);

  logger([
    '',
    `OpenTalkback v${CURRENT_MCP_SERVER_VERSION} Isolated Mac E2E Harness is running:`,
    `  Local Broker: ${baseUrl}`,
    `  Studio UI:    ${baseUrl}/#home`,
    `  Workspace:    ${dir} (mode 0700; tokens stored only in 0600 files)`,
    `  Alpha Dir:    ${alphaDir}`,
    `  Beta Dir:     ${betaDir}`,
    `  Alpha Log:    ${alphaLogFile}`,
    `  Beta Log:     ${betaLogFile}`,
    '',
    'Launch two independent interactive Claude Code sessions (separate terminals):',
    '',
    '  # Terminal 1 (Personal or Team account — handle: test-alpha)',
    `  cd ${shellQuote(alphaDir)} && claude --dangerously-load-development-channels server:opentalkback`,
    '',
    '  # Terminal 2 (Personal or Team account — handle: test-beta)',
    `  cd ${shellQuote(betaDir)} && claude --dangerously-load-development-channels server:opentalkback`,
    '',
    'Note: Org accounts (Team/Enterprise) require `channelsEnabled: true` in org policy.',
    'Keep this process running while testing; press Ctrl+C to stop the broker.',
    '',
    '6-Step Verification Checklist:',
    '  1. Channel loading: accept the 3 first-run prompts (folder trust, project MCP server,',
    '     dev-channels warning), then run `channel_status` in both sessions (expect connected: true).',
    '  2. Two-way push + ack/reply: in Alpha call `send_message` to `test-beta` -> Beta wakes',
    '     without a nudge, calls `ack_status("working")`, then `reply` -> Alpha wakes via task_completed.',
    '  3. Unified Boardroom tools: Alpha sends `send_message` with `brief` + `board_ops` propose ->',
    '     Beta checks `inbox` & `read_room`, accepts D1 -> Alpha calls `finish("propose")`, Beta accepts.',
    '  4. Concurrent correlation: Alpha sends 2 tasks back-to-back -> Beta replies to task #2 first,',
    '     then task #1 -> confirm each reply completes the matching task_id.',
    '  5. Offline/reconnect recovery: quit Beta, send from Alpha, restart Beta in the same dir ->',
    '     verify queued message arrives once via ListTasks and replied items do not replay.',
    '  6. Sender gating & human steer:',
    `     - Run ${shellQuote(outsiderProbeScript)} -> confirm Beta does NOT receive push & blockedCount increments.`,
    `     - Run ${shellQuote(steerRoomScript)} <roomId> "Wrap up" -> confirm human_steer arrives with human_authored="true".`,
    ''
  ].join('\n'));

  const stop = async () => {
    await server.stop();
    if (cleanupOnStop && createdDir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };

  return {
    server,
    info,
    workDir: dir,
    alphaDir,
    betaDir,
    agents: {
      alpha: { id: 'test-alpha', mcpConfigPath: alphaMcpPath, allowlistFile: allowAlphaFile, stateFile: alphaStateFile, logFile: alphaLogFile },
      beta: { id: 'test-beta', mcpConfigPath: betaMcpPath, allowlistFile: allowBetaFile, stateFile: betaStateFile, logFile: betaLogFile },
      outsider: { id: 'test-outsider', tokenFile: outsiderTokenFile }
    },
    helperScripts: {
      outsiderProbe: outsiderProbeScript,
      steerRoom: steerRoomScript
    },
    stop
  };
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
  const { flags } = parseCliArgs(process.argv.slice(2));
  if (isTruthyFlag(flags.help)) {
    console.log(formatHelp());
    process.exit(0);
  }
  const rawPort = flags.port;
  const parsedPort = (typeof rawPort === 'string' || typeof rawPort === 'number') && String(rawPort).trim() !== ''
    ? Number(rawPort)
    : NaN;
  const port = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 3941;
  const workDir = typeof flags.dir === 'string' && flags.dir.trim() ? flags.dir.trim() : null;
  const cleanupOnStop = isTruthyFlag(flags.cleanup);

  let harness = null;
  let shutdownRequested = false;
  let shuttingDown = false;
  const shutdown = async () => {
    shutdownRequested = true;
    if (!harness || shuttingDown) return;
    shuttingDown = true;
    let exitCode = 0;
    try {
      await harness.stop();
    } catch (err) {
      exitCode = 1;
      process.stderr.write(`Error during shutdown: ${err?.message || err}\n`);
    }
    process.exit(exitCode);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  startMacE2EHarness({
    port,
    workDir,
    cleanupOnStop
  })
    .then(async (started) => {
      harness = started;
      if (shutdownRequested) {
        await shutdown();
      }
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exit(1);
    });
}
