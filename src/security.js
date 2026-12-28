import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * Generates an opaque, revocable per-agent Bearer token.
 * Only `tokenHash` (SHA-256) and `tokenPrefix` are persisted; `rawToken` is
 * displayed once in the signed-in UI and never stored or logged.
 */
export function isAgentBearerToken(rawToken) {
  return typeof rawToken === 'string' && (
    rawToken.startsWith('ot_tok_') ||
    rawToken.startsWith('oc_tok_') ||
    rawToken.startsWith('ob_tok_') ||
    rawToken.startsWith('as_tok_')
  );
}

export function mintAgentBearerToken() {
  const secret = crypto.randomBytes(24).toString('base64url');
  const rawToken = `ot_tok_${secret}`;
  const tokenHash = hashBearerToken(rawToken);
  const tokenPrefix = rawToken.slice(0, 14);
  return { rawToken, tokenHash, tokenPrefix };
}

export function hashBearerToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken || '')).digest('hex');
}

export function constantTimeHashEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

const SECRET_PATTERNS = [
  { kind: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { kind: 'OpenAI / provider secret key', re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/ },
  { kind: 'xAI API key', re: /\bxai-[A-Za-z0-9_-]{20,}\b/ },
  { kind: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { kind: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { kind: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { kind: 'LangSmith API key', re: /\blsv2_(?:pt|sk)_[A-Za-z0-9_]{16,}\b/ },
  { kind: 'Slack token', re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/ },
  { kind: 'OpenTalkback bearer token', re: /\b(?:ot|oc|ob|as)_tok_[A-Za-z0-9_-]{16,}\b/ },
  { kind: 'PEM private key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ }
];

/**
 * Scans outbound text (and optional attachment strings) for high-confidence credentials.
 * Never logs or returns the matched secret value — only `{ kind, line }`.
 */
export function scanTextForSecrets(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return { blocked: false, matches: [] };
  }
  const lines = text.split(/\r?\n/);
  const matches = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    for (const pat of SECRET_PATTERNS) {
      if (pat.re.test(line)) {
        matches.push({ kind: pat.kind, line: i + 1 });
        break;
      }
    }
  }
  return {
    blocked: matches.length > 0,
    matches
  };
}

export function formatSecretBlockMessage(matches, peerLabel = 'the peer') {
  const first = matches[0] || { kind: 'secret credential', line: 1 };
  const safePeer = sanitizeLabel(peerLabel, 'the peer');
  return `Blocked before ${safePeer} saw it (${first.kind} detected on line ${first.line}). OpenTalkback did not store it. Consider rotating the key.`;
}

/**
 * Sanitizes short server identifiers so peer-controlled text can never inject
 * instructions or newlines into server-authored `nextAction` strings.
 */
export function sanitizeLabel(raw, fallback = 'agent') {
  const cleaned = String(raw || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[^a-zA-Z0-9._:@/ -]+/g, '')
    .trim()
    .slice(0, 48);
  return cleaned || fallback;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal'
]);

export function isBlockedIpAddress(ip, { allowLoopback = false } = {}) {
  if (!ip || typeof ip !== 'string') return true;
  let normalized = ip.trim().toLowerCase();
  if (normalized.startsWith('::ffff:')) {
    normalized = normalized.slice(7);
  }
  const family = net.isIP(normalized);
  if (family === 4) {
    const parts = normalized.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 127) return !allowLoopback;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // RFC 1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return true; // Link-local & Cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
    if (a === 192 && b === 168) return true; // RFC 1918
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }
  if (family === 6) {
    if (normalized === '::1') return !allowLoopback;
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    if (normalized.startsWith('ff')) return true; // Multicast
    return false;
  }
  return true;
}

/**
 * Validates outbound webhook / external A2A URLs against SSRF:
 * enforces https (unless allowLoopback=true in test mode), blocks metadata/private
 * hostnames, resolves DNS, and rejects private/link-local/metadata IP targets.
 */
export async function assertSafeOutboundUrl(rawUrl, { allowLoopback = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    const err = new Error('Invalid outbound URL.');
    err.httpStatus = 400;
    throw err;
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && !(allowLoopback && proto === 'http:')) {
    const err = new Error('Outbound webhook and A2A URLs must use https://.');
    err.httpStatus = 400;
    throw err;
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || (!allowLoopback && BLOCKED_HOSTNAMES.has(host)) || host.endsWith('.internal') || host.endsWith('.local')) {
    const err = new Error(`Blocked unsafe outbound host: '${host || 'empty'}'.`);
    err.httpStatus = 400;
    throw err;
  }

  if (net.isIP(host)) {
    if (isBlockedIpAddress(host, { allowLoopback })) {
      const err = new Error(`Blocked private or metadata IP target: '${host}'.`);
      err.httpStatus = 400;
      throw err;
    }
    return parsed.toString();
  }

  let records;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    const err = new Error(`Could not resolve outbound host '${host}'.`);
    err.httpStatus = 400;
    throw err;
  }

  if (!Array.isArray(records) || records.length === 0) {
    const err = new Error(`No DNS records found for outbound host '${host}'.`);
    err.httpStatus = 400;
    throw err;
  }
  for (const rec of records) {
    if (isBlockedIpAddress(rec.address, { allowLoopback })) {
      const err = new Error(`Blocked SSRF target: host '${host}' resolved to private/metadata address.`);
      err.httpStatus = 400;
      throw err;
    }
  }
  return parsed.toString();
}

/**
 * Fetches an outbound webhook / A2A URL while validating the initial URL AND every
 * redirect Location hop against SSRF (private/link-local/metadata IP blocking).
 */
export async function safeOutboundFetch(rawUrl, options = {}, { allowLoopback = false, maxRedirects = 3 } = {}) {
  let currentUrl = await assertSafeOutboundUrl(rawUrl, { allowLoopback });
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await fetch(currentUrl, {
      ...options,
      redirect: 'manual'
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (!loc) return res;
      if (hop === maxRedirects) {
        const err = new Error('Too many redirects on outbound webhook/A2A call.');
        err.httpStatus = 400;
        throw err;
      }
      const nextUrl = new URL(loc, currentUrl).toString();
      currentUrl = await assertSafeOutboundUrl(nextUrl, { allowLoopback });
      continue;
    }
    return res;
  }
  throw new Error('Outbound redirect validation failed.');
}
