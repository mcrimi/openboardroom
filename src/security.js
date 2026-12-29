import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

/**
 * Generates an opaque, revocable per-agent Bearer token.
 * Only `tokenHash` (SHA-256) and `tokenPrefix` are persisted; `rawToken` is
 * displayed once in the signed-in UI and never stored or logged.
 */
export function isAgentBearerToken(rawToken) {
  if (typeof rawToken !== 'string') return false;
  const isTrimmableChar = (ch, code) => code <= 0x20 || code === 0x7f || /\s/.test(ch);
  let start = 0;
  let end = rawToken.length;
  while (start < end && isTrimmableChar(rawToken[start], rawToken.charCodeAt(start))) start += 1;
  while (end > start && isTrimmableChar(rawToken[end - 1], rawToken.charCodeAt(end - 1))) end -= 1;
  const token = rawToken.slice(start, end);
  return (
    token.startsWith('ot_tok_') ||
    token.startsWith('oc_tok_') ||
    token.startsWith('ob_tok_') ||
    token.startsWith('as_tok_')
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

const DB_URI_SOURCE = '(?<![A-Za-z0-9])(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?)(?:\\+[A-Za-z0-9_.-]+)?:\\/\\/[^\\s:@/]*:([^@\\s/]+)@[^\\s/]+';
const DB_URI_RE = new RegExp(DB_URI_SOURCE, 'gi');
const PLACEHOLDER_PASSWORDS = new Set([
  'password',
  'pass',
  'pwd',
  'secret',
  'changeme',
  'change_me',
  'example',
  'placeholder',
  'your_password',
  'your-password',
  'redacted',
  'none',
  'null',
  'dummy',
  'fake',
  'test',
  '***',
  'xxx',
  '...'
]);

function hasNonPlaceholderDbUriPassword(line) {
  if (typeof line !== 'string' || !line.includes('://')) return false;
  DB_URI_RE.lastIndex = 0;
  for (const match of line.matchAll(DB_URI_RE)) {
    const rawPw = match[1] || '';
    let decoded = rawPw;
    try {
      decoded = decodeURIComponent(rawPw);
    } catch {
      decoded = rawPw;
    }
    const trimmed = decoded.trim();
    if (!trimmed) continue;
    if (/^<[^<>]+>$/.test(trimmed)) continue;
    if (/^\$\{[^}]+\}$/.test(trimmed)) continue;
    if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) continue;
    if (PLACEHOLDER_PASSWORDS.has(trimmed.toLowerCase())) continue;
    return true;
  }
  return false;
}

const SECRET_PATTERNS = [
  { rule: 'anthropic_api_key', kind: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { rule: 'openai_api_key', kind: 'OpenAI / provider secret key', re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/ },
  { rule: 'stripe_restricted_key', kind: 'Stripe restricted live key', re: /\brk_live_[A-Za-z0-9_]{16,}\b/ },
  { rule: 'huggingface_token', kind: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { rule: 'sendgrid_key', kind: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b/ },
  { rule: 'gitlab_pat', kind: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/ },
  { rule: 'xai_api_key', kind: 'xAI API key', re: /\bxai-[A-Za-z0-9_-]{20,}\b/ },
  { rule: 'google_api_key', kind: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { rule: 'github_token', kind: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { rule: 'aws_access_key', kind: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { rule: 'langsmith_api_key', kind: 'LangSmith API key', re: /\blsv2_(?:pt|sk)_[A-Za-z0-9_]{16,}\b/ },
  { rule: 'slack_token', kind: 'Slack token', re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/ },
  { rule: 'opentalkback_bearer_token', kind: 'OpenTalkback bearer token', re: /\b(?:ot|oc|ob|as)_tok_[A-Za-z0-9_-]{16,}\b/ },
  { rule: 'pem_private_key', kind: 'PEM private key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i },
  { rule: 'database_uri_password', kind: 'Database URI with password', match: hasNonPlaceholderDbUriPassword }
];

function matchSecretPattern(text) {
  for (const pat of SECRET_PATTERNS) {
    if (pat.match ? pat.match(text) : pat.re.test(text)) {
      return pat;
    }
  }
  return null;
}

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
    const hit = matchSecretPattern(lines[i]);
    if (hit) {
      matches.push({ kind: hit.kind, line: i + 1 });
    }
  }
  return {
    blocked: matches.length > 0,
    matches
  };
}

/**
 * Recursively scans structured values (strings, arrays, plain object keys & values)
 * within bounded UTF-8 byte and depth budgets. Never echoes matched secret values.
 */
export function scanValueForSecrets(value, { maxBytes = 131072, maxDepth = 5 } = {}) {
  let remainingBytes = typeof maxBytes === 'number' && Number.isFinite(maxBytes) && maxBytes >= 0
    ? Math.floor(maxBytes)
    : 131072;
  const depthLimit = typeof maxDepth === 'number' && Number.isFinite(maxDepth) && maxDepth >= 0
    ? Math.floor(maxDepth)
    : 5;
  const seen = new WeakMap();

  const takeStringWithinBudget = (str) => {
    if (remainingBytes <= 0 || str.length === 0) return '';
    let candidate = str.length > remainingBytes ? str.slice(0, remainingBytes) : str;
    let byteLen = Buffer.byteLength(candidate, 'utf8');
    if (byteLen > remainingBytes) {
      candidate = Buffer.from(candidate, 'utf8').subarray(0, remainingBytes).toString('utf8');
      byteLen = Buffer.byteLength(candidate, 'utf8');
    }
    remainingBytes -= byteLen;
    return candidate;
  };

  const scanString = (str) => {
    const text = takeStringWithinBudget(str);
    if (!text) return null;
    const hit = matchSecretPattern(text);
    return hit ? { blocked: true, rule: hit.rule, label: hit.kind } : null;
  };

  const visit = (node, depth) => {
    if (remainingBytes <= 0 || depth > depthLimit || node === null || node === undefined) {
      return null;
    }
    if (typeof node === 'string') {
      return scanString(node);
    }
    if (typeof node !== 'object') {
      return null;
    }
    if (node instanceof Date || node instanceof RegExp) {
      return null;
    }
    if (node instanceof String) {
      try {
        return scanString(String.prototype.valueOf.call(node));
      } catch {
        return { blocked: true, rule: 'scan_error', label: 'Payload failed secret-scan serialization' };
      }
    }
    if (Buffer.isBuffer(node) || ArrayBuffer.isView(node)) {
      try {
        if (node.buffer?.detached) {
          return { blocked: true, rule: 'scan_error', label: 'Detached binary buffer could not be scanned' };
        }
        const sliceLen = Math.min(node.byteLength, remainingBytes);
        if (sliceLen <= 0) return null;
        const buf = Buffer.from(node.buffer, node.byteOffset, sliceLen);
        return scanString(buf.toString('utf8'));
      } catch {
        return { blocked: true, rule: 'scan_error', label: 'Payload failed secret-scan serialization' };
      }
    }
    if (node instanceof ArrayBuffer) {
      try {
        if (node.detached) {
          return { blocked: true, rule: 'scan_error', label: 'Detached binary buffer could not be scanned' };
        }
        const sliceLen = Math.min(node.byteLength, remainingBytes);
        if (sliceLen <= 0) return null;
        return scanString(Buffer.from(node, 0, sliceLen).toString('utf8'));
      } catch {
        return { blocked: true, rule: 'scan_error', label: 'Payload failed secret-scan serialization' };
      }
    }
    if (seen.has(node) && seen.get(node) <= depth) return null;
    seen.set(node, depth);

    if (typeof node.toJSON === 'function') {
      let jsonVal;
      try {
        jsonVal = node.toJSON();
      } catch {
        return { blocked: true, rule: 'scan_error', label: 'Payload failed secret-scan serialization' };
      }
      const jsonHit = visit(jsonVal, depth + 1);
      if (jsonHit) return jsonHit;
    }

    if (node instanceof Map) {
      for (const [k, v] of node.entries()) {
        if (remainingBytes <= 0) break;
        const keyHit = visit(k, depth + 1);
        if (keyHit) return keyHit;
        if (remainingBytes <= 0) break;
        const valHit = visit(v, depth + 1);
        if (valHit) return valHit;
      }
      return null;
    }

    if (node instanceof Set) {
      for (const v of node.values()) {
        if (remainingBytes <= 0) break;
        const valHit = visit(v, depth + 1);
        if (valHit) return valHit;
      }
      return null;
    }

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        if (remainingBytes <= 0) break;
        const hit = visit(node[i], depth + 1);
        if (hit) return hit;
      }
      return null;
    }

    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i += 1) {
      if (remainingBytes <= 0) break;
      const key = keys[i];
      const keyHit = scanString(key);
      if (keyHit) return keyHit;
      if (remainingBytes <= 0) break;
      const valHit = visit(node[key], depth + 1);
      if (valHit) return valHit;
    }
    return null;
  };

  return visit(value, 0) || { blocked: false };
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

function parseIpv6Hextets(ip) {
  if (typeof ip !== 'string' || !ip.includes(':') || ip.includes('%')) return null;
  let working = ip.trim().toLowerCase();
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const tail = working.slice(lastColon + 1);
    if (!net.isIPv4(tail)) return null;
    const octets = tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = working.split(':');
    if (groups.length !== 8) return null;
  }

  if (groups.length !== 8) return null;
  const hextets = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    const val = parseInt(g, 16);
    if (!Number.isInteger(val) || val < 0 || val > 0xffff) return null;
    hextets.push(val);
  }
  return hextets;
}

export function isBlockedIpAddress(ip, { allowLoopback = false } = {}) {
  if (!ip || typeof ip !== 'string') return true;
  let normalized = ip.trim().toLowerCase();
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.slice(1, -1);
  }
  if (!normalized || normalized.includes('%')) return true;
  normalized = normalized.replace(/\.+$/, '');
  if (!normalized) return true;

  if (net.isIPv4(normalized)) {
    const parts = normalized.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b, c] = parts;
    if (a === 127) return !allowLoopback;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // RFC 1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return true; // Link-local & Cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
    if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments 192.0.0.0/24
    if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1 192.0.2.0/24
    if (a === 192 && b === 168) return true; // RFC 1918
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking 198.18.0.0/15
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2 198.51.100.0/24
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3 203.0.113.0/24
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  if (normalized.includes(':')) {
    const h = parseIpv6Hextets(normalized);
    if (!h) return true; // Fail closed on unparseable IPv6
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1) {
      return !allowLoopback; // ::1
    }
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
      return (h[6] >> 8) === 127 ? !allowLoopback : true; // ::ffff:0:0/96
    }
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
      return true; // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    }
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return true; // ::/96 (unspecified and IPv4-compatible)
    }
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return true; // NAT64 64:ff9b::/96
    }
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) {
      return true; // Local-use NAT64 64:ff9b:1::/48 (RFC 8215)
    }
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) {
      return true; // Discard-only 100::/64 (RFC 6666)
    }
    if (h[0] === 0x2001 && h[1] === 0x0000) return true; // Teredo 2001:0000::/32
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // Documentation 2001:db8::/32 (RFC 3849)
    if (h[0] === 0x2002) return true; // 6to4 2002::/16
    if ((h[0] & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((h[0] & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
    if ((h[0] & 0xffc0) === 0xfec0) return true; // Site-local fec0::/10
    if ((h[0] & 0xff00) === 0xff00) return true; // Multicast ff00::/8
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

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host || host.includes('%') || (!allowLoopback && BLOCKED_HOSTNAMES.has(host)) || host.endsWith('.internal') || host.endsWith('.local')) {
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
  let currentOptions = {
    ...options,
    signal: options.signal ?? AbortSignal.timeout(15000)
  };
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await fetch(currentUrl, {
      ...currentOptions,
      redirect: 'manual'
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (!loc) return res;
      res.body?.cancel?.().catch(() => {});
      if (hop === maxRedirects) {
        const err = new Error('Too many redirects on outbound webhook/A2A call.');
        err.httpStatus = 400;
        throw err;
      }
      let nextUrl;
      try {
        nextUrl = new URL(loc, currentUrl).toString();
      } catch {
        const err = new Error('Invalid redirect Location URL.');
        err.httpStatus = 400;
        throw err;
      }
      const validatedNextUrl = await assertSafeOutboundUrl(nextUrl, { allowLoopback });
      const prevOrigin = new URL(currentUrl).origin;
      const nextOrigin = new URL(validatedNextUrl).origin;
      const nextHeaders = new Headers(currentOptions.headers);
      let headersChanged = false;
      if (prevOrigin !== nextOrigin) {
        for (const h of [
          'authorization',
          'proxy-authorization',
          'cookie',
          'x-api-key',
          'x-a2a-notification-token',
          'x-switchboard-signature-256',
          'webhook-signature'
        ]) {
          if (nextHeaders.has(h)) {
            nextHeaders.delete(h);
            headersChanged = true;
          }
        }
      }
      const currentMethod = String(currentOptions.method || 'GET').toUpperCase();
      const shouldSwitchToGet = (
        (res.status === 303 && currentMethod !== 'GET' && currentMethod !== 'HEAD') ||
        ((res.status === 301 || res.status === 302) && currentMethod === 'POST')
      );
      if (shouldSwitchToGet) {
        currentOptions = { ...currentOptions, method: 'GET' };
        delete currentOptions.body;
        for (const h of ['content-type', 'content-length', 'content-encoding', 'content-language', 'transfer-encoding']) {
          if (nextHeaders.has(h)) {
            nextHeaders.delete(h);
            headersChanged = true;
          }
        }
      }
      if (headersChanged) {
        currentOptions = { ...currentOptions, headers: nextHeaders };
      }
      currentUrl = validatedNextUrl;
      continue;
    }
    return res;
  }
  throw new Error('Outbound redirect validation failed.');
}

/**
 * Streams a Fetch Response body as UTF-8 text while enforcing a strict max byte limit.
 */
export async function readTextWithLimit(response, maxBytes) {
  if (typeof maxBytes !== 'number' || !Number.isFinite(maxBytes) || maxBytes < 0) {
    throw new RangeError('maxBytes must be a finite non-negative number.');
  }
  const makeOverflowError = () => {
    const err = new Error(`Response body exceeds ${maxBytes} bytes limit.`);
    err.code = 'RESPONSE_TOO_LARGE';
    err.httpStatus = 502;
    return err;
  };
  const contentLength = response?.headers?.get?.('content-length');
  if (typeof contentLength === 'string' && /^\d+$/.test(contentLength.trim())) {
    if (Number(contentLength.trim()) > maxBytes) {
      response.body?.cancel?.().catch(() => {});
      throw makeOverflowError();
    }
  }
  if (!response?.body?.getReader) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw makeOverflowError();
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const buf = Buffer.isBuffer(value)
        ? value
        : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      total += buf.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw makeOverflowError();
      }
      chunks.push(buf);
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

/**
 * Atomically writes a JSON file with 0o600 permissions, refusing to overwrite symlinks or non-files.
 */
export function writePrivateJsonAtomic(filePath, data, { space } = {}) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new TypeError('filePath must be a non-empty string.');
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      const err = new Error(`Refusing to overwrite non-regular file or symlink: '${filePath}'.`);
      err.code = 'E_UNSAFE_PATH';
      throw err;
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`;
  let fd = null;
  let created = false;
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o600);
    created = true;
    const serialized = JSON.stringify(data, null, space);
    if (serialized === undefined) {
      throw new TypeError('data must be JSON-serializable.');
    }
    fs.writeFileSync(fd, serialized, 'utf8');
    fs.fchmodSync(fd, 0o600);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, filePath);
    created = false;
  } catch (err) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
    if (created) {
      try { fs.unlinkSync(tmpPath); } catch {}
    }
    throw err;
  }
}
