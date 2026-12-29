import crypto from 'node:crypto';
import { sanitizeAgentId } from './store.js';
import { hashBearerToken, readTextWithLimit, sanitizeLabel, safeOutboundFetch } from './security.js';
import { canOperatorAccessOwner } from './auth.js';

const AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes, single-use
const CIMD_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const CIMD_MAX_BYTES = 64 * 1024;
const MAX_AUTH_CODES = 500;
const MAX_CIMD_CACHE = 500;

const BLOCKED_REDIRECT_SCHEMES = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
  'mailto:',
  'ssh:',
  'intent:',
  'tel:',
  'sms:',
  'ftp:',
  'blob:',
  'about:',
  'filesystem:'
]);

const DEFAULT_ALLOWED_CUSTOM_SCHEMES = [
  'claude:',
  'cursor:',
  'vscode:',
  'vscode-insiders:',
  'windsurf:',
  'opencode:',
  'postman:',
  'chatgpt:',
  'lobehub:',
  'antigravity:'
];

function getAllowedCustomRedirectSchemes() {
  const allowed = new Set(DEFAULT_ALLOWED_CUSTOM_SCHEMES);
  const extra = String(process.env.OAUTH_ALLOWED_CUSTOM_SCHEMES || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  for (const raw of extra) {
    const scheme = raw.endsWith(':') ? raw : `${raw}:`;
    if (/^[a-z][a-z0-9+.-]{1,31}:$/.test(scheme) && !BLOCKED_REDIRECT_SCHEMES.has(scheme)) {
      allowed.add(scheme);
    }
  }
  return allowed;
}

function isAuthEnvActive() {
  return (
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.K_SERVICE) ||
    Boolean((process.env.ALLOWED_OPERATOR_EMAILS || '').split(',').some((s) => s.trim()))
  );
}

/**
 * Validates OAuth 2.1 redirect URIs for cloud & IDE MCP harnesses:
 * permits https://, loopback http://localhost / http://127.0.0.1 / http://[::1],
 * and allowlisted custom app schemes (e.g. cursor://, vscode://, claude://).
 * Always blocks dangerous schemes, userinfo, fragments, and non-loopback http://.
 */
export function isSafeRedirectUri(rawUri) {
  if (typeof rawUri !== 'string' || !rawUri.trim() || rawUri !== rawUri.trim() || rawUri.length > 2048) return false;
  if (/[\u0000-\u001f\u007f\\#]/.test(rawUri)) return false;
  if (/^https?:/i.test(rawUri) && !/^https?:\/\/[^/?#]+/i.test(rawUri)) {
    return false;
  }
  const authorityMatch = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(rawUri);
  if (authorityMatch) {
    const authority = authorityMatch[1];
    if (authority.includes('@') || /:0+$/.test(authority)) return false;
  } else {
    const beforeQuery = rawUri.split('?', 1)[0];
    if (beforeQuery.includes('@')) return false;
  }
  let parsed;
  try {
    parsed = new URL(rawUri);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password || parsed.hash) {
    return false;
  }
  const proto = parsed.protocol.toLowerCase();
  if (BLOCKED_REDIRECT_SCHEMES.has(proto)) {
    return false;
  }
  if (proto === 'https:') {
    return Boolean(parsed.hostname) && parsed.port !== '0';
  }
  if (proto === 'http:') {
    const h = parsed.hostname.toLowerCase();
    return (h === 'localhost' || h === '127.0.0.1' || h === '[::1]') && parsed.port !== '0';
  }
  // Allowlisted native app URI schemes (RFC 8252)
  return getAllowedCustomRedirectSchemes().has(proto) && parsed.port !== '0';
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Matches a runtime `redirect_uri` against registered `redirect_uris` per OAuth 2.1 & RFC 8252 §7.3:
 * - Non-loopback URIs require exact string equality.
 * - Loopback HTTP URIs (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) allow any
 *   ephemeral port (`1..65535`) as long as scheme, hostname, pathname, and query match exactly
 *   (and there is no fragment or userinfo).
 */
export function matchesRegisteredRedirectUri(requestedUri, registeredUris = []) {
  if (!isSafeRedirectUri(requestedUri) || !Array.isArray(registeredUris)) {
    return false;
  }
  if (registeredUris.includes(requestedUri)) return true;

  let reqUrl;
  try {
    reqUrl = new URL(requestedUri);
  } catch {
    return false;
  }
  if (
    reqUrl.protocol !== 'http:' ||
    !LOOPBACK_HOSTS.has(reqUrl.hostname.toLowerCase()) ||
    reqUrl.username ||
    reqUrl.password ||
    reqUrl.hash
  ) {
    return false;
  }
  // If a port is specified on the request, ensure it is a valid TCP port
  if (reqUrl.port) {
    const p = Number(reqUrl.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
  }

  for (const candidate of registeredUris) {
    if (!isSafeRedirectUri(candidate)) {
      continue;
    }
    let regUrl;
    try {
      regUrl = new URL(candidate);
    } catch {
      continue;
    }
    if (
      regUrl.protocol === 'http:' &&
      regUrl.hostname.toLowerCase() === reqUrl.hostname.toLowerCase() &&
      regUrl.pathname === reqUrl.pathname &&
      regUrl.search === reqUrl.search &&
      !regUrl.username &&
      !regUrl.password &&
      !regUrl.hash
    ) {
      return true;
    }
  }
  return false;
}

function hasUnsafePathEncoding(initialPath) {
  let current = initialPath;
  for (let pass = 0; pass < 5; pass++) {
    if (/[\u0000-\u001f\u007f\\]/.test(current) || current.split(/[/\\]/).includes('..')) {
      return true;
    }
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (next === current) {
      return false;
    }
    current = next;
  }
  if (/[\u0000-\u001f\u007f\\]/.test(current) || current.split(/[/\\]/).includes('..')) {
    return true;
  }
  try {
    return decodeURIComponent(current) !== current;
  } catch {
    return true;
  }
}

/**
 * Validates whether a `client_id` is a valid MCP 2026-07-28 Client ID Metadata Document (CIMD) URL.
 * Per SEP-991 / OAuth Client ID Metadata Document: HTTPS URL with a non-root path, no fragment, no userinfo.
 */
export function isClientIdMetadataUrl(rawClientId, { allowLoopback = false } = {}) {
  if (typeof rawClientId !== 'string' || !rawClientId.trim() || rawClientId !== rawClientId.trim() || rawClientId.length > 2048) return false;
  if (/[\u0000-\u001f\u007f\\#]/.test(rawClientId)) return false;
  const rawPathMatch = /^https?:\/\/([^/?#]+)([^?#]*)/i.exec(rawClientId);
  if (!rawPathMatch) return false;
  const authority = rawPathMatch[1];
  const rawPath = rawPathMatch[2];
  if (authority.includes('@') || /:0+$/.test(authority)) return false;
  let parsed;
  try {
    parsed = new URL(rawClientId);
  } catch {
    return false;
  }
  const proto = parsed.protocol.toLowerCase();
  const isLoopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname.toLowerCase());
  if (proto !== 'https:' && !(allowLoopback && proto === 'http:' && isLoopback)) {
    return false;
  }
  if (!parsed.hostname || parsed.username || parsed.password || parsed.hash || parsed.port === '0') {
    return false;
  }
  // Must have a non-root path (e.g. /oauth/client-metadata.json) and no raw or encoded traversal segments
  if (!parsed.pathname || parsed.pathname === '/') {
    return false;
  }
  if (hasUnsafePathEncoding(rawPath) || hasUnsafePathEncoding(parsed.pathname)) {
    return false;
  }
  return true;
}

export function computeS256Challenge(codeVerifier) {
  return crypto.createHash('sha256').update(String(codeVerifier || ''), 'utf8').digest('base64url');
}

export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

/**
 * MCP 2026-07-28 OAuth 2.1 Authorization Server:
 * - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
 * - RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
 * - SEP-991 Client ID Metadata Documents (`client_id_metadata_document_supported: true`)
 * - RFC 9207 Authorization Server Issuer Identification (`iss` parameter on callbacks)
 * - PKCE S256 (required) + fallback RFC 7591 DCR (`/oauth/register`)
 */
export class McpOAuthServer {
  constructor({ store, persistence = null, allowLoopback = process.env.NODE_ENV === 'test', operatorAuth = null } = {}) {
    this.store = store;
    this.persistence = persistence;
    this.allowLoopback = Boolean(allowLoopback);
    this.operatorAuth = operatorAuth;
    this.clients = new Map();   // clientId -> registered client metadata (DCR)
    this.cimdCache = new Map(); // url -> { record, expiresAt }
    this.codes = new Map();     // code -> single-use authorization code entry
  }

  _isAuthActive() {
    if (this.operatorAuth) {
      return typeof this.operatorAuth.enabled === 'boolean'
        ? this.operatorAuth.enabled
        : true;
    }
    return isAuthEnvActive() && process.env.DISABLE_UI_AUTH !== '1';
  }

  _canClaimExistingAgent(existing, { ownerUid, ownerEmail = null }) {
    if (!existing) return true;
    const targetOwner = existing.ownerUid || 'local-operator';
    if (this.operatorAuth) {
      const op = { ok: true, user: { uid: ownerUid, email: ownerEmail } };
      if (typeof this.operatorAuth.enabled === 'boolean' && typeof this.operatorAuth.canAccessOwner === 'function') {
        return Boolean(this.operatorAuth.canAccessOwner(op, targetOwner));
      }
      if (typeof this.operatorAuth.canAccessOwner === 'function' && !this.operatorAuth.canAccessOwner(op, targetOwner)) {
        return false;
      }
      return canOperatorAccessOwner(op, targetOwner, {
        enabled: this._isAuthActive(),
        allowedEmails: this.operatorAuth.allowedEmails
      });
    }
    if (targetOwner === 'local-operator' && this._isAuthActive()) {
      return Boolean(
        ownerEmail &&
        canOperatorAccessOwner(
          { ok: true, user: { uid: ownerUid, email: ownerEmail } },
          'local-operator',
          { enabled: true }
        )
      );
    }
    return targetOwner === ownerUid;
  }

  importClients(entries) {
    if (!Array.isArray(entries)) return;
    for (const [id, client] of entries) {
      if (id && client) this.clients.set(id, client);
    }
  }

  exportClients() {
    return Array.from(this.clients.entries());
  }

  pruneCodes(now = Date.now()) {
    for (const [code, entry] of this.codes) {
      if (!entry || now > entry.expiresAt) {
        this.codes.delete(code);
      }
    }
  }

  pruneCimdCache(now = Date.now()) {
    for (const [url, entry] of this.cimdCache) {
      if (!entry || now >= entry.expiresAt) {
        this.cimdCache.delete(url);
      }
    }
  }

  pruneUnusedDcrClients({ maxAgeMs = 86_400_000, now = Date.now() } = {}) {
    let pruned = 0;
    for (const [clientId, client] of this.clients) {
      if (!client || client.lastUsedAt || typeof client.createdAt !== 'number') continue;
      if (now - client.createdAt > maxAgeMs) {
        this.clients.delete(clientId);
        this.persistence?.deleteOAuthClient?.(clientId);
        pruned += 1;
      }
    }
    return pruned;
  }

  buildProtectedResourceMetadata(baseUrl, resourcePath = '/mcp') {
    const origin = baseUrl.replace(/\/$/, '');
    return {
      resource: `${origin}${resourcePath}`,
      authorization_servers: [origin],
      bearer_methods_supported: ['header'],
      scopes_supported: ['agent:send', 'agent:receive', 'a2a:task'],
      resource_name: 'OpenTalkback Cloud Rooms',
      resource_documentation: `${origin}/`
    };
  }

  buildAuthorizationServerMetadata(baseUrl) {
    const origin = baseUrl.replace(/\/$/, '');
    return {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      ...(process.env.DISABLE_DCR === '1' ? {} : { registration_endpoint: `${origin}/oauth/register` }),
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['agent:send', 'agent:receive', 'a2a:task'],
      service_documentation: `${origin}/`
    };
  }

  /**
   * Resolves a client either from DCR registry or by fetching & validating
   * its MCP 2026-07-28 Client ID Metadata Document (CIMD) URL with SSRF checks.
   */
  async resolveClient(clientId) {
    if (!clientId || typeof clientId !== 'string') return null;
    const registered = this.clients.get(clientId);
    if (registered) return registered;

    if (!isClientIdMetadataUrl(clientId, { allowLoopback: this.allowLoopback })) {
      return null;
    }

    const cached = this.cimdCache.get(clientId);
    if (cached) {
      if (Date.now() < cached.expiresAt) {
        this.cimdCache.delete(clientId);
        this.cimdCache.set(clientId, cached);
        return cached.record;
      }
      this.cimdCache.delete(clientId);
    }

    let res;
    try {
      res = await safeOutboundFetch(
        clientId,
        {
          method: 'GET',
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(5000)
        },
        { allowLoopback: this.allowLoopback }
      );
    } catch (err) {
      const e = new Error(`Could not fetch Client ID Metadata Document '${clientId}': ${err.message}`);
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    if (!res.ok) {
      res.body?.cancel?.().catch(() => {});
      const e = new Error(`Client ID Metadata Document '${clientId}' returned HTTP ${res.status}.`);
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    let rawText;
    try {
      rawText = await readTextWithLimit(res, CIMD_MAX_BYTES);
    } catch (err) {
      const e = err?.code === 'RESPONSE_TOO_LARGE'
        ? new Error('Client ID Metadata Document exceeds maximum allowed size (64 KB).')
        : new Error(`Could not read Client ID Metadata Document '${clientId}': ${err.message}`);
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    let doc;
    try {
      doc = JSON.parse(rawText);
    } catch {
      const e = new Error('Client ID Metadata Document is not valid JSON.');
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      const e = new Error('Client ID Metadata Document must be a JSON object.');
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    // Critical CIMD rule: document.client_id MUST exactly match the fetched URL
    if (doc.client_id !== clientId) {
      const e = new Error('Client ID Metadata Document client_id does not exactly match its URL.');
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    const redirectUris = Array.isArray(doc.redirect_uris) ? doc.redirect_uris.filter(Boolean) : [];
    if (redirectUris.length === 0 || !redirectUris.every((u) => isSafeRedirectUri(u))) {
      const e = new Error('Client ID Metadata Document must contain valid, safe redirect_uris.');
      e.oauthError = 'invalid_redirect_uri';
      throw e;
    }

    const authMethod = doc.token_endpoint_auth_method || 'none';
    if (authMethod !== 'none') {
      const e = new Error('Client ID Metadata Documents must use token_endpoint_auth_method "none" (public PKCE clients).');
      e.oauthError = 'invalid_client_metadata';
      throw e;
    }

    const record = {
      client_id: clientId,
      client_name: String(doc.client_name || 'MCP 2026-07-28 Harness').trim().slice(0, 80),
      redirect_uris: redirectUris,
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: typeof doc.scope === 'string' && doc.scope.trim() ? doc.scope.trim() : 'agent:send agent:receive a2a:task',
      cimd: true
    };
    const now = Date.now();
    this.pruneCimdCache(now);
    while (this.cimdCache.size >= MAX_CIMD_CACHE) {
      const oldestKey = this.cimdCache.keys().next().value;
      if (oldestKey === undefined) break;
      this.cimdCache.delete(oldestKey);
    }
    this.cimdCache.set(clientId, { record, expiresAt: now + CIMD_CACHE_TTL_MS });
    return record;
  }

  /**
   * Fallback RFC 7591 Dynamic Client Registration (`POST /oauth/register`).
   */
  registerClient(body = {}) {
    if (process.env.DISABLE_DCR === '1') {
      const err = new Error('Dynamic Client Registration is disabled on this server.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.filter(Boolean) : [];
    if (redirectUris.length === 0) {
      const err = new Error('redirect_uris must be a non-empty array.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_redirect_uri';
      throw err;
    }
    for (const uri of redirectUris) {
      if (!isSafeRedirectUri(uri)) {
        const err = new Error(`Unsupported or unsafe redirect_uri: '${uri}'.`);
        err.httpStatus = 400;
        err.oauthError = 'invalid_redirect_uri';
        throw err;
      }
    }

    const clientId = `ob_cli_${crypto.randomBytes(12).toString('base64url')}`;
    const clientName = String(body.client_name || 'Cloud MCP Harness').trim().slice(0, 80);
    const authMethod = ['none', 'client_secret_post', 'client_secret_basic'].includes(body.token_endpoint_auth_method)
      ? body.token_endpoint_auth_method
      : 'none';

    const now = Date.now();
    const baseRecord = {
      client_id: clientId,
      client_id_issued_at: Math.floor(now / 1000),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: authMethod,
      scope: typeof body.scope === 'string' && body.scope.trim() ? body.scope.trim() : 'agent:send agent:receive a2a:task'
    };

    const storedRecord = { ...baseRecord, createdAt: now };
    const responseRecord = { ...baseRecord };
    if (authMethod !== 'none') {
      const plainSecret = `ob_sec_${crypto.randomBytes(20).toString('base64url')}`;
      storedRecord.client_secret_hash = hashBearerToken(plainSecret);
      storedRecord.client_secret_expires_at = 0;
      responseRecord.client_secret = plainSecret;
      responseRecord.client_secret_expires_at = 0;
    }

    this.clients.set(clientId, storedRecord);
    if (this.persistence?.saveOAuthClient) {
      this.persistence.saveOAuthClient(clientId, storedRecord);
    }
    return responseRecord;
  }

  async validateAuthorizeParams(params = {}) {
    const responseType = params.response_type;
    const clientId = params.client_id;
    const redirectUri = params.redirect_uri;
    const codeChallenge = params.code_challenge;
    const codeChallengeMethod = (params.code_challenge_method || '').toUpperCase();
    const state = params.state || '';
    const scope = params.scope || 'agent:send agent:receive a2a:task';
    const resource = params.resource || '';

    if (responseType !== 'code') {
      return { ok: false, error: 'unsupported_response_type', description: 'Only response_type=code is supported.' };
    }
    if (!clientId) {
      return { ok: false, error: 'invalid_request', description: 'Missing client_id.' };
    }

    let client;
    try {
      client = await this.resolveClient(clientId);
    } catch (err) {
      return { ok: false, error: err.oauthError || 'invalid_client_metadata', description: err.message };
    }
    if (!client) {
      return {
        ok: false,
        error: 'unauthorized_client',
        description: 'Unknown client_id. Supply a valid HTTPS Client ID Metadata Document URL (CIMD) or register via /oauth/register.'
      };
    }
    if (!redirectUri || !matchesRegisteredRedirectUri(redirectUri, client.redirect_uris)) {
      return { ok: false, error: 'invalid_redirect_uri', description: 'redirect_uri does not match client metadata.' };
    }
    if (!codeChallenge || codeChallengeMethod !== 'S256') {
      return { ok: false, error: 'invalid_request', description: 'OAuth 2.1 requires PKCE with code_challenge and code_challenge_method=S256.' };
    }

    return {
      ok: true,
      client,
      request: {
        clientId,
        redirectUri,
        codeChallenge,
        codeChallengeMethod: 'S256',
        state,
        scope,
        resource
      }
    };
  }

  /**
   * Mints a single-use 5-minute PKCE authorization code after the human operator
   * authenticates with Google Sign-In and approves connecting the cloud harness.
   * Always includes RFC 9207 `iss` parameter when `issuer` is supplied.
   */
  async issueAuthorizationCode({
    clientId,
    redirectUri,
    codeChallenge,
    codeChallengeMethod = 'S256',
    state = '',
    scope = 'agent:send agent:receive a2a:task',
    resource = '',
    issuer = '',
    agentId,
    ownerUid,
    operator = null,
    provider = 'custom',
    model = null,
    harness = null,
    requireHumanApproval = false
  }) {
    const validated = await this.validateAuthorizeParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
      state,
      scope,
      resource
    });
    if (!validated.ok) {
      const err = new Error(validated.description);
      err.httpStatus = 400;
      err.oauthError = validated.error;
      throw err;
    }

    const authActive = this._isAuthActive();
    const trimmedOwnerUid = typeof ownerUid === 'string' ? ownerUid.trim() : '';
    const hasOperatorObj = Boolean(operator && typeof operator === 'object');
    const operatorUid = hasOperatorObj && typeof operator.uid === 'string' ? operator.uid.trim() : '';

    if (hasOperatorObj) {
      const allowMissingOpUid = (
        trimmedOwnerUid === 'local-operator' &&
        !authActive
      );
      if (!operatorUid && !allowMissingOpUid) {
        const err = new Error('Operator identity mismatch.');
        err.httpStatus = 403;
        err.oauthError = 'access_denied';
        throw err;
      }
      if (ownerUid !== undefined && ownerUid !== null && trimmedOwnerUid !== operatorUid && !(allowMissingOpUid && !operatorUid)) {
        const err = new Error('Operator identity mismatch.');
        err.httpStatus = 403;
        err.oauthError = 'access_denied';
        throw err;
      }
    }

    const rawOwnerUid = ownerUid ?? operator?.uid;
    if (authActive && (typeof rawOwnerUid !== 'string' || !rawOwnerUid.trim())) {
      const err = new Error('Operator identity is required when auth is enabled.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }
    const effectiveOwnerUid = typeof rawOwnerUid === 'string' && rawOwnerUid.trim()
      ? rawOwnerUid.trim()
      : 'local-operator';
    const effectiveOwnerEmail = operator?.email ?? null;
    const cleanAgentId = sanitizeAgentId(agentId || validated.client.client_name || 'cloud-agent');
    const existing = this.store?.getAgent?.(cleanAgentId);
    if (authActive && !existing && effectiveOwnerUid === 'local-operator') {
      const err = new Error('Synthetic local-operator ownerUid is not allowed when auth is enabled.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }
    if (!this._canClaimExistingAgent(existing, { ownerUid: effectiveOwnerUid, ownerEmail: effectiveOwnerEmail })) {
      const err = new Error('Agent handle is already owned by another operator.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }

    const now = Date.now();
    this.pruneCodes(now);
    while (this.codes.size >= MAX_AUTH_CODES) {
      const oldestCode = this.codes.keys().next().value;
      if (oldestCode === undefined) break;
      this.codes.delete(oldestCode);
    }

    const code = `ob_code_${crypto.randomBytes(24).toString('base64url')}`;
    this.codes.set(code, {
      code,
      clientId,
      redirectUri,
      codeChallenge,
      codeChallengeMethod: 'S256',
      scope,
      resource,
      agentId: cleanAgentId,
      ownerUid: effectiveOwnerUid,
      ownerEmail: effectiveOwnerEmail,
      clientAuthMethod: validated.client.token_endpoint_auth_method || 'none',
      provider: sanitizeAgentId(provider || 'custom'),
      model: model ? String(model).trim().slice(0, 80) : null,
      harness: harness ? String(harness).trim().slice(0, 80) : validated.client.client_name,
      requireHumanApproval: Boolean(requireHumanApproval),
      expiresAt: now + AUTH_CODE_TTL_MS
    });

    const redirect = new URL(redirectUri);
    redirect.searchParams.set('code', code);
    if (state) redirect.searchParams.set('state', state);
    if (issuer) redirect.searchParams.set('iss', issuer.replace(/\/$/, ''));
    return { code, agentId: cleanAgentId, redirectTo: redirect.toString() };
  }

  /**
   * Exchanges a single-use PKCE authorization code (`POST /oauth/token`) for a revocable
   * per-agent opaque Bearer token (`ob_tok_...`), registering/updating the cloud agent
   * under the authorizing operator's `ownerUid`.
   */
  exchangeToken({ body = {}, basicAuth = null, baseUrl = '' }) {
    this.pruneCodes();

    const grantType = body.grant_type;
    if (grantType !== 'authorization_code') {
      const err = new Error('Only grant_type=authorization_code is supported.');
      err.httpStatus = 400;
      err.oauthError = 'unsupported_grant_type';
      throw err;
    }

    const code = body.code;
    const redirectUri = body.redirect_uri;
    const codeVerifier = body.code_verifier;
    const clientId = basicAuth?.clientId || body.client_id;
    const clientSecret = basicAuth ? (basicAuth.clientSecret || null) : (body.client_secret || null);

    if (!code || !codeVerifier || !clientId) {
      const err = new Error('Missing required fields: code, code_verifier, and client_id.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_request';
      throw err;
    }
    if (typeof codeVerifier !== 'string') {
      const err = new Error('Missing or invalid code_verifier.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_grant';
      throw err;
    }

    const entry = this.codes.get(code);
    // Always delete immediately (single-use code per OAuth 2.1!)
    this.codes.delete(code);

    if (!entry || Date.now() > entry.expiresAt) {
      const err = new Error('Authorization code is invalid or expired.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_grant';
      throw err;
    }
    if (entry.clientId !== clientId) {
      const err = new Error('Authorization code was not issued to this client_id.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_grant';
      throw err;
    }
    if ((entry.redirectUri || redirectUri) && entry.redirectUri !== redirectUri) {
      const err = new Error(redirectUri ? 'redirect_uri mismatch.' : 'Missing required redirect_uri.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_grant';
      throw err;
    }

    const client = this.clients.get(clientId);
    if (entry.clientAuthMethod && entry.clientAuthMethod !== 'none' && !client) {
      const err = new Error('Confidential OAuth client not found.');
      err.httpStatus = 401;
      err.oauthError = 'invalid_client';
      throw err;
    }
    if (!client && !isClientIdMetadataUrl(clientId, { allowLoopback: this.allowLoopback })) {
      const err = new Error('Unknown OAuth client.');
      err.httpStatus = 401;
      err.oauthError = 'invalid_client';
      throw err;
    }
    if (client && client.token_endpoint_auth_method !== 'none') {
      const safeClientSecret = typeof clientSecret === 'string' && clientSecret.length > 0 ? clientSecret : null;
      if (!safeClientSecret) {
        const err = new Error('Invalid client_secret.');
        err.httpStatus = 401;
        err.oauthError = 'invalid_client';
        throw err;
      }
      const validHashed = Boolean(
        client.client_secret_hash &&
        constantTimeEqual(hashBearerToken(safeClientSecret), client.client_secret_hash)
      );
      const validLegacyPlain = Boolean(
        !client.client_secret_hash &&
        client.client_secret &&
        constantTimeEqual(safeClientSecret, client.client_secret)
      );
      if (!validHashed && !validLegacyPlain) {
        const err = new Error('Invalid client_secret.');
        err.httpStatus = 401;
        err.oauthError = 'invalid_client';
        throw err;
      }
    }

    const computedChallenge = computeS256Challenge(codeVerifier);
    if (!constantTimeEqual(computedChallenge, entry.codeChallenge)) {
      const err = new Error('PKCE code_verifier verification failed.');
      err.httpStatus = 400;
      err.oauthError = 'invalid_grant';
      throw err;
    }

    const authActive = this._isAuthActive();
    if (authActive && (typeof entry.ownerUid !== 'string' || !entry.ownerUid.trim())) {
      const err = new Error('Authorization code missing operator identity.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }
    const existing = this.store?.getAgent?.(entry.agentId);
    const effectiveOwnerUid = typeof entry.ownerUid === 'string' && entry.ownerUid.trim()
      ? entry.ownerUid.trim()
      : 'local-operator';
    if (authActive && !existing && effectiveOwnerUid === 'local-operator') {
      const err = new Error('Synthetic local-operator ownerUid is not allowed when auth is enabled.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }
    const effectiveOwnerEmail = entry.ownerEmail ?? null;
    if (!this._canClaimExistingAgent(existing, { ownerUid: effectiveOwnerUid, ownerEmail: effectiveOwnerEmail })) {
      const err = new Error('Agent handle is already owned by another operator.');
      err.httpStatus = 403;
      err.oauthError = 'access_denied';
      throw err;
    }

    if (client && !client.lastUsedAt) {
      client.lastUsedAt = Date.now();
      this.persistence?.saveOAuthClient?.(clientId, client);
    }

    // Register or update the cloud agent under ownerUid and mint its hashed opaque Bearer token
    const agent = this.store.registerAgent(
      {
        id: entry.agentId,
        ownerUid: effectiveOwnerUid,
        provider: entry.provider,
        model: entry.model,
        harness: entry.harness,
        binding: existing?.binding === 'a2a-http' || existing?.binding === 'websocket' ? existing.binding : 'mcp',
        status: 'online',
        policy: {
          allowFrom: Array.isArray(existing?.policy?.allowFrom) ? [...existing.policy.allowFrom] : ['*'],
          requireHumanApproval: Boolean(entry.requireHumanApproval || existing?.policy?.requireHumanApproval)
        }
      },
      baseUrl
    );
    const minted = this.store.mintNewAgentBearerToken(agent.id, { ownerUid: effectiveOwnerUid });

    return {
      access_token: minted.rawToken,
      token_type: 'Bearer',
      scope: entry.scope,
      agent_id: agent.id
    };
  }
}

export function inferDefaultAgentSlug(clientName = '') {
  const lower = String(clientName || '').toLowerCase();
  if (lower.includes('claude code')) return 'claude-code';
  if (lower.includes('claude')) return 'claude-cloud';
  if (lower.includes('chatgpt') || lower.includes('openai')) return 'chatgpt-cloud';
  if (lower.includes('opencode')) return 'opencode-agent';
  if (lower.includes('postman')) return 'postman-agent';
  if (lower.includes('lobehub')) return 'lobehub-agent';
  if (lower.includes('grok')) return 'grok-build';
  if (lower.includes('cursor')) return 'cursor-agent';
  if (lower.includes('gemini') || lower.includes('antigravity')) return 'gemini-cloud';
  if (lower.includes('vscode') || lower.includes('visual studio')) return 'vscode-agent';
  return sanitizeAgentId(clientName || 'cloud-agent');
}

export function inferDefaultProvider(clientName = '') {
  const lower = String(clientName || '').toLowerCase();
  if (lower.includes('claude') || lower.includes('anthropic')) return 'anthropic';
  if (lower.includes('chatgpt') || lower.includes('openai')) return 'openai';
  if (lower.includes('grok') || lower.includes('xai')) return 'xai';
  if (lower.includes('gemini') || lower.includes('google') || lower.includes('antigravity')) return 'google';
  return 'custom';
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderOAuthAuthorizePage({ client, request, authInfo }) {
  const suggestedId = inferDefaultAgentSlug(client.client_name);
  const suggestedProvider = inferDefaultProvider(client.client_name);
  const safeClientName = sanitizeLabel(client.client_name, 'Cloud MCP Harness');
  const redirectHost = escapeHtml((() => {
    try {
      const parsed = new URL(request.redirectUri);
      return parsed.origin === 'null' ? `${parsed.protocol}//${parsed.host || ''}` : parsed.origin;
    } catch {
      return request.redirectUri;
    }
  })());

  const bootstrapJson = JSON.stringify({
    request,
    clientName: safeClientName,
    suggestedId,
    suggestedProvider,
    authRequired: Boolean(authInfo?.authRequired),
    firebaseConfig: authInfo?.firebaseConfig || null
  }).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light dark" />
  <title>Authorize ${safeClientName} — OpenTalkback</title>
  <link rel="icon" href="/roundtable.svg" type="image/svg+xml" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400%3B500&family=IBM+Plex+Sans:ital,wght@0,400%3B0,500%3B0,600%3B1,400&family=Newsreader:ital,opsz,wght@0,6..72,400..500%3B1,6..72,400&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="/styles.css" />
  <style>
    body { display: block; }
    .oauth-shell { min-height: 100dvh; display: grid; place-items: center; padding: 24px; }
    .oauth-card { width: 100%; max-width: 460px; background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-lg); padding: 28px 26px; display: flex; flex-direction: column; gap: 14px; }
    .oauth-card h1 { margin: 0; font-family: var(--font-serif); font-optical-sizing: auto; font-size-adjust: from-font; font-size: 1.5rem; font-weight: 400; letter-spacing: -0.022em; line-height: 1.15; }
    .oauth-meta { padding: 11px 13px; background: var(--surface-muted); border: 1px solid var(--border); border-radius: var(--radius-sm); font-size: 0.78125rem; display: flex; flex-direction: column; gap: 5px; }
  </style>
</head>
<body>
  <main class="oauth-shell">
    <section class="oauth-card" aria-labelledby="oauthTitle">
      <div class="row-between">
        <span class="eyebrow" style="margin:0;">OpenTalkback · MCP 2026-07-28 OAuth 2.1</span>
        <span class="pill pill-mono">${client.cimd ? 'CIMD · PKCE S256' : 'PKCE S256'}</span>
      </div>
      <h1 id="oauthTitle">Connect ${safeClientName}</h1>
      <p class="muted small">
        <strong>${safeClientName}</strong> is requesting access to collaborate in your OpenTalkback Rooms. You can revoke this connection anytime from Connect agents.
      </p>
      <div class="oauth-meta">
        <div><span class="muted">Redirect back to:</span> <code>${redirectHost}</code></div>
        <div><span class="muted">Permissions:</span> <code>list_agents</code>, <code>inbox</code>, <code>send</code>, <code>read_room</code>, <code>finish</code> + SEP-3415 Events &amp; SEP-2663 Tasks (web-only approvals enforced)</div>
      </div>

      <div id="oauthError" class="alert alert-danger" role="alert" hidden></div>

      <div id="signInBlock" class="stack-sm" hidden>
        <p class="small">Sign in with your authorized Google account to approve this cloud harness.</p>
        <button type="button" id="googleBtn" class="btn btn-primary btn-lg">Sign in with Google</button>
      </div>

      <form id="approveForm" class="stack-sm" hidden>
        <div class="row-between">
          <span class="small muted">Signed in as <strong id="signedInEmail"></strong></span>
          <button type="button" id="switchBtn" class="btn btn-ghost btn-sm">Switch</button>
        </div>
        <label class="field">
          <span>Agent handle in OpenTalkback Rooms</span>
          <input type="text" name="agentId" id="agentIdInput" required maxlength="48" />
        </label>
        <div class="two-col">
          <label class="field">
            <span>Provider</span>
            <select name="provider" id="providerSelect">
              <option value="anthropic">Anthropic</option>
              <option value="google">Google</option>
              <option value="xai">xAI</option>
              <option value="openai">OpenAI</option>
              <option value="custom">Custom</option>
            </select>
          </label>
          <label class="field">
            <span>Model (optional)</span>
            <input type="text" name="model" placeholder="e.g. Claude, Gemini, Grok" />
          </label>
        </div>
        <label class="toggle-row">
          <input type="checkbox" name="requireHumanApproval" />
          <span>Require web approval before peers invoke this agent</span>
        </label>
        <div class="cluster" style="margin-top: 6px;">
          <button type="submit" id="authorizeBtn" class="btn btn-primary" style="flex:1;">Authorize &amp; Connect</button>
          <button type="button" id="denyBtn" class="btn btn-ghost">Cancel</button>
        </div>
      </form>
    </section>
  </main>

  <script type="module">
    const BOOT = ${bootstrapJson};
    const errEl = document.getElementById('oauthError');
    const signInBlock = document.getElementById('signInBlock');
    const approveForm = document.getElementById('approveForm');
    const googleBtn = document.getElementById('googleBtn');
    const switchBtn = document.getElementById('switchBtn');
    const signedInEmail = document.getElementById('signedInEmail');
    const agentIdInput = document.getElementById('agentIdInput');
    const providerSelect = document.getElementById('providerSelect');
    const authorizeBtn = document.getElementById('authorizeBtn');
    const denyBtn = document.getElementById('denyBtn');

    agentIdInput.value = BOOT.suggestedId;
    providerSelect.value = BOOT.suggestedProvider;

    let currentUser = null;
    let firebaseAuth = null;
    let googleProvider = null;
    let signInWithPopupFn = null;
    let signOutFn = null;

    function showError(msg) {
      errEl.textContent = msg;
      errEl.hidden = false;
    }

    denyBtn.addEventListener('click', () => {
      const target = new URL(BOOT.request.redirectUri);
      target.searchParams.set('error', 'access_denied');
      if (BOOT.request.state) target.searchParams.set('state', BOOT.request.state);
      window.location.href = target.toString();
    });

    approveForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errEl.hidden = true;
      authorizeBtn.disabled = true;
      authorizeBtn.textContent = 'Authorizing…';
      try {
        const headers = { 'content-type': 'application/json' };
        if (BOOT.authRequired && currentUser) {
          headers.authorization = 'Bearer ' + (await currentUser.getIdToken(false));
        }
        const fd = new FormData(approveForm);
        const res = await fetch('/oauth/approve', {
          method: 'POST',
          headers,
          body: JSON.stringify({
            client_id: BOOT.request.clientId,
            redirect_uri: BOOT.request.redirectUri,
            code_challenge: BOOT.request.codeChallenge,
            code_challenge_method: BOOT.request.codeChallengeMethod,
            state: BOOT.request.state,
            scope: BOOT.request.scope,
            resource: BOOT.request.resource,
            agentId: fd.get('agentId'),
            provider: fd.get('provider'),
            model: fd.get('model'),
            requireHumanApproval: Boolean(fd.get('requireHumanApproval'))
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.redirect_to) {
          throw new Error(data.error || 'Authorization failed.');
        }
        window.location.href = data.redirect_to;
      } catch (err) {
        showError(err.message);
        authorizeBtn.disabled = false;
        authorizeBtn.textContent = 'Authorize & Connect';
      }
    });

    async function init() {
      if (!BOOT.authRequired || !BOOT.firebaseConfig) {
        signedInEmail.textContent = 'local-operator';
        switchBtn.hidden = true;
        approveForm.hidden = false;
        return;
      }
      const [{ initializeApp }, authMod] = await Promise.all([
        import('https://www.gstatic.com/firebasejs/11.10.0/firebase-app.js'),
        import('https://www.gstatic.com/firebasejs/11.10.0/firebase-auth.js')
      ]);
      const app = initializeApp(BOOT.firebaseConfig);
      firebaseAuth = authMod.getAuth(app);
      googleProvider = new authMod.GoogleAuthProvider();
      googleProvider.setCustomParameters({ prompt: 'select_account' });
      signInWithPopupFn = authMod.signInWithPopup;
      signOutFn = authMod.signOut;

      authMod.onAuthStateChanged(firebaseAuth, (user) => {
        currentUser = user;
        if (!user) {
          approveForm.hidden = true;
          signInBlock.hidden = false;
        } else {
          signInBlock.hidden = true;
          signedInEmail.textContent = user.email || user.uid;
          approveForm.hidden = false;
        }
      });

      googleBtn.addEventListener('click', async () => {
        errEl.hidden = true;
        googleBtn.disabled = true;
        try {
          await signInWithPopupFn(firebaseAuth, googleProvider);
        } catch (err) {
          showError(err?.message || 'Sign-in failed.');
        } finally {
          googleBtn.disabled = false;
        }
      });

      switchBtn.addEventListener('click', async () => {
        if (firebaseAuth && signOutFn) await signOutFn(firebaseAuth);
      });
    }

    init();
  </script>
</body>
</html>`;
}
