import crypto from 'node:crypto';

/**
 * Derives a domain-separated webhook signing key via HKDF-SHA256,
 * or uses `WEBHOOK_SECRET` directly when explicitly configured.
 */
export function deriveWebhookSigningKey(secret) {
  const envSecret = process.env.WEBHOOK_SECRET?.trim();
  if (envSecret) {
    return Buffer.from(envSecret, 'utf8');
  }
  if (!secret || (typeof secret !== 'string' && !Buffer.isBuffer(secret))) {
    throw new Error('Cannot derive webhook signing key without a secret.');
  }
  const keyMaterial = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret), 'utf8');
  if (keyMaterial.length === 0) {
    throw new Error('Cannot derive webhook signing key from an empty secret.');
  }
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      keyMaterial,
      Buffer.alloc(0),
      Buffer.from('opentalkback-webhook-signing-v1', 'utf8'),
      32
    )
  );
}

function deriveExtendTurnsKey(secret) {
  if (!secret || (typeof secret !== 'string' && !Buffer.isBuffer(secret))) {
    throw new Error('Signing secret is required for extend-turns state tokens.');
  }
  const keyMaterial = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret), 'utf8');
  if (keyMaterial.length === 0) {
    throw new Error('Signing secret must be non-empty for extend-turns state tokens.');
  }
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      keyMaterial,
      Buffer.alloc(0),
      Buffer.from('opentalkback-extend-turns-state-v1', 'utf8'),
      32
    )
  );
}

export function signExtendTurnsState({ roomId, turnCount, maxTurns, callerAgentId, ttlMs = 600_000 } = {}, secret) {
  if (typeof roomId !== 'string' || !roomId) {
    throw new TypeError('roomId must be a non-empty string.');
  }
  if (typeof turnCount !== 'number' || !Number.isInteger(turnCount) || turnCount < 0) {
    throw new TypeError('turnCount must be a non-negative integer.');
  }
  if (typeof maxTurns !== 'number' || !Number.isInteger(maxTurns) || maxTurns < 0) {
    throw new TypeError('maxTurns must be a non-negative integer.');
  }
  if (typeof callerAgentId !== 'string' || !callerAgentId) {
    throw new TypeError('callerAgentId must be a non-empty string.');
  }
  if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new TypeError('ttlMs must be a positive finite number.');
  }
  const key = deriveExtendTurnsKey(secret);
  const payload = {
    roomId,
    turnCount,
    maxTurns,
    callerAgentId,
    exp: Date.now() + ttlMs
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', key)
    .update(`ob_ext.${payloadB64}`)
    .digest('base64url');
  return `ob_ext.${payloadB64}.${sigB64}`;
}

export function verifyExtendTurnsState(token, expected, secret) {
  if (typeof token !== 'string' || !token.startsWith('ob_ext.')) {
    return { valid: false, reason: 'malformed_token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'malformed_token' };
  }
  let key;
  try {
    key = deriveExtendTurnsKey(secret);
  } catch {
    return { valid: false, reason: 'missing_secret' };
  }
  const expectedSigB64 = crypto
    .createHmac('sha256', key)
    .update(`ob_ext.${parts[1]}`)
    .digest('base64url');
  const sigBuf = Buffer.from(parts[2], 'utf8');
  const expBuf = Buffer.from(expectedSigB64, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { valid: false, reason: 'invalid_signature' };
  }
  let claims;
  try {
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'invalid_payload' };
  }
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    return { valid: false, reason: 'invalid_payload' };
  }
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp <= Date.now()) {
    return { valid: false, reason: 'token_expired' };
  }
  if (!expected || typeof expected !== 'object') {
    return { valid: false, reason: 'state_mismatch' };
  }
  if (
    expected.roomId == null || claims.roomId !== expected.roomId ||
    expected.turnCount == null || claims.turnCount !== expected.turnCount ||
    expected.maxTurns == null || claims.maxTurns !== expected.maxTurns ||
    expected.callerAgentId == null || claims.callerAgentId !== expected.callerAgentId
  ) {
    return { valid: false, reason: 'state_mismatch' };
  }
  return { valid: true, state: claims };
}

/**
 * Cryptographic identity & scoped capability tokens for the switchboard.
 * - Signs A2A v1.0 Agent Cards using Ed25519 so peers can verify agent identity.
 * - Issues & verifies audience-scoped HMAC-SHA256 bearer tokens (OAuth 2.1 style).
 * - Signs outbound webhook wake calls using Standard Webhooks HMAC-SHA256.
 */
export class TrustAuthority {
  constructor({ signingSecret, keyVersion = 2 } = {}) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    this.publicKey = publicKey;
    this.privateKey = privateKey;
    this.publicKeyJwk = publicKey.export({ format: 'jwk' });
    this.keyId = `kid_${crypto.randomBytes(6).toString('hex')}`;
    this.signingSecret = signingSecret || crypto.randomBytes(32).toString('hex');
    this.keyVersion = keyVersion;
  }

  rotateSigningKey() {
    this.signingSecret = crypto.randomBytes(32).toString('hex');
    this.keyVersion += 1;
    return { keyVersion: this.keyVersion, rotatedAt: new Date().toISOString() };
  }

  getJwks() {
    return {
      keys: [
        {
          ...this.publicKeyJwk,
          kid: this.keyId,
          use: 'sig',
          alg: 'EdDSA'
        }
      ]
    };
  }

  /**
   * Produces a deterministic compact JWS signature over the canonical JSON
   * representation of an A2A AgentCard (excluding any existing `signatures`).
   */
  signAgentCard(card) {
    const { signatures: _ignored, ...unsigned } = card;
    const header = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', typ: 'a2a-agent-card+jws', kid: this.keyId })
    ).toString('base64url');
    const payload = Buffer.from(canonicalStringify(unsigned)).toString('base64url');
    const signingInput = `${header}.${payload}`;
    const sig = crypto.sign(null, Buffer.from(signingInput), this.privateKey).toString('base64url');

    return {
      ...unsigned,
      signatures: [
        {
          protected: header,
          signature: sig,
          header: { kid: this.keyId, signedAt: new Date().toISOString() }
        }
      ]
    };
  }

  verifyAgentCard(card) {
    if (!card || !Array.isArray(card.signatures) || card.signatures.length === 0) {
      return { valid: false, reason: 'missing_signature' };
    }
    const { signatures, ...unsigned } = card;
    const entry = signatures[0];
    if (!entry?.protected || !entry?.signature) {
      return { valid: false, reason: 'malformed_signature' };
    }
    const payload = Buffer.from(canonicalStringify(unsigned)).toString('base64url');
    const signingInput = `${entry.protected}.${payload}`;
    try {
      const ok = crypto.verify(
        null,
        Buffer.from(signingInput),
        this.publicKey,
        Buffer.from(entry.signature, 'base64url')
      );
      return ok ? { valid: true, kid: entry.header?.kid || this.keyId } : { valid: false, reason: 'invalid_signature' };
    } catch {
      return { valid: false, reason: 'verification_error' };
    }
  }

  /**
   * Mints an audience-scoped capability token for an agent or remote MCP client.
   */
  mintToken({ sub, aud = 'opentalkback', scopes = ['agent:send', 'agent:receive'], ttlSeconds = 86400, tokenVersion = undefined }) {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: 'opentalkback',
      sub,
      aud,
      scopes,
      iat: now,
      exp: now + ttlSeconds,
      jti: crypto.randomUUID(),
      ...(typeof tokenVersion === 'number' && Number.isInteger(tokenVersion) ? { tv: tokenVersion } : {})
    };
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sig = crypto
      .createHmac('sha256', this.signingSecret)
      .update(`${header}.${payload}`)
      .digest('base64url');
    return `${header}.${payload}.${sig}`;
  }

  verifyToken(token, { expectedAudience = ['opentalkback', 'openboardroom', 'open-channels'], requiredScope = null } = {}) {
    if (!token || typeof token !== 'string') {
      return { valid: false, reason: 'missing_token' };
    }
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, reason: 'malformed_token' };
    }
    const [header, payload, sig] = parts;
    const expectedSig = crypto
      .createHmac('sha256', this.signingSecret)
      .update(`${header}.${payload}`)
      .digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return { valid: false, reason: 'invalid_signature' };
    }
    try {
      const parsedHeader = JSON.parse(Buffer.from(header, 'base64url').toString('utf8'));
      if (!parsedHeader || typeof parsedHeader !== 'object' || Array.isArray(parsedHeader) || parsedHeader.alg !== 'HS256') {
        return { valid: false, reason: 'invalid_header' };
      }
      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
        return { valid: false, reason: 'invalid_payload' };
      }
      if (claims.iss !== 'opentalkback') {
        return { valid: false, reason: 'issuer_mismatch' };
      }
      const now = Math.floor(Date.now() / 1000);
      if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
        return { valid: false, reason: 'missing_exp' };
      }
      if (claims.exp < now) {
        return { valid: false, reason: 'token_expired' };
      }
      if ('nbf' in claims && claims.nbf !== undefined) {
        if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf) || claims.nbf > now) {
          return { valid: false, reason: 'token_not_yet_valid' };
        }
      }
      const audList = Array.isArray(expectedAudience) ? expectedAudience : [expectedAudience];
      if (audList.length === 0 || audList.some((a) => typeof a !== 'string' || !a)) {
        return { valid: false, reason: 'invalid_expected_audience' };
      }
      if (!audList.includes(claims.aud)) {
        return { valid: false, reason: 'audience_mismatch' };
      }
      if (requiredScope && (!Array.isArray(claims.scopes) || !claims.scopes.includes(requiredScope))) {
        return { valid: false, reason: 'insufficient_scope' };
      }
      return {
        valid: true,
        claims,
        ...(typeof claims.tv === 'number' && Number.isInteger(claims.tv) ? { tv: claims.tv, tokenVersion: claims.tv } : {})
      };
    } catch {
      return { valid: false, reason: 'invalid_payload' };
    }
  }

  signWebhookPayload(rawBody, timestamp = Math.floor(Date.now() / 1000)) {
    const key = deriveWebhookSigningKey(this.signingSecret);
    const mac = crypto
      .createHmac('sha256', key)
      .update(`${timestamp}.${rawBody}`)
      .digest('hex');
    return {
      timestamp: String(timestamp),
      signature: `v1=${mac}`
    };
  }
}

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`)
    .join(',')}}`;
}
