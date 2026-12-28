import crypto from 'node:crypto';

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
  mintToken({ sub, aud = 'opentalkback', scopes = ['agent:send', 'agent:receive'], ttlSeconds = 86400 }) {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: 'opentalkback',
      sub,
      aud,
      scopes,
      iat: now,
      exp: now + ttlSeconds,
      jti: crypto.randomUUID()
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
      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      const now = Math.floor(Date.now() / 1000);
      if (typeof claims.exp === 'number' && claims.exp < now) {
        return { valid: false, reason: 'token_expired' };
      }
      if (expectedAudience) {
        const allowed = Array.isArray(expectedAudience) ? expectedAudience : [expectedAudience];
        if (!allowed.includes(claims.aud)) {
          return { valid: false, reason: 'audience_mismatch' };
        }
      }
      if (requiredScope && (!Array.isArray(claims.scopes) || !claims.scopes.includes(requiredScope))) {
        return { valid: false, reason: 'insufficient_scope' };
      }
      return { valid: true, claims };
    } catch {
      return { valid: false, reason: 'invalid_payload' };
    }
  }

  signWebhookPayload(rawBody, timestamp = Math.floor(Date.now() / 1000)) {
    const mac = crypto
      .createHmac('sha256', this.signingSecret)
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
