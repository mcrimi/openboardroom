import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { isAgentBearerToken } from './security.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = path.resolve(__dirname, '..', 'firebase-applet-config.json');

export function loadFirebaseWebConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    if (!raw?.apiKey || !raw?.projectId) return null;
    return {
      apiKey: raw.apiKey,
      authDomain: raw.authDomain,
      projectId: raw.projectId,
      storageBucket: raw.storageBucket,
      messagingSenderId: raw.messagingSenderId,
      appId: raw.appId
    };
  } catch {
    return null;
  }
}

export function parseBearerToken(authHeader) {
  if (typeof authHeader !== 'string') return null;
  const m = /^bearer\s+(\S+)$/i.exec(authHeader.trim());
  return m ? m[1] : null;
}

export function canOperatorAccessOwner(operatorOrAuth, targetOwnerUid, opts = {}) {
  const isEnabled = opts.enabled !== undefined
    ? Boolean(opts.enabled)
    : !(operatorOrAuth?.enabled === false || operatorOrAuth?.authEnabled === false);
  if (!isEnabled) {
    return true;
  }
  if (!operatorOrAuth || typeof operatorOrAuth !== 'object' || ('ok' in operatorOrAuth && operatorOrAuth.ok !== true)) {
    return false;
  }
  const user = 'user' in operatorOrAuth ? operatorOrAuth.user : operatorOrAuth;
  const uid = user?.uid;
  const email = typeof user?.email === 'string' ? user.email.trim().toLowerCase() : null;
  if (typeof uid !== 'string' || !uid.trim()) {
    return false;
  }
  const target = targetOwnerUid || 'local-operator';
  if (target === 'local-operator') {
    const list = Array.isArray(opts.allowedEmails)
      ? opts.allowedEmails
      : (process.env.ALLOWED_OPERATOR_EMAILS || '').split(',');
    const primaryAdmin = list
      .map((s) => String(s || '').trim().toLowerCase())
      .find((s) => s && s !== '*') || null;
    return Boolean(email && primaryAdmin && email === primaryAdmin);
  }
  return uid === target;
}

/**
 * Server-side Firebase Authentication verifier (Firebase Admin SDK `verifyIdToken`)
 * with owner email allowlist enforcement for the Control Plane UI and operator APIs.
 */
export class OperatorAuth {
  constructor({
    enabled = undefined,
    allowedEmails = undefined,
    verifyIdTokenFn = null
  } = {}) {
    this.webConfig = loadFirebaseWebConfig();
    this.verifyIdTokenFn = verifyIdTokenFn;

    const envDisabled = process.env.DISABLE_UI_AUTH === '1';
    const isProd = process.env.NODE_ENV === 'production' || Boolean(process.env.K_SERVICE);
    if (isProd && envDisabled) {
      console.error('[CRITICAL] DISABLE_UI_AUTH=1 is set in production — operator authentication is disabled.');
    }
    if (enabled === undefined && isProd && !envDisabled && !this.webConfig && !verifyIdTokenFn) {
      throw new Error('Firebase Auth configuration is required in production. Provide firebase-applet-config.json or set DISABLE_UI_AUTH=1 explicitly.');
    }
    this.enabled = enabled !== undefined
      ? Boolean(enabled)
      : (!envDisabled && Boolean(this.webConfig || verifyIdTokenFn));

    const envEmails = (process.env.ALLOWED_OPERATOR_EMAILS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    this.allowedEmails = Array.isArray(allowedEmails)
      ? allowedEmails.map((s) => s.trim().toLowerCase()).filter(Boolean)
      : envEmails;

    if (this.enabled && isProd && (this.allowedEmails.length === 0 || this.allowedEmails.includes('*'))) {
      if (process.env.REQUIRE_OPERATOR_ALLOWLIST === '1') {
        throw new Error('REQUIRE_OPERATOR_ALLOWLIST=1 requires explicit non-wildcard ALLOWED_OPERATOR_EMAILS in production.');
      }
      console.error('[CRITICAL] ALLOWED_OPERATOR_EMAILS is empty or contains wildcard "*" in production — any verified Google account can sign in. Set explicit emails or REQUIRE_OPERATOR_ALLOWLIST=1.');
    }

    this.adminAuth = null;
    if (this.enabled && !this.verifyIdTokenFn) {
      const projectId = this.webConfig?.projectId || process.env.GOOGLE_CLOUD_PROJECT || undefined;
      const app = getApps().length > 0 ? getApps()[0] : initializeApp(projectId ? { projectId } : {});
      this.adminAuth = getAuth(app);
    }
  }

  canAccessOwner(operatorOrAuth, targetOwnerUid) {
    return canOperatorAccessOwner(operatorOrAuth, targetOwnerUid, {
      enabled: this.enabled,
      allowedEmails: this.allowedEmails
    });
  }

  getClientAuthInfo() {
    return {
      authRequired: this.enabled,
      firebaseConfig: this.webConfig
    };
  }

  async verifyToken(idToken) {
    if (isAgentBearerToken(idToken)) {
      return {
        ok: false,
        status: 403,
        error: 'Agent bearer tokens cannot access operator web endpoints or resolve human approvals. Sign in on the web UI with Google.'
      };
    }
    if (!this.enabled) {
      return {
        ok: true,
        user: { uid: 'local-operator', email: 'local-operator', name: 'Local Operator' }
      };
    }
    if (!idToken || typeof idToken !== 'string') {
      return { ok: false, status: 401, error: 'Sign in with Google required to access the Control Plane.' };
    }
    try {
      const decoded = this.verifyIdTokenFn
        ? await this.verifyIdTokenFn(idToken)
        : await this.adminAuth.verifyIdToken(idToken);

      const email = String(decoded.email || '').trim().toLowerCase();
      if (!email || decoded.email_verified !== true) {
        return { ok: false, status: 403, error: 'A verified Google account email is required.' };
      }
      if (this.allowedEmails.length > 0 && !this.allowedEmails.includes('*') && !this.allowedEmails.includes(email)) {
        return {
          ok: false,
          status: 403,
          error: `Account '${email}' is not authorized to access this OpenBoardroom Control Plane.`
        };
      }
      return {
        ok: true,
        user: {
          uid: decoded.uid,
          email,
          name: decoded.name || email
        }
      };
    } catch {
      return { ok: false, status: 401, error: 'Invalid or expired Firebase ID token. Please sign in again.' };
    }
  }

  async verifyHttpRequest(req) {
    const token = parseBearerToken(req.headers.authorization);
    if (isAgentBearerToken(token)) {
      return {
        ok: false,
        status: 403,
        error: 'Agent bearer tokens cannot access operator web endpoints or resolve human approvals. Sign in on the web UI with Google.'
      };
    }
    if (!this.enabled) {
      return {
        ok: true,
        user: { uid: 'local-operator', email: 'local-operator', name: 'Local Operator' }
      };
    }
    return this.verifyToken(token);
  }

  async verifyWebSocketRequest(req, baseUrl) {
    let token = parseBearerToken(req.headers.authorization);
    if (isAgentBearerToken(token)) {
      return {
        ok: false,
        status: 403,
        error: 'Agent bearer tokens cannot access operator web endpoints or resolve human approvals. Sign in on the web UI with Google.'
      };
    }
    let url;
    try {
      url = new URL(req.url || '/', baseUrl);
    } catch {
      return { ok: false, status: 400, error: 'Malformed WebSocket request URL.' };
    }
    if (url.searchParams.getAll('idToken').some((t) => isAgentBearerToken(t))) {
      return {
        ok: false,
        status: 403,
        error: 'Agent bearer tokens cannot access operator web endpoints or resolve human approvals. Sign in on the web UI with Google.'
      };
    }
    const queryToken = url.searchParams.get('idToken');
    if (!this.enabled) {
      return {
        ok: true,
        user: { uid: 'local-operator', email: 'local-operator', name: 'Local Operator' }
      };
    }
    if (!token) {
      token = queryToken;
    }
    return this.verifyToken(token);
  }
}
