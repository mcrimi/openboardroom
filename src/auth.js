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

    this.adminAuth = null;
    if (this.enabled && !this.verifyIdTokenFn) {
      const projectId = this.webConfig?.projectId || process.env.GOOGLE_CLOUD_PROJECT || undefined;
      const app = getApps().length > 0 ? getApps()[0] : initializeApp(projectId ? { projectId } : {});
      this.adminAuth = getAuth(app);
    }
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

      const email = String(decoded.email || '').toLowerCase();
      if (!email || decoded.email_verified === false) {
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
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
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
    if (!this.enabled) {
      return {
        ok: true,
        user: { uid: 'local-operator', email: 'local-operator', name: 'Local Operator' }
      };
    }
    const authHeader = req.headers.authorization || '';
    let token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) {
      const url = new URL(req.url, baseUrl);
      token = url.searchParams.get('idToken');
    }
    return this.verifyToken(token);
  }
}
