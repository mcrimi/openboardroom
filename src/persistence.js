import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';
import { writePrivateJsonAtomic } from './security.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = path.resolve(__dirname, '..', 'firebase-applet-config.json');

export function loadFirestoreConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    if (!raw?.projectId || !raw?.firestoreDatabaseId) return null;
    return {
      projectId: raw.projectId,
      databaseId: raw.firestoreDatabaseId
    };
  } catch {
    return null;
  }
}

/**
 * Strips `undefined` values recursively so Firestore writes never reject optional fields.
 */
function stripUndefined(value, seen = new WeakSet()) {
  if (value === undefined) return null;
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) {
    throw new TypeError('Converting circular structure to Firestore document');
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) return value.map((item) => stripUndefined(item, seen));
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) out[k] = stripUndefined(v, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export const FIRESTORE_MAX_DOC_BYTES = 1048576;

function makeSerializationError(docLabel, err) {
  const serErr = new Error(`Document '${docLabel}' could not be serialized for Firestore size check: ${err.message}`);
  serErr.code = 'DOC_SERIALIZATION_FAILED';
  serErr.docLabel = docLabel;
  return serErr;
}

function validateFirestoreDocSize(docLabel, cleanData) {
  let bytes;
  try {
    bytes = Buffer.byteLength(JSON.stringify(cleanData), 'utf8');
  } catch (err) {
    return makeSerializationError(docLabel, err);
  }
  if (bytes > FIRESTORE_MAX_DOC_BYTES) {
    const err = new Error(`Document '${docLabel}' exceeds maximum size of 1 MiB (got ${bytes} bytes)`);
    err.code = 'DOC_TOO_LARGE';
    err.docLabel = docLabel;
    err.bytes = bytes;
    err.maxBytes = FIRESTORE_MAX_DOC_BYTES;
    return err;
  }
  return null;
}

/**
 * Lightweight local JSON persistence adapter used in unit tests and offline mode.
 */
export class FileStatePersistence {
  constructor(filePath) {
    this.filePath = filePath;
    this.kind = 'file';
  }

  load() {
    if (!this.filePath) return null;
    let st;
    try {
      st = fs.lstatSync(this.filePath);
    } catch (err) {
      if (err?.code === 'ENOENT') return null;
      console.warn(`[FileState] Failed to stat state file '${this.filePath}': ${err.message}`);
      return null;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      console.warn(`[FileState] Refusing non-regular state file '${this.filePath}'`);
      return null;
    }
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      return JSON.parse(raw);
    } catch (err) {
      if (err instanceof SyntaxError) {
        const backupPath = `${this.filePath}.corrupt-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
        console.warn(`[Persistence] Corrupt JSON in '${this.filePath}'; backing up to '${backupPath}': ${err.message}`);
        try {
          const currentSt = fs.lstatSync(this.filePath);
          if (!currentSt.isSymbolicLink() && currentSt.isFile()) {
            fs.renameSync(this.filePath, backupPath);
          }
        } catch (renameErr) {
          console.warn(`[Persistence] Failed to rename corrupt state file '${this.filePath}': ${renameErr.message}`);
        }
      } else {
        console.warn(`[FileState] Failed to read state file '${this.filePath}': ${err.message}`);
      }
      return null;
    }
  }

  async loadAsync() {
    return this.load();
  }

  save(snapshot) {
    if (!this.filePath) return;
    try {
      writePrivateJsonAtomic(this.filePath, snapshot);
    } catch (err) {
      if (err?.code === 'E_UNSAFE_PATH' || process.env.NODE_ENV !== 'test') {
        console.warn(`[Persistence] Failed to save state to '${this.filePath}': ${err.message}`);
      }
    }
  }

  async flush() {}
}

/**
 * Durable Firestore Enterprise persistence adapter (`openboardroom-db` by default) via Firebase Admin SDK.
 * Stores structured documents across:
 *   - /system/state
 *   - /agents/{agentId}
 *   - /rooms/{roomId} + /rooms/{roomId}/events/{rev}
 *   - /tasks/{taskId}
 *   - /idempotency/{keyHash}
 *   - /inboxes/{agentId}
 *   - /mcpSessions/{sessionId}
 * Supports boot hydration, incremental doc sync, atomic room event appends, and
 * attach-before-read `onSnapshot` listeners for multi-instance fan-out.
 */
export class FirestoreStatePersistence {
  constructor({ projectId, databaseId, db = null } = {}) {
    const cfg = loadFirestoreConfig();
    this.projectId = projectId || cfg?.projectId || process.env.GOOGLE_CLOUD_PROJECT || undefined;
    this.databaseId = databaseId || process.env.FIRESTORE_DATABASE_ID || cfg?.databaseId || 'openboardroom-db';
    this.kind = 'firestore';
    this.pendingWrites = new Set();
    this.writeFailureCount = 0;
    this.lastWriteError = null;

    if (db) {
      this.db = db;
    } else {
      const app = getApps().length > 0 ? getApps()[0] : initializeApp(this.projectId ? { projectId: this.projectId } : {});
      this.db = getFirestore(app, this.databaseId);
    }
  }

  track(promise) {
    const wrapped = Promise.resolve(promise).catch((err) => {
      this.writeFailureCount += 1;
      this.lastWriteError = {
        code: err?.code || 'WRITE_FAILED',
        message: err?.message || String(err),
        ...(err?.docLabel ? { docLabel: err.docLabel } : {}),
        ...(Number.isFinite(err?.bytes) ? { bytes: err.bytes } : {}),
        ...(Number.isFinite(err?.maxBytes) ? { maxBytes: err.maxBytes } : {}),
        at: new Date().toISOString()
      };
      if (err?.code === 'DOC_TOO_LARGE' || err?.code === 'DOC_SERIALIZATION_FAILED' || process.env.NODE_ENV !== 'test') {
        const codeTag = err?.code === 'DOC_TOO_LARGE' || err?.code === 'DOC_SERIALIZATION_FAILED' ? ` [${err.code}]` : '';
        console.error(`[Firestore] write warning (${this.databaseId})${codeTag}: ${err.message}`);
      }
    }).finally(() => {
      this.pendingWrites.delete(wrapped);
    });
    this.pendingWrites.add(wrapped);
    return wrapped;
  }

  _writeDoc(docLabel, ref, payload, options = undefined) {
    let clean;
    try {
      clean = stripUndefined(payload);
    } catch (err) {
      return this.track(Promise.reject(makeSerializationError(docLabel, err)));
    }
    const sizeErr = validateFirestoreDocSize(docLabel, clean);
    if (sizeErr) {
      return this.track(Promise.reject(sizeErr));
    }
    return this.track(options ? ref.set(clean, options) : ref.set(clean));
  }

  async flush() {
    if (this.pendingWrites.size > 0) {
      await Promise.allSettled(Array.from(this.pendingWrites));
    }
  }

  load() {
    // Firestore hydration is asynchronous via loadAsync() during server.start()
    return null;
  }

  async loadAsync() {
    try {
      const loadOAuthClients = async () => {
        const oauthCol = this.db.collection('oauthClients');
        let lastUsedSnap;
        let createdSnap;
        let orderByFailed = false;
        try {
          [lastUsedSnap, createdSnap] = await Promise.all([
            oauthCol.orderBy('lastUsedAt', 'desc').limit(500).get(),
            oauthCol.orderBy('createdAt', 'desc').limit(200).get()
          ]);
        } catch {
          orderByFailed = true;
        }
        const docsA = lastUsedSnap?.docs || [];
        const docsB = createdSnap?.docs || [];
        let fallbackDocs = [];
        if (orderByFailed || docsA.length < 500 || docsB.length < 200) {
          const fb = await oauthCol.limit(500).get().catch(() => ({ docs: [] }));
          fallbackDocs = fb?.docs || [];
        }
        const seen = new Set();
        const docs = [];
        for (const d of [...docsA, ...docsB, ...fallbackDocs]) {
          if (docs.length >= 700) break;
          if (d?.id && !seen.has(d.id)) {
            seen.add(d.id);
            docs.push(d);
          }
        }
        return { docs };
      };

      const safeDocEntries = (snap, collectionName, mapper) => {
        const out = [];
        for (const d of (snap?.docs || [])) {
          let data;
          try {
            data = d?.data?.();
          } catch (err) {
            console.warn(`[Firestore] skipping corrupt ${collectionName} doc '${d?.id || 'unknown'}' (${this.databaseId}): ${err.message}`);
            continue;
          }
          if (!data || typeof data !== 'object' || Array.isArray(data)) {
            console.warn(`[Firestore] skipping corrupt ${collectionName} doc '${d?.id || 'unknown'}' (${this.databaseId}): document data is not an object`);
            continue;
          }
          out.push(mapper(d, data));
        }
        return out;
      };

      const [sysDoc, agentsSnap, roomsSnap, tasksSnap, idemSnap, inboxesSnap, oauthClientsSnap, remoteLinksSnap] = await Promise.all([
        this.db.collection('system').doc('state').get(),
        this.db.collection('agents').get(),
        this.db.collection('rooms').get(),
        this.db.collection('tasks').orderBy('createdAtMs', 'desc').limit(250).get().catch(() => this.db.collection('tasks').limit(250).get()),
        this.db.collection('idempotency').limit(500).get(),
        this.db.collection('inboxes').get(),
        loadOAuthClients(),
        this.db.collection('remoteA2ALinks').get().catch(() => ({ docs: [] }))
      ]);

      const rooms = [];
      const roomDocs = roomsSnap.docs || [];
      for (let i = 0; i < roomDocs.length; i += 10) {
        const chunk = roomDocs.slice(i, i + 10);
        const hydrated = await Promise.allSettled(
          chunk.map(async (doc) => {
            const room = doc?.data?.();
            if (!room || typeof room !== 'object' || Array.isArray(room)) {
              console.warn(`[Firestore] skipping corrupt room doc '${doc?.id || 'unknown'}' (${this.databaseId}): document data is not an object`);
              return null;
            }
            const eventsSnap = await doc.ref.collection('events').orderBy('rev', 'asc').get().catch(() => doc.ref.collection('events').get());
            room.events = (eventsSnap?.docs || [])
              .map((d) => {
                try {
                  return d?.data?.();
                } catch {
                  return null;
                }
              })
              .filter((ev) => ev && typeof ev === 'object' && !Array.isArray(ev))
              .sort((a, b) => (Number.isInteger(a.rev) ? a.rev : 0) - (Number.isInteger(b.rev) ? b.rev : 0));
            return [doc.id, room];
          })
        );
        for (let j = 0; j < hydrated.length; j += 1) {
          const res = hydrated[j];
          if (res.status === 'fulfilled') {
            if (res.value) rooms.push(res.value);
          } else {
            const docId = chunk[j]?.id || 'unknown';
            console.warn(`[Firestore] skipping room '${docId}' during hydration (${this.databaseId}): ${res.reason?.message || res.reason}`);
          }
        }
      }

      const sys = sysDoc.exists ? sysDoc.data() : {};
      return {
        version: 3,
        settings: sys?.settings || undefined,
        keyVersion: sys?.keyVersion || undefined,
        agents: safeDocEntries(agentsSnap, 'agents', (d, data) => [d.id, data]),
        contexts: rooms,
        tasks: safeDocEntries(tasksSnap, 'tasks', (d, data) => [d.id, data]),
        idempotencyIndex: safeDocEntries(idemSnap, 'idempotency', (d, data) => [
          data.key || d.id,
          { taskId: data.taskId, payloadHash: data.payloadHash, createdAt: data.createdAt }
        ]),
        inboxes: safeDocEntries(inboxesSnap, 'inboxes', (d, data) => [d.id, data]),
        oauthClients: safeDocEntries(oauthClientsSnap, 'oauthClients', (d, data) => [d.id, data]),
        remoteA2ALinks: safeDocEntries(remoteLinksSnap, 'remoteA2ALinks', (d, data) => [data.key || d.id, data])
      };
    } catch (err) {
      if (process.env.NODE_ENV !== 'test') {
        console.error(`[Firestore] hydration warning (${this.databaseId}): ${err.message}`);
      }
      return null;
    }
  }

  save(snapshot) {
    if (!snapshot || typeof snapshot !== 'object') return;
    if (snapshot.settings) {
      this.saveSystemState({ settings: snapshot.settings, keyVersion: snapshot.keyVersion || 2 });
    }
  }

  saveSystemState(data) {
    return this._writeDoc(
      'system/state',
      this.db.collection('system').doc('state'),
      { ...data, updatedAt: new Date().toISOString() },
      { merge: true }
    );
  }

  saveAgent(agent) {
    if (!agent || agent.simulated || agent.binding === 'websocket') return;
    const { ws, token, ...safeAgent } = agent;
    return this._writeDoc(
      `agents/${agent.id}`,
      this.db.collection('agents').doc(agent.id),
      safeAgent
    );
  }

  deleteAgent(agentId) {
    if (!agentId) return;
    return this.track(this.db.collection('agents').doc(agentId).delete());
  }

  saveRoom(room) {
    if (!room?.id) return;
    const { events, ...roomHeader } = room;
    return this._writeDoc(
      `rooms/${room.id}`,
      this.db.collection('rooms').doc(room.id),
      roomHeader
    );
  }

  appendRoomEvent(room, event) {
    if (!room?.id || !Number.isInteger(event?.rev) || event.rev < 0) return;
    const { events, ...roomHeader } = room;
    const evId = String(event.rev).padStart(8, '0');
    let cleanHeader;
    try {
      cleanHeader = stripUndefined(roomHeader);
    } catch (err) {
      return this.track(Promise.reject(makeSerializationError(`rooms/${room.id}`, err)));
    }
    let cleanEvent;
    try {
      cleanEvent = stripUndefined(event);
    } catch (err) {
      return this.track(Promise.reject(makeSerializationError(`rooms/${room.id}/events/${evId}`, err)));
    }
    const headerErr = validateFirestoreDocSize(`rooms/${room.id}`, cleanHeader);
    if (headerErr) {
      return this.track(Promise.reject(headerErr));
    }
    const evErr = validateFirestoreDocSize(`rooms/${room.id}/events/${evId}`, cleanEvent);
    if (evErr) {
      return this.track(Promise.reject(evErr));
    }
    const roomRef = this.db.collection('rooms').doc(room.id);
    const evRef = roomRef.collection('events').doc(evId);
    return this.track(
      this.db.runTransaction(async (tx) => {
        tx.set(roomRef, cleanHeader);
        tx.set(evRef, cleanEvent);
      })
    );
  }

  updateRoomEventDelivery(roomId, rev, delivery) {
    if (!roomId || !Number.isInteger(rev) || rev < 0 || !delivery) return;
    const evId = String(rev).padStart(8, '0');
    let cleanDelivery;
    try {
      cleanDelivery = stripUndefined(delivery);
    } catch (err) {
      return this.track(Promise.reject(makeSerializationError(`rooms/${roomId}/events/${evId}`, err)));
    }
    const sizeErr = validateFirestoreDocSize(`rooms/${roomId}/events/${evId}`, { 'payload.delivery': cleanDelivery });
    if (sizeErr) {
      return this.track(Promise.reject(sizeErr));
    }
    const evRef = this.db
      .collection('rooms')
      .doc(roomId)
      .collection('events')
      .doc(evId);
    return this.track(
      evRef.update({ 'payload.delivery': cleanDelivery }).catch((err) => {
        if (err?.code === 5 || /NOT_FOUND/i.test(err?.message || '')) return;
        throw err;
      })
    );
  }

  updateRoomEventsDelivery(roomId, updates) {
    if (!roomId || !Array.isArray(updates) || updates.length === 0) return;
    const valid = [];
    for (const u of updates) {
      if (!u || !Number.isInteger(u.rev) || u.rev < 0 || !u.delivery) continue;
      const evId = String(u.rev).padStart(8, '0');
      let cleanDelivery;
      try {
        cleanDelivery = stripUndefined(u.delivery);
      } catch (err) {
        return this.track(Promise.reject(makeSerializationError(`rooms/${roomId}/events/${evId}`, err)));
      }
      const sizeErr = validateFirestoreDocSize(`rooms/${roomId}/events/${evId}`, { 'payload.delivery': cleanDelivery });
      if (sizeErr) {
        return this.track(Promise.reject(sizeErr));
      }
      valid.push({ evId, cleanDelivery });
    }
    if (valid.length === 0) return;
    const eventsCol = this.db.collection('rooms').doc(roomId).collection('events');
    const isNotFound = (err) => err?.code === 5 || /NOT_FOUND/i.test(err?.message || '');
    const run = async () => {
      for (let i = 0; i < valid.length; i += 450) {
        const chunk = valid.slice(i, i + 450);
        const batch = this.db.batch();
        for (const u of chunk) {
          const evRef = eventsCol.doc(u.evId);
          batch.update(evRef, { 'payload.delivery': u.cleanDelivery });
        }
        try {
          await batch.commit();
        } catch (err) {
          if (!isNotFound(err)) throw err;
          for (let j = 0; j < chunk.length; j += 25) {
            const sub = chunk.slice(j, j + 25);
            const results = await Promise.allSettled(
              sub.map((u) => {
                const evRef = eventsCol.doc(u.evId);
                return evRef.update({ 'payload.delivery': u.cleanDelivery });
              })
            );
            for (const r of results) {
              if (r.status === 'rejected' && !isNotFound(r.reason)) {
                throw r.reason;
              }
            }
          }
        }
      }
    };
    return this.track(run());
  }

  async deleteRoom(roomId) {
    if (!roomId) return;
    const roomRef = this.db.collection('rooms').doc(roomId);
    const eventsSnap = await roomRef.collection('events').get();
    const refs = [...eventsSnap.docs.map((d) => d.ref), roomRef];
    for (let i = 0; i < refs.length; i += 450) {
      const batch = this.db.batch();
      for (const ref of refs.slice(i, i + 450)) batch.delete(ref);
      await batch.commit();
    }
  }

  saveTask(task) {
    if (!task?.id) return;
    return this._writeDoc(`tasks/${task.id}`, this.db.collection('tasks').doc(task.id), task);
  }

  deleteTask(taskId) {
    if (!taskId) return;
    return this.track(this.db.collection('tasks').doc(taskId).delete());
  }

  saveIdempotency(key, entry) {
    if (!key || !entry) return;
    const safeId = crypto.createHash('sha256').update(String(key), 'utf8').digest('hex');
    return this._writeDoc(
      `idempotency/${safeId}`,
      this.db.collection('idempotency').doc(safeId),
      { ...entry, key }
    );
  }

  deleteIdempotency(key) {
    if (!key) return;
    const safeId = crypto.createHash('sha256').update(String(key), 'utf8').digest('hex');
    return this.track(this.db.collection('idempotency').doc(safeId).delete());
  }

  saveInbox(agentId, box) {
    if (!agentId || !box) return;
    return this._writeDoc(
      `inboxes/${agentId}`,
      this.db.collection('inboxes').doc(agentId),
      { agentId, ...box }
    );
  }

  deleteInbox(agentId) {
    if (!agentId) return;
    return this.track(this.db.collection('inboxes').doc(agentId).delete());
  }

  saveSession(sessionId, entry) {
    if (!sessionId || !entry) return;
    return this._writeDoc(
      `mcpSessions/${sessionId}`,
      this.db.collection('mcpSessions').doc(sessionId),
      { sessionId, ...entry }
    );
  }

  deleteSession(sessionId) {
    if (!sessionId) return;
    return this.track(this.db.collection('mcpSessions').doc(sessionId).delete());
  }

  saveOAuthClient(clientId, client) {
    if (!clientId || !client) return;
    return this._writeDoc(
      `oauthClients/${clientId}`,
      this.db.collection('oauthClients').doc(clientId),
      client
    );
  }

  deleteOAuthClient(clientId) {
    if (!clientId) return;
    return this.track(this.db.collection('oauthClients').doc(clientId).delete());
  }

  saveRemoteA2ALink(key, entry) {
    if (!key || !entry) return;
    const safeId = crypto.createHash('sha256').update(String(key), 'utf8').digest('hex');
    return this._writeDoc(
      `remoteA2ALinks/${safeId}`,
      this.db.collection('remoteA2ALinks').doc(safeId),
      { ...entry, key }
    );
  }

  deleteRemoteA2ALink(key) {
    if (!key) return;
    const safeId = crypto.createHash('sha256').update(String(key), 'utf8').digest('hex');
    return this.track(this.db.collection('remoteA2ALinks').doc(safeId).delete());
  }

  /**
   * Attach-before-read realtime listener on a room's event subcollection for multi-instance fan-out.
   */
  watchRoomEvents(roomId, afterRev, onEvent) {
    if (!this.db || !roomId) return () => {};
    try {
      const q = this.db
        .collection('rooms')
        .doc(roomId)
        .collection('events')
        .where('rev', '>', afterRev);
      return q.onSnapshot(
        (snap) => {
          for (const change of snap.docChanges()) {
            if (change.type === 'added') {
              onEvent(change.doc.data());
            }
          }
        },
        () => {}
      );
    } catch {
      return () => {};
    }
  }
}
