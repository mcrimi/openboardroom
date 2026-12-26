import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';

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
function stripUndefined(value) {
  if (value === undefined) return null;
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(stripUndefined);
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (v !== undefined) out[k] = stripUndefined(v);
  }
  return out;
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
    if (!this.filePath || !fs.existsSync(this.filePath)) return null;
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  async loadAsync() {
    return this.load();
  }

  save(snapshot) {
    if (!this.filePath) return;
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      const tmp = `${this.filePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(snapshot), 'utf8');
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Best-effort persistence so read-only filesystems don't crash the broker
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

    if (db) {
      this.db = db;
    } else {
      const app = getApps().length > 0 ? getApps()[0] : initializeApp(this.projectId ? { projectId: this.projectId } : {});
      this.db = getFirestore(app, this.databaseId);
    }
  }

  track(promise) {
    const wrapped = Promise.resolve(promise).catch((err) => {
      if (process.env.NODE_ENV !== 'test') {
        console.error(`[Firestore] write warning (${this.databaseId}): ${err.message}`);
      }
    }).finally(() => {
      this.pendingWrites.delete(wrapped);
    });
    this.pendingWrites.add(wrapped);
    return wrapped;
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
      const [sysDoc, agentsSnap, roomsSnap, tasksSnap, idemSnap, inboxesSnap, sessionsSnap, oauthClientsSnap, remoteLinksSnap] = await Promise.all([
        this.db.collection('system').doc('state').get(),
        this.db.collection('agents').get(),
        this.db.collection('rooms').get(),
        this.db.collection('tasks').orderBy('createdAtMs', 'desc').limit(250).get().catch(() => this.db.collection('tasks').limit(250).get()),
        this.db.collection('idempotency').limit(500).get(),
        this.db.collection('inboxes').get(),
        this.db.collection('mcpSessions').get(),
        this.db.collection('oauthClients').get().catch(() => ({ docs: [] })),
        this.db.collection('remoteA2ALinks').get().catch(() => ({ docs: [] }))
      ]);

      const rooms = [];
      for (const doc of roomsSnap.docs) {
        const room = doc.data();
        const eventsSnap = await doc.ref.collection('events').orderBy('rev', 'asc').get().catch(() => doc.ref.collection('events').get());
        room.events = eventsSnap.docs
          .map((d) => d.data())
          .sort((a, b) => (a.rev || 0) - (b.rev || 0));
        rooms.push([doc.id, room]);
      }

      const sys = sysDoc.exists ? sysDoc.data() : {};
      return {
        version: 3,
        settings: sys?.settings || undefined,
        keyVersion: sys?.keyVersion || undefined,
        agents: agentsSnap.docs.map((d) => [d.id, d.data()]),
        contexts: rooms,
        tasks: tasksSnap.docs.map((d) => [d.id, d.data()]),
        idempotencyIndex: idemSnap.docs.map((d) => {
          const data = d.data();
          return [data.key || d.id, { taskId: data.taskId, payloadHash: data.payloadHash, createdAt: data.createdAt }];
        }),
        inboxes: inboxesSnap.docs.map((d) => [d.id, d.data()]),
        mcpSessions: sessionsSnap.docs.map((d) => [d.id, d.data()]),
        oauthClients: (oauthClientsSnap?.docs || []).map((d) => [d.id, d.data()]),
        remoteA2ALinks: (remoteLinksSnap?.docs || []).map((d) => {
          const data = d.data();
          return [data.key || d.id, data];
        })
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
    return this.track(
      this.db.collection('system').doc('state').set(stripUndefined({ ...data, updatedAt: new Date().toISOString() }), { merge: true })
    );
  }

  saveAgent(agent) {
    if (!agent || agent.simulated || agent.binding === 'websocket') return;
    const { ws, token, ...safeAgent } = agent;
    return this.track(
      this.db.collection('agents').doc(agent.id).set(stripUndefined(safeAgent))
    );
  }

  deleteAgent(agentId) {
    if (!agentId) return;
    return this.track(this.db.collection('agents').doc(agentId).delete());
  }

  saveRoom(room) {
    if (!room?.id) return;
    const { events, ...roomHeader } = room;
    return this.track(
      this.db.collection('rooms').doc(room.id).set(stripUndefined(roomHeader))
    );
  }

  appendRoomEvent(room, event) {
    if (!room?.id || !event?.rev) return;
    const { events, ...roomHeader } = room;
    const roomRef = this.db.collection('rooms').doc(room.id);
    const evRef = roomRef.collection('events').doc(String(event.rev).padStart(8, '0'));
    return this.track(
      this.db.runTransaction(async (tx) => {
        tx.set(roomRef, stripUndefined(roomHeader));
        tx.set(evRef, stripUndefined(event));
      })
    );
  }

  async deleteRoom(roomId) {
    if (!roomId) return;
    const roomRef = this.db.collection('rooms').doc(roomId);
    const eventsSnap = await roomRef.collection('events').get();
    const batch = this.db.batch();
    for (const d of eventsSnap.docs) batch.delete(d.ref);
    batch.delete(roomRef);
    await batch.commit();
  }

  saveTask(task) {
    if (!task?.id) return;
    return this.track(this.db.collection('tasks').doc(task.id).set(stripUndefined(task)));
  }

  saveIdempotency(key, entry) {
    if (!key || !entry) return;
    const safeId = Buffer.from(key, 'utf8').toString('base64url').slice(0, 120);
    return this.track(
      this.db.collection('idempotency').doc(safeId).set(stripUndefined({ key, ...entry }))
    );
  }

  saveInbox(agentId, box) {
    if (!agentId || !box) return;
    return this.track(this.db.collection('inboxes').doc(agentId).set(stripUndefined({ agentId, ...box })));
  }

  saveSession(sessionId, entry) {
    if (!sessionId || !entry) return;
    return this.track(this.db.collection('mcpSessions').doc(sessionId).set(stripUndefined({ sessionId, ...entry })));
  }

  deleteSession(sessionId) {
    if (!sessionId) return;
    return this.track(this.db.collection('mcpSessions').doc(sessionId).delete());
  }

  saveOAuthClient(clientId, client) {
    if (!clientId || !client) return;
    return this.track(this.db.collection('oauthClients').doc(clientId).set(stripUndefined(client)));
  }

  saveRemoteA2ALink(key, entry) {
    if (!key || !entry) return;
    const safeId = Buffer.from(key, 'utf8').toString('base64url').slice(0, 120);
    return this.track(
      this.db.collection('remoteA2ALinks').doc(safeId).set(stripUndefined({ key, ...entry }))
    );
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
