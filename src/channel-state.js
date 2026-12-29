import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isSafeKey(key) {
  return typeof key === 'string' && key.length > 0 && !FORBIDDEN_KEYS.has(key);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertSafeId(value, label) {
  if (value === undefined || value === null || value === '') return;
  if (typeof value !== 'string' || !isSafeKey(value)) {
    throw new TypeError(`Invalid ${label}`);
  }
}

function copySafeRecord(raw) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const k of Object.keys(raw)) {
    if (isSafeKey(k)) out[k] = raw[k];
  }
  return out;
}

function toSafeMap(raw) {
  const out = Object.create(null);
  if (!isPlainObject(raw)) return out;
  for (const k of Object.keys(raw)) {
    if (!isSafeKey(k)) continue;
    const v = raw[k];
    if (!isPlainObject(v)) continue;
    out[k] = copySafeRecord(v);
  }
  return out;
}

function warnStderr(msg) {
  try {
    process.stderr.write(`[opentalkback:state] ${msg}\n`);
  } catch {
    // ignore stderr write failures
  }
}

function assertNotSymlinkOrNonFile(targetPath, label = 'file') {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to use symlink ${label}: ${targetPath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Refusing to use non-file ${label}: ${targetPath}`);
  }
  return st;
}

function writePrivateJsonAtomic(filePath, payload) {
  assertNotSymlinkOrNonFile(filePath, 'state file');
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(8).toString('hex')}`;
  let fd = null;
  let tmpCreated = false;
  try {
    fd = fs.openSync(tmp, 'wx', 0o600);
    tmpCreated = true;
    fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, payload, 'utf8');
    fs.closeSync(fd);
    fd = null;
    assertNotSymlinkOrNonFile(tmp, 'temp file');
    assertNotSymlinkOrNonFile(filePath, 'state file');
    fs.renameSync(tmp, filePath);
    tmpCreated = false;
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
    if (tmpCreated) {
      try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    }
  }
}

const MAX_PERSISTED_TEXT_CHARS = 32768;
const TEXT_TRUNCATION_NOTICE = '\n\n[truncated: exceeded 32768 persisted chars; use get_task for full body]';

function capEntryText(text) {
  const str = String(text ?? '');
  if (str.length <= MAX_PERSISTED_TEXT_CHARS) return str;
  const keep = Math.max(0, MAX_PERSISTED_TEXT_CHARS - TEXT_TRUNCATION_NOTICE.length);
  return `${str.slice(0, keep)}${TEXT_TRUNCATION_NOTICE}`;
}

function renameCorruptBackup(filePath, expectedStat = null) {
  const currentSt = assertNotSymlinkOrNonFile(filePath, 'state file');
  if (!currentSt) return null;
  if (expectedStat && (currentSt.dev !== expectedStat.dev || currentSt.ino !== expectedStat.ino)) {
    return null;
  }
  const base = `${filePath}.corrupt-${Date.now()}`;
  let backupPath = `${base}-${crypto.randomBytes(4).toString('hex')}`;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      fs.lstatSync(backupPath);
      backupPath = `${base}-${crypto.randomBytes(4).toString('hex')}`;
      continue;
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    fs.renameSync(filePath, backupPath);
    try {
      const bst = fs.lstatSync(backupPath);
      if (!bst.isSymbolicLink() && bst.isFile()) {
        fs.chmodSync(backupPath, 0o600);
      }
    } catch { /* ignore */ }
    return backupPath;
  }
  throw new Error(`Unable to allocate corrupt backup path for ${filePath}`);
}

/**
 * Durable local state store for the per-session Claude Code Channel adapter.
 * Uses atomic symlink-safe 0600 temp-file + rename persistence when `filePath` is provided,
 * or runs purely in memory when `filePath` is null.
 *
 * Critical mutations (`recordInbound`, `markPushed`, `markAcked`, `markReplied`,
 * `markUnacknowledged`, `markBlocked`, `markRoomResolved`, `recordOutbound`,
 * `recordBlocked`, `markEventSeen`) remain strictly synchronous; only `setCursor`
 * heartbeat updates are debounced and flushed via `flush()`.
 */
export class ChannelStateStore {
  constructor({ filePath = null, maxEntries = 500, cursorDebounceMs = 1000 } = {}) {
    this.filePath = filePath || null;
    this.maxEntries = maxEntries;
    const parsedDebounce = Number(cursorDebounceMs);
    this.cursorDebounceMs = Number.isFinite(parsedDebounce) ? Math.max(0, parsedDebounce) : 1000;
    this._dirReady = false;
    this._cursorDirty = false;
    this._cursorFlushTimer = null;
    this.cursor = null;
    this.inbound = Object.create(null); // messageId -> record
    this.outbound = Object.create(null); // requestId -> record
    this.seenEvents = Object.create(null); // eventKey -> { seenAt, ...meta }
    this.blockedCount = 0;
    this.recentBlocked = [];
    this.load();
  }

  _reset() {
    this.cursor = null;
    this.inbound = Object.create(null);
    this.outbound = Object.create(null);
    this.seenEvents = Object.create(null);
    this.blockedCount = 0;
    this.recentBlocked = [];
  }

  _clearCursorTimer() {
    if (this._cursorFlushTimer) {
      clearTimeout(this._cursorFlushTimer);
      this._cursorFlushTimer = null;
    }
  }

  _ensureDir() {
    if (!this.filePath || this._dirReady) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    this._dirReady = true;
  }

  load() {
    if (!this.filePath) return;
    let fd = null;
    let raw = null;
    let fileStat = null;
    try {
      const st = assertNotSymlinkOrNonFile(this.filePath, 'state file');
      if (!st) return;
      const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
      fd = fs.openSync(this.filePath, openFlags);
      const fst = fs.fstatSync(fd);
      if (!fst.isFile()) {
        warnStderr(`Refusing to load non-file state path: ${this.filePath}`);
        return;
      }
      fileStat = { dev: fst.dev, ino: fst.ino };
      raw = fs.readFileSync(fd, 'utf8');
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        warnStderr(`Failed to load state file ${this.filePath}: ${err.message}`);
      }
      return;
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
      }
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
      if (!isPlainObject(parsed)) {
        throw new SyntaxError('State root must be a JSON object');
      }
    } catch (err) {
      try {
        const backupPath = renameCorruptBackup(this.filePath, fileStat);
        if (backupPath) {
          warnStderr(`Corrupt state file ${this.filePath} (${err.message}); moved to ${backupPath} and starting fresh.`);
        } else {
          warnStderr(`Corrupt state file ${this.filePath} (${err.message}); file changed before rename; starting fresh.`);
        }
      } catch (backupErr) {
        warnStderr(`Corrupt state file ${this.filePath} (${err.message}); backup failed (${backupErr.message}); starting fresh.`);
      }
      this._reset();
      return;
    }

    if (typeof parsed.cursor === 'string' || parsed.cursor === null) {
      this.cursor = parsed.cursor;
    }
    if (isPlainObject(parsed.inbound)) {
      this.inbound = toSafeMap(parsed.inbound);
      for (const entry of Object.values(this.inbound)) {
        if (entry && typeof entry.text === 'string' && entry.text.length > MAX_PERSISTED_TEXT_CHARS) {
          entry.text = capEntryText(entry.text);
        }
      }
    }
    if (isPlainObject(parsed.outbound)) {
      this.outbound = toSafeMap(parsed.outbound);
    }
    if (isPlainObject(parsed.seenEvents)) {
      this.seenEvents = toSafeMap(parsed.seenEvents);
    }
    if (typeof parsed.blockedCount === 'number' && Number.isFinite(parsed.blockedCount) && parsed.blockedCount >= 0) {
      this.blockedCount = parsed.blockedCount;
    }
    if (Array.isArray(parsed.recentBlocked)) {
      this.recentBlocked = parsed.recentBlocked.slice(-50).filter(isPlainObject).map(copySafeRecord);
    }
  }

  save() {
    if (!this.filePath) return;
    this._clearCursorTimer();
    const safeInbound = Object.create(null);
    for (const [k, entry] of Object.entries(this.inbound)) {
      if (entry && typeof entry.text === 'string' && entry.text.length > MAX_PERSISTED_TEXT_CHARS) {
        safeInbound[k] = { ...entry, text: capEntryText(entry.text) };
      } else {
        safeInbound[k] = entry;
      }
    }
    const payload = JSON.stringify({
      version: 1,
      cursor: this.cursor,
      inbound: safeInbound,
      outbound: this.outbound,
      seenEvents: this.seenEvents,
      blockedCount: this.blockedCount,
      recentBlocked: this.recentBlocked
    });
    this._ensureDir();
    try {
      writePrivateJsonAtomic(this.filePath, payload);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        this._dirReady = false;
        this._ensureDir();
        writePrivateJsonAtomic(this.filePath, payload);
      } else {
        throw err;
      }
    }
    this._cursorDirty = false;
  }

  flush() {
    this._clearCursorTimer();
    if (this._cursorDirty) {
      this.save();
    }
  }

  _pruneMap(mapObj, timeKey) {
    const keys = Object.keys(mapObj);
    if (keys.length <= this.maxEntries) return;
    const decorated = keys.map((key) => ({
      key,
      ts: Date.parse(mapObj[key]?.[timeKey] || '') || 0
    }));
    decorated.sort((a, b) => a.ts - b.ts);
    const removeCount = decorated.length - this.maxEntries;
    for (let i = 0; i < removeCount; i += 1) {
      delete mapObj[decorated[i].key];
    }
  }

  prune(target = null) {
    if (!target || target === 'inbound') this._pruneMap(this.inbound, 'receivedAt');
    if (!target || target === 'outbound') this._pruneMap(this.outbound, 'sentAt');
    if (!target || target === 'seenEvents') this._pruneMap(this.seenEvents, 'seenAt');
  }

  setCursor(cursor) {
    if (!cursor || typeof cursor !== 'string' || cursor === this.cursor) return;
    this.cursor = cursor;
    if (!this.filePath) return;
    this._cursorDirty = true;
    if (this.cursorDebounceMs <= 0) {
      this.save();
      return;
    }
    if (!this._cursorFlushTimer) {
      this._cursorFlushTimer = setTimeout(() => {
        this._cursorFlushTimer = null;
        if (this._cursorDirty) {
          try {
            this.save();
          } catch (err) {
            warnStderr(`Failed to flush cursor to ${this.filePath}: ${err.message}`);
          }
        }
      }, this.cursorDebounceMs);
      this._cursorFlushTimer.unref?.();
    }
  }

  findByMessageId(messageId) {
    if (!isSafeKey(messageId) || !Object.hasOwn(this.inbound, messageId)) return null;
    return this.inbound[messageId] || null;
  }

  findByTaskId(taskId) {
    if (!isSafeKey(taskId)) return null;
    for (const entry of Object.values(this.inbound)) {
      if (entry && entry.taskId === taskId) return entry;
    }
    return null;
  }

  resolveInbound(ref) {
    if (!ref) return null;
    if (typeof ref === 'string') {
      return this.findByTaskId(ref) || this.findByMessageId(ref);
    }
    return (ref.taskId && this.findByTaskId(ref.taskId)) || (ref.messageId && this.findByMessageId(ref.messageId)) || null;
  }

  recordInbound({
    messageId,
    taskId = null,
    roomId = null,
    fromAgent,
    text = '',
    rev = null,
    expectReply = true,
    receivedAt = new Date().toISOString()
  }) {
    assertSafeId(messageId, 'messageId');
    assertSafeId(taskId, 'taskId');
    const existing = (messageId && this.findByMessageId(messageId)) || (taskId && this.findByTaskId(taskId));
    if (existing) {
      if (existing.state === 'blocked') {
        return { entry: existing, isNew: false };
      }
      let changed = false;
      if (!existing.taskId && taskId) { existing.taskId = taskId; changed = true; }
      if (!existing.roomId && roomId) { existing.roomId = roomId; changed = true; }
      if (!existing.text && text) { existing.text = capEntryText(text); changed = true; }
      if (existing.rev === null && typeof rev === 'number') { existing.rev = rev; changed = true; }
      if (changed) this.save();
      return { entry: existing, isNew: false };
    }
    const key = messageId || taskId || `msg_${crypto.randomBytes(6).toString('hex')}`;
    const entry = {
      messageId: key,
      taskId: taskId || null,
      roomId: roomId || null,
      fromAgent: fromAgent || 'unknown',
      text: capEntryText(text),
      rev: typeof rev === 'number' ? rev : null,
      expectReply: expectReply !== false,
      receivedAt,
      state: 'queued',
      pushAttempts: 0,
      lastPushAt: null,
      ackedAt: null,
      ackState: null,
      ackNote: null,
      repliedAt: null,
      replyMessageId: null,
      droppedSuspected: false
    };
    this.inbound[key] = entry;
    this.prune('inbound');
    this.save();
    return { entry, isNew: true };
  }

  markPushed(ref, { at = new Date().toISOString() } = {}) {
    const entry = this.resolveInbound(ref);
    if (!entry) return null;
    if (entry.state === 'blocked') return entry;
    if (entry.state === 'queued') entry.state = 'pushed';
    entry.pushAttempts = (entry.pushAttempts || 0) + 1;
    entry.lastPushAt = at;
    this.save();
    return entry;
  }

  markAcked(ref, { state = 'received', note = null, at = new Date().toISOString() } = {}) {
    const entry = this.resolveInbound(ref);
    if (!entry) return null;
    if (entry.state === 'blocked') return entry;
    if (entry.state !== 'replied') {
      entry.state = 'acked';
    }
    entry.ackState = state;
    entry.ackedAt = entry.ackedAt || at;
    if (note) entry.ackNote = String(note).slice(0, 400);
    entry.droppedSuspected = false;
    this.save();
    return entry;
  }

  markReplied(ref, { replyMessageId = null, at = new Date().toISOString() } = {}) {
    const entry = this.resolveInbound(ref);
    if (!entry) return null;
    if (entry.state === 'blocked') return entry;
    entry.state = 'replied';
    entry.ackState = 'completed';
    entry.repliedAt = entry.repliedAt || at;
    if (replyMessageId) entry.replyMessageId = replyMessageId;
    entry.droppedSuspected = false;
    this.save();
    return entry;
  }

  markUnacknowledged(ref, { at = new Date().toISOString() } = {}) {
    const entry = this.resolveInbound(ref);
    if (!entry) return null;
    if (entry.state === 'replied' || entry.state === 'acked' || entry.state === 'blocked') return entry;
    entry.state = 'unacknowledged';
    entry.ackState = 'unacknowledged';
    entry.droppedSuspected = true;
    entry.ackedAt = entry.ackedAt || at;
    this.save();
    return entry;
  }

  markBlocked(ref, { reason = 'sender_revoked', at = new Date().toISOString() } = {}) {
    const entry = (typeof ref === 'string' && isSafeKey(ref) && Object.hasOwn(this.inbound, ref))
      ? this.inbound[ref]
      : this.resolveInbound(ref);
    if (!entry) return null;
    entry.state = 'blocked';
    entry.ackState = 'blocked';
    entry.ackNote = String(reason || 'sender_revoked').slice(0, 400);
    entry.droppedSuspected = false;
    entry.ackedAt = entry.ackedAt || at;
    this.save();
    return entry;
  }

  getPendingUnacked() {
    return Object.values(this.inbound).filter(
      (e) => e && (e.state === 'queued' || e.state === 'pushed')
    );
  }

  recordOutbound({ requestId, taskId = null, messageId = null, toAgent, roomId = null, sentAt = new Date().toISOString() }) {
    if (!requestId) return null;
    assertSafeId(requestId, 'requestId');
    assertSafeId(taskId, 'taskId');
    assertSafeId(messageId, 'messageId');
    const entry = { requestId, taskId, messageId, toAgent, roomId, sentAt };
    this.outbound[requestId] = entry;
    this.prune('outbound');
    this.save();
    return entry;
  }

  getOutbound(requestId) {
    if (!isSafeKey(requestId) || !Object.hasOwn(this.outbound, requestId)) return null;
    return this.outbound[requestId] || null;
  }

  recordBlocked({ fromAgent, roomId = null, messageId = null, taskId = null, reason = 'sender_not_allowed' }) {
    this.blockedCount += 1;
    this.recentBlocked.push({
      fromAgent: fromAgent || 'unknown',
      roomId,
      messageId,
      taskId,
      reason,
      at: new Date().toISOString()
    });
    if (this.recentBlocked.length > 50) {
      this.recentBlocked = this.recentBlocked.slice(-50);
    }
    this.save();
  }

  markRoomResolved(roomId, { ackState = 'completed', note = 'room_closed', at = new Date().toISOString() } = {}) {
    if (!roomId) return 0;
    let count = 0;
    for (const entry of Object.values(this.inbound)) {
      if (!entry || entry.roomId !== roomId) continue;
      if (entry.state !== 'queued' && entry.state !== 'pushed') continue;
      entry.state = 'acked';
      entry.ackState = ackState;
      entry.ackedAt = entry.ackedAt || at;
      entry.ackNote = String(note || 'room_closed').slice(0, 400);
      entry.droppedSuspected = false;
      count += 1;
    }
    if (count > 0) this.save();
    return count;
  }

  hasSeenEvent(key) {
    return Boolean(isSafeKey(key) && Object.hasOwn(this.seenEvents, key) && this.seenEvents[key]);
  }

  markEventSeen(key, meta = {}) {
    if (!key) return true;
    assertSafeId(key, 'event key');
    if (Object.hasOwn(this.seenEvents, key)) return false;
    const safeMeta = copySafeRecord(meta);
    this.seenEvents[key] = { ...safeMeta, seenAt: new Date().toISOString() };
    this.prune('seenEvents');
    this.save();
    return true;
  }

  summary() {
    const entries = Object.values(this.inbound);
    return {
      cursor: this.cursor,
      inboundTotal: entries.length,
      pendingCount: entries.filter((e) => e.state === 'queued' || e.state === 'pushed').length,
      ackedCount: entries.filter((e) => e.state === 'acked').length,
      repliedCount: entries.filter((e) => e.state === 'replied').length,
      unacknowledgedCount: entries.filter((e) => e.state === 'unacknowledged').length,
      seenEventsCount: Object.keys(this.seenEvents).length,
      outboundTotal: Object.keys(this.outbound).length,
      blockedCount: this.blockedCount,
      recentBlocked: this.recentBlocked.slice(-10)
    };
  }
}
