import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/**
 * Durable local state store for the per-session Claude Code Channel adapter.
 * Uses atomic temp-file + rename persistence when `filePath` is provided,
 * or runs purely in memory when `filePath` is null.
 */
export class ChannelStateStore {
  constructor({ filePath = null, maxEntries = 500 } = {}) {
    this.filePath = filePath || null;
    this.maxEntries = maxEntries;
    this.cursor = null;
    this.inbound = {}; // messageId -> record
    this.outbound = {}; // requestId -> record
    this.seenEvents = {}; // eventKey -> { seenAt, ...meta }
    this.blockedCount = 0;
    this.recentBlocked = [];
    this.load();
  }

  load() {
    if (!this.filePath) return;
    try {
      if (!fs.existsSync(this.filePath)) return;
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object') return;
      if (typeof parsed.cursor === 'string' || parsed.cursor === null) {
        this.cursor = parsed.cursor;
      }
      if (parsed.inbound && typeof parsed.inbound === 'object') {
        this.inbound = parsed.inbound;
      }
      if (parsed.outbound && typeof parsed.outbound === 'object') {
        this.outbound = parsed.outbound;
      }
      if (parsed.seenEvents && typeof parsed.seenEvents === 'object') {
        this.seenEvents = parsed.seenEvents;
      }
      if (typeof parsed.blockedCount === 'number') {
        this.blockedCount = parsed.blockedCount;
      }
      if (Array.isArray(parsed.recentBlocked)) {
        this.recentBlocked = parsed.recentBlocked.slice(-50);
      }
    } catch {
      // Ignore missing or corrupted state file; start fresh cleanly.
    }
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    const payload = JSON.stringify({
      version: 1,
      cursor: this.cursor,
      inbound: this.inbound,
      outbound: this.outbound,
      seenEvents: this.seenEvents,
      blockedCount: this.blockedCount,
      recentBlocked: this.recentBlocked
    }, null, 2);
    fs.writeFileSync(tmp, payload, 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  prune() {
    const pruneMap = (mapObj, timeKey) => {
      const keys = Object.keys(mapObj);
      if (keys.length <= this.maxEntries) return;
      keys.sort((a, b) => Date.parse(mapObj[a]?.[timeKey] || 0) - Date.parse(mapObj[b]?.[timeKey] || 0));
      const removeCount = keys.length - this.maxEntries;
      for (let i = 0; i < removeCount; i += 1) {
        delete mapObj[keys[i]];
      }
    };
    pruneMap(this.inbound, 'receivedAt');
    pruneMap(this.outbound, 'sentAt');
    pruneMap(this.seenEvents, 'seenAt');
  }

  setCursor(cursor) {
    if (cursor && cursor !== this.cursor) {
      this.cursor = cursor;
      this.save();
    }
  }

  findByMessageId(messageId) {
    if (!messageId) return null;
    return this.inbound[messageId] || null;
  }

  findByTaskId(taskId) {
    if (!taskId) return null;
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
    const existing = (messageId && this.inbound[messageId]) || (taskId && this.findByTaskId(taskId));
    if (existing) {
      let changed = false;
      if (!existing.taskId && taskId) { existing.taskId = taskId; changed = true; }
      if (!existing.roomId && roomId) { existing.roomId = roomId; changed = true; }
      if (!existing.text && text) { existing.text = text; changed = true; }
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
      text: String(text || ''),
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
    this.prune();
    this.save();
    return { entry, isNew: true };
  }

  markPushed(ref, { at = new Date().toISOString() } = {}) {
    const entry = this.resolveInbound(ref);
    if (!entry) return null;
    if (entry.state === 'queued') entry.state = 'pushed';
    entry.pushAttempts = (entry.pushAttempts || 0) + 1;
    entry.lastPushAt = at;
    this.save();
    return entry;
  }

  markAcked(ref, { state = 'received', note = null, at = new Date().toISOString() } = {}) {
    const entry = this.resolveInbound(ref);
    if (!entry) return null;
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
    if (entry.state === 'replied' || entry.state === 'acked') return entry;
    entry.state = 'unacknowledged';
    entry.ackState = 'unacknowledged';
    entry.droppedSuspected = true;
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
    const entry = { requestId, taskId, messageId, toAgent, roomId, sentAt };
    this.outbound[requestId] = entry;
    this.prune();
    this.save();
    return entry;
  }

  getOutbound(requestId) {
    return requestId ? (this.outbound[requestId] || null) : null;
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
    return Boolean(key && this.seenEvents[key]);
  }

  markEventSeen(key, meta = {}) {
    if (!key) return true;
    if (this.seenEvents[key]) return false;
    this.seenEvents[key] = { ...meta, seenAt: new Date().toISOString() };
    this.prune();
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
