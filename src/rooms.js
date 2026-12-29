import crypto from 'node:crypto';
import { canOperatorAccessOwner } from './auth.js';
import { sanitizeLabel, scanValueForSecrets } from './security.js';
import { TASK_STATE } from './store.js';

export const ROOMS_EXTENSION_URI = 'https://openboardroom.dev/extensions/rooms/v1';
export const MAX_CONTEXT_REQUESTS_PER_ROOM = 3;
const TURN_EXTENSION = 5;
const MAX_ROOM_TURNS = 50;

function scanStringChunked(str, { maxBytes = 131072 } = {}) {
  if (typeof str !== 'string' || str.length === 0) return { blocked: false };
  const chunkChars = 32768; // 32768 * 4 <= 131072 UTF-8 bytes even for 4-byte chars
  const overlapChars = 2048;
  const stepChars = chunkChars - overlapChars;
  if (str.length <= chunkChars) {
    return scanValueForSecrets(str, { maxBytes, maxDepth: 1 });
  }
  for (let offset = 0; offset < str.length; offset += stepChars) {
    const slice = str.slice(offset, offset + chunkChars);
    const hit = scanValueForSecrets(slice, { maxBytes, maxDepth: 1 });
    if (hit?.blocked) return hit;
    if (offset + chunkChars >= str.length) break;
  }
  return { blocked: false };
}

const INVISIBLE_CHAR_RE = /[\u0000-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const LEADING_TAG_PUNCT_RE = /[\s/\\]/;

function wrapUntrustedPeerText(source, text) {
  const safeSource = sanitizeLabel(source, 'peer');
  const raw = String(text ?? '');
  const escaped = raw.replace(/<([^<]*)/g, (match, rest) => {
    let prefix = '';
    for (let i = 0; i < rest.length && prefix.length < 22; i += 1) {
      const ch = rest[i];
      if (INVISIBLE_CHAR_RE.test(ch)) continue;
      if (LEADING_TAG_PUNCT_RE.test(ch)) {
        if (prefix.length === 0) continue;
        break;
      }
      prefix += ch.toLowerCase();
    }
    return prefix === 'untrusted_peer_content' ? `&lt;${rest}` : match;
  });
  return `<untrusted_peer_content source="${safeSource}">\n${escaped}\n</untrusted_peer_content>`;
}

function scanValueChunked(value, { maxDepth = 64, maxBytes = 131072 } = {}) {
  const seen = new WeakMap();
  const visit = (node, depth) => {
    if (depth > maxDepth) {
      return { blocked: true, rule: 'max_depth_exceeded', label: 'nested payload depth limit exceeded' };
    }
    if (node === null || node === undefined) return { blocked: false };
    if (typeof node === 'string') return scanStringChunked(node, { maxBytes });
    if (typeof node !== 'object') return { blocked: false };
    if (
      node instanceof Date ||
      node instanceof RegExp ||
      Buffer.isBuffer(node) ||
      ArrayBuffer.isView(node) ||
      node instanceof ArrayBuffer
    ) {
      return { blocked: false };
    }
    if (seen.has(node) && seen.get(node) <= depth) return { blocked: false };
    seen.set(node, depth);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        const hit = visit(node[i], depth + 1);
        if (hit?.blocked) return hit;
      }
      return { blocked: false };
    }
    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const keyHit = scanStringChunked(key, { maxBytes });
      if (keyHit?.blocked) return keyHit;
      const valHit = visit(node[key], depth + 1);
      if (valHit?.blocked) return valHit;
    }
    return { blocked: false };
  };
  return visit(value, 0);
}

function assertNoSecretsChunked(value, label = 'content') {
  const hit = scanValueChunked(value);
  if (hit?.blocked) {
    const err = new Error(`Blocked ${label} (${hit.label || 'secret credential'} detected). It was not stored. Consider rotating the key.`);
    err.httpStatus = 422;
    err.code = 'secret_blocked';
    throw err;
  }
}

function assertHumanRoomAccess(room, { operator = null, authEnabled = undefined, allowedEmails = undefined, actionLabel = 'modify room', store = null } = {}) {
  if (
    operator !== null &&
    operator !== undefined &&
    (typeof operator !== 'object' || ('ok' in operator && operator.ok !== true))
  ) {
    const err = new Error(`Only the Room owner can ${actionLabel}.`);
    err.httpStatus = 403;
    throw err;
  }
  const targetOwner = room.ownerUid || 'local-operator';
  const effectiveAuthEnabled = authEnabled !== undefined
    ? authEnabled
    : (store?.operatorAuth?.enabled === true ? true : undefined);
  const effectiveAllowedEmails = authEnabled !== undefined
    ? allowedEmails
    : (store?.operatorAuth?.enabled === true ? store.operatorAuth.allowedEmails : allowedEmails);
  if (effectiveAuthEnabled !== undefined) {
    if (!canOperatorAccessOwner(operator, targetOwner, { enabled: effectiveAuthEnabled, allowedEmails: effectiveAllowedEmails })) {
      const err = new Error(`Only the Room owner can ${actionLabel}.`);
      err.httpStatus = 403;
      throw err;
    }
    return;
  }
  const rawUid = operator?.user?.uid || operator?.uid || null;
  const uid = typeof rawUid === 'string' ? rawUid.trim() : '';
  if (store?.enforceOwnerIsolation === true) {
    if (!uid || uid !== targetOwner) {
      const err = new Error(`Only the Room owner can ${actionLabel}.`);
      err.httpStatus = 403;
      throw err;
    }
    return;
  }
  if (uid) {
    if (uid !== targetOwner) {
      const err = new Error(`Only the Room owner can ${actionLabel}.`);
      err.httpStatus = 403;
      throw err;
    }
    return;
  }
  if (targetOwner !== 'local-operator') {
    const err = new Error(`Only the Room owner can ${actionLabel}.`);
    err.httpStatus = 403;
    throw err;
  }
}

function assertRoomOpen(room, actionLabel = 'modify room') {
  if (room.closed) {
    const err = new Error(`Cannot ${actionLabel} on a closed Room.`);
    err.httpStatus = 409;
    throw err;
  }
}

function redactEmail(value) {
  return typeof value === 'string' && value.includes('@') ? 'human-operator' : value;
}

function redactApprovalReceipt(receipt) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return receipt;
  const { approverUid: _omitUid, ...rest } = receipt;
  if ('approver' in rest) {
    rest.approver = redactEmail(rest.approver);
  }
  return rest;
}

const MAX_BRIEF_ATTACHMENTS = 20;
const MAX_BRIEF_ATTACHMENTS_BYTES = 131072;
const MAX_BRIEF_KNOWN_CHARS = 4000;
const MAX_ARTIFACT_LIST_ITEMS = 100;

const HUMAN_OVERRIDE_EVENT_TYPES = new Set([
  'human.steer',
  'human.decide',
  'human.undo_decide',
  'human.drop_direction',
  'human.question_answered',
  'brief.updated'
]);

function truncateUtf8(str, maxBytes) {
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  const candidate = str.slice(0, maxBytes + 1);
  let out = '';
  let bytes = 0;
  for (const ch of candidate) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (bytes + chBytes > maxBytes) break;
    out += ch;
    bytes += chBytes;
  }
  return out;
}

export function ensureRoomFields(ctx, { ownerUid = 'local-operator', brief = null } = {}) {
  if (!ctx) return null;
  if (!ctx.ownerUid) ctx.ownerUid = ownerUid;
  if (typeof ctx.revision !== 'number') ctx.revision = 0;
  if (!ctx.brief) {
    ctx.brief = brief ? normalizeBrief(brief) : {
      goal: '',
      done_when: '',
      known: '',
      constraints: '',
      attachments: []
    };
  } else if (brief) {
    ctx.brief = normalizeBrief(brief, ctx.brief);
  }
  if (!ctx.board) {
    ctx.board = {
      decisions: [], // D items: proposed, disputed, agreed, withdrawn or you_decided
      disputes: [],  // Q items: open, resolved or you_decided; optionally linked by refDecisionId
      abandonedRanges: []
    };
  }
  if (!Array.isArray(ctx.events)) ctx.events = [];
  if (typeof ctx.lastHumanOverrideRev !== 'number') {
    let maxOverrideRev = 0;
    for (const ev of ctx.events) {
      if (ev && typeof ev.rev === 'number' && HUMAN_OVERRIDE_EVENT_TYPES.has(ev.type) && ev.rev > maxOverrideRev) {
        maxOverrideRev = ev.rev;
      }
    }
    ctx.lastHumanOverrideRev = maxOverrideRev;
  }
  if (!Array.isArray(ctx.heldDrafts)) ctx.heldDrafts = [];
  if (typeof ctx.paused !== 'boolean') ctx.paused = false;
  if (typeof ctx.pausing !== 'boolean') ctx.pausing = false;
  if (ctx.pausedBy === undefined) ctx.pausedBy = null;
  if (ctx.pausedAt === undefined) ctx.pausedAt = null;
  if (ctx.artifact === undefined) ctx.artifact = null;
  if (ctx.artifactProposal === undefined) ctx.artifactProposal = null;
  if (typeof ctx.contextRequestsUsed !== 'number') ctx.contextRequestsUsed = 0;
  if (!ctx.agentSeenRevision || typeof ctx.agentSeenRevision !== 'object') ctx.agentSeenRevision = {};
  if (!ctx.agentProgress || typeof ctx.agentProgress !== 'object' || Array.isArray(ctx.agentProgress)) ctx.agentProgress = {};
  if (ctx.pendingHumanQuestion === undefined) ctx.pendingHumanQuestion = null;
  if (ctx.inviteCode === undefined) ctx.inviteCode = null;
  if (ctx.inviteExpiresAt === undefined) ctx.inviteExpiresAt = null;
  if (typeof ctx.retentionDays !== 'number') ctx.retentionDays = 14;
  if (ctx.stayOpenUntil === undefined) ctx.stayOpenUntil = null;
  if (typeof ctx.liveRelay !== 'boolean') ctx.liveRelay = false;
  if (ctx.liveLastSpeaker === undefined) ctx.liveLastSpeaker = null;
  if (ctx.livePreferredTarget === undefined) ctx.livePreferredTarget = null;
  return ctx;
}

export function coerceBriefText(val) {
  if (typeof val === 'string') return val.trim();
  if (Array.isArray(val)) {
    return val.map((v) => String(v ?? '').trim()).filter(Boolean).join('; ');
  }
  if (val === undefined || val === null) return '';
  return String(val).trim();
}

export function normalizeBrief(input = {}, existing = null) {
  const base = existing || { goal: '', done_when: '', known: '', constraints: '', attachments: [] };
  const rawAtts = Array.isArray(input.attachments) ? input.attachments : base.attachments;
  const attachments = [];
  let usedAttBytes = 0;
  for (const att of (rawAtts || [])) {
    if (attachments.length >= MAX_BRIEF_ATTACHMENTS) break;
    if (!att || typeof att !== 'object' || Array.isArray(att)) continue;
    const rawContent = typeof att.content === 'string' ? att.content : (typeof att.text === 'string' ? att.text : null);
    let content = rawContent;
    let truncated = Boolean(att.truncated);
    if (rawContent !== null) {
      const remainingBytes = MAX_BRIEF_ATTACHMENTS_BYTES - usedAttBytes;
      if (remainingBytes <= 0) break;
      const contentBytes = Buffer.byteLength(rawContent, 'utf8');
      if (contentBytes > remainingBytes) {
        content = truncateUtf8(rawContent, remainingBytes);
        truncated = true;
        usedAttBytes += Buffer.byteLength(content, 'utf8');
      } else {
        usedAttBytes += contentBytes;
      }
    }
    const size = content !== null
      ? Buffer.byteLength(content, 'utf8')
      : (typeof att.size === 'number' && Number.isFinite(att.size) && att.size >= 0 ? att.size : 0);
    const hash = content !== null
      ? `sha256:${crypto.createHash('sha256').update(content, 'utf8').digest('hex').slice(0, 16)}`
      : (att.hash || null);
    const idx = attachments.length;
    attachments.push({
      id: att.id || `att_${idx + 1}_${crypto.randomBytes(3).toString('hex')}`,
      name: String(att.name || `attachment-${idx + 1}`).slice(0, 120),
      mediaType: String(att.mediaType || att.type || 'text/plain').slice(0, 80),
      size,
      summary: String(att.summary || '').slice(0, 240),
      hash,
      content,
      ...(truncated ? { truncated: true } : {}),
      addedBy: att.addedBy || null,
      addedAt: att.addedAt || new Date().toISOString()
    });
  }

  return {
    goal: input.goal !== undefined ? coerceBriefText(input.goal).slice(0, 500) : base.goal,
    done_when: input.done_when !== undefined ? coerceBriefText(input.done_when).slice(0, 500) : base.done_when,
    known: input.known !== undefined ? coerceBriefText(input.known).slice(0, MAX_BRIEF_KNOWN_CHARS) : base.known,
    constraints: input.constraints !== undefined ? coerceBriefText(input.constraints).slice(0, 2000) : base.constraints,
    attachments
  };
}

const DO_NOT_CLOSE_RE = /\b(?:do\s+not|don'?t|never|avoid)\s+(?:close|finish)\b|\b(?:keep|leave|stay|remain)\s+(?:(?:this|the|both|all|isolated|test|open)\s+){0,4}(?:rooms?|threads?|conversations?)?\s*open\b/i;
const DO_NOT_EXTEND_RE = /\b(?:do\s+not|don'?t|never|avoid|decline)\s+(?:extend|extending|extension)\b/i;

export function analyzeBriefConstraints(brief) {
  if (!brief || typeof brief !== 'object') {
    return { forbidsClosing: false, forbidsExtending: false };
  }
  const combined = [brief.goal, brief.done_when, brief.constraints, brief.known]
    .filter((v) => typeof v === 'string' && v.trim())
    .join('\n');
  return {
    forbidsClosing: DO_NOT_CLOSE_RE.test(combined),
    forbidsExtending: DO_NOT_EXTEND_RE.test(combined)
  };
}

export function briefForbidsClosing(brief) {
  return analyzeBriefConstraints(brief).forbidsClosing;
}

export function briefForbidsExtending(brief) {
  return analyzeBriefConstraints(brief).forbidsExtending;
}

export function appendRoomEvent(store, room, { type, authorId, authorRole = 'agent', basedOnRevision = null, payload = {} }) {
  ensureRoomFields(room);
  room.revision += 1;
  const now = new Date().toISOString();
  const event = {
    rev: room.revision,
    type,
    authorId,
    authorRole,
    basedOnRevision: typeof basedOnRevision === 'number' ? basedOnRevision : room.revision - 1,
    payload,
    createdAt: now
  };
  if (HUMAN_OVERRIDE_EVENT_TYPES.has(type)) {
    room.lastHumanOverrideRev = event.rev;
  }
  room.events.push(event);
  if (room.events.length > 300) {
    room.events.shift();
  }
  room.updatedAt = now;

  if (authorRole === 'agent' && authorId) {
    const prevSeen = room.agentSeenRevision[authorId] || 0;
    const effectiveSeen = typeof basedOnRevision === 'number'
      ? Math.max(prevSeen, Math.min(basedOnRevision, room.revision - 1))
      : prevSeen;
    const hasUnreadFromOthers = room.events.some(
      (ev) => ev.rev > effectiveSeen && ev.rev < room.revision && ev.authorId !== authorId
    );
    if (!hasUnreadFromOthers) {
      room.agentSeenRevision[authorId] = room.revision;
    } else if (effectiveSeen > prevSeen) {
      room.agentSeenRevision[authorId] = effectiveSeen;
    }
  }

  if (store.persistence?.appendRoomEvent) {
    store.persistence.appendRoomEvent(room, event);
  } else {
    store.persist();
  }

  store.emit(`room:${room.id}`, { room, event });
  store.emitObserver('room.updated', serializeRoomForUi(store, room));
  return event;
}

export function recordAgentSeenRevision(store, room, agentId, rev) {
  if (!room || !agentId || typeof rev !== 'number') return;
  ensureRoomFields(room);
  const prev = room.agentSeenRevision[agentId] || 0;
  if (rev > prev) {
    room.agentSeenRevision[agentId] = rev;
    if (store.persistence?.saveRoom) {
      store.persistence.saveRoom(room);
    } else {
      store.persist();
    }
    store.emitObserver('room.updated', serializeRoomForUi(store, room));
  }
}

/**
 * Checks whether any human intervention committed strictly after `basedOnRevision`.
 */
export function findMissedHumanInterventions(room, basedOnRevision) {
  if (!room || typeof basedOnRevision !== 'number') return [];
  ensureRoomFields(room);
  if (basedOnRevision >= room.revision) return [];
  const inBuffer = room.events.filter((ev) => ev.rev > basedOnRevision && HUMAN_OVERRIDE_EVENT_TYPES.has(ev.type));
  if (inBuffer.length > 0) return inBuffer;
  if (room.lastHumanOverrideRev > basedOnRevision) {
    return [{
      rev: room.lastHumanOverrideRev,
      type: 'human.override_evicted',
      authorId: 'human-operator',
      authorRole: 'human_operator',
      evicted: true,
      payload: {
        evicted: true,
        note: `Human intervention at rev ${room.lastHumanOverrideRev} was evicted from the in-memory event ring buffer.`
      }
    }];
  }
  return [];
}

export function holdStaleDraft(store, room, { taskId = null, authorId, basedOnRevision, message, boardOps = null, reason = 'human_intervention' }) {
  ensureRoomFields(room);
  const draft = {
    id: `dft_${crypto.randomBytes(5).toString('hex')}`,
    taskId,
    authorId,
    basedOnRevision,
    currentRevisionAtHold: room.revision,
    message,
    boardOps,
    reason,
    status: 'held',
    createdAt: new Date().toISOString()
  };
  room.heldDrafts.push(draft);
  if (room.heldDrafts.length > 50) {
    room.heldDrafts.splice(0, room.heldDrafts.length - 50);
  }
  appendRoomEvent(store, room, {
    type: 'draft.held',
    authorId,
    authorRole: 'system',
    basedOnRevision,
    payload: {
      draftId: draft.id,
      taskId,
      authorId,
      basedOnRevision,
      reason,
      preview: String(message || '').slice(0, 200)
    }
  });
  return draft;
}

function resolveDispute(dispute, authorId, resolution) {
  dispute.status = 'resolved';
  dispute.resolvedBy = authorId;
  dispute.resolution = resolution;
}

/**
 * Applies optional `boardOps` from an agent turn.
 * Atomic by default: validates all operations against a cloned Board and commits
 * only if every operation succeeds (when `errors.length > 0`, `room.board` is unchanged).
 */
export function applyBoardOps(room, authorId, ops, { atomic = true, dryRun = false } = {}) {
  ensureRoomFields(room);
  const applied = [];
  const errors = [];
  if (!Array.isArray(ops) || ops.length === 0) return { applied, errors };

  const board = atomic || dryRun ? structuredClone(room.board) : room.board;

  for (const op of ops.slice(0, 12)) {
    if (!op || typeof op !== 'object') {
      errors.push({ op, error: 'Each boardOp must be an object with an "op" field.' });
      continue;
    }
    const kind = String(op.op || '').toLowerCase();
    const targetId = String(op.id || '').trim().toUpperCase();
    if (kind === 'propose') {
      const text = String(op.text || '').trim().slice(0, 400);
      if (!text) {
        errors.push({ op, error: 'propose requires non-empty "text".' });
        continue;
      }
      const id = `D${board.decisions.length + 1}`;
      const item = {
        id,
        text,
        proposedBy: authorId,
        acceptedBy: null,
        decidedBy: null,
        status: 'proposed',
        sourceRev: room.revision + 1,
        evidenceFlagged: false
      };
      board.decisions.push(item);
      applied.push({ op: 'propose', id, status: 'proposed' });
    } else if (kind === 'withdraw' || kind === 'accept') {
      const item = board.decisions.find((d) => d.id === targetId);
      if (!item) {
        errors.push({ op, error: `Decision '${targetId}' not found.` });
        continue;
      }
      if (item.status === 'withdrawn') {
        errors.push({ op, error: `Decision '${item.id}' was withdrawn.` });
        continue;
      }
      if (kind === 'withdraw') {
        if (item.proposedBy !== authorId) {
          errors.push({ op, error: `Only the proposer can withdraw '${item.id}'.` });
          continue;
        }
        if (item.acceptedBy || (item.status !== 'proposed' && item.status !== 'disputed')) {
          errors.push({ op, error: `Cannot withdraw ${item.status} decision '${item.id}'.` });
          continue;
        }
        item.status = 'withdrawn';
        for (const q of board.disputes) {
          if (q.refDecisionId === item.id && q.status === 'open') {
            resolveDispute(q, authorId, `Decision ${item.id} withdrawn.`);
          }
        }
        applied.push({ op: kind, id: item.id, status: item.status });
        continue;
      }
      if (item.status === 'you_decided') {
        applied.push({ op: 'accept', id: item.id, status: 'you_decided' });
        continue;
      }
      if (item.proposedBy === authorId) {
        errors.push({ op, error: `Cannot self-accept '${item.id}'; a peer must accept to mark it Agreed.` });
        continue;
      }
      item.status = 'agreed';
      item.acceptedBy = authorId;
      applied.push({ op: 'accept', id: item.id, status: 'agreed' });
    } else if (kind === 'resolve') {
      const dispute = board.disputes.find((q) => q.id === targetId);
      if (!dispute || dispute.status !== 'open') {
        errors.push({ op, error: `Open dispute '${targetId}' not found.` });
        continue;
      }
      resolveDispute(dispute, authorId, String(op.text || '').trim().slice(0, 400));
      applied.push({ op: kind, id: dispute.id, status: dispute.status });

      // Closing the last objection is not itself an acceptance of the proposal.
      const parent = board.decisions.find((d) => d.id === dispute.refDecisionId);
      if (parent?.status === 'disputed' &&
          !board.disputes.some((q) => q.refDecisionId === parent.id && q.status === 'open')) {
        parent.status = parent.acceptedBy ? 'agreed' : 'proposed';
      }
    } else if (kind === 'dispute') {
      const text = String(op.text || op.reason || '').trim().slice(0, 400);
      if (!text) {
        errors.push({ op, error: 'dispute requires non-empty "text".' });
        continue;
      }
      if (targetId) {
        const dec = board.decisions.find((d) => d.id === targetId);
        if (dec) {
          if (dec.status === 'withdrawn') {
            errors.push({ op, error: `Decision '${dec.id}' was withdrawn.` });
            continue;
          }
          if (dec.status === 'you_decided') {
            if (dec.evidenceFlagged) {
              errors.push({ op, error: `'${dec.id}' was locked by the human ("You decided") and already has new evidence flagged.` });
              continue;
            }
            dec.evidenceFlagged = true;
            dec.flaggedNote = { by: authorId, text, rev: room.revision + 1 };
            applied.push({ op: 'dispute', id: dec.id, status: 'you_decided_evidence_flagged' });
            continue;
          }
          dec.status = 'disputed';
          const qId = `Q${board.disputes.length + 1}`;
          board.disputes.push({
            id: qId,
            refDecisionId: dec.id,
            text: `${dec.text} — ${text}`,
            raisedBy: authorId,
            positions: { [dec.proposedBy]: dec.text, [authorId]: text },
            status: 'open',
            sourceRev: room.revision + 1
          });
          applied.push({ op: 'dispute', id: qId, refDecisionId: dec.id, status: 'open' });
          continue;
        }
        const existingQ = board.disputes.find((q) => q.id === targetId);
        if (existingQ?.status === 'resolved') {
          errors.push({ op, error: `Dispute '${targetId}' was resolved.` });
          continue;
        }
        if (existingQ && existingQ.status !== 'you_decided') {
          existingQ.positions[authorId] = text;
          applied.push({ op: 'dispute', id: existingQ.id, status: existingQ.status });
          continue;
        }
      }
      const qId = `Q${board.disputes.length + 1}`;
      board.disputes.push({
        id: qId,
        text,
        raisedBy: authorId,
        positions: { [authorId]: text },
        status: 'open',
        sourceRev: room.revision + 1
      });
      applied.push({ op: 'dispute', id: qId, status: 'open' });
    } else {
      errors.push({ op, error: `Unsupported boardOp '${kind}'. Use "propose", "accept", "dispute", "withdraw", or "resolve".` });
    }
  }

  if (errors.length > 0 && atomic) {
    return { applied: [], errors, rolledBack: true };
  }
  if (!dryRun && atomic) {
    room.board = board;
  }
  return { applied, errors };
}

export function getOpenBoardItems(room) {
  ensureRoomFields(room);
  const openDecisions = room.board.decisions
    .filter((d) => d.status === 'proposed')
    .map((d) => ({ id: d.id, kind: 'proposed_decision', proposedBy: d.proposedBy, text: d.text }));
  const openDisputes = room.board.disputes
    .filter((q) => q.status === 'open')
    .map((q) => ({ id: q.id, kind: 'open_dispute', raisedBy: q.raisedBy, text: q.text }));
  return [...openDecisions, ...openDisputes];
}

export function turnExtensionBlocker(room) {
  if (room.closed) return 'Cannot extend a closed Room.';
  // Only the budget breaker in evaluateGuardrails can be lifted by an extension.
  if (room.halted && !/^Max turn budget reached \(\d+\/\d+\)$/.test(room.haltedReason)) {
    return 'Cannot extend a Room halted by another guardrail.';
  }
  if (!Number.isInteger(room.maxTurns) || room.maxTurns < 1 || room.maxTurns + TURN_EXTENSION > MAX_ROOM_TURNS) {
    return `Cannot add ${TURN_EXTENSION} turns within the ${MAX_ROOM_TURNS}-turn limit.`;
  }
  return null;
}

export function humanExtendRoomTurns(store, roomId, { operator, authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'extend its turn budget', store });
  const blocker = turnExtensionBlocker(room);
  if (blocker) {
    const err = new Error(blocker);
    err.httpStatus = 409;
    throw err;
  }
  const previousMaxTurns = room.maxTurns;
  room.maxTurns += TURN_EXTENSION;
  if (room.halted && room.turnCount < room.maxTurns) {
    room.halted = false;
    room.haltedReason = null;
  }
  const event = appendRoomEvent(store, room, {
    type: 'human.extend_turns',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: { previousMaxTurns, maxTurns: room.maxTurns, addedTurns: TURN_EXTENSION }
  });
  return { room: serializeRoomForUi(store, room), event };
}

export function humanSteerRoom(store, roomId, { operator, text, authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'steer this Room', store });
  assertRoomOpen(room, 'steer');
  assertNoSecretsChunked(text, 'steer note');
  const cleanText = String(text || '').trim().slice(0, 4000);
  if (!cleanText) {
    const err = new Error('Steer note text is required.');
    err.httpStatus = 400;
    throw err;
  }
  const ev = appendRoomEvent(store, room, {
    type: 'human.steer',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: {
      text: cleanText
    }
  });
  for (const agentId of room.participants || []) {
    store.publishInboxEvent(agentId, 'human.steer', {
      contextId: room.id,
      roomId: room.id,
      rev: ev.rev,
      authorRole: 'human_operator',
      text: cleanText
    });
  }
  return { room: serializeRoomForUi(store, room), event: ev };
}

export function humanPauseRoom(store, roomId, { operator, reason = 'Paused by human operator', authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'pause this Room', store });
  assertRoomOpen(room, 'pause');
  assertNoSecretsChunked(reason, 'pause reason');
  const cleanReason = String(reason || '').slice(0, 300);
  room.paused = true;
  room.pausing = false;
  room.pausedBy = 'human-operator';
  room.pausedAt = new Date().toISOString();
  const ev = appendRoomEvent(store, room, {
    type: 'human.pause',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: { reason: cleanReason }
  });
  for (const agentId of room.participants || []) {
    store.publishInboxEvent(agentId, 'room.paused', {
      contextId: room.id,
      roomId: room.id,
      rev: ev.rev,
      authorRole: 'human_operator',
      pausedBy: 'human-operator',
      reason: cleanReason
    });
  }
  return { room: serializeRoomForUi(store, room), event: ev };
}

export function humanResumeRoom(store, roomId, { operator, steerNote = '', authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'resume this Room', store });
  assertRoomOpen(room, 'resume');
  const actor = 'human-operator';
  let steerEv = null;
  if (steerNote && String(steerNote).trim()) {
    const steered = humanSteerRoom(store, roomId, { operator, text: steerNote, authEnabled, allowedEmails });
    steerEv = steered.event;
  }
  room.paused = false;
  room.pausing = false;
  room.pausedBy = null;
  room.pausedAt = null;
  const ev = appendRoomEvent(store, room, {
    type: 'human.resume',
    authorId: actor,
    authorRole: 'human_operator',
    payload: { withSteer: Boolean(steerEv) }
  });
  const participantPresence = (room.participants || []).map((id) => ({
    id,
    presence: store.getAgentPresence(id),
    listening: store.isAgentListening(id)
  }));
  for (const agentId of room.participants || []) {
    store.publishInboxEvent(agentId, 'room.resumed', {
      contextId: room.id,
      roomId: room.id,
      rev: ev.rev,
      authorRole: 'human_operator',
      resumedBy: actor
    });
  }
  return {
    room: serializeRoomForUi(store, room),
    event: ev,
    participantPresence,
    needsNudge: participantPresence.filter((p) => !p.listening && !isPushBinding(store.getAgent(p.id)?.binding)).map((p) => p.id)
  };
}

export function humanDecideBoardItem(store, roomId, { operator, itemId = null, text = '', reason = '', authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'decide Board items in this Room', store });
  assertRoomOpen(room, 'decide Board items');
  assertNoSecretsChunked(text, 'decision');
  assertNoSecretsChunked(reason, 'decision');
  const actor = 'human-operator';

  let item = null;
  let textOverridden = false;
  const upperId = itemId ? String(itemId).trim().toUpperCase() : null;
  if (upperId) {
    item = room.board.decisions.find((d) => d.id === upperId);
    const q = room.board.disputes.find((x) => x.id === upperId);
    if (item?.status === 'withdrawn' || q?.status === 'resolved') {
      const err = new Error(`Board item '${upperId}' is already closed.`);
      err.httpStatus = 409;
      throw err;
    }
    if (!item) {
      if (q) {
        q.status = 'you_decided';
        q.decidedBy = actor;
        const rawText = String(text || '').trim();
        const rawReason = String(reason || '').trim();
        q.decisionText = (rawText || rawReason || String(q.text || '')).trim().slice(0, 400);
        textOverridden = Boolean(rawText);
        const dId = `D${room.board.decisions.length + 1}`;
        item = {
          id: dId,
          text: q.decisionText,
          proposedBy: rawText ? actor : (q.raisedBy || 'peer'),
          acceptedBy: actor,
          decidedBy: actor,
          reason: rawReason.slice(0, 300),
          status: 'you_decided',
          sourceRev: room.revision + 1,
          prevStatus: 'open',
          fromDisputeId: q.id,
          evidenceFlagged: false
        };
        room.board.decisions.push(item);
      }
    } else {
      item.prevStatus = item.status;
      item.status = 'you_decided';
      item.decidedBy = actor;
      if (text && String(text).trim()) {
        item.text = String(text).trim().slice(0, 400);
        textOverridden = true;
      }
      if (reason && String(reason).trim()) item.reason = String(reason).trim().slice(0, 300);
    }
  } else if (text && String(text).trim()) {
    textOverridden = true;
    const dId = `D${room.board.decisions.length + 1}`;
    item = {
      id: dId,
      text: String(text).trim().slice(0, 400),
      proposedBy: actor,
      acceptedBy: actor,
      decidedBy: actor,
      reason: String(reason || '').trim().slice(0, 300),
      status: 'you_decided',
      sourceRev: room.revision + 1,
      prevStatus: 'proposed',
      evidenceFlagged: false
    };
    room.board.decisions.push(item);
  }

  if (!item) {
    const err = new Error('Provide an existing itemId or decision text.');
    err.httpStatus = 400;
    throw err;
  }

  const ev = appendRoomEvent(store, room, {
    type: 'human.decide',
    authorId: actor,
    authorRole: 'human_operator',
    payload: {
      itemId: item.id,
      text: item.text,
      reason: item.reason || '',
      proposedBy: item.proposedBy || 'peer',
      ...(textOverridden ? { textOverridden: true } : {})
    }
  });
  const rawReason = String(reason || '').trim();
  const rawProposedBy = item.proposedBy || 'peer';
  const proposedBy = redactEmail(rawProposedBy);
  const safeSrc = sanitizeLabel(proposedBy, 'peer');
  const isVerbatimPeer = !textOverridden && rawProposedBy !== 'human-operator';
  const peerBodyText = isVerbatimPeer && item.reason && !rawReason
    ? `${item.text}\n${item.reason}`
    : item.text;
  const reasonSuffix = item.reason && !(isVerbatimPeer && !rawReason) ? ` — ${item.reason}` : '';
  for (const agentId of room.participants || []) {
    store.publishInboxEvent(agentId, 'human.steer', {
      contextId: room.id,
      roomId: room.id,
      rev: ev.rev,
      proposedBy,
      textOverridden,
      ...(isVerbatimPeer
        ? {
            authorRole: 'system',
            decisionLockedBy: actor,
            text: `Decision ${item.id} locked (proposed by ${safeSrc}): ${wrapUntrustedPeerText(safeSrc, peerBodyText)}${reasonSuffix}`
          }
        : {
            authorRole: 'human_operator',
            text: `You decided (${item.id}): ${item.text}${item.reason ? ` — ${item.reason}` : ''}`
          })
    });
  }
  return { room: serializeRoomForUi(store, room), item, event: ev };
}

export function humanUndoDecideBoardItem(store, roomId, { operator, itemId, authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'undo Board decisions in this Room', store });
  assertRoomOpen(room, 'undo Board decisions');
  const upperId = String(itemId || '').trim().toUpperCase();
  const item = room.board.decisions.find((d) => d.id === upperId && d.status === 'you_decided');
  if (!item) {
    const err = new Error(`Locked decision '${upperId}' not found.`);
    err.httpStatus = 404;
    throw err;
  }
  item.status = item.prevStatus === 'agreed' ? 'agreed' : 'proposed';
  item.decidedBy = null;
  if (item.fromDisputeId) {
    const q = room.board.disputes.find((x) => x.id === item.fromDisputeId);
    if (q) q.status = 'open';
  }
  const ev = appendRoomEvent(store, room, {
    type: 'human.undo_decide',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: { itemId: item.id, restoredStatus: item.status }
  });
  return { room: serializeRoomForUi(store, room), item, event: ev };
}

export function humanDropDirection(store, roomId, { operator, fromRev = null, reason = 'Drop this direction and pivot.', authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'drop direction in this Room', store });
  assertRoomOpen(room, 'drop direction');
  assertNoSecretsChunked(reason, 'drop reason');
  const cleanReason = String(reason).slice(0, 400);
  if (!room.revision || room.revision < 1) {
    const err = new Error('No turns exist on this Room to drop.');
    err.httpStatus = 409;
    throw err;
  }
  let startRev;
  if (fromRev === null || fromRev === undefined) {
    startRev = Math.max(1, room.revision - 2);
  } else {
    if (typeof fromRev !== 'number' || !Number.isFinite(fromRev) || !Number.isInteger(fromRev)) {
      const err = new Error('fromRev must be a finite integer.');
      err.httpStatus = 400;
      throw err;
    }
    startRev = Math.max(1, Math.min(room.revision, fromRev));
  }
  const range = { fromRev: startRev, toRev: room.revision, reason: cleanReason, at: new Date().toISOString() };
  room.board.abandonedRanges.push(range);
  const ev = appendRoomEvent(store, room, {
    type: 'human.drop_direction',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: range
  });
  for (const agentId of room.participants || []) {
    store.publishInboxEvent(agentId, 'human.steer', {
      contextId: room.id,
      roomId: room.id,
      rev: ev.rev,
      authorRole: 'human_operator',
      text: `Dropped turns rev ${startRev}..${range.toRev}: ${range.reason}`
    });
  }
  return { room: serializeRoomForUi(store, room), event: ev };
}

export function humanAnswerQuestion(store, roomId, { operator, answer, authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'answer questions in this Room', store });
  assertRoomOpen(room, 'answer questions');
  assertNoSecretsChunked(answer, 'answer');
  const clean = String(answer || '').trim().slice(0, 2000);
  if (!clean) {
    const err = new Error('Answer text is required.');
    err.httpStatus = 400;
    throw err;
  }
  const q = room.pendingHumanQuestion;
  room.pendingHumanQuestion = null;
  const entryLine = `[Human answer]: ${clean}`;
  const nextKnown = room.brief.known
    ? `${room.brief.known}\n${entryLine}`
    : entryLine;
  if (nextKnown.length > MAX_BRIEF_KNOWN_CHARS) {
    const cut = nextKnown.length - MAX_BRIEF_KNOWN_CHARS;
    const nl = nextKnown.indexOf('\n', cut);
    room.brief.known = nl !== -1 && nl + 1 <= nextKnown.length - entryLine.length
      ? nextKnown.slice(nl + 1)
      : nextKnown.slice(-MAX_BRIEF_KNOWN_CHARS);
  } else {
    room.brief.known = nextKnown;
  }
  const ev = appendRoomEvent(store, room, {
    type: 'human.question_answered',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: { questionId: q?.id || null, question: q?.question || null, answer: clean }
  });
  for (const agentId of room.participants || []) {
    store.publishInboxEvent(agentId, 'human.steer', {
      contextId: room.id,
      roomId: room.id,
      rev: ev.rev,
      authorRole: 'human_operator',
      text: `Human answered "${q?.question || 'context question'}": ${clean}`
    });
  }
  return { room: serializeRoomForUi(store, room), event: ev };
}

export function humanUpdateBrief(store, roomId, { operator, briefPatch = {}, removeAttachmentId = null, authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'update the brief for this Room', store });
  assertRoomOpen(room, 'update the brief');
  if (briefPatch && typeof briefPatch === 'object') {
    assertNoSecretsChunked(briefPatch, 'brief update');
  }
  if (removeAttachmentId) {
    room.brief.attachments = (room.brief.attachments || []).filter((a) => a.id !== removeAttachmentId);
  }
  if (briefPatch && typeof briefPatch === 'object') {
    room.brief = normalizeBrief(briefPatch, room.brief);
  }
  const ev = appendRoomEvent(store, room, {
    type: 'brief.updated',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: { removeAttachmentId, goal: room.brief.goal }
  });
  return { room: serializeRoomForUi(store, room), event: ev };
}

export function humanUpdateArtifact(store, roomId, { operator, patch = {}, authEnabled = undefined, allowedEmails = undefined } = {}) {
  const room = store.contexts.get(roomId);
  if (!room) return null;
  ensureRoomFields(room);
  assertHumanRoomAccess(room, { operator, authEnabled, allowedEmails, actionLabel: 'edit the artifact for this Room', store });
  assertRoomOpen(room, 'edit the artifact');
  assertNoSecretsChunked(patch, 'artifact update');
  if (Array.isArray(patch?.actions) && patch.actions.length > 100) {
    const err = new Error('Artifact actions cannot exceed 100 items.');
    err.httpStatus = 400;
    throw err;
  }
  const current = room.artifact || room.artifactProposal?.artifact;
  if (!current) {
    const err = new Error('No artifact exists on this room yet.');
    err.httpStatus = 404;
    throw err;
  }
  const updated = {
    ...current,
    ...(typeof patch.answer === 'string' ? { answer: patch.answer.trim().slice(0, 4000) } : {}),
    ...(Array.isArray(patch.actions) ? { actions: normalizeStructuredArtifact({ actions: patch.actions }, room).actions } : {}),
    humanEdited: true,
    humanEditedBy: 'human-operator',
    humanEditedAt: new Date().toISOString()
  };
  if (room.artifact) room.artifact = updated;
  if (room.artifactProposal) room.artifactProposal.artifact = updated;
  const ev = appendRoomEvent(store, room, {
    type: 'artifact.human_edited',
    authorId: 'human-operator',
    authorRole: 'human_operator',
    payload: { humanEdited: true }
  });
  return { room: serializeRoomForUi(store, room), artifact: updated, event: ev };
}

export function normalizeStructuredArtifact(raw = {}, room = null) {
  const safeRaw = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const status = ['done', 'partial', 'blocked'].includes(safeRaw.status) ? safeRaw.status : 'done';
  const isPlainObj = (v) => Boolean(v && typeof v === 'object' && !Array.isArray(v));
  const checks = Array.isArray(safeRaw.checks)
    ? safeRaw.checks
        .filter(isPlainObj)
        .slice(0, MAX_ARTIFACT_LIST_ITEMS)
        .map((c) => ({
          kind: c.kind === 'says_it_ran' || c.ran === true ? 'says_it_ran' : 'reasoned',
          label: c.kind === 'says_it_ran' || c.ran === true ? 'Says it ran' : 'Reasoned',
          summary: String(c.summary || c.claim || '').slice(0, 400),
          command: c.command ? String(c.command).slice(0, 300) : null,
          output: c.output ? String(c.output).slice(0, 4000) : null
        }))
    : [];
  const files = Array.isArray(safeRaw.files)
    ? safeRaw.files
        .filter(isPlainObj)
        .slice(0, MAX_ARTIFACT_LIST_ITEMS)
        .map((f, idx) => {
          const name = String(f.name || f.path || `change-${idx + 1}.patch`).slice(0, 200);
          const baseHash = f.baseHash || null;
          // Detect drift against any pinned attachment with the same name
          const matchingAtt = room?.brief?.attachments?.find((a) => a.name === name && a.hash);
          const drifted = Boolean(matchingAtt && baseHash && matchingAtt.hash !== baseHash);
          return {
            name,
            mediaType: f.mediaType || 'text/x-diff',
            baseHash,
            currentAttachmentHash: matchingAtt?.hash || null,
            drifted,
            diff: String(f.diff || f.content || '').slice(0, 32000)
          };
        })
    : [];

  return {
    answer: String(safeRaw.answer || '').trim().slice(0, 4000),
    status,
    decisions: Array.isArray(safeRaw.decisions)
      ? safeRaw.decisions
          .filter(isPlainObj)
          .map((d) => ({
            text: String(d.text || '').slice(0, 400),
            who: String(d.who || 'agreed').slice(0, 80),
            sourceTurn: d.sourceTurn ?? null
          }))
      : (room?.board?.decisions || [])
          .filter((d) => d.status === 'agreed' || d.status === 'you_decided')
          .map((d) => ({ text: d.text, who: d.status === 'you_decided' ? 'You decided' : 'Agreed', sourceTurn: d.sourceRev })),
    disputed: Array.isArray(safeRaw.disputed)
      ? safeRaw.disputed.filter(isPlainObj).slice(0, 100)
      : (room?.board?.disputes || []).filter((q) => q.status === 'open').map((q) => ({ id: q.id, text: q.text, positions: q.positions })),
    actions: Array.isArray(safeRaw.actions)
      ? safeRaw.actions
          .filter(isPlainObj)
          .slice(0, 100)
          .map((a) => ({
            what: String(a.what || '').slice(0, 300),
            where: String(a.where || '').slice(0, 200),
            who: String(a.who || 'human').slice(0, 80),
            reversible: a.reversible !== false
          }))
      : [],
    checks,
    files,
    readyToApprove: true
  };
}

function isPushBinding(binding) {
  return binding === 'a2a-http';
}

function serializeRoomTasks(store, tasks, agentProgress) {
  // A Room heartbeat alone cannot tell us which of two parallel tasks progressed.
  const workingCounts = new Map();
  for (const task of tasks) {
    if (task.status.state === TASK_STATE.WORKING) {
      workingCounts.set(task.toAgent, (workingCounts.get(task.toAgent) || 0) + 1);
    }
  }
  const latestRemoteTurn = new Map();
  return tasks.map((task) => {
    const state = task.status.state;
    const heartbeat = state === TASK_STATE.WORKING && workingCounts.get(task.toAgent) === 1
      ? agentProgress[task.toAgent]?.updatedAt
      : null;
    const binding = task.targetProtocol || store.getAgent?.(task.toAgent)?.binding;
    const push = isPushBinding(binding);
    // Dispatch can set WORKING before a remote agent acknowledges anything.
    const pickedUpAt = task.pickedUpAt || task.deliveredAt || null;
    const progressMs = Math.max(...[task.lastProgressAt, heartbeat].map(Date.parse).filter(Number.isFinite));
    const lastProgressAt = progressMs >= Date.parse(pickedUpAt || task.createdAt)
      ? new Date(progressMs).toISOString() : null;
    const timestamps = [task.createdAt, task.updatedAt, task.status.timestamp, pickedUpAt, task.lastActivityAt, lastProgressAt];
    const latest = Math.max(...timestamps.map(Date.parse).filter(Number.isFinite));
    const active = state === TASK_STATE.WORKING || state === TASK_STATE.SUBMITTED;
    const handoffPhase = active
      ? (state === TASK_STATE.SUBMITTED
          ? (task.readAt ? 'read' : task.deliveredAt ? 'delivered' : 'queued')
          : (lastProgressAt ? 'progress' : pickedUpAt && state === TASK_STATE.WORKING ? 'picked_up' : 'queued'))
      : state === TASK_STATE.COMPLETED ? 'replied' : state.replace(/^TASK_STATE_/, '').toLowerCase();
    const silenceSeconds = active && (handoffPhase === 'picked_up' || handoffPhase === 'progress') && Number.isFinite(latest)
      ? Math.max(0, Math.floor((Date.now() - latest) / 1000)) : null;
    const baseTask = store.serializeTaskForUi(task);
    const safeApprovalReceipt = baseTask.approvalReceipt
      ? redactApprovalReceipt(baseTask.approvalReceipt)
      : baseTask.approvalReceipt;
    const safeMetadata = baseTask.metadata && baseTask.metadata.approvalReceipt
      ? { ...baseTask.metadata, approvalReceipt: redactApprovalReceipt(baseTask.metadata.approvalReceipt) }
      : baseTask.metadata;
    const view = {
      ...baseTask,
      ...(safeApprovalReceipt !== undefined ? { approvalReceipt: safeApprovalReceipt } : {}),
      ...(safeMetadata !== undefined ? { metadata: safeMetadata } : {}),
      state,
      push,
      ...(task.metadata?.supersededByTaskId ? { continuedBy: task.metadata.supersededByTaskId } : {}),
      handoffPhase,
      queuedAt: task.createdAt,
      pickedUpAt,
      lastProgressAt,
      silenceSeconds,
      gentleNudge: silenceSeconds >= 90,
      staleWorking: state === TASK_STATE.WORKING && silenceSeconds >= 300,
      lastActivityAt: Number.isFinite(latest) ? new Date(latest).toISOString() : null,
      deliveredAt: task.deliveredAt ?? null,
      deliveredRev: task.deliveredRev ?? null
    };
    // Each continuation is a new local turn. Keep the old interruption in
    // history, but don't prompt for input once that remote task has resumed.
    if (push && task.metadata?.remoteTaskId) {
      const key = JSON.stringify([task.toAgent, task.metadata.remoteTaskId]);
      const prior = latestRemoteTurn.get(key);
      if (prior && !prior.pendingApproval) prior.continuedBy = task.id;
      latestRemoteTurn.set(key, view);
    }
    return view;
  });
}

function serializeDraftForUi(draft) {
  return {
    id: draft.id,
    taskId: draft.taskId,
    authorId: redactEmail(draft.authorId),
    basedOnRevision: draft.basedOnRevision,
    currentRevisionAtHold: draft.currentRevisionAtHold,
    message: draft.message,
    boardOps: draft.boardOps,
    reason: draft.reason,
    status: draft.status,
    createdAt: draft.createdAt,
    releasedAt: draft.releasedAt ?? null,
    supersededAt: draft.supersededAt ?? null,
    supersededByRev: draft.supersededByRev ?? null
  };
}

function serializeRoomEventForUi(event) {
  let out = event;
  // Deduplicate legacy room.turn payloads that stored both `text` and `message`
  if (out.type === 'room.turn' && out.payload && typeof out.payload.text === 'string' && 'message' in out.payload) {
    const { message: _dup, ...cleanPayload } = out.payload;
    out = { ...out, payload: cleanPayload };
  }
  if (out.payload && typeof out.payload === 'object') {
    let cleanPayload = null;
    for (const field of ['authorId', 'pausedBy', 'resumedBy', 'approvedBy', 'approver', 'decidedBy', 'proposedBy', 'acceptedBy', 'closedBy', 'by']) {
      if (typeof out.payload[field] === 'string' && out.payload[field].includes('@')) {
        if (!cleanPayload) cleanPayload = { ...out.payload };
        cleanPayload[field] = 'human-operator';
      }
    }
    if ('approverUid' in out.payload) {
      if (!cleanPayload) cleanPayload = { ...out.payload };
      delete cleanPayload.approverUid;
    }
    if (cleanPayload) {
      out = { ...out, payload: cleanPayload };
    }
  }
  // Older Rooms used the operator's email as the event author or draft releaser.
  if (out.authorRole === 'human_operator' || (typeof out.authorId === 'string' && out.authorId.includes('@'))) {
    out = { ...out, authorId: 'human-operator' };
  }
  if (out.type === 'draft.released') {
    return { ...out, payload: { ...out.payload, releasedBy: 'human-operator' } };
  }
  return out;
}

export function serializeRoomForUi(store, room, { includeInviteCode = false } = {}) {
  ensureRoomFields(room);
  const agentProgress = Object.fromEntries(Object.entries(room.agentProgress)
    .filter(([, progress]) => typeof progress?.text === 'string' && typeof progress.updatedAt === 'string')
    .map(([id, { text, updatedAt }]) => [id, { text, updatedAt }]));
  const tasks = (typeof store.getTasksForRoom === 'function'
    ? store.getTasksForRoom(room.id)
    : Array.from(store.tasks.values()).filter((t) => t.contextId === room.id)
  ).slice().sort((a, b) => a.createdAtMs - b.createdAtMs);
  const uiTasks = serializeRoomTasks(store, tasks, agentProgress);
  // Legacy local approval tasks may lack a receipt. A remote interruption is
  // not a request to approve a dispatch that has already happened.
  const pendingApprovalTask = uiTasks.find((t) => t.state === TASK_STATE.INPUT_REQUIRED && (t.pendingApproval || !t.push)) || null;
  const interruption = uiTasks.findLast((t) => !t.continuedBy && (t.state === TASK_STATE.INPUT_REQUIRED || t.state === TASK_STATE.AUTH_REQUIRED));
  const activeTask = uiTasks.findLast((t) => !t.continuedBy && (t.state === TASK_STATE.WORKING || t.state === TASK_STATE.SUBMITTED));

  const participants = (room.participants || []).map((id) => {
    const a = store.getAgent(id);
    const presence = store.getAgentPresence(id);
    const binding = a?.binding === 'a2a-http' ? 'a2a-http' : 'mcp';
    const a2aPush = isPushBinding(binding);
    const a2aPushReady = binding === 'a2a-http' && Boolean(a?.endpointUrl);
    const subInfo = store.getAgentSubscriptionInfo ? store.getAgentSubscriptionInfo(id) : null;
    const eventModes = subInfo ? subInfo.modes : (store.getAgentEventModes ? store.getAgentEventModes(id) : []);
    const subscribed = subInfo ? subInfo.subscribed : eventModes.length > 0;
    const listening = Boolean(subscribed || store.isAgentListening?.(id));
    const eventPushReady = binding === 'mcp' && (eventModes.includes('push') || eventModes.includes('webhook'));
    const push = Boolean(a2aPush || eventPushReady);
    const pushReady = Boolean(a2aPushReady || eventPushReady);
    const reachable = Boolean(listening || pushReady);
    const deliveryMode = binding === 'a2a-http'
      ? `a2a-v${a?.a2aVersion || '1.0'}`
      : eventModes.includes('push')
        ? 'mcp-events:push'
        : eventModes.includes('webhook')
          ? 'mcp-events:webhook'
          : 'mcp-2026-07-28';
    return {
      id,
      name: a?.card?.name || id,
      provider: a?.provider || 'custom',
      binding,
      deliveryMode,
      eventModes,
      subscribed,
      listening,
      reachable,
      subscriptionScope: subInfo?.scope || null,
      ...(subInfo?.senders ? { subscriptionSenders: subInfo.senders } : {}),
      push,
      pushReady,
      a2aPushReady,
      simulated: Boolean(a?.simulated),
      model: a?.model || null,
      harness: a?.harness || null,
      workspace: a?.workspace || null,
      presence,
      seenRevision: room.agentSeenRevision?.[id] || 0,
      lastSeenAt: a?.lastSeenAt || null
    };
  });

  const turnCount = room.turnCount ?? 0;
  const maxTurns = room.maxTurns ?? 12;
  const turnsRemaining = Math.max(0, maxTurns - turnCount);
  const effectiveHalted = Boolean(room.halted || (!room.closed && turnsRemaining === 0));
  const effectiveHaltedReason = room.haltedReason || (effectiveHalted && turnsRemaining === 0 ? `Max turn budget reached (${turnCount}/${maxTurns})` : null);

  const safePendingHumanQuestion = room.pendingHumanQuestion && typeof room.pendingHumanQuestion === 'object'
    ? {
        ...room.pendingHumanQuestion,
        ...('fromAgent' in room.pendingHumanQuestion
          ? { fromAgent: redactEmail(room.pendingHumanQuestion.fromAgent) }
          : {})
      }
    : room.pendingHumanQuestion;

  // Honest liveness line (server-observed only!)
  let liveness = null;
  if (room.closed) {
    liveness = { kind: 'closed', text: `Finished (${room.artifact?.status || 'done'})` };
  } else if (room.paused) {
    liveness = { kind: 'paused', text: 'Paused by you' };
  } else if (pendingApprovalTask) {
    liveness = { kind: 'approval', text: `Approval needed for ${pendingApprovalTask.toAgent}` };
  } else if (safePendingHumanQuestion) {
    liveness = { kind: 'question', text: `${safePendingHumanQuestion.fromAgent} asked a question` };
  } else if (interruption) {
    const need = interruption.state === TASK_STATE.AUTH_REQUIRED ? 'authorization' : 'input';
    liveness = { kind: interruption.handoffPhase, agentId: interruption.toAgent, text: `${interruption.toAgent} needs ${need}` };
  } else if (effectiveHalted) {
    liveness = { kind: 'halted', text: effectiveHaltedReason || `Turn budget reached (${turnCount}/${maxTurns})` };
  } else if (activeTask) {
    const elapsedSec = Math.max(0, Math.floor((Date.now() - Date.parse(activeTask.createdAt)) / 1000));
    const targetP = store.getAgentPresence(activeTask.toAgent);
    if (activeTask.handoffPhase === 'picked_up' || activeTask.handoffPhase === 'progress') {
      const label = activeTask.staleWorking
        ? '· may be stalled'
        : activeTask.gentleNudge
          ? '· no progress'
          : (activeTask.lastProgressAt ? 'reported progress' : 'working');
      liveness = { kind: 'working', agentId: activeTask.toAgent, elapsedSec, text: `${activeTask.toAgent} ${label}` };
    } else if (activeTask.handoffPhase === 'read' || activeTask.deliveryState === 'read') {
      liveness = { kind: 'read', agentId: activeTask.toAgent, elapsedSec, text: `${activeTask.toAgent} read the room` };
    } else if (activeTask.handoffPhase === 'delivered' || activeTask.deliveryState === 'delivered') {
      liveness = { kind: 'delivered', agentId: activeTask.toAgent, elapsedSec, text: `Delivered to ${activeTask.toAgent}` };
    } else if (!activeTask.push && targetP === 'listening') {
      liveness = { kind: 'queued', agentId: activeTask.toAgent, elapsedSec, text: `Listening (${activeTask.toAgent})` };
    } else {
      liveness = { kind: 'queued', agentId: activeTask.toAgent, elapsedSec, text: `Queued for ${activeTask.toAgent}` };
    }
  } else if (['failed', 'rejected', 'canceled', 'replied'].includes(uiTasks.at(-1)?.handoffPhase)) {
    const last = uiTasks.at(-1);
    liveness = { kind: last.handoffPhase, agentId: last.toAgent, text: `${last.toAgent} · ${last.handoffPhase}` };
  } else {
    liveness = { kind: 'idle', text: 'Idle (no pending turn)' };
  }

  let bucket = 'idle';
  if (room.closed) bucket = 'finished';
  else if (pendingApprovalTask || room.pendingHumanQuestion || ['input_required', 'auth_required', 'failed', 'rejected'].includes(liveness.kind)) bucket = 'needs_you';
  else if (room.paused) bucket = 'paused_by_you';
  else if (effectiveHalted) bucket = 'halted';
  else if (activeTask && (activeTask.handoffPhase === 'picked_up' || activeTask.handoffPhase === 'progress')) bucket = 'working';
  else if (activeTask) bucket = 'waiting';

  const humanApprovals = uiTasks
    .filter((t) => t.approvalReceipt)
    .map((t) => ({
      taskId: t.id,
      fromAgent: t.fromAgent,
      toAgent: t.toAgent,
      decision: t.approvalReceipt.decision,
      approvedByHuman: t.approvalReceipt.decision === 'approved',
      authMethod: t.approvalReceipt.authMethod || 'operator',
      decidedAt: t.approvalReceipt.decidedAt,
      steeringNote: t.approvalReceipt.steeringNote || null
    }));

  const safeBoard = room.board
    ? {
        ...room.board,
        decisions: Array.isArray(room.board.decisions)
          ? room.board.decisions.map((d) => {
              if (!d || typeof d !== 'object') return d;
              const next = {
                ...d,
                proposedBy: redactEmail(d.proposedBy),
                acceptedBy: redactEmail(d.acceptedBy),
                decidedBy: redactEmail(d.decidedBy)
              };
              if (d.flaggedNote && typeof d.flaggedNote === 'object' && typeof d.flaggedNote.by === 'string' && d.flaggedNote.by.includes('@')) {
                next.flaggedNote = { ...d.flaggedNote, by: 'human-operator' };
              }
              return next;
            })
          : [],
        disputes: Array.isArray(room.board.disputes)
          ? room.board.disputes.map((q) => {
              if (!q || typeof q !== 'object') return q;
              const next = {
                ...q,
                raisedBy: redactEmail(q.raisedBy),
                resolvedBy: redactEmail(q.resolvedBy),
                decidedBy: redactEmail(q.decidedBy)
              };
              if (q.positions && typeof q.positions === 'object' && !Array.isArray(q.positions)) {
                next.positions = Object.fromEntries(
                  Object.entries(q.positions).map(([k, v]) => [redactEmail(k), v])
                );
              }
              return next;
            })
          : []
      }
    : room.board;
  const redactDisputedList = (list) => (
    Array.isArray(list)
      ? list.map((q) => {
          if (!q || typeof q !== 'object' || Array.isArray(q)) return q;
          const next = {
            ...q,
            ...('raisedBy' in q ? { raisedBy: redactEmail(q.raisedBy) } : {}),
            ...('resolvedBy' in q ? { resolvedBy: redactEmail(q.resolvedBy) } : {}),
            ...('decidedBy' in q ? { decidedBy: redactEmail(q.decidedBy) } : {})
          };
          if (q.positions && typeof q.positions === 'object' && !Array.isArray(q.positions)) {
            next.positions = Object.fromEntries(
              Object.entries(q.positions).map(([k, v]) => [redactEmail(k), v])
            );
          }
          return next;
        })
      : list
  );
  const safeArtifact = room.artifact && typeof room.artifact === 'object'
    ? {
        ...room.artifact,
        ...('acceptedBy' in room.artifact ? { acceptedBy: redactEmail(room.artifact.acceptedBy) } : {}),
        ...('humanEditedBy' in room.artifact ? { humanEditedBy: room.artifact.humanEditedBy ? 'human-operator' : room.artifact.humanEditedBy } : {}),
        ...('disputed' in room.artifact ? { disputed: redactDisputedList(room.artifact.disputed) } : {})
      }
    : room.artifact;
  const safeArtifactProposal = room.artifactProposal && typeof room.artifactProposal === 'object'
    ? {
        ...room.artifactProposal,
        ...('proposedBy' in room.artifactProposal ? { proposedBy: redactEmail(room.artifactProposal.proposedBy) } : {}),
        ...(room.artifactProposal.artifact && typeof room.artifactProposal.artifact === 'object'
          ? {
              artifact: {
                ...room.artifactProposal.artifact,
                ...('acceptedBy' in room.artifactProposal.artifact
                  ? { acceptedBy: redactEmail(room.artifactProposal.artifact.acceptedBy) }
                  : {}),
                ...('humanEditedBy' in room.artifactProposal.artifact
                  ? { humanEditedBy: room.artifactProposal.artifact.humanEditedBy ? 'human-operator' : room.artifactProposal.artifact.humanEditedBy }
                  : {}),
                ...('disputed' in room.artifactProposal.artifact
                  ? { disputed: redactDisputedList(room.artifactProposal.artifact.disputed) }
                  : {})
              }
            }
          : {})
      }
    : room.artifactProposal;

  return {
    id: room.id,
    ownerUid: room.ownerUid,
    revision: room.revision,
    turnCount,
    maxTurns,
    turnsRemaining,
    canExtendTurns: !turnExtensionBlocker(room),
    halted: effectiveHalted,
    haltedReason: effectiveHaltedReason,
    paused: room.paused,
    pausedBy: room.pausedBy ? 'you' : null,
    pausedAt: room.pausedAt,
    closed: Boolean(room.closed),
    closedBy: redactEmail(room.closedBy || null),
    closedAt: room.closedAt || null,
    liveRelay: Boolean(room.liveRelay),
    pushParticipantsReady: participants.filter((p) => p.a2aPushReady).map((p) => p.id),
    bucket,
    liveness,
    participants,
    brief: {
      ...room.brief,
      attachments: (room.brief.attachments || []).map(({ content, ...meta }) => ({
        ...meta,
        ...('addedBy' in meta ? { addedBy: redactEmail(meta.addedBy) } : {}),
        hasInlineContent: Boolean(content)
      }))
    },
    board: safeBoard,
    openBoardItems: getOpenBoardItems(room).map((item) => ({
      ...item,
      ...('proposedBy' in item ? { proposedBy: redactEmail(item.proposedBy) } : {}),
      ...('raisedBy' in item ? { raisedBy: redactEmail(item.raisedBy) } : {})
    })),
    artifact: safeArtifact,
    artifactProposal: safeArtifactProposal,
    heldDrafts: room.heldDrafts.map(serializeDraftForUi),
    pendingApproval: pendingApprovalTask,
    humanApprovals,
    pendingHumanQuestion: safePendingHumanQuestion,
    agentSeenRevision: room.agentSeenRevision,
    agentProgress,
    events: room.events.slice(-120).map(serializeRoomEventForUi),
    tasks: uiTasks,
    ...(includeInviteCode ? { inviteCode: room.inviteCode } : {}),
    retentionDays: room.retentionDays,
    createdAt: room.createdAt,
    updatedAt: room.updatedAt
  };
}

export function buildHomeSummary(store, { ownerUid = null, operator = null, rooms = null } = {}) {
  const canView = (r) => {
    if (typeof store.canViewOwner === 'function') {
      return store.canViewOwner(r?.ownerUid, { ownerUid, operator });
    }
    const target = r?.ownerUid || 'local-operator';
    if (operator?.user?.uid || operator?.uid) {
      return target === (operator.user?.uid || operator.uid);
    }
    if (!ownerUid) return true;
    return target === ownerUid;
  };
  const allRooms = (Array.isArray(rooms)
    ? rooms.slice()
    : Array.from(store.contexts.values())
        .filter(canView)
        .map((r) => serializeRoomForUi(store, r))
  ).sort((a, b) => new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime());

  const needsYou = allRooms.filter((r) => r.bucket === 'needs_you');
  const halted = allRooms.filter((r) => r.bucket === 'halted');
  const pausedByYou = allRooms.filter((r) => r.bucket === 'paused_by_you');
  const working = allRooms.filter((r) => r.bucket === 'working' || r.bucket === 'waiting');
  const idle = allRooms.filter((r) => r.bucket === 'idle');
  const finished = allRooms.filter((r) => r.bucket === 'finished').slice(0, 15);

  let headline = 'Nothing needs you.';
  if (needsYou.length > 0) {
    headline = `${needsYou.length} ${needsYou.length === 1 ? 'room needs' : 'rooms need'} you.`;
  } else if (working.length > 0) {
    headline = `Nothing needs you. ${working.length} ${working.length === 1 ? 'room' : 'rooms'} working.`;
  } else if (halted.length > 0) {
    headline = `Nothing needs you. ${halted.length} at turn limit.`;
  } else if (pausedByYou.length > 0) {
    headline = `Nothing needs you. ${pausedByYou.length} paused.`;
  } else if (idle.length > 0) {
    headline = `Nothing needs you. ${idle.length} open.`;
  }

  return {
    headline,
    needsYouCount: needsYou.length,
    needsYou,
    halted,
    pausedByYou,
    working,
    idle,
    finished
  };
}
