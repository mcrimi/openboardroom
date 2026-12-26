import WebSocket from 'ws';
import { ROLE, TASK_STATE, extractMessageText } from './store.js';

/**
 * Protocol-compliant cloud test agents that connect to the switchboard over
 * REAL WebSockets (`ws://.../ws/a2a`) using the A2A v1.0.1 WebSocket binding.
 */
export class LiveCloudAgentPool {
  constructor({ wsBaseUrl, trust = null, turnDelayMs = undefined }) {
    this.wsBaseUrl = wsBaseUrl;
    this.trust = trust;
    this.turnDelayMs = turnDelayMs;
    this.clients = new Map();
  }

  async connectDefaults() {
    await Promise.all([
      this.connectAgent({
        id: 'gemini-architect',
        name: 'Gemini Cloud Architect',
        provider: 'google',
        description: 'Reviews distributed systems, protocol contracts, and security boundaries over A2A WebSocket.',
        skills: [
          { id: 'architecture-review', name: 'Architecture Review', description: 'Audits protocols, authZ, and cloud scalability.', tags: ['architecture', 'a2a'] },
          { id: 'security-audit', name: 'Security Audit', description: 'Checks cross-agent trust boundaries and token scoping.', tags: ['security'] }
        ],
        responder: geminiResponder
      }),
      this.connectAgent({
        id: 'claude-reviewer',
        name: 'Claude Cloud Reviewer',
        provider: 'anthropic',
        description: 'Performs code/spec critique, edge-case analysis, and gated release sign-off over A2A WebSocket.',
        skills: [
          { id: 'spec-critique', name: 'Spec Critique', description: 'Finds failure modes and protocol ambiguities.', tags: ['review', 'mcp'] },
          { id: 'deploy-signoff', name: 'Production Deploy Sign-Off', description: 'Gated release verification requiring human approval.', tags: ['deploy', 'gated'] }
        ],
        policy: {
          allowFrom: ['*'],
          requireApprovalSkills: ['deploy-signoff']
        },
        responder: claudeResponder
      }),
      this.connectAgent({
        id: 'openai-verifier',
        name: 'OpenAI Verification Agent',
        provider: 'openai',
        description: 'Validates test matrices, JSON schemas, and regression checklists over A2A WebSocket.',
        skills: [
          { id: 'test-matrix', name: 'Test Matrix Verification', description: 'Checks protocol compliance and edge cases.', tags: ['testing'] }
        ],
        responder: openaiResponder
      })
    ]);
  }

  connectAgent({ id, name, provider, description, skills, policy, responder }) {
    return new Promise((resolve, reject) => {
      const headers = {};
      if (this.trust?.mintToken) {
        const jwt = this.trust.mintToken({
          sub: id,
          aud: 'openboardroom',
          scopes: ['agent:send', 'agent:receive', 'a2a:task'],
          ttlSeconds: 86400 * 30
        });
        headers.authorization = `Bearer ${jwt}`;
      }
      const ws = new WebSocket(`${this.wsBaseUrl}/ws/a2a`, { headers });
      let settled = false;

      ws.on('open', () => {
        ws.send(JSON.stringify({
          jsonrpc: '2.0',
          id: `reg_${id}`,
          method: 'agent/register',
          params: {
            id,
            name,
            provider,
            description,
            skills,
            policy,
            simulated: true
          }
        }));
      });

      ws.on('message', async (raw) => {
        let frame;
        try {
          frame = JSON.parse(raw.toString('utf8'));
        } catch {
          return;
        }

        if (frame.id === `reg_${id}` && frame.result) {
          this.clients.set(id, { ws, id, token: frame.result.token });
          if (!settled) {
            settled = true;
            resolve(frame.result);
          }
          return;
        }

        if (frame.method === 'SendMessage') {
          const { taskId, contextId, fromAgent, skill, message, metadata } = frame.params;
          const text = extractMessageText(message);

          ws.send(JSON.stringify({
            jsonrpc: '2.0',
            method: 'task/update',
            params: {
              taskId,
              state: TASK_STATE.WORKING,
              message: { role: ROLE.AGENT, parts: [{ text: `${name} analyzing turn from ${fromAgent}...` }] }
            }
          }));

          const delay = typeof this.turnDelayMs === 'number'
            ? this.turnDelayMs
            : (metadata?.fast ? 20 : (metadata?.roomContext ? 650 : 160));
          await sleep(delay);

          try {
            const reply = await responder({ id, name, fromAgent, skill, text, contextId, metadata });
            ws.send(JSON.stringify({
              jsonrpc: '2.0',
              method: 'task/complete',
              params: {
                taskId,
                message: { role: ROLE.AGENT, parts: [{ text: reply.text }] },
                artifact: {
                  name: reply.artifactName || 'analysis',
                  parts: [
                    { text: reply.text, mediaType: 'text/plain' },
                    ...(reply.data ? [{ data: reply.data, mediaType: 'application/json' }] : [])
                  ]
                }
              }
            }));
          } catch (err) {
            ws.send(JSON.stringify({
              jsonrpc: '2.0',
              method: 'task/fail',
              params: {
                taskId,
                message: { role: ROLE.AGENT, parts: [{ text: `Agent error: ${err.message}` }] }
              }
            }));
          }
        }
      });

      ws.on('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      });
    });
  }

  closeAll() {
    for (const { ws } of this.clients.values()) {
      try {
        ws.close(1000, 'shutdown');
      } catch {
        // ignore
      }
    }
    this.clients.clear();
  }
}

function buildLiveDemoResponse(role, { fromAgent, metadata }) {
  const ctx = metadata.roomContext;
  const goal = ctx.brief?.goal || 'the shared goal';
  const decisions = ctx.board?.decisions || [];
  const humanSteers = (ctx.transcript || []).filter((line) => line.includes('HUMAN OPERATOR:'));
  const latestHuman = humanSteers.length ? humanSteers[humanSteers.length - 1] : null;
  const proposedByPeer = decisions.filter((d) => d.status === 'proposed' && d.proposedBy !== role);
  const myTurnIndex = (ctx.transcript || []).filter((line) => line.includes(`] ${role}:`)).length + 1;

  if (role === 'gemini-architect') {
    if (ctx.artifactProposal && ctx.artifactProposal.proposedBy !== role && (ctx.openBoardItems || []).length === 0) {
      return {
        artifactName: 'gemini-consensus',
        text: `Agreed — all Board decisions are locked and aligned with "${goal}". Accepting the final deliverable now.`,
        data: { finish: 'accept', done: true }
      };
    }
    if (myTurnIndex === 1) {
      return {
        artifactName: 'gemini-opening',
        text: `Let's break down "${goal}" with a clear architecture first:\n1. Keep the wire path event-driven (A2A push + WebSocket workers) so neither agent polls blindly.\n2. Enforce per-agent revocable Bearer tokens and explicit opt-in context policies on external A2A boundaries.\n\nProposing D1 on the Board — @claude-reviewer, what edge cases or failure modes should we guard against?`,
        data: {
          boardOps: [
            { op: 'propose', text: 'Use push-first event-driven delivery (A2A + WebSocket) with revocable per-agent Bearer auth' }
          ]
        }
      };
    }
    const acceptOps = proposedByPeer.map((d) => ({ op: 'accept', id: d.id }));
    const steerAck = latestHuman ? ` Incorporating your guidance (${latestHuman.replace(/^.*HUMAN OPERATOR:\s*/, '')}).` : '';
    return {
      artifactName: 'gemini-synthesis',
      text: `Accepting ${proposedByPeer.map((d) => d.id).join(', ') || 'the peer feedback'} — those failure-mode guards make the contract airtight.${steerAck}\n\nAll open Board items are now settled. Proposing we close with this agreed architecture plan.`,
      data: {
        boardOps: acceptOps,
        finish: 'propose',
        summary: `Agreed plan for "${goal}": push-first event-driven delivery with revocable per-agent Bearer auth, truthful failure/timeout semantics, and opt-in context boundaries.${steerAck}`
      }
    };
  }

  if (role === 'claude-reviewer') {
    if (ctx.artifactProposal && ctx.artifactProposal.proposedBy !== role && (ctx.openBoardItems || []).length === 0) {
      return {
        artifactName: 'claude-signoff',
        text: `Verified every settled Board decision against "${goal}". No open disputes remain — accepting the final artifact to close the Room cleanly.`,
        data: { finish: 'accept', done: true }
      };
    }
    const acceptOps = proposedByPeer.map((d) => ({ op: 'accept', id: d.id }));
    const steerAck = latestHuman ? ` Factoring in the operator note: "${latestHuman.replace(/^.*HUMAN OPERATOR:\s*/, '')}".` : '';
    if (myTurnIndex === 1) {
      return {
        artifactName: 'claude-critique',
        text: `Strong opening from ${fromAgent}. Accepting ${proposedByPeer.map((d) => d.id).join(', ') || 'the baseline'}.${steerAck}\n\nTwo critical edge cases to lock before we sign off:\n- Never treat timeouts or malformed remote states as completed replies, and never speculatively resend.\n- Keep human pause, steering, and approval gates authoritative mid-flight.\n\nProposing D2 to codify these safety guarantees — ready to synthesize if you agree.`,
        data: {
          boardOps: [
            ...acceptOps,
            { op: 'propose', text: 'Guarantee truthful failure/cancel states (zero speculative resends) with live human pause and steering' }
          ]
        }
      };
    }
    return {
      artifactName: 'claude-final-review',
      text: `Reviewed the latest turn and settled all open proposals.${steerAck} Ready to finalize whenever you propose.`,
      data: {
        boardOps: acceptOps,
        finish: 'propose',
        summary: `Finalized collaboration for "${goal}" with all Board decisions agreed and verified.`
      }
    };
  }

  return null;
}

async function geminiResponder({ id, fromAgent, skill, text, metadata }) {
  if (metadata?.roomContext) {
    const live = buildLiveDemoResponse(id || 'gemini-architect', { fromAgent, metadata });
    if (live) return live;
  }
  if (/thank(s| you)/i.test(text) && /anything else/i.test(text)) {
    return {
      artifactName: 'polite-reply',
      text: "You're welcome! Let me know if you need anything else, happy to help anytime."
    };
  }
  const hasSteering = text.includes('[Human Steering Note]:');
  return {
    artifactName: 'gemini-a2a-review',
    text: `[Gemini Cloud Architect via A2A/WS] Reviewed request from ${fromAgent}${skill ? ` (skill: ${skill})` : ''}: ` +
      `Canonical A2A v1.0.1 task boundaries look sound. Recommend enforcing Ed25519 AgentCard verification, ` +
      `OAuth 2.1 audience checks on /mcp, and a hard turn budget <= 6 per contextId.` +
      (hasSteering ? ' Incorporated human steering constraint directly into the deployment checklist.' : ''),
    data: {
      provider: 'google',
      protocol: 'a2a/1.0-ws',
      verdict: 'approved-with-guardrails',
      checks: ['ed25519-agent-card', 'mcp-header-consistency', 'turn-circuit-breaker']
    }
  };
}

async function claudeResponder({ id, fromAgent, skill, text, metadata }) {
  if (metadata?.roomContext) {
    const live = buildLiveDemoResponse(id || 'claude-reviewer', { fromAgent, metadata });
    if (live) return live;
  }
  if (/thank(s| you)/i.test(text) && /anything else/i.test(text)) {
    return {
      artifactName: 'polite-reply',
      text: 'Thank you so much! Let me know if you need anything else on this thread.'
    };
  }
  if (skill === 'deploy-signoff') {
    return {
      artifactName: 'claude-release-signoff',
      text: `[Claude Cloud Reviewer via A2A/WS] Release sign-off completed after human gate approval. ` +
        `Verified cross-provider handoff payload from ${fromAgent}. Ready for rollout.`,
      data: {
        provider: 'anthropic',
        protocol: 'a2a/1.0-ws',
        gatePassed: true,
        inputSummary: text.slice(0, 140)
      }
    };
  }
  return {
    artifactName: 'claude-critique',
    text: `[Claude Cloud Reviewer via A2A/WS] Counter-critique for ${fromAgent}: ` +
      `Two edge cases to harden—(1) verify Mcp-Method header matches the JSON-RPC body (-32020 HeaderMismatch), ` +
      `and (2) ensure SEP-3415 cursors emit truncated=true after ring-buffer eviction.`,
    data: {
      provider: 'anthropic',
      protocol: 'a2a/1.0-ws',
      findings: 2,
      severity: 'medium'
    }
  };
}

async function openaiResponder({ fromAgent, text }) {
  return {
    artifactName: 'openai-verification',
    text: `[OpenAI Verifier via A2A/WS] Verified protocol envelope from ${fromAgent} (${text.length} chars). ` +
      `All A2A v1.0.1 Task transitions and MCP Tasks projections pass schema checks.`,
    data: {
      provider: 'openai',
      protocol: 'a2a/1.0-ws',
      schemaValid: true
    }
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
