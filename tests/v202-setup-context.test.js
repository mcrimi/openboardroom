import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { createSwitchboardServer } from '../server.js';

test('OpenBoardroom v2.0.2 Setup Instructions & Shared Context Auto-Injection', async (t) => {
  const hub = createSwitchboardServer({ defaultMaxTurns: 10, connectDemoAgents: false });
  const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    await hub.stop();
  });

  const rpc = async (agent, method, params = {}) => {
    const res = await fetch(`${baseUrl}/mcp?agent=${encodeURIComponent(agent)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: `${agent}_${method}_${Math.random().toString(16).slice(2, 6)}`,
        method,
        params
      })
    });
    return { status: res.status, json: await res.json() };
  };

  const callTool = async (agent, name, args = {}) => {
    const { status, json } = await rpc(agent, 'tools/call', { name, arguments: args });
    const parsed = json.result?.structuredContent || null;
    return { status, json, parsed };
  };

  await t.test('1. PATCH /api/settings persists defaultInstructions & defaultContext and blocks secrets (422)', async () => {
    // Secret scan blocks saving credentials in setup instructions/context
    const blocked = await fetch(`${baseUrl}/api/settings`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        defaultContext: 'Production token is ghp_1234567890abcdefghijklmnopqrstuvwxyz1234'
      })
    });
    assert.equal(blocked.status, 422);
    assert.equal(hub.store.getWorkspaceSetup(), null);

    // Valid setup instructions & shared context save cleanly
    const saved = await fetch(`${baseUrl}/api/settings`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        defaultInstructions: 'Use disjoint branches, run npm test, and post kind="progress" during long builds.',
        defaultContext: 'Repo: mcrimi/openboardroom (Node 22 ESM, zero external frontend deps).'
      })
    });
    assert.equal(saved.status, 200);
    const body = await saved.json();
    assert.match(body.defaultInstructions, /disjoint branches/);
    assert.match(body.defaultContext, /mcrimi\/openboardroom/);

    // Verify persistence export/import round-trip
    const exported = hub.store.exportPersistentState();
    assert.equal(exported.settings.defaultInstructions, body.defaultInstructions);
    assert.equal(exported.settings.defaultContext, body.defaultContext);
  });

  await t.test('2. MCP 2026-07-28 server/discover, prompts, list_agents, send, read_room, and Studio Rooms auto-inject setup defaults', async () => {
    // Legacy initialize is rejected with -32022 under strict MCP 2026-07-28
    const init = await rpc('agent-setup-a', 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'legacy-client', version: '1.0' }
    });
    assert.equal(init.status, 400);
    assert.equal(init.json.error.code, -32022);

    const disc = await rpc('agent-setup-a', 'server/discover', {});
    assert.equal(disc.status, 200);
    assert.deepEqual(disc.json.result.supportedVersions, ['2026-07-28']);
    assert.equal(disc.json.result._meta['io.modelcontextprotocol/serverInfo'].version, '3.1.2');
    assert.equal(typeof disc.json.result.ttlMs, 'number');
    assert.ok(['public', 'private'].includes(disc.json.result.cacheScope));
    assert.match(disc.json.result.instructions, /Workspace instructions:/);
    assert.match(disc.json.result.instructions, /disjoint branches/);
    assert.match(disc.json.result.instructions, /Shared workspace context:/);
    assert.match(disc.json.result.instructions, /mcrimi\/openboardroom/);

    for (const promptName of ['start-room', 'join', 'review']) {
      const p = await rpc('agent-setup-a', 'prompts/get', {
        name: promptName,
        arguments: promptName === 'review' ? { goal: 'Check API' } : {}
      });
      const text = p.json.result.messages[0].content.text;
      assert.match(text, /disjoint branches/, `${promptName} prompt must include workspace instructions`);
      assert.match(text, /mcrimi\/openboardroom/, `${promptName} prompt must include shared context`);
    }

    // list_agents surfaces workspaceSetup directly
    const listA = await callTool('agent-setup-a', 'list_agents');
    await callTool('agent-setup-b', 'list_agents');
    assert.match(listA.parsed.workspaceSetup.instructions, /disjoint branches/);
    assert.match(listA.parsed.workspaceSetup.context, /mcrimi\/openboardroom/);

    // Opening a new Room via MCP send() inherits setup context into brief.known and instructions into brief.constraints
    const opened = await callTool('agent-setup-a', 'send', {
      to: 'agent-setup-b',
      brief: {
        goal: 'Review auth middleware',
        done_when: 'Both agents sign off on tests.',
        known: 'PR #12 touches src/auth.js'
      },
      message: 'Please review auth middleware changes.'
    });
    assert.match(opened.parsed.brief.known, /mcrimi\/openboardroom/);
    assert.match(opened.parsed.brief.known, /PR #12 touches src\/auth\.js/);
    assert.match(opened.parsed.brief.constraints, /disjoint branches/);

    // Peer reading via read_room() receives BOTH inherited brief AND workspaceSetup
    const peerGot = await callTool('agent-setup-b', 'read_room', { room: opened.parsed.room });
    assert.equal(peerGot.parsed.status, 'open');
    assert.match(peerGot.parsed.brief.known, /mcrimi\/openboardroom/);
    assert.match(peerGot.parsed.brief.constraints, /disjoint branches/);
    assert.match(peerGot.parsed.workspaceSetup.instructions, /disjoint branches/);
    assert.match(peerGot.parsed.workspaceSetup.context, /mcrimi\/openboardroom/);

    // Creating a new Room via Studio POST /api/rooms/from-brief also inherits setup defaults automatically
    const studioCreated = await fetch(`${baseUrl}/api/rooms/from-brief`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        participants: ['agent-setup-a', 'agent-setup-b'],
        brief: { goal: 'Plan v3.0.0', done_when: 'Roadmap agreed.' }
      })
    });
    assert.equal(studioCreated.status, 201);
    const studioRoom = await studioCreated.json();
    assert.match(studioRoom.brief.known, /mcrimi\/openboardroom/);
    assert.match(studioRoom.brief.constraints, /disjoint branches/);
  });

  await t.test('3. Studio UI setupDefaultsForm saves defaults, copies rules snippet, and toggles New Room hint', async () => {
    const elements = new Map();
    const element = (id) => {
      if (!elements.has(id)) {
        elements.set(id, {
          id,
          value: '',
          hidden: true,
          disabled: false,
          textContent: '',
          innerHTML: '',
          addEventListener(name, cb) { this[name] = cb; },
          querySelector: () => null,
          querySelectorAll: () => [],
          setAttribute() {},
          focus() {},
          scrollIntoView() {},
          showModal() {},
          close() {},
          reset() {},
          parentElement: { hidden: false }
        });
      }
      return elements.get(id);
    };
    const document = {
      activeElement: null,
      documentElement: { removeAttribute() {} },
      getElementById: element,
      querySelector: element,
      querySelectorAll: () => [],
      addEventListener() {}
    };
    const source = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
    const ui = runInNewContext(`${source}
      toast = () => {};
      ({ $, state, renderSetupDefaults, openNewRoomModal, setApi(fn) { apiJson = fn; }, setCopy(fn) { copyText = fn; } })`, {
      document,
      URL,
      crypto,
      window: { location: {}, addEventListener() {}, matchMedia: () => ({ matches: false }) },
      localStorage: { getItem() {}, removeItem() {} },
      location: { origin: 'https://openboardroom.example' },
      fetch: () => new Promise(() => {})
    });

    ui.state.endpoints.mcp = 'https://openboardroom.example/mcp';
    ui.$('defaultInstructionsInput').value = 'Always run tests before proposing finish.';
    ui.$('defaultContextInput').value = 'Monorepo at acme/platform.';

    const calls = [];
    ui.setApi(async (url, opts) => {
      const body = JSON.parse(opts.body);
      calls.push({ url, method: opts.method, body });
      return body;
    });

    await ui.$('setupDefaultsForm').submit({ preventDefault() {} });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/settings');
    assert.equal(calls[0].method, 'PATCH');
    assert.equal(calls[0].body.defaultInstructions, 'Always run tests before proposing finish.');
    assert.equal(calls[0].body.defaultContext, 'Monorepo at acme/platform.');

    let copied = '';
    ui.setCopy((text) => { copied = text; });
    ui.$('copyAgentRulesBtn').click();
    assert.match(copied, /https:\/\/openboardroom\.example\/mcp/);
    assert.match(copied, /Always run tests before proposing finish\./);
    assert.match(copied, /Monorepo at acme\/platform\./);

    ui.openNewRoomModal();
    assert.equal(ui.$('newRoomDefaultsHint').hidden, false);
  });
});
