import test from 'node:test';
import assert from 'node:assert/strict';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { EventsClientExtension } from '@modelcontextprotocol/client/ext/events';
import { TasksClientExtension } from '@modelcontextprotocol/client/ext/tasks';
import { SkillsClient } from '@modelcontextprotocol/client/ext/skills';
import { createSwitchboardServer } from '../server.js';

async function registerMcpAgent(baseUrl, body) {
  const res = await fetch(`${baseUrl}/v1/agents/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ binding: 'mcp', provider: 'anthropic', ...body })
  });
  assert.equal(res.status, 201, `register failed for ${body.id}`);
  return await res.json();
}

function createSdkV2Client(baseUrl, { name, token, mode = 'auto', withTasks = false }) {
  const eventsExt = new EventsClientExtension();
  const tasksExt = withTasks ? new TasksClientExtension() : null;
  const client = new Client(
    { name, version: '2.1.358' },
    {
      versionNegotiation: { mode },
      extensions: tasksExt ? [eventsExt, tasksExt] : [eventsExt]
    }
  );
  const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
    requestInit: {
      headers: { Authorization: `Bearer ${token}` }
    }
  });
  return { client, transport, eventsExt, tasksExt };
}

test('Official @modelcontextprotocol/client@2.6.0 (Claude Code v2 runtime) Full 2026-07-28 Interop Suite', async (t) => {
  await t.test('1. Auto-negotiates MCP 2026-07-28 without falling back to initialize, lists primitives, and verifies SkillsClient', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const reg = await registerMcpAgent(baseUrl, { id: 'claude-code-personal' });
    const { client, transport, eventsExt } = createSdkV2Client(baseUrl, {
      name: 'claude-code-personal',
      token: reg.bearerToken,
      mode: 'auto'
    });
    st.after(() => client.close().catch(() => {}));

    await client.connect(transport);
    assert.equal(client.getProtocolEra(), 'modern');
    assert.equal(client.getNegotiatedProtocolVersion(), '2026-07-28');
    assert.equal(client.getServerVersion()?.name, 'openboardroom-cloud-switchboard');
    assert.equal(client.getServerVersion()?.version, '3.1.1');

    const tools = await client.listTools();
    assert.deepEqual(
      tools.tools.map((tool) => tool.name),
      ['list_agents', 'inbox', 'send', 'read_room', 'finish']
    );

    const prompts = await client.listPrompts();
    assert.deepEqual(
      prompts.prompts.map((p) => p.name),
      ['start-room', 'join', 'review']
    );

    const prompt = await client.getPrompt({ name: 'start-room', arguments: { goal: 'Interop verification' } });
    assert.ok(prompt.messages.length >= 1);

    const resources = await client.listResources();
    assert.ok(resources.resources.some((r) => r.uri === 'ui://openboardroom/room-card.html'));
    assert.ok(resources.resources.some((r) => r.uri === 'skill://openboardroom/cross-provider-delegation/SKILL.md'));

    const templates = await client.listResourceTemplates();
    assert.ok(templates.resourceTemplates.some((tpl) => tpl.uriTemplate === 'room://{roomId}'));

    const uiResource = await client.readResource({ uri: 'ui://openboardroom/room-card.html' });
    assert.equal(uiResource.contents[0].mimeType, 'text/html;profile=mcp-app');

    // SEP-3415 Events discovery
    const evList = await eventsExt.list();
    assert.ok(evList.events.some((e) => e.name === 'agent.message.received'));
    assert.ok(evList.events.some((e) => e.name === 'human.steer'));

    // SEP-2640 SkillsClient: list, get, verified read (SHA-256 + frontmatter), and resources/directory/read
    const skillsClient = new SkillsClient(client);
    assert.equal(skillsClient.supported, true);
    assert.equal(skillsClient.directoryRead, true);
    const listedSkills = await skillsClient.list();
    assert.ok(listedSkills.skills.length >= 1);
    const skillEntry = listedSkills.skills[0];
    const fetched = await skillsClient.get(skillEntry.uri);
    assert.equal(fetched.skill.uri, skillEntry.uri);
    await skillsClient.read(skillEntry, skillEntry.uri);
    const dir = await skillsClient.readDirectory('skill://openboardroom/cross-provider-delegation');
    assert.ok(dir.resources.some((r) => r.name === 'SKILL.md'));
  });

  await t.test('2. Two SDK v2.6.0 clients exchange live SEP-3415 push & poll events, subscriptions/listen, and SEP-2663 tasks', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const personalReg = await registerMcpAgent(baseUrl, { id: 'claude-code-personal' });
    const teamReg = await registerMcpAgent(baseUrl, { id: 'claude-code-team' });
    await registerMcpAgent(baseUrl, { id: 'claude-gated', policy: { requireHumanApproval: true } });

    const personal = createSdkV2Client(baseUrl, { name: 'claude-code-personal', token: personalReg.bearerToken, withTasks: false });
    const team = createSdkV2Client(baseUrl, { name: 'claude-code-team', token: teamReg.bearerToken, withTasks: true });
    st.after(async () => {
      await personal.client.close().catch(() => {});
      await team.client.close().catch(() => {});
    });

    await personal.client.connect(personal.transport);
    await team.client.connect(team.transport);
    assert.equal(personal.client.getNegotiatedProtocolVersion(), '2026-07-28');
    assert.equal(team.client.getNegotiatedProtocolVersion(), '2026-07-28');

    // Live SEP-3415 push + poll subscriptions on personal
    const pushSub = await personal.eventsExt.subscribe({ name: 'agent.message.received', delivery: 'push' });
    const pollSub = await personal.eventsExt.subscribe({ name: 'human.steer', delivery: 'poll' });
    st.after(async () => {
      await pushSub.cancel().catch(() => {});
      await pollSub.cancel().catch(() => {});
    });
    assert.equal(pushSub.deliveryMode, 'push');
    assert.equal(pollSub.deliveryMode, 'poll');

    // Team sends via SEP-2663 TasksClientExtension -> CreateTaskResult
    const sent = await team.tasksExt.callTool({
      name: 'send',
      arguments: {
        to: 'claude-code-personal',
        brief: { goal: 'SDK v2.6.0 live push verification', done_when: 'Personal replies over Room' },
        message: 'Ping from claude-code-team via MCP 2026-07-28'
      }
    });
    assert.equal(sent.kind, 'task');
    assert.equal(sent.task.status, 'working');
    const taskId = sent.task.taskId;

    // Personal receives the pushed event through the official SDK async iterator
    const pushIter = pushSub[Symbol.asyncIterator]();
    const pushed = await Promise.race([
      pushIter.next(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('Timed out waiting for SDK v2 SEP-3415 push event')), 4000))
    ]);
    assert.equal(pushed.done, false);
    assert.equal(pushed.value.name, 'agent.message.received');
    const { roomId, resourceUri } = pushed.value.data;
    assert.ok(roomId);
    assert.equal(resourceUri, `room://${encodeURIComponent(roomId)}`);

    // Personal reads room:// resource and subscribes via core subscriptions/listen
    const roomRes = await personal.client.readResource({ uri: resourceUri });
    assert.equal(JSON.parse(roomRes.contents[0].text).id, roomId);

    let updatedUri = null;
    personal.client.setNotificationHandler('notifications/resources/updated', (notif) => {
      updatedUri = notif.params.uri;
    });
    const listenSub = await personal.client.listen({ resourceSubscriptions: [resourceUri] });
    st.after(() => listenSub.close().catch(() => {}));

    // Human steer triggers BOTH SEP-3415 poll subscription AND core subscriptions/listen resource update
    const steerRes = await fetch(`${baseUrl}/api/rooms/${encodeURIComponent(roomId)}/steer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'Operator steer for SDK v2 verification' })
    });
    assert.equal(steerRes.status, 200);

    const pollIter = pollSub[Symbol.asyncIterator]();
    const polled = await Promise.race([
      pollIter.next(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('Timed out waiting for SDK v2 SEP-3415 poll event')), 5000))
    ]);
    assert.equal(polled.done, false);
    assert.equal(polled.value.name, 'human.steer');
    assert.equal(polled.value.data.roomId, roomId);
    assert.equal(updatedUri, resourceUri);

    // Personal replies -> Team's SEP-2663 task completes with a CallToolResult validated by TasksClientExtension
    const reply = await personal.client.callTool({
      name: 'send',
      arguments: { room: roomId, message: 'Ack from claude-code-personal!', expectReply: false }
    });
    assert.equal(reply.structuredContent.status, 'sent_final');

    const completedTask = await team.tasksExt.get(taskId);
    assert.equal(completedTask.status, 'completed');
    assert.match(completedTask.result.content[0].text, /Ack from claude-code-personal/);

    // Approval-gated handoff validates as input_required DetailedTaskSchema
    const gated = await team.tasksExt.callTool({
      name: 'send',
      arguments: {
        to: 'claude-gated',
        brief: { goal: 'Approval gate check', done_when: 'Approved in Studio' },
        message: 'Awaiting human sign-off'
      }
    });
    assert.equal(gated.kind, 'task');
    assert.equal(gated.task.status, 'input_required');
    const gatedSnap = await team.tasksExt.get(gated.task.taskId);
    assert.equal(gatedSnap.status, 'input_required');
    assert.ok(gatedSnap.inputRequests[`approval_${gated.task.taskId}`]);
  });

  await t.test('3. Explicit legacy mode (initialize / 2025-11-25) is cleanly rejected with -32022', async (st) => {
    const hub = createSwitchboardServer({ connectDemoAgents: false, allowLoopbackWebhooks: true, requireMcpAuth: true });
    const { port } = await hub.start({ port: 0, host: '127.0.0.1' });
    const baseUrl = `http://127.0.0.1:${port}`;
    st.after(() => hub.stop());

    const reg = await registerMcpAgent(baseUrl, { id: 'legacy-sim' });
    const { client, transport } = createSdkV2Client(baseUrl, {
      name: 'legacy-sim',
      token: reg.bearerToken,
      mode: 'legacy'
    });
    st.after(() => client.close().catch(() => {}));

    await assert.rejects(
      () => client.connect(transport),
      (err) => {
        assert.match(String(err?.message || ''), /-32022/);
        assert.match(String(err?.message || ''), /2026-07-28/);
        return true;
      }
    );
  });
});
