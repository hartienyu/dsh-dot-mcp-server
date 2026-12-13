import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createBridgeServer } from '../server.js';

function verifyStdWebhook(secret, headers, rawBody) {
  const id = headers['webhook-id'];
  const ts = headers['webhook-timestamp'];
  const sig = headers['webhook-signature'];
  assert.ok(id && ts && sig, 'missing standard webhook headers');
  const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  const mac = createHmac('sha256', key);
  mac.update(`${id}.${ts}.`, 'utf8');
  mac.update(rawBody);
  const expected = `v1,${mac.digest('base64')}`;
  assert.equal(sig, expected, 'webhook signature mismatch');
}

test('MCP + MCP Events end-to-end lifecycle (initialize, events, webhook verification, job flow)', async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'dsh-dot-mcp-'));
  const adminToken = 'test-admin-secret';
  const secret = `whsec_${randomBytes(32).toString('base64')}`;
  const receivedEvents = [];

  // Mock ChatGPT webhook receiver
  const receiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks);
      verifyStdWebhook(secret, req.headers, raw);
      const body = JSON.parse(raw.toString('utf8'));
      if (body.type === 'verification') {
        const out = JSON.stringify({ challenge: body.challenge });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(out);
        return;
      }
      receivedEvents.push({ headers: req.headers, body });
      res.writeHead(202);
      res.end('ok');
    });
  });

  await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
  const receiverPort = receiver.address().port;
  const callbackUrl = `http://127.0.0.1:${receiverPort}/callback`;

  const { server } = await createBridgeServer({
    dataDir,
    adminToken,
    mcpPath: '/mcp',
    allowLocalTest: true,
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  async function rpc(method, params = {}, id = 1) {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    });
    assert.equal(res.status, 200);
    return res.json();
  }

  try {
    // 1. initialize & server/discover
    const init = await rpc('initialize', { protocolVersion: '2025-03-26' }, 1);
    assert.deepEqual(init.result.capabilities, { tools: {}, events: {} });

    const disc = await rpc('server/discover', {}, 2);
    assert.equal(disc.result.resultType, 'complete');
    assert.deepEqual(disc.result.capabilities, { tools: {}, events: {} });

    // 2. tools/list & events/list
    const tools = await rpc('tools/list', {}, 3);
    assert.equal(tools.result.tools.length, 4);
    const evts = await rpc('events/list', {}, 4);
    assert.equal(evts.result.events[0].name, 'job.created');

    // 3. events/subscribe (triggers challenge verification)
    const sub = await rpc('events/subscribe', {
      name: 'job.created',
      arguments: { queue: 'default' },
      delivery: { mode: 'webhook', url: callbackUrl, secret },
      cursor: null,
    }, 5);
    assert.ok(sub.result.id.startsWith('sub_'));
    assert.ok(sub.result.refreshBefore);

    // 4. Create job via Admin API (auth check + event push)
    const unauth = await fetch(`${base}/api/status`);
    assert.equal(unauth.status, 401);

    const createRes = await fetch(`${base}/api/jobs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        queue: 'default',
        task: 'Return the exact string PONGTEST',
        model: 'gpt-6.3-astra',
        reasoning_effort: 'ultra',
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.deliveries.length, 1);
    assert.equal(created.deliveries[0].accepted, true);
    assert.equal(receivedEvents.length, 1);
    assert.equal(receivedEvents[0].body.name, 'job.created');
    assert.equal(receivedEvents[0].body.data.job_id, created.job.id);
    assert.equal(receivedEvents[0].headers['x-mcp-subscription-id'], sub.result.id);

    // 5. Claim and complete job while Admin API waits
    const waitPromise = fetch(`${base}/api/jobs/${created.job.id}?wait=1&timeout=5`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    }).then((r) => r.json());

    const claimed = await rpc('tools/call', {
      name: 'claim_job',
      arguments: { job_id: created.job.id, worker: 'dot-test' },
    }, 6);
    assert.equal(claimed.result.structuredContent.status, 'claimed');

    const completed = await rpc('tools/call', {
      name: 'complete_job',
      arguments: {
        job_id: created.job.id,
        status: 'completed',
        result: 'PONGTEST',
        actual_model: 'gpt-6.3-astra',
        actual_reasoning_effort: 'ultra',
      },
    }, 7);
    assert.equal(completed.result.structuredContent.status, 'completed');

    const waited = await waitPromise;
    assert.equal(waited.job.status, 'completed');
    assert.equal(waited.job.result, 'PONGTEST');
    assert.equal(waited.job.actual_model, 'gpt-6.3-astra');

    // 6. Unsubscribe stops future deliveries
    const unsub = await rpc('events/unsubscribe', {
      name: 'job.created',
      arguments: { queue: 'default' },
      delivery: { mode: 'webhook', url: callbackUrl },
    }, 8);
    assert.deepEqual(unsub.result, {});

    const createRes2 = await fetch(`${base}/api/jobs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ task: 'Second task after unsub' }),
    });
    const created2 = await createRes2.json();
    assert.equal(created2.deliveries.length, 0);
  } finally {
    server.close();
    receiver.close();
    await rm(dataDir, { recursive: true, force: true });
  }
});
