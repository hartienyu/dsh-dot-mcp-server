// Explicit opt-in: run only with a trusted sibling checkout of dsh-dot-bridge.
import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { createBridgeServer } from '../server.js';
import { createDotTools } from '../../dsh-dot-bridge/index.js';

test('loopback: lost receipt, new plugin instance, replay, claim, wait, complete, cancel', { timeout: 20000 }, async t => {
  const parent = resolve(tmpdir());
  const dir = await mkdtemp(join(parent, 'dot-interop-'));
  const adminToken = randomBytes(32).toString('hex');
  const mcpToken = randomBytes(32).toString('hex');
  const { server, closed, store } = await createBridgeServer({ dataDir: dir, adminToken, mcpToken, oauth: null, mcpPath: '/mcp' });
  t.after(async () => {
    server.close(); server.closeAllConnections(); await closed;
    assert.equal(dirname(dir), parent);
    assert.ok(dir.startsWith(join(parent, 'dot-interop-')));
    await rm(dir, { recursive: true, force: true, maxRetries: 3 });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  const plugin = fetchImpl => createDotTools({ credentials: { resolve: () => ({ value: adminToken }) } },
    { mcpRelayUrl: base }, { stateDir: join(dir, 'receipts'), fetchImpl });
  async function rpc(name, args) {
    const reply = await fetch(`${base}/mcp`, { method: 'POST', headers: {
      Authorization: `Bearer ${mcpToken}`, 'Content-Type': 'application/json',
    }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
    assert.equal(reply.status, 200);
    return (await reply.json()).result;
  }
  const input = { task: 'Loopback fixture', wait: false };
  const lost = await plugin(async (url, init) => {
    const res = await fetch(url, init);
    if (init.method !== 'POST') return res;
    await res.arrayBuffer();
    throw new Error('simulated lost response');
  }).dotDelegateTool.execute(input, {});
  assert.equal(lost.status, 'submission_unknown');
  const { dotStatusTool, dotDelegateTool, dotJobTool, dotCancelTool } = plugin();
  const status = await dotStatusTool.execute({}, {});
  assert.ok(status.mcpCompatible);
  const operation_id = status.recentRuns[0].operationId;
  assert.equal(operation_id, lost.operationId);
  const original = await dotJobTool.execute({ operation_id }, {});
  assert.equal(original.status, 'pending');
  const retry = await dotDelegateTool.execute({ ...input, operation_id }, {});
  assert.equal(retry.jobId, original.jobId);
  assert.equal(retry.replayed, true);
  assert.equal((await dotDelegateTool.execute({ operation_id, task: 'changed', wait: false }, {})).status, 'conflict');
  assert.equal(store.listJobs().length, 1);
  const job_id = original.jobId;
  const claim = (await rpc('claim_job', { job_id })).structuredContent;
  assert.equal(claim.task, input.task);
  assert.equal(claim.read_only, true);
  const waiting = dotJobTool.execute({ job_id, wait: true, timeout_seconds: 10 }, {});
  const done = { job_id, claim_token: claim.claim_token, fencing_token: claim.fencing_token,
    status: 'completed', result: 'fixture answer', actual_model: 'fixture', actual_reasoning_effort: 'medium' };
  assert.equal((await rpc('complete_job', done)).structuredContent.status, 'completed');
  const answer = await waiting;
  assert.equal(answer.content, done.result);
  assert.equal(answer.reportedModel, 'fixture');
  assert.equal(answer.reportedReasoningEffort, 'medium');
  const second = await dotDelegateTool.execute(input, {});
  assert.notEqual(second.jobId, job_id);
  const cancellation = { job_id: second.jobId, confirm: true };
  assert.equal((await dotCancelTool.execute(cancellation, {})).status, 'cancelled');
  assert.equal((await dotCancelTool.execute(cancellation, {})).status, 'cancelled');
  assert.equal((await rpc('claim_job', { job_id: second.jobId })).isError, true);
});
