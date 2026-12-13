import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { Outbox } from '../lib/outbox.js';
import { isPublicIp, validateCallbackUrl, verifyWebhookCallback } from '../lib/webhooks.js';

const job = { id: 'job_test', queue: 'default', status: 'pending', createdAt: new Date().toISOString(),
  model: 'model1', reasoning_effort: 'high', mode: 'subagent', task: 'private-task', metadata: { key: 'private-meta' } };
const secret = `whsec_${randomBytes(32).toString('base64')}`;
const subscription = (url, id = 'sub_test') => ({ id, url, secret, name: 'job.created', arguments: { queue: job.queue }, refreshBefore: null });
const options = { allowLocalTest: true, pollMs: 20, baseDelayMs: 10, maxAttempts: 3 };

async function receiver(t, reply) {
  const calls = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks);
    const call = { raw, headers: req.headers, body: JSON.parse(raw), path: req.url };
    calls.push(call);
    reply(res, call, calls.length);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); server.closeAllConnections(); });
  return { calls, url: `http://127.0.0.1:${server.address().port}/callback?key=private-url` };
}

function fixture(t, url, config = {}, path = ':memory:') {
  const db = new DatabaseSync(path);
  db.exec(`CREATE TABLE jobs(id TEXT PRIMARY KEY, status TEXT NOT NULL);
    CREATE TABLE subscriptions(id TEXT PRIMARY KEY, data TEXT NOT NULL);`);
  const out = new Outbox(db, { ...options, ...config });
  const sub = subscription(url);
  const save = (s) => db.prepare('INSERT OR REPLACE INTO subscriptions VALUES(?,?)').run(s.id, JSON.stringify(s));
  save(sub);
  const enqueue = (subs = [sub]) => {
    db.exec('BEGIN IMMEDIATE');
    db.prepare('INSERT OR IGNORE INTO jobs VALUES(?,?)').run(job.id, job.status);
    const n = out.enqueue(job, subs);
    db.exec('COMMIT');
    return n;
  };
  let closed = false;
  const close = async () => {
    if (closed) return;
    await out.stop();
    db.close();
    closed = true;
  };
  t.after(close);
  return { out, db, sub, save, enqueue, close };
}

async function until(fn) {
  const end = Date.now() + 4000;
  while (!fn()) {
    if (Date.now() >= end) assert.fail(`Timed out: ${fn}`);
    await wait(5);
  }
}

function signed(call, key, eventId) {
  const { raw, headers } = call;
  assert.equal(headers['webhook-id'], eventId);
  const mac = createHmac('sha256', Buffer.from(key.slice(6), 'base64'));
  mac.update(`${eventId}.${headers['webhook-timestamp']}.`).update(raw);
  assert.equal(headers['webhook-signature'], `v1,${mac.digest('base64')}`);
}

test('production origin is exact; local HTTP needs explicit boolean opt-in and literal loopback', () => {
  const origin = 'https://connectors.api.openai.com';
  assert.equal(validateCallbackUrl(`${origin}:443/hooks?id=a`).origin, origin);
  const local = 'http://127.0.0.1:1234/h';
  assert.throws(() => validateCallbackUrl(local));
  assert.throws(() => validateCallbackUrl(local, { allowLocalTest: 'true' }));
  assert.equal(validateCallbackUrl(local, options).port, '1234');
  assert.equal(validateCallbackUrl('http://[::1]:80', options).hostname, '[::1]');
  for (const url of [null, `${origin}.invalid`, `${origin}@bad.test`, `${origin}#`, `${origin}:444`,
    'https://user@connectors.api.openai.com', 'http://connectors.api.openai.com', 'https://api.openai.com',
    'https://127.0.0.1', 'http://localhost', 'http://127.0.0.1.evil', 'http://169.254.169.254',
    'http://127.1', 'http://127.0.0.1\\@evil', 'http://127.0.0.1:99999', 'http://[::ffff:127.0.0.1]']) {
    assert.throws(() => validateCallbackUrl(url, options), /callback/i);
  }
  assert.equal(isPublicIp('2606:4700:4700::1111'), true);
  for (const ip of ['127.0.0.1', '10.0.0.1', '::1', '::ffff:192.168.0.1', 'fe80::1', '2001:db8::1', '2001:0db8::1']) {
    assert.equal(isPublicIp(ip), false);
  }
});

test('verification retains the signed challenge but never follows redirects', async (t) => {
  const { url, calls } = await receiver(t, (res, { body }, n) => {
    if (n === 1) res.end(JSON.stringify({ challenge: body.challenge }));
    else res.writeHead(307, { Location: '/unexpected' }).end();
  });
  const args = { url, secret, subscriptionId: 'sub_test', allowLocalTest: true };
  const verified = await verifyWebhookCallback(args);
  assert.ok(verified.verified);
  signed(calls[0], secret, verified.webhookId);
  await assert.rejects(verifyWebhookCallback(args), { reason: 'redirect', status: 307 });
  assert.equal(calls.length, 2);
});

test('enqueue and cancel share caller transaction, deduplicate per subscriber and redact the event', async (t) => {
  const { url, calls } = await receiver(t, (res) => res.writeHead(202).end());
  const { db, out, sub, save, enqueue } = fixture(t, url);
  db.exec('BEGIN IMMEDIATE');
  db.prepare('INSERT INTO jobs VALUES(?,?)').run(job.id, job.status);
  assert.equal(out.enqueue(job, [sub]), 1);
  db.exec('ROLLBACK');
  assert.deepEqual(out.deliveries(job.id), []);
  const other = subscription(url, 'sub_2');
  save(other);
  assert.equal(enqueue([sub, sub, { ...other, disabled: true }]), 1);
  assert.equal(enqueue([sub, other]), 1);
  assert.equal(enqueue(), 0);
  db.exec('BEGIN IMMEDIATE');
  assert.equal(out.cancel(job.id), 2);
  db.exec('ROLLBACK');
  assert.equal(out.counts().pending, 2);
  out.start(); out.start(); out.kick();
  await until(() => out.counts().delivered === 2);
  const rows = out.deliveries(job.id);
  assert.equal(calls.length, 2);
  for (const [i, call] of calls.entries()) {
    signed(call, secret, rows[0].eventId);
    assert.equal(call.headers['x-mcp-subscription-id'], rows[i].subscriptionId);
    assert.deepEqual(call.body, { eventId: rows[0].eventId, name: 'job.created', timestamp: job.createdAt,
      data: { job_id: job.id, queue: job.queue, model: job.model, mode: job.mode, reasoning_effort: job.reasoning_effort,
        created_at: job.createdAt, summary: 'New job available. Call claim_job for details.' }, cursor: null });
    assert.equal(rows[i].accepted, true);
  }
  assert.doesNotMatch(JSON.stringify(db.prepare('SELECT * FROM outbox').all()), /private-|whsec_/);
  assert.doesNotMatch(JSON.stringify(rows), /private-|whsec_|payload|http:\/\//);
  assert.equal(enqueue(), 0);
  assert.equal(out.cancel(job.id), 0);
});

test('backoff, event identity and attempts survive DB reopen; retry uses current secret', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'outbox-test-'));
  const path = join(dir, 'outbox.sqlite');
  const { url, calls } = await receiver(t, (res, _, n) => res.writeHead(n === 1 ? 503 : 204).end('private-response'));
  const f = fixture(t, url, { baseDelayMs: 300 }, path);
  try {
    f.enqueue(); f.out.start();
    await until(() => f.out.deliveries(job.id)[0].status === 503);
    const [pending] = f.out.deliveries(job.id);
    assert.equal(pending.state, 'pending');
    assert.ok(Date.parse(pending.nextAttemptAt) - Date.parse(pending.ts) >= 290);
    const rotated = `whsec_${randomBytes(32).toString('base64')}`;
    f.save({ ...f.sub, secret: rotated });
    await f.close();
    const db = new DatabaseSync(path);
    const out = new Outbox(db, options);
    try {
      out.start();
      await until(() => out.counts().delivered === 1);
      assert.equal(out.deliveries(job.id)[0].attempts, 2);
      assert.equal(calls.length, 2);
      assert.deepEqual(calls[0].raw, calls[1].raw);
      signed(calls[0], secret, pending.eventId);
      signed(calls[1], rotated, pending.eventId);
    } finally { await out.stop(); db.close(); }
  } finally { await f.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('expired sending lease recovers; fresh lease is exclusive and cancel fences a late 2xx', async (t) => {
  let respond;
  const { url, calls } = await receiver(t, (res) => { respond = () => res.writeHead(202).end(); });
  const { db, out, enqueue } = fixture(t, url);
  enqueue();
  db.exec("UPDATE outbox SET state='sending', lease='crashed', due_at=0");
  out.start();
  await until(() => respond);
  const peer = new Outbox(db, options);
  peer.start();
  await wait(50);
  await peer.stop();
  assert.equal(calls.length, 1);
  db.exec('BEGIN IMMEDIATE');
  assert.equal(out.cancel(job.id), 1);
  db.exec('COMMIT');
  respond();
  await wait(30);
  assert.equal(out.counts().cancelled, 1);
  assert.equal(out.cancel(job.id), 0);
});

test('inactive subscriptions and nonpending jobs never receive queued events', async (t) => {
  const { url, calls } = await receiver(t, (res) => res.end());
  const { db, out, enqueue, save } = fixture(t, url);
  const changed = [null, { refreshBefore: '2000-01-01' }, { disabled: true }, { arguments: { queue: 'other' } },
    { name: 'other' }, { refreshBefore: 'invalid' }, { url: 'http://localhost/' }, { secret: 'invalid' }];
  const subs = changed.map((_, i) => subscription(url, `sub_${i}`));
  enqueue(subs);
  changed.forEach((change, i) => { if (change) save({ ...subs[i], ...change }); });
  db.prepare('INSERT INTO jobs VALUES(?,?)').run('job_claimed', 'claimed');
  out.enqueue({ ...job, id: 'job_claimed' }, [subscription(url)]);
  out.start();
  await until(() => out.counts().cancelled + out.counts().dead === 9);
  assert.equal(out.counts().dead, 2);
  assert.equal(calls.length, 0);
});

test('429 retries to exhaustion; 410, 413 and redirects are permanent; response bodies stay private', async (t) => {
  const { url, calls } = await receiver(t, (res, { headers }) => {
    const code = Number(headers['x-mcp-subscription-id'].slice(4));
    res.writeHead(code, { Location: '/unexpected' }).end('private-response');
  });
  const { db, out, enqueue, save } = fixture(t, url);
  const subs = [429, 410, 413, 302].map((code) => subscription(url, `sub_${code}`));
  subs.forEach(save);
  enqueue(subs); out.start();
  await until(() => out.counts().dead === 4);
  assert.deepEqual(out.deliveries(job.id).map((r) => [r.status, r.attempts]), [[429, 3], [410, 1], [413, 1], [302, 1]]);
  assert.equal(calls.length, 6);
  assert.equal(db.prepare("SELECT 1 FROM subscriptions WHERE id='sub_410'").get(), undefined);
  assert.doesNotMatch(JSON.stringify(db.prepare('SELECT * FROM outbox').all()), /private-|whsec_/);
});

test('kick wakes an idle worker; late 410 cannot delete a renewed subscription', async (t) => {
  let respond;
  const { url } = await receiver(t, (res) => { respond = () => res.writeHead(410).end(); });
  const { out, db, enqueue, save, sub } = fixture(t, url, { pollMs: 60_000 });
  out.start();
  await wait(30);
  enqueue();
  out.kick();
  await until(() => respond);
  save({ ...sub, updatedAt: new Date().toISOString() });
  respond();
  await until(() => out.counts().dead === 1);
  assert.ok(db.prepare('SELECT 1 FROM subscriptions WHERE id=?').get(sub.id));
});

test('stop aborts a hanging request and leaves it recoverable; timeouts are bounded', async (t) => {
  const { url, calls } = await receiver(t, () => {});
  const { db, out, enqueue } = fixture(t, url);
  enqueue(); out.start();
  await until(() => calls.length === 1);
  await out.stop();
  assert.equal(out.counts().pending, 1);
  const restarted = new Outbox(db, { ...options, timeoutMs: 75, maxAttempts: 1 });
  try {
    restarted.start();
    await until(() => restarted.counts().dead === 1);
    assert.equal(restarted.deliveries(job.id)[0].error, 'timeout');
    assert.equal(calls.length, 2);
  } finally { await restarted.stop(); }
});
