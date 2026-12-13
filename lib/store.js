import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Outbox } from './outbox.js';

export class JobError extends Error {
  constructor(statusCode, message) { super(message); this.statusCode = statusCode; }
}
const bad = message => { throw new JobError(400, message); };
const conflict = message => { throw new JobError(409, message); };
const now = () => new Date().toISOString();
const hash = text => createHash('sha256').update(text).digest('hex');
const record = v => v !== null && typeof v === 'object' && !Array.isArray(v);
function canonical(value, depth = 0) {
  if (depth > 48) bad('Too many nested fields');
  if (typeof value === 'number' && !Number.isFinite(value)) bad('Invalid number');
  if (Array.isArray(value)) return `[${value.map(v => canonical(v, depth + 1)).join(',')}]`;
  if (!record(value)) return JSON.stringify(value);
  return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k], depth + 1)}`).join(',')}}`;
}
export function deriveSubscriptionId(principal, url, name, args) {
  return `sub_${hash(`${principal}|${url}|${name}|${canonical(args)}`).slice(0, 24)}`;
}
function label(v) {
  if (typeof v !== 'string' || !v.trim() || v.length > 128 || /[\x00-\x1f]/.test(v)) bad('Invalid label');
  return v.trim();
}
function request(body) {
  const fields = ['task','queue','model','reasoning_effort','mode','read_only','metadata'];
  if (!record(body) || Object.keys(body).some(k => !fields.includes(k))) bad('Invalid request fields');
  const { task, queue = 'default', model = 'gpt-6.3-astra', reasoning_effort = 'ultra',
    mode = 'subagent', read_only = true, metadata = {} } = body;
  if (typeof task !== 'string' || !task.trim() || !['direct','subagent'].includes(mode)
    || typeof read_only !== 'boolean' || !record(metadata)) bad('Invalid job parameters');
  return { task, queue: label(queue), model: label(model), reasoning_effort: label(reasoning_effort), mode, read_only, metadata };
}

export class StateStore {
  constructor(dataDir, options = {}) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(join(dataDir, 'relay.sqlite'));
    try {
      this.db.exec(`PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`);
      this.transaction(() => {
        const version = this.db.prepare('PRAGMA user_version').get().user_version;
        if (version > 2) throw new Error('Unsupported database version');
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS jobs(
            id TEXT PRIMARY KEY, queue TEXT NOT NULL, created TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','claimed','completed','failed','cancelled')),
            data TEXT NOT NULL CHECK(json_extract(data,'$.status')=status), claim_hash TEXT, result_hash TEXT);
          CREATE INDEX IF NOT EXISTS job_search ON jobs(queue,status,created DESC);
          CREATE INDEX IF NOT EXISTS job_recent ON jobs(created DESC);
          CREATE TABLE IF NOT EXISTS idempotency_keys(
            key TEXT PRIMARY KEY, digest TEXT NOT NULL, job_id TEXT UNIQUE NOT NULL REFERENCES jobs(id));
          CREATE TABLE IF NOT EXISTS subscriptions(id TEXT PRIMARY KEY, data TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS audit_logs(seq INTEGER PRIMARY KEY, at TEXT NOT NULL, entity TEXT NOT NULL, action TEXT NOT NULL);
          CREATE TRIGGER IF NOT EXISTS guard_transition BEFORE UPDATE ON jobs
          WHEN NOT ((OLD.status='pending' AND NEW.status IN ('claimed','cancelled')) OR
            (OLD.status='claimed' AND NEW.status IN ('pending','completed','failed','cancelled')))
          BEGIN SELECT RAISE(ABORT, 'invalid transition'); END;
        `);
        if (version === 0) this.importLegacy(join(dataDir, 'state.json'));
        this.db.exec('PRAGMA user_version=2');
      });
      this.outbox = new Outbox(this.db, options);
    } catch (err) { this.db.close(); throw err; }
  }

  // All operations inside this boundary are synchronous. No memory mirror or network I/O.
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      if (value?.then) throw new Error('Async transaction not supported');
      this.db.exec('COMMIT');
      return value;
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* SQLite may already have rolled back. */ }
      throw err;
    }
  }
  audit(id, action) {
    this.db.prepare('INSERT INTO audit_logs(at,entity,action) VALUES(?,?,?)').run(now(), id, action);
  }
  insert(j) {
    this.db.prepare('INSERT INTO jobs(id,queue,created,status,data) VALUES(?,?,?,?,?)')
      .run(j.id, j.queue, j.createdAt, j.status, JSON.stringify(j));
  }
  importLegacy(path) {
    let raw;
    try { raw = readFileSync(path, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
    let old;
    try { old = JSON.parse(raw); } catch { throw new Error('Invalid legacy JSON; migration aborted'); }
    if (old?.version !== 1 || !record(old.jobs) || !record(old.subscriptions)) throw new Error('Invalid legacy state');
    for (const [id, j] of Object.entries(old.jobs)) {
      if (!record(j) || id !== j.id || !/^job_[\w-]+$/.test(id) || typeof j.task !== 'string'
        || !j.queue || !Number.isFinite(Date.parse(j.createdAt))) throw new Error('Invalid legacy job');
      // Keep old claims locked until the operator explicitly recovers or cancels them.
      const { deliveries, claim_token, ...data } = j;
      this.insert({ ...data, fencing_token: 0, lease_until: null, imported: true });
      this.audit(id, `import:${j.status}`);
    }
    for (const [id, sub] of Object.entries(old.subscriptions)) {
      if (!record(sub) || id !== sub.id) throw new Error('Invalid legacy subscription');
      // v0.1 accepted unauthenticated subscriptions: require a fresh challenge.
      this.db.prepare('INSERT INTO subscriptions VALUES(?,?)').run(id, JSON.stringify({ ...sub, disabled: true }));
    }
    this.audit('state.json','imported');
  }
  upsertSubscription(sub) {
    return this.transaction(() => {
      this.db.prepare('INSERT INTO subscriptions VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data')
        .run(sub.id, JSON.stringify({ ...sub, updatedAt: now() }));
      this.audit(sub.id,'subscribe');
    });
  }
  removeSubscription(id) {
    return this.transaction(() => {
      if (this.db.prepare('DELETE FROM subscriptions WHERE id=?').run(id).changes) this.audit(id,'unsubscribe');
    });
  }
  listActiveSubscriptions(queue) {
    return this.db.prepare('SELECT data FROM subscriptions').all().map(row => JSON.parse(row.data))
      .filter(s => !s.disabled && s.name === 'job.created' && (!queue || s.arguments?.queue === queue)
        && (s.refreshBefore === null || Date.parse(s.refreshBefore) > Date.now()));
  }
  getJob(id) {
    const row = this.db.prepare('SELECT data FROM jobs WHERE id=?').get(id);
    if (!row) throw new JobError(404, 'Job not found');
    return JSON.parse(row.data);
  }
  listJobs({ queue, status, limit = 20 } = {}) {
    const where = [], values = [];
    if (queue) { where.push('queue=?'); values.push(label(queue)); }
    if (status) { where.push('status=?'); values.push(label(status)); }
    const clause = where.length ? 'WHERE '+where.join(' AND ') : '';
    return this.db.prepare(`SELECT data FROM jobs ${clause} ORDER BY created DESC, rowid DESC LIMIT ?`)
      .all(...values, Math.max(1,Math.min(100,Math.floor(Number(limit)||20)))).map(r => JSON.parse(r.data));
  }
  operation(key) {
    if (typeof key !== 'string' || !/^[a-zA-Z0-9_-][a-zA-Z0-9_.:-]{0,127}$/.test(key)) bad('Invalid or missing Idempotency-Key');
    return this.db.prepare('SELECT job_id,digest FROM idempotency_keys WHERE key=?').get(key);
  }
  createJob(body, key) {
    const input = request(body);
    const digest = hash(canonical(input));
    return this.transaction(() => {
      const prior = this.operation(key);
      if (prior) {
        if (prior.digest !== digest) conflict('Idempotency-Key already used with different parameters');
        const job = this.getJob(prior.job_id);
        return { job, replayed: true, queuedDeliveries: this.outbox.deliveries(job.id).length };
      }
      const stamp = now(), id = `job_${randomBytes(16).toString('hex')}`;
      const job = { ...input, id, status: 'pending', createdAt: stamp, updatedAt: stamp, completedAt: null,
        claimedAt: null, claimedBy: null, result: null, fencing_token: 0, lease_until: null };
      this.insert(job);
      this.db.prepare('INSERT INTO idempotency_keys VALUES(?,?,?)').run(key, digest, id);
      const queuedDeliveries = this.outbox.enqueue(job, this.listActiveSubscriptions(job.queue));
      this.audit(id, 'pending');
      return { job, replayed: false, queuedDeliveries };
    });
  }
  transition(job, changes, claimHash = null, resultHash = null) {
    const next = { ...job, ...changes, updatedAt: now() };
    const update = this.db.prepare(`UPDATE jobs SET status=?, data=?, claim_hash=?, result_hash=? WHERE id=? AND status=?`)
      .run(next.status, JSON.stringify(next), claimHash, resultHash, job.id, job.status);
    if (update.changes !== 1) conflict('Concurrent transition');
    this.audit(job.id, `${job.status}:${next.status}`);
    return next;
  }
  claimJob(id, worker = 'dot') {
    return this.transaction(() => {
      const j = this.getJob(id);
      if (j.status !== 'pending') conflict('Already claimed or terminal; do not execute');
      const token = randomBytes(32).toString('hex');
      const job = this.transition(j, { status: 'claimed', claimedAt: now(), claimedBy: label(worker),
        lease_until: new Date(Date.now()+3600000).toISOString(), fencing_token: j.fencing_token+1 }, hash(token));
      this.outbox.cancel(id);
      return { job, claim_token: token };
    });
  }
  completeJob(id, args) {
    const { claim_token, fencing_token, status, result, actual_model = null, actual_reasoning_effort = null, notes = null } = args;
    if (!['completed','failed'].includes(status) || typeof result !== 'string'
      || [actual_model,actual_reasoning_effort,notes].some(v => v !== null && typeof v !== 'string')) bad('Invalid completion');
    const fields = { status, result, actual_model, actual_reasoning_effort, notes };
    const digest = hash(canonical(fields));
    return this.transaction(() => {
      const j = this.getJob(id);
      const row = this.db.prepare('SELECT claim_hash,result_hash FROM jobs WHERE id=?').get(id);
      if (!row.claim_hash) conflict('No valid claim');
      if (typeof claim_token !== 'string' || !timingSafeEqual(Buffer.from(hash(claim_token)), Buffer.from(row.claim_hash))
        || fencing_token !== j.fencing_token) throw new JobError(403,'Invalid claim credentials');
      if (j.status !== 'claimed') {
        if (row.result_hash === digest) return { job: j, replayed: true };
        conflict('Terminal result is immutable');
      }
      return { job: this.transition(j, { ...fields, completedAt: now() }, row.claim_hash, digest), replayed: false };
    });
  }
  cancelJob(id) {
    return this.transaction(() => {
      const j = this.getJob(id);
      if (j.status === 'cancelled') return { job: j, replayed: true };
      if (!['pending','claimed'].includes(j.status)) conflict('Terminal job');
      this.outbox.cancel(id);
      return { job: this.transition(j, { status: 'cancelled', completedAt: now() }), replayed: false };
    });
  }
  recoverJob(id, fence) {
    return this.transaction(() => {
      const j = this.getJob(id);
      if (j.status !== 'claimed' || fence !== j.fencing_token || Date.parse(j.lease_until) > Date.now()) conflict('Not a recoverable claim');
      const job = this.transition(j, { status: 'pending', claimedAt: null, claimedBy: null, lease_until: null });
      // Manual pickup only: never replay a potentially expensive execution automatically.
      return { job };
    });
  }
  async close() { await this.outbox.stop(); this.db.close(); }
}
