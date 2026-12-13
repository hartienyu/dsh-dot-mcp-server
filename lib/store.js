import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function deriveSubscriptionId(principal, callbackUrl, eventName, args) {
  const material = `${principal}|${callbackUrl}|${eventName}|${canonicalJson(args || {})}`;
  const hash = createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 24);
  return `sub_${hash}`;
}

export function makeJobId() {
  const ts = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
  const rand = randomBytes(4).toString('hex');
  return `job_${ts}_${rand}`;
}

export function makeEventId() {
  return `evt_${Date.now()}_${randomBytes(6).toString('hex')}`;
}

export class StateStore {
  constructor(filePath) {
    this.filePath = filePath;
    this.state = {
      version: 1,
      subscriptions: {},
      jobs: {},
      verifiedCallbacks: {},
    };
    this._writeChain = Promise.resolve();
  }

  async load() {
    try {
      const raw = await readFile(this.filePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        this.state = {
          version: 1,
          subscriptions: parsed.subscriptions && typeof parsed.subscriptions === 'object' ? parsed.subscriptions : {},
          jobs: parsed.jobs && typeof parsed.jobs === 'object' ? parsed.jobs : {},
          verifiedCallbacks: parsed.verifiedCallbacks && typeof parsed.verifiedCallbacks === 'object' ? parsed.verifiedCallbacks : {},
        };
      }
    } catch (err) {
      if (err && err.code !== 'ENOENT') {
        throw err;
      }
    }
  }

  save() {
    const snapshot = JSON.stringify(this.state, null, 2);
    this._writeChain = this._writeChain.then(async () => {
      await mkdir(dirname(this.filePath), { recursive: true });
      const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
      await writeFile(tmp, snapshot, { encoding: 'utf8', mode: 0o600 });
      await rename(tmp, this.filePath);
    });
    return this._writeChain;
  }

  isCallbackRecentlyVerified(principal, url, maxAgeMs = 10 * 60 * 1000) {
    const key = `${principal}|${url}`;
    const ts = this.state.verifiedCallbacks[key];
    if (!ts) return false;
    return Date.now() - Date.parse(ts) < maxAgeMs;
  }

  async markCallbackVerified(principal, url) {
    const key = `${principal}|${url}`;
    this.state.verifiedCallbacks[key] = new Date().toISOString();
    await this.save();
  }

  async upsertSubscription(sub) {
    const now = new Date().toISOString();
    const existing = this.state.subscriptions[sub.id];
    this.state.subscriptions[sub.id] = {
      ...existing,
      ...sub,
      createdAt: existing?.createdAt || now,
      updatedAt: now,
    };
    await this.save();
    return this.state.subscriptions[sub.id];
  }

  async removeSubscription(id) {
    const existed = Boolean(this.state.subscriptions[id]);
    if (existed) {
      delete this.state.subscriptions[id];
      await this.save();
    }
    return existed;
  }

  listActiveSubscriptions(eventName, queue) {
    const now = Date.now();
    const out = [];
    for (const sub of Object.values(this.state.subscriptions)) {
      if (sub.name !== eventName) continue;
      if (sub.refreshBefore && Date.parse(sub.refreshBefore) <= now) continue;
      const filterQueue = sub.arguments?.queue;
      if (filterQueue && queue && filterQueue !== queue) continue;
      out.push(sub);
    }
    return out;
  }

  async createJob({ queue = 'default', task, model = 'gpt-6.3-astra', reasoning_effort = 'ultra', mode = 'subagent', read_only = true, metadata = {} }) {
    const id = makeJobId();
    const now = new Date().toISOString();
    const job = {
      id,
      queue,
      task,
      model,
      reasoning_effort,
      mode,
      read_only: Boolean(read_only),
      metadata,
      status: 'pending',
      claimedBy: null,
      claimedAt: null,
      result: null,
      actual_model: null,
      actual_reasoning_effort: null,
      notes: null,
      createdAt: now,
      updatedAt: now,
      completedAt: null,
      deliveries: [],
    };
    this.state.jobs[id] = job;
    await this.save();
    return job;
  }

  getJob(id) {
    return this.state.jobs[id] || null;
  }

  listJobs({ queue, status, limit = 20 } = {}) {
    const items = Object.values(this.state.jobs)
      .filter((j) => (!queue || j.queue === queue) && (!status || j.status === status))
      .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
    return items.slice(0, Math.max(1, Math.min(Number(limit) || 20, 100)));
  }

  async recordDelivery(jobId, delivery) {
    const job = this.state.jobs[jobId];
    if (!job) return null;
    job.deliveries.push({ ts: new Date().toISOString(), ...delivery });
    job.updatedAt = new Date().toISOString();
    await this.save();
    return job;
  }

  async claimJob(jobId, worker = 'dot') {
    const job = this.state.jobs[jobId];
    if (!job) return { error: 'not_found' };
    if (job.status === 'completed' || job.status === 'failed') {
      return { error: 'already_finished', job };
    }
    const now = new Date().toISOString();
    job.status = 'claimed';
    job.claimedBy = worker;
    job.claimedAt = job.claimedAt || now;
    job.updatedAt = now;
    await this.save();
    return { ok: true, job };
  }

  async completeJob(jobId, { status = 'completed', result = '', actual_model = null, actual_reasoning_effort = null, notes = null }) {
    const job = this.state.jobs[jobId];
    if (!job) return { error: 'not_found' };
    const now = new Date().toISOString();
    job.status = status === 'failed' ? 'failed' : 'completed';
    job.result = String(result ?? '');
    if (actual_model) job.actual_model = String(actual_model);
    if (actual_reasoning_effort) job.actual_reasoning_effort = String(actual_reasoning_effort);
    if (notes) job.notes = String(notes);
    job.updatedAt = now;
    job.completedAt = now;
    await this.save();
    return { ok: true, job };
  }
}
