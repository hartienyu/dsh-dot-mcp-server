import { randomBytes } from 'node:crypto';
import { decodeWhsec, postSignedWebhook, validateCallbackUrl } from './webhooks.js';

function eventFor(job) {
  return {
    eventId: `evt_${Date.now()}_${randomBytes(12).toString('hex')}`,
    name: 'job.created', timestamp: job.createdAt,
    data: {
      job_id: job.id, queue: job.queue, model: job.model,
      reasoning_effort: job.reasoning_effort, mode: job.mode,
      summary: 'New job available. Call claim_job for details.', created_at: job.createdAt,
    },
    cursor: null,
  };
}

function active(sub, queue, now) {
  return sub?.name === 'job.created' && !sub.disabled && sub.arguments?.queue === queue
    && (sub.refreshBefore == null || (typeof sub.refreshBefore === 'string' && Date.parse(sub.refreshBefore) > now));
}

const iso = (ms) => ms == null ? null : new Date(ms).toISOString();

// At-least-once delivery: the receiver can deduplicate by webhook-id. No DB
// transaction spans network I/O. A sending row's due_at is its lease expiry.
export class Outbox {
  #db;
  #options;
  #timer;
  #wakeAt = Infinity;
  #running = false;
  #work;
  #controller;

  constructor(db, { allowLocalTest = false, maxAttempts = 8, baseDelayMs = 1000,
    maxDelayMs = 60_000, timeoutMs = 10_000, pollMs = 1000 } = {}) {
    this.#db = db;
    for (const n of [maxAttempts, baseDelayMs, maxDelayMs, timeoutMs, pollMs]) {
      if (!Number.isInteger(n) || n < 1 || n > 2_147_483_647) throw new RangeError('Invalid outbox option');
    }
    this.#options = { allowLocalTest: allowLocalTest === true, maxAttempts, baseDelayMs, maxDelayMs, timeoutMs, pollMs };
    db.exec(`
      CREATE TABLE IF NOT EXISTS outbox (
        job_id TEXT NOT NULL, subscription_id TEXT NOT NULL,
        event_id TEXT NOT NULL, payload TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sending','delivered','dead','cancelled')),
        attempts INTEGER NOT NULL DEFAULT 0, due_at INTEGER, lease TEXT,
        status INTEGER NOT NULL DEFAULT 0, error TEXT, updated_at INTEGER NOT NULL,
        PRIMARY KEY (job_id, subscription_id)
      );
      CREATE INDEX IF NOT EXISTS outbox_due ON outbox(due_at) WHERE due_at IS NOT NULL;
    `);
  }

  // Synchronous, within the caller's job transaction. Replays never reset a
  // delivery, and newly added destinations get the same immutable event.
  enqueue(job, subs) {
    const now = Date.now();
    const existing = this.#db.prepare('SELECT event_id, payload FROM outbox WHERE job_id = ? LIMIT 1').get(job.id);
    const event = existing ? null : eventFor(job);
    const eventId = existing?.event_id ?? event.eventId;
    const payload = existing?.payload ?? JSON.stringify(event);
    const insert = this.#db.prepare(`INSERT INTO outbox(job_id, subscription_id, event_id, payload, due_at, updated_at)
      VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(job_id, subscription_id) DO NOTHING`);
    let count = 0;
    for (const sub of subs) {
      if (!active(sub, job.queue, now)) continue;
      count += insert.run(job.id, sub.id, eventId, payload, now, now).changes;
    }
    return count;
  }

  cancel(jobId) {
    return this.#db.prepare(`UPDATE outbox SET state='cancelled', lease=NULL, due_at=NULL, updated_at=?, error=NULL
      WHERE job_id=? AND state IN ('pending','sending')`).run(Date.now(), jobId).changes;
  }

  counts() {
    const counts = { pending: 0, sending: 0, delivered: 0, dead: 0, cancelled: 0 };
    for (const { state, n } of this.#db.prepare('SELECT state, count(*) AS n FROM outbox GROUP BY state').all()) {
      counts[state] = n;
    }
    return counts;
  }

  deliveries(jobId) {
    return this.#db.prepare(`SELECT subscription_id AS subscriptionId, event_id AS eventId, state, attempts,
      status, error, due_at, updated_at FROM outbox WHERE job_id=? ORDER BY rowid`).all(jobId)
      .map(({ due_at, updated_at, ...row }) => ({ ...row, accepted: row.state === 'delivered',
        nextAttemptAt: row.state === 'pending' ? iso(due_at) : null, ts: iso(updated_at) }));
  }

  start() {
    if (this.#running) return;
    this.#running = true;
    this.kick();
  }

  kick() {
    this.#schedule(0);
  }

  async stop() {
    this.#running = false;
    clearTimeout(this.#timer);
    this.#wakeAt = Infinity;
    this.#controller?.abort();
    await this.#work;
  }

  #schedule(delay) {
    const wakeAt = Date.now() + delay;
    if (!this.#running || this.#work || this.#wakeAt <= wakeAt) return;
    clearTimeout(this.#timer);
    this.#wakeAt = wakeAt;
    this.#timer = setTimeout(() => {
      this.#wakeAt = Infinity;
      this.#controller = new AbortController();
      this.#work = this.#step(this.#controller.signal).catch(() => {
        // A failed DB write leaves the lease recoverable. Never log raw errors.
        console.error('[outbox] worker failed; retrying');
        return this.#options.pollMs;
      }).then((nextDelay) => {
        this.#work = this.#controller = undefined;
        this.#schedule(nextDelay);
      });
    }, delay).unref();
  }

  async #step(signal) {
    const { pollMs, timeoutMs, allowLocalTest, maxAttempts, maxDelayMs, baseDelayMs } = this.#options;
    const now = Date.now();
    const lease = randomBytes(16).toString('hex');
    // A single SQLite write arbitrates concurrent workers and reclaims only
    // expired leases. The random token fences late completions and cancel().
    const row = this.#db.prepare(`UPDATE outbox SET state='sending', lease=?, due_at=?, updated_at=?
      WHERE rowid=(SELECT rowid FROM outbox WHERE due_at<=? ORDER BY due_at, rowid LIMIT 1)
      RETURNING job_id, subscription_id, event_id, payload, attempts`).get(lease, now + timeoutMs + 5000, now, now);
    if (!row) {
      const { due } = this.#db.prepare('SELECT min(due_at) AS due FROM outbox WHERE due_at IS NOT NULL').get();
      return due == null ? pollMs : Math.min(pollMs, Math.max(0, due - Date.now()));
    }
    const { job_id: jobId, subscription_id: subId, event_id: eventId, attempts } = row;
    const finish = (state, status, error, due = null, tried = false) => this.#db.prepare(`UPDATE outbox
      SET state=?, status=?, error=?, due_at=?, lease=NULL, updated_at=?, attempts=?
      WHERE job_id=? AND subscription_id=? AND lease=?`)
      .run(state, status, error, due, Date.now(), attempts + Number(tried), jobId, subId, lease).changes;

    const current = this.#db.prepare(`SELECT s.data FROM outbox o
      JOIN jobs j ON j.id=o.job_id JOIN subscriptions s ON s.id=o.subscription_id
      WHERE o.job_id=? AND o.subscription_id=? AND o.lease=? AND j.status='pending'`)
      .get(jobId, subId, lease);
    if (!current) {
      finish('cancelled', 0, 'inactive');
      return 0;
    }
    let sub, payload;
    try {
      sub = JSON.parse(current.data);
      payload = JSON.parse(row.payload);
      if (sub.id !== subId || !active(sub, payload.data.queue, Date.now())) {
        finish('cancelled', 0, 'inactive');
        return 0;
      }
      validateCallbackUrl(sub.url, { allowLocalTest });
      decodeWhsec(sub.secret);
    } catch {
      finish('dead', 0, 'invalid_delivery');
      return 0;
    }

    let status = 0;
    let error = 'network_error';
    try {
      const response = await postSignedWebhook({ url: sub.url, secret: sub.secret, subscriptionId: subId,
        webhookId: eventId, payload, timeoutMs, allowLocalTest, signal });
      status = response.status;
      error = response.ok ? null : 'http_error';
    } catch (err) {
      if (signal.aborted) {
        finish('pending', 0, 'interrupted', Date.now());
        return 0;
      }
      if (err.reason === 'redirect') {
        status = err.status;
        error = 'redirect';
      } else if (err.reason === 'timeout') error = 'timeout';
    }
    const retryable = status === 0 || status === 408 || status === 425 || status === 429 || status >= 500;
    if (!error) {
      finish('delivered', status, null, null, true);
    } else if (retryable && attempts + 1 < maxAttempts) {
      const delay = Math.min(maxDelayMs, baseDelayMs * 2 ** attempts);
      finish('pending', status, error, Date.now() + delay, true);
    } else if (finish('dead', status, error, null, true) && status === 410) {
      // Don't delete a renewed subscription if it changed during the request.
      this.#db.prepare('DELETE FROM subscriptions WHERE id=? AND data=?').run(subId, current.data);
    }
    return 0;
  }
}
