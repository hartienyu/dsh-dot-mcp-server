import { timingSafeEqual } from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { join } from 'node:path';
import { StateStore, deriveSubscriptionId, makeEventId } from './lib/store.js';
import { decodeWhsec, postSignedWebhook, validateCallbackUrl, verifyWebhookCallback } from './lib/webhooks.js';

const SERVER_NAME = 'dsh-dot-bridge-mcp';
const SERVER_VERSION = '0.1.0';
const SUPPORTED_PROTOCOL_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'];
const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MIN_TTL_MS = 5 * 60 * 1000;
const MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const SERVER_INSTRUCTIONS =
  'DSH Dot Bridge job queue. When a job.created event arrives: 1) call claim_job(job_id) to get the full task, requested model, and reasoning_effort; '
  + '2) execute the task using your native subagent/model as requested (do not use external Codex CLI); '
  + '3) call complete_job(job_id, status, result, actual_model, actual_reasoning_effort) to deliver the final answer.';

const TOOLS = [
  {
    name: 'list_pending_jobs',
    title: 'List Pending Jobs',
    description: 'List pending DSH bridge jobs waiting to be claimed in a queue.',
    inputSchema: {
      type: 'object',
      properties: {
        queue: { type: 'string', description: 'Queue name (default: "default").' },
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Max jobs to return (default 10).' },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      openWorldHint: false,
      destructiveHint: false,
    },
    _meta: {
      securitySchemes: [{ type: 'noauth' }],
    },
  },
  {
    name: 'get_job',
    title: 'Get Job Details',
    description: 'Read the full details and current status of a DSH bridge job by job_id.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'The job ID (e.g. job_20261213...).' },
      },
      required: ['job_id'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      openWorldHint: false,
      destructiveHint: false,
    },
    _meta: {
      securitySchemes: [{ type: 'noauth' }],
    },
  },
  {
    name: 'claim_job',
    title: 'Claim Job',
    description: 'Claim a pending DSH bridge job and retrieve its complete task prompt, requested model, reasoning effort, and execution constraints.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'The job ID to claim.' },
        worker: { type: 'string', description: 'Optional worker label (default: "dot").' },
      },
      required: ['job_id'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      openWorldHint: false,
      destructiveHint: false,
    },
    _meta: {
      securitySchemes: [{ type: 'noauth' }],
    },
  },
  {
    name: 'complete_job',
    title: 'Complete Job',
    description: 'Submit the final result (or failure reason) for a claimed DSH bridge job so DeepSeek Harness can collect it.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'The job ID being completed.' },
        status: { type: 'string', enum: ['completed', 'failed'], description: 'Final job status.' },
        result: { type: 'string', description: 'Complete final output text (or error summary if failed).' },
        actual_model: { type: 'string', description: 'Actual model used to run the task (e.g. gpt-6.3-astra).' },
        actual_reasoning_effort: { type: 'string', description: 'Actual reasoning effort used (e.g. ultra).' },
        notes: { type: 'string', description: 'Optional execution notes or route info.' },
      },
      required: ['job_id', 'status', 'result'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      openWorldHint: false,
      destructiveHint: false,
    },
    _meta: {
      securitySchemes: [{ type: 'noauth' }],
    },
  },
];

const EVENTS = [
  {
    name: 'job.created',
    description: 'Triggered when DeepSeek Harness submits a new task to the specified DSH Dot Bridge queue.',
    delivery: ['webhook'],
    inputSchema: {
      type: 'object',
      properties: {
        queue: {
          type: 'string',
          description: 'Queue name to monitor for new jobs (default: "default").',
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string' },
        queue: { type: 'string' },
        model: { type: 'string' },
        reasoning_effort: { type: 'string' },
        mode: { type: 'string' },
        summary: { type: 'string' },
        created_at: { type: 'string' },
      },
      required: ['job_id', 'queue', 'model', 'reasoning_effort', 'mode', 'summary', 'created_at'],
      additionalProperties: false,
    },
  },
];

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function rpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function rpcError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: '2.0', id, error };
}

export async function createBridgeServer(options = {}) {
  const dataDir = options.dataDir || process.env.DATA_DIR || join(process.cwd(), 'data');
  const adminToken = (options.adminToken ?? process.env.ADMIN_TOKEN ?? '').trim();
  const mcpPath = options.mcpPath || process.env.MCP_PATH || '/mcp';
  const allowLocalTest = Boolean(options.allowLocalTest ?? (process.env.ALLOW_LOCAL_TEST === '1'));
  const store = new StateStore(join(dataDir, 'state.json'));
  await store.load();

  const jobEvents = new EventEmitter();
  jobEvents.setMaxListeners(100);

  async function dispatchJobCreated(job) {
    const subs = store.listActiveSubscriptions('job.created', job.queue);
    const summary = job.task.length > 240 ? `${job.task.slice(0, 240)}...` : job.task;
    const eventId = makeEventId();
    const payload = {
      eventId,
      name: 'job.created',
      timestamp: job.createdAt,
      data: {
        job_id: job.id,
        queue: job.queue,
        model: job.model,
        reasoning_effort: job.reasoning_effort,
        mode: job.mode,
        summary,
        created_at: job.createdAt,
      },
      cursor: null,
    };

    const results = [];
    for (const sub of subs) {
      let lastStatus = 0;
      let accepted = false;
      let errMsg = '';
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const res = await postSignedWebhook({
            url: sub.url,
            secret: sub.secret,
            subscriptionId: sub.id,
            webhookId: eventId,
            payload,
            timeoutMs: 10_000,
            allowLocalTest,
          });
          lastStatus = res.status;
          accepted = res.ok;
          if (accepted || res.status === 410 || res.status === 413) {
            if (res.status === 410) {
              await store.removeSubscription(sub.id);
            }
            break;
          }
          errMsg = `HTTP ${res.status}`;
        } catch (err) {
          errMsg = err instanceof Error ? err.message : String(err);
        }
        if (attempt < 3) {
          await new Promise((r) => setTimeout(r, attempt * 1000));
        }
      }
      const rec = {
        subscriptionId: sub.id,
        eventId,
        accepted,
        status: lastStatus,
        ...(errMsg && !accepted ? { error: errMsg } : {}),
      };
      console.log(`[mcp-events] dispatch job=${job.id} sub=${sub.id} accepted=${accepted} status=${lastStatus}${errMsg && !accepted ? ` err=${errMsg}` : ''}`);
      results.push(rec);
      await store.recordDelivery(job.id, rec);
    }
    return results;
  }

  async function handleToolCall(params) {
    const name = params?.name;
    const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};

    if (name === 'list_pending_jobs') {
      const queue = typeof args.queue === 'string' && args.queue.trim() ? args.queue.trim() : 'default';
      const jobs = store.listJobs({ queue, status: 'pending', limit: args.limit || 10 }).map((j) => ({
        job_id: j.id,
        queue: j.queue,
        model: j.model,
        reasoning_effort: j.reasoning_effort,
        mode: j.mode,
        read_only: j.read_only,
        created_at: j.createdAt,
        summary: j.task.slice(0, 200),
      }));
      return {
        content: [{ type: 'text', text: JSON.stringify({ queue, count: jobs.length, jobs }, null, 2) }],
        structuredContent: { queue, count: jobs.length, jobs },
      };
    }

    if (name === 'get_job') {
      const job = store.getJob(args.job_id);
      if (!job) {
        return { isError: true, content: [{ type: 'text', text: `Job not found: ${args.job_id}` }] };
      }
      const view = {
        job_id: job.id,
        queue: job.queue,
        status: job.status,
        task: job.task,
        model: job.model,
        reasoning_effort: job.reasoning_effort,
        mode: job.mode,
        read_only: job.read_only,
        created_at: job.createdAt,
        claimed_at: job.claimedAt,
        completed_at: job.completedAt,
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(view, null, 2) }],
        structuredContent: view,
      };
    }

    if (name === 'claim_job') {
      const res = await store.claimJob(args.job_id, args.worker || 'dot');
      if (res.error === 'not_found') {
        return { isError: true, content: [{ type: 'text', text: `Job not found: ${args.job_id}` }] };
      }
      if (res.error === 'already_finished') {
        return {
          isError: true,
          content: [{ type: 'text', text: `Job ${args.job_id} is already ${res.job.status}.` }],
        };
      }
      const j = res.job;
      const payload = {
        job_id: j.id,
        queue: j.queue,
        status: j.status,
        task: j.task,
        model: j.model,
        reasoning_effort: j.reasoning_effort,
        mode: j.mode,
        read_only: j.read_only,
        claimed_at: j.claimedAt,
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload,
      };
    }

    if (name === 'complete_job') {
      const res = await store.completeJob(args.job_id, {
        status: args.status,
        result: args.result,
        actual_model: args.actual_model,
        actual_reasoning_effort: args.actual_reasoning_effort,
        notes: args.notes,
      });
      if (res.error === 'not_found') {
        return { isError: true, content: [{ type: 'text', text: `Job not found: ${args.job_id}` }] };
      }
      jobEvents.emit(`done:${res.job.id}`, res.job);
      const ack = {
        ok: true,
        job_id: res.job.id,
        status: res.job.status,
        completed_at: res.job.completedAt,
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(ack) }],
        structuredContent: ack,
      };
    }

    return { isError: true, content: [{ type: 'text', text: `Unknown tool: ${name}` }] };
  }

  async function handleRpcMessage(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return rpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC Request');
    }
    const { id, method, params } = msg;
    const isNotification = id === undefined;
    const toolSuffix = method === 'tools/call' ? ` tool=${params?.name || '?'}` : '';
    console.log(`[mcp] rpc method=${method}${toolSuffix}`);

    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return null;
    }

    if (method === 'ping') {
      return isNotification ? null : rpcResult(id, {});
    }

    if (method === 'initialize') {
      const reqVer = params?.protocolVersion;
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(reqVer) ? reqVer : '2025-03-26';
      return rpcResult(id, {
        protocolVersion,
        capabilities: {
          tools: {},
          events: {},
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        instructions: SERVER_INSTRUCTIONS,
      });
    }

    if (method === 'server/discover') {
      return rpcResult(id, {
        resultType: 'complete',
        supportedVersions: ['2026-07-28'],
        capabilities: {
          tools: {},
          events: {},
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        instructions: SERVER_INSTRUCTIONS,
      });
    }

    if (method === 'tools/list') {
      return rpcResult(id, { tools: TOOLS });
    }

    if (method === 'tools/call') {
      const result = await handleToolCall(params);
      return rpcResult(id, result);
    }

    if (method === 'events/list') {
      return rpcResult(id, { events: EVENTS });
    }

    if (method === 'events/subscribe') {
      const eventName = params?.name;
      if (eventName !== 'job.created') {
        return rpcError(id, -32602, `Unknown event: ${eventName}`);
      }
      const rawArgs = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      const allowedKeys = Object.keys(rawArgs).filter((k) => k !== 'queue');
      if (allowedKeys.length > 0) {
        return rpcError(id, -32602, `Unsupported event argument(s): ${allowedKeys.join(', ')}`);
      }
      const queue = typeof rawArgs.queue === 'string' && rawArgs.queue.trim() ? rawArgs.queue.trim() : 'default';
      const normalizedArgs = { queue };

      const delivery = params?.delivery;
      if (!delivery || delivery.mode !== 'webhook' || !delivery.url || !delivery.secret) {
        return rpcError(id, -32602, 'Webhook delivery requires mode="webhook", url, and whsec_ secret');
      }
      try {
        validateCallbackUrl(delivery.url, { allowLocalTest });
        decodeWhsec(delivery.secret);
      } catch (err) {
        return rpcError(id, -32602, err instanceof Error ? err.message : String(err));
      }

      const principal = 'owner';
      const subId = deriveSubscriptionId(principal, delivery.url, eventName, normalizedArgs);

      if (!store.isCallbackRecentlyVerified(principal, delivery.url)) {
        try {
          await verifyWebhookCallback({
            url: delivery.url,
            secret: delivery.secret,
            subscriptionId: subId,
            allowLocalTest,
          });
          await store.markCallbackVerified(principal, delivery.url);
        } catch (err) {
          const reason = err?.reason || (String(err?.message || '').includes('timed out') ? 'timeout' : 'challenge_failed');
          console.log(`[mcp-events] verify FAILED sub=${subId} reason=${reason} err=${err instanceof Error ? err.message : String(err)}`);
          return rpcError(id, -32015, err instanceof Error ? err.message : 'Callback verification failed', { reason });
        }
        console.log(`[mcp-events] verify OK sub=${subId}`);
      }

      let refreshBefore;
      if (params?.ttlMs === null) {
        refreshBefore = null;
      } else if (typeof params?.ttlMs === 'number' && Number.isFinite(params.ttlMs) && params.ttlMs > 0) {
        const granted = Math.min(Math.max(params.ttlMs, MIN_TTL_MS), MAX_TTL_MS);
        refreshBefore = new Date(Date.now() + granted).toISOString();
      } else {
        refreshBefore = new Date(Date.now() + DEFAULT_TTL_MS).toISOString();
      }

      await store.upsertSubscription({
        id: subId,
        principal,
        name: eventName,
        arguments: normalizedArgs,
        url: delivery.url,
        secret: delivery.secret,
        refreshBefore,
      });

      return rpcResult(id, {
        id: subId,
        refreshBefore,
        cursor: null,
        truncated: false,
      });
    }

    if (method === 'events/unsubscribe') {
      const eventName = params?.name;
      const rawArgs = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      const queue = typeof rawArgs.queue === 'string' && rawArgs.queue.trim() ? rawArgs.queue.trim() : 'default';
      const url = params?.delivery?.url || '';
      if (eventName && url) {
        const subId = deriveSubscriptionId('owner', url, eventName, { queue });
        await store.removeSubscription(subId);
      }
      return rpcResult(id, {});
    }

    return rpcError(id, -32601, `Method not found: ${method}`);
  }

  function checkAdminAuth(req) {
    if (!adminToken) return true;
    const auth = req.headers.authorization || '';
    const m = /^Bearer\s+(.+)$/i.exec(auth);
    return Boolean(m && safeEqual(m[1].trim(), adminToken));
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;

      // CORS preflight
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, Mcp-Protocol-Version',
        });
        res.end();
        return;
      }

      if (req.method === 'GET' && (pathname === '/health' || pathname === `${mcpPath}/health`)) {
        sendJson(res, 200, { ok: true, service: SERVER_NAME, version: SERVER_VERSION });
        return;
      }

      // MCP Streamable HTTP endpoint
      if (pathname === mcpPath) {
        if (req.method === 'DELETE') {
          res.writeHead(204);
          res.end();
          return;
        }
        if (req.method === 'GET') {
          res.writeHead(405, { Allow: 'POST, DELETE, OPTIONS' });
          res.end('Method Not Allowed');
          return;
        }
        if (req.method !== 'POST') {
          res.writeHead(405, { Allow: 'POST, DELETE, OPTIONS' });
          res.end('Method Not Allowed');
          return;
        }
        const raw = await readBody(req);
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch {
          sendJson(res, 400, rpcError(null, -32700, 'Parse error'));
          return;
        }
        if (Array.isArray(parsed)) {
          const responses = [];
          for (const item of parsed) {
            const out = await handleRpcMessage(item);
            if (out !== null) responses.push(out);
          }
          if (responses.length === 0) {
            res.writeHead(202);
            res.end();
            return;
          }
          sendJson(res, 200, responses);
          return;
        }
        const out = await handleRpcMessage(parsed);
        if (out === null) {
          res.writeHead(202);
          res.end();
          return;
        }
        sendJson(res, 200, out);
        return;
      }

      // Admin API endpoints
      if (pathname.startsWith('/api/')) {
        if (!checkAdminAuth(req)) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        if (req.method === 'GET' && pathname === '/api/status') {
          const subs = Object.values(store.state.subscriptions).map((s) => ({
            id: s.id,
            name: s.name,
            arguments: s.arguments,
            urlHost: (() => { try { return new URL(s.url).host; } catch { return ''; } })(),
            refreshBefore: s.refreshBefore,
            updatedAt: s.updatedAt,
          }));
          const recentJobs = store.listJobs({ limit: 10 }).map((j) => ({
            id: j.id,
            queue: j.queue,
            status: j.status,
            model: j.model,
            reasoning_effort: j.reasoning_effort,
            actual_model: j.actual_model,
            actual_reasoning_effort: j.actual_reasoning_effort,
            createdAt: j.createdAt,
            completedAt: j.completedAt,
            deliveries: j.deliveries,
          }));
          sendJson(res, 200, {
            ok: true,
            service: SERVER_NAME,
            version: SERVER_VERSION,
            subscriptionCount: subs.length,
            subscriptions: subs,
            recentJobs,
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/jobs') {
          const raw = await readBody(req);
          const body = JSON.parse(raw || '{}');
          if (!body.task || !String(body.task).trim()) {
            sendJson(res, 400, { error: 'task is required' });
            return;
          }
          const job = await store.createJob({
            queue: typeof body.queue === 'string' && body.queue.trim() ? body.queue.trim() : 'default',
            task: String(body.task),
            model: body.model ? String(body.model) : 'gpt-6.3-astra',
            reasoning_effort: body.reasoning_effort ? String(body.reasoning_effort) : 'ultra',
            mode: body.mode ? String(body.mode) : 'subagent',
            read_only: body.read_only !== false,
            metadata: body.metadata && typeof body.metadata === 'object' ? body.metadata : {},
          });
          const deliveries = await dispatchJobCreated(job);
          sendJson(res, 201, { ok: true, job, deliveries });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/jobs') {
          const queue = urlObj.searchParams.get('queue') || undefined;
          const status = urlObj.searchParams.get('status') || undefined;
          const limit = Number(urlObj.searchParams.get('limit') || 20);
          sendJson(res, 200, { ok: true, jobs: store.listJobs({ queue, status, limit }) });
          return;
        }

        const jobMatch = /^\/api\/jobs\/([^/]+)$/.exec(pathname);
        if (req.method === 'GET' && jobMatch) {
          const jobId = decodeURIComponent(jobMatch[1]);
          const job = store.getJob(jobId);
          if (!job) {
            sendJson(res, 404, { error: 'Job not found' });
            return;
          }
          const wait = urlObj.searchParams.get('wait') === '1';
          if (wait && job.status !== 'completed' && job.status !== 'failed') {
            const timeoutSec = Math.min(Math.max(Number(urlObj.searchParams.get('timeout') || 60), 1), 300);
            await new Promise((resolve) => {
              const onDone = () => {
                clearTimeout(timer);
                resolve();
              };
              const timer = setTimeout(() => {
                jobEvents.off(`done:${jobId}`, onDone);
                resolve();
              }, timeoutSec * 1000);
              jobEvents.once(`done:${jobId}`, onDone);
            });
          }
          sendJson(res, 200, { ok: true, job: store.getJob(jobId) });
          return;
        }
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const code = err?.statusCode || 500;
      sendJson(res, code, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  return { server, store };
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'));
if (isMain) {
  const host = process.env.HOST || '127.0.0.1';
  const port = Number(process.env.PORT || 18795);
  const { server } = await createBridgeServer();
  server.listen(port, host, () => {
    console.log(`[${SERVER_NAME} v${SERVER_VERSION}] listening on http://${host}:${port} (mcpPath=${process.env.MCP_PATH || '/mcp'})`);
  });
}
