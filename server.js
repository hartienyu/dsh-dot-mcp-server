import http from 'node:http';
import { EventEmitter } from 'node:events';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createAuth } from './lib/auth.js';
import { StateStore, JobError, deriveSubscriptionId } from './lib/store.js';
import { decodeWhsec, validateCallbackUrl, verifyWebhookCallback } from './lib/webhooks.js';

const service = 'dsh-dot-bridge-mcp';
const version = '0.2.0';
const protocols = ['2026-07-28','2025-11-25','2025-06-18','2025-03-26'];
const instructions = 'On job.created, call claim_job exactly once. Only execute on successful claim. Respect read_only and workspace rules. Keep claim_token private; never pass it to a subagent. Return it and fencing_token to complete_job. Stop on conflict or cancellation. Report only known model and effort.';
const info = { serverInfo: { name: service, version }, capabilities: { tools: {}, events: {} }, instructions };
const str = { type: 'string' };
const schema = (properties, required = []) => ({ type: 'object', properties, required, additionalProperties: false });
const event = {
  name: 'job.created', description: 'A job was queued. Claim before execution.', delivery: ['webhook'],
  inputSchema: schema({ queue: str }),
  payloadSchema: schema({ job_id: str, queue: str, model: str, reasoning_effort: str, mode: str, summary: str, created_at: str },
    ['job_id','queue','model','reasoning_effort','mode','summary','created_at']),
};
function toolsFor(schemes) {
  function tool(name, description, inputSchema, readOnlyHint, idempotentHint = true) {
    return { name, description, inputSchema, annotations: { readOnlyHint, idempotentHint, openWorldHint: false, destructiveHint: false },
      ...(schemes.length ? { securitySchemes: schemes, _meta: { securitySchemes: schemes } } : {}) };
  }
  return [
    tool('list_pending_jobs', 'List pending jobs in a queue.', schema({ queue: str, limit: { type: 'integer', minimum: 1, maximum: 50 } }), true),
    tool('get_job', 'Check job details and cancellation status. Never grants permission to execute.', schema({ job_id: str }, ['job_id']), true),
    tool('claim_job', 'Exclusively claim a pending job. On error do not start work. Keep returned claim_token private.',
      schema({ job_id: str, worker: str }, ['job_id']), false, false),
    tool('complete_job', 'Report a result using both fields from claim_job. Only identical replays are accepted.',
      schema({ job_id: str, claim_token: str, fencing_token: { type: 'integer', minimum: 1 },
        status: { type: 'string', enum: ['completed','failed'] }, result: str, actual_model: str, actual_reasoning_effort: str, notes: str },
      ['job_id','claim_token','fencing_token','status','result']), false),
  ];
}
function json(res, code, obj, headers = {}) {
  const payload = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(payload);
}
async function body(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    if ((size += chunk.length) > 1024*1024) { req.resume(); throw new JobError(413, 'Body too large'); }
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new JobError(400,'Invalid JSON'); }
}
const success = (id, result) => ({ jsonrpc: '2.0', id, result });
const fault = (id, code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
const terminal = job => ['completed','failed','cancelled'].includes(job.status);
function waitForDone(events, id, res, timeout) {
  return new Promise(resolve => {
    function finish() {
      clearTimeout(timer);
      events.off(id, finish);
      res.off('close', finish);
      resolve();
    }
    const timer = setTimeout(finish, timeout);
    events.once(id, finish);
    res.once('close', finish);
    if (res.destroyed) finish();
  });
}
export async function createBridgeServer(options = {}) {
  const auth = createAuth(options);
  const tools = toolsFor(auth.schemes);
  const mcpPath = options.mcpPath || process.env.MCP_PATH || '/mcp';
  if (!/^\/[A-Za-z0-9_/-]+$/.test(mcpPath) || /^\/(api|health)(\/|$)/.test(mcpPath)) throw new Error('Invalid MCP_PATH');
  const allowLocalTest = options.allowLocalTest === true;
  const store = new StateStore(options.dataDir || process.env.DATA_DIR || join(process.cwd(),'data'), { allowLocalTest });
  const done = new EventEmitter();
  done.setMaxListeners(0);

  function call(name, args) {
    const spec = tools.find(t => t.name === name)?.inputSchema;
    if (!spec || !args || typeof args !== 'object' || Array.isArray(args) || spec.required.some(k => !Object.hasOwn(args,k))
      || Object.entries(args).some(([k,v]) => {
        if (!Object.hasOwn(spec.properties,k)) return true;
        const p = spec.properties[k];
        return p.type === 'integer' ? !Number.isSafeInteger(v) || v < p.minimum || v > p.maximum : typeof v !== 'string';
      })) throw new JobError(400,'Invalid tool or arguments');
    if (name === 'list_pending_jobs') {
      const queue = args.queue?.trim() || 'default';
      const jobs = store.listJobs({ queue, status: 'pending', limit: args.limit || 10 })
        .map(j => ({ job_id: j.id, queue, model: j.model, reasoning_effort: j.reasoning_effort, mode: j.mode, read_only: j.read_only, created_at: j.createdAt }));
      return { queue, count: jobs.length, jobs };
    }
    const id = args.job_id;
    if (name === 'complete_job') {
      const { job, replayed } = store.completeJob(id, args);
      if (!replayed) done.emit(id);
      return { ok: true, job_id: id, status: job.status, completed_at: job.completedAt };
    }
    const { job: j, claim_token } = name === 'claim_job' ? store.claimJob(id,args.worker) : { job: store.getJob(id) };
    return { job_id: j.id, status: j.status, queue: j.queue, task: j.task, model: j.model, reasoning_effort: j.reasoning_effort,
      mode: j.mode, read_only: j.read_only, claimed_at: j.claimedAt, created_at: j.createdAt, completed_at: j.completedAt,
      ...(claim_token ? { claim_token, fencing_token: j.fencing_token, lease_until: j.lease_until } : {}) };
  }
  async function rpc(msg) {
    if (msg?.jsonrpc !== '2.0' || typeof msg.method !== 'string') return fault(null,-32600,'Invalid request');
    const { id, method } = msg;
    if (id !== undefined && !Number.isSafeInteger(id) && typeof id !== 'string') return fault(null,-32600,'Invalid request ID');
    const p = msg.params ?? {};
    if (id === undefined || method.startsWith('notifications/')) return null;
    if (method === 'ping') return success(id,{});
    if (method === 'initialize') return success(id,{ ...info, protocolVersion: protocols.includes(p.protocolVersion) ? p.protocolVersion : protocols.at(-1) });
    if (method === 'server/discover') return success(id,{ ...info, resultType: 'complete', supportedVersions: [protocols[0]] });
    if (method === 'tools/list') return success(id,{ tools });
    if (method === 'events/list') return success(id,{ events: [event] });
    if (method === 'tools/call') {
      try {
        const data = call(p.name, p.arguments ?? {});
        return success(id,{ content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data });
      } catch (err) {
        const text = err instanceof JobError ? err.message : 'Storage error; check job status before retry';
        return success(id,{ isError: true, content: [{ type: 'text', text }] });
      }
    }
    if (method === 'events/unsubscribe' && typeof p.id === 'string') {
      store.removeSubscription(p.id);
      return success(id,{});
    }
    if (method !== 'events/subscribe' && method !== 'events/unsubscribe') return fault(id,-32601,'Method not found');
    const args = p.arguments || {};
    const { url, secret, mode } = p.delivery || {};
    if (p.name !== event.name || typeof url !== 'string' || Object.keys(args).some(k => k !== 'queue')
      || (args.queue !== undefined && (typeof args.queue !== 'string' || args.queue.length > 128))) return fault(id,-32602,'Invalid event');
    const filter = { queue: args.queue?.trim() || 'default' };
    const subId = deriveSubscriptionId('owner',url,event.name,filter);
    if (method === 'events/unsubscribe') {
      store.removeSubscription(subId);
      return success(id,{});
    }
    if (mode !== 'webhook') return fault(id,-32602,'Expected webhook delivery');
    try { validateCallbackUrl(url,{ allowLocalTest }); decodeWhsec(secret); }
    catch { return fault(id,-32602,'Invalid webhook configuration'); }
    try { await verifyWebhookCallback({ url, secret, subscriptionId: subId, allowLocalTest }); }
    catch { return fault(id,-32015,'Callback verification failed'); }
    const ttl = Number.isFinite(p.ttlMs) ? Math.max(300000,Math.min(2592000000,p.ttlMs)) : 604800000;
    const refreshBefore = p.ttlMs === null ? null : new Date(Date.now()+ttl).toISOString();
    store.upsertSubscription({ id: subId, principal: 'owner', name: event.name, arguments: filter, url, secret, refreshBefore });
    return success(id,{ id: subId, refreshBefore, cursor: null, truncated: false });
  }

  const server = http.createServer(async (req,res) => {
    res.setHeader('Cache-Control','no-store');
    try {
      const { pathname, searchParams: q } = new URL(req.url,'http://localhost');
      const get = req.method === 'GET', post = req.method === 'POST';
      if (get && pathname === '/health') return json(res,200,{ ok: true, service, version });
      if (await auth.handle(req,res,pathname)) return;
      if (pathname === mcpPath) {
        if (!auth.mcp(req)) return json(res,401,{ error: 'Authentication required' },{ 'WWW-Authenticate': auth.challenge });
        if (req.method === 'DELETE') return res.writeHead(204).end();
        if (!post) return res.writeHead(405,{ Allow: 'POST, DELETE' }).end();
        const input = await body(req);
        if (Array.isArray(input) && (!input.length || input.length > 16)) return json(res,400,fault(null,-32600,'Invalid batch'));
        const results = [];
        for (const msg of Array.isArray(input) ? input : [input]) {
          const result = await rpc(msg);
          if (result) results.push(result);
        }
        if (!results.length) return res.writeHead(202).end();
        return json(res,200,Array.isArray(input) ? results : results[0]);
      }
      if (!pathname.startsWith('/api/')) return json(res,404,{ error: 'Not found' });
      if (!auth.admin(req)) return json(res,401,{ error: 'Authentication required' },{ 'WWW-Authenticate': 'Bearer' });
      if (get && pathname === '/api/status') {
        const subscriptions = store.listActiveSubscriptions().map(s => ({ id: s.id, name: s.name, arguments: s.arguments, refreshBefore: s.refreshBefore }));
        const recentJobs = store.listJobs({ limit: 10 }).map(({ id,queue,status,model,reasoning_effort,createdAt,completedAt }) =>
          ({ id,queue,status,model,reasoning_effort,createdAt,completedAt }));
        return json(res,200,{ ok: true, service, version, subscriptions, subscriptionCount: subscriptions.length, outbox: store.outbox.counts(), recentJobs });
      }
      if (pathname === '/api/jobs' && post) {
        const result = store.createJob(await body(req),req.headers['idempotency-key']);
        json(res,result.replayed ? 200 : 201,{ ok: true, ...result });
        if (!result.replayed) store.outbox.kick();
        return;
      }
      if (pathname === '/api/jobs' && get) return json(res,200,{ ok: true, jobs: store.listJobs({ queue: q.get('queue'),status: q.get('status'),limit: q.get('limit') || 20 }) });
      const match = /^\/api\/jobs\/(job_[\w-]+)(?:\/(cancel|recover))?$/.exec(pathname);
      if (match && post && match[2]) {
        if (match[2] === 'recover') return json(res,200,{ ok: true, ...store.recoverJob(match[1],(await body(req))?.fencing_token) });
        const result = store.cancelJob(match[1]);
        if (!result.replayed) done.emit(match[1]);
        return json(res,200,{ ok: true, ...result });
      }
      const op = /^\/api\/operations\/([^/]+)$/.exec(pathname);
      if (get && (op || (match && !match[2]))) {
        const id = op ? store.operation(decodeURIComponent(op[1]))?.job_id : match[1];
        if (!id) throw new JobError(404,'Unknown operation');
        let job = store.getJob(id);
        if (!terminal(job) && q.get('wait') === '1') {
          const timeout = Math.max(1,Math.min(300,Number(q.get('timeout')) || 60));
          await waitForDone(done,id,res,timeout*1000);
          if (res.destroyed) return;
          job = store.getJob(id);
        }
        return json(res,200,{ ok: true, job, deliveries: store.outbox.deliveries(id) });
      }
      return json(res,404,{ error: 'Not found' });
    } catch (err) {
      if (res.headersSent || res.destroyed) return;
      if (err instanceof JobError) return json(res,err.statusCode,{ error: err.message });
      if (err instanceof URIError) return json(res,400,{ error: 'Invalid path' });
      json(res,500,{ error: 'Internal error; check operation before retrying' });
    }
  });
  server.once('listening',() => store.outbox.start());
  const closed = new Promise((resolve,reject) => server.once('close',() => store.close().then(resolve,reject)));
  return { server, store, closed };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.umask(0o077);
  const host = process.env.HOST || '127.0.0.1';
  const port = Number(process.env.PORT || 18795);
  const { server } = await createBridgeServer();
  server.listen(port,host,() => console.log(`[${service} v${version}] listening on port ${server.address().port}`));
  function shutdown() { server.close(); server.closeAllConnections(); }
  process.once('SIGINT',shutdown);
  process.once('SIGTERM',shutdown);
}
