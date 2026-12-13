import assert from 'node:assert/strict';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { createBridgeServer } from '../server.js';
import { StateStore } from '../lib/store.js';

async function directory(t) {
  const dir = await mkdtemp(join(tmpdir(),'dot-relay-test-'));
  t.after(async () => {
    await t.disposeRelay?.();
    await rm(dir,{ recursive: true, force: true, maxRetries: 3 });
  });
  return dir;
}
const key = () => randomBytes(32).toString('hex');
const listen = async server => {
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  return `http://127.0.0.1:${server.address().port}`;
};
async function relay(t) {
  const opts = { dataDir: await directory(t), adminToken: key(), mcpToken: key(), oauth: null, mcpPath: '/mcp', allowLocalTest: true };
  const instance = await createBridgeServer(opts);
  const base = await listen(instance.server);
  t.disposeRelay = async () => { instance.server.close(); await instance.closed; };
  const api = async (path, data, op, token = opts.adminToken) => {
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (op) headers['Idempotency-Key'] = op;
    const response = await fetch(base+path,{ headers, method: data === undefined ? 'GET' : 'POST', body: JSON.stringify(data) });
    return { code: response.status, ...await response.json() };
  };
  async function rpc(method,params = {}) {
    const r = await api('/mcp',{ jsonrpc: '2.0', id: 1, method, params },null,opts.mcpToken);
    assert.equal(r.code,200);
    assert.equal(r.error,undefined);
    return r.result;
  }
  const call = (name,args) => rpc('tools/call',{ name, arguments: args });
  return { api,rpc,call,opts,store: instance.store };
}

test('roles are isolated; unauthenticated endpoints and missing keys fail closed',async t => {
  const { api,opts,rpc } = await relay(t);
  for (const token of ['', opts.adminToken]) assert.equal((await api('/mcp',{},null,token)).code,401);
  for (const token of ['', opts.mcpToken]) assert.equal((await api('/api/status',undefined,null,token)).code,401);
  assert.equal((await api('/api/jobs',{ task: 'test' })).code,400);
  assert.equal((await api('/health',undefined,null,'')).version,'0.2.0');
  assert.deepEqual((await rpc('initialize')).capabilities,{ tools:{},events:{} });
  assert.equal((await rpc('server/discover')).resultType,'complete');
  assert.equal((await rpc('events/list')).events[0].name,'job.created');
  const { tools } = await rpc('tools/list');
  assert.equal(tools.length,4);
  assert.equal(tools.find(x => x.name === 'claim_job').annotations.idempotentHint,false);
});

test('challenge, signed asynchronous delivery, unsubscribe, no task or secret in status/events',async t => {
  const { api,rpc } = await relay(t);
  const bytes = randomBytes(32), secret = 'whsec_'+bytes.toString('base64');
  const incoming = Promise.withResolvers();
  const receiver = http.createServer(async (req,res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    const h = req.headers;
    const sig = createHmac('sha256',bytes).update(`${h['webhook-id']}.${h['webhook-timestamp']}.`).update(raw).digest('base64');
    assert.equal(h['webhook-signature'],`v1,${sig}`);
    const payload = JSON.parse(raw.toString());
    if (payload.type === 'verification') return res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({challenge:payload.challenge}));
    incoming.resolve({ payload, h, res }); // hold the response until after the POST returned
  });
  const url = await listen(receiver)+'/callback';
  t.after(() => { receiver.close(); receiver.closeAllConnections(); });
  const params = { name:'job.created',arguments:{queue:'default'},delivery:{ mode:'webhook', url,secret } };
  const sub = await rpc('events/subscribe',params);
  assert.ok(sub.refreshBefore);
  const result = await api('/api/jobs',{task:'PRIVATE_TASK'},randomUUID());
  assert.equal(result.code,201);
  assert.equal(result.queuedDeliveries,1);
  const timer = setTimeout(() => incoming.reject(new Error('delivery timeout')),4000);
  const { payload,h,res } = await incoming.promise;
  clearTimeout(timer);
  res.writeHead(202).end();
  assert.equal(payload.data.job_id,result.job.id);
  assert.equal(h['x-mcp-subscription-id'],sub.id);
  const status = await api('/api/status');
  assert.equal(status.subscriptionCount,1);
  for (const privateValue of [secret,url,'PRIVATE_TASK']) assert.ok(!JSON.stringify([status,payload]).includes(privateValue));
  await rpc('events/unsubscribe',params);
  assert.equal((await api('/api/jobs',{task:'another'},randomUUID())).queuedDeliveries,0);
});

test('parallel POST and claim, terminal replay, conflict and long polling',async t => {
  const { api,call,store } = await relay(t);
  const op = randomUUID();
  const jobs = await Promise.all(Array.from({length:16},() => api('/api/jobs',{task:'A'},op)));
  assert.equal(jobs.filter(j => j.code === 201).length,1);
  assert.equal(jobs.filter(j => j.code === 200).length,15);
  const job_id = jobs[0].job.id;
  assert.ok(jobs.every(j => j.job.id === job_id));
  assert.equal((await api('/api/jobs',{ task:'B' },op)).code,409);
  assert.equal((await api('/api/operations/'+op)).job.id,job_id);
  const fields = { job_id, status:'completed', result:'OK', fencing_token:1, claim_token:key() };
  assert.ok((await call('complete_job',fields)).isError);
  const claims = await Promise.all(Array.from({length:16},() => call('claim_job',{ job_id,worker:'dot' })));
  const winners = claims.filter(c => !c.isError);
  assert.equal(winners.length,1);
  const { claim_token } = winners[0].structuredContent;
  assert.ok(claim_token);
  assert.ok((await call('complete_job',fields)).isError);
  const waiting = api(`/api/jobs/${job_id}?wait=1&timeout=3`);
  const valid = { ...fields,claim_token };
  const ack = await call('complete_job',valid);
  assert.equal(ack.structuredContent.status,'completed');
  assert.deepEqual(await call('complete_job',valid),ack);
  assert.ok((await call('complete_job',{...valid,status:'failed'})).isError);
  assert.equal((await api(`/api/jobs/${job_id}/cancel`,{})).code,409);
  const answer = await waiting;
  assert.equal(answer.job.result,'OK');
  assert.ok(!JSON.stringify([answer,await call('get_job',{job_id})]).includes(claim_token));
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM audit_logs WHERE entity=?').get(job_id).n,3);
});

test('cancellation wakes waiters, invalidates outstanding claims and is idempotent',async t => {
  const { api,call } = await relay(t);
  for (const claim of [true,false]) {
    const { job:{ id:job_id } } = await api('/api/jobs',{ task:'A' },randomUUID());
    const credential = claim ? (await call('claim_job',{ job_id })).structuredContent : {};
    const path = `/api/jobs/${job_id}`;
    const poll = api(path+'?wait=1&timeout=3');
    assert.equal((await api(path+'/cancel',{})).job.status,'cancelled');
    assert.equal((await poll).job.status,'cancelled');
    assert.equal((await api(path+'/cancel',{})).replayed,true);
    assert.ok((await call('claim_job',{ job_id })).isError);
    if (claim) assert.ok((await call('complete_job',{job_id,claim_token:credential.claim_token,fencing_token:1,status:'completed',result:'late'})).isError);
  }
});

test('failed transaction rolls back job, operation, outbox and audit; later writes succeed',async t => {
  const s = new StateStore(await directory(t));
  t.disposeRelay = () => s.close();
  s.upsertSubscription({id:'sub_one',name:'job.created',arguments:{queue:'default'},refreshBefore:null,url:'https://connectors.api.openai.com/test',secret:'whsec_'+randomBytes(32).toString('base64')});
  const fail = () => s.db.exec(`CREATE TEMP TRIGGER fail BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END`);
  const restore = () => s.db.exec('DROP TRIGGER temp.fail');
  fail();
  assert.throws(() => s.createJob({task:'x'},'op'),/simulated/);
  assert.equal(s.operation('op'),undefined);
  assert.deepEqual(s.listJobs(),[]);
  assert.equal(Object.values(s.outbox.counts()).reduce((a,b) => a+b,0),0);
  restore();
  const { job,queuedDeliveries } = s.createJob({task:'x'},'op');
  assert.equal(queuedDeliveries,1);
  fail();
  assert.throws(() => s.claimJob(job.id),/simulated/);
  assert.equal(s.getJob(job.id).status,'pending');
  restore();
  assert.equal(s.claimJob(job.id).job.status,'claimed');
});

test('abrupt process exit preserves committed outbox but rolls back incomplete claim',async t => {
  const dir = await directory(t);
  const script = `
    import { StateStore } from ${JSON.stringify(new URL('../lib/store.js', import.meta.url).href)};
    const db = new StateStore(process.argv[1]);
    db.upsertSubscription({ id:'sub_crash', name:'job.created', arguments:{queue:'default'}, refreshBefore:null });
    const {job} = db.createJob({ task:'fixture' }, 'crash-test');
    db.audit = () => process.exit(43); // after job and outbox edits, before COMMIT
    db.claimJob(job.id);
  `;
  const child = spawnSync(process.execPath, ['--input-type=module','-e',script,dir], { stdio:'ignore', timeout:10000 });
  assert.equal(child.status,43);
  const s = new StateStore(dir);
  t.disposeRelay = () => s.close();
  const { job, replayed } = s.createJob({task:'fixture'},'crash-test');
  assert.ok(replayed);
  assert.equal(job.status,'pending');
  assert.equal(s.outbox.counts().pending,1);
  assert.equal(s.db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
  assert.equal(s.claimJob(job.id).job.fencing_token,1);
  assert.equal(s.outbox.counts().cancelled,1);
});

test('restart preserves operation digest and completion; different keys allow intentional duplicates',async t => {
  const dir = await directory(t);
  const first = new StateStore(dir);
  const {job} = first.createJob({task:'A',metadata:{a:1,b:2}},'stable');
  const {claim_token} = first.claimJob(job.id);
  const result = { claim_token, fencing_token:1, status:'failed',result:'error' };
  first.completeJob(job.id,result);
  await first.close();
  const s = new StateStore(dir);
  t.disposeRelay = () => s.close();
  assert.equal(s.createJob({task:'A',metadata:{b:2,a:1}},'stable').job.id,job.id);
  assert.equal(s.completeJob(job.id,result).replayed,true);
  assert.throws(() => s.createJob({task:'B'},'stable'),/different/);
  assert.notEqual(s.createJob({task:'A',metadata:{a:1,b:2}},'fresh').job.id,job.id);
});

test('atomic legacy import, disabled old callbacks, manual recovery and stale-worker fencing',async t => {
  const dir = await directory(t);
  const legacy = {version:1,jobs:{job_old:{id:'job_old',createdAt:new Date().toISOString(),queue:'default',task:'x',status:'claimed'}},subscriptions:{sub_a:{id:'sub_a',name:'job.created',refreshBefore:null}}};
  const path = join(dir,'state.json');
  await writeFile(path,JSON.stringify({...legacy,subscriptions:{sub_a:{}}}));
  assert.throws(() => new StateStore(dir),/legacy subscription/);
  await writeFile(path,JSON.stringify(legacy));
  const s = new StateStore(dir);
  assert.deepEqual(s.listActiveSubscriptions(),[]);
  s.recoverJob('job_old',0);
  const old = s.claimJob('job_old');
  assert.throws(() => s.recoverJob('job_old',1),/recoverable/);
  const real = Date.now;
  try { Date.now = () => real()+3601000; s.recoverJob('job_old',1); } finally { Date.now = real; }
  const current = s.claimJob('job_old');
  assert.equal(current.job.fencing_token,2);
  const args = {status:'completed',result:'ok',fencing_token:1,claim_token:old.claim_token};
  assert.throws(() => s.completeJob('job_old',args),/credentials/);
  assert.throws(() => s.completeJob('job_old',{...args,claim_token:current.claim_token}),/credentials/);
  s.completeJob('job_old',{...args,claim_token:current.claim_token,fencing_token:2});
  await s.close();
  const next = new StateStore(dir);
  assert.equal(next.getJob('job_old').status,'completed');
  await next.close();
});
