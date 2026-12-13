import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createAuth } from '../lib/auth.js';

// Replace the entire environment only for the synchronous constructor. The
// fixtures never read, log or mutate a machine's credentials.
function fixture(options, env = {}) {
  const original = process.env;
  try {
    process.env = env;
    return createAuth(options);
  } finally {
    process.env = original;
  }
}

const adminToken = randomBytes(32).toString('hex');
const mcpToken = randomBytes(32).toString('base64url');
const pair = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
const { privateKey, publicKey } = pair();
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'fixture', use: 'sig', alg: 'RS256' };
const oauth = {
  issuer: 'https://auth.example.org/tenant', resource: 'https://dot.example.org/mcp',
  audience: 'urn:dot:mcp', subject: 'user-1', scope: 'dot:use', jwks: { keys: [jwk] },
};
const request = token => ({ headers: { authorization: `Bearer ${token}` } });
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
function token(claims = {}, headers = {}, key = privateKey) {
  const now = Math.floor(Date.now() / 1000);
  const header = part({ alg: 'RS256', typ: 'at+jwt', kid: jwk.kid, ...headers });
  const payload = part({
    iss: oauth.issuer, aud: oauth.audience, sub: oauth.subject, scope: oauth.scope,
    iat: now - 10, exp: now + 300, ...claims,
  });
  const input = `${header}.${payload}`;
  return `${input}.${sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`;
}

test('independent static Bearers, options and environment fallback', async () => {
  const env = { ADMIN_TOKEN: adminToken, MCP_TOKEN: mcpToken };
  for (const auth of [fixture(undefined, env), fixture({ adminToken, mcpToken, oauth: null }, { MCP_OAUTH_JSON: 'bad' })]) {
    assert.equal(auth.admin(request(adminToken)), true);
    assert.equal(auth.admin(request(mcpToken)), false);
    assert.equal(auth.mcp(request(adminToken)), false);
    assert.equal(auth.mcp(request(mcpToken)), true);
    assert.equal(auth.mcp({ headers: { authorization: `bEaReR  ${mcpToken}` } }), true);
    assert.deepEqual(auth.schemes, []);
    assert.match(auth.challenge, /^Bearer realm=/);
    assert.equal(await auth.handle({}, {}, '/.well-known/oauth-protected-resource'), false);
  }
});

test('fail closed on missing, reused, malformed, short or template secrets', () => {
  for (const bad of [null, undefined, '', ' ', 32, 'a'.repeat(64), randomBytes(15).toString('hex'),
    'change-me-to-32-random-characters-or-more', '0123456789abcdef'.repeat(4), `${mcpToken} `]) {
    assert.throws(() => fixture({ adminToken: bad, mcpToken }), /ADMIN_TOKEN/);
    assert.throws(() => fixture({ adminToken, mcpToken: bad }), /MCP_TOKEN/);
  }
  assert.throws(() => fixture({ adminToken, mcpToken: adminToken }), /differ/);
  assert.throws(() => fixture({ oauth }), /ADMIN_TOKEN/);
});

test('only a single Authorization Bearer header is accepted', () => {
  const auth = fixture({ adminToken, mcpToken });
  for (const authorization of [undefined, '', `Basic ${mcpToken}`, [mcpToken], `Bearer ${mcpToken},x`,
    `Bearer ${mcpToken} `, `Bearer ${mcpToken}\n`, `Bearer ${mcpToken}x`]) {
    assert.equal(auth.mcp({ headers: { authorization, cookie: mcpToken }, url: `/?token=${mcpToken}` }), false);
  }
  assert.equal(auth.mcp({ ...request(mcpToken), rawHeaders: ['Authorization', `Bearer ${mcpToken}`, 'authorization', 'x'] }), false);
});

test('OAuth configuration fails closed; no static MCP fallback', () => {
  for (const raw of ['', '{', 'null', 'true', '[]']) {
    assert.throws(() => fixture({ adminToken, mcpToken }, { MCP_OAUTH_JSON: raw }), /MCP_OAUTH_JSON/);
  }
  for (const invalid of [false, {}, ...['issuer', 'scope', 'subject', 'audience', 'resource', 'jwks'].map(k => ({ ...oauth, [k]: undefined })),
    { ...oauth, issuer: 'http://auth.example.org' }, { ...oauth, resource: 'https://user@dot.example.org/mcp' },
    { ...oauth, resource: `${oauth.resource}?bad` }, { ...oauth, scope: 'dot:use another' },
    { ...oauth, scope: 'dot:use"' }, { ...oauth, jwks: { keys: [] } }, { ...oauth, jwks: { keys: [jwk, jwk] } }]) {
    assert.throws(() => fixture({ adminToken, oauth: invalid }));
  }
  for (const invalid of [{ kty: 'oct' }, { alg: 'HS256' }, { d: 'private' }, { use: 'enc' }, { kid: '' },
    { key_ops: ['sign'] }, { n: 'AA' }, { e: 'Aw' }]) {
    assert.throws(() => fixture({ adminToken, oauth: { ...oauth, jwks: { keys: [{ ...jwk, ...invalid }] } } }));
  }
  assert.throws(() => fixture({ adminToken, oauth, mcpToken }), /Unset MCP_TOKEN/);
  assert.throws(() => fixture({ adminToken, oauth }, { MCP_TOKEN: '' }), /Unset MCP_TOKEN/);
});

test('valid signed access tokens work for MCP only', () => {
  const auth = fixture({ adminToken }, { MCP_OAUTH_JSON: JSON.stringify(oauth) });
  assert.equal(auth.admin(request(adminToken)), true);
  assert.equal(auth.admin(request(token())), false);
  assert.equal(auth.mcp(request(mcpToken)), false);
  assert.equal(auth.mcp(request(adminToken)), false);
  assert.equal(auth.mcp(request(token())), true);
  assert.equal(auth.mcp(request(token({ aud: ['other', oauth.audience], scope: 'other dot:use', resource: oauth.resource,
    nbf: Math.floor(Date.now() / 1000) }, { typ: 'application/at+jwt' }))), true);
});

test('validate signature, algorithm, key selection and token type', () => {
  const auth = fixture({ adminToken, oauth });
  const [h, p, s] = token().split('.');
  for (const bad of ['x.y.z', 'a.b', `${h}.${p}.`, `${h}.${p}.${s}=`, `${h}.${p}.${s}.x`,
    `${h}.${part({})}.${s}`, token({}, {}, pair().privateKey)]) {
    assert.equal(auth.mcp(request(bad)), false);
  }
  for (const bad of [{ alg: 'none' }, { alg: 'HS256' }, { kid: undefined }, { kid: 'unknown' }, { typ: 'JWT' },
    { typ: undefined }, { crit: ['x'] }, { b64: false }, { jwk }, { jku: 'https://keys.example.org' }]) {
    assert.equal(auth.mcp(request(token({}, bad))), false);
  }
});

test('require exact subject, issuer, audience, scope and valid timestamps', () => {
  const auth = fixture({ adminToken, oauth });
  const now = Math.floor(Date.now() / 1000);
  for (const bad of [{ sub: 'user-2' }, { iss: `${oauth.issuer}/` }, { aud: 'other' }, { aud: [oauth.audience, null] },
    { resource: 'other' }, { scope: 'dot:use:any' }, { scope: [oauth.scope] }, { scope: undefined },
    { exp: now }, { exp: '9999999999' }, { exp: undefined }, { exp: now + 86401 },
    { iat: now + 300 }, { iat: undefined }, { nbf: now + 300 }, { nbf: null }]) {
    assert.equal(auth.mcp(request(token(bad))), false, JSON.stringify(bad));
  }
});

test('challenge points to public, canonical resource metadata only', async () => {
  const auth = fixture({ adminToken, oauth });
  const root = '/.well-known/oauth-protected-resource';
  assert.equal(auth.challenge, `Bearer resource_metadata="https://dot.example.org${root}/mcp", scope="dot:use"`);
  assert.deepEqual(auth.schemes, [{ type: 'oauth2', scopes: ['dot:use'] }]);
  const response = () => ({
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    end(body) { this.body = body; },
  });
  for (const path of [root, `${root}/mcp`]) {
    const res = response();
    assert.equal(await auth.handle({ method: 'GET', headers: { host: 'other.example.org' } }, res, path), true);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body), { resource: oauth.resource, authorization_servers: [oauth.issuer],
      scopes_supported: [oauth.scope], bearer_methods_supported: ['header'] });
    const head = response();
    assert.equal(await auth.handle({ method: 'HEAD' }, head, path), true);
    assert.equal(head.status, 200);
    assert.equal(head.body, undefined);
    const post = response();
    assert.equal(await auth.handle({ method: 'POST' }, post, path), true);
    assert.equal(post.status, 405);
  }
  for (const path of [`${root}/extra`, '/mcp', '/token', '/authorize', '/.well-known/oauth-authorization-server']) {
    assert.equal(await auth.handle({ method: 'GET' }, {}, path), false);
  }
});
