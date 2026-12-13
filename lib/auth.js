import { createHash, createPublicKey, timingSafeEqual, verify } from 'node:crypto';

const metadataRoot = '/.well-known/oauth-protected-resource';
const tokenPattern = /^[A-Za-z0-9._~+/-]+=*$/;
const scopeToken = /^[\x21\x23-\x5b\x5d-\x7e]+$/;
const placeholder = /change(?:me|this)|replace|placeholder|generatewith|your(?:admin|mcp|secret|token)|insert(?:your|token)|example(?:admin|mcp|token)|notareal|donotuse|0123456789|1234567890|abcdefghij/i;

function bearer(req) {
  const header = req.headers?.authorization;
  if (typeof header !== 'string' || header.length > 16384) return null;
  // IncomingMessage.headers may silently discard a second Authorization field.
  const raw = req.rawHeaders;
  let seen = false;
  for (let i = 0; i < raw?.length; i += 2) {
    if (raw[i].toLowerCase() !== 'authorization') continue;
    if (seen) return null;
    seen = true;
  }
  const value = /^Bearer +(.+)$/i.exec(header)?.[1];
  return value && tokenPattern.test(value) ? value : null;
}

function digest(value) {
  return createHash('sha256').update(value).digest();
}

function staticVerifier(token, name) {
  // Catch common deployment mistakes. Randomness itself must come from a CSPRNG.
  const core = typeof token === 'string' ? token.split('=', 1)[0] : '';
  if (core.length < 32 || token.length > 4096 || !tokenPattern.test(token) ||
      new Set(core).size < 10 || (core + core).indexOf(core, 1) < core.length ||
      placeholder.test(core.replace(/[^a-z0-9]/gi, ''))) {
    throw new Error(`${name} must be an independent random Bearer secret (at least 32 characters)`);
  }
  const expected = digest(token);
  return req => {
    const value = bearer(req);
    return value !== null && timingSafeEqual(expected, digest(value));
  };
}

function configured(value, field) {
  if (!value) throw new Error(`Invalid OAuth configuration: ${field}`);
}

function text(value) {
  return typeof value === 'string' && value.length > 0 && value.trim() === value && !/[\x00-\x1f\x7f]/.test(value);
}

function httpsUrl(value, field) {
  configured(text(value) && URL.canParse(value), field);
  const url = new URL(value);
  configured(url.protocol === 'https:' && !url.username && !url.password && !/[?#]/.test(value) &&
    (value === url.href || value === url.origin), field);
  return url;
}

function decode(segment) {
  if (typeof segment !== 'string' || !/^[\w-]+$/.test(segment)) throw new Error('Invalid base64url');
  const bytes = Buffer.from(segment, 'base64url');
  if (bytes.toString('base64url') !== segment) throw new Error('Noncanonical base64url');
  return bytes;
}

function publicKeys(jwks) {
  configured(Array.isArray(jwks?.keys) && jwks.keys.length, 'jwks.keys');
  const keys = new Map();
  for (const jwk of jwks.keys) {
    configured(text(jwk?.kid) && !keys.has(jwk.kid), 'unique kid');
    configured(jwk.kty === 'RSA' && (jwk.alg === undefined || jwk.alg === 'RS256') &&
      (jwk.use === undefined || jwk.use === 'sig') && (jwk.key_ops === undefined ||
        (Array.isArray(jwk.key_ops) && jwk.key_ops.length === 1 && jwk.key_ops[0] === 'verify')) &&
      !['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some(field => field in jwk), 'RSA signing public key');
    const { kty, n, e } = jwk;
    configured(decode(n)[0] && decode(e)[0], 'RSA parameters');
    const key = createPublicKey({ format: 'jwk', key: { kty, n, e } });
    const { modulusLength, publicExponent } = key.asymmetricKeyDetails;
    configured(modulusLength >= 2048 && modulusLength <= 8192 && publicExponent === 65537n, 'RSA strength');
    keys.set(jwk.kid, key);
  }
  return keys;
}

function jsonPart(segment) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode(segment)));
}

function matchesAudience(aud, audience) {
  return aud === audience || (Array.isArray(aud) && aud.every(text) && aud.includes(audience));
}

function validTimes({ exp, iat, nbf }) {
  const now = Math.floor(Date.now() / 1000);
  return Number.isSafeInteger(iat) && iat >= 0 && iat <= now &&
    Number.isSafeInteger(exp) && now < exp && exp - iat <= 86400 &&
    (nbf === undefined || (Number.isSafeInteger(nbf) && nbf >= 0 && nbf <= now));
}

function jwtVerifier(keys, { issuer, subject, audience, resource, scope }) {
  return req => {
    const parts = bearer(req)?.split('.');
    if (parts?.length !== 3) return false;
    const [header, payload, signature] = parts;
    try {
      const h = jsonPart(header);
      if (h.alg !== 'RS256' || typeof h.typ !== 'string' || !/^(application\/)?at\+jwt$/i.test(h.typ) ||
          ['crit', 'b64', 'jku', 'jwk', 'x5u', 'x5c'].some(field => field in h)) return false;
      const key = keys.get(h.kid);
      if (!key || !verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), key, decode(signature))) return false;

      const claims = jsonPart(payload);
      if (claims.iss !== issuer || claims.sub !== subject || !matchesAudience(claims.aud, audience) ||
          (claims.resource !== undefined && !matchesAudience(claims.resource, resource)) ||
          !validTimes(claims) || typeof claims.scope !== 'string') return false;
      const scopes = claims.scope.split(' ');
      return scopes.every(s => scopeToken.test(s)) && scopes.includes(scope);
    } catch {
      return false; // Untrusted input: malformed JSON, JWS or crypto error.
    }
  };
}

function oauthResource(config) {
  const { issuer, subject, audience, resource, scope, jwks } = config;
  httpsUrl(issuer, 'issuer');
  const url = httpsUrl(resource, 'resource');
  configured(text(subject), 'subject');
  configured(text(audience), 'audience');
  configured(text(scope) && scopeToken.test(scope), 'scope');
  const keys = publicKeys(jwks);
  const path = metadataRoot + (url.pathname === '/' ? '' : url.pathname);
  const metadata = JSON.stringify({
    resource, authorization_servers: [issuer], scopes_supported: [scope], bearer_methods_supported: ['header'],
  });
  return {
    mcp: jwtVerifier(keys, config),
    schemes: [{ type: 'oauth2', scopes: [scope] }],
    challenge: `Bearer resource_metadata="${url.origin}${path}", scope="${scope}"`,
    async handle(req, res, pathname) {
      if (pathname !== path && pathname !== metadataRoot) return false;
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD' });
        res.end();
        return true;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(metadata),
        'Access-Control-Allow-Origin': '*',
      });
      res.end(req.method === 'HEAD' ? undefined : metadata);
      return true;
    },
  };
}

function envOAuth() {
  const raw = process.env.MCP_OAUTH_JSON;
  if (raw === undefined) return null;
  let config;
  try { config = JSON.parse(raw); } catch { throw new Error('Invalid MCP_OAUTH_JSON'); }
  configured(config && typeof config === 'object' && !Array.isArray(config), 'MCP_OAUTH_JSON');
  return config;
}

export function createAuth(options = {}) {
  const adminToken = options.adminToken ?? process.env.ADMIN_TOKEN;
  const mcpToken = options.mcpToken ?? process.env.MCP_TOKEN;
  const admin = staticVerifier(adminToken, 'ADMIN_TOKEN');
  const oauth = options.oauth === undefined ? envOAuth() : options.oauth;
  if (oauth !== null) {
    if (mcpToken !== undefined) throw new Error('Unset MCP_TOKEN when OAuth is enabled');
    return { admin, ...oauthResource(oauth) };
  }
  if (adminToken === mcpToken) throw new Error('ADMIN_TOKEN and MCP_TOKEN must differ');
  return {
    admin, mcp: staticVerifier(mcpToken, 'MCP_TOKEN'), schemes: [],
    challenge: 'Bearer realm="Dot MCP Server"',
    async handle() { return false; },
  };
}
