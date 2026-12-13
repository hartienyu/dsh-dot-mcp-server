import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

const MAX_EVENT_BYTES = 256 * 1024;

export function decodeWhsec(secret) {
  if (typeof secret !== 'string' || !secret.startsWith('whsec_')) {
    throw new Error('Signing secret must start with whsec_');
  }
  const raw = secret.slice(6);
  if (raw.length > 88 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw) || raw.length % 4 === 1
      || (raw.includes('=') && raw.length % 4 !== 0)) {
    throw new Error('Signing secret must be valid base64');
  }
  const key = Buffer.from(raw, 'base64');
  if (key.length < 24 || key.length > 64) {
    throw new Error(`Signing secret must decode to 24-64 bytes (got ${key.length})`);
  }
  return key;
}

export function signStandardWebhook(secret, webhookId, timestampSec, bodyBytes) {
  const key = decodeWhsec(secret);
  const ts = String(timestampSec);
  const mac = createHmac('sha256', key);
  mac.update(`${webhookId}.${ts}.`, 'utf8');
  mac.update(bodyBytes);
  return `v1,${mac.digest('base64')}`;
}

function isPublicIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a >= 224) return false;
  return true;
}

function isPublicIPv6(ip) {
  // Require global unicast (2000::/3); exclude special-purpose, transition
  // and documentation prefixes even in expanded/zero-padded notation.
  if (ip.includes('%')) return false;
  const [first, second] = ip.split(':', 2).map((part) => parseInt(part || '0', 16));
  if (first < 0x2000 || first >= 0x4000 || first === 0x2002) return false;
  if (first === 0x2001 && (second < 0x200 || second === 0xdb8)) return false;
  return first !== 0x3fff || second >= 0x1000;
}

export function isPublicIp(ip) {
  const ver = net.isIP(ip);
  if (ver === 4) return isPublicIPv4(ip);
  if (ver === 6) return isPublicIPv6(ip);
  return false;
}

export function validateCallbackUrl(urlStr, { allowLocalTest = false } = {}) {
  // Check the raw authority too: URL normalizes credentials, backslashes,
  // control characters and alternate forms of numeric IP addresses.
  if (typeof urlStr !== 'string' || /[\s\\#\x00-\x1f\x7f]/.test(urlStr)) {
    throw new Error('Invalid callback URL');
  }
  const trusted = /^https:\/\/connectors\.api\.openai\.com(?::443)?(?:[/?]|$)/i.test(urlStr);
  const local = allowLocalTest === true && /^http:\/\/(?:127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?]|$)/i.test(urlStr);
  if (!trusted && !local) throw new Error('Untrusted callback origin');
  const parsed = URL.parse(urlStr);
  if (!parsed || parsed.port === '0' || (trusted && parsed.origin !== 'https://connectors.api.openai.com')) {
    throw new Error('Invalid callback URL');
  }
  return parsed;
}

// Hand only the checked addresses directly to the socket. No second lookup,
// no pooled socket, and TLS still validates the original hostname.
function publicLookup(hostname, options, done) {
  lookup(hostname, { all: true, verbatim: true }, (error, addresses) => {
    if (error || !addresses.length || !addresses.every(({ address }) => isPublicIp(address))) {
      return done(new Error('Callback DNS lookup failed'));
    }
    if (options.all) return done(null, addresses);
    done(null, addresses[0].address, addresses[0].family);
  });
}

export async function postSignedWebhook({ url, secret, subscriptionId, webhookId, payload, timeoutMs = 10_000, allowLocalTest = false, signal }) {
  const parsed = validateCallbackUrl(url, { allowLocalTest });
  const bodyStr = JSON.stringify(payload);
  const bodyBytes = Buffer.from(bodyStr, 'utf8');
  if (bodyBytes.length > MAX_EVENT_BYTES) {
    throw new Error('Event payload exceeds 256 KiB');
  }

  const timestampSec = Math.floor(Date.now() / 1000);
  const signature = signStandardWebhook(secret, webhookId, timestampSec, bodyBytes);

  const headers = {
    'Content-Type': 'application/json',
    'Content-Length': String(bodyBytes.length),
    'webhook-id': webhookId,
    'webhook-timestamp': String(timestampSec),
    'webhook-signature': signature,
    'X-MCP-Subscription-Id': subscriptionId,
  };

  const transport = parsed.protocol === 'https:' ? https : http;
  const deadline = AbortSignal.timeout(timeoutMs);
  const requestSignal = signal ? AbortSignal.any([deadline, signal]) : deadline;
  const result = await new Promise((resolve, reject) => {
    const req = transport.request(parsed, {
      method: 'POST', headers, signal: requestSignal, agent: false,
      lookup: publicLookup, rejectUnauthorized: true,
    }, (res) => {
      const status = res.statusCode || 0;
      const ok = status >= 200 && status < 300;
      res.on('error', reject);
      // Only the verification handshake needs a response body. Never follow
      // Location or retain arbitrary response text for event deliveries.
      if (!ok || payload.type !== 'verification') {
        resolve({ ok, status, text: '' });
        res.destroy();
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > 64 * 1024) res.destroy(new Error('Oversized response'));
        else chunks.push(chunk);
      });
      res.on('end', () => resolve({ ok, status, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end(bodyBytes);
  }).catch(() => {
    // Network errors can contain IPs, request headers and raw response bytes.
    const timedOut = deadline.aborted;
    throw Object.assign(new Error(timedOut ? 'Callback request timed out' : 'Callback request failed'), {
      reason: timedOut ? 'timeout' : 'network_error',
    });
  });
  if (result.status >= 300 && result.status < 400) {
    throw Object.assign(new Error('Webhook redirects are not allowed'), { reason: 'redirect', status: result.status });
  }
  return result;
}

export async function verifyWebhookCallback({ url, secret, subscriptionId, allowLocalTest = false }) {
  const challenge = randomBytes(24).toString('base64url');
  const webhookId = `msg_verification_${randomBytes(8).toString('hex')}`;
  const res = await postSignedWebhook({
    url,
    secret,
    subscriptionId,
    webhookId,
    payload: { type: 'verification', challenge },
    timeoutMs: 10_000,
    allowLocalTest,
  });
  if (!res.ok) {
    const err = new Error(`Callback verification returned HTTP ${res.status}`);
    err.reason = 'http_error';
    err.status = res.status;
    throw err;
  }
  let parsed;
  try {
    parsed = JSON.parse(res.text);
  } catch {
    const err = new Error('Callback verification response is not valid JSON');
    err.reason = 'challenge_failed';
    throw err;
  }
  const returned = typeof parsed?.challenge === 'string' ? parsed.challenge : '';
  const a = Buffer.from(challenge, 'utf8');
  const b = Buffer.from(returned, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    const err = new Error('Callback verification challenge mismatch');
    err.reason = 'challenge_failed';
    throw err;
  }
  return { verified: true, webhookId };
}
