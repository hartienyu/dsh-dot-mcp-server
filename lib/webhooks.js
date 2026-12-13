import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';

const MAX_EVENT_BYTES = 256 * 1024;

export function decodeWhsec(secret) {
  if (typeof secret !== 'string' || !secret.startsWith('whsec_')) {
    throw new Error('Signing secret must start with whsec_');
  }
  const raw = secret.slice(6);
  if (!/^[A-Za-z0-9+/=]+$/.test(raw)) {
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
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    return isPublicIPv4(lower.slice(7));
  }
  if (lower === '::' || lower === '::1') return false;
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb') || lower.startsWith('ff')) {
    return false;
  }
  if (lower.startsWith('2001:db8:') || lower.startsWith('2002:') || lower.startsWith('3fff:')) return false;
  return lower.startsWith('2') || lower.startsWith('3');
}

export function isPublicIp(ip) {
  const ver = net.isIP(ip);
  if (ver === 4) return isPublicIPv4(ip);
  if (ver === 6) return isPublicIPv6(ip);
  return false;
}

export function validateCallbackUrl(urlStr, { allowLocalTest = false } = {}) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new Error('Invalid callback URL');
  }
  if (parsed.protocol !== 'https:' && !(allowLocalTest && parsed.protocol === 'http:')) {
    throw new Error('Callback URL must use HTTPS');
  }
  if (!parsed.hostname || parsed.username || parsed.password || parsed.hash) {
    throw new Error('Callback URL must not contain credentials or fragment');
  }
  return parsed;
}

export async function postSignedWebhook({ url, secret, subscriptionId, webhookId, payload, timeoutMs = 10_000, allowLocalTest = false }) {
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

  if (allowLocalTest && parsed.protocol === 'http:') {
    const res = await fetch(parsed.toString(), {
      method: 'POST',
      redirect: 'error',
      headers,
      body: bodyBytes,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, text };
  }

  const hostname = parsed.hostname;
  let addresses;
  if (net.isIP(hostname)) {
    addresses = [{ address: hostname, family: net.isIP(hostname) }];
  } else {
    addresses = await lookup(hostname, { all: true, verbatim: true });
  }
  if (!addresses || addresses.length === 0) {
    throw new Error('Callback hostname resolved to no addresses');
  }
  for (const entry of addresses) {
    if (!isPublicIp(entry.address)) {
      throw new Error(`Callback destination is not a public IP: ${entry.address}`);
    }
  }

  const chosen = addresses[0];
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: chosen.address,
        port: parsed.port ? Number(parsed.port) : 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        servername: hostname,
        headers: {
          Host: parsed.host,
          ...headers,
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total <= 64 * 1024) chunks.push(chunk);
        });
        res.on('end', () => {
          const status = res.statusCode || 0;
          if (status >= 300 && status < 400) {
            reject(new Error(`Webhook redirects are not allowed (HTTP ${status})`));
            return;
          }
          resolve({
            ok: status >= 200 && status < 300,
            status,
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error('Callback request timed out'));
    });
    req.on('error', reject);
    req.write(bodyBytes);
    req.end();
  });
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
