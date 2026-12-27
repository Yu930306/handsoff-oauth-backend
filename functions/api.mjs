// HandsOff Shopify OAuth backend — Netlify Functions single-file build.
// (Adapted from the Cloudflare Worker build on 2026-12-11 after the
// Cloudflare dashboard login could not be completed by the browser agent;
// Netlify signs in with GitHub and needs no password card.)
//
// Deploy as a NEW Worker named "handsoff-oauth" so its URL is
// https://handsoff-oauth.jesusyhy.workers.dev — a clean domain with no
// "shopify" in it (Shopify's app-review config check rejects ANY app URL
// whose domain contains "shopify", including the OAuth redirect URL and
// webhook URIs, which is why the old handsoff-shopify-oauth Worker fails).
// (A Deno Deploy port was tried first on 2026-12-11; Deno closed new
// signups after joining Cloudflare, so the backend stays on Cloudflare.)
//
// Behavior is identical to the Worker version:
//   - /auth/start     wizard -> { authorizeUrl, state } (state single-use)
//   - /auth/callback  Shopify redirect -> code exchange -> one-time claim
//   - /auth/claim     wizard collects { accessToken, clientSecret } once
//   - /webhooks/*     HMAC-verified, acknowledged, nothing stored
//   - /health         { ok: true }
// The client secret is NEVER stored: it is read from the environment at
// claim time and passed through memory only. Access tokens are held at
// most 10 minutes, AES-GCM encrypted, deleted on first claim.
//
// Environment (Worker Settings -> Variables and Secrets — only TWO
// secrets, both set at deploy time):
//   SHOPIFY_CLIENT_ID      the app's public client id
//   SHOPIFY_CLIENT_SECRET  the app's client secret
// Optional, only while a secret rotation is in flight:
//   SHOPIFY_CLIENT_SECRET_PREVIOUS  the rotated-out secret. Callback
//     HMAC and session-token validation accept either secret while
//     this is set (Shopify keeps signing with the old secret for a
//     grace period after rotation). Unset = the single-secret
//     behavior, exactly as before.
// Plus one KV binding: OAUTH_STORE -> the existing namespace
// (id 0eecaade7a4849c195fd2f88b4044a99, reused from the old Worker).
// Two Worker-era variables are GONE by design:
//   - APP_REDIRECT_URI: derived from the request origin, so it always
//     matches the domain this code actually runs on.
//   - TOKEN_ENC_KEY: the AES key is derived from the client secret via
//     SHA-256 with a fixed domain-separation prefix.
// Storage: Cloudflare KV via the OAUTH_STORE binding (all TTL-bound).

// ===========================================================================
// shopify.js (ported unchanged)
// ===========================================================================

export const REQUIRED_SCOPES = [
  'read_products',
  'write_products',
  'read_orders',
  'read_customers',
  'write_customers',
  'read_inventory',
  'read_discounts',
  'write_discounts',
  'write_files',
];

export function normalizeShop(input) {
  if (typeof input !== 'string') return null;
  let s = input.trim().toLowerCase();
  s = s.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!/^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(s)) return null;
  return s;
}

export function buildAuthorizeUrl({ shop, clientId, redirectUri, scopes, state }) {
  const u = new URL(`https://${shop}/admin/oauth/authorize`);
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('scope', [...scopes].sort().join(','));
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('state', state);
  return u.toString();
}

export async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hmacSha256Base64(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  const bytes = new Uint8Array(sig);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function shopifyHmacMessage(query) {
  const entries = [...query.entries()].filter(([k]) => k !== 'hmac' && k !== 'signature');
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const esc = (v) => String(v).replace(/%/g, '%25').replace(/&/g, '%26');
  return entries.map(([k, v]) => `${esc(k)}=${esc(v)}`).join('&');
}

export async function validateShopifyCallbackHmac(query, clientSecret) {
  const hmac = query.get('hmac');
  if (!hmac) return false;
  const expected = await hmacSha256Hex(clientSecret, shopifyHmacMessage(query));
  return timingSafeEqual(expected, hmac);
}

export async function validateWebhookHmac(rawBody, hmacHeader, clientSecret) {
  if (!hmacHeader) return false;
  const expected = await hmacSha256Base64(clientSecret, rawBody);
  return timingSafeEqual(expected, hmacHeader);
}

function b64urlDecodeToBytes(str) {
  const bin = atob(String(str).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64ToB64url(s) {
  return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Shopify session tokens are HS256 JWTs signed with the app's client
// secret. Verify the signature, expiry, audience (= client id) and that
// the destination is a real *.myshopify.com shop. Returns { shop } or
// null. The secret is only ever read from the environment.
export async function verifySessionToken(token, clientSecret, clientId) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecodeToBytes(h)));
    payload = JSON.parse(new TextDecoder().decode(b64urlDecodeToBytes(p)));
  } catch {
    return null;
  }
  if (!header || header.alg !== 'HS256' || !payload || typeof payload !== 'object') return null;
  const expected = b64ToB64url(await hmacSha256Base64(clientSecret, `${h}.${p}`));
  const sigOk = timingSafeEqual(expected, s.replace(/=+$/, '')); if (!sigOk) return null;
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= now) return null;
  if (typeof payload.nbf === 'number' && payload.nbf > now + 10) return null;
  if (payload.aud !== clientId) return null;
  let shop = null;
  try {
    shop = normalizeShop(new URL(String(payload.dest ?? '')).hostname);
  } catch {
    return null;
  }
  if (!shop) return null;
  return { shop };
}

// Secret rotation: during Shopify's rotation grace period, callbacks
// and session tokens may still be signed with the rotated-out secret
// while the env already holds the new one. When
// SHOPIFY_CLIENT_SECRET_PREVIOUS is set, validation tries the primary
// secret first, then the previous one; when it is unset, behavior is
// exactly the single-secret behavior from before. The *Any helpers
// report only WHICH secret matched ('primary' / 'previous' / 'none')
// so handlers can log it — secret and token material is never logged.
export function clientSecretCandidates(env) {
  const out = [];
  if (env.SHOPIFY_CLIENT_SECRET) {
    out.push({ label: 'primary', secret: env.SHOPIFY_CLIENT_SECRET });
  }
  const prev = env.SHOPIFY_CLIENT_SECRET_PREVIOUS;
  if (prev && prev !== env.SHOPIFY_CLIENT_SECRET) {
    out.push({ label: 'previous', secret: prev });
  }
  return out;
}

export async function validateCallbackHmacAny(query, env) {
  for (const c of clientSecretCandidates(env)) {
    if (await validateShopifyCallbackHmac(query, c.secret)) return c.label;
  }
  return 'none';
}

export async function verifySessionTokenAny(token, env) {
  const clientId = requireEnv(env, 'SHOPIFY_CLIENT_ID');
  for (const c of clientSecretCandidates(env)) {
    const verified = await verifySessionToken(token, c.secret, clientId);
    if (verified) return { shop: verified.shop, matched: c.label };
  }
  return null;
}

async function postAccessToken(shop, body) {
  const res = await fetch(`https://${shop}/admin/oauth/access_token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text().catch(() => '');
  if (!res.ok) {
    throw new Error(`Shopify token endpoint ${res.status}: ${text.slice(0, 200)}`);
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('Shopify token endpoint returned non-JSON');
  }
  if (!data.access_token) throw new Error('Shopify token endpoint returned no access_token');
  return data;
}

export async function exchangeCode({ shop, clientId, clientSecret, code }) {
  // expiring: 1 — the Admin API no longer accepts non-expiring tokens
  // ("Non-expiring access tokens are no longer accepted for the Admin
  // API", hit during the 2026-12-14 E2E), so the install exchange must
  // produce an EXPIRING offline token. Shopify then also returns a
  // refresh token and expires_in; both are persisted (encrypted) in the
  // install record and getValidAccessToken() refreshes before use —
  // refresh_token grant first, Workflow 0's client_credentials grant as
  // the fallback. Older Shopify behavior may omit both fields; the
  // callers treat nulls as "legacy record" and still work.
  const data = await postAccessToken(shop, {
    client_id: clientId,
    client_secret: clientSecret,
    code,
    expiring: 1,
  });
  return {
    accessToken: data.access_token,
    scope: data.scope ?? '',
    refreshToken: typeof data.refresh_token === 'string' ? data.refresh_token : null,
    expiresInSec: Number(data.expires_in) > 0 ? Number(data.expires_in) : null,
  };
}

export function isValidWizardCallback(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:') return false;
    if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') return false;
    if (!u.pathname.startsWith('/api/shopify/oauth/callback')) return false;
    return true;
  } catch {
    return false;
  }
}

// ===========================================================================
// claims.js (ported; KV calls go through the Deno KV adapter below)
// ===========================================================================

export const CLAIM_TTL_SEC = 600;
export const STATE_TTL_SEC = 600;

// Alphabet has 63 symbols; rejection-sample bytes < 252 so byte % 63 is
// unbiased and never indexes past the end (the Worker-era "undefined"
// bug, fixed 2026-12-11, must never come back).
export function randomToken(bytes = 18) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_';
  let out = '';
  while (out.length < bytes) {
    const b = new Uint8Array(bytes);
    crypto.getRandomValues(b);
    for (const x of b) {
      if (x < 252 && out.length < bytes) out += alphabet[x % 63];
    }
  }
  return out;
}

export function formatClaimForDisplay(claim) {
  return String(claim).replace(/(.{4})/g, '$1-').replace(/-$/, '');
}

export function normalizeClaimInput(input) {
  return String(input ?? '').trim().replace(/[-\s]/g, '');
}

function b64encode(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function b64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getEncKey(base64Key) {
  const raw = b64decode(base64Key);
  if (raw.length !== 32) throw new Error('TOKEN_ENC_KEY must be base64 of 32 bytes');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function encryptToken(base64Key, plaintext) {
  const key = await getEncKey(base64Key);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  return { iv: b64encode(iv), ct: b64encode(new Uint8Array(ct)) };
}

export async function decryptToken(base64Key, { iv, ct }) {
  const key = await getEncKey(base64Key);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(iv) },
    key,
    b64decode(ct),
  );
  return new TextDecoder().decode(pt);
}

export async function saveState(kv, { shop, wizardCallback }) {
  const state = randomToken(24);
  await kv.put(
    `state:${state}`,
    JSON.stringify({ shop, wizardCallback, createdAt: Date.now() }),
    { expirationTtl: STATE_TTL_SEC },
  );
  return state;
}

export async function consumeState(kv, state) {
  if (!state) return null;
  const raw = await kv.get(`state:${state}`);
  if (!raw) return null;
  await kv.delete(`state:${state}`);
  let rec;
  try {
    rec = JSON.parse(raw);
  } catch {
    return null;
  }
  if (Date.now() - rec.createdAt > STATE_TTL_SEC * 1000) return null;
  return rec;
}

export async function saveClaim(kv, encKeyB64, { shop, accessToken, scope }) {
  const claim = `hf_${randomToken()}`;
  const enc = await encryptToken(encKeyB64, accessToken);
  await kv.put(
    `claim:${claim}`,
    JSON.stringify({ shop, enc, scope, createdAt: Date.now() }),
    { expirationTtl: CLAIM_TTL_SEC },
  );
  return claim;
}

export async function claimOnce(kv, encKeyB64, claim, shop) {
  if (!claim || !shop) return null;
  const raw = await kv.get(`claim:${claim}`);
  if (!raw) return null;
  await kv.delete(`claim:${claim}`);
  let rec;
  try {
    rec = JSON.parse(raw);
  } catch {
    return null;
  }
  if (rec.shop !== shop) return null;
  if (Date.now() - rec.createdAt > CLAIM_TTL_SEC * 1000) return null;
  let accessToken;
  try {
    accessToken = await decryptToken(encKeyB64, rec.enc);
  } catch {
    return null;
  }
  return { accessToken, scope: rec.scope ?? '' };
}

export async function saveInstallRecord(
  kv,
  encKeyB64,
  { shop, accessToken, scope, refreshToken = null, expiresInSec = null, installedAt = null },
) {
  const enc = await encryptToken(encKeyB64, accessToken);
  const encRefresh = refreshToken ? await encryptToken(encKeyB64, refreshToken) : null;
  const now = Date.now();
  await kv.put(
    `install:${shop}`,
    JSON.stringify({
      shop,
      enc,
      encRefresh,
      scope,
      installedAt: installedAt ?? now,
      tokenObtainedAt: now,
      tokenExpiresAt: expiresInSec ? now + expiresInSec * 1000 : null,
    }),
  );
  // Stage-2 scheduler: the KV has no list operation, so keep an
  // explicit index of installed shops for /internal/tick to walk.
  try {
    const rawIndex = await kv.get('shops:index');
    const index = rawIndex ? JSON.parse(rawIndex) : [];
    if (Array.isArray(index) && !index.includes(shop)) {
      index.push(shop);
      await kv.put('shops:index', JSON.stringify(index));
    }
  } catch {
    // Index maintenance must never break an install.
  }
}

// Read an install record back (the appstore install flow's only token
// consumer is the cloud execution engine below). Returns decrypted
// tokens or null when the shop never installed / the record is broken.
// Records written before 2026-12-23 have no encRefresh/tokenExpiresAt;
// those come back as null and getValidAccessToken() treats them as
// "freshness unknown" and refreshes via the token grants.
export async function loadInstallRecord(kv, encKeyB64, shop) {
  const raw = await kv.get(`install:${shop}`);
  if (!raw) return null;
  let rec;
  try {
    rec = JSON.parse(raw);
  } catch {
    return null;
  }
  let accessToken;
  try {
    accessToken = await decryptToken(encKeyB64, rec.enc);
  } catch {
    return null;
  }
  let refreshToken = null;
  if (rec.encRefresh) {
    try {
      refreshToken = await decryptToken(encKeyB64, rec.encRefresh);
    } catch {
      refreshToken = null;
    }
  }
  return {
    shop,
    accessToken,
    refreshToken,
    scope: rec.scope ?? '',
    installedAt: rec.installedAt ?? 0,
    tokenExpiresAt: typeof rec.tokenExpiresAt === 'number' ? rec.tokenExpiresAt : null,
  };
}

export async function hasInstallRecord(kv, shop) {
  const raw = await kv.get(`install:${shop}`);
  return !!raw;
}

export async function checkRateLimit(kv, key, limit, windowSec) {
  const k = `rl:${key}`;
  const cur = Number((await kv.get(k)) ?? '0');
  if (cur >= limit) return false;
  await kv.put(k, String(cur + 1), { expirationTtl: windowSec });
  return true;
}

// ===========================================================================
// index.js (ported; env + redirect derivation are the only changes)
// ===========================================================================

const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8' };

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}

function requireEnv(env, name) {
  const v = env[name];
  if (!v) throw new Error(`missing env ${name}`);
  return v;
}

// AES key for claim envelopes, derived from the client secret so the
// deployment needs no third secret. Domain-separated, one-way.
let _encKeyB64 = null;
async function encKeyB64(env) {
  if (_encKeyB64) return _encKeyB64;
  const secret = requireEnv(env, 'SHOPIFY_CLIENT_SECRET');
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`handsoff-token-enc:v1:${secret}`),
  );
  _encKeyB64 = b64encode(new Uint8Array(digest));
  return _encKeyB64;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function callbackSuccessPage({ redirectUrl, claim, shop }) {
  const safeUrl = escapeHtml(redirectUrl);
  const safeClaim = escapeHtml(formatClaimForDisplay(claim));
  const safeShop = escapeHtml(shop);
  return new Response(
    `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">` +
      `<meta http-equiv="refresh" content="2;url=${safeUrl}">` +
      `<title>Shopify 已授权</title>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#222}code{display:block;background:#f4f4f4;border:1px solid #ddd;border-radius:8px;padding:14px;font-size:18px;letter-spacing:1px;word-break:break-all;margin:12px 0}h1{font-size:22px}</style>` +
      `</head><body><h1>Shopify 已授权 ✓</h1>` +
      `<p>店铺 <b>${safeShop}</b> 已授权给 HandsOff 安装向导，正在跳回向导……</p>` +
      `<p>如果没有自动跳转，把下面这个授权码复制到向导的「粘贴授权码」里：</p>` +
      `<code>${safeClaim}</code>` +
      `<p>授权码 10 分钟内有效，只能用一次。</p>` +
      `<script>setTimeout(function(){location.href=${JSON.stringify(redirectUrl)};},1500);</script>` +
      `</body></html>`,
    { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
  );
}

function callbackErrorPage(reason) {
  return new Response(
    `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>授权失败</title>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#222}h1{font-size:22px}</style>` +
      `</head><body><h1>授权没完成</h1><p>${escapeHtml(reason)}</p>` +
      `<p>回到安装向导，重新点「授权 Shopify」再试一次。</p>` +
      `</body></html>`,
    { status: 400, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
  );
}

async function handleAuthStart(request, env, origin) {
  const store = env.OAUTH_STORE;
  const body = await readJson(request);
  if (!body || typeof body !== 'object') {
    return json({ ok: false, code: 'BAD_REQUEST', reason: '需要 JSON 请求体。' }, 400);
  }
  const shop = normalizeShop(body.shop);
  if (!shop) {
    return json({ ok: false, code: 'BAD_SHOP', reason: '店铺域名要是 xxx.myshopify.com 这种格式。' }, 400);
  }
  const wizardCallback = String(body.wizardCallback ?? '');
  if (!isValidWizardCallback(wizardCallback)) {
    return json(
      { ok: false, code: 'BAD_CALLBACK', reason: '向导回跳地址不合法（只允许本机 localhost 回调）。' },
      400,
    );
  }
  if (!(await checkRateLimit(store, `start:${shop}`, 20, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED', reason: '这个店铺短时间内发起授权太多次，稍后再试。' }, 429);
  }
  const state = await saveState(store, { shop, wizardCallback });
  const authorizeUrl = buildAuthorizeUrl({
    shop,
    clientId: requireEnv(env, 'SHOPIFY_CLIENT_ID'),
    redirectUri: `${origin}/auth/callback`,
    scopes: REQUIRED_SCOPES,
    state,
  });
  return json({ ok: true, authorizeUrl, state, expiresInSec: CLAIM_TTL_SEC });
}

async function handleAuthInstall(request, env, origin) {
  const store = env.OAUTH_STORE;
  const url = new URL(request.url);
  const shop = normalizeShop(url.searchParams.get('shop'));
  // Genuine embedded opens from Shopify admin always carry embedded=1
  // (first loads also carry an id_token). Serve the App Bridge page for
  // those; every other hit keeps the OAuth gateway behavior below. A
  // bare `host` param is NOT enough: Shopify's pre-install grant flow
  // also lands here with shop+host and must still 302 to authorize.
  if (shop && (url.searchParams.get('embedded') === '1' || url.searchParams.get('id_token'))) {
    return embeddedAppPage({ shop, clientId: requireEnv(env, 'SHOPIFY_CLIENT_ID') });
  }
  if (!shop) {
    return new Response(
      '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>HandsOff</title></head>' +
        '<body style="font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#222">' +
        '<h1>HandsOff</h1><p>Open HandsOff from your Shopify admin to finish setup and manage your store automations.</p></body></html>',
      { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
    );
  }
  if (!(await checkRateLimit(store, `install:${shop}`, 30, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED', reason: 'Too many install attempts for this shop. Try again later.' }, 429);
  }
  if (await hasInstallRecord(store, shop)) {
    const done = new URL('/auth/done', origin);
    done.searchParams.set('shop', shop);
    return new Response(null, { status: 302, headers: { Location: done.toString() } });
  }
  const state = await saveState(store, { shop, wizardCallback: 'appstore' });
  const authorizeUrl = buildAuthorizeUrl({
    shop,
    clientId: requireEnv(env, 'SHOPIFY_CLIENT_ID'),
    redirectUri: `${origin}/auth/callback`,
    scopes: REQUIRED_SCOPES,
    state,
  });
  return new Response(null, { status: 302, headers: { Location: authorizeUrl } });
}

// Embedded app page (rewritten 2026-12-13 for the app-review fixes).
// First load is built to survive the reviewer's path — a brand-new
// development store, Install app clicked, app opened for the first time:
//   * the landing state is always a "Connecting to your store…" loading
//     view; the app UI and the error view are both hidden until the
//     first session check resolves;
//   * token acquisition waits for App Bridge to finish initializing
//     (polls up to 8s) and every async step has a timeout, so a slow
//     bridge or a cold function can no longer strand the first load;
//   * a failed first check retries automatically with backoff (4
//     attempts) before the error view is shown, and the error view's
//     button re-runs the whole boot sequence;
//   * once connected, the page IS the app: store setup and automation
//     management (view / create / edit / enable / disable) all happen
//     here, backed by /api/app/* with the session token. Nothing in
//     the page sends the merchant anywhere else to finish setup.
// The first successful check still asks the backend to run a token
// exchange at Shopify's own endpoint (X-HandsOff-Exchange), so the
// session-token authentication flow is exercised end to end, and a
// quiet re-check runs every 30 seconds while the page stays open.
// Session resilience (2026-12-25, after a live walkthrough found the
// page silently dead ~5-7 minutes in): session tokens are short-lived
// JWTs and the server rejects an expired one with a bare 401
// ({code:'BAD_TOKEN'}, no reason field). The old api() made exactly one
// attempt and act() only surfaced errors that carried a reason, then
// re-rendered the unchanged state — a click on a stale session changed
// literally nothing on screen. Now every API call goes through
// fetchSession(): a 401 (or a missing token) is retried ONCE with a
// freshly fetched bridge token; if the retry also fails, the action
// shows a session-expired message and restoreSession() re-checks the
// session and reloads state (label shows "Reconnecting…" meanwhile,
// back to "Session active" on success), falling back to the error view
// with its Try again button. The 30-second keepalive uses the same
// restore path instead of only relabelling, and only hard-reloads
// after three consecutive failed restores.
function embeddedAppPage({ shop, clientId }) {
  const safeShop = escapeHtml(shop);
  const safeKey = escapeHtml(clientId);
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<meta name="shopify-api-key" content="${safeKey}">` +
      `<title>HandsOff</title>` +
      `<script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#222}h1{font-size:24px}h2{font-size:18px;margin:0 0 8px}h3{font-size:15px;margin:20px 0 8px}.muted{color:#666}.small{font-size:13px}.card{border:1px solid #ddd;border-radius:12px;padding:20px;margin:20px 0}label{display:block;margin:12px 0 4px;font-weight:600}input,select,textarea{font:inherit;width:100%;box-sizing:border-box;padding:8px;border:1px solid #bbb;border-radius:8px}button{font:inherit;padding:8px 16px;border:1px solid #888;border-radius:8px;background:#fff;cursor:pointer}button.primary{background:#111;color:#fff;border-color:#111}.row{border-top:1px solid #eee;padding:14px 0}.row:first-of-type{border-top:none}.row-head{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}.row-title{font-weight:600}.pill{display:inline-block;font-size:12px;padding:2px 8px;border-radius:999px;border:1px solid #999;margin-left:8px}.pill.on{background:#e6f4ea;border-color:#34a853}.actions{display:flex;gap:8px;flex:none}.editor{margin-top:12px;background:#fafafa;border:1px solid #eee;border-radius:8px;padding:12px}.ok{color:#137333}.warn{color:#b3261e}</style>` +
      `</head><body>` +
      `<div id="view-loading"><h1>HandsOff</h1><p>Connecting to your store…</p><p class="muted">This usually takes a few seconds.</p></div>` +
      `<div id="view-error" hidden><h1>HandsOff</h1><p>We could not verify your Shopify session yet.</p><p class="muted">Open HandsOff from the Apps menu in your Shopify admin, or try again here.</p><p><button id="retry" type="button">Try again</button></p></div>` +
      `<div id="view-app" hidden>` +
      `<h1>HandsOff</h1><p class="muted">Connected to <b>${safeShop}</b> · <span class="ok">●</span> <span id="conn-label">Session active</span></p>` +
      `<section class="card"><h2>Store setup</h2><p class="muted" id="setup-hint"></p>` +
      `<form id="setup-form">` +
      `<label for="f-email">Notification email</label><input id="f-email" type="email" autocomplete="email" placeholder="you@yourstore.com">` +
      `<label for="f-provider">AI writing provider</label><select id="f-provider"><option value="templates">Built-in templates (no AI key needed)</option><option value="claude">Claude</option><option value="gemini">Gemini</option></select>` +
      `<label for="f-category">Product category</label><input id="f-category" type="text" maxlength="60" placeholder="e.g. Menswear">` +
      `<label for="f-lang">Content language</label><select id="f-lang"></select>` +
      `<p><button class="primary" type="submit">Save setup</button> <span id="setup-saved" class="muted"></span></p></form></section>` +
      `<section class="card"><h2>Automations</h2><p class="muted">Turn automations on or off and adjust how they run. Changes save to your store right away.</p><p id="auto-msg" class="small warn"></p><div id="auto-list"></div>` +
      `<h3>Add your own automation</h3><form id="create-form">` +
      `<label for="c-name">Name</label><input id="c-name" type="text" maxlength="80" required>` +
      `<label for="c-desc">What it does</label><input id="c-desc" type="text" maxlength="300">` +
      `<label for="c-schedule">Runs</label><select id="c-schedule"></select>` +
      `<p><button type="submit">Add automation</button> <span id="create-saved" class="muted"></span></p></form></section>` +
      `</div>` +
      `<script>(function(){` +
      `var LANGS=[['en','English'],['zh','中文'],['es','Español'],['fr','Français'],['de','Deutsch'],['ja','日本語'],['ko','한국어'],['pt','Português'],['it','Italiano'],['nl','Nederlands']];` +
      `var CUSTOM_SCHEDULES=['On event','Every 12 hours','Daily','Weekly on Monday','Weekly on Friday'];` +
      `var CONFIG_GROUPS={` +
      `'G':{title:'Supplier and stock settings',fields:[{k:'supplierEmail',l:'Supplier email',t:'email',ph:'supplier@example.com'},{k:'supplierName',l:'Supplier name',t:'text',ph:'e.g. Guangzhou Knit Co.'},{k:'lowStockCount',l:'Low stock threshold (units)',t:'number',ph:'Default 10'}]},` +
      `'H':{title:'Report settings',fields:[{k:'storeName',l:'Store name (shown in report emails)',t:'text',ph:'Your store name'}]},` +
      `'L':{title:'Retention settings',fields:[{k:'storeName',l:'Store name (shown in emails)',t:'text',ph:'Your store name'},{k:'offerText',l:'Comeback offer text (optional)',t:'text',ph:'Leave empty for no offer'}]},` +
      `'F':{title:'Review request settings',fields:[{k:'reviewFormUrl',l:'Review form link',t:'text',ph:'REPLACE-WITH-YOUR-REVIEW-FORM-URL'},{k:'reviewAfterDeliveryDays',l:'Ask for a review after delivery (days)',t:'number',ph:'Default 7'},{k:'reviewDays',l:'No delivery date: days after the order',t:'number',ph:'Default 14'},{k:'reviewReminderDays',l:'Send the reminder after (days)',t:'number',ph:'Default 4'}]},` +
      `'K':{title:'Acquisition settings',note:'The discount code, percent and days below are shared with Abandoned Cart Recovery.',fields:[{k:'featuredProductId',l:'Featured product ID',t:'text',ph:'15527664091443'},{k:'discountCode',l:'Discount code',t:'text',ph:'WELCOME10'},{k:'discountPercent',l:'Discount percent (%) — required',t:'number',ph:'e.g. 10'},{k:'discountDays',l:'Discount length (days)',t:'number',ph:'Default 7'}]},` +
      `'E':{title:'Discount for the follow-up email (optional)',note:'These discount settings are shared with Weekly Acquisition Loop.',fields:[{k:'discountCode',l:'Discount code',t:'text',ph:'WELCOME10'},{k:'discountPercent',l:'Discount percent (%)',t:'number',ph:'e.g. 10'},{k:'discountDays',l:'Discount length (days)',t:'number',ph:'Default 7'},{k:'discountInSecondEmail',l:'Include the discount in the day-2 email',t:'checkbox'}]},` +
      `'C':{title:'Support policy texts',note:'Replies are drafted and checked against these texts.',fields:[{k:'policyShipping',l:'Shipping policy',t:'textarea'},{k:'policyReturns',l:'Returns policy',t:'textarea'},{k:'policyRefund',l:'Refund policy',t:'textarea'},{k:'policyTone',l:'Reply tone',t:'textarea'},{k:'policyEscalation',l:'Escalation rules',t:'textarea'},{k:'policySizeGuide',l:'Size guide',t:'textarea'}]}};` +
      `var state=null;var bgFails=0;var restoring=false;` +
      `function $(id){return document.getElementById(id);}` +
      `function sleep(ms){return new Promise(function(r){setTimeout(r,ms);});}` +
      `function withTimeout(p,ms){return Promise.race([p,new Promise(function(_,rej){setTimeout(function(){rej(new Error('timeout'));},ms);})]);}` +
      `async function bridgeToken(){var deadline=Date.now()+8000;while(Date.now()<deadline){try{if(window.shopify){if(typeof window.shopify.idToken==='function'){var t=await withTimeout(window.shopify.idToken(),5000);if(t)return t;}if(typeof window.shopify.id_token==='function'){var t2=await withTimeout(window.shopify.id_token(),5000);if(t2)return t2;}}}catch(e){}await sleep(200);}return null;}` +
      `async function getToken(allowUrl){var t=await bridgeToken();if(t)return t;if(allowUrl){try{return new URLSearchParams(location.search).get('id_token');}catch(e){}}return null;}` +
      `async function fetchSession(path,makeInit,timeoutMs,allowUrl){var lastErr=null;for(var attempt=0;attempt<2;attempt++){var token=await getToken(allowUrl);if(!token){lastErr=new Error('no token');lastErr.sessionExpired=true;if(attempt===0)await sleep(600);continue;}var res=await withTimeout(fetch(path,makeInit(token)),timeoutMs);if(res.status===401&&attempt===0){await sleep(600);continue;}return res;}throw lastErr||new Error('no token');}` +
      `async function api(path,opts,allowUrl){opts=opts||{};var res=await fetchSession(path,function(token){var headers={Authorization:'Bearer '+token};if(opts.exchange)headers['X-HandsOff-Exchange']='1';var init={method:opts.method||'GET',headers:headers};if(opts.body){headers['Content-Type']='application/json';init.body=JSON.stringify(opts.body);}return init;},12000,allowUrl);if(!res.ok){var err=new Error('http '+res.status);if(res.status===401)err.sessionExpired=true;try{err.data=await res.json();}catch(_){}throw err;}return res.json();}` +
      `function isSessionErr(e){return !!(e&&(e.sessionExpired||e.message==='no token'||(e.data&&(e.data.code==='BAD_TOKEN'||e.data.code==='NO_TOKEN'))));}` +
      `async function restoreSession(){if(restoring)return false;restoring=true;$('conn-label').textContent='Reconnecting…';try{await api('/auth/session-check',{},true);var s=await api('/api/app/state',{},true);render(s,true);$('conn-label').textContent='Session active';bgFails=0;restoring=false;return true;}catch(e){restoring=false;return false;}}` +
      `function showAutoMsg(text){var m=$('auto-msg');if(m)m.textContent=text||'';}` +
      `function show(id){var views=['view-loading','view-error','view-app'];for(var i=0;i<views.length;i++)$(views[i]).hidden=views[i]!==id;}` +
      `function fillSelect(sel,values,current){sel.innerHTML='';values.forEach(function(v){var val=Array.isArray(v)?v[0]:v;var lab=Array.isArray(v)?v[1]:v;var o=document.createElement('option');o.value=val;o.textContent=lab;if(val===current)o.selected=true;sel.appendChild(o);});}` +
      `function editorKeyOf(el){var key=null;function walk(n){if(!n||key)return;if(n.id){var id=String(n.id);if(id.indexOf('cfg-')===0)key=id.slice(4,id.lastIndexOf('-'));else if(id.indexOf('e-schedule-')===0)key=id.slice(11);else if(id.indexOf('e-notes-')===0)key=id.slice(8);else if(id.indexOf('e-name-')===0)key=id.slice(7);else if(id.indexOf('e-desc-')===0)key=id.slice(7);}if(key)return;var ch=n.children||[];for(var i=0;i<ch.length;i++)walk(ch[i]);}walk(el);return key;}` +
      `function snapshotForm(){var snap={v:{},opens:[]};function grab(n){if(!n)return;if((n.tagName==='INPUT'||n.tagName==='SELECT'||n.tagName==='TEXTAREA')&&n.id&&n.type!=='file')snap.v[n.id]={val:n.value,chk:n.checked};var ch=n.children||[];for(var i=0;i<ch.length;i++)grab(ch[i]);}var list=$('auto-list');if(list){for(var r=0;r<list.children.length;r++){var row=list.children[r];for(var j=1;j<row.children.length;j++){var ed=row.children[j];if(!ed)continue;if(ed.className==='editor'&&!ed.hidden){var key=editorKeyOf(ed);if(key&&snap.opens.indexOf(key)<0)snap.opens.push(key);}grab(ed);}}}['f-email','f-provider','f-category','f-lang','c-name','c-desc','c-schedule'].forEach(function(id){var el=$(id);if(el)snap.v[id]={val:el.value,chk:el.checked};});return snap;}` +
      `function restoreForm(snap){if(!snap)return;Object.keys(snap.v).forEach(function(id){var el=$(id);if(!el)return;if(el.type==='checkbox')el.checked=!!snap.v[id].chk;else el.value=snap.v[id].val;});var opens=snap.opens||(snap.open?[snap.open]:[]);if(opens.length){var list=$('auto-list');if(list){for(var r=0;r<list.children.length;r++){var row=list.children[r];for(var j=1;j<row.children.length;j++){var ed=row.children[j];if(ed&&ed.className==='editor'&&opens.indexOf(editorKeyOf(ed))>=0)ed.hidden=false;}}}}}` +
      `function render(s,preserve){var snap=preserve?snapshotForm():null;state=s;var su=s.setup;$('f-email').value=su.notifyEmail||'';$('f-provider').value=su.aiProvider||'templates';$('f-category').value=su.category||'';fillSelect($('f-lang'),LANGS,su.contentLanguage||'en');$('setup-hint').textContent=su.complete?'Your setup is saved. You can change it any time.':'Finish these four settings so your automations know where to send results and how to write.';var list=$('auto-list');list.innerHTML='';s.automations.forEach(function(a){list.appendChild(autoRow(a));});if(snap)restoreForm(snap);}` +
      `function autoRow(a){var row=document.createElement('div');row.className='row';var head=document.createElement('div');head.className='row-head';var main=document.createElement('div');var title=document.createElement('div');title.className='row-title';title.textContent=a.name;var pill=document.createElement('span');pill.className='pill'+(a.enabled?' on':'');pill.textContent=a.enabled?'On':'Off';title.appendChild(pill);main.appendChild(title);var desc=document.createElement('div');desc.className='muted';desc.textContent=a.desc||'';main.appendChild(desc);var meta=document.createElement('div');meta.className='muted small';meta.textContent=a.kind==='event'?'Runs automatically when the event happens':'Runs: '+a.schedule;if(a.notes)meta.textContent+=' · '+a.notes;main.appendChild(meta);if(a.configMissing&&a.configMissing.length){var warn=document.createElement('div');warn.className='small warn';warn.textContent='Needs setup first: a discount percent. Open Edit to set it — this automation cannot be turned on until then.';main.appendChild(warn);}head.appendChild(main);var actions=document.createElement('div');actions.className='actions';var tog=document.createElement('button');tog.type='button';tog.textContent=a.enabled?'Turn off':'Turn on';tog.addEventListener('click',function(){act({action:'toggle',id:a.id,enabled:!a.enabled});});actions.appendChild(tog);var ed=document.createElement('button');ed.type='button';ed.textContent='Edit';actions.appendChild(ed);head.appendChild(actions);row.appendChild(head);var editor=document.createElement('div');editor.className='editor';editor.hidden=true;ed.addEventListener('click',function(){editor.hidden=!editor.hidden;});buildEditor(editor,a);row.appendChild(editor);if(a.builtin&&a.id==='B'){row.appendChild(buildBPanel(a));}return row;}` +
      `function buildBPanel(a){var panel=document.createElement('div');panel.className='editor';var h=document.createElement('div');h.className='row-title';h.textContent='Create a listing from photos';panel.appendChild(h);var hint=document.createElement('div');hint.className='muted small';hint.textContent='Fill in the product facts, attach 1-12 photos, and HandsOff creates the product in your store with title, description, tags and price.';panel.appendChild(hint);function field(label,id,type,ph){var lb=document.createElement('label');lb.textContent=label;panel.appendChild(lb);var inp=document.createElement('input');inp.type=type;inp.id=id;if(ph)inp.placeholder=ph;panel.appendChild(inp);return inp;}var tIn=field('Product title','b-title','text','e.g. Ceramic Mug');var pIn=field('Price (USD)','b-price','number','e.g. 19.99');var tagIn=field('Tags (comma separated)','b-tags','text','e.g. mug, ceramic, gift');var sIn=field('Selling scenario','b-scenario','text','e.g. Everyday home use');var dIn=field('Description (optional)','b-desc','text','');var mIn=field('Material (optional)','b-material','text','');var lb2=document.createElement('label');lb2.textContent='Photos';panel.appendChild(lb2);var fIn=document.createElement('input');fIn.type='file';fIn.id='b-files';fIn.accept='image/*';fIn.multiple=true;panel.appendChild(fIn);var btn=document.createElement('button');btn.type='button';btn.className='primary';btn.textContent='Create listing';btn.style.marginTop='12px';panel.appendChild(btn);var out=document.createElement('div');out.className='small';out.style.marginTop='8px';panel.appendChild(out);btn.addEventListener('click',async function(){var files=fIn.files;var title=tIn.value.trim();var tags=tagIn.value.split(',').map(function(x){return x.trim();}).filter(function(x){return x;});var scenario=sIn.value.trim();if(!a.enabled){out.textContent='Turn B on first, then create the listing.';return;}if(!title||!scenario||!tags.length){out.textContent='Title, tags and scenario are required.';return;}if(!files||!files.length){out.textContent='Add at least one photo.';return;}btn.disabled=true;out.textContent='Creating the listing - this can take up to a minute...';try{var images=[];for(var i=0;i<files.length;i++){var f=files[i];var dataUrl=await new Promise(function(res,rej){var r=new FileReader();r.onload=function(){res(r.result);};r.onerror=rej;r.readAsDataURL(f);});var b64=String(dataUrl).split(',')[1]||'';images.push({filename:f.name,contentType:f.type||'image/jpeg',data:b64});}var body={title:title,price:pIn.value?Number(pIn.value):null,tags:tags,scenario:scenario,description:dIn.value.trim()||null,material:mIn.value.trim()||null,images:images};var res=await fetchSession('/api/app/listing-ingest',function(tk){return {method:'POST',headers:{Authorization:'Bearer '+tk,'Content-Type':'application/json'},body:JSON.stringify(body)};},90000,false);var j=null;try{j=await res.json();}catch(_){}if(res.status===401){out.textContent='Your session expired — reconnecting…';var okB=await restoreSession();out.textContent=okB?'Reconnected — please create the listing again.':'Could not reconnect. Reopen HandsOff from your Apps menu.';}else if(j&&j.status==='success'){out.textContent='Done - the product was created in your store. Title: '+(j.title||title)+' - Price: '+(j.price!=null?j.price:'')+' - Images: '+(j.image_count!=null?j.image_count:images.length);}else if(j){out.textContent='Not created ('+(j.failure_stage||'error')+'): '+(j.failure_reason||'unknown error');}else{out.textContent='The server returned no result (HTTP '+res.status+'). Check your notification email for a failure alert.';}}catch(e){out.textContent='Failed: '+(e&&e.message?e.message:String(e));}btn.disabled=false;});return panel;}` +
      `function buildEditor(editor,a){if(!a.builtin){var nl=document.createElement('label');nl.textContent='Name';var ni=document.createElement('input');ni.type='text';ni.maxLength=80;ni.value=a.name;ni.id='e-name-'+a.id;editor.appendChild(nl);editor.appendChild(ni);var dl=document.createElement('label');dl.textContent='What it does';var di=document.createElement('input');di.type='text';di.maxLength=300;di.value=a.desc||'';di.id='e-desc-'+a.id;editor.appendChild(dl);editor.appendChild(di);}` +
      `if(a.schedules&&a.schedules.length){var sl=document.createElement('label');sl.textContent='Runs';var ss=document.createElement('select');ss.id='e-schedule-'+a.id;fillSelect(ss,a.schedules,a.schedule);editor.appendChild(sl);editor.appendChild(ss);}` +
      `if(a.builtin&&(a.id==='C'||a.id==='D')){var mn=document.createElement('div');mn.className='small';if(a.inboundEmail){var mh=document.createElement('div');mh.className='row-title';mh.textContent='How customer email reaches this automation';mn.appendChild(mh);var ma=document.createElement('div');ma.style.fontWeight='600';ma.style.margin='4px 0';ma.textContent=a.inboundEmail;mn.appendChild(ma);var mt=document.createElement('div');mt.className='muted';mt.textContent=a.id==='C'?'Forward mail from your support inbox to this address, or use it as your public support address. Customer emails sent here are triaged automatically, and a draft reply is sent to your notification email for approval. Nothing is sent to customers without you.':'Forward mail from your support inbox to this address, or use it as your public support address. Customer emails sent here are checked against the order in Shopify, and a draft reply is sent to your notification email for approval. Nothing is sent to customers without you.';mn.appendChild(mt);}else{mn.className='muted small';mn.textContent='Email receiving is not switched on for this app yet, so this automation cannot pick up customer email.';}editor.appendChild(mn);}` +
      `if(a.builtin&&CONFIG_GROUPS[a.id]){var grp=CONFIG_GROUPS[a.id];var gh=document.createElement('div');gh.className='row-title';gh.style.marginTop='16px';gh.textContent=grp.title;editor.appendChild(gh);if(grp.note){var gn=document.createElement('div');gn.className='muted small';gn.textContent=grp.note;editor.appendChild(gn);}grp.fields.forEach(function(f){var lb=document.createElement('label');lb.textContent=f.l;editor.appendChild(lb);var inp;if(f.t==='textarea'){inp=document.createElement('textarea');inp.rows=3;}else if(f.t==='checkbox'){inp=document.createElement('input');inp.type='checkbox';inp.style.width='auto';}else{inp=document.createElement('input');inp.type=f.t==='number'?'number':'text';if(f.ph)inp.placeholder=f.ph;}inp.id='cfg-'+a.id+'-'+f.k;var cur=state&&state.setup&&state.setup.config?state.setup.config[f.k]:null;if(f.t==='checkbox')inp.checked=cur===true;else inp.value=(cur===null||cur===undefined)?'':cur;editor.appendChild(inp);});if(a.configMissing&&a.configMissing.length){var kw=document.createElement('div');kw.className='small warn';kw.textContent='Discount percent is required: until it is set above, this automation cannot be turned on.';editor.appendChild(kw);}}` +
      `var tl=document.createElement('label');tl.textContent='Notes';var ti=document.createElement('input');ti.type='text';ti.maxLength=500;ti.value=a.notes||'';ti.id='e-notes-'+a.id;editor.appendChild(tl);editor.appendChild(ti);` +
      `var p=document.createElement('p');var save=document.createElement('button');save.type='button';save.className='primary';save.textContent='Save changes';save.addEventListener('click',async function(){if(a.builtin&&CONFIG_GROUPS[a.id]){var sb={};CONFIG_GROUPS[a.id].fields.forEach(function(f){var el=$('cfg-'+a.id+'-'+f.k);if(!el)return;sb[f.k]=f.t==='checkbox'?el.checked:el.value;});try{var sc=await api('/api/app/setup',{method:'POST',body:sb},false);state=sc;}catch(e){if(isSessionErr(e)){showAutoMsg('Your session expired — reconnecting…');var okE=await restoreSession();if(okE){showAutoMsg('Reconnected. Your last change was not saved — please try again.');}else{show('view-error');}return;}showAutoMsg(e&&e.data&&e.data.reason?e.data.reason:'Could not save these settings. Check the values and try again.');return;}}var body={action:'update',id:a.id};var se=$('e-schedule-'+a.id);if(se)body.schedule=se.value;var ne=$('e-notes-'+a.id);if(ne)body.notes=ne.value;if(!a.builtin){var nm=$('e-name-'+a.id);if(nm)body.name=nm.value;var ds=$('e-desc-'+a.id);if(ds)body.desc=ds.value;}act(body);});p.appendChild(save);` +
      `if(!a.builtin){var del=document.createElement('button');del.type='button';del.textContent='Delete';del.addEventListener('click',function(){if(window.confirm('Delete this automation?'))act({action:'delete',id:a.id});});p.appendChild(del);}` +
      `editor.appendChild(p);}` +
      `async function act(body){try{var s=await api('/api/app/automations',{method:'POST',body:body},false);showAutoMsg('');render(s,true);}catch(e){if(isSessionErr(e)){showAutoMsg('Your session expired — reconnecting…');var okA=await restoreSession();if(okA){showAutoMsg('Reconnected. Your last change was not saved — please try again.');}else{show('view-error');}return;}if(e&&e.data&&e.data.reason)showAutoMsg(e.data.reason);else showAutoMsg('That change could not be saved. Trying to refresh…');try{var s2=await api('/api/app/state',{},false);render(s2,true);}catch(e2){var okR=isSessionErr(e2)?await restoreSession():false;if(!okR)show('view-error');}}}` +
      `async function boot(){show('view-loading');var delays=[0,1500,3000,5000];for(var i=0;i<delays.length;i++){if(delays[i])await sleep(delays[i]);try{await api('/auth/session-check',{exchange:i===0},true);var s=await api('/api/app/state',{},true);render(s);show('view-app');bgFails=0;return;}catch(e){}}show('view-error');}` +
      `$('retry').addEventListener('click',function(){boot();});` +
      `$('setup-form').addEventListener('submit',async function(ev){ev.preventDefault();try{var s=await api('/api/app/setup',{method:'POST',body:{notifyEmail:$('f-email').value,aiProvider:$('f-provider').value,category:$('f-category').value,contentLanguage:$('f-lang').value}},false);render(s,true);$('setup-saved').textContent='Saved.';}catch(e){if(isSessionErr(e)){$('setup-saved').textContent='Your session expired — reconnecting…';var okS=await restoreSession();$('setup-saved').textContent=okS?'Reconnected — please save again.':'Could not reconnect. Reopen HandsOff from your Apps menu.';}else{$('setup-saved').textContent='Could not save. Check the email address and try again.';}}});` +
      `fillSelect($('c-schedule'),CUSTOM_SCHEDULES,'Daily');` +
      `$('create-form').addEventListener('submit',async function(ev){ev.preventDefault();try{var s=await api('/api/app/automations',{method:'POST',body:{action:'create',name:$('c-name').value,desc:$('c-desc').value,schedule:$('c-schedule').value}},false);render(s,true);$('c-name').value='';$('c-desc').value='';$('create-saved').textContent='Added.';}catch(e){if(isSessionErr(e)){$('create-saved').textContent='Your session expired — reconnecting…';var okC=await restoreSession();$('create-saved').textContent=okC?'Reconnected — please add it again.':'Could not reconnect. Reopen HandsOff from your Apps menu.';}else{$('create-saved').textContent='Could not add it. Give it a name and try again.';}}});` +
      `function hasUnsavedInput(){try{var dirty=false;function walk(n,inEd){if(!n||dirty)return;var ed=inEd||(n.className==='editor'&&!n.hidden);if(n.tagName==='INPUT'||n.tagName==='TEXTAREA'||n.tagName==='SELECT'){if(n.type==='file'){if(n.files&&n.files.length)dirty=true;}else if(ed&&n.id&&(n.id.indexOf('cfg-')===0||n.id.indexOf('e-')===0))dirty=true;else if(n.id&&n.id.indexOf('b-')===0&&n.value)dirty=true;}var ch=n.children||[];for(var i=0;i<ch.length;i++)walk(ch[i],ed);}var list=$('auto-list');if(list)walk(list,false);if(dirty)return true;var su=(state&&state.setup)||{};var pairs=[['f-email',su.notifyEmail||''],['f-provider',su.aiProvider||'templates'],['f-category',su.category||''],['f-lang',su.contentLanguage||'en']];for(var i=0;i<pairs.length;i++){var el=$(pairs[i][0]);if(!el)continue;var v=el.value;var oc=el.children||[];for(var oi=0;oi<oc.length;oi++){if(oc[oi].tagName==='OPTION'&&oc[oi].selected)v=oc[oi].value;}if(String(v||'')!==String(pairs[i][1]))return true;}if($('c-name')&&$('c-name').value)return true;if($('c-desc')&&$('c-desc').value)return true;return false;}catch(e){return true;}}` +
      `setInterval(async function(){if(!state||restoring)return;try{await api('/auth/session-check',{},false);bgFails=0;$('conn-label').textContent='Session active';}catch(e){bgFails++;var okK=await restoreSession();if(!okK&&bgFails>=3&&!hasUnsavedInput())location.reload();}},30000);` +
      `boot();` +
      `})();</script>` +
      `</body></html>`,
    { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
  );
}

async function handleSessionCheck(request, env) {
  const auth = request.headers.get('Authorization') ?? '';
  const m = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  if (!m) return json({ ok: false, code: 'NO_TOKEN' }, 401);
  requireEnv(env, 'SHOPIFY_CLIENT_SECRET');
  const verified = await verifySessionTokenAny(m[1], env);
  if (!verified) {
    console.log('session-check matched=none');
    return json({ ok: false, code: 'BAD_TOKEN' }, 401);
  }
  console.log(`session-check shop=${verified.shop} matched=${verified.matched}`);
  if (request.headers.get('X-HandsOff-Exchange') === '1') {
    // Token exchange at Shopify's own OAuth endpoint: the documented way
    // for a managed-install (embedded) app to obtain an OFFLINE access
    // token from a session token. This is the ONLY token provisioning
    // path for stores installed through the current embedded flow (the
    // classic /auth/callback code exchange never runs for them), so a
    // successful exchange is persisted as the shop's install record —
    // without it the cloud execution engine has no token and every
    // automation silently no-ops (found 2026-12-24 on the fresh
    // reviewer-path dev store: shops:index stayed empty after install).
    // Best-effort: the outcome never changes the session-check result.
    try {
      const form = new URLSearchParams({
        client_id: requireEnv(env, 'SHOPIFY_CLIENT_ID'),
        client_secret: requireEnv(env, 'SHOPIFY_CLIENT_SECRET'),
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: m[1],
        subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
        requested_token_type: 'urn:shopify:params:oauth:token-type:offline-access-token',
      });
      const ex = await fetch(`https://${verified.shop}/admin/oauth/access_token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form,
      });
      const exBody = await ex.text().catch(() => '');
      let saved = false;
      if (ex.ok) {
        try {
          const data = JSON.parse(exBody);
          if (data && data.access_token) {
            await saveInstallRecord(env.OAUTH_STORE, await encKeyB64(env), {
              shop: verified.shop,
              accessToken: data.access_token,
              scope: typeof data.scope === 'string' ? data.scope : '',
              refreshToken: typeof data.refresh_token === 'string' ? data.refresh_token : null,
              expiresInSec: Number(data.expires_in) > 0 ? Number(data.expires_in) : null,
            });
            saved = true;
          }
        } catch { /* body not JSON / store failed — logged below via saved=false */ }
      }
      console.log(`session-check exchange shop=${verified.shop} status=${ex.status} saved=${saved} body=${exBody.slice(0, 200)}`);
    } catch (e) {
      console.log('session-check exchange error=' + (e && e.message ? e.message : 'unknown'));
    }
  }
  return json({ ok: true, shop: verified.shop });
}

// ===========================================================================
// Embedded app state + API (added 2026-12-13 for the app-review fixes).
// The embedded page is the app: store setup and automation management
// live here, per shop, in the same OAUTH_STORE under `appstate:{shop}`.
// Every endpoint requires a valid Shopify session token (either secret
// during rotation); the shop is taken from the token, never from the
// request body, so one shop can never read or write another's state.
// ===========================================================================

export const AUTOMATION_CATALOG = [
  { id: '0', name: 'Shopify Token Refresher', desc: 'Renews your store connection automatically so your automations never lose access.', kind: 'schedule', schedules: ['Every 12 hours'], defSchedule: 'Every 12 hours', defEnabled: true },
  { id: 'A', name: 'Auto Product Description', desc: 'Writes a description for each new product and saves it back to the product.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'B', name: 'Product Photo Listing Pack', desc: 'Turns product photos into complete listings: title, description, tags and a listing sheet.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'C', name: 'Support Triage + Draft Reply', desc: 'Sorts support email and drafts a reply for your approval.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'D', name: 'Order Status Lookup', desc: 'Answers "where is my order" emails with a drafted reply using live order status.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'E', name: 'Abandoned Cart Recovery', desc: 'Sends a recovery email 30 minutes after a checkout is abandoned, with a day-2 follow-up.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'F', name: 'Review Follow-up + Weekly Summary', desc: 'Asks for a review 7 days after delivery and emails you a weekly summary.', kind: 'schedule', schedules: ['Weekly on Monday', 'Weekly on Friday'], defSchedule: 'Weekly on Monday', defEnabled: false },
  { id: 'G', name: 'Inventory Alert + Supplier Email', desc: 'Scans stock and emails your supplier when an item runs low.', kind: 'schedule', schedules: ['Daily', 'Every 12 hours', 'Weekly on Monday'], defSchedule: 'Daily', defEnabled: false },
  { id: 'H', name: 'Weekly Performance Report', desc: 'Collects your store metrics every week and emails you an analysis report.', kind: 'schedule', schedules: ['Weekly on Monday', 'Weekly on Friday'], defSchedule: 'Weekly on Monday', defEnabled: false },
  { id: 'I', name: 'New Product Multi-channel Promo', desc: 'Drafts promotion posts for new products and emails them to you for approval.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'J', name: 'New Order Alert', desc: 'Emails you when a new order arrives, with customer value and risk flags.', kind: 'event', schedules: [], defSchedule: '', defEnabled: false },
  { id: 'K', name: 'Weekly Acquisition Loop', desc: 'Prepares a weekly acquisition content pack, including a discount code.', kind: 'schedule', schedules: ['Weekly on Monday', 'Weekly on Friday'], defSchedule: 'Weekly on Monday', defEnabled: false },
  { id: 'L', name: 'Customer Retention', desc: 'Sends repurchase emails and tags VIP customers automatically.', kind: 'schedule', schedules: ['Daily', 'Weekly on Monday'], defSchedule: 'Daily', defEnabled: false },
];

export const CUSTOM_SCHEDULES = ['On event', 'Every 12 hours', 'Daily', 'Weekly on Monday', 'Weekly on Friday'];
const AI_PROVIDERS = ['templates', 'claude', 'gemini'];
const CONTENT_LANGS = ['en', 'zh', 'es', 'fr', 'de', 'ja', 'ko', 'pt', 'it', 'nl'];

function defaultAppState() {
  return {
    v: 1,
    setup: { notifyEmail: '', aiProvider: 'templates', category: '', contentLanguage: 'en', savedAt: 0 },
    overrides: {},
    customs: [],
    updatedAt: 0,
  };
}

export function mergeAppState(stored) {
  const base = defaultAppState();
  if (!stored || typeof stored !== 'object') return base;
  if (stored.setup && typeof stored.setup === 'object') {
    base.setup = { ...base.setup, ...stored.setup };
  }
  if (stored.overrides && typeof stored.overrides === 'object') base.overrides = stored.overrides;
  if (Array.isArray(stored.customs)) {
    base.customs = stored.customs.filter(
      (c) => c && typeof c.id === 'string' && typeof c.name === 'string',
    );
  }
  base.updatedAt = Number(stored.updatedAt ?? 0) || 0;
  return base;
}

export function presentAppState(shop, state, env) {
  const automations = AUTOMATION_CATALOG.map((c) => {
    const ov = state.overrides[c.id] ?? {};
    const entry = {
      id: c.id,
      name: c.name,
      desc: c.desc,
      builtin: true,
      kind: c.kind,
      schedules: c.schedules,
      schedule: typeof ov.schedule === 'string' && c.schedules.includes(ov.schedule) ? ov.schedule : c.defSchedule,
      notes: typeof ov.notes === 'string' ? ov.notes : '',
      enabled: typeof ov.enabled === 'boolean' ? ov.enabled : c.defEnabled,
    };
    // K cannot run without a discount percent (the source workflow
    // has no default for it and the executor fails closed), so the
    // page is told explicitly instead of the automation silently
    // never sending — and the toggle endpoint refuses to enable it.
    if (c.id === 'K' && !discountPercentConfigured(state.setup)) {
      entry.configMissing = ['discountPercent'];
    }
    // C/D receive customer email at this store's own address on our
    // mailbox (stage 4: MAIL_USER + "+store-<tag>"); the page shows
    // the address in their editors. Null until mail is configured.
    if (c.id === 'C' || c.id === 'D') {
      entry.inboundEmail = env && env.MAIL_USER ? storeInboxAddress(env.MAIL_USER, shop) : null;
    }
    return entry;
  });
  for (const c of state.customs) {
    automations.push({
      id: c.id,
      name: c.name,
      desc: typeof c.desc === 'string' ? c.desc : '',
      builtin: false,
      kind: CUSTOM_SCHEDULES[0] === c.schedule ? 'event' : 'schedule',
      schedules: CUSTOM_SCHEDULES,
      schedule: CUSTOM_SCHEDULES.includes(c.schedule) ? c.schedule : 'Daily',
      notes: typeof c.notes === 'string' ? c.notes : '',
      enabled: c.enabled === true,
    });
  }
  return {
    ok: true,
    shop,
    setup: {
      notifyEmail: state.setup.notifyEmail,
      aiProvider: state.setup.aiProvider,
      category: state.setup.category,
      contentLanguage: state.setup.contentLanguage,
      complete: state.setup.savedAt > 0,
      config: presentSetupConfig(state.setup),
    },
    automations,
  };
}

async function loadAppState(kv, shop) {
  const raw = await kv.get(`appstate:${shop}`);
  if (!raw) return defaultAppState();
  try {
    return mergeAppState(JSON.parse(raw));
  } catch {
    return defaultAppState();
  }
}

async function saveAppState(kv, shop, state) {
  state.updatedAt = Date.now();
  await kv.put(`appstate:${shop}`, JSON.stringify(state));
  return state;
}

async function requireAppShop(request, env) {
  const auth = request.headers.get('Authorization') ?? '';
  const m = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  if (!m) return null;
  const verified = await verifySessionTokenAny(m[1], env);
  return verified ? verified.shop : null;
}

function cleanStr(v, max) {
  if (typeof v !== 'string') return '';
  return v.trim().slice(0, max);
}

async function handleAppState(request, env) {
  const shop = await requireAppShop(request, env);
  if (!shop) return json({ ok: false, code: 'BAD_TOKEN' }, 401);
  if (!(await checkRateLimit(env.OAUTH_STORE, `appread:${shop}`, 240, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED' }, 429);
  }
  const state = await loadAppState(env.OAUTH_STORE, shop);
  return json(presentAppState(shop, state, env));
}

// ---------------------------------------------------------------------
// Per-automation setup fields (stage 3, 2026-12-23). Stage 2 wired the
// executors to read these keys from appstate setup.* through the
// seamStr / seamNum seams; this whitelist is exactly what the embedded
// page may write. Keys not listed here are never stored. An empty
// value clears the key, returning the automation to its source
// default. Defaults / required-ness mirror the source workflow JSONs
// and the desktop wizard's substitutions — noted per field.
// ---------------------------------------------------------------------
const SETUP_CONFIG_FIELDS = [
  // G — Inventory Alert + Supplier Email
  { key: 'supplierEmail', type: 'email', max: 120 },
  { key: 'supplierName', type: 'string', max: 120 },
  { key: 'lowStockCount', type: 'int', min: 0, max: 100000 }, // wizard default 10 when unset
  // H / L (and F's email signature) — store display name
  { key: 'storeName', type: 'string', max: 120 },
  // F — Review Follow-up + Weekly Summary
  { key: 'reviewFormUrl', type: 'string', max: 300 },
  { key: 'reviewAfterDeliveryDays', type: 'int', min: 0, max: 365 }, // source fallback 7
  { key: 'reviewDays', type: 'int', min: 0, max: 365 }, // source fallback 14
  { key: 'reviewReminderDays', type: 'int', min: 0, max: 365 }, // source fallback 4
  // L — Customer Retention
  { key: 'offerText', type: 'string', max: 500 },
  // K — Weekly Acquisition Loop, plus the discount settings E and K share
  { key: 'featuredProductId', type: 'digits', max: 30 }, // factory value 15527664091443 when unset
  { key: 'discountCode', type: 'string', max: 60 }, // K seam default 'WELCOME10'
  { key: 'discountPercent', type: 'int', min: 1, max: 100 }, // REQUIRED for K: source has no default
  { key: 'discountDays', type: 'int', min: 1, max: 365 }, // K seam default 7
  { key: 'discountInSecondEmail', type: 'bool' }, // E seam
  // C — Support Triage + Draft Reply policy texts
  { key: 'policyShipping', type: 'text', max: 4000 },
  { key: 'policyReturns', type: 'text', max: 4000 },
  { key: 'policyRefund', type: 'text', max: 4000 },
  { key: 'policyTone', type: 'text', max: 4000 },
  { key: 'policyEscalation', type: 'text', max: 4000 },
  { key: 'policySizeGuide', type: 'text', max: 4000 },
];

function presentSetupConfig(setup) {
  const out = {};
  for (const f of SETUP_CONFIG_FIELDS) {
    const v = setup ? setup[f.key] : undefined;
    out[f.key] = v === undefined ? null : v;
  }
  return out;
}

// K's discount percent is the one config value with no source
// default: without it the executor fails closed, so the page gates
// enabling K on it (presentAppState flags it, the toggle refuses).
function discountPercentConfigured(setup) {
  if (!setup) return false;
  const v = setup.discountPercent;
  if (typeof v === 'number') return Number.isInteger(v) && v >= 1 && v <= 100;
  if (typeof v === 'string' && v.trim()) {
    const n = Number(v);
    return Number.isInteger(n) && n >= 1 && n <= 100;
  }
  return false;
}

async function handleAppSetup(request, env) {
  const shop = await requireAppShop(request, env);
  if (!shop) return json({ ok: false, code: 'BAD_TOKEN' }, 401);
  if (!(await checkRateLimit(env.OAUTH_STORE, `appwrite:${shop}`, 120, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED' }, 429);
  }
  const body = await readJson(request);
  if (!body || typeof body !== 'object') {
    return json({ ok: false, code: 'BAD_REQUEST', reason: '需要 JSON 请求体。' }, 400);
  }
  const state = await loadAppState(env.OAUTH_STORE, shop);
  const setup = { ...state.setup };
  // Partial merge: only keys the caller actually sent are touched.
  // (The pre-stage-3 handler replaced the whole setup object, which
  // silently discarded every seam field an executor reads.)
  let touchedBase = false;
  if (body.notifyEmail !== undefined) {
    const notifyEmail = cleanStr(body.notifyEmail, 120);
    if (notifyEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(notifyEmail)) {
      return json({ ok: false, code: 'BAD_EMAIL', reason: 'Notification email is not a valid email address.' }, 400);
    }
    setup.notifyEmail = notifyEmail;
    touchedBase = true;
  }
  if (body.aiProvider !== undefined) {
    setup.aiProvider = AI_PROVIDERS.includes(body.aiProvider) ? body.aiProvider : 'templates';
    touchedBase = true;
  }
  if (body.category !== undefined) {
    setup.category = cleanStr(body.category, 60);
    touchedBase = true;
  }
  if (body.contentLanguage !== undefined) {
    setup.contentLanguage = CONTENT_LANGS.includes(body.contentLanguage) ? body.contentLanguage : 'en';
    touchedBase = true;
  }
  for (const f of SETUP_CONFIG_FIELDS) {
    if (body[f.key] === undefined) continue;
    const raw = body[f.key];
    if (raw === null || (typeof raw === 'string' && !raw.trim())) {
      delete setup[f.key];
      continue;
    }
    if (f.type === 'bool') {
      if (typeof raw !== 'boolean') {
        return json({ ok: false, code: 'BAD_CONFIG', reason: `${f.key} must be true or false.` }, 400);
      }
      setup[f.key] = raw;
    } else if (f.type === 'int') {
      const n = typeof raw === 'number' ? raw : (typeof raw === 'string' ? Number(raw.trim()) : NaN);
      if (!Number.isInteger(n) || n < f.min || n > f.max) {
        return json({ ok: false, code: 'BAD_CONFIG', reason: `${f.key} must be a whole number between ${f.min} and ${f.max}.` }, 400);
      }
      setup[f.key] = n;
    } else if (f.type === 'email') {
      const v = cleanStr(raw, f.max);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) {
        return json({ ok: false, code: 'BAD_EMAIL', reason: `${f.key} is not a valid email address.` }, 400);
      }
      setup[f.key] = v;
    } else if (f.type === 'digits') {
      const v = cleanStr(raw, f.max);
      if (!/^\d+$/.test(v)) {
        return json({ ok: false, code: 'BAD_CONFIG', reason: `${f.key} must be a numeric product ID.` }, 400);
      }
      setup[f.key] = v;
    } else {
      setup[f.key] = cleanStr(raw, f.max);
    }
  }
  if (touchedBase) setup.savedAt = Date.now();
  state.setup = setup;
  await saveAppState(env.OAUTH_STORE, shop, state);
  return json(presentAppState(shop, state, env));
}

async function handleAppAutomations(request, env) {
  const shop = await requireAppShop(request, env);
  if (!shop) return json({ ok: false, code: 'BAD_TOKEN' }, 401);
  if (!(await checkRateLimit(env.OAUTH_STORE, `appwrite:${shop}`, 120, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED' }, 429);
  }
  const body = await readJson(request);
  if (!body || typeof body !== 'object' || typeof body.action !== 'string') {
    return json({ ok: false, code: 'BAD_REQUEST', reason: '需要 JSON 请求体（含 action）。' }, 400);
  }
  const state = await loadAppState(env.OAUTH_STORE, shop);
  const catalogById = new Map(AUTOMATION_CATALOG.map((c) => [c.id, c]));
  const id = typeof body.id === 'string' ? body.id : '';
  const custom = state.customs.find((c) => c.id === id);

  if (body.action === 'create') {
    const name = cleanStr(body.name, 80);
    if (!name) {
      return json({ ok: false, code: 'BAD_NAME', reason: 'Give the automation a name.' }, 400);
    }
    if (state.customs.length >= 20) {
      return json({ ok: false, code: 'TOO_MANY', reason: 'At most 20 custom automations per store.' }, 400);
    }
    state.customs.push({
      id: `custom_${randomToken(8)}`,
      name,
      desc: cleanStr(body.desc, 300),
      schedule: CUSTOM_SCHEDULES.includes(body.schedule) ? body.schedule : 'Daily',
      notes: '',
      enabled: true,
      createdAt: Date.now(),
    });
    await saveAppState(env.OAUTH_STORE, shop, state);
    return json(presentAppState(shop, state, env));
  }

  if (!catalogById.has(id) && !custom) {
    return json({ ok: false, code: 'NOT_FOUND', reason: 'Unknown automation.' }, 404);
  }

  if (body.action === 'toggle') {
    if (typeof body.enabled !== 'boolean') {
      return json({ ok: false, code: 'BAD_REQUEST', reason: 'enabled must be a boolean.' }, 400);
    }
    // K gate: the source workflow has no default for the discount
    // percent and the executor fails closed without it, so enabling
    // K before it is set would produce a silently dead automation.
    // Refuse with a plain reason the page shows to the merchant.
    if (body.enabled === true && !custom && id === 'K' && !discountPercentConfigured(state.setup)) {
      return json({
        ok: false,
        code: 'NEEDS_CONFIG',
        reason: 'Set a discount percent for Weekly Acquisition Loop first (open Edit on that automation). Without one, it cannot create its discount code and will not send its weekly pack.',
      }, 400);
    }
    if (custom) custom.enabled = body.enabled;
    else state.overrides[id] = { ...(state.overrides[id] ?? {}), enabled: body.enabled };
    await saveAppState(env.OAUTH_STORE, shop, state);
    return json(presentAppState(shop, state, env));
  }

  if (body.action === 'update') {
    if (custom) {
      if (body.name !== undefined) {
        const name = cleanStr(body.name, 80);
        if (!name) return json({ ok: false, code: 'BAD_NAME', reason: 'Give the automation a name.' }, 400);
        custom.name = name;
      }
      if (body.desc !== undefined) custom.desc = cleanStr(body.desc, 300);
      if (body.schedule !== undefined && CUSTOM_SCHEDULES.includes(body.schedule)) custom.schedule = body.schedule;
      if (body.notes !== undefined) custom.notes = cleanStr(body.notes, 500);
    } else {
      const cat = catalogById.get(id);
      const ov = { ...(state.overrides[id] ?? {}) };
      if (body.schedule !== undefined && cat.schedules.includes(body.schedule)) ov.schedule = body.schedule;
      if (body.notes !== undefined) ov.notes = cleanStr(body.notes, 500);
      state.overrides[id] = ov;
    }
    await saveAppState(env.OAUTH_STORE, shop, state);
    return json(presentAppState(shop, state, env));
  }

  if (body.action === 'delete') {
    if (!custom) {
      return json({ ok: false, code: 'BUILTIN', reason: 'Built-in automations can be turned off but not deleted.' }, 400);
    }
    state.customs = state.customs.filter((c) => c.id !== id);
    await saveAppState(env.OAUTH_STORE, shop, state);
    return json(presentAppState(shop, state, env));
  }

  return json({ ok: false, code: 'BAD_ACTION', reason: 'Unknown action.' }, 400);
}

function authDonePage(shop) {
  const safeShop = escapeHtml(shop ?? '');
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>HandsOff installed</title>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#222}h1{font-size:22px}</style>` +
      `</head><body><h1>HandsOff is connected ✓</h1>` +
      `<p>Your store <b>${safeShop}</b> authorized HandsOff.</p>` +
      `<p>To finish setup and manage your automations, open HandsOff from the Apps menu in your Shopify admin — everything runs right inside Shopify.</p>` +
      `<p><a href="https://${safeShop}/admin/apps">Open your Shopify apps</a></p></body></html>`,
    { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
  );
}

async function handleAuthCallback(request, env) {
  const store = env.OAUTH_STORE;
  const url = new URL(request.url);
  const q = url.searchParams;
  const fail = (reason) => callbackErrorPage(reason);

  const state = q.get('state');
  const rec = await consumeState(store, state);
  if (!rec) return fail('授权会话已过期或无效。请回到向导，重新点「授权 Shopify」。');

  const shop = normalizeShop(q.get('shop'));
  if (!shop || shop !== rec.shop) {
    return fail('店铺不一致：授权的店铺和向导里填的不是同一家。请回到向导核对域名后重试。');
  }
  const ts = Number(q.get('timestamp') ?? '0');
  if (!ts || Math.abs(Date.now() / 1000 - ts) > 600) {
    return fail('授权请求已过期（超过 10 分钟）。请回到向导重新授权。');
  }
  const code = q.get('code');
  if (!code) return fail('Shopify 没有返回授权码。请回到向导重新授权。');
  const secret = requireEnv(env, 'SHOPIFY_CLIENT_SECRET');
  const hmacMatched = await validateCallbackHmacAny(q, env);
  console.log(`auth callback hmac shop=${shop} matched=${hmacMatched}`);
  if (hmacMatched === 'none') {
    return fail('签名校验失败。请回到向导重新授权。');
  }

  let exchanged;
  try {
    exchanged = await exchangeCode({
      shop,
      clientId: requireEnv(env, 'SHOPIFY_CLIENT_ID'),
      clientSecret: secret,
      code,
    });
  } catch (e) {
    console.log(`auth callback exchange failed shop=${shop} err=${String(e?.message ?? e).slice(0, 120)}`);
    return fail('换 token 失败（Shopify 那边拒绝了这次授权）。请回到向导重新授权。');
  }
  const granted = new Set(
    String(exchanged.scope ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
const missing = REQUIRED_SCOPES.filter((s) => !granted.has(s) && !(s.startsWith('read_') && granted.has('write_' + s.slice(5))));
  if (missing.length > 0) {
    return fail(`授权缺权限：${missing.join('、')}。请在安装时允许全部权限后重试。`);
  }

  const claim = await saveClaim(store, await encKeyB64(env), {
    shop,
    accessToken: exchanged.accessToken,
    scope: exchanged.scope,
  });
  await saveInstallRecord(store, await encKeyB64(env), {
    shop,
    accessToken: exchanged.accessToken,
    scope: exchanged.scope,
    refreshToken: exchanged.refreshToken,
    expiresInSec: exchanged.expiresInSec,
  });
  if (rec.wizardCallback === 'appstore') {
    const done = new URL('/auth/done', new URL(request.url).origin);
    done.searchParams.set('shop', shop);
    return new Response(null, { status: 302, headers: { Location: done.toString() } });
  }
  const back = new URL(rec.wizardCallback);
  back.searchParams.set('claim', claim);
  back.searchParams.set('shop', shop);
  return callbackSuccessPage({ redirectUrl: back.toString(), claim, shop });
}

async function handleAuthClaim(request, env) {
  const store = env.OAUTH_STORE;
  const body = await readJson(request);
  const claim = normalizeClaimInput(body?.claim);
  const shop = normalizeShop(body?.shop);
  if (!claim || !shop) {
    return json({ ok: false, code: 'BAD_REQUEST', reason: '授权码和店铺域名都要给。' }, 400);
  }
  const got = await claimOnce(store, await encKeyB64(env), claim, shop);
  if (!got) {
    return json(
      { ok: false, code: 'CLAIM_INVALID', reason: '授权码无效、已用过或已过期。请回到向导重新授权。' },
      410,
    );
  }
  return json({
    ok: true,
    shop,
    accessToken: got.accessToken,
    clientSecret: requireEnv(env, 'SHOPIFY_CLIENT_SECRET'),
    scope: got.scope,
  });
}

async function handleShopifyWebhook(request, env) {
  const raw = await request.text();
  const hmac = request.headers.get('X-Shopify-Hmac-Sha256') ?? '';
  if (!(await validateWebhookHmac(raw, hmac, requireEnv(env, 'SHOPIFY_CLIENT_SECRET'))) && !(env.SHOPIFY_CLIENT_SECRET_PREVIOUS && (await validateWebhookHmac(raw, hmac, env.SHOPIFY_CLIENT_SECRET_PREVIOUS)))) {
    return json({ ok: false, code: 'BAD_HMAC' }, 401);
  }
  try {
    JSON.parse(raw);
  } catch {
    return json({ ok: false, code: 'BAD_JSON' }, 400);
  }
  return json({ ok: true });
}

// ===========================================================================
// Cloud execution engine (added 2026-12-23 for app-review item 2.1.1).
//
// Until now the embedded page's Turn on only flipped an `enabled` flag
// in the shop's appstate record and NOTHING consumed that flag: the app
// subscribed to no product/order events and the declared executor (the
// merchant's own n8n) never receives a token on the App Store install
// path, so a reviewer's test of automations A and J could only ever see
// silence. This section is the missing executor, running in the backend
// itself:
//
//   Shopify webhook (products/create | orders/create)
//     -> HMAC check -> appstate switch for A / J
//     -> the shop's stored install token (refreshed when stale)
//     -> A: generate a description with workflow A's own logic and
//        write it back to the product (REST PUT + read-back verify)
//     -> J: compute LTV/risk with workflow J's own logic and email the
//        alert to the setup notification address via sendMail()
//
// Generation logic, prompts, parse/validation rules, the template
// fallback, the HTML sanitizer and the LTV/risk code are ported from
// workflows/workflow-a-auto-product-description.json and
// workflows/workflow-j-new-order-alert.json — same words, same rules,
// different runtime. Deliberate omissions vs the n8n originals, all
// because they belong to the merchant's own infrastructure which the
// cloud model does not have: Google Sheets run-logging, the Telegram
// channel in J, and workflow A's detail-image gallery (its shipped
// image list is a per-installation fixture pointing at a localhost
// test server; with no images the node's own rule is "plain
// description unchanged").
// ===========================================================================

const ADMIN_API_VERSION = '2026-10';
const TOKEN_REFRESH_MARGIN_MS = 5 * 60 * 1000;

export async function validateWebhookHmacAny(rawBody, hmacHeader, env) {
  for (const c of clientSecretCandidates(env)) {
    if (await validateWebhookHmac(rawBody, hmacHeader, c.secret)) return c.label;
  }
  return 'none';
}

function automationEnabled(state, id) {
  const cat = AUTOMATION_CATALOG.find((c) => c.id === id);
  if (!cat) return false;
  const ov = state.overrides[id] ?? {};
  return typeof ov.enabled === 'boolean' ? ov.enabled : cat.defEnabled;
}

async function tryTokenGrant(shop, body) {
  try {
    return await postAccessToken(shop, body);
  } catch {
    return null;
  }
}

// Resolve a usable Admin API token for a shop from its install record.
// Fresh stored token wins. Otherwise refresh BEFORE use, in order:
//   1. refresh_token grant (stored at install by the expiring exchange)
//   2. client_credentials grant — Workflow 0's precedent for this app
//      (E2E-verified 2026-12-14); also the rescue path for pre-expiring
//      install records that hold no refresh token.
// A successful grant is persisted back into the install record. If both
// grants fail, the stored token is returned as a last resort (legacy
// records) rather than hard-failing the automation.
export async function getValidAccessToken(env, shop, forceRefresh = false) {
  const kv = env.OAUTH_STORE;
  const key = await encKeyB64(env);
  const rec = await loadInstallRecord(kv, key, shop);
  if (!rec) return null;
  if (
    !forceRefresh &&
    rec.tokenExpiresAt &&
    rec.tokenExpiresAt - Date.now() > TOKEN_REFRESH_MARGIN_MS
  ) {
    return rec.accessToken;
  }
  const clientId = requireEnv(env, 'SHOPIFY_CLIENT_ID');
  const clientSecret = requireEnv(env, 'SHOPIFY_CLIENT_SECRET');
  const grants = [];
  if (rec.refreshToken) {
    grants.push({
      grant_type: 'refresh_token',
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: rec.refreshToken,
    });
  }
  grants.push({ grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret });
  for (const body of grants) {
    const data = await tryTokenGrant(shop, body);
    if (data && data.access_token) {
      await saveInstallRecord(kv, key, {
        shop,
        accessToken: data.access_token,
        scope: typeof data.scope === 'string' ? data.scope : rec.scope,
        refreshToken: typeof data.refresh_token === 'string' ? data.refresh_token : rec.refreshToken,
        expiresInSec: Number(data.expires_in) > 0 ? Number(data.expires_in) : null,
        installedAt: rec.installedAt || null,
      });
      console.log(`token refreshed shop=${shop} grant=${body.grant_type}`);
      return data.access_token;
    }
  }
  console.log(`token refresh unavailable shop=${shop}; falling back to stored token`);
  return rec.accessToken;
}

async function shopifyAdminFetch(env, shop, path, init = {}) {
  const attempt = async (forceRefresh) => {
    const token = await getValidAccessToken(env, shop, forceRefresh);
    if (!token) return null;
    return fetch(`https://${shop}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        'X-Shopify-Access-Token': token,
        ...(init.headers ?? {}),
      },
    });
  };
  let res = await attempt(false);
  if (res && res.status === 401) {
    console.log(`admin api 401 shop=${shop} path=${path}; forcing token refresh + one retry`);
    res = await attempt(true);
  }
  return res;
}

// ---------------------------------------------------------------------
// Gmail transport (stage 4, 2026-12-23) — our own Google mailbox is
// the mail channel of record: the Gmail API sends for sendMail
// (below) and receives for the C/D store-inbox polling further down.
//
// Auth is OAuth2, NOT basic auth: this account (jesusyhy@gmail.com)
// cannot create Google app passwords — the app-password settings
// page states the account does not support that setting — so the
// SMTP/IMAP app-password route is dead for us. Instead the backend
// holds a long-lived OAuth refresh token and exchanges it for
// short-lived access tokens (cached in memory, re-exchanged when
// expired or when the API answers 401). Credentials come only from
// env: MAIL_USER + GMAIL_CLIENT_ID + GMAIL_CLIENT_SECRET +
// GMAIL_REFRESH_TOKEN. No credential is ever written to code, logs
// or storage. All Gmail traffic is plain HTTPS through the global
// fetch, which is also how the tests stub it.
// ---------------------------------------------------------------------

function gmailCredentials(env) {
  const user = typeof env.MAIL_USER === 'string' ? env.MAIL_USER.trim() : '';
  const clientId = typeof env.GMAIL_CLIENT_ID === 'string' ? env.GMAIL_CLIENT_ID.trim() : '';
  const clientSecret = typeof env.GMAIL_CLIENT_SECRET === 'string' ? env.GMAIL_CLIENT_SECRET.trim() : '';
  const refreshToken = typeof env.GMAIL_REFRESH_TOKEN === 'string' ? env.GMAIL_REFRESH_TOKEN.trim() : '';
  return user && clientId && clientSecret && refreshToken
    ? { user, clientId, clientSecret, refreshToken }
    : null;
}

// The refresh token can also live in OAUTH_STORE, written there by
// this backend's own Google OAuth flow (/auth/google/start ->
// /auth/google/callback, below). That path never involves a human
// copying the token — which is exactly where the 2026-12-24 manual
// setup went wrong twice: tokens minted in OAuth Playground were
// rejected with invalid_grant at use time, and the failure only
// surfaced on a real send. Env wins when fully set; the stored token
// is the fallback.
const GMAIL_TOKEN_KV_KEY = 'gmail:refresh-token';

export async function loadStoredGmailRefreshToken(env) {
  try {
    const raw = await env.OAUTH_STORE.get(GMAIL_TOKEN_KV_KEY);
    if (!raw) return null;
    const rec = JSON.parse(raw);
    if (!rec || !rec.enc) return null;
    const token = await decryptToken(await encKeyB64(env), rec.enc);
    return token || null;
  } catch {
    return null;
  }
}

export async function saveStoredGmailRefreshToken(env, refreshToken) {
  const enc = await encryptToken(await encKeyB64(env), refreshToken);
  await env.OAUTH_STORE.put(GMAIL_TOKEN_KV_KEY, JSON.stringify({ enc, savedAt: Date.now() }));
}

// Full credential resolution: the env set, or the env client fields
// plus the OAUTH_STORE refresh token. Async because of the store read.
export async function resolveGmailCredentials(env) {
  const base = gmailCredentials(env);
  if (base) return { ...base, source: 'env' };
  const user = typeof env.MAIL_USER === 'string' ? env.MAIL_USER.trim() : '';
  const clientId = typeof env.GMAIL_CLIENT_ID === 'string' ? env.GMAIL_CLIENT_ID.trim() : '';
  const clientSecret = typeof env.GMAIL_CLIENT_SECRET === 'string' ? env.GMAIL_CLIENT_SECRET.trim() : '';
  if (!user || !clientId || !clientSecret) return null;
  const refreshToken = await loadStoredGmailRefreshToken(env);
  if (!refreshToken) return null;
  return { user, clientId, clientSecret, refreshToken, source: 'store' };
}

// Access-token cache: one mailbox, one entry. Keyed by the refresh
// token itself so a different env (tests, a rotated token) can never
// be served a token minted for another credential set.
const gmailTokenCache = { key: null, token: null, expiresAt: 0 };

async function getGmailAccessToken(env, forceRefresh = false) {
  const creds = await resolveGmailCredentials(env);
  if (!creds) {
    throw new Error('Gmail is not configured (MAIL_USER / GMAIL_CLIENT_ID / GMAIL_CLIENT_SECRET plus a refresh token in env or in the backend store).');
  }
  if (!forceRefresh && gmailTokenCache.key === creds.refreshToken && gmailTokenCache.token && gmailTokenCache.expiresAt > Date.now()) {
    return gmailTokenCache.token;
  }
  const form = new URLSearchParams({
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
    refresh_token: creds.refreshToken,
    grant_type: 'refresh_token',
  });
  // One retry: a single transient 400 from Google's token endpoint
  // killed a live New Order Alert on 2026-12-24 22:43 (the same call
  // succeeded minutes before and after). Google's error body is kept
  // in the thrown message — status alone made that failure blind.
  let lastStatus = 0;
  let lastError = '';
  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, 800));
    const res = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form,
    });
    const data = await res.json().catch(() => null);
    if (res.ok && data && data.access_token) {
      gmailTokenCache.key = creds.refreshToken;
      gmailTokenCache.token = data.access_token;
      // One minute of safety margin under the stated lifetime.
      gmailTokenCache.expiresAt = Date.now() + Math.max(120, Number(data.expires_in) || 3600) * 1000 - 60000;
      return gmailTokenCache.token;
    }
    lastStatus = res.status;
    lastError = data && data.error ? String(data.error).slice(0, 80) : '';
  }
  const err = new Error(`Gmail token exchange failed: status ${lastStatus}${lastError ? ` error=${lastError}` : ''}`);
  err.status = lastStatus;
  throw err;
}

// One Gmail API call with a bearer token; a 401 forces one token
// re-exchange and one retry (a cached token can be revoked or expire
// early). Throws on any non-2xx — callers decide what a failure
// means in their context.
async function gmailApi(env, path, init = {}) {
  const attempt = async (force) => {
    const token = await getGmailAccessToken(env, force);
    return fetch(`https://gmail.googleapis.com/gmail/v1${path}`, {
      method: init.method || 'GET',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: init.body ? JSON.stringify(init.body) : undefined,
    });
  };
  let res = await attempt(false);
  if (res.status === 401) res = await attempt(true);
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data && data.error && data.error.message ? ` ${String(data.error.message).slice(0, 120)}` : '';
    const err = new Error(`Gmail API ${path.split('?')[0]} failed: status ${res.status}${detail}`);
    err.status = res.status; // structured status for sendMail's transient/permanent classification (2026-12-27)
    throw err;
  }
  return data;
}

function encodeMailHeaderValue(value) {
  const s = String(value ?? '');
  if (/^[\x20-\x7e]*$/.test(s)) return s;
  return `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`;
}

// Sends one message through the Gmail API (users.messages.send):
// the RFC822 message is built here and carried base64url-encoded in
// the `raw` field, as the API requires. From is MAIL_USER, displayed
// as env.MAIL_FROM_NAME when set.
async function sendMailViaGmailApi(env, creds, { to, subject, text }) {
  const fromName = typeof env.MAIL_FROM_NAME === 'string' ? env.MAIL_FROM_NAME.trim() : '';
  const from = fromName ? `${encodeMailHeaderValue(fromName)} <${creds.user}>` : creds.user;
  const bodyB64 = Buffer.from(String(text ?? ''), 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n');
  const rawMessage =
    `From: ${from}\r\n` +
    `To: ${to}\r\n` +
    `Subject: ${encodeMailHeaderValue(subject)}\r\n` +
    'MIME-Version: 1.0\r\n' +
    'Content-Type: text/plain; charset=UTF-8\r\n' +
    'Content-Transfer-Encoding: base64\r\n' +
    '\r\n' +
    bodyB64;
  const raw = Buffer.from(rawMessage, 'utf8').toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  await gmailApi(env, '/users/me/messages/send', { method: 'POST', body: { raw } });
}

// sendMail — the single outbound-mail function for the whole backend
// (workflow J alerts + workflow A failure alerts). Transport order:
//   1. env.MAIL_SEND (function) — injected by tests / future wiring.
//   2. Gmail API (env.MAIL_USER + GMAIL_CLIENT_ID + GMAIL_CLIENT_SECRET
//      + GMAIL_REFRESH_TOKEN) — our own Google mailbox, OAuth2
//      (stage 4, see above).
//   3. Resend   (env.RESEND_API_KEY)   — POST https://api.resend.com/emails
//   4. SendGrid (env.SENDGRID_API_KEY) — POST https://api.sendgrid.com/v3/mail/send
//   5. log-only — no provider configured: the full message goes to the
//      function log and the result reports delivered=false. When a
//      provider is wired, MAIL_FROM must be a sender on a domain
//      verified with that provider (Resend/SendGrid only).
export async function sendMail(env, { to, subject, text }) {
  if (!to) return { ok: false, transport: 'none', reason: 'no recipient' };
  if (typeof env.MAIL_SEND === 'function') {
    await env.MAIL_SEND({ to, subject, text });
    return { ok: true, transport: 'injected' };
  }
  const creds = await resolveGmailCredentials(env);
  if (creds) {
    try {
      await sendMailViaGmailApi(env, creds, { to, subject, text });
      return { ok: true, transport: 'gmail-api' };
    } catch (e) {
      console.log(`mail gmail-api failed err=${String(e?.message ?? e).slice(0, 200)}`);
      // Structured status for the callers' transient/permanent
      // classification (2026-12-27): the HTTP status when Google
      // answered, 0 when the failure happened before any response
      // (network error — transient by nature), null for the
      // not-configured class (a config error, not a send error).
      const status = typeof e?.status === 'number' ? e.status
        : /not configured/i.test(String(e?.message ?? e)) ? null : 0;
      return { ok: false, transport: 'gmail-api', reason: String(e?.message ?? e).slice(0, 200), status };
    }
  }
  const from = env.MAIL_FROM || 'HandsOff <onboarding@resend.dev>';
  if (env.RESEND_API_KEY) {
    let res;
    try {
      res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.RESEND_API_KEY}` },
        body: JSON.stringify({ from, to: [to], subject, text }),
      });
    } catch (e) {
      console.log(`mail resend network error err=${String(e?.message ?? e).slice(0, 200)}`);
      return { ok: false, transport: 'resend', reason: `network error: ${String(e?.message ?? e).slice(0, 120)}`, status: 0 };
    }
    if (!res.ok) {
      console.log(`mail resend failed status=${res.status} body=${(await res.text().catch(() => '')).slice(0, 200)}`);
      return { ok: false, transport: 'resend', reason: `provider status ${res.status}`, status: res.status };
    }
    return { ok: true, transport: 'resend' };
  }
  if (env.SENDGRID_API_KEY) {
    let res;
    try {
      res = await fetch('https://api.sendgrid.com/v3/mail/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.SENDGRID_API_KEY}` },
        body: JSON.stringify({
          personalizations: [{ to: [{ email: to }] }],
          from: { email: from.replace(/^.*<([^>]+)>.*$/, '$1'), name: 'HandsOff' },
          subject,
          content: [{ type: 'text/plain', value: text }],
        }),
      });
    } catch (e) {
      console.log(`mail sendgrid network error err=${String(e?.message ?? e).slice(0, 200)}`);
      return { ok: false, transport: 'sendgrid', reason: `network error: ${String(e?.message ?? e).slice(0, 120)}`, status: 0 };
    }
    if (!(res.status === 202 || res.ok)) {
      console.log(`mail sendgrid failed status=${res.status} body=${(await res.text().catch(() => '')).slice(0, 200)}`);
      return { ok: false, transport: 'sendgrid', reason: `provider status ${res.status}`, status: res.status };
    }
    return { ok: true, transport: 'sendgrid' };
  }
  console.log(`mail (log-only transport) to=${to} subject=${JSON.stringify(subject)}\n${text}`);
  return { ok: false, transport: 'log', reason: 'no mail provider configured' };
}

// ---------------------------------------------------------------------
// Send-failure classification (2026-12-27, RUN11 root-cause fix).
//
// Before this, every leg treated ANY sendMail failure the same: the
// leg returned normally, the tick kept its run mark, E dropped its
// job, the C/D poller marked the message processed — so a transient
// Gmail 429 (a ~13-minute rate-limit window) permanently destroyed
// mail that a retry minutes later would have delivered. The rule now:
//   transient (HTTP 429, 5xx, network error before any response, or
//     a 403 whose reason names rate/quota limits — Gmail also reports
//     rate limits as 403): the caller must NOT record the send, NOT
//     keep its schedule mark, NOT drop its job; the next tick (or a
//     Shopify webhook redelivery) retries, and the sentlog guards
//     keep the retry from duplicating what already went out.
//   permanent (other 4xx — bad address, invalid argument — and the
//     no-status config class: no recipient / no provider configured):
//     the pre-2026-12-27 behaviour stands (alert + record + move on).
// ---------------------------------------------------------------------
export function mailFailureKind(res) {
  if (!res || res.ok) return 'none';
  const status = typeof res.status === 'number' ? res.status : null;
  if (status === null) return 'permanent';
  if (status === 0 || status === 429 || status >= 500) return 'transient';
  if (status === 403 && /rate|quota|limit/i.test(String(res.reason || ''))) return 'transient';
  return 'permanent';
}

export function isTransientMailFailure(res) {
  return mailFailureKind(res) === 'transient';
}

// For tick legs: converting a transient send failure into a throw is
// what makes the tick runner roll the leg's run mark back (its
// established claim-before-run semantics), so the leg stays due and
// the next tick retries it. Sentlog guards, checked before every
// send, keep the retry from duplicating completed recipients.
function throwIfTransientMailFailure(res, label) {
  if (isTransientMailFailure(res)) {
    const e = new Error(`transient mail failure (${label}): ${res.reason || res.transport || 'unknown'}`);
    e.transientMailFailure = true;
    throw e;
  }
}

// ---------------------------------------------------------------------
// Workflow A — Auto Product Description (ported logic)
// ---------------------------------------------------------------------

// PROMPT v1.1 — Product Description, verbatim from workflow A's
// "Claude Generate Description" / "Gemini Generate Description" nodes.
const DESCRIPTION_SYSTEM_PROMPT = `PROMPT v1.1 — Product Description

Write a 60-80 word product description for this Shopify product. Focus on benefits, not features. Plain English, no hype, no emojis. Use ONLY the facts given — never invent fabric, fit, care, or origin details. If selling points are given, work them into the description. If a use scenario is given, write the description for that scenario and include its key words. If a fact is not in the product data, do not mention it.

Return ONLY a JSON object with exactly these keys: {"description": string (the description in HTML, one paragraph, 60-80 words), "refused": boolean, "refusal_reason": string}. If you do not have enough information to write a good description, set refused to true, description to an empty string, and refusal_reason to one sentence saying what is missing. Otherwise refused is false and refusal_reason is an empty string.`;

function tagList(tags) {
  return (Array.isArray(tags) ? tags : String(tags || '').split(','))
    .map((t) => String(t).trim())
    .filter(Boolean);
}

// The user-message facts block, built exactly like workflow A's prompt
// bodies (sp:/sc: tag extraction, prefix stripping, Tags: exclusions).
function productFactsText(product) {
  const tags = tagList(product.tags);
  const selling = tags.filter((t) => t.startsWith('sp:')).map((t) => t.slice(3).trim()).join('; ');
  const scenario = tags.filter((t) => t.startsWith('sc:')).map((t) => t.slice(3).trim()).join('; ');
  const plain = tags.filter((t) => !t.startsWith('sp:') && !t.startsWith('sc:')).join(', ');
  const price = product.variants && product.variants[0] ? product.variants[0].price : '';
  return (
    `Product title: ${product.title ?? ''}\n` +
    `Product type: ${product.product_type ?? ''}\n` +
    `Vendor: ${product.vendor ?? ''}\n` +
    `Selling points: ${selling}\n` +
    `Use scenario: ${scenario}\n` +
    `Tags: ${plain}\n` +
    `Price (USD): ${price ?? ''}`
  );
}

async function callClaudeDescription(env, product) {
  const key = env.ANTHROPIC_API_KEY;
  if (!key) throw new Error('No AI key configured (template mode).');
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': key,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: env.HANDSOFF_CLAUDE_MODEL || 'claude-opus-5-5',
      max_tokens: 1024,
      system: DESCRIPTION_SYSTEM_PROMPT,
      messages: [{ role: 'user', content: productFactsText(product) }],
      output_config: {
        format: {
          type: 'json_schema',
          schema: {
            type: 'object',
            properties: {
              description: { type: 'string' },
              refused: { type: 'boolean' },
              refusal_reason: { type: 'string' },
            },
            required: ['description', 'refused', 'refusal_reason'],
            additionalProperties: false,
          },
        },
      },
    }),
  });
  if (!res.ok) {
    throw new Error(`Claude API ${res.status}: ${(await res.text().catch(() => '')).slice(0, 200)}`);
  }
  return res.json();
}

async function callGeminiDescription(env, product) {
  const key = env.GEMINI_API_KEY;
  if (!key) throw new Error('No AI key configured (template mode).');
  const model = env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon';
  const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
    body: JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: productFactsText(product) }] }],
      systemInstruction: { parts: [{ text: DESCRIPTION_SYSTEM_PROMPT }] },
      generationConfig: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: 'OBJECT',
          properties: {
            description: { type: 'STRING' },
            refused: { type: 'BOOLEAN' },
            refusal_reason: { type: 'STRING' },
          },
          propertyOrdering: ['description', 'refused', 'refusal_reason'],
          required: ['description', 'refused', 'refusal_reason'],
        },
        maxOutputTokens: 8192,
      },
    }),
  });
  if (!res.ok) {
    throw new Error(`Gemini API ${res.status}: ${(await res.text().catch(() => '')).slice(0, 200)}`);
  }
  return res.json();
}

// Scenario helpers — ported from workflow A's "Parse Description" node.
function extractScenario(tags) {
  const found = tagList(tags).filter((t) => t.startsWith('sc:')).map((t) => t.slice(3).trim()).filter(Boolean);
  return found.length ? found[0] : '';
}
function scenarioKeywords(scenario) {
  const s = String(scenario || '').trim();
  if (!s) return [];
  const keys = [];
  for (const t of s.split(/[^A-Za-z0-9]+/)) if (t.length >= 3) keys.push(t);
  const cjk = s.replace(/[^\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]+/g, '');
  for (let i = 0; i + 1 < cjk.length; i++) keys.push(cjk.slice(i, i + 2));
  return [...new Set(keys)];
}
function descriptionHasScenarioKeyword(description, scenario) {
  const keys = scenarioKeywords(scenario);
  if (!keys.length) return true;
  const text = String(description || '').replace(/<[^>]*>/g, ' ').toLowerCase();
  return keys.some((k) => text.includes(k.toLowerCase()));
}
function wordCount(html) {
  const text = String(html || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  return text ? text.split(' ').length : 0;
}

// "Parse Description" node, ported. `attempt` is the 0-based generation
// attempt within this run and replaces the node's workflow-static-data
// retry counter (same rule: a scenario-keyword miss retries the AI
// generation at most once, then becomes a parse error that falls
// through to the template).
function parseDescriptionResponse(item, product, attempt) {
  let raw = '';
  let modelRefused = false;
  let refusalMessage = '';
  if (Array.isArray(item.content)) {
    const textBlock = item.content.find((b) => b && b.type === 'text');
    raw = (textBlock && textBlock.text) || '';
    if (item.stop_reason === 'refusal') {
      modelRefused = true;
      refusalMessage = 'AI refused the request (stop_reason: refusal).';
    }
  } else if (Array.isArray(item.candidates)) {
    const parts = (item.candidates[0] && item.candidates[0].content && item.candidates[0].content.parts) || [];
    const textPart = parts.find((p) => p && typeof p.text === 'string');
    raw = (textPart && textPart.text) || '';
    const finish = item.candidates[0] && item.candidates[0].finishReason;
    if (finish === 'SAFETY') {
      modelRefused = true;
      refusalMessage = 'AI refused the request (finishReason: SAFETY).';
    }
  } else if (item.promptFeedback && item.promptFeedback.blockReason) {
    modelRefused = true;
    refusalMessage = 'AI refused the request (blockReason: ' + item.promptFeedback.blockReason + ').';
  }
  raw = raw.replace(/^```json\s*/i, '').replace(/```\s*$/, '').trim();
  let parsed = null;
  let parse_error = false;
  let parse_error_message = '';
  if (modelRefused) {
    parse_error = true;
    parse_error_message = refusalMessage;
  } else {
    try { parsed = JSON.parse(raw); }
    catch (e) { parse_error = true; parse_error_message = 'AI reply was not valid JSON: ' + e.message; }
  }
  let description = '';
  let refused = false;
  let refusal_reason = '';
  if (!parse_error) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.description !== 'string' || typeof parsed.refused !== 'boolean') {
      parse_error = true;
      parse_error_message = 'AI reply JSON is missing description (string) or refused (boolean).';
    } else {
      description = parsed.description.trim();
      refused = parsed.refused;
      refusal_reason = typeof parsed.refusal_reason === 'string' ? parsed.refusal_reason : '';
      if (refused) { parse_error = true; parse_error_message = 'AI refused to write a description: ' + (refusal_reason || 'not enough information'); }
      else if (!description) { parse_error = true; parse_error_message = 'AI returned an empty description.'; }
    }
  }
  const scenario = extractScenario(product.tags);
  let retry = false;
  let scenario_check = { present: !!scenario, passed: true, keywords: [] };
  if (!parse_error && scenario) {
    const keys = scenarioKeywords(scenario);
    scenario_check.keywords = keys.slice(0, 20);
    if (!descriptionHasScenarioKeyword(description, scenario)) {
      scenario_check.passed = false;
      if (attempt < 1) {
        retry = true;
        parse_error_message = 'Description is missing the use-scenario keywords (' + keys.slice(0, 5).join(', ') + '); retrying the AI generation once.';
      } else {
        parse_error = true;
        parse_error_message = 'Description is missing the use-scenario keywords (' + keys.slice(0, 5).join(', ') + ') after one retry; falling back to the template.';
      }
    }
  }
  return {
    product_id: product.id,
    product_title: product.title,
    description,
    refused,
    refusal_reason,
    word_count: wordCount(description),
    parse_error,
    parse_error_message,
    scenario,
    scenario_check,
    retry,
  };
}

// The wizard substituted one of five word-bank keys for __CATEGORY__.
// The embedded setup form takes free text ("e.g. Menswear"), so map it
// onto the same five keys; anything unrecognized falls back to generic,
// exactly like the template's WORDS[CATEGORY] || WORDS.generic rule.
function templateCategoryKey(setupCategory) {
  const c = String(setupCategory ?? '').trim().toLowerCase();
  if (['apparel', 'beauty', 'home', 'electronics', 'generic'].includes(c)) return c;
  if (/apparel|clothing|menswear|womenswear|fashion|\bwear\b/.test(c)) return 'apparel';
  if (/beauty|cosmetic|skincare|makeup/.test(c)) return 'beauty';
  if (/home|household|furniture|kitchen|garden|living/.test(c)) return 'home';
  if (/electronic|gadget|device|\btech\b/.test(c)) return 'electronics';
  return 'generic';
}

// "Build Description From Template" node, ported verbatim (the node's
// $('Product Event') input is `product`, its $input fallback source is
// `fallbackInput`, and __CATEGORY__ is `categoryKey`).
function buildDescriptionFromTemplate(product, categoryKey, fallbackInput) {
  function pick(key, n) {
    let h = 0;
    const s = String(key == null ? '' : key);
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return h % n;
  }
  function fallbackReason() {
    const input = fallbackInput || {};
    if (input && input.error) {
      return 'AI call failed: ' + (input.error.message || input.error.code || 'unknown error');
    }
    if (input && input.parse_error) {
      return 'AI reply failed validation: ' + (input.parse_error_message || 'unknown parse error');
    }
    return 'no AI key configured (template mode)';
  }
  const WORDS = {
    apparel: { adj: ['soft', 'breathable', 'versatile'], scene: ['everyday wear', 'the commute'] },
    beauty: { adj: ['hydrating', 'gentle', 'lightweight'], scene: ['your morning routine', 'sensitive skin'] },
    home: { adj: ['durable', 'space-saving', 'easy to clean'], scene: ['small spaces', 'everyday living'] },
    electronics: { adj: ['long-lasting', 'portable', 'fast-charging'], scene: ['work and travel', 'everyday use'] },
    generic: { adj: ['reliable', 'easy to use', 'well made'], scene: ['everyday use', 'home or on the go'] },
  };
  const bank = WORDS[categoryKey] || WORDS.generic;
  const generic = WORDS.generic;

  const title = String(product.title || '').trim();
  const type = String(product.product_type || '').trim();
  const vendor = String(product.vendor || '').trim();
  const tags = tagList(product.tags);
  const material = String(product.material || '').trim();
  const typeWord = type || 'product';
  const key = String(product.id || title);

  const sellingPoints = tags
    .filter((t) => t.startsWith('sp:'))
    .map((t) => t.slice(3).trim())
    .filter(Boolean)
    .slice(0, 3);
  function spSentence(s) {
    const c = s.charAt(0).toUpperCase() + s.slice(1);
    return /[.!?]$/.test(c) ? c : c + '.';
  }

  const scenario = tags
    .filter((t) => t.startsWith('sc:'))
    .map((t) => t.slice(3).trim())
    .filter(Boolean)[0] || '';
  function scenarioSentence(s) {
    const t = String(s || '').trim();
    if (!t) return '';
    return /[.!?。！？]$/.test(t) ? t : t + '.';
  }

  let refused = false;
  let refusal_reason = '';
  // Refuse only when there is literally nothing to write from (no title).
  // Until 2026-12-24 this also refused when the product had no material
  // and no tags — but a bare title-only product is exactly what a merchant
  // (and the app reviewer) creates in the admin, and the generator below
  // already writes a purely generic, fact-free description from
  // title + type + vendor in that case (the same output it produces when
  // a product carries a stray non-sp: tag). The old gate made Auto
  // Product Description silently no-op on bare products.
  if (!title) {
    refused = true;
    refusal_reason = 'no product title to write from';
  }

  const openings = [
    'Meet the ' + title + ' — a ' + generic.adj[0] + ' ' + typeWord + ' made for everyday use.',
    'The ' + title + ' is a ' + generic.adj[1] + ' ' + typeWord + (vendor ? ' from ' + vendor : '') + '.',
    'Introducing the ' + title + ': a ' + generic.adj[2] + ' ' + typeWord + ' that does the basics well.',
    'For ' + bank.scene[0] + ', the ' + title + ' is the ' + bank.adj[0] + ' ' + typeWord + ' to reach for.',
    'The ' + title + ' is a ' + bank.adj[1] + ' ' + typeWord + ' you will reach for ' + bank.scene[1] + '.',
    'A ' + bank.adj[2] + ' ' + title + ' for ' + bank.scene[0] + '.',
  ];
  const closings = [
    'A simple, reliable addition to your everyday rotation.',
    'Ready to wear, easy to look after.',
    'Made for ' + bank.scene[0] + '.',
    'Your go-to for ' + bank.scene[1] + '.',
  ];
  let description = '';
  if (!refused) {
    const parts = [];
    parts.push(openings[pick(key + ':open', 6)]);
    for (const sp of sellingPoints) parts.push(spSentence(sp));
    if (scenario) parts.push(scenarioSentence(scenario));
    if (material) parts.push('Made from ' + material + '.');
    parts.push(closings[pick(key + ':close', 4)]);
    description = '<p>' + parts.join(' ') + '</p>';
  }
  const wc = wordCount(description);
  let parse_error = false;
  let parse_error_message = '';
  if (refused) {
    parse_error = true;
    parse_error_message = 'Template refused to write a description: ' + refusal_reason;
    description = '';
  } else if (!description) {
    parse_error = true;
    parse_error_message = 'Template produced an empty description.';
  } else if (wc > 80) {
    parse_error = true;
    parse_error_message = 'Template description is ' + wc + ' words, over the 80-word limit.';
    description = '';
  }
  return {
    product_id: product.id,
    product_title: title,
    description,
    refused,
    refusal_reason,
    word_count: wc,
    parse_error,
    parse_error_message,
    fallback_used: true,
    fallback_reason: fallbackReason(),
  };
}

// "Build Detail HTML" node, ported (sanitizer + plain-text wrap +
// 20 KB cap). The node's image gallery is empty in this port — see the
// section header for why — and with no images the node's own output is
// the sanitized description, unchanged.
function escTextNode(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function escAttrNode(s) {
  return escTextNode(s).replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function htmlAttr(attrs, name) {
  const re = new RegExp(name + '\\s*=\\s*("([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i');
  const m = String(attrs || '').match(re);
  if (!m) return '';
  if (m[2] !== undefined) return m[2];
  if (m[3] !== undefined) return m[3];
  return m[4] || '';
}
function sanitizeDescriptionHtml(html) {
  const ALLOWED = ['h2', 'p', 'ul', 'li', 'img', 'a'];
  let s = String(html || '')
    .replace(/<\s*script[\s\S]*?<\s*\/\s*script\s*>/gi, '')
    .replace(/<\s*style[\s\S]*?<\s*\/\s*style\s*>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '');
  const out = [];
  const stack = [];
  const re = /<\s*(\/?)\s*([a-zA-Z][a-zA-Z0-9]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
  let last = 0;
  let m;
  while ((m = re.exec(s)) !== null) {
    out.push(escTextNode(s.slice(last, m.index)));
    last = re.lastIndex;
    const closing = m[1] === '/';
    const tag = m[2].toLowerCase();
    const attrs = m[3] || '';
    if (ALLOWED.indexOf(tag) === -1) continue;
    if (closing) {
      if (stack.length && stack[stack.length - 1] === tag) { stack.pop(); out.push('</' + tag + '>'); }
      continue;
    }
    if (tag === 'img') {
      const src = htmlAttr(attrs, 'src');
      if (!src) continue;
      out.push('<img src="' + escAttrNode(src) + '" alt="' + escAttrNode(htmlAttr(attrs, 'alt')) + '" />');
      continue;
    }
    if (tag === 'a') {
      const href = htmlAttr(attrs, 'href');
      if (!href) continue;
      out.push('<a href="' + escAttrNode(href) + '">');
      stack.push('a');
      continue;
    }
    out.push('<' + tag + '>');
    stack.push(tag);
  }
  out.push(escTextNode(s.slice(last)));
  while (stack.length) out.push('</' + stack.pop() + '>');
  return out.join('');
}
function plainTextOf(html) {
  return String(html || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
}
function wrapPlainText(text) {
  return String(text || '').split(/\n{2,}/).map((c) => c.trim()).filter(Boolean)
    .map((c) => '<p>' + escTextNode(c) + '</p>').join('\n');
}
function utf8Len(str) {
  let n = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
    else n += 3;
  }
  return n;
}
function buildFinalHtml(description) {
  const MAX_BYTES = 20 * 1024;
  const textOnly = plainTextOf(description);
  let body = sanitizeDescriptionHtml(description);
  if (!/<(h2|p|ul|li|img|a)[\s>]/i.test(body)) body = wrapPlainText(textOnly);
  let html = body;
  let truncated = false;
  if (utf8Len(html) > MAX_BYTES) {
    let cut = textOnly;
    while (cut.length > 0 && utf8Len('<p>' + escTextNode(cut) + '</p>') > MAX_BYTES) {
      cut = cut.slice(0, Math.floor(cut.length * 0.9));
      const sp = cut.lastIndexOf(' ');
      if (sp > 0) cut = cut.slice(0, sp);
    }
    html = '<p>' + escTextNode(cut) + '</p>';
    truncated = true;
  }
  return { final_html: html, truncated };
}

// "Verify Read-Back" node, ported (match rule from the node's header:
// exact after whitespace normalisation -> exact_normalized; same
// visible text + same image count + every image URL present ->
// content_match; otherwise mismatch).
function verifyReadBack(expected, actual) {
  const norm = (s) => String(s || '').replace(/\r\n/g, '\n').replace(/\s+/g, ' ').trim();
  const stripTags = (s) => String(s || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  const imgSrcs = (s) => {
    const re = /<img[^>]*>/gi;
    const out = [];
    let m;
    while ((m = re.exec(String(s || ''))) !== null) {
      const src = m[0].match(/src\s*=\s*"([^"]*)"/i) || m[0].match(/src\s*=\s*'([^']*)'/i);
      if (src) out.push(src[1]);
    }
    return out;
  };
  const expectedSrcs = imgSrcs(expected);
  const actualSrcs = imgSrcs(actual);
  const missing = expectedSrcs.filter((u) => actualSrcs.indexOf(u) === -1);
  const exact = norm(expected) === norm(actual);
  const textEqual = stripTags(expected) === stripTags(actual);
  const imgCountEqual = expectedSrcs.length === actualSrcs.length;
  const allUrlsPresent = missing.length === 0;
  let match_type = 'mismatch';
  if (exact) match_type = 'exact_normalized';
  else if (textEqual && imgCountEqual && allUrlsPresent) match_type = 'content_match';
  return {
    match_type,
    ok: match_type !== 'mismatch',
    expected_length: String(expected || '').length,
    actual_length: String(actual || '').length,
    expected_image_count: expectedSrcs.length,
    actual_image_count: actualSrcs.length,
    missing_image_urls: missing,
  };
}

// Automation A executor: products/create payload in, description
// written back to the product. Mirrors workflow A's branch structure:
// skip when a description exists -> AI provider path (one scenario
// retry) -> template fallback (with the Alert AI Failed email) ->
// Parsed OK? / Template OK? gates -> update -> read-back verify.
async function executeAutoProductDescription(env, shop, product) {
  const state = await loadAppState(env.OAUTH_STORE, shop);
  const setup = state.setup;
  const notifyEmail = setup.notifyEmail || '';
  const productId = String(product.id ?? '').split('/').pop();
  if (!productId) return { executed: false, reason: 'no-product-id' };
  // Emptiness is judged on visible text, not raw HTML: Shopify's rich
  // text editor saves an empty paragraph ("<p></p>") when a merchant
  // merely clicks into the description box, and that must still count
  // as "no description" (found live 2026-12-25 on a fresh-store walk:
  // A skipped a visually blank product with description-not-empty).
  // Two adversarial-sweep refinements (2026-12-26): numeric whitespace
  // entities (&#160;) count as whitespace too, and embedded media
  // counts as CONTENT — a description that is only a size-chart
  // image or a video is something the merchant put there on purpose,
  // and overwriting it would destroy it.
  const rawHtml = String(product.body_html ?? '');
  const descText = rawHtml
    .replace(/<[^>]*>/g, ' ')
    .replace(/&(nbsp|#0*160|#x0*a0);?/gi, ' ')
    .replace(/&amp;/gi, '&')
    .trim();
  const hasMedia = /<(img|iframe|video|embed|object|audio|source)\b/i.test(rawHtml);
  if (descText !== '' || hasMedia) {
    return { executed: false, reason: 'description-not-empty' };
  }
  const provider = setup.aiProvider;
  let parsed = null;
  let aiError = null;
  let aiParsed = null;
  if (provider === 'claude' || provider === 'gemini') {
    for (let attempt = 0; attempt < 2; attempt++) {
      let resp;
      try {
        resp = provider === 'claude'
          ? await callClaudeDescription(env, product)
          : await callGeminiDescription(env, product);
      } catch (e) {
        aiError = e;
        aiParsed = null;
        break;
      }
      aiParsed = parseDescriptionResponse(resp, product, attempt);
      if (!aiParsed.retry) break;
    }
    if (aiParsed && !aiParsed.parse_error && aiParsed.description && aiParsed.word_count <= 80) {
      parsed = aiParsed;
    }
  }
  let description;
  let via;
  if (parsed) {
    description = parsed.description;
    via = provider;
  } else {
    const fallbackInput = aiError ? { error: { message: aiError.message } } : (aiParsed ?? {});
    const tpl = buildDescriptionFromTemplate(product, templateCategoryKey(setup.category), fallbackInput);
    if (provider === 'claude' || provider === 'gemini') {
      const errText = aiError
        ? aiError.message
        : (aiParsed && aiParsed.parse_error_message) || 'No AI key configured (template mode).';
      await sendMail(env, {
        to: notifyEmail,
        subject: 'Workflow A — AI description failed, template used instead.',
        text:
          'Workflow A — the AI description failed, so the description was written from the template instead. Please check the product before publishing.\n' +
          `Error: ${errText}\n` +
          `Product: ${product.title ?? ''} (ID ${product.id ?? ''}).\n` +
          'If the template also refused, nothing was written to Shopify.',
      });
    }
    if (tpl.parse_error || !tpl.description) {
      return { executed: false, reason: 'template-refused', detail: tpl.parse_error_message || '' };
    }
    description = tpl.description;
    via = 'template';
  }
  const { final_html } = buildFinalHtml(description);
  const putRes = await shopifyAdminFetch(env, shop, `/admin/api/${ADMIN_API_VERSION}/products/${productId}.json`, {
    method: 'PUT',
    body: JSON.stringify({ product: { id: Number(productId) || productId, body_html: final_html } }),
  });
  let putJson = null;
  if (putRes) {
    try { putJson = await putRes.json(); } catch { putJson = null; }
  }
  if (!putRes || !putRes.ok || !putJson || !putJson.product || !putJson.product.id) {
    const errMsg = !putRes ? 'no access token available for this shop' : `Shopify product update returned ${putRes.status}`;
    await sendMail(env, {
      to: notifyEmail,
      subject: 'Workflow A — Shopify Update Description failed.',
      text:
        'Workflow A — Shopify Update Description failed.\n' +
        `Error: ${errMsg}\n` +
        `Product: ${product.title ?? ''} (ID ${product.id ?? ''}).\n` +
        'Nothing was written to Shopify.',
    });
    // 429 / 5xx from Shopify is transient: flag it so the webhook
    // answers 503 and Shopify redelivers (the description is still
    // empty, so the redelivery re-runs the whole leg; a written
    // description would make it skip as not-empty). "No token" is
    // transient only when the shop HAS an install record (its token
    // machinery failed); with no install record there is nothing to
    // redeliver to, and the old 200 behaviour stands.
    const transient = putRes
      ? (putRes.status === 429 || putRes.status >= 500)
      : await hasInstallRecord(env.OAUTH_STORE, shop);
    return { executed: false, reason: 'shopify-update-failed', detail: errMsg, transient: transient || undefined };
  }
  let readBack = null;
  const getRes = await shopifyAdminFetch(env, shop, `/admin/api/${ADMIN_API_VERSION}/products/${productId}.json`, { method: 'GET' });
  if (getRes && getRes.ok) {
    const got = await getRes.json().catch(() => null);
    readBack = verifyReadBack(final_html, (got && got.product && got.product.body_html) ?? '');
    if (!readBack.ok) {
      await sendMail(env, {
        to: notifyEmail,
        subject: 'Workflow A — Read-back verification failed.',
        text:
          'Workflow A — READ-BACK VERIFICATION FAILED.\n' +
          `Product: ${product.title ?? ''} (ID ${product.id ?? ''}).\n` +
          'The description WAS written to Shopify, but what is stored does not match what we sent.\n' +
          `Match type: ${readBack.match_type}\n` +
          `Expected length: ${readBack.expected_length} | Stored length: ${readBack.actual_length}\n` +
          `Images expected: ${readBack.expected_image_count} | Images stored: ${readBack.actual_image_count}\n` +
          `Missing image URLs: ${JSON.stringify(readBack.missing_image_urls)}\n` +
          'Image status: none\n' +
          'This needs a human check - open the product and compare.',
      });
    }
  }
  return { executed: true, via, readBack: readBack ? readBack.match_type : 'unverified' };
}

// ---------------------------------------------------------------------
// Workflow J — New Order Alert (ported logic)
// ---------------------------------------------------------------------

// Verbatim from workflow J's "Shopify Get Customer Orders" node.
const ORDERS_BY_EMAIL_QUERY =
  'query OrdersByEmail($q: String!) { orders(first: 100, query: $q) { edges { node { id name totalPriceSet { shopMoney { amount } } } } } }';

// "Compute LTV And Risk" node, ported verbatim (`webhook` is the
// orders/create payload, `history` the GraphQL response JSON).
function computeOrderAlert(webhook, history) {
  const edges = (history && history.data && history.data.orders && history.data.orders.edges) || [];
  let ltv = 0;
  for (const e of edges) { ltv += parseFloat((e.node && e.node.totalPriceSet && e.node.totalPriceSet.shopMoney && e.node.totalPriceSet.shopMoney.amount) || 0); }
  const order_count = edges.length;
  const total = parseFloat(webhook.total_price || 0);
  const billing_country = (webhook.billing_address && webhook.billing_address.country_code) || '';
  const shipping_country = (webhook.shipping_address && webhook.shipping_address.country_code) || '';
  let risk_flag = 'ok';
  let risk_reason = '';
  if (billing_country && shipping_country && billing_country !== shipping_country) {
    risk_flag = 'review';
    risk_reason = 'Billing and shipping countries differ (' + billing_country + ' vs ' + shipping_country + ').';
  } else if (order_count === 0 && total > 200) {
    risk_flag = 'review';
    risk_reason = 'First order over $200.';
  } else if (total > 500) {
    risk_flag = 'review';
    risk_reason = 'High-value order over $500.';
  }
  const items = (webhook.line_items || []).map((li) => (li.title || '') + ' x' + (li.quantity || 1)).join('; ');
  return {
    order_number: webhook.name || '',
    order_total: total,
    currency: webhook.currency || 'USD',
    customer_email: webhook.email || '',
    customer_name: (webhook.customer && webhook.customer.first_name) || '',
    items,
    customer_ltv: Math.round(ltv * 100) / 100,
    order_count,
    billing_country,
    shipping_country,
    risk_flag,
    risk_reason,
  };
}

// Automation J executor: orders/create payload in, alert email out.
// Subject/body are workflow J's two Gmail nodes verbatim (normal and
// REVIEW variants); the recipient is the shop's setup notification
// email (the wizard's PASTE-YOUR-EMAIL-HERE slot).
async function executeNewOrderAlert(env, shop, order) {
  const state = await loadAppState(env.OAUTH_STORE, shop);
  const to = state.setup.notifyEmail || '';
  if (!to) return { executed: false, reason: 'no-notify-email' };
  const email = order.email || '';
  let history = { data: { orders: { edges: [] } } };
  if (email) {
    const res = await shopifyAdminFetch(env, shop, `/admin/api/${ADMIN_API_VERSION}/graphql.json`, {
      method: 'POST',
      body: JSON.stringify({ query: ORDERS_BY_EMAIL_QUERY, variables: { q: 'email:' + email } }),
    });
    if (!res || res.status === 429 || res.status >= 500) {
      // Computing LTV/risk on a silently emptied history mislabels
      // the customer in the alert. A transient lookup failure is a
      // retryable event, not an empty history: signal it so the
      // webhook answers 503 and Shopify redelivers.
      return { executed: false, reason: 'history-lookup-failed', transient: true };
    }
    if (res.ok) {
      const got = await res.json().catch(() => null);
      if (got) history = got;
    } else {
      console.log(`order alert history lookup failed shop=${shop} status=${res.status}`);
    }
  }
  const a = computeOrderAlert(order, history);
  const high = a.risk_flag === 'review';
  const subject = high ? 'REVIEW — new order alert' : 'New order alert';
  const text = high
    ? `REVIEW — new order ${a.order_number} — $${a.order_total} ${a.currency}\nCustomer: ${a.customer_email} (LTV $${a.customer_ltv}, order #${a.order_count})\nItems: ${a.items}\nRisk flag: REVIEW — ${a.risk_reason} This is an alert only; the order is NOT held or cancelled.`
    : `New order ${a.order_number} — $${a.order_total} ${a.currency}\nCustomer: ${a.customer_email} (LTV $${a.customer_ltv}, order #${a.order_count})\nItems: ${a.items}\nRisk: ok — no review flag.`;
  const sent = await sendMail(env, { to, subject, text });
  return { executed: sent.ok, reason: sent.ok ? undefined : sent.reason, transport: sent.transport, risk: a.risk_flag, transient: (!sent.ok && isTransientMailFailure(sent)) || undefined };
}

// Execution webhook entry: products/create -> A, orders/create -> J.
// After a valid HMAC the endpoint always answers 200 (Shopify retries
// non-2xx deliveries; a failed automation must not turn into a retry
// storm) and the outcome is reported in the body + function log.
async function handleExecutionWebhook(request, env, topic) {
  const raw = await request.text();
  const hmac = request.headers.get('X-Shopify-Hmac-Sha256') ?? '';
  const matched = await validateWebhookHmacAny(raw, hmac, env);
  if (matched === 'none') return json({ ok: false, code: 'BAD_HMAC' }, 401);
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return json({ ok: false, code: 'BAD_JSON' }, 400);
  }
  const shop = normalizeShop(request.headers.get('X-Shopify-Shop-Domain'));
  if (!shop) return json({ ok: false, code: 'BAD_SHOP' }, 400);
  const state = await loadAppState(env.OAUTH_STORE, shop);
  const entityId = String(payload.id ?? '');

  if (topic === 'products/create') {
    // Stage 2: products/create feeds two automations — A (product
    // description, the stage-1 behaviour, kept as the flat response
    // shape) and I (new product promo, reported under `also.I` when
    // it is switched on). Each has its own switch and dedup key.
    const runOne = async (id) => {
      if (!automationEnabled(state, id)) return { executed: false, reason: 'automation-off' };
      const dedupKey = `exec:${shop}:${topic}:${entityId}:${id}`;
      if (entityId && (await env.OAUTH_STORE.get(dedupKey))) return { executed: false, reason: 'duplicate' };
      try {
        const result = id === 'A'
          ? await executeAutoProductDescription(env, shop, payload)
          : await executeProductPromo(env, shop, payload, state);
        if (entityId && result.executed) {
          await env.OAUTH_STORE.put(dedupKey, '1', { expirationTtl: 3600 });
        }
        return result;
      } catch (e) {
        console.log(`exec webhook topic=${topic} shop=${shop} wf=${id} error=${String(e?.message ?? e).slice(0, 200)}`);
        return { executed: false, reason: 'execution-error' };
      }
    };
    const aResult = await runOne('A');
    const iOn = automationEnabled(state, 'I');
    const out = { ok: true, ...aResult };
    if (iOn) out.also = { I: await runOne('I') };
    console.log(`exec webhook topic=${topic} shop=${shop} A=${JSON.stringify(aResult).slice(0, 120)} I=${iOn ? JSON.stringify(out.also?.I ?? null).slice(0, 120) : 'off'}`);
    // Transient failure (2026-12-27): every outcome used to be
    // answered 200, so Shopify never redelivered and a transient
    // failure inside a webhook leg was a permanent loss. When a leg
    // flags its failure transient, answer 503: Shopify redelivers,
    // and each leg's own guards (A skips a non-empty description, I
    // has its dedup key, both only record on executed) keep the
    // redelivery from duplicating the side effect.
    if (aResult.transient || (out.also && out.also.I && out.also.I.transient)) {
      return json({ ...out, ok: false, retryable: true }, 503);
    }
    return json(out);
  }

  if (topic === 'checkouts/create' || topic === 'checkouts/update') {
    // Stage 2: workflow E enrols the checkout into the delayed
    // recovery queue; the sends themselves happen from /internal/tick.
    // Both events feed the same enrolment: in the standard storefront
    // flow the create payload carries NO email yet (the checkout exists
    // before the customer types one), so create alone would enrol
    // almost nothing — the update event that adds the email is the one
    // that enrols. Dedup is shared across the two topics and the job
    // list itself is keyed by checkout id, so a checkout enrols once.
    if (!automationEnabled(state, 'E')) {
      return json({ ok: true, executed: false, reason: 'automation-off' });
    }
    // The dedup entity is the checkout's derived identity, NOT
    // payload.id: production checkouts payloads carry no usable id
    // (see checkoutIdentityOf), so keying on payload.id left this key
    // permanently disengaged.
    const coId = checkoutIdentityOf(payload);
    const dedupKey = `exec:${shop}:checkouts:${coId}:E`;
    if (coId && (await env.OAUTH_STORE.get(dedupKey))) {
      return json({ ok: true, executed: false, reason: 'duplicate' });
    }
    try {
      const enq = await enqueueCheckoutJob(env, shop, payload);
      if (!enq.executed) {
        console.log(`exec webhook topic=${topic} shop=${shop} E skipped=${enq.reason} checkout=${enq.checkoutId || ''}`);
        return json({ ok: true, executed: false, reason: enq.reason });
      }
      if (coId) await env.OAUTH_STORE.put(dedupKey, '1', { expirationTtl: 3600 });
      console.log(`exec webhook topic=${topic} shop=${shop} E queued checkout=${enq.checkoutId} rawId=${payload.id ? 'present' : 'empty'}`);
      return json({ ok: true, executed: true, queued: true });
    } catch (e) {
      // Enrolment is a pure KV write — a throw here is a storage
      // failure, transient by nature. Answer 503 so Shopify
      // redelivers instead of the checkout being lost for good.
      console.log(`exec webhook topic=${topic} shop=${shop} error=${String(e?.message ?? e).slice(0, 200)}`);
      return json({ ok: false, executed: false, reason: 'execution-error', retryable: true }, 503);
    }
  }

  // orders/create -> workflow J (stage-1 behaviour, unchanged).
  if (!automationEnabled(state, 'J')) {
    console.log(`exec webhook topic=${topic} shop=${shop} skipped=automation-off`);
    return json({ ok: true, executed: false, reason: 'automation-off' });
  }
  const dedupKey = `exec:${shop}:${topic}:${entityId}`;
  if (entityId && (await env.OAUTH_STORE.get(dedupKey))) {
    console.log(`exec webhook topic=${topic} shop=${shop} skipped=duplicate id=${entityId}`);
    return json({ ok: true, executed: false, reason: 'duplicate' });
  }
  try {
    const result = await executeNewOrderAlert(env, shop, payload);
    if (entityId && result.executed) {
      await env.OAUTH_STORE.put(dedupKey, '1', { expirationTtl: 3600 });
    }
    console.log(`exec webhook topic=${topic} shop=${shop} result=${JSON.stringify(result).slice(0, 200)}`);
    if (result.transient) return json({ ok: false, retryable: true, ...result }, 503);
    return json({ ok: true, ...result });
  } catch (e) {
    console.log(`exec webhook topic=${topic} shop=${shop} error=${String(e?.message ?? e).slice(0, 200)}`);
    return json({ ok: true, executed: false, reason: 'execution-error' });
  }
}

// ===========================================================================
// Cloud execution engine — stage 2 (added 2026-12-23, app-review 2.1.1).
//
// Stage 1 wired A (products/create) and J (orders/create). This section
// wires every remaining catalog automation into the same backend:
//
//   B  POST /api/app/listing-ingest   (session-token auth; the workflow's
//      own trigger is an n8n webhook whose only caller is the desktop
//      wizard — the cloud equivalent is this authenticated ingest
//      endpoint; the payload contract and the success/failure response
//      bodies are the workflow's own)
//   C  POST /webhooks/inbound-email  (HMAC-signed; see the note at the
//   D  POST /webhooks/inbound-email   handler — the workflows' real
//      trigger is a Gmail poll of the MERCHANT's mailbox, which this
//      app has no channel to; the execution logic is fully ported and
//      reachable through the signed endpoint)
//   E  POST /webhooks/checkouts-create + /webhooks/checkouts-update
//      -> KV delayed job, advanced by
//      the scheduler tick (30-minute wait, day-2 follow-up)
//   I  products/create (same webhook as A; separate switch + dedup)
//   0/F/G/H/K/L  POST /internal/tick  (secret-gated scheduler entry an
//      external timer calls every minute/hour; per-shop due checks run
//      against appstate schedules + KV last-run records)
//
// All generation / drafting / alert logic is ported from the workflow
// JSONs in ~/workspace/ai-course-shopify/workflows/ — prompts, parse
// validation, template fallbacks and alert texts are the workflows' own.
// Deliberate cloud adaptations, each flagged again in the stage-2
// report:
//   * Google Sheets run-logs are omitted (merchant infrastructure the
//     cloud model does not have — same call as stage 1), EXCEPT the
//     rows other nodes READ back: F's Review Requests log (drives the
//     reminder leg) and the I/K sent-today counts (drive the outreach
//     cap) are kept as KV "sent logs" (sentlog:{shop}:{wf}).
//   * "Gmail Create Draft" (C/D) cannot write into a mailbox the app
//     has no access to: the finished draft is delivered to the shop's
//     notification address via sendMail() for the owner to send.
//   * I/K discount QR codes: sendMail() is text-only, so the promo
//     email always uses the workflow's own No-QR body text (identical
//     wording; the QR PNG attachment is the only difference).
//   * Alert nodes that exist in a workflow JSON but have NO incoming
//     connection there (they can never fire in n8n either) are NOT
//     sent: "Alert AI Failed" is dead in D, E, F, G, H, I and K. It is
//     wired — and therefore sent — only in A, C (QA stage only) and L.
//   * Buyer settings the wizard substitutes into the JSONs (supplier
//     email/name, store name, offer text, review form URL, featured
//     product, discount code/percent/days, low-stock threshold, F's
//     review day counts, C's policy texts) are read from appstate
//     setup.* when present and otherwise fall back to the wizard's own
//     defaults / the JSONs' factory placeholder values. The embedded
//     UI has no fields for them yet — they are configuration seams,
//     listed as gaps in the stage-2 report.
// ===========================================================================

// ---------------------------------------------------------------------
// KV helpers: sent logs + scheduler state
// ---------------------------------------------------------------------

async function readSentLog(env, shop, wf) {
  const raw = await env.OAUTH_STORE.get(`sentlog:${shop}:${wf}`);
  if (!raw) return [];
  try {
    const rows = JSON.parse(raw);
    return Array.isArray(rows) ? rows : [];
  } catch {
    return [];
  }
}

async function appendSentLog(env, shop, wf, entry) {
  const rows = await readSentLog(env, shop, wf);
  rows.push(entry);
  await env.OAUTH_STORE.put(`sentlog:${shop}:${wf}`, JSON.stringify(rows.slice(-500)));
}

async function readTickState(env, shop, scope = '') {
  const raw = await env.OAUTH_STORE.get(`tickstate:${scope}${shop}`);
  if (!raw) return { runs: {} };
  try {
    const s = JSON.parse(raw);
    return s && typeof s === 'object' && s.runs ? s : { runs: {} };
  } catch {
    return { runs: {} };
  }
}

async function markTickRun(env, shop, key, ts, scope = '') {
  const s = await readTickState(env, shop, scope);
  s.runs[key] = ts;
  await env.OAUTH_STORE.put(`tickstate:${scope}${shop}`, JSON.stringify(s));
}

// Undo a claim made by markTickRun (claim-before-run in runTickForShop):
// restores the leg's previous mark, or removes it when there was none,
// so a leg whose execution threw stays due for the next tick.
async function restoreTickRun(env, shop, key, prev, scope = '') {
  const s = await readTickState(env, shop, scope);
  if (prev === undefined) delete s.runs[key];
  else s.runs[key] = prev;
  await env.OAUTH_STORE.put(`tickstate:${scope}${shop}`, JSON.stringify(s));
}

async function listInstalledShops(env) {
  const raw = await env.OAUTH_STORE.get('shops:index');
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr.filter((s) => typeof s === 'string') : [];
  } catch {
    return [];
  }
}

// ---------------------------------------------------------------------
// Shopify Admin helpers (GraphQL + REST) on the shop's install token
// ---------------------------------------------------------------------

async function shopifyGraphQL(env, shop, query, variables) {
  const res = await shopifyAdminFetch(env, shop, `/admin/api/${ADMIN_API_VERSION}/graphql.json`, {
    method: 'POST',
    body: JSON.stringify(variables ? { query, variables } : { query }),
  });
  if (!res) return null;
  const got = await res.json().catch(() => null);
  return got;
}

async function shopifyRest(env, shop, path, init = {}) {
  const res = await shopifyAdminFetch(env, shop, path, init);
  if (!res) return { status: 0, json: null };
  return { status: res.status, json: await res.json().catch(() => null) };
}

// Is a GraphQL response a TRANSIENT transport failure (worth a
// retry next tick) rather than data? True when there is no usable
// response at all (no token / network / unparseable — shopifyGraphQL
// collapses those to null) or when Shopify reports throttling.
// A response carrying data (even partial data with errors) is NOT
// classified transient here — the leg's own shape checks decide.
function graphqlTransientFailure(resp) {
  if (!resp) return true;
  const errs = Array.isArray(resp.errors) ? resp.errors : [];
  if (errs.some((x) => x && x.extensions && x.extensions.code === 'THROTTLED')) return true;
  if (!resp.data && errs.length > 0 && errs.some((x) => /throttl|rate limit|temporar|unavailable|timed? ?out/i.test(String((x && x.message) || '')))) return true;
  return false;
}

// ---------------------------------------------------------------------
// AI transport: raw provider calls in the workflows' own request shapes.
// A failed HTTP call becomes an { error: { message } } item at the
// caller, exactly like the n8n HTTP nodes' continue-on-fail output, so
// the workflows' "AI Response OK?" checks and fallbackReason() texts
// behave the same.
// ---------------------------------------------------------------------

async function callClaudeRaw(env, { model, system, user, schema, maxTokens }) {
  const key = env.ANTHROPIC_API_KEY;
  if (!key) throw new Error('No AI key configured (template mode).');
  const body = {
    model: model || env.HANDSOFF_CLAUDE_MODEL || 'claude-opus-5-5',
    max_tokens: maxTokens || 1024,
    system,
    messages: [{ role: 'user', content: user }],
  };
  if (schema) body.output_config = { format: { type: 'json_schema', schema } };
  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`Claude API ${res.status}: ${(await res.text().catch(() => '')).slice(0, 200)}`);
  }
  return res.json();
}

async function callGeminiRaw(env, { model, system, user, schema, maxTokens }) {
  const key = env.GEMINI_API_KEY;
  if (!key) throw new Error('No AI key configured (template mode).');
  const m = model || env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon';
  const generationConfig = { responseMimeType: 'application/json', maxOutputTokens: maxTokens || 1024 };
  if (schema) generationConfig.responseSchema = schema;
  const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
    body: JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: user }] }],
      systemInstruction: { parts: [{ text: system }] },
      generationConfig,
    }),
  });
  if (!res.ok) {
    throw new Error(`Gemini API ${res.status}: ${(await res.text().catch(() => '')).slice(0, 200)}`);
  }
  return res.json();
}

// The text-extraction + refusal handling repeated verbatim at the top
// of every workflow Parse node.
function extractAiText(item) {
  let raw = '';
  let refused = false;
  let refusal_message = '';
  if (Array.isArray(item.content)) {
    const textBlock = item.content.find((b) => b && b.type === 'text');
    raw = (textBlock && textBlock.text) || '';
    if (item.stop_reason === 'refusal') {
      refused = true;
      refusal_message = 'AI refused the request (stop_reason: refusal).';
    }
  } else if (Array.isArray(item.candidates)) {
    const parts = (item.candidates[0] && item.candidates[0].content && item.candidates[0].content.parts) || [];
    const textPart = parts.find((p) => p && typeof p.text === 'string');
    raw = (textPart && textPart.text) || '';
    const finish = item.candidates[0] && item.candidates[0].finishReason;
    if (finish === 'SAFETY') {
      refused = true;
      refusal_message = 'AI refused the request (finishReason: SAFETY).';
    }
  } else if (item.promptFeedback && item.promptFeedback.blockReason) {
    refused = true;
    refusal_message = 'AI refused the request (blockReason: ' + item.promptFeedback.blockReason + ').';
  }
  raw = raw.replace(/^```json\s*/i, '').replace(/```\s*$/, '').trim();
  return { raw, refused, refusal_message };
}

function parseAiJson(item) {
  const { raw, refused, refusal_message } = extractAiText(item);
  let parsed = null;
  let parse_error = false;
  let parse_error_message = '';
  if (refused) {
    parse_error = true;
    parse_error_message = refusal_message;
  } else {
    try { parsed = JSON.parse(raw); } catch (e) { parse_error = true; parse_error_message = 'AI reply was not valid JSON: ' + e.message; }
  }
  return { parsed, parse_error, parse_error_message };
}

// The fallbackReason() helper repeated verbatim in every template node.
function fallbackReasonOf(input) {
  if (input && input.error) {
    return 'AI call failed: ' + (input.error.message || input.error.code || 'unknown error');
  }
  if (input && input.parse_error) {
    return 'AI reply failed validation: ' + (input.parse_error_message || 'unknown parse error');
  }
  return 'no AI key configured (template mode)';
}

// The pick() rotation helper repeated verbatim in the template nodes.
function pickByHash(key, n) {
  let h = 0;
  const s = String(key == null ? '' : key);
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return h % n;
}

// The workflows' AI chain, once: provider off -> template(null); call
// failed / response not OK -> template(error item); parse failed ->
// template(parse item); else the parsed item. `parse` returns an item
// carrying parse_error/parse_error_message; `template` returns the
// final item.
async function aiOrTemplate(env, state, spec, parse, template) {
  const provider = state.setup.aiProvider;
  if (provider !== 'claude' && provider !== 'gemini') return template(null);
  let item;
  try {
    item = provider === 'claude' ? await callClaudeRaw(env, spec.claude) : await callGeminiRaw(env, spec.gemini);
  } catch (e) {
    return template({ error: { message: String(e?.message ?? e) } });
  }
  if (!((item.content || item.candidates) && !item.error)) return template(item);
  const parsed = parse(item);
  if (parsed.parse_error) return template(parsed);
  return parsed;
}

function notifyEmailOf(state) {
  return state.setup.notifyEmail || '';
}

async function alertOwner(env, state, subject, text) {
  const to = notifyEmailOf(state);
  if (!to) return { ok: false, transport: 'none', reason: 'no-notify-email' };
  return sendMail(env, { to, subject, text });
}

// Buyer-setting seams: values the desktop wizard substitutes into the
// workflow JSONs at install time. Read from appstate setup.* when a
// future UI (or a direct state write) provides them; otherwise the
// wizard defaults / factory placeholders below apply.
function seamStr(state, key, fallback) {
  const v = state.setup ? state.setup[key] : undefined;
  return typeof v === 'string' && v.trim() ? v : fallback;
}
function seamNum(state, key, fallback) {
  const v = state.setup ? state.setup[key] : undefined;
  const n = typeof v === 'number' ? v : (typeof v === 'string' && v.trim() ? Number(v) : NaN);
  return Number.isFinite(n) ? n : fallback;
}

// Resolve the store's display name for outbound email (H report header,
// F review emails, L repurchase sign-off). The wizard-era 'storeName'
// seam stays as an explicit override (the H/L editors expose it), but
// when the merchant never set it the name comes from Shopify itself —
// the previous hard-coded demo fallback ('Atlas Apparel Demo') leaked
// into live mail for every app-line shop (found in self-test
// 2026-12-25). Cached per shop for 7 days; last resort is a humanized
// subdomain.
const SHOP_NAME_QUERY = 'query ShopName { shop { name } }';
async function resolveStoreName(env, shop, state) {
  const seam = seamStr(state, 'storeName', '');
  if (seam) return seam;
  try {
    const cached = await env.OAUTH_STORE.get(`storename:${shop}`);
    if (typeof cached === 'string' && cached.trim()) return cached;
  } catch { /* cache is best-effort */ }
  try {
    const resp = await shopifyGraphQL(env, shop, SHOP_NAME_QUERY);
    const name = resp && resp.data && resp.data.shop && resp.data.shop.name;
    if (typeof name === 'string' && name.trim()) {
      try { await env.OAUTH_STORE.put(`storename:${shop}`, name, { expirationTtl: 7 * 24 * 3600 }); } catch { /* best-effort */ }
      return name;
    }
  } catch { /* fall through to the subdomain */ }
  return shop.replace(/\.myshopify\.com$/, '').split('-').map((w) => (w ? w[0].toUpperCase() + w.slice(1) : w)).join(' ');
}

// ---------------------------------------------------------------------
// Scheduler due logic. Schedules are evaluated in UTC (the appstate
// carries no per-shop timezone; the n8n originals ran on the merchant's
// own machine clock).
// ---------------------------------------------------------------------

function scheduleOf(state, id) {
  const cat = AUTOMATION_CATALOG.find((c) => c.id === id);
  if (!cat) return '';
  const ov = state.overrides[id] ?? {};
  return typeof ov.schedule === 'string' && cat.schedules.includes(ov.schedule) ? ov.schedule : cat.defSchedule;
}

function utcDayKey(ts) {
  return new Date(ts).toISOString().slice(0, 10);
}

function scheduleDue(schedule, lastRun, now) {
  if (schedule === 'Weekly on Monday' || schedule === 'Weekly on Friday') {
    const want = schedule === 'Weekly on Monday' ? 1 : 5;
    if (new Date(now).getUTCDay() !== want) return false;
    return !lastRun || utcDayKey(lastRun) !== utcDayKey(now);
  }
  if (!lastRun) return true;
  if (schedule === 'Every 12 hours') return now - lastRun >= 12 * 60 * 60 * 1000;
  if (schedule === 'Daily') return utcDayKey(lastRun) !== utcDayKey(now);
  return false;
}

function dailyDue(lastRun, now) {
  return !lastRun || utcDayKey(lastRun) !== utcDayKey(now);
}

// ISO week key, matching the $now.year + '-W' + $now.weekNumber the
// I/K template nodes rotate on (Luxon ISO week, calendar year).
function isoWeekKey(ts) {
  const d = new Date(Date.UTC(new Date(ts).getUTCFullYear(), new Date(ts).getUTCMonth(), new Date(ts).getUTCDate()));
  const dayNum = (d.getUTCDay() + 6) % 7;
  d.setUTCDate(d.getUTCDate() - dayNum + 3);
  const firstThursday = new Date(Date.UTC(d.getUTCFullYear(), 0, 4));
  const fday = (firstThursday.getUTCDay() + 6) % 7;
  firstThursday.setUTCDate(firstThursday.getUTCDate() - fday + 3);
  const week = 1 + Math.round((d - firstThursday) / (7 * 24 * 60 * 60 * 1000));
  return new Date(ts).getUTCFullYear() + '-W' + week;
}

// ---------------------------------------------------------------------
// Workflow 0 — Shopify Token Refresher (cloud form)
//
// The n8n original exchanges a fresh token via client_credentials and
// PATCHes it into the merchant's n8n credential. The cloud store IS
// the credential store: getValidAccessToken() already performs the
// exchange (refresh_token grant, then Workflow 0's own
// client_credentials grant) and persists the result into the install
// record — that persistence is the PATCH step's cloud equivalent, so
// no second refresh implementation exists. What the tick adds, and
// what makes the UI switch real, is the PROACTIVE run: every 12 hours
// the token is force-refreshed even when nothing else needs it, and a
// failed exchange sends workflow 0's own alert. When 0 is off, no
// proactive refresh and no alert happen (the lazy refresh inside
// getValidAccessToken() remains — it is request infrastructure, not
// workflow 0). The PATCH-failure alert has no cloud counterpart: the
// write that would fail is the same KV put that persists the token,
// and its failure surfaces as a tick error in the function log.
// ---------------------------------------------------------------------

async function executeTokenRefresher(env, shop, state) {
  const key = await encKeyB64(env);
  const before = await loadInstallRecord(env.OAUTH_STORE, key, shop);
  if (!before) return { executed: false, reason: 'no-install-record' };
  await getValidAccessToken(env, shop, true);
  const after = await loadInstallRecord(env.OAUTH_STORE, key, shop);
  const refreshed = !!after && (after.accessToken !== before.accessToken || after.tokenExpiresAt !== before.tokenExpiresAt);
  if (refreshed) return { executed: true, refreshed: true };
  await alertOwner(
    env,
    state,
    'ALERT: Shopify token refresh failed (exchange)',
    `Shopify token refresh failed at the exchange step (${new Date().toISOString()}). The access token was NOT renewed. Check the "Shopify Client Credentials" credential (API key + secret) and re-run Workflow 0 manually. If this is the second failure in a row, the token is expired and the course workflows will start failing.`,
  );
  return { executed: false, reason: 'exchange-failed', alerted: true };
}

// ---------------------------------------------------------------------
// Workflow G — Inventory Alert + Supplier Email
// ---------------------------------------------------------------------

const INVENTORY_LEVELS_QUERY = 'query InventoryLevels { products(first: 50) { edges { node { id title vendor variants(first: 20) { edges { node { id sku title inventoryQuantity inventoryItem { tracked } } } } } } } }';

const SUPPLIER_SYSTEM_PROMPT = `PROMPT v1.0 — Supplier Restock Email

You write a restock email to a clothing supplier for a Shopify menswear store. Plain English, no hype, no emojis. Use ONLY the facts given — SKU, product title, stock on hand, and the low-stock line. List every low-stock SKU with its numbers. Never invent a quantity to order: ask the supplier to confirm the restock quantity and lead time. Keep it under 150 words.

Return ONLY a JSON object with exactly these keys: {"email_subject": string, "email_body": string, "low_stock_count": integer}. low_stock_count must equal the number of low-stock SKUs you were given.`;

const SUPPLIER_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { email_subject: { type: 'string' }, email_body: { type: 'string' }, low_stock_count: { type: 'integer' } },
  required: ['email_subject', 'email_body', 'low_stock_count'],
  additionalProperties: false,
};
const SUPPLIER_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { email_subject: { type: 'STRING' }, email_body: { type: 'STRING' }, low_stock_count: { type: 'INTEGER' } },
  required: ['email_subject', 'email_body', 'low_stock_count'],
};

// Compute Low Stock, verbatim logic. The wizard substitutes
// __LOW_STOCK_COUNT__ (buyer setting lowStockCount, default 10); the
// shipped code itself has no fallback, so the cloud uses the wizard
// default when the seam is unset.
function computeLowStock(inv, threshold) {
  const low_stock = [];
  for (const e of (inv.data?.products?.edges || [])) {
    const product = e.node || {};
    for (const v of (product.variants?.edges || [])) {
      const variant = v.node || {};
      // Adversarial sweep (2026-12-26): a variant whose inventory
      // is NOT tracked reports inventoryQuantity null, which the
      // ?? 0 below turned into a permanent false low-stock alert
      // (the merchant chose not to track it — there is no stock
      // level to alert on). Skip explicitly untracked variants;
      // a variant with no inventoryItem data at all keeps the
      // legacy behaviour.
      if (variant.inventoryItem && variant.inventoryItem.tracked === false) continue;
      // Cloud fix (2026-12-25): the source workflow skipped SKU-less
      // variants entirely, so a shop whose products carry no SKU (the
      // common case for hand-created products) could never trigger a
      // low-stock alert. Keep them, labelled '(no SKU)'.
      const sku = variant.sku || '(no SKU)';
      const stock = variant.inventoryQuantity ?? 0;
      if (stock < threshold) {
        low_stock.push({ sku, product_title: product.title || '', variant_title: variant.title || '', vendor: product.vendor || '', stock_on_hand: stock });
      }
    }
  }
  return { low_stock, low_stock_count: low_stock.length, low_stock_threshold: threshold, scanned_at: new Date().toISOString() };
}

function parseSupplierEmail(item, facts) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let email_subject = '';
  let email_body = '';
  let low_stock_count = 0;
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.email_subject !== 'string' || typeof parsed.email_body !== 'string' || typeof parsed.low_stock_count !== 'number') {
      err = true;
      errMsg = 'AI reply JSON is missing email_subject (string), email_body (string) or low_stock_count (number).';
    } else {
      email_subject = parsed.email_subject.trim();
      email_body = parsed.email_body.trim();
      low_stock_count = parsed.low_stock_count;
      if (!email_body) { err = true; errMsg = 'AI returned an empty email body.'; }
      else if (low_stock_count !== facts.low_stock_count) { err = true; errMsg = 'AI low_stock_count (' + low_stock_count + ') does not match the scanned count (' + facts.low_stock_count + ').'; }
    }
  }
  return { supplier_email: facts.supplier_email, email_subject, email_body, low_stock_count, parse_error: err, parse_error_message: errMsg };
}

// Build Supplier Email From Template, verbatim logic.
function buildSupplierEmailFromTemplate(input, facts) {
  const supplierName = facts.supplier_name || 'Supplier';
  const lowStock = Array.isArray(facts.low_stock) ? facts.low_stock : [];
  const threshold = facts.low_stock_threshold;
  const lines = lowStock.map((s) => '- ' + (s.sku || '') + ' | ' + (s.product_title || '') + ' | ' + (s.stock_on_hand ?? 0) + ' on hand (low-stock line: ' + threshold + ' units)').join('\n');
  const subjects = [
    'Restock request - ' + lowStock.length + ' SKUs below ' + threshold + ' units',
    'Low stock: ' + lowStock.length + ' items need restocking',
    'Restock needed - ' + lowStock.length + ' SKUs at or below ' + threshold + ' units',
  ];
  const bodies = [
    'Hi ' + supplierName + ',\n\nThe following items are running low in our store. Could you please confirm the restock quantity and lead time for each?\n\n' + lines + '\n\nThanks!',
    'Hi ' + supplierName + ',\n\nWe need to restock the items below. Please let us know the quantity you can supply and the expected delivery date.\n\n' + lines + '\n\nThanks!',
  ];
  const firstSku = lowStock.length ? (lowStock[0].sku || '') : '';
  const email_subject = subjects[pickByHash(firstSku, subjects.length)];
  const email_body = bodies[pickByHash(firstSku + String(lowStock.length), bodies.length)];
  return { supplier_email: facts.supplier_email, email_subject, email_body, low_stock_count: lowStock.length, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

async function executeInventoryAlert(env, shop, state, now = Date.now(), scope = '') {
  const threshold = seamNum(state, 'lowStockCount', 10);
  const inv = await shopifyGraphQL(env, shop, INVENTORY_LEVELS_QUERY);
  // FIX-G (2026-12-27): a GraphQL error body (e.g. PARSE_ERROR) is a
  // truthy object carrying `errors` and no `data`. The old code only
  // rejected a null response, so an unparseable query fell through
  // and computeLowStock silently reported lowStock:0 — Shopify never
  // executed the query at all (Dev Dashboard log, request
  // 7b64cb5f-…-1798308839: PARSE_ERROR on API 2026-10; the shipped
  // INVENTORY_LEVELS_QUERY was missing one closing brace). Treat
  // errors / missing data as a lookup failure and log it; never
  // report it as "no low stock".
  if (!inv || inv.errors || !inv.data) {
    console.log(`exec G shop=${shop} inventory-lookup-failed errors=${JSON.stringify(inv && inv.errors ? inv.errors : null).slice(0, 300)}`);
    // A transient lookup failure (throttling / no response) must not
    // consume the leg's period: throw so the tick rolls the run mark
    // back and retries. A permanent GraphQL error (e.g. the
    // PARSE_ERROR of FIX-G) keeps the old return — retrying a broken
    // query every tick would only spam the log.
    if (graphqlTransientFailure(inv)) throw new Error('transient inventory lookup failure (G)');
    return { executed: false, reason: 'inventory-lookup-failed' };
  }
  const computed = computeLowStock(inv, threshold);
  if (computed.low_stock_count === 0) return { executed: true, lowStock: 0 };
  // Per-recipient send guard (2026-12-27): when a send throws AFTER
  // another mail in this leg already went out, the tick rolls the
  // leg's run mark back and retries the whole leg. Without a guard
  // the retry re-sends the finished mail (reproduced in
  // test-tick-scope S9). G's sends are recorded in the sentlog under
  // the leg's own schedule period at the tick's clock (day / 12h /
  // ISO week), so a retry inside the same period skips finished
  // recipients and only attempts the missing ones, while the next
  // legitimate period sends normally. Same pattern as F/I/K.
  const gSchedule = scheduleOf(state, 'G');
  const gPeriod = `${scope}` + (gSchedule === 'Every 12 hours' ? `12h:${Math.floor(now / (12 * 60 * 60 * 1000))}` : gSchedule === 'Daily' ? `day:${utcDayKey(now)}` : `week:${isoWeekKey(now)}`);
  const gLogRes = await readSentLogSafe(env, shop, 'G');
  // The sentlog is this leg's dedup record: if it cannot be read,
  // sending blind could duplicate the whole period. Fail the leg
  // (mark rolls back) instead of guessing.
  if (!gLogRes.ok) throw new Error('transient sentlog read failure (G)');
  const gSent = (kind) => gLogRes.rows.some((r) => r && r.kind === kind && r.period === gPeriod);
  // Alert Low Stock (owner) fires before the supplier chain, as wired.
  if (!gSent('owner')) {
    const ownerRes = await alertOwner(
      env,
      state,
      `Low stock: ${computed.low_stock[0].product_title} (${computed.low_stock_count} SKU(s))`,
      'Workflow G — Low stock detected.\n' +
        computed.low_stock.map((s) => '- ' + s.product_title + ' | SKU ' + s.sku + ' | ' + s.stock_on_hand + ' on hand').join('\n') +
        `\nBelow the low-stock line of ${computed.low_stock_threshold} units. Reorder before these run out.`,
    );
    if (ownerRes && !ownerRes.ok) throwIfTransientMailFailure(ownerRes, 'G owner alert');
    if (ownerRes && ownerRes.ok) await appendSentLog(env, shop, 'G', { kind: 'owner', period: gPeriod, timestamp: new Date(now).toISOString() });
  }
  const facts = {
    supplier_email: seamStr(state, 'supplierEmail', 'PASTE-YOUR-SUPPLIER-EMAIL-HERE'),
    supplier_name: seamStr(state, 'supplierName', 'Supplier'),
    low_stock: computed.low_stock,
    low_stock_count: computed.low_stock_count,
    low_stock_threshold: computed.low_stock_threshold,
  };
  const userText = 'Supplier: ' + facts.supplier_name + '\nLow-stock SKUs (' + facts.low_stock_count + '):\n' + facts.low_stock.map((s) => '- ' + s.sku + ' | ' + s.product_title + ' | ' + s.stock_on_hand + ' on hand (low-stock line: ' + facts.low_stock_threshold + ' units)').join('\n');
  const draft = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: 'claude-haiku-5-5', system: SUPPLIER_SYSTEM_PROMPT, user: userText, schema: SUPPLIER_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: SUPPLIER_SYSTEM_PROMPT, user: userText, schema: SUPPLIER_SCHEMA_GEMINI, maxTokens: 1024 },
    },
    (item) => parseSupplierEmail(item, facts),
    (input) => buildSupplierEmailFromTemplate(input, facts),
  );
  // Workflow G's "Alert AI Failed" node has no incoming connection in
  // the source JSON (dead node) — no AI-failure alert is sent, as in
  // the original.
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(facts.supplier_email)) {
    await alertOwner(env, state, 'Workflow G — Gmail Send Supplier Email failed.', 'Workflow G — Gmail Send Supplier Email failed.\nThe supplier draft was ready but the send returned no message ID.\nCheck the Gmail credential and the supplier address in the Supplier Email node, then re-run.');
    return { executed: false, reason: 'supplier-not-configured', lowStock: computed.low_stock_count };
  }
  if (gSent('supplier')) {
    return { executed: true, lowStock: computed.low_stock_count, supplierEmailed: true, deduped: true };
  }
  const sent = await sendMail(env, { to: facts.supplier_email, subject: draft.email_subject, text: draft.email_body });
  if (!sent.ok) {
    // Transient: no alert, no period consumed — the throw rolls the
    // run mark back and the next tick retries (the owner alert above
    // is sentlog-guarded, so it is not repeated). Permanent: the
    // original alert + return stands.
    throwIfTransientMailFailure(sent, 'G supplier email');
    await alertOwner(env, state, 'Workflow G — Gmail Send Supplier Email failed.', 'Workflow G — Gmail Send Supplier Email failed.\nThe supplier draft was ready but the send returned no message ID.\nCheck the Gmail credential and the supplier address in the Supplier Email node, then re-run.');
    return { executed: false, reason: sent.reason || 'send-failed', lowStock: computed.low_stock_count };
  }
  await appendSentLog(env, shop, 'G', { kind: 'supplier', period: gPeriod, timestamp: new Date(now).toISOString() });
  return { executed: true, lowStock: computed.low_stock_count, supplierEmailed: true };
}

// ---------------------------------------------------------------------
// Workflow H — Weekly Performance Report
// ---------------------------------------------------------------------

const ORDERS_LAST_WEEK_QUERY = 'query OrdersLastWeek($q: String!) { orders(first: 100, query: $q) { edges { node { id totalPriceSet { shopMoney { amount } } totalRefundedSet { shopMoney { amount } } displayFinancialStatus cancelledAt lineItems(first: 50) { edges { node { title quantity } } } } } } }';
const ORDERS_PREV_WEEK_QUERY = 'query OrdersPrevWeek($q: String!) { orders(first: 100, query: $q) { edges { node { id totalPriceSet { shopMoney { amount } } totalRefundedSet { shopMoney { amount } } displayFinancialStatus cancelledAt } } } }';

const PERFORMANCE_SYSTEM_PROMPT = `PROMPT v1.0 — Weekly Performance Analysis

You analyze a week of Shopify sales for a small menswear store. Use ONLY the metrics given — revenue, orders, average order value, week-over-week change, top products. Never invent a cause for a change: if revenue fell, say it fell and name the numbers; do not guess why. Headline is one sentence. Insights are at most 4 short bullets, each tied to a number given. Actions are at most 3 concrete next steps the owner can do this week.

Return ONLY a JSON object with exactly these keys: {"headline": string, "insights": [strings], "actions": [strings], "top_products": [strings]}. top_products must list the products you were given, in the same order.`;

const PERFORMANCE_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { headline: { type: 'string' }, insights: { type: 'array', items: { type: 'string' } }, actions: { type: 'array', items: { type: 'string' } }, top_products: { type: 'array', items: { type: 'string' } } },
  required: ['headline', 'insights', 'actions', 'top_products'],
  additionalProperties: false,
};
const PERFORMANCE_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { headline: { type: 'STRING' }, insights: { type: 'ARRAY', items: { type: 'STRING' } }, actions: { type: 'ARRAY', items: { type: 'STRING' } }, top_products: { type: 'ARRAY', items: { type: 'STRING' } } },
  required: ['headline', 'insights', 'actions', 'top_products'],
};

// Compute Weekly Metrics, verbatim logic. One cloud correction
// (adversarial sweep, 2026-12-26): refunded money is not revenue.
// Cancelled, voided and fully refunded orders are excluded from
// both the revenue and the order count, and a partial refund is
// netted out of its order's total — before this, a week whose
// only order was fully refunded reported that money as revenue.
// Orders carrying none of the new fields (older fixtures) behave
// exactly as before.
function computeWeeklyMetrics(lastResp, prevResp, now) {
  function totals(edges) {
    let revenue = 0;
    let count = 0;
    const products = {};
    for (const e of (edges || [])) {
      const node = e.node || {};
      if (node.cancelledAt || node.displayFinancialStatus === 'VOIDED' || node.displayFinancialStatus === 'REFUNDED') continue;
      const total = parseFloat(node.totalPriceSet?.shopMoney?.amount || 0);
      const refundedRaw = parseFloat(node.totalRefundedSet?.shopMoney?.amount || 0);
      const refunded = Number.isFinite(refundedRaw) ? refundedRaw : 0;
      revenue += Math.max(0, total - refunded);
      count++;
      for (const li of (node.lineItems?.edges || [])) {
        const t = li.node?.title || '';
        if (!t) continue;
        products[t] = (products[t] || 0) + (li.node?.quantity || 0);
      }
    }
    return { revenue, products, count };
  }
  const last = totals(lastResp.data?.orders?.edges);
  const prev = totals(prevResp.data?.orders?.edges);
  const orders = last.count;
  const prev_orders = prev.count;
  const revenue = Math.round(last.revenue * 100) / 100;
  const prev_revenue = Math.round(prev.revenue * 100) / 100;
  const aov = orders > 0 ? Math.round((revenue / orders) * 100) / 100 : 0;
  const vs_last_week_pct = prev_revenue > 0 ? Math.round(((revenue - prev_revenue) / prev_revenue) * 1000) / 10 : 0;
  const top_products = Object.entries(last.products).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([title, qty]) => title + ' x' + qty);
  const week_start = new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  return { week_start, revenue, prev_revenue, orders, prev_orders, aov, vs_last_week_pct, top_products, top_products_text: top_products.join('; ') || 'none' };
}

function parsePerformanceReport(item, metrics, settings) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let headline = '';
  let insights = [];
  let actions = [];
  let top_products = [];
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.headline !== 'string' || !Array.isArray(parsed.insights) || !Array.isArray(parsed.actions) || !Array.isArray(parsed.top_products)) {
      err = true;
      errMsg = 'AI reply JSON is missing headline (string), insights (array), actions (array), top_products (array).';
    } else {
      headline = parsed.headline.trim();
      insights = parsed.insights;
      actions = parsed.actions;
      top_products = parsed.top_products;
      if (!headline) { err = true; errMsg = 'AI returned an empty headline.'; }
    }
  }
  return { report_email: settings.report_email, store_name: settings.store_name, week_start: metrics.week_start, revenue: metrics.revenue, orders: metrics.orders, aov: metrics.aov, vs_last_week_pct: metrics.vs_last_week_pct, headline, insights, actions, top_products, parse_error: err, parse_error_message: errMsg };
}

// Build Performance Report From Template, verbatim logic.
function buildPerformanceReportFromTemplate(input, metrics, settings) {
  const revenue = metrics.revenue ?? 0;
  const prev_revenue = metrics.prev_revenue ?? 0;
  const orders = metrics.orders ?? 0;
  const prev_orders = metrics.prev_orders ?? 0;
  const aov = metrics.aov ?? 0;
  const pct = metrics.vs_last_week_pct ?? 0;
  const top_products = Array.isArray(metrics.top_products) ? metrics.top_products.slice() : [];
  const pctAbs = Math.abs(pct);
  let headline = '';
  if (pct > 0) headline = 'Revenue up ' + pctAbs + '% vs last week — $' + revenue + ' from ' + orders + ' orders.';
  else if (pct < 0) headline = 'Revenue down ' + pctAbs + '% vs last week — $' + revenue + ' from ' + orders + ' orders.';
  else headline = 'Revenue flat vs last week — $' + revenue + ' from ' + orders + ' orders.';
  const insights = [];
  insights.push('Revenue this week: $' + revenue + ' (last week: $' + prev_revenue + ').');
  insights.push('Orders this week: ' + orders + ' (last week: ' + prev_orders + ').');
  insights.push('Average order value: $' + aov + '.');
  if (top_products.length) insights.push('Best seller: ' + top_products[0] + '.');
  const actions = [];
  if (pct < 0) actions.push('Check stock and pricing on the top seller');
  const prev_aov = prev_orders > 0 ? Math.round((prev_revenue / prev_orders) * 100) / 100 : 0;
  if (prev_orders > 0 && aov < prev_aov) actions.push('Consider a bundle or free-shipping threshold');
  if (prev_orders > 0 && orders > prev_orders) actions.push('Keep the best seller in stock and featured');
  // Defect #18: the three rules above all stay silent for a first-sales
  // week (previous week empty -> pct is 0 and prev_orders is 0, so every
  // gate misses) and for a zero-order week — the 2026-12-26 final-check
  // run shipped a report whose "Do this week" section was empty. Cover
  // both shapes with actions tied to this week's own numbers.
  const bestSeller = top_products.length ? top_products[0].replace(/ x\d+$/, '') : '';
  if (orders === 0) {
    actions.push('No orders this week — check the storefront is live and products are published, then run a small promo or add a new product to restart sales');
  } else if (!actions.length && bestSeller) {
    actions.push('Feature ' + bestSeller + ' — this week\'s best seller (' + top_products[0] + ') — on the home page and in your next promo');
  }
  if (!actions.length) {
    actions.push('Review this week\'s numbers — ' + orders + ' orders, $' + revenue + ' revenue — and feature your best-selling product');
  }
  return { report_email: settings.report_email, store_name: settings.store_name, week_start: metrics.week_start, revenue, orders, aov, vs_last_week_pct: pct, headline, insights: insights.slice(0, 4), actions: actions.slice(0, 3), top_products, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

async function executeWeeklyReport(env, shop, state, now) {
  const settings = { report_email: notifyEmailOf(state), store_name: await resolveStoreName(env, shop, state) };
  const iso = (t) => new Date(t).toISOString();
  const lastResp = await shopifyGraphQL(env, shop, ORDERS_LAST_WEEK_QUERY, { q: 'created_at:>' + iso(now - 7 * 24 * 60 * 60 * 1000) });
  const prevResp = await shopifyGraphQL(env, shop, ORDERS_PREV_WEEK_QUERY, { q: 'created_at:>' + iso(now - 14 * 24 * 60 * 60 * 1000) + ' AND created_at:<' + iso(now - 7 * 24 * 60 * 60 * 1000) });
  // A GraphQL error body is truthy but carries no orders: computing
  // metrics on it would mail the owner a fabricated all-zero report
  // and record it as sent. Treat a data-less response as the lookup
  // failure it is — throw when transient (mark rolls back, retry
  // next tick), return when permanent.
  if (!lastResp?.data?.orders || !prevResp?.data?.orders) {
    if (graphqlTransientFailure(lastResp) || graphqlTransientFailure(prevResp)) throw new Error('transient orders lookup failure (H)');
    return { executed: false, reason: 'orders-lookup-failed' };
  }
  const metrics = computeWeeklyMetrics(lastResp, prevResp, now);
  const userText = `Week starting: ${metrics.week_start}\nRevenue this week: ${metrics.revenue} USD (previous week: ${metrics.prev_revenue} USD)\nOrders this week: ${metrics.orders} (previous week: ${metrics.prev_orders})\nAverage order value: ${metrics.aov} USD\nChange vs last week: ${metrics.vs_last_week_pct}%\nTop products: ${metrics.top_products_text}`;
  const report = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: 'claude-opus-5-5', system: PERFORMANCE_SYSTEM_PROMPT, user: userText, schema: PERFORMANCE_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: PERFORMANCE_SYSTEM_PROMPT, user: userText, schema: PERFORMANCE_SCHEMA_GEMINI, maxTokens: 1024 },
    },
    (item) => parsePerformanceReport(item, metrics, settings),
    (input) => buildPerformanceReportFromTemplate(input, metrics, settings),
  );
  // Defect #18: an AI reply whose actions array is empty passed
  // validation in parsePerformanceReport and shipped an empty
  // "Do this week" section. Fill from the template rules for the same
  // metrics so the section never goes out empty on either path.
  if (!Array.isArray(report.actions) || report.actions.length === 0) {
    report.actions = buildPerformanceReportFromTemplate(null, metrics, settings).actions;
  }
  // Workflow H's "Alert AI Failed" node is dead in the source JSON
  // (no incoming connection) — not sent, as in the original.
  const text = report.headline + '\n\nRevenue: $' + report.revenue + ' (' + (report.vs_last_week_pct >= 0 ? '+' : '') + report.vs_last_week_pct + '% vs last week) · Orders: ' + report.orders + ' · Average order value: $' + report.aov + '\n\nWhat happened:\n' + report.insights.map((i) => '• ' + i).join('\n') + '\n\nDo this week:\n' + report.actions.map((a) => '• ' + a).join('\n') + '\n\nTop products:\n' + report.top_products.map((t) => '• ' + t).join('\n');
  // Per-event send guard (2026-12-27 audit): H had no sentlog —
  // only the tickstate mark prevented a duplicate report on retry.
  const hWeek = isoWeekKey(now);
  const hLog = await readSentLogSafe(env, shop, 'H');
  if (!hLog.ok) throw new Error('transient sentlog read failure (H)');
  if (hLog.rows.some((r) => r && r.week === hWeek)) {
    return { executed: true, weekStart: report.week_start, deduped: true };
  }
  const sent = await sendMail(env, { to: settings.report_email, subject: 'Weekly report — ' + settings.store_name + ' — week of ' + report.week_start, text });
  if (!sent.ok) {
    throwIfTransientMailFailure(sent, 'H weekly report');
    await alertOwner(env, state, 'Workflow H — Gmail Send Report Email failed.', 'Workflow H — Gmail Send Report Email failed.\nThe weekly report was ready but the send returned no message ID.\nCheck the Gmail credential and the report address in the Report Settings node, then re-run.');
    return { executed: false, reason: sent.reason || 'send-failed' };
  }
  await appendSentLog(env, shop, 'H', { week: hWeek, week_start: report.week_start, timestamp: new Date(now).toISOString(), email_sent: 'true', status: 'sent' });
  return { executed: true, weekStart: report.week_start };
}

// ---------------------------------------------------------------------
// Workflow F — Review Follow-up + Weekly Summary (three legs)
//
// Daily leg (review invites) and reminder leg run daily whenever F is
// on; the weekly summary leg follows F's appstate schedule (Weekly on
// Monday / Friday), matching the catalog, whose F schedule options
// describe the summary. The n8n original runs the three legs on three
// independent crons (10:00 / 10:30 / Mon 09:00).
// ---------------------------------------------------------------------

const FULFILLED_ORDERS_QUERY = 'query DeliveredOrders30Days($q: String!) { orders(first: 50, query: $q) { edges { node { id name email updatedAt cancelledAt displayFinancialStatus customer { firstName } lineItems(first: 5) { edges { node { title } } } fulfillments { deliveredAt displayStatus updatedAt } } } } }';

// Build Review List, verbatim logic. One adaptation at the boundary:
// the workflow's GraphQL returns `fulfillments` as a plain array while
// this code reads fulfillments.edges — the executor wraps the array
// into { edges: [{ node }] } before the code runs (in n8n the same
// mismatch exists in the shipped JSON).
function buildReviewList(item, now, afterDeliveryDays, fallbackDays) {
  const AFTER_DELIVERY_DAYS = (() => { const n = parseInt(afterDeliveryDays, 10); return Number.isFinite(n) ? n : 7; })();
  const FALLBACK_DAYS = (() => { const n = parseInt(fallbackDays, 10); return Number.isFinite(n) ? n : 14; })();
  const DAY = 24 * 60 * 60 * 1000;
  function deliveredInfo(order) {
    const fs = (order.fulfillments?.edges || []).map((e) => e.node || {});
    let deliveredAt = null;
    let proxyAt = null;
    for (const f of fs) {
      if (f.deliveredAt) {
        const t = Date.parse(f.deliveredAt);
        if (Number.isFinite(t) && (deliveredAt === null || t > deliveredAt)) deliveredAt = t;
      } else if (f.displayStatus === 'DELIVERED' && f.updatedAt) {
        const t = Date.parse(f.updatedAt);
        if (Number.isFinite(t) && (proxyAt === null || t > proxyAt)) proxyAt = t;
      }
    }
    if (deliveredAt !== null) return { at: deliveredAt, source: 'delivered_at' };
    if (proxyAt !== null) return { at: proxyAt, source: 'fulfillment_updated_at' };
    return { at: null, source: 'none' };
  }
  const edges = item.data?.orders?.edges || [];
  const out = [];
  for (const e of edges) {
    const o = e.node || {};
    const titles = (o.lineItems?.edges || []).map((li) => li.node?.title || '').filter(Boolean).join(', ');
    const base = { order_number: o.name || '', customer_email: o.email || '', customer_name: (o.customer && o.customer.firstName) || '', product_titles: titles };
    const d = deliveredInfo(o);
    if (d.at !== null) {
      const dueStart = d.at + AFTER_DELIVERY_DAYS * DAY;
      const dueEnd = dueStart + DAY;
      if (now >= dueStart && now < dueEnd) {
        out.push({ ...base, no_orders: false, trigger: 'delivered', delivered_at: new Date(d.at).toISOString().slice(0, 10), delivery_date_source: d.source, review_after_days: AFTER_DELIVERY_DAYS });
      }
      continue;
    }
    const updated = Date.parse(o.updatedAt || '');
    if (Number.isFinite(updated)) {
      const dueStart = updated + FALLBACK_DAYS * DAY;
      const dueEnd = dueStart + DAY;
      if (now >= dueStart && now < dueEnd) {
        out.push({ ...base, no_orders: false, trigger: 'fallback_order', delivered_at: '', delivery_date_source: 'none', review_after_days: FALLBACK_DAYS });
      }
    }
  }
  if (out.length === 0) {
    return [{ no_orders: true, order_number: '', customer_email: '', customer_name: '', product_titles: '', trigger: '', delivered_at: '', delivery_date_source: 'none', review_after_days: AFTER_DELIVERY_DAYS }];
  }
  return out;
}

function reviewFormBase(state) {
  // The Gmail node's expression is 'https://' + the configured value;
  // the factory value is the literal placeholder below.
  return seamStr(state, 'reviewFormUrl', 'REPLACE-WITH-YOUR-REVIEW-FORM-URL');
}

function reviewEmailText(item, state, storeNameOverride) {
  const form = reviewFormBase(state);
  const storeName = storeNameOverride || seamStr(state, 'storeName', 'Atlas Apparel Demo');
  return (
    'Hi ' + (item.customer_name || 'there') + ',\n\n' +
    (item.trigger === 'delivered'
      ? 'Your order ' + item.order_number + ' arrived on ' + item.delivered_at + '. How is your ' + item.product_titles + ' holding up?'
      : 'It has been ' + item.review_after_days + ' days since your order ' + item.order_number + ' was fulfilled. How is your ' + item.product_titles + ' holding up?') + '\n\n' +
    'How many stars would you give it? Tap your rating — it opens our review form with your stars already filled in:\n' +
    '5 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=5\n' +
    '4 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=4\n' +
    '3 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=3\n' +
    '2 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=2\n' +
    '1 star: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=1\n' +
    '\nGave us 1–3 stars? Tell us what went wrong on the form — we read every reply and will make it right.\n' +
    'Gave us 4–5 stars? Your public review helps a small store more than you know.\n\n' +
    'Thank you — it genuinely helps a small store.\n\n' + storeName
  );
}

function reviewEmailSubject(item) {
  return 'How is your ' + (item.product_titles ? item.product_titles.split(',')[0] : 'order') + '? — a quick review helps';
}

async function executeReviewInvites(env, shop, state, now) {
  const q = 'fulfillment_status:fulfilled AND updated_at:>' + new Date(now - 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const resp = await shopifyGraphQL(env, shop, FULFILLED_ORDERS_QUERY, { q });
  // A data-less error body used to fall through and read as "no
  // orders due", silently skipping a day of invites whose delivery
  // windows are exactly one day wide. Transient -> throw (retry
  // next tick); permanent -> the old lookup-failed return.
  if (!resp?.data?.orders) {
    if (graphqlTransientFailure(resp)) throw new Error('transient orders lookup failure (F invites)');
    return { executed: false, reason: 'orders-lookup-failed' };
  }
  // Boundary adaptation: wrap the plain fulfillments array into the
  // { edges: [{ node }] } shape Build Review List reads.
  const adapted = JSON.parse(JSON.stringify(resp));
  for (const e of (adapted.data?.orders?.edges || [])) {
    const f = e.node && e.node.fulfillments;
    if (Array.isArray(f)) e.node.fulfillments = { edges: f.map((x) => ({ node: x })) };
  }
  // Adversarial sweep (2026-12-26): a cancelled or fully refunded
  // order can still carry a fulfillment — asking that customer for
  // a review is wrong. Drop those orders at the same boundary.
  if (adapted.data?.orders?.edges) {
    adapted.data.orders.edges = adapted.data.orders.edges.filter((e) => {
      const n = (e && e.node) || {};
      return !n.cancelledAt && n.displayFinancialStatus !== 'REFUNDED' && n.displayFinancialStatus !== 'VOIDED';
    });
  }
  const list = buildReviewList(adapted, now, seamStr(state, 'reviewAfterDeliveryDays', '__REVIEW_AFTER_DELIVERY_DAYS__'), seamStr(state, 'reviewDays', '__REVIEW_DAYS__'));
  const storeName = await resolveStoreName(env, shop, state);
  // Per-order send guard (2026-12-27 audit): the invite list is
  // rebuilt from the orders query on every run and does not consult
  // the sentlog, so a same-day retry after a mid-loop failure would
  // re-invite every order already mailed. The log written below is
  // the record — skip orders already marked sent.
  const fLogRows = await readSentLog(env, shop, 'F');
  const alreadyInvited = new Set(fLogRows.filter((r) => r && r.status === 'sent').map((r) => String(r.order_number || '')));
  let sent = 0;
  let failed = 0;
  let skipped = 0;
  for (const item of list) {
    if (alreadyInvited.has(String(item.order_number || ''))) { skipped++; continue; }
    if (item.no_orders) continue;
    // No customer email (order placed without one): there is
    // nobody to invite. Skipping quietly beats a doomed send to
    // an empty address plus a misleading "send failed" alert
    // (adversarial sweep, 2026-12-26).
    if (!item.customer_email) { skipped++; continue; }
    const res = await sendMail(env, { to: item.customer_email, subject: reviewEmailSubject(item), text: reviewEmailText(item, state, storeName) });
    if (res.ok) {
      sent++;
    } else {
      // Transient failure: stop the leg here and let the tick roll
      // the daily mark back — the invite window is one day wide, so
      // waiting for tomorrow loses the invite. Orders already sent
      // are skipped on the retry via the sentlog filter above; the
      // failed order gets no row, so it is retried, not recorded.
      throwIfTransientMailFailure(res, 'F review invite');
      failed++;
      await alertOwner(env, state, 'Workflow F — Gmail Send Review Email failed.', `Workflow F — Gmail Send Review Email failed.\nOrder: ${item.order_number} (${item.customer_email}).\nCheck the Gmail credential, then re-run the daily branch.`);
    }
    await appendSentLog(env, shop, 'F', {
      timestamp: new Date(now).toISOString(),
      order_number: item.order_number,
      customer_email: item.customer_email,
      product_titles: item.product_titles,
      email_sent: res.ok ? 'true' : 'false',
      status: res.ok ? 'sent' : 'failed',
      customer_name: item.customer_name,
      trigger: item.trigger,
      delivered_at: item.delivered_at,
    });
  }
  return { executed: true, invites: sent, failed, skipped };
}

// Build Reminder List, verbatim logic (rows = the KV sent log, the
// cloud stand-in for the Review Requests sheet the node reads).
function buildReminderList(rows, now, reminderDaysSetting) {
  const REMINDER_DAYS = (() => { const n = parseInt(reminderDaysSetting, 10); return Number.isFinite(n) ? n : 4; })();
  const DAY = 24 * 60 * 60 * 1000;
  // Only a DELIVERED reminder retires the order. A failed attempt
  // used to retire it too ('reminder_failed' counted as reminded),
  // so one transient send failure on the due day lost the reminder
  // forever — the due check below pins the reminder to exactly one
  // day, so there was never a second chance.
  const reminded = new Set(rows.filter((r) => r.status === 'reminder_sent').map((r) => String(r.order_number || '')));
  const dueDay = new Date(now - REMINDER_DAYS * DAY).toISOString().slice(0, 10);
  const due = [];
  const seen = new Set();
  for (const r of rows) {
    if (r.status !== 'sent') continue;
    const order = String(r.order_number || '');
    if (!order || reminded.has(order) || seen.has(order)) continue;
    const sentAt = Date.parse(r.timestamp || '');
    if (!Number.isFinite(sentAt)) continue;
    if (new Date(sentAt).toISOString().slice(0, 10) !== dueDay) continue;
    seen.add(order);
    due.push({
      order_number: order,
      order_digits: order.replace(/\D/g, ''),
      customer_email: r.customer_email || '',
      customer_name: r.customer_name || '',
      product_titles: r.product_titles || '',
      delivered_at: r.delivered_at || '',
      trigger: r.trigger || '',
      invite_timestamp: r.timestamp || '',
      reminder_days: REMINDER_DAYS,
    });
  }
  return due;
}

function reviewReminderText(item, state, storeNameOverride) {
  const form = reviewFormBase(state);
  const storeName = storeNameOverride || seamStr(state, 'storeName', 'Atlas Apparel Demo');
  return (
    'Hi ' + (item.customer_name || 'there') + ',\n\n' +
    'A few days ago we asked how your order ' + item.order_number + ' is holding up — just one quick nudge in case it slipped past you.\n\n' +
    'How many stars would you give it? Tap your rating — it opens our review form with your stars already filled in:\n' +
    '5 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=5\n' +
    '4 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=4\n' +
    '3 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=3\n' +
    '2 stars: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=2\n' +
    '1 star: https://' + form + '?order=' + encodeURIComponent(item.order_number) + '&stars=1\n' +
    '\nThank you — it genuinely helps a small store.\n\n' + storeName
  );
}

// Reminder leg. The original checks the merchant's Gmail for a reply
// before nudging ("Reply Received?" gate). The cloud has no mailbox
// channel: the check is fail-closed — unless a reply-check function
// is injected (env.HANDSOFF_REVIEW_REPLY_CHECK, used by tests), the
// reminder is NOT sent, because "no reply" cannot be verified.
async function executeReviewReminders(env, shop, state, now) {
  const rows = await readSentLog(env, shop, 'F');
  const due = buildReminderList(rows, now, seamStr(state, 'reviewReminderDays', '__REVIEW_REMINDER_DAYS__'));
  if (due.length === 0) return { executed: true, reminders: 0 };
  const check = typeof env.HANDSOFF_REVIEW_REPLY_CHECK === 'function' ? env.HANDSOFF_REVIEW_REPLY_CHECK : null;
  const storeName = await resolveStoreName(env, shop, state);
  let sent = 0;
  let skipped = 0;
  for (const item of due) {
    const replied = check ? await check(item) : null;
    if (replied !== false) { skipped++; continue; }
    const res = await sendMail(env, {
      to: item.customer_email,
      subject: 'Quick nudge — how is your ' + (item.product_titles ? item.product_titles.split(',')[0] : 'order') + '?',
      text: reviewReminderText(item, state, storeName),
    });
    // Transient: write NO row — with the mark rolled back, the next
    // tick today finds the order still due and retries. Permanent:
    // the reminder_failed row below is the record, as before.
    throwIfTransientMailFailure(res, 'F review reminder');
    await appendSentLog(env, shop, 'F', {
      timestamp: new Date(now).toISOString(),
      order_number: item.order_number,
      customer_email: item.customer_email,
      product_titles: item.product_titles,
      email_sent: res.ok ? 'true' : 'false',
      status: res.ok ? 'reminder_sent' : 'reminder_failed',
      customer_name: item.customer_name,
      trigger: 'reminder',
      delivered_at: item.delivered_at,
    });
    if (res.ok) sent++; else skipped++;
  }
  return { executed: true, reminders: sent, skipped, reason: check ? undefined : 'no-reply-source' };
}

const REVIEW_SUMMARY_SYSTEM_PROMPT = `PROMPT v1.0 — Weekly Review Summary

You summarize a week of customer review replies for a Shopify menswear store. Count ONLY the replies given — never invent a rating, a count, or a quote. Group recurring complaints into top_issues (at most 5, each one sentence, quoting no customer by name). action_items are at most 3 concrete next steps for the store owner. If there are zero replies, say so plainly in the summary and set both counts to 0.

Return ONLY a JSON object with exactly these keys: {"summary": string (3-5 sentences), "positive_count": integer, "negative_count": integer, "top_issues": [strings], "action_items": [strings]}.`;

const REVIEW_SUMMARY_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { summary: { type: 'string' }, positive_count: { type: 'integer' }, negative_count: { type: 'integer' }, top_issues: { type: 'array', items: { type: 'string' } }, action_items: { type: 'array', items: { type: 'string' } } },
  required: ['summary', 'positive_count', 'negative_count', 'top_issues', 'action_items'],
  additionalProperties: false,
};
const REVIEW_SUMMARY_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { summary: { type: 'STRING' }, positive_count: { type: 'INTEGER' }, negative_count: { type: 'INTEGER' }, top_issues: { type: 'ARRAY', items: { type: 'STRING' } }, action_items: { type: 'ARRAY', items: { type: 'STRING' } } },
  required: ['summary', 'positive_count', 'negative_count', 'top_issues', 'action_items'],
};

function parseReviewSummary(item, replies, now) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let summary = '';
  let positive_count = 0;
  let negative_count = 0;
  let top_issues = [];
  let action_items = [];
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.summary !== 'string' || typeof parsed.positive_count !== 'number' || typeof parsed.negative_count !== 'number' || !Array.isArray(parsed.top_issues) || !Array.isArray(parsed.action_items)) {
      err = true;
      errMsg = 'AI reply JSON is missing summary (string), positive_count (number), negative_count (number), top_issues (array), action_items (array).';
    } else {
      summary = parsed.summary.trim();
      positive_count = parsed.positive_count;
      negative_count = parsed.negative_count;
      top_issues = parsed.top_issues;
      action_items = parsed.action_items;
      if (!summary) { err = true; errMsg = 'AI returned an empty summary.'; }
    }
  }
  const replies_count = replies.filter((i) => i.snippet).length;
  return { summary, positive_count, negative_count, top_issues, action_items, replies_count, week_start: new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10), parse_error: err, parse_error_message: errMsg };
}

// Build Review Summary From Template, verbatim logic.
function buildReviewSummaryFromTemplate(input, replies, categoryKey, now) {
  const POSITIVE_WORDS = ['love', 'great', 'excellent', 'happy', 'perfect', 'thank', 'amazing', 'recommend'];
  const NEGATIVE_WORDS = ['broken', 'bad', 'poor', 'disappointed', 'wrong', 'late', 'damaged', 'allergic', 'refund'];
  const CLUSTER_KEYWORDS = {
    quality: ['poor quality', 'not as described', 'arrived damaged', 'hard to use', 'broken', 'defective', 'damaged', 'bad', 'poor'],
    shipping: ['late', 'delay', 'delivery', 'tracking', 'shipped', 'arrived'],
    'size-fit': ['runs large', 'runs small', 'size', 'fit'],
    'wrong-item': ['wrong item', 'wrong'],
    'skin-issue': ['allergic', 'allergy', 'breakout', 'irritating', 'greasy', 'no effect'],
  };
  const CATEGORY_CLUSTER_WORDS = {
    apparel: { quality: ['pilling', 'shrinks', 'fading', 'loose threads'], 'size-fit': ['runs large', 'runs small'] },
    beauty: { 'skin-issue': ['allergic reaction', 'breakout', 'greasy', 'irritating'], quality: ['pilling', 'no effect'] },
    home: { quality: ['smell', 'odour', 'hard to assemble', 'chipped paint', 'wobbly', 'scratches'] },
    electronics: { quality: ['overheating', 'laggy', 'poor battery', 'disconnects', 'noise'] },
    generic: {},
  };
  const CLUSTER_ORDER = ['quality', 'shipping', 'size-fit', 'wrong-item', 'skin-issue'];
  const CLUSTER_ACTIONS = {
    shipping: 'Check delivery times with the carrier',
    quality: 'Check quality control on the products mentioned in the reviews',
    'size-fit': 'Review the size guide wording',
    'wrong-item': 'Check picking and packing accuracy',
    'skin-issue': 'Review the product ingredients and allergy warnings',
  };
  const clusters = {};
  for (const c of CLUSTER_ORDER) clusters[c] = (CLUSTER_KEYWORDS[c] || []).slice();
  const extra = CATEGORY_CLUSTER_WORDS[categoryKey] || {};
  for (const c of Object.keys(extra)) {
    if (clusters[c]) for (const w of extra[c]) if (!clusters[c].includes(w)) clusters[c].push(w);
  }
  function countHits(text, words) {
    const t = String(text || '').toLowerCase();
    let n = 0;
    for (const w of words) if (t.includes(w)) n++;
    return n;
  }
  const snippets = replies.filter((i) => i.snippet).map((i) => i.snippet);
  let positive_count = 0;
  let negative_count = 0;
  const clusterCounts = {};
  for (const s of snippets) {
    const p = countHits(s, POSITIVE_WORDS);
    const q = countHits(s, NEGATIVE_WORDS);
    if (p > q) { positive_count++; continue; }
    if (q > p) {
      negative_count++;
      let best = '';
      let bestHits = 0;
      for (const c of CLUSTER_ORDER) {
        const h = countHits(s, clusters[c]);
        if (h > bestHits) { bestHits = h; best = c; }
      }
      if (best) clusterCounts[best] = (clusterCounts[best] || 0) + 1;
    }
  }
  const topClusters = Object.entries(clusterCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const top_issues = topClusters.map(([c, n]) => c + ' (' + n + (n === 1 ? ' reply)' : ' replies)'));
  const action_items = topClusters.slice(0, 3).map(([c]) => CLUSTER_ACTIONS[c]).filter(Boolean);
  const replies_count = snippets.length;
  const week_start = new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  let summary = '';
  if (replies_count === 0) {
    summary = 'This week we got no review replies.';
  } else {
    const top = topClusters.length ? topClusters[0][0] : '';
    const variants = [
      'This week we got ' + replies_count + ' review replies: ' + positive_count + ' positive, ' + negative_count + ' negative.' + (top ? ' The most mentioned issue was ' + top + '.' : ''),
      'We received ' + replies_count + ' review replies this week (' + positive_count + ' positive, ' + negative_count + ' negative).' + (top ? ' The top issue was ' + top + '.' : ''),
      replies_count + ' customers replied to our review request this week: ' + positive_count + ' positive and ' + negative_count + ' negative.' + (top ? ' Most mentioned: ' + top + '.' : ''),
    ];
    summary = variants[pickByHash(snippets[0] || week_start, variants.length)];
  }
  return { summary, positive_count, negative_count, top_issues, action_items, replies_count, week_start, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

// Weekly summary leg. Its data source in the original is the
// merchant's Gmail ("label:reviews newer_than:7d") — the cloud has no
// mailbox to read, so without an injected replies source
// (env.HANDSOFF_REVIEW_REPLIES, used by tests) the leg is skipped
// with an explicit reason instead of fabricating a zero-reply report.
async function executeReviewWeeklySummary(env, shop, state, now) {
  const source = typeof env.HANDSOFF_REVIEW_REPLIES === 'function' ? env.HANDSOFF_REVIEW_REPLIES : null;
  if (!source) return { executed: false, reason: 'no-reply-source' };
  const replies = await source(shop);
  const userText = 'Review replies this week (' + replies.filter((i) => i.snippet).length + ' messages):\n' + replies.filter((i) => i.snippet).map((i) => '- ' + i.snippet).join('\n');
  const summary = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: env.HANDSOFF_CLAUDE_MODEL_F || 'claude-sonnet-5-5', system: REVIEW_SUMMARY_SYSTEM_PROMPT, user: userText, schema: REVIEW_SUMMARY_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: REVIEW_SUMMARY_SYSTEM_PROMPT, user: userText, schema: REVIEW_SUMMARY_SCHEMA_GEMINI, maxTokens: 1024 },
    },
    (item) => parseReviewSummary(item, replies, now),
    (input) => buildReviewSummaryFromTemplate(input, replies, templateCategoryKey(state.setup.category), now),
  );
  // Workflow F's "Alert AI Failed" node is dead in the source JSON —
  // not sent, as in the original.
  const text = `Weekly review summary (${summary.week_start} to today)\nReplies: ${summary.replies_count} · Positive: ${summary.positive_count} · Negative: ${summary.negative_count}\n\n${summary.summary}\n\nTop issues:\n${summary.top_issues.map((i) => '• ' + i).join('\n')}\n\nNext steps:\n${summary.action_items.map((a) => '• ' + a).join('\n')}`;
  // Per-event send guard (2026-12-27 audit): this leg had no
  // sentlog at all — only the tickstate mark stood between a retry
  // and a duplicate summary. Record per ISO week, skip if present.
  const sumWeek = isoWeekKey(now);
  const sumLog = await readSentLogSafe(env, shop, 'F');
  if (!sumLog.ok) throw new Error('transient sentlog read failure (F summary)');
  if (sumLog.rows.some((r) => r && r.kind === 'summary' && r.week === sumWeek)) {
    return { executed: true, deduped: true, replies: summary.replies_count };
  }
  const sent = await sendMail(env, { to: notifyEmailOf(state), subject: 'Weekly review summary', text });
  if (!sent.ok) throwIfTransientMailFailure(sent, 'F weekly summary');
  if (sent.ok) await appendSentLog(env, shop, 'F', { kind: 'summary', week: sumWeek, timestamp: new Date(now).toISOString(), email_sent: 'true', status: 'sent' });
  return { executed: sent.ok, reason: sent.ok ? undefined : sent.reason, replies: summary.replies_count };
}

// ---------------------------------------------------------------------
// Workflow L — Customer Retention
// ---------------------------------------------------------------------

const RETENTION_ORDERS_QUERY = 'query Retention21DaysAgo($q: String!) { orders(first: 50, query: $q) { edges { node { id name createdAt email cancelledAt displayFinancialStatus customer { id firstName tags amountSpent { amount } orders(first: 3, sortKey: CREATED_AT, reverse: true) { edges { node { createdAt } } } } lineItems(first: 5) { edges { node { title } } } } } } }';

const REPURCHASE_SYSTEM_PROMPT = `PROMPT v1.0 — Repurchase Email

You write a short personal repurchase email for a Shopify menswear store. Plain English, no hype, no emojis. Use ONLY the facts given — never invent a discount, a code, a price, a product, a delivery promise, or a store name. If offer_text is empty or still reads PASTE-YOUR-REAL-OFFER-HERE-OR-LEAVE-EMPTY, the email offers NO discount and NO code at all — just a personal note about the product they bought and an invitation to come back. If VIP member is yes, add one sentence welcoming them as a VIP member. Keep the body to 4-6 sentences. Sign off with exactly the store name given in the facts.

Return ONLY a JSON object with exactly these keys: {"subject": string (under 60 characters), "body": string (4-6 sentences, plain text, no markdown)}.`;

// Build Retention List, verbatim logic.
function buildRetentionList(item) {
  const edges = item.data?.orders?.edges || [];
  if (edges.length === 0) { return [{ no_orders: true, order_number: '', customer_email: '', customer_name: '', product_titles: '', customer_id: '', customer_id_numeric: '', existing_tags: '', repurchased: false, lifetime_spent: 0, order_created_at: '' }]; }
  return edges.map((e) => {
    const o = e.node || {};
    const c = o.customer || {};
    const titles = (o.lineItems?.edges || []).map((li) => li.node?.title || '').filter(Boolean).join(', ');
    const latest = (c.orders?.edges || [])[0]?.node?.createdAt || '';
    const repurchased = !!(latest && o.createdAt && latest > o.createdAt);
    const gid = c.id || '';
    return { no_orders: false, order_number: o.name || '', customer_email: o.email || '', customer_name: c.firstName || '', product_titles: titles, customer_id: gid, customer_id_numeric: gid.split('/').pop() || '', existing_tags: (c.tags || []).join(', '), repurchased, lifetime_spent: parseFloat(c.amountSpent?.amount || '0') || 0, order_created_at: o.createdAt || '' };
  });
}

function retentionFacts(row, state, storeNameOverride) {
  return {
    ...row,
    store_name: storeNameOverride || seamStr(state, 'storeName', 'PASTE-YOUR-STORE-NAME-HERE'),
    offer_text: seamStr(state, 'offerText', 'PASTE-YOUR-REAL-OFFER-HERE-OR-LEAVE-EMPTY'),
  };
}

function repurchaseUserText(f) {
  return `Customer: ${f.customer_name || 'there'} (${f.customer_email})\nStore name: ${f.store_name}\nBought 21 days ago: ${f.product_titles} (order ${f.order_number})\nLifetime spend: $${f.lifetime_spent}\nVIP member (lifetime spend $300 or more): ${(f.lifetime_spent || 0) >= 300 ? 'yes' : 'no'}\nOffer to include (empty or placeholder means NO offer): ${f.offer_text}`;
}

const REPURCHASE_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { subject: { type: 'string' }, body: { type: 'string' } },
  required: ['subject', 'body'],
  additionalProperties: false,
};
const REPURCHASE_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { subject: { type: 'STRING' }, body: { type: 'STRING' } },
  required: ['subject', 'body'],
};

function parseRepurchaseEmail(item, facts) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let subject = '';
  let body = '';
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.subject !== 'string' || typeof parsed.body !== 'string') {
      err = true;
      errMsg = 'AI reply JSON is missing subject / body (strings).';
    } else {
      subject = parsed.subject.trim();
      body = parsed.body.trim();
      if (!subject || !body) { err = true; errMsg = 'AI returned an empty subject or body.'; }
      else if (body.indexOf('PASTE-YOUR-STORE-NAME') !== -1) {
        err = true;
        errMsg = 'Email still contains the store-name placeholder — replace store_name in Set Retention Facts with your real store name.';
      } else if ((!facts.offer_text || facts.offer_text.indexOf('PASTE-YOUR-REAL-OFFER') === 0) && /(discount|%\s*off|promo code|use code|coupon)/i.test(body)) {
        err = true;
        errMsg = 'Email offers a discount or code, but no real offer is configured (offer_text is empty). Refusing to send an invented offer.';
      }
    }
  }
  return { order_number: facts.order_number, customer_email: facts.customer_email, customer_name: facts.customer_name, product_titles: facts.product_titles, customer_id: facts.customer_id, customer_id_numeric: facts.customer_id_numeric, existing_tags: facts.existing_tags, lifetime_spent: facts.lifetime_spent, repurchased: facts.repurchased, no_orders: facts.no_orders, offer_text: facts.offer_text, subject, body, parse_error: err, parse_error_message: errMsg };
}

// Build Repurchase Email From Template, verbatim logic.
function buildRepurchaseEmailFromTemplate(input, facts) {
  const name = facts.customer_name || 'there';
  const firstName = String(name).split(' ')[0] || 'there';
  const products = facts.product_titles || '';
  const firstProduct = String(products).split(',')[0].trim() || 'your last order';
  const orderNumber = facts.order_number || '';
  const storeName = facts.store_name || '';
  const lifetimeSpent = Number(facts.lifetime_spent || 0);
  const offerText = facts.offer_text || '';
  const hasOffer = !!offerText && offerText.indexOf('PASTE-YOUR-REAL-OFFER') !== 0;
  const isVip = lifetimeSpent >= 300;
  const vipSentence = isVip ? ' You are one of our VIP members - thank you for shopping with us.' : '';
  const offerSentence = hasOffer ? ' ' + offerText : '';
  const base = {
    order_number: facts.order_number, customer_email: facts.customer_email,
    customer_name: facts.customer_name, product_titles: facts.product_titles,
    customer_id: facts.customer_id, customer_id_numeric: facts.customer_id_numeric,
    existing_tags: facts.existing_tags, lifetime_spent: facts.lifetime_spent,
    repurchased: facts.repurchased, no_orders: facts.no_orders,
    offer_text: facts.offer_text,
    fallback_used: true, fallback_reason: fallbackReasonOf(input),
  };
  if (!storeName || storeName.indexOf('PASTE-YOUR-STORE-NAME') !== -1) {
    return { ...base, subject: '', body: '', parse_error: true, parse_error_message: 'Email still contains the store-name placeholder - replace store_name in Set Retention Facts with your real store name.' };
  }
  function fitSubject(text) {
    return text.length > 59 ? text.slice(0, 56) + '...' : text;
  }
  const subjects = [
    'We miss you, ' + firstName,
    'Come back and see what is new',
    fitSubject(firstProduct + ' - still thinking about it?'),
    fitSubject('It has been a while - ' + storeName),
  ];
  const bodies = [
    'Hi ' + firstName + ', it has been three weeks since you picked up ' + products + ' (order ' + orderNumber + '). We hope you are enjoying it.' + vipSentence + offerSentence + ' Come back and take a look at what is new - we would love to see you again.\n\nBest regards,\n' + storeName,
    'Hi ' + firstName + ', we noticed it has been a while since your order ' + orderNumber + ' for ' + products + '. How are you finding it?' + vipSentence + offerSentence + ' If you need anything else, we are here to help - and we would love to welcome you back.\n\nBest regards,\n' + storeName,
    'Hi ' + firstName + ', thank you for shopping with us three weeks ago - ' + products + ' was a great choice.' + vipSentence + offerSentence + ' We have a few new arrivals you might like. Come and have a look when you have a moment.\n\nBest regards,\n' + storeName,
  ];
  const subject = subjects[pickByHash(facts.customer_email, subjects.length)];
  const body = bodies[pickByHash(facts.customer_email, bodies.length)];
  return { ...base, subject, body, parse_error: false, parse_error_message: '' };
}

async function executeCustomerRetention(env, shop, state, now) {
  const iso = (t) => new Date(t).toISOString();
  const q = 'fulfillment_status:fulfilled AND updated_at:>' + iso(now - 21 * 24 * 60 * 60 * 1000) + ' AND updated_at:<' + iso(now - 20 * 24 * 60 * 60 * 1000);
  const resp = await shopifyGraphQL(env, shop, RETENTION_ORDERS_QUERY, { q });
  // Data-less error body: same class as the F-invites guard — it
  // used to read as "nobody to win back" and consume the day, while
  // the retention window below is exactly one day wide.
  if (!resp?.data?.orders) {
    if (graphqlTransientFailure(resp)) throw new Error('transient orders lookup failure (L)');
    return { executed: false, reason: 'orders-lookup-failed' };
  }
  // Adversarial sweep (2026-12-26): cancelled / fully refunded
  // orders are not win-back targets — drop them before the list
  // is built, same rule as the review-invite leg.
  const keptEdges = (resp.data?.orders?.edges || []).filter((e) => {
    const n = (e && e.node) || {};
    return !n.cancelledAt && n.displayFinancialStatus !== 'REFUNDED' && n.displayFinancialStatus !== 'VOIDED';
  });
  const rows = buildRetentionList({ data: { orders: { edges: keptEdges } } });
  const storeName = await resolveStoreName(env, shop, state);
  // Per-order send guard (2026-12-27 audit): L's only dedup was
  // its 21-day query window plus the tickstate mark — a same-day
  // retry after a mid-loop throw re-mailed every customer already
  // sent. Skip orders already recorded sent in L's sentlog.
  const lLog = await readSentLogSafe(env, shop, 'L');
  if (!lLog.ok) throw new Error('transient sentlog read failure (L)');
  const lSent = new Set(lLog.rows.filter((r) => r && r.status === 'sent').map((r) => String(r.order_number || '')));
  // VIP tag retries: a transient Shopify failure on the tag PUT used
  // to be silently dropped (the mail was already logged sent, so the
  // order was never revisited). Failed tags are recorded as
  // vip-tag-pending rows and retried here, before the mail loop —
  // the PUT itself is idempotent, and a success records
  // vip-tag-done so the retry stops.
  const vipDone = new Set(lLog.rows.filter((r) => r && r.kind === 'vip-tag-done').map((r) => String(r.order_number || '')));
  for (const r of lLog.rows) {
    if (!r || r.kind !== 'vip-tag-pending' || vipDone.has(String(r.order_number || '')) || !r.customer_id_numeric) continue;
    const tags = ((r.existing_tags) ? r.existing_tags + ', ' : '') + 'VIP-member';
    const put = await shopifyRest(env, shop, `/admin/api/${ADMIN_API_VERSION}/customers/${r.customer_id_numeric}.json`, {
      method: 'PUT',
      body: JSON.stringify({ customer: { id: r.customer_id_numeric, tags } }),
    }).catch(() => null);
    if (put && put.json && put.json.customer) {
      await appendSentLog(env, shop, 'L', { kind: 'vip-tag-done', order_number: r.order_number, timestamp: new Date(now).toISOString() });
      vipDone.add(String(r.order_number || ''));
    }
  }
  let emailed = 0;
  let vipTagged = 0;
  let skipped = 0;
  for (const row of rows) {
    const facts = retentionFacts(row, state, storeName);
    if (facts.repurchased || facts.no_orders) { skipped++; continue; }
    if (lSent.has(String(facts.order_number || ''))) { skipped++; continue; }
    // No customer email: nobody to write to. Skip before drafting
    // instead of generating a draft and then mailing the owner a
    // misleading "send failed" alert (adversarial sweep, 2026-12-26).
    if (!facts.customer_email) { skipped++; continue; }
    const draft = await aiOrTemplate(
      env,
      state,
      {
        claude: { model: env.HANDSOFF_CLAUDE_MODEL_L || 'claude-sonnet-5-5', system: REPURCHASE_SYSTEM_PROMPT, user: repurchaseUserText(facts), schema: REPURCHASE_SCHEMA_CLAUDE, maxTokens: 1024 },
        gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: REPURCHASE_SYSTEM_PROMPT, user: repurchaseUserText(facts), schema: REPURCHASE_SCHEMA_GEMINI, maxTokens: 8192 },
      },
      (item) => parseRepurchaseEmail(item, facts),
      (input) => buildRepurchaseEmailFromTemplate(input, facts),
    );
    if (draft.parse_error || !draft.subject || !draft.body) {
      // Template OK? false -> Alert AI Failed (wired in workflow L).
      await alertOwner(env, state, 'Workflow L — AI draft failed, template used instead.', `Workflow L — the AI draft failed, so the repurchase email was drafted from the template instead. Please check it before it goes out.\nError: ${draft.parse_error_message || 'No AI key configured (template mode).'}\nCustomer: ${facts.customer_email || 'unknown'}.\nThe repurchase email was drafted from the template.`);
      skipped++;
      continue;
    }
    const sent = await sendMail(env, { to: facts.customer_email, subject: draft.subject, text: draft.body });
    if (!sent.ok) {
      // Transient: throw — the daily mark rolls back and the order
      // (still inside its one-day window today) is retried by the
      // next tick. Permanent: alert + skip, as before.
      throwIfTransientMailFailure(sent, 'L repurchase email');
      await alertOwner(env, state, 'Workflow L — Gmail Send Repurchase Email failed.', `Workflow L — Gmail Send Repurchase Email failed.\nOrder: ${facts.order_number} (${facts.customer_email}).\nCheck the Gmail credential, then re-run the daily branch.`);
      skipped++;
      continue;
    }
    await appendSentLog(env, shop, 'L', { order_number: facts.order_number, customer_email: facts.customer_email, status: 'sent', email_sent: 'true', timestamp: new Date(now).toISOString() });
    emailed++;
    if ((draft.lifetime_spent || 0) >= 300 && facts.customer_id_numeric) {
      const tags = ((facts.existing_tags) ? facts.existing_tags + ', ' : '') + 'VIP-member';
      const put = await shopifyRest(env, shop, `/admin/api/${ADMIN_API_VERSION}/customers/${facts.customer_id_numeric}.json`, {
        method: 'PUT',
        body: JSON.stringify({ customer: { id: facts.customer_id_numeric, tags } }),
      });
      if (put.json && put.json.customer) vipTagged++;
      else if (put.status === 429 || put.status >= 500 || put.status === 0) {
        // Mail is sent and logged; only the tag failed, transiently.
        // Queue it for the retry pass at the top of this leg instead
        // of dropping it (the sentlog guard would otherwise retire
        // the order forever).
        await appendSentLog(env, shop, 'L', { kind: 'vip-tag-pending', order_number: facts.order_number, customer_id_numeric: facts.customer_id_numeric, existing_tags: facts.existing_tags || '', status: 'pending', timestamp: new Date(now).toISOString() });
      }
    }
  }
  return { executed: true, emailed, vipTagged, skipped };
}

// ---------------------------------------------------------------------
// Shared by I and K: outreach cap, discount find/renew/create, QR text
// (the workflows share these node implementations almost verbatim)
// ---------------------------------------------------------------------

// Code - Outreach Cap, verbatim logic (rows = the KV sent log standing
// in for the Sheets lookup; lookup failure is fail-closed).
function computeOutreachCap(rows, lookupOk, now) {
  const today = new Date(now).toISOString().slice(0, 10);
  let sent_today = 0;
  let lookup_ok = lookupOk;
  for (const j of rows) {
    if (j && j.error) { lookup_ok = false; break; }
    const ts = typeof (j && j.timestamp) === 'string' ? j.timestamp.slice(0, 10) : '';
    if (ts === today && j.email_sent === 'true') sent_today += 1;
  }
  const cap = 20;
  const cap_ok = lookup_ok && sent_today < cap;
  const cap_error = !lookup_ok ? 'lookup_failed' : (sent_today >= cap ? 'cap_reached' : '');
  return { sent_today, outreach_daily_cap: cap, cap_ok, cap_error };
}

async function readSentLogSafe(env, shop, wf) {
  try {
    return { rows: await readSentLog(env, shop, wf), ok: true };
  } catch {
    return { rows: [], ok: false };
  }
}

const FIND_DISCOUNT_QUERY = 'query CodeDiscountNodeByCode($code: String!) { codeDiscountNodeByCode(code: $code) { id codeDiscount { __typename ... on DiscountCodeBasic { endsAt startsAt status codes(first: 1) { nodes { code } } } } } }';
const CREATE_DISCOUNT_MUTATION = 'mutation DiscountCodeBasicCreate($basicCodeDiscount: DiscountCodeBasicInput!) { discountCodeBasicCreate(basicCodeDiscount: $basicCodeDiscount) { codeDiscountNode { id } userErrors { field message } } }';
const RENEW_DISCOUNT_MUTATION = 'mutation DiscountCodeBasicUpdate($id: ID!, $basicCodeDiscount: DiscountCodeBasicInput!) { discountCodeBasicUpdate(id: $id, basicCodeDiscount: $basicCodeDiscount) { codeDiscountNode { id } userErrors { field message } } }';

// Find -> renew-or-create -> Discount Ready?, as wired in I and K.
async function ensureDiscountCode(env, shop, { code, percent, days, title }) {
  const found = await shopifyGraphQL(env, shop, FIND_DISCOUNT_QUERY, { code });
  const node = found && found.data && found.data.codeDiscountNodeByCode;
  const exists = !!found && !!found.data && !!node && !!node.id && !!node.codeDiscount && node.codeDiscount.__typename === 'DiscountCodeBasic';
  const nowIso = new Date().toISOString();
  const endsAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
  let result;
  if (exists) {
    result = await shopifyGraphQL(env, shop, RENEW_DISCOUNT_MUTATION, {
      id: node.id,
      basicCodeDiscount: { endsAt, customerGets: { value: { percentage: percent / 100 }, items: { all: true } } },
    });
  } else {
    result = await shopifyGraphQL(env, shop, CREATE_DISCOUNT_MUTATION, {
      basicCodeDiscount: {
        title,
        code,
        startsAt: nowIso,
        endsAt,
        context: { all: 'ALL' },
        customerGets: { value: { percentage: percent / 100 }, items: { all: true } },
        usageLimit: 100,
        appliesOncePerCustomer: true,
      },
    });
  }
  const d = result && result.data;
  const ready = !!d && ((!!d.discountCodeBasicCreate && !!d.discountCodeBasicCreate.codeDiscountNode && !!d.discountCodeBasicCreate.codeDiscountNode.id && (!d.discountCodeBasicCreate.userErrors || d.discountCodeBasicCreate.userErrors.length === 0)) || (!!d.discountCodeBasicUpdate && !!d.discountCodeBasicUpdate.codeDiscountNode && !!d.discountCodeBasicUpdate.codeDiscountNode.id && (!d.discountCodeBasicUpdate.userErrors || d.discountCodeBasicUpdate.userErrors.length === 0)));
  const errorText = (result && result.error && result.error.message) || d?.discountCodeBasicCreate?.userErrors?.[0]?.message || d?.discountCodeBasicUpdate?.userErrors?.[0]?.message || 'See the n8n execution log.';
  // Transient vs permanent (2026-12-27): no response at all, or an
  // error body with no data (throttling answers look like that), is
  // a transport failure the caller should retry; a data-bearing
  // refusal (userErrors) is Shopify's permanent answer.
  const transient = !result || (!d && !d?.discountCodeBasicCreate?.userErrors?.length && !d?.discountCodeBasicUpdate?.userErrors?.length);
  return { ready, errorText, result, transient };
}

// Code - Build Discount QR, verbatim logic. The HTTP fetch result is
// injected: fetchDiscountQr() returns { ran, pngOk }. Because
// sendMail() is text-only, a fetched PNG cannot be attached — the
// caller always sends the workflow's No-QR body (identical text); the
// qr_text field below still reports the QR state exactly as the
// workflow computes it.
async function fetchDiscountQr(qrImageUrl) {
  try {
    const res = await fetch(qrImageUrl);
    if (!res.ok) return { ran: true, pngOk: false };
    const type = res.headers.get('content-type') || '';
    const buf = await res.arrayBuffer();
    return { ran: true, pngOk: type.includes('image/png') && buf.byteLength > 0 };
  } catch {
    return { ran: true, pngOk: false };
  }
}

function buildDiscountQrFields({ base, discountCode, discountPercent, discountDays, storeDomain, qrFetch }) {
  const discount_url = discountCode ? ('https://' + storeDomain + '/discount/' + encodeURIComponent(discountCode)) : '';
  const qr_image_url = discount_url ? ('https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=' + encodeURIComponent(discount_url)) : '';
  let qr_png_ok = false;
  let qr_error = '';
  if (!discountCode) {
    qr_error = 'no discount code, QR skipped.';
  } else if (!qrFetch || !qrFetch.ran) {
    qr_error = 'QR fetch did not run (discount create/renew failed), QR skipped.';
  } else if (!qrFetch.pngOk) {
    qr_error = 'QR fetch failed or returned a non-PNG response.';
  } else {
    qr_png_ok = true;
  }
  const discount_text = discountCode ? ('Discount code: ' + discountCode + ' (' + discountPercent + '% off, ' + discountDays + ' days). Redeem: ' + discount_url) : 'Discount code: none (code create/renew failed — promo sent without a code).';
  const qr_text = qr_png_ok ? ('QR code for the discount link (attached as PNG): ' + qr_image_url) : ('QR code: not available (' + qr_error + '). Discount link: ' + (discount_url || 'none') + '.');
  return { ...base, discount_code: discountCode, discount_url, qr_image_url, qr_png_ok, qr_error, discount_text, qr_text };
}

// ---------------------------------------------------------------------
// Workflow E — Abandoned Cart Recovery
//
// Trigger: checkouts/create webhook. The n8n original waits 30
// minutes inside the execution, checks for a placed order, drafts
// both emails at once, sends #1, waits 2 days, re-checks, sends #2.
// The cloud form stores a delayed job in KV at webhook time; the
// scheduler tick advances it. Job shape:
//   job:E:{shop} -> [ { checkoutId, facts, stage, dueAt, draft } ]
// stage 'email1': due 30 min after the checkout; on the tick: order
//   check -> draft both -> send #1 -> stage 'email2', due +2 days,
//   draft stored. stage 'email2': re-check -> send #2 -> done.
// If E is switched off after enqueue, the job is dropped at its next
// stage (the switch must mean something; the original has no
// equivalent because its executions are already running).
// ---------------------------------------------------------------------

const ORDERS_BY_EMAIL_QUERY_E = 'query OrdersByEmail($q: String!) { orders(first: 10, query: $q) { edges { node { id name email createdAt } } } }';

const RECOVERY_SYSTEM_PROMPT = `PROMPT v1.0 — Cart Recovery Emails

You write abandoned-cart recovery emails for a Shopify menswear store. Plain English, no hype, no emojis, personal tone, first name only. Use ONLY the facts given — never invent a discount, a deadline, or stock pressure. Email 1 (30 minutes after abandonment): short, friendly, mentions ONE product by name and the checkout link. Email 2 (day 2): shorter still, a plain reminder, no fake urgency, no invented offer.

Return ONLY a JSON object with exactly these keys: {"email_1_subject": string, "email_1_body": string, "email_2_subject": string, "email_2_body": string}. Both bodies must include the checkout URL exactly as given.`;

const RECOVERY_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { email_1_subject: { type: 'string' }, email_1_body: { type: 'string' }, email_2_subject: { type: 'string' }, email_2_body: { type: 'string' } },
  required: ['email_1_subject', 'email_1_body', 'email_2_subject', 'email_2_body'],
  additionalProperties: false,
};
const RECOVERY_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { email_1_subject: { type: 'STRING' }, email_1_body: { type: 'STRING' }, email_2_subject: { type: 'STRING' }, email_2_body: { type: 'STRING' } },
  required: ['email_1_subject', 'email_1_body', 'email_2_subject', 'email_2_body'],
};

// A checkout's stable identity. Production evidence (2026-12-26,
// FIX-E2): the checkouts/create|update payloads delivered to this
// backend carry NO usable `id` — every E job in the Netlify function
// logs shows checkout= empty. With checkout_id '' for everyone, the
// enrolment dedupe collapsed: the handler's KV dedup key (which needs
// a non-empty entityId) never engaged, and the jobs-list check treated
// ANY already-queued job as the same checkout, so a checkout that
// arrived while another job was queued was refused as 'duplicate',
// never enrolled, and never emailed (Recheck Four incident: the
// cart-run4 checkout's updates at 16:23–16:24 all hit the still-queued
// draft-order job). Identity therefore comes from fields the payload
// provably carries: the raw id when present, else the checkout token
// embedded in the abandoned-checkout URL (unique per checkout, stable
// across the create/update deliveries of the same checkout), else the
// payload's own token fields, else an email+timestamp composite (the
// email is always present by the time enrolment is attempted).
function checkoutIdentityOf(item) {
  if (!item || typeof item !== 'object') return '';
  if (item.id !== undefined && item.id !== null && String(item.id) !== '') return String(item.id);
  const url = String(item.abandoned_checkout_url || '');
  // Legacy URLs are /checkouts/{token}/…; current checkouts use
  // /checkouts/ac/{token}/… (or /cn/…). Without the prefix skip the
  // regex captured the literal 'ac' as the token and every such
  // checkout collapsed onto one identity.
  const m = url.match(/\/checkouts\/(?:ac\/|cn\/)?([^/?#]+)/);
  if (m) return 'tok:' + m[1];
  if (item.token) return 'tok:' + String(item.token);
  if (item.cart_token) return 'cart:' + String(item.cart_token);
  const email = String(item.email || '').trim().toLowerCase();
  const ts = String(item.created_at || item.updated_at || '');
  if (email || ts) return 'cmp:' + email + '|' + ts;
  return '';
}

// Checkout Facts, verbatim logic (checkout_id via checkoutIdentityOf).
function checkoutFacts(item) {
  const line_items = item.line_items || [];
  const items_summary = line_items.map((li) => (li.title || '') + ' x' + (li.quantity || 1)).join('; ');
  const has_email = !!(item.email && String(item.email).includes('@'));
  const has_items = line_items.length > 0;
  return { checkout_id: checkoutIdentityOf(item), customer_email: item.email || '', customer_name: (item.customer && item.customer.first_name) || '', items_count: line_items.length, items_summary, checkout_total: item.total_price || '', currency: item.currency || 'USD', checkout_url: item.abandoned_checkout_url || '', checkout_token: item.token || '', abandoned_at: item.updated_at || item.created_at || '', has_email, has_items };
}

function parseRecoveryEmails(item, facts) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let email_1_subject = '';
  let email_1_body = '';
  let email_2_subject = '';
  let email_2_body = '';
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    const keys = ['email_1_subject', 'email_1_body', 'email_2_subject', 'email_2_body'];
    if (typeof parsed !== 'object' || parsed === null || keys.some((k) => typeof parsed[k] !== 'string' || !parsed[k].trim())) {
      err = true;
      errMsg = 'AI reply JSON is missing one of email_1_subject, email_1_body, email_2_subject, email_2_body (all non-empty strings).';
    } else {
      email_1_subject = parsed.email_1_subject.trim();
      email_1_body = parsed.email_1_body.trim();
      email_2_subject = parsed.email_2_subject.trim();
      email_2_body = parsed.email_2_body.trim();
      const url = facts.checkout_url;
      if (url && (!email_1_body.includes(url) || !email_2_body.includes(url))) {
        err = true;
        errMsg = 'AI reply is missing the checkout URL in one of the email bodies.';
      }
    }
  }
  return { customer_email: facts.customer_email, checkout_total: facts.checkout_total, items_count: facts.items_count, email_1_subject, email_1_body, email_2_subject, email_2_body, parse_error: err, parse_error_message: errMsg };
}

// Build Recovery Emails From Template, verbatim logic. The discount
// sentence appears only when the buyer configured all three discount
// settings (the wizard substitutes __DISCOUNT_IN_SECOND_EMAIL__ /
// __DISCOUNT_CODE__ / __DISCOUNT_PERCENT__ from the same buyer
// discount settings K uses).
function buildRecoveryEmailsFromTemplate(input, facts, state) {
  const firstName = facts.customer_name || 'there';
  const itemsSummary = facts.items_summary || '';
  const firstItem = itemsSummary.split('; ')[0].replace(/ x\d+$/, '') || 'your item';
  const itemCount = facts.items_count || 0;
  const total = facts.checkout_total || '';
  const currency = facts.currency || 'USD';
  const url = facts.checkout_url || '';
  const discountOn = state.setup.discountInSecondEmail === true || state.setup.discountInSecondEmail === 'true';
  const discountCode = seamStr(state, 'discountCode', '__DISCOUNT_CODE__');
  const discountPercent = seamStr(state, 'discountPercent', '__DISCOUNT_PERCENT__');
  const hasDiscount = discountOn && discountCode && !discountCode.startsWith('__') && discountPercent && /^\d+$/.test(discountPercent);
  const discountSentence = hasDiscount ? ' As a thank-you, use code ' + discountCode + ' for ' + discountPercent + '% off your order.' : '';
  const moreItems = itemCount > 1 ? ' and ' + (itemCount - 1) + ' more item' + (itemCount - 1 > 1 ? 's' : '') : '';
  const email1 = [
    { subject: 'You left something in your cart', body: 'Hi ' + firstName + ', you left ' + firstItem + ' in your cart. Your total is ' + total + ' ' + currency + '. You can pick up right where you left off: ' + url },
    { subject: 'Your cart is still waiting for you', body: 'Hi ' + firstName + ', just a quick note - ' + firstItem + ' is still in your cart (' + total + ' ' + currency + '). Finish your checkout here: ' + url + ' No rush, it is saved for you.' },
    { subject: 'Still thinking it over?', body: 'Hi ' + firstName + ', we saved your cart for you - ' + firstItem + moreItems + '. Your total is ' + total + ' ' + currency + '. Come back anytime: ' + url },
    { subject: firstItem + ' is waiting in your cart', body: 'Hi ' + firstName + ', ' + firstItem + ' is still waiting for you. Your cart total is ' + total + ' ' + currency + '. Checkout here when you are ready: ' + url },
  ];
  const email2 = [
    { subject: 'A quick reminder about your cart', body: 'Hi ' + firstName + ', just a reminder - your cart is still here: ' + url + discountSentence },
    { subject: 'Your cart is still saved', body: 'Hi ' + firstName + ', your cart with ' + firstItem + ' is still saved. You can check out anytime: ' + url + discountSentence },
    { subject: "Don't forget your cart", body: 'Hi ' + firstName + ', a quick nudge - ' + firstItem + ' is still in your cart. Here is your checkout link: ' + url + discountSentence },
  ];
  const e1 = email1[pickByHash(facts.checkout_id, email1.length)];
  const e2 = email2[pickByHash(facts.checkout_id, email2.length)];
  return { customer_email: facts.customer_email, checkout_total: facts.checkout_total, items_count: facts.items_count, email_1_subject: e1.subject, email_1_body: e1.body, email_2_subject: e2.subject, email_2_body: e2.body, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

async function readCheckoutJobs(env, shop) {
  const raw = await env.OAUTH_STORE.get(`job:E:${shop}`);
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

async function saveCheckoutJobs(env, shop, jobs) {
  await env.OAUTH_STORE.put(`job:E:${shop}`, JSON.stringify(jobs));
}

async function enqueueCheckoutJob(env, shop, checkout) {
  const facts = checkoutFacts(checkout);
  if (!facts.has_email || !facts.has_items) return { executed: false, reason: 'no-email-or-items', checkoutId: facts.checkout_id };
  const jobs = await readCheckoutJobs(env, shop);
  const existingIdx = jobs.findIndex((j) => String(j.checkoutId) === String(facts.checkout_id));
  if (existingIdx >= 0) {
    // A later webhook event for the same checkout can carry fresher
    // facts than the enrolment event did (the email arrives on
    // update; the recovery URL can appear once the customer reaches
    // the information step — and since 2026-12-01 Shopify omits
    // abandoned_checkout_url from checkout webhooks for apps
    // without Level-2 protected customer data access, the first
    // event may have none at all). Merge fresher fields into a job
    // whose first email has not gone out yet instead of dropping
    // them on the floor.
    const existing = jobs[existingIdx];
    if (existing && existing.stage === 'email1' && existing.facts) {
      const merged = { ...existing.facts };
      let changed = false;
      for (const k of ['customer_email', 'customer_name', 'checkout_url', 'checkout_token', 'items_summary', 'checkout_total', 'currency', 'abandoned_at']) {
        if (facts[k] && facts[k] !== existing.facts[k]) { merged[k] = facts[k]; changed = true; }
      }
      if (changed) {
        jobs[existingIdx] = { ...existing, facts: merged };
        await saveCheckoutJobs(env, shop, jobs);
      }
    }
    return { executed: false, reason: 'duplicate', checkoutId: facts.checkout_id };
  }
  const job = { checkoutId: facts.checkout_id, facts, stage: 'email1', dueAt: Date.now() + 30 * 60 * 1000, draft: null };
  // Tag the job with the test round that currently owns this shop,
  // if any (2026-12-27): processCheckoutJobs drops round-tagged jobs
  // whose round is no longer active, so a voided/expired round's
  // backlog can never flow back as production mail.
  const rec = await readTickRound(env);
  if (rec && rec.status === 'active' && rec.shop === shop && Date.now() <= rec.expiresAt) job.round = rec.round;
  jobs.push(job);
  await saveCheckoutJobs(env, shop, jobs);
  return { executed: true, queued: true, stage: 'email1', checkoutId: facts.checkout_id };
}

async function checkOrderPlaced(env, shop, facts) {
  // Ask Shopify only for CANDIDATE orders under this email and decide
  // here, in code. The old version interpolated the raw email and the
  // raw ISO timestamp into a single search string
  // ('email:<addr> AND created_at:><ts>') and trusted any hit. Shopify's
  // search parser mangles values containing characters such as '-':
  // in the 2026-12-26 Recheck One C incident the hyphenated checkout
  // email 'jesusyhy+cart-onec@…' matched an unrelated EARLIER order
  // placed under a different plus-alias of the same base address, so
  // the recovery job was silently dropped as recovered-skip and no
  // recovery email was ever sent. An order now counts as "placed" iff
  // its email equals the checkout email exactly (full string,
  // case-insensitive, NO plus-tag stripping or other normalisation)
  // AND it was created after the checkout was abandoned. Returns the
  // matched order name, or false.
  const email = String(facts.customer_email || '').trim().toLowerCase();
  if (!email) return false;
  const resp = await shopifyGraphQL(env, shop, ORDERS_BY_EMAIL_QUERY_E, { q: 'email:' + email });
  // A data-less response means the lookup FAILED, not "no order":
  // answering false here would mail a recovery email for an order
  // that may already exist. Throw — processCheckoutJobs keeps the
  // job on any throw, so the question is simply asked again next
  // tick (fail-closed).
  if (!resp?.data?.orders) throw new Error('transient checkout order lookup failure (E)');
  const edges = resp.data.orders.edges || [];
  const sinceMs = Date.parse(facts.abandoned_at || '');
  for (const edge of edges) {
    const node = edge?.node || {};
    const orderEmail = String(node.email || '').trim().toLowerCase();
    if (!orderEmail || orderEmail !== email) continue;
    if (Number.isFinite(sinceMs)) {
      const createdMs = Date.parse(node.createdAt || '');
      if (Number.isFinite(createdMs) && createdMs <= sinceMs) continue;
    }
    return node.name || true;
  }
  return false;
}

// ---------------------------------------------------------------------
// E recovery-URL heal (FIX-E-LINK, 2026-12-27).
//
// Why this exists: Shopify's developer changelog of 2026-11-19
// ("abandonedCheckoutUrl now requires level 2 protected customer data
// access") — from 2026-12-01 a PUBLIC app that is not approved for
// all four Level-2 protected customer fields (name, email, phone,
// address) no longer receives the recovery URL anywhere: it is left
// out of checkouts/create|update webhook payloads and out of REST
// responses, with no error. "The same rules apply on development
// stores" — there is no dev-store exemption; the only dev-store
// relief is that an app installed only on dev stores may use the
// data as soon as it SAVES its access request. This app has not been
// approved, so its webhook payloads provably arrive without
// abandoned_checkout_url (RUN12: the URL existed in the shop admin
// the whole time; both delivered recovery mails went out link-less).
//
// The previous heal called GET /checkouts/{token}.json — the REST
// *Checkout* resource: deprecated since API 2024-07, shut down with
// the rest of the Checkout APIs on 2025-04-01 (the migration guide
// exempts only the Abandoned checkouts resource), and gated on the
// `checkouts` access scope, which this app has never held (its
// scopes are the read_*/write_* set in shopify.app.toml). It could
// never have succeeded, and because the call was wrapped in
// .catch(() => null) with no status check and no log, it failed
// silently on every single job.
//
// The channel used here is the surviving Abandoned checkouts
// resource: GET /checkouts.json (requires read_orders, which the app
// holds). Its objects carry the checkout `token`, so the match is
// exact — no content guessing. (The GraphQL AbandonedCheckout object
// was rejected as the heal channel: it exposes no token field and
// its search syntax has no token filter, so a lookup would have to
// content-match on email/items/total; and without Level-2 approval
// selecting abandonedCheckoutUrl fails the whole query with
// ACCESS_DENIED, which is loud but yields nothing the REST list
// doesn't diagnose more precisely.)
//
// Outcomes (every one is logged by the caller — nothing is silent):
//   ok         — URL found; proceed.
//   completed  — the checkout was completed meanwhile; drop the job
//                as recovered.
//   withheld   — PERMANENT: our checkout is in the list, still open,
//                but the abandoned_checkout_url key is absent — the
//                Level-2 gate. Retrying can never fix this; only the
//                owner's data-access request can.
//   gone       — PERMANENT: the list endpoint itself answered 404.
//   access     — PERMANENT: 401/403 (token/scope problem).
//   not-found  — no token match inside the look-back window; the
//                record can lag the webhook, so the job is kept.
//   transient  — no response / 429 / 5xx / unparseable body; the job
//                is kept for the next tick.
//   no-token   — the payload carried no token at all, so no lookup
//                is possible (never observed in production payloads).
//                Per the 2026-12-27 adjudication it follows the
//                permanent discipline at the caller: alert + drop,
//                never a degraded link-less send.
async function healCheckoutUrl(env, shop, facts) {
  const token = String((facts && facts.checkout_token) || '');
  if (!token) return { outcome: 'no-token' };
  const abandonedMs = Date.parse((facts && facts.abandoned_at) || '');
  const params = new URLSearchParams({ status: 'open', limit: '250' });
  if (Number.isFinite(abandonedMs)) {
    params.set('created_at_min', new Date(abandonedMs - 7 * 24 * 60 * 60 * 1000).toISOString());
    params.set('created_at_max', new Date(abandonedMs + 24 * 60 * 60 * 1000).toISOString());
  }
  let sinceId = '';
  for (let page = 0; page < 4; page++) {
    const p = new URLSearchParams(params);
    if (sinceId) p.set('since_id', sinceId);
    let res;
    try {
      res = await shopifyRest(env, shop, `/admin/api/${ADMIN_API_VERSION}/checkouts.json?${p.toString()}`);
    } catch {
      // shopifyRest does not catch fetch-level rejections (network
      // down, DNS, reset): that is a transient transport failure,
      // classified here so the caller logs it as a heal outcome
      // instead of a bare job error.
      return { outcome: 'transient', reason: 'fetch-throw' };
    }
    if (!res || !res.status) return { outcome: 'transient', reason: 'no-response' };
    if (res.status === 429 || res.status >= 500) return { outcome: 'transient', reason: 'http-' + res.status };
    if (res.status === 404) return { outcome: 'permanent', kind: 'gone', reason: 'http-404' };
    if (res.status < 200 || res.status >= 300) return { outcome: 'permanent', kind: 'access', reason: 'http-' + res.status };
    const list = res.json && Array.isArray(res.json.checkouts) ? res.json.checkouts : null;
    if (!list) return { outcome: 'transient', reason: 'bad-body' };
    for (const co of list) {
      if (!co || String(co.token || '') !== token) continue;
      if (co.completed_at) return { outcome: 'completed' };
      const url = String(co.abandoned_checkout_url || '');
      if (url) return { outcome: 'ok', url };
      return { outcome: 'permanent', kind: 'withheld' };
    }
    if (list.length < 250) break;
    const last = list[list.length - 1];
    if (!last || !last.id) break;
    sinceId = String(last.id);
  }
  return { outcome: 'not-found' };
}

async function alertCheckoutUrlBlocked(env, state, job, stage, heal) {
  const why = heal.kind === 'withheld'
    ? 'Shopify is withholding the recovery URL from this app: since 2026-12-01, abandoned_checkout_url is removed from webhook payloads and REST responses until the app is approved for all four Level-2 protected customer data fields (name, email, phone, address). To restore cart recovery, request access in the Dev Dashboard (Settings > Access requests > Protected customer data) and complete the data protection review; this workflow then resumes on its own.'
    : heal.outcome === 'no-token'
      ? 'The checkout webhook payload carried no checkout token, so Shopify cannot be queried for the recovery URL.'
      : `The recovery URL could not be fetched from Shopify (heal outcome: ${heal.kind || heal.outcome}${heal.reason ? ', ' + heal.reason : ''}).`;
  await alertOwner(env, state, 'Workflow E — checkout recovery URL unavailable.', `Workflow E — checkout recovery URL unavailable.\n${why}\nThe ${stage} recovery email for ${job.facts.customer_email} was NOT sent: a recovery email without its checkout link is a broken email, so the job was dropped instead of being mailed link-less.\nCheckout: ${job.checkoutId}.`);
}

async function processCheckoutJobs(env, shop, state, now) {
  const jobs = await readCheckoutJobs(env, shop);
  if (jobs.length === 0) return { processed: 0 };
  // Round-tagged jobs (enrolled while a test round owned this shop)
  // may only be advanced by that same round. Once the round is
  // void, expired or replaced, its backlog is dropped — test mail
  // must never flow back into the production stream.
  const roundRec = await readTickRound(env);
  const roundActiveFor = (rid) => !!(roundRec && roundRec.status === 'active' && roundRec.round === rid && roundRec.shop === shop && Date.now() <= roundRec.expiresAt);
  const remaining = [];
  let processed = 0;
  for (let ji = 0; ji < jobs.length; ji++) {
    const job = jobs[ji];
    if (job.dueAt > now) { remaining.push(job); continue; }
    processed++;
    if (job.round && !roundActiveFor(job.round)) {
      console.log(`exec E shop=${shop} checkout=${job.checkoutId} dropped=stale-round round=${job.round}`);
      continue;
    }
    if (!automationEnabled(state, 'E')) {
      console.log(`exec E shop=${shop} checkout=${job.checkoutId} dropped=automation-off`);
      continue;
    }
    try {
      if (job.stage === 'email1') {
        const placed1 = await checkOrderPlaced(env, shop, job.facts);
        if (placed1) { console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=recovered-skip order=${placed1}`); continue; } // recovered — done
        // Resolve the recovery URL before drafting (FIX-E-LINK,
        // 2026-12-27): this app's checkout webhooks no longer carry
        // abandoned_checkout_url, so the URL usually has to be
        // healed from the Abandoned checkouts resource by token —
        // see healCheckoutUrl for the platform evidence. A recovery
        // email WITHOUT the link is a broken email and is never
        // sent: a transient heal failure keeps the job for the next
        // tick; a permanent one alerts the owner and drops the job —
        // loudly, never silently. A payload with no token at all
        // follows the same permanent discipline (2026-12-27
        // adjudication): no lookup is possible, so the owner is
        // alerted and the job is dropped — never a link-less send.
        if (!job.facts.checkout_url) {
          const heal = await healCheckoutUrl(env, shop, job.facts);
          if (heal.outcome === 'ok') {
            job.facts = { ...job.facts, checkout_url: heal.url };
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} checkout-url-healed`);
          } else if (heal.outcome === 'completed') {
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=recovered-skip-heal`);
            continue;
          } else if (heal.outcome === 'transient' || heal.outcome === 'not-found') {
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email1-heal-kept heal=${heal.outcome} reason=${heal.reason || ''}`);
            remaining.push(job);
            continue;
          } else if (heal.outcome === 'permanent' || heal.outcome === 'no-token') {
            await alertCheckoutUrlBlocked(env, state, job, 'first', heal);
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email1-blocked-no-url heal=${heal.kind || heal.outcome || ''} reason=${heal.reason || ''}`);
            continue;
          }
        }
        const userText = `Customer first name: ${job.facts.customer_name}\nCustomer email: ${job.facts.customer_email}\nCart items: ${job.facts.items_summary}\nCart total: ${job.facts.checkout_total} ${job.facts.currency}\nCheckout URL: ${job.facts.checkout_url}`;
        const draft = await aiOrTemplate(
          env,
          state,
          {
            claude: { model: 'claude-opus-5-5', system: RECOVERY_SYSTEM_PROMPT, user: userText, schema: RECOVERY_SCHEMA_CLAUDE, maxTokens: 1024 },
            gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: RECOVERY_SYSTEM_PROMPT, user: userText, schema: RECOVERY_SCHEMA_GEMINI, maxTokens: 8192 },
          },
          (item) => parseRecoveryEmails(item, job.facts),
          (input) => buildRecoveryEmailsFromTemplate(input, job.facts, state),
        );
        // Workflow E's "Alert AI Failed" node is dead in the source
        // JSON — no AI-failure alert is sent, as in the original.
        const sent = await sendMail(env, { to: job.facts.customer_email, subject: draft.email_1_subject, text: draft.email_1_body });
        if (!sent.ok) {
          // RUN11's death: a Gmail 429 in one tick permanently
          // destroyed the job (alert + drop). A transient failure
          // now keeps the job queued for the next tick — no alert,
          // because the retry is the remedy and the alert would only
          // cry wolf. A permanent failure keeps the original
          // alert + drop.
          if (isTransientMailFailure(sent)) {
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email1-transient-kept reason=${sent.reason || ''}`);
            remaining.push(job);
            continue;
          }
          await alertOwner(env, state, 'Workflow E — Gmail Send Recovery Email failed.', `Workflow E — Gmail Send Recovery Email failed.\nThe Claude draft was ready but the send returned no message ID.\nCheckout: ${job.facts.customer_email}.\nCheck the Gmail credential and the send-to address, then re-run.`);
          continue; // Recovery Email Sent? false — no day-2 wait, as wired
        }
        console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email1-sent to=${job.facts.customer_email}`);
        remaining.push({ ...job, stage: 'email2', dueAt: now + 2 * 24 * 60 * 60 * 1000, draft: { email_2_subject: draft.email_2_subject, email_2_body: draft.email_2_body } });
      } else if (job.stage === 'email2') {
        const placed2 = await checkOrderPlaced(env, shop, job.facts);
        if (placed2) { console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=recovered-skip-2 order=${placed2}`); continue; } // recovered — done
        // Re-resolve the recovery URL before sending (FIX-E-LINK,
        // 2026-12-27). The stored draft was written at email1 time
        // and may predate a healed URL — jobs enrolled before the
        // heal fix carry link-less drafts, and mailing one is the
        // exact defect being fixed. If the draft already carries
        // the URL it goes out as-is; if the URL is only obtainable
        // now, the day-2 copy is rebuilt from the template with the
        // healed facts so the link is really in the mail; if it
        // still cannot be obtained, email1's discipline applies
        // (transient / not-found keeps the job, permanent alerts the
        // owner and drops it — never a link-less send). The no-token
        // edge follows that same permanent discipline: alert the
        // owner and drop the job instead of sending its stored
        // link-less draft.
        const draft0 = job.draft || {};
        let e2Subject = draft0.email_2_subject;
        let e2Body = draft0.email_2_body;
        const draftHasUrl = !!(job.facts.checkout_url && String(e2Body || '').includes(job.facts.checkout_url));
        if (!draftHasUrl) {
          const heal = job.facts.checkout_url ? { outcome: 'ok', url: job.facts.checkout_url } : await healCheckoutUrl(env, shop, job.facts);
          if (heal.outcome === 'ok') {
            if (heal.url !== job.facts.checkout_url) job.facts = { ...job.facts, checkout_url: heal.url };
            if (!String(e2Body || '').includes(heal.url)) {
              const rebuilt = buildRecoveryEmailsFromTemplate(null, job.facts, state);
              e2Subject = rebuilt.email_2_subject;
              e2Body = rebuilt.email_2_body;
              job.draft = { email_2_subject: e2Subject, email_2_body: e2Body };
              console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email2-draft-rebuilt-with-url`);
            }
          } else if (heal.outcome === 'completed') {
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=recovered-skip-heal-2`);
            continue;
          } else if (heal.outcome === 'transient' || heal.outcome === 'not-found') {
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email2-heal-kept heal=${heal.outcome} reason=${heal.reason || ''}`);
            remaining.push(job);
            continue;
          } else if (heal.outcome === 'permanent' || heal.outcome === 'no-token') {
            await alertCheckoutUrlBlocked(env, state, job, 'second', heal);
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email2-blocked-no-url heal=${heal.kind || heal.outcome || ''} reason=${heal.reason || ''}`);
            continue;
          }
        }
        const sent2 = await sendMail(env, { to: job.facts.customer_email, subject: e2Subject, text: e2Body });
        if (!sent2.ok) {
          // Transient: keep the job at the email2 stage (RUN11 lost
          // exactly this email to a 429). Permanent: the 2026-12-26
          // adversarial-sweep behaviour stands — alert + drop.
          if (isTransientMailFailure(sent2)) {
            console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email2-transient-kept reason=${sent2.reason || ''}`);
            remaining.push(job);
            continue;
          }
          await alertOwner(env, state, 'Workflow E — Gmail Send Recovery Email failed.', `Workflow E — Gmail Send Recovery Email failed.\nThe day-2 recovery email was ready but the send returned no message ID.\nCheckout: ${job.facts.customer_email}.\nCheck the Gmail credential and the send-to address, then re-run.`);
          console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email2-failed to=${job.facts.customer_email}`);
          continue;
        }
        console.log(`exec E shop=${shop} checkout=${job.checkoutId} outcome=email2-sent to=${job.facts.customer_email}`);
      }
    } catch (e) {
      console.log(`exec E shop=${shop} checkout=${job.checkoutId} error=${String(e?.message ?? e).slice(0, 200)}`);
      remaining.push(job);
    }
    // Persist after EACH processed job (2026-12-27 audit): with a
    // single batch-end save, a crash mid-batch re-sent every mail
    // already sent in this batch on the next tick.
    await saveCheckoutJobs(env, shop, [...remaining, ...jobs.slice(ji + 1)]);
  }
  await saveCheckoutJobs(env, shop, remaining);
  return { processed };
}

// ---------------------------------------------------------------------
// Workflows I + K — promo / acquisition packs.
// The WORD_BANK and the small helpers below are byte-identical in the
// two workflows' template nodes; they are defined once here and used
// by both builders.
// ---------------------------------------------------------------------

const PACK_WORD_BANK = {
  apparel: {
    adjectives: ['soft', 'breathable', 'structured', 'versatile', 'durable', 'good drape', 'pill-resistant', 'skin-friendly', 'lightweight', 'easy to layer'],
    scenes: ['commute', 'everyday', 'travel', 'between seasons', 'date night'],
    tags: ['#menswear', '#minimalstyle', '#everydayessentials', '#capsulewardrobe', '#qualitybasics', '#wardrobebasics'],
  },
  beauty: {
    adjectives: ['hydrating', 'brightening', 'long-wearing', 'gentle', 'hypoallergenic', 'lightweight', 'non-comedogenic', 'blends easily'],
    scenes: ['morning and night routine', 'workday makeup', 'sensitive skin', 'seasonal change'],
    tags: ['#skincare', '#glowingskin', '#cleanbeauty', '#selfcare', '#makeuproutine', '#beautyfinds'],
  },
  home: {
    adjectives: ['space-saving', 'durable', 'quiet', 'easy to clean', 'sturdy', 'moisture-resistant', 'tool-free assembly'],
    scenes: ['living room', 'bedroom', 'small space', 'renting', 'moving'],
    tags: ['#homedecor', '#smallspace', '#organization', '#cozyhome', '#homefinds', '#apartmentliving'],
  },
  electronics: {
    adjectives: ['long battery life', 'fast charging', 'quiet', 'high-resolution', 'portable', 'wide compatibility', 'low latency'],
    scenes: ['office', 'travel', 'commute', 'outdoors', 'home'],
    tags: ['#tech', '#gadgets', '#workfromhome', '#edc', '#techtok', '#desksetup'],
  },
  generic: {
    adjectives: ['durable', 'easy to use', 'reliable', 'good value', 'portable', 'simple setup'],
    scenes: ['everyday', 'gifting', 'home', 'travel'],
    tags: ['#newarrival', '#musthave', '#shoplocal', '#giftideas', '#dailyessentials'],
  },
};

function capFirst(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }
function truncNoWord(s, max) {
  s = String(s == null ? '' : s);
  if (s.length <= max) return s;
  let cut = s.slice(0, max);
  const sp = cut.lastIndexOf(' ');
  if (sp > 0) cut = cut.slice(0, sp);
  return cut.trim();
}
function appendKeepingTail(head, tail, max) {
  head = String(head == null ? '' : head);
  tail = String(tail == null ? '' : tail);
  if (!tail) return truncNoWord(head, max);
  if (head.length + 1 + tail.length <= max) return head + ' ' + tail;
  if (tail.length >= max) return truncNoWord(tail, max);
  return truncNoWord(head, max - tail.length - 1) + ' ' + tail;
}
function joinSentences(parts) {
  return parts.filter(function (p) { return p && String(p).trim(); }).join(' ');
}

function packRotParts(bank, rotKey, productType) {
  const adj = bank.adjectives[pickByHash(rotKey + ':adj', bank.adjectives.length)];
  const scene = bank.scenes[pickByHash(rotKey + ':scene', bank.scenes.length)];
  const typeWord = (/^[A-Za-z][A-Za-z-]{1,19}$/.test(productType)) ? productType.toLowerCase() : 'piece';
  const typeSlug = productType.toLowerCase().replace(/[^a-z0-9]+/g, '');
  const typeTag = (typeWord !== 'piece' && typeSlug.length >= 2 && typeSlug.length <= 20) ? '#' + typeSlug : '';
  const tagCount = typeTag ? 4 : 5;
  const tagStart = pickByHash(rotKey + ':tags', bank.tags.length);
  const hashtags = [];
  for (let i = 0; i < tagCount; i++) hashtags.push(bank.tags[(tagStart + i) % bank.tags.length]);
  if (typeTag) hashtags.push(typeTag);
  return { adj, scene, typeWord, hashtags };
}

// ---------------------------------------------------------------------
// Workflow I — New Product Multi-channel Promo (products/create)
// ---------------------------------------------------------------------

const PROMO_SYSTEM_PROMPT = `PROMPT v1.0 — Promo Pack

You write launch copy for a new menswear product for a Shopify store. Plain English, no hype, no emojis. Use ONLY the facts given — never invent fabric, fit, care, or a discount. Four pieces: (1) Instagram caption: 2-3 short sentences + a call to action, no more than 5 hashtags, hashtags as a separate array. (2) Pinterest title (max 60 chars) + description (max 200 chars). (3) X post: ONE post, max 280 characters, product name + one fact + the product URL. (4) Email subject (max 60 chars) + email body (3-5 sentences, plain text).

Return ONLY a JSON object with exactly these keys: {"instagram_caption": string, "instagram_hashtags": [strings, at most 5], "pinterest_title": string, "pinterest_description": string, "x_post": string (max 280 chars), "email_subject": string, "email_body": string}.`;

const TARGET_LIST_SYSTEM_PROMPT = `PROMPT v1.0 — Target List

You suggest candidate outreach targets for a new menswear product for a Shopify store. Plain English, no hype, no emojis. Use ONLY the facts given — never invent fabric, fit, care, a price, or a discount. Suggest up to 10 candidate targets who might genuinely want to hear about this product: menswear creators, bloggers, local shops, coaches, or communities that fit the product category. Each target: {name, channel, why}. NEVER invent contact details — always leave contact as an empty string. The owner verifies every contact before ANY outreach happens; nothing is ever sent automatically.

Return ONLY a JSON object with exactly these keys: {"targets": [{"name": string, "channel": string, "why": string, "contact": string (always "")}]}.`;

const PACK_SCHEMA_CLAUDE = {
  type: 'object',
  properties: {
    instagram_caption: { type: 'string' }, instagram_hashtags: { type: 'array', items: { type: 'string' } },
    pinterest_title: { type: 'string' }, pinterest_description: { type: 'string' }, x_post: { type: 'string' },
    email_subject: { type: 'string' }, email_body: { type: 'string' },
  },
  required: ['instagram_caption', 'instagram_hashtags', 'pinterest_title', 'pinterest_description', 'x_post', 'email_subject', 'email_body'],
  additionalProperties: false,
};
const PACK_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: {
    instagram_caption: { type: 'STRING' }, instagram_hashtags: { type: 'ARRAY', items: { type: 'STRING' } },
    pinterest_title: { type: 'STRING' }, pinterest_description: { type: 'STRING' }, x_post: { type: 'STRING' },
    email_subject: { type: 'STRING' }, email_body: { type: 'STRING' },
  },
  required: ['instagram_caption', 'instagram_hashtags', 'pinterest_title', 'pinterest_description', 'x_post', 'email_subject', 'email_body'],
};
const TARGET_LIST_SCHEMA_CLAUDE = {
  type: 'object',
  properties: {
    targets: {
      type: 'array',
      items: {
        type: 'object',
        properties: { name: { type: 'string' }, channel: { type: 'string' }, why: { type: 'string' }, contact: { type: 'string' } },
        required: ['name', 'channel', 'why', 'contact'],
        additionalProperties: false,
      },
    },
  },
  required: ['targets'],
  additionalProperties: false,
};

function promoFacts(shop, product) {
  return {
    product_id: String(product.id ?? ''),
    product_title: product.title || '',
    product_type: product.product_type || '',
    vendor: product.vendor || '',
    price: (product.variants && product.variants[0]) ? product.variants[0].price : '',
    material_facts: product.tags || '',
    photo_url: (product.images && product.images[0]) ? product.images[0].src : '',
    product_url: 'https://' + shop + '/products/' + (product.handle || ''),
    discount_code: 'LAUNCH-10-' + new Date().toISOString().slice(0, 10),
    discount_percent: 10,
    discount_days: 7,
  };
}

function promoUserText(f) {
  return `Product title: ${f.product_title}\nProduct type: ${f.product_type}\nVendor: ${f.vendor}\nPrice (USD): ${f.price}\nMaterial / tag facts: ${f.material_facts}\nPhoto URL: ${f.photo_url}\nProduct URL: ${f.product_url}`;
}

function validatePack(parsed) {
  const keys = ['instagram_caption', 'instagram_hashtags', 'pinterest_title', 'pinterest_description', 'x_post', 'email_subject', 'email_body'];
  if (typeof parsed !== 'object' || parsed === null || keys.some((k) => parsed[k] === undefined)) {
    return { error: 'AI reply JSON is missing one of instagram_caption, instagram_hashtags, pinterest_title, pinterest_description, x_post, email_subject, email_body.' };
  }
  if (!Array.isArray(parsed.instagram_hashtags) || parsed.instagram_hashtags.length > 5) {
    return { error: 'AI reply has more than 5 Instagram hashtags.' };
  }
  if (typeof parsed.x_post !== 'string' || parsed.x_post.length > 280) {
    return { error: 'AI X post is over 280 characters (' + (parsed.x_post || '').length + ').' };
  }
  if (typeof parsed.pinterest_title !== 'string' || parsed.pinterest_title.length > 60) {
    return { error: 'AI Pinterest title is over 60 characters.' };
  }
  return { pack: parsed };
}

function parsePromoPack(item, facts) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let pack = null;
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    const v = validatePack(parsed);
    if (v.error) { err = true; errMsg = v.error; } else pack = v.pack;
  }
  return { product_id: facts.product_id, product_title: facts.product_title, price: facts.price, owner_email: facts.owner_email, pack, x_post_chars: pack ? pack.x_post.length : 0, parse_error: err, parse_error_message: errMsg };
}

// Build Promo Pack From Template (workflow I), verbatim logic.
function buildPromoPackFromTemplate(input, facts, categoryKey, now) {
  const bank = PACK_WORD_BANK[categoryKey] || PACK_WORD_BANK.generic;
  const title = (facts.product_title || '').trim();
  const productType = (facts.product_type || '').trim();
  const price = (facts.price || '').trim();
  const material = (facts.material_facts || '').trim();
  const productUrl = (facts.product_url || '').trim();
  const weekKey = isoWeekKey(now);
  const rotKey = (facts.product_id || title) + '|' + weekKey;
  const { adj, scene, typeWord, hashtags } = packRotParts(bank, rotKey, productType);
  const materialSentence = material ? 'Made with ' + truncNoWord(material, 80) + '.' : '';
  const priceText = price ? '$' + price : '';
  const urlPart = productUrl ? 'Shop now: ' + productUrl : '';
  const ig = [
    joinSentences([title + ' is new.', capFirst(adj) + ' ' + typeWord + ' for ' + scene + '.', priceText ? 'It is ' + priceText + '.' : '', urlPart]),
    joinSentences(['New in: ' + title + '.', capFirst(adj) + ' and made for ' + scene + '.', productUrl ? 'See it here: ' + productUrl : '']),
    joinSentences([title + ' — ' + adj + ' ' + typeWord + ' for ' + scene + '.', priceText ? 'It is ' + priceText + '.' : '', urlPart]),
    joinSentences(['Meet ' + title + '.', materialSentence, 'Made for ' + scene + '.', urlPart]),
    joinSentences([title + ' is here — ' + adj + ' ' + typeWord + (priceText ? ', ' + priceText : '') + '.', 'Made for ' + scene + (productUrl ? ': ' + productUrl : '.')]),
  ];
  const pinTitles = [
    truncNoWord(title, 60),
    truncNoWord('New: ' + title, 60),
    truncNoWord(title + ' — ' + capFirst(adj) + ' ' + typeWord, 60),
    truncNoWord(title + ' for ' + scene, 60),
  ];
  const pinDescs = [
    truncNoWord(joinSentences([title + '.', capFirst(adj) + ' ' + typeWord + ' made for ' + scene + '.', materialSentence, priceText ? 'It is ' + priceText + '.' : '']), 200),
    truncNoWord(joinSentences(['New in: ' + title + ' — ' + adj + ' ' + typeWord + ' for ' + scene + '.', priceText ? 'It is ' + priceText + '.' : '']), 200),
    appendKeepingTail(joinSentences([title + '.', materialSentence, 'Made for ' + scene + '.']), urlPart, 200),
  ];
  const xPosts = [
    appendKeepingTail(title + ' — ' + adj + ' ' + typeWord + ' for ' + scene + '.', productUrl, 280),
    appendKeepingTail('New: ' + title + (material ? ' (' + truncNoWord(material, 60) + ')' : '') + '.', productUrl, 280),
    appendKeepingTail(title + ' is here' + (priceText ? ' — ' + priceText : '') + '.', productUrl, 280),
    appendKeepingTail(title + '. ' + capFirst(adj) + ' ' + typeWord + ' made for ' + scene + '.', productUrl, 280),
  ];
  const subjects = [
    truncNoWord('New: ' + title, 60),
    truncNoWord(title + ' is here', 60),
    truncNoWord('Meet ' + title, 60),
    truncNoWord('New in: ' + title + (priceText ? ' — ' + priceText : ''), 60),
    truncNoWord(title + ' for ' + scene, 60),
  ];
  const bodies = [
    joinSentences(['Hi, meet ' + title + '.', capFirst(adj) + ' ' + typeWord + ' made for ' + scene + '.', materialSentence, priceText ? 'It is ' + priceText + '.' : '', productUrl ? 'Shop here: ' + productUrl : '']),
    joinSentences(['Our newest arrival is ' + title + '.', capFirst(adj) + ' ' + typeWord + ' for ' + scene + '.', materialSentence, priceText ? 'Yours for ' + priceText + (productUrl ? ': ' + productUrl : '.') : (productUrl ? 'Shop here: ' + productUrl : '')]),
    joinSentences([title + ' is here.', materialSentence, capFirst(adj) + ' ' + typeWord + ', made for ' + scene + '.', priceText ? 'Get it for ' + priceText + (productUrl ? ' here: ' + productUrl : '.') : (productUrl ? 'Shop here: ' + productUrl : '')]),
  ];
  const pack = {
    instagram_caption: ig[pickByHash(rotKey + ':ig', ig.length)],
    instagram_hashtags: hashtags,
    pinterest_title: pinTitles[pickByHash(rotKey + ':pinT', pinTitles.length)],
    pinterest_description: pinDescs[pickByHash(rotKey + ':pinD', pinDescs.length)],
    x_post: xPosts[pickByHash(rotKey + ':x', xPosts.length)],
    email_subject: subjects[pickByHash(rotKey + ':subj', subjects.length)],
    email_body: bodies[pickByHash(rotKey + ':body', bodies.length)],
  };
  return { product_id: facts.product_id, product_title: facts.product_title, price: facts.price, owner_email: facts.owner_email, pack, x_post_chars: pack.x_post.length, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

// Code - Parse Target List, verbatim logic. The Claude Draft Target
// List node runs in BOTH provider modes in the source (it is not
// behind the provider switch), so the cloud attempts it whenever an
// Anthropic key exists; any failure degrades to an empty list with
// target_list_error set, never blocking the pack.
async function draftTargetList(env, facts) {
  let item = null;
  let callError = '';
  try {
    item = await callClaudeRaw(env, {
      model: env.HANDSOFF_CLAUDE_MODEL || 'claude-opus-5-5',
      system: TARGET_LIST_SYSTEM_PROMPT,
      user: `Product title: ${facts.product_title}\nProduct type: ${facts.product_type}\nVendor: ${facts.vendor}\nPrice (USD): ${facts.price}\nMaterial / tag facts: ${facts.material_facts}\nProduct URL: ${facts.product_url}`,
      schema: TARGET_LIST_SCHEMA_CLAUDE,
      maxTokens: 1024,
    });
  } catch (e) {
    callError = String(e?.message ?? e);
  }
  let raw = '';
  if (item && Array.isArray(item.content)) {
    const textBlock = item.content.find((b) => b && b.type === 'text');
    raw = (textBlock && textBlock.text) || '';
  }
  raw = raw.replace(/^```json\s*/i, '').replace(/```\s*$/, '').trim();
  let parsed = null;
  let target_list_error = '';
  try { parsed = JSON.parse(raw); } catch (e) { target_list_error = 'target list JSON parse failed: ' + (callError || e.message || 'invalid JSON'); }
  let targets = [];
  if (parsed && Array.isArray(parsed.targets)) {
    targets = parsed.targets.filter((t) => t && typeof t.name === 'string' && t.name.trim() && typeof t.channel === 'string' && t.channel.trim()).slice(0, 10).map((t) => ({ name: t.name.trim(), channel: t.channel.trim(), why: typeof t.why === 'string' ? t.why.trim() : '', contact: '', contact_status: 'needs verification' }));
  }
  if (!target_list_error && !parsed) target_list_error = 'target list reply was empty or not an object.';
  const lines = targets.map((t, i) => (i + 1) + '. ' + t.name + ' (' + t.channel + ') — ' + t.why);
  const target_list_text = targets.length ? ('Candidate outreach targets (owner to verify — do NOT contact yet):\n' + lines.join('\n')) : 'No candidate targets drafted.';
  const target_list_log = targets.map((t) => t.name + ' [' + t.channel + ']').join('; ');
  return { targets, target_list: targets, target_list_error, target_list_text, target_list_log };
}

function promoEmailBody(p) {
  return 'Promo pack for: ' + p.product_title + ' ($' + p.price + ')\n' + p.discount_text + '\n' + p.qr_text + '\n\n--- INSTAGRAM ---\n' + p.pack.instagram_caption + '\n' + p.pack.instagram_hashtags.join(' ') + '\n\n--- PINTEREST ---\nTitle: ' + p.pack.pinterest_title + '\n' + p.pack.pinterest_description + '\n\n--- X ---\n' + p.pack.x_post + '\n\n--- EMAIL ---\nSubject: ' + p.pack.email_subject + '\n' + p.pack.email_body + '\n\n--- TARGET LIST ---\n' + p.target_list_text + '\n(Confirm every contact before ANY outreach — do not email these people yet. Nothing is sent automatically.)';
}

async function executeProductPromo(env, shop, product, state) {
  const facts = { ...promoFacts(shop, product), owner_email: notifyEmailOf(state) };
  if (!facts.price || !(parseFloat(facts.price) > 0)) {
    return { executed: false, reason: 'no-price' };
  }
  if (!facts.owner_email) return { executed: false, reason: 'no-notify-email' };
  const now = Date.now();
  let packItem = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: 'claude-opus-5-5', system: PROMO_SYSTEM_PROMPT, user: promoUserText(facts), schema: PACK_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: PROMO_SYSTEM_PROMPT, user: promoUserText(facts), schema: PACK_SCHEMA_GEMINI, maxTokens: 8192 },
    },
    (item) => parsePromoPack(item, facts),
    (input) => buildPromoPackFromTemplate(input, facts, templateCategoryKey(state.setup.category), now),
  );
  // Workflow I's "Alert AI Failed" node is dead in the source JSON —
  // not sent, as in the original.
  packItem = { ...packItem, ...(await draftTargetList(env, facts)) };
  const { rows, ok } = await readSentLogSafe(env, shop, 'I');
  const cap = computeOutreachCap(rows, ok, now);
  const capped = { ...packItem, ...cap };
  if (!cap.cap_ok) {
    await alertOwner(env, state, 'Workflow I — promo send paused (outreach cap).', 'Workflow I — promo send paused.\n' + (cap.cap_error === 'lookup_failed' ? 'The Sheets log could not be read, so today\'s sent count is unknown (fail-closed: nothing was sent). Check the Google Sheets credential and the Promo Pack tab, then re-run.' : ('Daily outreach cap reached: ' + cap.sent_today + ' of ' + cap.outreach_daily_cap + ' promo emails were already sent today, so this promo was NOT sent. Raise the cap in the Set - Outreach Config node, or wait until tomorrow.')) + '\nProduct: ' + facts.product_title + '.');
    return { executed: false, reason: 'cap', capError: cap.cap_error };
  }
  const disc = await ensureDiscountCode(env, shop, { code: facts.discount_code, percent: facts.discount_percent, days: facts.discount_days, title: 'New product launch — ' + facts.product_title });
  // A transient discount failure must not degrade into "promo sent
  // without a code" — signal it up so the webhook answers 503 and
  // Shopify redelivers the whole event (find-or-create makes the
  // retry safe). A permanent refusal keeps the workflow's own
  // behaviour: alert, and send the promo without a code.
  if (!disc.ready && disc.transient) {
    return { executed: false, reason: 'discount-transient', transient: true };
  }
  let qrFetch = null;
  if (disc.ready) {
    const discount_url = 'https://' + shop + '/discount/' + encodeURIComponent(facts.discount_code);
    qrFetch = await fetchDiscountQr('https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=' + encodeURIComponent(discount_url));
  } else {
    await alertOwner(env, state, 'Workflow I — discount code failed (promo sent without a code).', `Workflow I — discount code failed.\nError: ${disc.errorText}\nProduct: ${facts.product_title}.\nThe promo will still be sent WITHOUT a discount code.`);
  }
  const full = buildDiscountQrFields({ base: capped, discountCode: facts.discount_code, discountPercent: facts.discount_percent, discountDays: facts.discount_days, storeDomain: shop, qrFetch });
  const sent = await sendMail(env, { to: facts.owner_email, subject: full.pack.email_subject, text: promoEmailBody(full) });
  if (!sent.ok) {
    if (isTransientMailFailure(sent)) return { executed: false, reason: sent.reason || 'send-failed', transient: true };
    await alertOwner(env, state, 'Workflow I — Gmail Send Promo Email failed.', `Workflow I — Gmail Send Promo Email failed.\nThe promo pack was ready but the send returned no message ID.\nProduct: ${facts.product_title}.\nCheck the Gmail credential and the owner address in the Set Promo Facts node, then re-run.`);
    return { executed: false, reason: sent.reason || 'send-failed' };
  }
  await appendSentLog(env, shop, 'I', { timestamp: new Date(now).toISOString(), product_id: facts.product_id, product_title: facts.product_title, email_sent: 'true' });
  await alertOwner(env, state, 'Promo pack ready', `Promo pack ready: ${facts.product_title} ($${facts.price}).\nInstagram + Pinterest + X + email drafts are in your inbox. Nothing was auto-posted — copy each draft into the platform.`);
  return { executed: true };
}

// ---------------------------------------------------------------------
// Workflow K — Weekly Acquisition Loop
// ---------------------------------------------------------------------

const ACQUISITION_SYSTEM_PROMPT = `PROMPT v1.0 — Weekly Acquisition Pack

You write the weekly acquisition pack for one featured menswear product for a Shopify store. Plain English, no hype, no emojis. Use ONLY the facts given — never invent fabric, fit, care, a price, or a discount. The discount code and the three tracked links are given to you; use them exactly as written, never shorten or rewrite a link.

Three pieces, plus the email draft for the seller's customer list: (1) Instagram caption: 2-3 short sentences + a call to action, name the discount code, no more than 5 hashtags, hashtags as a separate array. (2) Pinterest title (max 60 chars) + description (max 200 chars), name the discount code. (3) X post: the words before the link at most 100 characters, product name + one fact, then a space, then the full X link exactly as given. The whole X post including the link must fit 280 characters. (4) Email subject (max 60 chars) + email body (3-5 sentences, plain text).

Also suggest a target list: up to 10 candidate outreach targets for this product (menswear creators, bloggers, local shops, coaches or communities that fit the product category). Each target: {name, channel, why, contact}. NEVER invent contact details — always leave contact as an empty string. The owner verifies every contact before any outreach happens; nothing is ever sent automatically.

Return ONLY a JSON object with exactly these keys: {"instagram_caption": string, "instagram_hashtags": [strings, at most 5], "pinterest_title": string, "pinterest_description": string, "x_post": string (max 280 chars, must contain the X link), "email_subject": string, "email_body": string, "target_list": [{"name": string, "channel": string, "why": string, "contact": string (always "")}]}.`;

const ACQUISITION_SCHEMA_CLAUDE = {
  type: 'object',
  properties: {
    ...PACK_SCHEMA_CLAUDE.properties,
    target_list: {
      type: 'array',
      items: {
        type: 'object',
        properties: { name: { type: 'string' }, channel: { type: 'string' }, why: { type: 'string' }, contact: { type: 'string' } },
        required: ['name', 'channel', 'why', 'contact'],
        additionalProperties: false,
      },
    },
  },
  required: [...PACK_SCHEMA_CLAUDE.required, 'target_list'],
  additionalProperties: false,
};
const ACQUISITION_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: {
    ...PACK_SCHEMA_GEMINI.properties,
    target_list: {
      type: 'ARRAY',
      items: {
        type: 'OBJECT',
        properties: { name: { type: 'STRING' }, channel: { type: 'STRING' }, why: { type: 'STRING' }, contact: { type: 'STRING' } },
        propertyOrdering: ['name', 'channel', 'why', 'contact'],
        required: ['name', 'channel', 'why', 'contact'],
      },
    },
  },
  propertyOrdering: ['instagram_caption', 'instagram_hashtags', 'pinterest_title', 'pinterest_description', 'x_post', 'email_subject', 'email_body', 'target_list'],
  required: [...PACK_SCHEMA_GEMINI.required, 'target_list'],
};

function acquisitionFacts(state) {
  return {
    featured_product_id: seamStr(state, 'featuredProductId', '15527664091443'),
    discount_code: seamStr(state, 'discountCode', 'WELCOME10'),
    discount_percent: seamNum(state, 'discountPercent', NaN),
    discount_days: seamNum(state, 'discountDays', 7),
    campaign: 'weekly-feature',
    owner_email: notifyEmailOf(state),
  };
}

function acquisitionUserText(shop, product, acq) {
  const price = (product.variants && product.variants[0]) ? product.variants[0].price : '';
  const base = 'https://' + shop + '/products/' + product.handle;
  const utm = (s) => base + '?utm_source=' + s + '&utm_medium=social&utm_campaign=weekly-feature&discount=' + acq.discount_code;
  return `Product title: ${product.title}\nProduct type: ${product.product_type}\nVendor: ${product.vendor}\nPrice (USD): ${price}\nFabric / tag facts: ${product.tags || ''}\nPhoto URL: ${(product.images && product.images[0]) ? product.images[0].src : ''}\nDiscount code: ${acq.discount_code} (${acq.discount_percent}% off, ${acq.discount_days} days)\nInstagram link: ${utm('instagram')}\nPinterest link: ${utm('pinterest')}\nX link: ${utm('x')}`;
}

// Parse Weekly Pack, verbatim validation (incl. the discount-code and
// tracked-link checks and the tolerant target_list handling).
function parseWeeklyPack(item, acq, product, shop) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  const discount_code = acq.discount_code;
  let pack = null;
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    const keys = ['instagram_caption', 'instagram_hashtags', 'pinterest_title', 'pinterest_description', 'x_post', 'email_subject', 'email_body'];
    if (typeof parsed !== 'object' || parsed === null || keys.some((k) => parsed[k] === undefined)) {
      err = true; errMsg = 'AI reply JSON is missing one of instagram_caption, instagram_hashtags, pinterest_title, pinterest_description, x_post, email_subject, email_body.';
    } else if (!Array.isArray(parsed.instagram_hashtags) || parsed.instagram_hashtags.length > 5) {
      err = true; errMsg = 'AI reply has more than 5 Instagram hashtags.';
    } else if (typeof parsed.pinterest_title !== 'string' || parsed.pinterest_title.length > 60) {
      err = true; errMsg = 'AI Pinterest title is over 60 characters (' + (parsed.pinterest_title || '').length + ').';
    } else if (typeof parsed.x_post !== 'string' || parsed.x_post.length > 280) {
      err = true; errMsg = 'AI X post is over 280 characters (' + (parsed.x_post || '').length + ').';
    } else if (typeof parsed.x_post !== 'string' || parsed.x_post.indexOf('utm_source=x') === -1) {
      err = true; errMsg = 'AI X post does not contain the tracked X link (utm_source=x).';
    } else if (typeof parsed.instagram_caption !== 'string' || parsed.instagram_caption.indexOf(discount_code) === -1) {
      err = true; errMsg = 'AI Instagram caption does not name the discount code ' + discount_code + '.';
    } else if (typeof parsed.pinterest_description !== 'string' || parsed.pinterest_description.indexOf(discount_code) === -1) {
      err = true; errMsg = 'AI Pinterest description does not name the discount code ' + discount_code + '.';
    } else {
      pack = parsed;
    }
  }
  let target_list = [];
  let target_list_error = '';
  if (!err && parsed && Array.isArray(parsed.target_list)) {
    target_list = parsed.target_list.filter((t) => t && typeof t.name === 'string' && t.name.trim() && typeof t.channel === 'string' && t.channel.trim()).slice(0, 10).map((t) => ({ name: t.name.trim(), channel: t.channel.trim(), why: typeof t.why === 'string' ? t.why.trim() : '', contact: '', contact_status: 'needs verification' }));
  } else if (!err) {
    target_list_error = 'target list missing from AI reply (optional — pack still valid).';
  }
  const target_list_log = target_list.map((t) => t.name + ' [' + t.channel + ']').join('; ');
  const target_list_text = target_list.length ? ('Candidate outreach targets (owner to verify — do NOT contact yet):\n' + target_list.map((t, i) => (i + 1) + '. ' + t.name + ' (' + t.channel + ') — ' + t.why).join('\n')) : 'No candidate targets drafted.';
  const base_url = 'https://' + shop + '/products/' + product.handle;
  const utm = function (source) { return base_url + '?utm_source=' + source + '&utm_medium=social&utm_campaign=weekly-feature&discount=' + discount_code; };
  return { product_id: acq.featured_product_id, product_title: product.title, price: (product.variants && product.variants[0]) ? product.variants[0].price : '', owner_email: acq.owner_email, discount_code, discount_percent: acq.discount_percent, discount_days: acq.discount_days, utm_instagram: utm('instagram'), utm_pinterest: utm('pinterest'), utm_x: utm('x'), pack, x_post_chars: pack ? pack.x_post.length : 0, parse_error: err, parse_error_message: errMsg, target_list, target_list_error, target_list_log, target_list_text };
}

// Build Weekly Pack From Template (workflow K), verbatim logic.
function buildWeeklyPackFromTemplate(input, acq, product, shop, categoryKey, now) {
  const bank = PACK_WORD_BANK[categoryKey] || PACK_WORD_BANK.generic;
  const title = (product.title || '').trim();
  const productType = (product.product_type || '').trim();
  const price = ((product.variants && product.variants[0]) ? product.variants[0].price : '') || '';
  const tagsRaw = product.tags || '';
  const material = (Array.isArray(tagsRaw) ? tagsRaw.join(', ') : String(tagsRaw)).trim();
  const handle = (product.handle || '').trim();
  const code = (acq.discount_code || '').trim();
  const percent = acq.discount_percent;
  const days = acq.discount_days;
  const hasDiscount = !!code && !code.startsWith('__') && /^\d+$/.test(String(percent)) && /^\d+$/.test(String(days));
  const discountSentence = hasDiscount ? 'Use code ' + code + ' for ' + percent + '% off — valid ' + days + ' days.' : '';
  const baseUrl = 'https://' + shop + '/products/' + handle;
  const utm = function (source) { return baseUrl + '?utm_source=' + source + '&utm_medium=social&utm_campaign=weekly-feature&discount=' + code; };
  const utmInstagram = utm('instagram');
  const utmPinterest = utm('pinterest');
  const utmX = utm('x');
  const weekKey = isoWeekKey(now);
  const rotKey = (acq.featured_product_id || title) + '|' + weekKey;
  const { adj, scene, typeWord, hashtags } = packRotParts(bank, rotKey, productType);
  const materialSentence = material ? 'Made with ' + truncNoWord(material, 80) + '.' : '';
  const priceText = price ? '$' + price : '';
  const igBase = [
    joinSentences([title + ' is new.', capFirst(adj) + ' ' + typeWord + ' for ' + scene + '.', priceText ? 'It is ' + priceText + '.' : '']),
    joinSentences(['New in: ' + title + '.', capFirst(adj) + ' and made for ' + scene + '.']),
    joinSentences([title + ' — ' + adj + ' ' + typeWord + ' for ' + scene + '.', priceText ? 'It is ' + priceText + '.' : '']),
    joinSentences(['Meet ' + title + '.', materialSentence, 'Made for ' + scene + '.']),
    joinSentences([title + ' is here — ' + adj + ' ' + typeWord + (priceText ? ', ' + priceText : '') + '.', 'Made for ' + scene + '.']),
  ];
  const ig = igBase.map(function (b) { return joinSentences([b, discountSentence]) + ' ' + utmInstagram; });
  const pinTitles = [
    truncNoWord(title, 60),
    truncNoWord('New: ' + title, 60),
    truncNoWord(title + ' — ' + capFirst(adj) + ' ' + typeWord, 60),
    truncNoWord(title + ' for ' + scene, 60),
  ];
  const pinDescBase = [
    joinSentences([title + '.', capFirst(adj) + ' ' + typeWord + ' made for ' + scene + '.', materialSentence, priceText ? 'It is ' + priceText + '.' : '']),
    joinSentences(['New in: ' + title + ' — ' + adj + ' ' + typeWord + ' for ' + scene + '.', priceText ? 'It is ' + priceText + '.' : '']),
    joinSentences([title + '.', materialSentence, 'Made for ' + scene + '.']),
  ];
  const pinDescs = pinDescBase.map(function (b) { return appendKeepingTail(b, discountSentence, 200); });
  const xFacts = [
    adj + ' ' + typeWord + ' for ' + scene,
    material ? truncNoWord(material, 40) : '',
    priceText ? priceText : '',
    'New this week',
  ];
  function xPre(variant) {
    const fact = xFacts[variant % xFacts.length];
    let parts = [title, fact, discountSentence].filter(function (p) { return p && String(p).trim(); });
    let pre = parts.join(' ');
    if (pre.length > 100) {
      const short = fact ? String(fact).split(' ')[0] : '';
      parts = [title, short, discountSentence].filter(function (p) { return p && String(p).trim(); });
      pre = parts.join(' ');
    }
    if (pre.length > 100) {
      parts = [title, discountSentence].filter(function (p) { return p && String(p).trim(); });
      pre = parts.join(' ');
    }
    if (pre.length > 100) {
      const keep = discountSentence ? discountSentence.length : 0;
      pre = truncNoWord(title, Math.max(0, 100 - keep - 1)) + (discountSentence ? ' ' + discountSentence : '');
    }
    return pre;
  }
  const xPosts = [0, 1, 2, 3].map(function (v) { return xPre(v) + ' ' + utmX; });
  const subjectHead = hasDiscount ? percent + '% off with code ' + code : '';
  const subjects = [
    truncNoWord('New: ' + title, 60),
    truncNoWord(title + ' is here', 60),
    truncNoWord('Meet ' + title, 60),
    hasDiscount ? appendKeepingTail(subjectHead, title, 60) : truncNoWord('New in: ' + title + (priceText ? ' — ' + priceText : ''), 60),
    truncNoWord(title + ' for ' + scene, 60),
  ];
  const priceOrDiscount = hasDiscount ? discountSentence : (priceText ? 'It is ' + priceText + '.' : '');
  const bodies = [
    joinSentences(['Hi, meet ' + title + '.', capFirst(adj) + ' ' + typeWord + ' made for ' + scene + '.', materialSentence, priceOrDiscount, 'Shop here: ' + utmInstagram]),
    joinSentences(['Our newest arrival is ' + title + '.', capFirst(adj) + ' ' + typeWord + ' for ' + scene + '.', materialSentence, priceOrDiscount, 'Shop here: ' + utmInstagram]),
    joinSentences([title + ' is here.', materialSentence, capFirst(adj) + ' ' + typeWord + ', made for ' + scene + '.', priceOrDiscount, 'Shop here: ' + utmInstagram]),
  ];
  const pack = {
    instagram_caption: ig[pickByHash(rotKey + ':ig', ig.length)],
    instagram_hashtags: hashtags,
    pinterest_title: pinTitles[pickByHash(rotKey + ':pinT', pinTitles.length)],
    pinterest_description: pinDescs[pickByHash(rotKey + ':pinD', pinDescs.length)],
    x_post: xPosts[pickByHash(rotKey + ':x', xPosts.length)],
    email_subject: subjects[pickByHash(rotKey + ':subj', subjects.length)],
    email_body: bodies[pickByHash(rotKey + ':body', bodies.length)],
  };
  return { product_id: acq.featured_product_id, product_title: product.title, price, owner_email: acq.owner_email, discount_code: code, discount_percent: percent, discount_days: days, utm_instagram: utmInstagram, utm_pinterest: utmPinterest, utm_x: utmX, pack, x_post_chars: pack.x_post.length, parse_error: false, parse_error_message: '', target_list: [], target_list_error: '', target_list_log: '', target_list_text: 'None drafted (template mode — no AI target list)', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

function weeklyPackEmailBody(p) {
  return 'Weekly acquisition pack for: ' + p.product_title + ' ($' + p.price + ')\n' + p.discount_text + '\n' + p.qr_text + '\n\n--- INSTAGRAM ---\n' + p.pack.instagram_caption + '\n' + p.pack.instagram_hashtags.join(' ') + '\nLink: ' + p.utm_instagram + '\n\n--- PINTEREST ---\nTitle: ' + p.pack.pinterest_title + '\n' + p.pack.pinterest_description + '\nLink: ' + p.utm_pinterest + '\n\n--- X ---\n' + p.pack.x_post + '\n\n--- EMAIL (for your list) ---\nSubject: ' + p.pack.email_subject + '\n' + p.pack.email_body + '\n\n--- TARGET LIST ---\n' + p.target_list_text + '\n(Confirm every contact before ANY outreach — do not email these people yet. Nothing is sent automatically.)\n\n--- LINKS ---\nInstagram: ' + p.utm_instagram + '\nPinterest: ' + p.utm_pinterest + '\nX: ' + p.utm_x;
}

async function executeWeeklyAcquisition(env, shop, state, now) {
  const acq = acquisitionFacts(state);
  if (!acq.owner_email) return { executed: false, reason: 'no-notify-email' };
  const got = await shopifyRest(env, shop, `/admin/api/${ADMIN_API_VERSION}/products/${acq.featured_product_id}.json`);
  // A transient product-fetch failure (429 / 5xx / no response) is
  // not "product not found": throw so the week is not consumed.
  if (got.status === 429 || got.status >= 500 || got.status === 0) throw new Error(`transient product lookup failure (K): status ${got.status}`);
  const product = got.json && got.json.product;
  const found = !!product && !!product.id && !!product.variants && product.variants.length > 0 && parseFloat(product.variants[0].price) > 0;
  if (!found) return { executed: false, reason: 'featured-product-not-found' };
  const packItem = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: 'claude-opus-5-5', system: ACQUISITION_SYSTEM_PROMPT, user: acquisitionUserText(shop, product, acq), schema: ACQUISITION_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: ACQUISITION_SYSTEM_PROMPT, user: acquisitionUserText(shop, product, acq), schema: ACQUISITION_SCHEMA_GEMINI, maxTokens: 8192 },
    },
    (item) => parseWeeklyPack(item, acq, product, shop),
    (input) => buildWeeklyPackFromTemplate(input, acq, product, shop, templateCategoryKey(state.setup.category), now),
  );
  // Workflow K's "Alert AI Failed" node is dead in the source JSON —
  // not sent, as in the original.
  const { rows, ok } = await readSentLogSafe(env, shop, 'K');
  const cap = computeOutreachCap(rows, ok, now);
  const capped = { ...packItem, ...cap };
  if (!cap.cap_ok) {
    await alertOwner(env, state, 'Workflow K — weekly pack send paused (outreach cap).', 'Workflow K — weekly pack send paused.\n' + (cap.cap_error === 'lookup_failed' ? 'The Sheets log could not be read, so today\'s sent count is unknown (fail-closed: nothing was sent). Check the Google Sheets credential and the Acquisition Loop tab, then re-run.' : ('Daily outreach cap reached: ' + cap.sent_today + ' of ' + cap.outreach_daily_cap + ' acquisition emails were already sent today, so this weekly pack was NOT sent. Raise the cap in the Set - Outreach Config node, or wait until tomorrow.')) + '\nProduct: ' + (product.title || '') + '.');
    return { executed: false, reason: 'cap', capError: cap.cap_error };
  }
  // Per-event send guard (2026-12-27 audit): the sentlog was only
  // counted for the daily cap, never checked for THIS product+week,
  // so a retry after a throw between send and append could re-send
  // the same weekly pack. Skip when this product already went out
  // in the same ISO week.
  if (ok && rows.some((r) => r && r.product_id === acq.featured_product_id && r.email_sent === 'true' && isoWeekKey(Date.parse(r.timestamp)) === isoWeekKey(now))) {
    return { executed: true, deduped: true };
  }
  // Discount gate. Unlike workflow I, a failed discount BLOCKS the
  // pack in K. When the buyer discount settings are incomplete (the
  // wizard refuses to install K without a percent), the gate fails
  // closed with the workflow's own alert instead of creating a code
  // from placeholder values. The percent must also be a sane
  // 1–100: the setup screen enforces that range, but a hand-edited
  // or legacy state carrying 0 (or 150) must fail closed here too
  // rather than mint a nonsense code (adversarial sweep, 2026-12-26).
  let disc = null;
  if (Number.isFinite(acq.discount_percent) && acq.discount_percent >= 1 && acq.discount_percent <= 100 && acq.discount_code && !acq.discount_code.startsWith('__')) {
    disc = await ensureDiscountCode(env, shop, { code: acq.discount_code, percent: acq.discount_percent, days: acq.discount_days, title: 'Weekly feature — ' + product.title });
  }
  if (!disc || !disc.ready) {
    if (disc && disc.transient) throw new Error('transient discount failure (K)');
    await alertOwner(env, state, 'Workflow K — Discount Code failed.', `Workflow K — Discount Code create/renew failed.\nError: ${disc ? disc.errorText : 'Discount settings incomplete (code/percent/days not configured).'}\nProduct: ${product.title || ''}.\nNo usable discount code, so no pack was emailed.`);
    return { executed: false, reason: 'discount-failed' };
  }
  const discount_url = 'https://' + shop + '/discount/' + encodeURIComponent(acq.discount_code);
  const qrFetch = await fetchDiscountQr('https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=' + encodeURIComponent(discount_url));
  const full = buildDiscountQrFields({ base: capped, discountCode: acq.discount_code, discountPercent: acq.discount_percent, discountDays: acq.discount_days, storeDomain: shop, qrFetch });
  const sent = await sendMail(env, { to: acq.owner_email, subject: full.pack.email_subject, text: weeklyPackEmailBody(full) });
  if (!sent.ok) {
    // RUN11 died exactly here: a Gmail 429 in the Monday tick ate
    // the pack while the leg kept its weekly mark. Transient now
    // throws (mark rolls back; the week+product sentlog guard above
    // and the find-or-create discount keep the retry clean).
    throwIfTransientMailFailure(sent, 'K weekly pack');
    await alertOwner(env, state, 'Workflow K — Gmail Send Weekly Pack failed.', `Workflow K — Gmail Send Weekly Pack failed.\nThe pack and the discount code were ready but the send returned no message ID.\nProduct: ${product.title || ''}.\nCheck the Gmail credential and the owner address in the Set Acquisition Facts node, then re-run.`);
    return { executed: false, reason: sent.reason || 'send-failed' };
  }
  await appendSentLog(env, shop, 'K', { timestamp: new Date(now).toISOString(), product_id: acq.featured_product_id, product_title: product.title, email_sent: 'true' });
  await alertOwner(env, state, 'Weekly acquisition pack ready', `Weekly acquisition pack ready: ${packItem.product_title} ($${packItem.price}).\nCode ${acq.discount_code} (${acq.discount_percent}% off, ${acq.discount_days} days). Drafts only — copy each draft into the platform.`);
  return { executed: true };
}

// ---------------------------------------------------------------------
// Workflow B — Product Photo Listing Pack
//
// The workflow's trigger is an n8n webhook (POST /webhook/listing-b)
// whose only caller is the desktop wizard. The cloud equivalent is
// POST /api/app/listing-ingest behind the app's session token. The
// payload contract, the staged-upload -> fileCreate -> productSet ->
// read-back-verify chain, and the success/failure response bodies are
// the workflow's own. On failure the workflow also emails "Alert -
// Listing Failed" (wired in the source) — sent via sendMail() to the
// shop's notification address. The 5-second media-settle wait is kept
// verbatim; see the stage-2 report for the Netlify time-budget note.
// ---------------------------------------------------------------------

const PRICE_SYSTEM_PROMPT = `PROMPT v1.0 — AI Price From Research

You set the selling price for one Shopify product. Price ONLY from the research table and the folder price given below — never invent competitor data and never use a price from outside the given data.

Rules:
- If the research status is 待核 (no usable research), return the folder price when one is given. When there is no folder price either, return price 0 and explain in deviation_reason that no price can be set.
- Keep price inside the research range [price_min, price_max] unless there is a real reason to go outside it; when you do, write that reason in deviation_reason in one sentence.
- When a folder price is given and your price differs from it, write the reason in deviation_reason in one sentence.
- compare_at_price is the pre-discount price (higher than price) or null when there is no discount.

Return ONLY a JSON object with exactly these keys: {"price": number, "compare_at_price": number or null, "deviation_reason": string}. deviation_reason must be a non-empty one-sentence reason whenever price is outside the research range or differs from the folder price; otherwise it must be an empty string.`;

const PRICE_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { price: { type: 'number' }, compare_at_price: { type: ['number', 'null'] }, deviation_reason: { type: 'string' } },
  required: ['price', 'compare_at_price', 'deviation_reason'],
  additionalProperties: false,
};
const PRICE_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { price: { type: 'NUMBER' }, compare_at_price: { type: 'NUMBER', nullable: true }, deviation_reason: { type: 'STRING' } },
  propertyOrdering: ['price', 'compare_at_price', 'deviation_reason'],
  required: ['price', 'compare_at_price', 'deviation_reason'],
};

// Code - Validate Payload, verbatim logic.
function validateListingPayload(body) {
  let ok = true;
  let failure_reason = '';
  const fail = (msg) => { ok = false; failure_reason = msg; };
  const title = typeof body.title === 'string' ? body.title.trim() : '';
  if (!title) fail('title 缺失或为空');
  // Shopify caps product titles at 255 characters; without this
  // check an over-long title passed validation, burned the staged
  // uploads and only failed at productSet (adversarial sweep,
  // 2026-12-26).
  if (ok && title.length > 255) fail('title 最多 255 字，本次 ' + title.length + ' 字');
  const scenario = typeof body.scenario === 'string' ? body.scenario.trim() : '';
  if (ok && !scenario) fail('scenario 缺失或为空');
  if (ok && scenario.length > 200) fail('scenario 最多 200 字，本次 ' + scenario.length + ' 字');
  const price = (body.price === undefined || body.price === null) ? null : body.price;
  if (ok && price !== null && (typeof price !== 'number' || !(price > 0))) fail('price 必须是大于 0 的数字');
  const competitors = (body.competitors === undefined || body.competitors === null) ? [] : body.competitors;
  if (ok && (!Array.isArray(competitors) || competitors.length > 3 || competitors.some((c) => typeof c !== 'string' || !c.trim()))) fail('competitors 必须是不超过 3 个的字符串数组');
  const tags = body.tags;
  if (ok && (!Array.isArray(tags) || tags.length === 0 || tags.some((t) => typeof t !== 'string' || !t.trim()))) fail('tags 必须是非空字符串数组');
  const images = body.images;
  if (ok && (!Array.isArray(images) || images.length === 0)) fail('images 必须是非空数组（至少 1 张图）');
  if (ok && images.length > 12) fail('图片最多 12 张，本次 ' + images.length + ' 张');
  if (ok) {
    for (let i = 0; i < images.length; i++) {
      const im = images[i];
      if (!im || typeof im.filename !== 'string' || !im.filename.trim()) { fail('第 ' + (i + 1) + ' 张图缺 filename'); break; }
      if (typeof im.data !== 'string' || !im.data) { fail('第 ' + (i + 1) + ' 张图缺 base64 数据'); break; }
      if (typeof im.contentType !== 'string' || !im.contentType.startsWith('image/')) { fail('第 ' + (i + 1) + ' 张图 contentType 必须是 image/*'); break; }
      if (!/^[A-Za-z0-9+/=_-]+$/.test(im.data.replace(/\s/g, ''))) { fail('第 ' + (i + 1) + ' 张图 base64 格式不对'); break; }
    }
  }
  const d = body.description, f = body.material;
  if (ok && d !== undefined && d !== null && typeof d !== 'string') fail('description 必须是字符串');
  if (ok && f !== undefined && f !== null && typeof f !== 'string') fail('material 必须是字符串');
  const desc = (typeof d === 'string' && d.trim()) ? d.trim() : null;
  const fab = (typeof f === 'string' && f.trim()) ? f.trim() : null;
  const batchId = (typeof body.batch_id === 'string' && body.batch_id.trim()) ? body.batch_id.trim() : null;
  return {
    ok, failure_reason, failure_stage: 'payload',
    title, scenario, price, competitors, tags, image_count: Array.isArray(images) ? images.length : 0, batch_id: batchId,
    desc, fab, images: Array.isArray(images) ? images : [],
  };
}

// Code - Research Competitors, verbatim logic ($helpers.httpRequest
// becomes a plain fetch with the same 10s timeout).
async function researchCompetitors(facts, validate) {
  const title = String(validate.title || facts.title || '').trim();
  const tags = Array.isArray(validate.tags) ? validate.tags : (Array.isArray(facts.tags) ? facts.tags : []);
  const competitors = Array.isArray(facts.competitors) ? facts.competitors.slice(0, 3) : [];
  const folderPrice = (typeof facts.price === 'number' && facts.price > 0) ? facts.price : null;
  const STOPWORDS = new Set(['the', 'and', 'for', 'with', 'men', 'women', 'new', 'best', 'top']);
  function keywordsOf(t, tg) {
    const words = new Set();
    const add = (s) => String(s || '').toLowerCase().split(/[^a-z0-9\u4e00-\u9fa5]+/).forEach((w) => {
      if (w.length >= 2 && !STOPWORDS.has(w)) words.add(w);
    });
    add(t);
    (tg || []).forEach((x) => add(String(x).replace(/^(sp:|sc:)/, '')));
    return [...words];
  }
  const keywords = keywordsOf(title, tags);
  const REF_ONLY = /(taobao\.com|tmall\.com|xianyu\.com|goofish\.com|1688\.com)/i;
  function normaliseDomain(raw) {
    return String(raw || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim();
  }
  const sources = [];
  const matchedPrices = [];
  const sellingPoints = [];
  let fetchedOk = 0, fetchedFail = 0;
  for (const rawDomain of competitors) {
    const domain = normaliseDomain(rawDomain);
    if (!domain) continue;
    const url = 'https://' + domain + '/products.json?limit=250';
    if (REF_ONLY.test(domain)) {
      sources.push({ url, fetched: false, note: '参考口径（待核）' });
      continue;
    }
    let data = null;
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 10000);
      const res = await fetch(url, { signal: ctl.signal });
      clearTimeout(timer);
      data = await res.json();
    } catch (e) {
      fetchedFail++;
      continue;
    }
    if (typeof data === 'string') {
      try { data = JSON.parse(data); } catch (e) { data = null; }
    }
    fetchedOk++;
    sources.push({ url, fetched: true });
    const products = Array.isArray(data && data.products) ? data.products : [];
    const kwRe = keywords.length
      ? new RegExp(keywords.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'gi')
      : null;
    for (const p of products) {
      const hay = ((p.title || '') + ' ' + (Array.isArray(p.tags) ? p.tags.join(' ') : String(p.tags || ''))).toLowerCase();
      if (!keywords.some((k) => hay.includes(k))) continue;
      const variants = Array.isArray(p.variants) ? p.variants : [];
      const pv = variants.length ? Number(variants[0].price) : NaN;
      if (Number.isFinite(pv) && pv > 0) matchedPrices.push(pv);
      if (sellingPoints.length < 5 && kwRe) {
        const phrase = String(p.title || '').replace(kwRe, ' ').replace(/\s+/g, ' ').trim().slice(0, 60);
        if (phrase) sellingPoints.push(phrase);
      }
    }
  }
  matchedPrices.sort((x, y) => x - y);
  const price_min = matchedPrices.length ? matchedPrices[0] : null;
  const price_max = matchedPrices.length ? matchedPrices[matchedPrices.length - 1] : null;
  let price_anchor = null;
  if (matchedPrices.length) {
    const mid = Math.floor(matchedPrices.length / 2);
    price_anchor = matchedPrices.length % 2
      ? matchedPrices[mid]
      : Number(((matchedPrices[mid - 1] + matchedPrices[mid]) / 2).toFixed(2));
  }
  let status = '待核';
  if (fetchedOk > 0 && matchedPrices.length > 0 && fetchedFail === 0) status = 'ok';
  else if (fetchedOk > 0) status = 'partial';
  return {
    status, price_min, price_max, price_anchor,
    selling_points: sellingPoints, sources,
    matched_count: matchedPrices.length, fetch_failed: fetchedFail,
    title, tags, scenario: facts.scenario ?? null, folder_price: folderPrice,
    image_count: validate.image_count ?? 0, batch_id: validate.batch_id ?? null,
  };
}

// Code - Parse AI Price, verbatim logic.
function parseAiPrice(item) {
  const { raw, refused, refusal_message } = extractAiText(item);
  let parsed = null;
  let parse_error = false;
  let parse_error_message = '';
  if (refused) {
    parse_error = true;
    parse_error_message = refusal_message;
  } else {
    try { parsed = JSON.parse(raw); } catch (e) { parse_error = true; parse_error_message = 'AI reply was not valid JSON: ' + e.message; }
  }
  let ai_price = null, compare_at_price = null, deviation_reason = '';
  if (!parse_error) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.price !== 'number') {
      parse_error = true;
      parse_error_message = 'AI reply JSON is missing price (number).';
    } else {
      ai_price = parsed.price;
      compare_at_price = (parsed.compare_at_price === undefined || parsed.compare_at_price === null) ? null : parsed.compare_at_price;
      if (compare_at_price !== null && typeof compare_at_price !== 'number') {
        parse_error = true;
        parse_error_message = 'AI reply compare_at_price must be a number or null.';
        ai_price = null;
        compare_at_price = null;
      } else {
        deviation_reason = typeof parsed.deviation_reason === 'string' ? parsed.deviation_reason.trim() : '';
      }
    }
  }
  const ai_provider = Array.isArray(item.content) ? 'claude' : (Array.isArray(item.candidates) ? 'gemini' : 'unknown');
  return { ai_price, compare_at_price, deviation_reason, ai_provider, ai_available: !parse_error, parse_error, parse_error_message };
}

// Code - Apply AI Price, verbatim logic (rules (a)-(f) in the source).
function applyAiPrice(research, facts, validate, input) {
  const folderPrice = (typeof facts.price === 'number' && facts.price > 0) ? facts.price : null;
  const researchStatus = research.status || '待核';
  const priceMin = (typeof research.price_min === 'number') ? research.price_min : null;
  const priceMax = (typeof research.price_max === 'number') ? research.price_max : null;
  const ai = (input && input.ai_available === true && typeof input.ai_price === 'number') ? input : null;
  const aiPrice = ai ? ai.ai_price : null;
  const compareAt = ai ? (ai.compare_at_price ?? null) : null;
  const deviationReason = ai ? String(ai.deviation_reason || '').trim() : '';
  let ok = true;
  let failure_reason = '';
  const fail = (msg) => { ok = false; failure_reason = msg; };
  let finalPrice = null;
  if (ai) {
    if (!(Number.isFinite(aiPrice) && aiPrice > 0)) fail('AI 定价无效：price 必须是大于 0 的数字');
    else if (researchStatus === '待核' && folderPrice === null) fail('无调研数据、无法定价，请在文件夹名里填价格');
    else if ((researchStatus === 'ok' || researchStatus === 'partial') && priceMin !== null && priceMax !== null && (aiPrice < priceMin || aiPrice > priceMax) && !deviationReason) fail('定价超出调研区间且无理由');
    else if (folderPrice !== null && aiPrice !== folderPrice && !deviationReason) fail('AI 定价与文件夹价格不一致且无理由');
    else finalPrice = aiPrice;
  } else {
    if (folderPrice !== null) finalPrice = folderPrice;
    else if (researchStatus === '待核') fail('无调研数据、无法定价，请在文件夹名里填价格');
    else fail('AI 定价失败且文件夹无价格，无法定价');
  }
  return {
    ok, failure_reason, failure_stage: 'pricing',
    title: validate.title, scenario: facts.scenario ?? null,
    price: folderPrice, final_price: finalPrice, folder_price: folderPrice,
    ai_price: aiPrice, compare_at_price: compareAt, deviation_reason: deviationReason,
    research_status: researchStatus, price_min: priceMin, price_max: priceMax,
    price_anchor: (typeof research.price_anchor === 'number') ? research.price_anchor : null,
    tags: facts.tags, image_count: validate.image_count ?? 0, batch_id: validate.batch_id ?? null,
    desc: validate.desc ?? null, fab: validate.fab ?? null,
    images: Array.isArray(validate.images) ? validate.images : [],
  };
}

const STAGED_UPLOADS_MUTATION = 'mutation stagedUploadsCreate($input: [StagedUploadInput!]!) { stagedUploadsCreate(input: $input) { stagedTargets { url resourceUrl parameters { name value } } userErrors { field message } } }';
const FILE_CREATE_MUTATION = 'mutation fileCreate($files: [FileCreateInput!]!) { fileCreate(files: $files) { userErrors { field message } } }';
const PRODUCT_SET_MUTATION = 'mutation productSet($input: ProductSetInput!, $synchronous: Boolean) { productSet(input: $input, synchronous: $synchronous) { product { id title status tags variants(first: 1) { nodes { id price } } media(first: 50) { nodes { id mediaContentType status } } images(first: 50) { nodes { id } } } productSetOperation { id status userErrors { field message code } } } }';
const PRODUCT_READBACK_QUERY = 'query product($id: ID!) { product(id: $id) { id title status tags descriptionHtml variants(first: 1) { nodes { id price } } media(first: 50) { nodes { id mediaContentType status } } images(first: 50) { nodes { id } } } }';
const PUBLICATIONS_QUERY = 'query HandsOffPublications { publications(first: 50, catalogType: APP) { nodes { id name catalog { title ... on AppCatalog { apps(first: 5) { nodes { handle title } } } } } } }';
const PUBLISHABLE_PUBLISH_MUTATION = 'mutation HandsOffPublishProduct($id: ID!, $input: [PublicationInput!]!) { publishablePublish(id: $id, input: $input) { publishable { ... on Product { id } } userErrors { field message } } }';

// Publish a freshly created product to the Online Store channel.
// productSet creates the product ACTIVE but on no sales channel
// (live-run defect #15, 2026-12-25): the admin showed "no channel"
// and the storefront 404'd until a human ticked the channel by
// hand. Publishing goes through publishablePublish, which needs
// the read_publications + write_publications scopes (shipped in
// handsoff-installer-10). It is strictly best-effort: the outcome
// is logged and reported on the listing result as `publication`,
// and a failure never fails the listing itself.
// Identifying the Online Store publication: per Shopify's own
// docs the catalog title is NOT exactly "Online Store" (it only
// includes it) and the publication name is deprecated/localized,
// so match on the AppCatalog app handle `online_store` first,
// then fall back to a title/name substring match (incl. the zh
// rendering 在线商店). The original exact-equality match missed
// on a real shop (final-check run, 2026-12-26) — defect #16.
// The publish mutation must not select `id` directly on the
// Publishable interface (no such field — inline fragment on
// Product required); the bare selection was schema-invalid and
// Shopify rejected every call (same run) — defect #17.
async function publishProductToOnlineStore(env, shop, productId) {
  try {
    const pubs = await shopifyGraphQL(env, shop, PUBLICATIONS_QUERY, {});
    const nodes = pubs && pubs.data && pubs.data.publications && Array.isArray(pubs.data.publications.nodes) ? pubs.data.publications.nodes : null;
    if (!nodes) {
      const why = !pubs ? 'no response' : (pubs.error ? JSON.stringify(pubs.error) : (pubs.errors ? JSON.stringify(pubs.errors) : 'no publications payload'));
      console.log(`listing B shop=${shop} publication lookup failed: ${String(why).slice(0, 200)}`);
      return { publication: 'failed', publication_error: ('publications query failed: ' + why).slice(0, 300) };
    }
    const labelOf = (n) => String((n.catalog && n.catalog.title) || n.name || '').trim().toLowerCase();
    const handlesOf = (n) => {
      const appNodes = n && n.catalog && n.catalog.apps && Array.isArray(n.catalog.apps.nodes) ? n.catalog.apps.nodes : [];
      return appNodes.map((a) => String((a && a.handle) || '').trim().toLowerCase());
    };
    const os = nodes.find((n) => handlesOf(n).includes('online_store'))
      || nodes.find((n) => labelOf(n).includes('online store') || labelOf(n).includes('在线商店'));
    if (!os) {
      const seen = nodes.map((n) => `${n.id}|${labelOf(n) || '(no title)'}|${handlesOf(n).join(',') || '(no app)'}`).join('; ');
      console.log(`listing B shop=${shop} publication: no Online Store publication on this shop; candidates: ${seen.slice(0, 300)}`);
      return { publication: 'not-found', publication_error: 'Online Store publication not found on this shop' };
    }
    const res = await shopifyGraphQL(env, shop, PUBLISHABLE_PUBLISH_MUTATION, { id: productId, input: [{ publicationId: os.id }] });
    const pp = res && res.data && res.data.publishablePublish;
    const errs = !res ? 'no response' : (res.error ? JSON.stringify(res.error) : (res.errors && res.errors.length ? JSON.stringify(res.errors) : (pp && pp.userErrors && pp.userErrors.length ? JSON.stringify(pp.userErrors) : null)));
    if (errs || !pp) {
      console.log(`listing B shop=${shop} publishablePublish failed: ${String(errs || 'no payload').slice(0, 200)}`);
      return { publication: 'failed', publication_error: String(errs || 'publishablePublish returned no payload').slice(0, 300) };
    }
    console.log(`listing B shop=${shop} publication: published product=${productId} to Online Store`);
    return { publication: 'published' };
  } catch (e) {
    console.log(`listing B shop=${shop} publish step error=${String(e?.message ?? e).slice(0, 200)}`);
    return { publication: 'failed', publication_error: String(e?.message ?? e).slice(0, 300) };
  }
}

function b64ToBytes(b64) {
  const bin = atob(String(b64).replace(/\s/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// The full B chain. Returns the workflow's own Respond body object
// ({ status: 'success', ... } or { status: 'failed', ... }).
async function executeListingB(env, shop, state, body) {
  const facts = {
    title: body.title,
    price: body.price ?? null,
    tags: body.tags,
    image_count: Array.isArray(body.images) ? body.images.length : 0,
    images: body.images,
    description: body.description ?? null,
    material: body.material ?? null,
    batch_id: body.batch_id ?? null,
    scenario: body.scenario,
    competitors: body.competitors ?? [],
  };
  const fail = async (stage, reason, extra = {}) => {
    const out = { status: 'failed', batch_id: extra.batch_id ?? facts.batch_id ?? null, failure_stage: stage, failure_reason: reason, title: extra.title ?? facts.title, price: extra.price ?? facts.price, image_count: extra.image_count ?? facts.image_count };
    await alertOwner(env, state, `Workflow B — 上架失败（${stage}）：${out.title}`, `Workflow B — 上架失败。\n阶段：${stage}\n商品：${out.title}（${out.price}）\n原因：${reason}\n图片数：${out.image_count}\n本流程已停止，未创建商品。\n若是 upload 阶段 403：token 缺 write_files scope，需在 Shopify 后台重新生成带 write_files 的 Admin API token 并更新 n8n 凭证。`);
    return out;
  };
  const validate = validateListingPayload(body);
  if (!validate.ok) {
    return fail('payload', validate.failure_reason, { batch_id: validate.batch_id, title: validate.title, price: validate.price, image_count: validate.image_count });
  }
  const research = await researchCompetitors(facts, validate);
  // Pricing: provider routing mirrors AI Provider? / Response OK?.
  let priceInput = null;
  const provider = state.setup.aiProvider;
  if (provider === 'claude' || provider === 'gemini') {
    const userText = `Research table: ${JSON.stringify(research)}\nTitle: ${facts.title}\nScenario: ${facts.scenario}\nTags: ${(facts.tags || []).join(', ')}\nFolder price (USD, null when the folder name had no price): ${facts.price ?? 'null'}`;
    try {
      const item = provider === 'claude'
        ? await callClaudeRaw(env, { model: env.HANDSOFF_CLAUDE_MODEL || 'claude-opus-5-5', system: PRICE_SYSTEM_PROMPT, user: userText, schema: PRICE_SCHEMA_CLAUDE, maxTokens: 1024 })
        : await callGeminiRaw(env, { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: PRICE_SYSTEM_PROMPT, user: userText, schema: PRICE_SCHEMA_GEMINI, maxTokens: 8192 });
      if ((item.content || item.candidates) && !item.error) priceInput = parseAiPrice(item);
    } catch {
      priceInput = null; // AI Price Response OK? false -> Apply AI Price directly
    }
  }
  const pricing = applyAiPrice(research, facts, validate, priceInput);
  if (!pricing.ok) {
    return fail('pricing', pricing.failure_reason, { batch_id: pricing.batch_id, title: pricing.title, price: pricing.price, image_count: pricing.image_count });
  }
  // Images: staged upload per image, then one fileCreate.
  const images = pricing.images;
  const files = [];
  for (let i = 0; i < images.length; i++) {
    const im = images[i];
    const bytes = b64ToBytes(im.data);
    const staged = await shopifyGraphQL(env, shop, STAGED_UPLOADS_MUTATION, {
      input: [{ resource: 'FILE', filename: im.filename, mimeType: im.contentType, httpMethod: 'PUT', fileSize: String(bytes.length) }],
    });
    const err = !staged ? { message: 'no response' } : (staged.error || (staged.errors && staged.errors.length ? staged.errors : null) || (staged.data && staged.data.stagedUploadsCreate && staged.data.stagedUploadsCreate.userErrors && staged.data.stagedUploadsCreate.userErrors.length ? staged.data.stagedUploadsCreate.userErrors : null));
    if (err) return fail('upload', 'stagedUploadsCreate 失败：' + JSON.stringify(err).slice(0, 400), { image_count: images.length });
    const targets = staged.data && staged.data.stagedUploadsCreate && staged.data.stagedUploadsCreate.stagedTargets;
    if (!targets || !targets.length) return fail('upload', 'stagedUploadsCreate 未返回 stagedTarget', { image_count: images.length });
    const t = targets[0];
    let putOk = true;
    try {
      const put = await fetch(t.url, { method: 'PUT', body: bytes });
      if (!put.ok) putOk = false;
    } catch {
      putOk = false;
    }
    if (!putOk) return fail('upload', '上传到 staged target 失败：PUT ' + t.url, { image_count: images.length });
    files.push({ filename: im.filename, contentType: im.contentType, resourceUrl: t.resourceUrl, byteSize: bytes.length });
  }
  const fc = await shopifyGraphQL(env, shop, FILE_CREATE_MUTATION, {
    files: files.map((f) => ({ originalSource: f.resourceUrl, contentType: 'IMAGE', alt: f.filename, filename: f.filename })),
  });
  const fcErr = !fc ? { message: 'no response' } : (fc.error || (fc.errors && fc.errors.length ? fc.errors : null) || (fc.data && fc.data.fileCreate && fc.data.fileCreate.userErrors && fc.data.fileCreate.userErrors.length ? fc.data.fileCreate.userErrors : null));
  if (fcErr) return fail('upload', 'fileCreate 失败：' + JSON.stringify(fcErr).slice(0, 400), { image_count: files.length });
  // Build Product Body, verbatim logic.
  const d = typeof facts.description === 'string' ? facts.description.trim() : '';
  const f = typeof facts.material === 'string' ? facts.material.trim() : '';
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const br = (s) => esc(s).replace(/\n/g, '<br>');
  let plain = null, html = null;
  if (d && f) { plain = d + '\n\nMaterial: ' + f; html = br(d) + '<br><br>Material: ' + esc(f); }
  else if (d) { plain = d; html = br(d); }
  else if (f) { plain = 'Material: ' + f; html = 'Material: ' + esc(f); }
  const finalPrice = pricing.final_price;
  const scenarioTag = 'sc:' + String(pricing.scenario || facts.scenario || '').trim();
  const finalTags = [...(Array.isArray(facts.tags) ? facts.tags : []), scenarioTag];
  const variant = { price: Number(finalPrice).toFixed(2), optionValues: [{ optionName: 'Title', name: 'Default Title' }] };
  const compareAt = pricing.compare_at_price;
  if (typeof compareAt === 'number' && Number.isFinite(compareAt) && compareAt > 0) variant.compareAtPrice = Number(compareAt).toFixed(2);
  const input = {
    title: facts.title,
    status: 'ACTIVE',
    tags: finalTags,
    productOptions: [{ name: 'Title', values: [{ name: 'Default Title' }] }],
    variants: [variant],
    files: files.map((x) => ({ originalSource: x.resourceUrl, contentType: 'IMAGE', alt: x.filename, filename: x.filename })),
  };
  if (html !== null) input.descriptionHtml = html;
  const created = await shopifyGraphQL(env, shop, PRODUCT_SET_MUTATION, { input, synchronous: true });
  // Parse Create Result, verbatim logic.
  const buildBase = { title: facts.title, price: finalPrice, tags: finalTags, image_count: files.length, batch_id: pricing.batch_id ?? null, expected_description_plain: plain, description_present: plain !== null, final_price: finalPrice, folder_price: pricing.folder_price ?? null, ai_price: pricing.ai_price ?? null, compare_at_price: compareAt ?? null, deviation_reason: pricing.deviation_reason ?? '', research_status: pricing.research_status ?? '待核', price_min: pricing.price_min ?? null, price_max: pricing.price_max ?? null, price_anchor: pricing.price_anchor ?? null };
  const cErr = !created ? { message: 'no response' } : (created.error || (created.errors && created.errors.length ? created.errors : null));
  const op = created && created.data && created.data.productSet && created.data.productSet.productSetOperation;
  const userErrs = op && op.userErrors && op.userErrors.length ? op.userErrors : null;
  const product = created && created.data && created.data.productSet && created.data.productSet.product;
  if (cErr || userErrs || !product || !product.id) {
    const reason = '创建商品失败：' + JSON.stringify(cErr || userErrs || '未返回商品').slice(0, 400);
    return fail('create', reason, { batch_id: buildBase.batch_id, title: buildBase.title, price: buildBase.price, image_count: buildBase.image_count });
  }
  // Wait - Media Settle (5s, verbatim), then read back + verify.
  await new Promise((r) => setTimeout(r, 5000));
  const back = await shopifyGraphQL(env, shop, PRODUCT_READBACK_QUERY, { id: product.id });
  // Verify Product, verbatim logic.
  const checks = { title: false, price: false, images: false, description: null };
  const bp = back && back.data && back.data.product;
  if (!bp) {
    return fail('verify', '回读失败：未返回商品' + (back && back.error ? '（' + JSON.stringify(back.error).slice(0, 200) + '）' : ''), { batch_id: buildBase.batch_id, title: buildBase.title, price: buildBase.price, image_count: buildBase.image_count });
  }
  checks.title = String(bp.title || '').trim() === String(buildBase.title).trim();
  const actualPrice = bp.variants && bp.variants.nodes && bp.variants.nodes[0] ? bp.variants.nodes[0].price : null;
  checks.price = actualPrice !== null && Number(actualPrice).toFixed(2) === Number(buildBase.price).toFixed(2);
  const actualImages = bp.images && bp.images.nodes ? bp.images.nodes.length : 0;
  checks.images = actualImages === buildBase.image_count;
  if (buildBase.description_present) {
    const expected = buildBase.expected_description_plain || '';
    const actual = bp.descriptionHtml || '';
    const norm = (s) => s.replace(/<br\s*\/?>/gi, '\n').replace(/<\/p>/gi, '\n').replace(/<\/div>/gi, '\n')
      .replace(/<[^>]+>/g, '')
      .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
      .replace(/&#0?39;/g, "'").replace(/&apos;/g, "'").replace(/&amp;/g, '&')
      .replace(/\s+/g, ' ').trim();
    checks.description = norm(actual) === norm(expected);
  }
  const failed = [];
  if (!checks.title) failed.push('标题不符｜期望: ' + buildBase.title + '｜实得: ' + (bp.title || ''));
  if (!checks.price) failed.push('价格不符｜期望: ' + Number(buildBase.price).toFixed(2) + '｜实得: ' + (actualPrice === null ? '无' : actualPrice));
  if (!checks.images) failed.push('图片数不符｜期望: ' + buildBase.image_count + '｜实得: ' + actualImages);
  if (checks.description === false) failed.push('描述不符｜期望: ' + (buildBase.expected_description_plain || '').slice(0, 300) + '｜实得: ' + (bp.descriptionHtml || '').slice(0, 300));
  if (failed.length) {
    return fail('verify', failed.join('；'), { batch_id: buildBase.batch_id, title: buildBase.title, price: buildBase.price, image_count: buildBase.image_count });
  }
  // Publish to the Online Store channel (defect #15 fix). Strictly
  // best-effort — see publishProductToOnlineStore: the result rides
  // on the success body as `publication` and never fails the listing.
  const pub = await publishProductToOnlineStore(env, shop, product.id);
  // Respond - Success, verbatim body (log_ok/log_error describe the
  // Sheets log in the original; Sheets logging is omitted in the
  // cloud, so they report "no log error").
  return { status: 'success', batch_id: buildBase.batch_id, product_id: product.id, title: buildBase.title, price: buildBase.price, tags: finalTags, image_count: buildBase.image_count, log_ok: true, log_error: null, ...pub };
}

async function handleListingIngest(request, env) {
  const shop = await requireAppShop(request, env);
  if (!shop) return json({ ok: false, code: 'BAD_TOKEN' }, 401);
  if (!(await checkRateLimit(env.OAUTH_STORE, `listingb:${shop}`, 60, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED' }, 429);
  }
  let body;
  try {
    body = await readJson(request);
  } catch {
    return json({ status: 'failed', batch_id: null, failure_stage: 'payload', failure_reason: 'request body is not valid JSON', title: '', price: null, image_count: 0 }, 400);
  }
  const state = await loadAppState(env.OAUTH_STORE, shop);
  if (!automationEnabled(state, 'B')) {
    return json({ status: 'failed', batch_id: (body && body.batch_id) ?? null, failure_stage: 'automation_off', failure_reason: 'Workflow B is turned off for this shop.', title: (body && body.title) || '', price: (body && body.price) ?? null, image_count: body && Array.isArray(body.images) ? body.images.length : 0 }, 403);
  }
  // batch_id idempotency (2026-12-27): the payload contract carries
  // a batch_id, but until now it was only echoed back — a client
  // retrying a timed-out ingest created a SECOND product. A batch
  // that already succeeded replays its stored success receipt
  // verbatim; only successes are recorded, so a failed batch stays
  // re-runnable.
  const batchKey = (body && typeof body.batch_id === 'string' && body.batch_id.trim())
    ? `listingbatch:${shop}:${body.batch_id.trim()}`
    : null;
  if (batchKey) {
    const prior = await env.OAUTH_STORE.get(batchKey).catch(() => null);
    if (prior) {
      try {
        const replay = JSON.parse(prior);
        if (replay && replay.status === 'success') return json(replay, 200);
      } catch { /* fall through and re-run */ }
    }
  }
  try {
    const result = await executeListingB(env, shop, state, body || {});
    if (batchKey && result && result.status === 'success') {
      await env.OAUTH_STORE.put(batchKey, JSON.stringify(result), { expirationTtl: 7 * 24 * 3600 }).catch(() => {});
    }
    return json(result, 200);
  } catch (e) {
    console.log(`listing B shop=${shop} error=${String(e?.message ?? e).slice(0, 200)}`);
    return json({ status: 'failed', batch_id: (body && body.batch_id) ?? null, failure_stage: 'internal', failure_reason: String(e?.message ?? e).slice(0, 200), title: (body && body.title) || '', price: (body && body.price) ?? null, image_count: body && Array.isArray(body.images) ? body.images.length : 0 }, 200);
  }
}

// ---------------------------------------------------------------------
// Workflows C + D — support email automations
//
// Both workflows trigger on a Gmail poll of the MERCHANT's own mailbox
// (Gmail Trigger, every minute). This app holds only Shopify
// permissions and has no channel to read a merchant's mailbox, so the
// trigger source cannot be wired inside the app — that gap is stated
// plainly in the stage-2 report, not papered over. The full execution
// logic of both workflows is ported below and reachable through the
// HMAC-signed inbound endpoint (POST /webhooks/inbound-email,
// X-HandsOff-Signature: base64 HMAC-SHA256 of the raw body with
// INBOUND_EMAIL_SECRET), which is the integration point for any
// future mailbox forwarder. Payload: { shop, workflow: 'C'|'D', from,
// subject, body, snippet?, payload? } in the Gmail Trigger's output
// shape. "Gmail Create Draft" becomes a sendMail() delivery of the
// finished draft to the shop's notification address (the cloud has no
// mailbox to hold a draft in); the draft text itself is untouched.
//
// Stage 4 (2026-12-23) wires the trigger after all — through OUR OWN
// mailbox, not the merchant's: each shop gets a plus address on
// MAIL_USER (see storeInboxAddress below), and /internal/tick polls
// that mailbox through the Gmail API, routes each unread message by
// its plus tag and feeds it to the same shared dispatch the HMAC
// endpoint uses (runInboundEmailWorkflow). The merchant forwards
// their support mail to the shop's address (or publishes it
// directly); the app still never touches the merchant's own mailbox.
// ---------------------------------------------------------------------

const ORDER_BY_NAME_QUERY = 'query GetOrderByName($name: String!) { orders(first: 1, query: $name) { edges { node { id name displayFinancialStatus displayFulfillmentStatus totalPriceSet { shopMoney { amount currencyCode } } shippingAddress { country } lineItems(first: 10) { edges { node { title quantity } } } } } } }';

async function lookupOrderByNumber(env, shop, orderNumber) {
  const resp = await shopifyGraphQL(env, shop, ORDER_BY_NAME_QUERY, { name: 'name:#' + orderNumber });
  return resp;
}

function orderFactsFromLookup(extract, lookupResp, lookupRan) {
  const node = lookupResp?.data?.orders?.edges?.[0]?.node;
  const found = lookupRan ? ((lookupResp?.data?.orders?.edges?.length || 0) > 0) : false;
  return {
    customer_message: extract.normalized_body,
    customer_subject: extract.subject,
    customer_email: extract.from,
    order_number: extract.order_number || '',
    order_found: lookupRan ? found : false,
    order_status: node?.displayFinancialStatus || '',
    fulfilment_status: node?.displayFulfillmentStatus || '',
    shipping_country: node?.shippingAddress?.country || '',
    order_total: node?.totalPriceSet?.shopMoney?.amount || '',
    order_currency: node?.totalPriceSet?.shopMoney?.currencyCode || '',
    line_items_summary: (node?.lineItems?.edges || []).map((e) => (e.node.title || '') + ' x' + (e.node.quantity || 1)).join('; '),
    order_lookup_failed: !!extract.order_number && !((lookupResp?.data?.orders?.edges?.length || 0) > 0),
  };
}

// Order-number candidate guards (adversarial sweep, 2026-12-26).
// A digit run counts as an order-number candidate only when it is
// not visibly a fragment of a larger non-order token: a date
// (2026-12-20, 12/20/2026, 2026年12月), a phone number
// (555-123-4567), or a decimal amount (1299.00). The guards look
// at the characters hugging the match — a digit+dash/slash pair
// on either side means the run belongs to a longer hyphenated or
// slashed token, and a trailing 年 marks a year. Both extractors
// (C and D) share these guards; before them, a bare date's year
// ("ordered on 2026-12-20") was extracted as an order number and
// produced a doomed lookup, an owner alert and a junk draft.
function orderCandidateAt(hay, start, len) {
  const before = hay.slice(Math.max(0, start - 2), start);
  const after = hay.slice(start + len, start + len + 2);
  if (/\d[-/]$/.test(before)) return false;
  if (/^[-/]\d/.test(after)) return false;
  if (after.startsWith('年')) return false;
  return true;
}
function firstAnchoredOrderNumber(hay, re) {
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(hay)) !== null) {
    const digits = m[1];
    const start = m.index + m[0].length - digits.length;
    if (orderCandidateAt(hay, start, digits.length)) return digits;
    if (m[0].length === 0) re.lastIndex++;
  }
  return '';
}
function bareOrderNumber(hay) {
  // The trailing guard rejects a decimal point only when a digit
  // follows it ("1299.00" is an amount), so a sentence-final
  // period still counts ("My order is 1001.").
  const re = /(?<![\d.])(\d{4,8})(?!\d)(?!\.\d)/g;
  let m;
  while ((m = re.exec(hay)) !== null) {
    if (orderCandidateAt(hay, m.index, m[0].length)) return m[1];
  }
  return '';
}

// Extract Order Number (workflow D version), verbatim logic.
function extractOrderNumberD(item) {
  const subject = item.subject || '';
  let body = item.snippet || '';
  if (item.payload && item.payload.parts) {
    const part = item.payload.parts.find((x) => x.mimeType === 'text/plain');
    if (part && part.body && part.body.data) { body = Buffer.from(part.body.data, 'base64').toString('utf8'); }
  }
  const normalized = body.replace(/^>.*$/gm, '').replace(/^On .* wrote:$/gm, '')
    .replace(/^--\s*$/gm, '').replace(/^Sent from my iPhone.*$/gm, '').trim();
  const hay = subject + '\n' + normalized;
  // Numeric candidates only (RUN5 defect, 2026-12-26): the old
  // alphanumeric fallback treated the word after "order" as a
  // candidate, so "I placed an order recently..." extracted
  // "recently", ran a doomed lookup, and produced an owner
  // "order not found" alert plus a junk draft. A candidate must
  // be digits — "#1001", "order 1001", "order number 1001",
  // "order #1001", or a bare digit string — and must pass the
  // shared context guards above (adversarial sweep, 2026-12-26):
  // a date's year or a phone fragment is not an order number.
  // Pure-letter words are never candidates; with no candidate
  // the caller takes the no-order-ref skip (no lookup, no draft,
  // no alert).
  let order_number = firstAnchoredOrderNumber(hay, /(?:order\s*(?:number|no\.?)?\s*:?\s*#?|#\s*)(\d{4,8})\b/gi);
  if (!order_number) order_number = bareOrderNumber(hay);
  return { subject, from: item.from || '', normalized_body: normalized, order_number };
}

// Extract Order Number (workflow C version), verbatim logic.
function extractOrderNumberC(j) {
  const subject = j.subject || '';
  const body = j.body || j.text || j.snippet || '';
  const from = (j.from && j.from.value) || j.from || '';
  const lines = String(body).split(/\r?\n/);
  const kept = [];
  for (const line of lines) {
    if (/^\s*>/.test(line)) continue;
    if (/^\s*On .+ wrote:\s*$/i.test(line)) break;
    if (/^\s*-{2,}\s*Original Message\s*-{2,}/i.test(line)) break;
    if (/^\s*--\s*$/.test(line)) break;
    if (/^\s*Sent from my (iPhone|iPad|Android)/i.test(line)) break;
    kept.push(line);
  }
  const normalized_body = kept.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  const text = subject + '\n' + normalized_body;
  // Numeric candidates only, same rule as D (adversarial sweep,
  // 2026-12-26): this extractor used to carry an alphanumeric
  // fallback identical in shape to D's old one, so "I placed an
  // order recently..." extracted "recently" here too — a doomed
  // lookup, a "Shopify order lookup failed" owner alert and a
  // draft built on a bogus number (observed live during the
  // FIX-D verification). The fallback is gone; candidates are
  // digits only and must pass the shared context guards, so a
  // date's year, a phone fragment or a decimal amount is never
  // taken for an order number. With no candidate, C runs no
  // lookup and no lookup-failed alert; it still triages and
  // drafts its normal reply.
  let order_number = firstAnchoredOrderNumber(text, /(?:order\s*(?:number|no\.?|#)?\s*#?)\s*(\d{4,8})\b/gi);
  if (!order_number) order_number = bareOrderNumber(text);
  return { order_number: order_number || null, has_order_number: !!order_number, normalized_body, subject, from, received_at: j.internalDate || j.date || '' };
}

// ---------------------------------------------------------------------
// Workflow D — Order Status Lookup
// ---------------------------------------------------------------------

const ORDER_REPLY_SYSTEM_PROMPT = `PROMPT v1.0 — Order Status Reply

You draft a reply to a customer asking about their order, for a Shopify menswear store. Use ONLY the facts given — never invent order numbers, dates, tracking numbers, or delivery promises. If order_found is false, say plainly that the order could not be found and ask the customer to double-check the order number. If the order was found, you may quote its status, fulfilment status, country, total, and line items exactly as given. Short, polite, plain English. No hype, no emojis.

Return ONLY a JSON object with exactly these keys: {"reply_subject": string, "reply_body": string, "order_found": boolean}. order_found must match the order_found fact you were given.`;

const ORDER_REPLY_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { reply_subject: { type: 'string' }, reply_body: { type: 'string' }, order_found: { type: 'boolean' } },
  required: ['reply_subject', 'reply_body', 'order_found'],
  additionalProperties: false,
};
const ORDER_REPLY_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { reply_subject: { type: 'STRING' }, reply_body: { type: 'STRING' }, order_found: { type: 'BOOLEAN' } },
  required: ['reply_subject', 'reply_body', 'order_found'],
};

function orderReplyUserText(f) {
  return `Customer email: ${f.customer_email}\nSubject: ${f.customer_subject}\nMessage: ${f.customer_message}\nOrder number: ${f.order_number}\nOrder found in Shopify: ${f.order_found}\nOrder status: ${f.order_status}\nFulfilment status: ${f.fulfilment_status}\nShipping country: ${f.shipping_country}\nOrder total: ${f.order_total} ${f.order_currency}\nLine items: ${f.line_items_summary}\nLookup failed: ${f.lookup_failed}`;
}

function parseOrderReply(item, facts) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let reply_subject = '';
  let reply_body = '';
  let order_found = false;
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.reply_subject !== 'string' || typeof parsed.reply_body !== 'string' || typeof parsed.order_found !== 'boolean') {
      err = true;
      errMsg = 'AI reply JSON is missing reply_subject (string), reply_body (string) or order_found (boolean).';
    } else {
      reply_subject = parsed.reply_subject.trim();
      reply_body = parsed.reply_body.trim();
      order_found = parsed.order_found;
      if (!reply_body) { err = true; errMsg = 'AI returned an empty reply body.'; }
    }
  }
  return { customer_email: facts.customer_email, order_number: facts.order_number, order_found, reply_subject, reply_body, parse_error: err, parse_error_message: errMsg };
}

// Build Order Reply From Template (workflow D), verbatim logic.
function buildOrderReplyFromTemplate(input, facts) {
  const orderNumber = facts.order_number || '';
  const found = !!facts.order_found;
  const fulfilment = String(facts.fulfilment_status || '').toUpperCase();
  const financial = String(facts.order_status || '').toUpperCase();
  const total = facts.order_total || '';
  const currency = facts.order_currency || '';
  const items = facts.line_items_summary || '';
  const country = facts.shipping_country || '';
  const greeting = pickByHash(orderNumber, 2) === 0 ? 'Hi there,' : 'Hello,';
  let reply_subject = '';
  let reply_body = '';
  const order_found = found;
  if (!found) {
    reply_subject = 'Your order status update';
    reply_body = greeting + ' Thanks for reaching out. We couldn\'t find order ' + orderNumber + ' in our system. Could you double-check the order number and reply with it? Once we have the right number, we\'ll look it up right away. Thanks for your patience.';
  } else if (fulfilment === 'FULFILLED') {
    reply_subject = 'Your order ' + orderNumber + ' has shipped';
    reply_body = greeting + ' Thanks for reaching out. Your order ' + orderNumber + ' has shipped (' + facts.fulfilment_status + ').' + (items ? ' Items: ' + items + '.' : '') + (total ? ' Total: ' + total + ' ' + currency + '.' : '') + (country ? ' Shipping to ' + country + '.' : '') + ' Thanks for shopping with us.';
  } else {
    const statusWord = financial === 'PAID' ? 'paid and being prepared' : (financial ? financial.toLowerCase() : 'being processed');
    reply_subject = 'Update on your order ' + orderNumber;
    reply_body = greeting + ' Thanks for reaching out. Your order ' + orderNumber + ' is ' + statusWord + '.' + (items ? ' Items: ' + items + '.' : '') + (total ? ' Total: ' + total + ' ' + currency + '.' : '') + ' We\'ll email you as soon as it ships. Thanks for shopping with us.';
  }
  return { customer_email: facts.customer_email, order_number: orderNumber, order_found, reply_subject, reply_body, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

// "Gmail Create Draft" in the cloud: the draft is delivered to the
// shop's notification address for the owner to review and send (the
// app cannot create drafts inside the merchant's mailbox).
async function deliverDraftToOwner(env, state, workflowLabel, draft) {
  const to = notifyEmailOf(state);
  if (!to) return { ok: false, transport: 'none', reason: 'no-notify-email' };
  const text = `DRAFT — not sent. Workflow ${workflowLabel} prepared this reply for ${draft.customer_email}; review it and send it from your own mailbox.\n\n${draft.reply_body}`;
  const res = await sendMail(env, { to, subject: draft.reply_subject, text });
  // mailTransient rides the result up to the two entry points: the
  // Gmail poller must NOT mark the message processed/read on a
  // transient delivery failure (it used to — the draft was lost and
  // the customer mail consumed), and the HMAC endpoint answers 503
  // so its caller retries.
  return { ...res, mailTransient: (!res.ok && isTransientMailFailure(res)) || undefined };
}

async function executeOrderStatusLookup(env, shop, state, message) {
  const extract = extractOrderNumberD(message);
  if (!extract.order_number) {
    // No order reference anywhere in the message: D has nothing to
    // look up, so skip quietly. Drafting a "couldn't find order ___"
    // reply (blank order number) for every non-order support email
    // was live-run defect #13 (2026-12-25).
    console.log(`exec D shop=${shop} skipped=no-order-ref`);
    return { executed: false, action: 'skipped', skipped: 'no-order-ref', reason: 'no-order-ref' };
  }
  let lookupResp = null;
  let lookupRan = false;
  if (extract.order_number) {
    lookupRan = true;
    lookupResp = await lookupOrderByNumber(env, shop, extract.order_number);
    const foundEdges = lookupResp?.data?.orders?.edges?.length || 0;
    if (!(foundEdges > 0)) {
      await alertOwner(env, state, 'Workflow D — order not found in Shopify.', `Workflow D — order not found in Shopify.\nOrder number ${extract.order_number} was not found (or the lookup failed — check the GraphQL credential and the YOUR-STORE URL).\nThe run continues: Claude drafts a reply saying the order could not be found, with no invented facts.`);
    }
  }
  const f = orderFactsFromLookup(extract, lookupResp, lookupRan);
  const facts = {
    customer_message: f.customer_message, customer_subject: f.customer_subject, customer_email: f.customer_email,
    order_number: f.order_number, order_found: f.order_found, order_status: f.order_status,
    fulfilment_status: f.fulfilment_status, shipping_country: f.shipping_country, order_total: f.order_total,
    order_currency: f.order_currency, line_items_summary: f.line_items_summary, lookup_failed: f.order_lookup_failed,
  };
  const draft = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: 'claude-sonnet-5-5', system: ORDER_REPLY_SYSTEM_PROMPT, user: orderReplyUserText(facts), schema: ORDER_REPLY_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: ORDER_REPLY_SYSTEM_PROMPT, user: orderReplyUserText(facts), schema: ORDER_REPLY_SCHEMA_GEMINI, maxTokens: 1024 },
    },
    (item) => parseOrderReply(item, facts),
    (input) => buildOrderReplyFromTemplate(input, facts),
  );
  // Workflow D's "Alert AI Failed" node is dead in the source JSON
  // (defined but never connected) — not sent, as in the original.
  const delivered = await deliverDraftToOwner(env, state, 'D', draft);
  return { executed: delivered.ok, action: 'draft_created', transport: delivered.transport, reason: delivered.ok ? undefined : delivered.reason, mailTransient: delivered.mailTransient };
}

// ---------------------------------------------------------------------
// Workflow C — Support Inbox Triage
// ---------------------------------------------------------------------

function supportPolicyOf(state) {
  const setup = state && state.setup ? state.setup : {};
  return {
    shipping_policy: seamStr({ setup }, 'policyShipping', 'PASTE YOUR REAL POLICY HERE'),
    returns_policy: seamStr({ setup }, 'policyReturns', 'PASTE YOUR REAL POLICY HERE'),
    refund_policy: seamStr({ setup }, 'policyRefund', 'PASTE YOUR REAL POLICY HERE'),
    size_guide: seamStr({ setup }, 'policySizeGuide', ''),
    tone_policy: seamStr({ setup }, 'policyTone', 'PASTE YOUR REAL POLICY HERE'),
    escalation_policy: seamStr({ setup }, 'policyEscalation', 'PASTE YOUR REAL POLICY HERE'),
  };
}

// Classify Support Email (keyword mode), verbatim logic.
function classifySupportKeyword(facts, policy, categoryKey) {
  const msg = (facts.normalized_body || '').toLowerCase();
  const subj = (facts.subject || '').toLowerCase();
  const text = msg + '\n' + subj;
  const contains = (s, words) => words.some((w) => s.includes(w));
  const refundWords = ['refund', 'chargeback', 'return my money', 'money back', '退款', '退钱'];
  const returnWords = ['return', 'exchange', '退货', '换货'];
  const sizeWords = ['size', 'fit', 'too big', 'too small', '尺码', '大小', '偏大', '偏小'];
  const shippingWords = ['shipping', 'delivery', 'tracking', 'shipped', 'arrive', '快递', '物流', '发货'];
  const qualityWords = ['defect', 'broken', 'damaged', 'quality', 'torn', 'stain', '破损', '质量', '瑕疵'];
  const orderWords = ['order', '订单'];
  let intent = 'other';
  if (contains(text, refundWords)) intent = 'refund';
  else if (contains(text, returnWords)) intent = 'return';
  else if (contains(text, sizeWords)) intent = 'size';
  else if (contains(text, shippingWords)) intent = 'shipping';
  else if (contains(text, qualityWords)) intent = 'quality';
  else if (contains(text, orderWords)) intent = 'order';
  const riskWords = ['lawyer', 'legal', 'sue', 'chargeback', 'fraud', 'scam', 'threat', '起诉', '律师', '欺诈', '威胁'];
  const high_risk = contains(text, riskWords);
  const policy_placeholders = ['shipping_policy', 'returns_policy', 'refund_policy', 'tone_policy', 'escalation_policy'].filter((k) => (policy[k] || '').includes('PASTE YOUR REAL POLICY HERE'));
  const qa_required = intent === 'refund' || facts.lookup_failed || policy_placeholders.length > 0;
  const category = categoryKey;
  const sentiment = high_risk ? 'angry' : (contains(text, ['thank', 'love', 'great', '谢谢']) ? 'positive' : 'neutral');
  const summary = 'Intent ' + intent + ' (keyword classify).' + (high_risk ? ' High-risk words detected.' : '') + (qa_required ? ' QA required.' : '');
  const suggested_action = high_risk ? 'escalate' : 'draft';
  return { intent, category, sentiment, high_risk, qa_required, summary, suggested_action, policy_placeholders, classify_source: 'keyword' };
}

const CLASSIFY_SYSTEM_PROMPT = `PROMPT v1.0 — Support Classify (Claude)

You triage ONE customer support email for a Shopify menswear store. Read the subject and the cleaned customer message, then classify it. You only classify — you never write a reply here.

Rules:
- intent must be exactly one of: shipping, size, return, refund, order, quality, other. Judge by what the customer mainly wants.
- high_risk is true when the message contains legal threats, a chargeback threat, fraud or scam accusations, abuse, or anything a human must handle personally. When unsure, set high_risk true.
- qa_required is true when the intent is refund, when the order lookup failed, or when any store policy text still contains the placeholder "PASTE YOUR REAL POLICY HERE". You are told which policies are placeholders in the policy_placeholders list; when that list is non-empty, qa_required is true.
- summary is one short plain-English sentence for the store owner.

Return ONLY a JSON object with exactly these keys: {"intent": one of the values above, "sentiment": "positive" | "neutral" | "angry", "high_risk": boolean, "qa_required": boolean, "summary": string, "suggested_action": "draft" | "escalate"}.`;

const CLASSIFY_SCHEMA_CLAUDE = {
  type: 'object',
  properties: {
    intent: { type: 'string', enum: ['shipping', 'size', 'return', 'refund', 'order', 'quality', 'other'] },
    sentiment: { type: 'string', enum: ['positive', 'neutral', 'angry'] },
    high_risk: { type: 'boolean' },
    qa_required: { type: 'boolean' },
    summary: { type: 'string' },
    suggested_action: { type: 'string', enum: ['draft', 'escalate'] },
  },
  required: ['intent', 'sentiment', 'high_risk', 'qa_required', 'summary', 'suggested_action'],
  additionalProperties: false,
};

// Parse Classify (AI mode), verbatim logic.
function parseClassify(item, facts, policy, categoryKey) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  const intents = ['shipping', 'size', 'return', 'refund', 'order', 'quality', 'other'];
  const sentiments = ['positive', 'neutral', 'angry'];
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || !intents.includes(parsed.intent) || !sentiments.includes(parsed.sentiment) || typeof parsed.high_risk !== 'boolean' || typeof parsed.qa_required !== 'boolean' || typeof parsed.summary !== 'string' || !['draft', 'escalate'].includes(parsed.suggested_action)) {
      err = true;
      errMsg = 'AI reply JSON is missing a valid intent, sentiment, high_risk, qa_required, summary or suggested_action.';
    }
  }
  if (err) {
    return { ...classifySupportKeyword(facts, policy, categoryKey), ai_parse_error: true, ai_parse_error_message: errMsg };
  }
  const policy_placeholders = ['shipping_policy', 'returns_policy', 'refund_policy', 'tone_policy', 'escalation_policy'].filter((k) => (policy[k] || '').includes('PASTE YOUR REAL POLICY HERE'));
  const qa_required = parsed.qa_required === true || parsed.intent === 'refund' || facts.lookup_failed || policy_placeholders.length > 0;
  return { intent: parsed.intent, category: categoryKey, sentiment: parsed.sentiment, high_risk: parsed.high_risk === true, qa_required, summary: parsed.summary, suggested_action: parsed.suggested_action, policy_placeholders, classify_source: 'claude', ai_parse_error: false, ai_parse_error_message: '' };
}

const SUPPORT_DRAFT_SYSTEM_PROMPT = `PROMPT v1.0 — Support Reply Draft (Claude)

You draft a reply to ONE customer support email for a Shopify menswear store. Follow the store policies exactly — quote the shipping, returns and refund policy text as given and never invent policy terms, dates, tracking numbers, or delivery promises. If order_found is false, do not claim the order exists. If the lookup failed, say the order could not be located and ask the customer to confirm the order number. Keep the reply short, polite, and plain English, in the store's tone.

Return ONLY a JSON object with exactly these keys: {"reply_subject": string, "reply_body": string, "order_found": boolean}. order_found must match the order_found fact you were given.`;

const SUPPORT_DRAFT_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { reply_subject: { type: 'string' }, reply_body: { type: 'string' }, order_found: { type: 'boolean' } },
  required: ['reply_subject', 'reply_body', 'order_found'],
  additionalProperties: false,
};
const SUPPORT_DRAFT_SCHEMA_GEMINI = {
  type: 'OBJECT',
  properties: { reply_subject: { type: 'STRING' }, reply_body: { type: 'STRING' }, order_found: { type: 'BOOLEAN' } },
  required: ['reply_subject', 'reply_body', 'order_found'],
};

function supportFactsText(f) {
  return `Customer email: ${f.customer_email}\nSubject: ${f.customer_subject}\nMessage: ${f.customer_message}\nOrder number: ${f.order_number}\nOrder found in Shopify: ${f.order_found}\nOrder status: ${f.order_status}\nFulfilment status: ${f.fulfilment_status}\nShipping country: ${f.shipping_country}\nOrder total: ${f.order_total} ${f.order_currency}\nLine items: ${f.line_items_summary}\nLookup failed: ${f.order_lookup_failed}`;
}

function supportPolicyText(p) {
  return `Shipping policy: ${p.shipping_policy}\nReturns policy: ${p.returns_policy}\nRefund policy: ${p.refund_policy}\nSize guide: ${p.size_guide}\nTone: ${p.tone_policy}\nEscalation policy: ${p.escalation_policy}`;
}

function parseSupportDraft(item, facts) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let reply_subject = '';
  let reply_body = '';
  let order_found = false;
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.reply_subject !== 'string' || typeof parsed.reply_body !== 'string' || typeof parsed.order_found !== 'boolean') {
      err = true;
      errMsg = 'AI reply JSON is missing reply_subject (string), reply_body (string) or order_found (boolean).';
    } else {
      reply_subject = parsed.reply_subject.trim();
      reply_body = parsed.reply_body.trim();
      order_found = parsed.order_found;
      if (!reply_body) { err = true; errMsg = 'AI returned an empty reply body.'; }
    }
  }
  return { customer_email: facts.customer_email, order_number: facts.order_number, order_found, reply_subject, reply_body, parse_error: err, parse_error_message: errMsg };
}

// Build Support Reply From Template, verbatim logic.
function buildSupportReplyFromTemplate(input, facts, classify, policy) {
  const orderNumber = facts.order_number || '';
  const found = !!facts.order_found;
  const intent = classify.intent || 'other';
  const policyLine = (t) => (t || '').includes('PASTE YOUR REAL POLICY HERE') ? 'Please see our store policy page for the current terms.' : (t || '');
  const sg = policy.size_guide || '';
  const greeting = pickByHash(orderNumber + '|' + intent, 2) === 0 ? 'Hi there,' : 'Hello,';
  const item = intent === 'return'
    ? { subject: 'About your return request', body: greeting + ' Thanks for reaching out. ' + policyLine(policy.returns_policy) + ' If you\'d like to start a return, reply to this email and we\'ll help you through it. Thanks for your patience.' }
    : intent === 'refund'
      ? { subject: 'About your refund request', body: greeting + ' Thanks for reaching out. ' + policyLine(policy.refund_policy) + ' If you\'d like us to look into a refund, reply with your order number and we\'ll check it right away. Thanks for your patience.' }
      : intent === 'size'
        ? { subject: 'About sizing', body: greeting + ' Thanks for reaching out. ' + (sg ? sg + ' ' : 'Please check the size guide on the product page. ') + 'If you tell us your usual size and how this one fits, we\'ll help you pick the right size. Thanks for your patience.' }
        : intent === 'shipping'
          ? { subject: 'About your delivery', body: greeting + ' Thanks for reaching out. ' + policyLine(policy.shipping_policy) + (facts.order_number ? ' Your order ' + facts.order_number + ' status: ' + (facts.order_status || 'unknown') + ', fulfilment: ' + (facts.fulfilment_status || 'unknown') + '.' : '') + ' Thanks for your patience.' }
          : intent === 'quality'
            ? { subject: 'About the item quality', body: greeting + ' Thanks for reaching out, and sorry to hear about the issue. Could you send us a photo of the problem? Once we see it, we\'ll sort it out for you. Thanks for your patience.' }
            : intent === 'order'
              ? { subject: 'About your order', body: greeting + ' Thanks for reaching out. ' + (found ? 'Your order ' + orderNumber + ' status: ' + (facts.order_status || 'unknown') + ', fulfilment: ' + (facts.fulfilment_status || 'unknown') + '.' + (facts.line_items_summary ? ' Items: ' + facts.line_items_summary + '.' : '') + (facts.order_total ? ' Total: ' + facts.order_total + ' ' + facts.order_currency + '.' : '') : (orderNumber ? 'We couldn\'t find that order in our system. Could you double-check the order number and reply with it?' : 'Reply with your order number and we\'ll look it up right away.')) + ' Thanks for your patience.' }
              : { subject: 'Thanks for reaching out', body: greeting + ' Thanks for reaching out. We\'ve received your message and will get back to you shortly. If your question is about an order, reply with the order number and we\'ll look it up. Thanks for your patience.' };
  return { customer_email: facts.customer_email, order_number: orderNumber, order_found: found, reply_subject: item.subject, reply_body: item.body, parse_error: false, parse_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

const QA_SYSTEM_PROMPT = `PROMPT v1.0 — Support Reply QA (Claude)

You check ONE drafted support reply for a Shopify menswear store before it is saved as a draft. The draft must follow the store policies exactly and must not invent facts. Fail the draft (passed=false) when ANY of these is true:
- It quotes or implies a policy term that is not in the given policy text.
- It invents an order number, date, tracking number, delivery promise, price, or discount that is not in the given facts.
- It claims the order was found when order_found is false, or claims a status the facts do not support.
- It is rude, sarcastic, or off-tone for a polite support reply.
- The reply body is empty or clearly incomplete.
When the draft passes, set passed=true and issues to an empty array. When it fails, list each problem in issues as a short plain-English sentence.

Return ONLY a JSON object with exactly these keys: {"passed": boolean, "issues": [strings]}.`;

const QA_SCHEMA_CLAUDE = {
  type: 'object',
  properties: { passed: { type: 'boolean' }, issues: { type: 'array', items: { type: 'string' } } },
  required: ['passed', 'issues'],
  additionalProperties: false,
};

// Parse QA (AI mode), verbatim logic.
function parseQa(item, ctx) {
  const { parsed, parse_error, parse_error_message } = parseAiJson(item);
  let passed = false;
  let issues = [];
  let err = parse_error;
  let errMsg = parse_error_message;
  if (!err) {
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.passed !== 'boolean' || !Array.isArray(parsed.issues)) {
      err = true;
      errMsg = 'AI reply JSON is missing passed (boolean) or issues (array).';
    } else {
      passed = parsed.passed === true;
      issues = parsed.issues.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim());
    }
  }
  return { customer_email: ctx.customer_email, order_number: ctx.order_number, order_found: ctx.order_found, reply_subject: ctx.reply_subject, reply_body: ctx.reply_body, qa_passed: !err && passed, qa_issues: err ? [errMsg] : issues, qa_source: 'claude', qa_error: err, qa_error_message: errMsg };
}

// Build QA (rules mode), verbatim logic.
function buildQaFromRules(input, ctx, facts, policy) {
  const issues = [];
  const body = (ctx.reply_body || '');
  const lower = body.toLowerCase();
  const placeholderPolicies = ['shipping_policy', 'returns_policy', 'refund_policy', 'tone_policy', 'escalation_policy'].filter((k) => (policy[k] || '').includes('PASTE YOUR REAL POLICY HERE'));
  if (!body.trim()) issues.push('Reply body is empty.');
  if (!facts.order_found && /(has shipped|your order (is|was)|tracking number)/i.test(body)) issues.push('Draft claims order facts but the order was not found.');
  if (placeholderPolicies.length > 0 && /(free returns|free shipping|30[- ]day|14[- ]day|full refund)/i.test(body)) issues.push('Draft states policy terms while a policy is still a placeholder.');
  if (/(guaranteed delivery|will arrive (on|by)|delivery by)/i.test(body)) issues.push('Draft promises a delivery date.');
  const money = lower.match(/\$ ?\d+(\.\d{2})?|\d+(\.\d{2})? ?(usd|dollars)/g) || [];
  if (money.length > 0 && !facts.order_total) issues.push('Draft mentions a money amount but no order total is on record.');
  if (/(idiot|stupid|shut up|damn)/i.test(body)) issues.push('Draft contains rude language.');
  return { customer_email: ctx.customer_email, order_number: ctx.order_number, order_found: ctx.order_found, reply_subject: ctx.reply_subject, reply_body: ctx.reply_body, qa_passed: issues.length === 0, qa_issues: issues, qa_source: 'rules', qa_error: false, qa_error_message: '', fallback_used: true, fallback_reason: fallbackReasonOf(input) };
}

async function executeSupportTriage(env, shop, state, message) {
  const j = message || {};
  const extract = extractOrderNumberC(j);
  let lookupResp = null;
  let lookupRan = false;
  if (extract.has_order_number) {
    lookupRan = true;
    lookupResp = await lookupOrderByNumber(env, shop, extract.order_number);
  }
  const f = orderFactsFromLookup(extract, lookupResp, lookupRan);
  const policy = supportPolicyOf(state);
  const categoryKey = templateCategoryKey(state.setup.category);
  // Order Context: no order number OR order found -> continue; a
  // number that was not found alerts and continues with
  // order_found=false (the source's routing).
  if (extract.has_order_number && !f.order_found) {
    await alertOwner(env, state, 'Workflow C — Shopify order lookup failed.', `Workflow C — Shopify order lookup failed.\nOrder number ${extract.order_number} was not found (or the lookup failed — check the GraphQL credential).\nThe run continues with order_found=false; Claude drafts a reply saying the order could not be located, with no invented facts.`);
  }
  const classifyFacts = { normalized_body: extract.normalized_body, subject: extract.subject, lookup_failed: f.order_lookup_failed };
  let classify;
  const provider = state.setup.aiProvider;
  if (provider === 'claude') {
    const userText = `Subject: ${extract.subject}\nCustomer message: ${extract.normalized_body}\nOrder lookup failed: ${f.order_lookup_failed}\nPolicy placeholders (policies still holding the placeholder text): ${JSON.stringify(['shipping_policy', 'returns_policy', 'refund_policy', 'tone_policy', 'escalation_policy'].filter((k) => (policy[k] || '').includes('PASTE YOUR REAL POLICY HERE')))}`;
    let item = null;
    try {
      item = await callClaudeRaw(env, { model: 'claude-haiku-5-5', system: CLASSIFY_SYSTEM_PROMPT, user: userText, schema: CLASSIFY_SCHEMA_CLAUDE, maxTokens: 1024 });
    } catch {
      item = null;
    }
    classify = item && (item.content || item.candidates) && !item.error
      ? parseClassify(item, classifyFacts, policy, categoryKey)
      : classifySupportKeyword(classifyFacts, policy, categoryKey);
  } else {
    classify = classifySupportKeyword(classifyFacts, policy, categoryKey);
  }
  if (classify.high_risk) {
    const escRes = await alertOwner(env, state, 'Workflow C — high-risk email escalated (human needed).', `Workflow C — high-risk support email escalated. Do NOT auto-reply.\nFrom: ${f.customer_email}\nSubject: ${f.customer_subject}\nSummary: ${classify.summary}\nEscalation policy: ${policy.escalation_policy}\nOriginal message:\n${extract.normalized_body}`);
    // The escalation alert IS the workflow's effect: if it failed
    // transiently, reporting executed would retire the message and
    // the high-risk mail would vanish without a human ever seeing
    // it. Report not-done so the poller leaves it for the next poll.
    if (escRes && !escRes.ok && isTransientMailFailure(escRes)) {
      return { executed: false, action: 'escalated', reason: escRes.reason, mailTransient: true };
    }
    return { executed: true, action: 'escalated' };
  }
  const draftFacts = { ...f };
  const draft = await aiOrTemplate(
    env,
    state,
    {
      claude: { model: 'claude-opus-5-5', system: SUPPORT_DRAFT_SYSTEM_PROMPT, user: supportFactsText(draftFacts) + '\n' + supportPolicyText(policy), schema: SUPPORT_DRAFT_SCHEMA_CLAUDE, maxTokens: 1024 },
      gemini: { model: env.HANDSOFF_GEMINI_MODEL || 'gemini-4-carbon', system: SUPPORT_DRAFT_SYSTEM_PROMPT, user: supportFactsText(draftFacts) + '\n' + supportPolicyText(policy), schema: SUPPORT_DRAFT_SCHEMA_GEMINI, maxTokens: 1024 },
    },
    (item) => parseSupportDraft(item, draftFacts),
    (input) => buildSupportReplyFromTemplate(input, draftFacts, classify, policy),
  );
  // QA Required? — the trigger computation shared by Parse Draft and
  // the template builder in the source.
  const moneyRe = /\$ ?\d+(\.\d{2})?|\b\d+(\.\d{2})? ?(usd|dollars)\b/i;
  const qaRequired = classify.intent === 'refund' || f.order_lookup_failed || classify.policy_placeholders.length > 0 || moneyRe.test(draft.reply_body || '');
  let finalDraft = draft;
  if (qaRequired) {
    const qaCtx = { customer_email: draft.customer_email, order_number: draft.order_number, order_found: draft.order_found, reply_subject: draft.reply_subject, reply_body: draft.reply_body };
    const qaUserText = supportFactsText(draftFacts) + '\n' + supportPolicyText(policy) + '\nDraft reply subject: ' + draft.reply_subject + '\nDraft reply body: ' + draft.reply_body;
    let qa = null;
    if (provider === 'claude') {
      let item = null;
      try {
        item = await callClaudeRaw(env, { model: 'claude-haiku-5-5', system: QA_SYSTEM_PROMPT, user: qaUserText, schema: QA_SCHEMA_CLAUDE, maxTokens: 1024 });
      } catch {
        item = null;
      }
      if (item && (item.content || item.candidates) && !item.error) qa = parseQa(item, qaCtx);
    }
    if (!qa) qa = buildQaFromRules(null, qaCtx, draftFacts, policy);
    if (qa.qa_error) {
      // This is the one wired "Alert AI Failed" path in workflow C.
      await alertOwner(env, state, 'Workflow C — AI step failed (fell back, check Claude key).', `Workflow C — AI step failed.\nStage: QA (Claude)\nError: ${qa.qa_error_message}\nThe run fell back automatically: the reply draft was checked by rules and delivered if it passed. Check the Claude API key in the credential if this keeps happening.`);
    }
    if (!qa.qa_passed) {
      await alertOwner(env, state, 'Workflow C — reply draft FAILED QA (not sent).', `Workflow C — reply draft FAILED QA. It was NOT delivered.\nCustomer: ${qa.customer_email}\nOrder: ${qa.order_number || '(none)'}\nIssues:\n${qa.qa_issues.join('\n')}\nDraft that was held back:\n${qa.reply_body}`);
      return { executed: false, reason: 'qa-failed' };
    }
    finalDraft = { ...draft, reply_subject: qa.reply_subject, reply_body: qa.reply_body, order_found: qa.order_found };
  }
  const delivered = await deliverDraftToOwner(env, state, 'C', finalDraft);
  return { executed: delivered.ok, action: 'draft_created', transport: delivered.transport, reason: delivered.ok ? undefined : delivered.reason, mailTransient: delivered.mailTransient };
}

// ---------------------------------------------------------------------
// Store inbox addresses + Gmail API polling (stage 4, 2026-12-23)
//
// Each shop's receiving address is a plus address on our own mailbox:
//   MAIL_USER = ops@example.com, shop = atlas.myshopify.com
//   -> ops+store-atlas@example.com
// Derivation rule (deterministic both ways): tag = the shop's
// myshopify subdomain, lowercased, with any character outside
// [a-z0-9-] replaced by '-'; the address is
// <MAIL_USER local part, without any existing +tag> + "+store-" +
// tag + "@" + <MAIL_USER domain>. myshopify subdomains are unique
// per shop, so tags never collide. Routing reverses it: an address
// whose domain equals MAIL_USER's domain, whose local base (dots
// ignored, as Gmail ignores them) equals MAIL_USER's base, and whose
// plus part starts with "store-", routes to "<tag>.myshopify.com".
// ---------------------------------------------------------------------

export function storeTagForShop(shop) {
  return String(shop || '').toLowerCase().replace(/\.myshopify\.com$/, '').replace(/[^a-z0-9-]/g, '-');
}

export function storeInboxAddress(mailUser, shop) {
  if (!mailUser || !shop) return null;
  const at = mailUser.lastIndexOf('@');
  if (at <= 0) return null;
  const baseLocal = mailUser.slice(0, at).split('+')[0];
  const domain = mailUser.slice(at + 1);
  return `${baseLocal}+store-${storeTagForShop(shop)}@${domain}`;
}

export function shopForInboxAddress(mailUser, address) {
  if (!mailUser || !address) return null;
  const at = mailUser.lastIndexOf('@');
  if (at <= 0) return null;
  const myBase = mailUser.slice(0, at).split('+')[0].replace(/\./g, '').toLowerCase();
  const myDomain = mailUser.slice(at + 1).toLowerCase();
  const m = /([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+)/.exec(String(address));
  if (!m) return null;
  if (m[2].toLowerCase() !== myDomain) return null;
  const local = m[1];
  const plus = local.indexOf('+');
  if (plus === -1) return null;
  if (local.slice(0, plus).replace(/\./g, '').toLowerCase() !== myBase) return null;
  const tagPart = local.slice(plus + 1);
  // The "store-" prefix is matched case-insensitively (adversarial
  // sweep, 2026-12-26): mail addresses are case-insensitive in
  // practice and our own derivation lowercases the tag, so a
  // customer (or their mail client) writing "Store-…" or
  // "STORE-…" must still route instead of being dropped as a
  // recipient mismatch and re-listed forever.
  if (!tagPart.toLowerCase().startsWith('store-')) return null;
  const tag = tagPart.slice('store-'.length).toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]*$/.test(tag)) return null;
  return `${tag}.myshopify.com`;
}

// --- reading a message back out of a Gmail API payload ---

function decodeEncodedWords(s) {
  return String(s || '').replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (whole, _charset, enc, text) => {
    try {
      if (enc.toUpperCase() === 'B') return Buffer.from(text, 'base64').toString('utf8');
      const qp = text.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
      return Buffer.from(qp, 'latin1').toString('utf8');
    } catch {
      return whole;
    }
  });
}

function gmailHeaderMap(payload) {
  const map = {};
  for (const h of (payload && payload.headers) || []) {
    const k = String((h && h.name) || '').toLowerCase();
    if (k && !(k in map)) map[k] = String(h.value || '');
  }
  return map;
}

// First text/plain body in the payload tree (Gmail hands us the
// MIME structure already parsed; part bodies are base64url data).
function gmailPlainText(payload) {
  if (!payload) return '';
  if (payload.mimeType === 'text/plain' && payload.body && payload.body.data) {
    return Buffer.from(String(payload.body.data).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  }
  for (const part of payload.parts || []) {
    const t = gmailPlainText(part);
    if (t) return t;
  }
  return '';
}

// Shapes a users.messages.get (format=full) response into the
// message object the C/D executors consume — the same shape the
// HMAC inbound endpoint accepts. `recipients` (To + Cc) rides along
// for the poller's routing verification.
function messageFromGmailPayload(full) {
  const payload = (full && full.payload) || {};
  const headers = gmailHeaderMap(payload);
  const body = gmailPlainText(payload);
  return {
    recipients: `${headers.to || ''}, ${headers.cc || ''}`,
    message: {
      from: decodeEncodedWords(headers.from || ''),
      subject: decodeEncodedWords(headers.subject || ''),
      body,
      snippet: body,
      internalDate: full && full.internalDate ? String(full.internalDate) : (headers.date || ''),
    },
  };
}

// The one C/D dispatch, shared by the HMAC inbound endpoint and the
// Gmail poller below — the two entry points can never drift apart.
// Returns the handler-shaped result; throws only on execution errors
// (callers decide what a throw means: the endpoint reports
// EXECUTION_ERROR, the poller leaves the message unseen).
async function runInboundEmailWorkflow(env, shop, workflow, message, knownState) {
  const installed = await hasInstallRecord(env.OAUTH_STORE, shop);
  if (!installed) return { ok: false, code: 'SHOP_NOT_INSTALLED' };
  // Machine mail is not customer mail (adversarial sweep,
  // 2026-12-26): an out-of-office auto-reply or a delivery-failure
  // notice addressed to a shop's plus address would otherwise be
  // triaged and drafted like a customer question — junk drafts for
  // the owner, and lookups mined out of a bounce's quoted text.
  // Skip both workflows on the subject line's machine markers;
  // the poller treats the skip as done and marks the message read.
  const subjectLc = String((message && message.subject) || '');
  if (/^\s*(automatic reply|auto[- ]?reply|out of office|自动回复)/i.test(subjectLc)) {
    return { ok: true, executed: false, reason: 'auto-reply' };
  }
  if (/^\s*(delivery status notification|undeliverable|mail delivery (failed|failure)|delivery (has )?failed|退信|投递失败)/i.test(subjectLc)) {
    return { ok: true, executed: false, reason: 'bounce' };
  }
  const state = knownState || (await loadAppState(env.OAUTH_STORE, shop));
  if (!automationEnabled(state, workflow)) {
    return { ok: true, executed: false, reason: 'automation_off' };
  }
  const result = workflow === 'C'
    ? await executeSupportTriage(env, shop, state, message)
    : await executeOrderStatusLookup(env, shop, state, message);
  return { ok: true, ...result };
}

// Poll our own Gmail inbox once for C/D customer mail, through the
// Gmail API. Called from /internal/tick; fully isolated — not
// configured means a quiet skip, and any failure is caught, logged
// and reported in the tick result without touching the per-shop
// runs. Per installed shop: list unread messages addressed to the
// shop's plus address, fetch each in full, verify the visible
// recipients really carry this shop's tag (search can also match
// Bcc / Delivered-To), dispatch to every enabled C/D workflow
// through the shared runInboundEmailWorkflow, and only then mark
// the message read (the UNREAD label is removed). Shops with C and
// D both off are not even listed; a message whose dispatch errors
// stays unread and is retried on a later tick.
export async function pollStoreInbox(env, onlyShop = '', excludeShop = '') {
  const creds = await resolveGmailCredentials(env);
  if (!creds) return { skipped: 'mail-not-configured' };
  const details = [];
  let listed = 0;
  let processed = 0;
  try {
    const shops = (onlyShop ? [onlyShop] : await listInstalledShops(env)).filter((s) => s !== excludeShop);
    for (const shop of shops) {
      try {
        if (!(await hasInstallRecord(env.OAUTH_STORE, shop))) continue;
        const state = await loadAppState(env.OAUTH_STORE, shop);
        const targets = ['C', 'D'].filter((id) => automationEnabled(state, id));
        if (!targets.length) continue;
        const address = storeInboxAddress(env.MAIL_USER, shop);
        const q = encodeURIComponent(`to:${address}`);
        const listRes = await gmailApi(env, `/users/me/messages?labelIds=UNREAD&maxResults=10&q=${q}`);
        const refs = Array.isArray(listRes && listRes.messages) ? listRes.messages : [];
        for (const ref of refs) {
          listed++;
          try {
            const full = await gmailApi(env, `/users/me/messages/${encodeURIComponent(ref.id)}?format=full`);
            const shaped = messageFromGmailPayload(full);
            if (shopForInboxAddress(env.MAIL_USER, shaped.recipients) !== shop) {
              details.push({ shop, id: ref.id, skipped: 'recipient-mismatch' });
              continue;
            }
            let allDone = true;
            // Per-workflow completion marks (adversarial sweep,
            // 2026-12-26): when one workflow succeeds and the other
            // throws, the message stays unread and used to be
            // re-dispatched to BOTH on the next poll — the already
            // finished workflow ran again and produced a duplicate
            // draft (seen live in RUN2). Each workflow is now
            // dispatched under its own try/catch, and the moment
            // one completes it is marked under
            // mailproc:{shop}:{id} (7-day TTL) and skipped on
            // later polls; only the unfinished workflow retries.
            const procKey = `mailproc:${shop}:${ref.id}`;
            let proc = {};
            try { proc = JSON.parse((await env.OAUTH_STORE.get(procKey)) || '{}') || {}; } catch { proc = {}; }
            for (const wf of targets) {
              if (proc[wf]) {
                details.push({ shop, id: ref.id, workflow: wf, executed: false, reason: 'already-processed' });
                continue;
              }
              let r = null;
              try {
                r = await runInboundEmailWorkflow(env, shop, wf, shaped.message, state);
              } catch (e) {
                console.log(`inbound gmail poll shop=${shop} id=${ref.id} wf=${wf} error=${String(e?.message ?? e).slice(0, 160)}`);
                details.push({ shop, id: ref.id, workflow: wf, error: String(e?.message ?? e).slice(0, 160) });
              }
              if (r) {
                details.push({ shop, id: ref.id, workflow: wf, executed: r.executed === true, ...(r.reason ? { reason: r.reason } : {}) });
              }
              if (!r || r.ok === false || r.mailTransient) allDone = false;
              else {
                proc[wf] = Date.now();
                await env.OAUTH_STORE.put(procKey, JSON.stringify(proc), { expirationTtl: 7 * 24 * 3600 });
              }
            }
            if (allDone) {
              await gmailApi(env, `/users/me/messages/${encodeURIComponent(ref.id)}/modify`, {
                method: 'POST',
                body: { removeLabelIds: ['UNREAD'] },
              });
              processed++;
            }
          } catch (e) {
            console.log(`inbound gmail poll shop=${shop} id=${ref.id} error=${String(e?.message ?? e).slice(0, 160)}`);
            details.push({ shop, id: ref.id, error: String(e?.message ?? e).slice(0, 160) });
          }
        }
      } catch (e) {
        console.log(`inbound gmail poll shop=${shop} error=${String(e?.message ?? e).slice(0, 160)}`);
        details.push({ shop, error: String(e?.message ?? e).slice(0, 160) });
      }
    }
    return { ok: true, listed, processed, details };
  } catch (e) {
    console.log(`inbound gmail poll failed err=${String(e?.message ?? e).slice(0, 200)}`);
    return { ok: false, error: String(e?.message ?? e).slice(0, 200) };
  }
}

// ---------------------------------------------------------------------
// Inbound email entry point (C / D)
// ---------------------------------------------------------------------

// hmacSha256Base64() and timingSafeEqual() already exist in the
// stage-1 backend and are reused here.

async function handleInboundEmail(request, env) {
  if (!env.INBOUND_EMAIL_SECRET) return json({ ok: false, code: 'INBOUND_NOT_CONFIGURED' }, 503);
  const raw = await request.text();
  const given = request.headers.get('x-handsoff-signature') || '';
  const expected = await hmacSha256Base64(env.INBOUND_EMAIL_SECRET, raw);
  if (!timingSafeEqual(given, expected)) return json({ ok: false, code: 'BAD_SIGNATURE' }, 401);
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return json({ ok: false, code: 'BAD_JSON' }, 400);
  }
  const shop = String((payload && payload.shop) || '').toLowerCase();
  const workflow = String((payload && payload.workflow) || '').toUpperCase();
  if (!/^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(shop) || (workflow !== 'C' && workflow !== 'D')) {
    return json({ ok: false, code: 'BAD_PAYLOAD' }, 400);
  }
  if (!(await checkRateLimit(env.OAUTH_STORE, `inbound:${shop}`, 120, 3600))) {
    return json({ ok: false, code: 'RATE_LIMITED' }, 429);
  }
  try {
    const message = payload.message && typeof payload.message === 'object' ? payload.message : payload;
    const result = await runInboundEmailWorkflow(env, shop, workflow, message);
    if (result && result.code === 'SHOP_NOT_INSTALLED') {
      return json({ ok: false, code: 'SHOP_NOT_INSTALLED' }, 404);
    }
    if (result && result.mailTransient) {
      return json({ ...result, ok: false, code: 'MAIL_TRANSIENT' }, 503);
    }
    return json(result, 200);
  } catch (e) {
    console.log(`inbound email shop=${shop} wf=${workflow} error=${String(e?.message ?? e).slice(0, 200)}`);
    return json({ ok: false, code: 'EXECUTION_ERROR', message: String(e?.message ?? e).slice(0, 200) }, 200);
  }
}

// ---------------------------------------------------------------------
// Scheduler — POST /internal/tick
//
// The platform has no cron of its own in this architecture; an
// external timer (cron-job.org, GitHub Actions, a Netlify scheduled
// function — the timer itself is an ops choice, see the stage-2
// report) calls this endpoint every few minutes with the
// X-Tick-Secret header. Each call walks every installed shop, reads
// its appstate, and runs whatever is due: the token refresher (0),
// the scheduled automations (F daily legs, G, H, K, L) by their saved
// schedule, and the delayed checkout-recovery jobs (E). Since stage 4
// it also polls our own Gmail inbox once for C/D customer mail
// (pollStoreInbox, isolated from the per-shop runs). Schedules are
// judged in UTC — appstate stores no shop timezone (the original
// n8n workflows ran on the merchant's own machine clock; see the
// stage-2 report).
// ---------------------------------------------------------------------

const TICK_WORKFLOWS = ['0', 'G', 'H', 'K', 'L'];

// In-process per-shop tick lock (2026-12-27): serializes overlapping
// ticks for the same shop inside one runtime instance, so the
// claim-before-run marks below are observed by the next tick before
// it evaluates due-ness. Cross-instance overlap still relies on the
// claim marks alone; the KV store has no atomic compare-and-set.
const tickLocks = new Map();
async function runTickForShop(env, shop, now, scope = '') {
  const key = `${scope}${shop}`;
  const prev = tickLocks.get(key) || Promise.resolve();
  let release;
  const cur = new Promise((r) => { release = r; });
  tickLocks.set(key, prev.then(() => cur));
  await prev;
  try {
    return await runTickForShopLocked(env, shop, now, scope);
  } finally {
    release();
  }
}

async function runTickForShopLocked(env, shop, now, scope = '') {
  const installed = await hasInstallRecord(env.OAUTH_STORE, shop);
  if (!installed) return { shop, skipped: 'not-installed' };
  const state = await loadAppState(env.OAUTH_STORE, shop);
  const ran = {};
  // Claim-before-run (2026-12-27): re-read the run marks fresh for
  // every leg, stamp the leg's mark BEFORE executing, and roll the
  // mark back when execution throws (the leg then stays due, exactly
  // as when the mark was written after a successful return). Two
  // overlapping ticks can no longer both pass the same leg's due
  // check for the whole execution window; the residual race is the
  // KV read->write gap (the store offers no atomic compare-and-set).
  // `scope` isolates simulation marks ('sim:') from production ones.
  const tryRun = async (key, isDue, exec) => {
    const fresh = (await readTickState(env, shop, scope)).runs;
    if (!isDue(fresh[key])) return undefined;
    const prev = fresh[key];
    await markTickRun(env, shop, key, now, scope);
    try {
      return await exec();
    } catch (e) {
      await restoreTickRun(env, shop, key, prev, scope);
      throw e;
    }
  };
  try {
    if (automationEnabled(state, '0')) {
      const r = await tryRun('0', (last) => scheduleDue(scheduleOf(state, '0'), last, now), () => executeTokenRefresher(env, shop, state));
      if (r !== undefined) ran['0'] = r;
    }
    // Workflow F: the daily review-invite and reminder legs run daily
    // while F is on; the weekly summary leg follows F's saved
    // schedule (Weekly Mon/Fri).
    if (automationEnabled(state, 'F')) {
      const ri = await tryRun('F:invites', (last) => dailyDue(last, now), () => executeReviewInvites(env, shop, state, now));
      if (ri !== undefined) ran['F:invites'] = ri;
      const rr = await tryRun('F:reminders', (last) => dailyDue(last, now), () => executeReviewReminders(env, shop, state, now));
      if (rr !== undefined) ran['F:reminders'] = rr;
      const rs = await tryRun('F:summary', (last) => scheduleDue(scheduleOf(state, 'F'), last, now), () => executeReviewWeeklySummary(env, shop, state, now));
      if (rs !== undefined) ran['F:summary'] = rs;
    }
    for (const id of TICK_WORKFLOWS.slice(1)) {
      if (!automationEnabled(state, id)) continue;
      const exec = id === 'G' ? () => executeInventoryAlert(env, shop, state, now, scope)
        : id === 'H' ? () => executeWeeklyReport(env, shop, state, now)
        : id === 'K' ? () => executeWeeklyAcquisition(env, shop, state, now)
        : () => executeCustomerRetention(env, shop, state, now);
      const r = await tryRun(id, (last) => scheduleDue(scheduleOf(state, id), last, now), exec);
      if (r !== undefined) ran[id] = r;
    }
    if (automationEnabled(state, 'E') || true) {
      // processCheckoutJobs itself drops jobs when E is off; it is
      // always safe to advance the queue.
      const jobs = await processCheckoutJobs(env, shop, state, now);
      if (jobs.processed > 0) ran.E = jobs;
    }
  } catch (e) {
    console.log(`tick shop=${shop} error=${String(e?.message ?? e).slice(0, 200)}`);
    return { shop, error: String(e?.message ?? e).slice(0, 200), ran };
  }
  return { shop, ran };
}

// ---------------------------------------------------------------------
// Tick round registry (2026-12-27, v2): the ONLY trusted basis for a
// test tick. A round is opened through the secret-gated
// /internal/tick-round endpoint by the executor that owns the round;
// the record lives server-side (tickround:current) and names the
// round id, its ONE designated test shop, an optional owner label and
// an expiry. A tick request must present the same round id and shop.
// An installed twin shop, a replayed old round, a voided or expired
// round, or no round at all are all rejected before any side effect:
// the request's self-report is never trusted on its own.
// ---------------------------------------------------------------------
const TICK_ROUND_KEY = 'tickround:current';
const TICK_ROUND_DEFAULT_TTL_MS = 6 * 60 * 60 * 1000;

// A shop may only ever be round-registered — and thereby skipped
// by the production scheduler — when Shopify's own record says it
// is a development/test store. The flag below is read server-side
// with the shop's stored access token at round-open time; a real
// merchant shop can never be shielded, whatever the request claims.
// Eligibility is read from Shopify's own ShopPlan.partnerDevelopment
// flag — the definitive development-store marker. plan_name /
// publicDisplayName only name the BILLING plan: since the Dev
// Dashboard lets partners create development stores on any plan,
// a dev store legitimately reports plan_name "basic" (observed live
// 2026-12-27 on handsoff-run10-1227, which a plan-name whitelist
// wrongly rejected), while a real merchant store on Basic must stay
// ineligible. Name-based checks cannot separate those two; this
// flag can. Any failure or ambiguity fails closed.
const SHOP_PLAN_DEV_QUERY = 'query ShopPlanDev { shop { plan { partnerDevelopment publicDisplayName } } }';
async function getShopDevFlag(env, shop) {
  try {
    const got = await shopifyGraphQL(env, shop, SHOP_PLAN_DEV_QUERY);
    const plan = got?.data?.shop?.plan;
    if (!plan || typeof plan.partnerDevelopment !== 'boolean') return null;
    return { dev: plan.partnerDevelopment, plan: String(plan.publicDisplayName || '') };
  } catch {
    return null;
  }
}

async function readTickRound(env) {
  const raw = await env.OAUTH_STORE.get(TICK_ROUND_KEY);
  if (!raw) return null;
  try {
    const r = JSON.parse(raw);
    return r && typeof r === 'object' && typeof r.round === 'string' && typeof r.shop === 'string' ? r : null;
  } catch {
    return null;
  }
}

async function handleTickRound(request, env) {
  if (!env.TICK_SECRET) return json({ ok: false, code: 'TICK_NOT_CONFIGURED' }, 503);
  const given = request.headers.get('x-tick-secret') || '';
  if (!timingSafeEqual(given, env.TICK_SECRET)) return json({ ok: false, code: 'BAD_TICK_SECRET' }, 401);
  const body = await readJson(request);
  if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ ok: false, code: 'TICK_BODY_INVALID' }, 400);
  const round = typeof body.round === 'string' && body.round ? body.round : '';
  if (!round) return json({ ok: false, code: 'ROUND_REQUIRED' }, 400);
  if (body.action === 'open') {
    const shop = typeof body.shop === 'string' && body.shop ? body.shop : '';
    if (!shop) return json({ ok: false, code: 'SIM_SHOP_REQUIRED' }, 400);
    const installed = await listInstalledShops(env);
    if (!installed.includes(shop)) return json({ ok: false, code: 'SIM_SHOP_NOT_INSTALLED' }, 400);
    const flag = await getShopDevFlag(env, shop);
    if (!flag || flag.dev !== true) return json({ ok: false, code: 'SIM_SHOP_NOT_TEST_ELIGIBLE', plan: flag?.plan || 'unknown' }, 400);
    const ttlMs = Number.isFinite(body.ttlMs) ? Number(body.ttlMs) : TICK_ROUND_DEFAULT_TTL_MS;
    const rec = { round, shop, status: 'active', openedAt: Date.now(), expiresAt: Date.now() + ttlMs, openedBy: typeof body.by === 'string' ? body.by.slice(0, 80) : '' };
    await env.OAUTH_STORE.put(TICK_ROUND_KEY, JSON.stringify(rec));
    return json({ ok: true, round: rec }, 200);
  }
  if (body.action === 'void') {
    const cur = await readTickRound(env);
    if (!cur || cur.round !== round) return json({ ok: false, code: 'SIM_ROUND_MISMATCH' }, 400);
    cur.status = 'void';
    await env.OAUTH_STORE.put(TICK_ROUND_KEY, JSON.stringify(cur));
    return json({ ok: true, round: cur }, 200);
  }
  return json({ ok: false, code: 'ROUND_ACTION_INVALID' }, 400);
}

async function handleTick(request, env) {
  if (!env.TICK_SECRET) return json({ ok: false, code: 'TICK_NOT_CONFIGURED' }, 503);
  const given = request.headers.get('x-tick-secret') || '';
  if (!timingSafeEqual(given, env.TICK_SECRET)) return json({ ok: false, code: 'BAD_TICK_SECRET' }, 401);
  // Entry protocol (2026-12-27, v2): the trusted production scheduler
  // sends NO body at all — that, and only that, is the normal
  // all-shops path below. ANY request carrying a body is an explicit
  // test request and is validated as one BEFORE any side effect: the
  // body must be a JSON object with a finite numeric `now`, a `shop`,
  // and the `round` id of the currently active server-side tick
  // round, and the round record must name the same shop. Malformed
  // bodies, missing or mistyped fields, unknown / void / expired
  // rounds and shop mismatches are all rejected; a test request
  // NEVER degrades to the all-shops path, and intent is never
  // inferred from the clock. Valid test ticks run in the isolated
  // 'sim:' tick-state namespace regardless of the offset size, so
  // their clock, marks and dedup never touch production state.
  const rawBody = await request.text().catch(() => '');
  if (rawBody.trim().length > 0) {
    let body;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return json({ ok: false, code: 'TICK_BODY_INVALID' }, 400);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ ok: false, code: 'TICK_BODY_INVALID' }, 400);
    const designated = typeof body.shop === 'string' && body.shop ? body.shop : '';
    if (!designated) return json({ ok: false, code: 'SIM_SHOP_REQUIRED' }, 400);
    if (!Number.isFinite(body.now)) return json({ ok: false, code: 'SIM_NOW_REQUIRED' }, 400);
    const roundId = typeof body.round === 'string' && body.round ? body.round : '';
    if (!roundId) return json({ ok: false, code: 'SIM_ROUND_REQUIRED' }, 400);
    const rec = await readTickRound(env);
    if (!rec) return json({ ok: false, code: 'SIM_NO_ACTIVE_ROUND' }, 400);
    if (rec.round !== roundId) return json({ ok: false, code: 'SIM_ROUND_MISMATCH' }, 400);
    if (rec.status !== 'active') return json({ ok: false, code: 'SIM_ROUND_VOID' }, 400);
    if (Date.now() > rec.expiresAt) return json({ ok: false, code: 'SIM_ROUND_EXPIRED' }, 400);
    if (rec.shop !== designated) return json({ ok: false, code: 'SIM_ROUND_SHOP_MISMATCH' }, 400);
    const now = Number(body.now);
    // Round-scoped state namespace: marks and per-event send logs
    // are isolated per shop AND per round, so a later round testing
    // the same simulated day is a fresh event scope, and nothing a
    // round does can alias a production period key.
    const result = await runTickForShop(env, designated, now, `sim:${roundId}:`);
    let inboundMail;
    try {
      inboundMail = await pollStoreInbox(env, designated);
    } catch (e) {
      inboundMail = { ok: false, error: String(e?.message ?? e).slice(0, 200) };
    }
    return json({ ok: true, now, sim: true, round: roundId, shops: 1, results: [result], inboundMail }, 200);
  }
  const now = Date.now();
  // Round isolation (2026-12-27): while a test round is active, its
  // shop has exactly ONE execution source — the round's own test
  // ticks. The production scheduler skips that shop entirely (legs
  // and inbox poll), so the same test event can never be sent once
  // per clock. Only development-plan shops can ever hold a round
  // (enforced at open), so a real merchant shop is never skipped.
  const rec = await readTickRound(env);
  const roundShop = rec && rec.status === 'active' && Date.now() <= rec.expiresAt ? rec.shop : '';
  const shops = (await listInstalledShops(env)).filter((s) => s !== roundShop);
  const results = [];
  for (const shop of shops) {
    results.push(await runTickForShop(env, shop, now));
  }
  // Stage 4: poll our own Gmail inbox for C/D customer mail. Fully
  // isolated from the per-shop runs above: not configured -> skipped,
  // any failure is reported here and never fails the tick.
  let inboundMail;
  try {
    inboundMail = await pollStoreInbox(env, '', roundShop);
  } catch (e) {
    inboundMail = { ok: false, error: String(e?.message ?? e).slice(0, 200) };
  }
  return json({ ok: true, now, shops: results.length, skippedRoundShop: roundShop || undefined, results, inboundMail }, 200);
}

const PRIVACY_HTML = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>HandsOff \u2014 Privacy Policy</title>\n<style>\n  body { font-family: -apple-system, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 20px; color: #1a1a1a; line-height: 1.6; }\n  h1 { font-size: 26px; } h2 { font-size: 18px; margin-top: 28px; }\n  p, li { font-size: 15px; }\n</style>\n</head>\n<body>\n<h1>HandsOff \u2014 Privacy Policy</h1>\n<p>Last updated: December 24, 2026</p>\n\n<p>HandsOff is a Shopify store-automation service. This policy explains what data the HandsOff backend accesses through Google APIs, why, and how it is handled.</p>\n\n<h2>What we access</h2>\n<p>The HandsOff backend connects to a single Gmail mailbox operated by HandsOff itself (the service operator's mailbox). Using the Gmail API with the <em>gmail.modify</em> scope, the backend:</p>\n<ul>\n  <li>Sends store-automation emails from that mailbox \u2014 for example order alerts to store owners, abandoned-checkout recovery messages, review invitations, and supplier notices.</li>\n  <li>Reads incoming messages addressed to per-store addresses of that same mailbox (for example <em>mailbox+store-shopname@gmail.com</em>), so customer-service automations can process replies sent to a store's address. Messages addressed to other recipients are not processed.</li>\n  <li>Marks processed messages as read.</li>\n</ul>\n\n<h2>What we do not do</h2>\n<ul>\n  <li>We do not access any Gmail account other than the service operator's own mailbox.</li>\n  <li>We do not sell, rent, or share message content or email addresses with third parties for advertising.</li>\n  <li>We do not use Gmail data to train advertising or general-purpose AI models.</li>\n  <li>HandsOff's use of information received from Google APIs adheres to the Google API Services User Data Policy, including the Limited Use requirements.</li>\n</ul>\n\n<h2>Storage and retention</h2>\n<p>Email content is processed in memory to run the automations and is not stored permanently, except for short-lived processing records (such as message IDs used to prevent duplicate handling), which are retained only as long as needed for the automations to work. OAuth credentials for the operator mailbox are stored encrypted on our backend infrastructure.</p>\n\n<h2>Revocation and contact</h2>\n<p>Access can be revoked at any time from the Google account's third-party access page (myaccount.google.com/permissions). Questions about this policy: jesusyhy@gmail.com.</p>\n</body>\n</html>\n";

// ---------------------------------------------------------------------
// Operator Gmail OAuth — server-side consent flow (2026-12-25).
// /auth/google/start -> Google consent -> /auth/google/callback
// exchanges the code with THIS backend's own client id/secret and
// stores the refresh token encrypted in OAUTH_STORE, so the token is
// guaranteed bound to the credentials the mail channel actually uses
// and no human ever copies it. The callback self-tests the stored
// credential with a live exchange + profile read before reporting
// success. /auth/google/status is the same live check as JSON, gated
// by the tick secret so it can be probed without a browser.
// ---------------------------------------------------------------------

const GMAIL_OAUTH_STATE_KEY = 'gmail:oauth-state';
const GMAIL_OAUTH_SCOPE = 'https://www.googleapis.com/auth/gmail.modify';

function googleOAuthConfigured(env) {
  return Boolean(
    typeof env.GMAIL_CLIENT_ID === 'string' && env.GMAIL_CLIENT_ID.trim() &&
    typeof env.GMAIL_CLIENT_SECRET === 'string' && env.GMAIL_CLIENT_SECRET.trim(),
  );
}

async function handleGoogleStart(request, env, origin) {
  if (!googleOAuthConfigured(env)) {
    return new Response('Gmail OAuth client is not configured on this backend (GMAIL_CLIENT_ID / GMAIL_CLIENT_SECRET missing).', {
      status: 500,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }
  const state = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('hex');
  await env.OAUTH_STORE.put(GMAIL_OAUTH_STATE_KEY, JSON.stringify({ state, createdAt: Date.now() }));
  const params = new URLSearchParams({
    client_id: env.GMAIL_CLIENT_ID.trim(),
    redirect_uri: `${origin}/auth/google/callback`,
    response_type: 'code',
    scope: GMAIL_OAUTH_SCOPE,
    access_type: 'offline',
    prompt: 'consent',
    state,
  });
  return new Response(null, {
    status: 302,
    headers: {
      Location: `https://accounts.google.com/o/oauth2/v2/auth?${params}`,
      'Set-Cookie': `ho_gmail_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/auth/google; Max-Age=600`,
    },
  });
}

async function handleGoogleCallback(request, env, origin) {
  const page = (title, body) => new Response(
    `<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>${title}</title>\n</head>\n<body style="font-family:sans-serif;max-width:640px;margin:40px auto;padding:0 20px;line-height:1.6">\n<h1>${title}</h1>\n${body}\n</body>\n</html>\n`,
    { headers: { 'Content-Type': 'text/html; charset=utf-8' } },
  );
  const url = new URL(request.url);
  const googleError = url.searchParams.get('error');
  if (googleError) return page('Gmail connection failed', `<p>Google returned: ${escapeHtml(googleError)}</p>`);
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (!code || !state) return page('Gmail connection failed', '<p>Missing code or state. Start again from /auth/google/start.</p>');
  let saved = null;
  try {
    saved = JSON.parse(await env.OAUTH_STORE.get(GMAIL_OAUTH_STATE_KEY));
  } catch {
    saved = null;
  }
  const cookieState = (request.headers.get('cookie') || '').match(/(?:^|;\s*)ho_gmail_state=([0-9a-f]+)/)?.[1] || '';
  if (!saved || saved.state !== state || cookieState !== state || Date.now() - Number(saved.createdAt || 0) > 10 * 60 * 1000) {
    return page('Gmail connection failed', '<p>State check failed or expired. Start again from /auth/google/start.</p>');
  }
  await env.OAUTH_STORE.delete(GMAIL_OAUTH_STATE_KEY);
  const form = new URLSearchParams({
    code,
    client_id: env.GMAIL_CLIENT_ID.trim(),
    client_secret: env.GMAIL_CLIENT_SECRET.trim(),
    redirect_uri: `${origin}/auth/google/callback`,
    grant_type: 'authorization_code',
  });
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form,
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data || !data.refresh_token) {
    const detail = data && data.error ? String(data.error) : `status ${res.status}`;
    return page('Gmail connection failed', `<p>Token exchange failed: ${escapeHtml(detail)}. No refresh token was stored.</p>`);
  }
  await saveStoredGmailRefreshToken(env, data.refresh_token);
  // Self-test with the credential exactly as the mail channel resolves
  // it, so a green page means mail genuinely works.
  try {
    const token = await getGmailAccessToken(env, true);
    const profRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
      headers: { Authorization: `Bearer ${token}` },
    });
    const prof = await profRes.json().catch(() => null);
    if (!profRes.ok || !prof || !prof.emailAddress) throw new Error(`profile status ${profRes.status}`);
    return page('Gmail connected', `<p>Mailbox: ${escapeHtml(prof.emailAddress)}</p><p>Refresh token stored and verified with a live Gmail API call. The HandsOff mail channel is ready.</p>`);
  } catch (e) {
    return page('Gmail token stored, self-test failed', `<p>${escapeHtml(String(e?.message ?? e).slice(0, 300))}</p><p>The token was stored, but a live check failed. Do not treat the mail channel as working.</p>`);
  }
}

async function handleGoogleStatus(request, env) {
  if (!env.TICK_SECRET) return json({ ok: false, code: 'TICK_NOT_CONFIGURED' }, 503);
  const given = request.headers.get('x-tick-secret') || '';
  if (!timingSafeEqual(given, env.TICK_SECRET)) return json({ ok: false, code: 'BAD_TICK_SECRET' }, 401);
  const creds = await resolveGmailCredentials(env);
  if (!creds) return json({ ok: true, configured: false });
  try {
    const token = await getGmailAccessToken(env, true);
    const profRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
      headers: { Authorization: `Bearer ${token}` },
    });
    const prof = await profRes.json().catch(() => null);
    if (!profRes.ok || !prof || !prof.emailAddress) {
      return json({ ok: true, configured: true, source: creds.source, exchangeOk: false, error: `profile status ${profRes.status}` });
    }
    return json({ ok: true, configured: true, source: creds.source, exchangeOk: true, email: prof.emailAddress });
  } catch (e) {
    return json({ ok: true, configured: true, source: creds.source, exchangeOk: false, error: String(e?.message ?? e).slice(0, 200) });
  }
}

export async function handleFetch(request, env) {
  try {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    if (method === 'GET' && pathname === '/') {
      return new Response('HandsOff Shopify OAuth backend — ok\n', {
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }
    if (method === 'GET' && pathname === '/privacy') {
      return new Response(PRIVACY_HTML, {
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }
    if (method === 'GET' && pathname === '/health') return json({ ok: true });
    if (method === 'GET' && pathname === '/auth/install') {
      return handleAuthInstall(request, env, url.origin);
    }
    if (method === 'GET' && pathname === '/auth/done') {
      return authDonePage(url.searchParams.get('shop'));
    }
    if (method === 'GET' && pathname === '/auth/session-check') {
      return handleSessionCheck(request, env);
    }
    if (method === 'POST' && pathname === '/auth/start') {
      return handleAuthStart(request, env, url.origin);
    }
    if (method === 'GET' && pathname === '/auth/callback') {
      return handleAuthCallback(request, env);
    }
    if (method === 'GET' && pathname === '/auth/google/start') {
      return handleGoogleStart(request, env, url.origin);
    }
    if (method === 'GET' && pathname === '/auth/google/callback') {
      return handleGoogleCallback(request, env, url.origin);
    }
    if (method === 'GET' && pathname === '/auth/google/status') {
      return handleGoogleStatus(request, env);
    }
    if (method === 'POST' && pathname === '/auth/claim') {
      return handleAuthClaim(request, env);
    }
    if (method === 'POST' && pathname === '/webhooks/app-uninstalled') {
      const res = await handleShopifyWebhook(request, env);
      if (res.ok) {
        const shop = normalizeShop(request.headers.get('X-Shopify-Shop-Domain'));
        if (shop) {
          try { await env.OAUTH_STORE.delete(`install:${shop}`); } catch { /* best effort */ }
          try { await env.OAUTH_STORE.delete(`appstate:${shop}`); } catch { /* best effort */ }
        }
      }
      return res;
    }
    if (method === 'POST' && pathname === '/webhooks/products-create') {
      return handleExecutionWebhook(request, env, 'products/create');
    }
    if (method === 'POST' && pathname === '/webhooks/orders-create') {
      return handleExecutionWebhook(request, env, 'orders/create');
    }
    if (method === 'POST' && pathname === '/webhooks/checkouts-create') {
      return handleExecutionWebhook(request, env, 'checkouts/create');
    }
    if (method === 'POST' && pathname === '/webhooks/checkouts-update') {
      return handleExecutionWebhook(request, env, 'checkouts/update');
    }
    if (method === 'POST' && pathname === '/internal/tick') {
      return handleTick(request, env);
    }
    if (method === 'POST' && pathname === '/internal/tick-round') {
      return handleTickRound(request, env);
    }
    if (method === 'POST' && pathname === '/api/app/listing-ingest') {
      return handleListingIngest(request, env);
    }
    if (method === 'POST' && pathname === '/webhooks/inbound-email') {
      return handleInboundEmail(request, env);
    }
    if (method === 'POST' && pathname.startsWith('/webhooks/gdpr/')) {
      return handleShopifyWebhook(request, env);
    }

    if (method === 'GET' && pathname === '/api/app/state') {
      return handleAppState(request, env);
    }
    if (method === 'POST' && pathname === '/api/app/setup') {
      return handleAppSetup(request, env);
    }
    if (method === 'POST' && pathname === '/api/app/automations') {
      return handleAppAutomations(request, env);
    }

    return json({ ok: false, code: 'NOT_FOUND' }, 404);
  } catch (e) {
    console.log(`unhandled err=${String(e?.message ?? e).slice(0, 200)}`);
    return json({ ok: false, code: 'INTERNAL', reason: '后端出错，稍后重试。' }, 500);
  }
}



// ===========================================================================
// Netlify Functions v2 entry. Storage: Netlify Blobs behind the same
// get/put/delete interface the handlers expect from env.OAUTH_STORE.
// ===========================================================================
import { getStore } from '@netlify/blobs';

function openBlobsStore() {
  const store = getStore({ name: 'handsoff-oauth', consistency: 'strong' });
  return {
    async get(k) {
      const raw = await store.get(k);
      if (!raw) return null;
      try {
        const e = JSON.parse(raw);
        if (e.exp && Date.now() > e.exp) { await store.delete(k); return null; }
        return e.v;
      } catch { return null; }
    },
    async put(k, v, o = {}) {
      await store.set(k, JSON.stringify({ v, exp: o.expirationTtl ? Date.now() + o.expirationTtl * 1000 : null }));
    },
    async delete(k) { await store.delete(k); },
  };
}

export default async (req) => {
  const env = {
    SHOPIFY_CLIENT_ID: process.env.SHOPIFY_CLIENT_ID,
    SHOPIFY_CLIENT_SECRET: process.env.SHOPIFY_CLIENT_SECRET,
    SHOPIFY_CLIENT_SECRET_PREVIOUS: process.env.SHOPIFY_CLIENT_SECRET_PREVIOUS,
    // Cloud execution (2026-12-23): AI provider keys for automation A
    // and the outbound mail provider for A/J alerts. All optional —
    // without them A falls back to templates and mail is log-only.
    ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
    GEMINI_API_KEY: process.env.GEMINI_API_KEY,
    HANDSOFF_CLAUDE_MODEL: process.env.HANDSOFF_CLAUDE_MODEL,
    HANDSOFF_GEMINI_MODEL: process.env.HANDSOFF_GEMINI_MODEL,
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    SENDGRID_API_KEY: process.env.SENDGRID_API_KEY,
    MAIL_FROM: process.env.MAIL_FROM,
    // Stage 4 (2026-12-23): our own Gmail mailbox over OAuth2 — the
    // Gmail API sends for sendMail and receives for C/D polling.
    // GMAIL_REFRESH_TOKEN is the long-lived token; access tokens are
    // exchanged and cached in code. All optional; unset means mail
    // falls back (Resend/SendGrid/log-only) and C/D polling skips.
    MAIL_USER: process.env.MAIL_USER,
    GMAIL_CLIENT_ID: process.env.GMAIL_CLIENT_ID,
    GMAIL_CLIENT_SECRET: process.env.GMAIL_CLIENT_SECRET,
    GMAIL_REFRESH_TOKEN: process.env.GMAIL_REFRESH_TOKEN,
    MAIL_FROM_NAME: process.env.MAIL_FROM_NAME,
    // Stage 2 (2026-12-23): scheduler + inbound-email entry secrets.
    TICK_SECRET: process.env.TICK_SECRET,
    INBOUND_EMAIL_SECRET: process.env.INBOUND_EMAIL_SECRET,
    OAUTH_STORE: openBlobsStore(),
  };
  return handleFetch(req, env);
};

export const config = { path: '/*' };
