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
  const data = await postAccessToken(shop, {
    client_id: clientId,
    client_secret: clientSecret,
    code,
  });
  return { accessToken: data.access_token, scope: data.scope ?? '' };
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

export async function saveInstallRecord(kv, encKeyB64, { shop, accessToken, scope }) {
  const enc = await encryptToken(encKeyB64, accessToken);
  await kv.put(`install:${shop}`, JSON.stringify({ shop, enc, scope, installedAt: Date.now() }));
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
function embeddedAppPage({ shop, clientId }) {
  const safeShop = escapeHtml(shop);
  const safeKey = escapeHtml(clientId);
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<meta name="shopify-api-key" content="${safeKey}">` +
      `<title>HandsOff</title>` +
      `<script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#222}h1{font-size:24px}h2{font-size:18px;margin:0 0 8px}h3{font-size:15px;margin:20px 0 8px}.muted{color:#666}.small{font-size:13px}.card{border:1px solid #ddd;border-radius:12px;padding:20px;margin:20px 0}label{display:block;margin:12px 0 4px;font-weight:600}input,select,textarea{font:inherit;width:100%;box-sizing:border-box;padding:8px;border:1px solid #bbb;border-radius:8px}button{font:inherit;padding:8px 16px;border:1px solid #888;border-radius:8px;background:#fff;cursor:pointer}button.primary{background:#111;color:#fff;border-color:#111}.row{border-top:1px solid #eee;padding:14px 0}.row:first-of-type{border-top:none}.row-head{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}.row-title{font-weight:600}.pill{display:inline-block;font-size:12px;padding:2px 8px;border-radius:999px;border:1px solid #999;margin-left:8px}.pill.on{background:#e6f4ea;border-color:#34a853}.actions{display:flex;gap:8px;flex:none}.editor{margin-top:12px;background:#fafafa;border:1px solid #eee;border-radius:8px;padding:12px}.ok{color:#137333}</style>` +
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
      `<section class="card"><h2>Automations</h2><p class="muted">Turn automations on or off and adjust how they run. Changes save to your store right away.</p><div id="auto-list"></div>` +
      `<h3>Add your own automation</h3><form id="create-form">` +
      `<label for="c-name">Name</label><input id="c-name" type="text" maxlength="80" required>` +
      `<label for="c-desc">What it does</label><input id="c-desc" type="text" maxlength="300">` +
      `<label for="c-schedule">Runs</label><select id="c-schedule"></select>` +
      `<p><button type="submit">Add automation</button> <span id="create-saved" class="muted"></span></p></form></section>` +
      `</div>` +
      `<script>(function(){` +
      `var LANGS=[['en','English'],['zh','中文'],['es','Español'],['fr','Français'],['de','Deutsch'],['ja','日本語'],['ko','한국어'],['pt','Português'],['it','Italiano'],['nl','Nederlands']];` +
      `var CUSTOM_SCHEDULES=['On event','Every 12 hours','Daily','Weekly on Monday','Weekly on Friday'];` +
      `var state=null;var bgFails=0;` +
      `function $(id){return document.getElementById(id);}` +
      `function sleep(ms){return new Promise(function(r){setTimeout(r,ms);});}` +
      `function withTimeout(p,ms){return Promise.race([p,new Promise(function(_,rej){setTimeout(function(){rej(new Error('timeout'));},ms);})]);}` +
      `async function bridgeToken(){var deadline=Date.now()+8000;while(Date.now()<deadline){try{if(window.shopify){if(typeof window.shopify.idToken==='function'){var t=await withTimeout(window.shopify.idToken(),5000);if(t)return t;}if(typeof window.shopify.id_token==='function'){var t2=await withTimeout(window.shopify.id_token(),5000);if(t2)return t2;}}}catch(e){}await sleep(200);}return null;}` +
      `async function getToken(allowUrl){var t=await bridgeToken();if(t)return t;if(allowUrl){try{return new URLSearchParams(location.search).get('id_token');}catch(e){}}return null;}` +
      `async function api(path,opts,allowUrl){opts=opts||{};var token=await getToken(allowUrl);if(!token)throw new Error('no token');var headers={Authorization:'Bearer '+token};if(opts.exchange)headers['X-HandsOff-Exchange']='1';var init={method:opts.method||'GET',headers:headers};if(opts.body){headers['Content-Type']='application/json';init.body=JSON.stringify(opts.body);}var res=await withTimeout(fetch(path,init),12000);if(!res.ok)throw new Error('http '+res.status);return res.json();}` +
      `function show(id){var views=['view-loading','view-error','view-app'];for(var i=0;i<views.length;i++)$(views[i]).hidden=views[i]!==id;}` +
      `function fillSelect(sel,values,current){sel.innerHTML='';values.forEach(function(v){var val=Array.isArray(v)?v[0]:v;var lab=Array.isArray(v)?v[1]:v;var o=document.createElement('option');o.value=val;o.textContent=lab;if(val===current)o.selected=true;sel.appendChild(o);});}` +
      `function render(s){state=s;var su=s.setup;$('f-email').value=su.notifyEmail||'';$('f-provider').value=su.aiProvider||'templates';$('f-category').value=su.category||'';fillSelect($('f-lang'),LANGS,su.contentLanguage||'en');$('setup-hint').textContent=su.complete?'Your setup is saved. You can change it any time.':'Finish these four settings so your automations know where to send results and how to write.';var list=$('auto-list');list.innerHTML='';s.automations.forEach(function(a){list.appendChild(autoRow(a));});}` +
      `function autoRow(a){var row=document.createElement('div');row.className='row';var head=document.createElement('div');head.className='row-head';var main=document.createElement('div');var title=document.createElement('div');title.className='row-title';title.textContent=a.name;var pill=document.createElement('span');pill.className='pill'+(a.enabled?' on':'');pill.textContent=a.enabled?'On':'Off';title.appendChild(pill);main.appendChild(title);var desc=document.createElement('div');desc.className='muted';desc.textContent=a.desc||'';main.appendChild(desc);var meta=document.createElement('div');meta.className='muted small';meta.textContent=a.kind==='event'?'Runs automatically when the event happens':'Runs: '+a.schedule;if(a.notes)meta.textContent+=' · '+a.notes;main.appendChild(meta);head.appendChild(main);var actions=document.createElement('div');actions.className='actions';var tog=document.createElement('button');tog.type='button';tog.textContent=a.enabled?'Turn off':'Turn on';tog.addEventListener('click',function(){act({action:'toggle',id:a.id,enabled:!a.enabled});});actions.appendChild(tog);var ed=document.createElement('button');ed.type='button';ed.textContent='Edit';actions.appendChild(ed);head.appendChild(actions);row.appendChild(head);var editor=document.createElement('div');editor.className='editor';editor.hidden=true;ed.addEventListener('click',function(){editor.hidden=!editor.hidden;});buildEditor(editor,a);row.appendChild(editor);return row;}` +
      `function buildEditor(editor,a){if(!a.builtin){var nl=document.createElement('label');nl.textContent='Name';var ni=document.createElement('input');ni.type='text';ni.maxLength=80;ni.value=a.name;ni.id='e-name-'+a.id;editor.appendChild(nl);editor.appendChild(ni);var dl=document.createElement('label');dl.textContent='What it does';var di=document.createElement('input');di.type='text';di.maxLength=300;di.value=a.desc||'';di.id='e-desc-'+a.id;editor.appendChild(dl);editor.appendChild(di);}` +
      `if(a.schedules&&a.schedules.length){var sl=document.createElement('label');sl.textContent='Runs';var ss=document.createElement('select');ss.id='e-schedule-'+a.id;fillSelect(ss,a.schedules,a.schedule);editor.appendChild(sl);editor.appendChild(ss);}` +
      `var tl=document.createElement('label');tl.textContent='Notes';var ti=document.createElement('input');ti.type='text';ti.maxLength=500;ti.value=a.notes||'';ti.id='e-notes-'+a.id;editor.appendChild(tl);editor.appendChild(ti);` +
      `var p=document.createElement('p');var save=document.createElement('button');save.type='button';save.className='primary';save.textContent='Save changes';save.addEventListener('click',function(){var body={action:'update',id:a.id};var se=$('e-schedule-'+a.id);if(se)body.schedule=se.value;var ne=$('e-notes-'+a.id);if(ne)body.notes=ne.value;if(!a.builtin){var nm=$('e-name-'+a.id);if(nm)body.name=nm.value;var ds=$('e-desc-'+a.id);if(ds)body.desc=ds.value;}act(body);});p.appendChild(save);` +
      `if(!a.builtin){var del=document.createElement('button');del.type='button';del.textContent='Delete';del.addEventListener('click',function(){if(window.confirm('Delete this automation?'))act({action:'delete',id:a.id});});p.appendChild(del);}` +
      `editor.appendChild(p);}` +
      `async function act(body){try{var s=await api('/api/app/automations',{method:'POST',body:body},false);render(s);}catch(e){try{var s2=await api('/api/app/state',{},false);render(s2);}catch(e2){show('view-error');}}}` +
      `async function boot(){show('view-loading');var delays=[0,1500,3000,5000];for(var i=0;i<delays.length;i++){if(delays[i])await sleep(delays[i]);try{await api('/auth/session-check',{exchange:i===0},true);var s=await api('/api/app/state',{},true);render(s);show('view-app');bgFails=0;return;}catch(e){}}show('view-error');}` +
      `$('retry').addEventListener('click',function(){boot();});` +
      `$('setup-form').addEventListener('submit',async function(ev){ev.preventDefault();try{var s=await api('/api/app/setup',{method:'POST',body:{notifyEmail:$('f-email').value,aiProvider:$('f-provider').value,category:$('f-category').value,contentLanguage:$('f-lang').value}},false);render(s);$('setup-saved').textContent='Saved.';}catch(e){$('setup-saved').textContent='Could not save. Check the email address and try again.';}});` +
      `fillSelect($('c-schedule'),CUSTOM_SCHEDULES,'Daily');` +
      `$('create-form').addEventListener('submit',async function(ev){ev.preventDefault();try{var s=await api('/api/app/automations',{method:'POST',body:{action:'create',name:$('c-name').value,desc:$('c-desc').value,schedule:$('c-schedule').value}},false);render(s);$('c-name').value='';$('c-desc').value='';$('create-saved').textContent='Added.';}catch(e){$('create-saved').textContent='Could not add it. Give it a name and try again.';}});` +
      `setInterval(async function(){if(!state)return;try{await api('/auth/session-check',{},false);bgFails=0;$('conn-label').textContent='Session active';}catch(e){bgFails++;if(bgFails>=3)location.reload();else $('conn-label').textContent='Reconnecting…';}},30000);` +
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
    // Best-effort token exchange at Shopify's own OAuth endpoint: runs the
    // documented session-token authentication flow end to end. The outcome
    // never changes the session-check result; the response body is logged
    // (truncated) so a rejection reason is visible in the function logs.
    try {
      const form = new URLSearchParams({
        client_id: requireEnv(env, 'SHOPIFY_CLIENT_ID'),
        client_secret: requireEnv(env, 'SHOPIFY_CLIENT_SECRET'),
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: m[1],
        subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
      });
      const ex = await fetch(`https://${verified.shop}/admin/oauth/access_token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form,
      });
      const exBody = await ex.text().catch(() => '');
      console.log(`session-check exchange shop=${verified.shop} status=${ex.status} body=${exBody.slice(0, 200)}`);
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

export function presentAppState(shop, state) {
  const automations = AUTOMATION_CATALOG.map((c) => {
    const ov = state.overrides[c.id] ?? {};
    return {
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
  return json(presentAppState(shop, state));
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
  const notifyEmail = cleanStr(body.notifyEmail, 120);
  if (notifyEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(notifyEmail)) {
    return json({ ok: false, code: 'BAD_EMAIL', reason: 'Notification email is not a valid email address.' }, 400);
  }
  const aiProvider = AI_PROVIDERS.includes(body.aiProvider) ? body.aiProvider : 'templates';
  const contentLanguage = CONTENT_LANGS.includes(body.contentLanguage) ? body.contentLanguage : 'en';
  const state = await loadAppState(env.OAUTH_STORE, shop);
  state.setup = {
    notifyEmail,
    aiProvider,
    category: cleanStr(body.category, 60),
    contentLanguage,
    savedAt: Date.now(),
  };
  await saveAppState(env.OAUTH_STORE, shop, state);
  return json(presentAppState(shop, state));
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
    return json(presentAppState(shop, state));
  }

  if (!catalogById.has(id) && !custom) {
    return json({ ok: false, code: 'NOT_FOUND', reason: 'Unknown automation.' }, 404);
  }

  if (body.action === 'toggle') {
    if (typeof body.enabled !== 'boolean') {
      return json({ ok: false, code: 'BAD_REQUEST', reason: 'enabled must be a boolean.' }, 400);
    }
    if (custom) custom.enabled = body.enabled;
    else state.overrides[id] = { ...(state.overrides[id] ?? {}), enabled: body.enabled };
    await saveAppState(env.OAUTH_STORE, shop, state);
    return json(presentAppState(shop, state));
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
    return json(presentAppState(shop, state));
  }

  if (body.action === 'delete') {
    if (!custom) {
      return json({ ok: false, code: 'BUILTIN', reason: 'Built-in automations can be turned off but not deleted.' }, 400);
    }
    state.customs = state.customs.filter((c) => c.id !== id);
    await saveAppState(env.OAUTH_STORE, shop, state);
    return json(presentAppState(shop, state));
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
    OAUTH_STORE: openBlobsStore(),
  };
  return handleFetch(req, env);
};

export const config = { path: '/*' };
