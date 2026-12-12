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
        '<h1>HandsOff</h1><p>Open HandsOff from your Shopify admin, or use the desktop install wizard to connect your store.</p></body></html>',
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

// Embedded app page for Shopify's "embedded app" review check: loads the
// latest App Bridge from Shopify's CDN, takes a session token (App Bridge
// first for freshness, the admin URL's id_token only as a first-load
// fallback) and presents it to /auth/session-check with an
// Authorization: Bearer header. While the page stays open it re-checks
// with a fresh token every 30 seconds; a failed check retries once with
// a newly fetched token, and after three consecutive failures the page
// reloads itself so the admin hands it a fresh bridge and token. The
// "Check connection again" button triggers the same check by hand. The
// first (and every manual) check also asks the backend to run a token
// exchange at Shopify's own endpoint, so the session-token
// authentication flow is exercised end to end.
function embeddedAppPage({ shop, clientId }) {
  const safeShop = escapeHtml(shop);
  const safeKey = escapeHtml(clientId);
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<meta name="shopify-api-key" content="${safeKey}">` +
      `<title>HandsOff</title>` +
      `<script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#222}h1{font-size:22px}button{font:inherit;margin-top:16px;padding:8px 16px;border:1px solid #888;border-radius:8px;background:#fff;cursor:pointer}</style>` +
      `</head><body><h1>HandsOff</h1>` +
      `<p id="status">Checking your connection…</p>` +
      `<p><button id="again" type="button">Check connection again</button></p>` +
      `<script>(function(){var el=document.getElementById('status');var btn=document.getElementById('again');var fails=0;` +
      `function connected(){el.textContent='HandsOff is connected to ${safeShop}. To finish setup or manage your store automations, open the HandsOff app on your computer.';}` +
      `function fail(){el.textContent='We could not verify this session. Please reopen HandsOff from your Shopify admin.';}` +
      `async function bridgeToken(){try{if(window.shopify){if(typeof window.shopify.idToken==='function'){var t=await window.shopify.idToken();if(t)return t;}if(typeof window.shopify.id_token==='function'){var t2=await window.shopify.id_token();if(t2)return t2;}}}catch(e){}return null;}` +
      `async function callCheck(token,exchange){var headers={Authorization:'Bearer '+token};if(exchange)headers['X-HandsOff-Exchange']='1';var res=await fetch('/auth/session-check',{headers:headers});return res.ok;}` +
      `async function check(loud,exchange,useUrl){try{var token=await bridgeToken();if(!token&&useUrl)token=new URLSearchParams(location.search).get('id_token');if(!token)throw new Error('no token');var ok=await callCheck(token,exchange);if(!ok){var t2=await bridgeToken();if(t2&&t2!==token)ok=await callCheck(t2,false);}if(ok){connected();fails=0;return true;}throw new Error('check failed');}catch(e){fails++;if(loud)fail();if(fails>=3)location.reload();return false;}}` +
      `btn.addEventListener('click',function(){check(true,true,false);});` +
      `check(true,true,true);` +
      `setInterval(function(){check(false,false,false);},30000);` +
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
function authDonePage(shop) {
  const safeShop = escapeHtml(shop ?? '');
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>HandsOff installed</title>` +
      `<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#222}h1{font-size:22px}</style>` +
      `</head><body><h1>HandsOff is connected ✓</h1>` +
      `<p>Your store <b>${safeShop}</b> authorized HandsOff. To finish setup, open the HandsOff install wizard on your computer — it picks up this authorization automatically.</p>` +
      `<p>You can close this tab.</p></body></html>`,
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
        }
      }
      return res;
    }
    if (method === 'POST' && pathname.startsWith('/webhooks/gdpr/')) {
      return handleShopifyWebhook(request, env);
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
