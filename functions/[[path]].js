/* ========================== 1. 全局状态 ========================== */
let BOT_TOKEN, GROUP_ID, MAX_MESSAGES_PER_MINUTE, SHARED_SECRET, PUBLIC_ORIGIN, OWNER_ID;
let initPromise = null;
let backgroundInitStarted = false;

let lastCleanupTime = 0;
const CLEANUP_INTERVAL = 24 * 60 * 60 * 1000;
const processedMessages  = new Set();
const processedCallbacks = new Set();
const topicCreationLocks = new Map();
const settingsCache = new Map([['verification_enabled', null]]);
const settingsCacheAt = new Map();
const SETTINGS_TTL_MS = 60 * 1000;
const SCHEMA_VERSION = '1';
const topicToChatCache = new Map(); // topic_id(string) -> chat_id, O(1) reverse lookup
const rateMem = new Map(); // chat_id -> {count, windowStart, startCount, startWindowStart}
let hmacKeyPromise = null;
let hmacKeySecret = null;

const MAX_PROCESSED_SET_SIZE = 10000;
const MAX_TEXT_LENGTH = 4000;
const MAX_BLOCKLIST_LINES = 50;
const CLEANUP_BATCH_SIZE = 100;

/* ========================== 2. 常量 ========================== */
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

const VERIFY_PAGE_CSP =
  "default-src 'self'; " +
  "script-src 'self' 'unsafe-inline' https://telegram.org https://challenges.cloudflare.com; " +
  "style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; " +
  "frame-src https://challenges.cloudflare.com; " +
  "connect-src 'self' https://challenges.cloudflare.com; " +
  "base-uri 'none'; form-action 'self'; " +
  "frame-ancestors 'self' https://web.telegram.org https://telegram.org;";

const VERIFY_TOKEN_TTL = 60 * 60;  // token 自身有效期 1 小时
const VERIFY_CODE_TTL  = 5 * 60;   // 单次验证窗口 5 分钟

const SHARED_SECRET_PATTERN = /^[A-Za-z0-9_-]{1,256}$/;

const REQUIRED_ENV = [
  'BOT_TOKEN_ENV',
  'GROUP_ID_ENV',
  'OWNER_ID',
  'SHARED_SECRET',
  'PUBLIC_ORIGIN',
  'CAPTCHA_SITE_KEY',
  'CAPTCHA_SECRET_KEY'
];

/* ========================== 3. LRU 缓存 ========================== */
class LRUCache {
  constructor(maxSize) { this.maxSize = maxSize; this.cache = new Map(); }
  get(k) {
    const v = this.cache.get(k);
    if (v !== undefined) { this.cache.delete(k); this.cache.set(k, v); }
    return v;
  }
  set(k, v) {
    if (this.cache.has(k)) this.cache.delete(k);
    while (this.cache.size >= this.maxSize) {
      this.cache.delete(this.cache.keys().next().value);
    }
    this.cache.set(k, v);
  }
  delete(k) { this.cache.delete(k); }
  clear() { this.cache.clear(); }
}
const userInfoCache    = new LRUCache(1000);
const topicIdCache     = new LRUCache(1000);
const messageRateCache = new LRUCache(1000);
const adminCache       = new LRUCache(500);

/* ========================== 4. 工具函数 ========================== */
function randomHex(length) {
  const bytes = new Uint8Array(length / 2);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function getOrigin(request, env) {
  if (env.PUBLIC_ORIGIN) return env.PUBLIC_ORIGIN.replace(/\/+$/, '');
  return new URL(request.url).origin;
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}

async function getHmacKey(secret) {
  if (hmacKeySecret !== secret || !hmacKeyPromise) {
    hmacKeySecret = secret;
    hmacKeyPromise = crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
  }
  return hmacKeyPromise;
}

async function hmacHex(secret, data) {
  const key = await getHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return Array.from(new Uint8Array(sig), b => b.toString(16).padStart(2, '0')).join('');
}

async function createVerifyToken(chatId, env) {
  const exp = Math.floor(Date.now() / 1000) + VERIFY_TOKEN_TTL;
  const nonce = randomHex(32);
  const payload = `v1.${chatId}.${exp}.${nonce}`;
  const sig = await hmacHex(env.SHARED_SECRET, payload);
  return `${payload}.${sig}`;
}

async function parseVerifyToken(token, env) {
  if (!token || typeof token !== 'string') return null;
  if (token.length < 32 || token.length > 256) return null;
  const parts = token.split('.');
  if (parts.length !== 5) return null;
  const [ver, chatId, expStr, nonce, sig] = parts;
  if (ver !== 'v1') return null;
  if (!/^\d+$/.test(chatId)) return null;
  if (!/^\d+$/.test(expStr)) return null;
  if (nonce.length !== 32 || !/^[0-9a-f]+$/.test(nonce)) return null;
  if (sig.length !== 64 || !/^[0-9a-f]+$/.test(sig)) return null;

  const payload = `v1.${chatId}.${expStr}.${nonce}`;
  const expected = await hmacHex(env.SHARED_SECRET, payload);
  if (!timingSafeEqual(sig, expected)) return null;

  return { chatId, exp: parseInt(expStr, 10), nonce };
}

function requireAdmin(request, env) {
  const expected = env.SHARED_SECRET;
  if (!expected) {
    return new Response('SHARED_SECRET not configured', { status: 500 });
  }
  const provided = request.headers.get('X-Admin-Key') || '';
  if (!timingSafeEqual(provided, expected)) {
    return new Response('Unauthorized', { status: 401 });
  }
  return null;
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', ...SECURITY_HEADERS }
  });
}
function jsonErr(msg, status = 200) {
  return jsonResp({ ok: false, error: msg }, status);
}
function htmlErr(msg, status = 400) {
  return new Response(msg, {
    status,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS }
  });
}

function clampText(text) {
  if (typeof text !== 'string') return '';
  if (text.length <= MAX_TEXT_LENGTH) return text;
  return text.slice(0, MAX_TEXT_LENGTH) + '…（消息过长已截断）';
}

/* ========================== 5. 验证页面 HTML ========================== */
function renderVerifyPage(token, env) {
  const eToken = encodeURIComponent(token);
  const siteKey = (env.CAPTCHA_SITE_KEY || '').replace(/"/g, '');
  return `<!doctype html>
<html lang="zh-CN" data-theme="light">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>身份验证</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='24' y2='24' gradientUnits='userSpaceOnUse'%3E%3Cstop offset='0%25' stop-color='%2314b8a6'/%3E%3Cstop offset='100%25' stop-color='%230891b2'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='6' ry='6' fill='url(%23g)'/%3E%3Cpath d='M6 8h12v7H10l-4 4z' fill='none' stroke='%23fff' stroke-width='2' stroke-linejoin='round'/%3E%3C/svg%3E" />
<script>(function(){try{var d=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches;document.documentElement.setAttribute('data-theme',d?'dark':'light');}catch(e){}})();</script>
<link rel="preconnect" href="https://challenges.cloudflare.com" crossorigin/>
<link rel="preconnect" href="https://telegram.org" crossorigin/>
<link rel="dns-prefetch" href="https://challenges.cloudflare.com"/>
<script>
window.__TS_SITEKEY__="${siteKey}";
window.__TS_WIDGET__=null;
function onTurnstileSuccess(t){if(window.__tsSuccess)window.__tsSuccess(t);}
function onTurnstileError(){if(window.__tsError)window.__tsError();}
function onTurnstileExpired(){if(window.__tsExpired)window.__tsExpired();}
var __ZOOM_OK=(function(){try{return CSS.supports('zoom','0.5')}catch(e){return false}})();
function __fitTS(){try{var o=document.querySelector('.cf-overlay');var w=document.getElementById('cf-widget');if(!o||!w)return;var s=Math.min(o.clientWidth/300,o.clientHeight/65);if(s<=0)return;if(__ZOOM_OK){w.style.zoom=s;w.style.transform='';}else{w.style.transform='scale('+s+')';}}catch(e){}}
window.__fitTS=__fitTS;
function onTurnstileLoad(){try{window.__TS_WIDGET__=turnstile.render('#cf-widget',{sitekey:window.__TS_SITEKEY__,action:'verify',theme:'auto',size:'flexible',callback:onTurnstileSuccess,'error-callback':onTurnstileError,'expired-callback':onTurnstileExpired,'timeout-callback':onTurnstileError});__fitTS();setTimeout(__fitTS,150);setTimeout(__fitTS,600);}catch(e){}}
</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onTurnstileLoad&render=explicit" async defer></script>
<script src="https://telegram.org/js/telegram-web-app.js" defer></script>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  color-scheme:light;
  --bg-1:#f8fafc;--bg-2:#e9eef5;
  --panel:#ffffff;
  --panel-border:rgba(15,23,42,.06);
  --text:#0f172a;--muted:#64748b;
  --primary:#0f766e;--primary-2:#0891b2;
  --primary-soft:rgba(15,118,110,.14);
  --shadow:0 12px 36px rgba(15,23,42,.09),0 2px 8px rgba(15,23,42,.04);
  --ok:#047857;--ok-bg:rgba(5,150,105,.10);--ok-bd:rgba(5,150,105,.28);
  --err:#dc2626;--err-bg:rgba(220,38,38,.08);--err-bd:rgba(220,38,38,.25);
  --track:rgba(100,116,139,.22);
  --chip:rgba(100,116,139,.08);
  --avatar-bg:#ffffff;
}
:root[data-theme="dark"]{
  color-scheme:dark;
  --bg-1:#0b0f19;--bg-2:#030712;
  --panel:#1e293b;
  --panel-border:rgba(255,255,255,.09);
  --text:#f1f5f9;--muted:#94a3b8;
  --primary:#14b8a6;--primary-2:#22d3ee;
  --primary-soft:rgba(20,184,166,.16);
  --shadow:0 14px 40px rgba(0,0,0,.5),0 2px 10px rgba(0,0,0,.3);
  --ok:#34d399;--ok-bg:rgba(52,211,153,.12);--ok-bd:rgba(52,211,153,.30);
  --err:#f87171;--err-bg:rgba(248,113,113,.12);--err-bd:rgba(248,113,113,.30);
  --track:rgba(148,163,184,.25);
  --chip:rgba(148,163,184,.10);
  --avatar-bg:#0f172a;
}
html{height:100%}
body{
  min-height:100vh;
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  color:var(--text);
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  gap:12px;padding:12px 8px 16px;
  position:relative;
  overflow-x:hidden;
  -webkit-font-smoothing:antialiased;
  transition:color .3s;
}
body::before{
  content:'';
  position:fixed;
  inset:0;
  z-index:-2;
  background-color:var(--bg-1);
  background-image:
    radial-gradient(90% 70% at 8% 0%,var(--primary-soft),transparent 55%),
    radial-gradient(80% 65% at 100% 6%,rgba(8,145,178,.14),transparent 58%),
    linear-gradient(180deg,var(--bg-1),var(--bg-2));
  transition:background-color .3s;
  pointer-events:none;
}
.card{
  position:relative;z-index:1;
  width:100%;max-width:600px;
  padding:10px 10px 12px;
  border-radius:22px;
  background:var(--panel);
  border:1px solid var(--panel-border);
  box-shadow:var(--shadow);
  display:flex;flex-direction:column;align-items:center;gap:10px;
  animation:cardIn .5s cubic-bezier(.22,.8,.32,1) both;
}
.avatar-wrap{
  position:relative;
  width:100%;
  max-width:min(100%,calc((100vh - 200px) * 1.228));
  max-width:min(100%,calc((100dvh - 200px) * 1.228));
  flex:none;
  aspect-ratio:1228 / 1000;
  border-radius:16px;
  overflow:hidden;
  background:var(--avatar-bg);
}
.avatar{
  position:absolute;inset:0;
  width:100%;height:100%;
  object-fit:cover;
  object-position:center;
  display:block;
}
.cf-overlay{
  position:absolute;top:14%;right:1%;width:60%;
  aspect-ratio:300 / 65;z-index:2;
  display:flex;align-items:center;justify-content:center;
  background:#fff;border-radius:10px;
  box-shadow:0 2px 10px rgba(15,23,42,.10),0 0 0 1px rgba(15,23,42,.06);
  overflow:hidden;
}
#cf-widget{
  width:300px;height:65px;flex:none;
  transform-origin:center center;
}
.cf-turnstile{border-radius:12px!important}
#status{
  display:flex;align-items:center;justify-content:center;gap:8px;
  width:100%;min-height:40px;padding:9px 14px;
  border-radius:12px;border:1px solid var(--panel-border);
  background:var(--chip);
  font-size:.76rem;font-weight:500;line-height:1.45;color:var(--muted);
  text-align:center;
  transition:background .22s,border-color .22s,color .22s,transform .18s;
}
#status.success{color:var(--ok);background:var(--ok-bg);border-color:var(--ok-bd)}
#status.error{color:var(--err);background:var(--err-bg);border-color:var(--err-bd)}
#status[data-clickable="1"]{cursor:pointer;user-select:none}
#status[data-clickable="1"]:hover{transform:translateY(-1px);border-color:var(--err-bd)}
#status[data-clickable="1"]:active{transform:scale(.985)}
.spinner{
  flex:none;width:15px;height:15px;display:block;
  color:var(--primary);
  animation:spin .7s linear infinite;
  transform-origin:50% 50%;
  will-change:transform;
}
.icon{
  width:14px;height:14px;flex:none;
  display:inline-block;vertical-align:-2px;
  margin-right:4px;
  stroke:currentColor;fill:none;
  stroke-width:2;stroke-linecap:round;stroke-linejoin:round;
}
.icon-success{
  display:inline-block;
  margin-right:4px;
  animation:pop .42s cubic-bezier(.22,1.2,.4,1);
}
.icon-success .icon{margin-right:0;vertical-align:-2px}
@keyframes spin{
  from{transform:rotate(0deg)}
  to{transform:rotate(360deg)}
}
@keyframes pop{
  0%{transform:scale(0)}
  70%{transform:scale(1.18)}
  100%{transform:scale(1)}
}
@keyframes cardIn{
  from{opacity:0;transform:translateY(14px) scale(.98)}
  to{opacity:1;transform:none}
}
  50%{transform:translate(12px,-16px)}
}
.footer-tip{
  position:relative;z-index:1;
  display:flex;align-items:center;justify-content:center;gap:8px;
  font-size:.6rem;color:var(--muted);opacity:.8;letter-spacing:.02em;
}
.footer-tip::before,.footer-tip::after{
  content:'';width:22px;height:1px;background:currentColor;opacity:.35;
}
@media (prefers-reduced-motion:reduce){
  .card,.icon-success{animation:none!important}
}
@media (max-height:600px){
  .card{padding:10px 10px 12px;gap:8px}
}
</style>
</head>
<body>

<main class="card">
  <div class="avatar-wrap">
    <img src="/robot.gif?v=23" width="1228" height="1000" decoding="async" fetchpriority="low" alt="Bot Avatar" class="avatar" onerror="this.style.display='none'"/>
    <div class="cf-overlay">
      <div id="cf-widget" class="cf-turnstile"></div>
    </div>
  </div>
  <input type="hidden" id="token" value="${eToken}">

  <div id="status" data-clickable="0">
    <svg class="spinner" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2.5" opacity="0.22"/>
      <path d="M12 3a9 9 0 0 1 9 9" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/>
    </svg>
    <span id="statusText">请完成右上角人机验证…</span>
  </div>
</main>

<div class="footer-tip">Powered by Cloudflare Turnstile</div>

<script>
var SPINNER_SVG =
  '<svg class="spinner" viewBox="0 0 24 24" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2.5" opacity="0.22"/>' +
    '<path d="M12 3a9 9 0 0 1 9 9" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/>' +
  '</svg>';

var ICON_CLOCK =
  '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="9"/>' +
    '<polyline points="12 7 12 12 15 14"/>' +
  '</svg>';

var ICON_X =
  '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="9"/>' +
    '<line x1="9" y1="9" x2="15" y2="15"/>' +
    '<line x1="15" y1="9" x2="9" y2="15"/>' +
  '</svg>';

var ICON_CHECK =
  '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="9"/>' +
    '<polyline points="8 12 11 15 16 9"/>' +
  '</svg>';

let isDone = false;
function initTelegram() {
  if (window.Telegram && window.Telegram.WebApp) {
    try { window.Telegram.WebApp.ready(); window.Telegram.WebApp.expand(); } catch(e){}
  }
}
initTelegram();
window.addEventListener('load', initTelegram);
window.addEventListener('resize', function(){ if (window.__fitTS) window.__fitTS(); });
window.addEventListener('load', function(){ if (window.__fitTS) window.__fitTS(); });
function setStatus(msg, type, clickable) {
  const el = document.getElementById('status');
  const txt = document.getElementById('statusText');
  el.className = type ? 'status ' + type : '';
  const sp = el.querySelector('.spinner'); if (sp) sp.remove();
  txt.innerHTML = msg;
  el.dataset.clickable = clickable ? '1' : '0';
}
function onStatusClick() {
  const el = document.getElementById('status');
  if (el.dataset.clickable !== '1') return;
  try {
    if (window.turnstile && window.__TS_WIDGET__ !== null) {
      turnstile.reset(window.__TS_WIDGET__);
      setStatus('请完成右上角人机验证…', '', false);
      const s2 = document.getElementById('status');
      if (!s2.querySelector('.spinner')) s2.insertAdjacentHTML('afterbegin', SPINNER_SVG);
      return;
    }
  } catch(e) {}
  location.reload();
}
setTimeout(function () {
  if (!isDone) {
    const el = document.getElementById('status');
    if (el.dataset.clickable !== '1') setStatus(ICON_CLOCK + '卡住了？点这里刷新重试', 'error', true);
  }
}, 12000);
function onTurnstileError() {
  if (!isDone) setStatus(ICON_X + '验证加载失败，点这里刷新重试', 'error', true);
}
function onTurnstileExpired() {
  if (!isDone) setStatus(ICON_CLOCK + '验证过期了，点这里刷新重试', 'error', true);
}
function tryClose() {
  try {
    const wa = window.Telegram && window.Telegram.WebApp;
    if (wa && typeof wa.close === 'function') { wa.close(); return true; }
  } catch(e) {}
  return false;
}
function onTurnstileSuccess(turnstileToken) {
  setStatus('验证中，请稍候…', '', false);
  const el = document.getElementById('status');
  if (!el.querySelector('.spinner')) el.insertAdjacentHTML('afterbegin', SPINNER_SVG);

  const fd = new FormData();
  fd.append('cf-turnstile-response', turnstileToken);
  fd.append('token', decodeURIComponent(document.getElementById('token').value));
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), 10000);
  fetch(window.location.href, { method: 'POST', body: fd, signal: ctrl.signal })
    .then(r => { clearTimeout(to); return r.json(); })
    .then(data => {
      if (!data.ok) {
        setStatus(ICON_X + (data.error || '验证失败') + '，点这里刷新重试', 'error', true);
        return;
      }
      isDone = true;
      setStatus('<span class="icon-success">' + ICON_CHECK + '</span>验证成功！', 'success', false);
      setTimeout(() => {
        if (!tryClose()) {
          setStatus('<span class="icon-success">' + ICON_CHECK + '</span>验证成功！请返回 Telegram 查看', 'success', false);
        }
      }, 120);
    })
    .catch(() => { clearTimeout(to); setStatus(ICON_X + '网络错误，点这里刷新重试', 'error', true); });
}
document.getElementById('status').addEventListener('click', onStatusClick);
window.__tsSuccess = onTurnstileSuccess;
window.__tsError = onTurnstileError;
window.__tsExpired = onTurnstileExpired;
</script>
</body></html>`;
}

/* ========================== 6. 主入口 ========================== */
export async function onRequest(context) {
  const { request, env } = context;

  const url = new URL(request.url);

  if (url.pathname === '/' && request.method === 'GET') {
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response(
      'Minigram · 静态首页缺失（public/index.html 未找到）',
      { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8' } }
    );
  }

  // Fast path: verification page only needs token + sitekey. Don't block
  // first paint on DB schema repair or background bot setup.
  if (url.pathname === '/verify' && request.method === 'GET') {
    if (!env.SHARED_SECRET || !env.CAPTCHA_SITE_KEY) {
      return new Response('Verification service not configured', { status: 500 });
    }
    return await handleVerifyGet(request, env);
  }

  const missing = REQUIRED_ENV.filter(k => !env[k]);
  if (missing.length) {
    return new Response('Missing required env vars: ' + missing.join(', '), { status: 500 });
  }

  BOT_TOKEN = env.BOT_TOKEN_ENV || null;
  GROUP_ID  = env.GROUP_ID_ENV  || null;
  const parsedRate = parseInt(env.MAX_MESSAGES_PER_MINUTE_ENV, 10);
  MAX_MESSAGES_PER_MINUTE = Number.isFinite(parsedRate) && parsedRate > 0 ? parsedRate : 40;
  SHARED_SECRET = env.SHARED_SECRET || '';
  PUBLIC_ORIGIN = env.PUBLIC_ORIGIN || null;
  OWNER_ID      = env.OWNER_ID ? env.OWNER_ID.toString() : null;

  if (!env.D1) return new Response('Server configuration error: D1 not bound', { status: 500 });

  if (!initPromise) {
    initPromise = (async () => {
      try {
        await ensureSchema(env.D1);
      } catch (e) {
        initPromise = null;
        throw e;
      }
    })();
  }

  try {
    await initPromise;
  } catch (e) {
    return new Response('Database init failed: ' + (e && e.message ? e.message : 'unknown'), { status: 500 });
  }

  if (!backgroundInitStarted) {
    backgroundInitStarted = true;
    context.waitUntil(runBackgroundInit(request, env));
  }

  if (url.pathname === '/verify') {
    if (request.method === 'POST') return await handleVerifyPost(request, env, context);
    return await handleVerifyGet(request, env);
  }

  if (url.pathname === '/webhook' && request.method === 'POST') {
    if (!SHARED_SECRET) {
      return new Response('SHARED_SECRET not configured', { status: 500 });
    }
    if (!SHARED_SECRET_PATTERN.test(SHARED_SECRET)) {
      return new Response('SHARED_SECRET has invalid format', { status: 500 });
    }
    const provided = request.headers.get('X-Telegram-Bot-Api-Secret-Token') || '';
    if (!timingSafeEqual(provided, SHARED_SECRET)) {
      return new Response('Unauthorized', { status: 401 });
    }

    let update;
    try {
      update = await request.json();
    } catch (e) {
      return new Response('Bad Request', { status: 400 });
    }

    context.waitUntil(
      handleUpdate(update).catch(e => console.error('handleUpdate error:', e))
    );
    return new Response('OK');
  }

  if (url.pathname === '/registerWebhook') {
    const deny = requireAdmin(request, env);
    if (deny) return deny;
    return await registerWebhook(request, env);
  }

  if (url.pathname === '/unRegisterWebhook') {
    const deny = requireAdmin(request, env);
    if (deny) return deny;
    return await unRegisterWebhook();
  }

  if (url.pathname === '/checkTables') {
    const deny = requireAdmin(request, env);
    if (deny) return deny;
    await checkAndRepairTables(env.D1);
    return new Response('Database tables checked and repaired', { status: 200 });
  }

  if (url.pathname === '/setupBotProfile') {
    const deny = requireAdmin(request, env);
    if (deny) return deny;
    await setupBotProfile(env);
    return new Response('Bot profile updated', { status: 200 });
  }

  if (env.ASSETS) return env.ASSETS.fetch(request);
  return new Response('Not Found', { status: 404 });

  async function handleVerifyGet(request, env) {
    const u = new URL(request.url);
    const token = u.searchParams.get('token');
    if (!token) return htmlErr('Token is null');

    if (!env.SHARED_SECRET) return htmlErr('Verification service not configured', 500);

    const parsed = await parseVerifyToken(token, env);
    if (!parsed) return htmlErr('Token is invalid');

    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec > parsed.exp) return htmlErr('Token expired, please send a new message in Telegram');

    const newExpiry = nowSec + VERIFY_CODE_TTL;
    if (env.D1) {
      context.waitUntil((async () => {
        try {
          await ensureSchema(env.D1);
          await env.D1.prepare(
            'UPDATE user_states SET code_expiry = ? WHERE chat_id = ? AND is_verifying = TRUE'
          ).bind(newExpiry, parsed.chatId).run();
        } catch (e) {
          console.error('update code_expiry failed:', e);
        }
      })());
    }

    return new Response(renderVerifyPage(token, env), {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Link': '<https://challenges.cloudflare.com>; rel=preconnect, <https://telegram.org>; rel=preconnect',
        'X-Robots-Tag': 'noindex',
        ...SECURITY_HEADERS,
        'Content-Security-Policy': VERIFY_PAGE_CSP
      }
    });
  }

  async function handleVerifyPost(request, env, ctx) {
    let body;
    try { body = await request.formData(); } catch (e) { return jsonErr('Invalid form body'); }

    const captcha = body.get('cf-turnstile-response');
    const token = body.get('token');
    const ip = request.headers.get('CF-Connecting-IP');

    if (!captcha) return jsonErr('Captcha missing');
    if (!SHARED_SECRET) return jsonErr('Verification service not configured');

    // Siteverify (network) and token HMAC are independent: run in parallel.
    const siteverifyPromise = (async () => {
      const fd = new FormData();
      fd.append('secret', env.CAPTCHA_SECRET_KEY);
      fd.append('response', captcha);
      if (ip) fd.append('remoteip', ip);
      const ctrl = new AbortController();
      const to = setTimeout(() => ctrl.abort(), 4000);
      try {
        const verifyRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          body: fd, method: 'POST', signal: ctrl.signal
        });
        return await verifyRes.json();
      } finally {
        clearTimeout(to);
      }
    })();
    const parsePromise = parseVerifyToken(token, env);
    let res, parsed;
    try {
      [res, parsed] = await Promise.all([siteverifyPromise, parsePromise]);
    } catch (e) {
      return jsonErr('Captcha verify failed');
    }
    if (!res || !res.success) return jsonErr('Captcha fail');

    if (env.PUBLIC_ORIGIN) {
      try {
        const expectedHost = new URL(env.PUBLIC_ORIGIN).hostname;
        if (res.hostname && res.hostname !== expectedHost) {
          return jsonErr('Captcha hostname mismatch');
        }
      } catch (e) { }
    }
    if (res.action && res.action !== 'verify') {
      return jsonErr('Captcha action mismatch');
    }
    if (!parsed) return jsonErr('Token is invalid');
    const { chatId, exp } = parsed;

    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec > exp) return jsonErr('Verification token expired');

    const st = await env.D1.prepare(
      'SELECT is_verifying, code_expiry FROM user_states WHERE chat_id = ?'
    ).bind(chatId).first();
    if (!st) return jsonErr('User not found');

    if (!st.is_verifying) {
      return jsonResp({ ok: true });
    }
    if (st.code_expiry && nowSec > st.code_expiry) return jsonErr('Verification expired');

    const verifiedExpiry = nowSec + 3600 * 24 * 7;
    await env.D1.prepare(
      'UPDATE user_states SET is_verified = TRUE, verified_expiry = ?, is_first_verification = FALSE, is_verifying = FALSE, code_expiry = NULL WHERE chat_id = ?'
    ).bind(verifiedExpiry, chatId).run();

    const notifyPromise = fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: '😮‍💨 行了，进来了。\n　　　　　　　　　　　　　　　　　　　　　　　　随便发点什么吧～',
        reply_markup: { remove_keyboard: true }
      })
    }).catch(e => console.error('verify notify failed:', e));

    const topicPromise = (async () => {
      try {
        const ui = await getUserInfo(chatId);
        await ensureUserTopic(chatId, ui);
      } catch (e) {
        console.error('verify ensureUserTopic failed:', e);
      }
    })();

    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(notifyPromise);
      ctx.waitUntil(topicPromise);
    } else {
      await Promise.all([notifyPromise, topicPromise]);
    }

    return jsonResp({ ok: true });
  }

  async function runBackgroundInit(req, env) {
    const branch = env.CF_PAGES_BRANCH;
    const isProduction = !branch || branch === 'main' || branch === 'production';

    // Gate across isolates: bot profile/webhook setup only needs to run
    // occasionally, not on every cold start (was ~9 Telegram calls each time).
    try {
      const row = await env.D1.prepare("SELECT value FROM settings WHERE key = ?").bind('last_bg_init').first();
      const last = row ? parseInt(row.value, 10) : 0;
      if (Number.isFinite(last) && Date.now() - last < 6 * 60 * 60 * 1000) return;
      await env.D1.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)")
        .bind('last_bg_init', String(Date.now())).run();
    } catch (e) { /* settings unavailable: fall through and run init */ }

    const tasks = [
      checkBotPermissions().catch(e => console.error('checkBotPermissions failed:', e)),
      cleanExpiredVerificationCodes(env.D1).catch(e => console.error('cleanExpired failed:', e))
    ];
    if (isProduction) {
      tasks.push(autoRegisterWebhook(req, env).catch(e => console.error('autoRegisterWebhook failed:', e)));
      tasks.push(setupBotProfile(env).catch(e => console.error('setupBotProfile failed:', e)));
    }
    await Promise.all(tasks);
  }

  async function setupBotProfile(env) {
    const rawDescription = env.BOT_DESCRIPTION ||
      '😮‍💨 又来了一个|' + '|' +
      '📩 你发，我转|' +
      '🔐 但先证明你是人（AI 别来）|' +
      '🕐 一次算 7 天，别天天找我|' + '|' +
      '流程就这样，点下面 👇';
    const description = rawDescription.replace(/\|/g, '\n');
    const shortDescription = env.BOT_SHORT_DESCRIPTION || '搬砖中，别催。7 天验一次。';

    const apiBase = `https://api.telegram.org/bot${BOT_TOKEN}`;
    const groupIdNum = parseInt(GROUP_ID);

    if (description.length > 512) throw new Error('BOT_DESCRIPTION too long (>512)');
    if (shortDescription.length > 120) throw new Error('BOT_SHORT_DESCRIPTION too long (>120)');

    const tasks = [
      fetchWithRetry(`${apiBase}/setMyDescription`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ description })
      }),
      fetchWithRetry(`${apiBase}/setMyShortDescription`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ short_description: shortDescription })
      }),
      fetchWithRetry(`${apiBase}/setMyCommands`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ commands: [{ command: 'start', description: '开始使用' }] })
      }),
      fetchWithRetry(`${apiBase}/setMyCommands`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ commands: [], scope: { type: 'chat', chat_id: groupIdNum } })
      }),
      fetchWithRetry(`${apiBase}/deleteMyCommands`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope: { type: 'chat_administrators', chat_id: groupIdNum } })
      })
    ];

    if (OWNER_ID) {
      const ownerIdNum = parseInt(OWNER_ID);
      if (!isNaN(ownerIdNum)) {
        tasks.push(
          fetchWithRetry(`${apiBase}/setMyCommands`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ commands: [], scope: { type: 'chat', chat_id: ownerIdNum } })
          })
        );
      }
    }

    await Promise.all(tasks);
  }

  async function autoRegisterWebhook(req, env) {
    if (!SHARED_SECRET) return;
    if (!SHARED_SECRET_PATTERN.test(SHARED_SECRET)) {
      throw new Error('SHARED_SECRET must match [A-Za-z0-9_-]{1,256}');
    }
    const origin = getOrigin(req, env);
    const webhookUrl = `${origin}/webhook`;
    await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/setWebhook`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: webhookUrl, secret_token: SHARED_SECRET })
    });
  }

  async function checkBotPermissions() {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/getChat`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: GROUP_ID })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to access group: ${d.description}`);
    const botId = await getBotId();
    const mr = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/getChatMember`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: GROUP_ID, user_id: botId })
    });
    const md = await mr.json();
    if (!md.ok) throw new Error(`Failed to get bot member status: ${md.description}`);
  }

  async function getBotId() {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/getMe`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({})
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to get bot ID: ${d.description}`);
    return d.result.id;
  }

  async function checkAndRepairTables(d1) {
    const expectedTables = {
      user_states: {
        columns: {
          chat_id: 'TEXT PRIMARY KEY',
          is_blocked: 'BOOLEAN DEFAULT FALSE',
          is_verified: 'BOOLEAN DEFAULT FALSE',
          verified_expiry: 'INTEGER',
          code_expiry: 'INTEGER',
          is_first_verification: 'BOOLEAN DEFAULT TRUE',
          is_verifying: 'BOOLEAN DEFAULT FALSE'
        }
      },
      message_rates: {
        columns: {
          chat_id: 'TEXT PRIMARY KEY',
          message_count: 'INTEGER DEFAULT 0',
          window_start: 'INTEGER',
          start_count: 'INTEGER DEFAULT 0',
          start_window_start: 'INTEGER'
        }
      },
      chat_topic_mappings: {
        columns: { chat_id: 'TEXT PRIMARY KEY', topic_id: 'TEXT NOT NULL' }
      },
      message_mappings: {
        columns: {
          chat_id: 'TEXT NOT NULL',
          private_message_id: 'INTEGER NOT NULL',
          topic_id: 'INTEGER NOT NULL',
          group_message_id: 'INTEGER NOT NULL',
          created_at: 'INTEGER NOT NULL',
          'PRIMARY KEY': '(chat_id, private_message_id)'
        }
      },
      settings: {
        columns: { key: 'TEXT PRIMARY KEY', value: 'TEXT' }
      }
    };

    for (const [name, structure] of Object.entries(expectedTables)) {
      const info = await d1.prepare(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`).bind(name).first();
      if (!info) {
        const cols = Object.entries(structure.columns)
          .map(([c, def]) => c === 'PRIMARY KEY' ? `PRIMARY KEY ${def}` : `${c} ${def}`)
          .join(', ');
        await d1.exec(`CREATE TABLE ${name} (${cols})`);
        continue;
      }
      const colRes = await d1.prepare(`PRAGMA table_info(${name})`).all();
      const curCols = new Map(colRes.results.map(c => [c.name, true]));
      for (const [c, def] of Object.entries(structure.columns)) {
        if (c === 'PRIMARY KEY') continue;
        if (!curCols.has(c)) {
          const rest = def.split(' ').slice(1).join(' ');
          const safeRest = /NOT NULL/i.test(rest)
            ? rest.replace(/NOT NULL/i, '').trim()
            : rest;
          await d1.exec(`ALTER TABLE ${name} ADD COLUMN ${c} ${safeRest}`);
        }
      }
    }

    await d1.exec('CREATE INDEX IF NOT EXISTS idx_group_msg ON message_mappings (group_message_id)');

    await d1.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)')
      .bind('verification_enabled', 'true').run();

    const v = await d1.prepare('SELECT value FROM settings WHERE key = ?')
      .bind('verification_enabled').first();
    settingsCache.set('verification_enabled', (v && v.value) === 'true');
    settingsCacheAt.set('verification_enabled', Date.now());
    await d1.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)')
      .bind('schema_version', SCHEMA_VERSION).run();
  }

  // Fast schema check: one D1 batch instead of ~15 sequential repair queries
  // on every cold isolate. Full repair only when the version marker is absent.
  async function ensureSchema(d1) {
    try {
      const res = await d1.batch([
        d1.prepare("SELECT value FROM settings WHERE key = ?").bind('schema_version'),
        d1.prepare("SELECT value FROM settings WHERE key = ?").bind('verification_enabled')
      ]);
      const vRow = res && res[0] && res[0].results ? res[0].results[0] : null;
      const verRow = res && res[1] && res[1].results ? res[1].results[0] : null;
      if (vRow && vRow.value === SCHEMA_VERSION) {
        settingsCache.set('verification_enabled', (verRow && verRow.value) === 'true');
        settingsCacheAt.set('verification_enabled', Date.now());
        return;
      }
    } catch (e) { /* settings table missing etc: fall through to full repair */ }
    await checkAndRepairTables(d1);
  }

  async function cleanExpiredVerificationCodes(d1) {
    const now = Date.now();
    if (now - lastCleanupTime < CLEANUP_INTERVAL) return;
    lastCleanupTime = now;
    const nowSec = Math.floor(now / 1000);
    try {
      const expired = await d1.prepare(
        'SELECT chat_id FROM user_states WHERE code_expiry IS NOT NULL AND code_expiry < ?'
      ).bind(nowSec).all();
      const rows = expired.results || [];
      for (let i = 0; i < rows.length; i += CLEANUP_BATCH_SIZE) {
        const chunk = rows.slice(i, i + CLEANUP_BATCH_SIZE);
        await d1.batch(chunk.map(({ chat_id }) =>
          d1.prepare('UPDATE user_states SET code_expiry = NULL, is_verifying = FALSE WHERE chat_id = ?').bind(chat_id)
        ));
      }
      await d1.prepare('DELETE FROM message_mappings WHERE created_at < ?')
        .bind(nowSec - 30 * 24 * 3600).run();
    } catch (e) {
      console.error('cleanExpiredVerificationCodes failed:', e);
    }
  }

  async function handleUpdate(update) {
    if (update.message) {
      const key = `${update.message.chat.id}:${update.message.message_id}`;
      if (processedMessages.has(key)) return;
      if (processedMessages.size > MAX_PROCESSED_SET_SIZE) processedMessages.clear();
      processedMessages.add(key);
      await onMessage(update.message);
    } else if (update.edited_message) {
      await onEditedMessage(update.edited_message);
    } else if (update.callback_query) {
      const cb = update.callback_query;
      const chatIdPart = cb.message && cb.message.chat ? cb.message.chat.id : 'unknown';
      const key = `${chatIdPart}:${cb.id}`;
      if (processedCallbacks.has(key)) return;
      if (processedCallbacks.size > MAX_PROCESSED_SET_SIZE) processedCallbacks.clear();
      processedCallbacks.add(key);
      await onCallbackQuery(cb);
    }
  }

  async function onEditedMessage(message) {
    const chatId = message.chat.id.toString();
    const messageId = message.message_id;
    const text = message.text || '';
    const caption = message.caption || '';

    try {
      if (chatId === GROUP_ID) {
        const mapping = await env.D1.prepare(
          'SELECT chat_id, private_message_id FROM message_mappings WHERE group_message_id = ?'
        ).bind(messageId).first();
        if (!mapping) return;

        if (text) {
          await editMessage(mapping.chat_id, mapping.private_message_id, { text: clampText(text) });
        } else if (caption) {
          await editMessage(mapping.chat_id, mapping.private_message_id, { caption: clampText(caption) });
        }
      } else {
        const mapping = await env.D1.prepare(
          'SELECT topic_id, group_message_id FROM message_mappings WHERE chat_id = ? AND private_message_id = ?'
        ).bind(chatId, messageId).first();
        if (!mapping) return;

        if (text) {
          const ui = await getUserInfo(chatId, message.from);
          const nickname = ui.nickname || ui.username || `User_${chatId}`;
          const composed = `${nickname}:\n${text}`;
          await editMessage(GROUP_ID, mapping.group_message_id, { text: clampText(composed) });
        } else if (caption) {
          await editMessage(GROUP_ID, mapping.group_message_id, { caption: clampText(caption) });
        }
      }
    } catch (e) {
      console.error('onEditedMessage failed:', e);
    }
  }

  async function editMessage(chatId, messageId, { text, caption }) {
    let method = 'editMessageText';
    const payload = { chat_id: chatId, message_id: messageId };
    if (text !== undefined) {
      payload.text = text;
    } else if (caption !== undefined) {
      method = 'editMessageCaption';
      payload.caption = caption;
    } else {
      return;
    }
    await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  async function tryDeleteMessage(chatId, messageId) {
    try {
      await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/deleteMessage`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: chatId, message_id: messageId })
      });
      return true;
    } catch (e) {
      console.error('tryDeleteMessage failed:', e);
      return false;
    }
  }

  async function handleDelCommand(message, isGroup) {
    const chatId = message.chat.id.toString();
    const replyTo = message.reply_to_message;

    if (isGroup) {
      const senderId = message.from && message.from.id ? message.from.id.toString() : null;
      if (!senderId || !(await checkIfAdmin(senderId))) return;
    }

    if (!replyTo) {
      if (isGroup) {
        await sendMessageToTopic(message.message_thread_id, '回复要删除的消息，再发 /del');
      } else {
        await sendMessageToUser(chatId, '回复要删除的消息，再发 /del');
      }
      return;
    }

    if (isGroup) {
      const mapping = await env.D1.prepare(
        'SELECT chat_id, private_message_id FROM message_mappings WHERE group_message_id = ?'
      ).bind(replyTo.message_id).first();

      const delTasks = [
        tryDeleteMessage(GROUP_ID, replyTo.message_id),
        tryDeleteMessage(GROUP_ID, message.message_id)
      ];
      if (mapping) {
        delTasks.push(tryDeleteMessage(mapping.chat_id, mapping.private_message_id));
        delTasks.push(env.D1.prepare(
          'DELETE FROM message_mappings WHERE chat_id = ? AND private_message_id = ?'
        ).bind(mapping.chat_id, mapping.private_message_id).run());
      }
      await Promise.all(delTasks);
    } else {
      const mapping = await env.D1.prepare(
        'SELECT topic_id, group_message_id FROM message_mappings WHERE chat_id = ? AND private_message_id = ?'
      ).bind(chatId, replyTo.message_id).first();

      if (mapping) {
        await tryDeleteMessage(GROUP_ID, mapping.group_message_id);
        await env.D1.prepare(
          'DELETE FROM message_mappings WHERE chat_id = ? AND private_message_id = ?'
        ).bind(chatId, replyTo.message_id).run();
      }
    }
  }

  async function onMessage(message) {
    const chatId = message.chat.id.toString();
    const text = message.text || '';
    const messageId = message.message_id;

    if (chatId === GROUP_ID) {
      const topicId = message.message_thread_id;
      if (topicId) {
        if (text === '/del' || text.startsWith('/del@') || text.startsWith('/del ')) {
          await handleDelCommand(message, true);
          return;
        }

        if (text === '/admin' || text.startsWith('/admin@') || text.startsWith('/admin ')) {
          const privateChatId = await getPrivateChatId(topicId);
          if (!privateChatId) {
            console.error('admin panel: no privateChatId for topic', topicId);
            await sendMessageToTopic(
              topicId,
              '⚠️ 未找到该话题对应的用户映射，管理面板无法打开。\n' +
              '可能是该话题是旧版本创建的，或数据库映射被清除。'
            );
            return;
          }
          await sendAdminPanel(chatId, topicId, privateChatId, messageId);
          return;
        }

        const privateChatId = await getPrivateChatId(topicId);
        if (privateChatId) {
          await forwardMessageToPrivateChat(privateChatId, message);
        } else {
          console.warn('forward: no privateChatId for topic', topicId);
        }
      }
      return;
    }

    if (OWNER_ID && chatId === OWNER_ID) return;

    if (text === '/del' || text.startsWith('/del@') || text.startsWith('/del ')) {
      await handleDelCommand(message, false);
      return;
    }

    const topicPrefetch = getExistingTopicId(chatId).catch(() => null);
    let userState = await env.D1.prepare(
      'SELECT is_blocked, is_first_verification, is_verified, verified_expiry, is_verifying FROM user_states WHERE chat_id = ?'
    ).bind(chatId).first();
    if (!userState) {
      userState = {
        is_blocked: false, is_first_verification: true,
        is_verified: false, verified_expiry: null, is_verifying: false
      };
      await env.D1.prepare(
        'INSERT OR IGNORE INTO user_states (chat_id, is_blocked, is_first_verification, is_verified, is_verifying) VALUES (?, ?, ?, ?, ?)'
      ).bind(chatId, false, true, false, false).run();
    }

    if (userState.is_blocked) {
      await sendMessageToUser(chatId, "您已被拉黑，无法发送消息。");
      return;
    }

    const verificationEnabled = (await getSetting('verification_enabled', env.D1)) === 'true';
    if (verificationEnabled) {
      const nowSec = Math.floor(Date.now() / 1000);
      const isVerified = userState.is_verified && userState.verified_expiry && nowSec < userState.verified_expiry;
      if (!isVerified) {
        if (userState.is_verifying) {
          await sendVerifyLink(chatId, env);
          return;
        }
        await handleVerification(chatId, env);
        return;
      }
      if (!userState.is_first_verification) {
        const limited = await checkMessageRate(chatId);
        if (limited) {
          await env.D1.prepare('UPDATE user_states SET is_verified = FALSE, is_verifying = FALSE WHERE chat_id = ?').bind(chatId).run();
          await sendMessageToUser(chatId, '消息发送过于频繁，请重新完成验证。');
          await handleVerification(chatId, env);
          return;
        }
      }
    }

    if (text === '/start') {
      if (await checkStartCommandRate(chatId)) {
        await sendMessageToUser(chatId, "您发送 /start 过于频繁，请稍后再试。");
        return;
      }
      await sendMessageToUser(chatId, '🙃 行吧，发吧。');
      const ui = await getUserInfo(chatId, message.from);
      await ensureUserTopic(chatId, ui);
      return;
    }

    const userInfo = await getUserInfo(chatId, message.from);
    if (!userInfo) {
      await sendMessageToUser(chatId, "无法获取用户信息，请稍后再试。");
      return;
    }

    await topicPrefetch;
    let topicId = await ensureUserTopic(chatId, userInfo);
    if (!topicId) {
      await sendMessageToUser(chatId, "无法创建话题，请稍后再试。");
      return;
    }

    const nickname = userInfo.nickname || userInfo.username || `User_${chatId}`;
    try {
      if (text) {
        await sendMessageToTopic(topicId, `${nickname}:\n${text}`, chatId, messageId);
      } else {
        await copyMessageToTopic(topicId, message, chatId);
      }
    } catch (e) {
      console.error('send to topic failed, will recreate topic:', e);
      await env.D1.prepare('DELETE FROM chat_topic_mappings WHERE chat_id = ?').bind(chatId).run();
      topicIdCache.delete(chatId);
      topicId = await ensureUserTopic(chatId, userInfo);
      if (!topicId) {
        await sendMessageToUser(chatId, "无法创建话题，请稍后再试。");
        return;
      }
      if (text) {
        await sendMessageToTopic(topicId, `${nickname}:\n${text}`, chatId, messageId);
      } else {
        await copyMessageToTopic(topicId, message, chatId);
      }
    }
  }

  async function handleVerification(chatId, env) {
    if (!SHARED_SECRET) {
      await sendMessageToUser(chatId, '验证服务未配置，请联系管理员。');
      return;
    }
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const codeExpiry = nowSec + VERIFY_CODE_TTL;
      const [token] = await Promise.all([
        createVerifyToken(chatId, env),
        env.D1.prepare('UPDATE user_states SET is_verifying=?, code_expiry=? WHERE chat_id=?')
          .bind(true, codeExpiry, chatId).run()
      ]);
      const origin = getOrigin(request, env);
      const verifyLink = `${origin}/verify?token=${encodeURIComponent(token)}`;

      await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: chatId,
          text: '😮‍💨 先验一下。点下面，5 分钟。',
          reply_markup: {
            inline_keyboard: [[
              { text: '✅ 点击验证', web_app: { url: verifyLink } }
            ]]
          }
        })
      });
      // ======================================================

    } catch (e) {
      console.error('handleVerification failed:', e);
      await env.D1.prepare('UPDATE user_states SET is_verifying = FALSE WHERE chat_id = ?').bind(chatId).run();
      await sendMessageToUser(chatId, '发送验证失败，请发送任意消息重试。');
    }
  }

  async function sendVerifyLink(chatId, env) {
    if (!SHARED_SECRET) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const codeExpiry = nowSec + VERIFY_CODE_TTL;
    const [token] = await Promise.all([
      createVerifyToken(chatId, env),
      env.D1.prepare('UPDATE user_states SET is_verifying = TRUE, code_expiry = ? WHERE chat_id = ?')
        .bind(codeExpiry, chatId).run()
    ]);
    const origin = getOrigin(request, env);
    const verifyLink = `${origin}/verify?token=${encodeURIComponent(token)}`;

    await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: '🔗 验证还没过期，点下面继续：',
        reply_markup: {
          inline_keyboard: [[
            { text: '✅ 点击验证', web_app: { url: verifyLink } }
          ]]
        }
      })
    });
    // ============================================================================
  }

  async function ensureUserTopic(chatId, userInfo) {
    const prev = topicCreationLocks.get(chatId) || Promise.resolve();

    const task = prev.catch(() => {}).then(async () => {
      const existing = await getExistingTopicId(chatId);
      if (existing) return existing;

      const nickname = userInfo.nickname || userInfo.username || `User_${chatId}`;
      const userName = userInfo.username || `User_${chatId}`;
      const newTopicId = await createForumTopic(nickname, userName, chatId);
      await saveTopicId(chatId, newTopicId);
      return newTopicId;
    });

    topicCreationLocks.set(chatId, task);
    try {
      return await task;
    } finally {
      if (topicCreationLocks.get(chatId) === task) topicCreationLocks.delete(chatId);
    }
  }

  async function deleteUserTopic(chatId) {
    const r = await env.D1.prepare('SELECT topic_id FROM chat_topic_mappings WHERE chat_id = ?').bind(chatId).first();
    if (!r || !r.topic_id) return false;
    try {
      await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/deleteForumTopic`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: GROUP_ID, message_thread_id: parseInt(r.topic_id, 10) })
      });
      return true;
    } catch (e) {
      console.error('deleteUserTopic failed:', e);
      return false;
    }
  }

  async function refreshAdminPanelButtons(chatId, messageId, privateChatId) {
    const vEnabled = (await getSetting('verification_enabled', env.D1)) === 'true';
    const buttons = [
      [
        { text: '拉黑用户', callback_data: `block_${privateChatId}` },
        { text: '解除拉黑', callback_data: `unblock_${privateChatId}` }
      ],
      [
        { text: '查询用户信息', callback_data: `user_info_${privateChatId}` },
        { text: '查询黑名单', callback_data: `check_blocklist_${privateChatId}` }
      ],
      [
        { text: vEnabled ? '关闭验证码' : '开启验证码', callback_data: `toggle_verification_${privateChatId}` },
        { text: '🗑 删除用户', callback_data: `delete_user_${privateChatId}` }
      ],
      [
        { text: '➡️ 项目地址', url: 'https://github.com/oyz8/Minigram' }
      ]
    ];
    await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/editMessageReplyMarkup`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, message_id: messageId, reply_markup: { inline_keyboard: buttons } })
    });
  }

  async function sendAdminPanel(chatId, topicId, privateChatId, messageId) {
    const vEnabled = (await getSetting('verification_enabled', env.D1)) === 'true';
    const buttons = [
      [
        { text: '拉黑用户', callback_data: `block_${privateChatId}` },
        { text: '解除拉黑', callback_data: `unblock_${privateChatId}` }
      ],
      [
        { text: '查询用户信息', callback_data: `user_info_${privateChatId}` },
        { text: '查询黑名单', callback_data: `check_blocklist_${privateChatId}` }
      ],
      [
        { text: vEnabled ? '关闭验证码' : '开启验证码', callback_data: `toggle_verification_${privateChatId}` },
        { text: '🗑 删除用户', callback_data: `delete_user_${privateChatId}` }
      ],
      [
        { text: '➡️ 项目地址', url: 'https://github.com/oyz8/Minigram' }
      ]
    ];

    const sendPromise = fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId, message_thread_id: topicId,
        text: '管理员面板：请选择操作',
        reply_markup: { inline_keyboard: buttons }
      })
    });

    const delPromise = fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/deleteMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, message_id: messageId })
    }).catch(e => console.error('sendAdminPanel deleteMessage failed:', e));

    await Promise.all([sendPromise, delPromise]);
  }

  async function sendUserInfo(topicId, targetChatId) {
    const info = await env.D1.prepare(
      'SELECT is_blocked, is_verified, verified_expiry, code_expiry, is_first_verification, is_verifying FROM user_states WHERE chat_id = ?'
    ).bind(targetChatId).first();
    const topic = await env.D1.prepare(
      'SELECT topic_id FROM chat_topic_mappings WHERE chat_id = ?'
    ).bind(targetChatId).first();
    let tgLine = '（获取失败）';
    try {
      const ui = await getUserInfo(targetChatId);
      tgLine = `${ui.nickname}  @${ui.username}`;
    } catch (e) {
      console.error('sendUserInfo getUserInfo failed:', e);
    }
    const nowSec = Math.floor(Date.now() / 1000);
    let verifiedLine = '否';
    if (info && info.is_verified && info.verified_expiry) {
      if (info.verified_expiry > nowSec) {
        const left = info.verified_expiry - nowSec;
        const h = Math.floor(left / 3600);
        const m = Math.floor((left % 3600) / 60);
        verifiedLine = `是（剩余 ${h} 小时 ${m} 分）`;
      } else { verifiedLine = '已过期'; }
    }
    let codeLine = '无';
    if (info && info.code_expiry) {
      if (info.code_expiry > nowSec) codeLine = `有效（剩余 ${info.code_expiry - nowSec} 秒）`;
      else codeLine = '已过期';
    }
    const lines = [
      '👤 用户信息',
      '─────────────',
      `UserID：${targetChatId}`,
      `昵称：${tgLine}`,
      `拉黑：${info && info.is_blocked ? '✅ 是' : '否'}`,
      `已验证：${verifiedLine}`,
      `首次验证：${info && info.is_first_verification ? '是' : '否'}`,
      `验证流程中：${info && info.is_verifying ? '是' : '否'}`,
      `验证码：${codeLine}`,
      `话题：${topic && topic.topic_id ? `#${topic.topic_id}` : '无'}`
    ];
    await sendMessageToTopic(topicId, lines.join('\n'));
  }

  function rateEntry(chatId) {
    let e = rateMem.get(chatId);
    if (!e) {
      e = { count: 0, windowStart: 0, startCount: 0, startWindowStart: 0 };
      rateMem.set(chatId, e);
      if (rateMem.size > 5000) rateMem.clear();
    }
    return e;
  }

  function persistRate(chatId, e) {
    context.waitUntil(env.D1.prepare(
      'INSERT INTO message_rates (chat_id, message_count, window_start, start_count, start_window_start) VALUES (?, ?, ?, ?, ?) ' +
      'ON CONFLICT(chat_id) DO UPDATE SET message_count=excluded.message_count, window_start=excluded.window_start, start_count=excluded.start_count, start_window_start=excluded.start_window_start'
    ).bind(chatId, e.count, e.windowStart, e.startCount, e.startWindowStart).run().catch(() => {}));
  }

  // In-memory hot path (was 2 D1 round-trips per message, and the two
  // counters shared one cache slot with different shapes). D1 is only a
  // throttled write-behind; the limit is a soft anti-spam guard.
  async function checkStartCommandRate(chatId) {
    const now = Date.now();
    const e = rateEntry(chatId);
    if (now - e.startWindowStart > 5 * 60 * 1000) { e.startCount = 1; e.startWindowStart = now; }
    else { e.startCount += 1; }
    if (e.startCount === 1) persistRate(chatId, e);
    return e.startCount > 1;
  }

  async function checkMessageRate(chatId) {
    const now = Date.now();
    const e = rateEntry(chatId);
    if (now - e.windowStart > 60 * 1000) { e.count = 1; e.windowStart = now; }
    else { e.count += 1; }
    if (e.count === 1 || e.count % 10 === 0) persistRate(chatId, e);
    return e.count > MAX_MESSAGES_PER_MINUTE;
  }

  async function getSetting(key, d1) {
    if (key === 'verification_enabled') {
      const cached = settingsCache.get(key);
      const at = settingsCacheAt.get(key) || 0;
      if (cached !== null && cached !== undefined && Date.now() - at < SETTINGS_TTL_MS) {
        return cached ? 'true' : 'false';
      }
    }
    const r = await d1.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
    const val = r ? r.value : null;
    if (key === 'verification_enabled') {
      settingsCache.set(key, val === 'true');
      settingsCacheAt.set(key, Date.now());
    }
    return val;
  }

  async function setSetting(key, value) {
    await env.D1.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').bind(key, value).run();
    if (key === 'verification_enabled') {
      settingsCache.set('verification_enabled', value === 'true');
      settingsCacheAt.set('verification_enabled', Date.now());
      if (value === 'false') {
        const nowSec = Math.floor(Date.now() / 1000);
        const expiry = nowSec + 3600 * 24 * 7;
        await env.D1.prepare('UPDATE user_states SET is_verified=?, verified_expiry=?, is_verifying=FALSE WHERE is_blocked=FALSE').bind(true, expiry).run();
      }
    }
  }

  async function onCallbackQuery(cb) {
    if (!cb.message) return;
    const chatId = cb.message.chat.id.toString();
    const topicId = cb.message.message_thread_id;
    const data = cb.data || '';
    const messageId = cb.message.message_id;

    let action, privateChatId;
    if (data.startsWith('toggle_verification_')) {
      action = 'toggle_verification'; privateChatId = data.slice('toggle_verification_'.length);
    } else if (data.startsWith('check_blocklist_')) {
      action = 'check_blocklist'; privateChatId = data.slice('check_blocklist_'.length);
    } else if (data.startsWith('delete_user_')) {
      action = 'delete_user'; privateChatId = data.slice('delete_user_'.length);
    } else if (data.startsWith('user_info_')) {
      action = 'user_info'; privateChatId = data.slice('user_info_'.length);
    } else if (data.startsWith('block_')) {
      action = 'block'; privateChatId = data.slice('block_'.length);
    } else if (data.startsWith('unblock_')) {
      action = 'unblock'; privateChatId = data.slice('unblock_'.length);
    } else { action = data; privateChatId = ''; }

    const senderId = cb.from.id.toString();
    // Answer immediately so the client spinner stops; work continues after.
    context.waitUntil(fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/answerCallbackQuery`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ callback_query_id: cb.id })
    }).catch(e => console.error('answerCallbackQuery failed:', e)));
    const isAdmin = await checkIfAdmin(senderId);
    if (!isAdmin) {
      await sendMessageToTopic(topicId, '只有管理员可以使用此功能。');
      return;
    }

    let skipPanelRefresh = false;

    try {
      if (action === 'block') {
        await env.D1.prepare(
          'INSERT INTO user_states (chat_id, is_blocked) VALUES (?, TRUE) ' +
          'ON CONFLICT(chat_id) DO UPDATE SET is_blocked = TRUE'
        ).bind(privateChatId).run();
        await sendMessageToTopic(topicId, `用户 ${privateChatId} 已被拉黑。`);
      } else if (action === 'unblock') {
        await env.D1.prepare(
          'INSERT INTO user_states (chat_id, is_blocked, is_first_verification) VALUES (?, FALSE, TRUE) ' +
          'ON CONFLICT(chat_id) DO UPDATE SET is_blocked = FALSE, is_first_verification = TRUE'
        ).bind(privateChatId).run();
        await sendMessageToTopic(topicId, `用户 ${privateChatId} 已解除拉黑。`);
      } else if (action === 'toggle_verification') {
        const cur = (await getSetting('verification_enabled', env.D1)) === 'true';
        const next = !cur;
        await setSetting('verification_enabled', next.toString());
        await sendMessageToTopic(topicId, `验证码功能已${next ? '开启' : '关闭'}。`);
      } else if (action === 'check_blocklist') {
        const rows = await env.D1.prepare('SELECT chat_id FROM user_states WHERE is_blocked = TRUE').all();
        const all = rows.results || [];
        const list = all.length > 0
          ? all.slice(0, MAX_BLOCKLIST_LINES).map(r => r.chat_id).join('\n') +
            (all.length > MAX_BLOCKLIST_LINES ? `\n…共 ${all.length} 人` : '')
          : '当前没有被拉黑的用户。';
        await sendMessageToTopic(topicId, `黑名单列表：\n${list}`);
      } else if (action === 'user_info') {
        await sendUserInfo(topicId, privateChatId);
      } else if (action === 'delete_user') {
        const userTopic = await env.D1.prepare(
          'SELECT topic_id FROM chat_topic_mappings WHERE chat_id = ?'
        ).bind(privateChatId).first();
        const isCurrentTopic = userTopic && String(userTopic.topic_id) === String(topicId);
        if (isCurrentTopic) skipPanelRefresh = true;

        const topicDeleted = await deleteUserTopic(privateChatId);
        await env.D1.batch([
          env.D1.prepare('DELETE FROM user_states WHERE chat_id = ?').bind(privateChatId),
          env.D1.prepare('DELETE FROM message_rates WHERE chat_id = ?').bind(privateChatId),
          env.D1.prepare('DELETE FROM chat_topic_mappings WHERE chat_id = ?').bind(privateChatId),
          env.D1.prepare('DELETE FROM message_mappings WHERE chat_id = ?').bind(privateChatId)
        ]);
        topicIdCache.delete(privateChatId);
        if (userTopic && userTopic.topic_id) topicToChatCache.delete(String(userTopic.topic_id));
        userInfoCache.delete(privateChatId);

        if (!isCurrentTopic) {
          await sendMessageToTopic(topicId,
            topicDeleted ? `用户 ${privateChatId} 及其话题已删除。` : `用户 ${privateChatId} 的数据已删除（话题不存在或已删除）。`);
        }
      }
    } catch (e) {
      console.error('onCallbackQuery action error:', e);
    }

    if (action === 'user_info' || skipPanelRefresh) return;
    // Only the verification toggle changes the panel buttons. Refresh in
    // place with one editMessageReplyMarkup instead of send+delete.
    if (action !== 'toggle_verification') return;
    try {
      await refreshAdminPanelButtons(chatId, messageId, privateChatId);
    } catch (e) {
      console.error('refreshAdminPanelButtons failed:', e);
    }
  }

  async function checkIfAdmin(userId) {
    const cacheKey = String(userId);
    const cached = adminCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) return cached.isAdmin;

    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/getChatMember`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: GROUP_ID, user_id: userId })
    });
    const d = await r.json();
    const isAdmin = d.ok && (d.result.status === 'administrator' || d.result.status === 'creator');
    adminCache.set(cacheKey, { isAdmin, expiresAt: Date.now() + 5 * 60 * 1000 });
    return isAdmin;
  }

  async function getUserInfo(chatId, fromUser) {
    let info = userInfoCache.get(chatId);
    if (info !== undefined) return info;
    // Telegram already sends the sender profile in message.from: use it and
    // skip a getChat API round-trip on the hot path.
    if (fromUser && fromUser.id) {
      const nickname = fromUser.first_name
        ? `${fromUser.first_name}${fromUser.last_name ? ` ${fromUser.last_name}` : ''}`.trim()
        : (fromUser.username || `User_${chatId}`);
      info = { id: fromUser.id, username: fromUser.username || `User_${chatId}`, nickname };
      userInfoCache.set(chatId, info);
      return info;
    }
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/getChat`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId })
    });
    const d = await r.json();
    if (!d.ok) {
      info = { id: chatId, username: `User_${chatId}`, nickname: `User_${chatId}` };
    } else {
      const res = d.result;
      const nickname = res.first_name
        ? `${res.first_name}${res.last_name ? ` ${res.last_name}` : ''}`.trim()
        : res.username || `User_${chatId}`;
      info = { id: res.id || chatId, username: res.username || `User_${chatId}`, nickname };
    }
    userInfoCache.set(chatId, info);
    return info;
  }

  async function getExistingTopicId(chatId) {
    const tid = topicIdCache.get(chatId);
    if (tid !== undefined) return tid;
    const r = await env.D1.prepare('SELECT topic_id FROM chat_topic_mappings WHERE chat_id = ?').bind(chatId).first();
    const value = (r && r.topic_id) ? String(r.topic_id) : null;
    if (value) { topicIdCache.set(chatId, value); topicToChatCache.set(value, chatId); }
    return value;
  }

  async function createForumTopic(nickname, userName, userId) {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/createForumTopic`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: GROUP_ID, name: nickname })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to create forum topic: ${d.description}`);
    const topicId = String(d.result.message_thread_id);

    const now = new Date();
    const ts = now.toISOString().replace('T', ' ').substring(0, 19);

    const pinned =
      `昵称: ${nickname}\n` +
      `用户名: @${userName}\n` +
      `UserID: ${userId}\n` +
      `发起时间: ${ts}\n\n` +
      `─────────────\n` +
      `管理员命令\n` +
      `• /admin      打开管理面板\n` +
      `• /del          回复某条消息后发送，删除该消息`;

    const mr = await sendMessageToTopic(topicId, pinned);
    try {
      await pinMessage(topicId, mr.result.message_id);
    } catch (e) {
      console.error('pinMessage failed (non-fatal):', e);
    }
    return topicId;
  }

  async function saveTopicId(chatId, topicId) {
    await env.D1.prepare('INSERT OR REPLACE INTO chat_topic_mappings (chat_id, topic_id) VALUES (?, ?)')
      .bind(chatId, String(topicId)).run();
    topicIdCache.set(chatId, String(topicId));
    topicToChatCache.set(String(topicId), chatId);
  }

  async function getPrivateChatId(topicId) {
    const tidStr = String(topicId);

    const hit = topicToChatCache.get(tidStr);
    if (hit) return hit;

    const r = await env.D1.prepare(
      'SELECT chat_id FROM chat_topic_mappings WHERE topic_id = ?'
    ).bind(tidStr).first();

    if (r && r.chat_id) {
      topicIdCache.set(r.chat_id, tidStr);
      topicToChatCache.set(tidStr, r.chat_id);
      return r.chat_id;
    }
    return null;
  }

  async function sendMessageToTopic(topicId, text, recordChatId, recordPrivateMsgId) {
    if (!text || !text.trim()) throw new Error('Message text is empty');
    const safeText = clampText(text);
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: GROUP_ID, text: safeText, message_thread_id: topicId })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to send to topic: ${d.description}`);
    if (recordChatId && recordPrivateMsgId && d.result && d.result.message_id) {
      context.waitUntil(saveMessageMapping(recordChatId, recordPrivateMsgId, topicId, d.result.message_id));
    }
    return d;
  }

  async function copyMessageToTopic(topicId, message, chatId) {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/copyMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: GROUP_ID,
        from_chat_id: message.chat.id,
        message_id: message.message_id,
        message_thread_id: topicId,
        disable_notification: true
      })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to copy: ${d.description}`);
    if (chatId && d.result && d.result.message_id) {
      context.waitUntil(saveMessageMapping(chatId, message.message_id, topicId, d.result.message_id));
    }
  }

  async function pinMessage(topicId, messageId) {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/pinChatMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: GROUP_ID, message_id: messageId, message_thread_id: topicId })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to pin: ${d.description}`);
  }

  async function forwardMessageToPrivateChat(privateChatId, message) {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/copyMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: privateChatId,
        from_chat_id: message.chat.id,
        message_id: message.message_id,
        disable_notification: true
      })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to forward: ${d.description}`);
    if (d.result && d.result.message_id && message.message_thread_id) {
      context.waitUntil(saveMessageMapping(privateChatId, d.result.message_id, message.message_thread_id, message.message_id));
    }
  }

  async function saveMessageMapping(chatId, privateMessageId, topicId, groupMessageId) {
    try {
      await env.D1.prepare(
        'INSERT OR REPLACE INTO message_mappings (chat_id, private_message_id, topic_id, group_message_id, created_at) VALUES (?, ?, ?, ?, ?)'
      ).bind(chatId, privateMessageId, topicId, groupMessageId, Math.floor(Date.now() / 1000)).run();
    } catch (e) {
      console.error('saveMessageMapping failed:', e);
    }
  }

  async function sendMessageToUser(chatId, text) {
    const r = await fetchWithRetry(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text })
    });
    const d = await r.json();
    if (!d.ok) throw new Error(`Failed to send to user: ${d.description}`);
  }

  // Retry only transient failures (network, 429, 5xx). 4xx responses are
  // returned to the caller so it can read Telegram's {ok:false,description}
  // instead of paying an 800ms backoff + duplicate request for a permanent error.
  async function fetchWithRetry(url, options, retries = 2, backoff = 300) {
    let lastErr = null;
    for (let i = 0; i < retries; i++) {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 4000);
      try {
        const response = await fetch(url, { ...options, signal: controller.signal });
        clearTimeout(timeoutId);
        if (response.status === 429 && i < retries - 1) {
          let waitSec = parseInt(response.headers.get('Retry-After') || '', 10);
          if (!Number.isFinite(waitSec)) {
            try {
              const j = await response.clone().json();
              waitSec = j && j.parameters && j.parameters.retry_after ? j.parameters.retry_after : 3;
            } catch (_) { waitSec = 3; }
          }
          await new Promise(r => setTimeout(r, Math.min(waitSec * 1000, 5000)));
          continue;
        }
        if (response.status >= 500 && i < retries - 1) {
          await new Promise(r => setTimeout(r, backoff * Math.pow(2, i) + Math.random() * 100));
          continue;
        }
        return response;
      } catch (e) {
        clearTimeout(timeoutId);
        lastErr = e;
        if (i < retries - 1) {
          await new Promise(r => setTimeout(r, backoff * Math.pow(2, i) + Math.random() * 100));
        }
      }
    }
    throw lastErr || new Error(`Failed to fetch after ${retries} retries`);
  }

  async function registerWebhook(req, env) {
    if (!SHARED_SECRET) {
      return new Response('SHARED_SECRET not configured', { status: 500 });
    }
    if (!SHARED_SECRET_PATTERN.test(SHARED_SECRET)) {
      return new Response('SHARED_SECRET must match [A-Za-z0-9_-]{1,256}', { status: 400 });
    }
    const origin = getOrigin(req, env);
    const webhookUrl = `${origin}/webhook`;
    const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/setWebhook`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: webhookUrl, secret_token: SHARED_SECRET })
    }).then(x => x.json());
    return new Response(r.ok ? 'Webhook set successfully' : JSON.stringify(r, null, 2));
  }

  async function unRegisterWebhook() {
    const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/setWebhook`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: '' })
    }).then(x => x.json());
    return new Response(r.ok ? 'Webhook removed' : JSON.stringify(r, null, 2));
  }
}
