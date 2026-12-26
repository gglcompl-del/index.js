// language: JavaScript, file: index.js, runtime: Node.js v20+, ESM
import express from 'express';
import cors from 'cors';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import nodemailer from 'nodemailer';

const PORT = Number(process.env.PORT || 25571);
const API_BASE = process.env.NF_API_BASE || 'https://app.kyzznekoo.my.id';
const API_PATH = process.env.NF_API_PATH || '/api/tools/netflix-token';
const API_KEY = process.env.NF_API_KEY || 'sk_xof_25bec5905e964357e27a8c691fddcdd7';
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36';

/* ===== ADMIN TUNGGAL ===== */
const ADMIN_USER = String(process.env.ADMIN_USER || 'zyyy').toLowerCase();
const ADMIN_PASS = String(process.env.ADMIN_PASS || 'Dhafa1234@');
const ADMIN_TOKEN = String(process.env.ADMIN_TOKEN || ('adm_' + crypto.randomBytes(16).toString('hex')));
const RESERVED_NAMES = new Set([ADMIN_USER, 'owner', 'admin', 'administrator', 'root', 'system', 'support', 'moderator']);

/* ===== TURNSTILE ===== */
const TURNSTILE_SECRET = String(process.env.TURNSTILE_SECRET || '0x4AAAAAAHCVdcIsIYEUfDcKGAHV3cGNRiw');
const TURNSTILE_HOSTNAMES = new Set(
  String(process.env.TURNSTILE_HOSTNAMES || 'ap.netflixplan.us.ci,netflixplan.us.ci,www.netflixplan.us.ci,index-js-h8ty.onrender.com')
    .split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
);

/* ===== GOOGLE OAUTH + GMAIL OTP ===== */
const FRONTEND_URL = String(process.env.FRONTEND_URL || 'https://ap.netflixplan.us.ci').replace(/\/+$/, '');
const GOOGLE_CLIENT_ID = String(process.env.GOOGLE_CLIENT_ID || '319047748970-gcmclfvqb0k7bjulm5ed5edcqubi683c.apps.googleusercontent.com');
const GOOGLE_CLIENT_SECRET = String(process.env.GOOGLE_CLIENT_SECRET || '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');
const GOOGLE_REDIRECT_URI = String(process.env.GOOGLE_REDIRECT_URI || 'https://index-js-h8ty.onrender.com/auth/google/callback');
const GMAIL_USER_CLEAN = String(process.env.GMAIL_USER || 'sendiriasik147@gmail.com').trim();
const GMAIL_APP_PASSWORD_CLEAN = String(process.env.GMAIL_APP_PASSWORD || 'hqlqwplwudpwvtjp').replace(/\s+/g, '').trim();
const GOOGLE_ENABLED = !!(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET);
const MAIL_ENABLED = !!(GMAIL_USER_CLEAN && GMAIL_APP_PASSWORD_CLEAN);

/* ===== CONFIG ===== */
const PLANS = ['basic', 'standard', 'premium'];
const MAX_TOKENS = 1; // FIX: user biasa 1 token per generate
const MAX_ACCOUNTS_PER_IP = 2;
const MAX_ACCOUNTS_PER_DEVICE = 4;
const GENERATE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000;
const CHAT_COOLDOWN_MS = 10 * 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const OTP_TTL_MS = 10 * 60 * 1000;

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || [
  'https://ap.netflixplan.us.ci',
  'https://netflixplan.us.ci',
  'https://www.netflixplan.us.ci',
  'https://misty-recipe-ca6e.sendiriasik147.workers.dev',
  'http://localhost:3000',
  'http://localhost:25571',
  'http://127.0.0.1:5500',
].join(',')).split(',').map(s => s.trim()).filter(Boolean);

const ALLOWED_ORIGIN_PATTERNS = [/\.pages\.dev$/, /\.workers\.dev$/];
const BACKEND_HOSTS = new Set([
  'index-js-h8ty.onrender.com',
  ...(() => { try { return [new URL(API_BASE).hostname]; } catch { return []; } })(),
]);

const DB_FILE = process.env.DB_FILE || path.resolve('./db.json');
const app = express();
app.set('trust proxy', true);
app.disable('x-powered-by');
app.use(express.json({ limit: '24kb' }));

/* ===== MAILER ===== */
let mailer = null;
if (MAIL_ENABLED) {
  mailer = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: GMAIL_USER_CLEAN, pass: GMAIL_APP_PASSWORD_CLEAN },
    connectionTimeout: 15000,
    greetingTimeout: 15000,
    socketTimeout: 20000,
    tls: { rejectUnauthorized: false },
  });
  mailer.verify().then(
    () => console.log('✅ Gmail SMTP ready'),
    (e) => console.log('❌ Gmail SMTP verify fail:', e.message),
  );
}

/* ===== HELPER ===== */
function getClientIp(req) {
  const cf = req.headers['cf-connecting-ip'];
  if (cf) return String(cf).trim();
  const xff = req.headers['x-forwarded-for'];
  let ip = xff ? String(xff).split(',')[0].trim() : (req.ip || req.socket.remoteAddress || '');
  return (ip.replace(/^::ffff:/, '') || 'unknown');
}
function detectProxy(req) {
  const headers = req.headers;
  const flags = [];
  if (headers['via']) flags.push('via');
  if (headers['forwarded']) flags.push('forwarded');
  if (headers['x-proxy-id'] || headers['proxy-connection']) flags.push('proxy-header');
  if (headers['cf-connecting-ip'] && String(headers['x-forwarded-for'] || '').split(',').length > 2) flags.push('multi-xff');
  return flags.join(', ') || '';
}
function parseUa(ua) {
  const s = String(ua || '');
  let model = 'Unknown';
  let os = 'Unknown';
  let browser = 'Unknown';
  if (/Android/i.test(s)) {
    os = 'Android';
    const m = s.match(/Android\s+([\d.]+)/i); if (m) os += ' ' + m[1];
    const dm = s.match(/;\s*([^;)]+)\s*Build\//i); if (dm) model = dm[1].trim();
    else {
      const dm2 = s.match(/\(([^)]+)\)/);
      if (dm2) model = dm2[1].split(';').slice(-1)[0].trim();
    }
  } else if (/iPhone|iPad|iPod/i.test(s)) {
    os = /iPad/i.test(s) ? 'iPadOS' : 'iOS';
    const m = s.match(/OS\s+([\d_]+)/i); if (m) os += ' ' + m[1].replace(/_/g, '.');
    model = /iPad/i.test(s) ? 'iPad' : (/iPod/i.test(s) ? 'iPod' : 'iPhone');
  } else if (/Windows/i.test(s)) {
    os = 'Windows';
    if (/Windows NT 10\.0/i.test(s)) os = 'Windows 10/11';
    else if (/Windows NT 6\.3/i.test(s)) os = 'Windows 8.1';
    else if (/Windows NT 6\.1/i.test(s)) os = 'Windows 7';
  } else if (/Mac OS X/i.test(s)) {
    os = 'macOS';
    const m = s.match(/Mac OS X ([\d_]+)/i); if (m) os += ' ' + m[1].replace(/_/g, '.');
  } else if (/Linux/i.test(s)) os = 'Linux';
  if (/Edg\//i.test(s)) browser = 'Edge';
  else if (/Chrome\//i.test(s) && !/Chromium/i.test(s)) browser = 'Chrome';
  else if (/Firefox\//i.test(s)) browser = 'Firefox';
  else if (/Safari\//i.test(s) && !/Chrome/i.test(s)) browser = 'Safari';
  return { model, os, browser };
}

/* ===== TURNSTILE ===== */
async function verifyTurnstile(req, token, expectedAction) {
  if (typeof token !== 'string' || token.length === 0 || token.length > 2048) {
    return { ok: false, error: 'Verifikasi captcha wajib.' };
  }
  if (!TURNSTILE_SECRET) return { ok: true };
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      signal: AbortSignal.timeout(10_000),
      body: new URLSearchParams({ secret: TURNSTILE_SECRET, response: token, remoteip: getClientIp(req) }),
    });
    if (!r.ok) return { ok: false, error: 'Verifikasi captcha gagal.' };
    const result = await r.json();
    if (!result.success) return { ok: false, error: 'Verifikasi captcha gagal.' };
    if (expectedAction && result.action && result.action !== expectedAction) return { ok: false, error: 'Verifikasi captcha gagal.' };
    const host = String(result.hostname || '').toLowerCase();
    const isLocal = host === 'localhost' || host === '127.0.0.1';
    if (!isLocal && !TURNSTILE_HOSTNAMES.has(host)) return { ok: false, error: 'Verifikasi captcha gagal.' };
    return { ok: true };
  } catch {
    return { ok: false, error: 'Verifikasi captcha error.' };
  }
}

/* ===== ANTI-DDOS / ANTI-BOT ===== */
const WINDOW_MS = 60 * 1000;
const hits = new Map();
const blocked = new Map();
const offenders = [];
const BLOCK_STEPS = [15 * 60 * 1000, 60 * 60 * 1000, 6 * 60 * 60 * 1000, 24 * 60 * 60 * 1000, 7 * 24 * 60 * 60 * 1000];

function recordOffense(ip, reason) {
  offenders.push({ ts: Date.now(), ip, reason });
  if (offenders.length > 2000) offenders.shift();
  console.log(`[OFFENSE] ${ip} → ${reason}`);
}
function blockIp(ip, reason, immediateLevel = null) {
  const prev = blocked.get(ip);
  const level = immediateLevel !== null ? immediateLevel : (prev ? Math.min((prev.level || 0) + 1, BLOCK_STEPS.length - 1) : 0);
  const until = Date.now() + BLOCK_STEPS[level];
  blocked.set(ip, { until, level, reason });
  recordOffense(ip, `BLOCK L${level}: ${reason}`);
}
function isBlocked(ip) {
  const b = blocked.get(ip);
  if (!b) return false;
  if (Date.now() >= b.until) { blocked.delete(ip); return false; }
  return true;
}
function globalGuard(req, res, next) {
  const ip = getClientIp(req);
  if (isBlocked(ip)) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
  const now = Date.now();
  let arr = hits.get(ip) || [];
  arr = arr.filter((t) => now - t < WINDOW_MS);
  arr.push(now);
  hits.set(ip, arr);
  if (hits.size > 10000) for (const [k, v] of hits) if (v.every((t) => now - t > WINDOW_MS)) hits.delete(k);
  if (arr.length > 120) {
    blockIp(ip, 'global rate limit (>120 req/min)');
    return res.status(429).json({ ok: false, error: 'Terlalu banyak request.' });
  }
  next();
}
function makeLimiter(max, windowMs, blockOnExceed = true) {
  const store = new Map();
  return function limiter(req, res, next) {
    const ip = getClientIp(req);
    if (isBlocked(ip)) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
    const now = Date.now();
    let arr = store.get(ip) || [];
    arr = arr.filter((t) => now - t < windowMs);
    arr.push(now);
    store.set(ip, arr);
    if (store.size > 10000) for (const [k, v] of store) if (v.every((t) => now - t > windowMs)) store.delete(k);
    if (arr.length > max) {
      if (blockOnExceed) blockIp(ip, `rate limit ${req.method} ${req.path}`);
      return res.status(429).json({ ok: false, error: 'Terlalu banyak request.' });
    }
    next();
  };
}

/* ===== CORS + ORIGIN LOCK ===== */
app.use((req, res, next) => {
  const origin = String(req.headers.origin || '');
  const referer = String(req.headers.referer || '');
  const p = req.path.toLowerCase();
  const isApi = p.startsWith('/api') || p.startsWith('/admin') || p.startsWith('/auth') || p.startsWith('/history') || p.startsWith('/chat') || p === '/me';
  const isOauthFlow = p === '/auth/google' || p === '/auth/google/callback' || p === '/auth/otp/verify' || p === '/auth/otp/request';

  if (req.method === 'OPTIONS') {
    if (isOriginAllowed(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,x-admin-token');
      res.setHeader('Access-Control-Max-Age', '600');
      return res.status(204).end();
    }
    return res.status(403).end();
  }

  if (origin && isOriginAllowed(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  } else if (origin && origin !== 'null' && !isOriginAllowed(origin) && isApi && !isOauthFlow) {
    blockIp(getClientIp(req), `bad origin: ${origin}`);
    return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
  }

  if (isApi && referer && !isOauthFlow) {
    try {
      const refHost = new URL(referer).hostname.toLowerCase();
      const ok = isBackendHost(refHost) || ALLOWED_ORIGINS.some(o => { try { return new URL(o).hostname.toLowerCase() === refHost; } catch { return false; } }) || ALLOWED_ORIGIN_PATTERNS.some(rx => rx.test(refHost));
      if (!ok) { blockIp(getClientIp(req), `bad referer: ${referer}`); return res.status(403).json({ ok: false, error: 'Akses ditolak.' }); }
    } catch {}
  }
  next();
});

/* ===== ANTI-SCRAPER ===== */
const HONEYPOT_PATHS = [
  '/api/key', '/apikey', '/api-key', '/api/keys', '/key', '/keys',
  '/.env', '/env', '/config', '/config.json', '/.git', '/.git/config',
  '/source', '/src', '/backend', '/server.js', '/index.js',
  '/admin/token', '/admin/key', '/api/admin', '/api/source',
  '/api/tools/netflix-token', '/nf-api-key', '/internal',
  '/api/internal', '/api/config', '/api/env', '/backup',
  '/db.json', '/database.json', '/dump', '/export',
  '/api/export', '/api/debug', '/debug', '/metrics', '/status',
];
const SUSPICIOUS_UA = /curl|wget|python|scrapy|bot|spider|headless|phantom|selenium|axios|postman|insomnia|go-http|java\/|libwww|httpclient|okhttp|node-fetch|undici|httpx|aiohttp|fetch\/|requests/i;

app.use((req, res, next) => {
  const ip = getClientIp(req);
  const p = req.path.toLowerCase();
  const ua = String(req.headers['user-agent'] || '');
  const uaLower = ua.toLowerCase();
  const method = req.method;

  if (HONEYPOT_PATHS.some((h) => p === h || p.startsWith(h + '/'))) {
    blockIp(ip, `honeypot ${p}`, BLOCK_STEPS.length - 1);
    return res.status(403).json({ ok: false, error: 'Ditolak.' });
  }
  if (p.includes('..') || p.includes('%2e%2e') || p.includes('%00') || p.includes('\0')) {
    blockIp(ip, `path traversal ${p}`, 2);
    return res.status(400).json({ ok: false, error: 'Bad request.' });
  }

  const isSensitive = p.startsWith('/api/') || p.startsWith('/admin') || p.startsWith('/auth') || p === '/me' || p === '/history' || p.startsWith('/chat');
  const isPublicAuth = p === '/auth/google' || p === '/auth/google/callback' || p === '/auth/otp/verify';

  if (isSensitive && !isPublicAuth) {
    if (!ua || uaLower.length < 10) { blockIp(ip, 'missing/short UA', 1); return res.status(403).json({ ok: false, error: 'Ditolak.' }); }
    if (SUSPICIOUS_UA.test(ua)) { blockIp(ip, `scraper UA: ${ua.slice(0, 40)}`, 1); return res.status(403).json({ ok: false, error: 'Ditolak.' }); }
    if (!req.headers['accept-language']) { blockIp(ip, 'missing accept-language', 0); return res.status(403).json({ ok: false, error: 'Ditolak.' }); }
  }

  const host = String(req.headers.host || '').toLowerCase();
  const viaCF = !!req.headers['cf-connecting-ip'];
  if (isSensitive && !isPublicAuth && host.endsWith('.onrender.com') && !viaCF) {
    blockIp(ip, `direct origin access ${host}`, 2);
    return res.status(403).json({ ok: false, error: 'Ditolak.' });
  }

  if (isSensitive && !isPublicAuth && !['GET', 'POST', 'OPTIONS'].includes(method)) {
    blockIp(ip, `weird method ${method}`, 1);
    return res.status(405).json({ ok: false, error: 'Method not allowed.' });
  }
  next();
});

/* ===== DB ===== */
function loadDb() {
  try { if (fs.existsSync(DB_FILE)) return JSON.parse(fs.readFileSync(DB_FILE, 'utf-8')); } catch {}
  return { users: [], sessions: {}, chat: [], history: [], otps: {}, oauthStates: {} };
}
let db = loadDb();
if (!Array.isArray(db.users)) db.users = [];
if (!db.sessions || typeof db.sessions !== 'object') db.sessions = {};
if (!Array.isArray(db.chat)) db.chat = [];
if (!Array.isArray(db.history)) db.history = [];
if (!db.otps || typeof db.otps !== 'object') db.otps = {};
if (!db.oauthStates || typeof db.oauthStates !== 'object') db.oauthStates = {};

function saveDb() {
  try { const tmp = DB_FILE + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(db, null, 2)); fs.renameSync(tmp, DB_FILE); } catch (e) { console.log('DB save fail:', e.message); }
}

/* ===== PASSWORD ===== */
function hashPassLegacy(p) { return crypto.createHash('sha256').update(String(p) + '::netflixpool').digest('hex'); }
function hashPassStrong(p, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(p), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}
function verifyPass(p, stored) {
  if (!stored) return false;
  if (stored.startsWith('scrypt$')) {
    const [, salt, hash] = stored.split('$');
    const derived = crypto.scryptSync(String(p), salt, 32).toString('hex');
    try { return crypto.timingSafeEqual(Buffer.from(derived, 'hex'), Buffer.from(hash, 'hex')); } catch { return false; }
  }
  return stored === hashPassLegacy(p);
}

/* ===== USER DEFAULT & MIGRASI ===== */
function ensureUserShape(u) {
  let changed = false;
  if (typeof u.allowedPlans === 'undefined' || !Array.isArray(u.allowedPlans)) {
    u.allowedPlans = u.isAdmin ? ['basic', 'standard', 'premium'] : ['basic'];
    changed = true;
  }
  if (typeof u.plan !== 'string' || !u.plan) {
    u.plan = u.isAdmin ? 'all' : 'basic';
    changed = true;
  }
  if (typeof u.regAt !== 'number') { u.regAt = u.createdAt || Date.now(); changed = true; }
  if (typeof u.regIp !== 'string') { u.regIp = ''; changed = true; }
  if (typeof u.regProxy !== 'string') { u.regProxy = ''; changed = true; }
  if (!u.regUa || typeof u.regUa !== 'object') {
    u.regUa = parseUa(u.regUaRaw || '');
    changed = true;
  }
  if (typeof u.deleted !== 'boolean') { u.deleted = false; changed = true; }
  if (!Array.isArray(u.activity)) { u.activity = []; changed = true; }
  return changed;
}
function ensureAdmin() {
  let changed = false;
  for (const u of db.users) {
    if (ensureUserShape(u)) changed = true;
    if (u.username !== ADMIN_USER && u.isAdmin) { u.isAdmin = false; changed = true; }
    if (u.username === ADMIN_USER && !u.isAdmin) { u.isAdmin = true; changed = true; }
  }
  let admin = db.users.find((u) => u.username === ADMIN_USER);
  if (!admin) {
    admin = {
      username: ADMIN_USER, pass: hashPassStrong(ADMIN_PASS), createdAt: Date.now(), regAt: Date.now(),
      regIp: 'server', regProxy: '', regUa: { model: 'Server', os: 'Server', browser: 'Server' }, regDevice: 'server',
      banUntil: 0, lastGenerateAt: 0, generateCount: 0, isAdmin: true,
      email: null, emailVerified: false, googleSub: null,
      plan: 'all', allowedPlans: ['basic', 'standard', 'premium'], activity: [], deleted: false,
    };
    db.users.push(admin); changed = true;
  } else {
    if (!admin.pass?.startsWith('scrypt$') || !verifyPass(ADMIN_PASS, admin.pass)) { admin.pass = hashPassStrong(ADMIN_PASS); changed = true; }
    admin.isAdmin = true; admin.banUntil = 0;
    admin.plan = 'all'; admin.allowedPlans = ['basic', 'standard', 'premium']; admin.deleted = false;
  }
  if (changed) saveDb();
}
ensureAdmin();

function deviceFingerprint(req) {
  const ua = String(req.headers['user-agent'] || '');
  const lang = String(req.headers['accept-language'] || '');
  const enc = String(req.headers['sec-ch-ua'] || '');
  const plat = String(req.headers['sec-ch-ua-platform'] || '');
  return crypto.createHash('sha1').update([ua, lang, enc, plat].join('|')).digest('hex');
}

/* ===== ACTIVITY LOG ===== */
function logActivity(user, action, detail = '') {
  if (!user) return;
  if (!Array.isArray(user.activity)) user.activity = [];
  user.activity.push({ ts: Date.now(), action, detail: String(detail || '') });
  if (user.activity.length > 300) user.activity = user.activity.slice(-300);
  saveDb();
}

/* ===== SESSION ===== */
function createSession(username) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = { username, createdAt: Date.now(), expiresAt: Date.now() + SESSION_TTL_MS };
  return token;
}
function authUser(req) {
  const auth = String(req.headers.authorization || '');
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return null;
  const s = db.sessions[token];
  if (!s) return null;
  const username = typeof s === 'string' ? s : s.username;
  const expiresAt = typeof s === 'string' ? 0 : s.expiresAt;
  if (expiresAt && Date.now() > expiresAt) { delete db.sessions[token]; saveDb(); return null; }
  const user = db.users.find((u) => u.username === username && !u.deleted);
  if (!user) return null;
  return { user, token };
}
function isAdmin(req) {
  const t = String(req.headers['x-admin-token'] || '');
  if (t && t === ADMIN_TOKEN) return true;
  const auth = String(req.headers.authorization || '');
  if (auth === 'Bearer ' + ADMIN_TOKEN) return true;
  const au = authUser(req);
  if (au && au.user.username === ADMIN_USER && au.user.isAdmin) return true;
  return false;
}
function userBanned(user) {
  if (!user.banUntil) return false;
  if (Date.now() < user.banUntil) return true;
  user.banUntil = 0; saveDb(); return false;
}
function quotaInfo(user) {
  const now = Date.now();
  const nextAt = user.lastGenerateAt ? user.lastGenerateAt + GENERATE_COOLDOWN_MS : 0;
  const canGenerate = !user.lastGenerateAt || now >= nextAt;
  return { limit: 1, used: user.generateCount || 0, lastGenerateAt: user.lastGenerateAt || 0, nextAt: canGenerate ? 0 : nextAt, canGenerate, windowDays: 30 };
}

/* ===== UPSTREAM ===== */
function extractToken(url) {
  if (!url) return '';
  const m = String(url).match(/nftoken=([^&]+)/i);
  return m ? decodeURIComponent(m[1]) : '';
}
function normalizeOne(raw, plan) {
  const d = raw?.data || raw || {};
  const url = d?.url || d?.link?.pc || '';
  const token = d?.token || extractToken(url);
  return { plan: d?.pool?.plan || plan || 'unknown', quality: d?.quality || null, region: d?.region || d?.profile?.country || 'Unknown', url, token, expired: d?.expired || d?.expiry || null };
}
async function callOne(plan) {
  const url = `${API_BASE}${API_PATH}?plan=${encodeURIComponent(plan)}`;
  const res = await fetch(url, { method: 'GET', headers: { 'User-Agent': UA, 'Accept': 'application/json, text/plain, */*', 'X-apikey': API_KEY }, signal: AbortSignal.timeout(15000) });
  const text = await res.text();
  let parsed; try { parsed = JSON.parse(text); } catch { throw new Error('Upstream error'); }
  if (!res.ok || parsed?.status === false) throw new Error('Upstream error');
  return normalizeOne(parsed, plan);
}
async function fetchMany(plan, count) {
  const n = Math.max(1, Math.min(Number(count) || 1, MAX_TOKENS));
  const results = await Promise.all(Array.from({ length: n }, () => callOne(plan).catch(() => null)));
  const ok = [], seen = new Set();
  for (const r of results) { if (!r || !r.url) continue; const k = r.token || r.url; if (seen.has(k)) continue; seen.add(k); ok.push(r); }
  return ok;
}

/* ===== OTP LINK VIA EMAIL ===== */
async function sendOtpMail(email, verifyUrl) {
  if (!mailer) return { ok: false, error: 'Mail belum dikonfigurasi.' };
  try {
    const info = await mailer.sendMail({
      from: `"Netflix Stream" <${GMAIL_USER_CLEAN}>`,
      to: email,
      subject: 'Verifikasi akun — Netflix Stream',
      text: `Halo,\n\nKlik link berikut untuk verifikasi/login (berlaku 10 menit, sekali pakai):\n${verifyUrl}\n\nKalau bukan kamu yang minta, abaikan email ini.`,
      html: `<div style="font-family:Arial,sans-serif;font-size:14px;color:#111">
        <h2 style="margin:0 0 8px">Netflix Stream</h2>
        <p>Klik tombol di bawah untuk verifikasi/login. Link berlaku <b>10 menit</b> dan <b>sekali pakai</b>.</p>
        <p><a href="${verifyUrl}" target="_blank" rel="noopener" style="display:inline-block;background:#e50914;color:#fff;padding:12px 20px;text-decoration:none;font-weight:bold;border-radius:4px">Verifikasi Sekarang</a></p>
        <p style="font-size:12px;color:#555">Atau buka: <br>${verifyUrl}</p>
        <p style="font-size:12px;color:#555">Kalau bukan kamu yang minta, abaikan email ini.</p>
      </div>`,
    });
    console.log(`[mail sent] to=${email} id=${info.messageId}`);
    return { ok: true };
  } catch (e) {
    console.log('[mail error]', e.message, e.code || '');
    return { ok: false, error: e.message || 'Gagal kirim email verifikasi.' };
  }
}
function makeOtpToken(email, purpose) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + OTP_TTL_MS;
  db.otps[token] = { email: String(email).toLowerCase(), purpose, expiresAt, used: false, createdAt: Date.now() };
  for (const [k, v] of Object.entries(db.otps)) if (v.expiresAt < Date.now()) delete db.otps[k];
  saveDb();
  return token;
}

/* ===== GOOGLE OAUTH ===== */
function googleAuthUrl(state) {
  const u = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  u.searchParams.set('client_id', GOOGLE_CLIENT_ID);
  u.searchParams.set('redirect_uri', GOOGLE_REDIRECT_URI);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', 'openid email profile');
  u.searchParams.set('access_type', 'offline');
  u.searchParams.set('prompt', 'consent');
  u.searchParams.set('state', state);
  return u.toString();
}
async function exchangeGoogleCode(code) {
  const body = new URLSearchParams({ code, client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET, redirect_uri: GOOGLE_REDIRECT_URI, grant_type: 'authorization_code' });
  const res = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body, signal: AbortSignal.timeout(10000) });
  const j = await res.json();
  if (!res.ok || !j.access_token) throw new Error('Google token exchange gagal');
  return j.access_token;
}
async function fetchGoogleUser(accessToken) {
  const res = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', { headers: { Authorization: 'Bearer ' + accessToken }, signal: AbortSignal.timeout(10000) });
  const j = await res.json();
  if (!res.ok || !j.email) throw new Error('Google userinfo gagal');
  return j;
}

/* ===== ROUTES ===== */
app.get('/', (_req, res) => res.json({ ok: true }));
app.get('/health', (_req, res) => res.json({ ok: true, google: GOOGLE_ENABLED, mail: MAIL_ENABLED }));

app.get('/debug/mail-test', async (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ ok: false, error: 'khusus admin' });
  if (!mailer) return res.json({ ok: false, mail: false, error: 'Mailer belum aktif' });
  try {
    await mailer.verify();
    const info = await mailer.sendMail({ from: `"Netflix Stream" <${GMAIL_USER_CLEAN}>`, to: GMAIL_USER_CLEAN, subject: 'SMTP Test — Netflix Stream', text: 'SMTP berhasil 🎉' });
    res.json({ ok: true, messageId: info.messageId, accepted: info.accepted });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});

app.use(globalGuard);

const authLimiter = makeLimiter(10, 10 * 60 * 1000, true);
const tokenLimiter = makeLimiter(15, 60 * 1000, true);
const chatLimiter = makeLimiter(25, 60 * 1000, false);
const adminLimiter = makeLimiter(50, 60 * 1000, true);
const otpLimiter = makeLimiter(5, 10 * 60 * 1000, true);

/* ---------- REGISTER ---------- */
app.post('/auth/register', authLimiter, async (req, res) => {
  const { username, password, turnstileToken } = req.body || {};
  const ts = await verifyTurnstile(req, turnstileToken, 'register');
  if (!ts.ok) { recordOffense(getClientIp(req), 'turnstile fail register'); return res.status(403).json({ ok: false, error: ts.error }); }
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(uname)) return res.status(400).json({ ok: false, error: 'username 3-20 huruf/angka/_' });
  if (String(password).length < 4) return res.status(400).json({ ok: false, error: 'password minimal 4 karakter' });
  if (RESERVED_NAMES.has(uname)) return res.status(403).json({ ok: false, error: 'username ini dilindungi.' });
  if (db.users.find((u) => u.username === uname && !u.deleted)) return res.status(409).json({ ok: false, error: 'username sudah dipakai' });

  const ip = getClientIp(req);
  const proxy = detectProxy(req);
  const uaParsed = parseUa(req.headers['user-agent'] || '');
  const device = deviceFingerprint(req);

  // 1 IP maks 2 akun (kecuali admin)
  if (uname !== ADMIN_USER) {
    const ipAccounts = db.users.filter((u) => u.regIp === ip && !u.deleted).length;
    if (ipAccounts >= MAX_ACCOUNTS_PER_IP) {
      recordOffense(ip, `register limit IP (${ipAccounts})`);
      return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_IP} akun per IP sudah tercapai. IP ${ip} terdeteksi.` });
    }
    const deviceAccounts = db.users.filter((u) => u.regDevice === device && !u.deleted).length;
    if (deviceAccounts >= MAX_ACCOUNTS_PER_DEVICE) return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_DEVICE} akun per perangkat.` });
  }

  const user = {
    username: uname, pass: hashPassStrong(password), createdAt: Date.now(), regAt: Date.now(),
    regIp: ip, regProxy: proxy, regUa: uaParsed, regUaRaw: String(req.headers['user-agent'] || '').slice(0, 300),
    regDevice: device, banUntil: 0, lastGenerateAt: 0, generateCount: 0,
    isAdmin: false, email: null, emailVerified: false, googleSub: null,
    plan: 'basic', allowedPlans: ['basic'], activity: [], deleted: false,
  };
  db.users.push(user);
  logActivity(user, 'register', `IP ${ip}${proxy ? ' | proxy: ' + proxy : ''}`);
  saveDb();
  res.json({ ok: true, registered: true, message: 'Pendaftaran berhasil. Silakan login.', user: { username: user.username, createdAt: user.createdAt, isAdmin: false, plan: user.plan, allowedPlans: user.allowedPlans } });
});

/* ---------- LOGIN ---------- */
app.post('/auth/login', authLimiter, async (req, res) => {
  const { username, password, turnstileToken } = req.body || {};
  const ts = await verifyTurnstile(req, turnstileToken, 'login');
  if (!ts.ok) { recordOffense(getClientIp(req), 'turnstile fail login'); return res.status(403).json({ ok: false, error: ts.error }); }
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  const user = db.users.find((u) => u.username === uname && !u.deleted);
  if (!user || !verifyPass(password, user.pass)) { recordOffense(getClientIp(req), `failed login: ${uname}`); return res.status(401).json({ ok: false, error: 'username atau password salah' }); }
  if (userBanned(user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: user.banUntil });
  if (user.pass && !user.pass.startsWith('scrypt$')) user.pass = hashPassStrong(password);
  const token = createSession(uname);
  logActivity(user, 'login', `IP ${getClientIp(req)}${detectProxy(req) ? ' | proxy: ' + detectProxy(req) : ''}`);
  saveDb();
  res.json({ ok: true, user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin, plan: user.plan, allowedPlans: user.allowedPlans }, token, quota: quotaInfo(user) });
});

/* ---------- LOGIN VIA GOOGLE ---------- */
app.get('/auth/google', (req, res) => {
  if (!GOOGLE_ENABLED) return res.status(503).send('Google login belum dikonfigurasi.');
  const state = crypto.randomBytes(16).toString('hex');
  db.oauthStates[state] = { createdAt: Date.now(), mode: 'login' };
  for (const [k, v] of Object.entries(db.oauthStates)) if (Date.now() - v.createdAt > 10 * 60 * 1000) delete db.oauthStates[k];
  saveDb();
  res.redirect(googleAuthUrl(state));
});

app.get('/auth/google/callback', async (req, res) => {
  if (!GOOGLE_ENABLED) return res.status(503).send('Google login belum dikonfigurasi.');
  const { code, state } = req.query;
  const st = db.oauthStates[String(state || '')];
  if (!st || !code) return res.redirect(FRONTEND_URL + '/?google=error');
  delete db.oauthStates[String(state || '')];
  saveDb();
  try {
    const accessToken = await exchangeGoogleCode(String(code));
    const g = await fetchGoogleUser(accessToken);
    const email = String(g.email || '').toLowerCase();
    if (!email) throw new Error('email kosong');
    let user = db.users.find((u) => !u.deleted && ((u.googleSub && u.googleSub === g.sub) || (u.email && u.email === email)));
    if (!user) {
      const ip = getClientIp(req);
      const proxy = detectProxy(req);
      const ipAccounts = db.users.filter((u) => u.regIp === ip && !u.deleted).length;
      if (ipAccounts >= MAX_ACCOUNTS_PER_IP) return res.redirect(FRONTEND_URL + '/?google=iplimit');
      let base = email.split('@')[0].toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 16) || 'user';
      if (base.length < 3) base = base + '_g';
      let uname = base, i = 1;
      while (db.users.find((u) => u.username === uname && !u.deleted) || RESERVED_NAMES.has(uname)) { uname = base.slice(0, 14) + '_' + i++; }
      user = {
        username: uname, pass: null, createdAt: Date.now(), regAt: Date.now(),
        regIp: ip, regProxy: proxy, regUa: parseUa(req.headers['user-agent'] || ''), regUaRaw: String(req.headers['user-agent'] || '').slice(0, 300),
        regDevice: deviceFingerprint(req), banUntil: 0, lastGenerateAt: 0, generateCount: 0,
        isAdmin: false, email, emailVerified: true, googleSub: g.sub || null,
        plan: 'basic', allowedPlans: ['basic'], activity: [], deleted: false,
      };
      db.users.push(user);
      logActivity(user, 'register-google', `IP ${ip}${proxy ? ' | proxy: ' + proxy : ''}`);
    } else {
      user.email = email;
      user.emailVerified = true;
      if (g.sub) user.googleSub = g.sub;
      logActivity(user, 'login-google', `IP ${getClientIp(req)}`);
    }
    saveDb();
    if (userBanned(user)) return res.redirect(FRONTEND_URL + '/?google=banned');

    const otpToken = makeOtpToken(email, 'login-google');
    const verifyUrl = `${API_BASE.replace(/\/+$/, '')}/auth/otp/verify?token=${encodeURIComponent(otpToken)}`;
    const sent = await sendOtpMail(email, verifyUrl);
    if (!sent.ok) return res.redirect(FRONTEND_URL + '/?google=mailfail');
    return res.redirect(FRONTEND_URL + '/?google=otp-sent');
  } catch (e) {
    console.log('[google callback error]', e.message);
    return res.redirect(FRONTEND_URL + '/?google=error');
  }
});

/* ---------- VERIFIKASI LINK OTP ---------- */
app.get('/auth/otp/verify', (req, res) => {
  const token = String(req.query.token || '');
  const rec = db.otps[token];
  if (!rec || rec.used || rec.expiresAt < Date.now()) return res.redirect(FRONTEND_URL + '/?otp=invalid');
  rec.used = true;
  const email = rec.email;
  const user = db.users.find((u) => u.email && u.email === email && !u.deleted);
  if (!user) { delete db.otps[token]; saveDb(); return res.redirect(FRONTEND_URL + '/?otp=invalid'); }
  if (userBanned(user)) { delete db.otps[token]; saveDb(); return res.redirect(FRONTEND_URL + '/?otp=banned'); }
  const sessionToken = createSession(user.username);
  delete db.otps[token];
  logActivity(user, 'login-otp', `IP ${getClientIp(req)}`);
  saveDb();
  return res.redirect(`${FRONTEND_URL}/?otp=ok&token=${encodeURIComponent(sessionToken)}&username=${encodeURIComponent(user.username)}&isAdmin=${user.isAdmin ? '1' : '0'}`);
});

app.post('/auth/otp/verify', otpLimiter, (req, res) => {
  const token = String(req.body?.token || '');
  const rec = db.otps[token];
  if (!rec || rec.used || rec.expiresAt < Date.now()) return res.status(400).json({ ok: false, error: 'Link verifikasi tidak valid atau kedaluwarsa.' });
  rec.used = true;
  const user = db.users.find((u) => u.email && u.email === rec.email && !u.deleted);
  if (!user) { delete db.otps[token]; saveDb(); return res.status(400).json({ ok: false, error: 'Link tidak valid.' }); }
  if (userBanned(user)) { delete db.otps[token]; saveDb(); return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: user.banUntil }); }
  const sessionToken = createSession(user.username);
  delete db.otps[token];
  logActivity(user, 'login-otp', `IP ${getClientIp(req)}`);
  saveDb();
  res.json({ ok: true, token: sessionToken, user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin, plan: user.plan, allowedPlans: user.allowedPlans }, quota: quotaInfo(user) });
});

app.post('/auth/otp/request', otpLimiter, async (req, res) => {
  if (!MAIL_ENABLED) return res.status(503).json({ ok: false, error: 'Kirim OTP belum dikonfigurasi.' });
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ ok: false, error: 'email tidak valid' });
  const user = db.users.find((u) => u.email && u.email === email && !u.deleted);
  if (!user) return res.status(404).json({ ok: false, error: 'email belum terdaftar. Login via Google dulu.' });
  if (userBanned(user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: user.banUntil });
  const otpToken = makeOtpToken(email, 'login-link');
  const verifyUrl = `${API_BASE.replace(/\/+$/, '')}/auth/otp/verify?token=${encodeURIComponent(otpToken)}`;
  const sent = await sendOtpMail(email, verifyUrl);
  if (!sent.ok) return res.status(502).json({ ok: false, error: sent.error });
  res.json({ ok: true, message: 'Link verifikasi dikirim ke email.' });
});

/* ---------- ME / LOGOUT ---------- */
app.get('/me', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  res.json({ ok: true, user: { username: au.user.username, createdAt: au.user.createdAt, isAdmin: au.user.isAdmin, email: au.user.email || null, plan: au.user.plan, allowedPlans: au.user.allowedPlans }, quota: quotaInfo(au.user) });
});
app.post('/auth/logout', (req, res) => {
  const au = authUser(req);
  if (au) { delete db.sessions[au.token]; saveDb(); logActivity(au.user, 'logout', ''); }
  res.json({ ok: true });
});

/* ---------- TOKENS ---------- */
app.get('/api/netflix/tokens', tokenLimiter, async (req, res) => {
  const au = authUser(req);
  if (!au) { blockIp(getClientIp(req), 'unauth /api/netflix/tokens'); return res.status(401).json({ ok: false, error: 'belum login' }); }
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  const plan = String(req.query.plan || '').toLowerCase();
  if (!PLANS.includes(plan)) return res.status(400).json({ ok: false, error: 'plan tidak valid' });

  // Cek akses plan user
  const allowed = Array.isArray(au.user.allowedPlans) && au.user.allowedPlans.length ? au.user.allowedPlans : (au.user.isAdmin ? PLANS : ['basic']);
  if (!au.user.isAdmin && !allowed.includes(plan)) {
    return res.status(403).json({ ok: false, error: `Plan ${plan} tidak tersedia untuk akun kamu. Plan aktif: ${allowed.join(', ')}.` });
  }

  const q = quotaInfo(au.user);
  if (!au.user.isAdmin && !q.canGenerate) return res.status(429).json({ ok: false, error: 'Kuota generate 1x per bulan sudah habis.', quota: q });

  const count = MAX_TOKENS; // selalu 1 token
  try {
    const items = await fetchMany(plan, count);
    if (!au.user.isAdmin) { au.user.lastGenerateAt = Date.now(); au.user.generateCount = (au.user.generateCount || 0) + 1; }
    const ip = getClientIp(req);
    db.history.push({ ts: Date.now(), username: au.user.username, plan, count: items.length, ip, proxy: detectProxy(req), device: deviceFingerprint(req), tokens: items.map((t) => t.url), kind: 'generate' });
    logActivity(au.user, 'generate', `plan=${plan} · ${items.length} token · IP ${ip}`);
    saveDb();
    res.json({ ok: true, plan, count: items.length, items, quota: quotaInfo(au.user), allowedPlans: allowed });
  } catch (e) { console.log('[upstream error]', e.message); res.status(502).json({ ok: false, error: 'Gagal mengambil token. Coba lagi.' }); }
});

/* ---------- HISTORY ---------- */
app.get('/history', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  const items = db.history.filter((h) => h.username === au.user.username).slice().reverse().slice(0, 200)
    .map((h) => ({ ts: h.ts, plan: h.plan, count: h.count, ip: h.ip, kind: h.kind || 'generate', tokens: h.tokens || [] }));
  res.json({ ok: true, count: items.length, items });
});

/* ---------- ACTIVITY ---------- */
app.get('/activity', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  const items = Array.isArray(au.user.activity) ? au.user.activity.slice().reverse().slice(0, 200) : [];
  res.json({ ok: true, count: items.length, items });
});

/* ---------- CHAT ---------- */
app.get('/chat', chatLimiter, (_req, res) => {
  const items = db.chat.slice(-200).map((m) => ({ id: m.id, username: m.username, role: m.role || 'user', text: m.text, ts: m.ts, replyTo: m.replyTo || null, replyPreview: m.replyPreview || null }));
  res.json({ ok: true, cooldownMs: CHAT_COOLDOWN_MS, items });
});
app.post('/chat', chatLimiter, (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  const text = String(req.body?.text || '').replace(/[\u0000-\u001F\u007F]/g, '').trim();
  if (!text) return res.status(400).json({ ok: false, error: 'pesan kosong' });
  if (text.length > 500) return res.status(400).json({ ok: false, error: 'maks 500 karakter' });
  const last = [...db.chat].reverse().find((m) => m.username === au.user.username);
  if (last && Date.now() - last.ts < CHAT_COOLDOWN_MS) return res.status(429).json({ ok: false, error: 'Cooldown chat 10 detik.', waitMs: CHAT_COOLDOWN_MS - (Date.now() - last.ts) });
  const replyTo = req.body?.replyTo ? String(req.body.replyTo).slice(0, 32) : null;
  const replyPreview = req.body?.replyPreview ? String(req.body.replyPreview).slice(0, 120) : null;
  const msg = { id: crypto.randomBytes(6).toString('hex'), username: au.user.username, role: au.user.isAdmin ? 'owner' : 'user', text, ts: Date.now(), replyTo, replyPreview };
  db.chat.push(msg);
  if (db.chat.length > 500) db.chat = db.chat.slice(-500);
  logActivity(au.user, 'chat', text.slice(0, 60));
  saveDb();
  res.json({ ok: true, item: msg, cooldownMs: CHAT_COOLDOWN_MS });
});

/* ---------- ADMIN ---------- */
app.get('/admin/users', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/users', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const users = db.users.filter((u) => !u.deleted).map((u) => ({
    username: u.username,
    createdAt: u.createdAt,
    regAt: u.regAt || u.createdAt,
    regIp: u.regIp || '-',
    regProxy: u.regProxy || '',
    regUa: u.regUa || parseUa(u.regUaRaw || ''),
    banUntil: u.banUntil,
    banned: userBanned(u),
    lastGenerateAt: u.lastGenerateAt,
    generateCount: u.generateCount,
    isAdmin: u.isAdmin && u.username === ADMIN_USER,
    plan: u.plan || (u.isAdmin ? 'all' : 'basic'),
    allowedPlans: u.allowedPlans || (u.isAdmin ? PLANS : ['basic']),
    email: u.email || null,
    activityCount: Array.isArray(u.activity) ? u.activity.length : 0,
  }));
  res.json({ ok: true, count: users.length, users });
});

app.get('/admin/user/:username', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/user', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.params.username || '').trim().toLowerCase();
  const u = db.users.find((x) => x.username === uname && !x.deleted);
  if (!u) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  const history = db.history.filter((h) => h.username === uname).slice().reverse().slice(0, 100).map((h) => ({ ts: h.ts, plan: h.plan, count: h.count, ip: h.ip, proxy: h.proxy || '', tokens: h.tokens || [] }));
  res.json({
    ok: true,
    user: {
      username: u.username,
      createdAt: u.createdAt,
      regAt: u.regAt || u.createdAt,
      regIp: u.regIp || '-',
      regProxy: u.regProxy || '',
      regUa: u.regUa || parseUa(u.regUaRaw || ''),
      banned: userBanned(u),
      banUntil: u.banUntil,
      generateCount: u.generateCount || 0,
      lastGenerateAt: u.lastGenerateAt || 0,
      isAdmin: u.isAdmin && u.username === ADMIN_USER,
      plan: u.plan || (u.isAdmin ? 'all' : 'basic'),
      allowedPlans: u.allowedPlans || (u.isAdmin ? PLANS : ['basic']),
      email: u.email || null,
      activity: Array.isArray(u.activity) ? u.activity.slice().reverse().slice(0, 100) : [],
    },
    history,
  });
});

/* Edit plan user: body { plan: 'basic'|'standard'|'premium'|'all' } */
app.post('/admin/user/:username/plan', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/plan', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.params.username || '').trim().toLowerCase();
  const plan = String(req.body?.plan || '').trim().toLowerCase();
  const u = db.users.find((x) => x.username === uname && !x.deleted);
  if (!u) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  if (u.username === ADMIN_USER) return res.status(400).json({ ok: false, error: 'admin selalu punya semua plan' });

  let allowed = [];
  let planLabel = plan;
  if (plan === 'all') { allowed = ['basic', 'standard', 'premium']; planLabel = 'all'; }
  else if (plan === 'basic') { allowed = ['basic']; planLabel = 'basic'; }
  else if (plan === 'standard') { allowed = ['basic', 'standard']; planLabel = 'standard'; }
  else if (plan === 'premium') { allowed = ['basic', 'standard', 'premium']; planLabel = 'premium'; }
  else return res.status(400).json({ ok: false, error: 'plan harus basic|standard|premium|all' });

  u.plan = planLabel;
  u.allowedPlans = allowed;
  logActivity(u, 'plan-changed', `oleh admin → ${planLabel} (${allowed.join(', ')})`);
  saveDb();
  res.json({ ok: true, username: u.username, plan: u.plan, allowedPlans: u.allowedPlans });
});

app.post('/admin/ban', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/ban', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.body?.username || '').trim().toLowerCase();
  const hours = Number(req.body?.durationHours || 24);
  const u = db.users.find((x) => x.username === uname && !x.deleted);
  if (!u) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  if (u.username === ADMIN_USER) return res.status(400).json({ ok: false, error: 'admin tidak bisa dibanned' });
  u.banUntil = Date.now() + Math.max(1, hours) * 60 * 60 * 1000;
  logActivity(u, 'banned', `${hours} jam oleh admin`);
  saveDb();
  res.json({ ok: true, username: u.username, banUntil: u.banUntil });
});
app.post('/admin/unban', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/unban', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.body?.username || '').trim().toLowerCase();
  const u = db.users.find((x) => x.username === uname && !x.deleted);
  if (!u) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  u.banUntil = 0;
  logActivity(u, 'unbanned', 'oleh admin');
  saveDb();
  res.json({ ok: true, username: u.username });
});
app.post('/admin/delete', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/delete', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.body?.username || '').trim().toLowerCase();
  if (uname === ADMIN_USER) return res.status(400).json({ ok: false, error: 'admin tidak bisa dihapus' });
  const u = db.users.find((x) => x.username === uname && !x.deleted);
  if (!u) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  u.deleted = true;
  u.banUntil = 0;
  for (const [tok, s] of Object.entries(db.sessions)) {
    const un = typeof s === 'string' ? s : s.username;
    if (un === uname) delete db.sessions[tok];
  }
  saveDb();
  res.json({ ok: true, username: u.username });
});
app.get('/admin/history', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/history', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const items = db.history.slice().reverse().slice(0, 500);
  res.json({ ok: true, count: items.length, items });
});

app.use((req, res) => {
  const ip = getClientIp(req);
  recordOffense(ip, '404 ' + req.path);
  res.status(404).json({ ok: false, error: 'not found' });
});

const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Netflix Token API running on port ${PORT}`);
  console.log(`👑 Admin tunggal: ${ADMIN_USER}`);
  console.log(`🌐 Allowed origins: ${ALLOWED_ORIGINS.join(', ')}`);
  console.log(`🛡️ Turnstile hostnames: ${[...TURNSTILE_HOSTNAMES].join(', ')}`);
  console.log(`🔵 Google OAuth: ${GOOGLE_ENABLED ? 'ON' : 'OFF'} | ✉️ Mail: ${MAIL_ENABLED ? 'ON' : 'OFF'}`);
});
server.headersTimeout = 20_000;
server.requestTimeout = 30_000;
server.keepAliveTimeout = 15_000;
server.maxHeadersCount = 60;
