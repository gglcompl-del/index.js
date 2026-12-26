// language: JavaScript, file: index.js, runtime: Node.js v20+, ESM
import express from 'express';
import cors from 'cors';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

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
  String(process.env.TURNSTILE_HOSTNAMES || 'netflixplan.us.ci,www.netflixplan.us.ci,index-js-h8ty.onrender.com')
    .split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
);

/* ===== CONFIG ===== */
const PLANS = ['basic', 'standard', 'premium'];
const MAX_TOKENS = 10;
const MAX_ACCOUNTS_PER_IP = 2;
const MAX_ACCOUNTS_PER_DEVICE = 2;
const GENERATE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000;
const CHAT_COOLDOWN_MS = 10 * 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || [
  'https://netflixplan.us.ci',
  'https://www.netflixplan.us.ci',
  'https://misty-recipe-ca6e.sendiriasik147.workers.dev',
  'http://localhost:3000',
  'http://localhost:25571',
  'http://127.0.0.1:5500',
].join(',')).split(',').map(s => s.trim()).filter(Boolean);

const ALLOWED_ORIGIN_PATTERNS = [
  /\.pages\.dev$/,
  /\.workers\.dev$/,
];

const DB_FILE = process.env.DB_FILE || path.resolve('./db.json');
const app = express();
app.set('trust proxy', true);
app.disable('x-powered-by');
app.use(express.json({ limit: '24kb' }));

/* =====================================================================
   HELPER
   ===================================================================== */
function getClientIp(req) {
  const cf = req.headers['cf-connecting-ip'];
  if (cf) return String(cf).trim();
  const xff = req.headers['x-forwarded-for'];
  let ip = xff ? String(xff).split(',')[0].trim() : (req.ip || req.socket.remoteAddress || '');
  return (ip.replace(/^::ffff:/, '') || 'unknown');
}

function isOriginAllowed(origin) {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.includes(origin)) return true;
  try {
    const host = new URL(origin).hostname;
    return ALLOWED_ORIGIN_PATTERNS.some(rx => rx.test(host));
  } catch { return false; }
}

/* ===== TURNSTILE VERIFY (canonical siteverify) ===== */
async function verifyTurnstile(req, token, expectedAction) {
  if (typeof token !== 'string' || token.length === 0 || token.length > 2048) {
    return { ok: false, error: 'Verifikasi captcha wajib.' };
  }
  if (!TURNSTILE_SECRET) return { ok: true }; // dev fallback
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      signal: AbortSignal.timeout(10_000),
      body: new URLSearchParams({
        secret: TURNSTILE_SECRET,
        response: token,
        remoteip: getClientIp(req),
      }),
    });
    if (!r.ok) return { ok: false, error: 'Verifikasi captcha gagal.' };
    const result = await r.json();
    if (!result.success) return { ok: false, error: 'Verifikasi captcha gagal.' };
    if (expectedAction && result.action && result.action !== expectedAction) {
      return { ok: false, error: 'Verifikasi captcha gagal.' };
    }
    const host = String(result.hostname || '').toLowerCase();
    const isLocal = host === 'localhost' || host === '127.0.0.1';
    if (!isLocal && !TURNSTILE_HOSTNAMES.has(host)) {
      return { ok: false, error: 'Verifikasi captcha gagal.' };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Verifikasi captcha error.' };
  }
}

/* =====================================================================
   ANTI-DDOS / ANTI-BOT / ANTI-SCRAPER
   ===================================================================== */
const WINDOW_MS = 60 * 1000;
const hits = new Map();
const blocked = new Map();
const offenders = [];

const BLOCK_STEPS = [
  15 * 60 * 1000,
  60 * 60 * 1000,
  6 * 60 * 60 * 1000,
  24 * 60 * 60 * 1000,
  7 * 24 * 60 * 60 * 1000,
];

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
  if (hits.size > 10000) {
    for (const [k, v] of hits) if (v.every((t) => now - t > WINDOW_MS)) hits.delete(k);
  }
  if (arr.length > 100) {
    blockIp(ip, 'global rate limit (>100 req/min)');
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

/* =====================================================================
   CORS STRICT + ORIGIN LOCK
   ===================================================================== */
app.use((req, res, next) => {
  const origin = String(req.headers.origin || '');
  const referer = String(req.headers.referer || '');
  const isApi = req.path.startsWith('/api') || req.path.startsWith('/admin') || req.path.startsWith('/auth') || req.path.startsWith('/history') || req.path.startsWith('/chat') || req.path === '/me';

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
  } else if (origin && !isOriginAllowed(origin)) {
    if (isApi) {
      blockIp(getClientIp(req), `bad origin: ${origin}`);
      return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
    }
  }

  if (isApi && referer) {
    try {
      const refHost = new URL(referer).hostname;
      const ok = ALLOWED_ORIGINS.some(o => { try { return new URL(o).hostname === refHost; } catch { return false; } })
        || ALLOWED_ORIGIN_PATTERNS.some(rx => rx.test(refHost));
      if (!ok) {
        blockIp(getClientIp(req), `bad referer: ${referer}`);
        return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
      }
    } catch {}
  }
  next();
});

/* =====================================================================
   ANTI-SCRAPER / BOT DETECTION
   ===================================================================== */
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
  if (isSensitive) {
    if (!ua || uaLower.length < 10) {
      blockIp(ip, 'missing/short UA', 1);
      return res.status(403).json({ ok: false, error: 'Ditolak.' });
    }
    if (SUSPICIOUS_UA.test(ua)) {
      blockIp(ip, `scraper UA: ${ua.slice(0, 40)}`, 1);
      return res.status(403).json({ ok: false, error: 'Ditolak.' });
    }
    if (!req.headers['accept-language']) {
      blockIp(ip, 'missing accept-language', 0);
      return res.status(403).json({ ok: false, error: 'Ditolak.' });
    }
  }

  const host = String(req.headers.host || '');
  const viaCF = !!req.headers['cf-connecting-ip'];
  if (isSensitive && host.endsWith('.onrender.com') && !viaCF) {
    blockIp(ip, `direct origin access ${host}`, 2);
    return res.status(403).json({ ok: false, error: 'Ditolak.' });
  }

  if (isSensitive && !['GET', 'POST', 'OPTIONS'].includes(method)) {
    blockIp(ip, `weird method ${method}`, 1);
    return res.status(405).json({ ok: false, error: 'Method not allowed.' });
  }

  next();
});

/* =====================================================================
   DB
   ===================================================================== */
function loadDb() {
  try { if (fs.existsSync(DB_FILE)) return JSON.parse(fs.readFileSync(DB_FILE, 'utf-8')); } catch {}
  return { users: [], sessions: {}, chat: [], history: [] };
}
let db = loadDb();
if (!Array.isArray(db.users)) db.users = [];
if (!db.sessions || typeof db.sessions !== 'object') db.sessions = {};
if (!Array.isArray(db.chat)) db.chat = [];
if (!Array.isArray(db.history)) db.history = [];

function saveDb() {
  try {
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DB_FILE);
  } catch (e) { console.log('DB save fail:', e.message); }
}

/* ===== PASSWORD: scrypt + fallback legacy ===== */
function hashPassLegacy(p) {
  return crypto.createHash('sha256').update(String(p) + '::netflixpool').digest('hex');
}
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

/* ===== ADMIN TUNGGAL ===== */
function ensureAdmin() {
  let changed = false;
  for (const u of db.users) {
    if (u.username !== ADMIN_USER && u.isAdmin) { u.isAdmin = false; changed = true; }
    if (u.username === ADMIN_USER && !u.isAdmin) { u.isAdmin = true; changed = true; }
  }
  let admin = db.users.find((u) => u.username === ADMIN_USER);
  if (!admin) {
    admin = {
      username: ADMIN_USER,
      pass: hashPassStrong(ADMIN_PASS),
      createdAt: Date.now(),
      regIp: 'server',
      regDevice: 'server',
      banUntil: 0,
      lastGenerateAt: 0,
      generateCount: 0,
      isAdmin: true,
    };
    db.users.push(admin);
    changed = true;
  } else {
    if (!admin.pass?.startsWith('scrypt$') || !verifyPass(ADMIN_PASS, admin.pass)) {
      admin.pass = hashPassStrong(ADMIN_PASS);
      changed = true;
    }
    admin.isAdmin = true;
    admin.banUntil = 0;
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
  const user = db.users.find((u) => u.username === username);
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

/* ===== UPSTREAM (server-only) ===== */
function extractToken(url) {
  if (!url) return '';
  const m = String(url).match(/nftoken=([^&]+)/i);
  return m ? decodeURIComponent(m[1]) : '';
}
function normalizeOne(raw, plan) {
  const d = raw?.data || raw || {};
  const url = d?.url || d?.link?.pc || '';
  const token = d?.token || extractToken(url);
  return {
    plan: d?.pool?.plan || plan || 'unknown',
    quality: d?.quality || null,
    region: d?.region || d?.profile?.country || 'Unknown',
    url, token,
    expired: d?.expired || d?.expiry || null,
  };
}
async function callOne(plan) {
  const url = `${API_BASE}${API_PATH}?plan=${encodeURIComponent(plan)}`;
  const res = await fetch(url, {
    method: 'GET',
    headers: { 'User-Agent': UA, 'Accept': 'application/json, text/plain, */*', 'X-apikey': API_KEY },
    signal: AbortSignal.timeout(15000),
  });
  const text = await res.text();
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw new Error('Upstream error'); }
  if (!res.ok || parsed?.status === false) throw new Error('Upstream error');
  return normalizeOne(parsed, plan);
}
async function fetchMany(plan, count) {
  const n = Math.max(1, Math.min(Number(count) || 5, MAX_TOKENS));
  const results = await Promise.all(Array.from({ length: n }, () => callOne(plan).catch(() => null)));
  const ok = [], seen = new Set();
  for (const r of results) {
    if (!r || !r.url) continue;
    const k = r.token || r.url;
    if (seen.has(k)) continue;
    seen.add(k); ok.push(r);
  }
  return ok;
}

/* =====================================================================
   ROUTES
   ===================================================================== */
app.get('/', (_req, res) => res.json({ ok: true }));
app.get('/health', (_req, res) => res.json({ ok: true }));

app.use(globalGuard);

const authLimiter = makeLimiter(8, 10 * 60 * 1000, true);
const tokenLimiter = makeLimiter(15, 60 * 1000, true);
const chatLimiter = makeLimiter(25, 60 * 1000, false);
const adminLimiter = makeLimiter(50, 60 * 1000, true);

app.post('/auth/register', authLimiter, async (req, res) => {
  const { username, password, turnstileToken } = req.body || {};
  const ts = await verifyTurnstile(req, turnstileToken, 'register');
  if (!ts.ok) {
    recordOffense(getClientIp(req), 'turnstile fail register');
    return res.status(403).json({ ok: false, error: ts.error });
  }
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(uname)) return res.status(400).json({ ok: false, error: 'username 3-20 huruf/angka/_' });
  if (String(password).length < 4) return res.status(400).json({ ok: false, error: 'password minimal 4 karakter' });
  if (RESERVED_NAMES.has(uname)) return res.status(403).json({ ok: false, error: 'username ini dilindungi.' });
  if (db.users.find((u) => u.username === uname)) return res.status(409).json({ ok: false, error: 'username sudah dipakai' });

  const ip = getClientIp(req);
  const device = deviceFingerprint(req);
  const ipAccounts = db.users.filter((u) => u.regIp === ip).length;
  if (ipAccounts >= MAX_ACCOUNTS_PER_IP) return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_IP} akun per IP.` });
  const deviceAccounts = db.users.filter((u) => u.regDevice === device).length;
  if (deviceAccounts >= MAX_ACCOUNTS_PER_DEVICE) return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_DEVICE} akun per perangkat.` });

  const user = {
    username: uname, pass: hashPassStrong(password), createdAt: Date.now(),
    regIp: ip, regDevice: device, banUntil: 0, lastGenerateAt: 0, generateCount: 0,
    isAdmin: false,
  };
  db.users.push(user);
  const token = createSession(uname);
  saveDb();
  res.json({ ok: true, user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin }, token, quota: quotaInfo(user) });
});

app.post('/auth/login', authLimiter, async (req, res) => {
  const { username, password, turnstileToken } = req.body || {};
  const ts = await verifyTurnstile(req, turnstileToken, 'login');
  if (!ts.ok) {
    recordOffense(getClientIp(req), 'turnstile fail login');
    return res.status(403).json({ ok: false, error: ts.error });
  }
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  const user = db.users.find((u) => u.username === uname);
  if (!user || !verifyPass(password, user.pass)) {
    recordOffense(getClientIp(req), `failed login: ${uname}`);
    return res.status(401).json({ ok: false, error: 'username atau password salah' });
  }
  if (userBanned(user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: user.banUntil });
  if (user.pass && !user.pass.startsWith('scrypt$')) {
    user.pass = hashPassStrong(password);
  }
  const token = createSession(uname);
  saveDb();
  res.json({ ok: true, user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin }, token, quota: quotaInfo(user) });
});

app.get('/me', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  res.json({ ok: true, user: { username: au.user.username, createdAt: au.user.createdAt, isAdmin: au.user.isAdmin }, quota: quotaInfo(au.user) });
});

app.post('/auth/logout', (req, res) => {
  const au = authUser(req);
  if (au) { delete db.sessions[au.token]; saveDb(); }
  res.json({ ok: true });
});

app.get('/api/netflix/tokens', tokenLimiter, async (req, res) => {
  const au = authUser(req);
  if (!au) {
    blockIp(getClientIp(req), 'unauth /api/netflix/tokens');
    return res.status(401).json({ ok: false, error: 'belum login' });
  }
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  const plan = String(req.query.plan || '').toLowerCase();
  if (!PLANS.includes(plan)) return res.status(400).json({ ok: false, error: 'plan tidak valid' });
  const q = quotaInfo(au.user);
  if (!au.user.isAdmin && !q.canGenerate) return res.status(429).json({ ok: false, error: 'Kuota generate 1x per bulan sudah habis.', quota: q });

  const count = Number(req.query.count || 5);
  try {
    const items = await fetchMany(plan, count);
    if (!au.user.isAdmin) {
      au.user.lastGenerateAt = Date.now();
      au.user.generateCount = (au.user.generateCount || 0) + 1;
    }
    const ip = getClientIp(req);
    db.history.push({
      ts: Date.now(), username: au.user.username, plan, count: items.length, ip,
      device: deviceFingerprint(req),
      tokens: items.map((t) => t.url),
      kind: 'generate',
    });
    saveDb();
    res.json({ ok: true, plan, count: items.length, items, quota: quotaInfo(au.user) });
  } catch (e) {
    console.log('[upstream error]', e.message);
    res.status(502).json({ ok: false, error: 'Gagal mengambil token. Coba lagi.' });
  }
});

app.get('/history', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  const items = db.history.filter((h) => h.username === au.user.username).slice().reverse().slice(0, 200)
    .map((h) => ({ ts: h.ts, plan: h.plan, count: h.count, ip: h.ip, kind: h.kind || 'generate', tokens: h.tokens || [] }));
  res.json({ ok: true, count: items.length, items });
});

app.get('/chat', chatLimiter, (_req, res) => {
  const items = db.chat.slice(-200).map((m) => ({
    id: m.id, username: m.username, role: m.role || 'user', text: m.text, ts: m.ts,
    replyTo: m.replyTo || null, replyPreview: m.replyPreview || null,
  }));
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
  if (last && Date.now() - last.ts < CHAT_COOLDOWN_MS) {
    return res.status(429).json({ ok: false, error: 'Cooldown chat 10 detik.', waitMs: CHAT_COOLDOWN_MS - (Date.now() - last.ts) });
  }
  const replyTo = req.body?.replyTo ? String(req.body.replyTo).slice(0, 32) : null;
  const replyPreview = req.body?.replyPreview ? String(req.body.replyPreview).slice(0, 120) : null;
  const msg = {
    id: crypto.randomBytes(6).toString('hex'),
    username: au.user.username,
    role: au.user.isAdmin ? 'owner' : 'user',
    text, ts: Date.now(), replyTo, replyPreview,
  };
  db.chat.push(msg);
  if (db.chat.length > 500) db.chat = db.chat.slice(-500);
  saveDb();
  res.json({ ok: true, item: msg, cooldownMs: CHAT_COOLDOWN_MS });
});

app.get('/admin/users', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/users', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const users = db.users.map((u) => ({
    username: u.username, createdAt: u.createdAt, regIp: u.regIp, regDevice: u.regDevice,
    banUntil: u.banUntil, banned: userBanned(u), lastGenerateAt: u.lastGenerateAt,
    generateCount: u.generateCount, isAdmin: u.isAdmin && u.username === ADMIN_USER,
  }));
  res.json({ ok: true, count: users.length, users });
});

app.get('/admin/history', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/history', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const items = db.history.slice().reverse().slice(0, 500);
  res.json({ ok: true, count: items.length, items });
});

app.post('/admin/ban', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/ban', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.body?.username || '').trim().toLowerCase();
  const hours = Number(req.body?.durationHours || 24);
  const user = db.users.find((u) => u.username === uname);
  if (!user) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  if (user.username === ADMIN_USER) return res.status(400).json({ ok: false, error: 'admin tidak bisa dibanned' });
  user.banUntil = Date.now() + Math.max(1, hours) * 60 * 60 * 1000;
  saveDb();
  res.json({ ok: true, username: user.username, banUntil: user.banUntil });
});

app.post('/admin/unban', adminLimiter, (req, res) => {
  if (!isAdmin(req)) { blockIp(getClientIp(req), 'unauth /admin/unban', 1); return res.status(403).json({ ok: false, error: 'khusus admin' }); }
  const uname = String(req.body?.username || '').trim().toLowerCase();
  const user = db.users.find((u) => u.username === uname);
  if (!user) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  user.banUntil = 0;
  saveDb();
  res.json({ ok: true, username: user.username });
});

app.use((req, res) => {
  const ip = getClientIp(req);
  recordOffense(ip, '404 ' + req.path);
  res.status(404).json({ ok: false, error: 'not found' });
});

const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Netflix Token API running on port ${PORT}`);
  console.log(`👑 Admin tunggal: ${ADMIN_USER}`);
  console.log(`🔐 Admin token: ${ADMIN_TOKEN}`);
  console.log(`🌐 Allowed origins: ${ALLOWED_ORIGINS.join(', ')}`);
  console.log(`🛡️ Turnstile hostnames: ${[...TURNSTILE_HOSTNAMES].join(', ')}`);
});
server.headersTimeout = 20_000;
server.requestTimeout = 30_000;
server.keepAliveTimeout = 15_000;
server.maxHeadersCount = 60;
