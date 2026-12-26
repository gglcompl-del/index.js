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
const RESERVED_NAMES = new Set([ADMIN_USER, 'owner', 'admin', 'administrator', 'root', 'system']);

const PLANS = ['basic', 'standard', 'premium'];
const MAX_TOKENS = 10;
const MAX_ACCOUNTS_PER_IP = 2;
const MAX_ACCOUNTS_PER_DEVICE = 2;
const GENERATE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000;
const CHAT_COOLDOWN_MS = 10 * 1000;

const DB_FILE = process.env.DB_FILE || path.resolve('./db.json');
const app = express();
app.set('trust proxy', true);
app.disable('x-powered-by');
app.use(cors({ origin: true, methods: ['GET', 'POST'], allowedHeaders: ['Content-Type', 'Authorization', 'x-admin-token'] }));
app.use(express.json({ limit: '32kb' }));

/* =====================================================================
   ANTI-DDOS / ANTI-BOT / ANTI-SCRAPER
   ===================================================================== */
const WINDOW_MS = 60 * 1000;
const hits = new Map();            // ip -> [timestamps]
const blocked = new Map();         // ip -> { until, level, reason }
const offenders = [];              // log pelanggaran (ringkas)

const BLOCK_STEPS = [
  15 * 60 * 1000,          // 15m
  60 * 60 * 1000,          // 1h
  6 * 60 * 60 * 1000,      // 6h
  24 * 60 * 60 * 1000,     // 24h
  7 * 24 * 60 * 60 * 1000, // 7d
];

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  let ip = xff ? String(xff).split(',')[0].trim() : (req.ip || req.socket.remoteAddress || '');
  return (ip.replace(/^::ffff:/, '') || 'unknown');
}

function recordOffense(ip, reason) {
  offenders.push({ ts: Date.now(), ip, reason });
  if (offenders.length > 1000) offenders.shift();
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

/* Global rate limiter per IP: default 120 req/min */
function globalGuard(req, res, next) {
  const ip = getClientIp(req);
  if (isBlocked(ip)) return res.status(403).json({ ok: false, error: 'IP kamu diblokir sementara karena aktivitas mencurigakan.' });

  const now = Date.now();
  let arr = hits.get(ip) || [];
  arr = arr.filter((t) => now - t < WINDOW_MS);
  arr.push(now);
  hits.set(ip, arr);
  if (hits.size > 5000) {
    for (const [k, v] of hits) if (v.every((t) => now - t > WINDOW_MS)) hits.delete(k);
  }

  if (arr.length > 120) {
    blockIp(ip, 'global rate limit (>120 req/min)');
    return res.status(429).json({ ok: false, error: 'Terlalu banyak request. IP diblokir sementara.' });
  }
  next();
}

/* Per-endpoint limiter */
function makeLimiter(max, windowMs, blockOnExceed = true) {
  const store = new Map();
  return function limiter(req, res, next) {
    const ip = getClientIp(req);
    if (isBlocked(ip)) return res.status(403).json({ ok: false, error: 'IP diblokir sementara.' });
    const now = Date.now();
    let arr = store.get(ip) || [];
    arr = arr.filter((t) => now - t < windowMs);
    arr.push(now);
    store.set(ip, arr);
    if (store.size > 5000) for (const [k, v] of store) if (v.every((t) => now - t > windowMs)) store.delete(k);
    if (arr.length > max) {
      if (blockOnExceed) blockIp(ip, `rate limit ${req.method} ${req.path}`);
      return res.status(429).json({ ok: false, error: 'Terlalu banyak request. Coba lagi nanti.' });
    }
    next();
  };
}

app.use(globalGuard);

/* Honeypot anti-scraper: siapapun yang nyentuh endpoint ini auto-block */
const HONEYPOT_PATHS = [
  '/api/key', '/apikey', '/api-key', '/api/keys', '/key',
  '/.env', '/env', '/config', '/config.json', '/.git',
  '/source', '/src', '/backend', '/server.js', '/index.js',
  '/admin/token', '/admin/key', '/api/admin', '/api/source',
  '/api/tools/netflix-token', '/nf-api-key', '/internal',
];
app.use((req, res, next) => {
  const p = req.path.toLowerCase();
  const ua = String(req.headers['user-agent'] || '').toLowerCase();
  const suspiciousUA = !ua || /curl|wget|python|scrapy|bot|spider|headless|phantom|selenium|axios|postman|insomnia|go-http|java\/|libwww|httpclient|okhttp|node-fetch|undici/i.test(ua);
  if (HONEYPOT_PATHS.some((h) => p === h || p.startsWith(h + '/'))) {
    blockIp(getClientIp(req), `honeypot ${p}`, BLOCK_STEPS.length - 1);
    return res.status(403).json({ ok: false, error: 'Diblokir.' });
  }
  // Path traversal / null byte attempt
  if (p.includes('..') || p.includes('%2e%2e') || p.includes('%00')) {
    blockIp(getClientIp(req), 'path traversal attempt', 1);
    return res.status(400).json({ ok: false, error: 'Bad request.' });
  }
  // Scraper UA ke endpoint sensitif
  if (suspiciousUA && (p.startsWith('/api/') || p.startsWith('/admin') || p.startsWith('/auth'))) {
    blockIp(getClientIp(req), 'scraper UA: ' + ua.slice(0, 40), 0);
    return res.status(403).json({ ok: false, error: 'Diblokir: terdeteksi bot/scraper.' });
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

function hashPass(p) { return crypto.createHash('sha256').update(String(p) + '::netflixpool').digest('hex'); }

/* Seed / enforce admin tunggal */
function ensureAdmin() {
  // Hapus flag admin dari semua user yang bukan ADMIN_USER (mencegah admin lain)
  let changed = false;
  for (const u of db.users) {
    if (u.username !== ADMIN_USER && u.isAdmin) { u.isAdmin = false; changed = true; }
    if (u.username === ADMIN_USER && !u.isAdmin) { u.isAdmin = true; changed = true; }
  }
  let admin = db.users.find((u) => u.username === ADMIN_USER);
  if (!admin) {
    admin = {
      username: ADMIN_USER,
      pass: hashPass(ADMIN_PASS),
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
    // Pastikan password admin sesuai env (kalau di-set) — sinkron
    const want = hashPass(ADMIN_PASS);
    if (admin.pass !== want) { admin.pass = want; changed = true; }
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

function authUser(req) {
  const auth = String(req.headers.authorization || '');
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return null;
  const username = db.sessions[token];
  if (!username) return null;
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
  try { parsed = JSON.parse(text); } catch { throw new Error('Upstream bukan JSON'); }
  if (!res.ok || parsed?.status === false) throw new Error(parsed?.error || parsed?.message || 'Upstream HTTP ' + res.status);
  return normalizeOne(parsed, plan);
}
async function fetchMany(plan, count) {
  const n = Math.max(1, Math.min(Number(count) || 5, MAX_TOKENS));
  const results = await Promise.all(Array.from({ length: n }, () => callOne(plan).catch((e) => ({ __error: e.message }))));
  const ok = [], seen = new Set();
  for (const r of results) {
    if (!r || r.__error || !r.url) continue;
    const k = r.token || r.url;
    if (seen.has(k)) continue;
    seen.add(k); ok.push(r);
  }
  return ok;
}

/* =====================================================================
   ROUTES
   ===================================================================== */
app.get('/', (_req, res) => res.json({ ok: true, service: 'API Token Netflix' }));
app.get('/health', (_req, res) => res.json({ ok: true, port: PORT, uptime: process.uptime() }));

const authLimiter = makeLimiter(10, 10 * 60 * 1000, true);      // 10 req / 10m
const tokenLimiter = makeLimiter(20, 60 * 1000, true);          // 20 req / min
const chatLimiter = makeLimiter(30, 60 * 1000, false);          // 30 req / min
const adminLimiter = makeLimiter(60, 60 * 1000, true);          // 60 req / min

app.post('/auth/register', authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(uname)) return res.status(400).json({ ok: false, error: 'username 3-20 huruf/angka/_' });
  if (String(password).length < 4) return res.status(400).json({ ok: false, error: 'password minimal 4 karakter' });
  if (RESERVED_NAMES.has(uname)) return res.status(403).json({ ok: false, error: 'username ini dilindungi.' });
  if (db.users.find((u) => u.username === uname)) return res.status(409).json({ ok: false, error: 'username sudah dipakai' });

  const ip = getClientIp(req);
  const device = deviceFingerprint(req);
  const ipAccounts = db.users.filter((u) => u.regIp === ip).length;
  if (ipAccounts >= MAX_ACCOUNTS_PER_IP) return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_IP} akun per IP sudah tercapai.` });
  const deviceAccounts = db.users.filter((u) => u.regDevice === device).length;
  if (deviceAccounts >= MAX_ACCOUNTS_PER_DEVICE) return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_DEVICE} akun per perangkat sudah tercapai.` });

  const user = {
    username: uname, pass: hashPass(password), createdAt: Date.now(),
    regIp: ip, regDevice: device, banUntil: 0, lastGenerateAt: 0, generateCount: 0,
    isAdmin: false, // tidak ada admin selain ADMIN_USER
  };
  db.users.push(user);
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = uname;
  saveDb();
  res.json({ ok: true, user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin }, token, ip, quota: quotaInfo(user) });
});

app.post('/auth/login', authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  const user = db.users.find((u) => u.username === uname);
  if (!user || user.pass !== hashPass(password)) return res.status(401).json({ ok: false, error: 'username atau password salah' });
  if (userBanned(user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: user.banUntil });
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = uname;
  saveDb();
  res.json({ ok: true, user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin }, token, quota: quotaInfo(user) });
});

app.get('/me', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  res.json({ ok: true, user: { username: au.user.username, createdAt: au.user.createdAt, isAdmin: au.user.isAdmin }, quota: quotaInfo(au.user), ip: getClientIp(req) });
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
  if (!PLANS.includes(plan)) return res.status(400).json({ ok: false, error: 'plan harus basic|standard|premium' });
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
      tokens: items.map((t) => t.url), // simpan link untuk export history
      kind: 'generate',
    });
    saveDb();
    res.json({ ok: true, plan, count: items.length, items, quota: quotaInfo(au.user) });
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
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
  res.json({ ok: true, count: users.length, users }); // adminToken TIDAK dibocorkan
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

/* 404 fallback */
app.use((req, res) => {
  const ip = getClientIp(req);
  // banyak 404 dari IP yang sama -> auto block
  recordOffense(ip, '404 ' + req.path);
  res.status(404).json({ ok: false, error: 'not found' });
});

const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Netflix Token API running on port ${PORT}`);
  console.log(`👑 Admin tunggal: ${ADMIN_USER}`);
  console.log(`🔐 Admin token: ${ADMIN_TOKEN}`);
});
server.headersTimeout = 20_000;
server.requestTimeout = 30_000;
server.keepAliveTimeout = 15_000;
server.maxHeadersCount = 60;
