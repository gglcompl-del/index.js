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

// Admin: pakai username tertentu + token rahasia via env
const ADMIN_USER = process.env.ADMIN_USER || 'owner';
const ADMIN_PASS = process.env.ADMIN_PASS || 'owner-secret-2026';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'adm_' + crypto.randomBytes(16).toString('hex');

const PLANS = ['basic', 'standard', 'premium'];
const MAX_TOKENS = 10;
const MAX_ACCOUNTS_PER_IP = 2;       // 2 akun / IP / device
const MAX_ACCOUNTS_PER_DEVICE = 2;    // 2 akun / device fingerprint
const GENERATE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000; // 1x sebulan per akun
const CHAT_COOLDOWN_MS = 10 * 1000;  // 10 detik
const BAN_DURATION_DEFAULT_MS = 24 * 60 * 60 * 1000;

const DB_FILE = process.env.DB_FILE || path.resolve('./db.json');
const app = express();
app.set('trust proxy', true);
app.use(cors());
app.use(express.json({ limit: '1mb' }));

// ===== DB =====
function loadDb() {
  try {
    if (fs.existsSync(DB_FILE)) return JSON.parse(fs.readFileSync(DB_FILE, 'utf-8'));
  } catch {}
  return { users: [], sessions: {}, chat: [], history: [], ips: {}, devices: {} };
}
let db = loadDb();
function saveDb() {
  try { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); } catch (e) { console.log('DB save fail:', e.message); }
}

// ===== HELPERS =====
function hashPass(p) {
  return crypto.createHash('sha256').update(String(p) + '::netflixpool').digest('hex');
}
function getClientIp(req) {
  // trust proxy: Cloudflare/Render ngirim X-Forwarded-For. Ambil IP pertama.
  const xff = req.headers['x-forwarded-for'];
  let ip = xff ? String(xff).split(',')[0].trim() : (req.ip || req.socket.remoteAddress || '');
  // handle ::ffff: prefix
  ip = ip.replace(/^::ffff:/, '');
  return ip || 'unknown';
}
function isPrivateIp(ip) {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|127\.|::1)/.test(ip);
}
function deviceFingerprint(req) {
  const ua = String(req.headers['user-agent'] || '');
  const lang = String(req.headers['accept-language'] || '');
  return crypto.createHash('sha1').update(ua + '|' + lang).digest('hex');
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
  const t = String(req.headers['x-admin-token'] || req.headers['authorization'] || '');
  if (t === ADMIN_TOKEN || t === 'Bearer ' + ADMIN_TOKEN) return true;
  const au = authUser(req);
  if (au && au.user.username === ADMIN_USER) return true;
  return false;
}
function userBanned(user) {
  if (!user.banUntil) return false;
  if (Date.now() < user.banUntil) return true;
  user.banUntil = 0;
  saveDb();
  return false;
}

// ===== UPSTREAM NETFLIX =====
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
    url,
    token,
    expired: d?.expired || d?.expiry || null,
  };
}
async function callOne(plan) {
  const url = `${API_BASE}${API_PATH}?plan=${encodeURIComponent(plan)}`;
  const res = await fetch(url, {
    method: 'GET',
    headers: { 'User-Agent': UA, 'Accept': 'application/json, text/plain, */*', 'X-apikey': API_KEY },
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
    seen.add(k);
    ok.push(r);
  }
  return ok;
}

// ===== ENDPOINTS =====

app.get('/', (_req, res) => {
  res.json({
    ok: true,
    service: 'API Token Netflix',
    endpoints: [
      'GET /health',
      'POST /auth/register {username,password}',
      'POST /auth/login {username,password}',
      'GET /me (Bearer)',
      'GET /api/netflix/tokens?plan=basic|standard|premium&count=5 (Bearer)',
      'GET /history (Bearer)',
      'GET /chat (public)',
      'POST /chat {text} (Bearer)',
      'POST /chat/:id/reply {text} (Bearer)',
      'GET /admin/users (admin)',
      'GET /admin/history (admin)',
      'POST /admin/ban {username,durationHours} (admin)',
      'POST /admin/unban {username} (admin)',
    ],
  });
});

app.get('/health', (_req, res) => res.json({ ok: true, port: PORT, uptime: process.uptime() }));

// --- REGISTER ---
app.post('/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(uname)) return res.status(400).json({ ok: false, error: 'username 3-20 huruf/angka/_' });
  if (String(password).length < 4) return res.status(400).json({ ok: false, error: 'password minimal 4 karakter' });
  if (db.users.find((u) => u.username === uname)) return res.status(409).json({ ok: false, error: 'username sudah dipakai' });

  const ip = getClientIp(req);
  const device = deviceFingerprint(req);

  // limit 2 akun per IP (kecuali admin)
  if (uname !== ADMIN_USER) {
    const ipAccounts = db.users.filter((u) => u.regIp === ip).length;
    if (ipAccounts >= MAX_ACCOUNTS_PER_IP) {
      return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_IP} akun per IP sudah tercapai.` });
    }
    const deviceAccounts = db.users.filter((u) => u.regDevice === device).length;
    if (deviceAccounts >= MAX_ACCOUNTS_PER_DEVICE) {
      return res.status(429).json({ ok: false, error: `Batas maksimal ${MAX_ACCOUNTS_PER_DEVICE} akun per perangkat sudah tercapai.` });
    }
  }

  const user = {
    username: uname,
    pass: hashPass(password),
    createdAt: Date.now(),
    regIp: ip,
    regIpDisplay: ip, // ip publik asli (via trust proxy)
    regDevice: device,
    banUntil: 0,
    lastGenerateAt: 0,
    generateCount: 0,
    isAdmin: uname === ADMIN_USER,
  };
  db.users.push(user);

  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = uname;
  saveDb();

  res.json({
    ok: true,
    user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin },
    token,
    ip: ip,
    quota: {
      limit: 1,
      used: 0,
      nextAt: 0,
      windowDays: 30,
    },
  });
});

// --- LOGIN ---
app.post('/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ ok: false, error: 'username & password wajib' });
  const uname = String(username).trim().toLowerCase();
  const user = db.users.find((u) => u.username === uname);
  if (!user || user.pass !== hashPass(password)) return res.status(401).json({ ok: false, error: 'username atau password salah' });
  if (userBanned(user)) {
    return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: user.banUntil });
  }
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = uname;
  saveDb();
  res.json({
    ok: true,
    user: { username: user.username, createdAt: user.createdAt, isAdmin: user.isAdmin },
    token,
    quota: quotaInfo(user),
  });
});

function quotaInfo(user) {
  const now = Date.now();
  const nextAt = user.lastGenerateAt ? user.lastGenerateAt + GENERATE_COOLDOWN_MS : 0;
  const canGenerate = !user.lastGenerateAt || now >= nextAt;
  return {
    limit: 1,
    used: user.generateCount || 0,
    lastGenerateAt: user.lastGenerateAt || 0,
    nextAt: canGenerate ? 0 : nextAt,
    canGenerate,
    windowDays: 30,
  };
}

app.get('/me', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });
  res.json({
    ok: true,
    user: { username: au.user.username, createdAt: au.user.createdAt, isAdmin: au.user.isAdmin },
    quota: quotaInfo(au.user),
    ip: getClientIp(req),
  });
});

// --- LOGOUT (opsional) ---
app.post('/auth/logout', (req, res) => {
  const au = authUser(req);
  if (au) { delete db.sessions[au.token]; saveDb(); }
  res.json({ ok: true });
});

// --- TOKENS ---
app.get('/api/netflix/tokens', async (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });

  const plan = String(req.query.plan || '').toLowerCase();
  if (!PLANS.includes(plan)) return res.status(400).json({ ok: false, error: 'plan harus basic|standard|premium' });

  // quota 1x sebulan (admin bypass)
  const q = quotaInfo(au.user);
  if (!au.user.isAdmin && !q.canGenerate) {
    return res.status(429).json({
      ok: false,
      error: 'Kuota generate 1x per bulan sudah habis.',
      quota: q,
    });
  }

  const count = Number(req.query.count || 5);
  try {
    const items = await fetchMany(plan, count);

    // catat quota & history (admin tetap dicatat history tapi ga ngurangin quota)
    if (!au.user.isAdmin) {
      au.user.lastGenerateAt = Date.now();
      au.user.generateCount = (au.user.generateCount || 0) + 1;
    }
    const ip = getClientIp(req);
    db.history.push({
      ts: Date.now(),
      username: au.user.username,
      plan,
      count: items.length,
      ip,
      device: deviceFingerprint(req),
      tokens: items.map((t) => t.token).filter(Boolean),
      kind: 'generate',
    });
    saveDb();

    res.json({ ok: true, plan, count: items.length, items, quota: quotaInfo(au.user) });
  } catch (e) {
    res.status(502).json({ ok: false, error: e.message });
  }
});

// --- HISTORY user sendiri ---
app.get('/history', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  const items = db.history.filter((h) => h.username === au.user.username).slice().reverse().slice(0, 200);
  res.json({ ok: true, count: items.length, items });
});

// --- CHAT GLOBAL ---
app.get('/chat', (_req, res) => {
  const items = db.chat.slice(-200).map((m) => ({
    id: m.id,
    username: m.username,
    role: m.role || 'user',
    text: m.text,
    ts: m.ts,
    replyTo: m.replyTo || null,
    replyPreview: m.replyPreview || null,
  }));
  res.json({ ok: true, cooldownMs: CHAT_COOLDOWN_MS, items });
});

app.post('/chat', (req, res) => {
  const au = authUser(req);
  if (!au) return res.status(401).json({ ok: false, error: 'belum login' });
  if (userBanned(au.user)) return res.status(403).json({ ok: false, error: 'akun dibanned', banUntil: au.user.banUntil });

  const text = String(req.body?.text || '').trim();
  if (!text) return res.status(400).json({ ok: false, error: 'pesan kosong' });
  if (text.length > 500) return res.status(400).json({ ok: false, error: 'maks 500 karakter' });

  // cooldown 10 detik
  const last = [...db.chat].reverse().find((m) => m.username === au.user.username);
  if (last && Date.now() - last.ts < CHAT_COOLDOWN_MS) {
    return res.status(429).json({
      ok: false,
      error: 'Cooldown chat 10 detik.',
      waitMs: CHAT_COOLDOWN_MS - (Date.now() - last.ts),
    });
  }

  const msg = {
    id: crypto.randomBytes(6).toString('hex'),
    username: au.user.username,
    role: au.user.isAdmin ? 'owner' : 'user',
    text,
    ts: Date.now(),
    replyTo: req.body?.replyTo || null,
    replyPreview: req.body?.replyPreview || null,
  };
  db.chat.push(msg);
  if (db.chat.length > 500) db.chat = db.chat.slice(-500);
  saveDb();
  res.json({ ok: true, item: msg, cooldownMs: CHAT_COOLDOWN_MS });
});

// --- ADMIN ---
app.get('/admin/users', (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ ok: false, error: 'khusus admin' });
  const users = db.users.map((u) => ({
    username: u.username,
    createdAt: u.createdAt,
    regIp: u.regIp,
    regDevice: u.regDevice,
    banUntil: u.banUntil,
    banned: userBanned(u),
    lastGenerateAt: u.lastGenerateAt,
    generateCount: u.generateCount,
    isAdmin: u.isAdmin,
  }));
  res.json({ ok: true, count: users.length, users, adminToken: ADMIN_TOKEN });
});

app.get('/admin/history', (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ ok: false, error: 'khusus admin' });
  const items = db.history.slice().reverse().slice(0, 500);
  res.json({ ok: true, count: items.length, items });
});

app.post('/admin/ban', (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ ok: false, error: 'khusus admin' });
  const uname = String(req.body?.username || '').trim().toLowerCase();
  const hours = Number(req.body?.durationHours || 24);
  const user = db.users.find((u) => u.username === uname);
  if (!user) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  if (user.username === ADMIN_USER) return res.status(400).json({ ok: false, error: 'admin tidak bisa dibanned' });
  user.banUntil = Date.now() + Math.max(1, hours) * 60 * 60 * 1000;
  saveDb();
  res.json({ ok: true, username: user.username, banUntil: user.banUntil });
});

app.post('/admin/unban', (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ ok: false, error: 'khusus admin' });
  const uname = String(req.body?.username || '').trim().toLowerCase();
  const user = db.users.find((u) => u.username === uname);
  if (!user) return res.status(404).json({ ok: false, error: 'user tidak ada' });
  user.banUntil = 0;
  saveDb();
  res.json({ ok: true, username: user.username });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Netflix Token API running on port ${PORT}`);
  console.log(`🔑 Admin user: ${ADMIN_USER}`);
  console.log(`🔐 Admin token (simpan baik-baik): ${ADMIN_TOKEN}`);
});
