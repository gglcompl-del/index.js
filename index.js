// language: JavaScript, file: index.js, runtime: Node.js v20+, ESM
import express from 'express';
import cors from 'cors';

const PORT = Number(process.env.PORT || process.env.SERVER_PORT || 25571);
const API_BASE = process.env.NF_API_BASE || 'https://app.kyzznekoo.my.id';
const API_PATH = process.env.NF_API_PATH || '/api/tools/netflix-token';
const API_KEY = process.env.NF_API_KEY || 'sk_xof_25bec5905e964357e27a8c691fddcdd7';
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36';

const PLANS = ['basic', 'standard', 'premium'];
const MAX_TOKENS_PER_REQUEST = 10;

const app = express();
app.set('trust proxy', 1);
app.use(cors());
app.use(express.json());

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
    pool: {
      plan: d?.pool?.plan || plan || 'unknown',
      available: d?.pool?.available ?? null,
    },
  };
}

async function callOne(plan) {
  const url = `${API_BASE}${API_PATH}?plan=${encodeURIComponent(plan)}`;
  const res = await fetch(url, {
    method: 'GET',
    headers: {
      'User-Agent': UA,
      'Accept': 'application/json, text/plain, */*',
      'X-apikey': API_KEY,
    },
  });
  const text = await res.text();
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw new Error('Upstream bukan JSON: ' + text.slice(0, 160)); }
  if (!res.ok || parsed?.status === false) {
    throw new Error(parsed?.error || parsed?.message || 'Upstream HTTP ' + res.status);
  }
  return normalizeOne(parsed, plan);
}

async function fetchMany(plan, count) {
  const n = Math.max(1, Math.min(Number(count) || 5, MAX_TOKENS_PER_REQUEST));
  const tasks = Array.from({ length: n }, () => callOne(plan).catch((e) => ({ __error: e.message })));
  const results = await Promise.all(tasks);
  const ok = [], errors = [], seen = new Set();
  for (const r of results) {
    if (!r || r.__error) { errors.push(r?.__error || 'unknown'); continue; }
    if (!r.url) { errors.push('url kosong'); continue; }
    const key = r.token || r.url;
    if (seen.has(key)) continue;
    seen.add(key);
    ok.push(r);
  }
  if (ok.length < n) {
    const need = n - ok.length;
    const retry = await Promise.all(Array.from({ length: need }, () => callOne(plan).catch(() => null)));
    for (const r of retry) {
      if (!r || !r.url) continue;
      const key = r.token || r.url;
      if (seen.has(key)) continue;
      seen.add(key);
      ok.push(r);
    }
  }
  return { items: ok, errors };
}

app.get('/', (_req, res) => {
  res.json({ ok: true, service: 'Netflix Token API', endpoints: ['GET /api/netflix/tokens?plan=basic|standard|premium&count=5', 'GET /api/netflix/token?plan=basic|standard|premium', 'GET /health'] });
});
app.get('/health', (_req, res) => res.json({ ok: true, port: PORT, uptime: process.uptime() }));

app.get('/api/netflix/token', async (req, res) => {
  try {
    const plan = String(req.query.plan || '').toLowerCase();
    if (!PLANS.includes(plan)) return res.status(400).json({ status: false, error: 'plan harus basic | standard | premium' });
    const one = await callOne(plan);
    res.json({ status: true, data: one });
  } catch (e) { res.status(502).json({ status: false, error: e.message }); }
});

app.get('/api/netflix/tokens', async (req, res) => {
  try {
    const plan = String(req.query.plan || '').toLowerCase();
    if (!PLANS.includes(plan)) return res.status(400).json({ status: false, error: 'plan harus basic | standard | premium' });
    const count = Number(req.query.count || 5);
    const { items, errors } = await fetchMany(plan, count);
    res.json({ status: items.length > 0, plan, count: items.length, items, errors: errors.slice(0, 5) });
  } catch (e) { res.status(502).json({ status: false, error: e.message, items: [] }); }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Netflix Token API running on port ${PORT}`);
});
