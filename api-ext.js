'use strict';
/* standy.best extras: maintenance mode, API keys, the public API (v1), and the copyright tools
   (hash registry + stamp tokens). lib.js calls handle() for every /api request, right after the
   same-origin check. handle() returns true when it answered the request. */
const crypto = require('node:crypto');

const LICENSE = {
  name: 'Creative Commons Attribution-NonCommercial 4.0 International',
  short: 'CC BY-NC 4.0',
  url: 'https://creativecommons.org/licenses/by-nc/4.0/',
  notice: 'All of our work is licensed under a Creative Commons Attribution-NonCommercial 4.0 International License (creativecommons.org). This means you can share, copy, or distribute in any way, but you cannot sell it or claim it as your own.',
};
const API_VERSION = '1.0.0';
const BYPASS_TTL_S = 12 * 60 * 60;
const KEY_SCOPES = ['read', 'write'];
const MAX_KEYS = 5;

/* ---------- small helpers ---------- */
const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const secret = () => (process.env.SESSION_SECRET || '') + ':' + (process.env.ADMIN_PASSWORD || '');
const hmac = (label, data) => crypto.createHmac('sha256', 'standy:' + label + ':' + secret()).update(data).digest();
const safeEq = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const clean = (v, n) => (typeof v === 'string' ? v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, n) : '');
const rid = () => crypto.randomBytes(8).toString('hex');
function baseUrl(req) {
  const h = String(req.headers.host || '');
  if (!/^[a-z0-9.-]+(:\d+)?$/i.test(h)) return 'https://standy.best';
  return (/^(localhost|127\.|\[)/i.test(h) ? 'http://' : 'https://') + h;
}
function cookieVal(req, name) {
  const m = (req.headers.cookie || '').split(';').map((p) => p.trim()).find((p) => p.startsWith(name + '='));
  return m ? m.slice(name.length + 1) : '';
}

/* ---------- tables ---------- */
let tablesReady;
function ensureTables(db) {
  if (!tablesReady) {
    tablesReady = (async () => {
      await db.execute(`CREATE TABLE IF NOT EXISTS api_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kid TEXT NOT NULL UNIQUE,
        hash TEXT NOT NULL,
        name TEXT NOT NULL,
        scopes TEXT NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        owner_name TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        last_used INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0
      )`);
      await db.execute(`CREATE TABLE IF NOT EXISTS mod_files (
        post_id INTEGER PRIMARY KEY,
        direct_url TEXT NOT NULL DEFAULT '',
        sha256 TEXT NOT NULL DEFAULT '',
        package TEXT NOT NULL DEFAULT '',
        size INTEGER NOT NULL DEFAULT 0,
        obb_url TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
      )`);
      await db.execute(`CREATE TABLE IF NOT EXISTS mod_hashes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        added_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        UNIQUE (post_id, sha256)
      )`);
      await db.execute('CREATE INDEX IF NOT EXISTS mod_hashes_sha ON mod_hashes (sha256)');
      await db.execute(`CREATE TABLE IF NOT EXISTS mod_stamps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        nonce TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL DEFAULT '',
        issued_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      )`);
    })().catch((e) => { tablesReady = null; throw e; });
  }
  return tablesReady;
}

/* ---------- maintenance mode ---------- */
let mcache = { t: 0, v: null };
async function getMaint(c, force) {
  if (process.env.MAINTENANCE_MODE === '1') return { on: true, message: '', eta: 0, since: 0, by: 'environment', forced: true };
  if (!force && mcache.v && Date.now() - mcache.t < 5000) return mcache.v;
  let v = { on: false, message: '', eta: 0, autoOff: false, since: 0, by: '' };
  try {
    const db = await c.getDb();
    const r = (await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['maintenance'] })).rows[0];
    if (r) v = Object.assign(v, JSON.parse(String(r.value)));
  } catch (e) { /* unreadable = off, so a broken setting can never lock the site */ }
  if (v.on && v.autoOff && v.eta && Date.now() > v.eta) v.on = false;
  mcache = { t: Date.now(), v };
  return v;
}
const bypassKey = () => crypto.createHash('sha256').update('shek-bypass:' + secret()).digest();
function makeBypass() {
  const exp = Math.floor(Date.now() / 1000) + BYPASS_TTL_S;
  return exp + '.' + crypto.createHmac('sha256', bypassKey()).update('b.' + exp).digest('base64url');
}
function bypassOk(req) {
  const v = cookieVal(req, 'shek_bypass'); const i = v.indexOf('.');
  if (i < 1) return false;
  const exp = v.slice(0, i);
  if (!(Number(exp) > Date.now() / 1000)) return false;
  return safeEq(v.slice(i + 1), crypto.createHmac('sha256', bypassKey()).update('b.' + exp).digest('base64url'));
}
const bypassCookie = (req) => `shek_bypass=${makeBypass()}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${BYPASS_TTL_S}${/^https:/.test(baseUrl(req)) ? '; Secure' : ''}`;
const MAINT_ALLOW = [/^\/api\/maintenance(\/pass)?$/, /^\/api\/(login|logout|session)$/, /^\/api\/v1\/(status|openapi\.json|license)?$/];

async function gate(c) {
  const m = await getMaint(c);
  if (!m.on) return false;
  if (MAINT_ALLOW.some((re) => re.test(c.pathname))) return false;
  if (bypassOk(c.req)) return false;
  if (cookieVal(c.req, 'shek_session')) {            // staff who are logged in but have no bypass cookie yet
    const a = await c.getAuth(c.req);
    if (a && a.perms && a.perms.has('maintenance')) return false;
  }
  c.res.setHeader('Retry-After', '120');
  c.send(c.res, 503, { error: 'standy.best is down for maintenance.', maintenance: true, message: m.message || '', eta: m.eta || 0 });
  return true;
}

/* ---------- API keys ---------- */
async function keyAuth(c) {
  const h = String(c.req.headers.authorization || '');
  const m = h.match(/^Bearer\s+(sbk_([a-z0-9]{8})_[A-Za-z0-9_-]{32,})\s*$/);
  if (!m) return h ? { error: 'Malformed Authorization header. Use: Authorization: Bearer sbk_...' } : null;
  const db = await c.getDb(); await ensureTables(db);
  const row = (await db.execute({ sql: 'SELECT * FROM api_keys WHERE kid = ?', args: [m[2]] })).rows[0];
  const good = row && safeEq(row.hash, sha256hex('key:' + m[1]));
  if (!row || !good) return { error: 'Invalid API key.' };
  if (Number(row.revoked)) return { error: 'That API key was revoked.' };
  if (Number(row.expires_at) && Date.now() > Number(row.expires_at)) return { error: 'That API key expired.' };
  let auth;
  if (Number(row.user_id) === 0) auth = { owner: true, perms: new Set(c.PERM_KEYS) };
  else {
    const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [Number(row.user_id)] })).rows[0];
    if (!u) return { error: 'The account behind that key no longer exists.' };
    auth = c.authForUser(u);
    if (auth.banned) return { error: 'The account behind that key is banned.' };
  }
  const scopes = String(row.scopes).split(',');
  // a key can never do more than its owner can, and "write" only ever means managing mods
  const perms = new Set(scopes.includes('write') ? [...auth.perms].filter((p) => ['post', 'edit', 'delete'].includes(p)) : []);
  if (Date.now() - Number(row.last_used) > 10 * 60 * 1000) db.execute({ sql: 'UPDATE api_keys SET last_used = ? WHERE id = ?', args: [Date.now(), Number(row.id)] }).catch(() => {});
  return { key: { kid: row.kid, name: row.name, scopes }, auth: { owner: false, user: auth.user, perms, viaKey: true }, owner: !!auth.owner };
}
// Who is acting? An Authorization header means "API key, ignore cookies"; otherwise the normal login cookie.
async function actor(c) {
  if (c.req.headers.authorization) return keyAuth(c);
  const a = await c.getAuth(c.req);
  return a ? { auth: a } : null;
}

/* ---------- rate limits (per warm server instance) ---------- */
const buckets = new Map();
const dlSeen = new Map();
function limit(c, key, max, windowMs) {
  const now = Date.now(); let b = buckets.get(key);
  if (!b || now > b.reset) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); if (buckets.size > 5000) buckets.clear(); }
  b.n++;
  c.res.setHeader('X-RateLimit-Limit', String(max));
  c.res.setHeader('X-RateLimit-Remaining', String(Math.max(0, max - b.n)));
  c.res.setHeader('X-RateLimit-Reset', String(Math.ceil(b.reset / 1000)));
  if (b.n > max) { c.res.setHeader('Retry-After', String(Math.max(1, Math.ceil((b.reset - now) / 1000)))); return true; }
  return false;
}

/* ---------- response helpers for /api/v1 ---------- */
function v1Headers(c) {
  const r = c.res;
  r.setHeader('X-Request-Id', c.rid);
  r.setHeader('X-API-Version', API_VERSION);
  r.setHeader('Link', `<${LICENSE.url}>; rel="license"`);
  r.setHeader('X-License', LICENSE.short);
  r.setHeader('Access-Control-Allow-Origin', '*');            // public GET data only, never with cookies
  r.setHeader('Access-Control-Expose-Headers', 'X-Request-Id, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After, ETag');
}
function out(c, code, body, opts = {}) {
  const json = JSON.stringify(body);
  const headers = {};
  if (code === 200 && c.method === 'GET' && opts.cache) {
    const etag = '"' + sha256hex(json).slice(0, 24) + '"';
    headers.ETag = etag;
    headers['Cache-Control'] = c.req.headers.authorization || c.req.headers.cookie ? 'private, no-cache' : `public, max-age=15, s-maxage=${opts.cache}, stale-while-revalidate=60`;
    if (c.req.headers['if-none-match'] === etag) { c.res.statusCode = 304; Object.entries(headers).forEach(([k, v]) => c.res.setHeader(k, v)); c.res.end(); return true; }
  }
  c.send(c.res, code, body, headers);
  return true;
}
const err = (c, code, msg, extra = {}) => out(c, code, Object.assign({ error: msg, request_id: c.rid }, extra));

function modOut(c, r, f) {
  const base = baseUrl(c.req), p = c.rowToPost(r);
  return {
    id: p.id, title: p.title, author: p.author, status: p.status, description: p.desc, version: p.version,
    downloads: p.downloads, created: p.date,
    image: p.image ? base + p.image : null,
    author_profile: p.authorUser ? base + '/u/' + encodeURIComponent(p.authorUser) : null,
    page: base + '/mod/' + p.id,
    download: base + '/api/v1/mods/' + p.id + '/download',
    sideload: f ? { apk_url: f.direct_url || null, sha256: f.sha256 || null, package: f.package || null, size: Number(f.size) || null, obb_url: f.obb_url || null, notes: f.notes || '' } : null,
    license: { name: LICENSE.short, url: LICENSE.url, attribution: `"${p.title}" by ${p.author} via standy.best, ${LICENSE.short}` },
  };
}
const num = (v, d, lo, hi) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
const SHA_RE = /^[a-f0-9]{64}$/;
const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;
const HTTPS_RE = /^https:\/\/[^\s]+\.[^\s]+$/i;

/* stamp tokens: STBY1-<mod id>-<nonce>-<signature>. The signature can only be made by this server. */
const stampSig = (postId, nonce) => hmac('stamp', `${postId}.${nonce}`).toString('hex').slice(0, 12);
function parseStamp(t) {
  const m = typeof t === 'string' && t.trim().match(/^STBY1-(\d{1,9})-([a-f0-9]{10})-([a-f0-9]{12})$/i);
  if (!m) return null;
  const postId = Number(m[1]), nonce = m[2].toLowerCase();
  return safeEq(stampSig(postId, nonce), m[3].toLowerCase()) ? { postId, nonce } : null;
}

const OPENAPI = (base) => ({
  openapi: '3.0.3',
  info: { title: 'standy.best API', version: API_VERSION, description: 'Public API for standy.best. Data is licensed ' + LICENSE.short + ' (' + LICENSE.url + '). Reading needs no key. Keys raise the rate limit and unlock writes for staff.', license: { name: LICENSE.short, url: LICENSE.url } },
  servers: [{ url: base }],
  components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer', description: 'API key: sbk_<id>_<secret>' } } },
  paths: {
    '/api/v1/status': { get: { summary: 'Health and maintenance state', responses: { 200: { description: 'ok' } } } },
    '/api/v1/stats': { get: { summary: 'Mod and download totals', responses: { 200: { description: 'ok' } } } },
    '/api/v1/mods': { get: { summary: 'List mods', parameters: ['q', 'status', 'author', 'sort (new|old|downloads|title)', 'has_apk (1)', 'limit (1-100)', 'offset'].map((n) => ({ name: n.split(' ')[0], in: 'query', schema: { type: 'string' }, description: n })), responses: { 200: { description: 'ok' } } },
      post: { summary: 'Create a mod (key with write scope and the post permission)', security: [{ bearer: [] }], responses: { 201: { description: 'created' } } } },
    '/api/v1/mods/{id}': { get: { summary: 'One mod', responses: { 200: { description: 'ok' }, 404: { description: 'not found' } } },
      put: { summary: 'Edit a mod (write scope + edit permission)', security: [{ bearer: [] }], responses: { 200: { description: 'ok' } } },
      delete: { summary: 'Delete a mod (write scope + delete permission)', security: [{ bearer: [] }], responses: { 200: { description: 'ok' } } } },
    '/api/v1/mods/{id}/download': { get: { summary: 'Counts a download and redirects to the file', responses: { 302: { description: 'redirect' } } } },
    '/api/v1/mods/{id}/file': { put: { summary: 'Set sideload info: direct APK url, sha256, package, size, obb url', security: [{ bearer: [] }], responses: { 200: { description: 'ok' } } } },
    '/api/v1/news': { get: { summary: 'Posts page entries', responses: { 200: { description: 'ok' } } } },
    '/api/v1/devlogs': { get: { summary: 'Devlogs', responses: { 200: { description: 'ok' } } } },
    '/api/v1/verify': { get: { summary: 'Is this file or token really ours? ?sha256=... or ?token=STBY1-...', responses: { 200: { description: 'ok' } } } },
    '/api/v1/registry': { get: { summary: 'Staff: hashes and stamps for a mod (?post_id=)', security: [{ bearer: [] }], responses: { 200: { description: 'ok' } } },
      post: { summary: 'Staff: register an official file hash', security: [{ bearer: [] }], responses: { 201: { description: 'created' } } } },
    '/api/v1/stamps': { post: { summary: 'Staff: issue a signed stamp token for a mod release', security: [{ bearer: [] }], responses: { 201: { description: 'created' } } } },
    '/api/v1/me': { get: { summary: 'Who the key belongs to', security: [{ bearer: [] }], responses: { 200: { description: 'ok' } } } },
    '/api/v1/license': { get: { summary: 'License text', responses: { 200: { description: 'ok' } } } },
  },
});

/* ---------- main entry ---------- */
async function handle(c) {
  const { req, res, pathname, method } = c;
  c.rid = rid();

  if (method === 'OPTIONS' && pathname.startsWith('/api/v1')) {       // CORS preflight: reads only
    v1Headers(c);
    res.statusCode = 204;
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
    res.end(); return true;
  }

  /* ----- maintenance ----- */
  if (pathname === '/api/maintenance' && method === 'GET') {
    const m = await getMaint(c, true);
    let canToggle = false;
    if (cookieVal(req, 'shek_session')) { const a = await c.getAuth(req); canToggle = !!(a && a.perms && a.perms.has('maintenance')); }
    c.send(res, 200, { on: !!m.on, message: m.message || '', eta: m.eta || 0, autoOff: !!m.autoOff, since: m.since || 0, by: canToggle ? (m.by || '') : undefined, forced: !!m.forced, canToggle, bypass: bypassOk(req), serverTime: Date.now() });
    return true;
  }
  if (pathname === '/api/maintenance' && method === 'PUT') {
    const auth = await c.getAuth(req);
    if (!c.requirePerm(res, auth, 'maintenance')) return true;
    let b; try { b = await c.readJson(req, 10_000); } catch { c.send(res, 400, { error: 'Bad request.' }); return true; }
    const eta = Number(b.eta) > Date.now() ? Math.min(Number(b.eta), Date.now() + 30 * 86400e3) : 0;
    const v = { on: !!b.on, message: clean(b.message, 300), eta, autoOff: !!b.autoOff && !!eta, since: b.on ? Date.now() : 0, by: auth.owner ? 'owner' : auth.user.username };
    const db = await c.getDb();
    await db.execute({ sql: 'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', args: ['maintenance', JSON.stringify(v)] });
    mcache = { t: 0, v: null };
    c.send(res, 200, Object.assign({ ok: true, forced: process.env.MAINTENANCE_MODE === '1' }, v), v.on ? { 'Set-Cookie': bypassCookie(req) } : {});
    return true;
  }
  if (pathname === '/api/maintenance/pass' && method === 'POST') {
    const auth = await c.getAuth(req);
    if (!c.requirePerm(res, auth, 'maintenance')) return true;
    c.send(res, 200, { ok: true }, { 'Set-Cookie': bypassCookie(req) });
    return true;
  }

  /* ----- loading screen settings (public read, owner write) ----- */
  if (pathname === '/api/loader') {
    const db = await c.getDb();
    const defaults = { enabled: true, once: true, minMs: 1200, maxMs: 5000, text: 'loading', art: '' };
    if (method === 'GET') {
      let v = {};
      try { const r = (await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['loader'] })).rows[0]; if (r) v = JSON.parse(String(r.value)); } catch (e) { /* defaults */ }
      c.send(res, 200, Object.assign({}, defaults, v), { 'Cache-Control': 'public, max-age=0, s-maxage=30, stale-while-revalidate=120' });
      return true;
    }
    if (method === 'PUT') {
      const auth = await c.getAuth(req);
      if (!auth || !auth.owner) { c.send(res, auth ? 403 : 401, { error: 'Only the owner can change the loading screen.' }); return true; }
      let b; try { b = await c.readJson(req, 20_000); } catch { c.send(res, 400, { error: 'Bad request.' }); return true; }
      const art = String(b.art || '').replace(/\r/g, '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').split('\n').slice(0, 60).map((l) => l.slice(0, 160).replace(/\s+$/, '')).join('\n').slice(0, 4000);
      const v = { enabled: !!b.enabled, once: !!b.once, minMs: num(b.minMs, 1200, 0, 10000), maxMs: num(b.maxMs, 5000, 500, 15000), text: clean(b.text, 40), art };
      if (v.maxMs < v.minMs) v.maxMs = v.minMs;
      await db.execute({ sql: 'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', args: ['loader', JSON.stringify(v)] });
      c.send(res, 200, Object.assign({ ok: true }, v));
      return true;
    }
    c.send(res, 405, { error: 'Method not allowed.' }); return true;
  }

  if (await gate(c)) return true;

  /* ----- API keys (managed from the site, logged-in only; a key can never make keys) ----- */
  if (pathname === '/api/keys' || /^\/api\/keys\/\d+$/.test(pathname)) {
    if (req.headers.authorization) { c.send(res, 403, { error: 'API keys are managed from the website, not with a key.' }); return true; }
    const auth = await c.getAuth(req);
    if (!auth) { c.send(res, 401, { error: 'Log in first.' }); return true; }
    if (auth.banned) { c.send(res, 403, { error: c.banMessage(auth.banned), banned: auth.banned }); return true; }
    const uid = auth.owner ? 0 : Number(auth.user.id);
    const db = await c.getDb(); await ensureTables(db);
    const view = (r) => ({ id: Number(r.id), kid: r.kid, name: r.name, scopes: String(r.scopes).split(','), owner: r.owner_name, created: Number(r.created_at), lastUsed: Number(r.last_used) || null, expires: Number(r.expires_at) || null, revoked: !!Number(r.revoked) });
    if (pathname === '/api/keys' && method === 'GET') {
      const all = auth.owner && c.url.searchParams.get('all') === '1';
      const r = await db.execute({ sql: all ? 'SELECT * FROM api_keys ORDER BY id DESC LIMIT 200' : 'SELECT * FROM api_keys WHERE user_id = ? ORDER BY id DESC', args: all ? [] : [uid] });
      c.send(res, 200, { keys: r.rows.map(view), max: MAX_KEYS });
      return true;
    }
    if (pathname === '/api/keys' && method === 'POST') {
      let b; try { b = await c.readJson(req, 5000); } catch { c.send(res, 400, { error: 'Bad request.' }); return true; }
      const name = clean(b.name, 40);
      if (!name) { c.send(res, 400, { error: 'Give the key a name (what is it for?).' }); return true; }
      const scopes = [...new Set((Array.isArray(b.scopes) ? b.scopes : ['read']).filter((s) => KEY_SCOPES.includes(s)))];
      if (!scopes.length) scopes.push('read');
      if (scopes.includes('write') && !['post', 'edit', 'delete'].some((p) => auth.perms.has(p))) { c.send(res, 403, { error: 'Your account cannot manage mods, so it cannot make a write key.' }); return true; }
      const have = Number((await db.execute({ sql: 'SELECT COUNT(*) n FROM api_keys WHERE user_id = ? AND revoked = 0', args: [uid] })).rows[0].n);
      if (have >= MAX_KEYS) { c.send(res, 400, { error: `You can have ${MAX_KEYS} active keys. Revoke one first.` }); return true; }
      const days = num(b.days, 180, 1, 365);
      const kid = crypto.randomBytes(6).toString('hex').replace(/[^a-z0-9]/g, 'a').slice(0, 8);
      const full = `sbk_${kid}_${crypto.randomBytes(24).toString('base64url')}`;
      const now = Date.now();
      await db.execute({ sql: 'INSERT INTO api_keys (kid, hash, name, scopes, user_id, owner_name, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)', args: [kid, sha256hex('key:' + full), name, scopes.join(','), uid, auth.owner ? 'owner' : auth.user.username, now, now + days * 86400e3] });
      c.send(res, 201, { key: full, note: 'Copy this now. It is never shown again.', info: view((await db.execute({ sql: 'SELECT * FROM api_keys WHERE kid = ?', args: [kid] })).rows[0]) });
      return true;
    }
    const km = pathname.match(/^\/api\/keys\/(\d+)$/);
    if (km && method === 'DELETE') {
      const r = await db.execute({ sql: 'UPDATE api_keys SET revoked = 1 WHERE id = ?' + (auth.owner ? '' : ' AND user_id = ?'), args: auth.owner ? [Number(km[1])] : [Number(km[1]), uid] });
      c.send(res, r.rowsAffected ? 200 : 404, { ok: !!r.rowsAffected });
      return true;
    }
    c.send(res, 405, { error: 'Method not allowed.' }); return true;
  }

  /* ----- /api/v1 ----- */
  if (!/^\/api\/v1(\/|$)/.test(pathname)) return false;
  v1Headers(c);
  const db = await c.getDb(); await ensureTables(db);
  const sub = pathname.slice('/api/v1'.length) || '/';
  const base = baseUrl(req);

  // identify + rate limit (keys get 600/min each, everyone else 120/min per connection)
  let who = null;
  if (req.headers.authorization) {
    who = await keyAuth(c);
    if (who && who.error) return err(c, 401, who.error);
  }
  if (limit(c, who && who.key.kid !== 'session' ? 'k:' + who.key.kid : 'ip:' + c.ip, who && who.key.kid !== 'session' ? 600 : 120, 60_000)) return err(c, 429, 'Too many requests. Slow down or use an API key.');
  const getLike = method === 'GET' || method === 'HEAD';
  // The site's own staff pages call these same endpoints with the login cookie (same-origin checks already ran).
  if (!who && cookieVal(req, 'shek_session')) {
    const a = await c.getAuth(req);
    if (a && a.banned) return err(c, 403, c.banMessage(a.banned), { banned: true });
    if (a) who = { key: { kid: 'session', name: 'login', scopes: ['session'] }, auth: a, owner: !!a.owner };
  }
  if (!getLike && !who) return err(c, 401, 'Writes need an API key: Authorization: Bearer sbk_...');
  const need = (perm) => {
    if (!who) { err(c, 401, 'Send an API key (Authorization: Bearer sbk_...).'); return false; }
    if (!who.auth.perms.has(perm)) { err(c, 403, `This key cannot do that. It needs the "write" scope and an account with the "${perm}" permission.`); return false; }
    return true;
  };
  const stampBy = () => (who.owner ? 'owner' : who.auth.user.username) + ' (api)';

  if (sub === '/' && getLike) return out(c, 200, { name: 'standy.best API', version: API_VERSION, docs: base + '/api-docs/', openapi: base + '/api/v1/openapi.json', license: LICENSE, endpoints: ['/status', '/stats', '/mods', '/mods/{id}', '/news', '/devlogs', '/verify', '/license', '/me'] }, { cache: 60 });
  if (sub === '/openapi.json' && getLike) return out(c, 200, OPENAPI(base), { cache: 300 });
  if (sub === '/license' && getLike) return out(c, 200, LICENSE, { cache: 3600 });
  if (sub === '/status' && getLike) { const m = await getMaint(c); return out(c, 200, { ok: true, version: API_VERSION, time: Date.now(), maintenance: { on: !!m.on, message: m.message || '', eta: m.eta || 0 } }); }

  if (sub === '/me' && getLike) {
    if (!who) return err(c, 401, 'Send an API key.');
    return out(c, 200, { key: who.key, account: who.owner ? { owner: true } : { username: who.auth.user.username }, effective_permissions: [...who.auth.perms] });
  }

  if (sub === '/stats' && getLike) {
    const t = (await db.execute('SELECT COUNT(*) n, COALESCE(SUM(downloads),0) d FROM posts')).rows[0];
    const bs = (await db.execute('SELECT status, COUNT(*) n FROM posts GROUP BY status')).rows;
    return out(c, 200, { mods: Number(t.n), downloads: Number(t.d), by_status: Object.fromEntries(bs.map((r) => [r.status, Number(r.n)])) }, { cache: 30 });
  }

  /* mods */
  if (sub === '/mods' && getLike) {
    const q = clean(c.url.searchParams.get('q') || '', 80), st = c.url.searchParams.get('status') || '', au = clean(c.url.searchParams.get('author') || '', 60);
    const where = [], args = [];
    if (q) { const like = '%' + q.replace(/[\\%_]/g, (x) => '\\' + x) + '%'; where.push("(p.title LIKE ? ESCAPE '\\' OR p.author LIKE ? ESCAPE '\\' OR p.description LIKE ? ESCAPE '\\')"); args.push(like, like, like); }
    if (st) { if (!c.STATUSES.includes(st)) return err(c, 400, 'Unknown status. Use one of: ' + c.STATUSES.join(', ')); where.push('p.status = ?'); args.push(st); }
    if (au) { where.push('lower(p.author) = ?'); args.push(au.toLowerCase()); }
    if (c.url.searchParams.get('has_apk') === '1') where.push("EXISTS (SELECT 1 FROM mod_files f WHERE f.post_id = p.id AND f.direct_url != '')");
    const order = { new: 'p.id DESC', old: 'p.id ASC', downloads: 'p.downloads DESC, p.id DESC', title: 'p.title COLLATE NOCASE ASC' }[c.url.searchParams.get('sort') || 'new'];
    if (!order) return err(c, 400, 'sort must be new, old, downloads or title.');
    const limitN = num(c.url.searchParams.get('limit'), 30, 1, 100), offset = num(c.url.searchParams.get('offset'), 0, 0, 1_000_000);
    const w = where.length ? ' WHERE ' + where.join(' AND ') : '';
    const total = Number((await db.execute({ sql: 'SELECT COUNT(*) n FROM posts p' + w, args })).rows[0].n);
    const rows = (await db.execute({ sql: c.POST_SELECT + w + ' ORDER BY ' + order + ' LIMIT ? OFFSET ?', args: [...args, limitN, offset] })).rows;
    const files = rows.length ? (await db.execute({ sql: `SELECT * FROM mod_files WHERE post_id IN (${rows.map(() => '?').join(',')})`, args: rows.map((r) => Number(r.id)) })).rows : [];
    const fm = new Map(files.map((f) => [Number(f.post_id), f]));
    return out(c, 200, { total, limit: limitN, offset, license: LICENSE.short, mods: rows.map((r) => modOut(c, r, fm.get(Number(r.id)))) }, { cache: 30 });
  }
  if (sub === '/mods' && method === 'POST') {
    if (!need('post')) return true;
    let b; try { b = await c.readJson(req, 20_000); } catch { return err(c, 400, 'Bad JSON.'); }
    const { post, error } = c.validatePost(b);
    if (error) return err(c, 400, error);
    const ins = await db.execute({ sql: 'INSERT INTO posts (title, author, status, description, file_link, version) VALUES (?,?,?,?,?,?)', args: [post.title, post.author, post.status, post.description, post.file_link, post.version] });
    const row = (await db.execute({ sql: c.POST_SELECT + ' WHERE p.id = ?', args: [Number(ins.lastInsertRowid)] })).rows[0];
    return out(c, 201, modOut(c, row, null));
  }
  const mm = sub.match(/^\/mods\/(\d+)(?:\/(download|file))?$/);
  if (mm) {
    const id = Number(mm[1]);
    if (!mm[2] && getLike) {
      const row = (await db.execute({ sql: c.POST_SELECT + ' WHERE p.id = ?', args: [id] })).rows[0];
      if (!row) return err(c, 404, 'No mod with that id.');
      const f = (await db.execute({ sql: 'SELECT * FROM mod_files WHERE post_id = ?', args: [id] })).rows[0];
      return out(c, 200, modOut(c, row, f), { cache: 30 });
    }
    if (!mm[2] && method === 'PUT') {
      if (!need('edit')) return true;
      let b; try { b = await c.readJson(req, 20_000); } catch { return err(c, 400, 'Bad JSON.'); }
      const { post, error } = c.validatePost(b);
      if (error) return err(c, 400, error);
      const up = await db.execute({ sql: 'UPDATE posts SET title=?, author=?, status=?, description=?, file_link=?, version=? WHERE id=?', args: [post.title, post.author, post.status, post.description, post.file_link, post.version, id] });
      if (!up.rowsAffected) return err(c, 404, 'No mod with that id.');
      const row = (await db.execute({ sql: c.POST_SELECT + ' WHERE p.id = ?', args: [id] })).rows[0];
      return out(c, 200, modOut(c, row, (await db.execute({ sql: 'SELECT * FROM mod_files WHERE post_id = ?', args: [id] })).rows[0]));
    }
    if (!mm[2] && method === 'DELETE') {
      if (!need('delete')) return true;
      await db.execute({ sql: 'DELETE FROM post_images WHERE post_id = ?', args: [id] });
      await db.execute({ sql: 'DELETE FROM mod_files WHERE post_id = ?', args: [id] });
      const del = await db.execute({ sql: 'DELETE FROM posts WHERE id = ?', args: [id] });
      return out(c, del.rowsAffected ? 200 : 404, { ok: !!del.rowsAffected });
    }
    if (mm[2] === 'download' && getLike) {
      const row = (await db.execute({ sql: 'SELECT id, status, file_link FROM posts WHERE id = ?', args: [id] })).rows[0];
      if (!row || row.status === 'Soon') return err(c, 404, 'That mod has no download.');
      const f = (await db.execute({ sql: 'SELECT direct_url FROM mod_files WHERE post_id = ?', args: [id] })).rows[0];
      const key = c.ip + ':' + id, now = Date.now();
      if (!dlSeen.has(key) || now - dlSeen.get(key) > 60 * 60 * 1000) {
        dlSeen.set(key, now); if (dlSeen.size > 5000) dlSeen.clear();
        await db.execute({ sql: 'UPDATE posts SET downloads = downloads + 1 WHERE id = ?', args: [id] });
      }
      const link = String((f && f.direct_url) || row.file_link);
      const target = /^https?:\/\//i.test(link) ? link : (/^[a-z][a-z0-9+.-]*:/i.test(link) ? '/' : '/' + encodeURI(link.replace(/^\/+/, '')));
      res.statusCode = 302; res.setHeader('Location', target); res.setHeader('Cache-Control', 'no-store'); res.end();
      return true;
    }
    if (mm[2] === 'file' && method === 'PUT') {
      if (!need('edit')) return true;
      let b; try { b = await c.readJson(req, 10_000); } catch { return err(c, 400, 'Bad JSON.'); }
      const f = { direct_url: clean(b.apk_url, 500), sha256: clean(b.sha256, 64).toLowerCase(), package: clean(b.package, 150), size: Math.max(0, Math.floor(Number(b.size) || 0)), obb_url: clean(b.obb_url, 500), notes: clean(b.notes, 500) };
      if (f.direct_url && !HTTPS_RE.test(f.direct_url)) return err(c, 400, 'apk_url must be a direct https:// link.');
      if (f.obb_url && !HTTPS_RE.test(f.obb_url)) return err(c, 400, 'obb_url must be a direct https:// link.');
      if (f.sha256 && !SHA_RE.test(f.sha256)) return err(c, 400, 'sha256 must be 64 hex characters.');
      if (f.package && !PKG_RE.test(f.package)) return err(c, 400, 'package must look like com.example.app');
      if (f.size > 4e9) return err(c, 400, 'size is too big.');
      if (!(await db.execute({ sql: 'SELECT 1 FROM posts WHERE id = ?', args: [id] })).rows.length) return err(c, 404, 'No mod with that id.');
      await db.execute({ sql: 'INSERT INTO mod_files (post_id, direct_url, sha256, package, size, obb_url, notes, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(post_id) DO UPDATE SET direct_url=excluded.direct_url, sha256=excluded.sha256, package=excluded.package, size=excluded.size, obb_url=excluded.obb_url, notes=excluded.notes, updated_at=excluded.updated_at', args: [id, f.direct_url, f.sha256, f.package, f.size, f.obb_url, f.notes, Date.now()] });
      if (f.sha256) await db.execute({ sql: 'INSERT OR IGNORE INTO mod_hashes (post_id, sha256, label, added_by, created_at) VALUES (?,?,?,?,?)', args: [id, f.sha256, 'sideload file', stampBy(), Date.now()] });
      return out(c, 200, { ok: true, sideload: f });
    }
    if (mm[2] === 'file' && getLike) {
      const f = (await db.execute({ sql: 'SELECT * FROM mod_files WHERE post_id = ?', args: [id] })).rows[0];
      return f ? out(c, 200, { apk_url: f.direct_url || null, sha256: f.sha256 || null, package: f.package || null, size: Number(f.size) || null, obb_url: f.obb_url || null, notes: f.notes }, { cache: 30 }) : err(c, 404, 'No sideload info for that mod.');
    }
  }

  /* news + devlogs (read only) */
  if ((sub === '/news' || sub === '/devlogs') && getLike) {
    const t = sub === '/news' ? 'news_posts' : 'devlogs';
    const rows = (await db.execute(`SELECT * FROM ${t} ORDER BY ${t === 'news_posts' ? 'pinned DESC, ' : ''}id DESC LIMIT ${num(c.url.searchParams.get('limit'), 20, 1, 50)}`)).rows;
    return out(c, 200, { license: LICENSE.short, items: rows.map((r) => ({ id: Number(r.id), title: r.title, body: r.body, author: r.author, created: Number(r.created_at), updated: Number(r.updated_at), pinned: t === 'news_posts' ? !!Number(r.pinned) : undefined })) }, { cache: 60 });
  }

  /* verify: is this file or token really ours? (public) */
  if (sub === '/verify' && getLike) {
    const sha = (c.url.searchParams.get('sha256') || '').trim().toLowerCase(), tok = c.url.searchParams.get('token') || '';
    if (!sha && !tok) return err(c, 400, 'Pass ?sha256=<64 hex> or ?token=STBY1-...');
    const modInfo = async (pid) => { const r = (await db.execute({ sql: 'SELECT id, title, author FROM posts WHERE id = ?', args: [pid] })).rows[0]; return r ? { id: Number(r.id), title: r.title, author: r.author, page: base + '/mod/' + r.id } : null; };
    if (sha) {
      if (!SHA_RE.test(sha)) return err(c, 400, 'sha256 must be 64 hex characters.');
      const rows = (await db.execute({ sql: 'SELECT post_id, label, created_at FROM mod_hashes WHERE sha256 = ?', args: [sha] })).rows;
      const matches = []; for (const r of rows) matches.push({ mod: await modInfo(Number(r.post_id)), label: r.label, registered: Number(r.created_at) });
      return out(c, 200, { checked: 'sha256', match: matches.length > 0, matches, note: matches.length ? 'This exact file is one we registered as official.' : 'No exact match. A changed, repacked or re-signed file will not match; check for a stamp token too.' });
    }
    const p = parseStamp(tok);
    if (!p) return out(c, 200, { checked: 'token', match: false, note: 'Not a valid standy.best stamp token.' });
    const row = (await db.execute({ sql: 'SELECT * FROM mod_stamps WHERE post_id = ? AND nonce = ?', args: [p.postId, p.nonce] })).rows[0];
    if (!row) return out(c, 200, { checked: 'token', match: false, note: 'The signature is valid but this token was never issued (or was removed).' });
    return out(c, 200, { checked: 'token', match: true, mod: await modInfo(p.postId), label: row.label, issued: Number(row.created_at), note: 'Signed by standy.best and issued for this mod.' });
  }

  /* registry + stamps (staff) */
  if (sub === '/registry' && getLike) {
    if (!need('edit')) return true;
    const pid = num(c.url.searchParams.get('post_id'), 0, 0, 1e9);
    if (!pid) return err(c, 400, 'post_id is required.');
    const h = (await db.execute({ sql: 'SELECT id, sha256, label, added_by, created_at FROM mod_hashes WHERE post_id = ? ORDER BY id DESC', args: [pid] })).rows;
    const s = (await db.execute({ sql: 'SELECT id, nonce, label, issued_by, created_at FROM mod_stamps WHERE post_id = ? ORDER BY id DESC', args: [pid] })).rows;
    return out(c, 200, { post_id: pid, hashes: h.map((r) => ({ id: Number(r.id), sha256: r.sha256, label: r.label, by: r.added_by, at: Number(r.created_at) })),
      stamps: s.map((r) => ({ id: Number(r.id), token: `STBY1-${pid}-${r.nonce}-${stampSig(pid, r.nonce)}`, label: r.label, by: r.issued_by, at: Number(r.created_at) })) });
  }
  if (sub === '/registry' && method === 'POST') {
    if (!need('edit')) return true;
    let b; try { b = await c.readJson(req, 5000); } catch { return err(c, 400, 'Bad JSON.'); }
    const pid = Number(b.post_id), sha = clean(b.sha256, 64).toLowerCase();
    if (!Number.isSafeInteger(pid) || pid < 1 || !SHA_RE.test(sha)) return err(c, 400, 'post_id and a 64-character sha256 are required.');
    if (!(await db.execute({ sql: 'SELECT 1 FROM posts WHERE id = ?', args: [pid] })).rows.length) return err(c, 404, 'No mod with that id.');
    await db.execute({ sql: 'INSERT OR IGNORE INTO mod_hashes (post_id, sha256, label, added_by, created_at) VALUES (?,?,?,?,?)', args: [pid, sha, clean(b.label, 80), stampBy(), Date.now()] });
    return out(c, 201, { ok: true });
  }
  const rm = sub.match(/^\/registry\/(\d+)$/);
  if (rm && method === 'DELETE') {
    if (!need('edit')) return true;
    const d = await db.execute({ sql: 'DELETE FROM mod_hashes WHERE id = ?', args: [Number(rm[1])] });
    return out(c, d.rowsAffected ? 200 : 404, { ok: !!d.rowsAffected });
  }
  if (sub === '/stamps' && method === 'POST') {
    if (!need('edit')) return true;
    let b; try { b = await c.readJson(req, 5000); } catch { return err(c, 400, 'Bad JSON.'); }
    const pid = Number(b.post_id);
    if (!Number.isSafeInteger(pid) || pid < 1) return err(c, 400, 'post_id is required.');
    if (!(await db.execute({ sql: 'SELECT 1 FROM posts WHERE id = ?', args: [pid] })).rows.length) return err(c, 404, 'No mod with that id.');
    const nonce = crypto.randomBytes(5).toString('hex');
    await db.execute({ sql: 'INSERT INTO mod_stamps (post_id, nonce, label, issued_by, created_at) VALUES (?,?,?,?,?)', args: [pid, nonce, clean(b.label, 80), stampBy(), Date.now()] });
    const token = `STBY1-${pid}-${nonce}-${stampSig(pid, nonce)}`;
    return out(c, 201, { token, embed_text: `standy.best official release\n${token}\nVerify: ${base}/verify/\nLicense: ${LICENSE.short} (${LICENSE.url})\n` });
  }

  return err(c, 404, 'Unknown API route. See ' + base + '/api-docs/');
}

module.exports = { handle, getMaint, bypassOk, LICENSE };
