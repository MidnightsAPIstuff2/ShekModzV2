'use strict';
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { createClient } = require('@libsql/client');

const scrypt = promisify(crypto.scrypt);

const SESSION_TTL_S = 60 * 60 * 24 * 7; // 7 days
const STATUSES = ['Tested & Working', 'Not Tested', 'Not Working', 'Soon', 'Patched'];
const THEMES = ['default', 'summer', 'fall', 'winter', 'spring'];
const ANNOUNCE_TYPES = ['popup', 'bar'];
const ANNOUNCE_MAX = 500;
const SOUND_CHUNK = 2 * 1024 * 1024;          // files are stored and sent in 2 MB pieces so no request or response is ever big
const SOUND_MAX = 25 * 1024 * 1024;           // per file
const SOUND_TOTAL_MAX = 1024 * 1024 * 1024;   // whole library
const BETA_CHUNK = 2 * 1024 * 1024;           // beta APKs use the same small-pieces idea
const BETA_MAX = 2048 * 1024 * 1024;          // per APK (2 GB)
const BETA_TOTAL_MAX = 4096 * 1024 * 1024;    // all beta APKs together (4 GB). Must fit inside your Turso plan's storage.

/* ---------- Roles & permissions ----------
   The owner (whoever knows ADMIN_PASSWORD) is not an account: they can do everything,
   and they are the only one who can manage accounts (roles, permissions, bans). */
const PERMISSIONS = [
  { key: 'post', label: 'Post new mods' },
  { key: 'edit', label: 'Edit mods' },
  { key: 'delete', label: 'Delete mods' },
  { key: 'announce', label: 'Send announcements' },
  { key: 'theme', label: 'Change site theme' },
  { key: 'inbox', label: 'Answer takedown & update requests' },
  { key: 'devlog', label: 'Post devlogs' },
  { key: 'sounds', label: 'Upload sounds' },
  { key: 'beta', label: 'Beta page (upload & download test APKs)' },
  { key: 'staffchat', label: 'Staff chat (terminal chat for the team)' },
  { key: 'publish', label: 'Publishing requests (read, accept, decline, reply)' },
  { key: 'rules', label: 'Edit the rules / TOS page (the owner approves changes)' },
  { key: 'posts', label: 'Write posts on the Posts page' },
  { key: 'chatmod', label: 'Moderate the chatroom (kick, ban, delete messages)' },
  { key: 'maintenance', label: 'Turn maintenance mode on and off' },
];
const PERM_KEYS = PERMISSIONS.map((p) => p.key);
const ROLES = {
  member: { label: 'Member', perms: [] },
  mod_maker: { label: 'Mod Maker', perms: ['post'] },
  moderator: { label: 'Moderator', perms: ['delete', 'staffchat', 'publish', 'chatmod'] },
  admin: { label: 'Admin', perms: PERM_KEYS },
  custom: { label: 'Custom', perms: null }, // picked by the owner, stored per account
};
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_BAN_DAYS = 7;
const USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;

/* ---------- Database (libSQL: Turso in production, a local file in dev) ---------- */
let client;
let ready;
function getDb() {
  if (!client) {
    client = createClient({
      url: process.env.TURSO_DATABASE_URL || process.env.DATABASE_URL || 'file:shek.db',
      authToken: process.env.TURSO_AUTH_TOKEN || undefined,
    });
  }
  if (!ready) {
    ready = (async () => {
      await client.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
      await client.execute(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        username_lower TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        permissions TEXT NOT NULL DEFAULT '',
        banned_until INTEGER NOT NULL DEFAULT 0,
        ban_reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (date('now'))
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS user_ips (
        user_id INTEGER NOT NULL,
        ip_hash TEXT NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, ip_hash)
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS ip_bans (
        ip_hash TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        until INTEGER NOT NULL,
        reason TEXT NOT NULL DEFAULT ''
      )`);
      await client.execute('CREATE INDEX IF NOT EXISTS ip_bans_hash ON ip_bans (ip_hash)');
      await client.execute(`CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        post_id INTEGER NOT NULL,
        post_title TEXT NOT NULL,
        type TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        name TEXT NOT NULL,
        contact TEXT NOT NULL DEFAULT '',
        user_id INTEGER NOT NULL DEFAULT 0,
        unread INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS request_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id INTEGER NOT NULL,
        sender TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`);
      await client.execute('CREATE INDEX IF NOT EXISTS request_messages_req ON request_messages (request_id)');
      await client.execute(`CREATE TABLE IF NOT EXISTS publish_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        mod_name TEXT NOT NULL,
        game TEXT NOT NULL,
        link TEXT NOT NULL,
        players INTEGER NOT NULL DEFAULT 0,
        description TEXT NOT NULL,
        name TEXT NOT NULL,
        contact TEXT NOT NULL DEFAULT '',
        user_id INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        note TEXT NOT NULL DEFAULT '',
        unread INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS publish_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id INTEGER NOT NULL,
        sender TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`);
      await client.execute('CREATE INDEX IF NOT EXISTS publish_messages_req ON publish_messages (request_id)');
      await client.execute(`CREATE TABLE IF NOT EXISTS pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        html TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (date('now'))
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        author TEXT NOT NULL,
        status TEXT NOT NULL,
        description TEXT NOT NULL,
        file_link TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (date('now'))
      )`);
      try { await client.execute("ALTER TABLE posts ADD COLUMN version TEXT NOT NULL DEFAULT ''"); } catch (e) { /* column already there */ }
      try { await client.execute("ALTER TABLE posts ADD COLUMN downloads INTEGER NOT NULL DEFAULT 0"); } catch (e) { /* column already there */ }
      await client.execute(`CREATE TABLE IF NOT EXISTS post_images (
        post_id INTEGER PRIMARY KEY,
        mime TEXT NOT NULL,
        data TEXT NOT NULL,
        updated INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS user_profiles (
        user_id INTEGER PRIMARY KEY,
        bio TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT '',
        pronouns TEXT NOT NULL DEFAULT '',
        game TEXT NOT NULL DEFAULT '',
        accent TEXT NOT NULL DEFAULT '',
        links TEXT NOT NULL DEFAULT '[]',
        updated INTEGER NOT NULL DEFAULT 0
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS profile_images (
        user_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        mime TEXT NOT NULL,
        data TEXT NOT NULL,
        updated INTEGER NOT NULL,
        PRIMARY KEY (user_id, kind)
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS staff_chat (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL DEFAULT 0,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        text TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS devlogs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        author TEXT NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )`);

      await client.execute(`CREATE TABLE IF NOT EXISTS news_posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        author TEXT NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        pinned INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS login_fails (
        ip_hash TEXT NOT NULL,
        at INTEGER NOT NULL
      )`);
      await client.execute('CREATE INDEX IF NOT EXISTS login_fails_ip ON login_fails (ip_hash, at)');
      // one-time devlog entry describing this update (the team can edit or delete it like any other devlog)
      try {
        const seeded = (await client.execute({ sql: 'SELECT 1 FROM settings WHERE key = ?', args: ['seed_devlog_v3'] })).rows.length;
        if (!seeded) {
          const t = Date.now();
          await client.execute({ sql: 'INSERT INTO devlogs (title, body, author, user_id, created_at, updated_at) VALUES (?,?,?,?,?,?)', args: [
            'v3: new look, Posts, and security fixes',
            [
              'The site got a big update.',
              '',
              'Look and feel',
              '- Panels, menus and buttons now use a frosted "liquid glass" style. Same colors and themes as before.',
              '- Mod cards, the stats panel and profiles tilt toward your mouse. It switches off on phones and if your device asks for reduced motion.',
              '- Cleaner wording: fewer capital letters and symbols, normal sentences.',
              '',
              'New',
              '- Posts page: news and write-ups from the team. Admins write them, everyone can read them.',
              '- What\'s new button: the latest devlogs in one place, with a dot when there is something you have not read.',
              '- Rules page, profiles, "Publish my mod" requests and download counts are all live.',
              '',
              'Security',
              '- Login attempts are now limited across the whole site, so guessing passwords gets blocked even if the server restarts.',
              '- Every action that changes data now checks it came from this site.',
              '- New protections against other sites framing standy.best and against content-type tricks.',
              '- Very weak passwords (like "password" or your username) are refused when you sign up.',
            ].join('\n'),
            'standy.best', 0, t, t] });
          await client.execute({ sql: 'INSERT INTO settings (key, value) VALUES (?, ?)', args: ['seed_devlog_v3', '1'] });
        }
      } catch (e) { /* the seed is optional */ }

      await client.execute(`CREATE TABLE IF NOT EXISTS chat_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        room TEXT NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        name TEXT NOT NULL,
        body TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'msg',
        deleted INTEGER NOT NULL DEFAULT 0,
        del_at INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      )`);
      await client.execute('CREATE INDEX IF NOT EXISTS chat_messages_room ON chat_messages (room, id)');
      await client.execute(`CREATE TABLE IF NOT EXISTS chat_bans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        by_name TEXT NOT NULL,
        until INTEGER NOT NULL DEFAULT 0,
        active INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL
      )`);
      await client.execute('CREATE INDEX IF NOT EXISTS chat_bans_user ON chat_bans (user_id, active)');
      await client.execute(`CREATE TABLE IF NOT EXISTS chat_presence (
        pkey TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL DEFAULT 0,
        name TEXT NOT NULL,
        room TEXT NOT NULL,
        seen INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS sounds (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        filename TEXT NOT NULL,
        ext TEXT NOT NULL,
        size INTEGER NOT NULL,
        chunk INTEGER NOT NULL,
        chunks INTEGER NOT NULL,
        uploader TEXT NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        complete INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS sound_chunks (
        sound_id INTEGER NOT NULL,
        idx INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (sound_id, idx)
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS betas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        filename TEXT NOT NULL,
        size INTEGER NOT NULL,
        chunk INTEGER NOT NULL,
        chunks INTEGER NOT NULL,
        uploader TEXT NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        complete INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      )`);
      await client.execute(`CREATE TABLE IF NOT EXISTS beta_chunks (
        beta_id INTEGER NOT NULL,
        idx INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (beta_id, idx)
      )`);
      const n = Number((await client.execute('SELECT COUNT(*) AS n FROM posts')).rows[0].n);
      if (n === 0) {
        const seed = [
          ['Ultra Ray-Tracing Shaders FX', 'GfxGod', 'Tested & Working', 'Unlocks photorealistic global illumination, volumetric fog, and heavy SSR reflections. Tested on DirectX 12 engines.', 'https://example.com/mods/ultraraytracing.zip', '2026-09-24'],
          ['Speed Injector Tool v4.1', 'ShekDev', 'Not Tested', 'Memory tweak bypass for physics frame locking. High risk of desync; needs testing on public multiplayer servers.', 'https://example.com/files/speed_injector_v4.rar', '2026-09-25'],
          ['Legacy Menu HUD Patch', 'OldSchooler', 'Not Working', 'Restores the classic 2012 monochrome layout. Currently crashes on modern 1.4+ game patches. Needs fix.', 'https://example.com/patch/hud_legacy.7z', '2026-09-26'],
        ];
        for (const args of seed) {
          await client.execute({ sql: 'INSERT INTO posts (title, author, status, description, file_link, created_at) VALUES (?,?,?,?,?,?)', args });
        }
      }
    })().catch((e) => { ready = null; throw e; });
  }
  return ready.then(() => client);
}

/* ---------- Passwords (scrypt, salted) ---------- */
const DUMMY_SALT = Buffer.alloc(16, 7);
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(pw, salt, 64);
  return `${salt.toString('hex')}:${h.toString('hex')}`;
}
async function checkPw(pw, stored) {
  const [saltHex, hashHex] = String(stored).split(':');
  const expected = Buffer.from(hashHex || '', 'hex');
  if (!expected.length) return false;
  const actual = await scrypt(pw, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

/* ---------- Auth: owner (ADMIN_PASSWORD) and accounts ---------- */
const sha = (s) => crypto.createHash('sha256').update(s).digest();
function ownerPasswordOk(input) {
  const real = process.env.ADMIN_PASSWORD;
  if (!real || typeof input !== 'string') return false;
  return crypto.timingSafeEqual(sha(input), sha(real));
}
function sigKey() {
  return sha('shek-session:' + (process.env.SESSION_SECRET || '') + ':' + (process.env.ADMIN_PASSWORD || ''));
}
function makeToken() {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_S;
  const body = `v1.${exp}`;
  const sig = crypto.createHmac('sha256', sigKey()).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function ownerFromCookie(req) {
  if (!process.env.ADMIN_PASSWORD) return false;
  const token = parseCookies(req).shek_session;
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return false;
  const expected = crypto.createHmac('sha256', sigKey()).update(`${parts[0]}.${parts[1]}`).digest();
  let given; try { given = Buffer.from(parts[2], 'base64url'); } catch { return false; }
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return false;
  return Number(parts[1]) > Date.now() / 1000;
}

// Account sessions are signed with a random key kept in the database, so anyone who signs up
// (and so holds a signed cookie) can never use it to work out ADMIN_PASSWORD or SESSION_SECRET.
let userKeyCache;
async function getUserKey() {
  if (userKeyCache) return userKeyCache;
  const db = await getDb();
  const read = () => db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['user_session_key'] });
  let r = await read();
  if (!r.rows[0]) {
    await db.execute({ sql: 'INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)', args: ['user_session_key', crypto.randomBytes(32).toString('hex')] });
    r = await read();
  }
  userKeyCache = Buffer.from(String(r.rows[0].value), 'hex');
  return userKeyCache;
}
async function makeUserToken(id) {
  const body = `u1.${id}.${Math.floor(Date.now() / 1000) + SESSION_TTL_S}`;
  const sig = crypto.createHmac('sha256', await getUserKey()).update(body).digest('base64url');
  return `${body}.${sig}`;
}
async function userIdFromCookie(req) {
  const token = parseCookies(req).shek_session;
  if (!token) return null;
  const p = token.split('.');
  if (p.length !== 4 || p[0] !== 'u1') return null;
  const expected = crypto.createHmac('sha256', await getUserKey()).update(`${p[0]}.${p[1]}.${p[2]}`).digest();
  let given; try { given = Buffer.from(p[3], 'base64url'); } catch { return null; }
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  if (!(Number(p[2]) > Date.now() / 1000)) return null;
  const id = Number(p[1]);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

function effectivePerms(u) {
  const role = ROLES[u.role] ? u.role : 'member';
  if (role === 'custom') return String(u.permissions || '').split(',').filter((p) => PERM_KEYS.includes(p));
  return ROLES[role].perms.slice();
}
function authForUser(u) {
  const until = Number(u.banned_until);
  if (until > Date.now()) return { owner: false, banned: { until, reason: String(u.ban_reason || '') }, perms: new Set() };
  return { owner: false, user: u, perms: new Set(effectivePerms(u)) };
}
/* ---------- IP tracking (for bans) ----------
   Only a keyed hash of the connection is stored, never the raw address. When the owner bans an
   account, the connections that account used in the last 24 hours are banned for the same time. */
const IP_WINDOW_MS = 24 * 60 * 60 * 1000;
function clientIp(req) {
  const h = req.headers;
  const raw = String(h['x-vercel-forwarded-for'] || h['x-real-ip'] || (h['x-forwarded-for'] || '').split(',')[0] || (req.socket && req.socket.remoteAddress) || '').trim();
  return raw.replace(/^::ffff:/i, '');
}
function normalizeIp(ip) {
  if (!ip.includes(':')) return ip;                       // IPv4
  // IPv6: people get a whole /64, so keep the first 4 groups
  let [head, tail] = ip.split('::');
  const a = head ? head.split(':') : [];
  const b = tail !== undefined && tail ? tail.split(':') : [];
  const groups = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return groups.slice(0, 4).map((g) => (g || '0').toLowerCase().replace(/^0+(?=.)/, '')).join(':');
}
function ipHash(req) {
  const ip = clientIp(req);
  if (!ip) return '';
  const key = 'ipban:' + (process.env.SESSION_SECRET || '') + ':' + (process.env.ADMIN_PASSWORD || '');
  return crypto.createHmac('sha256', key).update(normalizeIp(ip)).digest('base64url').slice(0, 22);
}
async function ipBanFor(req) {
  const h = ipHash(req);
  if (!h) return null;
  const db = await getDb();
  const r = (await db.execute({ sql: 'SELECT until, reason FROM ip_bans WHERE ip_hash = ? AND until > ? ORDER BY until DESC LIMIT 1', args: [h, Date.now()] })).rows[0];
  return r ? { until: Number(r.until), reason: String(r.reason || '') } : null;
}
const ipSeen = new Map();
async function recordIp(userId, req) {
  const h = ipHash(req);
  if (!h) return;
  const key = userId + ':' + h, now = Date.now();
  if (now - (ipSeen.get(key) || 0) < 30 * 60 * 1000) return;       // at most one write per 30 min
  ipSeen.set(key, now);
  if (ipSeen.size > 5000) ipSeen.clear();
  const db = await getDb();
  await db.execute({ sql: 'INSERT INTO user_ips (user_id, ip_hash, seen_at) VALUES (?,?,?) ON CONFLICT(user_id, ip_hash) DO UPDATE SET seen_at = excluded.seen_at', args: [userId, h, now] });
  if (Math.random() < 0.02) {                                       // tidy up old rows now and then
    await db.execute({ sql: 'DELETE FROM user_ips WHERE seen_at < ?', args: [now - 7 * 24 * 60 * 60 * 1000] }).catch(() => {});
    await db.execute({ sql: 'DELETE FROM ip_bans WHERE until < ?', args: [now] }).catch(() => {});
  }
}

// Who is making this request? Permissions are read from the database on every request,
// so a role change or ban takes effect immediately, without the person logging in again.
// A banned connection is treated as banned even when nobody is logged in.
async function getAuth(req) {
  if (ownerFromCookie(req)) return { owner: true, perms: new Set(PERM_KEYS) };
  let auth = null;
  const id = await userIdFromCookie(req);
  if (id) {
    const db = await getDb();
    const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [id] })).rows[0];
    auth = u ? authForUser(u) : null;
  }
  if (!auth || !auth.banned) {
    const ipb = await ipBanFor(req);
    if (ipb) return { owner: false, banned: ipb, ipBanned: true, perms: new Set() };
  }
  if (auth && auth.user) await recordIp(Number(auth.user.id), req).catch(() => {});
  return auth;
}
function sessionPayload(auth) {
  if (!auth) return { admin: false, owner: false, user: null, permissions: [] };
  if (auth.owner) return { admin: true, owner: true, user: null, permissions: [...auth.perms] };
  if (auth.banned) return { admin: false, owner: false, user: null, permissions: [], banned: auth.banned };
  const role = ROLES[auth.user.role] ? auth.user.role : 'member';
  return {
    admin: false, owner: false,
    user: { id: Number(auth.user.id), username: auth.user.username, role, roleLabel: ROLES[role].label },
    permissions: [...auth.perms],
  };
}
function userForOwner(u) {
  const until = Number(u.banned_until);
  const banned = until > Date.now();
  const role = ROLES[u.role] ? u.role : 'member';
  return {
    id: Number(u.id), username: u.username, role, roleLabel: ROLES[role].label,
    permissions: effectivePerms(u),
    bannedUntil: banned ? until : 0, banReason: banned ? String(u.ban_reason || '') : '',
    createdAt: u.created_at,
  };
}
const banMessage = (b) => `You are banned until ${new Date(b.until).toUTCString()}.` + (b.reason ? ` Reason: ${b.reason}` : '');

/* ---------- Rate limits (best effort: per warm serverless instance) ---------- */
const attempts = new Map();
const rateLimited = (ip) => {
  const now = Date.now();
  const rec = (attempts.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
  attempts.set(ip, rec);
  return rec.length >= 8;
};
const recordFailure = (ip) => attempts.get(ip).push(Date.now());

/* Login throttle that survives restarts and is shared by every server instance (the in-memory one below only
   covers a single warm instance, which a determined guesser could simply outrun). */
const LOGIN_WINDOW_MS = 15 * 60 * 1000, LOGIN_MAX_FAILS = 10;
async function loginLocked(db, req) {
  const h = ipHash(req); if (!h) return false;
  const n = Number((await db.execute({ sql: 'SELECT COUNT(*) AS n FROM login_fails WHERE ip_hash = ? AND at > ?', args: [h, Date.now() - LOGIN_WINDOW_MS] })).rows[0].n);
  return n >= LOGIN_MAX_FAILS;
}
async function loginFailed(db, req) {
  const h = ipHash(req); if (!h) return;
  await db.execute({ sql: 'INSERT INTO login_fails (ip_hash, at) VALUES (?, ?)', args: [h, Date.now()] });
  if (Math.random() < 0.05) await db.execute({ sql: 'DELETE FROM login_fails WHERE at < ?', args: [Date.now() - 24 * 60 * 60 * 1000] });
}
const COMMON_PASSWORDS = new Set(['password', 'password1', 'password123', '12345678', '123456789', '1234567890', 'qwertyui', 'qwerty123', 'iloveyou', 'letmein1', 'admin123', 'welcome1', 'abc12345', '11111111', '00000000', 'standybest', 'standy.best']);
const weakPassword = (pw, username) => COMMON_PASSWORDS.has(pw.toLowerCase()) || pw.toLowerCase() === String(username || '').toLowerCase() || /^(.)\1+$/.test(pw);
const reqRate = new Map();    // per connection: new requests (6/hour) and lookups/replies (60/10 min)
function reqLimited(ip, kind) {
  const win = kind === 'new' ? 60 * 60 * 1000 : 10 * 60 * 1000, max = kind === 'new' ? 6 : 60;
  const key = kind + ':' + ip, now = Date.now();
  const rec = (reqRate.get(key) || []).filter((t) => now - t < win);
  if (rec.length >= max) { reqRate.set(key, rec); return true; }
  rec.push(now); reqRate.set(key, rec);
  if (reqRate.size > 5000) reqRate.clear();
  return false;
}
const REQ_TYPES = ['takedown', 'update'];
/* ---- "Publish my mod" requests ---- */
const BLOCKED_GAMES = ['spooky scary', 'big scary', 'sig bcary', 'primal powers'];   // edit this list to change which games are refused
const normGame = (v) => String(v || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const isBlockedGame = (v) => { const n = normGame(v); return !!n && BLOCKED_GAMES.some((g) => n.includes(normGame(g))); };
const PUB_STATUSES = ['pending', 'approved', 'declined'];
const RULES_MAX = 20000;
const DEFAULT_RULES = `# Rules & Terms of Service
Last updated by the standy.best team. By using standy.best you agree to the points below.

# The basics
- Be decent to other people. No harassment, hate or threats.
- Do not post anything illegal, and nothing that sexualizes minors. That gets you banned and reported.
- No spam, scams, fake accounts or impersonating staff.
- Do not try to break, overload or hack the site.

# Mods and downloads
- Only post or request mods you made, or that you have permission to share.
- Mods must not contain malware, stealers, loggers or anything meant to harm players or their devices.
- Staff may mark a mod as Not Working, Patched or Soon, or remove it, at any time.
- Mods are used at your own risk. They can break or get you banned in a game. We are not responsible for that.
- Takedown requests are welcome: use the envelope button on a mod.

# Publish my mod
- Sending a request does not guarantee it gets published.
- Standards: active player count of about 5 or more, not a mod for Spooky Scary, Big Scary or Primal Powers, a good quality mod menu / mods, and an OK reputation as decided by staff.
- Staff decisions on publishing are final, but you can reply to the request and ask.

# Accounts and staff
- You are responsible for your account and password.
- Staff can warn, mute, ban or remove content to keep the site safe.
- Bans can be appealed by contacting the staff team.

# Privacy
- We keep what the site needs to run: your account name, your posts and requests, and a little technical data to stop abuse.
- We do not sell your data.

# Changes
- These rules can change. Keeping using the site means you accept the current version.
`;
const rulesLive = async (db) => {
  const r = (await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['rules_live'] })).rows[0];
  if (r) { try { const v = JSON.parse(r.value); if (v && typeof v.text === 'string') return v; } catch { /* fall through */ } }
  return { text: DEFAULT_RULES, updatedAt: 0, by: '' };
};
const rulesPending = async (db) => {
  const r = (await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['rules_pending'] })).rows[0];
  if (r) { try { const v = JSON.parse(r.value); if (v && typeof v.text === 'string') return v; } catch { /* none */ } }
  return null;
};

const dlSeen = new Map();   // ip+mod -> last counted time, so refreshing can't inflate a download count
const pubRate = new Map();
function pubLimited(ip, kind) {
  const win = kind === 'new' ? 60 * 60 * 1000 : 10 * 60 * 1000, max = kind === 'new' ? 4 : 60;
  const key = kind + ':' + ip, now = Date.now();
  const rec = (pubRate.get(key) || []).filter((t) => now - t < win);
  if (rec.length >= max) { pubRate.set(key, rec); return true; }
  rec.push(now); pubRate.set(key, rec);
  if (pubRate.size > 5000) pubRate.clear();
  return false;
}
async function loadPub(db, row, forStaff) {
  const msgs = (await db.execute({ sql: 'SELECT * FROM publish_messages WHERE request_id = ? ORDER BY id ASC', args: [Number(row.id)] })).rows.map(rowToMsg);
  return {
    id: Number(row.id), code: row.code, modName: row.mod_name, game: row.game, link: row.link, players: Number(row.players),
    description: row.description, name: row.name, status: row.status, createdAt: Number(row.created_at), updatedAt: Number(row.updated_at), messages: msgs,
    ...(forStaff ? { contact: row.contact, userId: Number(row.user_id), note: row.note, unread: !!Number(row.unread) } : {}),
  };
}
const REQ_MSG_MAX = 3000;
const REQ_THREAD_MAX = 40;
const newCode = (prefix = 'SM-') => {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return prefix + Array.from(crypto.randomBytes(10), (b) => alphabet[b % alphabet.length]).join('');
};
const cleanText = (v, max) => (typeof v === 'string' ? v.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, max) : '');
const rowToMsg = (m) => ({ id: Number(m.id), from: m.sender === 'dev' ? 'dev' : 'user', body: m.body, time: Number(m.created_at) });
async function loadThread(db, row, forOwner) {
  const msgs = (await db.execute({ sql: 'SELECT * FROM request_messages WHERE request_id = ? ORDER BY id ASC', args: [Number(row.id)] })).rows.map(rowToMsg);
  return {
    id: Number(row.id), ...(forOwner ? {} : { code: row.code }), postId: Number(row.post_id), postTitle: row.post_title,
    type: row.type, status: row.status, name: row.name, ...(forOwner ? { contact: row.contact, userId: Number(row.user_id), code: row.code } : {}),
    createdAt: Number(row.created_at), updatedAt: Number(row.updated_at), messages: msgs,
  };
}
const DEFAULT_STAFF = [{ role: 'Developer', members: ['shek', 'morty', 'spooky'] }];
function parseStaff(text) {           // "Role\nname\nname\n\nRole 2\nname" -> [{role, members}]
  const groups = [];
  for (const block of String(text).replace(/\r\n?/g, '\n').split(/\n\s*\n/)) {
    const lines = block.split('\n').map((l) => l.replace(/^[\s·•*\-]+/, '').trim()).filter(Boolean);
    if (!lines.length) continue;
    groups.push({ role: lines[0].slice(0, 40), members: lines.slice(1).map((n) => n.slice(0, 40)).slice(0, 50) });
  }
  return groups.slice(0, 20);
}
const signups = new Map();
const signupLimited = (ip) => {
  const now = Date.now();
  const rec = (signups.get(ip) || []).filter((t) => now - t < 60 * 60 * 1000);
  signups.set(ip, rec);
  return rec.length >= 5;
};

/* ---------- Helpers ---------- */
function secHeaders(res) {      // sent on every API response (vercel.json adds the same for the static pages)
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
}
function send(res, code, body, headers = {}) {
  res.statusCode = code;
  secHeaders(res);
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.end(JSON.stringify(body));
}
function sendHtml(res, code, html) {
  res.statusCode = code;
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-cache');
  // Owner-made pages run in a sandbox: scripts, forms and popups work, but the page can never
  // touch this site's login cookie or API (opaque origin).
  res.setHeader('Content-Security-Policy', 'sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads');
  res.end(html);
}
const PAGE_MAX = 1_000_000;
function slugify(t) {
  return String(t).toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50).replace(/-+$/, '') || 'page';
}
function validatePage(b) {
  const title = typeof b.title === 'string' ? b.title.trim().slice(0, 120) : '';
  const html = typeof b.html === 'string' ? b.html : '';
  if (!title) return { error: 'Give the page a title.' };
  if (!html.trim()) return { error: 'Paste some HTML.' };
  if (html.length > PAGE_MAX) return { error: 'That HTML is too big (max ~1 MB).' };
  return { title, html };
}
async function readJson(req, max = 100_000) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === 'string') return JSON.parse(req.body || '{}');
    if (Buffer.isBuffer(req.body)) return JSON.parse(req.body.toString() || '{}');
    return req.body;
  }
  const chunks = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > max) throw new Error('too large'); chunks.push(c); }
  return JSON.parse(Buffer.concat(chunks).toString() || '{}');
}
async function readRaw(req, max) {            // raw bytes of a request body (one upload piece)
  if (req.body !== undefined && req.body !== null) {
    const b = Buffer.isBuffer(req.body) ? req.body : typeof req.body === 'string' ? Buffer.from(req.body, 'latin1') : null;
    if (!b || b.length > max) throw new Error('bad body');
    return b;
  }
  const parts = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > max) throw new Error('too large'); parts.push(c); }
  return Buffer.concat(parts);
}
function soundKind(b) {                         // what the bytes really are, whatever the file is called
  if (b.length >= 12 && b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WAVE') return 'wav';
  if (b.length >= 3 && b.toString('latin1', 0, 3) === 'ID3') return 'mp3';
  if (b.length >= 2 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0) return 'mp3';
  return '';
}
function badOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return false;
  let host; try { host = new URL(origin).host; } catch { host = ''; }
  return host !== req.headers.host;
}
// Sends the right error and returns false when the caller may not do `perm`.
const chatHits = new Map();   // staff chat flood control (per warm instance)
function requirePerm(res, auth, perm) {
  if (auth && auth.perms.has(perm)) return true;
  if (!auth) send(res, 401, { error: 'Log in first.' });
  else if (auth.banned) send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
  else send(res, 403, { error: "You don't have permission to do that." });
  return false;
}
function requireOwner(res, auth) {
  if (auth && auth.owner) return true;
  if (!auth) send(res, 401, { error: 'Log in first.' });
  else send(res, 403, { error: 'Only the owner can do that.' });
  return false;
}
function validatePost(b) {
  const clean = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const post = {
    title: clean(b.title, 120), author: clean(b.author, 60), status: clean(b.status, 30),
    description: clean(b.description, 2000), file_link: clean(b.file_link, 500), version: clean(b.version, 20),
  };
  if (!post.title || !post.author || !post.description || !post.file_link) return { error: 'All fields are required.' };
  if (!STATUSES.includes(post.status)) return { error: 'Invalid status.' };
  if (/^[a-z][a-z0-9+.-]*:/i.test(post.file_link) && !/^https?:\/\//i.test(post.file_link)) return { error: 'File link must be an http(s) URL or a filename.' };
  return { post };
}
const rowToPost = (r) => ({ id: Number(r.id), title: r.title, author: r.author, status: r.status, desc: r.description, fileLink: r.file_link, date: r.created_at, version: r.version || '', downloads: Number(r.downloads) || 0,
  image: r.img_v ? '/api/posts/' + Number(r.id) + '/image?v=' + Number(r.img_v) : null,
  authorUser: r.author_user ? String(r.author_user) : null });
const POST_SELECT = 'SELECT p.*, (SELECT updated FROM post_images WHERE post_id = p.id) AS img_v, (SELECT username FROM users WHERE username_lower = lower(p.author)) AS author_user FROM posts p';

/* optional mod picture: the page sends a small resized data URL; only real jpeg/png/webp bytes are accepted */
const MAX_IMAGE_B64 = 600_000;
function parseImage(v) {
  const m = typeof v === 'string' && v.length <= MAX_IMAGE_B64 + 64 ? v.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/]+={0,2})$/) : null;
  if (!m || m[2].length > MAX_IMAGE_B64) return null;
  const buf = Buffer.from(m[2], 'base64');
  const ok = (m[1] === 'image/jpeg' && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)
    || (m[1] === 'image/png' && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])))
    || (m[1] === 'image/webp' && buf.slice(0, 4).toString('latin1') === 'RIFF' && buf.slice(8, 12).toString('latin1') === 'WEBP');
  return ok ? { mime: m[1], data: m[2] } : null;
}
async function saveImage(db, postId, img) {   // img: parsed image, or null to remove
  if (!img) return db.execute({ sql: 'DELETE FROM post_images WHERE post_id = ?', args: [postId] });
  return db.execute({ sql: 'INSERT OR REPLACE INTO post_images (post_id, mime, data, updated) VALUES (?,?,?,?)', args: [postId, img.mime, img.data, Date.now()] });
}


/* ---------- profiles ---------- */
const PROFILE_LINK_TYPES = { discord: 'text', youtube: 'url', github: 'url', twitter: 'url', website: 'url' };
const profRate = new Map();
function profLimited(ip) {
  const now = Date.now(), rec = (profRate.get(ip) || []).filter((t) => now - t < 3600_000);
  if (rec.length >= 20) { profRate.set(ip, rec); return true; }
  rec.push(now); profRate.set(ip, rec); if (profRate.size > 5000) profRate.clear();
  return false;
}
function cleanLinks(v) {
  const out = [];
  for (const l of (Array.isArray(v) ? v : []).slice(0, 4)) {
    if (!l || typeof l !== 'object' || !PROFILE_LINK_TYPES[l.type]) continue;
    const value = cleanText(l.value, 100).replace(/\n/g, ' ');
    if (!value) continue;
    if (PROFILE_LINK_TYPES[l.type] === 'url' && !/^https:\/\/[^\s]+\.[^\s]+$/i.test(value)) return { error: `The ${l.type} link must start with https://` };
    if (out.some((o) => o.type === l.type)) continue;
    out.push({ type: l.type, value });
  }
  return { links: out };
}
const profImg = (id, kind, v) => v ? `/api/profiles/${encodeURIComponent(id)}/${kind}?v=${Number(v)}` : null;


/* ---------- chatroom (chatroom.standy.best) ---------- */
const CHAT_ROOMS = ['general', 'modding', 'off-topic'];
const CHAT_MAX = 500, CHAT_KICK_MS = 2 * 60 * 1000;
const CHAT_DURATIONS = { '1h': 3600e3, '1d': 24 * 3600e3, '7d': 7 * 24 * 3600e3, perm: 0 };
const chatRate = new Map();
function chatLimited(key, max = 5, gap = 800) {   // per person: about 1 message a second, bursts of 5 per 10s. Per connection (shared wifi) is looser.
  const now = Date.now(), rec = (chatRate.get(key) || []).filter((t) => now - t < 10000);
  if (rec.length >= max || (gap && rec.length && now - rec[rec.length - 1] < gap)) { chatRate.set(key, rec); return true; }
  rec.push(now); chatRate.set(key, rec); if (chatRate.size > 4000) chatRate.clear();
  return false;
}
const chatRank = (role, perms) => role === 'owner' ? 100 : role === 'admin' ? 80 : role === 'moderator' ? 60 : (perms.includes('chatmod') ? 50 : 0);
const chatClean = (v, n) => (typeof v === 'string' ? v.replace(/\r\n?/g, ' ').replace(/[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g, '').replace(/\s+/g, ' ').trim().slice(0, n) : '');
async function chatActiveBan(db, uid) {
  if (!uid) return null;
  const r = (await db.execute({ sql: 'SELECT kind, reason, by_name, until FROM chat_bans WHERE user_id = ? AND active = 1 AND (until = 0 OR until > ?) ORDER BY id DESC LIMIT 1', args: [uid, Date.now()] })).rows[0];
  return r ? { kind: r.kind, reason: r.reason, by: r.by_name, until: Number(r.until) } : null;
}

/* ---------- API handler ---------- */
async function handleApi(req, res) {
  const url = new URL(req.url, 'http://localhost');
  // On Vercel the rewrite sends /api/<route> to this function with ?route=<route>,
  // so the original path is recovered from there (locally it's just the URL path).
  let route = req.query && req.query.route !== undefined ? req.query.route : url.searchParams.get('route');
  if (Array.isArray(route)) route = route.join('/');
  const pathname = (route !== null && route !== undefined ? '/api/' + route : url.pathname).replace(/\/+$/, '');
  const method = req.method;
  const ip = clientIp(req) || 'unknown';   // Vercel's own header first; a visitor can't forge it
  // Every request that changes something must come from this site (browsers always send Origin on these).
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS' && badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
  // maintenance gate, API keys and the public /api/v1 live in api-ext.js
  if (await require('./api-ext').handle({ req, res, url, pathname, method, ip, getDb, getAuth, send, readJson, requirePerm, validatePost, rowToPost, POST_SELECT, authForUser, PERM_KEYS, STATUSES, banMessage })) return;
  const secure = process.env.VERCEL || process.env.NODE_ENV === 'production' ? '; Secure' : '';
  const sessionCookie = (token) => `shek_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_S}${secure}`;

  /* ----- session, sign-up, login, logout ----- */
  if (pathname === '/api/session' && method === 'GET') return send(res, 200, sessionPayload(await getAuth(req)));

  if (pathname === '/api/register' && method === 'POST') {
    if (signupLimited(ip)) return send(res, 429, { error: 'Too many sign-ups from your connection. Try again later.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!USERNAME_RE.test(username)) return send(res, 400, { error: 'Username must be 3-20 characters: letters, numbers and underscores only.' });
    if (password.length < 8 || password.length > 128) return send(res, 400, { error: 'Password must be 8-128 characters.' });
    if (weakPassword(password, username)) return send(res, 400, { error: 'That password is too easy to guess. Pick something harder.' });
    const ipb = await ipBanFor(req);
    if (ipb) return send(res, 403, { error: banMessage(ipb), banned: ipb });
    signups.get(ip).push(Date.now());
    const db = await getDb();
    const hash = await hashPw(password);
    let ins;
    try {
      ins = await db.execute({ sql: 'INSERT INTO users (username, username_lower, password_hash) VALUES (?,?,?)', args: [username, username.toLowerCase(), hash] });
    } catch (e) {
      if (/UNIQUE|constraint/i.test(String(e && e.message))) return send(res, 409, { error: 'That username is already taken.' });
      throw e;
    }
    const id = Number(ins.lastInsertRowid);
    const u = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [id] })).rows[0];
    await recordIp(id, req).catch(() => {});
    return send(res, 201, sessionPayload(authForUser(u)), { 'Set-Cookie': sessionCookie(await makeUserToken(id)) });
  }

  if (pathname === '/api/login' && method === 'POST') {
    if (rateLimited(ip) || await loginLocked(await getDb(), req)) return send(res, 429, { error: 'Too many attempts. Try again later.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }

    if (typeof body.username === 'string' && body.username.trim() !== '') {
      // account login
      const password = typeof body.password === 'string' ? body.password : '';
      const ipb = await ipBanFor(req);
      if (ipb) return send(res, 403, { error: banMessage(ipb), banned: ipb });
      const db = await getDb();
      const u = (await db.execute({ sql: 'SELECT * FROM users WHERE username_lower = ?', args: [body.username.trim().toLowerCase()] })).rows[0];
      let ok = false;
      if (password.length <= 128) {
        if (u) ok = await checkPw(password, u.password_hash);
        else await scrypt(password, DUMMY_SALT, 64); // same work either way, so timing doesn't reveal which usernames exist
      }
      if (!ok) { recordFailure(ip); await loginFailed(db, req).catch(() => {}); return send(res, 401, { error: 'Invalid username or password.' }); }
      const auth = authForUser(u);
      if (auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
      await recordIp(Number(u.id), req).catch(() => {});
      return send(res, 200, sessionPayload(auth), { 'Set-Cookie': sessionCookie(await makeUserToken(Number(u.id))) });
    }

    // owner login (ADMIN_PASSWORD)
    if (!process.env.ADMIN_PASSWORD) return send(res, 500, { error: 'Server is missing the ADMIN_PASSWORD environment variable.' });
    if (!ownerPasswordOk(body.password)) { recordFailure(ip); await loginFailed(await getDb(), req).catch(() => {}); return send(res, 401, { error: 'Invalid passcode.' }); }
    return send(res, 200, sessionPayload({ owner: true, perms: new Set(PERM_KEYS) }), { 'Set-Cookie': sessionCookie(makeToken()) });
  }

  if (pathname === '/api/logout' && method === 'POST') {
    return send(res, 200, sessionPayload(null), { 'Set-Cookie': `shek_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}` });
  }

  /* ----- account management (owner only): roles, permissions, bans ----- */
  const um = pathname.match(/^\/api\/users\/(\d+)$/);
  if (pathname === '/api/users' || um) {
    const auth = await getAuth(req);
    if (!requireOwner(res, auth)) return;
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();

    if (pathname === '/api/users' && method === 'GET') {
      const rows = (await db.execute('SELECT * FROM users ORDER BY id DESC')).rows;
      const roles = Object.fromEntries(Object.entries(ROLES).map(([k, r]) => [k, { label: r.label, perms: r.perms }]));
      return send(res, 200, { users: rows.map(userForOwner), roles, permissions: PERMISSIONS, maxBanDays: MAX_BAN_DAYS });
    }

    if (um && method === 'PATCH') {
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const sets = []; const args = [];

      if (body.role !== undefined) {
        if (typeof body.role !== 'string' || !ROLES[body.role]) return send(res, 400, { error: 'Unknown role.' });
        let list = '';
        if (body.role === 'custom') {
          if (!Array.isArray(body.permissions) || !body.permissions.every((p) => typeof p === 'string' && PERM_KEYS.includes(p))) return send(res, 400, { error: 'Unknown permission.' });
          list = [...new Set(body.permissions)].join(',');
        }
        sets.push('role = ?', 'permissions = ?'); args.push(body.role, list);
      }

      if (body.unban === true && body.ban !== undefined) return send(res, 400, { error: 'Choose either ban or unban.' });
      if (body.unban === true) {
        sets.push('banned_until = 0', "ban_reason = ''");
      } else if (body.ban !== undefined) {
        const b = body.ban && typeof body.ban === 'object' ? body.ban : {};
        const days = Number(b.days);
        if (!Number.isInteger(days) || days < 1 || days > MAX_BAN_DAYS) return send(res, 400, { error: `Ban length must be 1 to ${MAX_BAN_DAYS} days.` });
        const reason = typeof b.reason === 'string' ? b.reason.trim().slice(0, 200) : '';
        sets.push('banned_until = ?', 'ban_reason = ?'); args.push(Date.now() + days * DAY_MS, reason);
      }

      if (!sets.length) return send(res, 400, { error: 'Nothing to change.' });
      const up = await db.execute({ sql: `UPDATE users SET ${sets.join(', ')} WHERE id = ?`, args: [...args, Number(um[1])] });
      if (!up.rowsAffected) return send(res, 404, { error: 'No such account.' });
      const row = (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [Number(um[1])] })).rows[0];
      let ipsBanned = 0;
      if (body.unban === true) {
        await db.execute({ sql: 'DELETE FROM ip_bans WHERE user_id = ?', args: [Number(um[1])] });
      } else if (body.ban !== undefined) {
        await db.execute({ sql: 'DELETE FROM ip_bans WHERE user_id = ?', args: [Number(um[1])] });
        const blockIps = !(body.ban && body.ban.ip === false);   // the owner can untick "also block their connection"
        const seen = !blockIps ? [] : (await db.execute({ sql: 'SELECT ip_hash FROM user_ips WHERE user_id = ? AND seen_at > ?', args: [Number(um[1]), Date.now() - IP_WINDOW_MS] })).rows;
        for (const r of seen) {
          await db.execute({ sql: 'INSERT INTO ip_bans (ip_hash, user_id, until, reason) VALUES (?,?,?,?)', args: [r.ip_hash, Number(um[1]), Number(row.banned_until), String(row.ban_reason || '')] });
        }
        ipsBanned = seen.length;
      }
      return send(res, 200, { user: userForOwner(row), ipsBanned });
    }
  }

  /* ----- site theme ----- */
  if (pathname === '/api/theme' && method === 'GET') {
    const db = await getDb();
    const r = await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['theme'] });
    const t = r.rows[0] && THEMES.includes(r.rows[0].value) ? r.rows[0].value : 'default';
    return send(res, 200, { theme: t, themes: THEMES });
  }

  if (pathname === '/api/theme' && method === 'PUT') {
    if (!requirePerm(res, await getAuth(req), 'theme')) return;
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    if (!THEMES.includes(body.theme)) return send(res, 400, { error: 'Unknown theme.' });
    const db = await getDb();
    await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['theme', body.theme] });
    return send(res, 200, { theme: body.theme });
  }

  /* ----- announcements ----- */
  if (pathname === '/api/announcement' && method === 'GET') {
    const db = await getDb();
    const r = await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['announcement'] });
    let a = null;
    try { a = r.rows[0] ? JSON.parse(r.rows[0].value) : null; } catch { a = null; }
    if (!a || !ANNOUNCE_TYPES.includes(a.type) || typeof a.message !== 'string' || !a.message) return send(res, 200, { active: false });
    return send(res, 200, { active: true, id: String(a.id), type: a.type, message: a.message });
  }

  if (pathname === '/api/announcement' && (method === 'PUT' || method === 'DELETE')) {
    if (!requirePerm(res, await getAuth(req), 'announce')) return;
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();
    if (method === 'DELETE') {
      await db.execute({ sql: 'DELETE FROM settings WHERE key = ?', args: ['announcement'] });
      return send(res, 200, { active: false });
    }
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    const type = typeof body.type === 'string' ? body.type : '';
    const message = typeof body.message === 'string' ? body.message.trim().slice(0, ANNOUNCE_MAX) : '';
    if (!ANNOUNCE_TYPES.includes(type)) return send(res, 400, { error: 'Type must be "popup" or "bar".' });
    if (!message) return send(res, 400, { error: 'Write an announcement first.' });
    // a fresh id on every publish, so a pop-up shows again to people who closed the previous one
    const a = { id: Date.now().toString(36) + crypto.randomBytes(3).toString('hex'), type, message };
    await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['announcement', JSON.stringify(a)] });
    return send(res, 200, { active: true, ...a });
  }

  /* ----- custom pages (owner-made, permanent, served at /p/<slug>) ----- */
  let pm = pathname.match(/^\/api\/p\/([a-z0-9-]{1,60})$/);
  if (pm && method === 'GET') {
    const db = await getDb();
    const r = await db.execute({ sql: 'SELECT html FROM pages WHERE slug = ?', args: [pm[1]] });
    if (!r.rows.length) return sendHtml(res, 404, '<!DOCTYPE html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Not found</title><body style="background:#000;color:#22ff66;font-family:monospace;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;text-align:center"><div>Page not found.<br><br><a style="color:#22ff66" href="/">Home</a></div>');
    return sendHtml(res, 200, String(r.rows[0].html));
  }
  pm = pathname.match(/^\/api\/pages(?:\/(\d+))?$/);
  if (pm) {
    const auth = await getAuth(req);
    if (!requireOwner(res, auth)) return;
    if (method !== 'GET' && badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();
    const id = pm[1] ? Number(pm[1]) : null;
    const toPage = (r, withHtml) => ({ id: Number(r.id), slug: r.slug, title: r.title, date: r.created_at, ...(withHtml ? { html: r.html } : {}) });
    if (method === 'GET' && !id) {
      const r = await db.execute('SELECT id, slug, title, created_at FROM pages ORDER BY id DESC');
      return send(res, 200, r.rows.map((x) => toPage(x, false)));
    }
    if (method === 'GET') {
      const r = await db.execute({ sql: 'SELECT * FROM pages WHERE id = ?', args: [id] });
      return r.rows.length ? send(res, 200, toPage(r.rows[0], true)) : send(res, 404, { error: 'Not found.' });
    }
    if (method === 'POST' && !id) {
      let body; try { body = await readJson(req, PAGE_MAX + 50_000); } catch { return send(res, 400, { error: 'Bad request (HTML too big?).' }); }
      const v = validatePage(body);
      if (v.error) return send(res, 400, { error: v.error });
      const base = slugify(v.title);
      for (let i = 1; i <= 50; i++) {
        const slug = i === 1 ? base : `${base}-${i}`;
        try {
          const ins = await db.execute({ sql: 'INSERT INTO pages (slug, title, html) VALUES (?,?,?)', args: [slug, v.title, v.html] });
          const row = (await db.execute({ sql: 'SELECT * FROM pages WHERE id = ?', args: [Number(ins.lastInsertRowid)] })).rows[0];
          return send(res, 201, toPage(row, false));
        } catch (e) {
          if (!/unique|constraint/i.test(String(e && e.message))) throw e;
        }
      }
      return send(res, 409, { error: 'Could not find a free link for that title.' });
    }
    if (method === 'PUT' && id) {
      let body; try { body = await readJson(req, PAGE_MAX + 50_000); } catch { return send(res, 400, { error: 'Bad request (HTML too big?).' }); }
      const v = validatePage(body);
      if (v.error) return send(res, 400, { error: v.error });
      const up = await db.execute({ sql: 'UPDATE pages SET title = ?, html = ? WHERE id = ?', args: [v.title, v.html, id] });
      if (!up.rowsAffected) return send(res, 404, { error: 'Not found.' });
      const row = (await db.execute({ sql: 'SELECT * FROM pages WHERE id = ?', args: [id] })).rows[0];
      return send(res, 200, toPage(row, false));
    }
    if (method === 'DELETE' && id) {
      const del = await db.execute({ sql: 'DELETE FROM pages WHERE id = ?', args: [id] });
      return send(res, del.rowsAffected ? 200 : 404, { ok: !!del.rowsAffected });
    }
  }

  /* ----- beta APKs: PRIVATE. Only the owner and accounts with the "beta" permission can list, upload or download ----- */
  const bm = pathname.match(/^\/api\/beta(?:\/(\d+)(?:\/(file|finish|chunk\/(\d+)))?)?$/);
  if (bm) {
    const db = await getDb();
    const auth = await getAuth(req);
    if (!requirePerm(res, auth, 'beta')) return;            // everything below needs it, downloads included
    const bid = bm[1] ? Number(bm[1]) : 0, sub = bm[2] || '', cidx = bm[3] !== undefined ? Number(bm[3]) : -1;
    const clean = (v, max) => (typeof v === 'string' ? v.replace(/\s+/g, ' ').trim().slice(0, max) : '');
    const getRow = async () => (await db.execute({ sql: 'SELECT * FROM betas WHERE id = ?', args: [bid] })).rows[0];
    const mine = (row) => auth.owner || (!!auth.user && Number(row.user_id) === Number(auth.user.id));
    const dropBeta = async (id) => { await db.execute({ sql: 'DELETE FROM beta_chunks WHERE beta_id = ?', args: [id] }); await db.execute({ sql: 'DELETE FROM betas WHERE id = ?', args: [id] }); };
    res.setHeader('Cache-Control', 'private, no-store');

    if (!bid && method === 'GET') {
      const r = await db.execute('SELECT id, name, notes, filename, size, chunk, uploader, user_id, created_at FROM betas WHERE complete = 1 ORDER BY id DESC LIMIT 300');
      return send(res, 200, { me: auth.owner ? 'Owner' : auth.user.username, builds: r.rows.map((x) => ({
        id: Number(x.id), name: x.name, notes: x.notes, filename: x.filename, size: Number(x.size), chunk: Number(x.chunk), uploader: x.uploader, date: Number(x.created_at), canDelete: mine(x),
      })) });
    }

    if (!bid && method === 'POST') {            // step 1: announce an upload
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      let body; try { body = await readJson(req, 5_000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const fn = clean(body.filename, 200);
      if (!/\.apk$/i.test(fn)) return send(res, 400, { error: 'Only .apk files can be uploaded here.' });
      const size = Number(body.size);
      if (!Number.isInteger(size) || size < 1) return send(res, 400, { error: 'That file is empty.' });
      if (size > BETA_MAX) return send(res, 400, { error: 'That file is too big (max ' + BETA_MAX / 1073741824 + ' GB).' });
      const old = Date.now() - 6 * 3600_000;                  // clear half-finished uploads
      await db.execute({ sql: 'DELETE FROM beta_chunks WHERE beta_id IN (SELECT id FROM betas WHERE complete = 0 AND created_at < ?)', args: [old] });
      await db.execute({ sql: 'DELETE FROM betas WHERE complete = 0 AND created_at < ?', args: [old] });
      const name = clean(body.name, 80) || fn.replace(/\.apk$/i, '').slice(0, 80);
      const safe = fn.replace(/[^A-Za-z0-9._ -]/g, '_').slice(0, 100);
      const chunks = Math.ceil(size / BETA_CHUNK);
      // the same person uploading the same file again continues the unfinished upload instead of starting over
      const again = (await db.execute({ sql: 'SELECT id, chunk FROM betas WHERE complete = 0 AND user_id = ? AND filename = ? AND size = ? ORDER BY id DESC LIMIT 1', args: [auth.owner ? 0 : Number(auth.user.id), safe, size] })).rows[0];
      if (again) {
        await db.execute({ sql: 'UPDATE betas SET name = ?, notes = ?, created_at = ? WHERE id = ?', args: [name, clean(body.notes, 300), Date.now(), Number(again.id)] });
        const have = (await db.execute({ sql: 'SELECT idx FROM beta_chunks WHERE beta_id = ?', args: [Number(again.id)] })).rows.map((x) => Number(x.idx));
        return send(res, 201, { id: Number(again.id), chunk: Number(again.chunk), chunks, have });
      }
      const used = Number((await db.execute('SELECT COALESCE(SUM(size), 0) AS n FROM betas')).rows[0].n);
      if (used + size > BETA_TOTAL_MAX) return send(res, 400, { error: 'The beta storage is full. Delete an old build first.' });
      const ins = await db.execute({ sql: 'INSERT INTO betas (name, notes, filename, size, chunk, chunks, uploader, user_id, complete, created_at) VALUES (?,?,?,?,?,?,?,?,0,?)',
        args: [name, clean(body.notes, 300), safe, size, BETA_CHUNK, chunks, auth.owner ? 'Owner' : auth.user.username, auth.owner ? 0 : Number(auth.user.id), Date.now()] });
      return send(res, 201, { id: Number(ins.lastInsertRowid), chunk: BETA_CHUNK, chunks, have: [] });
    }

    if (bid && sub.startsWith('chunk') && method === 'PUT') {      // step 2: one piece at a time
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = await getRow();
      if (!row || Number(row.complete) || !mine(row)) return send(res, 404, { error: 'Upload not found.' });
      if (cidx < 0 || cidx >= Number(row.chunks)) return send(res, 400, { error: 'Bad piece number.' });
      const want = cidx === Number(row.chunks) - 1 ? Number(row.size) - cidx * Number(row.chunk) : Number(row.chunk);
      let buf; try { buf = await readRaw(req, want + 1); } catch { return send(res, 400, { error: 'Bad piece.' }); }
      if (buf.length !== want) return send(res, 400, { error: 'That piece is the wrong size.' });
      if (cidx === 0 && !(buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04)) { await dropBeta(bid); return send(res, 400, { error: "That doesn't look like a real .apk file." }); }
      await db.execute({ sql: 'INSERT OR REPLACE INTO beta_chunks (beta_id, idx, data) VALUES (?,?,?)', args: [bid, cidx, buf] });
      return send(res, 200, { ok: true });
    }

    if (bid && sub === 'finish' && method === 'POST') {            // step 3: seal it
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = await getRow();
      if (!row || Number(row.complete) || !mine(row)) return send(res, 404, { error: 'Upload not found.' });
      const have = Number((await db.execute({ sql: 'SELECT COUNT(*) AS n FROM beta_chunks WHERE beta_id = ?', args: [bid] })).rows[0].n);
      if (have !== Number(row.chunks)) return send(res, 400, { error: 'The upload is incomplete. Try again.' });
      await db.execute({ sql: 'UPDATE betas SET complete = 1 WHERE id = ?', args: [bid] });
      return send(res, 200, { ok: true, id: bid });
    }

    if (bid && !sub && method === 'DELETE') {
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = await getRow();
      if (!row) return send(res, 404, { error: 'Not found.' });
      if (!mine(row)) return send(res, 403, { error: 'You can only delete your own builds.' });
      await dropBeta(bid);
      return send(res, 200, { ok: true });
    }

    if (bid && sub === 'file' && (method === 'GET' || method === 'HEAD')) {
      const row = await getRow();
      if (!row || !Number(row.complete)) return send(res, 404, { error: 'Not found.' });
      const size = Number(row.size), CH = Number(row.chunk);
      let start = 0, end = size - 1, partial = false;
      const rg = String(req.headers.range || '').match(/^bytes=(\d*)-(\d*)$/);
      if (rg && (rg[1] !== '' || rg[2] !== '')) {
        if (rg[1] === '') start = Math.max(0, size - Number(rg[2]));
        else { start = Number(rg[1]); if (rg[2] !== '') end = Math.min(end, Number(rg[2])); }
        if (start >= size || start > end) { res.statusCode = 416; res.setHeader('Content-Range', 'bytes */' + size); return res.end(); }
        partial = true;
        if (rg[1] !== '' && rg[2] !== '') end = Math.min(end, start + 4 * 1048576 - 1);   // an exact range stays small; "from here to the end" (a resumed download) streams
      }
      res.statusCode = partial ? 206 : 200;
      res.setHeader('Content-Type', 'application/vnd.android.package-archive');
      res.setHeader('Accept-Ranges', 'bytes');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Disposition', 'attachment; filename="' + String(row.filename).replace(/"/g, '') + '"');
      res.setHeader('Content-Length', String(end - start + 1));
      if (partial) res.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + size);
      if (method === 'HEAD') return res.end();
      for (let ci = Math.floor(start / CH); ci <= Math.floor(end / CH); ci++) {       // one piece in memory at a time
        const c = (await db.execute({ sql: 'SELECT data FROM beta_chunks WHERE beta_id = ? AND idx = ?', args: [bid, ci] })).rows[0];
        if (!c) break;
        const buf = Buffer.from(c.data);
        const piece = buf.subarray(Math.max(0, start - ci * CH), Math.min(buf.length, end - ci * CH + 1));
        if (!res.write(piece)) await new Promise((r) => res.once('drain', r));
      }
      return res.end();
    }
  }

  /* ----- sounds: everyone downloads; the owner and accounts with the "sounds" permission upload ----- */
  const sm = pathname.match(/^\/api\/sounds(?:\/(\d+)(?:\/(file|finish|chunk\/(\d+)))?)?$/);
  if (sm) {
    const db = await getDb();
    const sid = sm[1] ? Number(sm[1]) : 0, sub = sm[2] || '', cidx = sm[3] !== undefined ? Number(sm[3]) : -1;
    const clean = (v, max) => (typeof v === 'string' ? v.replace(/\s+/g, ' ').trim().slice(0, max) : '');
    const getRow = async () => (await db.execute({ sql: 'SELECT * FROM sounds WHERE id = ?', args: [sid] })).rows[0];
    const mineOf = (auth, row) => !!auth && (auth.owner || (!!auth.user && Number(row.user_id) === Number(auth.user.id)));
    const dropSound = async (id) => { await db.execute({ sql: 'DELETE FROM sound_chunks WHERE sound_id = ?', args: [id] }); await db.execute({ sql: 'DELETE FROM sounds WHERE id = ?', args: [id] }); };

    if (!sid && method === 'GET') {
      const auth = await getAuth(req);
      const r = await db.execute('SELECT id, name, filename, ext, size, uploader, user_id, created_at FROM sounds WHERE complete = 1 ORDER BY id DESC LIMIT 500');
      const can = !!auth && auth.perms.has('sounds');
      return send(res, 200, { canUpload: can, sounds: r.rows.map((x) => ({
        id: Number(x.id), name: x.name, filename: x.filename, ext: x.ext, size: Number(x.size), uploader: x.uploader, date: Number(x.created_at), canDelete: can && mineOf(auth, x),
      })) });
    }

    if (!sid && method === 'POST') {            // step 1: announce an upload
      const auth = await getAuth(req);
      if (!requirePerm(res, auth, 'sounds')) return;
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      let body; try { body = await readJson(req, 5_000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const fn = clean(body.filename, 200), ext = (fn.match(/\.(mp3|wav)$/i) || [])[1];
      if (!ext) return send(res, 400, { error: 'Only .mp3 and .wav files can be uploaded.' });
      const size = Number(body.size);
      if (!Number.isInteger(size) || size < 1) return send(res, 400, { error: 'That file is empty.' });
      if (size > SOUND_MAX) return send(res, 400, { error: 'That file is too big (max ' + SOUND_MAX / 1048576 + ' MB).' });
      await db.execute({ sql: 'DELETE FROM sound_chunks WHERE sound_id IN (SELECT id FROM sounds WHERE complete = 0 AND created_at < ?)', args: [Date.now() - 3600_000] });
      await db.execute({ sql: 'DELETE FROM sounds WHERE complete = 0 AND created_at < ?', args: [Date.now() - 3600_000] });   // abandoned uploads
      const used = Number((await db.execute('SELECT COALESCE(SUM(size), 0) AS n FROM sounds')).rows[0].n);
      if (used + size > SOUND_TOTAL_MAX) return send(res, 400, { error: 'The sound library is full.' });
      const name = clean(body.name, 80) || fn.replace(/\.[^.]+$/, '').slice(0, 80);
      const safe = fn.replace(/[^A-Za-z0-9._ -]/g, '_').slice(0, 100);
      const chunks = Math.ceil(size / SOUND_CHUNK);
      const ins = await db.execute({ sql: 'INSERT INTO sounds (name, filename, ext, size, chunk, chunks, uploader, user_id, complete, created_at) VALUES (?,?,?,?,?,?,?,?,0,?)',
        args: [name, safe, ext.toLowerCase(), size, SOUND_CHUNK, chunks, auth.owner ? 'Owner' : auth.user.username, auth.owner ? 0 : Number(auth.user.id), Date.now()] });
      return send(res, 201, { id: Number(ins.lastInsertRowid), chunk: SOUND_CHUNK, chunks });
    }

    if (sid && sub.startsWith('chunk') && method === 'PUT') {      // step 2: one piece at a time
      const auth = await getAuth(req);
      if (!requirePerm(res, auth, 'sounds')) return;
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = await getRow();
      if (!row || Number(row.complete) || !mineOf(auth, row)) return send(res, 404, { error: 'Upload not found.' });
      if (cidx < 0 || cidx >= Number(row.chunks)) return send(res, 400, { error: 'Bad piece number.' });
      const want = cidx === Number(row.chunks) - 1 ? Number(row.size) - cidx * Number(row.chunk) : Number(row.chunk);
      let buf; try { buf = await readRaw(req, want + 1); } catch { return send(res, 400, { error: 'Bad piece.' }); }
      if (buf.length !== want) return send(res, 400, { error: 'That piece is the wrong size.' });
      if (cidx === 0 && soundKind(buf) !== row.ext) { await dropSound(sid); return send(res, 400, { error: "That doesn't look like a real ." + row.ext + ' file.' }); }
      await db.execute({ sql: 'INSERT OR REPLACE INTO sound_chunks (sound_id, idx, data) VALUES (?,?,?)', args: [sid, cidx, buf] });
      return send(res, 200, { ok: true });
    }

    if (sid && sub === 'finish' && method === 'POST') {            // step 3: seal it
      const auth = await getAuth(req);
      if (!requirePerm(res, auth, 'sounds')) return;
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = await getRow();
      if (!row || Number(row.complete) || !mineOf(auth, row)) return send(res, 404, { error: 'Upload not found.' });
      const have = Number((await db.execute({ sql: 'SELECT COUNT(*) AS n FROM sound_chunks WHERE sound_id = ?', args: [sid] })).rows[0].n);
      if (have !== Number(row.chunks)) return send(res, 400, { error: 'The upload is incomplete. Try again.' });
      await db.execute({ sql: 'UPDATE sounds SET complete = 1 WHERE id = ?', args: [sid] });
      return send(res, 200, { ok: true, id: sid });
    }

    if (sid && !sub && method === 'DELETE') {
      const auth = await getAuth(req);
      if (!requirePerm(res, auth, 'sounds')) return;
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = await getRow();
      if (!row) return send(res, 404, { error: 'Not found.' });
      if (!mineOf(auth, row)) return send(res, 403, { error: 'You can only delete your own sounds.' });
      await dropSound(sid);
      return send(res, 200, { ok: true });
    }

    if (sid && sub === 'file' && (method === 'GET' || method === 'HEAD')) {
      const row = await getRow();
      if (!row || !Number(row.complete)) return send(res, 404, { error: 'Not found.' });
      const size = Number(row.size), CH = Number(row.chunk);
      let start = 0, end = size - 1, partial = false;
      const rg = String(req.headers.range || '').match(/^bytes=(\d*)-(\d*)$/);
      if (rg && (rg[1] !== '' || rg[2] !== '')) {
        if (rg[1] === '') start = Math.max(0, size - Number(rg[2]));
        else { start = Number(rg[1]); if (rg[2] !== '') end = Math.min(end, Number(rg[2])); }
        if (start >= size || start > end) { res.statusCode = 416; res.setHeader('Content-Range', 'bytes */' + size); return res.end(); }
        partial = true;
        end = Math.min(end, (Math.floor(start / CH) + 1) * CH - 1);   // at most one stored piece per response
      }
      res.statusCode = partial ? 206 : 200;
      res.setHeader('Content-Type', row.ext === 'mp3' ? 'audio/mpeg' : 'audio/wav');
      res.setHeader('Accept-Ranges', 'bytes');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.setHeader('Content-Disposition', (url.searchParams.get('dl') ? 'attachment' : 'inline') + '; filename="' + String(row.filename).replace(/"/g, '') + '"');
      res.setHeader('Content-Length', String(end - start + 1));
      if (partial) res.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + size);
      if (method === 'HEAD') return res.end();
      for (let ci = Math.floor(start / CH); ci <= Math.floor(end / CH); ci++) {       // one piece in memory at a time
        const c = (await db.execute({ sql: 'SELECT data FROM sound_chunks WHERE sound_id = ? AND idx = ?', args: [sid, ci] })).rows[0];
        if (!c) break;
        const buf = Buffer.from(c.data);
        const piece = buf.subarray(Math.max(0, start - ci * CH), Math.min(buf.length, end - ci * CH + 1));
        if (!res.write(piece)) await new Promise((r) => res.once('drain', r));
      }
      return res.end();
    }
  }



  /* ----- chatroom ----- */
  if (pathname === '/api/chatroom' || pathname.startsWith('/api/chatroom/')) {
    const auth = await getAuth(req);
    if (!auth || (!auth.owner && !auth.user)) return send(res, auth && auth.banned ? 403 : 401, auth && auth.banned ? { error: banMessage(auth.banned), banned: auth.banned } : { error: 'Log in to use the chatroom.' });
    const db = await getDb();
    const owner = !!auth.owner;
    const myId = owner ? 0 : Number(auth.user.id);
    const myName = owner ? 'Owner' : auth.user.username;
    const myRole = owner ? 'owner' : (ROLES[auth.user.role] ? auth.user.role : 'member');
    const myPerms = owner ? PERM_KEYS : [...auth.perms];
    const myRank = chatRank(myRole, myPerms);
    const canMod = owner || auth.perms.has('chatmod');
    const pkey = owner ? 'owner' : 'u' + myId;
    const me = { name: myName, role: myRole, roleLabel: owner ? 'Owner' : ROLES[myRole].label, staff: canMod, id: myId };
    const ban = owner ? null : await chatActiveBan(db, myId);
    const sysMsg = (room, text) => db.execute({ sql: "INSERT INTO chat_messages (room, user_id, name, body, kind, created_at) VALUES (?,?,?,?,'system',?)", args: [room, 0, 'system', text, Date.now()] });

    if (pathname === '/api/chatroom' && method === 'GET') {
      if (ban) return send(res, 200, { me, ban, messages: [], removed: [], online: [], rooms: CHAT_ROOMS, now: Date.now() });
      const room = CHAT_ROOMS.includes(url.searchParams.get('room')) ? url.searchParams.get('room') : 'general';
      const after = Math.max(0, Number(url.searchParams.get('after')) || 0);
      const since = Math.max(0, Number(url.searchParams.get('since')) || 0);
      const sel = `SELECT m.id, m.user_id, m.name, m.body, m.kind, m.created_at, u.role AS role, u.permissions AS perms, pi.updated AS av
        FROM chat_messages m LEFT JOIN users u ON u.id = m.user_id AND m.user_id > 0
        LEFT JOIN profile_images pi ON pi.user_id = m.user_id AND pi.kind = 'avatar'`;
      const rows = after
        ? (await db.execute({ sql: sel + ' WHERE m.room = ? AND m.deleted = 0 AND m.id > ? ORDER BY m.id ASC LIMIT 100', args: [room, after] })).rows
        : (await db.execute({ sql: sel + ' WHERE m.room = ? AND m.deleted = 0 ORDER BY m.id DESC LIMIT 60', args: [room] })).rows.reverse();
      const messages = rows.map((r) => {
        const isOwnerMsg = Number(r.user_id) === 0 && r.kind !== 'system';
        const role = isOwnerMsg ? 'owner' : (ROLES[r.role] ? r.role : 'member');
        const perms = isOwnerMsg ? PERM_KEYS : effectivePerms({ role: r.role, permissions: r.perms });
        return { id: Number(r.id), kind: r.kind, name: r.name, body: r.body, time: Number(r.created_at), role, staff: r.kind !== 'system' && (isOwnerMsg || perms.includes('chatmod')), rank: chatRank(role, perms), uid: Number(r.user_id), avatar: r.av ? `/api/profiles/${encodeURIComponent(r.name)}/avatar?v=${Number(r.av)}` : null };
      });
      const removed = since ? (await db.execute({ sql: 'SELECT id FROM chat_messages WHERE room = ? AND deleted = 1 AND del_at > ? LIMIT 100', args: [room, since] })).rows.map((r) => Number(r.id)) : [];
      let online = null;
      if (url.searchParams.get('hb') === '1') {
        const now = Date.now();
        await db.execute({ sql: 'INSERT INTO chat_presence (pkey, user_id, name, room, seen) VALUES (?,?,?,?,?) ON CONFLICT(pkey) DO UPDATE SET room=excluded.room, seen=excluded.seen, name=excluded.name', args: [pkey, myId, myName, room, now] });
        const pr = (await db.execute({ sql: `SELECT p.name, p.room, p.user_id, u.role AS role, u.permissions AS perms FROM chat_presence p LEFT JOIN users u ON u.id = p.user_id AND p.user_id > 0 WHERE p.seen > ? ORDER BY p.name COLLATE NOCASE LIMIT 100`, args: [now - 45000] })).rows;
        online = pr.map((r) => { const o = Number(r.user_id) === 0; const role = o ? 'owner' : (ROLES[r.role] ? r.role : 'member'); const perms = o ? PERM_KEYS : effectivePerms({ role: r.role, permissions: r.perms }); return { name: r.name, role, staff: o || perms.includes('chatmod'), rank: chatRank(role, perms), room: r.room }; });
        if (Math.random() < 0.03) await db.execute({ sql: 'DELETE FROM chat_presence WHERE seen < ?', args: [now - 3600e3] });
      }
      return send(res, 200, { me, ban: null, messages, removed, online, rooms: CHAT_ROOMS, now: Date.now() });
    }

    if (pathname === '/api/chatroom/send' && method === 'POST') {
      if (ban) return send(res, 403, { error: ban.kind === 'kick' ? 'You were kicked. Try again in a moment.' : 'You are banned from the chatroom.', ban });
      let body; try { body = await readJson(req, 4000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const room = CHAT_ROOMS.includes(body.room) ? body.room : null;
      const text = chatClean(body.text, CHAT_MAX);
      if (!room) return send(res, 400, { error: 'Unknown room.' });
      if (!text) return send(res, 400, { error: 'Type a message first.' });
      if (chatLimited(pkey) || chatLimited('ip:' + ip, 30, 0)) return send(res, 429, { error: 'Slow down a little.' });
      const ins = await db.execute({ sql: "INSERT INTO chat_messages (room, user_id, name, body, kind, created_at) VALUES (?,?,?,?,'msg',?)", args: [room, myId, myName, text, Date.now()] });
      if (Math.random() < 0.02) await db.execute({ sql: 'DELETE FROM chat_messages WHERE created_at < ?', args: [Date.now() - 14 * 24 * 3600e3] });
      return send(res, 201, { id: Number(ins.lastInsertRowid) });
    }

    if (pathname === '/api/chatroom/mod' && method === 'POST') {
      if (!canMod) return send(res, 403, { error: 'Staff only.' });
      let body; try { body = await readJson(req, 4000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const action = body.action, reason = chatClean(body.reason, 140);
      const room = CHAT_ROOMS.includes(body.room) ? body.room : 'general';
      if (action === 'delete') {
        const id = Number(body.messageId);
        const m = (await db.execute({ sql: "SELECT m.id, m.user_id, m.kind, u.role AS role, u.permissions AS perms FROM chat_messages m LEFT JOIN users u ON u.id = m.user_id AND m.user_id > 0 WHERE m.id = ?", args: [id] })).rows[0];
        if (!m) return send(res, 404, { error: 'Message not found.' });
        const tRank = Number(m.user_id) === 0 && m.kind !== 'system' ? 100 : chatRank(m.role, effectivePerms({ role: m.role, permissions: m.perms }));
        if (Number(m.user_id) !== myId && tRank >= myRank && !owner) return send(res, 403, { error: 'You can\'t remove a message from someone of equal or higher rank.' });
        await db.execute({ sql: 'UPDATE chat_messages SET deleted = 1, del_at = ? WHERE id = ?', args: [Date.now(), id] });
        return send(res, 200, { ok: true });
      }
      const tname = chatClean(body.name, 40).toLowerCase();
      const t = tname ? (await db.execute({ sql: 'SELECT id, username, role, permissions FROM users WHERE username_lower = ?', args: [tname] })).rows[0] : null;
      if (action === 'unban') {
        if (!t) return send(res, 404, { error: 'No account with that name.' });
        await db.execute({ sql: 'UPDATE chat_bans SET active = 0 WHERE user_id = ? AND active = 1', args: [Number(t.id)] });
        await sysMsg(room, `${t.username} was unbanned by ${myName}`);
        return send(res, 200, { ok: true });
      }
      if (action !== 'kick' && action !== 'ban') return send(res, 400, { error: 'Bad action.' });
      if (!t) return send(res, 404, { error: 'No account with that name.' });
      if (Number(t.id) === myId) return send(res, 400, { error: 'You can\'t do that to yourself.' });
      const tRank = chatRank(ROLES[t.role] ? t.role : 'member', effectivePerms(t));
      if (!owner && tRank >= myRank) return send(res, 403, { error: 'You can\'t moderate someone of equal or higher rank.' });
      const now = Date.now();
      let until = now + CHAT_KICK_MS, label = 'kicked';
      if (action === 'ban') {
        const d = CHAT_DURATIONS[body.duration];
        if (d === undefined) return send(res, 400, { error: 'Pick a ban length.' });
        until = d === 0 ? 0 : now + d; label = until === 0 ? 'banned permanently' : `banned for ${body.duration}`;
      }
      await db.execute({ sql: 'UPDATE chat_bans SET active = 0 WHERE user_id = ? AND active = 1', args: [Number(t.id)] });
      await db.execute({ sql: 'INSERT INTO chat_bans (user_id, name, kind, reason, by_name, until, active, created_at) VALUES (?,?,?,?,?,?,1,?)', args: [Number(t.id), t.username, action, reason, myName, until, now] });
      await db.execute({ sql: 'DELETE FROM chat_presence WHERE pkey = ?', args: ['u' + Number(t.id)] });
      await sysMsg(room, `${t.username} was ${label} by ${myName}` + (reason ? ` (${reason})` : ''));
      return send(res, 200, { ok: true });
    }

    if (pathname === '/api/chatroom/bans' && method === 'GET') {
      if (!canMod) return send(res, 403, { error: 'Staff only.' });
      const r = await db.execute({ sql: "SELECT name, kind, reason, by_name, until, created_at FROM chat_bans WHERE active = 1 AND kind = 'ban' AND (until = 0 OR until > ?) ORDER BY id DESC LIMIT 100", args: [Date.now()] });
      return send(res, 200, { bans: r.rows.map((b) => ({ name: b.name, reason: b.reason, by: b.by_name, until: Number(b.until), at: Number(b.created_at) })) });
    }
    return send(res, 404, { error: 'Not found.' });
  }

  /* ----- Posts page (news/write-ups): everyone reads; the owner and accounts with the "posts" permission write ----- */
  const nm = pathname.match(/^\/api\/news\/(\d+)$/);
  if (pathname === '/api/news' || nm) {
    const db = await getDb();
    const auth = await getAuth(req);
    const canWrite = !!auth && auth.perms.has('posts') && !auth.banned;
    const out = (r) => ({ id: Number(r.id), title: r.title, body: r.body, author: r.author, pinned: !!Number(r.pinned), date: Number(r.created_at), edited: Number(r.updated_at) > Number(r.created_at), canEdit: canWrite });
    const clean = (v, max) => (typeof v === 'string' ? v.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, max) : '');
    if (pathname === '/api/news' && method === 'GET') {
      const before = Number(url.searchParams.get('before')) || 0;
      const r = await db.execute({ sql: 'SELECT * FROM news_posts' + (before ? ' WHERE id < ?' : '') + ' ORDER BY ' + (before ? '' : 'pinned DESC, ') + 'id DESC LIMIT 21', args: before ? [before] : [] });
      return send(res, 200, { posts: r.rows.slice(0, 20).map(out), more: r.rows.length > 20, canWrite });
    }
    if (!requirePerm(res, auth, 'posts')) return;
    if (pathname === '/api/news' && method === 'POST') {
      let body; try { body = await readJson(req, 40_000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const title = clean(body.title, 120), text = clean(body.body, 8000);
      if (!title || !text) return send(res, 400, { error: 'A title and some text are required.' });
      const author = auth.owner ? (clean(body.author, 40) || 'Owner') : auth.user.username;
      const now = Date.now();
      const ins = await db.execute({ sql: 'INSERT INTO news_posts (title, body, author, user_id, pinned, created_at, updated_at) VALUES (?,?,?,?,?,?,?)', args: [title, text, author, auth.owner ? 0 : Number(auth.user.id), body.pinned ? 1 : 0, now, now] });
      return send(res, 201, out((await db.execute({ sql: 'SELECT * FROM news_posts WHERE id = ?', args: [Number(ins.lastInsertRowid)] })).rows[0]));
    }
    if (nm && (method === 'PUT' || method === 'DELETE')) {
      const row = (await db.execute({ sql: 'SELECT * FROM news_posts WHERE id = ?', args: [Number(nm[1])] })).rows[0];
      if (!row) return send(res, 404, { error: 'Not found.' });
      if (method === 'DELETE') { await db.execute({ sql: 'DELETE FROM news_posts WHERE id = ?', args: [Number(nm[1])] }); return send(res, 200, { ok: true }); }
      let body; try { body = await readJson(req, 40_000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const title = clean(body.title, 120), text = clean(body.body, 8000);
      if (!title || !text) return send(res, 400, { error: 'A title and some text are required.' });
      await db.execute({ sql: 'UPDATE news_posts SET title=?, body=?, pinned=?, updated_at=? WHERE id=?', args: [title, text, body.pinned ? 1 : 0, Date.now(), Number(nm[1])] });
      return send(res, 200, out((await db.execute({ sql: 'SELECT * FROM news_posts WHERE id = ?', args: [Number(nm[1])] })).rows[0]));
    }
  }

  /* ----- devlogs: everyone reads; the owner and accounts with the "devlog" permission write ----- */
  const dm = pathname.match(/^\/api\/devlogs\/(\d+)$/);
  if (pathname === '/api/devlogs' || dm) {
    const db = await getDb();
    const auth = await getAuth(req);
    const canTouch = (row) => !!auth && (auth.owner || (!!auth.user && auth.perms.has('devlog') && Number(row.user_id) === Number(auth.user.id)));
    const out = (r) => ({ id: Number(r.id), title: r.title, body: r.body, author: r.author, date: Number(r.created_at), edited: Number(r.updated_at) > Number(r.created_at), canEdit: canTouch(r) });
    const clean = (v, max) => (typeof v === 'string' ? v.replace(/\r\n?/g, '\n').trim().slice(0, max) : '');

    if (pathname === '/api/devlogs' && method === 'GET') {
      const q = clean(url.searchParams.get('q') || '', 100);
      const before = Number(url.searchParams.get('before')) || 0;
      const where = [], args = [];
      if (q) {
        const like = '%' + q.replace(/[\\%_]/g, '\\$&') + '%';
        where.push("(title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\' OR author LIKE ? ESCAPE '\\')");
        args.push(like, like, like);
      }
      if (before > 0) { where.push('id < ?'); args.push(before); }
      const r = await db.execute({ sql: 'SELECT * FROM devlogs' + (where.length ? ' WHERE ' + where.join(' AND ') : '') + ' ORDER BY id DESC LIMIT 31', args });
      return send(res, 200, { logs: r.rows.slice(0, 30).map(out), more: r.rows.length > 30 });
    }

    if (pathname === '/api/devlogs' && method === 'POST') {
      if (!requirePerm(res, auth, 'devlog')) return;
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      let body; try { body = await readJson(req, 40_000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const title = clean(body.title, 120), text = clean(body.body, 8000);
      if (!title || !text) return send(res, 400, { error: 'A title and some text are required.' });
      // accounts always post under their own name; only the owner picks the name
      const author = auth.owner ? (clean(body.author, 40) || 'Owner') : auth.user.username;
      const now = Date.now();
      const ins = await db.execute({ sql: 'INSERT INTO devlogs (title, body, author, user_id, created_at, updated_at) VALUES (?,?,?,?,?,?)', args: [title, text, author, auth.owner ? 0 : Number(auth.user.id), now, now] });
      const row = (await db.execute({ sql: 'SELECT * FROM devlogs WHERE id = ?', args: [Number(ins.lastInsertRowid)] })).rows[0];
      return send(res, 201, out(row));
    }

    if (dm && (method === 'PUT' || method === 'DELETE')) {
      if (!auth) return send(res, 401, { error: 'Log in first.' });
      if (auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      const row = (await db.execute({ sql: 'SELECT * FROM devlogs WHERE id = ?', args: [Number(dm[1])] })).rows[0];
      if (!row) return send(res, 404, { error: 'Not found.' });
      if (!canTouch(row)) return send(res, 403, { error: "You can only change your own devlogs." });
      if (method === 'DELETE') { await db.execute({ sql: 'DELETE FROM devlogs WHERE id = ?', args: [Number(dm[1])] }); return send(res, 200, { ok: true }); }
      let body; try { body = await readJson(req, 40_000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const title = clean(body.title, 120), text = clean(body.body, 8000);
      if (!title || !text) return send(res, 400, { error: 'A title and some text are required.' });
      const author = auth.owner ? (clean(body.author, 40) || row.author) : row.author;
      await db.execute({ sql: 'UPDATE devlogs SET title=?, body=?, author=?, updated_at=? WHERE id=?', args: [title, text, author, Date.now(), Number(dm[1])] });
      const upd = (await db.execute({ sql: 'SELECT * FROM devlogs WHERE id = ?', args: [Number(dm[1])] })).rows[0];
      return send(res, 200, out(upd));
    }
  }

  /* ----- staff chat: moderators, admins and the owner (anyone with the "staffchat" permission) ----- */
  if (pathname === '/api/staffchat' || pathname === '/api/staffchat/export') {
    const auth = await getAuth(req);
    if (!requirePerm(res, auth, 'staffchat')) return;
    const db = await getDb();
    const out = (r) => {
      const role = r.live_role ? (ROLES[r.live_role] ? r.live_role : 'member') : (ROLES[r.role] || r.role === 'owner' ? r.role : 'member');
      return { id: Number(r.id), name: r.live_name || r.name, role, roleLabel: role === 'owner' ? 'Owner' : ROLES[role].label, text: r.text, at: Number(r.created_at) };
    };
    if (pathname === '/api/staffchat/export') {      // owner only: the whole log, 2000 lines per request (Vercel caps response size)
      if (method !== 'GET') return send(res, 405, { error: 'Method not allowed.' });
      if (!requireOwner(res, auth)) return;
      const after = Number(url.searchParams.get('after')) || 0;
      const rows = (await db.execute({ sql: 'SELECT c.*, u.role AS live_role, u.username AS live_name FROM staff_chat c LEFT JOIN users u ON c.user_id > 0 AND u.id = c.user_id WHERE c.id > ? ORDER BY c.id LIMIT 2000', args: [after] })).rows;
      return send(res, 200, { messages: rows.map(out), done: rows.length < 2000 });
    }
    if (method === 'GET') {
      const after = Number(url.searchParams.get('after')) || 0;
      const base = 'SELECT c.*, u.role AS live_role, u.username AS live_name FROM staff_chat c LEFT JOIN users u ON c.user_id > 0 AND u.id = c.user_id';
      const rows = after > 0
        ? (await db.execute({ sql: base + ' WHERE c.id > ? ORDER BY c.id LIMIT 200', args: [after] })).rows
        : (await db.execute({ sql: base + ' ORDER BY c.id DESC LIMIT 100', args: [] })).rows.reverse();
      return send(res, 200, { messages: rows.map(out) });
    }
    if (method === 'POST') {
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      let body; try { body = await readJson(req, 4000); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const text = typeof body.text === 'string' ? body.text.replace(/\s+/g, ' ').trim().slice(0, 500) : '';
      if (!text) return send(res, 400, { error: 'Type something first.' });
      const key = auth.owner ? 'owner' : 'u' + auth.user.id;
      const now = Date.now();
      const hits = (chatHits.get(key) || []).filter((t) => now - t < 10_000);
      if (hits.length >= 8) return send(res, 429, { error: 'Slow down a little.' });
      hits.push(now); chatHits.set(key, hits);
      const name = auth.owner ? 'owner' : auth.user.username;
      const role = auth.owner ? 'owner' : (ROLES[auth.user.role] ? auth.user.role : 'member');
      const ins = await db.execute({ sql: 'INSERT INTO staff_chat (user_id, name, role, text, created_at) VALUES (?,?,?,?,?)', args: [auth.owner ? 0 : Number(auth.user.id), name, role, text, now] });
      const id = Number(ins.lastInsertRowid);
      return send(res, 201, { id, name, role, roleLabel: role === 'owner' ? 'Owner' : ROLES[role].label, text, at: now });
    }
    return send(res, 405, { error: 'Method not allowed.' });
  }

  /* ----- staff team page (public to read, owner edits) ----- */
  if (pathname === '/api/staff' && method === 'GET') {
    const db = await getDb();
    const r = await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['staff'] });
    let groups = DEFAULT_STAFF;
    if (r.rows[0]) { try { groups = JSON.parse(r.rows[0].value); } catch {} }
    return send(res, 200, { groups });
  }
  if (pathname === '/api/staff' && method === 'PUT') {
    if (!requireOwner(res, await getAuth(req))) return;
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    if (typeof body.text !== 'string' || body.text.length > 5000) return send(res, 400, { error: 'Too long.' });
    const groups = parseStaff(body.text);
    const db = await getDb();
    await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['staff', JSON.stringify(groups)] });
    return send(res, 200, { groups });
  }

  /* ----- takedown / update requests (a small "mailbox" between visitors and the developer) ----- */
  if (pathname === '/api/requests' && method === 'POST') {
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const auth = await getAuth(req);
    if (auth && auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
    if (reqLimited(ip, 'new')) return send(res, 429, { error: 'You have sent a lot of requests. Try again in a while.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    if (typeof body.website === 'string' && body.website.trim() !== '') return send(res, 201, { code: newCode(), id: 0 });   // honeypot: bots fill this in
    const type = REQ_TYPES.includes(body.type) ? body.type : '';
    if (!type) return send(res, 400, { error: 'Choose takedown or update.' });
    const message = cleanText(body.message, REQ_MSG_MAX);
    if (message.length < 10) return send(res, 400, { error: 'Please write a little more (at least 10 characters).' });
    const db = await getDb();
    const post = (await db.execute({ sql: 'SELECT id, title FROM posts WHERE id = ?', args: [Number(body.postId)] })).rows[0];
    if (!post) return send(res, 404, { error: 'That mod no longer exists.' });
    let name = cleanText(body.name, 40) || 'Anonymous', userId = 0;
    if (auth && auth.owner) name = 'Owner';
    else if (auth && auth.user) { name = auth.user.username; userId = Number(auth.user.id); }
    const contact = cleanText(body.contact, 120);
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      const code = newCode();
      try {
        const ins = await db.execute({ sql: 'INSERT INTO requests (code, post_id, post_title, type, name, contact, user_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)', args: [code, Number(post.id), String(post.title), type, name, contact, userId, now, now] });
        await db.execute({ sql: 'INSERT INTO request_messages (request_id, sender, body, created_at) VALUES (?,?,?,?)', args: [Number(ins.lastInsertRowid), 'user', message, now] });
        return send(res, 201, { code, id: Number(ins.lastInsertRowid) });
      } catch (e) { if (!/unique|constraint/i.test(String(e && e.message))) throw e; }
    }
    return send(res, 500, { error: 'Could not create the request. Try again.' });
  }

  if (pathname === '/api/requests/lookup' && method === 'POST') {      // requester checks their own tickets by code
    if (reqLimited(ip, 'lookup')) return send(res, 429, { error: 'Too many checks. Wait a few minutes.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    const codes = (Array.isArray(body.codes) ? body.codes : []).filter((c) => typeof c === 'string' && /^SM-[A-Z2-9]{10}$/.test(c.trim().toUpperCase())).map((c) => c.trim().toUpperCase()).slice(0, 20);
    const db = await getDb();
    const out = [];
    for (const code of [...new Set(codes)]) {
      const row = (await db.execute({ sql: 'SELECT * FROM requests WHERE code = ?', args: [code] })).rows[0];
      if (row) out.push(await loadThread(db, row, false));
    }
    return send(res, 200, { threads: out });
  }

  if (pathname === '/api/requests/reply' && method === 'POST') {       // requester adds a follow-up
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    if (reqLimited(ip, 'lookup')) return send(res, 429, { error: 'Too many messages. Wait a few minutes.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    const code = typeof body.code === 'string' ? body.code.trim().toUpperCase() : '';
    const message = cleanText(body.body, REQ_MSG_MAX);
    if (!/^SM-[A-Z2-9]{10}$/.test(code)) return send(res, 400, { error: 'Bad ticket code.' });
    if (!message) return send(res, 400, { error: 'Write a message first.' });
    const auth = await getAuth(req);
    if (auth && auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
    const db = await getDb();
    const row = (await db.execute({ sql: 'SELECT * FROM requests WHERE code = ?', args: [code] })).rows[0];
    if (!row) return send(res, 404, { error: 'No request with that code.' });
    if (row.status === 'closed') return send(res, 409, { error: 'This request is closed.' });
    const n = Number((await db.execute({ sql: 'SELECT COUNT(*) AS n FROM request_messages WHERE request_id = ?', args: [Number(row.id)] })).rows[0].n);
    if (n >= REQ_THREAD_MAX) return send(res, 409, { error: 'This conversation is full. Please open a new request.' });
    const now = Date.now();
    await db.execute({ sql: 'INSERT INTO request_messages (request_id, sender, body, created_at) VALUES (?,?,?,?)', args: [Number(row.id), 'user', message, now] });
    await db.execute({ sql: 'UPDATE requests SET unread = 1, updated_at = ? WHERE id = ?', args: [now, Number(row.id)] });
    return send(res, 200, await loadThread(db, row, false));
  }

  const ib = pathname.match(/^\/api\/inbox(?:\/(\d+)(\/reply)?)?$/);
  if (ib) {                                                           // the developer's inbox
    if (!requirePerm(res, await getAuth(req), 'inbox')) return;
    if (method !== 'GET' && badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();
    const id = ib[1] ? Number(ib[1]) : null;
    if (!id && method === 'GET') {
      const rows = (await db.execute(`SELECT r.*, (SELECT body FROM request_messages m WHERE m.request_id = r.id ORDER BY m.id DESC LIMIT 1) AS snippet,
        (SELECT sender FROM request_messages m WHERE m.request_id = r.id ORDER BY m.id DESC LIMIT 1) AS last_from
        FROM requests r ORDER BY (r.status = 'open') DESC, r.updated_at DESC LIMIT 300`)).rows;
      const items = rows.map((r) => ({
        id: Number(r.id), type: r.type, status: r.status, postId: Number(r.post_id), postTitle: r.post_title, name: r.name,
        unread: !!Number(r.unread), awaitingReply: r.status === 'open' && r.last_from === 'user',
        snippet: String(r.snippet || '').slice(0, 140), updatedAt: Number(r.updated_at), createdAt: Number(r.created_at),
      }));
      return send(res, 200, { items, unread: items.filter((i) => i.unread).length });
    }
    if (!id) return send(res, 404, { error: 'Not found.' });
    const row = (await db.execute({ sql: 'SELECT * FROM requests WHERE id = ?', args: [id] })).rows[0];
    if (!row) return send(res, 404, { error: 'Not found.' });
    if (!ib[2] && method === 'GET') {
      await db.execute({ sql: 'UPDATE requests SET unread = 0 WHERE id = ?', args: [id] });
      return send(res, 200, await loadThread(db, row, true));
    }
    if (ib[2] && method === 'POST') {
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const message = cleanText(body.body, REQ_MSG_MAX);
      if (!message) return send(res, 400, { error: 'Write a reply first.' });
      const now = Date.now();
      await db.execute({ sql: 'INSERT INTO request_messages (request_id, sender, body, created_at) VALUES (?,?,?,?)', args: [id, 'dev', message, now] });
      await db.execute({ sql: 'UPDATE requests SET unread = 0, updated_at = ? WHERE id = ?', args: [now, id] });
      return send(res, 200, await loadThread(db, row, true));
    }
    if (!ib[2] && method === 'PATCH') {
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      if (body.status !== 'open' && body.status !== 'closed') return send(res, 400, { error: 'Bad status.' });
      await db.execute({ sql: 'UPDATE requests SET status = ?, updated_at = ? WHERE id = ?', args: [body.status, Date.now(), id] });
      return send(res, 200, { ok: true, status: body.status });
    }
    if (!ib[2] && method === 'DELETE') {
      await db.execute({ sql: 'DELETE FROM request_messages WHERE request_id = ?', args: [id] });
      await db.execute({ sql: 'DELETE FROM requests WHERE id = ?', args: [id] });
      return send(res, 200, { ok: true });
    }
  }


  /* ----- download counter: every "Get File" goes through here, then on to the real link ----- */
  const goM = pathname.match(/^\/api\/go\/(\d+)$/);
  if (goM && method === 'GET') {
    const db = await getDb();
    const row = (await db.execute({ sql: 'SELECT id, status, file_link FROM posts WHERE id = ?', args: [Number(goM[1])] })).rows[0];
    if (!row || row.status === 'Soon') { res.statusCode = 302; res.setHeader('Location', '/'); return res.end(); }
    const key = ip + ':' + row.id, now = Date.now();
    if (!dlSeen.has(key) || now - dlSeen.get(key) > 60 * 60 * 1000) {
      dlSeen.set(key, now);
      if (dlSeen.size > 5000) dlSeen.clear();
      await db.execute({ sql: 'UPDATE posts SET downloads = downloads + 1 WHERE id = ?', args: [Number(row.id)] });
    }
    const link = String(row.file_link);
    const target = /^https?:\/\//i.test(link) ? link : (/^[a-z][a-z0-9+.-]*:/i.test(link) ? '/' : '/' + encodeURI(link.replace(/^\/+/, '')));
    res.statusCode = 302; res.setHeader('Location', target); res.setHeader('Cache-Control', 'no-store');
    return res.end();
  }

  /* ----- "Publish my mod" requests (public side: no account needed, a code is the key, like tickets) ----- */
  if (pathname === '/api/publish' && method === 'POST') {
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const auth = await getAuth(req);
    if (auth && auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    if (typeof body.website === 'string' && body.website.trim() !== '') return send(res, 201, { code: newCode('PB-'), id: 0 });
    const modName = cleanText(body.modName, 80), game = cleanText(body.game, 80), link = cleanText(body.link, 500);
    const description = cleanText(body.description, REQ_MSG_MAX), contact = cleanText(body.contact, 120);
    const players = Math.floor(Number(body.players));
    if (!modName) return send(res, 400, { error: 'Enter the name of your mod.' });
    if (!game) return send(res, 400, { error: 'Enter which game the mod is for.' });
    if (isBlockedGame(game) || isBlockedGame(modName)) return send(res, 400, { error: 'Sorry, mods for that game are not accepted for publishing.' });
    if (!/^https?:\/\/[^\s]+\.[^\s]+$/i.test(link)) return send(res, 400, { error: 'Enter a link to your mod that starts with http:// or https://' });
    if (!Number.isFinite(players) || players < 0 || players > 1000000) return send(res, 400, { error: 'Enter your mod\'s active player count (a number).' });
    if (description.length < 20) return send(res, 400, { error: 'Please describe your mod a bit more (at least 20 characters).' });
    let name = cleanText(body.name, 40) || 'Anonymous', userId = 0;
    if (auth && auth.owner) name = 'Owner';
    else if (auth && auth.user) { name = auth.user.username; userId = Number(auth.user.id); }
    if (pubLimited(ip, 'new')) return send(res, 429, { error: 'You have sent a few requests already. Try again in a while.' });
    const db = await getDb(), now = Date.now();
    for (let i = 0; i < 5; i++) {
      const code = newCode('PB-');
      try {
        const ins = await db.execute({ sql: 'INSERT INTO publish_requests (code, mod_name, game, link, players, description, name, contact, user_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)', args: [code, modName, game, link, players, description, name, contact, userId, now, now] });
        return send(res, 201, { code, id: Number(ins.lastInsertRowid) });
      } catch (e) { if (!/unique|constraint/i.test(String(e && e.message))) throw e; }
    }
    return send(res, 500, { error: 'Could not send the request. Try again.' });
  }

  if (pathname === '/api/publish/lookup' && method === 'POST') {
    if (pubLimited(ip, 'lookup')) return send(res, 429, { error: 'Too many checks. Wait a few minutes.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    const codes = (Array.isArray(body.codes) ? body.codes : []).filter((c) => typeof c === 'string' && /^PB-[A-Z2-9]{10}$/.test(c.trim().toUpperCase())).map((c) => c.trim().toUpperCase()).slice(0, 20);
    const db = await getDb(), out = [];
    for (const code of [...new Set(codes)]) {
      const row = (await db.execute({ sql: 'SELECT * FROM publish_requests WHERE code = ?', args: [code] })).rows[0];
      if (row) out.push(await loadPub(db, row, false));
    }
    return send(res, 200, { threads: out });
  }

  if (pathname === '/api/publish/reply' && method === 'POST') {
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    if (pubLimited(ip, 'lookup')) return send(res, 429, { error: 'Too many messages. Wait a few minutes.' });
    let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
    const code = typeof body.code === 'string' ? body.code.trim().toUpperCase() : '';
    const message = cleanText(body.body, REQ_MSG_MAX);
    if (!/^PB-[A-Z2-9]{10}$/.test(code)) return send(res, 400, { error: 'Bad request code.' });
    if (!message) return send(res, 400, { error: 'Write a message first.' });
    const auth = await getAuth(req);
    if (auth && auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
    const db = await getDb();
    const row = (await db.execute({ sql: 'SELECT * FROM publish_requests WHERE code = ?', args: [code] })).rows[0];
    if (!row) return send(res, 404, { error: 'No request with that code.' });
    const n = Number((await db.execute({ sql: 'SELECT COUNT(*) AS n FROM publish_messages WHERE request_id = ?', args: [Number(row.id)] })).rows[0].n);
    if (n >= REQ_THREAD_MAX) return send(res, 409, { error: 'This conversation is full.' });
    const now = Date.now();
    await db.execute({ sql: 'INSERT INTO publish_messages (request_id, sender, body, created_at) VALUES (?,?,?,?)', args: [Number(row.id), 'user', message, now] });
    await db.execute({ sql: 'UPDATE publish_requests SET unread = 1, updated_at = ? WHERE id = ?', args: [now, Number(row.id)] });
    return send(res, 200, await loadPub(db, row, false));
  }

  /* ----- publishing requests (staff side) ----- */
  const pa = pathname.match(/^\/api\/publish-admin(?:\/(count)|\/(\d+)(\/reply)?)?$/);
  if (pa) {
    if (!requirePerm(res, await getAuth(req), 'publish')) return;
    if (method !== 'GET' && badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();
    if (pa[1] && method === 'GET') {
      const n = Number((await db.execute("SELECT COUNT(*) AS n FROM publish_requests WHERE unread = 1 AND status = 'pending'")).rows[0].n);
      return send(res, 200, { unread: n });
    }
    const id = pa[2] ? Number(pa[2]) : null;
    if (!id && method === 'GET') {
      const rows = (await db.execute(`SELECT r.*, (SELECT body FROM publish_messages m WHERE m.request_id = r.id ORDER BY m.id DESC LIMIT 1) AS snippet,
        (SELECT sender FROM publish_messages m WHERE m.request_id = r.id ORDER BY m.id DESC LIMIT 1) AS last_from
        FROM publish_requests r ORDER BY (r.status = 'pending') DESC, r.updated_at DESC LIMIT 300`)).rows;
      const items = rows.map((r) => ({
        id: Number(r.id), modName: r.mod_name, game: r.game, players: Number(r.players), name: r.name, status: r.status,
        unread: !!Number(r.unread), awaitingReply: r.last_from === 'user' && r.status === 'pending',
        snippet: String(r.snippet || '').slice(0, 140), updatedAt: Number(r.updated_at), createdAt: Number(r.created_at),
      }));
      return send(res, 200, { items, unread: items.filter((i) => i.unread && i.status === 'pending').length, pending: items.filter((i) => i.status === 'pending').length });
    }
    if (!id) return send(res, 404, { error: 'Not found.' });
    const row = (await db.execute({ sql: 'SELECT * FROM publish_requests WHERE id = ?', args: [id] })).rows[0];
    if (!row) return send(res, 404, { error: 'Not found.' });
    if (!pa[3] && method === 'GET') {
      await db.execute({ sql: 'UPDATE publish_requests SET unread = 0 WHERE id = ?', args: [id] });
      return send(res, 200, await loadPub(db, row, true));
    }
    if (pa[3] && method === 'POST') {
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const message = cleanText(body.body, REQ_MSG_MAX);
      if (!message) return send(res, 400, { error: 'Write a reply first.' });
      const now = Date.now();
      await db.execute({ sql: 'INSERT INTO publish_messages (request_id, sender, body, created_at) VALUES (?,?,?,?)', args: [id, 'dev', message, now] });
      await db.execute({ sql: 'UPDATE publish_requests SET unread = 0, updated_at = ? WHERE id = ?', args: [now, id] });
      return send(res, 200, await loadPub(db, row, true));
    }
    if (!pa[3] && method === 'PATCH') {          // accept / decline / reopen, with an optional message to the requester and a private staff note
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const now = Date.now();
      let status = row.status;
      if (body.status !== undefined) {
        if (!PUB_STATUSES.includes(body.status)) return send(res, 400, { error: 'Bad status.' });
        status = body.status;
      }
      const note = body.note !== undefined ? cleanText(body.note, 1000) : String(row.note || '');
      await db.execute({ sql: 'UPDATE publish_requests SET status = ?, note = ?, unread = 0, updated_at = ? WHERE id = ?', args: [status, note, now, id] });
      const message = cleanText(body.message, REQ_MSG_MAX);
      if (message) await db.execute({ sql: 'INSERT INTO publish_messages (request_id, sender, body, created_at) VALUES (?,?,?,?)', args: [id, 'dev', message, now] });
      const fresh = (await db.execute({ sql: 'SELECT * FROM publish_requests WHERE id = ?', args: [id] })).rows[0];
      return send(res, 200, await loadPub(db, fresh, true));
    }
    if (!pa[3] && method === 'DELETE') {
      await db.execute({ sql: 'DELETE FROM publish_messages WHERE request_id = ?', args: [id] });
      await db.execute({ sql: 'DELETE FROM publish_requests WHERE id = ?', args: [id] });
      return send(res, 200, { ok: true });
    }
  }


  /* ----- rules / TOS: anyone reads; "rules" holders propose edits; the owner approves them ----- */
  if (pathname === '/api/rules' && method === 'GET') {
    const db = await getDb();
    const live = await rulesLive(db);
    return send(res, 200, { text: live.text, updatedAt: live.updatedAt || 0, by: live.by || '' });
  }
  if (pathname.startsWith('/api/rules/')) {
    const auth = await getAuth(req);
    if (!requirePerm(res, auth, 'rules')) return;
    if (method !== 'GET' && badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();
    const who = auth.owner ? 'Owner' : auth.user.username;
    if (pathname === '/api/rules/pending' && method === 'GET') {
      const pending = await rulesPending(db);
      const rej = (await db.execute({ sql: 'SELECT value FROM settings WHERE key = ?', args: ['rules_rejected'] })).rows[0];
      let rejected = null; if (rej) { try { rejected = JSON.parse(rej.value); } catch { /* ignore */ } }
      return send(res, 200, { pending, rejected: pending ? null : rejected, isOwner: !!auth.owner });
    }
    if (pathname === '/api/rules/propose' && method === 'POST') {
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const text = typeof body.text === 'string' ? body.text.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '') : '';
      if (text.trim().length < 20) return send(res, 400, { error: 'The rules are too short.' });
      if (text.length > RULES_MAX) return send(res, 400, { error: `Too long (max ${RULES_MAX} characters).` });
      const now = Date.now();
      if (auth.owner) {                                   // the owner's own edits go live straight away
        await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['rules_live', JSON.stringify({ text, updatedAt: now, by: who })] });
        await db.execute({ sql: 'DELETE FROM settings WHERE key IN (?, ?)', args: ['rules_pending', 'rules_rejected'] });
        return send(res, 200, { published: true });
      }
      await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['rules_pending', JSON.stringify({ text, by: who, at: now })] });
      await db.execute({ sql: 'DELETE FROM settings WHERE key = ?', args: ['rules_rejected'] });
      return send(res, 200, { published: false, pending: { text, by: who, at: now } });
    }
    if (pathname === '/api/rules/review' && method === 'POST') {
      if (!requireOwner(res, auth)) return;
      let body; try { body = await readJson(req); } catch { return send(res, 400, { error: 'Bad request.' }); }
      const pending = await rulesPending(db);
      if (!pending) return send(res, 404, { error: 'Nothing is waiting for review.' });
      if (Number(body.at) !== Number(pending.at)) return send(res, 409, { error: 'The proposal changed. Reload and review the new one.' });
      const now = Date.now();
      if (body.action === 'approve') {
        await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['rules_live', JSON.stringify({ text: pending.text, updatedAt: now, by: pending.by + ' (approved by owner)' })] });
        await db.execute({ sql: 'DELETE FROM settings WHERE key = ?', args: ['rules_pending'] });
        return send(res, 200, { ok: true, approved: true });
      }
      if (body.action === 'reject') {
        const note = cleanText(body.note, 300);
        await db.execute({ sql: 'DELETE FROM settings WHERE key = ?', args: ['rules_pending'] });
        await db.execute({ sql: 'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', args: ['rules_rejected', JSON.stringify({ by: pending.by, at: now, note })] });
        return send(res, 200, { ok: true, approved: false });
      }
      return send(res, 400, { error: 'Bad action.' });
    }
  }

  /* ----- mod posts ----- */
  const lockedOut = async () => {   // banned accounts can't see the mods
    const a = await getAuth(req);
    if (a && a.banned) { send(res, 403, { error: banMessage(a.banned), banned: a.banned }); return true; }
    return false;
  };

  /* ----- profiles ----- */
  const pf = pathname.match(/^\/api\/profiles\/([^/]+)(?:\/(avatar|banner|reset))?$/);
  if (pf) {
    const uname = decodeURIComponent(pf[1]).trim().toLowerCase().slice(0, 40);
    const db = await getDb();
    const urow = (await db.execute({ sql: 'SELECT id, username, role, created_at FROM users WHERE username_lower = ?', args: [uname] })).rows[0];
    if (!urow) return send(res, 404, { error: 'No account with that name.' });
    const uid = Number(urow.id);
    if ((pf[2] === 'avatar' || pf[2] === 'banner') && method === 'GET') {
      const r = await db.execute({ sql: 'SELECT mime, data FROM profile_images WHERE user_id = ? AND kind = ?', args: [uid, pf[2]] });
      if (!r.rows.length) return send(res, 404, { error: 'No image.' });
      res.statusCode = 200;
      res.setHeader('Content-Type', String(r.rows[0].mime));
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      return res.end(Buffer.from(String(r.rows[0].data), 'base64'));
    }
    if (!pf[2] && method === 'GET') {
      if (await lockedOut()) return;
      const prof = (await db.execute({ sql: 'SELECT * FROM user_profiles WHERE user_id = ?', args: [uid] })).rows[0] || {};
      const imgs = (await db.execute({ sql: 'SELECT kind, updated FROM profile_images WHERE user_id = ?', args: [uid] })).rows;
      const iv = (k) => { const r = imgs.find((x) => x.kind === k); return r ? Number(r.updated) : 0; };
      let links = []; try { links = JSON.parse(prof.links || '[]'); } catch { /* none */ }
      const mods = (await db.execute({ sql: POST_SELECT + " WHERE lower(p.author) = ? AND p.status != 'Soon' ORDER BY p.id DESC LIMIT 60", args: [uname] })).rows.map(rowToPost);
      const allMods = Number((await db.execute({ sql: 'SELECT COUNT(*) AS n FROM posts WHERE lower(author) = ?', args: [uname] })).rows[0].n);
      const role = ROLES[urow.role] ? urow.role : 'member';
      return send(res, 200, {
        username: urow.username, role, roleLabel: ROLES[role].label, joined: String(urow.created_at || ''),
        bio: prof.bio || '', status: prof.status || '', pronouns: prof.pronouns || '', game: prof.game || '', accent: prof.accent || '', links,
        avatar: profImg(urow.username, 'avatar', iv('avatar')), banner: profImg(urow.username, 'banner', iv('banner')),
        stats: { mods: allMods, downloads: mods.reduce((a, m) => a + (m.downloads || 0), 0) },
        mods: mods.map((m) => ({ id: m.id, title: m.title, status: m.status, downloads: m.downloads, image: m.image })),
      });
    }
    if (pf[2] === 'reset' && method === 'POST') {      // staff clean-up of an inappropriate profile
      const auth = await getAuth(req);
      if (!requirePerm(res, auth, 'delete')) return;
      if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
      await db.execute({ sql: 'DELETE FROM user_profiles WHERE user_id = ?', args: [uid] });
      await db.execute({ sql: 'DELETE FROM profile_images WHERE user_id = ?', args: [uid] });
      return send(res, 200, { ok: true });
    }
    return send(res, 405, { error: 'Method not allowed.' });
  }

  if (pathname === '/api/profile' && method === 'PUT') {        // you edit your own profile
    const auth = await getAuth(req);
    if (!auth || !auth.user) return send(res, 401, { error: 'Log in to edit your profile.' });
    if (auth.banned) return send(res, 403, { error: banMessage(auth.banned), banned: auth.banned });
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    if (profLimited(ip)) return send(res, 429, { error: 'You have saved a lot of times. Try again in a while.' });
    let body; try { body = await readJson(req, 1_600_000); } catch { return send(res, 400, { error: 'Bad request, or the pictures are too big.' }); }
    const uid = Number(auth.user.id);
    const accent = typeof body.accent === 'string' && /^#[0-9a-f]{6}$/i.test(body.accent.trim()) ? body.accent.trim().toLowerCase() : '';
    const L = cleanLinks(body.links);
    if (L.error) return send(res, 400, { error: L.error });
    const oneLine = (v, n) => cleanText(v, n).replace(/\n/g, ' ');
    const db = await getDb(), now = Date.now();
    const imgs = {};
    for (const kind of ['avatar', 'banner']) {
      if (body[kind] === undefined) continue;
      if (body[kind] === null) { imgs[kind] = null; continue; }
      const im = parseImage(body[kind]);
      if (!im) return send(res, 400, { error: `That ${kind} is not a valid picture (jpg, png or webp, smaller than ~450 KB).` });
      imgs[kind] = im;
    }
    await db.execute({
      sql: `INSERT INTO user_profiles (user_id, bio, status, pronouns, game, accent, links, updated) VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET bio=excluded.bio, status=excluded.status, pronouns=excluded.pronouns, game=excluded.game, accent=excluded.accent, links=excluded.links, updated=excluded.updated`,
      args: [uid, cleanText(body.bio, 400), oneLine(body.status, 80), oneLine(body.pronouns, 20), oneLine(body.game, 40), accent, JSON.stringify(L.links), now],
    });
    for (const kind of Object.keys(imgs)) {
      if (imgs[kind] === null) await db.execute({ sql: 'DELETE FROM profile_images WHERE user_id = ? AND kind = ?', args: [uid, kind] });
      else await db.execute({ sql: 'INSERT OR REPLACE INTO profile_images (user_id, kind, mime, data, updated) VALUES (?,?,?,?,?)', args: [uid, kind, imgs[kind].mime, imgs[kind].data, now] });
    }
    return send(res, 200, { ok: true });
  }

  if (pathname === '/api/posts' && method === 'GET') {
    if (await lockedOut()) return;
    const db = await getDb();
    const r = await db.execute(POST_SELECT + ' ORDER BY p.id DESC');
    return send(res, 200, r.rows.map(rowToPost));
  }

  const im = pathname.match(/^\/api\/posts\/(\d+)\/image$/);
  if (im && method === 'GET') {
    if (await lockedOut()) return;
    const db = await getDb();
    const r = await db.execute({ sql: 'SELECT mime, data FROM post_images WHERE post_id = ?', args: [Number(im[1])] });
    if (!r.rows.length) return send(res, 404, { error: 'No image.' });
    res.statusCode = 200;
    res.setHeader('Content-Type', String(r.rows[0].mime));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');   // the ?v= in the link changes when the picture does
    return res.end(Buffer.from(String(r.rows[0].data), 'base64'));
  }

  const m = pathname.match(/^\/api\/posts\/(\d+)$/);
  if (m && method === 'GET') {
    if (await lockedOut()) return;
    const db = await getDb();
    const r = await db.execute({ sql: POST_SELECT + ' WHERE p.id = ?', args: [Number(m[1])] });
    return r.rows.length ? send(res, 200, rowToPost(r.rows[0])) : send(res, 404, { error: 'Not found.' });
  }
  if ((pathname === '/api/posts' && method === 'POST') || (m && (method === 'PUT' || method === 'DELETE'))) {
    const need = !m ? 'post' : method === 'PUT' ? 'edit' : 'delete';
    if (!requirePerm(res, await getAuth(req), need)) return;
    if (badOrigin(req)) return send(res, 403, { error: 'Bad origin.' });
    const db = await getDb();

    if (!m) {
      let body; try { body = await readJson(req, 800_000); } catch { return send(res, 400, { error: 'Bad request (is the picture too big?).' }); }
      const { post, error } = validatePost(body);
      if (error) return send(res, 400, { error });
      const img = body.image ? parseImage(body.image) : null;
      if (body.image && !img) return send(res, 400, { error: 'That picture could not be used. Use a JPG, PNG or WebP.' });
      const ins = await db.execute({ sql: 'INSERT INTO posts (title, author, status, description, file_link, version) VALUES (?,?,?,?,?,?)', args: [post.title, post.author, post.status, post.description, post.file_link, post.version] });
      if (img) await saveImage(db, Number(ins.lastInsertRowid), img);
      const row = (await db.execute({ sql: POST_SELECT + ' WHERE p.id = ?', args: [Number(ins.lastInsertRowid)] })).rows[0];
      return send(res, 201, rowToPost(row));
    }
    if (method === 'PUT') {
      let body; try { body = await readJson(req, 800_000); } catch { return send(res, 400, { error: 'Bad request (is the picture too big?).' }); }
      const { post, error } = validatePost(body);
      if (error) return send(res, 400, { error });
      const hasImg = Object.prototype.hasOwnProperty.call(body, 'image');   // omitted = keep the current picture, null = remove it
      const img = hasImg && body.image ? parseImage(body.image) : null;
      if (hasImg && body.image && !img) return send(res, 400, { error: 'That picture could not be used. Use a JPG, PNG or WebP.' });
      const up = await db.execute({ sql: 'UPDATE posts SET title=?, author=?, status=?, description=?, file_link=?, version=? WHERE id=?', args: [post.title, post.author, post.status, post.description, post.file_link, post.version, Number(m[1])] });
      if (!up.rowsAffected) return send(res, 404, { error: 'Not found.' });
      if (hasImg) await saveImage(db, Number(m[1]), img);
      const row = (await db.execute({ sql: POST_SELECT + ' WHERE p.id = ?', args: [Number(m[1])] })).rows[0];
      return send(res, 200, rowToPost(row));
    }
    await db.execute({ sql: 'DELETE FROM post_images WHERE post_id = ?', args: [Number(m[1])] });
    const del = await db.execute({ sql: 'DELETE FROM posts WHERE id = ?', args: [Number(m[1])] });
    return send(res, del.rowsAffected ? 200 : 404, { ok: !!del.rowsAffected });
  }
  return send(res, 404, { error: 'Not found.' });
}

module.exports = async function handler(req, res) {
  try { await handleApi(req, res); }
  catch (e) { console.error(e); send(res, 500, { error: 'Server error: ' + (e && e.message ? e.message : 'unknown') }); }
};
