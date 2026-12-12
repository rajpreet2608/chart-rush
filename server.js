require('dotenv').config();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');

// ---------- config ----------
const PROD = process.env.NODE_ENV === 'production';
const PORT = +process.env.PORT || 3000;
const SESSION_MS = (+process.env.SESSION_DAYS || 14) * 864e5;
const CODE_TTL_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const MAX_RESENDS = 3;
const RESEND_GAP_MS = 30 * 1000;
const COOKIE = 'cr_session';

let SECRET = process.env.CODE_SECRET || '';
if (SECRET.length < 32) {
  if (PROD) { console.error('CODE_SECRET must be at least 32 characters in production.'); process.exit(1); }
  SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('[dev] CODE_SECRET not set; using a temporary one. Codes in flight reset on restart.');
}

// ---------- email ----------
let mailer = null;
if (process.env.SMTP_HOST) {
  const port = +process.env.SMTP_PORT || 465;
  mailer = nodemailer.createTransport({
    host: process.env.SMTP_HOST, port, secure: port === 465,
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined,
  });
} else if (PROD) {
  console.error('SMTP_HOST is required in production so codes can be emailed.');
  process.exit(1);
} else {
  console.warn('[dev] No SMTP configured. Verification codes will be printed here.');
}

async function sendCode(user, code) {
  if (!mailer) { console.log(`[dev] Code for ${user.email}: ${code}`); return; }
  await mailer.sendMail({
    from: process.env.MAIL_FROM || 'Chart Rush <no-reply@localhost>',
    to: user.email,
    subject: `Your Chart Rush code: ${code}`,
    text: `Hi ${user.name},\n\nYour sign-in code is ${code}. It expires in 10 minutes.\n\nIf you didn’t try to sign in, change your password; nobody can get in without this code.\n`,
    html: `<p>Hi ${esc(user.name)},</p><p>Your sign-in code is</p><p style="font:700 32px/1 monospace;letter-spacing:6px">${code}</p><p>It expires in 10 minutes.</p><p style="color:#666">If you didn’t try to sign in, change your password; nobody can get in without this code.</p>`,
  });
}
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------- database ----------
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'app.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  pass_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS challenges(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  resends INTEGER NOT NULL DEFAULT 0, last_sent_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL);
`);
setInterval(() => {
  const now = Date.now();
  db.prepare('DELETE FROM challenges WHERE expires_at < ?').run(now);
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now);
}, 60 * 60 * 1000).unref();

// ---------- helpers ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const codeHash = (id, code) => crypto.createHmac('sha256', SECRET).update(`${id}:${code}`).digest('hex');
const newCode = () => String(crypto.randomInt(0, 1e6)).padStart(6, '0');
const norm = e => String(e || '').trim().toLowerCase();
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 12); // keeps timing equal for unknown emails
const maskEmail = e => e.replace(/^(.).*(@.*)$/, (_, a, b) => a + '•••' + b);

function cookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function setSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions VALUES (?,?,?)').run(sha(token), userId, Date.now() + SESSION_MS);
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: PROD, maxAge: SESSION_MS, path: '/' });
}
function currentUser(req) {
  const t = cookies(req)[COOKIE]; if (!t) return null;
  return db.prepare(`SELECT u.id,u.name,u.email FROM sessions s JOIN users u ON u.id=s.user_id
    WHERE s.token_hash=? AND s.expires_at>?`).get(sha(t), Date.now()) || null;
}
const requireAuth = (req, res, next) => {
  const u = currentUser(req);
  if (!u) return req.path.startsWith('/api') ? res.status(401).json({ error: 'Please sign in.' }) : res.redirect('/');
  req.user = u; next();
};

async function startChallenge(user) {
  db.prepare('DELETE FROM challenges WHERE user_id=?').run(user.id);
  const id = crypto.randomBytes(24).toString('base64url'), code = newCode(), now = Date.now();
  db.prepare('INSERT INTO challenges VALUES (?,?,?,?,0,0,?)').run(id, user.id, codeHash(id, code), now + CODE_TTL_MS, now);
  try { await sendCode(user, code); }
  catch (e) { db.prepare('DELETE FROM challenges WHERE id=?').run(id); console.error('Mail error:', e.message); throw e; }
  return id;
}

// ---------- app ----------
const app = express();
if (process.env.TRUST_PROXY) app.set('trust proxy', +process.env.TRUST_PROXY || 1);
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: { directives: {
    defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"], styleSrc: ["'self'", "'unsafe-inline'"],
    imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], frameAncestors: ["'none'"], formAction: ["'self'"],
  } },
}));
app.use(express.json({ limit: '4kb' }));

// Block cross-site writes: browsers send Origin on POST; it must match this host.
app.use('/api', (req, res, next) => {
  if (req.method === 'POST') {
    const o = req.headers.origin;
    if (o && new URL(o).host !== req.headers.host) return res.status(403).json({ error: 'Blocked request.' });
  }
  next();
});

const limiter = (max, windowMin) => rateLimit({
  windowMs: windowMin * 60 * 1000, max, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many tries. Wait a few minutes and try again.' },
});

app.post('/api/register', limiter(10, 15), async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 40);
  const email = norm(req.body.email), pw = String(req.body.password || '');
  if (!name) return res.status(400).json({ error: 'Enter your name.' });
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (pw.length < 10 || pw.length > 72) return res.status(400).json({ error: 'Use a password of 10 to 72 characters.' });
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email))
    return res.status(409).json({ error: 'An account with that email already exists. Sign in instead.' });
  db.prepare('INSERT INTO users(email,name,pass_hash,created_at) VALUES (?,?,?,?)')
    .run(email, name, await bcrypt.hash(pw, 12), Date.now());
  res.json({ ok: true });
});

app.post('/api/login', limiter(15, 15), async (req, res) => {
  const email = norm(req.body.email), pw = String(req.body.password || '').slice(0, 200);
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  const ok = await bcrypt.compare(pw, u ? u.pass_hash : DUMMY_HASH);
  if (!u || !ok) return res.status(401).json({ error: 'Email or password is incorrect.' });
  try { res.json({ challengeId: await startChallenge(u), emailHint: maskEmail(u.email) }); }
  catch { res.status(502).json({ error: 'We couldn’t send your code. Try again in a minute.' }); }
});

app.post('/api/verify', limiter(30, 15), (req, res) => {
  const id = String(req.body.challengeId || ''), code = String(req.body.code || '').replace(/\s/g, '');
  const c = db.prepare('SELECT * FROM challenges WHERE id=?').get(id);
  if (!c || c.expires_at < Date.now()) return res.status(400).json({ error: 'That code has expired. Sign in again.', restart: true });
  if (c.attempts >= MAX_ATTEMPTS) {
    db.prepare('DELETE FROM challenges WHERE id=?').run(id);
    return res.status(429).json({ error: 'Too many wrong codes. Sign in again.', restart: true });
  }
  db.prepare('UPDATE challenges SET attempts=attempts+1 WHERE id=?').run(id);
  const a = Buffer.from(codeHash(id, code)), b = Buffer.from(c.code_hash);
  if (!/^\d{6}$/.test(code) || !crypto.timingSafeEqual(a, b)) {
    const left = MAX_ATTEMPTS - c.attempts - 1;
    return res.status(401).json({ error: `That code is wrong. ${left} ${left === 1 ? 'try' : 'tries'} left.` });
  }
  db.prepare('DELETE FROM challenges WHERE id=?').run(id);
  setSession(res, c.user_id);
  res.json({ ok: true });
});

app.post('/api/resend', limiter(10, 15), async (req, res) => {
  const id = String(req.body.challengeId || '');
  const c = db.prepare('SELECT * FROM challenges WHERE id=?').get(id);
  if (!c || c.expires_at < Date.now()) return res.status(400).json({ error: 'Sign in again to get a new code.', restart: true });
  if (c.resends >= MAX_RESENDS) return res.status(429).json({ error: 'No more resends. Sign in again.', restart: true });
  const wait = c.last_sent_at + RESEND_GAP_MS - Date.now();
  if (wait > 0) return res.status(429).json({ error: `Wait ${Math.ceil(wait / 1000)} seconds before asking again.` });
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(c.user_id), code = newCode(), now = Date.now();
  db.prepare('UPDATE challenges SET code_hash=?,expires_at=?,resends=resends+1,last_sent_at=? WHERE id=?')
    .run(codeHash(id, code), now + CODE_TTL_MS, now, id);
  try { await sendCode(user, code); res.json({ ok: true }); }
  catch { res.status(502).json({ error: 'We couldn’t send your code. Try again in a minute.' }); }
});

app.get('/api/me', (req, res) => {
  const u = currentUser(req);
  u ? res.json({ name: u.name, email: u.email }) : res.status(401).json({ error: 'Not signed in.' });
});

app.post('/api/logout', (req, res) => {
  const t = cookies(req)[COOKIE];
  if (t) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha(t));
  res.clearCookie(COOKIE, { path: '/' }); res.json({ ok: true });
});

// The game itself is only served to signed-in players.
app.get('/game', requireAuth, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'private', 'chart-rush.html'));
});
app.use(express.static(path.join(__dirname, 'public')));

app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Something went wrong.' }); });
app.listen(PORT, () => console.log(`Chart Rush auth running on http://localhost:${PORT}`));
