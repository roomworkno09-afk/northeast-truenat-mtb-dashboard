const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'portal.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'employee',
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));

app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR, table: 'sessions' }),
  name: 'molbio.sid',
  secret: process.env.SESSION_SECRET || (() => { throw new Error('SESSION_SECRET environment variable is required'); })(),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 8 * 60 * 60 * 1000 }
}));

// First administrator is created from deployment environment variables.
// Never put a real password in source control.
if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(process.env.ADMIN_USERNAME);
  if (!existing) {
    const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
    db.prepare('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)')
      .run(process.env.ADMIN_USERNAME, hash, 'admin');
    console.log('Initial administrator account created.');
  }
}

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many sign-in attempts. Try again in 15 minutes.' } });

function auth(req, res, next) {
  if (req.session.user) return next();
  return res.status(401).json({ error: 'Please sign in.' });
}
function admin(req, res, next) {
  if (req.session.user && req.session.user.role === 'admin') return next();
  return res.status(403).json({ error: 'Administrator access required.' });
}
function safeUser(u) { return { username: u.username, role: u.role }; }

app.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/');
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});
app.post('/api/login', loginLimiter, (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!username || !password) return res.status(400).json({ error: 'Enter username and password.' });
  const user = db.prepare('SELECT * FROM users WHERE username = ? AND active = 1').get(username);
  const ok = user ? bcrypt.compareSync(password, user.password_hash) : false;
  if (!ok) return res.status(401).json({ error: 'Incorrect username or password.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not start secure session.' });
    req.session.user = safeUser(user);
    req.session.save(err2 => {
      if (err2) return res.status(500).json({ error: 'Could not save session.' });
      res.json({ ok: true, user: req.session.user });
    });
  });
});
app.post('/api/logout', auth, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('molbio.sid', { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' });
    res.json({ ok: true });
  });
});
app.get('/api/me', auth, (req, res) => res.json({ user: req.session.user }));

// Admin-only employee management. No public sign-up endpoint.
app.get('/api/users', auth, admin, (req, res) => {
  const users = db.prepare('SELECT id,username,role,active,created_at FROM users ORDER BY id').all();
  res.json({ users });
});
app.post('/api/users', auth, admin, (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const role = req.body.role === 'admin' ? 'admin' : 'employee';
  if (!/^[a-zA-Z0-9._-]{3,40}$/.test(username)) return res.status(400).json({ error: 'Username must be 3–40 characters: letters, numbers, dot, underscore or hyphen.' });
  if (password.length < 12) return res.status(400).json({ error: 'Use a password with at least 12 characters.' });
  try {
    const hash = bcrypt.hashSync(password, 12);
    db.prepare('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)').run(username, hash, role);
    res.status(201).json({ ok: true });
  } catch (e) { res.status(409).json({ error: 'That username already exists.' }); }
});
app.patch('/api/users/:id', auth, admin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid user ID.' });
  if (id === db.prepare("SELECT id FROM users WHERE username=?").get(req.session.user.username)?.id && req.body.active === false)
    return res.status(400).json({ error: 'You cannot deactivate your own account.' });
  if (typeof req.body.active === 'boolean') db.prepare('UPDATE users SET active=? WHERE id=?').run(req.body.active ? 1 : 0, id);
  if (req.body.password) {
    const p = String(req.body.password);
    if (p.length < 12) return res.status(400).json({ error: 'New password must be at least 12 characters.' });
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(p,12), id);
  }
  res.json({ ok: true });
});

// All dashboard assets are behind authentication.
app.get('/', auth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.use('/assets', auth, express.static(path.join(__dirname, 'public', 'assets')));
app.get('*', (req, res) => res.redirect('/login'));

app.listen(PORT, () => console.log(`Molbio private portal listening on port ${PORT}`));
