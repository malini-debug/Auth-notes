const express = require('express');
const session = require('cookie-session');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const path = require('path');
const fs = require('fs');

const { DATABASE_URL, SESSION_SECRET, NODE_ENV, PORT = 3000 } = process.env;
if (!DATABASE_URL || !SESSION_SECRET) throw new Error('Set DATABASE_URL and SESSION_SECRET');

const db = new Pool({ connectionString: DATABASE_URL });
db.on('error', err => console.error(err));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(session({
  name: 'session', keys: [SESSION_SECRET], maxAge: 24 * 60 * 60 * 1000,
  httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production'
}));
app.use(express.static(path.join(__dirname, 'public')));

// Pass async errors to the error handler
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const fail = (res, code, error) => res.status(code).json({ error });
const auth = (req, res, next) => req.session.userId ? next() : fail(res, 401, 'Please log in');

function credentials(body) {
  const { email, password } = body || {};
  if (typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email.trim()) || email.length > 254) return null;
  if (typeof password !== 'string' || password.length < 8 || Buffer.byteLength(password) > 72) return null;
  return { email: email.trim().toLowerCase(), password };
}

app.post('/api/register', wrap(async (req, res) => {
  const c = credentials(req.body);
  if (!c) return fail(res, 400, 'Enter a valid email and a password of 8 to 72 characters');
  const hash = await bcrypt.hash(c.password, 12);
  const { rows } = await db.query(
    'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id',
    [c.email, hash]);
  if (!rows.length) return fail(res, 409, 'Email already registered');
  req.session.userId = rows[0].id;
  res.status(201).json({ ok: true });
}));

app.post('/api/login', wrap(async (req, res) => {
  const c = credentials(req.body);
  const user = c && (await db.query('SELECT * FROM users WHERE email = $1', [c.email])).rows[0];
  if (!user || !(await bcrypt.compare(c.password, user.password_hash)))
    return fail(res, 401, 'Wrong email or password');
  req.session.userId = user.id;
  res.json({ ok: true });
}));

app.post('/api/logout', (req, res) => { req.session = null; res.status(204).end(); });

// Every notes query filters by the signed-in user
app.get('/api/notes', auth, wrap(async (req, res) => {
  const { rows } = await db.query(
    'SELECT id, body FROM notes WHERE user_id = $1 ORDER BY id DESC', [req.session.userId]);
  res.json(rows);
}));

app.post('/api/notes', auth, wrap(async (req, res) => {
  const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';
  if (!body || body.length > 500) return fail(res, 400, 'Note must be 1 to 500 characters');
  const { rows } = await db.query(
    'INSERT INTO notes (user_id, body) VALUES ($1, $2) RETURNING id, body', [req.session.userId, body]);
  res.status(201).json(rows[0]);
}));

app.delete('/api/notes/:id', auth, wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1 || id > 2147483647) return fail(res, 404, 'Note not found');
  const r = await db.query('DELETE FROM notes WHERE id = $1 AND user_id = $2', [id, req.session.userId]);
  return r.rowCount ? res.status(204).end() : fail(res, 404, 'Note not found');
}));

app.use((err, req, res, next) => {
  console.error(err);
  fail(res, err.status || 500, err.status ? 'Bad request' : 'Server error');
});

db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'))
  .then(() => app.listen(PORT, () => console.log(`Running on port ${PORT}`)))
  .catch(err => { console.error(err); process.exit(1); });
