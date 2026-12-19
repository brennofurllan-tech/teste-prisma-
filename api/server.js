'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const { promisify } = require('node:util');
const express = require('express');
const { Pool } = require('pg');

const scrypt = promisify(crypto.scrypt);
const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const sessionSecret = process.env.SESSION_SECRET || '';
const sessionCookie = 'shadow_session';
const sessionLifetime = 7 * 24 * 60 * 60;

if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
if (Buffer.byteLength(sessionSecret) < 32) {
  throw new Error('SESSION_SECRET must contain at least 32 characters.');
}
if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || !process.env.ADMIN_NAME) {
  throw new Error('ADMIN_EMAIL, ADMIN_PASSWORD, and ADMIN_NAME are required.');
}
if (process.env.ADMIN_PASSWORD.length < 12) {
  throw new Error('ADMIN_PASSWORD must contain at least 12 characters.');
}

app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  if (['POST', 'PUT', 'DELETE'].includes(req.method) && req.path.startsWith('/api/')) {
    const origin = req.get('origin');
    if (origin) {
      try {
        if (new URL(origin).host !== req.get('host')) {
          return res.status(403).json({ error: 'Origem não permitida.' });
        }
      } catch {
        return res.status(403).json({ error: 'Origem não permitida.' });
      }
    }
  }
  next();
});

function fail(status, message) {
  const error = new Error(message);
  error.status = status;
  throw error;
}

function requireText(value, label, maxLength) {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > maxLength) {
    fail(400, `${label} inválido.`);
  }
  return value.trim();
}

function requirePassword(value) {
  if (typeof value !== 'string' || !value || value.length > 256) {
    fail(400, 'Senha inválida.');
  }
  return value;
}

function safeUser(row) {
  return {
    id: Number(row.id),
    name: row.name,
    email: row.email,
    role: row.role,
    workouts: row.workouts || []
  };
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(password, salt, 64);
  return `scrypt$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

async function verifyPassword(password, encoded) {
  const [algorithm, saltText, hashText] = encoded.split('$');
  if (algorithm !== 'scrypt' || !saltText || !hashText) return false;
  const expected = Buffer.from(hashText, 'base64url');
  const actual = await scrypt(password, Buffer.from(saltText, 'base64url'), expected.length);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function signSession(id, expiresAt) {
  const payload = `${id}.${expiresAt}`;
  const signature = crypto.createHmac('sha256', sessionSecret).update(payload).digest('hex');
  return `${payload}.${signature}`;
}

function readCookie(req, name) {
  const cookies = req.headers.cookie || '';
  for (const part of cookies.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return decodeURIComponent(part.slice(separator + 1).trim());
    }
  }
  return '';
}

async function authenticate(req, res, next) {
  try {
    const [idText, expiresText, signature] = readCookie(req, sessionCookie).split('.');
    const id = Number(idText);
    const expiresAt = Number(expiresText);
    if (!Number.isSafeInteger(id) || !Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) {
      return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
    }
    const expected = Buffer.from(
      crypto.createHmac('sha256', sessionSecret).update(`${id}.${expiresAt}`).digest('hex')
    );
    const actual = Buffer.from(signature || '');
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
      return res.status(401).json({ error: 'Sessão inválida.' });
    }
    const result = await pool.query(
      'SELECT id, name, email, role, workouts FROM app_users WHERE id = $1',
      [id]
    );
    if (!result.rowCount) return res.status(401).json({ error: 'Sessão inválida.' });
    req.user = safeUser(result.rows[0]);
    next();
  } catch (error) {
    next(error);
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Acesso não permitido.' });
  next();
}

const asyncRoute = handler => (req, res, next) => {
  Promise.resolve(handler(req, res, next)).catch(next);
};

app.get('/api/health', asyncRoute(async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok' });
}));

app.post('/api/login', asyncRoute(async (req, res) => {
  const email = requireText(req.body?.email, 'E-mail', 254).toLowerCase();
  const password = requirePassword(req.body?.password);
  const result = await pool.query(
    'SELECT id, name, email, role, password_hash, workouts FROM app_users WHERE email = $1',
    [email]
  );
  const row = result.rows[0];
  if (!row || !(await verifyPassword(password, row.password_hash))) {
    return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  }
  const expiresAt = Date.now() + sessionLifetime * 1000;
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${sessionCookie}=${signSession(row.id, expiresAt)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${sessionLifetime}${secure}`
  );
  res.json({ user: safeUser(row) });
}));

app.post('/api/logout', (req, res) => {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${sessionCookie}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`
  );
  res.status(204).end();
});

app.get('/api/state', authenticate, asyncRoute(async (req, res) => {
  const usersResult = req.user.role === 'admin'
    ? await pool.query(
      "SELECT id, name, email, role, workouts FROM app_users WHERE role = 'student' ORDER BY name"
    )
    : { rows: [req.user] };
  const ids = req.user.role === 'admin'
    ? usersResult.rows.map(row => row.id)
    : [req.user.id];
  const logsResult = ids.length
    ? await pool.query(
      'SELECT user_id, log_key, load, notes, updated_at FROM training_logs WHERE user_id = ANY($1::bigint[])',
      [ids]
    )
    : { rows: [] };
  const settingsResult = await pool.query(
    "SELECT value FROM app_settings WHERE key = 'personalName'"
  );
  const logs = {};
  for (const row of logsResult.rows) {
    logs[row.log_key] = { load: row.load, notes: row.notes, updatedAt: row.updated_at.toISOString() };
  }
  res.json({
    user: req.user,
    users: usersResult.rows.map(safeUser),
    logs,
    settings: { personalName: settingsResult.rows[0]?.value || 'Personal' }
  });
}));

app.post('/api/students', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const name = requireText(req.body?.name, 'Nome', 120);
  const email = requireText(req.body?.email, 'E-mail', 254).toLowerCase();
  const password = requirePassword(req.body?.password);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, 'E-mail inválido.');
  if (password.length < 8) fail(400, 'A senha deve ter pelo menos 8 caracteres.');
  const passwordHash = await hashPassword(password);
  try {
    const result = await pool.query(
      "INSERT INTO app_users (name, email, password_hash, role) VALUES ($1, $2, $3, 'student') RETURNING id, name, email, role, workouts",
      [name, email, passwordHash]
    );
    res.status(201).json({ student: safeUser(result.rows[0]) });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'Este e-mail já está cadastrado.' });
    throw error;
  }
}));

app.delete('/api/students/:id', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) fail(400, 'Aluno inválido.');
  const result = await pool.query(
    "DELETE FROM app_users WHERE id = $1 AND role = 'student'",
    [id]
  );
  if (!result.rowCount) fail(404, 'Aluno não encontrado.');
  res.status(204).end();
}));

app.put('/api/students/:id/workouts', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !Array.isArray(req.body?.workouts)) {
    fail(400, 'Dados de treino inválidos.');
  }
  const result = await pool.query(
    "UPDATE app_users SET workouts = $1::jsonb WHERE id = $2 AND role = 'student' RETURNING id",
    [JSON.stringify(req.body.workouts), id]
  );
  if (!result.rowCount) fail(404, 'Aluno não encontrado.');
  res.status(204).end();
}));

app.put('/api/logs/:key', authenticate, asyncRoute(async (req, res) => {
  const key = requireText(req.params.key, 'Registro', 200);
  if (req.user.role !== 'student' || !key.startsWith(`${req.user.id}_`)) {
    fail(403, 'Acesso não permitido.');
  }
  const load = typeof req.body?.load === 'string' ? req.body.load.slice(0, 1000) : '';
  const notes = typeof req.body?.notes === 'string' ? req.body.notes.slice(0, 4000) : '';
  await pool.query(
    `INSERT INTO training_logs (user_id, log_key, load, notes)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (user_id, log_key)
     DO UPDATE SET load = EXCLUDED.load, notes = EXCLUDED.notes, updated_at = NOW()`,
    [req.user.id, key, load, notes]
  );
  res.status(204).end();
}));

app.put('/api/settings', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const personalName = requireText(req.body?.personalName, 'Nome do personal', 120);
  await pool.query(
    `INSERT INTO app_settings (key, value) VALUES ('personalName', $1)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
    [personalName]
  );
  res.status(204).end();
}));

app.use('/api', (req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));
app.use(express.static(path.join(__dirname, '..', 'shadow_training_app')));
app.use((error, req, res, next) => {
  console.error(error);
  const status = Number.isInteger(error.status) ? error.status : 500;
  res.status(status).json({
    error: status >= 500 ? 'Erro interno do servidor.' : error.message
  });
});

async function start() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'student')),
      workouts JSONB NOT NULL DEFAULT '[]'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS training_logs (
      user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      log_key TEXT NOT NULL,
      load TEXT NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, log_key)
    );
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);
  const adminEmail = process.env.ADMIN_EMAIL.trim().toLowerCase();
  const adminPasswordHash = await hashPassword(process.env.ADMIN_PASSWORD);
  const adminResult = await pool.query(
    `INSERT INTO app_users (name, email, password_hash, role)
     VALUES ($1, $2, $3, 'admin')
     ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name
     WHERE app_users.role = 'admin'
     RETURNING id`,
    [process.env.ADMIN_NAME.trim(), adminEmail, adminPasswordHash]
  );
  if (!adminResult.rowCount) {
    throw new Error('ADMIN_EMAIL is already used by a student account.');
  }
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, () => console.log(`SHADOW Training listening on port ${port}`));
}

start().catch(error => {
  console.error('Unable to start SHADOW Training:', error.message);
  process.exitCode = 1;
});
