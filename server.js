'use strict';

require('dotenv').config();

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const {
  Client,
  GatewayIntentBits,
  PermissionFlagsBits
} = require('discord.js');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const helmet = require('helmet');

const requiredEnvironment = [
  'FRONTEND_ORIGIN',
  'FRONTEND_URL',
  'API_BASE_URL',
  'DISCORD_CLIENT_ID',
  'DISCORD_CLIENT_SECRET',
  'DISCORD_BOT_TOKEN',
  'DISCORD_CHANNEL_ID'
];

for (const name of requiredEnvironment) {
  if (!process.env[name]) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
}

const frontendOrigin = new URL(process.env.FRONTEND_ORIGIN).origin;
const frontendUrl = new URL(process.env.FRONTEND_URL).toString();
const apiBaseUrl = new URL(process.env.API_BASE_URL).toString().replace(/\/$/, '');
const redirectUri = `${apiBaseUrl}/api/discord/callback`;
const discordChannelId = process.env.DISCORD_CHANNEL_ID;
const cookieName = 'tornadocode_session';
const sessionLifetimeMs = 7 * 24 * 60 * 60 * 1000;
const sameSite = (process.env.SESSION_SAME_SITE || 'none').toLowerCase();

if (!/^\d{17,20}$/.test(discordChannelId)) {
  throw new Error('DISCORD_CHANNEL_ID must be the full numeric Discord channel ID.');
}
if (!['lax', 'strict', 'none'].includes(sameSite)) {
  throw new Error('SESSION_SAME_SITE must be lax, strict, or none.');
}
if (sameSite === 'none' && process.env.NODE_ENV === 'production' && !apiBaseUrl.startsWith('https://')) {
  throw new Error('SESSION_SAME_SITE=none requires HTTPS in production.');
}

const databasePath = path.resolve(process.env.DATABASE_PATH || './data/auth.sqlite');
fs.mkdirSync(path.dirname(databasePath), { recursive: true });

const db = new Database(databasePath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    discord_id TEXT UNIQUE,
    can_create_projects INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS discord_oauth_states (
    state_hash TEXT PRIMARY KEY,
    session_hash TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
  CREATE INDEX IF NOT EXISTS oauth_states_expiry ON discord_oauth_states(expires_at);
`);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet());
app.use((req, res, next) => {
  const origin = req.get('origin');
  if (origin && origin !== frontendOrigin) {
    return res.status(403).json({ error: 'Origin not allowed.' });
  }
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', frontendOrigin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token');
  }
  if (req.method === 'OPTIONS') {
    return res.sendStatus(origin ? 204 : 403);
  }
  next();
});
app.use(express.json({ limit: '16kb' }));

function hash(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function timingSafeEqualText(left, right) {
  const leftBuffer = Buffer.from(String(left || ''));
  const rightBuffer = Buffer.from(String(right || ''));
  return leftBuffer.length === rightBuffer.length && crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === 'production';
  const parts = [
    `${cookieName}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${Math.floor(sessionLifetimeMs / 1000)}`,
    'HttpOnly',
    `SameSite=${sameSite[0].toUpperCase()}${sameSite.slice(1)}`
  ];
  if (secure) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production';
  const parts = [`${cookieName}=`, 'Path=/', 'Max-Age=0', 'HttpOnly', `SameSite=${sameSite}`];
  if (secure) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function readCookie(req, name) {
  const cookieHeader = req.headers.cookie || '';
  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return null;
    }
  }
  return null;
}

function createSession(userId = null) {
  const token = crypto.randomBytes(32).toString('base64url');
  const csrfToken = crypto.randomBytes(32).toString('base64url');
  const expiresAt = Date.now() + sessionLifetimeMs;
  const tokenHash = hash(token);
  db.prepare(`
    INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at)
    VALUES (?, ?, ?, ?)
  `).run(tokenHash, userId, csrfToken, expiresAt);
  return { token, tokenHash, csrfToken, userId, expiresAt };
}

app.use('/api', (req, res, next) => {
  const token = readCookie(req, cookieName);
  let session = token
    ? db.prepare('SELECT token_hash, user_id, csrf_token, expires_at FROM sessions WHERE token_hash = ?')
      .get(hash(token))
    : null;

  if (session && session.expires_at <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.token_hash);
    session = null;
  }
  if (!session) {
    const freshSession = createSession();
    setSessionCookie(res, freshSession.token);
    session = {
      token_hash: freshSession.tokenHash,
      user_id: null,
      csrf_token: freshSession.csrfToken,
      expires_at: freshSession.expiresAt
    };
  }

  db.prepare('UPDATE sessions SET expires_at = ? WHERE token_hash = ?')
    .run(Date.now() + sessionLifetimeMs, session.token_hash);
  req.authSession = session;
  next();
});

function requireCsrf(req, res, next) {
  const origin = req.get('origin');
  if (origin !== frontendOrigin || !timingSafeEqualText(req.get('x-csrf-token'), req.authSession.csrf_token)) {
    return res.status(403).json({ error: 'Invalid CSRF token or origin.' });
  }
  next();
}

function requireUser(req, res, next) {
  if (!req.authSession.user_id) {
    return res.status(401).json({ error: 'Sign in is required.' });
  }
  req.user = db.prepare(`
    SELECT id, email, discord_id, can_create_projects
    FROM users WHERE id = ?
  `).get(req.authSession.user_id);
  if (!req.user) {
    return res.status(401).json({ error: 'Account no longer exists.' });
  }
  next();
}

function requireProjectAccess(req, res, next) {
  if (!req.user.can_create_projects) {
    return res.status(403).json({ error: 'Project creation access has not been granted.' });
  }
  next();
}

function publicUser(user) {
  if (!user) return null;
  return {
    email: user.email,
    discordLinked: Boolean(user.discord_id),
    canCreateProjects: Boolean(user.can_create_projects)
  };
}

function rotateSession(req, res, userId) {
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.authSession.token_hash);
  const session = createSession(userId);
  setSessionCookie(res, session.token);
  req.authSession = {
    token_hash: session.tokenHash,
    user_id: userId,
    csrf_token: session.csrfToken,
    expires_at: session.expiresAt
  };
  return session;
}

function authPayload(session, user) {
  return { csrfToken: session.csrf_token, user: publicUser(user) };
}

const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Try again later.' }
});

app.get('/health', (req, res) => {
  res.json({ ok: true });
});

app.get('/api/auth/session', (req, res) => {
  const user = req.authSession.user_id
    ? db.prepare('SELECT email, discord_id, can_create_projects FROM users WHERE id = ?')
      .get(req.authSession.user_id)
    : null;
  res.json(authPayload(req.authSession, user));
});

app.post('/api/auth/register', authRateLimit, requireCsrf, async (req, res, next) => {
  try {
    const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    if (password.length < 12 || Buffer.byteLength(password, 'utf8') > 72) {
      return res.status(400).json({ error: 'Password must be at least 12 characters and no more than 72 bytes.' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    let result;
    try {
      result = db.prepare(`
        INSERT INTO users (email, password_hash, created_at)
        VALUES (?, ?, ?)
      `).run(email, passwordHash, Date.now());
    } catch (error) {
      if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return res.status(409).json({ error: 'An account with this email already exists.' });
      }
      throw error;
    }

    const session = rotateSession(req, res, Number(result.lastInsertRowid));
    res.status(201).json({
      csrfToken: session.csrfToken,
      user: { email, discordLinked: false, canCreateProjects: false }
    });
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/login', authRateLimit, requireCsrf, async (req, res, next) => {
  try {
    const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const user = db.prepare(`
      SELECT id, email, password_hash, discord_id, can_create_projects
      FROM users WHERE email = ? COLLATE NOCASE
    `).get(email);
    const passwordMatches = user && await bcrypt.compare(password, user.password_hash);
    if (!passwordMatches) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const session = rotateSession(req, res, user.id);
    res.json({
      csrfToken: session.csrfToken,
      user: publicUser(user)
    });
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/logout', requireCsrf, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.authSession.token_hash);
  const session = createSession();
  setSessionCookie(res, session.token);
  res.json({ csrfToken: session.csrfToken, user: null });
});

app.post('/api/discord/link', requireCsrf, requireUser, (req, res) => {
  if (req.user.discord_id) {
    return res.status(409).json({ error: 'A Discord account is already linked.' });
  }
  const state = crypto.randomBytes(32).toString('base64url');
  db.prepare(`
    INSERT INTO discord_oauth_states (state_hash, session_hash, user_id, expires_at)
    VALUES (?, ?, ?, ?)
  `).run(hash(state), req.authSession.token_hash, req.user.id, Date.now() + 10 * 60 * 1000);

  const authorizationUrl = new URL('https://discord.com/oauth2/authorize');
  authorizationUrl.search = new URLSearchParams({
    client_id: process.env.DISCORD_CLIENT_ID,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'identify',
    state
  }).toString();
  res.json({ authorizationUrl: authorizationUrl.toString() });
});

function redirectToFrontend(res, result) {
  const target = new URL(frontendUrl);
  target.searchParams.set('discord', result);
  res.redirect(303, target.toString());
}

app.get('/api/discord/callback', async (req, res, next) => {
  const state = typeof req.query.state === 'string' ? req.query.state : '';
  if (!state || typeof req.query.code !== 'string' || req.query.error) {
    return redirectToFrontend(res, 'error');
  }

  const stateHash = hash(state);
  const stateRow = db.prepare(`
    SELECT state_hash, session_hash, user_id, expires_at
    FROM discord_oauth_states WHERE state_hash = ?
  `).get(stateHash);
  db.prepare('DELETE FROM discord_oauth_states WHERE state_hash = ?').run(stateHash);

  if (
    !stateRow ||
    stateRow.expires_at <= Date.now() ||
    stateRow.session_hash !== req.authSession.token_hash ||
    stateRow.user_id !== req.authSession.user_id
  ) {
    return redirectToFrontend(res, 'error');
  }

  try {
    const tokenResponse = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code: req.query.code,
        redirect_uri: redirectUri
      })
    });
    if (!tokenResponse.ok) {
      return redirectToFrontend(res, 'error');
    }
    const tokenData = await tokenResponse.json();
    const discordResponse = await fetch('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    if (!discordResponse.ok) {
      return redirectToFrontend(res, 'error');
    }
    const discordUser = await discordResponse.json();
    if (typeof discordUser.id !== 'string' || !/^\d{17,20}$/.test(discordUser.id)) {
      return redirectToFrontend(res, 'error');
    }

    let update;
    try {
      update = db.prepare(`
        UPDATE users
        SET discord_id = ?
        WHERE id = ? AND (discord_id IS NULL OR discord_id = ?)
      `).run(discordUser.id, stateRow.user_id, discordUser.id);
    } catch (error) {
      if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return redirectToFrontend(res, 'error');
      }
      throw error;
    }
    if (update.changes !== 1) {
      return redirectToFrontend(res, 'error');
    }
    redirectToFrontend(res, 'linked');
  } catch (error) {
    next(error);
  }
});

app.get('/api/projects', requireUser, requireProjectAccess, (req, res) => {
  const projects = db.prepare(`
    SELECT id, name, kind, created_at AS createdAt
    FROM projects WHERE owner_id = ? ORDER BY id DESC
  `).all(req.user.id);
  res.json({ projects });
});

app.post('/api/projects', requireCsrf, requireUser, requireProjectAccess, (req, res) => {
  const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
  const kind = typeof req.body.kind === 'string' ? req.body.kind.trim() : '';
  if (name.length < 1 || name.length > 100) {
    return res.status(400).json({ error: 'Project name must be between 1 and 100 characters.' });
  }
  if (!['website', 'discord-bot'].includes(kind)) {
    return res.status(400).json({ error: 'Project kind must be website or discord-bot.' });
  }

  const result = db.prepare(`
    INSERT INTO projects (owner_id, name, kind, created_at)
    VALUES (?, ?, ?, ?)
  `).run(req.user.id, name, kind, Date.now());
  res.status(201).json({
    project: {
      id: Number(result.lastInsertRowid),
      name,
      kind,
      createdAt: Date.now()
    }
  });
});

app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'An unexpected server error occurred.' });
});

const port = Number(process.env.PORT || 3000);
const server = app.listen(port, () => {
  console.log(`Tornadocode auth API listening on port ${port}`);
});

const bot = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent
  ]
});

bot.on('messageCreate', async (message) => {
  if (message.author.bot || !message.guild || message.channelId !== discordChannelId) return;
  if (!/^!nadaj\b/i.test(message.content.trim())) return;

  if (!message.member || !message.member.permissions.has(PermissionFlagsBits.ManageGuild)) {
    await message.reply('Tylko osoba z uprawnieniem „Zarządzanie serwerem” może nadawać dostęp.');
    return;
  }

  const match = message.content.trim().match(/^!nadaj\s+strona\s+<@!?(\d+)>\s*$/i);
  if (!match) {
    await message.reply('Użycie: `!nadaj strona @użytkownik` (oznacz osobę na Discordzie).');
    return;
  }

  const targetDiscordId = match[1];
  const grant = db.prepare(`
    UPDATE users SET can_create_projects = 1 WHERE discord_id = ?
  `).run(targetDiscordId);
  if (grant.changes === 0) {
    await message.reply('Nie znaleziono konta strony połączonego z tym Discordem. Użytkownik musi się zarejestrować i połączyć Discorda.');
    return;
  }
  await message.reply('Przyznano dostęp do tworzenia projektów.');
});

bot.on('error', (error) => {
  console.error('Discord bot error:', error);
});

bot.login(process.env.DISCORD_BOT_TOKEN).catch((error) => {
  console.error('Discord bot failed to log in:', error);
  server.close(() => process.exit(1));
});

function shutdown() {
  bot.destroy();
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
