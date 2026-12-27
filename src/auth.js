'use strict';

const crypto = require('node:crypto');

const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** Hash format: scrypt$N$r$p$saltBase64$hashBase64 */
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return ['scrypt', 16384, 8, 1, salt.toString('base64'), hash.toString('base64')].join('$');
}

function verifyPassword(password, stored) {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const N = Number(n); const R = Number(r); const P = Number(p);
    const salt = Buffer.from(saltB64 || '', 'base64');
    const expected = Buffer.from(hashB64 || '', 'base64');
    if (!Number.isInteger(N) || N < 1024 || N > 131072 || (N & (N - 1)) !== 0
      || !Number.isInteger(R) || R < 1 || R > 32
      || !Number.isInteger(P) || P < 1 || P > 16
      || salt.length < 8 || salt.length > 64
      || expected.length < 16 || expected.length > 128) return false;
    const actual = crypto.scryptSync(password, salt, expected.length, { N, r: R, p: P });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function sha256(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex');
}

function createOpaqueToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function timingSafeEqualText(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && left.length > 0 && crypto.timingSafeEqual(left, right);
}

/**
 * Sessions are opaque random tokens tied to a user. Only their SHA-256 hash
 * is stored, so a leaked database does not hand out usable session cookies.
 */
function createSession(db, userId, ttlDays = 7) {
  const token = createOpaqueToken(32);
  const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000).toISOString();
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .run(sha256(token), userId, expiresAt);
  return token;
}

function getSession(db, token) {
  if (!token) return null;
  const row = db.prepare(`
    SELECT s.token_hash, s.user_id, s.expires_at, s.created_at AS session_created_at,
           u.email, u.display_name, u.role, u.status, u.email_verified_at,
           u.telegram_chat_id, u.is_bootstrap_admin
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(sha256(token));
  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now() || row.status !== 'active') {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
    return null;
  }
  return row;
}

function destroySession(db, token) {
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
}

function destroyUserSessions(db, userId, exceptToken = null) {
  if (exceptToken) {
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?')
      .run(userId, sha256(exceptToken));
  } else {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  }
}

/** CSRF token derived from the session token; never stored separately. */
function csrfToken(sessionToken, secret) {
  return crypto.createHmac('sha256', secret).update(`csrf:${sessionToken}`).digest('base64url');
}

function verifyCsrf(sessionToken, secret, presented) {
  if (!sessionToken || !presented) return false;
  return timingSafeEqualText(csrfToken(sessionToken, secret), presented);
}

/**
 * Double-submit CSRF for signed-out forms (login/register/reset). The cookie
 * is not HttpOnly by design in classic double-submit, but here the server
 * renders the matching hidden field, so HttpOnly still works and is safer.
 */
function anonymousCsrfCookie(token, { secure } = {}) {
  const attrs = [
    `cw_csrf=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=3600',
  ];
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

function parseCookies(header) {
  const cookies = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      try {
        cookies[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        cookies[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
      }
    }
  }
  return cookies;
}

function sessionCookie(token, { secure, maxAgeSeconds = DEFAULT_SESSION_TTL_MS / 1000 } = {}) {
  const attrs = [
    `cw_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(maxAgeSeconds)}`,
  ];
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

module.exports = {
  hashPassword,
  verifyPassword,
  sha256,
  createOpaqueToken,
  timingSafeEqualText,
  createSession,
  getSession,
  destroySession,
  destroyUserSessions,
  csrfToken,
  verifyCsrf,
  anonymousCsrfCookie,
  parseCookies,
  sessionCookie,
};
