'use strict';

const crypto = require('node:crypto');
const { withTransaction } = require('./db');
const {
  hashPassword, verifyPassword, sha256, createOpaqueToken, destroyUserSessions,
} = require('./auth');
const { ValidationError, validateEmail, validatePassword, validateDisplayName } = require('./validation');

// Precomputed-shape dummy so unknown-user logins still pay scrypt cost.
const DUMMY_HASH = hashPassword(crypto.randomBytes(24).toString('base64url'));

function normalizeIdentifier(raw) {
  return String(raw || '').trim().toLowerCase();
}

function isEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || ''));
}

function audit(db, actorUserId, targetUserId, action, detail = null) {
  db.prepare(
    'INSERT INTO audit_log (actor_user_id, target_user_id, action, detail) VALUES (?, ?, ?, ?)',
  ).run(actorUserId || null, targetUserId || null, action, detail ? String(detail).slice(0, 300) : null);
}

function getUserById(db, id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id) || null;
}

function getUserByIdentifier(db, identifier) {
  return db.prepare('SELECT * FROM users WHERE email_norm = ?')
    .get(normalizeIdentifier(identifier)) || null;
}

/**
 * Creates the env-configured bootstrap admin exactly once and assigns any
 * ownerless wallets from a single-admin database to them.
 *
 * After first boot, changing ADMIN_EMAIL/ADMIN_USERNAME does not rename the
 * account and changing ADMIN_PASSWORD_HASH does not reset its password.
 * Break-glass recovery is explicit: restart once with a new hash and
 * ADMIN_FORCE_PASSWORD_RESET=true (audited, sessions revoked), then remove it.
 * If a normal user already owns the bootstrap identifier, fail closed rather
 * than silently promoting them.
 */
function ensureBootstrapAdmin(db, config) {
  const identifier = normalizeIdentifier(config.adminEmail || config.adminUsername || 'admin');
  return withTransaction(db, () => {
    let admin = db.prepare('SELECT * FROM users WHERE is_bootstrap_admin = 1 ORDER BY id LIMIT 1').get();
    if (!admin) {
      const existing = getUserByIdentifier(db, identifier);
      if (existing) {
        throw new Error(
          `Bootstrap admin identifier ${identifier} already belongs to a normal user; `
          + 'refusing to promote it automatically. Change ADMIN_EMAIL/ADMIN_USERNAME.',
        );
      }
      const info = db.prepare(`
        INSERT INTO users
          (email, email_norm, display_name, password_hash, role, status,
           email_verified_at, is_bootstrap_admin)
        VALUES (?, ?, ?, ?, 'admin', 'active', ?, 1)
      `).run(
        identifier,
        identifier,
        'Admin',
        config.adminPasswordHash,
        isEmail(identifier) ? new Date().toISOString() : null,
      );
      admin = getUserById(db, Number(info.lastInsertRowid));
      audit(db, admin.id, admin.id, 'bootstrap_admin_created');
    } else if (config.adminForcePasswordReset) {
      db.prepare(`
        UPDATE users
        SET password_hash = ?, role = 'admin', status = 'active',
            updated_at = datetime('now')
        WHERE id = ?
      `).run(config.adminPasswordHash, admin.id);
      destroyUserSessions(db, admin.id);
      audit(db, admin.id, admin.id, 'bootstrap_admin_force_password_reset');
      admin = getUserById(db, admin.id);
    }
    db.prepare('UPDATE wallets SET user_id = ? WHERE user_id IS NULL').run(admin.id);
    db.prepare(`
      UPDATE notification_outbox SET user_id = ?
      WHERE user_id IS NULL AND alert_event_id IS NOT NULL
    `).run(admin.id);
    enforceVerifiedDestinations(db);
    return admin;
  });
}

/**
 * Alert destinations must be the owner's verified email / linked Telegram.
 * Legacy single-admin channels were never verified, so they are removed on
 * upgrade rather than grandfathered into a multi-user spam relay. Users
 * re-add channels after verifying/linking in Account settings.
 */
function enforceVerifiedDestinations(db) {
  db.prepare(`
    DELETE FROM notification_channels
    WHERE id IN (
      SELECT nc.id FROM notification_channels nc
      JOIN alerts a ON a.id = nc.alert_id
      JOIN wallets w ON w.id = a.wallet_id
      JOIN users u ON u.id = w.user_id
      WHERE (nc.channel = 'email' AND (u.email_verified_at IS NULL OR nc.destination <> u.email))
         OR (nc.channel = 'telegram' AND (u.telegram_chat_id IS NULL OR nc.destination <> u.telegram_chat_id))
    )
  `).run();
  db.prepare(`
    DELETE FROM notification_outbox
    WHERE sent_at IS NULL AND alert_event_id IS NOT NULL AND id IN (
      SELECT o.id FROM notification_outbox o
      JOIN users u ON u.id = o.user_id
      WHERE u.status <> 'active'
         OR (o.channel = 'email' AND (u.email_verified_at IS NULL OR o.destination <> u.email))
         OR (o.channel = 'telegram' AND (u.telegram_chat_id IS NULL OR o.destination <> u.telegram_chat_id))
    )
  `).run();
}

function assertUserCapacity(db, config) {
  const { n } = db.prepare('SELECT COUNT(*) AS n FROM users').get();
  if (n >= config.maxUsers) {
    throw new ValidationError('This ChainWatch instance has reached its user limit');
  }
}

function createUser(db, { email, password, displayName, role = 'member', emailVerified = false }) {
  const cleanEmail = validateEmail(email);
  const cleanPassword = validatePassword(password);
  const cleanName = validateDisplayName(displayName, cleanEmail.split('@')[0]);
  if (!['admin', 'member'].includes(role)) throw new ValidationError('Invalid role');
  try {
    const info = db.prepare(`
      INSERT INTO users
        (email, email_norm, display_name, password_hash, role, status, email_verified_at)
      VALUES (?, ?, ?, ?, ?, 'active', ?)
    `).run(
      cleanEmail,
      cleanEmail,
      cleanName,
      hashPassword(cleanPassword),
      role,
      emailVerified ? new Date().toISOString() : null,
    );
    return getUserById(db, Number(info.lastInsertRowid));
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      throw new ValidationError('An account with that email already exists');
    }
    throw err;
  }
}

function authenticateUser(db, identifier, password) {
  const user = getUserByIdentifier(db, identifier);
  const ok = verifyPassword(String(password || ''), user ? user.password_hash : DUMMY_HASH);
  if (!user || !ok || user.status !== 'active') return null;
  db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(user.id);
  return getUserById(db, user.id);
}

function createInvitation(db, config, { createdBy, email, role = 'member' }) {
  if (!['admin', 'member'].includes(role)) throw new ValidationError('Invalid role');
  const emailNorm = email ? validateEmail(email) : null;
  if (emailNorm && getUserByIdentifier(db, emailNorm)) {
    throw new ValidationError('An account with that email already exists');
  }
  const token = createOpaqueToken(32);
  const expiresAt = new Date(Date.now() + config.inviteExpiryDays * 86400000).toISOString();
  const info = db.prepare(`
    INSERT INTO invitations (token_hash, email_norm, role, created_by, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(sha256(token), emailNorm, role, createdBy, expiresAt);
  audit(db, createdBy, null, 'invitation_created', emailNorm || 'open invite link');
  return { id: Number(info.lastInsertRowid), token, email: emailNorm, role, expiresAt };
}

function getValidInvitation(db, token) {
  if (!token) return null;
  const invite = db.prepare('SELECT * FROM invitations WHERE token_hash = ?')
    .get(sha256(token));
  if (!invite || invite.used_at || invite.revoked_at) return null;
  if (new Date(invite.expires_at).getTime() <= Date.now()) return null;
  return invite;
}

function acceptInvitation(db, config, { token, email, password, displayName }) {
  return withTransaction(db, () => {
    const invite = getValidInvitation(db, token);
    if (!invite) throw new ValidationError('This invitation link is invalid, expired, or already used');
    const cleanEmail = validateEmail(email);
    if (invite.email_norm && invite.email_norm !== cleanEmail) {
      throw new ValidationError('This invitation was issued for a different email address');
    }
    assertUserCapacity(db, config);
    // The mailbox is only proven if we actually emailed the invite link.
    const emailVerified = Boolean(invite.email_norm && invite.email_sent_at);
    const user = createUser(db, {
      email: cleanEmail,
      password,
      displayName,
      role: invite.role,
      emailVerified,
    });
    const updated = db.prepare(`
      UPDATE invitations SET used_at = datetime('now'), used_by = ?
      WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL
    `).run(user.id, invite.id);
    if (!updated.changes) throw new ValidationError('This invitation has already been used');
    audit(db, user.id, user.id, 'invitation_accepted');
    return user;
  });
}

function createAuthToken(db, userId, purpose, ttlMs, targetEmail = null) {
  const token = createOpaqueToken(32);
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  withTransaction(db, () => {
    // A fresh link supersedes older unused links for the same purpose.
    db.prepare(`
      UPDATE auth_tokens SET used_at = datetime('now')
      WHERE user_id = ? AND purpose = ? AND used_at IS NULL
    `).run(userId, purpose);
    db.prepare(`
      INSERT INTO auth_tokens (user_id, purpose, target_email, token_hash, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(userId, purpose, targetEmail ? normalizeIdentifier(targetEmail) : null, sha256(token), expiresAt);
  });
  return token;
}

function peekAuthToken(db, token, purpose) {
  if (!token) return null;
  const row = db.prepare(`
    SELECT t.*, u.email, u.display_name, u.status
    FROM auth_tokens t JOIN users u ON u.id = t.user_id
    WHERE t.token_hash = ? AND t.purpose = ? AND t.used_at IS NULL
  `).get(sha256(token), purpose);
  if (!row || new Date(row.expires_at).getTime() <= Date.now()) return null;
  if (row.target_email && row.target_email !== normalizeIdentifier(row.email)) return null;
  return row;
}

function consumeAuthToken(db, token, purpose) {
  return withTransaction(db, () => {
    const row = peekAuthToken(db, token, purpose);
    if (!row) return null;
    const updated = db.prepare(`
      UPDATE auth_tokens SET used_at = datetime('now')
      WHERE id = ? AND used_at IS NULL
    `).run(row.id);
    return updated.changes ? row : null;
  });
}

function setUserPassword(db, userId, newPassword, { revokeSessions = true } = {}) {
  validatePassword(newPassword);
  db.prepare(`
    UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?
  `).run(hashPassword(newPassword), userId);
  if (revokeSessions) destroyUserSessions(db, userId);
}

function createTelegramLinkCode(db, userId) {
  // Short human-typable code; only its hash is stored. 10-minute expiry.
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 8; i += 1) code += alphabet[crypto.randomInt(alphabet.length)];
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  withTransaction(db, () => {
    db.prepare(`
      UPDATE telegram_link_codes SET used_at = datetime('now')
      WHERE user_id = ? AND used_at IS NULL
    `).run(userId);
    db.prepare(`
      INSERT INTO telegram_link_codes (user_id, code_hash, expires_at) VALUES (?, ?, ?)
    `).run(userId, sha256(code), expiresAt);
  });
  return code;
}

function consumeTelegramLinkCode(db, rawCode, chatId) {
  const code = String(rawCode || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{8}$/.test(code)) return null;
  return withTransaction(db, () => {
    const row = db.prepare(`
      SELECT * FROM telegram_link_codes
      WHERE code_hash = ? AND used_at IS NULL
    `).get(sha256(code));
    if (!row || new Date(row.expires_at).getTime() <= Date.now()) return null;
    const existing = db.prepare('SELECT id FROM users WHERE telegram_chat_id = ?')
      .get(String(chatId));
    if (existing && existing.id !== row.user_id) return { conflict: true };
    db.prepare("UPDATE telegram_link_codes SET used_at = datetime('now') WHERE id = ?").run(row.id);
    db.prepare(`
      UPDATE users
      SET telegram_chat_id = ?, telegram_verified_at = datetime('now'),
          updated_at = datetime('now')
      WHERE id = ?
    `).run(String(chatId), row.user_id);
    audit(db, row.user_id, row.user_id, 'telegram_linked');
    return getUserById(db, row.user_id);
  });
}

module.exports = {
  normalizeIdentifier,
  isEmail,
  audit,
  getUserById,
  getUserByIdentifier,
  ensureBootstrapAdmin,
  enforceVerifiedDestinations,
  assertUserCapacity,
  createUser,
  authenticateUser,
  createInvitation,
  getValidInvitation,
  acceptInvitation,
  createAuthToken,
  peekAuthToken,
  consumeAuthToken,
  setUserPassword,
  createTelegramLinkCode,
  consumeTelegramLinkCode,
};
