'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const USER_SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  -- Login identifier. For invited/open users this is their email address;
  -- the bootstrap admin may use ADMIN_USERNAME instead of an email.
  email TEXT NOT NULL,
  email_norm TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin','member')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  email_verified_at TEXT,
  telegram_chat_id TEXT UNIQUE,
  telegram_verified_at TEXT,
  is_bootstrap_admin INTEGER NOT NULL DEFAULT 0,
  last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS invitations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  email_norm TEXT,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin','member')),
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  expires_at TEXT NOT NULL,
  email_sent_at TEXT,
  used_at TEXT,
  used_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_invitations_pending
  ON invitations (used_at, revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS auth_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('email_verification','password_reset')),
  target_email TEXT,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_purpose
  ON auth_tokens (user_id, purpose, used_at);

CREATE TABLE IF NOT EXISTS telegram_link_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  target_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log (created_at DESC);
`;

const WALLET_COLUMNS = `
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  coin TEXT NOT NULL,
  address TEXT NOT NULL,
  address_norm TEXT NOT NULL,
  label TEXT NOT NULL,
  token_symbol TEXT NOT NULL DEFAULT '',
  token_contract TEXT NOT NULL DEFAULT '',
  token_decimals INTEGER,
  last_balance_minor TEXT,
  last_price_usd REAL,
  last_checked_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (user_id, coin, address_norm, token_contract)
`;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS wallets (${WALLET_COLUMNS});
CREATE INDEX IF NOT EXISTS idx_wallets_user ON wallets (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS balance_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  wallet_id INTEGER NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
  balance_minor TEXT NOT NULL,
  price_usd REAL,
  taken_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_snapshots_wallet_time
  ON balance_snapshots (wallet_id, taken_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  wallet_id INTEGER NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
  alert_type TEXT NOT NULL CHECK (alert_type IN ('balance_change','balance_increase','balance_decrease')),
  threshold_percent REAL,
  baseline_minor TEXT,
  last_triggered_at TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_alerts_wallet ON alerts (wallet_id, enabled);

CREATE TABLE IF NOT EXISTS notification_channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  channel TEXT NOT NULL CHECK (channel IN ('email','telegram')),
  destination TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (alert_id, channel, destination)
);

CREATE TABLE IF NOT EXISTS alert_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  wallet_id INTEGER NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
  old_balance_minor TEXT NOT NULL,
  new_balance_minor TEXT NOT NULL,
  percent_change REAL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS notification_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  alert_event_id INTEGER REFERENCES alert_events(id) ON DELETE CASCADE,
  channel TEXT NOT NULL CHECK (channel IN ('email','telegram')),
  destination TEXT NOT NULL,
  subject TEXT,
  body TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL DEFAULT (datetime('now')),
  sent_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_outbox_pending
  ON notification_outbox (sent_at, next_attempt_at);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id, expires_at);
`;

function tableColumns(db, table) {
  return db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
}

function tableExists(db, table) {
  return Boolean(db.prepare(
    "SELECT name FROM sqlite_master WHERE type='table' AND name = ?",
  ).get(table));
}

function openDatabase(databasePath) {
  if (databasePath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(databasePath)), { recursive: true });
  }
  const db = new DatabaseSync(databasePath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec(USER_SCHEMA);
  migrateSessions(db);
  migrateWallets(db);
  db.exec(SCHEMA);
  migrateOutbox(db);
  migrateAuthTokens(db);
  return db;
}

/** Old single-admin sessions have no user_id; force a fresh sign-in. */
function migrateSessions(db) {
  if (!tableExists(db, 'sessions')) return;
  const columns = tableColumns(db, 'sessions');
  if (columns.includes('user_id')) return;
  db.exec('DROP TABLE sessions;');
}

/**
 * Rebuild wallets when upgrading from v2.x:
 * - v2.0/v2.1: no token columns
 * - v2.2: token columns but no owner
 * Wallet ids are preserved so alerts/history stay linked. Rows from a
 * single-admin database get user_id = NULL here and are assigned to the
 * bootstrap admin by ensureBootstrapAdmin() before the app serves traffic.
 */
function migrateWallets(db) {
  if (!tableExists(db, 'wallets')) return;
  const columns = tableColumns(db, 'wallets');
  if (columns.includes('user_id') && columns.includes('token_contract')) return;

  const hasTokens = columns.includes('token_contract');
  db.exec('PRAGMA foreign_keys = OFF;');
  try {
    db.exec(`
      BEGIN IMMEDIATE;
      CREATE TABLE wallets_new (${WALLET_COLUMNS});
      INSERT INTO wallets_new
        (id, user_id, coin, address, address_norm, label,
         token_symbol, token_contract, token_decimals,
         last_balance_minor, last_price_usd, last_checked_at, last_error, created_at)
      SELECT id, NULL, coin, address, address_norm, label,
             ${hasTokens ? 'token_symbol, token_contract, token_decimals' : "'', '', NULL"},
             last_balance_minor, last_price_usd, last_checked_at, last_error, created_at
      FROM wallets;
      DROP TABLE wallets;
      ALTER TABLE wallets_new RENAME TO wallets;
      COMMIT;
    `);
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch { /* nothing to roll back */ }
    throw err;
  } finally {
    db.exec('PRAGMA foreign_keys = ON;');
  }
  const violations = db.prepare('PRAGMA foreign_key_check').all();
  if (violations.length) throw new Error('Database migration left foreign key violations');
}

function migrateOutbox(db) {
  if (!tableExists(db, 'notification_outbox')) return;
  const columns = tableColumns(db, 'notification_outbox');
  if (!columns.includes('user_id')) {
    db.exec('ALTER TABLE notification_outbox ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE;');
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_outbox_user_pending ON notification_outbox (user_id, sent_at, next_attempt_at);');
}

/** Runs fn inside a transaction, rolling back on any throw. */
function withTransaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

module.exports = { openDatabase, withTransaction };

function migrateAuthTokens(db) {
  if (!tableExists(db, 'auth_tokens')) return;
  if (!tableColumns(db, 'auth_tokens').includes('target_email')) {
    db.exec('ALTER TABLE auth_tokens ADD COLUMN target_email TEXT;');
  }
}
