'use strict';

const { CHAINS } = require('./chains');

function intEnv(env, name, fallback, { min, max } = {}) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value)) throw new Error(`${name} must be an integer`);
  if (min !== undefined && value < min) throw new Error(`${name} must be >= ${min}`);
  if (max !== undefined && value > max) throw new Error(`${name} must be <= ${max}`);
  return value;
}

function boolEnv(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  if (['1', 'true', 'yes'].includes(raw.toLowerCase())) return true;
  if (['0', 'false', 'no'].includes(raw.toLowerCase())) return false;
  throw new Error(`${name} must be true or false`);
}

/**
 * Loads and validates configuration. Fails fast: a production process with a
 * missing session secret or admin password hash must not start half-configured.
 */
function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  const isProd = nodeEnv === 'production';

  const sessionSecret = env.SESSION_SECRET || '';
  if (sessionSecret.length < 32) {
    throw new Error('SESSION_SECRET is required and must be at least 32 characters. Generate one with: openssl rand -hex 32');
  }
  const adminPasswordHash = env.ADMIN_PASSWORD_HASH || '';
  if (!adminPasswordHash.startsWith('scrypt$')) {
    throw new Error('ADMIN_PASSWORD_HASH is required. Generate one with: npm run hash-password');
  }

  const telegramBotToken = env.TELEGRAM_BOT_TOKEN || '';
  const telegramWebhookSecret = env.TELEGRAM_WEBHOOK_SECRET || '';
  if (telegramBotToken && telegramWebhookSecret.length < 16) {
    throw new Error('TELEGRAM_WEBHOOK_SECRET (16+ characters) is required when TELEGRAM_BOT_TOKEN is set');
  }
  const registrationMode = (env.REGISTRATION_MODE || 'invite_only').trim().toLowerCase();
  if (!['invite_only', 'open', 'closed'].includes(registrationMode)) {
    throw new Error('REGISTRATION_MODE must be invite_only, open, or closed');
  }
  const adminEmail = (env.ADMIN_EMAIL || '').trim().toLowerCase();
  if (adminEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) {
    throw new Error('ADMIN_EMAIL must be a valid email address');
  }

  const resendApiKey = env.RESEND_API_KEY || '';
  const emailFrom = env.EMAIL_FROM || '';
  if (Boolean(resendApiKey) !== Boolean(emailFrom)) {
    throw new Error('RESEND_API_KEY and EMAIL_FROM must be set together');
  }

  if (registrationMode === 'open' && !resendApiKey) {
    throw new Error('REGISTRATION_MODE=open requires RESEND_API_KEY and EMAIL_FROM for email verification');
  }
  const appUrl = (env.APP_URL || '').trim().replace(/\/+$/, '');
  if (appUrl) {
    let parsed;
    try { parsed = new URL(appUrl); } catch { throw new Error('APP_URL must be a valid URL'); }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password
      || parsed.search || parsed.hash) {
      throw new Error('APP_URL must be an http(s) origin/path without credentials, query, or fragment');
    }
    if (isProd && parsed.protocol !== 'https:') {
      throw new Error('APP_URL must use https in production');
    }
  }
  if (registrationMode === 'open' && !appUrl) {
    throw new Error('REGISTRATION_MODE=open requires APP_URL so verification links point at the real site');
  }

  return Object.freeze({
    nodeEnv,
    isProd,
    host: env.HOST || '0.0.0.0',
    port: intEnv(env, 'PORT', 3000, { min: 1, max: 65535 }),
    databasePath: env.DATABASE_PATH || './data/chainwatch.db',
    sessionSecret,
    adminUsername: env.ADMIN_USERNAME || 'admin',
    adminEmail,
    adminPasswordHash,
    registrationMode,
    maxWalletsPerUser: intEnv(env, 'MAX_WALLETS_PER_USER', 25, { min: 1, max: 10000 }),
    maxAlertsPerUser: intEnv(env, 'MAX_ALERTS_PER_USER', 50, { min: 1, max: 10000 }),
    maxUsers: intEnv(env, 'MAX_USERS', 100, { min: 1, max: 100000 }),
    inviteExpiryDays: intEnv(env, 'INVITE_EXPIRY_DAYS', 7, { min: 1, max: 90 }),
    sessionTtlDays: intEnv(env, 'SESSION_TTL_DAYS', 7, { min: 1, max: 90 }),
    adminForcePasswordReset: boolEnv(env, 'ADMIN_FORCE_PASSWORD_RESET', false),
    maxNotificationsPerUserPerDay: intEnv(env, 'MAX_NOTIFICATIONS_PER_USER_PER_DAY', 100, { min: 1, max: 100000 }),
    cookieSecure: boolEnv(env, 'COOKIE_SECURE', isProd),
    trustProxy: boolEnv(env, 'TRUST_PROXY', false),
    appUrl,
    checkIntervalSeconds: intEnv(env, 'CHECK_INTERVAL_SECONDS', 300, { min: 60, max: 86400 }),
    alertCooldownMinutes: intEnv(env, 'ALERT_COOLDOWN_MINUTES', 60, { min: 0, max: 10080 }),
    priceCacheSeconds: intEnv(env, 'PRICE_CACHE_SECONDS', 60, { min: 10, max: 3600 }),
    historyRetentionDays: intEnv(env, 'HISTORY_RETENTION_DAYS', 180, { min: 7, max: 3650 }),
    telegramBotToken,
    telegramWebhookSecret,
    resendApiKey,
    emailFrom,
    coingeckoApiKey: env.COINGECKO_API_KEY || '',
    trongridApiKey: env.TRONGRID_API_KEY || '',
    // One RPC URL per chain that needs one, keyed by chain key (ETH, BASE, SOL, ...).
    // Defaults are public endpoints; set the *_RPC_URL env vars to your own
    // provider (Alchemy/QuickNode/Helius/...) for production rate limits.
    rpcUrls: Object.freeze(Object.fromEntries(
      Object.entries(CHAINS)
        .filter(([, chain]) => chain.rpcEnv)
        .map(([key, chain]) => [key, env[chain.rpcEnv] || chain.defaultRpcUrl]),
    )),
  });
}

module.exports = { loadConfig };
