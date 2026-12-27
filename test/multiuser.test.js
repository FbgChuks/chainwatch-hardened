'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const { loadConfig } = require('../src/config');
const { openDatabase } = require('../src/db');
const { hashPassword } = require('../src/auth');
const { createWatcher } = require('../src/watcher');
const { createApp } = require('../src/app');

const ADMIN_PASSWORD = 'admin-password-123';
const USER_PASSWORD = 'user-password-1234';
const BTC_ADDR = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';

function buildServer(overrides = {}) {
  const config = loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_EMAIL: 'admin@example.com',
    ADMIN_PASSWORD_HASH: hashPassword(ADMIN_PASSWORD),
    APP_URL: 'https://chainwatch.example.com',
    TELEGRAM_BOT_TOKEN: 'test-bot-token',
    TELEGRAM_WEBHOOK_SECRET: 'test-webhook-secret-123',
    DATABASE_PATH: ':memory:',
    ...overrides,
  });
  const db = openDatabase(':memory:');
  const sent = [];
  const notifier = {
    emailEnabled: true,
    telegramEnabled: true,
    async send(channel, destination, subject, body) { sent.push({ channel, destination, subject, body }); },
    async sendEmail(destination, subject, body) { sent.push({ channel: 'email', destination, subject, body }); },
    async sendTelegramText(chatId, text) { sent.push({ channel: 'telegram', destination: String(chatId), body: text }); },
  };
  const calls = { BTC: 0 };
  const providers = {
    BTC: async () => { calls.BTC += 1; return 150000000n; },
    ETH: async () => 1000000000000000000n,
    tokenBalance: async () => 0n,
  };
  const priceService = { getPrices: async () => ({ BTC: 100000, ETH: 3000 }) };
  const watcher = createWatcher({ db, config, providers, priceService, notifier });
  const server = http.createServer(createApp({ db, config, watcher, notifier, priceService }));
  return { server, db, sent, watcher, config, calls };
}

async function withServer(fn, overrides) {
  const ctx = buildServer(overrides);
  await new Promise((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${ctx.server.address().port}`;
  try { await fn({ ...ctx, base }); } finally {
    await new Promise((resolve) => ctx.server.close(resolve));
    ctx.db.close();
  }
}

async function anonForm(base, pathname) {
  const res = await fetch(`${base}${pathname}`);
  const cookie = res.headers.get('set-cookie').split(';')[0];
  const html = await res.text();
  const csrfMatch = /name="_csrf" value="([^"]+)"/.exec(html);
  const csrf = csrfMatch && csrfMatch[1];
  return { cookie, csrf, html };
}

function postForm(base, pathname, cookie, fields) {
  return fetch(`${base}${pathname}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
    body: new URLSearchParams(fields),
    redirect: 'manual',
  });
}

async function login(base, identifier, password) {
  const { cookie, csrf } = await anonForm(base, '/login');
  const res = await postForm(base, '/login', cookie, { _csrf: csrf, identifier, password });
  assert.equal(res.status, 303, `login ${identifier}`);
  return res.headers.get('set-cookie').split(';')[0];
}

async function page(base, pathname, cookie) {
  const res = await fetch(`${base}${pathname}`, { headers: { cookie }, redirect: 'manual' });
  const html = await res.text();
  const csrfMatch = /name="_csrf" value="([^"]+)"/.exec(html);
  return { res, html, csrf: csrfMatch && csrfMatch[1] };
}

async function inviteUser(base, adminCookie, email) {
  const { csrf } = await page(base, '/admin', adminCookie);
  const res = await postForm(base, '/admin/invites', adminCookie, { _csrf: csrf, email, role: 'member' });
  assert.equal(res.status, 303);
  const { html } = await page(base, '/admin', adminCookie);
  const token = /register\?invite=([^"<]+)/.exec(html)[1];
  return decodeURIComponent(token);
}

async function registerWithInvite(base, token, email, password = USER_PASSWORD) {
  const { cookie, csrf } = await anonForm(base, `/register?invite=${encodeURIComponent(token)}`);
  const res = await postForm(base, '/register', cookie, {
    _csrf: csrf, invite: token, email, password, password_confirm: password, display_name: 'Alice',
  });
  assert.equal(res.status, 303, 'register');
  return res.headers.get('set-cookie').split(';')[0];
}

async function addWallet(base, cookie, label = 'Wallet') {
  const { csrf } = await page(base, '/', cookie);
  const res = await postForm(base, '/wallets', cookie, {
    _csrf: csrf, coin: 'BTC', address: BTC_ADDR, label,
  });
  assert.equal(res.status, 303);
}

test('invite-only registration and strict per-user isolation (IDOR)', async () => {
  await withServer(async ({ base, db, sent }) => {
    // No public registration without an invite.
    const { html: registerHtml } = await anonForm(base, '/register');
    assert.match(registerHtml, /invite-only|invalid/i);

    const adminCookie = await login(base, 'admin@example.com', ADMIN_PASSWORD);
    await addWallet(base, adminCookie, 'Admin vault');
    const adminWallet = db.prepare('SELECT * FROM wallets').get();
    // Admin alert to verified email.
    let dash = await page(base, '/', adminCookie);
    await postForm(base, `/wallets/${adminWallet.id}/alerts`, adminCookie, {
      _csrf: dash.csrf, alert_type: 'balance_decrease', use_email: '1',
    });
    const adminAlert = db.prepare('SELECT * FROM alerts').get();
    assert.ok(adminAlert);

    const token = await inviteUser(base, adminCookie, 'alice@example.com');
    assert.ok(sent.some((m) => m.destination === 'alice@example.com' && /invited/.test(m.subject)));

    // Wrong email cannot accept a bound invite.
    const wrong = await anonForm(base, `/register?invite=${encodeURIComponent(token)}`);
    const wrongRes = await postForm(base, '/register', wrong.cookie, {
      _csrf: wrong.csrf, invite: token, email: 'mallory@example.com',
      password: USER_PASSWORD, password_confirm: USER_PASSWORD,
    });
    assert.equal(wrongRes.status, 400);

    const aliceCookie = await registerWithInvite(base, token, 'alice@example.com');
    const alice = db.prepare("SELECT * FROM users WHERE email = 'alice@example.com'").get();
    assert.equal(alice.role, 'member');
    assert.ok(alice.email_verified_at, 'emailed bound invite verifies mailbox');

    // Invite is single-use.
    const reuse = await anonForm(base, `/register?invite=${encodeURIComponent(token)}`);
    assert.match(reuse.html, /invalid|expired/i);

    // Alice sees none of admin's data, but may watch the same address herself.
    let api = await (await fetch(`${base}/api/wallets`, { headers: { cookie: aliceCookie } })).json();
    assert.equal(api.wallets.length, 0);
    await addWallet(base, aliceCookie, 'Alice vault');
    api = await (await fetch(`${base}/api/wallets`, { headers: { cookie: aliceCookie } })).json();
    assert.equal(api.wallets.length, 1);
    assert.equal(api.wallets[0].label, 'Alice vault');

    const foreignHistory = await fetch(`${base}/api/wallets/${adminWallet.id}/history`, {
      headers: { cookie: aliceCookie },
    });
    assert.equal(foreignHistory.status, 404);

    dash = await page(base, '/', aliceCookie);
    await postForm(base, `/wallets/${adminWallet.id}/delete`, aliceCookie, { _csrf: dash.csrf });
    assert.ok(db.prepare('SELECT id FROM wallets WHERE id = ?').get(adminWallet.id), 'admin wallet survives');

    dash = await page(base, '/', aliceCookie);
    await postForm(base, `/wallets/${adminWallet.id}/alerts`, aliceCookie, {
      _csrf: dash.csrf, alert_type: 'balance_decrease', use_email: '1',
    });
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts').get().n, 1, 'no foreign alert created');

    dash = await page(base, '/', aliceCookie);
    await postForm(base, `/alerts/${adminAlert.id}/toggle`, aliceCookie, { _csrf: dash.csrf });
    assert.equal(db.prepare('SELECT enabled FROM alerts WHERE id = ?').get(adminAlert.id).enabled, 1);
    dash = await page(base, '/', aliceCookie);
    await postForm(base, `/alerts/${adminAlert.id}/delete`, aliceCookie, { _csrf: dash.csrf });
    assert.ok(db.prepare('SELECT id FROM alerts WHERE id = ?').get(adminAlert.id));

    // Members cannot reach admin pages or create invites.
    const adminPage = await page(base, '/admin', aliceCookie);
    assert.equal(adminPage.res.status, 404);
    dash = await page(base, '/', aliceCookie);
    const forgedInvite = await postForm(base, '/admin/invites', aliceCookie, {
      _csrf: dash.csrf, email: 'eve@example.com', role: 'admin',
    });
    assert.equal(forgedInvite.status, 404);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM users WHERE email = 'eve@example.com'").get().n, 0);
  });
});

test('verified recipients only: arbitrary destinations rejected, Telegram linking works once', async () => {
  await withServer(async ({ base, db, sent }) => {
    const adminCookie = await login(base, 'admin@example.com', ADMIN_PASSWORD);
    const token = await inviteUser(base, adminCookie, 'alice@example.com');
    const aliceCookie = await registerWithInvite(base, token, 'alice@example.com');
    await addWallet(base, aliceCookie, 'Alice');
    const wallet = db.prepare('SELECT * FROM wallets').get();

    let dash = await page(base, '/', aliceCookie);
    await postForm(base, `/wallets/${wallet.id}/alerts`, aliceCookie, {
      _csrf: dash.csrf, alert_type: 'balance_decrease', email: 'victim@example.com',
    });
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts').get().n, 0);

    dash = await page(base, '/', aliceCookie);
    await postForm(base, `/wallets/${wallet.id}/alerts`, aliceCookie, {
      _csrf: dash.csrf, alert_type: 'balance_decrease', telegram_id: '999999999',
    });
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts').get().n, 0);

    // Generate link code.
    let account = await page(base, '/account', aliceCookie);
    await postForm(base, '/account/telegram/link-code', aliceCookie, { _csrf: account.csrf });
    account = await page(base, '/account', aliceCookie);
    const code = /\/link ([A-Z0-9]{8})/.exec(account.html)[1];

    const webhook = (message) => fetch(`${base}/telegram/webhook`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'test-webhook-secret-123',
      },
      body: JSON.stringify({ message }),
    });
    // Group chat cannot link.
    await webhook({ text: `/link ${code}`, chat: { id: -100, type: 'group' }, from: { id: 555 } });
    assert.equal(db.prepare("SELECT telegram_chat_id FROM users WHERE email='alice@example.com'").get().telegram_chat_id, null);
    // Private chat links.
    await webhook({ text: `/link ${code}`, chat: { id: 555, type: 'private' }, from: { id: 555 } });
    assert.equal(db.prepare("SELECT telegram_chat_id FROM users WHERE email='alice@example.com'").get().telegram_chat_id, '555');
    assert.ok(sent.some((m) => /Telegram linked/.test(m.body)));
    // Code reuse by another chat fails.
    await webhook({ text: `/link ${code}`, chat: { id: 777, type: 'private' }, from: { id: 777 } });
    assert.equal(db.prepare("SELECT telegram_chat_id FROM users WHERE email='alice@example.com'").get().telegram_chat_id, '555');

    dash = await page(base, '/', aliceCookie);
    await postForm(base, `/wallets/${wallet.id}/alerts`, aliceCookie, {
      _csrf: dash.csrf, alert_type: 'balance_decrease', use_telegram: '1', use_email: '1',
    });
    const channels = db.prepare('SELECT channel, destination FROM notification_channels ORDER BY channel').all();
    assert.deepEqual(channels.map((c) => [c.channel, c.destination]), [
      ['email', 'alice@example.com'], ['telegram', '555'],
    ]);
  });
});

test('email verification, password reset revokes sessions, admin disable kills session', async () => {
  await withServer(async ({ base, db, sent }) => {
    const adminCookie = await login(base, 'admin@example.com', ADMIN_PASSWORD);
    // Unbound invite: email is NOT verified by acceptance alone.
    const { csrf } = await page(base, '/admin', adminCookie);
    await postForm(base, '/admin/invites', adminCookie, { _csrf: csrf, email: '', role: 'member' });
    const adminPage = await page(base, '/admin', adminCookie);
    const token = decodeURIComponent(/register\?invite=([^"<]+)/.exec(adminPage.html)[1]);
    const aliceCookie = await registerWithInvite(base, token, 'alice@example.com');
    let alice = db.prepare("SELECT * FROM users WHERE email='alice@example.com'").get();
    assert.equal(alice.email_verified_at, null);

    const verifyMail = sent.find((m) => m.destination === 'alice@example.com' && /Verify/.test(m.subject));
    assert.ok(verifyMail);
    const verifyToken = decodeURIComponent(/verify-email\?token=([^\s]+)/.exec(verifyMail.body)[1]);
    // GET must not consume (mail scanners prefetch).
    const verifyPage = await anonForm(base, `/verify-email?token=${encodeURIComponent(verifyToken)}`);
    assert.equal(db.prepare("SELECT email_verified_at FROM users WHERE email='alice@example.com'").get().email_verified_at, null);
    const verified = await postForm(base, '/verify-email', verifyPage.cookie, {
      _csrf: verifyPage.csrf, token: verifyToken,
    });
    assert.equal(verified.status, 200);
    alice = db.prepare("SELECT * FROM users WHERE email='alice@example.com'").get();
    assert.ok(alice.email_verified_at);

    // Forgot password: generic response, reset link emailed, old session revoked.
    const forgot = await anonForm(base, '/forgot-password');
    const forgotRes = await postForm(base, '/forgot-password', forgot.cookie, {
      _csrf: forgot.csrf, email: 'alice@example.com',
    });
    assert.match(await forgotRes.text(), /If that account/);
    const resetMail = sent.filter((m) => /Reset your/.test(m.subject)).at(-1);
    const resetToken = decodeURIComponent(/reset-password\?token=([^\s]+)/.exec(resetMail.body)[1]);
    const resetPage = await anonForm(base, `/reset-password?token=${encodeURIComponent(resetToken)}`);
    const resetRes = await postForm(base, '/reset-password', resetPage.cookie, {
      _csrf: resetPage.csrf, token: resetToken,
      password: 'brand-new-password-1', password_confirm: 'brand-new-password-1',
    });
    assert.equal(resetRes.status, 200);
    const stale = await fetch(`${base}/`, { headers: { cookie: aliceCookie }, redirect: 'manual' });
    assert.equal(stale.status, 303);
    assert.equal(stale.headers.get('location'), '/login');
    const newCookie = await login(base, 'alice@example.com', 'brand-new-password-1');

    // Admin disable immediately invalidates the live session.
    const adminDash = await page(base, '/admin', adminCookie);
    await postForm(base, `/admin/users/${alice.id}/status`, adminCookie, {
      _csrf: adminDash.csrf, status: 'disabled',
    });
    const disabled = await fetch(`${base}/`, { headers: { cookie: newCookie }, redirect: 'manual' });
    assert.equal(disabled.status, 303);
    assert.equal(disabled.headers.get('location'), '/login');
  });
});

test('quotas and provider-call deduplication across users', async () => {
  await withServer(async ({ base, db, watcher, calls }) => {
    const adminCookie = await login(base, 'admin@example.com', ADMIN_PASSWORD);
    await addWallet(base, adminCookie, 'Admin');
    const token = await inviteUser(base, adminCookie, 'alice@example.com');
    const aliceCookie = await registerWithInvite(base, token, 'alice@example.com');
    await addWallet(base, aliceCookie, 'Alice');
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM wallets').get().n, 2);

    calls.BTC = 0;
    const result = await watcher.checkAllWallets();
    assert.equal(result.checked, 2);
    assert.equal(calls.BTC, 1, 'same asset/address checked once for both users');

    calls.BTC = 0;
    const alice = db.prepare("SELECT id FROM users WHERE email='alice@example.com'").get();
    const scoped = await watcher.checkAllWallets({ userId: alice.id });
    assert.equal(scoped.checked, 1);
    assert.equal(calls.BTC, 1);
  }, { MAX_WALLETS_PER_USER: '1' });

  // Quota: second wallet for same user is refused.
  await withServer(async ({ base, db }) => {
    const adminCookie = await login(base, 'admin@example.com', ADMIN_PASSWORD);
    await addWallet(base, adminCookie, 'One');
    const { csrf } = await page(base, '/', adminCookie);
    await postForm(base, '/wallets', adminCookie, {
      _csrf: csrf, coin: 'ETH', address: `0x${'a'.repeat(40)}`, label: 'Two',
    });
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM wallets').get().n, 1);
    const dash = await page(base, '/', adminCookie);
    assert.match(dash.html, /Wallet limit reached/);
  }, { MAX_WALLETS_PER_USER: '1' });
});

test('v2.2 database migrates: wallets assigned to bootstrap, legacy sessions/channels dropped', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-v22-'));
  const file = path.join(dir, 'old.db');
  const old = new DatabaseSync(file);
  old.exec(`
    CREATE TABLE wallets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, coin TEXT NOT NULL, address TEXT NOT NULL,
      address_norm TEXT NOT NULL, label TEXT NOT NULL,
      token_symbol TEXT NOT NULL DEFAULT '', token_contract TEXT NOT NULL DEFAULT '',
      token_decimals INTEGER, last_balance_minor TEXT, last_price_usd REAL,
      last_checked_at TEXT, last_error TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (coin, address_norm, token_contract));
    CREATE TABLE alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      wallet_id INTEGER NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
      alert_type TEXT NOT NULL, threshold_percent REAL, baseline_minor TEXT,
      last_triggered_at TEXT, enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')));
    CREATE TABLE notification_channels (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
      channel TEXT NOT NULL, destination TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (alert_id, channel, destination));
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
      expires_at TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
    INSERT INTO wallets (coin, address, address_norm, label)
      VALUES ('BTC', '${BTC_ADDR}', '${BTC_ADDR}', 'Legacy vault');
    INSERT INTO alerts (wallet_id, alert_type) VALUES (1, 'balance_decrease');
    INSERT INTO notification_channels (alert_id, channel, destination)
      VALUES (1, 'email', 'unverified@example.com');
    INSERT INTO sessions (token_hash, username, expires_at)
      VALUES ('deadbeef', 'admin', datetime('now', '+7 days'));
  `);
  old.close();

  const config = loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_EMAIL: 'admin@example.com',
    ADMIN_PASSWORD_HASH: hashPassword(ADMIN_PASSWORD),
    DATABASE_PATH: file,
  });
  const db = openDatabase(file);
  const notifier = {
    emailEnabled: false, telegramEnabled: false,
    async send() {}, async sendEmail() {}, async sendTelegramText() {},
  };
  const priceService = { getPrices: async () => ({}) };
  const watcher = createWatcher({
    db, config, providers: { BTC: async () => 1n }, priceService, notifier,
  });
  createApp({ db, config, watcher, notifier, priceService });

  const admin = db.prepare('SELECT * FROM users WHERE is_bootstrap_admin = 1').get();
  assert.equal(admin.email, 'admin@example.com');
  const wallet = db.prepare('SELECT * FROM wallets WHERE id = 1').get();
  assert.equal(wallet.label, 'Legacy vault');
  assert.equal(wallet.user_id, admin.id);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts').get().n, 1);
  assert.equal(
    db.prepare('SELECT COUNT(*) AS n FROM notification_channels').get().n, 0,
    'unverified legacy destination removed',
  );
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 0, 'legacy sessions invalidated');
  assert.equal(db.prepare('PRAGMA foreign_key_check').all().length, 0);

  // Changing env identity/password after bootstrap does not rename/reset.
  const changed = loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_EMAIL: 'other@example.com',
    ADMIN_PASSWORD_HASH: hashPassword('some-other-password'),
    DATABASE_PATH: file,
  });
  createApp({ db, config: changed, watcher, notifier, priceService });
  const still = db.prepare('SELECT * FROM users WHERE is_bootstrap_admin = 1').get();
  assert.equal(still.email, 'admin@example.com');
  assert.equal(still.password_hash, admin.password_hash);

  // Explicit break-glass reset does apply.
  const forced = loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_EMAIL: 'admin@example.com',
    ADMIN_PASSWORD_HASH: hashPassword('recovered-password-1'),
    ADMIN_FORCE_PASSWORD_RESET: 'true',
    DATABASE_PATH: file,
  });
  createApp({ db, config: forced, watcher, notifier, priceService });
  const recovered = db.prepare('SELECT * FROM users WHERE is_bootstrap_admin = 1').get();
  assert.notEqual(recovered.password_hash, admin.password_hash);
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});
