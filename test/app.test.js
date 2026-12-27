'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../src/config');
const { openDatabase } = require('../src/db');
const { hashPassword } = require('../src/auth');
const { createWatcher } = require('../src/watcher');
const { createApp } = require('../src/app');
const http = require('node:http');

const PASSWORD = 'a-long-enough-password';

function buildTestServer() {
  const config = loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_USERNAME: 'admin',
    ADMIN_PASSWORD_HASH: hashPassword(PASSWORD),
    TELEGRAM_BOT_TOKEN: 'test-bot-token',
    TELEGRAM_WEBHOOK_SECRET: 'test-webhook-secret-123',
    DATABASE_PATH: ':memory:',
  });
  const db = openDatabase(':memory:');
  const sent = [];
  const notifier = {
    emailEnabled: true,
    telegramEnabled: true,
    async send(channel, destination, subject, body) { sent.push({ channel, destination, subject, body }); },
    async sendTelegramText(chatId, text) { sent.push({ channel: 'telegram', destination: String(chatId), body: text }); },
  };
  const providers = {
    BTC: async () => 150000000n, // 1.5 BTC
    ETH: async () => 2000000000000000000n,
    XRP: async () => 1000000n,
    BNB: async () => 1000000000000000000n,
    XLM: async () => 10000000n,
  };
  const priceService = { getPrices: async () => ({ BTC: 100000, ETH: 3000 }) };
  const watcher = createWatcher({ db, config, providers, priceService, notifier });
  const handler = createApp({ db, config, watcher, notifier, priceService });
  // Verified destinations for alert tests (bootstrap admin + linked Telegram).
  db.prepare(`
    UPDATE users SET email = 'me@example.com', email_norm = 'me@example.com',
      email_verified_at = datetime('now'), telegram_chat_id = '123456789',
      telegram_verified_at = datetime('now')
    WHERE is_bootstrap_admin = 1
  `).run();
  const server = http.createServer(handler);
  return { server, db, sent, watcher, config };
}

async function withServer(fn) {
  const ctx = buildTestServer();
  await new Promise((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${ctx.server.address().port}`;
  try {
    await fn({ ...ctx, base });
  } finally {
    await new Promise((resolve) => ctx.server.close(resolve));
    ctx.db.close();
  }
}

async function login(base, identifier = 'me@example.com', password = PASSWORD) {
  const page = await fetch(`${base}/login`);
  const anonCookie = page.headers.get('set-cookie').split(';')[0];
  const csrf = /name="_csrf" value="([^"]+)"/.exec(await page.text())[1];
  const res = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: anonCookie },
    body: new URLSearchParams({ _csrf: csrf, identifier, password }),
    redirect: 'manual',
  });
  assert.equal(res.status, 303);
  const cookie = res.headers.get('set-cookie');
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  return cookie.split(';')[0];
}

async function getDashboard(base, cookie) {
  const res = await fetch(`${base}/`, { headers: { cookie } });
  assert.equal(res.status, 200);
  const html = await res.text();
  const csrf = /name="_csrf" value="([^"]+)"/.exec(html)[1];
  return { html, csrf };
}

function postForm(base, path, cookie, fields) {
  return fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
    body: new URLSearchParams(fields),
    redirect: 'manual',
  });
}

test('unauthenticated users cannot see wallets or APIs', async () => {
  await withServer(async ({ base }) => {
    const home = await fetch(`${base}/`, { redirect: 'manual' });
    assert.equal(home.status, 303);
    assert.equal(home.headers.get('location'), '/login');
    const api = await fetch(`${base}/api/wallets`);
    assert.equal(api.status, 401);
    const debug = await fetch(`${base}/api/debug`);
    assert.equal(debug.status, 401); // endpoint no longer exists; auth wall first
    const health = await fetch(`${base}/healthz`);
    assert.equal(health.status, 200);
  });
});

test('login, CSRF protection, add wallet, alert creation is atomic', async () => {
  await withServer(async ({ base, db }) => {
    const cookie = await login(base);
    const { csrf } = await getDashboard(base, cookie);

    // POST without CSRF token is rejected.
    const forged = await postForm(base, '/wallets', cookie, {
      coin: 'BTC', address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', label: 'x',
    });
    assert.equal(forged.status, 403);

    const added = await postForm(base, '/wallets', cookie, {
      _csrf: csrf, coin: 'BTC',
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      label: "Cold');alert(1);//",
    });
    assert.equal(added.status, 303);

    const { html, csrf: csrf2 } = await getDashboard(base, cookie);
    assert.match(html, /1\.5 BTC/); // first check ran
    assert.ok(!html.includes("Cold');alert(1);//"), 'label must be HTML-escaped');
    assert.match(html, /Cold&#39;\);alert\(1\);\/\//);

    const wallet = db.prepare('SELECT * FROM wallets').get();
    const alertRes = await postForm(base, `/wallets/${wallet.id}/alerts`, cookie, {
      _csrf: csrf2, alert_type: 'balance_decrease', threshold: '10',
      email: 'me@example.com', telegram_id: '123456789',
    });
    assert.equal(alertRes.status, 303);
    const alerts = db.prepare('SELECT * FROM alerts').all();
    const channels = db.prepare('SELECT * FROM notification_channels ORDER BY channel').all();
    assert.equal(alerts.length, 1);
    assert.deepEqual(channels.map((c) => c.channel), ['email', 'telegram']);
    assert.equal(alerts[0].baseline_minor, '150000000');
  });
});

test('deleting a wallet cascades to alerts, channels and history', async () => {
  await withServer(async ({ base, db }) => {
    const cookie = await login(base);
    const { csrf } = await getDashboard(base, cookie);
    await postForm(base, '/wallets', cookie, {
      _csrf: csrf, coin: 'ETH', address: '0x' + 'a'.repeat(40), label: 'Hot',
    });
    const wallet = db.prepare('SELECT * FROM wallets').get();
    const { csrf: csrf2 } = await getDashboard(base, cookie);
    await postForm(base, `/wallets/${wallet.id}/alerts`, cookie, {
      _csrf: csrf2, alert_type: 'balance_increase', email: 'me@example.com',
    });
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM balance_snapshots').get().n, 1);

    const { csrf: csrf3 } = await getDashboard(base, cookie);
    await postForm(base, `/wallets/${wallet.id}/delete`, cookie, { _csrf: csrf3 });
    for (const table of ['wallets', 'alerts', 'notification_channels', 'balance_snapshots']) {
      assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n, 0, table);
    }
  });
});

test('telegram webhook requires the secret token', async () => {
  await withServer(async ({ base, sent }) => {
    const forged = await fetch(`${base}/telegram/webhook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: { text: '/start', chat: { id: 999 } } }),
    });
    assert.equal(forged.status, 401);
    assert.equal(sent.length, 0);

    const ok = await fetch(`${base}/telegram/webhook`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'test-webhook-secret-123',
      },
      body: JSON.stringify({ message: { text: '/start', chat: { id: 999 } } }),
    });
    assert.equal(ok.status, 200);
    assert.equal(sent.length, 1);
    assert.match(sent[0].body, /\/link CODE/);
  });
});

test('balance drop fires alert into the outbox and delivers once', async () => {
  await withServer(async ({ base, db, sent, watcher }) => {
    const cookie = await login(base);
    const { csrf } = await getDashboard(base, cookie);
    await postForm(base, '/wallets', cookie, {
      _csrf: csrf, coin: 'BTC',
      address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', label: 'Vault',
    });
    const wallet = db.prepare('SELECT * FROM wallets').get();
    const { csrf: csrf2 } = await getDashboard(base, cookie);
    await postForm(base, `/wallets/${wallet.id}/alerts`, cookie, {
      _csrf: csrf2, alert_type: 'balance_change', threshold: '10', telegram_id: '123456789',
    });

    // Simulate a 20% drop by checking with a stubbed balance via direct
    // watcher call against a modified provider is complex; instead verify
    // the outbox path by inserting through a second check after updating
    // the baseline, which exercises evaluate + enqueue + deliver.
    db.prepare('UPDATE alerts SET baseline_minor = ?').run('200000000'); // was 2 BTC
    await watcher.checkAllWallets(); // now 1.5 BTC = -25%
    const outbox = db.prepare('SELECT * FROM notification_outbox').all();
    assert.equal(outbox.length, 1);
    assert.match(outbox[0].body, /decreased/);

    await watcher.deliverOutbox();
    assert.equal(sent.filter((s) => s.channel === 'telegram').length, 1);
    await watcher.deliverOutbox(); // already sent: no duplicate
    assert.equal(sent.filter((s) => s.channel === 'telegram').length, 1);
  });
});
