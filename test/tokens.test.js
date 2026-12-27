'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const { TOKENS, findToken, assetMeta } = require('../src/tokens');
const { CHAINS } = require('../src/chains');
const { createProviders } = require('../src/providers');
const { loadConfig } = require('../src/config');
const { hashPassword } = require('../src/auth');
const { openDatabase } = require('../src/db');
const { createWatcher } = require('../src/watcher');
const { createApp } = require('../src/app');

const EVM = '0x' + 'aB'.repeat(20);
const TRX_ADDR = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

function testConfig() {
  return loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_PASSWORD_HASH: hashPassword('a-long-enough-password'),
  });
}

test('curated stablecoin registry is sane', () => {
  let count = 0;
  for (const [chainKey, tokens] of Object.entries(TOKENS)) {
    assert.ok(CHAINS[chainKey], chainKey);
    for (const token of tokens) {
      count += 1;
      assert.ok(['USDT', 'USDC', 'DAI'].includes(token.symbol), token.symbol);
      assert.ok([6, 18].includes(token.decimals), `${chainKey} ${token.symbol}`);
      assert.ok(token.contract.length >= 32, `${chainKey} ${token.symbol}`);
      if (CHAINS[chainKey].family === 'evm') assert.match(token.contract, /^0x[a-fA-F0-9]{40}$/);
    }
  }
  assert.equal(count, 23);
  assert.equal(findToken('TRX', 'usdt').contract, TRX_ADDR);
  assert.equal(findToken('BTC', 'USDT'), null);
  assert.equal(assetMeta({ coin: 'TRX', token_contract: TRX_ADDR, token_symbol: 'USDT', token_decimals: 6 }).label, 'Tron · USDT');
  assert.equal(assetMeta({ coin: 'ETH', token_contract: '' }).symbol, 'ETH');
});

test('token providers: EVM balanceOf, SPL accounts, TRC-20 constant call', async () => {
  const originalFetch = global.fetch;
  const seen = [];
  global.fetch = async (url, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : null;
    seen.push({ url: String(url), body });
    let payload;
    if (String(url).includes('trongrid.io')) {
      payload = { constant_result: [(5000000n).toString(16).padStart(64, '0')] };
    } else if (body && body.method === 'eth_call') {
      payload = { jsonrpc: '2.0', id: 1, result: `0x${(123456789n).toString(16).padStart(64, '0')}` };
    } else if (body && body.method === 'getTokenAccountsByOwner') {
      payload = {
        jsonrpc: '2.0', id: 1,
        result: { value: [
          { account: { data: { parsed: { info: { tokenAmount: { amount: '3000000' } } } } } },
          { account: { data: { parsed: { info: { tokenAmount: { amount: '2500000' } } } } } },
        ] },
      };
    } else {
      throw new Error(`unexpected fetch ${url}`);
    }
    return { ok: true, status: 200, text: async () => JSON.stringify(payload), json: async () => payload };
  };
  try {
    const providers = createProviders(testConfig());
    assert.equal(await providers.tokenBalance('ETH', findToken('ETH', 'USDT'), EVM), 123456789n);
    const ethCall = seen.find((c) => c.body && c.body.method === 'eth_call');
    assert.equal(ethCall.body.params[0].to, findToken('ETH', 'USDT').contract);
    assert.match(ethCall.body.params[0].data, /^0x70a08231[0-9a-f]{64}$/);

    assert.equal(await providers.tokenBalance('SOL', findToken('SOL', 'USDC'), '11111111111111111111111111111111'), 5500000n);

    assert.equal(await providers.tokenBalance('TRX', findToken('TRX', 'USDT'), TRX_ADDR), 5000000n);
    const tronCall = seen.find((c) => c.url.includes('trongrid'));
    assert.equal(tronCall.body.function_selector, 'balanceOf(address)');
    assert.equal(tronCall.body.parameter.length, 64);
    // USDT contract account hex ends the padded parameter
    assert.ok(tronCall.body.parameter.endsWith('a614f803b6fd780986a42c78ec9c7f77e6ded13c'));
  } finally {
    global.fetch = originalFetch;
  }
});

test('v2.1 database migrates: token columns added, data and links preserved', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-migrate-'));
  const file = path.join(dir, 'old.db');
  const old = new DatabaseSync(file);
  old.exec(`
    CREATE TABLE wallets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, coin TEXT NOT NULL, address TEXT NOT NULL,
      address_norm TEXT NOT NULL, label TEXT NOT NULL, last_balance_minor TEXT,
      last_price_usd REAL, last_checked_at TEXT, last_error TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (coin, address_norm));
    CREATE TABLE alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      wallet_id INTEGER NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
      alert_type TEXT NOT NULL, threshold_percent REAL, baseline_minor TEXT,
      last_triggered_at TEXT, enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')));
    INSERT INTO wallets (coin, address, address_norm, label) VALUES ('TRX', '${TRX_ADDR}', '${TRX_ADDR}', 'Old wallet');
    INSERT INTO alerts (wallet_id, alert_type) VALUES (1, 'balance_decrease');
  `);
  old.close();

  const db = openDatabase(file);
  const wallet = db.prepare('SELECT * FROM wallets WHERE id = 1').get();
  assert.equal(wallet.user_id, null); // assigned to bootstrap admin at app boot
  db.prepare(`INSERT INTO users (email, email_norm, password_hash, role, is_bootstrap_admin)
              VALUES ('admin', 'admin', 'scrypt$x', 'admin', 1)`).run();
  db.prepare('UPDATE wallets SET user_id = 1 WHERE id = 1').run();
  assert.equal(wallet.label, 'Old wallet');
  assert.equal(wallet.token_contract, '');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts').get().n, 1);
  // Same address can now also watch USDT, but not twice.
  db.prepare(`INSERT INTO wallets (user_id, coin, address, address_norm, label, token_symbol, token_contract, token_decimals)
              VALUES (1, 'TRX', ?, ?, 'USDT wallet', 'USDT', ?, 6)`).run(TRX_ADDR, TRX_ADDR, TRX_ADDR);
  assert.throws(() => db.prepare(`INSERT INTO wallets (user_id, coin, address, address_norm, label, token_symbol, token_contract, token_decimals)
              VALUES (1, 'TRX', ?, ?, 'dupe', 'USDT', ?, 6)`).run(TRX_ADDR, TRX_ADDR, TRX_ADDR));
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('adding a token wallet through the UI checks the token balance', async () => {
  const config = testConfig();
  const db = openDatabase(':memory:');
  const notifier = {
    emailEnabled: false, telegramEnabled: true,
    async send() {}, async sendTelegramText() {},
  };
  const providers = {
    TRX: async () => 1000000n,
    tokenBalance: async (chainKey, token) => {
      assert.equal(chainKey, 'TRX');
      assert.equal(token.symbol, 'USDT');
      return 5000000n; // 5 USDT
    },
  };
  const priceService = { getPrices: async () => ({ TRX: 0.3, 'token:USDT': 1 }) };
  const watcher = createWatcher({ db, config, providers, priceService, notifier });
  const server = http.createServer(createApp({ db, config, watcher, notifier, priceService }));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const loginPage = await fetch(`${base}/login`);
    const anonCookie = loginPage.headers.get('set-cookie').split(';')[0];
    const loginCsrf = /name="_csrf" value="([^"]+)"/.exec(await loginPage.text())[1];
    const login = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: anonCookie },
      body: new URLSearchParams({ _csrf: loginCsrf, identifier: 'admin', password: 'a-long-enough-password' }),
      redirect: 'manual',
    });
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const dash = await (await fetch(`${base}/`, { headers: { cookie } })).text();
    assert.match(dash, /Tron · USDT/); // token option in the asset dropdown
    const csrf = /name="_csrf" value="([^"]+)"/.exec(dash)[1];

    const added = await fetch(`${base}/wallets`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({ _csrf: csrf, asset: 'TRX:USDT', address: TRX_ADDR, label: 'Payments' }),
      redirect: 'manual',
    });
    assert.equal(added.status, 303);
    const wallet = db.prepare('SELECT * FROM wallets').get();
    assert.equal(wallet.token_symbol, 'USDT');
    assert.equal(wallet.last_balance_minor, '5000000');
    assert.equal(wallet.last_price_usd, 1);

    const html = await (await fetch(`${base}/`, { headers: { cookie } })).text();
    assert.match(html, /5 USDT/);
    assert.match(html, /Tron · USDT/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  }
});
