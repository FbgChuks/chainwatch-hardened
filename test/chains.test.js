'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { CHAINS, chainLabel } = require('../src/chains');
const { validateCoin, validateAddress, normalizeAddress, ValidationError } = require('../src/validation');
const { createProviders, createPriceService } = require('../src/providers');
const { loadConfig } = require('../src/config');
const { hashPassword } = require('../src/auth');

const EVM = '0x' + 'aB'.repeat(20);
const SOL_ADDR = '11111111111111111111111111111111';
const TRX_ADDR = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

function testConfig() {
  return loadConfig({
    NODE_ENV: 'test',
    SESSION_SECRET: 'test-secret-that-is-at-least-32-chars',
    ADMIN_PASSWORD_HASH: hashPassword('a-long-enough-password'),
  });
}

test('registry covers 15 networks with complete metadata', () => {
  assert.equal(Object.keys(CHAINS).length, 15);
  for (const [key, chain] of Object.entries(CHAINS)) {
    assert.ok(chain.symbol && chain.name && chain.network && chain.family, key);
    assert.ok(Number.isInteger(chain.decimals), key);
    assert.ok(chain.coingeckoId, key);
    assert.ok(chain.addressPattern instanceof RegExp, key);
    if (chain.rpcEnv) assert.match(chain.defaultRpcUrl, /^https:\/\//, key);
  }
  // Original keys unchanged, so existing databases keep working.
  for (const key of ['BTC', 'ETH', 'BNB', 'XRP', 'XLM']) assert.ok(CHAINS[key], key);
  assert.equal(chainLabel('BASE'), 'Base · ETH');
  assert.equal(chainLabel('BTC'), 'Bitcoin · BTC');
});

test('new chain address validation', () => {
  assert.equal(validateCoin('base'), 'BASE');
  assert.equal(validateAddress('BASE', EVM), EVM);
  assert.equal(normalizeAddress('BASE', EVM), EVM.toLowerCase());
  assert.equal(validateAddress('SOL', SOL_ADDR), SOL_ADDR);
  assert.equal(validateAddress('TRX', TRX_ADDR), TRX_ADDR);
  assert.equal(validateAddress('LTC', 'ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq').length, 43);
  assert.throws(() => validateAddress('SOL', EVM), ValidationError);
  assert.throws(() => validateAddress('TRX', SOL_ADDR), ValidationError);
  assert.throws(() => validateCoin('MATIC'), ValidationError); // key is POLYGON
});

test('providers parse each family response', async () => {
  const originalFetch = global.fetch;
  const calls = [];
  global.fetch = async (url, options = {}) => {
    calls.push(String(url));
    const body = options.body ? JSON.parse(options.body) : null;
    let payload;
    if (String(url).includes('trongrid.io')) {
      payload = { data: [{ balance: 1234567 }] };
    } else if (String(url).includes('blockcypher.com')) {
      payload = { balance: 250000000 };
    } else if (body && body.method === 'eth_getBalance') {
      payload = { jsonrpc: '2.0', id: 1, result: '0xde0b6b3a7640000' }; // 1 ETH
    } else if (body && body.method === 'getBalance') {
      payload = { jsonrpc: '2.0', id: 1, result: { context: { slot: 1 }, value: 2000000000 } };
    } else {
      throw new Error(`unexpected fetch: ${url}`);
    }
    return { ok: true, status: 200, json: async () => payload };
  };
  try {
    const providers = createProviders(testConfig());
    assert.deepEqual(
      Object.keys(providers).filter((k) => k !== 'tokenBalance').sort(),
      Object.keys(CHAINS).sort(),
    );
    assert.equal(typeof providers.tokenBalance, 'function');
    assert.equal(await providers.BASE(EVM), 1000000000000000000n);
    assert.equal(await providers.POLYGON(EVM), 1000000000000000000n);
    assert.equal(await providers.SOL(SOL_ADDR), 2000000000n); // 2 SOL in lamports
    assert.equal(await providers.TRX(TRX_ADDR), 1234567n); // sun
    assert.equal(await providers.LTC('ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'), 250000000n);
    assert.ok(calls.some((u) => u.includes('base-rpc.publicnode.com')));
  } finally {
    global.fetch = originalFetch;
  }
});

test('tron account that does not exist yet reads as zero', async () => {
  const originalFetch = global.fetch;
  global.fetch = async () => ({ ok: true, status: 200, json: async () => ({ data: [] }) });
  try {
    const providers = createProviders(testConfig());
    assert.equal(await providers.TRX(TRX_ADDR), 0n);
  } finally {
    global.fetch = originalFetch;
  }
});

test('whale balances beyond Number.MAX_SAFE_INTEGER stay exact', async () => {
  const originalFetch = global.fetch;
  // 27,164,003,670.40204239 DOGE in minor units — far beyond safe integers.
  global.fetch = async () => ({
    ok: true, status: 200,
    text: async () => '{"address":"DEgDVFa2DoW1533dxeDVdTxQFhMzs1pMke","balance":2716400367040204239}',
    json: async () => { throw new Error('must not JSON.parse the balance'); },
  });
  try {
    const providers = createProviders(testConfig());
    assert.equal(
      await providers.DOGE('DEgDVFa2DoW1533dxeDVdTxQFhMzs1pMke'),
      2716400367040204239n,
    );
  } finally {
    global.fetch = originalFetch;
  }
});

test('prices map shared CoinGecko ids to every network', async () => {
  const originalFetch = global.fetch;
  let requestedUrl = '';
  global.fetch = async (url) => {
    requestedUrl = String(url);
    return {
      ok: true, status: 200,
      json: async () => ({
        ethereum: { usd: 3000 },
        'polygon-ecosystem-token': { usd: 0.5 },
        solana: { usd: 150 },
      }),
    };
  };
  try {
    const prices = await createPriceService(testConfig()).getPrices();
    assert.equal(prices.ETH, 3000);
    assert.equal(prices.BASE, 3000);
    assert.equal(prices.ARBITRUM, 3000);
    assert.equal(prices.POLYGON, 0.5);
    assert.equal(prices.SOL, 150);
    // ethereum id requested once despite five ETH networks
    assert.equal(requestedUrl.split('ethereum').length - 1, 1);
  } finally {
    global.fetch = originalFetch;
  }
});
