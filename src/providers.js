'use strict';

const { CHAINS } = require('./chains');
const { TOKENS } = require('./tokens');
const { parseDecimalToMinor } = require('./decimal');

const TIMEOUT_MS = 10000;

async function fetchText(url, options = {}) {
  // Read-only provider calls: retry transient network errors, 429s and 5xx
  // with backoff. Public RPC endpoints are flaky; one failure should not
  // mark a wallet as errored or skip an alert check.
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, 500 * 3 ** (attempt - 1)));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const res = await fetch(url, { ...options, signal: controller.signal });
      const text = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json());
      if (res.ok) return text;
      lastError = new Error(`Provider returned HTTP ${res.status}`);
      if (res.status !== 429 && res.status < 500) throw lastError;
    } catch (err) {
      lastError = err;
      if (err.message && err.message.startsWith('Provider returned HTTP')
        && !err.message.includes('429') && !/HTTP 5\d\d/.test(err.message)) throw err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError;
}

async function fetchJson(url, options = {}) {
  return JSON.parse(await fetchText(url, options));
}

/**
 * Extracts an integer field from raw JSON text as BigInt. Whale balances in
 * minor units (e.g. billions of DOGE, millions of SOL/TRX) exceed
 * Number.MAX_SAFE_INTEGER, so JSON.parse would silently round them.
 */
function extractBigIntField(text, field) {
  const match = new RegExp(`"${field}"\\s*:\\s*(-?\\d+)`).exec(text);
  return match ? BigInt(match[1]) : null;
}

async function jsonRpc(url, method, params) {
  const data = await fetchJson(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (data.error) {
    const message = typeof data.error === 'object' ? data.error.message : data.error;
    throw new Error(`RPC error: ${message || 'unknown'}`);
  }
  if (!('result' in data)) throw new Error('RPC response missing result');
  return data.result;
}

/**
 * One adapter per chain family. Every adapter returns the balance as BigInt
 * minor units and validates the response shape before trusting it. Explorer
 * APIs that return HTTP 200 with an error string in the result field (the old
 * Etherscan/BscScan NaN bug) are avoided by talking JSON-RPC directly where
 * possible.
 */
const FAMILY_ADAPTERS = {
  async btc(config, chain, address) {
    const data = await fetchJson(
      `https://blockstream.info/api/address/${encodeURIComponent(address)}`,
    );
    const stats = data && data.chain_stats;
    if (!stats || typeof stats.funded_txo_sum !== 'number' || typeof stats.spent_txo_sum !== 'number') {
      throw new Error('Unexpected BTC provider response');
    }
    return BigInt(stats.funded_txo_sum) - BigInt(stats.spent_txo_sum);
  },

  // Ethereum, BNB Chain, Polygon, Arbitrum, Base, Optimism, Avalanche, Linea, ...
  async evm(config, chain, address, key) {
    const result = await jsonRpc(config.rpcUrls[key], 'eth_getBalance', [address, 'latest']);
    if (typeof result !== 'string' || !/^0x[0-9a-fA-F]+$/.test(result)) {
      throw new Error(`Unexpected ${chain.network} provider response`);
    }
    return BigInt(result);
  },

  async solana(config, chain, address, key) {
    const text = await fetchText(config.rpcUrls[key], {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'getBalance',
        params: [address, { commitment: 'confirmed' }],
      }),
    });
    const data = JSON.parse(text);
    if (data.error) throw new Error(`RPC error: ${data.error.message || 'unknown'}`);
    const lamports = extractBigIntField(text, 'value');
    if (lamports === null || lamports < 0n) throw new Error('Unexpected Solana provider response');
    return lamports;
  },

  async tron(config, chain, address) {
    const headers = config.trongridApiKey ? { 'TRON-PRO-API-KEY': config.trongridApiKey } : {};
    const text = await fetchText(
      `https://api.trongrid.io/v1/accounts/${encodeURIComponent(address)}`,
      { headers },
    );
    const data = JSON.parse(text);
    if (!data || !Array.isArray(data.data)) throw new Error('Unexpected Tron provider response');
    if (data.data.length === 0) return 0n; // account not activated yet
    const balance = extractBigIntField(text, 'balance');
    if (balance === null || balance < 0n) throw new Error('Unexpected Tron balance value');
    return balance; // sun
  },

  async xrp(config, chain, address, key) {
    const result = await jsonRpc(config.rpcUrls[key], 'account_info', [
      { account: address, ledger_index: 'validated', strict: true },
    ]);
    const balance = result && result.account_data && result.account_data.Balance;
    if (typeof balance !== 'string' || !/^\d+$/.test(balance)) {
      throw new Error('Unexpected XRP provider response (account may not be funded yet)');
    }
    return BigInt(balance); // drops
  },

  async xlm(config, chain, address) {
    const data = await fetchJson(
      `https://horizon.stellar.org/accounts/${encodeURIComponent(address)}`,
    );
    const balances = data && data.balances;
    if (!Array.isArray(balances)) throw new Error('Unexpected XLM provider response');
    const native = balances.find((b) => b.asset_type === 'native');
    if (!native) throw new Error('XLM account has no native balance');
    return parseDecimalToMinor(native.balance, chain.decimals);
  },

  // Litecoin, Dogecoin via BlockCypher's balance endpoint.
  async blockcypher(config, chain, address) {
    const text = await fetchText(
      `https://api.blockcypher.com/v1/${chain.blockcypherChain}/main/addrs/${encodeURIComponent(address)}/balance`,
    );
    const balance = extractBigIntField(text, 'balance');
    if (balance === null || balance < 0n) {
      throw new Error(`Unexpected ${chain.network} provider response`);
    }
    return balance;
  },
};


const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Decodes a base58check Tron address to its 20-byte account hex. */
function tronAddressToHex(address) {
  let value = 0n;
  for (const ch of address) {
    const digit = BASE58_ALPHABET.indexOf(ch);
    if (digit === -1) throw new Error('Invalid Tron address');
    value = value * 58n + BigInt(digit);
  }
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  // 1 version byte (0x41) + 20 account bytes + 4 checksum bytes
  const bytes = Buffer.from(hex.padStart(50, '0'), 'hex');
  if (bytes.length !== 25 || bytes[0] !== 0x41) throw new Error('Invalid Tron address');
  return bytes.subarray(1, 21).toString('hex');
}

/**
 * Token balance adapters, one per family that supports curated tokens.
 * All return BigInt minor units using the token's own decimals.
 */
const TOKEN_ADAPTERS = {
  // ERC-20 / BEP-20 balanceOf(address) via eth_call.
  async evm(config, chain, token, address, key) {
    const data = `0x70a08231${address.toLowerCase().replace(/^0x/, '').padStart(64, '0')}`;
    const result = await jsonRpc(config.rpcUrls[key], 'eth_call', [
      { to: token.contract, data }, 'latest',
    ]);
    if (typeof result !== 'string' || !/^0x[0-9a-fA-F]*$/.test(result)) {
      throw new Error(`Unexpected ${token.symbol} balance response on ${chain.network}`);
    }
    return result === '0x' ? 0n : BigInt(result);
  },

  // SPL: sum every token account the owner holds for this mint.
  async solana(config, chain, token, address, key) {
    const result = await jsonRpc(config.rpcUrls[key], 'getTokenAccountsByOwner', [
      address, { mint: token.contract }, { encoding: 'jsonParsed' },
    ]);
    if (!result || !Array.isArray(result.value)) {
      throw new Error(`Unexpected ${token.symbol} balance response on Solana`);
    }
    let total = 0n;
    for (const account of result.value) {
      const amount = account && account.account && account.account.data
        && account.account.data.parsed && account.account.data.parsed.info
        && account.account.data.parsed.info.tokenAmount
        && account.account.data.parsed.info.tokenAmount.amount;
      if (typeof amount !== 'string' || !/^\d+$/.test(amount)) {
        throw new Error(`Unexpected ${token.symbol} token account shape`);
      }
      total += BigInt(amount);
    }
    return total;
  },

  // TRC-20 balanceOf(address) via TronGrid constant call.
  async tron(config, chain, token, address) {
    const headers = { 'content-type': 'application/json' };
    if (config.trongridApiKey) headers['TRON-PRO-API-KEY'] = config.trongridApiKey;
    const data = await fetchJson('https://api.trongrid.io/wallet/triggerconstantcontract', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        owner_address: address,
        contract_address: token.contract,
        function_selector: 'balanceOf(address)',
        parameter: tronAddressToHex(address).padStart(64, '0'),
        visible: true,
      }),
    });
    const hex = data && Array.isArray(data.constant_result) && data.constant_result[0];
    if (typeof hex !== 'string' || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new Error(`Unexpected ${token.symbol} balance response on Tron`);
    }
    return hex === '' ? 0n : BigInt(`0x${hex}`);
  },
};

function createProviders(config) {
  const providers = {};
  for (const [key, chain] of Object.entries(CHAINS)) {
    const adapter = FAMILY_ADAPTERS[chain.family];
    if (!adapter) throw new Error(`No provider adapter for chain family: ${chain.family}`);
    providers[key] = (address) => adapter(config, chain, address, key);
  }
  providers.tokenBalance = (chainKey, token, address) => {
    const chain = CHAINS[chainKey];
    const adapter = chain && TOKEN_ADAPTERS[chain.family];
    if (!adapter) throw new Error(`Token balances are not supported on ${chainKey}`);
    return adapter(config, chain, token, address, chainKey);
  };
  return providers;
}

/** CoinGecko prices with an in-memory cache and stale-on-error fallback. */
function createPriceService(config) {
  let cache = { at: 0, prices: {} };
  return {
    async getPrices() {
      const now = Date.now();
      if (now - cache.at < config.priceCacheSeconds * 1000 && Object.keys(cache.prices).length) {
        return cache.prices;
      }
      try {
        // Dedupe: ETH on four networks is one CoinGecko id.
        const ids = [...new Set([
          ...Object.values(CHAINS).map((c) => c.coingeckoId),
          ...Object.values(TOKENS).flat().map((t) => t.coingeckoId),
        ])].join(',');
        const headers = config.coingeckoApiKey ? { 'x-cg-demo-api-key': config.coingeckoApiKey } : {};
        const data = await fetchJson(
          `https://api.coingecko.com/api/v3/simple/price?ids=${encodeURIComponent(ids)}&vs_currencies=usd`,
          { headers },
        );
        const prices = {};
        for (const [key, chain] of Object.entries(CHAINS)) {
          const usd = data && data[chain.coingeckoId] && data[chain.coingeckoId].usd;
          if (typeof usd === 'number' && Number.isFinite(usd) && usd > 0) prices[key] = usd;
        }
        for (const tokens of Object.values(TOKENS)) {
          for (const token of tokens) {
            const usd = data && data[token.coingeckoId] && data[token.coingeckoId].usd;
            if (typeof usd === 'number' && Number.isFinite(usd) && usd > 0) {
              prices[`token:${token.symbol}`] = usd;
            }
          }
        }
        if (Object.keys(prices).length) cache = { at: now, prices };
        return cache.prices;
      } catch (err) {
        // Serve stale prices rather than recording USD value 0 in history.
        if (Object.keys(cache.prices).length) return cache.prices;
        throw err;
      }
    },
  };
}

module.exports = { createProviders, createPriceService };
