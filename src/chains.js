'use strict';

/**
 * Chain registry. Adding a network is: one entry here, plus (only for a new
 * family) one provider adapter in providers.js. Everything else — validation,
 * pricing, the UI dropdown, alert messages — reads from this table.
 *
 * `key` is stored in wallets.coin, so keys for the original five chains are
 * unchanged and existing databases keep working. Keys are unique per network
 * even when the native symbol repeats (ETH on Ethereum vs ETH on Base).
 */
const EVM_ADDRESS = /^0x[a-fA-F0-9]{40}$/;

const CHAINS = Object.freeze({
  BTC: {
    symbol: 'BTC', name: 'Bitcoin', network: 'Bitcoin', family: 'btc',
    decimals: 8, coingeckoId: 'bitcoin',
    addressPattern: /^(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{11,71})$/,
    normalize: 'bech32-lower',
  },
  ETH: {
    symbol: 'ETH', name: 'Ethereum', network: 'Ethereum', family: 'evm',
    decimals: 18, coingeckoId: 'ethereum', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'ETH_RPC_URL', defaultRpcUrl: 'https://ethereum-rpc.publicnode.com',
  },
  BNB: {
    symbol: 'BNB', name: 'BNB Chain', network: 'BNB Smart Chain', family: 'evm',
    decimals: 18, coingeckoId: 'binancecoin', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'BNB_RPC_URL', defaultRpcUrl: 'https://bsc-rpc.publicnode.com',
  },
  POLYGON: {
    symbol: 'POL', name: 'Polygon', network: 'Polygon PoS', family: 'evm',
    decimals: 18, coingeckoId: 'polygon-ecosystem-token', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'POLYGON_RPC_URL', defaultRpcUrl: 'https://polygon-bor-rpc.publicnode.com',
  },
  ARBITRUM: {
    symbol: 'ETH', name: 'Arbitrum', network: 'Arbitrum One', family: 'evm',
    decimals: 18, coingeckoId: 'ethereum', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'ARBITRUM_RPC_URL', defaultRpcUrl: 'https://arbitrum-one-rpc.publicnode.com',
  },
  BASE: {
    symbol: 'ETH', name: 'Base', network: 'Base', family: 'evm',
    decimals: 18, coingeckoId: 'ethereum', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'BASE_RPC_URL', defaultRpcUrl: 'https://base-rpc.publicnode.com',
  },
  OPTIMISM: {
    symbol: 'ETH', name: 'Optimism', network: 'OP Mainnet', family: 'evm',
    decimals: 18, coingeckoId: 'ethereum', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'OPTIMISM_RPC_URL', defaultRpcUrl: 'https://optimism-rpc.publicnode.com',
  },
  AVALANCHE: {
    symbol: 'AVAX', name: 'Avalanche', network: 'Avalanche C-Chain', family: 'evm',
    decimals: 18, coingeckoId: 'avalanche-2', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'AVALANCHE_RPC_URL', defaultRpcUrl: 'https://avalanche-c-chain-rpc.publicnode.com',
  },
  LINEA: {
    symbol: 'ETH', name: 'Linea', network: 'Linea', family: 'evm',
    decimals: 18, coingeckoId: 'ethereum', addressPattern: EVM_ADDRESS, normalize: 'lower',
    rpcEnv: 'LINEA_RPC_URL', defaultRpcUrl: 'https://rpc.linea.build',
  },
  SOL: {
    symbol: 'SOL', name: 'Solana', network: 'Solana', family: 'solana',
    decimals: 9, coingeckoId: 'solana',
    addressPattern: /^[1-9A-HJ-NP-Za-km-z]{32,44}$/, normalize: 'none',
    rpcEnv: 'SOLANA_RPC_URL', defaultRpcUrl: 'https://api.mainnet-beta.solana.com',
  },
  TRX: {
    symbol: 'TRX', name: 'Tron', network: 'Tron', family: 'tron',
    decimals: 6, coingeckoId: 'tron',
    addressPattern: /^T[1-9A-HJ-NP-Za-km-z]{33}$/, normalize: 'none',
  },
  XRP: {
    symbol: 'XRP', name: 'XRP Ledger', network: 'XRP Ledger', family: 'xrp',
    decimals: 6, coingeckoId: 'ripple',
    addressPattern: /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/, normalize: 'none',
    rpcEnv: 'XRP_RPC_URL', defaultRpcUrl: 'https://xrplcluster.com',
  },
  XLM: {
    symbol: 'XLM', name: 'Stellar', network: 'Stellar', family: 'xlm',
    decimals: 7, coingeckoId: 'stellar',
    addressPattern: /^G[A-Z2-7]{55}$/, normalize: 'none',
  },
  LTC: {
    symbol: 'LTC', name: 'Litecoin', network: 'Litecoin', family: 'blockcypher',
    decimals: 8, coingeckoId: 'litecoin', blockcypherChain: 'ltc',
    addressPattern: /^(?:[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|ltc1[a-z0-9]{11,71})$/,
    normalize: 'bech32-lower',
  },
  DOGE: {
    symbol: 'DOGE', name: 'Dogecoin', network: 'Dogecoin', family: 'blockcypher',
    decimals: 8, coingeckoId: 'dogecoin', blockcypherChain: 'doge',
    addressPattern: /^D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}$/, normalize: 'none',
  },
});

function chainLabel(key) {
  const chain = CHAINS[key];
  if (!chain) return key;
  return `${chain.network} · ${chain.symbol}`;
}

module.exports = { CHAINS, chainLabel };
