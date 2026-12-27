'use strict';

const { CHAINS } = require('./chains');

/**
 * Curated major stablecoins per network. Deliberately NOT arbitrary contract
 * addresses: scam tokens copy real symbols, so the contract/mint for every
 * token here is pinned and verified on-chain (symbol + decimals).
 * `contract` is an ERC-20/BEP-20/TRC-20 contract address, or an SPL mint.
 */
const TOKENS = Object.freeze({
  ETH: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: '0xdAC17F958D2ee523a2206206994597C13D831ec7', coingeckoId: 'tether' },
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0x6B175474E89094C44Da98b954EedeAC495271d0F', coingeckoId: 'dai' },
  ],
  BNB: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 18, contract: '0x55d398326f99059fF775485246999027B3197955', coingeckoId: 'tether' },
    { symbol: 'USDC', name: 'USD Coin', decimals: 18, contract: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0x1AF3F329e8BE154074D8769D1FFa4eE058B1DBc3', coingeckoId: 'dai' },
  ],
  POLYGON: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: '0xc2132D05D31c914a87C6611C10748AEb04B58e8F', coingeckoId: 'tether' },
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0x8f3Cf7ad23Cd3CaDbD9735AFf958023239c6A063', coingeckoId: 'dai' },
  ],
  ARBITRUM: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: '0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9', coingeckoId: 'tether' },
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1', coingeckoId: 'dai' },
  ],
  BASE: [
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb', coingeckoId: 'dai' },
  ],
  OPTIMISM: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: '0x94b008aA00579c1307B0EF2c499aD98a8ce58e58', coingeckoId: 'tether' },
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1', coingeckoId: 'dai' },
  ],
  AVALANCHE: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: '0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7', coingeckoId: 'tether' },
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: '0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E', coingeckoId: 'usd-coin' },
    { symbol: 'DAI', name: 'Dai Stablecoin', decimals: 18, contract: '0xd586E7F844cEa2F87f50152665BCbc2C279D8d70', coingeckoId: 'dai' },
  ],
  SOL: [
    { symbol: 'USDC', name: 'USD Coin', decimals: 6, contract: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', coingeckoId: 'usd-coin' },
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', coingeckoId: 'tether' },
  ],
  TRX: [
    { symbol: 'USDT', name: 'Tether USD', decimals: 6, contract: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', coingeckoId: 'tether' },
  ],
});

function tokensForChain(chainKey) {
  return TOKENS[chainKey] || [];
}

function findToken(chainKey, symbol) {
  if (!symbol) return null;
  const wanted = String(symbol).trim().toUpperCase();
  return tokensForChain(chainKey).find((t) => t.symbol === wanted) || null;
}

module.exports = { TOKENS, tokensForChain, findToken, assetMeta };

/** Effective symbol/decimals for a wallet row (native coin or token). */
function assetMeta(wallet) {
  const chain = CHAINS[wallet.coin];
  if (wallet.token_contract) {
    return {
      isToken: true,
      symbol: wallet.token_symbol,
      decimals: wallet.token_decimals,
      network: chain ? chain.network : wallet.coin,
      label: `${chain ? chain.network : wallet.coin} · ${wallet.token_symbol}`,
    };
  }
  return {
    isToken: false,
    symbol: chain ? chain.symbol : wallet.coin,
    decimals: chain ? chain.decimals : 0,
    network: chain ? chain.network : wallet.coin,
    label: chain ? `${chain.network} · ${chain.symbol}` : wallet.coin,
  };
}
