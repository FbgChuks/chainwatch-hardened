'use strict';

const { CHAINS } = require('./chains');

class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = 400;
  }
}

function validateCoin(raw) {
  const coin = String(raw || '').trim().toUpperCase();
  if (!Object.prototype.hasOwnProperty.call(CHAINS, coin)) {
    throw new ValidationError(`Unsupported network. Supported: ${Object.keys(CHAINS).join(', ')}`);
  }
  return coin;
}

function validateAddress(coin, raw) {
  const address = String(raw || '').trim();
  const chain = CHAINS[coin];
  if (!chain || !chain.addressPattern.test(address)) {
    throw new ValidationError(`That does not look like a valid ${chain ? chain.network : coin} address`);
  }
  return address;
}

/** Canonical form used for uniqueness, so case variants cannot duplicate a wallet. */
function normalizeAddress(coin, address) {
  const chain = CHAINS[coin];
  if (!chain) return address;
  if (chain.normalize === 'lower') return address.toLowerCase();
  if (chain.normalize === 'bech32-lower' && /^(bc1|ltc1)/i.test(address)) return address.toLowerCase();
  return address;
}

function validateLabel(raw, fallback) {
  const label = String(raw || '').trim().replace(/\s+/g, ' ');
  if (!label) return fallback;
  if (label.length > 80) throw new ValidationError('Label must be 80 characters or fewer');
  // Strip control characters; HTML escaping happens again at render time.
  return label.replace(/[\u0000-\u001f\u007f]/g, '');
}

const ALERT_TYPES = ['balance_change', 'balance_increase', 'balance_decrease'];

function validateAlertType(raw) {
  const type = String(raw || '').trim();
  if (!ALERT_TYPES.includes(type)) throw new ValidationError('Invalid alert type');
  return type;
}

function validateThreshold(raw, alertType) {
  const text = String(raw ?? '').trim();
  if (!text) {
    if (alertType === 'balance_change') {
      throw new ValidationError('A percentage threshold is required for balance-change alerts');
    }
    return null;
  }
  const value = Number(text);
  if (!Number.isFinite(value) || value <= 0 || value > 100000) {
    throw new ValidationError('Threshold must be a number greater than 0');
  }
  return value;
}

function validateEmail(raw) {
  const email = String(raw || '').trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new ValidationError('Invalid email address');
  }
  return email;
}

function validateTelegramId(raw) {
  const id = String(raw || '').trim();
  if (!/^-?\d{5,20}$/.test(id)) throw new ValidationError('Invalid Telegram chat ID');
  return id;
}

function validateId(raw, name = 'id') {
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id <= 0) throw new ValidationError(`Invalid ${name}`);
  return id;
}

module.exports = {
  CHAINS,
  COINS: CHAINS, // backwards-compatible alias
  ValidationError,
  validateCoin,
  validateAddress,
  normalizeAddress,
  validateLabel,
  validateAlertType,
  validateThreshold,
  validateEmail,
  validateTelegramId,
  validateId,
  validatePassword,
  validateDisplayName,
};


function validatePassword(raw) {
  const password = String(raw || '');
  if (password.length < 12) throw new ValidationError('Password must be at least 12 characters');
  if (password.length > 128) throw new ValidationError('Password must be 128 characters or fewer');
  return password;
}

function validateDisplayName(raw, fallback = '') {
  const name = String(raw || '').trim().replace(/\s+/g, ' ').replace(/[\u0000-\u001f\u007f]/g, '');
  if (!name) return fallback;
  if (name.length > 80) throw new ValidationError('Display name must be 80 characters or fewer');
  return name;
}
