'use strict';

/**
 * Money amounts are handled as BigInt minor units (satoshis, wei, drops, ...)
 * plus a decimals count. Never as JavaScript numbers: 1 ETH in wei already
 * exceeds Number.MAX_SAFE_INTEGER, so float math silently corrupts balances.
 */

function parseDecimalToMinor(value, decimals) {
  const text = String(value).trim();
  const match = /^(\d+)(?:\.(\d+))?$/.exec(text);
  if (!match) throw new Error(`Invalid decimal amount: ${text}`);
  const whole = match[1];
  const fraction = (match[2] || '').padEnd(decimals, '0');
  if (fraction.length > decimals && /[^0]/.test(fraction.slice(decimals))) {
    throw new Error(`Amount has more than ${decimals} decimal places: ${text}`);
  }
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(fraction.slice(0, decimals) || '0');
}

function formatMinor(minor, decimals, maxFractionDigits = 8) {
  const value = BigInt(minor);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  let fraction = (abs % scale).toString().padStart(decimals, '0');
  fraction = fraction.slice(0, maxFractionDigits).replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole.toString()}${fraction ? `.${fraction}` : ''}`;
}

/**
 * Percentage change from oldMinor to newMinor as a number, computed with
 * BigInt rational arithmetic first so large balances stay accurate.
 * Returns null when the old balance is zero (percentage is undefined).
 */
function percentChange(oldMinor, newMinor) {
  const oldValue = BigInt(oldMinor);
  const newValue = BigInt(newMinor);
  if (oldValue === 0n) return null;
  const scaled = ((newValue - oldValue) * 1000000n) / oldValue; // percent * 10000
  return Number(scaled) / 10000;
}

module.exports = { parseDecimalToMinor, formatMinor, percentChange };
