'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseDecimalToMinor, formatMinor, percentChange } = require('../src/decimal');
const {
  validateCoin, validateAddress, normalizeAddress, validateThreshold, ValidationError,
} = require('../src/validation');
const { hashPassword, verifyPassword, csrfToken, verifyCsrf } = require('../src/auth');
const { evaluateAlert } = require('../src/watcher');
const { loadConfig } = require('../src/config');

test('decimal amounts keep full precision beyond Number.MAX_SAFE_INTEGER', () => {
  const wei = parseDecimalToMinor('123456.123456789123456789', 18);
  assert.equal(formatMinor(wei, 18, 18), '123456.123456789123456789');
  assert.equal(parseDecimalToMinor('0.0000001', 7), 1n);
  assert.equal(formatMinor(150000000n, 8), '1.5');
  assert.equal(percentChange(200n, 210n), 5);
  assert.equal(percentChange(0n, 5n), null);
});

test('address validation and normalization', () => {
  assert.equal(validateCoin('eth'), 'ETH');
  assert.throws(() => validateCoin('ADA'), ValidationError);
  const eth = '0x' + 'aB'.repeat(20);
  assert.equal(validateAddress('ETH', eth), eth);
  assert.equal(normalizeAddress('ETH', eth), eth.toLowerCase());
  assert.throws(() => validateAddress('ETH', '0x1234'), ValidationError);
  assert.throws(() => validateAddress('BTC', '../../etc/passwd'), ValidationError);
  assert.equal(validateAddress('XLM', 'G' + 'A'.repeat(55)).length, 56);
});

test('threshold validation', () => {
  assert.equal(validateThreshold('5', 'balance_change'), 5);
  assert.equal(validateThreshold('', 'balance_increase'), null);
  assert.throws(() => validateThreshold('', 'balance_change'), ValidationError);
  assert.throws(() => validateThreshold('-3', 'balance_change'), ValidationError);
  assert.throws(() => validateThreshold('abc', 'balance_change'), ValidationError);
});

test('password hashing and CSRF tokens', () => {
  const hash = hashPassword('correct horse battery staple');
  assert.ok(verifyPassword('correct horse battery staple', hash));
  assert.ok(!verifyPassword('wrong password', hash));
  const token = csrfToken('session-token', 'a-secret-that-is-long-enough-123456');
  assert.ok(verifyCsrf('session-token', 'a-secret-that-is-long-enough-123456', token));
  assert.ok(!verifyCsrf('other-session', 'a-secret-that-is-long-enough-123456', token));
  assert.ok(!verifyCsrf('session-token', 'a-secret-that-is-long-enough-123456', 'forged'));
});

test('alert evaluation uses a baseline, so slow drains accumulate', () => {
  const alert = {
    alert_type: 'balance_change', threshold_percent: 10,
    baseline_minor: '1000', last_triggered_at: null,
  };
  assert.equal(evaluateAlert(alert, 950n, { cooldownMinutes: 60 }).action, 'none'); // -5%
  assert.equal(evaluateAlert(alert, 899n, { cooldownMinutes: 60 }).action, 'fire'); // -10.1% from baseline
  assert.equal(
    evaluateAlert({ ...alert, baseline_minor: null }, 5n, { cooldownMinutes: 60 }).action,
    'set-baseline',
  );
  const increase = { alert_type: 'balance_increase', threshold_percent: null, baseline_minor: '10', last_triggered_at: null };
  assert.equal(evaluateAlert(increase, 11n, { cooldownMinutes: 0 }).action, 'fire');
  assert.equal(evaluateAlert(increase, 9n, { cooldownMinutes: 0 }).action, 'none');
});

test('alert cooldown suppresses repeat notifications', () => {
  const now = Date.now();
  const alert = {
    alert_type: 'balance_decrease', threshold_percent: null, baseline_minor: '1000',
    last_triggered_at: new Date(now - 5 * 60 * 1000).toISOString().replace('T', ' ').slice(0, 19),
  };
  assert.equal(evaluateAlert(alert, 500n, { cooldownMinutes: 60, now }).action, 'cooldown');
  assert.equal(evaluateAlert(alert, 500n, { cooldownMinutes: 0, now }).action, 'fire');
});

test('config fails fast on missing secrets', () => {
  assert.throws(() => loadConfig({}), /SESSION_SECRET/);
  assert.throws(
    () => loadConfig({ SESSION_SECRET: 'x'.repeat(40) }),
    /ADMIN_PASSWORD_HASH/,
  );
  const config = loadConfig({
    SESSION_SECRET: 'x'.repeat(40),
    ADMIN_PASSWORD_HASH: hashPassword('a-long-enough-password'),
  });
  assert.equal(config.port, 3000);
  assert.throws(
    () => loadConfig({
      SESSION_SECRET: 'x'.repeat(40),
      ADMIN_PASSWORD_HASH: hashPassword('a-long-enough-password'),
      TELEGRAM_BOT_TOKEN: 'token-without-webhook-secret',
    }),
    /TELEGRAM_WEBHOOK_SECRET/,
  );
});
