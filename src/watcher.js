'use strict';

const { assetMeta } = require('./tokens');
const { formatMinor, percentChange } = require('./decimal');
const { withTransaction } = require('./db');

function log(level, msg, fields = {}) {
  // Structured logs; never log destinations, addresses in full, or secrets.
  console.log(JSON.stringify({ ts: new Date().toISOString(), level, msg, ...fields }));
}

/**
 * Decides whether an alert fires. Pure function, unit-tested.
 * The baseline is the balance when the alert was created or last fired, so a
 * slow drain in small steps still accumulates toward the threshold (the old
 * version compared only the last two snapshots and missed it).
 */
function evaluateAlert(alert, newMinor, { cooldownMinutes, now = Date.now() } = {}) {
  if (alert.baseline_minor === null || alert.baseline_minor === undefined) {
    return { action: 'set-baseline' };
  }
  const oldMinor = BigInt(alert.baseline_minor);
  const current = BigInt(newMinor);
  if (current === oldMinor) return { action: 'none' };

  const change = current - oldMinor;
  const pct = percentChange(oldMinor, current); // null when baseline was 0
  const threshold = alert.threshold_percent;

  let shouldFire = false;
  if (alert.alert_type === 'balance_increase') {
    shouldFire = change > 0n && (threshold === null || pct === null || pct >= threshold);
  } else if (alert.alert_type === 'balance_decrease') {
    shouldFire = change < 0n && (threshold === null || pct === null || Math.abs(pct) >= threshold);
  } else if (alert.alert_type === 'balance_change') {
    shouldFire = pct === null ? current !== 0n : Math.abs(pct) >= threshold;
  }
  if (!shouldFire) return { action: 'none' };

  if (alert.last_triggered_at && cooldownMinutes > 0) {
    const elapsedMs = now - new Date(`${alert.last_triggered_at.replace(' ', 'T')}Z`).getTime();
    if (elapsedMs < cooldownMinutes * 60 * 1000) return { action: 'cooldown' };
  }
  return { action: 'fire', oldMinor, percentChange: pct };
}

function alertMessage(wallet, oldMinor, newMinor, pct, priceUsd) {
  const asset = assetMeta(wallet);
  const decimals = asset.decimals;
  const direction = BigInt(newMinor) >= BigInt(oldMinor) ? 'increased' : 'decreased';
  const lines = [
    `ChainWatch alert: ${wallet.label} (${asset.label}) balance ${direction}`,
    '',
    `Wallet: ${wallet.label}`,
    `Network: ${asset.network}`,
    `Asset: ${asset.symbol}`,
    `Address: ${wallet.address}`,
    `Previous balance: ${formatMinor(oldMinor, decimals)} ${asset.symbol}`,
    `Current balance: ${formatMinor(newMinor, decimals)} ${asset.symbol}`,
    `Change: ${pct === null ? 'n/a (was zero)' : `${pct.toFixed(4)}%`}`,
  ];
  if (typeof priceUsd === 'number' && priceUsd > 0) {
    const value = Number(formatMinor(newMinor, decimals, decimals)) * priceUsd;
    lines.push(`Price: $${priceUsd.toLocaleString('en-US')}`);
    lines.push(`Current value: $${value.toLocaleString('en-US', { maximumFractionDigits: 2 })}`);
  }
  return {
    subject: `ChainWatch: ${asset.symbol} on ${asset.network} balance ${direction} (${wallet.label})`,
    body: lines.join('\n'),
  };
}

function createWatcher({ db, config, providers, priceService, notifier }) {
  let checking = false;

  async function checkWallet(wallet, prices, fetchBalance = null) {
    let balanceMinor;
    try {
      balanceMinor = fetchBalance
        ? await fetchBalance(wallet)
        : wallet.token_contract
          ? await providers.tokenBalance(wallet.coin, {
            symbol: wallet.token_symbol,
            contract: wallet.token_contract,
            decimals: wallet.token_decimals,
          }, wallet.address)
          : await providers[wallet.coin](wallet.address);
    } catch (err) {
      db.prepare('UPDATE wallets SET last_error = ?, last_checked_at = datetime(?) WHERE id = ?')
        .run(String(err.message).slice(0, 300), new Date().toISOString(), wallet.id);
      log('warn', 'wallet check failed', { walletId: wallet.id, coin: wallet.coin, error: err.message });
      return { walletId: wallet.id, ok: false };
    }

    const priceUsd = (wallet.token_contract ? prices[`token:${wallet.token_symbol}`] : prices[wallet.coin]) ?? null;
    const balanceText = balanceMinor.toString();

    let skipped = false;
    withTransaction(db, () => {
      // Wallet/user may have been deleted or disabled while the provider
      // call was in flight; do not write history or fire alerts for them.
      const current = db.prepare(`
        SELECT w.id FROM wallets w JOIN users u ON u.id = w.user_id
        WHERE w.id = ? AND u.status = 'active'
      `).get(wallet.id);
      if (!current) { skipped = true; return; }
      const lastSnapshot = db.prepare(
        'SELECT balance_minor, taken_at FROM balance_snapshots WHERE wallet_id = ? ORDER BY taken_at DESC, id DESC LIMIT 1',
      ).get(wallet.id);
      const snapshotStale = !lastSnapshot
        || (Date.now() - new Date(`${lastSnapshot.taken_at.replace(' ', 'T')}Z`).getTime() > 60 * 60 * 1000);
      // Snapshot on change, or hourly as a heartbeat. Page views never write.
      if (!lastSnapshot || lastSnapshot.balance_minor !== balanceText || snapshotStale) {
        db.prepare('INSERT INTO balance_snapshots (wallet_id, balance_minor, price_usd) VALUES (?, ?, ?)')
          .run(wallet.id, balanceText, priceUsd);
      }

      db.prepare(
        `UPDATE wallets
         SET last_balance_minor = ?, last_price_usd = ?, last_checked_at = datetime('now'), last_error = NULL
         WHERE id = ?`,
      ).run(balanceText, priceUsd, wallet.id);

      const alerts = db.prepare('SELECT * FROM alerts WHERE wallet_id = ? AND enabled = 1').all(wallet.id);
      for (const alert of alerts) {
        const decision = evaluateAlert(alert, balanceMinor, { cooldownMinutes: config.alertCooldownMinutes });
        if (decision.action === 'set-baseline') {
          db.prepare('UPDATE alerts SET baseline_minor = ? WHERE id = ?').run(balanceText, alert.id);
        } else if (decision.action === 'fire') {
          const event = db.prepare(
            `INSERT INTO alert_events (alert_id, wallet_id, old_balance_minor, new_balance_minor, percent_change)
             VALUES (?, ?, ?, ?, ?)`,
          ).run(alert.id, wallet.id, decision.oldMinor.toString(), balanceText, decision.percentChange);

          const { subject, body } = alertMessage(
            wallet, decision.oldMinor, balanceMinor, decision.percentChange, priceUsd,
          );
          const channels = db.prepare(
            'SELECT channel, destination FROM notification_channels WHERE alert_id = ?',
          ).all(alert.id);
          const sentToday = db.prepare(`
            SELECT COUNT(*) AS n FROM notification_outbox
            WHERE user_id = ? AND created_at >= datetime('now', 'start of day')
          `).get(wallet.user_id).n;
          const cap = config.maxNotificationsPerUserPerDay || 100;
          if (sentToday >= cap) {
            log('warn', 'notification daily cap reached', { walletId: wallet.id, userId: wallet.user_id });
          }
          for (const ch of sentToday >= cap ? [] : channels) {
            db.prepare(
              `INSERT INTO notification_outbox
                 (user_id, alert_event_id, channel, destination, subject, body)
               VALUES (?, ?, ?, ?, ?, ?)`,
            ).run(wallet.user_id || null, event.lastInsertRowid, ch.channel, ch.destination, subject, body);
          }
          db.prepare(
            `UPDATE alerts SET baseline_minor = ?, last_triggered_at = datetime('now') WHERE id = ?`,
          ).run(balanceText, alert.id);
          log('info', 'alert fired', { walletId: wallet.id, alertId: alert.id, channels: channels.length });
        }
      }
    });

    return { walletId: wallet.id, ok: !skipped, skipped };
  }

  async function checkAllWallets({ userId = null } = {}) {
    if (checking) {
      log('warn', 'wallet check already running, skipping overlap');
      return { skipped: true };
    }
    checking = true;
    try {
      const wallets = userId
        ? db.prepare(`
            SELECT w.* FROM wallets w JOIN users u ON u.id = w.user_id
            WHERE w.user_id = ? AND u.status = 'active' ORDER BY w.id
          `).all(userId)
        : db.prepare(`
            SELECT w.* FROM wallets w JOIN users u ON u.id = w.user_id
            WHERE u.status = 'active' ORDER BY w.id
          `).all();
      let prices = {};
      try {
        prices = await priceService.getPrices();
      } catch (err) {
        log('warn', 'price fetch failed, continuing without prices', { error: err.message });
      }
      // Bounded concurrency: fast enough, gentle on provider rate limits.
      const results = [];
      const queue = [...wallets];
      // Many users may watch the same asset/address: one provider call per
      // unique asset per run, then each owner's alerts evaluate separately.
      const balanceCache = new Map();
      const fetchBalance = (wallet) => {
        const key = [wallet.coin, wallet.token_contract || '', wallet.address_norm].join('|');
        if (!balanceCache.has(key)) {
          balanceCache.set(key, wallet.token_contract
            ? providers.tokenBalance(wallet.coin, {
              symbol: wallet.token_symbol,
              contract: wallet.token_contract,
              decimals: wallet.token_decimals,
            }, wallet.address)
            : providers[wallet.coin](wallet.address));
        }
        return balanceCache.get(key);
      };
      async function worker() {
        while (queue.length) results.push(await checkWallet(queue.shift(), prices, fetchBalance));
      }
      await Promise.all(Array.from({ length: Math.min(4, queue.length || 1) }, worker));

      // Retention: prune old snapshots (latest per wallet is always kept by
      // the hourly heartbeat writing a fresh one).
      db.prepare(
        `DELETE FROM balance_snapshots
         WHERE taken_at < datetime('now', '-' || ? || ' days')`,
      ).run(config.historyRetentionDays);

      return { checked: results.length, failed: results.filter((r) => !r.ok).length };
    } finally {
      checking = false;
    }
  }

  async function deliverOutbox(limit = 20, { userId = null } = {}) {
    // Fair queue: at most 5 per user per batch so one backlog cannot starve others.
    const pending = db.prepare(`
      SELECT * FROM (
        SELECT o.*, ROW_NUMBER() OVER (PARTITION BY COALESCE(o.user_id, 0) ORDER BY o.id) AS rn
        FROM notification_outbox o
        WHERE o.sent_at IS NULL AND o.next_attempt_at <= datetime('now')
          AND (? IS NULL OR o.user_id = ?)
      ) WHERE rn <= 5 ORDER BY id LIMIT ?
    `).all(userId, userId, limit);
    let sent = 0;
    for (const item of pending) {
      // Revalidate at send time: account may have been disabled/deleted, or
      // the destination unverified/unlinked, since the message was queued.
      if (item.user_id) {
        const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(item.user_id);
        const destinationOk = owner && owner.status === 'active' && (
          item.alert_event_id === null
          || (item.channel === 'email'
            ? owner.email_verified_at && item.destination === owner.email
            : owner.telegram_chat_id && item.destination === owner.telegram_chat_id)
        );
        const channelOk = item.alert_event_id === null || Boolean(db.prepare(`
          SELECT nc.id FROM notification_channels nc
          JOIN alert_events e ON e.alert_id = nc.alert_id
          WHERE e.id = ? AND nc.channel = ? AND nc.destination = ?
        `).get(item.alert_event_id, item.channel, item.destination));
        if (!destinationOk || !channelOk) {
          db.prepare('DELETE FROM notification_outbox WHERE id = ?').run(item.id);
          continue;
        }
      }
      try {
        await notifier.send(item.channel, item.destination, item.subject, item.body);
        db.prepare(`UPDATE notification_outbox SET sent_at = datetime('now'), last_error = NULL WHERE id = ?`)
          .run(item.id);
        sent += 1;
      } catch (err) {
        const attempts = item.attempts + 1;
        const backoffMinutes = Math.min(60, 2 ** attempts);
        db.prepare(
          `UPDATE notification_outbox
           SET attempts = ?, last_error = ?, next_attempt_at = datetime('now', '+' || ? || ' minutes')
           WHERE id = ?`,
        ).run(attempts, String(err.message).slice(0, 300), backoffMinutes, item.id);
        log('warn', 'notification delivery failed', { outboxId: item.id, channel: item.channel, attempts });
      }
    }
    return { attempted: pending.length, sent };
  }

  return { checkAllWallets, deliverOutbox, checkWallet };
}

module.exports = { createWatcher, evaluateAlert, alertMessage };
