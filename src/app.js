'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {
  ValidationError, validateCoin, validateAddress, normalizeAddress, validateLabel,
  validateAlertType, validateThreshold, validateEmail, validateTelegramId, validateId,
  validatePassword, validateDisplayName,
} = require('./validation');
const { formatMinor } = require('./decimal');
const { withTransaction } = require('./db');
const {
  verifyPassword, createSession, getSession, destroySession, destroyUserSessions,
  csrfToken, verifyCsrf, parseCookies, sessionCookie,
  createOpaqueToken, anonymousCsrfCookie, timingSafeEqualText,
} = require('./auth');
const {
  ensureBootstrapAdmin, getUserById, getUserByIdentifier, authenticateUser,
  assertUserCapacity, createUser, createInvitation, getValidInvitation,
  acceptInvitation, createAuthToken, peekAuthToken, consumeAuthToken,
  setUserPassword, createTelegramLinkCode, consumeTelegramLinkCode, audit, isEmail,
} = require('./users');
const { escapeHtml } = require('./notifications');
const { CHAINS, chainLabel } = require('./chains');
const { tokensForChain, findToken, assetMeta } = require('./tokens');

const MAX_BODY_BYTES = 16 * 1024;
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const STATIC_FILES = {
  '/app.css': ['app.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
};

/** Simple in-memory sliding-window rate limiter (single-instance deployment). */
function createRateLimiter({ limit, windowMs }) {
  const hits = new Map();
  return {
    allow(key) {
      const now = Date.now();
      if (hits.size > 10000) {
        for (const [k, times] of hits) {
          if (!times.some((t) => now - t < windowMs)) hits.delete(k);
        }
      }
      const recent = (hits.get(key) || []).filter((t) => now - t < windowMs);
      if (recent.length >= limit) {
        hits.set(key, recent);
        return false;
      }
      recent.push(now);
      hits.set(key, recent);
      return true;
    },
  };
}

function maskDestination(channel, destination) {
  if (channel === 'email') {
    const [user, domain] = destination.split('@');
    return `${user.slice(0, 2)}***@${domain}`;
  }
  return `***${destination.slice(-4)}`;
}

function createApp({ db, config, watcher, notifier, priceService }) {
  ensureBootstrapAdmin(db, config);
  const loginLimiter = createRateLimiter({ limit: 10, windowMs: 15 * 60 * 1000 });
  const registerLimiter = createRateLimiter({ limit: 5, windowMs: 60 * 60 * 1000 });
  const forgotLimiter = createRateLimiter({ limit: 5, windowMs: 60 * 60 * 1000 });
  const refreshLimiter = createRateLimiter({ limit: 2, windowMs: 60 * 1000 });
  const telegramLinkLimiter = createRateLimiter({ limit: 5, windowMs: 15 * 60 * 1000 });
  const flashes = new Map(); // session token -> { success, error, link }

  function securityHeaders(res) {
    res.setHeader('Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
      + "frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (config.isProd) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  function sendHtml(res, status, html, headers = {}) {
    securityHeaders(res);
    res.writeHead(status, {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers,
    });
    res.end(html);
  }

  function absoluteUrl(pathname) {
    return config.appUrl ? `${config.appUrl}${pathname}` : pathname;
  }

  function flashHtml(flash) {
    if (!flash) return '';
    return `${flash.success ? `<p class="flash success">${escapeHtml(flash.success)}</p>` : ''}
      ${flash.error ? `<p class="flash error">${escapeHtml(flash.error)}</p>` : ''}
      ${flash.link ? `<p class="flash success">Copy this link now — it is shown once:<br>
        <a href="${escapeHtml(flash.link)}">${escapeHtml(flash.link)}</a></p>` : ''}`;
  }

  function navHtml(user, csrf) {
    if (!user) return '';
    return `<nav class="nav">
      <a href="/">Dashboard</a>
      <a href="/account">Account</a>
      ${user.role === 'admin' ? '<a href="/admin">Admin</a>' : ''}
      <span class="muted small">${escapeHtml(user.display_name || user.email)} (${escapeHtml(user.role)})</span>
      <form method="POST" action="/logout">
        <input type="hidden" name="_csrf" value="${csrf}">
        <button class="btn small" type="submit">Sign out</button>
      </form>
    </nav>`;
  }

  function pageHeader(user, csrf, subtitle) {
    return `<header class="topbar">
      <div class="brand"><span class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3.2" fill="currentColor" stroke="none"/></svg></span><div>
        <h1>ChainWatch</h1><p class="muted small">${escapeHtml(subtitle)}</p></div></div>
      ${navHtml(user, csrf)}
    </header>`;
  }

  function sendJson(res, status, obj) {
    securityHeaders(res);
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(JSON.stringify(obj));
  }

  function redirect(res, location) {
    securityHeaders(res);
    res.writeHead(303, { location });
    res.end();
  }

  function layout(title, body) {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="ChainWatch — watch-only crypto wallet balance alerts across 15 networks. Public addresses only, never keys.">
<meta name="theme-color" content="#f5f5f7">
<title>${escapeHtml(title)} · ChainWatch</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
${body}
<footer class="footer">ChainWatch · Watch-only by design — public addresses only, never keys or seed phrases.</footer>
<script src="/app.js" defer></script>
</body>
</html>`;
  }

  function authCard(title, subtitle, inner) {
    return layout(title, `
<main class="login-wrap">
  <div class="card login-card">
    <div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3.2" fill="currentColor" stroke="none"/></svg></div>
    <h1>ChainWatch</h1>
    <p class="muted">${escapeHtml(subtitle)}</p>
    ${inner}
  </div>
</main>`);
  }

  function renderLogin(error, csrf, success = null) {
    return authCard('Sign in', 'Sign in to your wallet watcher.', `
    ${success ? `<p class="flash success">${escapeHtml(success)}</p>` : ''}
    ${error ? `<p class="flash error">${escapeHtml(error)}</p>` : ''}
    <form method="POST" action="/login" class="form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <label>Email or username <input name="identifier" autocomplete="username" required></label>
      <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
      <button class="btn primary" type="submit">Sign in</button>
    </form>
    <p class="small muted">
      ${config.registrationMode === 'open' ? '<a href="/register">Create an account</a> · ' : ''}
      ${config.registrationMode === 'invite_only' ? 'Accounts are invite-only. ' : ''}
      <a href="/forgot-password">Forgot password?</a>
    </p>`);
  }

  function renderRegister({ error, csrf, inviteToken, invite }) {
    const inviteOnly = config.registrationMode === 'invite_only';
    if (config.registrationMode === 'closed' || (inviteOnly && !invite)) {
      return authCard('Registration closed', 'New accounts are not open right now.', `
        ${error ? `<p class="flash error">${escapeHtml(error)}</p>` : ''}
        <p class="muted small">${inviteOnly
          ? 'This invitation link is invalid, expired, or already used. Ask an admin for a new one.'
          : 'Registration is closed on this ChainWatch instance.'}</p>
        <p class="small"><a href="/login">Sign in</a></p>`);
    }
    return authCard('Create account', invite ? 'Accept your ChainWatch invitation.' : 'Create your ChainWatch account.', `
    ${error ? `<p class="flash error">${escapeHtml(error)}</p>` : ''}
    <form method="POST" action="/register" class="form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <input type="hidden" name="invite" value="${escapeHtml(inviteToken || '')}">
      <label>Display name <input name="display_name" autocomplete="name" maxlength="80"></label>
      <label>Email <input name="email" type="email" autocomplete="email" required
        value="${escapeHtml(invite && invite.email_norm ? invite.email_norm : '')}"
        ${invite && invite.email_norm ? 'readonly' : ''}></label>
      <label>Password <span class="muted">(at least 12 characters)</span>
        <input name="password" type="password" autocomplete="new-password" minlength="12" required></label>
      <label>Confirm password
        <input name="password_confirm" type="password" autocomplete="new-password" minlength="12" required></label>
      <button class="btn primary" type="submit">Create account</button>
    </form>
    <p class="small muted">Already have an account? <a href="/login">Sign in</a></p>`);
  }

  function renderForgot(error, csrf, success = null) {
    return authCard('Forgot password', 'We will email a reset link if the account can receive one.', `
    ${success ? `<p class="flash success">${escapeHtml(success)}</p>` : ''}
    ${error ? `<p class="flash error">${escapeHtml(error)}</p>` : ''}
    <form method="POST" action="/forgot-password" class="form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <label>Email <input name="email" type="email" autocomplete="email" required></label>
      <button class="btn primary" type="submit">Send reset link</button>
    </form>
    <p class="small muted"><a href="/login">Back to sign in</a></p>`);
  }

  function renderResetPassword({ error, csrf, token, valid }) {
    return authCard('Reset password', valid ? 'Choose a new password.' : 'This reset link is invalid or expired.', `
    ${error ? `<p class="flash error">${escapeHtml(error)}</p>` : ''}
    ${valid ? `<form method="POST" action="/reset-password" class="form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <input type="hidden" name="token" value="${escapeHtml(token)}">
      <label>New password <span class="muted">(at least 12 characters)</span>
        <input name="password" type="password" autocomplete="new-password" minlength="12" required></label>
      <label>Confirm password
        <input name="password_confirm" type="password" autocomplete="new-password" minlength="12" required></label>
      <button class="btn primary" type="submit">Reset password</button>
    </form>` : '<p class="small"><a href="/forgot-password">Request a new link</a></p>'}`);
  }

  function renderVerifyEmail({ error, csrf, token, valid, success }) {
    return authCard('Verify email', success ? 'Your email address is verified.' : 'Confirm this email address for ChainWatch alerts.', `
    ${success ? `<p class="flash success">${escapeHtml(success)}</p>` : ''}
    ${error ? `<p class="flash error">${escapeHtml(error)}</p>` : ''}
    ${valid && !success ? `<form method="POST" action="/verify-email" class="form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <input type="hidden" name="token" value="${escapeHtml(token)}">
      <button class="btn primary" type="submit">Verify email</button>
    </form>` : ''}
    <p class="small muted"><a href="/login">Sign in</a></p>`);
  }

  function renderDashboard({ csrf, flash, user }) {
    const wallets = db.prepare('SELECT * FROM wallets WHERE user_id = ? ORDER BY created_at DESC, id DESC').all(user.id);
    let totalUsd = 0;
    const walletCards = wallets.map((w) => {
      const asset = assetMeta(w);
      const decimals = asset.decimals;
      const balance = w.last_balance_minor === null
        ? 'Not checked yet'
        : `${formatMinor(w.last_balance_minor, decimals)} ${asset.symbol}`;
      const usd = (w.last_balance_minor !== null && w.last_price_usd)
        ? Number(formatMinor(w.last_balance_minor, decimals, decimals)) * w.last_price_usd
        : null;
      if (usd) totalUsd += usd;

      const alerts = db.prepare('SELECT * FROM alerts WHERE wallet_id = ? ORDER BY id DESC').all(w.id);
      const alertRows = alerts.map((a) => {
        const channels = db.prepare(
          'SELECT channel, destination FROM notification_channels WHERE alert_id = ?',
        ).all(a.id);
        const channelText = channels
          .map((c) => `${c.channel === 'email' ? '📧' : '📱'} ${escapeHtml(maskDestination(c.channel, c.destination))}`)
          .join(' · ') || 'no channels';
        return `<li class="alert-row">
          <span>${a.enabled ? '🔔' : '🔕'} ${escapeHtml(a.alert_type.replaceAll('_', ' '))}${
            a.threshold_percent !== null ? ` ≥ ${a.threshold_percent}%` : ''} — ${channelText}</span>
          <span class="row-actions">
            <form method="POST" action="/alerts/${a.id}/toggle">
              <input type="hidden" name="_csrf" value="${csrf}">
              <button class="btn small" type="submit">${a.enabled ? 'Pause' : 'Resume'}</button>
            </form>
            <form method="POST" action="/alerts/${a.id}/delete" data-confirm="Delete this alert?">
              <input type="hidden" name="_csrf" value="${csrf}">
              <button class="btn small danger" type="submit">Delete</button>
            </form>
          </span>
        </li>`;
      }).join('');

      const snapshots = db.prepare(
        'SELECT balance_minor, taken_at FROM balance_snapshots WHERE wallet_id = ? ORDER BY taken_at DESC, id DESC LIMIT 5',
      ).all(w.id);
      const historyRows = snapshots.map((s) =>
        `<li>${escapeHtml(s.taken_at)} UTC — ${formatMinor(s.balance_minor, decimals)} ${asset.symbol}</li>`).join('');

      return `<section class="card wallet">
        <div class="wallet-head">
          <div>
            <strong>${escapeHtml(w.label)}</strong>
            <span class="badge">${escapeHtml(asset.label)}</span>
            <div class="address">${escapeHtml(w.address)}</div>
          </div>
          <div class="wallet-balance">
            <div>${escapeHtml(balance)}</div>
            <div class="muted">${usd !== null ? `$${usd.toLocaleString('en-US', { maximumFractionDigits: 2 })}` : ''}</div>
          </div>
        </div>
        <p class="muted small">
          ${w.last_checked_at ? `Last checked ${escapeHtml(w.last_checked_at)} UTC` : 'Awaiting first check'}
          ${w.last_error ? ` · <span class="error-text">Last error: ${escapeHtml(w.last_error)}</span>` : ''}
        </p>
        ${alerts.length ? `<ul class="alert-list">${alertRows}</ul>` : '<p class="muted small">No alerts yet.</p>'}
        ${snapshots.length ? `<details><summary>Recent balance history</summary><ul class="history">${historyRows}</ul></details>` : ''}
        <details>
          <summary>Set up an alert</summary>
          <form method="POST" action="/wallets/${w.id}/alerts" class="form">
            <input type="hidden" name="_csrf" value="${csrf}">
            <label>Alert type
              <select name="alert_type" required>
                <option value="balance_increase">Balance increased</option>
                <option value="balance_decrease">Balance decreased</option>
                <option value="balance_change">Balance changed by %</option>
              </select>
            </label>
            <label>Threshold % <span class="muted">(required for %-change; optional minimum otherwise)</span>
              <input name="threshold" type="number" step="0.01" min="0.01" placeholder="e.g. 5">
            </label>
            <label class="check"><input type="checkbox" name="use_email" value="1"
              ${user.email_verified_at && notifier.emailEnabled ? '' : 'disabled'}>
              Email ${user.email_verified_at ? escapeHtml(maskDestination('email', user.email)) : '(verify your email in Account first)'}</label>
            <label class="check"><input type="checkbox" name="use_telegram" value="1"
              ${user.telegram_chat_id && notifier.telegramEnabled ? '' : 'disabled'}>
              Telegram ${user.telegram_chat_id ? escapeHtml(maskDestination('telegram', user.telegram_chat_id)) : '(link Telegram in Account first)'}</label>
            <button class="btn primary" type="submit">Create alert</button>
          </form>
        </details>
        <form method="POST" action="/wallets/${w.id}/delete" data-confirm="Remove this wallet and its alerts?">
          <input type="hidden" name="_csrf" value="${csrf}">
          <button class="btn small danger" type="submit">Remove wallet</button>
        </form>
      </section>`;
    }).join('');

    return layout('Dashboard', `
${pageHeader(user, csrf, 'Multi-chain wallet monitor')}
<main class="container">
  ${flashHtml(flash)}
  ${!user.email_verified_at && isEmail(user.email) ? `<p class="flash error">Your email is not verified yet, so email alerts are disabled. <a href="/account">Verify it in Account</a>.</p>` : ''}
  <div class="row-actions">
    <form method="POST" action="/refresh">
      <input type="hidden" name="_csrf" value="${csrf}">
      <button class="btn" type="submit">↻ Check my wallets now</button>
    </form>
    <span class="muted small">${wallets.length} / ${config.maxWalletsPerUser} wallets used</span>
  </div>
  <section class="stats">
    <div class="card stat"><div class="stat-num">${wallets.length}</div><div class="muted">Wallets watched</div></div>
    <div class="card stat"><div class="stat-num">$${totalUsd.toLocaleString('en-US', { maximumFractionDigits: 2 })}</div><div class="muted">Total value (last check)</div></div>
    <div class="card stat"><div class="stat-num">${Object.keys(CHAINS).length}</div><div class="muted">Networks</div></div>
  </section>
  <section class="card">
    <h2>Add wallet</h2>
    <form method="POST" action="/wallets" class="form inline-form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <label>Asset
        <select name="asset" required>
          ${Object.keys(CHAINS).map((c) => `<optgroup label="${escapeHtml(CHAINS[c].network)}">
            <option value="${c}:">${escapeHtml(chainLabel(c))} (native)</option>
            ${tokensForChain(c).map((t) => `<option value="${c}:${t.symbol}">${escapeHtml(CHAINS[c].network)} · ${t.symbol}</option>`).join('')}
          </optgroup>`).join('')}
        </select>
      </label>
      <label class="grow">Address <input name="address" required autocomplete="off" spellcheck="false"></label>
      <label>Label <input name="label" maxlength="80" placeholder="e.g. Cold wallet"></label>
      <button class="btn primary" type="submit">Add wallet</button>
    </form>
    <p class="muted small">Watch-only: never enter a seed phrase or private key. ChainWatch only needs public addresses.
    Alerts only go to your verified email or linked Telegram chat — set those up under
    <a href="/account">Account</a> so nobody can point alerts at someone else.</p>
  </section>
  ${walletCards || '<section class="card"><p class="muted">No wallets yet. Add your first address above.</p></section>'}
</main>`);
  }

  function renderAccount({ csrf, flash, user }) {
    const walletCount = db.prepare('SELECT COUNT(*) AS n FROM wallets WHERE user_id = ?').get(user.id).n;
    const alertCount = db.prepare(`
      SELECT COUNT(*) AS n FROM alerts a JOIN wallets w ON w.id = a.wallet_id WHERE w.user_id = ?
    `).get(user.id).n;
    return layout('Account', `
${pageHeader(user, csrf, 'Account settings')}
<main class="container">
  ${flashHtml(flash)}
  <section class="card">
    <h2>Profile</h2>
    <p class="muted small">${escapeHtml(user.email)} · ${escapeHtml(user.role)} ·
      ${walletCount}/${config.maxWalletsPerUser} wallets · ${alertCount}/${config.maxAlertsPerUser} alerts</p>
    <form method="POST" action="/account/profile" class="form inline-form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <label class="grow">Display name
        <input name="display_name" maxlength="80" value="${escapeHtml(user.display_name || '')}"></label>
      <button class="btn primary" type="submit">Save profile</button>
    </form>
  </section>

  <section class="card">
    <h2>Email alerts</h2>
    ${isEmail(user.email) ? `
      <p class="muted small">${escapeHtml(user.email)} —
        ${user.email_verified_at ? 'verified ✅' : 'not verified yet. Email alerts stay disabled until you verify.'}</p>
      ${user.is_bootstrap_admin ? '<p class="muted small">Bootstrap admin email is managed by ADMIN_EMAIL in the environment.</p>' : `
      <form method="POST" action="/account/email" class="form inline-form">
        <input type="hidden" name="_csrf" value="${csrf}">
        <label class="grow">Change email <input name="email" type="email" required></label>
        <button class="btn" type="submit">Change &amp; verify</button>
      </form>`}
      ${!user.email_verified_at ? `<form method="POST" action="/account/resend-verification" class="form">
        <input type="hidden" name="_csrf" value="${csrf}">
        <button class="btn" type="submit">Resend verification email</button>
      </form>` : ''}
    ` : `<p class="muted small">This admin account signs in with a username, not an email.
      Set ADMIN_EMAIL before first boot, or ask another admin to invite your email address,
      if you want email alerts on this account.</p>`}
  </section>

  <section class="card">
    <h2>Telegram alerts</h2>
    ${user.telegram_chat_id ? `
      <p class="muted small">Linked chat ${escapeHtml(maskDestination('telegram', user.telegram_chat_id))} ✅</p>
      <form method="POST" action="/account/telegram/unlink" data-confirm="Unlink Telegram and remove Telegram alert channels?">
        <input type="hidden" name="_csrf" value="${csrf}">
        <button class="btn danger" type="submit">Unlink Telegram</button>
      </form>
    ` : notifier.telegramEnabled ? `
      <p class="muted small">Generate a one-time code, then send <code>/link CODE</code> to the ChainWatch bot
      in a private chat. Codes expire in 10 minutes.</p>
      <form method="POST" action="/account/telegram/link-code" class="form">
        <input type="hidden" name="_csrf" value="${csrf}">
        <button class="btn primary" type="submit">Generate link code</button>
      </form>
    ` : '<p class="muted small">Telegram is not configured on this server.</p>'}
  </section>

  <section class="card">
    <h2>Password</h2>
    ${user.is_bootstrap_admin ? `<p class="muted small">Bootstrap admin password is managed by
      ADMIN_PASSWORD_HASH in the environment. To recover access, generate a new hash and restart
      once with ADMIN_FORCE_PASSWORD_RESET=true.</p>` : `
    <form method="POST" action="/account/password" class="form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <label>Current password <input name="current_password" type="password" autocomplete="current-password" required></label>
      <label>New password <input name="password" type="password" autocomplete="new-password" minlength="12" required></label>
      <label>Confirm new password <input name="password_confirm" type="password" autocomplete="new-password" minlength="12" required></label>
      <button class="btn primary" type="submit">Change password</button>
    </form>`}
  </section>

  <section class="card">
    <h2>Your data</h2>
    <p class="muted small">Export contains only your profile, wallets, alerts and balance history — never password or token material.</p>
    <p><a class="btn" href="/account/export">Download JSON export</a></p>
    ${user.is_bootstrap_admin ? '' : `
    <details>
      <summary>Delete account</summary>
      <form method="POST" action="/account/delete" class="form" data-confirm="Permanently delete your account and all wallets/alerts?">
        <input type="hidden" name="_csrf" value="${csrf}">
        <label>Confirm with your password
          <input name="password" type="password" autocomplete="current-password" required></label>
        <button class="btn danger" type="submit">Delete my account</button>
      </form>
    </details>`}
  </section>
</main>`);
  }

  function renderAdmin({ csrf, flash, user }) {
    const users = db.prepare(`
      SELECT u.*, COUNT(DISTINCT w.id) AS wallet_count
      FROM users u LEFT JOIN wallets w ON w.user_id = u.id
      GROUP BY u.id ORDER BY u.id
    `).all();
    const invites = db.prepare(`
      SELECT i.*, u.email AS created_by_email
      FROM invitations i LEFT JOIN users u ON u.id = i.created_by
      WHERE i.used_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > datetime('now')
      ORDER BY i.id DESC
    `).all();
    const userRows = users.map((u) => `<tr>
      <td>${escapeHtml(u.display_name || '')}<div class="muted small">${escapeHtml(u.email)}</div></td>
      <td>${escapeHtml(u.role)}${u.is_bootstrap_admin ? ' · bootstrap' : ''}<div class="muted small">${escapeHtml(u.status)}</div></td>
      <td>${u.wallet_count}</td>
      <td>${u.email_verified_at ? 'email ✅' : 'email —'}<div class="muted small">${u.telegram_chat_id ? 'telegram ✅' : 'telegram —'}</div></td>
      <td class="muted small">${escapeHtml(u.last_login_at || 'never')}</td>
      <td><div class="row-actions">
        ${u.id === user.id || u.is_bootstrap_admin ? '<span class="muted small">protected</span>' : `
        <form method="POST" action="/admin/users/${u.id}/status">
          <input type="hidden" name="_csrf" value="${csrf}">
          <input type="hidden" name="status" value="${u.status === 'active' ? 'disabled' : 'active'}">
          <button class="btn small" type="submit">${u.status === 'active' ? 'Disable' : 'Enable'}</button>
        </form>
        <form method="POST" action="/admin/users/${u.id}/role">
          <input type="hidden" name="_csrf" value="${csrf}">
          <input type="hidden" name="role" value="${u.role === 'admin' ? 'member' : 'admin'}">
          <button class="btn small" type="submit">${u.role === 'admin' ? 'Make member' : 'Make admin'}</button>
        </form>
        <form method="POST" action="/admin/users/${u.id}/reset-link">
          <input type="hidden" name="_csrf" value="${csrf}">
          <button class="btn small" type="submit">Reset link</button>
        </form>
        ${!u.email_verified_at && isEmail(u.email) ? `<form method="POST" action="/admin/users/${u.id}/verify-email">
          <input type="hidden" name="_csrf" value="${csrf}">
          <button class="btn small" type="submit">Mark email verified</button>
        </form>` : ''}
        <form method="POST" action="/admin/users/${u.id}/delete" data-confirm="Delete this user and all their wallets/alerts?">
          <input type="hidden" name="_csrf" value="${csrf}">
          <button class="btn small danger" type="submit">Delete</button>
        </form>`}
      </div></td>
    </tr>`).join('');
    const inviteRows = invites.map((i) => `<li class="alert-row">
      <span>${escapeHtml(i.email_norm || 'Anyone with the link')} · ${escapeHtml(i.role)} ·
        expires ${escapeHtml(i.expires_at)} UTC${i.email_sent_at ? ' · emailed' : ''}</span>
      <form method="POST" action="/admin/invites/${i.id}/revoke">
        <input type="hidden" name="_csrf" value="${csrf}">
        <button class="btn small danger" type="submit">Revoke</button>
      </form>
    </li>`).join('');
    return layout('Admin', `
${pageHeader(user, csrf, 'Administration')}
<main class="container">
  ${flashHtml(flash)}
  <section class="stats">
    <div class="card stat"><div class="stat-num">${users.length}/${config.maxUsers}</div><div class="muted">Users</div></div>
    <div class="card stat"><div class="stat-num">${invites.length}</div><div class="muted">Pending invites</div></div>
    <div class="card stat"><div class="stat-num">${escapeHtml(config.registrationMode.replace('_', ' '))}</div><div class="muted">Registration</div></div>
  </section>
  <section class="card">
    <h2>Invite a user</h2>
    ${config.registrationMode === 'closed'
      ? '<p class="muted small">Registration is closed (REGISTRATION_MODE=closed), so invitations are disabled.</p>'
      : `<form method="POST" action="/admin/invites" class="form inline-form">
      <input type="hidden" name="_csrf" value="${csrf}">
      <label class="grow">Email <span class="muted">(optional; binds the invite)</span>
        <input name="email" type="email" placeholder="person@example.com"></label>
      <label>Role
        <select name="role"><option value="member">Member</option><option value="admin">Admin</option></select>
      </label>
      <button class="btn primary" type="submit">Create invite</button>
    </form>
    <p class="muted small">Links expire in ${config.inviteExpiryDays} day(s) and work once.
    ${notifier.emailEnabled && config.appUrl
      ? 'Bound invites are emailed automatically.'
      : 'Copy the generated link and send it yourself (set APP_URL + email to send automatically).'}</p>`}
    ${invites.length ? `<ul class="alert-list">${inviteRows}</ul>` : '<p class="muted small">No pending invites.</p>'}
  </section>
  <section class="card">
    <h2>Users</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>User</th><th>Role</th><th>Wallets</th><th>Verified</th><th>Last login</th><th>Actions</th></tr></thead>
      <tbody>${userRows}</tbody>
    </table></div>
    <p class="muted small">Admins manage accounts and invites; they do not get access to other users' wallets or history.</p>
  </section>
</main>`);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        const type = String(req.headers['content-type'] || '');
        try {
          if (type.includes('application/json')) resolve(text ? JSON.parse(text) : {});
          else resolve(Object.fromEntries(new URLSearchParams(text)));
        } catch {
          reject(Object.assign(new Error('Malformed request body'), { statusCode: 400 }));
        }
      });
      req.on('error', reject);
    });
  }

  function clientIp(req) {
    if (config.trustProxy && req.headers['x-forwarded-for']) {
      return String(req.headers['x-forwarded-for']).split(',')[0].trim();
    }
    return req.socket.remoteAddress || 'unknown';
  }


  function anonymousCsrf(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    let token = cookies.cw_csrf;
    const headers = {};
    if (!token || token.length < 20) {
      token = createOpaqueToken(24);
      headers['set-cookie'] = anonymousCsrfCookie(token, { secure: config.cookieSecure });
    }
    return { token, headers };
  }

  function verifyAnonymousCsrf(req, body) {
    const cookies = parseCookies(req.headers.cookie);
    return timingSafeEqualText(cookies.cw_csrf, body && body._csrf);
  }

  function startSession(res, user, location = '/') {
    const token = createSession(db, user.id, config.sessionTtlDays);
    // Cap concurrent sessions per account; oldest are signed out first.
    db.prepare(`
      DELETE FROM sessions WHERE user_id = ? AND token_hash NOT IN (
        SELECT token_hash FROM sessions WHERE user_id = ?
        ORDER BY created_at DESC, rowid DESC LIMIT 10
      )
    `).run(user.id, user.id);
    securityHeaders(res);
    res.writeHead(303, {
      location,
      'set-cookie': sessionCookie(token, {
        secure: config.cookieSecure,
        maxAgeSeconds: config.sessionTtlDays * 86400,
      }),
    });
    res.end();
    return token;
  }

  async function sendVerificationEmail(user) {
    if (!notifier.emailEnabled || !config.appUrl || !isEmail(user.email)) return false;
    const token = createAuthToken(db, user.id, 'email_verification', 24 * 60 * 60 * 1000, user.email);
    await notifier.sendEmail(
      user.email,
      'Verify your ChainWatch email',
      `Hello ${user.display_name || ''},\n\nVerify this email address for ChainWatch alerts:\n`
      + `${absoluteUrl(`/verify-email?token=${encodeURIComponent(token)}`)}\n\n`
      + 'The link expires in 24 hours. If you did not create a ChainWatch account, ignore this email.',
    );
    return true;
  }

  async function sendPasswordResetEmail(user) {
    if (!notifier.emailEnabled || !config.appUrl || !isEmail(user.email) || !user.email_verified_at) {
      return false;
    }
    const token = createAuthToken(db, user.id, 'password_reset', 60 * 60 * 1000, user.email);
    await notifier.sendEmail(
      user.email,
      'Reset your ChainWatch password',
      `Hello ${user.display_name || ''},\n\nReset your ChainWatch password:\n`
      + `${absoluteUrl(`/reset-password?token=${encodeURIComponent(token)}`)}\n\n`
      + 'The link expires in 1 hour and can be used once. If you did not request it, ignore this email.',
    );
    return true;
  }

  async function handler(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const { pathname } = url;
    const cookies = parseCookies(req.headers.cookie);
    const sessionToken = cookies.cw_session;
    const session = getSession(db, sessionToken);

    try {
      // --- Public endpoints -------------------------------------------------
      if (pathname === '/healthz' && req.method === 'GET') {
        return sendJson(res, 200, { ok: true });
      }
      if (pathname === '/readyz' && req.method === 'GET') {
        db.prepare('SELECT 1').get();
        return sendJson(res, 200, { ok: true });
      }
      if (STATIC_FILES[pathname] && req.method === 'GET') {
        const [file, type] = STATIC_FILES[pathname];
        securityHeaders(res);
        res.writeHead(200, { 'content-type': type, 'cache-control': 'public, max-age=3600' });
        return res.end(fs.readFileSync(path.join(PUBLIC_DIR, file)));
      }
      if (pathname === '/telegram/webhook' && req.method === 'POST') {
        return await handleTelegramWebhook(req, res);
      }
      if (pathname === '/login' && req.method === 'GET') {
        if (session) return redirect(res, '/');
        const anon = anonymousCsrf(req, res);
        return sendHtml(res, 200, renderLogin(null, anon.token), anon.headers);
      }
      if (pathname === '/login' && req.method === 'POST') {
        return await handleLogin(req, res);
      }
      if (pathname === '/register' && req.method === 'GET') {
        if (session) return redirect(res, '/');
        const anon = anonymousCsrf(req, res);
        const inviteToken = url.searchParams.get('invite') || '';
        const invite = inviteToken ? getValidInvitation(db, inviteToken) : null;
        return sendHtml(res, 200, renderRegister({
          error: null, csrf: anon.token, inviteToken, invite,
        }), anon.headers);
      }
      if (pathname === '/register' && req.method === 'POST') {
        return await handleRegister(req, res);
      }
      if (pathname === '/forgot-password' && req.method === 'GET') {
        const anon = anonymousCsrf(req, res);
        return sendHtml(res, 200, renderForgot(null, anon.token), anon.headers);
      }
      if (pathname === '/forgot-password' && req.method === 'POST') {
        return await handleForgotPassword(req, res);
      }
      if (pathname === '/reset-password' && req.method === 'GET') {
        const anon = anonymousCsrf(req, res);
        const token = url.searchParams.get('token') || '';
        return sendHtml(res, 200, renderResetPassword({
          error: null, csrf: anon.token, token,
          valid: Boolean(peekAuthToken(db, token, 'password_reset')),
        }), anon.headers);
      }
      if (pathname === '/reset-password' && req.method === 'POST') {
        return await handleResetPassword(req, res);
      }
      if (pathname === '/verify-email' && req.method === 'GET') {
        const anon = anonymousCsrf(req, res);
        const token = url.searchParams.get('token') || '';
        return sendHtml(res, 200, renderVerifyEmail({
          error: null, csrf: anon.token, token,
          valid: Boolean(peekAuthToken(db, token, 'email_verification')),
        }), anon.headers);
      }
      if (pathname === '/verify-email' && req.method === 'POST') {
        return await handleVerifyEmail(req, res);
      }

      // --- Everything below requires authentication -------------------------
      if (!session) {
        if (pathname.startsWith('/api/')) return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        return redirect(res, '/login');
      }
      const user = getUserById(db, session.user_id);
      if (!user || user.status !== 'active') return redirect(res, '/login');
      const csrf = csrfToken(sessionToken, config.sessionSecret);

      if (req.method === 'POST') {
        const body = await readBody(req);
        if (!verifyCsrf(sessionToken, config.sessionSecret, body._csrf || req.headers['x-csrf-token'])) {
          return sendJson(res, 403, { ok: false, error: 'Invalid CSRF token' });
        }
        return await handlePost(req, res, pathname, body, sessionToken, user);
      }

      if (pathname === '/' && req.method === 'GET') {
        const flash = flashes.get(sessionToken) || null;
        flashes.delete(sessionToken);
        return sendHtml(res, 200, renderDashboard({ csrf, flash, user }));
      }
      if (pathname === '/account' && req.method === 'GET') {
        const flash = flashes.get(sessionToken) || null;
        flashes.delete(sessionToken);
        return sendHtml(res, 200, renderAccount({ csrf, flash, user }));
      }
      if (pathname === '/admin' && req.method === 'GET') {
        if (user.role !== 'admin') return sendJson(res, 404, { ok: false, error: 'Not found' });
        const flash = flashes.get(sessionToken) || null;
        flashes.delete(sessionToken);
        return sendHtml(res, 200, renderAdmin({ csrf, flash, user }));
      }
      if (pathname === '/account/export' && req.method === 'GET') {
        return sendExport(res, user);
      }
      if (pathname === '/api/wallets' && req.method === 'GET') {
        const wallets = db.prepare(
          `SELECT id, coin, address, label, token_symbol, token_contract, token_decimals,
                  last_balance_minor, last_price_usd,
                  last_checked_at, last_error, created_at FROM wallets
           WHERE user_id = ? ORDER BY id`,
        ).all(user.id).map((w) => ({
          ...w,
          symbol: assetMeta(w).symbol,
          network: assetMeta(w).network,
          balance: w.last_balance_minor === null
            ? null : formatMinor(w.last_balance_minor, assetMeta(w).decimals, assetMeta(w).decimals),
        }));
        return sendJson(res, 200, { ok: true, wallets });
      }
      const historyMatch = /^\/api\/wallets\/(\d+)\/history$/.exec(pathname);
      if (historyMatch && req.method === 'GET') {
        const walletId = validateId(historyMatch[1], 'wallet id');
        const owned = db.prepare('SELECT id FROM wallets WHERE id = ? AND user_id = ?')
          .get(walletId, user.id);
        if (!owned) return sendJson(res, 404, { ok: false, error: 'Not found' });
        const rows = db.prepare(
          `SELECT balance_minor, price_usd, taken_at FROM balance_snapshots
           WHERE wallet_id = ? ORDER BY taken_at DESC, id DESC LIMIT 500`,
        ).all(walletId);
        return sendJson(res, 200, { ok: true, history: rows });
      }

      return sendJson(res, 404, { ok: false, error: 'Not found' });
    } catch (err) {
      if (err instanceof ValidationError) {
        if (session) {
          flashes.set(sessionToken, { error: err.message });
          const back = pathname.startsWith('/account') ? '/account'
            : pathname.startsWith('/admin') ? '/admin' : '/';
          return redirect(res, back);
        }
        return sendJson(res, 400, { ok: false, error: err.message });
      }
      console.error(JSON.stringify({ level: 'error', msg: 'request failed', error: err.message, path: pathname }));
      return sendJson(res, err.statusCode || 500, { ok: false, error: 'Internal server error' });
    }
  }

  async function handleLogin(req, res) {
    const body = await readBody(req);
    const anon = anonymousCsrf(req, res);
    if (!verifyAnonymousCsrf(req, body)) {
      return sendHtml(res, 403, renderLogin('Your session expired. Please try again.', anon.token), anon.headers);
    }
    const identifier = String(body.identifier || body.username || body.email || '').trim().toLowerCase();
    if (!loginLimiter.allow(clientIp(req)) || !loginLimiter.allow(`id:${identifier}`)) {
      return sendHtml(res, 429, renderLogin('Too many sign-in attempts. Try again in a few minutes.', anon.token), anon.headers);
    }
    const user = authenticateUser(db, identifier, body.password);
    if (!user) {
      return sendHtml(res, 401, renderLogin('Invalid email/username or password.', anon.token), anon.headers);
    }
    audit(db, user.id, user.id, 'login');
    return startSession(res, user, '/');
  }

  async function handleRegister(req, res) {
    const body = await readBody(req);
    const anon = anonymousCsrf(req, res);
    const inviteToken = String(body.invite || '');
    const invite = inviteToken ? getValidInvitation(db, inviteToken) : null;
    const renderError = (message, status = 400) => sendHtml(res, status, renderRegister({
      error: message, csrf: anon.token, inviteToken, invite,
    }), anon.headers);
    if (!verifyAnonymousCsrf(req, body)) return renderError('Your session expired. Please try again.', 403);
    if (!registerLimiter.allow(clientIp(req))) {
      return renderError('Too many registration attempts. Try again later.', 429);
    }
    try {
      if (config.registrationMode === 'closed') {
        throw new ValidationError('Registration is closed on this ChainWatch instance');
      }
      if (config.registrationMode === 'invite_only' && !invite) {
        throw new ValidationError('This invitation link is invalid, expired, or already used');
      }
      if (String(body.password || '') !== String(body.password_confirm || '')) {
        throw new ValidationError('Passwords do not match');
      }
      validatePassword(body.password);
      let user;
      if (invite) {
        user = acceptInvitation(db, config, {
          token: inviteToken,
          email: body.email,
          password: body.password,
          displayName: body.display_name,
        });
      } else {
        user = withTransaction(db, () => {
          assertUserCapacity(db, config);
          return createUser(db, {
            email: body.email,
            password: body.password,
            displayName: body.display_name,
            role: 'member',
            emailVerified: false,
          });
        });
        audit(db, user.id, user.id, 'registered_open');
      }
      if (!user.email_verified_at) {
        try { await sendVerificationEmail(user); } catch (err) {
          console.error(JSON.stringify({ level: 'warn', msg: 'verification email failed', error: err.message }));
        }
      }
      return startSession(res, user, '/');
    } catch (err) {
      if (err instanceof ValidationError) return renderError(err.message);
      throw err;
    }
  }

  async function handleForgotPassword(req, res) {
    const body = await readBody(req);
    const anon = anonymousCsrf(req, res);
    if (!verifyAnonymousCsrf(req, body)) {
      return sendHtml(res, 403, renderForgot('Your session expired. Please try again.', anon.token), anon.headers);
    }
    const email = String(body.email || '').trim().toLowerCase();
    if (forgotLimiter.allow(clientIp(req)) && forgotLimiter.allow(`id:${email}`)) {
      const user = getUserByIdentifier(db, email);
      if (user && user.status === 'active' && !user.is_bootstrap_admin) {
        try { await sendPasswordResetEmail(user); } catch (err) {
          console.error(JSON.stringify({ level: 'warn', msg: 'reset email failed', error: err.message }));
        }
      }
    }
    // Generic response either way: no account enumeration.
    return sendHtml(res, 200, renderForgot(null, anon.token,
      'If that account can receive a reset link, one is on its way.'), anon.headers);
  }

  async function handleResetPassword(req, res) {
    const body = await readBody(req);
    const anon = anonymousCsrf(req, res);
    const token = String(body.token || '');
    const renderError = (message, status = 400) => sendHtml(res, status, renderResetPassword({
      error: message, csrf: anon.token, token,
      valid: Boolean(peekAuthToken(db, token, 'password_reset')),
    }), anon.headers);
    if (!verifyAnonymousCsrf(req, body)) return renderError('Your session expired. Please try again.', 403);
    try {
      if (String(body.password || '') !== String(body.password_confirm || '')) {
        throw new ValidationError('Passwords do not match');
      }
      validatePassword(body.password);
      const row = consumeAuthToken(db, token, 'password_reset');
      if (!row) throw new ValidationError('This reset link is invalid, expired, or already used');
      setUserPassword(db, row.user_id, body.password);
      db.prepare(`
        UPDATE auth_tokens SET used_at = datetime('now')
        WHERE user_id = ? AND used_at IS NULL
      `).run(row.user_id);
      audit(db, row.user_id, row.user_id, 'password_reset');
      return sendHtml(res, 200, renderLogin(null, anon.token,
        'Password reset. Sign in with your new password.'), anon.headers);
    } catch (err) {
      if (err instanceof ValidationError) return renderError(err.message);
      throw err;
    }
  }

  async function handleVerifyEmail(req, res) {
    const body = await readBody(req);
    const anon = anonymousCsrf(req, res);
    const token = String(body.token || '');
    if (!verifyAnonymousCsrf(req, body)) {
      return sendHtml(res, 403, renderVerifyEmail({
        error: 'Your session expired. Please try again.', csrf: anon.token, token, valid: true,
      }), anon.headers);
    }
    const row = consumeAuthToken(db, token, 'email_verification');
    if (!row) {
      return sendHtml(res, 400, renderVerifyEmail({
        error: 'This verification link is invalid, expired, or already used.',
        csrf: anon.token, token, valid: false,
      }), anon.headers);
    }
    db.prepare(`
      UPDATE users SET email_verified_at = datetime('now'), updated_at = datetime('now')
      WHERE id = ?
    `).run(row.user_id);
    audit(db, row.user_id, row.user_id, 'email_verified');
    return sendHtml(res, 200, renderVerifyEmail({
      error: null, csrf: anon.token, token, valid: false,
      success: 'Email verified. Email alerts are now available.',
    }), anon.headers);
  }

  function sendExport(res, user) {
    const wallets = db.prepare('SELECT * FROM wallets WHERE user_id = ? ORDER BY id').all(user.id);
    const data = {
      exported_at: new Date().toISOString(),
      account: {
        email: user.email,
        display_name: user.display_name,
        role: user.role,
        email_verified: Boolean(user.email_verified_at),
        telegram_linked: Boolean(user.telegram_chat_id),
        created_at: user.created_at,
      },
      wallets: wallets.map((w) => ({
        id: w.id,
        network: assetMeta(w).network,
        asset: assetMeta(w).symbol,
        coin: w.coin,
        token_contract: w.token_contract || null,
        address: w.address,
        label: w.label,
        last_balance_minor: w.last_balance_minor,
        last_price_usd: w.last_price_usd,
        last_checked_at: w.last_checked_at,
        created_at: w.created_at,
        alerts: db.prepare('SELECT * FROM alerts WHERE wallet_id = ? ORDER BY id').all(w.id)
          .map((a) => ({
            id: a.id,
            alert_type: a.alert_type,
            threshold_percent: a.threshold_percent,
            enabled: Boolean(a.enabled),
            created_at: a.created_at,
            channels: db.prepare(
              'SELECT channel, destination FROM notification_channels WHERE alert_id = ?',
            ).all(a.id),
          })),
        history: db.prepare(
          'SELECT balance_minor, price_usd, taken_at FROM balance_snapshots WHERE wallet_id = ? ORDER BY taken_at, id',
        ).all(w.id),
      })),
    };
    securityHeaders(res);
    res.writeHead(200, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-disposition': 'attachment; filename="chainwatch-export.json"',
    });
    return res.end(JSON.stringify(data, null, 2));
  }

  async function handleTelegramWebhook(req, res) {
    if (!config.telegramBotToken) return sendJson(res, 404, { ok: false });
    const presented = String(req.headers['x-telegram-bot-api-secret-token'] || '');
    if (!timingSafeEqualText(presented, config.telegramWebhookSecret)) {
      return sendJson(res, 401, { ok: false });
    }
    const body = await readBody(req);
    const message = body && body.message;
    const text = message && typeof message.text === 'string' ? message.text.trim() : '';
    const chat = message && message.chat;
    const chatId = chat && chat.id;
    const reply = async (msg) => {
      try { await notifier.sendTelegramText(chatId, msg); } catch (err) {
        console.error(JSON.stringify({ level: 'warn', msg: 'telegram reply failed', error: err.message }));
      }
    };
    if (chatId && ['/start', '/id', '/help'].includes(text)) {
      await reply('Welcome to ChainWatch.\n'
        + 'To receive alerts here, sign in to ChainWatch, open Account, generate a Telegram link code, '
        + 'then send it here as: /link CODE');
    } else if (chatId && /^\/link\s+\S+$/i.test(text)) {
      const isPrivate = chat.type === 'private'
        && message.from && String(message.from.id) === String(chatId);
      if (!isPrivate) {
        await reply('Telegram linking only works in a private chat with this bot.');
      } else if (!telegramLinkLimiter.allow(`tg:${chatId}`)) {
        await reply('Too many link attempts. Try again in a few minutes.');
      } else {
        const result = consumeTelegramLinkCode(db, text.split(/\s+/)[1], chatId);
        if (result && result.conflict) {
          await reply('This Telegram chat is already linked to another ChainWatch account. Unlink it there first.');
        } else if (result) {
          await reply('Telegram linked ✅ ChainWatch alerts can now be sent to this chat.');
        } else {
          await reply('That link code is invalid or expired. Generate a new one in ChainWatch Account settings.');
        }
      }
    }
    return sendJson(res, 200, { ok: true });
  }

  async function handlePost(req, res, pathname, body, sessionToken, user) {
    const flash = (value) => flashes.set(sessionToken, value);

    if (pathname === '/logout') {
      destroySession(db, sessionToken);
      securityHeaders(res);
      res.writeHead(303, {
        location: '/login',
        'set-cookie': sessionCookie('', { secure: config.cookieSecure, maxAgeSeconds: 0 }),
      });
      return res.end();
    }

    if (pathname === '/refresh') {
      if (!refreshLimiter.allow(`user:${user.id}`)) {
        flash({ error: 'Please wait a minute between manual checks.' });
        return redirect(res, '/');
      }
      const result = await watcher.checkAllWallets({ userId: user.id });
      await watcher.deliverOutbox(20, { userId: user.id });
      flash(result.skipped
        ? { success: 'A check is already running.' }
        : { success: `Checked ${result.checked} wallet(s)${result.failed ? `, ${result.failed} failed` : ''}.` });
      return redirect(res, '/');
    }

    if (pathname === '/wallets') {
      const [rawCoin, rawToken] = String(body.asset || body.coin || '').split(':');
      const coin = validateCoin(rawCoin);
      const token = rawToken ? findToken(coin, rawToken) : null;
      if (rawToken && !token) {
        throw new ValidationError(`That token is not supported on ${CHAINS[coin].network}`);
      }
      const address = validateAddress(coin, body.address);
      const symbol = token ? token.symbol : CHAINS[coin].symbol;
      const label = validateLabel(body.label, `${symbol} ${address.slice(0, 6)}…${address.slice(-4)}`);
      let walletId;
      try {
        walletId = withTransaction(db, () => {
          const { n } = db.prepare('SELECT COUNT(*) AS n FROM wallets WHERE user_id = ?').get(user.id);
          if (n >= config.maxWalletsPerUser) {
            throw new ValidationError(`Wallet limit reached (${config.maxWalletsPerUser} per account)`);
          }
          const info = db.prepare(
            `INSERT INTO wallets
               (user_id, coin, address, address_norm, label, token_symbol, token_contract, token_decimals)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          ).run(
            user.id, coin, address, normalizeAddress(coin, address), label,
            token ? token.symbol : '', token ? token.contract : '', token ? token.decimals : null,
          );
          return Number(info.lastInsertRowid);
        });
      } catch (err) {
        if (String(err.message).includes('UNIQUE')) {
          throw new ValidationError('That asset at that address is already being watched');
        }
        throw err;
      }
      // Best-effort first check so the dashboard shows a balance immediately.
      try {
        const wallet = db.prepare('SELECT * FROM wallets WHERE id = ? AND user_id = ?').get(walletId, user.id);
        const prices = await priceService.getPrices().catch(() => ({}));
        await watcher.checkWallet(wallet, prices);
      } catch { /* last_error is recorded by the watcher */ }
      flash({ success: 'Wallet added.' });
      return redirect(res, '/');
    }

    const walletDelete = /^\/wallets\/(\d+)\/delete$/.exec(pathname);
    if (walletDelete) {
      const id = validateId(walletDelete[1], 'wallet id');
      const info = db.prepare('DELETE FROM wallets WHERE id = ? AND user_id = ?').run(id, user.id);
      flash(info.changes ? { success: 'Wallet removed.' } : { error: 'Wallet not found.' });
      return redirect(res, '/');
    }

    const alertCreate = /^\/wallets\/(\d+)\/alerts$/.exec(pathname);
    if (alertCreate) {
      const walletId = validateId(alertCreate[1], 'wallet id');
      const wallet = db.prepare('SELECT * FROM wallets WHERE id = ? AND user_id = ?').get(walletId, user.id);
      if (!wallet) throw new ValidationError('Wallet not found');
      const alertType = validateAlertType(body.alert_type);
      const threshold = validateThreshold(body.threshold, alertType);
      const channels = [];
      const wantsEmail = body.use_email === '1' || String(body.email || '').trim();
      if (wantsEmail) {
        if (!notifier.emailEnabled) {
          throw new ValidationError('Email alerts are not configured on the server (RESEND_API_KEY + EMAIL_FROM)');
        }
        if (!user.email_verified_at || !isEmail(user.email)) {
          throw new ValidationError('Verify your account email in Account settings before using email alerts');
        }
        if (String(body.email || '').trim() && validateEmail(body.email) !== user.email) {
          throw new ValidationError('Email alerts can only go to your verified account email');
        }
        channels.push(['email', user.email]);
      }
      const wantsTelegram = body.use_telegram === '1' || String(body.telegram_id || '').trim();
      if (wantsTelegram) {
        if (!notifier.telegramEnabled) {
          throw new ValidationError('Telegram alerts are not configured on the server (TELEGRAM_BOT_TOKEN)');
        }
        if (!user.telegram_chat_id) {
          throw new ValidationError('Link Telegram in Account settings before using Telegram alerts');
        }
        if (String(body.telegram_id || '').trim()
          && validateTelegramId(body.telegram_id) !== user.telegram_chat_id) {
          throw new ValidationError('Telegram alerts can only go to your linked Telegram chat');
        }
        channels.push(['telegram', user.telegram_chat_id]);
      }
      if (!channels.length) {
        throw new ValidationError('Choose email, Telegram, or both (set them up in Account first)');
      }
      // Alert + channels in ONE transaction (the old UI submitted three
      // racing forms and usually lost the notification channels).
      withTransaction(db, () => {
        const { n } = db.prepare(`
          SELECT COUNT(*) AS n FROM alerts a
          JOIN wallets w ON w.id = a.wallet_id WHERE w.user_id = ?
        `).get(user.id);
        if (n >= config.maxAlertsPerUser) {
          throw new ValidationError(`Alert limit reached (${config.maxAlertsPerUser} per account)`);
        }
        const owned = db.prepare('SELECT id FROM wallets WHERE id = ? AND user_id = ?')
          .get(walletId, user.id);
        if (!owned) throw new ValidationError('Wallet not found');
        const info = db.prepare(
          `INSERT INTO alerts (wallet_id, alert_type, threshold_percent, baseline_minor)
           VALUES (?, ?, ?, ?)`,
        ).run(walletId, alertType, threshold, wallet.last_balance_minor);
        const insertChannel = db.prepare(
          'INSERT INTO notification_channels (alert_id, channel, destination) VALUES (?, ?, ?)',
        );
        for (const [channel, destination] of channels) {
          insertChannel.run(info.lastInsertRowid, channel, destination);
        }
      });
      flash({ success: 'Alert created.' });
      return redirect(res, '/');
    }

    const alertToggle = /^\/alerts\/(\d+)\/toggle$/.exec(pathname);
    if (alertToggle) {
      const id = validateId(alertToggle[1], 'alert id');
      db.prepare(`
        UPDATE alerts SET enabled = 1 - enabled
        WHERE id = ? AND wallet_id IN (SELECT id FROM wallets WHERE user_id = ?)
      `).run(id, user.id);
      flash({ success: 'Alert updated.' });
      return redirect(res, '/');
    }

    const alertDelete = /^\/alerts\/(\d+)\/delete$/.exec(pathname);
    if (alertDelete) {
      const id = validateId(alertDelete[1], 'alert id');
      db.prepare(`
        DELETE FROM alerts
        WHERE id = ? AND wallet_id IN (SELECT id FROM wallets WHERE user_id = ?)
      `).run(id, user.id);
      flash({ success: 'Alert deleted.' });
      return redirect(res, '/');
    }

    // --- Account ----------------------------------------------------------
    if (pathname === '/account/profile') {
      const displayName = validateDisplayName(body.display_name, user.display_name || '');
      db.prepare("UPDATE users SET display_name = ?, updated_at = datetime('now') WHERE id = ?")
        .run(displayName, user.id);
      flash({ success: 'Profile saved.' });
      return redirect(res, '/account');
    }

    if (pathname === '/account/email') {
      if (user.is_bootstrap_admin) {
        throw new ValidationError('Bootstrap admin email is managed by ADMIN_EMAIL in the environment');
      }
      const email = validateEmail(body.email);
      if (email === user.email) throw new ValidationError('That is already your email address');
      try {
        withTransaction(db, () => {
          db.prepare(`
            UPDATE users SET email = ?, email_norm = ?, email_verified_at = NULL,
              updated_at = datetime('now') WHERE id = ?
          `).run(email, email, user.id);
          // Old verified destination no longer applies.
          db.prepare(`
            DELETE FROM notification_channels
            WHERE channel = 'email' AND alert_id IN (
              SELECT a.id FROM alerts a JOIN wallets w ON w.id = a.wallet_id WHERE w.user_id = ?
            )
          `).run(user.id);
          db.prepare(`
            DELETE FROM notification_outbox
            WHERE user_id = ? AND channel = 'email' AND alert_event_id IS NOT NULL AND sent_at IS NULL
          `).run(user.id);
          db.prepare(`
            UPDATE auth_tokens SET used_at = datetime('now')
            WHERE user_id = ? AND used_at IS NULL
          `).run(user.id);
        });
      } catch (err) {
        if (String(err.message).includes('UNIQUE')) {
          throw new ValidationError('An account with that email already exists');
        }
        throw err;
      }
      audit(db, user.id, user.id, 'email_changed');
      let sent = false;
      try { sent = await sendVerificationEmail(getUserById(db, user.id)); } catch { sent = false; }
      flash({ success: sent
        ? 'Email changed. Check your inbox to verify the new address.'
        : 'Email changed, but the verification email could not be sent. Check APP_URL/email settings, then resend.' });
      return redirect(res, '/account');
    }

    if (pathname === '/account/resend-verification') {
      if (user.email_verified_at) throw new ValidationError('Your email is already verified');
      if (!notifier.emailEnabled || !config.appUrl) {
        throw new ValidationError('Email verification needs RESEND_API_KEY, EMAIL_FROM and APP_URL configured');
      }
      if (!forgotLimiter.allow(`verify:${user.id}`)) {
        throw new ValidationError('Please wait before requesting another verification email');
      }
      await sendVerificationEmail(user);
      flash({ success: 'Verification email sent.' });
      return redirect(res, '/account');
    }

    if (pathname === '/account/password') {
      if (user.is_bootstrap_admin) {
        throw new ValidationError('Bootstrap admin password is managed by ADMIN_PASSWORD_HASH in the environment');
      }
      if (!verifyPassword(String(body.current_password || ''), user.password_hash)) {
        throw new ValidationError('Current password is incorrect');
      }
      if (String(body.password || '') !== String(body.password_confirm || '')) {
        throw new ValidationError('Passwords do not match');
      }
      validatePassword(body.password);
      setUserPassword(db, user.id, body.password, { revokeSessions: false });
      destroyUserSessions(db, user.id, sessionToken);
      audit(db, user.id, user.id, 'password_changed');
      flash({ success: 'Password changed. Other sessions were signed out.' });
      return redirect(res, '/account');
    }

    if (pathname === '/account/telegram/link-code') {
      if (!notifier.telegramEnabled) throw new ValidationError('Telegram is not configured on this server');
      if (user.telegram_chat_id) throw new ValidationError('Telegram is already linked');
      const code = createTelegramLinkCode(db, user.id);
      flash({ success: `Send this to the ChainWatch bot within 10 minutes: /link ${code}` });
      return redirect(res, '/account');
    }

    if (pathname === '/account/telegram/unlink') {
      withTransaction(db, () => {
        db.prepare(`
          UPDATE users SET telegram_chat_id = NULL, telegram_verified_at = NULL,
            updated_at = datetime('now') WHERE id = ?
        `).run(user.id);
        db.prepare(`
          DELETE FROM notification_channels
          WHERE channel = 'telegram' AND alert_id IN (
            SELECT a.id FROM alerts a JOIN wallets w ON w.id = a.wallet_id WHERE w.user_id = ?
          )
        `).run(user.id);
        db.prepare(`
          DELETE FROM notification_outbox
          WHERE user_id = ? AND channel = 'telegram' AND alert_event_id IS NOT NULL AND sent_at IS NULL
        `).run(user.id);
      });
      audit(db, user.id, user.id, 'telegram_unlinked');
      flash({ success: 'Telegram unlinked and Telegram alert channels removed.' });
      return redirect(res, '/account');
    }

    if (pathname === '/account/delete') {
      if (user.is_bootstrap_admin) {
        throw new ValidationError('The bootstrap admin account cannot be deleted');
      }
      if (user.role === 'admin') {
        const { n } = db.prepare(
          "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active'",
        ).get();
        if (n <= 1) throw new ValidationError('You are the last active admin; promote another admin first');
      }
      if (!verifyPassword(String(body.password || ''), user.password_hash)) {
        throw new ValidationError('Password is incorrect');
      }
      audit(db, user.id, null, 'account_deleted', user.email);
      db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
      securityHeaders(res);
      res.writeHead(303, {
        location: '/login',
        'set-cookie': sessionCookie('', { secure: config.cookieSecure, maxAgeSeconds: 0 }),
      });
      return res.end();
    }

    // --- Admin --------------------------------------------------------------
    if (pathname.startsWith('/admin/')) {
      if (user.role !== 'admin') return sendJson(res, 404, { ok: false, error: 'Not found' });

      if (pathname === '/admin/invites') {
        if (config.registrationMode === 'closed') {
          throw new ValidationError('Registration is closed, so invitations are disabled');
        }
        const pending = db.prepare(`
          SELECT COUNT(*) AS n FROM invitations
          WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > datetime('now')
        `).get().n;
        if (pending >= 50) throw new ValidationError('Too many pending invitations; revoke some first');
        assertUserCapacity(db, config);
        const invite = createInvitation(db, config, {
          createdBy: user.id,
          email: String(body.email || '').trim() || null,
          role: String(body.role || 'member'),
        });
        const link = absoluteUrl(`/register?invite=${encodeURIComponent(invite.token)}`);
        let emailed = false;
        if (invite.email && notifier.emailEnabled && config.appUrl) {
          try {
            await notifier.sendEmail(
              invite.email,
              'You are invited to ChainWatch',
              `Hello,\n\nYou have been invited to ChainWatch. Create your account here:\n${link}\n\n`
              + `The link expires in ${config.inviteExpiryDays} day(s) and can be used once.`,
            );
            db.prepare("UPDATE invitations SET email_sent_at = datetime('now') WHERE id = ?").run(invite.id);
            emailed = true;
          } catch (err) {
            console.error(JSON.stringify({ level: 'warn', msg: 'invite email failed', error: err.message }));
          }
        }
        flash({
          success: emailed ? `Invitation emailed to ${invite.email}.` : 'Invitation created.',
          link,
        });
        return redirect(res, '/admin');
      }

      const inviteRevoke = /^\/admin\/invites\/(\d+)\/revoke$/.exec(pathname);
      if (inviteRevoke) {
        const id = validateId(inviteRevoke[1], 'invite id');
        db.prepare(`
          UPDATE invitations SET revoked_at = datetime('now')
          WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL
        `).run(id);
        audit(db, user.id, null, 'invitation_revoked', String(id));
        flash({ success: 'Invitation revoked.' });
        return redirect(res, '/admin');
      }

      const adminUserAction = /^\/admin\/users\/(\d+)\/(status|role|delete|reset-link|verify-email)$/.exec(pathname);
      if (adminUserAction) {
        const targetId = validateId(adminUserAction[1], 'user id');
        const action = adminUserAction[2];
        const target = getUserById(db, targetId);
        if (!target) throw new ValidationError('User not found');
        if (target.id === user.id) throw new ValidationError('You cannot perform this action on your own account');
        if (target.is_bootstrap_admin) throw new ValidationError('The bootstrap admin account is protected');
        const activeAdmins = db.prepare(
          "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active'",
        ).get().n;
        const removesAdmin = target.role === 'admin' && target.status === 'active' && activeAdmins <= 1;

        if (action === 'status') {
          const status = String(body.status || '');
          if (!['active', 'disabled'].includes(status)) throw new ValidationError('Invalid status');
          if (status === 'disabled' && removesAdmin) {
            throw new ValidationError('You cannot disable the last active admin');
          }
          db.prepare("UPDATE users SET status = ?, updated_at = datetime('now') WHERE id = ?")
            .run(status, target.id);
          if (status === 'disabled') {
            destroyUserSessions(db, target.id);
            db.prepare(`
              DELETE FROM notification_outbox
              WHERE user_id = ? AND alert_event_id IS NOT NULL AND sent_at IS NULL
            `).run(target.id);
          }
          audit(db, user.id, target.id, status === 'disabled' ? 'user_disabled' : 'user_enabled');
          flash({ success: `User ${status === 'disabled' ? 'disabled' : 'enabled'}.` });
          return redirect(res, '/admin');
        }
        if (action === 'role') {
          const role = String(body.role || '');
          if (!['admin', 'member'].includes(role)) throw new ValidationError('Invalid role');
          if (role === 'member' && removesAdmin) {
            throw new ValidationError('You cannot demote the last active admin');
          }
          db.prepare("UPDATE users SET role = ?, updated_at = datetime('now') WHERE id = ?")
            .run(role, target.id);
          if (role === 'member') destroyUserSessions(db, target.id);
          audit(db, user.id, target.id, 'user_role_changed', role);
          flash({ success: 'User role updated.' });
          return redirect(res, '/admin');
        }
        if (action === 'delete') {
          if (removesAdmin) throw new ValidationError('You cannot delete the last active admin');
          audit(db, user.id, null, 'user_deleted', target.email);
          db.prepare('DELETE FROM users WHERE id = ?').run(target.id);
          flash({ success: 'User deleted.' });
          return redirect(res, '/admin');
        }
        if (action === 'reset-link') {
          const token = createAuthToken(db, target.id, 'password_reset', 60 * 60 * 1000, target.email);
          destroyUserSessions(db, target.id);
          audit(db, user.id, target.id, 'admin_reset_link_created');
          flash({
            success: 'Password reset link created. The user was signed out everywhere.',
            link: absoluteUrl(`/reset-password?token=${encodeURIComponent(token)}`),
          });
          return redirect(res, '/admin');
        }
        if (action === 'verify-email') {
          if (!isEmail(target.email)) throw new ValidationError('That account does not use an email address');
          db.prepare(`
            UPDATE users SET email_verified_at = datetime('now'), updated_at = datetime('now')
            WHERE id = ?
          `).run(target.id);
          audit(db, user.id, target.id, 'admin_email_verified');
          flash({ success: 'Email marked verified.' });
          return redirect(res, '/admin');
        }
      }
      return sendJson(res, 404, { ok: false, error: 'Not found' });
    }

    return sendJson(res, 404, { ok: false, error: 'Not found' });
  }

  return handler;
}

module.exports = { createApp, createRateLimiter };
