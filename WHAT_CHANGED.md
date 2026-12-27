# What changed in the hardened rewrite

Every finding from the code review, and what was done about it.

## Security

| Finding in the prototype | Fix |
| --- | --- |
| No authentication; anyone could view/add/remove wallets and read notification emails/Telegram IDs via `/api/debug` | Single-admin login (scrypt-hashed password). Every page and API requires a session. `/api/debug` and `/api/test-alert` are deleted, not just hidden. |
| Hardcoded session secret; `.env` + `wallets.db` shipped in the zip | Secrets come from the environment and are validated at startup (fail fast). `.gitignore`/`.dockerignore` exclude `.env`, databases and `node_modules`. README tells you to rotate the old credentials. |
| Session cookie flags unset, in-memory session store | Opaque random session tokens, only their SHA-256 hash stored in SQLite; cookie is `HttpOnly`, `SameSite=Lax`, `Secure` in production; 7-day expiry; logout destroys the session server-side. |
| No CSRF protection on POST forms | Per-session HMAC CSRF token required on every POST. |
| Stored XSS via wallet label in inline `onclick`; unescaped label in email HTML and Telegram Markdown | No inline scripts/handlers at all (CSP `script-src 'self'`), all output HTML-escaped, email body escaped, Telegram sent as plain text without `parse_mode`. A test proves a hostile label renders escaped. |
| Telegram webhook accepted forged updates | Verifies Telegram's `X-Telegram-Bot-Api-Secret-Token` header with a timing-safe compare. |
| No input validation; addresses interpolated into provider URLs | Allowlisted coins, per-chain address formats, label/threshold/email/Telegram validation, `encodeURIComponent` on every address in a URL, normalized addresses so case variants cannot duplicate a wallet. |
| Anyone could add arbitrary recipients and spam them | Only the authenticated admin can create alerts; alert + channels are created atomically. (Recipient verification is listed in the multi-user roadmap.) |
| Homepage load hammered provider APIs; unauthenticated `/api/refresh` | Page loads read cached balances from the database and write nothing. Manual refresh is authenticated, CSRF-protected and rate-limited. Prices are cached (60s default) with stale-on-error fallback. |
| No security headers, raw error messages to clients, personal data in logs | CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS in production; generic client errors; structured JSON logs without destinations/secrets; destinations masked in the UI. |
| 237 direct dependencies incl. unused `pg`, `cron`, `nodemon` | **Zero runtime dependencies** — Node built-ins only. |
| Gmail app password for email | Resend HTTPS API with domain SPF/DKIM; disabled cleanly when unconfigured. |

## Correctness

| Bug in the prototype | Fix |
| --- | --- |
| Alert + email + Telegram submitted as three racing forms; channels usually lost | One form, one endpoint, one database transaction. Covered by a test. |
| `ON DELETE CASCADE` silently did nothing (foreign keys off) | `PRAGMA foreign_keys = ON`, WAL mode, busy timeout. Cascade covered by a test. |
| GET `/` saved history and could send alerts on every view | Reads are side-effect free; snapshots are written by the checker only, on change or hourly. |
| Alerts compared the last two snapshots, so slow drains never fired and duplicates were common | Alerts compare against a baseline (set at creation, reset when the alert fires), with a configurable cooldown. |
| Notifications could be lost or duplicated on crash/failure | Transactional outbox: event + messages commit together, delivery retries with exponential backoff, sent rows are never resent. |
| `parseInt(wei) / 1e18` and SQLite `REAL` corrupted balances | `BigInt` minor units end to end (satoshis/wei/drops/stroops), stored as text. |
| Etherscan/BscScan HTTP-200 error strings became `NaN` balances; dead XRP fallbacks | EVM/XRP balances via JSON-RPC with strict response-shape validation; every provider validates before trusting. |
| Cron runs could overlap; unbounded `Promise.all` against providers | Overlap guard, bounded concurrency (4), per-provider timeouts. |
| History grew unbounded, no indexes | Indexes on `(wallet_id, taken_at)`, configurable retention pruning. |
| Removing a missing wallet reported success; alerts for missing wallets; duplicate wallets via case | Existence checks, honest flash messages, uniqueness on the normalized address. |
| Hardcoded "Transactions: 0", history fetched but never shown, no alert management, no mobile layout | Dashboard shows cached balances, USD totals, last-check status/errors, recent history, and pause/resume/delete for alerts; responsive CSS, viewport/meta/lang, labelled forms. |
| Views/static paths relative to the working directory | Paths resolved from the module location; only two allowlisted static files are served. |
| No tests, README, env example, health check, graceful shutdown | `node --test` suite (auth, CSRF, XSS, cascade, webhook, outbox, alert math, config), README, `.env.example`, `/healthz` + `/readyz`, SIGTERM handling, Dockerfile, compose file, CI workflow. |

## Deliberate scope decisions

- **Single-admin, single-instance.** This is the hardened personal-tool
  version. Multi-user accounts, Postgres, and a job queue are the documented
  next step (see README roadmap), not half-built here.
- **SQLite stays**, but on a persistent volume with WAL and backups. It is
  the right size for one admin; it is not the database for a SaaS.
- **Balance polling stays** (5-minute default). Transaction-level detection
  via an indexer/webhook provider is more instant and is on the roadmap.

## v2.1 — more chains/networks

- Refactored the five hardcoded coins into a chain registry (`src/chains.js`)
  with one provider adapter per chain family. Existing databases keep
  working: the original keys (BTC, ETH, BNB, XRP, XLM) are unchanged.
- Added Polygon (POL), Arbitrum, Base, Optimism, Avalanche (AVAX) and Linea
  via the generic EVM adapter; Solana and Tron via new adapters; Litecoin and
  Dogecoin via BlockCypher. 15 networks total, native balances only.
- ETH on Base/Arbitrum/Optimism/Linea is tracked separately from ETH on
  Ethereum, and alert messages name the network so they cannot be confused.
- Prices dedupe shared CoinGecko ids (one ETH price for five networks).
- Every RPC endpoint is overridable via `*_RPC_URL` env vars; TronGrid key
  supported via `TRONGRID_API_KEY`.

## v2.2 — major stablecoin token balances

- Curated token registry (`src/tokens.js`): USDT/USDC/DAI across Ethereum,
  BNB Chain, Polygon, Arbitrum, Base, Optimism and Avalanche; USDC/USDT on
  Solana; USDT on Tron. 23 token/network pairs, contracts pinned and
  verified on-chain (symbol + decimals). No arbitrary contract addresses yet,
  so fake-symbol scam tokens cannot be added by mistake.
- Token balance adapters: ERC-20/BEP-20 `balanceOf` via `eth_call`, SPL via
  `getTokenAccountsByOwner` (summed across token accounts), TRC-20 via
  TronGrid constant call. All amounts are BigInt minor units with the
  token's own decimals (6 for USDT/USDC on most networks, 18 on BNB Chain).
- Wallet model: a wallet row is now an asset at an address. The same address
  can be watched for its native coin and each token separately, each with
  its own history, baseline alerts and USD value. Existing databases are
  migrated in place (table rebuild preserving ids, alerts and history).
- Dashboard asset picker groups native coins and stablecoins by network;
  alert messages name the asset and network (e.g. "USDT on Tron").

## v3.0 — multi-user accounts (invite-only by default)

- Users, invitations, auth tokens, Telegram link codes, sessions tied to
  `user_id`, and an audit log. Bootstrap admin is created once from
  `ADMIN_EMAIL`/`ADMIN_USERNAME` + `ADMIN_PASSWORD_HASH`; env changes after
  first boot do not rename/reset it. Explicit break-glass reset via
  `ADMIN_FORCE_PASSWORD_RESET=true` for one restart.
- Registration modes: `invite_only` (default), `open` (requires email +
  APP_URL), `closed` (also disables invites). Single-use hashed invite,
  verification, and reset tokens; token links confirm on POST so mail
  scanners cannot consume them; signed-out forms have CSRF protection.
- Ownership everywhere: dashboard, API, history, wallet/alert mutations,
  manual refresh, and export are scoped to the signed-in user. Foreign and
  nonexistent IDs are indistinguishable. Admins manage accounts/invites but
  cannot view other users' wallets.
- Verified recipients only: email alerts go to the verified account email;
  Telegram alerts go to the chat linked with a one-time private-chat
  `/link CODE`. Arbitrary destinations are rejected. Unverified legacy
  v2.x destinations are removed on upgrade.
- Quotas for users/wallets/alerts/daily notifications, per-user refresh
  limiting, fair outbox delivery, send-time destination revalidation, and
  provider-call deduplication when several users watch the same asset.
- Account settings: profile, email change + re-verification, password change
  (other sessions revoked), Telegram link/unlink, JSON export, and account
  deletion. Admin: invites, disable/enable, role changes, reset links,
  email verification override, and user deletion — with self, bootstrap,
  and last-admin protections.
- Migration from v2.x preserves wallet/alert/history ids, assigns wallets to
  the bootstrap admin, and invalidates legacy sessions. Back up before
  upgrading; downgrading afterwards is unsupported.
