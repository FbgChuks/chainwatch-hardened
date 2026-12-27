# ChainWatch (hardened)

Multi-chain wallet balance watcher for 15 networks — Bitcoin, Ethereum,
BNB Chain, Polygon, Arbitrum, Base, Optimism, Avalanche, Linea, Solana,
Tron, XRP Ledger, Stellar, Litecoin and Dogecoin — with
email (Resend) and Telegram alerts. Watch-only: it stores public addresses,
never keys or seed phrases.

This is a hardened rewrite of the original prototype. It is a **multi-user,
invite-only by default** app designed to run as **one instance** with a
persistent SQLite database — right for a personal deployment or a small
trusted group. See `WHAT_CHANGED.md` for the full list of security and
correctness fixes, and "Scaling beyond this" below for what a public SaaS
launch would still need.

- **Chain registry** (`src/chains.js`): each network declares its symbol,
  decimals, address format, provider family and price source. Adding an EVM
  network is one registry entry; a new chain family is one adapter in
  `src/providers.js`.
- **Curated stablecoin balances** (`src/tokens.js`): USDT, USDC and DAI on the
  EVM networks, USDC/USDT on Solana, USDT on Tron — 23 token/network pairs
  with pinned contract addresses, each with its own balance, history, USD
  value and alerts. Arbitrary contract addresses are deliberately not
  accepted yet, because scam tokens copy real symbols.
- **Zero runtime dependencies.** Node.js built-ins only (`node:http`,
  `node:sqlite`, `node:crypto`, global `fetch`). Nothing to `npm install`,
  no `node_modules` supply chain. Requires Node **>= 22.5** (24 recommended).
- **Multi-user accounts**: invite-only registration (or open/closed via
  `REGISTRATION_MODE`), email verification, password reset, per-user
  ownership on every wallet/alert/history row, quotas, admin invite/user
  management, account export and deletion, and an audit log.
- **Verified alert recipients**: alerts can only go to the account's verified
  email or its linked Telegram chat (one-time `/link CODE` in a private chat),
  so nobody can point alerts at someone else.
- Authenticated dashboard, CSRF protection (including signed-out forms),
  rate limiting, security headers.
- Balances handled as `BigInt` minor units — no float corruption.
- Alerts compare against a baseline (slow drains accumulate), with cooldowns
  and a transactional notification outbox (retries, no duplicates, no losses).

## Quick start (local)

```bash
cp .env.example .env
# 1. Session secret:
openssl rand -hex 32          # -> SESSION_SECRET
# 2. Bootstrap admin: set ADMIN_EMAIL, then generate its password hash
#    (reads from stdin, min 12 chars):
npm run hash-password         # -> ADMIN_PASSWORD_HASH
# 3. For local use set NODE_ENV=development and DATABASE_PATH=./data/chainwatch.db

set -a; source .env; set +a
npm start
# open http://localhost:3000 and sign in
```

Run the tests (no network, no install step):

```bash
npm test
```

## Deploy with Docker

```bash
cp .env.example .env   # fill in real secrets; keep NODE_ENV=production
docker compose up -d --build
```

The compose file runs the container read-only, as a non-root user, with all
capabilities dropped, and stores the database on a named volume (`/data`).
Put it behind HTTPS (your host's load balancer, Caddy, nginx, Cloudflare
Tunnel, …). If a trusted proxy terminates TLS in front of the app, set
`TRUST_PROXY=true` so rate limiting sees real client IPs. Session cookies are
`Secure` automatically in production, so the app must be served over HTTPS.

Suitable hosts: Fly.io, Render, Railway, a small VPS — anything that gives
you a persistent volume. **Do not** deploy to an ephemeral filesystem without
a volume, or the database (wallets, alerts, sessions) disappears on restart.
Run exactly one instance: the scheduler, rate limiter and SQLite file assume it.

## Telegram setup

1. Create a bot with [@BotFather](https://t.me/BotFather), put the token in
   `TELEGRAM_BOT_TOKEN`, and generate `TELEGRAM_WEBHOOK_SECRET`
   (`openssl rand -hex 24`).
2. Register the webhook (the secret header is verified on every request):

```bash
curl "https://api.telegram.org/bot<TOKEN>/setWebhook" \
  -d "url=https://chainwatch.example.com/telegram/webhook" \
  -d "secret_token=<TELEGRAM_WEBHOOK_SECRET>"
```

3. Each user links their own chat: sign in, open **Account**, generate a
   Telegram link code, and send `/link CODE` to the bot in a private chat.
   Alerts can then be sent to that linked chat.

## Email setup

Email uses [Resend](https://resend.com) instead of a Gmail app password:
verify your domain there (SPF/DKIM), then set `RESEND_API_KEY` and
`EMAIL_FROM`. Without these, email alerts are disabled and the UI says so.

## Configuration

See `.env.example` for every variable. The app fails fast at startup if
`SESSION_SECRET` (< 32 chars) or `ADMIN_PASSWORD_HASH` is missing, or if
Telegram/Resend settings are half-configured — a half-configured production
process should not start.

## Operations

- **Health:** `GET /healthz` (liveness), `GET /readyz` (database reachable).
- **Logs:** structured JSON on stdout. Destinations and secrets are not logged.
- **Backups:** back up the SQLite file. With WAL mode, use
  `sqlite3 /data/chainwatch.db ".backup /backups/chainwatch-$(date +%F).db"`
  on a schedule, copy it off the host, and test a restore once.
- **Upgrades:** back up the database first, then `git pull`,
  `docker compose up -d --build`. Migrations run idempotently at boot.
  Upgrading from v2.x assigns existing wallets to the bootstrap admin,
  invalidates old sessions, and removes unverified legacy alert destinations
  (re-add them after verifying email / linking Telegram). Downgrading after
  the multi-user migration is not supported.
- **Monitoring:** alert on `/healthz` from an external uptime checker, and
  watch the logs for repeated `wallet check failed` / `notification delivery
  failed`. A watcher that silently stops watching is the worst failure mode.

## Migrating from the old prototype

Do not copy the old `wallets.db` or `.env` across. The old zip contained both,
so treat every credential in it as compromised: **rotate the Telegram bot
token, email app password, and explorer API keys**, then re-add your wallets
and alerts in the new UI (a few minutes of clicking for a clean slate).

## Accounts and administration

- The **bootstrap admin** is created on first boot from `ADMIN_EMAIL`
  (preferred) or `ADMIN_USERNAME`, plus `ADMIN_PASSWORD_HASH`. After that,
  changing those env vars does not rename the account or reset its password.
  Break-glass recovery: generate a new hash, restart once with
  `ADMIN_FORCE_PASSWORD_RESET=true`, then remove that flag.
- Registration defaults to **invite-only**. Admins create single-use invite
  links (optionally bound to an email and emailed automatically when
  `APP_URL` + Resend are configured) under **Admin**. `REGISTRATION_MODE=open`
  allows public signup with email verification; `closed` disables signup and
  invitations.
- Admins manage accounts and invites, but do **not** get access to other
  users' wallets, history, or exports. The bootstrap admin and the last
  active admin cannot be disabled, demoted, or deleted.
- Quotas (`MAX_USERS`, `MAX_WALLETS_PER_USER`, `MAX_ALERTS_PER_USER`,
  `MAX_NOTIFICATIONS_PER_USER_PER_DAY`) bound provider and notification abuse.
  Identical assets watched by several users share one provider call per run.

## Scaling beyond this

Invite-only/small-group use fits SQLite + one instance. Before a public SaaS
launch you would still need: Postgres + a job queue with separate web/worker
processes, CAPTCHA and stronger signup abuse controls, billing/plan quotas,
arbitrary/custom token contracts, transaction-level detection via an
indexer/webhook provider instead of balance polling, a privacy policy and
terms, support processes, and multi-instance rate limiting/scheduling.
