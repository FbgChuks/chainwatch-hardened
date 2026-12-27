'use strict';

const http = require('node:http');
const { loadConfig } = require('./config');
const { openDatabase } = require('./db');
const { createProviders, createPriceService } = require('./providers');
const { createNotifier } = require('./notifications');
const { createWatcher } = require('./watcher');
const { createApp } = require('./app');

function buildServer(config, db) {
  const providers = createProviders(config);
  const priceService = createPriceService(config);
  const notifier = createNotifier(config);
  const watcher = createWatcher({ db, config, providers, priceService, notifier });
  const handler = createApp({ db, config, watcher, notifier, priceService });
  const server = http.createServer(handler);
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  return { server, watcher, notifier };
}

function main() {
  const config = loadConfig();
  const db = openDatabase(config.databasePath);
  const { server, watcher } = buildServer(config, db);

  const checkTimer = setInterval(async () => {
    try {
      await watcher.checkAllWallets();
      await watcher.deliverOutbox();
    } catch (err) {
      console.error(JSON.stringify({ level: 'error', msg: 'scheduled check failed', error: err.message }));
    }
  }, config.checkIntervalSeconds * 1000);
  checkTimer.unref();

  const outboxTimer = setInterval(() => {
    watcher.deliverOutbox().catch((err) =>
      console.error(JSON.stringify({ level: 'error', msg: 'outbox delivery failed', error: err.message })));
  }, 30000);
  outboxTimer.unref();

  server.listen(config.port, config.host, () => {
    console.log(JSON.stringify({
      level: 'info', msg: 'chainwatch listening', host: config.host, port: config.port, env: config.nodeEnv,
    }));
    // Initial check shortly after boot so balances are fresh.
    setTimeout(() => {
      watcher.checkAllWallets()
        .then(() => watcher.deliverOutbox())
        .catch((err) => console.error(JSON.stringify({ level: 'error', msg: 'initial check failed', error: err.message })));
    }, 2000).unref();
  });

  let shuttingDown = false;
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      if (shuttingDown) return;
      shuttingDown = true;
      console.log(JSON.stringify({ level: 'info', msg: 'shutting down', signal }));
      clearInterval(checkTimer);
      clearInterval(outboxTimer);
      server.close(() => {
        db.close();
        process.exit(0);
      });
      setTimeout(() => process.exit(1), 10000).unref();
    });
  }
}

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(`Failed to start: ${err.message}`);
    process.exit(1);
  }
}

module.exports = { buildServer };
