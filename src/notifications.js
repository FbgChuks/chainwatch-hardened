'use strict';

function escapeHtml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

async function fetchWithTimeout(url, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Delivery only. Messages are queued in the outbox first (see watcher.js) so
 * a provider outage retries instead of losing the alert.
 * Email goes through Resend's HTTPS API rather than a Gmail app password:
 * better deliverability (SPF/DKIM on your domain) and no SMTP credential
 * sitting in the app. Telegram messages are plain text (no parse_mode), so a
 * wallet label can never break or spoof message formatting.
 */
function createNotifier(config) {
  return {
    emailEnabled: Boolean(config.resendApiKey),
    telegramEnabled: Boolean(config.telegramBotToken),

    async send(channel, destination, subject, body) {
      if (channel === 'telegram') {
        if (!config.telegramBotToken) throw new Error('Telegram is not configured');
        const res = await fetchWithTimeout(
          `https://api.telegram.org/bot${config.telegramBotToken}/sendMessage`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ chat_id: destination, text: body, disable_web_page_preview: true }),
          },
        );
        const data = await res.json().catch(() => ({}));
        if (!res.ok || data.ok !== true) {
          throw new Error(`Telegram send failed: ${data.description || `HTTP ${res.status}`}`);
        }
        return;
      }
      if (channel === 'email') {
        if (!config.resendApiKey) throw new Error('Email is not configured');
        const res = await fetchWithTimeout('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${config.resendApiKey}`,
          },
          body: JSON.stringify({
            from: config.emailFrom,
            to: [destination],
            subject: subject || 'ChainWatch alert',
            text: body,
            html: `<pre style="font-family:ui-monospace,monospace;white-space:pre-wrap">${escapeHtml(body)}</pre>`,
          }),
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(`Email send failed: ${data.message || `HTTP ${res.status}`}`);
        }
        return;
      }
      throw new Error(`Unknown notification channel: ${channel}`);
    },

    async sendEmail(destination, subject, body) {
      return this.send('email', destination, subject, body);
    },

    async sendTelegramText(chatId, text) {
      return this.send('telegram', String(chatId), null, text);
    },
  };
}

module.exports = { createNotifier, escapeHtml };
