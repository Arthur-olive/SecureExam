'use strict';
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const config = require('./config');
const { pool, query } = require('./db');
const { createApp } = require('./app');

async function main() {
  await query('SELECT 1'); // falha cedo se o banco estiver inacessível
  const app = createApp();
  const server = config.tls.enabled
    ? https.createServer({ cert: fs.readFileSync(config.tls.certFile), key: fs.readFileSync(config.tls.keyFile), minVersion: 'TLSv1.3' }, app) // somente TLS 1.3
    : http.createServer(app);
  if (!config.tls.enabled) console.warn('[servidor] HTTP sem TLS. Em produção, use TLS_CERT_FILE/TLS_KEY_FILE ou um proxy reverso com TLS 1.3.');

  const limpar = setInterval(() => query('DELETE FROM tokens_revogados WHERE expira_em < now()').catch(() => {}), 10 * 60_000);
  limpar.unref();

  server.listen(config.port, () => console.log(`[servidor] SecureExam em ${config.tls.enabled ? 'https' : 'http'}://localhost:${config.port} (${config.env}, assinatura=${config.signature.mode}, storage=${config.storage.driver})`));
  const parar = () => server.close(() => pool.end().then(() => process.exit(0)));
  process.on('SIGTERM', parar);
  process.on('SIGINT', parar);
}
main().catch((e) => { console.error(e); process.exit(1); });
