'use strict';
/** Executado no build da Vercel: cria as tabelas e carrega os dados de demonstração (idempotente). */
const { execFileSync } = require('node:child_process');

if (process.env.DEMO_MODE !== 'true' || !process.env.DATABASE_URL) {
  console.log('[preparar-demo] ignorado (precisa de DEMO_MODE=true e DATABASE_URL).');
  process.exit(0);
}
const rodar = (f) => execFileSync(process.execPath, [`scripts/${f}`], { stdio: 'inherit', env: process.env });
rodar('db-init.js');
rodar('seed.js');
console.log('[preparar-demo] banco pronto.');
