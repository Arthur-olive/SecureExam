'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { pool } = require('../src/db');

(async () => {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'db', 'schema.sql'), 'utf8');
  await pool.query(sql);
  console.log('[db] esquema aplicado com sucesso.');
  await pool.end();
})().catch((e) => { console.error(e); process.exit(1); });
