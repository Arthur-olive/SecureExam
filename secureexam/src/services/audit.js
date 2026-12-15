'use strict';
const net = require('node:net');
const { query } = require('../db');

/** Registra uma ação na trilha de auditoria (IP, user agent e horário) – LGPD, rastreabilidade. */
async function registrar(req, { userId = null, exameId = null, acao }) {
  const ip = net.isIP(req.ip || '') ? req.ip : null;
  const ua = (req.get?.('user-agent') || '').slice(0, 255) || null;
  await query(
    'INSERT INTO logs_acesso (id_usuario, id_exame, acao, endereco_ip, user_agent) VALUES ($1,$2,$3,$4,$5)',
    [userId, exameId, acao, ip, ua],
  );
}
module.exports = { registrar };
