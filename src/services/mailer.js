'use strict';
/**
 * Envio de e-mail (recuperação de senha). Sem SMTP configurado, apenas registra no console em
 * desenvolvimento. Em produção, integre um provedor (SMTP/SES) aqui – o token NUNCA é logado em produção.
 */
const config = require('../config');
const outbox = [];

async function enviar({ para, assunto, texto }) {
  outbox.push({ para, assunto, texto, em: new Date() });
  if (outbox.length > 50) outbox.shift();
  if (config.isProd) console.warn('[mailer] provedor de e-mail não configurado; mensagem não enviada.');
  else console.log(`[mailer:dev] para=${para} | ${assunto}\n${texto}`);
}
module.exports = { enviar, outbox };
