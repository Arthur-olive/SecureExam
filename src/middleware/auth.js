'use strict';
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');
const config = require('../config');
const { query } = require('../db');
const audit = require('../services/audit');
const { HttpError, proibido, asyncRoute } = require('../utils/errors');

const COOKIE = 'se_token';

/** JWT assinado (HS256) com expiração de 30 min (configurável) e identificador único (jti) para revogação. */
function emitirToken(usuario) {
  const jti = crypto.randomUUID();
  const token = jwt.sign({ sub: usuario.id_usuario, papel: usuario.papel_rbac, jti }, config.jwtSecret, {
    algorithm: 'HS256',
    expiresIn: config.jwtExpiresMin * 60,
  });
  return { token, jti, exp: jwt.decode(token).exp };
}

function gravarCookie(res, token) {
  res.cookie(COOKIE, token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: config.secureCookies,
    path: '/',
    maxAge: config.jwtExpiresMin * 60 * 1000,
  });
}
const limparCookie = (res) => res.clearCookie(COOKIE, { httpOnly: true, sameSite: 'strict', secure: config.secureCookies, path: '/' });

const authenticate = asyncRoute(async (req, res, next) => {
  let token;
  let viaCookie = false;
  const h = req.headers.authorization;
  if (h && h.startsWith('Bearer ')) token = h.slice(7);
  else if (req.cookies && req.cookies[COOKIE]) { token = req.cookies[COOKIE]; viaCookie = true; }
  if (!token) throw new HttpError(401, 'NAO_AUTENTICADO', 'Entre na sua conta para continuar.');

  let payload;
  try { payload = jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] }); }
  catch { throw new HttpError(401, 'SESSAO_EXPIRADA', 'Sua sessão expirou. Entre novamente.'); }

  // Proteção CSRF para sessões por cookie: ações que alteram dados exigem cabeçalho customizado.
  if (viaCookie && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.get('x-requested-with') !== 'SecureExam') {
    throw new HttpError(403, 'CSRF', 'Requisição bloqueada por segurança.');
  }

  const rev = await query('SELECT 1 FROM tokens_revogados WHERE jti = $1', [payload.jti]);
  if (rev.rowCount) throw new HttpError(401, 'SESSAO_ENCERRADA', 'Sessão encerrada. Entre novamente.');

  // O papel vem SEMPRE do banco (não do token), então desativar/alterar um usuário vale na hora.
  const u = await query('SELECT id_usuario, email, papel_rbac, ativo, senha_alterada_em FROM usuarios WHERE id_usuario = $1', [payload.sub]);
  if (!u.rowCount || !u.rows[0].ativo) throw new HttpError(401, 'CONTA_INATIVA', 'Conta inativa.');

  if (payload.iat < Math.floor(new Date(u.rows[0].senha_alterada_em).getTime() / 1000)) {
    throw new HttpError(401, 'SESSAO_ENCERRADA', 'Sua senha foi alterada. Entre novamente.');
  }

  req.user = { id: u.rows[0].id_usuario, email: u.rows[0].email, papel: u.rows[0].papel_rbac, jti: payload.jti, exp: payload.exp };
  next();
});

/** RBAC: libera apenas os papéis informados; tentativas negadas entram na auditoria. */
const requireRole = (...papeis) => asyncRoute(async (req, res, next) => {
  if (!papeis.includes(req.user.papel)) {
    await audit.registrar(req, { userId: req.user.id, acao: 'ACESSO_NEGADO' });
    throw proibido();
  }
  next();
});

module.exports = { authenticate, requireRole, emitirToken, gravarCookie, limparCookie, COOKIE };
