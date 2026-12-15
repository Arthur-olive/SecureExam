'use strict';
const crypto = require('node:crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const config = require('../config');
const { query, tx } = require('../db');
const aes = require('../crypto/aes');
const cpfUtil = require('../utils/cpf');
const audit = require('../services/audit');
const mailer = require('../services/mailer');
const { HttpError, asyncRoute } = require('../utils/errors');
const { authenticate, emitirToken, gravarCookie, limparCookie } = require('../middleware/auth');

const router = express.Router();
const DUMMY_HASH = bcrypt.hashSync('senha-inexistente', config.bcryptCost); // iguala o tempo de resposta p/ e-mails inexistentes

const limite = (max, janelaMin) => rateLimit({
  windowMs: janelaMin * 60_000, max, standardHeaders: true, legacyHeaders: false,
  skip: () => config.env === 'test',
  handler: (req, res) => res.status(429).json({ codigo: 'MUITAS_TENTATIVAS', mensagem: 'Muitas tentativas. Aguarde alguns minutos.' }),
});

const email = z.string().trim().toLowerCase().email('E-mail inválido').max(254);
const senhaForte = z.string()
  .min(10, 'Use ao menos 10 caracteres')
  .refine((s) => Buffer.byteLength(s) <= 72, 'Use no máximo 72 caracteres')
  .refine((s) => /[A-Za-z]/.test(s) && /\d/.test(s), 'Misture letras e números');

async function perfil(u) {
  const base = { id: u.id_usuario, email: u.email, papel: u.papel_rbac };
  if (u.papel_rbac === 'PACIENTE') {
    const r = await query('SELECT id_paciente, nome_cifrado FROM pacientes WHERE id_usuario = $1', [u.id_usuario]);
    if (r.rowCount) return { ...base, nome: aes.open(r.rows[0].nome_cifrado, `pacientes:nome:${r.rows[0].id_paciente}`) };
  } else if (u.papel_rbac === 'MEDICO') {
    const r = await query('SELECT nome_completo, crm_uf, especialidade FROM profissionais_saude WHERE id_usuario = $1', [u.id_usuario]);
    if (r.rowCount) return { ...base, nome: r.rows[0].nome_completo, crm: r.rows[0].crm_uf, especialidade: r.rows[0].especialidade };
  }
  return { ...base, nome: 'Administrador' };
}

router.post('/login', limite(10, 15), asyncRoute(async (req, res) => {
  const { email: mail, senha } = z.object({ email, senha: z.string().min(1).max(200) }).parse(req.body);
  const r = await query('SELECT * FROM usuarios WHERE email = $1', [mail]);
  const u = r.rows[0];
  const confere = await bcrypt.compare(senha, u ? u.senha_hash : DUMMY_HASH);
  if (!u || !confere || !u.ativo) {
    await audit.registrar(req, { userId: u ? u.id_usuario : null, acao: 'LOGIN_FALHA' });
    throw new HttpError(401, 'CREDENCIAIS_INVALIDAS', 'E-mail ou senha incorretos.');
  }
  const { token, exp } = emitirToken(u);
  gravarCookie(res, token);
  await audit.registrar(req, { userId: u.id_usuario, acao: 'LOGIN' });
  res.json({ usuario: await perfil(u), expiraEm: new Date(exp * 1000).toISOString() });
}));

router.post('/logout', authenticate, asyncRoute(async (req, res) => {
  await query('INSERT INTO tokens_revogados (jti, expira_em) VALUES ($1, to_timestamp($2)) ON CONFLICT DO NOTHING', [req.user.jti, req.user.exp]);
  await audit.registrar(req, { userId: req.user.id, acao: 'LOGOUT' });
  limparCookie(res);
  res.status(204).end();
}));

router.get('/me', authenticate, asyncRoute(async (req, res) => {
  const u = (await query('SELECT * FROM usuarios WHERE id_usuario = $1', [req.user.id])).rows[0];
  res.json({ usuario: await perfil(u), expiraEm: new Date(req.user.exp * 1000).toISOString() });
}));

// Cadastro de paciente (RF01). Profissionais e administradores são criados por um administrador.
router.post('/registro', limite(10, 60), asyncRoute(async (req, res) => {
  const d = z.object({
    nome: z.string().trim().min(3).max(200),
    cpf: z.string().refine(cpfUtil.valido, 'CPF inválido'),
    email,
    senha: senhaForte,
    dataNascimento: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use AAAA-MM-DD').optional(),
    telefone: z.string().trim().max(20).optional(),
  }).parse(req.body);

  const cpf = cpfUtil.digitos(d.cpf);
  const senhaHash = await bcrypt.hash(d.senha, config.bcryptCost);
  const idPaciente = crypto.randomUUID();
  try {
    await tx(async (c) => {
      const u = await c.query(
        "INSERT INTO usuarios (email, senha_hash, papel_rbac) VALUES ($1,$2,'PACIENTE') RETURNING id_usuario",
        [d.email, senhaHash],
      );
      await c.query(
        `INSERT INTO pacientes (id_paciente, id_usuario, nome_cifrado, cpf_cifrado, cpf_hash, data_nascimento, telefone_cifrado)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [idPaciente, u.rows[0].id_usuario, aes.seal(d.nome, `pacientes:nome:${idPaciente}`), aes.seal(cpf, `pacientes:cpf:${idPaciente}`),
          aes.blindIndex(cpf), d.dataNascimento || null, d.telefone ? aes.seal(d.telefone, `pacientes:telefone:${idPaciente}`) : null],
      );
    });
  } catch (err) {
    if (err.code === '23505') throw new HttpError(409, 'CADASTRO_EXISTENTE', 'Já existe um cadastro com este e-mail ou CPF.');
    throw err;
  }
  res.status(201).json({ mensagem: 'Cadastro criado. Entre com seu e-mail e senha.' });
}));

// Recuperação segura de senha (RF08): token aleatório de uso único, guardado apenas como hash, válido por 30 min.
router.post('/recuperar', limite(5, 15), asyncRoute(async (req, res) => {
  const { email: mail } = z.object({ email }).parse(req.body);
  const u = (await query('SELECT id_usuario FROM usuarios WHERE email = $1 AND ativo', [mail])).rows[0];
  if (u) {
    const token = crypto.randomBytes(32).toString('base64url');
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    await query("INSERT INTO redefinicoes_senha (id_usuario, token_hash, expira_em) VALUES ($1,$2, now() + interval '30 minutes')", [u.id_usuario, hash]);
    await mailer.enviar({
      para: mail,
      assunto: 'SecureExam – redefinição de senha',
      texto: `Para criar uma nova senha, acesse (válido por 30 minutos):\n${config.publicUrl}/#/redefinir?token=${token}`,
    });
  }
  res.status(202).json({ mensagem: 'Se o e-mail estiver cadastrado, você receberá as instruções em instantes.' });
}));

router.post('/redefinir', limite(10, 15), asyncRoute(async (req, res) => {
  const d = z.object({ token: z.string().min(20).max(200), senha: senhaForte }).parse(req.body);
  const hash = crypto.createHash('sha256').update(d.token).digest('hex');
  const novoHash = await bcrypt.hash(d.senha, config.bcryptCost);
  const idUsuario = await tx(async (c) => {
    const r = await c.query(
      'UPDATE redefinicoes_senha SET usado = true WHERE token_hash = $1 AND NOT usado AND expira_em > now() RETURNING id_usuario', [hash],
    );
    if (!r.rowCount) throw new HttpError(400, 'TOKEN_INVALIDO', 'Link inválido ou expirado. Solicite um novo.');
    const id = r.rows[0].id_usuario;
    await c.query('UPDATE usuarios SET senha_hash = $1, senha_alterada_em = now() WHERE id_usuario = $2', [novoHash, id]);
    await c.query('UPDATE redefinicoes_senha SET usado = true WHERE id_usuario = $1', [id]);
    return id;
  });
  await audit.registrar(req, { userId: idUsuario, acao: 'SENHA_REDEFINIDA' });
  res.json({ mensagem: 'Senha alterada. Entre com a nova senha.' });
}));

// Transparência (LGPD): o titular vê o histórico de acessos à sua conta e aos seus exames.
router.get('/meus-acessos', authenticate, asyncRoute(async (req, res) => {
  const pac = await query('SELECT id_paciente FROM pacientes WHERE id_usuario = $1', [req.user.id]);
  const idPac = pac.rows[0]?.id_paciente || null;
  const r = await query(
    `SELECT l.id_log, l.acao, l.data_hora, l.endereco_ip, l.user_agent, (l.id_usuario = $1) AS proprio, e.tipo_procedimento
       FROM logs_acesso l LEFT JOIN exames_medicos e ON e.id_exame = l.id_exame
      WHERE l.id_usuario = $1 OR ($2::uuid IS NOT NULL AND l.id_exame IN (SELECT id_exame FROM exames_medicos WHERE id_paciente = $2))
      ORDER BY l.data_hora DESC, l.id_log DESC LIMIT 50`,
    [req.user.id, idPac],
  );
  res.json(r.rows.map((l) => ({
    id: Number(l.id_log), acao: l.acao, dataHora: l.data_hora, exame: l.tipo_procedimento || null,
    proprio: l.proprio, ip: l.proprio ? l.endereco_ip : null, dispositivo: l.proprio ? l.user_agent : null,
  })));
}));

module.exports = router;
