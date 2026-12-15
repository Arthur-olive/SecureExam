'use strict';
const express = require('express');
const bcrypt = require('bcrypt');
const { z } = require('zod');
const config = require('../config');
const { query, tx } = require('../db');
const { HttpError, asyncRoute } = require('../utils/errors');
const { authenticate, requireRole } = require('../middleware/auth');

const router = express.Router();
router.use(authenticate, requireRole('ADMIN'));

// O administrador gerencia contas, mas NUNCA recebe conteúdo clínico em claro.
router.get('/usuarios', asyncRoute(async (req, res) => {
  const r = await query(
    `SELECT u.id_usuario, u.email, u.papel_rbac, u.ativo, u.criado_em, pr.nome_completo, pr.crm_uf
       FROM usuarios u LEFT JOIN profissionais_saude pr ON pr.id_usuario = u.id_usuario ORDER BY u.criado_em DESC`,
  );
  res.json(r.rows.map((u) => ({ id: u.id_usuario, email: u.email, papel: u.papel_rbac, ativo: u.ativo, criadoEm: u.criado_em, nome: u.nome_completo || null, crm: u.crm_uf || null })));
}));

router.post('/usuarios', asyncRoute(async (req, res) => {
  const d = z.discriminatedUnion('papel', [
    z.object({ papel: z.literal('ADMIN') }),
    z.object({ papel: z.literal('MEDICO'), nome: z.string().trim().min(3).max(200), crm: z.string().trim().min(3).max(20), especialidade: z.string().trim().max(100).optional() }),
  ]).and(z.object({
    email: z.string().trim().toLowerCase().email().max(254),
    senha: z.string().min(10).refine((s) => Buffer.byteLength(s) <= 72, 'Use no máximo 72 caracteres').refine((s) => /[A-Za-z]/.test(s) && /\d/.test(s), 'Misture letras e números'),
  })).parse(req.body);
  const hash = await bcrypt.hash(d.senha, config.bcryptCost);
  try {
    const id = await tx(async (c) => {
      const u = await c.query('INSERT INTO usuarios (email, senha_hash, papel_rbac) VALUES ($1,$2,$3) RETURNING id_usuario', [d.email, hash, d.papel]);
      if (d.papel === 'MEDICO') {
        await c.query('INSERT INTO profissionais_saude (id_usuario, nome_completo, crm_uf, especialidade) VALUES ($1,$2,$3,$4)', [u.rows[0].id_usuario, d.nome, d.crm, d.especialidade || null]);
      }
      return u.rows[0].id_usuario;
    });
    res.status(201).json({ id });
  } catch (err) {
    if (err.code === '23505') throw new HttpError(409, 'CADASTRO_EXISTENTE', 'Já existe um usuário com este e-mail ou CRM.');
    throw err;
  }
}));

router.patch('/usuarios/:id', asyncRoute(async (req, res) => {
  const id = z.string().uuid().parse(req.params.id);
  const { ativo } = z.object({ ativo: z.boolean() }).parse(req.body);
  if (id === req.user.id) throw new HttpError(400, 'AUTO_BLOQUEIO', 'Você não pode desativar a própria conta.');
  const r = await query('UPDATE usuarios SET ativo = $2 WHERE id_usuario = $1 RETURNING id_usuario', [id, ativo]);
  if (!r.rowCount) throw new HttpError(404, 'NAO_ENCONTRADO', 'Usuário não encontrado.');
  res.json({ id, ativo });
}));

// Trilha de auditoria (somente leitura).
router.get('/logs', asyncRoute(async (req, res) => {
  const q = z.object({
    limite: z.coerce.number().int().min(1).max(200).default(50),
    pagina: z.coerce.number().int().min(1).default(1),
    acao: z.string().max(40).optional(),
  }).parse(req.query);
  const params = [q.limite, (q.pagina - 1) * q.limite];
  let where = '';
  if (q.acao) { params.push(q.acao); where = 'WHERE l.acao = $3'; }
  const r = await query(
    `SELECT l.id_log, l.data_hora, l.acao, l.endereco_ip, l.user_agent, l.id_exame, u.email, u.papel_rbac
       FROM logs_acesso l LEFT JOIN usuarios u ON u.id_usuario = l.id_usuario ${where}
      ORDER BY l.data_hora DESC, l.id_log DESC LIMIT $1 OFFSET $2`, params,
  );
  res.json(r.rows.map((l) => ({ id: Number(l.id_log), dataHora: l.data_hora, acao: l.acao, ip: l.endereco_ip, dispositivo: l.user_agent, exame: l.id_exame, usuario: l.email || null, papel: l.papel_rbac || null })));
}));

// Prova do isolamento criptográfico: o admin só enxerga o texto cifrado (bytea), nunca o diagnóstico.
router.get('/exames-cifrados', asyncRoute(async (req, res) => {
  const r = await query(
    `SELECT id_exame, tipo_procedimento, status_assinatura, diagnostico_cifrado, iv_nonce, auth_tag
       FROM exames_medicos WHERE diagnostico_cifrado IS NOT NULL ORDER BY criado_em DESC LIMIT 5`,
  );
  res.json(r.rows.map((e) => ({
    id: e.id_exame, tipo: e.tipo_procedimento, status: e.status_assinatura,
    diagnosticoCifrado: `\\x${e.diagnostico_cifrado.subarray(0, 24).toString('hex')}…`,
    algoritmo: 'AES-256-GCM', ivBits: e.iv_nonce.length * 8, tagBits: e.auth_tag.length * 8,
  })));
}));

module.exports = router;
