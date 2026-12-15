'use strict';
const crypto = require('node:crypto');
const express = require('express');
const multer = require('multer');
const { z } = require('zod');
const config = require('../config');
const { query } = require('../db');
const aes = require('../crypto/aes');
const cpfUtil = require('../utils/cpf');
const storage = require('../services/storage');
const audit = require('../services/audit');
const assinatura = require('../services/signature');
const { HttpError, proibido, asyncRoute } = require('../utils/errors');
const { authenticate, requireRole } = require('../middleware/auth');

const router = express.Router();
router.use(authenticate);

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 20 * 1024 * 1024, files: 1, fields: 10 } });
const uuid = z.string().uuid('Identificador inválido');

/** Identifica o tipo pelo conteúdo (magic bytes), nunca pela extensão enviada. */
function detectarTipo(b) {
  if (b.subarray(0, 5).toString('latin1') === '%PDF-') return { ext: 'pdf', mime: 'application/pdf' };
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { ext: 'png', mime: 'image/png' };
  if (b.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return { ext: 'jpg', mime: 'image/jpeg' };
  if (b.length > 132 && b.subarray(128, 132).toString('latin1') === 'DICM') return { ext: 'dcm', mime: 'application/dicom' };
  return null;
}
const mimePorChave = (k) => ({ pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', dcm: 'application/dicom' }[k.split('.').pop()] || 'application/octet-stream');

const SELECT = `
  SELECT e.*, pa.id_usuario AS usuario_paciente, pa.nome_cifrado, pr.id_usuario AS usuario_prof,
         pr.nome_completo AS medico_nome, pr.crm_uf, pr.serial_certificado_icp
    FROM exames_medicos e
    JOIN pacientes pa ON pa.id_paciente = e.id_paciente
    JOIN profissionais_saude pr ON pr.id_profissional = e.id_profissional`;

function dto(row, papel) {
  const out = {
    id: row.id_exame,
    tipo: row.tipo_procedimento,
    dataRealizacao: row.data_realizacao,
    status: row.status_assinatura,
    bloqueado: row.status_assinatura !== 'ASSINADO_A3',
    assinadoEm: row.assinado_em,
    medico: { nome: row.medico_nome, crm: row.crm_uf },
  };
  if (papel === 'MEDICO') out.paciente = aes.open(row.nome_cifrado, `pacientes:nome:${row.id_paciente}`);
  return out;
}

/** Carrega o exame e garante que o usuário é o titular (paciente) ou o médico responsável. */
async function exameAutorizado(req, id) {
  uuid.parse(id);
  const r = await query(`${SELECT} WHERE e.id_exame = $1`, [id]);
  const row = r.rows[0];
  const dono = row && ((req.user.papel === 'PACIENTE' && row.usuario_paciente === req.user.id) || (req.user.papel === 'MEDICO' && row.usuario_prof === req.user.id));
  if (!dono) {
    await audit.registrar(req, { userId: req.user.id, exameId: row ? row.id_exame : null, acao: 'ACESSO_NEGADO' });
    throw proibido('Você não tem acesso a este exame.', 'ACESSO_NEGADO');
  }
  return row;
}

router.get('/', requireRole('PACIENTE', 'MEDICO'), asyncRoute(async (req, res) => {
  const filtro = req.user.papel === 'PACIENTE' ? 'pa.id_usuario = $1' : 'pr.id_usuario = $1';
  const r = await query(`${SELECT} WHERE ${filtro} ORDER BY e.data_realizacao DESC, e.criado_em DESC`, [req.user.id]);
  res.json(r.rows.map((row) => dto(row, req.user.papel)));
}));

// Anexação do laudo pelo profissional de saúde (RF03). O paciente é localizado pelo CPF via índice cego.
router.post('/', requireRole('MEDICO'), upload.single('arquivo'), asyncRoute(async (req, res) => {
  const d = z.object({
    cpfPaciente: z.string().refine(cpfUtil.valido, 'CPF inválido'),
    tipoProcedimento: z.string().trim().min(3).max(150),
    dataRealizacao: z.string().refine((s) => !Number.isNaN(Date.parse(s)), 'Data inválida'),
    diagnostico: z.string().trim().max(5000).optional(),
  }).parse(req.body);
  if (!req.file) throw new HttpError(400, 'ARQUIVO_OBRIGATORIO', 'Anexe o arquivo do laudo (PDF, JPG, PNG ou DICOM).');
  const tipo = detectarTipo(req.file.buffer);
  if (!tipo) throw new HttpError(415, 'TIPO_NAO_SUPORTADO', 'Formato não suportado. Envie PDF, JPG, PNG ou DICOM.');

  const pac = await query('SELECT id_paciente FROM pacientes WHERE cpf_hash = $1', [aes.blindIndex(cpfUtil.digitos(d.cpfPaciente))]);
  if (!pac.rowCount) throw new HttpError(404, 'PACIENTE_NAO_ENCONTRADO', 'Nenhum paciente cadastrado com este CPF.');
  const prof = await query('SELECT id_profissional FROM profissionais_saude WHERE id_usuario = $1', [req.user.id]);
  if (!prof.rowCount) throw new HttpError(403, 'SEM_PERFIL_PROFISSIONAL', 'Cadastro profissional não encontrado.');

  const id = crypto.randomUUID();
  const chave = `exames/${id}.${tipo.ext}`;
  const hash = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
  let diag = { ciphertext: null, iv: null, tag: null };
  if (d.diagnostico) diag = aes.encrypt(d.diagnostico, `exames:diagnostico:${id}`);

  await storage.put(chave, req.file.buffer, tipo.mime);
  await query(
    `INSERT INTO exames_medicos (id_exame, id_paciente, id_profissional, tipo_procedimento, data_realizacao,
        diagnostico_cifrado, iv_nonce, auth_tag, chave_bucket_s3, hash_sha256_arquivo)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [id, pac.rows[0].id_paciente, prof.rows[0].id_profissional, d.tipoProcedimento, d.dataRealizacao, diag.ciphertext, diag.iv, diag.tag, chave, hash],
  );
  await audit.registrar(req, { userId: req.user.id, exameId: id, acao: 'UPLOAD' });
  const row = (await query(`${SELECT} WHERE e.id_exame = $1`, [id])).rows[0];
  res.status(201).json(dto(row, 'MEDICO'));
}));

router.get('/:id', requireRole('PACIENTE', 'MEDICO'), asyncRoute(async (req, res) => {
  const row = await exameAutorizado(req, req.params.id);
  const out = dto(row, req.user.papel);
  const liberado = req.user.papel === 'MEDICO' || row.status_assinatura === 'ASSINADO_A3'; // RF11
  if (liberado) {
    out.hashSha256 = row.hash_sha256_arquivo;
    if (row.diagnostico_cifrado) {
      out.diagnostico = aes.decrypt({ iv: row.iv_nonce, tag: row.auth_tag, ciphertext: row.diagnostico_cifrado }, `exames:diagnostico:${row.id_exame}`);
    }
    if (row.status_assinatura === 'ASSINADO_A3') out.assinatura = { serial: row.certificado_serial };
    await audit.registrar(req, { userId: req.user.id, exameId: row.id_exame, acao: 'VISUALIZACAO' });
  }
  res.json(out);
}));

// Download/visualização: devolve uma URL pré-assinada de curta duração (15 min) – RF12.
router.get('/:id/arquivo', requireRole('PACIENTE', 'MEDICO'), asyncRoute(async (req, res) => {
  const modo = z.enum(['ver', 'baixar']).default('ver').parse(req.query.modo);
  const row = await exameAutorizado(req, req.params.id);
  if (req.user.papel === 'PACIENTE' && row.status_assinatura !== 'ASSINADO_A3') {
    await audit.registrar(req, { userId: req.user.id, exameId: row.id_exame, acao: 'ACESSO_NEGADO' });
    throw proibido('Laudo liberado somente após a assinatura qualificada do médico.', 'LAUDO_BLOQUEADO');
  }
  const ext = row.chave_bucket_s3.split('.').pop();
  const { url, expiraEm } = await storage.signedUrl(row.chave_bucket_s3, {
    filename: `${row.tipo_procedimento}.${ext}`, contentType: mimePorChave(row.chave_bucket_s3), download: modo === 'baixar',
  });
  await audit.registrar(req, { userId: req.user.id, exameId: row.id_exame, acao: 'VISUALIZACAO' });
  res.json({ url, expiraEm, validadeSegundos: config.storage.ttlSeconds });
}));

// ---- Assinatura eletrônica qualificada (ICP-Brasil A3) ----
router.post('/:id/assinatura/iniciar', requireRole('MEDICO'), asyncRoute(async (req, res) => {
  const row = await exameAutorizado(req, req.params.id);
  if (row.status_assinatura === 'ASSINADO_A3') throw new HttpError(409, 'JA_ASSINADO', 'Este laudo já foi assinado.');
  res.json({
    id: row.id_exame, algoritmo: 'SHA-256', hashSha256: row.hash_sha256_arquivo,
    modo: config.signature.mode, serialEsperado: row.serial_certificado_icp || null,
  });
}));

router.post('/:id/assinatura/concluir', requireRole('MEDICO'), asyncRoute(async (req, res) => {
  const row = await exameAutorizado(req, req.params.id);
  if (row.status_assinatura === 'ASSINADO_A3') throw new HttpError(409, 'JA_ASSINADO', 'Este laudo já foi assinado.');
  const b = z.object({
    assinatura: z.string().max(4096).optional(),
    certificado: z.string().max(16384).optional(),
    cadeia: z.array(z.string().max(16384)).max(5).optional(),
  }).parse(req.body || {});

  const arquivo = await storage.get(row.chave_bucket_s3);
  if (crypto.createHash('sha256').update(arquivo).digest('hex') !== row.hash_sha256_arquivo) {
    throw new HttpError(409, 'INTEGRIDADE_COMPROMETIDA', 'O arquivo armazenado não confere com o hash registrado.');
  }
  const v = assinatura.validarAssinaturaQualificada({ arquivo, assinatura: b.assinatura, certificado: b.certificado, cadeia: b.cadeia });
  if (!v.ok) {
    await audit.registrar(req, { userId: req.user.id, exameId: row.id_exame, acao: 'ASSINATURA_REJEITADA' });
    throw new HttpError(422, v.codigo, v.motivo);
  }
  if (row.serial_certificado_icp && row.serial_certificado_icp !== v.serial) {
    await audit.registrar(req, { userId: req.user.id, exameId: row.id_exame, acao: 'ASSINATURA_REJEITADA' });
    throw new HttpError(422, 'CERTIFICADO_DE_OUTRO_PROFISSIONAL', 'O certificado não pertence ao profissional vinculado a este laudo.');
  }
  const up = await query(
    `UPDATE exames_medicos SET status_assinatura = 'ASSINADO_A3', assinado_em = now(), assinatura_b64 = $2, certificado_pem = $3, certificado_serial = $4
      WHERE id_exame = $1 AND status_assinatura = 'PENDENTE' RETURNING id_exame`,
    [row.id_exame, b.assinatura, v.pem, v.serial],
  );
  if (!up.rowCount) throw new HttpError(409, 'JA_ASSINADO', 'Este laudo já foi assinado.');
  if (!row.serial_certificado_icp) await query('UPDATE profissionais_saude SET serial_certificado_icp = $1 WHERE id_profissional = $2', [v.serial, row.id_profissional]);
  await audit.registrar(req, { userId: req.user.id, exameId: row.id_exame, acao: 'ASSINATURA' });

  const novo = (await query(`${SELECT} WHERE e.id_exame = $1`, [row.id_exame])).rows[0];
  res.json({ ...dto(novo, 'MEDICO'), assinatura: { serial: v.serial, titular: v.titular, emissor: v.emissor, validoAte: v.validoAte } });
}));

module.exports = router;
