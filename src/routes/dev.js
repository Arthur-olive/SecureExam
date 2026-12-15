'use strict';
/**
 * SOMENTE DESENVOLVIMENTO (SIGNATURE_MODE=dev e NODE_ENV != production).
 * Simula o token A3 assinando com os certificados de teste. A validação no servidor continua
 * completa (cadeia, política A3, assinatura), exatamente como com um token real.
 */
const express = require('express');
const { z } = require('zod');
const { query } = require('../db');
const storage = require('../services/storage');
const { assinarComCertificadoDev } = require('../services/signature');
const { HttpError, proibido, asyncRoute } = require('../utils/errors');
const { authenticate, requireRole } = require('../middleware/auth');

const router = express.Router();
router.post('/assinatura-simulada', authenticate, requireRole('MEDICO'), asyncRoute(async (req, res) => {
  const { exameId } = z.object({ exameId: z.string().uuid() }).parse(req.body);
  const r = await query(
    `SELECT e.chave_bucket_s3, pr.crm_uf, pr.id_usuario FROM exames_medicos e
       JOIN profissionais_saude pr ON pr.id_profissional = e.id_profissional WHERE e.id_exame = $1`, [exameId],
  );
  if (!r.rowCount || r.rows[0].id_usuario !== req.user.id) throw proibido('Você não tem acesso a este exame.', 'ACESSO_NEGADO');
  try {
    res.json(assinarComCertificadoDev(r.rows[0].crm_uf, await storage.get(r.rows[0].chave_bucket_s3)));
  } catch (e) { throw new HttpError(500, 'ASSINADOR_DEV', e.message); }
}));
module.exports = router;
