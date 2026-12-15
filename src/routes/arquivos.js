'use strict';
/** Entrega os arquivos quando o driver é "local": só atende URLs assinadas e não expiradas. */
const express = require('express');
const storage = require('../services/storage');
const { asyncRoute, naoEncontrado } = require('../utils/errors');

const router = express.Router();
router.get('/:token', asyncRoute(async (req, res) => {
  if (!storage.resolverToken) throw naoEncontrado();
  const t = storage.resolverToken(req.params.token);
  if (!t) return res.status(403).json({ codigo: 'LINK_EXPIRADO', mensagem: 'Este link expirou. Gere um novo link na plataforma.' });
  const buf = await storage.get(t.key);
  res.set({
    'Content-Type': t.contentType || 'application/octet-stream',
    'Content-Disposition': `${t.download ? 'attachment' : 'inline'}; filename="${t.filename}"`,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
  });
  res.send(buf);
}));
module.exports = router;
