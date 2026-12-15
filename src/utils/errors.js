'use strict';
const { ZodError } = require('zod');

class HttpError extends Error {
  constructor(status, codigo, mensagem, detalhes) {
    super(mensagem);
    this.status = status;
    this.codigo = codigo;
    this.detalhes = detalhes;
  }
}
const naoEncontrado = (msg = 'Recurso não encontrado.') => new HttpError(404, 'NAO_ENCONTRADO', msg);
const proibido = (msg = 'Você não tem permissão para esta ação.', codigo = 'PROIBIDO') => new HttpError(403, codigo, msg);

// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  if (err instanceof ZodError) {
    return res.status(400).json({
      codigo: 'DADOS_INVALIDOS',
      mensagem: 'Revise os campos informados.',
      detalhes: err.issues.map((i) => ({ campo: i.path.join('.'), mensagem: i.message })),
    });
  }
  if (err instanceof HttpError) {
    return res.status(err.status).json({ codigo: err.codigo, mensagem: err.message, detalhes: err.detalhes });
  }
  if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ codigo: 'ARQUIVO_GRANDE', mensagem: 'O arquivo excede 20 MB.' });
  if (err.type === 'entity.parse.failed') return res.status(400).json({ codigo: 'JSON_INVALIDO', mensagem: 'Corpo da requisição inválido.' });
  console.error('[erro]', err);
  return res.status(500).json({ codigo: 'ERRO_INTERNO', mensagem: 'Erro interno. Tente novamente.' });
}

const asyncRoute = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

module.exports = { HttpError, naoEncontrado, proibido, errorHandler, asyncRoute };
