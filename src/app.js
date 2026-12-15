'use strict';
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const { rateLimit } = require('express-rate-limit');
const config = require('./config');
const { errorHandler, HttpError } = require('./utils/errors');

function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://cdn.lacunasoftware.com'], // componente Web PKI (token A3)
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        fontSrc: ["'self'"],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    hsts: config.secureCookies ? { maxAge: 15_552_000, includeSubDomains: true } : false,
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'no-referrer' },
  }));
  app.use(express.json({ limit: '100kb' }));
  app.use(cookieParser());

  const api = express.Router();
  api.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  api.use(rateLimit({ windowMs: 60_000, max: 300, standardHeaders: true, legacyHeaders: false, skip: () => config.env === 'test' }));
  api.get('/saude', (req, res) => res.json({ status: 'ok' }));
  api.get('/config', (req, res) => res.json({
    assinatura: { modo: config.signature.mode, licenca: config.signature.lacunaLicense, scriptWebPki: config.signature.webPkiScriptUrl },
    linkTemporarioSegundos: config.storage.ttlSeconds,
    sessaoMinutos: config.jwtExpiresMin,
    demo: config.demoMode,
  }));
  api.use('/auth', require('./routes/auth'));
  api.use('/exames', require('./routes/exames'));
  api.use('/admin', require('./routes/admin'));
  api.use('/arquivos', require('./routes/arquivos'));
  if (config.signature.mode === 'dev' && (!config.isProd || config.demoMode)) api.use('/dev', require('./routes/dev'));
  api.use((req, res, next) => next(new HttpError(404, 'NAO_ENCONTRADO', 'Rota não encontrada.')));
  app.use('/api', api);

  app.use(express.static(path.join(__dirname, '..', 'public'), { index: 'index.html', maxAge: config.isProd ? '1h' : 0 }));
  app.use(errorHandler);
  return app;
}
module.exports = { createApp };
