'use strict';
/**
 * Armazenamento isolado dos arquivos dos exames (PDF/imagens) – TCC §3.1.2 e §3.1.6.
 *  - s3    : Object Storage compatível com S3, bucket privado, criptografia no servidor (SSE AES256)
 *            e URLs pré-assinadas com validade curta (padrão 15 min).  <- produção
 *  - local : pasta em disco (desenvolvimento).
 *  - db    : tabela arquivos_exames no PostgreSQL (demonstração em ambiente sem disco/S3, ex.: Vercel).
 * Em "local" e "db" a URL temporária é assinada por HMAC e servida pelo próprio app (/api/arquivos/:token).
 */
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const config = require('../config');

const ttl = config.storage.ttlSeconds;
const nomeSeguro = (n) => String(n || 'arquivo').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120);

/** URLs temporárias assinadas por HMAC, compartilhadas pelos drivers "local" e "db". */
function urlsAssinadas() {
  const secret = crypto.createHash('sha256').update(`storage-url:${config.jwtSecret}`).digest();
  const sign = (payload) => crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return {
    async signedUrl(key, { filename, contentType, download }) {
      const exp = Math.floor(Date.now() / 1000) + ttl;
      const payload = Buffer.from(JSON.stringify({ k: key, e: exp, f: nomeSeguro(filename), c: contentType, d: Boolean(download) })).toString('base64url');
      return { url: `/api/arquivos/${payload}.${sign(payload)}`, expiraEm: new Date(exp * 1000) };
    },
    /** Valida o token da URL temporária; devolve null se inválido ou expirado. */
    resolverToken(token) {
      const [payload, sig] = String(token).split('.');
      if (!payload || !sig) return null;
      const a = Buffer.from(sig);
      const b = Buffer.from(sign(payload));
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
      try {
        const d = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
        if (d.e < Math.floor(Date.now() / 1000)) return null;
        return { key: d.k, filename: d.f, contentType: d.c, download: d.d };
      } catch { return null; }
    },
  };
}

function localDriver() {
  const root = path.resolve(config.storage.localDir);
  const safe = (key) => {
    const p = path.resolve(root, key);
    if (!p.startsWith(root + path.sep)) throw new Error('chave de armazenamento inválida');
    return p;
  };
  return {
    name: 'local',
    async put(key, buf) {
      const p = safe(key);
      await fs.mkdir(path.dirname(p), { recursive: true });
      await fs.writeFile(p, buf, { mode: 0o600 });
    },
    async get(key) { return fs.readFile(safe(key)); },
    ...urlsAssinadas(),
  };
}

function dbDriver() {
  const { query } = require('../db');
  return {
    name: 'db',
    async put(key, buf, contentType) {
      await query(
        'INSERT INTO arquivos_exames (chave, conteudo, tipo) VALUES ($1,$2,$3) ON CONFLICT (chave) DO UPDATE SET conteudo = EXCLUDED.conteudo, tipo = EXCLUDED.tipo',
        [key, buf, contentType || null],
      );
    },
    async get(key) {
      const r = await query('SELECT conteudo FROM arquivos_exames WHERE chave = $1', [key]);
      if (!r.rowCount) throw new Error('arquivo não encontrado no armazenamento');
      return r.rows[0].conteudo;
    },
    ...urlsAssinadas(),
  };
}

function s3Driver() {
  const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');
  const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
  const c = config.storage.s3;
  const client = new S3Client({
    region: c.region,
    endpoint: c.endpoint || undefined,
    forcePathStyle: c.forcePathStyle,
    credentials: c.accessKeyId ? { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey } : undefined,
  });
  return {
    name: 's3',
    async put(key, buf, contentType) {
      await client.send(new PutObjectCommand({ Bucket: c.bucket, Key: key, Body: buf, ContentType: contentType, ServerSideEncryption: 'AES256' }));
    },
    async get(key) {
      const r = await client.send(new GetObjectCommand({ Bucket: c.bucket, Key: key }));
      return Buffer.from(await r.Body.transformToByteArray());
    },
    async signedUrl(key, { filename, contentType, download }) {
      const cmd = new GetObjectCommand({
        Bucket: c.bucket,
        Key: key,
        ResponseContentType: contentType,
        ResponseContentDisposition: `${download ? 'attachment' : 'inline'}; filename="${nomeSeguro(filename)}"`,
      });
      const url = await getSignedUrl(client, cmd, { expiresIn: ttl });
      return { url, expiraEm: new Date(Date.now() + ttl * 1000) };
    },
  };
}

module.exports = { s3: s3Driver, db: dbDriver, local: localDriver }[config.storage.driver]();
