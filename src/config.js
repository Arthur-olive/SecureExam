'use strict';
require('dotenv').config();
const { z } = require('zod');

const bool = (def) => z.string().optional().transform((v) => (v === undefined || v === '' ? def : v === 'true'));
const hex = (bytes) =>
  z.string().regex(new RegExp(`^[0-9a-fA-F]{${bytes * 2}}$`), `deve ter ${bytes * 2} caracteres hexadecimais (${bytes} bytes)`);

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().default(3000),
  DATABASE_URL: z.string().min(1),
  AES_KEY: hex(32),
  BLIND_INDEX_KEY: hex(32),
  JWT_SECRET: z.string().min(32, 'use ao menos 32 caracteres'),
  JWT_EXPIRES_MIN: z.coerce.number().int().min(1).max(240).default(30),
  BCRYPT_COST: z.coerce.number().int().min(10).max(15).default(12),
  STORAGE_DRIVER: z.enum(['s3', 'local', 'db']).default('local'),
  STORAGE_LOCAL_DIR: z.string().default('./storage'),
  PRESIGNED_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
  S3_BUCKET: z.string().optional(),
  S3_REGION: z.string().default('sa-east-1'),
  S3_ENDPOINT: z.string().optional(),
  S3_ACCESS_KEY_ID: z.string().optional(),
  S3_SECRET_ACCESS_KEY: z.string().optional(),
  S3_FORCE_PATH_STYLE: bool(false),
  TLS_CERT_FILE: z.string().optional(),
  TLS_KEY_FILE: z.string().optional(),
  TRUST_PROXY: z.string().default('0'),
  SIGNATURE_MODE: z.enum(['dev', 'producao']).default('producao'),
  TRUST_ANCHORS_DIR: z.string().default('./certs/trust'),
  DEV_CERTS_DIR: z.string().default('./certs/dev'),
  REQUIRE_A3_POLICY: bool(true),
  LACUNA_LICENSE: z.string().optional(),
  DEMO_MODE: bool(false),
  PG_POOL_MAX: z.coerce.number().int().min(1).max(50).optional(),
  PUBLIC_URL: z.string().default('http://localhost:3000'),
  WEBPKI_SCRIPT_URL: z.string().default('https://cdn.lacunasoftware.com/libs/web-pki/lacuna-web-pki-2.14.4.min.js'),
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  const msg = parsed.error.issues.map((i) => `  - ${i.path.join('.')}: ${i.message}`).join('\n');
  throw new Error(`Configuração inválida (.env):\n${msg}`);
}
const e = parsed.data;

if (e.NODE_ENV === 'production') {
  if (e.SIGNATURE_MODE === 'dev' && !e.DEMO_MODE) throw new Error('SIGNATURE_MODE=dev em produção exige DEMO_MODE=true (implantação de demonstração protegida).');
  if (e.DEMO_MODE) console.warn('[config] DEMO_MODE ativo: assinador A3 SIMULADO e contas de demonstração. Mantenha a implantação protegida e sem dados reais.');
  if (/^0+$/.test(e.AES_KEY) || /^1+$/.test(e.BLIND_INDEX_KEY) || /^troque-este-segredo/.test(e.JWT_SECRET)) {
    throw new Error('Segredos de exemplo detectados: gere novos valores para AES_KEY, BLIND_INDEX_KEY e JWT_SECRET.');
  }
  if (e.STORAGE_DRIVER === 'local') {
    console.warn('[config] STORAGE_DRIVER=local em produção: use s3 (Object Storage) para isolar os arquivos.');
  }
}
if (e.STORAGE_DRIVER === 's3' && !e.S3_BUCKET) throw new Error('S3_BUCKET é obrigatório com STORAGE_DRIVER=s3.');

const tls = Boolean(e.TLS_CERT_FILE && e.TLS_KEY_FILE);

module.exports = Object.freeze({
  env: e.NODE_ENV,
  isProd: e.NODE_ENV === 'production',
  demoMode: e.DEMO_MODE,
  pgPoolMax: e.PG_POOL_MAX || (process.env.VERCEL ? 3 : 20),
  port: e.PORT,
  databaseUrl: e.DATABASE_URL,
  aesKey: e.AES_KEY,
  blindIndexKey: e.BLIND_INDEX_KEY,
  jwtSecret: e.JWT_SECRET,
  jwtExpiresMin: e.JWT_EXPIRES_MIN,
  bcryptCost: e.BCRYPT_COST,
  storage: {
    driver: e.STORAGE_DRIVER,
    localDir: e.STORAGE_LOCAL_DIR,
    ttlSeconds: e.PRESIGNED_TTL_SECONDS,
    s3: {
      bucket: e.S3_BUCKET,
      region: e.S3_REGION,
      endpoint: e.S3_ENDPOINT,
      accessKeyId: e.S3_ACCESS_KEY_ID,
      secretAccessKey: e.S3_SECRET_ACCESS_KEY,
      forcePathStyle: e.S3_FORCE_PATH_STYLE,
    },
  },
  tls: { enabled: tls, certFile: e.TLS_CERT_FILE, keyFile: e.TLS_KEY_FILE },
  publicUrl: e.PUBLIC_URL.replace(/\/$/, ''),
  trustProxy: e.TRUST_PROXY === 'true' ? true : /^\d+$/.test(e.TRUST_PROXY) ? Number(e.TRUST_PROXY) : e.TRUST_PROXY,
  secureCookies: tls || e.NODE_ENV === 'production',
  signature: {
    mode: e.SIGNATURE_MODE,
    trustAnchorsDir: e.TRUST_ANCHORS_DIR,
    devCertsDir: e.DEV_CERTS_DIR,
    requireA3Policy: e.REQUIRE_A3_POLICY,
    lacunaLicense: e.LACUNA_LICENSE || '',
    webPkiScriptUrl: e.WEBPKI_SCRIPT_URL,
  },
});
