'use strict';
/**
 * Assinatura Eletrônica Qualificada (ICP-Brasil, certificado A3) – TCC §2.6 e §3.1.6.
 *
 * O navegador assina o arquivo do laudo com a chave privada que fica DENTRO do token/smartcard
 * (via Web PKI). O servidor NUNCA vê a chave privada: ele recebe a assinatura + o certificado e valida:
 *   1. a cadeia do certificado até uma âncora de confiança ICP-Brasil (pasta TRUST_ANCHORS_DIR);
 *   2. validade temporal dos certificados;
 *   3. a política de certificado A3 (OID 2.16.76.1.2.3.*), quando REQUIRE_A3_POLICY=true;
 *   4. a assinatura RSA/ECDSA sobre os bytes do arquivo armazenado.
 *
 * LIMITAÇÃO CONHECIDA: não consulta LCR/OCSP (revogação). Para produção, acrescente essa verificação.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const config = require('../config');

const { X509Certificate } = crypto;
// DER do prefixo do OID 2.16.76.1.2.3 (família A3 da ICP-Brasil: 2.16.76.1.2.3.*)
const OID_A3 = Buffer.from([0x60, 0x4c, 0x01, 0x02, 0x03]);

function parseCert(input) {
  try {
    if (typeof input === 'string' && input.includes('BEGIN CERTIFICATE')) return new X509Certificate(input);
    return new X509Certificate(Buffer.from(String(input), 'base64'));
  } catch { return null; }
}

let ancoras = null;
function carregarAncoras() {
  if (ancoras) return ancoras;
  const dir = path.resolve(config.signature.trustAnchorsDir);
  const lista = [];
  if (fs.existsSync(dir)) {
    for (const f of fs.readdirSync(dir)) {
      if (!/\.(pem|crt|cer)$/i.test(f)) continue;
      const raw = fs.readFileSync(path.join(dir, f));
      const txt = raw.toString('latin1');
      try {
        if (txt.includes('BEGIN CERTIFICATE')) {
          for (const m of txt.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)) lista.push(new X509Certificate(m[0]));
        } else lista.push(new X509Certificate(raw));
      } catch (e) { console.warn(`[assinatura] âncora ignorada (${f}): ${e.message}`); }
    }
  }
  ancoras = lista;
  return lista;
}
const limparCacheAncoras = () => { ancoras = null; };

const dentroDaValidade = (c, agora) => new Date(c.validFrom) <= agora && agora <= new Date(c.validTo);

function validarCadeia(folha, intermediarios, agora = new Date()) {
  const raizes = carregarAncoras();
  if (!raizes.length) return { ok: false, motivo: 'Nenhuma âncora de confiança ICP-Brasil configurada no servidor.' };
  const fps = new Set(raizes.map((a) => a.fingerprint256));
  if (fps.has(folha.fingerprint256)) return { ok: false, motivo: 'O certificado do signatário não pode ser uma âncora de confiança.' };
  const pool = [...raizes, ...intermediarios];
  let atual = folha;
  const cadeia = [folha];
  for (let nivel = 0; nivel < 6; nivel++) {
    if (!dentroDaValidade(atual, agora)) return { ok: false, motivo: 'Certificado expirado ou ainda não válido.' };
    if (fps.has(atual.fingerprint256)) return { ok: true, cadeia };
    const emissor = pool.find((c) => c.fingerprint256 !== atual.fingerprint256 && atual.checkIssued(c) && atual.verify(c.publicKey));
    if (!emissor) return { ok: false, motivo: 'A cadeia do certificado não chega a uma âncora ICP-Brasil confiável.' };
    if (!emissor.ca) return { ok: false, motivo: 'O emissor do certificado não é uma autoridade certificadora.' };
    cadeia.push(emissor);
    atual = emissor;
  }
  return { ok: false, motivo: 'Cadeia de certificação longa demais.' };
}

function chaveForte(cert) {
  const k = cert.publicKey;
  if (k.asymmetricKeyType === 'rsa') return (k.asymmetricKeyDetails?.modulusLength || 0) >= 2048;
  return k.asymmetricKeyType === 'ec';
}

/**
 * Valida uma assinatura qualificada sobre `arquivo` (Buffer).
 * Retorna { ok:true, ... } ou { ok:false, codigo, motivo } (o chamador responde HTTP 422).
 */
function validarAssinaturaQualificada({ arquivo, assinatura, certificado, cadeia = [] }) {
  if (!assinatura || !certificado) {
    return { ok: false, codigo: 'ASSINATURA_NAO_QUALIFICADA', motivo: 'Assinatura simples não é aceita: envie assinatura e certificado ICP-Brasil A3.' };
  }
  const folha = parseCert(certificado);
  if (!folha) return { ok: false, codigo: 'CERTIFICADO_INVALIDO', motivo: 'Certificado digital ilegível.' };
  if (!chaveForte(folha)) return { ok: false, codigo: 'CHAVE_FRACA', motivo: 'A chave do certificado é fraca (use RSA ≥ 2048 bits ou EC).' };

  const extras = (Array.isArray(cadeia) ? cadeia.slice(0, 5) : []).map(parseCert).filter(Boolean);
  const c = validarCadeia(folha, extras);
  if (!c.ok) return { ok: false, codigo: 'CADEIA_INVALIDA', motivo: c.motivo };

  if (config.signature.requireA3Policy && !folha.raw.includes(OID_A3)) {
    return { ok: false, codigo: 'CERTIFICADO_NAO_A3', motivo: 'O certificado não declara a política ICP-Brasil A3 (token/smartcard).' };
  }

  let assinaturaOk = false;
  try { assinaturaOk = crypto.verify('sha256', arquivo, folha.publicKey, Buffer.from(String(assinatura), 'base64')); } catch { /* inválida */ }
  if (!assinaturaOk) return { ok: false, codigo: 'ASSINATURA_INVALIDA', motivo: 'A assinatura digital não confere com o conteúdo do laudo.' };

  return {
    ok: true,
    serial: folha.serialNumber,
    titular: folha.subject.replace(/\n/g, ', '),
    emissor: folha.issuer.replace(/\n/g, ', '),
    validoAte: new Date(folha.validTo),
    pem: folha.toString(),
    niveisCadeia: c.cadeia.length,
  };
}

/** SOMENTE desenvolvimento: assina com os certificados de teste de scripts/gen-dev-certs.js. */
function assinarComCertificadoDev(crm, arquivo) {
  if (config.signature.mode !== 'dev' || (config.isProd && !config.demoMode)) throw new Error('Assinador de desenvolvimento desativado.');
  const base = path.resolve(config.signature.devCertsDir);
  const id = String(crm).replace(/\D/g, '');
  const keyFile = path.join(base, `${id}.key`);
  const certFile = path.join(base, `${id}.pem`);
  if (!fs.existsSync(keyFile) || !fs.existsSync(certFile)) throw new Error(`Certificado de desenvolvimento do CRM ${id} não encontrado. Rode: npm run certs:dev`);
  const key = crypto.createPrivateKey(fs.readFileSync(keyFile));
  const folha = new X509Certificate(fs.readFileSync(certFile));
  const inter = new X509Certificate(fs.readFileSync(path.join(base, 'intermediate.pem')));
  const assinatura = crypto.sign('sha256', arquivo, key).toString('base64');
  return { assinatura, certificado: folha.raw.toString('base64'), cadeia: [inter.raw.toString('base64')], serial: folha.serialNumber };
}

module.exports = { validarAssinaturaQualificada, assinarComCertificadoDev, limparCacheAncoras, parseCert };
