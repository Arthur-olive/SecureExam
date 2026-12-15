'use strict';
/**
 * Criptografia em repouso: AES-256-GCM (AEAD) – TCC §3.1.4
 *  - chave de 256 bits;  IV único de 96 bits por operação;  tag de autenticação de 128 bits.
 *  - AAD (dados autenticados adicionais) amarra o texto cifrado ao registro/campo de origem,
 *    impedindo que alguém troque o conteúdo cifrado de uma linha por outra.
 */
const crypto = require('node:crypto');
const config = require('../config');

const KEY = Buffer.from(config.aesKey, 'hex');
const IV_LEN = 12;  // 96 bits
const TAG_LEN = 16; // 128 bits

function encrypt(plain, aad) {
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv, { authTagLength: TAG_LEN });
  if (aad) cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(String(plain), 'utf8')), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), ciphertext };
}

function decrypt({ iv, tag, ciphertext }, aad) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv, { authTagLength: TAG_LEN });
  decipher.setAuthTag(tag);
  if (aad) decipher.setAAD(Buffer.from(aad, 'utf8'));
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/** Formato compacto para uma coluna única: IV(12) || tag(16) || texto cifrado. */
function seal(plain, aad) {
  const { iv, tag, ciphertext } = encrypt(plain, aad);
  return Buffer.concat([iv, tag, ciphertext]);
}

function open(buf, aad) {
  if (!Buffer.isBuffer(buf) || buf.length < IV_LEN + TAG_LEN) throw new Error('campo cifrado inválido');
  return decrypt(
    { iv: buf.subarray(0, IV_LEN), tag: buf.subarray(IV_LEN, IV_LEN + TAG_LEN), ciphertext: buf.subarray(IV_LEN + TAG_LEN) },
    aad,
  );
}

/** Índice cego (HMAC-SHA256): permite buscar por CPF sem armazená-lo em claro. */
const BLIND_KEY = Buffer.from(config.blindIndexKey, 'hex');
const blindIndex = (value) => crypto.createHmac('sha256', BLIND_KEY).update(String(value)).digest();

module.exports = { encrypt, decrypt, seal, open, blindIndex, IV_LEN, TAG_LEN };
