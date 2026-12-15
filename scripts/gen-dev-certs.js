'use strict';
/**
 * Gera uma PKI de TESTE: AC Raiz DEV -> AC Intermediária DEV -> certificados de médicos (CRM 12345 e 67890),
 * com a política "2.16.76.1.2.3.1" (família A3 da ICP-Brasil). NÃO é ICP-Brasil e NÃO tem validade legal:
 * serve apenas para exercitar o fluxo de assinatura e a validação de cadeia no servidor.
 */
require('dotenv').config();
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const forge = require('node-forge');

const { pki, asn1 } = forge;
const devDir = path.resolve(process.env.DEV_CERTS_DIR || './certs/dev');
const trustDir = path.resolve(process.env.TRUST_ANCHORS_DIR || './certs/trust');
fs.mkdirSync(devDir, { recursive: true });
fs.mkdirSync(trustDir, { recursive: true });

const serial = () => '0' + crypto.randomBytes(15).toString('hex');
const attrs = (cn, ou) => [
  { shortName: 'C', value: 'BR' },
  { shortName: 'O', value: 'SecureExam DEV - NAO E ICP-BRASIL' },
  ...(ou ? [{ shortName: 'OU', value: ou }] : []),
  { shortName: 'CN', value: cn },
];

function emitir({ cn, ou, pub, issuer, issuerKey, extensions, anos }) {
  const cert = pki.createCertificate();
  cert.publicKey = pub;
  cert.serialNumber = serial();
  cert.validity.notBefore = new Date(Date.now() - 24 * 3600 * 1000);
  cert.validity.notAfter = new Date(Date.now() + anos * 365 * 24 * 3600 * 1000);
  cert.setSubject(attrs(cn, ou));
  cert.setIssuer(issuer ? issuer.subject.attributes : attrs(cn, ou));
  cert.setExtensions(extensions);
  cert.sign(issuerKey, forge.md.sha256.create());
  return cert;
}

const politicaA3 = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
  asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer('2.16.76.1.2.3.1').getBytes()),
  ]),
]);

console.log('Gerando chaves RSA 2048 (leva alguns segundos)...');
const kRoot = pki.rsa.generateKeyPair(2048);
const root = emitir({
  cn: 'AC Raiz DEV', pub: kRoot.publicKey, issuerKey: kRoot.privateKey, anos: 10,
  extensions: [{ name: 'basicConstraints', cA: true, critical: true }, { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true }, { name: 'subjectKeyIdentifier' }],
});
const kInter = pki.rsa.generateKeyPair(2048);
const inter = emitir({
  cn: 'AC Intermediaria DEV', pub: kInter.publicKey, issuer: root, issuerKey: kRoot.privateKey, anos: 5,
  extensions: [{ name: 'basicConstraints', cA: true, pathLenConstraint: 0, critical: true }, { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true }, { name: 'subjectKeyIdentifier' }],
});

const w = (f, s) => fs.writeFileSync(path.join(devDir, f), s, { mode: 0o600 });
w('root.pem', pki.certificateToPem(root));
w('intermediate.pem', pki.certificateToPem(inter));
fs.writeFileSync(path.join(trustDir, 'dev-root.pem'), pki.certificateToPem(root)); // âncora de confiança (apenas DEV)

for (const [crm, nome] of [['12345', 'ANA LIMA'], ['67890', 'PAULO REIS']]) {
  const k = pki.rsa.generateKeyPair(2048);
  const leaf = emitir({
    cn: `${nome} CRM-AP ${crm}`, ou: 'Medico A3 (teste)', pub: k.publicKey, issuer: inter, issuerKey: kInter.privateKey, anos: 3,
    extensions: [
      { name: 'basicConstraints', cA: false, critical: true },
      { name: 'keyUsage', digitalSignature: true, nonRepudiation: true, critical: true },
      { id: '2.5.29.32', critical: false, value: politicaA3 }, // certificatePolicies: 2.16.76.1.2.3.1 (A3)
    ],
  });
  w(`${crm}.pem`, pki.certificateToPem(leaf));
  w(`${crm}.key`, pki.privateKeyToPem(k.privateKey));
  console.log(`  ✔ certificado de teste do CRM ${crm} (${nome})`);
}
console.log(`Pronto. Certificados em ${devDir}; âncora de confiança em ${trustDir}.`);
