// Assinatura com certificado ICP-Brasil A3.
//  - modo "producao": componente Web PKI (Lacuna) conversa com o token/smartcard; a chave privada NUNCA sai do dispositivo
//    e o PIN é pedido pela janela segura do token (esta aplicação não o vê).
//  - modo "dev": assinador SIMULADO no servidor (somente desenvolvimento), para exercitar o fluxo sem token físico.
import { post } from './api.js';

let pkiPromessa = null;
let rejeitarAtual = null;

function carregarScript(url) {
  return new Promise((ok, falha) => {
    if (window.LacunaWebPKI) return ok();
    const s = document.createElement('script');
    s.src = url; s.async = true; s.onload = () => ok();
    s.onerror = () => falha(new Error('Não foi possível carregar o componente Web PKI. Verifique a conexão e o CSP.'));
    document.head.append(s);
  });
}

function iniciarPki(cfg) {
  if (pkiPromessa) return pkiPromessa;
  pkiPromessa = (async () => {
    if (!cfg.assinatura.licenca) throw new Error('Licença do Web PKI não configurada no servidor (LACUNA_LICENSE).');
    await carregarScript(cfg.assinatura.scriptWebPki);
    const pki = new window.LacunaWebPKI(cfg.assinatura.licenca);
    await new Promise((ok, falha) => {
      pki.init({
        ready: ok,
        notInstalled: () => falha(new Error('O componente Web PKI não está instalado neste computador.')),
        defaultError: (m) => (rejeitarAtual ? rejeitarAtual(new Error(String(m))) : falha(new Error(String(m)))),
      });
    });
    return pki;
  })().catch((e) => { pkiPromessa = null; throw e; });
  return pkiPromessa;
}

/** Converte a chamada em estilo "callback.success()" do Web PKI em Promise, com limite de tempo. */
const chamar = (op, ms = 90_000) => new Promise((ok, falha) => {
  const t = setTimeout(() => falha(new Error('O token não respondeu. Verifique se está conectado e tente novamente.')), ms);
  rejeitarAtual = (e) => { clearTimeout(t); falha(e); };
  op.success((v) => { clearTimeout(t); rejeitarAtual = null; ok(v); });
});

const hexParaBase64 = (hex) => btoa(String.fromCharCode(...hex.match(/../g).map((b) => parseInt(b, 16))));

export async function detectar(cfg) {
  if (cfg.assinatura.modo === 'dev') return { modo: 'dev', certificados: [{ id: 'dev', rotulo: 'Certificado de teste (simulado)' }] };
  const pki = await iniciarPki(cfg);
  const certs = await chamar(pki.listCertificates({ filter: pki.filters.isWithinValidity }));
  return { modo: 'producao', certificados: certs.map((c) => ({ id: c.thumbprint, rotulo: `${c.subjectName} (emitido por ${c.issuerName})` })) };
}

/** Devolve { assinatura, certificado, cadeia } prontos para o servidor validar. */
export async function assinar(cfg, { exameId, hashSha256, certId }) {
  if (cfg.assinatura.modo === 'dev') return post('/api/dev/assinatura-simulada', { exameId });
  const pki = await iniciarPki(cfg);
  const certificado = await chamar(pki.readCertificate(certId));
  const assinatura = await chamar(pki.signHash({ thumbprint: certId, hash: hexParaBase64(hashSha256), digestAlgorithm: 'SHA-256' }));
  return { assinatura, certificado, cadeia: [] };
}
