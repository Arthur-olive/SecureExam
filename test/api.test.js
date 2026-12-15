'use strict';
process.env.NODE_ENV = 'test';
const { test, before, after, describe } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const forge = require('node-forge');

const config = require('../src/config');
const { createApp } = require('../src/app');
const { pool, query } = require('../src/db');
const { gerarPdf } = require('../src/utils/pdf');
const mailer = require('../src/services/mailer');
const cpfUtil = require('../src/utils/cpf');

let server; let base;
const SENHA = { admin: 'Admin2026Segura', medico: 'Medico2026Segura', paciente: 'Paciente2026Segura' };

class Cliente {
  constructor() { this.cookie = null; this.token = null; }
  async req(metodo, rota, { json, form, headers = {}, csrf = true } = {}) {
    const h = { ...headers };
    if (this.cookie) h.cookie = this.cookie;
    if (csrf && metodo !== 'GET') h['x-requested-with'] = 'SecureExam';
    let body;
    if (json !== undefined) { h['content-type'] = 'application/json'; body = JSON.stringify(json); }
    if (form) body = form;
    const r = await fetch(base + rota, { method: metodo, headers: h, body, redirect: 'manual' });
    const sc = r.headers.getSetCookie?.() || [];
    const t = sc.find((c) => c.startsWith('se_token='));
    if (t) { this.token = t.split(';')[0].slice(9); this.cookie = t.split(';')[0]; this.setCookie = t; }
    let dados = null;
    const ct = r.headers.get('content-type') || '';
    if (ct.includes('json')) dados = await r.json(); else if (r.status !== 204) dados = Buffer.from(await r.arrayBuffer());
    return { status: r.status, dados, headers: r.headers };
  }
  get(r, o) { return this.req('GET', r, o); }
  post(r, json, o) { return this.req('POST', r, { json, ...o }); }
  async login(email, senha) { const r = await this.post('/api/auth/login', { email, senha }); assert.equal(r.status, 200, JSON.stringify(r.dados)); return this; }
}
const entrar = (email, senha) => new Cliente().login(email, senha);
const exameDe = async (tipo, email) => (await query(
  `SELECT e.* FROM exames_medicos e JOIN pacientes p ON p.id_paciente=e.id_paciente JOIN usuarios u ON u.id_usuario=p.id_usuario
    WHERE e.tipo_procedimento=$1 AND u.email=$2`, [tipo, email])).rows[0];
function multipart(campos, arquivo) {
  const f = new FormData();
  for (const [k, v] of Object.entries(campos)) f.append(k, v);
  if (arquivo) f.append('arquivo', new Blob([arquivo.buffer], { type: arquivo.mime }), arquivo.nome);
  return f;
}

before(async () => {
  const r = spawnSync('node', ['scripts/seed.js', '--reset'], { env: process.env, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr || r.stdout);
  server = http.createServer(createApp());
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(async () => { await new Promise((ok) => server.close(ok)); await pool.end(); });

describe('Autenticação e sessão (JWT + bcrypt)', () => {
  test('login válido grava cookie HttpOnly/SameSite=Strict e JWT expira em 30 min', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    assert.match(c.setCookie, /HttpOnly/i);
    assert.match(c.setCookie, /SameSite=Strict/i);
    const p = JSON.parse(Buffer.from(c.token.split('.')[1], 'base64url').toString());
    assert.equal(p.exp - p.iat, 30 * 60);
    assert.ok(p.jti);
  });
  test('senha incorreta → 401 sem revelar se o e-mail existe', async () => {
    const a = await new Cliente().post('/api/auth/login', { email: 'maria.souza@secureexam.dev', senha: 'errada12345' });
    const b = await new Cliente().post('/api/auth/login', { email: 'ninguem@secureexam.dev', senha: 'errada12345' });
    assert.equal(a.status, 401); assert.equal(b.status, 401);
    assert.equal(a.dados.mensagem, b.dados.mensagem);
  });
  test('hash bcrypt com custo 12 e salt único por usuário', async () => {
    const r = await query('SELECT senha_hash FROM usuarios');
    for (const { senha_hash: h } of r.rows) assert.match(h, /^\$2[aby]\$12\$/);
    assert.equal(new Set(r.rows.map((x) => x.senha_hash)).size, r.rowCount);
  });
  test('logout revoga o token (blacklist): reuso → 401', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const tk = c.token;
    assert.equal((await c.post('/api/auth/logout')).status, 204);
    const r = await fetch(`${base}/api/exames`, { headers: { authorization: `Bearer ${tk}` } });
    assert.equal(r.status, 401);
    assert.equal((await r.json()).codigo, 'SESSAO_ENCERRADA');
  });
  test('sessão por cookie sem cabeçalho anti-CSRF é bloqueada em ações que alteram dados', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const r = await c.req('POST', '/api/auth/logout', { csrf: false });
    assert.equal(r.status, 403); assert.equal(r.dados.codigo, 'CSRF');
  });
  test('cabeçalhos de segurança (CSP, sem x-powered-by)', async () => {
    const r = await fetch(`${base}/api/saude`);
    assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(r.headers.get('x-powered-by'), null);
    assert.equal(r.headers.get('cache-control'), 'no-store');
  });
});

describe('RBAC e isolamento (HTTP 403)', () => {
  test('paciente não acessa rotas administrativas e a tentativa é auditada', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const r = await c.get('/api/admin/usuarios');
    assert.equal(r.status, 403);
    const l = await query("SELECT 1 FROM logs_acesso l JOIN usuarios u USING (id_usuario) WHERE u.email='maria.souza@secureexam.dev' AND l.acao='ACESSO_NEGADO'");
    assert.ok(l.rowCount >= 1);
  });
  test('usuário não acessa o exame de terceiros → 403', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const alheio = await exameDe('Hemograma completo', 'carla.nunes@secureexam.dev');
    assert.equal((await c.get(`/api/exames/${alheio.id_exame}`)).status, 403);
    assert.equal((await c.get(`/api/exames/${alheio.id_exame}/arquivo`)).status, 403);
  });
  test('médico só vê exames dos seus atendimentos; paciente não envia laudo', async () => {
    const paulo = await entrar('paulo.reis@secureexam.dev', SENHA.medico);
    const lista = await paulo.get('/api/exames');
    assert.deepEqual(lista.dados.map((e) => e.tipo), ['Perfil lipídico']);
    const maria = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const r = await maria.req('POST', '/api/exames', { form: multipart({}, null) });
    assert.equal(r.status, 403);
  });
  test('o administrador não tem acesso ao conteúdo clínico', async () => {
    const adm = await entrar('admin@secureexam.dev', SENHA.admin);
    const ex = await exameDe('Hemograma completo', 'maria.souza@secureexam.dev');
    assert.equal((await adm.get(`/api/exames/${ex.id_exame}`)).status, 403);
    assert.equal((await adm.get('/api/exames')).status, 403);
    const cif = await adm.get('/api/admin/exames-cifrados');
    assert.equal(cif.status, 200);
    const txt = JSON.stringify(cif.dados);
    assert.ok(!/Valores dentro|Sem alterações|Glicemia de/.test(txt));
    assert.match(cif.dados[0].diagnosticoCifrado, /^\\x[0-9a-f]+…$/);
    assert.equal(cif.dados[0].ivBits, 96); assert.equal(cif.dados[0].tagBits, 128);
  });
  test('desativar a conta derruba a sessão na hora', async () => {
    const adm = await entrar('admin@secureexam.dev', SENHA.admin);
    const c = await entrar('pedro.alves@secureexam.dev', SENHA.paciente);
    const id = (await query("SELECT id_usuario FROM usuarios WHERE email='pedro.alves@secureexam.dev'")).rows[0].id_usuario;
    assert.equal((await adm.req('PATCH', `/api/admin/usuarios/${id}`, { json: { ativo: false } })).status, 200);
    assert.equal((await c.get('/api/exames')).status, 401);
    await adm.req('PATCH', `/api/admin/usuarios/${id}`, { json: { ativo: true } });
  });
});

describe('Criptografia em repouso (AES-256-GCM)', () => {
  test('dados sensíveis ilegíveis em consulta SQL direta (CipherText)', async () => {
    const r = await query(`SELECT e.diagnostico_cifrado, e.iv_nonce, e.auth_tag, p.nome_cifrado, p.cpf_cifrado, p.telefone_cifrado
                             FROM exames_medicos e JOIN pacientes p USING (id_paciente)`);
    assert.ok(r.rowCount >= 8);
    for (const row of r.rows) {
      assert.ok(Buffer.isBuffer(row.diagnostico_cifrado));
      assert.equal(row.iv_nonce.length, 12);   // IV de 96 bits
      assert.equal(row.auth_tag.length, 16);   // tag de 128 bits
      const tudo = Buffer.concat([row.diagnostico_cifrado, row.nome_cifrado, row.cpf_cifrado, row.telefone_cifrado]).toString('latin1');
      assert.ok(!/Maria|Souza|Mendes|Nunes|Alves|Glicemia|Valores|Sem alterações|12345678909|99999/.test(tudo));
    }
  });
  test('IV é único por registro', async () => {
    const r = await query('SELECT iv_nonce FROM exames_medicos');
    assert.equal(new Set(r.rows.map((x) => x.iv_nonce.toString('hex'))).size, r.rowCount);
  });
  test('adulterar o texto cifrado no banco é detectado (GCM autentica)', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const ex = await exameDe('Hemograma completo', 'maria.souza@secureexam.dev');
    assert.equal((await c.get(`/api/exames/${ex.id_exame}`)).dados.diagnostico, 'Valores dentro da normalidade.');
    const adulterado = Buffer.from(ex.diagnostico_cifrado); adulterado[0] ^= 0xff;
    await query('UPDATE exames_medicos SET diagnostico_cifrado=$2 WHERE id_exame=$1', [ex.id_exame, adulterado]);
    assert.equal((await c.get(`/api/exames/${ex.id_exame}`)).status, 500);
    await query('UPDATE exames_medicos SET diagnostico_cifrado=$2 WHERE id_exame=$1', [ex.id_exame, ex.diagnostico_cifrado]);
    assert.equal((await c.get(`/api/exames/${ex.id_exame}`)).status, 200);
  });
});

describe('Paciente: linha do tempo, bloqueio do laudo e link temporário', () => {
  test('lista só os próprios exames e marca o não assinado como bloqueado', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const r = await c.get('/api/exames');
    assert.equal(r.dados.length, 5);
    const rx = r.dados.find((e) => e.tipo === 'Raio-X de tórax');
    assert.equal(rx.bloqueado, true); assert.equal(rx.status, 'PENDENTE');
    assert.equal(r.dados.find((e) => e.tipo === 'Hemograma completo').bloqueado, false);
  });
  test('RF11: laudo pendente não é liberado ao paciente (403 LAUDO_BLOQUEADO) nem seu diagnóstico', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const ex = await exameDe('Raio-X de tórax', 'maria.souza@secureexam.dev');
    const r = await c.get(`/api/exames/${ex.id_exame}/arquivo`);
    assert.equal(r.status, 403); assert.equal(r.dados.codigo, 'LAUDO_BLOQUEADO');
    assert.equal((await c.get(`/api/exames/${ex.id_exame}`)).dados.diagnostico, undefined);
  });
  test('RF12: laudo assinado entrega URL temporária (15 min) que baixa o PDF; link adulterado é recusado', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const ex = await exameDe('Hemograma completo', 'maria.souza@secureexam.dev');
    const r = await c.get(`/api/exames/${ex.id_exame}/arquivo?modo=baixar`);
    assert.equal(r.status, 200); assert.equal(r.dados.validadeSegundos, 900);
    assert.ok(Math.abs(new Date(r.dados.expiraEm) - Date.now() - 900_000) < 5000);
    const f = await fetch(base + r.dados.url);
    assert.equal(f.status, 200);
    assert.match(f.headers.get('content-disposition'), /^attachment/);
    assert.equal(Buffer.from(await f.arrayBuffer()).subarray(0, 5).toString(), '%PDF-');
    const ruim = await fetch(base + r.dados.url.slice(0, -3) + 'AAA');
    assert.equal(ruim.status, 403);
  });
  test('LGPD: o paciente vê o histórico de acessos ao seu exame sem IP de terceiros', async () => {
    const c = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    const r = await c.get('/api/auth/meus-acessos');
    assert.equal(r.status, 200);
    assert.ok(r.dados.some((l) => !l.proprio && l.acao === 'UPLOAD'));
    assert.ok(r.dados.filter((l) => !l.proprio).every((l) => l.ip === null));
  });
});

describe('Médico: envio de laudo e assinatura A3 (HTTP 422/403)', () => {
  let exameId;
  const pdf = gerarPdf('Laudo de teste', ['Conteúdo para assinatura']);
  const cpfMaria = cpfUtil.digitos('123.456.789-09');

  test('envia laudo (PDF) para o paciente pelo CPF; fica PENDENTE e o hash é gravado', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const r = await ana.req('POST', '/api/exames', { form: multipart({ cpfPaciente: cpfMaria, tipoProcedimento: 'Ressonância de joelho', dataRealizacao: '2026-12-14', diagnostico: 'Sem lesões ligamentares.' }, { buffer: pdf, mime: 'application/pdf', nome: 'laudo.pdf' }) });
    assert.equal(r.status, 201, JSON.stringify(r.dados));
    assert.equal(r.dados.status, 'PENDENTE'); assert.equal(r.dados.paciente, 'Maria Souza');
    exameId = r.dados.id;
    const row = (await query('SELECT hash_sha256_arquivo, chave_bucket_s3 FROM exames_medicos WHERE id_exame=$1', [exameId])).rows[0];
    assert.equal(row.hash_sha256_arquivo, crypto.createHash('sha256').update(pdf).digest('hex'));
  });
  test('rejeita arquivo que não é PDF/imagem/DICOM (verifica o conteúdo, não a extensão) → 415', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const r = await ana.req('POST', '/api/exames', { form: multipart({ cpfPaciente: cpfMaria, tipoProcedimento: 'Teste', dataRealizacao: '2026-12-14' }, { buffer: Buffer.from('MZ\x90 executavel'), mime: 'application/pdf', nome: 'falso.pdf' }) });
    assert.equal(r.status, 415);
  });
  test('assinatura simples (sem certificado) → 422 ASSINATURA_NAO_QUALIFICADA', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const r = await ana.post(`/api/exames/${exameId}/assinatura/concluir`, { assinatura: 'YXNzaW5hdHVyYS1zaW1wbGVz' });
    assert.equal(r.status, 422); assert.equal(r.dados.codigo, 'ASSINATURA_NAO_QUALIFICADA');
  });
  test('perfil não médico tentando assinar → 403', async () => {
    const maria = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    assert.equal((await maria.post(`/api/exames/${exameId}/assinatura/concluir`, {})).status, 403);
  });
  test('certificado fora da cadeia ICP-Brasil (autoassinado) → 422 CADEIA_INVALIDA', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const k = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = k.publicKey; cert.serialNumber = '0a1b2c3d';
    cert.validity.notBefore = new Date(Date.now() - 86400000); cert.validity.notAfter = new Date(Date.now() + 86400000 * 30);
    const at = [{ shortName: 'CN', value: 'Impostor' }]; cert.setSubject(at); cert.setIssuer(at);
    cert.sign(k.privateKey, forge.md.sha256.create());
    const der = Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes(), 'binary').toString('base64');
    const ass = crypto.sign('sha256', pdf, crypto.createPrivateKey(forge.pki.privateKeyToPem(k.privateKey))).toString('base64');
    const r = await ana.post(`/api/exames/${exameId}/assinatura/concluir`, { assinatura: ass, certificado: der });
    assert.equal(r.status, 422); assert.equal(r.dados.codigo, 'CADEIA_INVALIDA');
  });
  test('assinatura que não confere com o conteúdo do laudo → 422 ASSINATURA_INVALIDA', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const s = (await ana.post('/api/dev/assinatura-simulada', { exameId })).dados;
    const outraAssinatura = crypto.sign('sha256', Buffer.from('outro documento'), crypto.createPrivateKey(require('node:fs').readFileSync('certs/dev/12345.key'))).toString('base64');
    const r = await ana.post(`/api/exames/${exameId}/assinatura/concluir`, { assinatura: outraAssinatura, certificado: s.certificado, cadeia: s.cadeia });
    assert.equal(r.status, 422); assert.equal(r.dados.codigo, 'ASSINATURA_INVALIDA');
  });
  test('certificado válido de OUTRO médico → 422 CERTIFICADO_DE_OUTRO_PROFISSIONAL', async () => {
    const paulo = await entrar('paulo.reis@secureexam.dev', SENHA.medico);
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const fs = require('node:fs');
    const { X509Certificate } = crypto;
    const certPaulo = new X509Certificate(fs.readFileSync('certs/dev/67890.pem'));
    const inter = new X509Certificate(fs.readFileSync('certs/dev/intermediate.pem'));
    const ass = crypto.sign('sha256', pdf, crypto.createPrivateKey(fs.readFileSync('certs/dev/67890.key'))).toString('base64');
    const r = await ana.post(`/api/exames/${exameId}/assinatura/concluir`, { assinatura: ass, certificado: certPaulo.raw.toString('base64'), cadeia: [inter.raw.toString('base64')] });
    assert.equal(r.status, 422); assert.equal(r.dados.codigo, 'CERTIFICADO_DE_OUTRO_PROFISSIONAL');
    assert.equal((await paulo.post(`/api/exames/${exameId}/assinatura/iniciar`, {})).status, 403); // exame de outro médico
  });
  test('assinatura A3 válida (cadeia + política A3 + assinatura) → ASSINADO_A3 e laudo liberado ao paciente', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const ini = await ana.post(`/api/exames/${exameId}/assinatura/iniciar`, {});
    assert.equal(ini.dados.algoritmo, 'SHA-256');
    const s = (await ana.post('/api/dev/assinatura-simulada', { exameId })).dados;
    const r = await ana.post(`/api/exames/${exameId}/assinatura/concluir`, { assinatura: s.assinatura, certificado: s.certificado, cadeia: s.cadeia });
    assert.equal(r.status, 200, JSON.stringify(r.dados));
    assert.equal(r.dados.status, 'ASSINADO_A3'); assert.equal(r.dados.bloqueado, false);
    assert.equal((await ana.post(`/api/exames/${exameId}/assinatura/concluir`, s)).status, 409); // não assina duas vezes
    const maria = await entrar('maria.souza@secureexam.dev', SENHA.paciente);
    assert.equal((await maria.get(`/api/exames/${exameId}/arquivo`)).status, 200);
    assert.equal((await maria.get(`/api/exames/${exameId}`)).dados.diagnostico, 'Sem lesões ligamentares.');
    const log = await query("SELECT 1 FROM logs_acesso WHERE id_exame=$1 AND acao='ASSINATURA'", [exameId]);
    assert.equal(log.rowCount, 1);
  });
  test('arquivo adulterado no storage é detectado antes de assinar → 409', async () => {
    const ana = await entrar('ana.lima@secureexam.dev', SENHA.medico);
    const r0 = await ana.req('POST', '/api/exames', { form: multipart({ cpfPaciente: cpfMaria, tipoProcedimento: 'Tomografia', dataRealizacao: '2026-12-14' }, { buffer: pdf, mime: 'application/pdf', nome: 'x.pdf' }) });
    const id = r0.dados.id;
    const chave = (await query('SELECT chave_bucket_s3 FROM exames_medicos WHERE id_exame=$1', [id])).rows[0].chave_bucket_s3;
    const storage = require('../src/services/storage');
    await storage.put(chave, Buffer.concat([await storage.get(chave), Buffer.from('ADULTERADO')]), 'application/pdf'); // vale para qualquer driver
    const s = (await ana.post('/api/dev/assinatura-simulada', { exameId: id })).dados;
    const r = await ana.post(`/api/exames/${id}/assinatura/concluir`, { assinatura: s.assinatura, certificado: s.certificado, cadeia: s.cadeia });
    assert.equal(r.status, 409); assert.equal(r.dados.codigo, 'INTEGRIDADE_COMPROMETIDA');
  });
});

describe('Administração e auditoria imutável', () => {
  test('trilha de auditoria registra IP, ação e horário', async () => {
    const adm = await entrar('admin@secureexam.dev', SENHA.admin);
    const r = await adm.get('/api/admin/logs?limite=100');
    assert.equal(r.status, 200);
    const acoes = new Set(r.dados.map((l) => l.acao));
    for (const a of ['LOGIN', 'UPLOAD', 'ASSINATURA', 'ACESSO_NEGADO']) assert.ok(acoes.has(a), `faltou ${a}`);
    assert.ok(r.dados.every((l) => l.dataHora));
  });
  test('logs_acesso é imutável (UPDATE e DELETE bloqueados pelo banco)', async () => {
    await assert.rejects(() => query("UPDATE logs_acesso SET acao='X'"), /somente leitura/);
    await assert.rejects(() => query('DELETE FROM logs_acesso'), /somente leitura/);
  });
  test('admin cria médico; não consegue desativar a si mesmo', async () => {
    const adm = await entrar('admin@secureexam.dev', SENHA.admin);
    const r = await adm.post('/api/admin/usuarios', { papel: 'MEDICO', email: 'novo.medico@secureexam.dev', senha: 'NovoMedico2026', nome: 'Dr. Novo', crm: 'CRM-AP 99999' });
    assert.equal(r.status, 201);
    const eu = (await query("SELECT id_usuario FROM usuarios WHERE email='admin@secureexam.dev'")).rows[0].id_usuario;
    assert.equal((await adm.req('PATCH', `/api/admin/usuarios/${eu}`, { json: { ativo: false } })).status, 400);
  });
});

describe('Cadastro e recuperação de senha (RF01, RF08)', () => {
  test('cadastro valida CPF, guarda dados cifrados e permite login', async () => {
    const ruim = await new Cliente().post('/api/auth/registro', { nome: 'Fulano', cpf: '111.111.111-11', email: 'f@x.com', senha: 'SenhaBoa12345' });
    assert.equal(ruim.status, 400);
    const ok = await new Cliente().post('/api/auth/registro', { nome: 'Joana Prado', cpf: '529.982.247-25', email: 'joana@secureexam.dev', senha: 'SenhaBoa12345', telefone: '(96) 98888-7777' });
    assert.equal(ok.status, 201);
    const row = (await query("SELECT p.nome_cifrado, p.cpf_cifrado FROM pacientes p JOIN usuarios u USING (id_usuario) WHERE u.email='joana@secureexam.dev'")).rows[0];
    assert.ok(!row.nome_cifrado.toString('latin1').includes('Joana') && !row.cpf_cifrado.toString('latin1').includes('52998224725'));
    const c = await entrar('joana@secureexam.dev', 'SenhaBoa12345');
    assert.equal((await c.get('/api/auth/me')).dados.usuario.nome, 'Joana Prado');
    const dup = await new Cliente().post('/api/auth/registro', { nome: 'Joana', cpf: '529.982.247-25', email: 'outra@secureexam.dev', senha: 'SenhaBoa12345' });
    assert.equal(dup.status, 409);
  });
  test('senha fraca é recusada', async () => {
    const r = await new Cliente().post('/api/auth/registro', { nome: 'Teste', cpf: '529.982.247-25', email: 'fraca@secureexam.dev', senha: 'abc123' });
    assert.equal(r.status, 400);
  });
  test('recuperação: token de uso único, resposta neutra e sessões antigas invalidadas', async () => {
    const velha = await entrar('joana@secureexam.dev', 'SenhaBoa12345');
    const neutra = await new Cliente().post('/api/auth/recuperar', { email: 'naoexiste@secureexam.dev' });
    assert.equal(neutra.status, 202);
    assert.equal((await new Cliente().post('/api/auth/recuperar', { email: 'joana@secureexam.dev' })).status, 202);
    const msg = mailer.outbox.filter((m) => m.para === 'joana@secureexam.dev').pop();
    const token = /token=([\w-]+)/.exec(msg.texto)[1];
    const stored = (await query('SELECT token_hash FROM redefinicoes_senha')).rows.map((r) => r.token_hash);
    assert.ok(!stored.includes(token)); // só o hash é armazenado
    await new Promise((ok) => setTimeout(ok, 1100)); // garante iat < senha_alterada_em
    assert.equal((await new Cliente().post('/api/auth/redefinir', { token, senha: 'NovaSenhaBoa2026' })).status, 200);
    assert.equal((await new Cliente().post('/api/auth/redefinir', { token, senha: 'OutraSenha2026x' })).status, 400); // uso único
    assert.equal((await velha.get('/api/exames')).status, 401);
    await entrar('joana@secureexam.dev', 'NovaSenhaBoa2026');
  });
});
