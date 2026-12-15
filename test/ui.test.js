'use strict';
// Teste de fumaça da interface: módulos ES reais do front-end, num DOM simulado (jsdom), falando com o servidor real.
process.env.NODE_ENV = 'test';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');
const { JSDOM } = require('jsdom');

const { createApp } = require('../src/app');
const { pool, query } = require('../src/db');

let server; let base; let dom; let win; let doc;
let jar = '';
const realFetch = globalThis.fetch;
const setIntervalReal = globalThis.setInterval;
// o contador de sessão do front-end não pode manter o processo de teste vivo
globalThis.setInterval = (...a) => { const t = setIntervalReal(...a); if (t.unref) t.unref(); return t; };

const esperar = async (cond, ms = 6000, msg = 'condição') => {
  const t0 = Date.now();
  for (;;) {
    try { const v = cond(); if (v) return v; } catch { /* ainda não */ }
    if (Date.now() - t0 > ms) throw new Error(`Tempo esgotado esperando: ${msg}\nHTML: ${doc.getElementById('app').innerHTML.slice(0, 600)}`);
    await new Promise((r) => setTimeout(r, 25));
  }
};
const $ = (s) => doc.querySelector(s);
const $$ = (s) => [...doc.querySelectorAll(s)];
const porTexto = (sel, txt) => $$(sel).find((e) => e.textContent.trim() === txt || e.textContent.includes(txt));
const digitar = (id, v) => { const el = doc.getElementById(id); el.value = v; el.dispatchEvent(new win.Event('input', { bubbles: true })); };
const enviarForm = (f) => f.dispatchEvent(new win.Event('submit', { bubbles: true, cancelable: true }));

async function entrar(email, senha) {
  await esperar(() => $('.auth'), 6000, 'tela de login');
  digitar('email', email); digitar('senha', senha);
  enviarForm($('form'));
}
async function sair() {
  porTexto('.sidebar button', 'Sair').click();
  await esperar(() => $('.auth'), 6000, 'volta ao login');
}

before(async () => {
  assert.equal(spawnSync('node', ['scripts/seed.js', '--reset'], { env: process.env, encoding: 'utf8' }).status, 0);
  server = http.createServer(createApp());
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${server.address().port}`;

  dom = new JSDOM(fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8').replace(/<script[^>]*><\/script>/, ''), { url: `${base}/`, pretendToBeVisual: true });
  win = dom.window; doc = win.document;
  win.open = () => null; // popups não existem no jsdom
  Object.assign(globalThis, { window: win, document: doc, location: win.location, history: win.history, Node: win.Node, HTMLElement: win.HTMLElement });
  Object.defineProperty(globalThis, 'navigator', { value: win.navigator, configurable: true });
  globalThis.fetch = async (u, o = {}) => {
    const r = await realFetch(new URL(u, base), { ...o, headers: { ...(o.headers || {}), ...(jar ? { cookie: jar } : {}) }, redirect: 'manual' });
    for (const c of r.headers.getSetCookie?.() || []) {
      const [par] = c.split(';'); const [k, v] = par.split('=');
      if (k === 'se_token') jar = v ? `se_token=${v}` : '';
    }
    return r;
  };
  await import(pathToFileURL(path.join(__dirname, '../public/js/main.js')).href);
});
after(async () => { globalThis.fetch = realFetch; await new Promise((ok) => server.close(ok)); await pool.end(); win.close(); });

test('login mostra erro claro com senha errada e contas de demonstração só em modo dev', async () => {
  await esperar(() => $('.auth'), 6000, 'login');
  assert.ok($('details.demo'), 'painel de contas de demonstração (modo dev)');
  await entrar('maria.souza@secureexam.dev', 'senha-errada-123');
  await esperar(() => $('.note.err'), 6000, 'mensagem de erro');
  assert.match($('.note.err').textContent, /incorretos/);
});

test('paciente: linha do tempo, laudo bloqueado, resumo e histórico de acessos', async () => {
  await entrar('maria.souza@secureexam.dev', 'Paciente2026Segura');
  await esperar(() => $$('.exam').length === 5, 6000, '5 cartões de exame');
  assert.match($('.main h1').textContent, /Olá, Maria/);
  assert.equal($$('.exam.locked').length, 1);
  const bloqueado = $('.exam.locked');
  assert.match(bloqueado.textContent, /Raio-X de tórax/);
  assert.match(bloqueado.textContent, /Aguardando assinatura médica/);
  assert.equal(bloqueado.querySelector('button').disabled, true);
  assert.match($('.side-card').textContent, /AES-256-GCM/);
  assert.match($('.side-card').textContent, /URL pré-assinada · 15 min/);
  assert.match($('.chip.warn').textContent, /Sem TLS/); // http local

  const hemo = $$('article.card').find((a) => a.textContent.includes('Hemograma completo'));
  hemo.querySelector('button[aria-expanded]').click();
  await esperar(() => !hemo.querySelector('.resumo').hidden, 6000, 'resumo');
  assert.match(hemo.querySelector('.resumo').textContent, /Valores dentro da normalidade/);

  win.location.hash = '#/acessos';
  await esperar(() => $('table.t'), 6000, 'tabela de acessos');
  assert.match($('table.t').textContent, /Entrada na conta/);
  assert.match($('table.t').textContent, /Profissional de saúde/);
});

test('XSS: texto vindo do servidor nunca vira HTML', async () => {
  const malicioso = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
  await query("UPDATE exames_medicos SET tipo_procedimento=$1 WHERE tipo_procedimento='Glicemia em jejum' AND id_paciente=(SELECT id_paciente FROM pacientes WHERE cpf_hash IS NOT NULL LIMIT 1)", [malicioso]);
  win.location.hash = '#/perfil'; await esperar(() => /Meu perfil/.test($('.main h1')?.textContent || ''), 6000, 'perfil');
  win.location.hash = '#/exames';
  await esperar(() => $$('.exam').length >= 5, 6000, 'lista');
  assert.equal($$('.main img').length, 0);
  assert.equal(win.__xss, undefined);
});

test('médico: fila, assinatura A3 pela interface e liberação do laudo', async () => {
  await sair();
  await entrar('ana.lima@secureexam.dev', 'Medico2026Segura');
  await esperar(() => $('.sign'), 6000, 'painel do assinador');
  assert.match($('.main h1').textContent, /Laudos para assinar/);
  assert.match($('.page-head p').textContent, /Dra\. Ana Lima · CRM-AP 12345/);
  const selecionada = await esperar(() => $('tr.sel'), 6000, 'linha selecionada');
  assert.match(selecionada.textContent, /Pendente de assinatura/);
  const btn = await esperar(() => { const b = porTexto('.sign button', 'Assinar com certificado A3'); return b && !b.disabled ? b : null; }, 6000, 'botão habilitado');
  assert.match($('.sign').textContent, /A chave privada nunca sai do token/);
  const tipo = selecionada.children[1].textContent;
  const idsPendentes = (await query("SELECT count(*)::int n FROM exames_medicos WHERE status_assinatura='PENDENTE'")).rows[0].n;
  btn.click();
  await esperar(() => /assinado em/i.test($('.sign .note')?.textContent || ''), 8000, 'laudo assinado');
  assert.match($('.sign').textContent, /liberado para o paciente/);
  const depois = (await query("SELECT count(*)::int n FROM exames_medicos WHERE status_assinatura='PENDENTE'")).rows[0].n;
  assert.equal(depois, idsPendentes - 1, `o exame "${tipo}" deveria ter sido assinado`);
  assert.ok((await query("SELECT 1 FROM logs_acesso WHERE acao='ASSINATURA' ORDER BY id_log DESC LIMIT 1")).rowCount);
});

test('médico: envia novo laudo pela interface', async () => {
  win.location.hash = '#/enviar';
  await esperar(() => doc.getElementById('arquivo'), 6000, 'formulário de envio');
  assert.match($('.main h1').textContent, /Enviar laudo/);
  assert.ok(doc.getElementById('cpf') && doc.getElementById('tipo') && doc.getElementById('resumo'));
  digitar('cpf', '12345678909');
  assert.equal(doc.getElementById('cpf').value, '123.456.789-09'); // máscara
  enviarForm($('form')); // sem arquivo → mensagem de validação
  await esperar(() => $('.note.err'), 3000, 'validação do arquivo');
  assert.match($('.note.err').textContent, /Anexe o arquivo/);
});

test('administrador: governança com texto cifrado e trilha de auditoria; usuários', async () => {
  await sair();
  await entrar('admin@secureexam.dev', 'Admin2026Segura');
  await esperar(() => $('.cifra code'), 6000, 'bloco de texto cifrado');
  assert.match($('.cifra code').textContent, /^\\x[0-9a-f]+….*AES-256-GCM/);
  assert.doesNotMatch($('.cifra').textContent, /Valores dentro|Sem alterações/);
  const linhas = $$('section[aria-label="Trilha de auditoria"] tbody tr');
  assert.ok(linhas.length >= 5, 'linhas de auditoria');
  assert.match($('section[aria-label="Trilha de auditoria"]').textContent, /somente leitura/);
  assert.ok($$('.badge.err').length >= 1, 'badge de acesso negado em vermelho');
  assert.match($('.side-card').textContent, /Gerencia cadastros e consulta logs/);

  win.location.hash = '#/usuarios';
  await esperar(() => /^Usuários$/.test($('.main h1')?.textContent || '') && $$('table.t tbody tr').length >= 7, 6000, 'lista de usuários');
  assert.ok(porTexto('table.t td', 'Você'), 'o admin não pode desativar a si mesmo');
});

test('RBAC na interface: paciente é redirecionado para a própria área', async () => {
  await sair();
  await entrar('maria.souza@secureexam.dev', 'Paciente2026Segura');
  await esperar(() => $$('.exam').length, 6000, 'área do paciente');
  win.location.hash = '#/governanca';
  await esperar(() => win.location.hash === '#/exames', 4000, 'redirecionamento');
  assert.equal($('.cifra'), null);
});

test('responsivo: shell traz barra inferior e topo para celular', async () => {
  assert.ok($('.m-top h1') && $('.tabbar a'));
  assert.equal($$('.tabbar a').length, 3);
  assert.equal($('.tabbar a[aria-current="page"]').textContent, 'Meus exames');
});
