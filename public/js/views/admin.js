import { h, badge, dataHora, data, toast, msgErro, ocupado, campo, valor } from '../ui.js';
import { get, post, patch } from '../api.js';
import { chipPapel } from '../shell.js';

const TOM = { LOGIN: '', LOGOUT: '', VISUALIZACAO: '', ASSINATURA: '', UPLOAD: 'warn', ACESSO_NEGADO: 'err', LOGIN_FALHA: 'err', ASSINATURA_REJEITADA: 'err' };
const ACOES = ['LOGIN', 'LOGOUT', 'LOGIN_FALHA', 'UPLOAD', 'VISUALIZACAO', 'ASSINATURA', 'ASSINATURA_REJEITADA', 'ACESSO_NEGADO'];

export async function governanca() {
  const [logsIni, cifrados] = await Promise.all([get('/api/admin/logs?limite=25'), get('/api/admin/exames-cifrados')]);
  let pagina = 1; let acao = ''; let linhas = logsIni;
  const tbody = h('tbody');
  const mais = h('button', { class: 'btn ghost', type: 'button' }, 'Carregar registros mais antigos');
  const pintar = (rows, anexar) => {
    const trs = rows.map((l) => h('tr', {}, h('td', {}, dataHora(l.dataHora)), h('td', {}, l.usuario || 'Sem usuário'), h('td', {}, badge(l.acao, TOM[l.acao] ?? 'neutral')), h('td', {}, l.ip || '–')));
    if (anexar) tbody.append(...trs); else tbody.replaceChildren(...trs);
    mais.hidden = rows.length < 25;
    if (!tbody.children.length) tbody.append(h('tr', {}, h('td', { colspan: 4 }, h('div', { class: 'empty' }, 'Nenhum registro para este filtro.'))));
  };
  async function carregar(anexar) {
    const q = new URLSearchParams({ limite: '25', pagina: String(pagina) }); if (acao) q.set('acao', acao);
    try { linhas = await get(`/api/admin/logs?${q}`); pintar(linhas, anexar); } catch (e) { toast(msgErro(e), true); }
  }
  mais.addEventListener('click', () => { pagina += 1; carregar(true); });
  const filtro = h('select', { class: 'input', 'aria-label': 'Filtrar por ação', style: 'width:auto', onchange: (e) => { acao = e.target.value; pagina = 1; carregar(false); } },
    h('option', { value: '' }, 'Todas as ações'), ACOES.map((a) => h('option', { value: a }, a)));
  pintar(logsIni, false);

  const perfil = (nome, desc) => h('div', { class: 'perfil' }, h('b', {}, nome), h('span', {}, desc));
  const ex = cifrados[0];
  const esq = h('aside', { class: 'card side-card', style: 'width:440px', 'aria-label': 'Permissões por perfil' },
    h('h2', {}, 'Permissões por perfil'),
    perfil('Paciente', 'Vê e baixa apenas os próprios exames'),
    perfil('Médico', 'Acessa laudos vinculados e assina com A3'),
    perfil('Administrador', 'Gerencia cadastros e consulta logs'),
    h('div', { class: 'cifra' }, h('b', {}, 'Diagnóstico clínico (visão do administrador)'),
      h('code', {}, ex ? `${ex.diagnosticoCifrado} · bytea · ${ex.algoritmo}` : 'Nenhum exame com diagnóstico ainda'),
      h('small', {}, 'Conteúdo cifrado: ilegível sem a chave.')));
  const dir = h('section', { class: 'card col', style: 'gap:0;overflow:hidden', 'aria-label': 'Trilha de auditoria' },
    h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, 'Trilha de auditoria (LOGS_ACESSO)'), h('div', { style: 'display:flex;gap:10px;align-items:center;flex-wrap:wrap' }, filtro, badge('Registro somente leitura'))),
    h('div', { class: 'table-wrap' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['Data/hora', 'Usuário', 'Ação', 'Endereço IP'].map((c) => h('th', { scope: 'col' }, c)))), tbody)),
    h('div', { style: 'padding:14px 16px;border-top:1px solid var(--line)' }, mais));
  return {
    titulo: 'Governança e auditoria', subtitulo: 'Gestão de perfis e trilha de auditoria', chip: chipPapel('ADMIN'),
    conteudo: h('div', { class: 'row' }, esq, dir),
  };
}

export async function usuarios({ usuario }) {
  const tbody = h('tbody');
  const ROT = { PACIENTE: 'Paciente', MEDICO: 'Médico', ADMIN: 'Administrador' };
  async function carregar() {
    const lista = await get('/api/admin/usuarios');
    tbody.replaceChildren(...lista.map((u) => h('tr', {},
      h('td', {}, h('b', {}, u.nome || u.email), u.nome && h('div', { class: 'meta', style: 'color:var(--muted);font-size:12px' }, `${u.email}${u.crm ? ` · ${u.crm}` : ''}`)),
      h('td', {}, ROT[u.papel]), h('td', {}, u.ativo ? badge('Ativo') : badge('Desativado', 'neutral')), h('td', {}, data(u.criadoEm)),
      h('td', {}, u.id === usuario.id ? h('span', { style: 'color:var(--muted)' }, 'Você') : h('button', { class: `btn ${u.ativo ? 'danger' : 'ghost'}`, type: 'button', onclick: async (ev) => {
        try { await ocupado(ev.currentTarget, '…', () => patch(`/api/admin/usuarios/${u.id}`, { ativo: !u.ativo })); toast(u.ativo ? 'Conta desativada. A sessão foi encerrada.' : 'Conta reativada.'); await carregar(); }
        catch (e) { toast(msgErro(e), true); }
      } }, u.ativo ? 'Desativar' : 'Reativar')))));
  }
  const msg = h('div', { role: 'alert' });
  const btn = h('button', { class: 'btn lg', type: 'submit' }, 'Criar usuário');
  const camposMedico = h('div', { class: 'form' },
    campo({ id: 'nome', rotulo: 'Nome completo' }),
    h('div', { class: 'grid2' }, campo({ id: 'crm', rotulo: 'CRM', placeholder: 'CRM-AP 12345' }), campo({ id: 'esp', rotulo: 'Especialidade' })));
  const papel = h('select', { id: 'papel', class: 'input', onchange: (e) => { camposMedico.hidden = e.target.value !== 'MEDICO'; } },
    h('option', { value: 'MEDICO' }, 'Médico'), h('option', { value: 'ADMIN' }, 'Administrador'));
  const form = h('form', { class: 'form', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); msg.replaceChildren();
    const corpo = { papel: valor('papel'), email: valor('email'), senha: valor('senha') };
    if (corpo.papel === 'MEDICO') Object.assign(corpo, { nome: valor('nome'), crm: valor('crm'), especialidade: valor('esp') || undefined });
    try { await ocupado(btn, 'Criando…', () => post('/api/admin/usuarios', corpo)); toast('Usuário criado.'); e.target.reset(); camposMedico.hidden = false; await carregar(); }
    catch (err) { const det = err.detalhes?.map((d) => `${d.campo}: ${d.mensagem}`).join(' · '); msg.replaceChildren(h('div', { class: 'note err' }, det || msgErro(err))); }
  } },
    h('div', { class: 'field' }, h('label', { for: 'papel' }, 'Perfil'), papel), camposMedico,
    campo({ id: 'email', rotulo: 'E-mail', tipo: 'email', autocomplete: 'off' }),
    campo({ id: 'senha', rotulo: 'Senha inicial', tipo: 'password', autocomplete: 'new-password', dica: 'Mínimo de 10 caracteres, com letras e números.' }), msg, btn);
  await carregar();
  return {
    titulo: 'Usuários', subtitulo: 'Cadastre profissionais e administradores; pacientes criam a própria conta', chip: chipPapel('ADMIN'),
    conteudo: h('div', { class: 'row' },
      h('section', { class: 'card col', style: 'gap:0;overflow:hidden' }, h('div', { class: 'table-wrap' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['Usuário', 'Perfil', 'Situação', 'Criado em', ''].map((c) => h('th', { scope: 'col' }, c)))), tbody))),
      h('aside', { class: 'card side-card', style: 'width:360px' }, h('h2', {}, 'Novo usuário'), form)),
  };
}
