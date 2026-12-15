import { h, badge, selo, data, dataHora, toast, msgErro, ocupado } from '../ui.js';
import { get } from '../api.js';
import { minutosRestantes, primeiroNome } from '../session.js';
import { chipConexao } from '../shell.js';

/** Abre o arquivo por URL pré-assinada. A aba é aberta antes do await para não ser barrada pelo navegador. */
async function abrirArquivo(id, modo, btn) {
  const aba = modo === 'ver' ? window.open('about:blank', '_blank') : null;
  if (aba) aba.opener = null;
  try {
    await ocupado(btn, 'Gerando link…', async () => {
      const r = await get(`/api/exames/${id}/arquivo?modo=${modo}`);
      if (modo === 'ver') { if (aba) aba.location.href = r.url; else window.location.assign(r.url); }
      else { const a = h('a', { href: r.url, rel: 'noopener' }); document.body.append(a); a.click(); a.remove(); }
    });
  } catch (e) { if (aba) aba.close(); toast(msgErro(e), true); }
}

function cartao(e) {
  const resumo = h('div', { class: 'resumo', hidden: true });
  const btnResumo = h('button', { class: 'btn ghost', type: 'button', 'aria-expanded': 'false', onclick: async () => {
    if (!resumo.hidden) { resumo.hidden = true; btnResumo.setAttribute('aria-expanded', 'false'); return; }
    try {
      const d = await get(`/api/exames/${e.id}`);
      resumo.replaceChildren(h('b', {}, 'Resumo do laudo: '), d.diagnostico || 'O médico não incluiu um resumo escrito. Abra o arquivo para ver o laudo completo.');
      resumo.hidden = false; btnResumo.setAttribute('aria-expanded', 'true');
    } catch (err) { toast(msgErro(err), true); }
  } }, 'Resumo');
  const acoes = e.bloqueado
    ? [h('button', { class: 'btn', type: 'button', disabled: true }, 'Laudo bloqueado'), h('small', {}, 'Liberado após assinatura qualificada')]
    : [h('div', { class: 'btns' },
      h('button', { class: 'btn', type: 'button', onclick: (ev) => abrirArquivo(e.id, 'ver', ev.currentTarget) }, 'Visualizar'),
      h('button', { class: 'btn ghost', type: 'button', onclick: (ev) => abrirArquivo(e.id, 'baixar', ev.currentTarget) }, 'Baixar'),
      btnResumo), h('small', {}, 'Link temporário · expira em 15 min')];
  return h('article', { class: 'card' },
    h('div', { class: `exam${e.bloqueado ? ' locked' : ''}` },
      h('div', { class: 'exam-ico', 'aria-hidden': 'true' }, 'PDF'),
      h('div', { class: 'exam-info' }, h('h3', {}, e.tipo), h('span', { class: 'meta' }, `${data(e.dataRealizacao)} · ${e.medico.nome} · ${e.medico.crm}`), selo(e)),
      h('div', { class: 'exam-act' }, acoes)),
    resumo);
}

export async function exames({ usuario, config }) {
  const lista = await get('/api/exames');
  const ttl = Math.round(config.linkTemporarioSegundos / 60);
  const col = h('div', { class: 'col' }, h('h2', {}, 'Linha do tempo de exames'),
    lista.length ? lista.map(cartao)
      : h('div', { class: 'card empty' }, h('strong', {}, 'Nenhum exame por aqui ainda'), 'Quando um médico enviar um laudo, ele aparece nesta linha do tempo.'));
  const kv = (k, v) => h('div', { class: 'kv' }, h('small', {}, k), v);
  const lateral = h('aside', { class: 'card side-card', 'aria-label': 'Segurança da sessão' },
    h('h2', {}, 'Segurança da sessão'),
    kv('Perfil de acesso', h('b', {}, 'Paciente (RBAC)')),
    kv('Sessão (JWT)', h('b', {}, 'Expira em ', h('span', { 'data-sessao': '' }, `${minutosRestantes()} min`))),
    kv('Dados em repouso', h('b', {}, 'AES-256-GCM')),
    kv('Downloads', h('b', {}, `URL pré-assinada · ${ttl} min`)),
    h('div', { class: 'note' }, 'Você acessa somente os seus próprios exames.'));
  return {
    titulo: `Olá, ${primeiroNome(usuario.nome)}`,
    subtitulo: 'Seus exames estão protegidos por criptografia AES-256-GCM',
    chip: chipConexao(),
    conteudo: h('div', { class: 'row' }, col, lateral),
  };
}

const EVENTO = {
  LOGIN: ['Entrada na conta', ''], LOGOUT: ['Saída da conta', 'neutral'], LOGIN_FALHA: ['Tentativa de entrada com senha incorreta', 'err'],
  UPLOAD: ['Laudo enviado pelo profissional', 'warn'], VISUALIZACAO: ['Exame visualizado', ''], ASSINATURA: ['Laudo assinado digitalmente', ''],
  ACESSO_NEGADO: ['Tentativa de acesso bloqueada', 'err'], SENHA_REDEFINIDA: ['Senha redefinida', 'neutral'], ASSINATURA_REJEITADA: ['Assinatura recusada', 'err'],
};
export async function acessos() {
  const lista = await get('/api/auth/meus-acessos');
  const linhas = lista.map((l) => {
    const [txt, tom] = EVENTO[l.acao] || [l.acao, 'neutral'];
    return h('tr', {}, h('td', {}, dataHora(l.dataHora)), h('td', {}, badge(txt, tom)), h('td', {}, l.exame || '–'), h('td', {}, l.proprio ? (l.ip || '–') : 'Profissional de saúde'));
  });
  return {
    titulo: 'Histórico de acessos',
    subtitulo: 'Quem acessou sua conta e seus exames, com data, hora e origem',
    chip: chipConexao(),
    conteudo: h('div', { class: 'card' }, lista.length
      ? h('div', { class: 'table-wrap' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['Data/hora', 'Evento', 'Exame', 'Origem'].map((c) => h('th', { scope: 'col' }, c)))), h('tbody', {}, linhas)))
      : h('div', { class: 'empty' }, h('strong', {}, 'Sem registros ainda'), 'Os acessos aparecerão aqui.')),
  };
}

export async function perfil({ usuario }) {
  const kv = (k, v) => h('div', { class: 'kv' }, h('small', {}, k), h('b', {}, v));
  return {
    titulo: 'Meu perfil', subtitulo: 'Seus dados de acesso', chip: chipConexao(),
    conteudo: h('div', { class: 'card side-card', style: 'width:min(480px,100%)' },
      kv('Nome', usuario.nome), kv('E-mail', usuario.email), kv('Perfil', 'Paciente'),
      h('div', { class: 'note' }, 'Seu nome, CPF e telefone ficam cifrados (AES-256-GCM) no banco de dados. A equipe administrativa não tem acesso a eles pela plataforma.')),
  };
}
