import { h } from './ui.js';
import { minutosRestantes } from './session.js';

const MENU = {
  PACIENTE: [['#/exames', 'Meus exames'], ['#/acessos', 'Histórico de acessos'], ['#/perfil', 'Meu perfil']],
  MEDICO: [['#/enviar', 'Enviar laudo'], ['#/laudos', 'Laudos para assinar'], ['#/assinados', 'Laudos assinados']],
  ADMIN: [['#/governanca', 'Governança e auditoria'], ['#/usuarios', 'Usuários']],
};
export const ROTA_PADRAO = { PACIENTE: '#/exames', MEDICO: '#/laudos', ADMIN: '#/governanca' };
export const rotasDoPapel = (papel) => MENU[papel].map((i) => i[0]);
export const PAPEL_ROTULO = { PACIENTE: 'Paciente (RBAC)', MEDICO: 'Médico (RBAC)', ADMIN: 'Administrador (RBAC)' };

export function chipConexao() {
  return () => (location.protocol === 'https:'
    ? h('span', { class: 'chip' }, 'HTTPS · Conexão segura')
    : h('span', { class: 'chip warn' }, 'Sem TLS (ambiente de desenvolvimento)'));
}
export const chipPapel = (papel) => () => h('span', { class: 'chip' }, `Perfil: ${PAPEL_ROTULO[papel]}`);

export function desenharShell({ usuario, rota, pagina, aoSair }) {
  const menu = MENU[usuario.papel];
  const link = ([href, txt]) => h('a', { href, 'aria-current': rota === href ? 'page' : false }, txt);
  const marca = () => h('div', { class: 'logo' }, h('span', { class: 'logo-mark', 'aria-hidden': 'true' }, 'S'), 'SecureExam');

  const sidebar = h('aside', { class: 'sidebar' },
    marca(),
    h('nav', { class: 'nav', 'aria-label': 'Principal' }, menu.map(link)),
    h('div', { class: 'grow' }),
    h('div', { class: 'sessao-box' }, h('strong', {}, 'Sessão protegida'), h('span', {}, 'Token JWT expira em ', h('span', { 'data-sessao': '' }, `${minutosRestantes()} min`))),
    h('nav', { class: 'nav', 'aria-label': 'Conta' }, h('button', { type: 'button', onclick: aoSair }, 'Sair (revoga o token)')),
  );
  const topoCelular = h('header', { class: 'm-top' },
    h('div', { class: 'm-row' }, marca(), h('button', { type: 'button', onclick: aoSair }, 'Sair')),
    h('h1', {}, pagina.tituloCelular || pagina.titulo),
    pagina.subtitulo && h('p', {}, pagina.subtitulo),
    pagina.chip && pagina.chip(),
  );
  const cabecalho = h('div', { class: 'page-head' },
    h('div', {}, h('h1', {}, pagina.titulo), pagina.subtitulo && h('p', {}, pagina.subtitulo)),
    pagina.chip && pagina.chip(),
  );
  const principal = h('main', { id: 'conteudo', class: 'main', tabindex: '-1' }, cabecalho, pagina.conteudo);
  const abas = h('nav', { class: 'tabbar', 'aria-label': 'Navegação' }, menu.map(link));
  return h('div', { class: 'app' }, sidebar, h('div', { class: 'coluna-principal' }, topoCelular, principal), abas);
}
