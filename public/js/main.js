import { h, toast, msgErro } from './ui.js';
import { quandoSessaoExpirar, post } from './api.js';
import { sessao, carregarConfig, restaurar, definir, sair, minutosRestantes } from './session.js';
import { desenharShell, ROTA_PADRAO, rotasDoPapel } from './shell.js';
import * as auth from './views/auth.js';
import * as paciente from './views/paciente.js';
import * as medico from './views/medico.js';
import * as admin from './views/admin.js';

const raiz = document.getElementById('app');
const PUBLICAS = ['#/login', '#/registro', '#/recuperar', '#/redefinir'];
const VIEWS = {
  '#/exames': paciente.exames, '#/acessos': paciente.acessos, '#/perfil': paciente.perfil,
  '#/laudos': medico.laudos, '#/enviar': medico.novoLaudo, '#/assinados': medico.assinados,
  '#/governanca': admin.governanca, '#/usuarios': admin.usuarios,
};
let avisoLogin = '';
let execucao = 0;

quandoSessaoExpirar((d) => {
  if (!sessao.usuario) return;
  sessao.usuario = null;
  avisoLogin = d?.codigo === 'SESSAO_EXPIRADA' ? 'Sua sessão expirou. Entre novamente.' : (d?.mensagem || 'Entre novamente para continuar.');
  location.hash = '#/login';
  rotear();
});

async function entrar(email, senha) {
  const r = await post('/api/auth/login', { email, senha });
  definir(r);
  location.hash = ROTA_PADRAO[r.usuario.papel];
}
async function aoSair() { await sair(); avisoLogin = ''; location.hash = '#/login'; rotear(); }

async function rotear() {
  const minha = ++execucao;
  const [caminho, qs] = (location.hash || '#/').split('?');
  const query = new URLSearchParams(qs || '');
  const config = await carregarConfig();
  if (!sessao.usuario) await restaurar();
  if (minha !== execucao) return;

  if (!sessao.usuario) {
    if (!PUBLICAS.includes(caminho)) { location.hash = '#/login'; return; }
    const ctx = { config };
    let tela;
    if (caminho === '#/registro') tela = auth.registro(ctx);
    else if (caminho === '#/recuperar') tela = auth.recuperar(ctx);
    else if (caminho === '#/redefinir') tela = auth.redefinir({ ...ctx, token: query.get('token') || '' });
    else { tela = auth.login({ ...ctx, aviso: avisoLogin, aoEntrar: entrar }); avisoLogin = ''; }
    raiz.replaceChildren(tela); document.title = 'Entrar – SecureExam';
    return;
  }
  const papel = sessao.usuario.papel;
  if (!rotasDoPapel(papel).includes(caminho)) { location.hash = ROTA_PADRAO[papel]; return; }

  let pagina;
  try { pagina = await VIEWS[caminho]({ usuario: sessao.usuario, config, query }); }
  catch (e) {
    if (minha !== execucao) return;
    pagina = { titulo: 'Não foi possível carregar', chip: null, conteudo: h('div', { class: 'card empty' }, h('strong', {}, 'Algo deu errado'), msgErro(e), h('div', { style: 'margin-top:14px' }, h('button', { class: 'btn', type: 'button', onclick: rotear }, 'Tentar de novo'))) };
  }
  if (minha !== execucao) return;
  raiz.replaceChildren(desenharShell({ usuario: sessao.usuario, rota: caminho, pagina, aoSair }));
  document.title = `${pagina.titulo} – SecureExam`;
  document.getElementById('conteudo')?.focus({ preventScroll: true });
}

// Contagem regressiva da sessão (JWT de 30 min)
setInterval(() => {
  if (!sessao.usuario) return;
  if (sessao.expiraEm <= Date.now()) { sessao.usuario = null; avisoLogin = 'Sua sessão expirou. Entre novamente.'; location.hash = '#/login'; rotear(); return; }
  document.querySelectorAll('[data-sessao]').forEach((el) => { el.textContent = `${minutosRestantes()} min`; });
}, 15_000);

window.addEventListener('hashchange', rotear);
rotear().catch((e) => { raiz.replaceChildren(h('div', { class: 'auth-form' }, h('div', { class: 'note err' }, msgErro(e)))); });
