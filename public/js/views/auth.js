import { h, campo, valor, ocupado, toast, msgErro, mascaraCpf } from '../ui.js';
import { post } from '../api.js';

function moldura(config, formulario) {
  const dev = config.assinatura.modo === 'dev';
  return h('div', { class: 'auth' },
    h('section', { class: 'auth-brand' },
      h('div', { class: 'logo' }, h('span', { class: 'logo-mark', 'aria-hidden': 'true' }, 'S'), 'SecureExam'),
      h('div', {},
        h('h1', {}, 'Seus exames médicos, protegidos de ponta a ponta.'),
        h('p', { style: 'margin-top:14px' }, 'Plataforma para guardar, assinar e consultar exames digitais com criptografia e conformidade à LGPD.')),
      h('ul', { class: 'pilares' },
        h('li', {}, h('span', {}, h('b', {}, 'Criptografia em repouso e em trânsito. '), 'AES-256-GCM no banco e HTTPS/TLS 1.3 na rede.')),
        h('li', {}, h('span', {}, h('b', {}, 'Acesso por perfil. '), 'Paciente, médico e administrador veem só o que lhes cabe.')),
        h('li', {}, h('span', {}, h('b', {}, 'Laudo com validade jurídica. '), 'Liberado apenas após assinatura com certificado ICP-Brasil A3.')),
        h('li', {}, h('span', {}, h('b', {}, 'Rastreabilidade. '), 'Cada acesso fica registrado para auditoria.'))),
    ),
    h('section', { class: 'auth-form' }, formulario),
  );
}

export function login({ config, aviso, aoEntrar }) {
  const msg = h('div', { role: 'alert' });
  const mostrar = (t) => { msg.replaceChildren(t ? h('div', { class: 'note err' }, t) : ''); };
  if (aviso) mostrar(aviso);
  const btn = h('button', { class: 'btn lg', type: 'submit' }, 'Entrar');
  const form = h('form', { class: 'form', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); mostrar('');
    try { await ocupado(btn, 'Entrando…', async () => aoEntrar(valor('email'), valor('senha'))); }
    catch (err) { mostrar(msgErro(err)); }
  } },
    campo({ id: 'email', rotulo: 'E-mail', tipo: 'email', autocomplete: 'username', required: true }),
    campo({ id: 'senha', rotulo: 'Senha', tipo: 'password', autocomplete: 'current-password', required: true }),
    msg, btn);
  const demo = config.assinatura.modo === 'dev' && h('details', { class: 'demo' },
    h('summary', {}, 'Contas de demonstração (dados fictícios)'),
    h('table', {}, [
      ['Paciente', 'maria.souza@secureexam.dev', 'Paciente2026Segura'],
      ['Médica', 'ana.lima@secureexam.dev', 'Medico2026Segura'],
      ['Administrador', 'admin@secureexam.dev', 'Admin2026Segura'],
    ].map(([p, e, s]) => h('tr', {}, h('td', {}, p), h('td', {}, h('button', { type: 'button', onclick: () => { document.getElementById('email').value = e; document.getElementById('senha').value = s; document.getElementById('senha').focus(); } }, e))))));
  return moldura(config, h('div', { class: 'auth-card' },
    h('h2', {}, 'Entrar na plataforma'), form,
    h('div', { class: 'links' }, h('a', { href: '#/registro' }, 'Criar conta de paciente'), h('a', { href: '#/recuperar' }, 'Esqueci minha senha')),
    demo));
}

export function registro({ config }) {
  const msg = h('div', { role: 'alert' });
  const btn = h('button', { class: 'btn lg', type: 'submit' }, 'Criar conta');
  const cpf = campo({ id: 'cpf', rotulo: 'CPF', inputmode: 'numeric', autocomplete: 'off', required: true, dica: 'Usado para o médico localizar seus exames. Fica cifrado.' });
  cpf.querySelector('input').addEventListener('input', (e) => { e.target.value = mascaraCpf(e.target.value); });
  const form = h('form', { class: 'form', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); msg.replaceChildren();
    try {
      await ocupado(btn, 'Criando…', () => post('/api/auth/registro', {
        nome: valor('nome'), cpf: valor('cpf'), email: valor('email'), telefone: valor('telefone') || undefined,
        dataNascimento: valor('nasc') || undefined, senha: valor('senha'),
      }));
      toast('Conta criada. Entre com seu e-mail e senha.'); location.hash = '#/login';
    } catch (err) {
      const det = err.detalhes?.map((d) => `${d.campo}: ${d.mensagem}`).join(' · ');
      msg.replaceChildren(h('div', { class: 'note err' }, det || msgErro(err)));
    }
  } },
    campo({ id: 'nome', rotulo: 'Nome completo', autocomplete: 'name', required: true }),
    cpf,
    h('div', { class: 'grid2' }, campo({ id: 'nasc', rotulo: 'Nascimento', tipo: 'date', autocomplete: 'bday' }), campo({ id: 'telefone', rotulo: 'Telefone', tipo: 'tel', autocomplete: 'tel' })),
    campo({ id: 'email', rotulo: 'E-mail', tipo: 'email', autocomplete: 'email', required: true }),
    campo({ id: 'senha', rotulo: 'Senha', tipo: 'password', autocomplete: 'new-password', required: true, dica: 'Mínimo de 10 caracteres, com letras e números.' }),
    msg, btn);
  return moldura(config, h('div', { class: 'auth-card' }, h('h2', {}, 'Criar conta de paciente'), form, h('div', { class: 'links' }, h('a', { href: '#/login' }, 'Já tenho conta'))));
}

export function recuperar({ config }) {
  const btn = h('button', { class: 'btn lg', type: 'submit' }, 'Enviar instruções');
  const area = h('div', { role: 'status' });
  const form = h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault();
    try {
      const r = await ocupado(btn, 'Enviando…', () => post('/api/auth/recuperar', { email: valor('email') }));
      area.replaceChildren(h('div', { class: 'note' }, r.mensagem));
    } catch (err) { area.replaceChildren(h('div', { class: 'note err' }, msgErro(err))); }
  } }, campo({ id: 'email', rotulo: 'E-mail da conta', tipo: 'email', required: true }), area, btn);
  return moldura(config, h('div', { class: 'auth-card' }, h('h2', {}, 'Recuperar senha'), form, h('div', { class: 'links' }, h('a', { href: '#/login' }, 'Voltar ao login'))));
}

export function redefinir({ config, token }) {
  const btn = h('button', { class: 'btn lg', type: 'submit' }, 'Salvar nova senha');
  const area = h('div', { role: 'alert' });
  const form = h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault();
    try {
      await ocupado(btn, 'Salvando…', () => post('/api/auth/redefinir', { token, senha: valor('senha') }));
      toast('Senha alterada. Entre com a nova senha.'); location.hash = '#/login';
    } catch (err) {
      const det = err.detalhes?.map((d) => d.mensagem).join(' · ');
      area.replaceChildren(h('div', { class: 'note err' }, det || msgErro(err)));
    }
  } }, campo({ id: 'senha', rotulo: 'Nova senha', tipo: 'password', autocomplete: 'new-password', required: true, dica: 'Mínimo de 10 caracteres, com letras e números.' }), area, btn);
  return moldura(config, h('div', { class: 'auth-card' }, h('h2', {}, 'Criar nova senha'), form));
}
