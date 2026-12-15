// Construtor de DOM seguro: textos entram como texto (nunca innerHTML) → sem XSS por dados do servidor.
export function h(tag, props = {}, ...filhos) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const f of filhos.flat(Infinity)) {
    if (f == null || f === false) continue;
    el.append(f instanceof Node ? f : document.createTextNode(String(f)));
  }
  return el;
}
export const limpar = (el) => { while (el.firstChild) el.firstChild.remove(); return el; };

const dt = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit', year: 'numeric' });
const dth = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const data = (d) => (d ? dt.format(new Date(d)) : '–');
export const dataHora = (d) => (d ? dth.format(new Date(d)).replace(',', '') : '–');

export const badge = (texto, tom = '') => h('span', { class: `badge ${tom}`.trim() }, texto);
export const selo = (e) => (e.bloqueado ? badge('Aguardando assinatura médica', 'warn') : badge('Assinado · ICP-Brasil A3'));

export function toast(msg, erro = false) {
  const t = h('div', { class: `toast${erro ? ' err' : ''}`, role: erro ? 'alert' : 'status' }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), erro ? 7000 : 4000);
}
export const msgErro = (e) => (e && e.message) || 'Algo deu errado. Tente novamente.';

/** Campo de formulário com rótulo e dica. */
export function campo({ id, rotulo, tipo = 'text', dica, ...resto }) {
  const control = tipo === 'textarea' ? h('textarea', { id, class: 'input', ...resto }) : h('input', { id, type: tipo, class: 'input', ...resto });
  return h('div', { class: 'field' }, h('label', { for: id }, rotulo), control, dica && h('span', { class: 'hint' }, dica));
}
export const valor = (id) => document.getElementById(id).value;

export const mascaraCpf = (v) => v.replace(/\D/g, '').slice(0, 11).replace(/(\d{3})(\d)/, '$1.$2').replace(/(\d{3})(\d)/, '$1.$2').replace(/(\d{3})(\d{1,2})$/, '$1-$2');

/** Executa uma ação desabilitando o botão e mostrando o estado "ocupado". */
export async function ocupado(btn, textoEnquanto, fn) {
  const original = btn.textContent;
  btn.disabled = true; btn.textContent = textoEnquanto;
  try { return await fn(); } finally { btn.disabled = false; btn.textContent = original; }
}
