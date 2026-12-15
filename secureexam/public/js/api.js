// Cliente HTTP: cookie HttpOnly (JWT) + cabeçalho anti-CSRF em toda requisição.
export class ApiError extends Error {
  constructor(status, corpo) {
    super(corpo?.mensagem || 'Não foi possível concluir a ação.');
    this.status = status; this.codigo = corpo?.codigo; this.detalhes = corpo?.detalhes;
  }
}
let aoExpirar = () => {};
export const quandoSessaoExpirar = (fn) => { aoExpirar = fn; };

export async function api(metodo, url, { json, form } = {}) {
  const headers = { 'X-Requested-With': 'SecureExam' };
  let body;
  if (json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
  if (form) body = form;
  let r;
  try { r = await fetch(url, { method: metodo, headers, body, credentials: 'same-origin' }); }
  catch { throw new ApiError(0, { mensagem: 'Sem conexão com o servidor. Verifique sua internet e tente de novo.' }); }
  const dados = r.status !== 204 && (r.headers.get('content-type') || '').includes('json') ? await r.json() : null;
  if (!r.ok) {
    if (r.status === 401 && !url.startsWith('/api/auth/login')) aoExpirar(dados);
    throw new ApiError(r.status, dados);
  }
  return dados;
}
export const get = (u) => api('GET', u);
export const post = (u, json) => api('POST', u, { json: json ?? {} });
export const patch = (u, json) => api('PATCH', u, { json });
export const enviar = (u, form) => api('POST', u, { form });
