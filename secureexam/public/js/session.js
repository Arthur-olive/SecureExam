import { get, post } from './api.js';

export const sessao = { usuario: null, expiraEm: null, config: null };

export async function carregarConfig() {
  if (!sessao.config) sessao.config = await get('/api/config');
  return sessao.config;
}
export async function restaurar() {
  try { const r = await get('/api/auth/me'); sessao.usuario = r.usuario; sessao.expiraEm = new Date(r.expiraEm); return true; }
  catch { sessao.usuario = null; return false; }
}
export function definir(r) { sessao.usuario = r.usuario; sessao.expiraEm = new Date(r.expiraEm); }
export async function sair() { try { await post('/api/auth/logout'); } catch { /* já expirou */ } sessao.usuario = null; }
export const minutosRestantes = () => (sessao.expiraEm ? Math.max(0, Math.ceil((sessao.expiraEm - Date.now()) / 60000)) : 0);
export const primeiroNome = (n = '') => n.replace(/^(Dra?\.)\s+/i, '').split(' ')[0] || n;
export const seguro = () => location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1';
