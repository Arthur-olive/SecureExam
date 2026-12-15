import { h, badge, data, dataHora, toast, msgErro, ocupado, campo, valor, mascaraCpf } from '../ui.js';
import { get, post, enviar as enviarForm } from '../api.js';
import * as signer from '../signer.js';
import { chipPapel } from '../shell.js';

async function verArquivo(id, btn) {
  const aba = window.open('about:blank', '_blank');
  if (aba) aba.opener = null;
  try {
    await ocupado(btn, 'Gerando link…', async () => {
      const r = await get(`/api/exames/${id}/arquivo?modo=ver`);
      if (aba) aba.location.href = r.url; else window.location.assign(r.url);
    });
  } catch (e) { if (aba) aba.close(); toast(msgErro(e), true); }
}

export async function laudos({ usuario, config, query }) {
  const lista = await get('/api/exames');
  lista.sort((a, b) => (Number(b.bloqueado) - Number(a.bloqueado)) || (new Date(b.dataRealizacao) - new Date(a.dataRealizacao)));
  let sel = lista.find((e) => e.id === query.get('exame')) || lista.find((e) => e.bloqueado) || lista[0] || null;
  const dev = config.assinatura.modo === 'dev';
  let st = {};
  let ticket = 0;

  const painel = h('aside', { class: 'card sign', 'aria-label': 'Assinador de laudos' });
  const tbody = h('tbody');

  function linhas() {
    tbody.replaceChildren(...lista.map((e) => h('tr', {
      class: sel && sel.id === e.id ? 'sel' : '', tabindex: '0', 'aria-selected': String(Boolean(sel && sel.id === e.id)),
      onclick: () => escolher(e),
      onkeydown: (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); escolher(e); } },
    }, h('td', {}, e.paciente), h('td', {}, e.tipo), h('td', {}, e.bloqueado ? badge('Pendente de assinatura', 'warn') : badge('Assinado · A3')))));
  }

  function escolher(e) {
    sel = e; st = { cert: 'procurando', certs: [], certId: null, assinando: false, erro: '' };
    linhas(); desenhar();
    if (e.bloqueado) {
      const meu = ++ticket;
      signer.detectar(config).then((r) => {
        if (meu !== ticket) return;
        st.certs = r.certificados; st.certId = r.certificados[0]?.id || null;
        st.cert = r.certificados.length ? 'ok' : 'erro';
        st.erroCert = r.certificados.length ? '' : 'Nenhum certificado A3 válido encontrado. Conecte o token e tente de novo.';
        desenhar();
      }).catch((err) => { if (meu !== ticket) return; st.cert = 'erro'; st.erroCert = msgErro(err); desenhar(); });
    }
  }

  async function assinar() {
    const alvo = sel; st.assinando = true; st.erro = ''; desenhar();
    try {
      const ini = await post(`/api/exames/${alvo.id}/assinatura/iniciar`);
      const s = await signer.assinar(config, { exameId: alvo.id, hashSha256: ini.hashSha256, certId: st.certId });
      const r = await post(`/api/exames/${alvo.id}/assinatura/concluir`, { assinatura: s.assinatura, certificado: s.certificado, cadeia: s.cadeia });
      Object.assign(alvo, r);
      toast('Laudo assinado e liberado para o paciente.');
      linhas();
    } catch (e) { st.erro = msgErro(e); }
    finally { st.assinando = false; if (sel === alvo) desenhar(); }
  }

  function passo(n, texto, estado, sub) {
    return h('li', { class: estado }, h('span', { class: 'step-n', 'aria-hidden': 'true' }, estado === 'ok' ? '✓' : String(n)),
      h('span', {}, texto, sub && h('span', { class: 'sub' }, sub)));
  }

  function desenhar() {
    if (!sel) {
      painel.replaceChildren(h('div', { class: 'empty' }, h('strong', {}, 'Nenhum laudo na fila'), 'Envie um laudo para começar.'));
      return;
    }
    const titulo = h('h2', { class: 'card-title' }, `Assinar laudo · ${sel.tipo}`);
    if (!sel.bloqueado) {
      painel.replaceChildren(titulo, h('div', { class: 'kv' }, h('small', {}, 'Paciente'), h('b', {}, sel.paciente)),
        h('div', { class: 'note' }, `Laudo assinado em ${dataHora(sel.assinadoEm)}. Já está liberado para o paciente.`),
        h('button', { class: 'btn ghost', type: 'button', onclick: (ev) => verArquivo(sel.id, ev.currentTarget) }, 'Ver arquivo assinado'));
      return;
    }
    const pronto = st.cert === 'ok';
    const sub3 = st.cert === 'procurando' ? 'Procurando o token…' : st.cert === 'erro' ? st.erroCert : (dev ? 'Certificado de teste (simulado)' : `${st.certs.length} certificado(s) encontrado(s)`);
    const passos = h('ol', { class: 'steps' },
      passo(1, 'Triagem concluída', 'ok'),
      passo(2, 'Laudo anexado', 'ok', sel.paciente),
      passo(3, 'Token A3 pareado via Web PKI', pronto ? 'ok' : st.cert === 'erro' ? 'fail' : 'now', sub3),
      passo(4, dev ? 'Digite o PIN do certificado' : 'Informe o PIN na janela do token', pronto ? 'now' : '', dev ? 'Simulação: qualquer PIN serve' : 'O PIN é pedido pelo próprio token; esta página nunca o vê'));
    const escolhaCert = st.certs.length > 1 && h('div', { class: 'field' }, h('label', { for: 'cert' }, 'Certificado'),
      h('select', { id: 'cert', class: 'input', onchange: (e) => { st.certId = e.target.value; } }, st.certs.map((c) => h('option', { value: c.id }, c.rotulo))));
    const pin = dev && h('div', { class: 'field' }, h('label', { for: 'pin' }, 'PIN do certificado (simulado)'),
      h('input', { id: 'pin', class: 'input', type: 'password', inputmode: 'numeric', autocomplete: 'off', placeholder: '••••••' }));
    painel.replaceChildren(titulo, passos, escolhaCert, pin,
      h('button', { class: 'btn ghost', type: 'button', onclick: (ev) => verArquivo(sel.id, ev.currentTarget) }, 'Revisar o laudo antes de assinar'),
      st.erro && h('div', { class: 'note err', role: 'alert' }, st.erro),
      h('button', { class: 'btn lg', type: 'button', disabled: !pronto || st.assinando, onclick: assinar }, st.assinando ? 'Assinando…' : 'Assinar com certificado A3'),
      h('div', { class: 'note' }, h('b', {}, 'A chave privada nunca sai do token.'), h('br'), 'O servidor valida a cadeia ICP-Brasil e a assinatura antes de liberar o laudo ao paciente.'));
  }

  const fila = h('section', { class: 'card col', style: 'gap:0;overflow:hidden', 'aria-label': 'Fila de triagem' },
    h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, 'Fila de triagem'), badge(`${lista.filter((e) => e.bloqueado).length} pendente(s)`, 'warn')),
    lista.length
      ? h('div', { class: 'table-wrap' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['Paciente', 'Exame', 'Status'].map((c) => h('th', { scope: 'col' }, c)))), tbody))
      : h('div', { class: 'empty' }, h('strong', {}, 'Nenhum laudo ainda'), 'Use "Enviar laudo" para anexar o primeiro.'));

  if (sel) escolher(sel); else { linhas(); desenhar(); }
  return {
    titulo: 'Laudos para assinar', subtitulo: `${usuario.nome} · ${usuario.crm}`, chip: chipPapel('MEDICO'),
    conteudo: h('div', { class: 'row' }, fila, painel),
  };
}

export async function novoLaudo({ usuario }) {
  const msg = h('div', { role: 'alert' });
  const btn = h('button', { class: 'btn lg', type: 'submit' }, 'Enviar laudo');
  const cpf = campo({ id: 'cpf', rotulo: 'CPF do paciente', inputmode: 'numeric', autocomplete: 'off', required: true, dica: 'O paciente precisa ter conta na plataforma.' });
  cpf.querySelector('input').addEventListener('input', (e) => { e.target.value = mascaraCpf(e.target.value); });
  const hoje = new Date().toISOString().slice(0, 10);
  const form = h('form', { class: 'form', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); msg.replaceChildren();
    const arq = document.getElementById('arquivo').files[0];
    if (!arq) { msg.replaceChildren(h('div', { class: 'note err' }, 'Anexe o arquivo do laudo (PDF, JPG, PNG ou DICOM).')); return; }
    const f = new FormData();
    f.append('cpfPaciente', valor('cpf')); f.append('tipoProcedimento', valor('tipo')); f.append('dataRealizacao', valor('data'));
    if (valor('resumo').trim()) f.append('diagnostico', valor('resumo').trim());
    f.append('arquivo', arq);
    try {
      const r = await ocupado(btn, 'Enviando…', () => enviarForm('/api/exames', f));
      toast('Laudo enviado. Agora é só assiná-lo.'); location.hash = `#/laudos?exame=${r.id}`;
    } catch (err) {
      const det = err.detalhes?.map((d) => `${d.campo}: ${d.mensagem}`).join(' · ');
      msg.replaceChildren(h('div', { class: 'note err' }, det || msgErro(err)));
    }
  } },
    h('div', { class: 'grid2' }, cpf, campo({ id: 'data', rotulo: 'Data de realização', tipo: 'date', value: hoje, required: true })),
    campo({ id: 'tipo', rotulo: 'Tipo de exame', placeholder: 'Ex.: Hemograma completo', required: true }),
    campo({ id: 'resumo', rotulo: 'Resumo clínico (opcional)', tipo: 'textarea', maxlength: 5000, dica: 'Fica cifrado com AES-256-GCM e só aparece ao paciente depois da assinatura.' }),
    h('div', { class: 'field' }, h('label', { for: 'arquivo' }, 'Arquivo do laudo'), h('input', { id: 'arquivo', class: 'input', type: 'file', accept: '.pdf,.jpg,.jpeg,.png,.dcm', required: true }), h('span', { class: 'hint' }, 'PDF, JPG, PNG ou DICOM, até 20 MB. O tipo é conferido pelo conteúdo do arquivo.')),
    msg, btn);
  return {
    titulo: 'Enviar laudo', subtitulo: 'O laudo fica bloqueado para o paciente até a sua assinatura A3', chip: chipPapel('MEDICO'),
    conteudo: h('div', { class: 'card', style: 'max-width:640px;padding:24px' }, form),
  };
}

export async function assinados() {
  const lista = (await get('/api/exames')).filter((e) => !e.bloqueado);
  const linhas = lista.map((e) => h('tr', {}, h('td', {}, e.paciente), h('td', {}, e.tipo), h('td', {}, dataHora(e.assinadoEm)),
    h('td', {}, h('button', { class: 'btn ghost', type: 'button', onclick: (ev) => verArquivo(e.id, ev.currentTarget) }, 'Ver arquivo'))));
  return {
    titulo: 'Laudos assinados', subtitulo: 'Liberados para os pacientes com assinatura ICP-Brasil A3', chip: chipPapel('MEDICO'),
    conteudo: h('div', { class: 'card' }, lista.length
      ? h('div', { class: 'table-wrap' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['Paciente', 'Exame', 'Assinado em', ''].map((c) => h('th', { scope: 'col' }, c)))), h('tbody', {}, linhas)))
      : h('div', { class: 'empty' }, h('strong', {}, 'Nenhum laudo assinado ainda'), 'Assine um laudo da fila para vê-lo aqui.')),
  };
}
