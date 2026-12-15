'use strict';
/** Dados de demonstração alinhados às telas do Figma. NUNCA execute em produção. */
const crypto = require('node:crypto');
const bcrypt = require('bcrypt');
const config = require('../src/config');
const { pool, tx, query } = require('../src/db');
const aes = require('../src/crypto/aes');
const storage = require('../src/services/storage');
const sig = require('../src/services/signature');
const { gerarPdf } = require('../src/utils/pdf');

if (config.isProd && !config.demoMode) { console.error('Recusado: seed não pode rodar em produção (use DEMO_MODE=true apenas em demonstrações).'); process.exit(1); }

const cpfDe = (base9) => {
  const d = base9.split('').map(Number);
  const dv = (n) => { const s = d.slice(0, n).reduce((a, x, i) => a + x * (n + 1 - i), 0); const r = (s * 10) % 11; return r === 10 ? 0 : r; };
  d.push(dv(9)); d.push(dv(10));
  return d.join('');
};
const SENHAS = { admin: 'Admin2026Segura', medico: 'Medico2026Segura', paciente: 'Paciente2026Segura' };

async function mk(c, email, papel, senha) {
  const r = await c.query('INSERT INTO usuarios (email, senha_hash, papel_rbac) VALUES ($1,$2,$3) RETURNING id_usuario', [email, await bcrypt.hash(senha, config.bcryptCost), papel]);
  return r.rows[0].id_usuario;
}
const logFake = (c, idUsuario, acao, ip, idExame = null, minutosAtras = 0) => c.query(
  "INSERT INTO logs_acesso (id_usuario, id_exame, acao, endereco_ip, user_agent, data_hora) VALUES ($1,$2,$3,$4,'Seed/1.0', now() - ($5 || ' minutes')::interval)",
  [idUsuario, idExame, acao, ip, String(minutosAtras)],
);

(async () => {
  if (process.argv.includes('--reset')) {
    await query('TRUNCATE logs_acesso, exames_medicos, pacientes, profissionais_saude, redefinicoes_senha, tokens_revogados, usuarios CASCADE');
    console.log('[seed] tabelas limpas.');
  }
  if ((await query("SELECT 1 FROM usuarios WHERE email = 'admin@secureexam.dev'")).rowCount) {
    console.log('[seed] dados já existem (use --reset para recriar).'); await pool.end(); return;
  }

  const ids = {};
  await tx(async (c) => {
    ids.admin = await mk(c, 'admin@secureexam.dev', 'ADMIN', SENHAS.admin);
    for (const [email, nome, crm, esp] of [['ana.lima@secureexam.dev', 'Dra. Ana Lima', 'CRM-AP 12345', 'Clínica Geral'], ['paulo.reis@secureexam.dev', 'Dr. Paulo Reis', 'CRM-AP 67890', 'Radiologia']]) {
      const u = await mk(c, email, 'MEDICO', SENHAS.medico);
      const r = await c.query('INSERT INTO profissionais_saude (id_usuario, nome_completo, crm_uf, especialidade) VALUES ($1,$2,$3,$4) RETURNING id_profissional', [u, nome, crm, esp]);
      ids[crm] = { usuario: u, prof: r.rows[0].id_profissional };
    }
    for (const [email, nome, base] of [['maria.souza@secureexam.dev', 'Maria Souza', '123456789'], ['joao.mendes@secureexam.dev', 'João Mendes', '987654321'], ['carla.nunes@secureexam.dev', 'Carla Nunes', '111222333'], ['pedro.alves@secureexam.dev', 'Pedro Alves', '444555666']]) {
      const u = await mk(c, email, 'PACIENTE', SENHAS.paciente);
      const id = crypto.randomUUID(); const cpf = cpfDe(base);
      await c.query('INSERT INTO pacientes (id_paciente, id_usuario, nome_cifrado, cpf_cifrado, cpf_hash, data_nascimento, telefone_cifrado) VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [id, u, aes.seal(nome, `pacientes:nome:${id}`), aes.seal(cpf, `pacientes:cpf:${id}`), aes.blindIndex(cpf), '1990-05-12', aes.seal('(96) 99999-0000', `pacientes:telefone:${id}`)]);
      ids[nome] = { usuario: u, pac: id, cpf };
    }
  });

  const exames = [
    ['Maria Souza', 'CRM-AP 12345', 'Hemograma completo', '2026-12-12', true, 'Valores dentro da normalidade.'],
    ['Maria Souza', 'CRM-AP 12345', 'Raio-X de tórax', '2026-12-03', false, 'Sem alterações pleuropulmonares.'],
    ['Maria Souza', 'CRM-AP 12345', 'Glicemia em jejum', '2026-11-28', true, 'Glicemia de 88 mg/dL.'],
    ['Maria Souza', 'CRM-AP 67890', 'Perfil lipídico', '2026-11-15', true, 'Colesterol total dentro da meta.'],
    ['Maria Souza', 'CRM-AP 12345', 'Ultrassonografia abdominal', '2026-11-02', true, 'Órgãos de aspecto habitual.'],
    ['João Mendes', 'CRM-AP 12345', 'Eletrocardiograma', '2026-12-10', false, 'Ritmo sinusal.'],
    ['Carla Nunes', 'CRM-AP 12345', 'Hemograma completo', '2026-12-08', true, 'Sem alterações.'],
    ['Pedro Alves', 'CRM-AP 12345', 'Glicemia em jejum', '2026-12-05', true, 'Glicemia de 92 mg/dL.'],
  ];
  for (const [pac, crm, tipo, data, assinar, diag] of exames) {
    const id = crypto.randomUUID(); const chave = `exames/${id}.pdf`;
    const pdf = gerarPdf(`Laudo: ${tipo}`, [`Paciente: ${pac}`, `Data: ${data}`, `Responsável: ${crm}`, '', `Resultado: ${diag}`, '', '(documento de demonstração - dados fictícios)']);
    await storage.put(chave, pdf, 'application/pdf');
    const d = aes.encrypt(diag, `exames:diagnostico:${id}`);
    await query(`INSERT INTO exames_medicos (id_exame, id_paciente, id_profissional, tipo_procedimento, data_realizacao, diagnostico_cifrado, iv_nonce, auth_tag, chave_bucket_s3, hash_sha256_arquivo)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [id, ids[pac].pac, ids[crm].prof, tipo, data, d.ciphertext, d.iv, d.tag, chave, crypto.createHash('sha256').update(pdf).digest('hex')]);
    await query("INSERT INTO logs_acesso (id_usuario, id_exame, acao, endereco_ip, user_agent) VALUES ($1,$2,'UPLOAD','177.54.9.201','Seed/1.0')", [ids[crm].usuario, id]);
    if (assinar) {
      const s = sig.assinarComCertificadoDev(crm, pdf);
      const v = sig.validarAssinaturaQualificada({ arquivo: pdf, assinatura: s.assinatura, certificado: s.certificado, cadeia: s.cadeia });
      if (!v.ok) throw new Error(`Falha ao assinar dados de demonstração: ${v.motivo}`);
      await query("UPDATE exames_medicos SET status_assinatura='ASSINADO_A3', assinado_em=now(), assinatura_b64=$2, certificado_pem=$3, certificado_serial=$4 WHERE id_exame=$1", [id, s.assinatura, v.pem, v.serial]);
      await query('UPDATE profissionais_saude SET serial_certificado_icp = $1 WHERE id_profissional = $2', [v.serial, ids[crm].prof]);
      await query("INSERT INTO logs_acesso (id_usuario, id_exame, acao, endereco_ip, user_agent) VALUES ($1,$2,'ASSINATURA','177.54.9.201','Seed/1.0')", [ids[crm].usuario, id]);
    }
  }
  await query("INSERT INTO logs_acesso (id_usuario, acao, endereco_ip, user_agent) VALUES ($1,'LOGIN','187.20.14.52','Seed/1.0')", [ids['Maria Souza'].usuario]);
  await query("INSERT INTO logs_acesso (id_usuario, acao, endereco_ip, user_agent) VALUES ($1,'ACESSO_NEGADO','200.17.88.3','Seed/1.0')", [ids['Carla Nunes'].usuario]);

  console.log('[seed] pronto. Contas de demonstração:');
  console.log(`  admin     admin@secureexam.dev        / ${SENHAS.admin}`);
  console.log(`  médica    ana.lima@secureexam.dev     / ${SENHAS.medico}   (CRM-AP 12345)`);
  console.log(`  médico    paulo.reis@secureexam.dev   / ${SENHAS.medico}   (CRM-AP 67890)`);
  console.log(`  paciente  maria.souza@secureexam.dev  / ${SENHAS.paciente}  (CPF ${ids['Maria Souza'].cpf})`);
  await pool.end();
})().catch((e) => { console.error(e); process.exit(1); });
