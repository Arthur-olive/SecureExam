# SecureExam

Plataforma segura para gerenciamento de exames médicos digitais, com criptografia de dados e conformidade à LGPD.
Implementação do TCC **"Desenvolvimento de uma Plataforma Segura para Gerenciamento de Exames Médicos Digitais com Criptografia de Dados e Conformidade à LGPD"** (Engenharia de Computação, Centro Universitário META Amapá), com a interface baseada nas telas recriadas no Figma.

## Tecnologias (Apêndice C do TCC)

| TCC | Neste projeto |
|---|---|
| HTML / CSS / JavaScript | `public/` (SPA em JavaScript puro, módulos ES, sem framework e sem build) |
| Node.js / Express | `src/` |
| PostgreSQL | `db/schema.sql` (DER da Figura 1) |
| JWT | `src/middleware/auth.js` (HS256, 30 min, blacklist no logout) |
| AES-256 (GCM) | `src/crypto/aes.js` (IV 96 bits, tag 128 bits) |
| bcrypt | custo 12, salt único (`src/routes/auth.js`) |
| HTTPS / TLS 1.3 | `src/server.js` (`minVersion: TLSv1.3` quando há certificado) |
| Object Storage S3 + URL pré-assinada | `src/services/storage.js` (15 min) |
| Certificado ICP-Brasil A3 + Web PKI | `src/services/signature.js` e `public/js/signer.js` |
| RBAC | `src/middleware/auth.js` (`requireRole`) |
| Git / GitHub | — |
| Apache JMeter | não incluído (ver "Limites") |

## Como rodar

Requisitos: Node.js 20+ e PostgreSQL 14+ (ou `docker compose up -d db`).

```bash
npm install
cp .env.example .env          # troque os segredos antes de qualquer uso real
npm run setup                 # gera certificados de TESTE, cria as tabelas e carrega dados de demonstração
npm start                     # http://localhost:3000
npm test                      # 41 testes (API + interface)
```

Contas de demonstração (só em desenvolvimento):

| Perfil | E-mail | Senha |
|---|---|---|
| Paciente | maria.souza@secureexam.dev | Paciente2026Segura |
| Médica (CRM-AP 12345) | ana.lima@secureexam.dev | Medico2026Segura |
| Médico (CRM-AP 67890) | paulo.reis@secureexam.dev | Medico2026Segura |
| Administrador | admin@secureexam.dev | Admin2026Segura |

Se você já tinha criado o banco antes de atualizar o código, rode `npm run db:init` de novo (é idempotente).

## Telas (Figma → código)

| Tela do Figma | Rota | Arquivo |
|---|---|---|
| Painel do Paciente (desktop e celular) | `#/exames` | `public/js/views/paciente.js` |
| Área do Médico e Assinador A3 | `#/laudos` | `public/js/views/medico.js` |
| Painel Administrativo e Logs | `#/governanca` | `public/js/views/admin.js` |
| (extras) login, cadastro, recuperação de senha, enviar laudo, histórico de acessos, usuários | ver `main.js` | — |

## Segurança implementada

1. **Em repouso:** nome, CPF, telefone e diagnóstico em `bytea`, AES-256-GCM. O AAD amarra cada texto cifrado ao seu registro e campo (trocar o conteúdo entre linhas falha na decifragem). Adulteração é detectada (há teste).
2. **Em trânsito:** TLS 1.3 obrigatório quando `TLS_CERT_FILE`/`TLS_KEY_FILE` estão definidos; HSTS, cookies `Secure`, CSP restritiva.
3. **Autenticação:** bcrypt (custo 12), JWT em cookie `HttpOnly` + `SameSite=Strict`, cabeçalho anti-CSRF, limite de tentativas, tempo de resposta equalizado para e-mails inexistentes, sessões antigas invalidadas após troca de senha.
4. **Autorização:** RBAC com o papel lido sempre do banco; exame de terceiros → 403; administrador nunca recebe conteúdo clínico em claro; desativar a conta derruba a sessão na hora.
5. **Arquivos:** conteúdo identificado por *magic bytes*, hash SHA-256 gravado, verificado antes de assinar; entrega só por URL pré-assinada de 15 minutos.
6. **Assinatura A3:** o servidor valida cadeia de certificação até a âncora de confiança, validade, política A3 (OID 2.16.76.1.2.3.*) e a assinatura sobre os bytes do arquivo. Assinatura simples → 422; perfil não médico → 403; certificado de outro profissional → 422.
7. **Auditoria imutável:** `UPDATE`/`DELETE` em `logs_acesso` bloqueados por *trigger*. O titular vê o histórico de acessos aos seus exames (transparência LGPD).

## Decisões e diferenças em relação ao TCC e ao Figma

- **IV e tag nos campos do paciente:** guardados junto do texto cifrado (`IV‖tag‖cifra`) numa coluna só. No exame, seguem as colunas separadas `iv_nonce` e `auth_tag` do DER.
- **Acréscimos ao DER** (marcados `[EXT]` no SQL): `pacientes.cpf_hash` (índice cego HMAC para o médico achar o paciente pelo CPF sem guardar o CPF em claro), `tokens_revogados` (blacklist do logout), `redefinicoes_senha` (RF08), `usuarios.senha_alterada_em` e colunas de evidência da assinatura em `exames_medicos`.
- **Campo de PIN:** o Figma mostra um campo de PIN. Em produção o PIN é digitado na janela do próprio token (o app não deve capturá-lo). O campo só aparece no modo de simulação.
- **Menu do médico:** "Enviar laudo / Laudos para assinar / Laudos assinados". "Meus pacientes" foi omitido porque o CPF não é pesquisável por desenho.
- **Menu do administrador:** permissões e logs ficam na mesma tela ("Governança e auditoria"), como no Figma, mais a tela "Usuários".
- **Arquivos no S3:** protegidos por bucket privado, criptografia do lado do servidor (SSE) e URL curta, como descrito no TCC. O app não recifra o PDF.

## Limites conhecidos (leia antes de usar de verdade)

- **Token A3 real não foi testado.** O fluxo foi exercitado com uma PKI de teste (`npm run certs:dev`), que **não é ICP-Brasil e não tem validade legal**. O adaptador do Web PKI (`public/js/signer.js`) foi escrito a partir do que conheço da API da Lacuna e precisa ser conferido com a documentação e a licença vigentes. Para produção: instale as âncoras e ACs da ICP-Brasil em `certs/trust/`, use `SIGNATURE_MODE=producao` e ajuste o CSP se o componente exigir.
- **Revogação (LCR/OCSP) não é consultada.**
- **Chaves:** `AES_KEY` e `BLIND_INDEX_KEY` vêm do `.env`. Em produção use um cofre/KMS, com rotação (não implementada) e recifragem.
- **S3/MinIO:** só a geração da URL pré-assinada foi verificada offline; o `docker-compose.yml` não foi executado.
- **Interface:** testada em jsdom (fluxos, RBAC, XSS), mas **não foi aberta em navegador real**; o visual e o responsivo precisam de uma conferência sua.
- **Desempenho:** os números do JMeter do TCC (500 usuários, 238 req/s) não foram reproduzidos aqui.
- **E-mail:** a recuperação de senha só registra a mensagem no console; ligue um provedor em `src/services/mailer.js`.
- Ainda faltam, para produção: política de retenção e exclusão de dados (LGPD), backup, monitoramento e *hardening* do servidor.

## Demonstração na Vercel (protegida)

O repositório já traz `vercel.json` e `scripts/vercel-build.js`. No build, a Vercel monta a função, cria as tabelas e carrega os dados de demonstração (idempotente). Variáveis de ambiente necessárias:

| Variável | Valor |
|---|---|
| `DATABASE_URL` | injetada pela integração Neon (Marketplace da Vercel) |
| `DEMO_MODE` | `true` (libera o assinador A3 **simulado** em produção; sem isso o app recusa iniciar) |
| `SIGNATURE_MODE` | `dev` |
| `STORAGE_DRIVER` | `db` (arquivos no PostgreSQL; em produção real use `s3`) |
| `TRUST_PROXY` | `1` |
| `AES_KEY`, `BLIND_INDEX_KEY`, `JWT_SECRET` | aleatórios e secretos (nunca os valores de exemplo) |

Mantenha a implantação **protegida** (Vercel Authentication) e sem dados reais: a tela de login exibe contas de demonstração e a PKI de `certs/` é de teste. Limite da Vercel: requisições de até 4,5 MB (uploads maiores precisam de S3 com envio direto).

## Estrutura

```
db/schema.sql           esquema (DER)
scripts/                db-init, seed (dados do Figma), gen-dev-certs (PKI de teste)
src/                    config, app, server, routes/, services/ (storage, assinatura, auditoria), crypto/, middleware/
public/                 index.html, css/app.css, js/ (api, session, shell, signer, views/)
test/                   api.test.js (33) e ui.test.js (8)
```
