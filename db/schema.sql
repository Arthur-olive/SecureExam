-- SecureExam – esquema relacional (TCC, Figura 1 – DER)
-- Campos sensíveis em bytea cifrados com AES-256-GCM pela aplicação.
-- Extensões em relação ao DER do TCC estão marcadas com [EXT].

CREATE TABLE IF NOT EXISTS usuarios (
  id_usuario   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email        varchar(254) NOT NULL UNIQUE,
  senha_hash   varchar(100) NOT NULL,                      -- bcrypt (custo 12, salt único)
  papel_rbac   varchar(10)  NOT NULL CHECK (papel_rbac IN ('PACIENTE','MEDICO','ADMIN')),
  ativo        boolean      NOT NULL DEFAULT true,
  criado_em    timestamptz  NOT NULL DEFAULT now(),
  senha_alterada_em timestamptz NOT NULL DEFAULT now()    -- [EXT] invalida sessões emitidas antes da troca de senha
);
ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS senha_alterada_em timestamptz NOT NULL DEFAULT now();

CREATE TABLE IF NOT EXISTS pacientes (
  id_paciente      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  id_usuario       uuid NOT NULL UNIQUE REFERENCES usuarios(id_usuario),
  nome_cifrado     bytea NOT NULL,                         -- AES-256-GCM: IV(12) || tag(16) || texto cifrado
  cpf_cifrado      bytea NOT NULL,                         -- AES-256-GCM
  cpf_hash         bytea NOT NULL UNIQUE,                  -- [EXT] índice cego HMAC-SHA256 para busca por CPF
  data_nascimento  date,
  telefone_cifrado bytea                                   -- AES-256-GCM
);

CREATE TABLE IF NOT EXISTS profissionais_saude (
  id_profissional         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  id_usuario              uuid NOT NULL UNIQUE REFERENCES usuarios(id_usuario),
  nome_completo           varchar(200) NOT NULL,
  crm_uf                  varchar(20)  NOT NULL UNIQUE,
  especialidade           varchar(100),
  serial_certificado_icp  varchar(100)                     -- serial do certificado A3 vinculado
);

CREATE TABLE IF NOT EXISTS exames_medicos (
  id_exame             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  id_paciente          uuid NOT NULL REFERENCES pacientes(id_paciente),
  id_profissional      uuid NOT NULL REFERENCES profissionais_saude(id_profissional),
  tipo_procedimento    varchar(150) NOT NULL,
  data_realizacao      timestamptz  NOT NULL,
  diagnostico_cifrado  bytea,                              -- AES-256-GCM
  iv_nonce             bytea,                              -- IV de 96 bits
  auth_tag             bytea,                              -- tag de 128 bits
  chave_bucket_s3      varchar(300) NOT NULL,              -- chave do objeto no bucket isolado
  hash_sha256_arquivo  char(64)     NOT NULL,
  status_assinatura    varchar(20)  NOT NULL DEFAULT 'PENDENTE'
                         CHECK (status_assinatura IN ('PENDENTE','ASSINADO_A3')),
  assinado_em          timestamptz,
  assinatura_b64       text,                               -- [EXT] assinatura digital (evidência)
  certificado_pem      text,                               -- [EXT] certificado do signatário
  certificado_serial   varchar(100),                       -- [EXT]
  criado_em            timestamptz NOT NULL DEFAULT now(),
  CHECK ((status_assinatura = 'ASSINADO_A3') = (assinado_em IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_exames_paciente ON exames_medicos(id_paciente, data_realizacao DESC);
CREATE INDEX IF NOT EXISTS idx_exames_prof ON exames_medicos(id_profissional, status_assinatura);

CREATE TABLE IF NOT EXISTS logs_acesso (
  id_log       bigserial PRIMARY KEY,
  id_usuario   uuid REFERENCES usuarios(id_usuario),
  id_exame     uuid REFERENCES exames_medicos(id_exame),
  acao         varchar(40) NOT NULL,   -- LOGIN, LOGIN_FALHA, LOGOUT, UPLOAD, VISUALIZACAO, ASSINATURA, ACESSO_NEGADO...
  endereco_ip  inet,
  user_agent   varchar(255),
  data_hora    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_logs_data ON logs_acesso(data_hora DESC);
CREATE INDEX IF NOT EXISTS idx_logs_usuario ON logs_acesso(id_usuario, data_hora DESC);

-- Auditoria imutável: nenhuma linha de logs_acesso pode ser alterada ou apagada.
CREATE OR REPLACE FUNCTION logs_acesso_imutavel() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'logs_acesso é somente leitura (trilha de auditoria imutável)';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_logs_imutavel ON logs_acesso;
CREATE TRIGGER trg_logs_imutavel BEFORE UPDATE OR DELETE ON logs_acesso
  FOR EACH ROW EXECUTE FUNCTION logs_acesso_imutavel();

-- [EXT] Lista de revogação de tokens JWT (blacklist no logout)
CREATE TABLE IF NOT EXISTS tokens_revogados (
  jti        uuid PRIMARY KEY,
  expira_em  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_exp ON tokens_revogados(expira_em);

-- [EXT] Recuperação segura de senha (RF08): guarda só o hash do token de uso único
CREATE TABLE IF NOT EXISTS redefinicoes_senha (
  id          bigserial PRIMARY KEY,
  id_usuario  uuid NOT NULL REFERENCES usuarios(id_usuario),
  token_hash  char(64) NOT NULL UNIQUE,
  expira_em   timestamptz NOT NULL,
  usado       boolean NOT NULL DEFAULT false
);

-- [EXT] Armazenamento dos arquivos no próprio PostgreSQL (STORAGE_DRIVER=db), para ambientes sem Object Storage (demonstração)
CREATE TABLE IF NOT EXISTS arquivos_exames (
  chave      varchar(300) PRIMARY KEY,
  conteudo   bytea NOT NULL,
  tipo       varchar(100),
  criado_em  timestamptz NOT NULL DEFAULT now()
);
