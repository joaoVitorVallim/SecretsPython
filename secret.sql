-- ============================================================
-- migrations.sql
-- ============================================================

CREATE TABLE IF NOT EXISTS secret_manager (
    id              BIGSERIAL       PRIMARY KEY,
    reference_hash  VARCHAR(255)    NOT NULL,   -- MD5 de TYPE:SYSTEM:IDENTIFIER
    reference_row   VARCHAR(255)    NOT NULL,   -- label legível  ex: API:bling:123
    credentials     JSONB           NOT NULL,   -- payload dinâmico
    is_active       BOOLEAN         NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMP       NOT NULL DEFAULT NOW(),
    deactivated_at  TIMESTAMP,
    expires_at  TIMESTAMP
);

-- Busca rápida por hash ativo
CREATE INDEX IF NOT EXISTS idx_reference_active
    ON secret_manager (reference_hash)
    WHERE is_active = TRUE;

-- Garante só 1 ativo por referência
CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_credential
    ON secret_manager (reference_hash)
    WHERE is_active = TRUE;