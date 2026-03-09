-- Basao Protocol: secure, database-agnostic inter-service communication.

-- Registered capabilities per service.
CREATE TABLE IF NOT EXISTS basao_capabilities (
    id          UUID PRIMARY KEY,
    service_id  VARCHAR(255) NOT NULL,
    name        VARCHAR(500) NOT NULL,
    description TEXT DEFAULT '',
    version     VARCHAR(50) DEFAULT '1.0',
    status      VARCHAR(20) DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(service_id, name)
);

-- Capability grants between services.
CREATE TABLE IF NOT EXISTS basao_grants (
    id          UUID PRIMARY KEY,
    grantor_id  VARCHAR(255) NOT NULL,
    grantee_id  VARCHAR(255) NOT NULL,
    capability  VARCHAR(500) NOT NULL,
    constraints JSONB DEFAULT '{}',
    expires_at  TIMESTAMPTZ,
    status      VARCHAR(20) DEFAULT 'active',
    granted_by  VARCHAR(255) DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(grantor_id, grantee_id, capability)
);

CREATE INDEX idx_basao_grants_grantee ON basao_grants(grantee_id, capability) WHERE status = 'active';

-- Public keys for envelope signature verification.
CREATE TABLE IF NOT EXISTS basao_keys (
    id          UUID PRIMARY KEY,
    service_id  VARCHAR(255) NOT NULL,
    algorithm   VARCHAR(50) NOT NULL,
    public_key  TEXT NOT NULL,
    expires_at  TIMESTAMPTZ,
    status      VARCHAR(20) DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(service_id, algorithm)
);

-- Audit trail of all envelope exchanges.
CREATE TABLE IF NOT EXISTS basao_envelope_log (
    id              UUID PRIMARY KEY,
    envelope_id     UUID NOT NULL,
    source_service  VARCHAR(255) NOT NULL,
    target_service  VARCHAR(255) NOT NULL,
    domain          VARCHAR(255) NOT NULL,
    action          VARCHAR(50) NOT NULL,
    status          VARCHAR(20) NOT NULL,
    error_message   TEXT DEFAULT '',
    duration_ms     INT DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_basao_envelope_log_source ON basao_envelope_log(source_service, created_at DESC);
CREATE INDEX idx_basao_envelope_log_target ON basao_envelope_log(target_service, created_at DESC);
CREATE INDEX idx_basao_envelope_log_domain ON basao_envelope_log(domain, created_at DESC);
