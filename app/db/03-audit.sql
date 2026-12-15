
BEGIN;

CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tipo TEXT NOT NULL,
    user_id UUID,
    recurso TEXT NOT NULL,
    resultado TEXT NOT NULL,
    ip TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS audit_log_user_idx
    ON audit_log(user_id);

CREATE INDEX IF NOT EXISTS audit_log_fecha_idx
    ON audit_log(created_at);

CREATE INDEX IF NOT EXISTS audit_log_tipo_idx
    ON audit_log(tipo);

REVOKE ALL ON audit_log FROM PUBLIC;
REVOKE ALL ON audit_log FROM secureid_app;

GRANT SELECT, INSERT ON audit_log TO secureid_app;

COMMIT;
