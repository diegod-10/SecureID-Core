SELECT format('CREATE ROLE secureid_app LOGIN PASSWORD %L', pg_read_file('/dbpass/app')) \gexec
CREATE TABLE users (
    id uuid PRIMARY KEY, email text UNIQUE NOT NULL, password_hash text NOT NULL,
    rol text NOT NULL DEFAULT 'empleado' CHECK (rol IN ('empleado','administrador','gerente','auditor')),
    failed integer NOT NULL DEFAULT 0, locked_until timestamptz,
    mfa_secret bytea, mfa_enabled boolean NOT NULL DEFAULT false, last_step bigint DEFAULT -1,
    reset_digest text UNIQUE, reset_until timestamptz
);
CREATE TABLE sessions (
    id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_digest text UNIQUE NOT NULL, expires timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);
GRANT SELECT, INSERT, UPDATE ON users TO secureid_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions TO secureid_app;
