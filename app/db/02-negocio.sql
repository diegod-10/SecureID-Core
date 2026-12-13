
-- SecureID Core
-- Capa de datos de negocio
-- Responsable: Aileen Ng

BEGIN;

-- Tabla de documentos
CREATE TABLE IF NOT EXISTS documentos (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES users(id)
        ON DELETE RESTRICT,
    titulo VARCHAR(150) NOT NULL,
    contenido TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Tabla de reportes
CREATE TABLE IF NOT EXISTS reportes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES users(id)
        ON DELETE RESTRICT,
    titulo VARCHAR(150) NOT NULL,
    contenido TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indices para las consultas de propiedad
CREATE INDEX IF NOT EXISTS documentos_owner_idx
    ON documentos(owner_id);

CREATE INDEX IF NOT EXISTS reportes_owner_idx
    ON reportes(owner_id);

-- Permisos del usuario de la aplicacion
REVOKE ALL ON documentos, reportes FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON documentos TO secureid_app;

GRANT SELECT, INSERT
    ON reportes TO secureid_app;
GRANT DELETE ON users TO secureid_app;
COMMIT;
