
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel, Field, ConfigDict

from app.auth.security import db, bearer
from app.authz.ownership import autorizacion, filtro_propiedad


router = APIRouter(
    prefix="/documentos",
    tags=["Documentos"],
    dependencies=[Depends(bearer)]
)


# Modelo de entrada
class DocumentoEntrada(BaseModel):
    model_config = ConfigDict(extra="forbid")

    titulo: str = Field(min_length=1, max_length=150)
    contenido: str = Field(min_length=1, max_length=20000)


# 1. Listar documentos
@router.get("")
def listar_documentos(request: Request):
    cond, params = filtro_propiedad(request)

    with db() as conn:
        documentos = conn.execute(
            f"""
            SELECT id, owner_id, titulo, contenido,
                   created_at, updated_at
            FROM documentos
            WHERE {cond}
            ORDER BY created_at DESC
            """,
            params
        ).fetchall()

    return documentos


# 2. Consultar un documento
@router.get("/{doc_id}")
def leer_documento(doc_id: UUID, request: Request):
    cond, params = filtro_propiedad(request)

    with db() as conn:
        documento = conn.execute(
            f"""
            SELECT id, owner_id, titulo, contenido,
                   created_at, updated_at
            FROM documentos
            WHERE id = %s AND {cond}
            """,
            (doc_id, *params)
        ).fetchone()

    if not documento:
        raise HTTPException(404, "Documento no encontrado")

    return documento


# 3. Crear documento
@router.post("", status_code=201)
def crear_documento(
    data: DocumentoEntrada,
    request: Request
):
    owner = UUID(autorizacion(request)["user_id"])

    with db() as conn:
        documento = conn.execute(
            """
            INSERT INTO documentos
                (owner_id, titulo, contenido)
            VALUES (%s, %s, %s)
            RETURNING id, owner_id, titulo, contenido,
                      created_at, updated_at
            """,
            (owner, data.titulo, data.contenido)
        ).fetchone()

    return documento


# 4. Editar documento
@router.put("/{doc_id}")
def editar_documento(
    doc_id: UUID,
    data: DocumentoEntrada,
    request: Request
):
    cond, params = filtro_propiedad(request)

    with db() as conn:
        documento = conn.execute(
            f"""
            UPDATE documentos
            SET titulo = %s,
                contenido = %s,
                updated_at = NOW()
            WHERE id = %s AND {cond}
            RETURNING id, owner_id, titulo, contenido,
                      created_at, updated_at
            """,
            (data.titulo, data.contenido, doc_id, *params)
        ).fetchone()

    if not documento:
        raise HTTPException(404, "Documento no encontrado")

    return documento


# 5. Eliminar documento
@router.delete("/{doc_id}")
def eliminar_documento(doc_id: UUID, request: Request):
    cond, params = filtro_propiedad(request)

    with db() as conn:
        documento = conn.execute(
            f"""
            DELETE FROM documentos
            WHERE id = %s AND {cond}
            RETURNING id
            """,
            (doc_id, *params)
        ).fetchone()

    if not documento:
        raise HTTPException(404, "Documento no encontrado")

    return {"mensaje": "Documento eliminado correctamente"}
