
from uuid import UUID

from fastapi import APIRouter, Request, Depends
from pydantic import BaseModel, Field, ConfigDict

from app.auth.security import db, bearer
from app.authz.ownership import autorizacion, filtro_propiedad


router = APIRouter(
    prefix="/reportes",
    tags=["Reportes"],
    dependencies=[Depends(bearer)]
)


class ReporteEntrada(BaseModel):
    model_config = ConfigDict(extra="forbid")

    titulo: str = Field(min_length=1, max_length=150)
    contenido: str = Field(min_length=1, max_length=20000)


# 1. Listar reportes
@router.get("")
def listar_reportes(request: Request):
    cond, params = filtro_propiedad(request)

    with db() as conn:
        reportes = conn.execute(
            f"""
            SELECT id, owner_id, titulo,
                   contenido, created_at
            FROM reportes
            WHERE {cond}
            ORDER BY created_at DESC
            """,
            params
        ).fetchall()

    return reportes


# 2. Crear reporte
@router.post("", status_code=201)
def crear_reporte(data: ReporteEntrada, request: Request):
    owner = UUID(autorizacion(request)["user_id"])

    with db() as conn:
        reporte = conn.execute(
            """
            INSERT INTO reportes
                (owner_id, titulo, contenido)
            VALUES (%s, %s, %s)
            RETURNING id, owner_id, titulo,
                      contenido, created_at
            """,
            (owner, data.titulo, data.contenido)
        ).fetchone()

    return reporte
