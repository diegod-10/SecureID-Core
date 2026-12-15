
from fastapi import APIRouter, Depends, Query
from app.auth.security import db, bearer

router = APIRouter(tags=["Auditoria"])


@router.get("/audit")
def consultar_auditoria(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    credentials=Depends(bearer),
):
    with db() as conn:
        registros = conn.execute(
            """
            SELECT id, tipo, user_id, recurso,
                   resultado, ip, created_at
            FROM audit_log
            ORDER BY created_at DESC, id DESC
            LIMIT %s OFFSET %s
            """,
            (limit, offset),
        ).fetchall()

    return registros
