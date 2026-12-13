
from uuid import UUID
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel, ConfigDict
from psycopg.errors import ForeignKeyViolation

from app.auth.security import db, bearer
from app.authz.ownership import autorizacion


router = APIRouter(
    prefix="/usuarios",
    tags=["Usuarios"],
    dependencies=[Depends(bearer)]
)


class CambioRol(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rol: Literal[
        "empleado",
        "gerente",
        "administrador",
        "auditor"
    ]


# 1. Listar usuarios
@router.get("")
def listar_usuarios(request: Request):
    autorizacion(request)

    with db() as conn:
        usuarios = conn.execute(
            """
            SELECT id, email, rol, mfa_enabled
            FROM users
            ORDER BY email
            """
        ).fetchall()

    return usuarios


# 2. Cambiar el rol de un usuario
@router.put("/{user_id}/rol")
def cambiar_rol(
    user_id: UUID,
    data: CambioRol,
    request: Request
):
    actor = UUID(autorizacion(request)["user_id"])

    if actor == user_id:
        raise HTTPException(
            409,
            "No puedes modificar tu propio rol"
        )

    with db() as conn:
        usuario = conn.execute(
            """
            UPDATE users
            SET rol = %s
            WHERE id = %s
            RETURNING id, email, rol
            """,
            (data.rol, user_id)
        ).fetchone()

        if not usuario:
            raise HTTPException(404, "Usuario no encontrado")

        # Revocar sesiones anteriores al cambio de rol
        conn.execute(
            "DELETE FROM sessions WHERE user_id = %s",
            (user_id,)
        )

    return usuario


# 3. Eliminar un usuario
@router.delete("/{user_id}")
def eliminar_usuario(user_id: UUID, request: Request):
    actor = UUID(autorizacion(request)["user_id"])

    if actor == user_id:
        raise HTTPException(
            409,
            "No puedes eliminar tu propia cuenta"
        )

    try:
        with db() as conn:
            usuario = conn.execute(
                """
                DELETE FROM users
                WHERE id = %s
                RETURNING id
                """,
                (user_id,)
            ).fetchone()

            if not usuario:
                raise HTTPException(
                    404,
                    "Usuario no encontrado"
                )

    except ForeignKeyViolation:
        raise HTTPException(
            409,
            "El usuario tiene recursos asociados"
        )

    return {"mensaje": "Usuario eliminado correctamente"}
