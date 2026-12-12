"""Filtro de propiedad para las queries (protección contra IDOR a nivel de query).

Uso en un endpoint de negocio (Aileen):

    from app.authz.ownership import autorizacion, filtro_propiedad

    @router.get("/documentos/{doc_id}")
    def leer(doc_id: UUID, request: Request):
        cond, params = filtro_propiedad(request)
        row = conn.execute(f"SELECT * FROM documentos WHERE id = %s AND {cond}",
                           (doc_id, *params)).fetchone()
        if not row:
            raise HTTPException(404)   # 404 y no 403: no revelar que el recurso existe

    @router.post("/documentos")
    def crear(data: NuevoDoc, request: Request):
        owner = autorizacion(request)["user_id"]   # el dueño SIEMPRE sale del token, nunca del body

Con alcance "propio" la condición es `owner_id = %s` con el id del usuario autenticado.
Con alcance "todos" (p. ej. gerente leyendo documentos) la condición es `TRUE`.
"""
import re

from fastapi import HTTPException, Request

_IDENTIFICADOR = re.compile(r"^[a-z_][a-z0-9_]*$")


def autorizacion(request: Request) -> dict:
    authz = getattr(request.state, "authz", None)
    if not authz:
        # Si llega aquí sin decisión del PEP, algo está mal configurado: fallar cerrado.
        raise HTTPException(403, "Acceso denegado")
    return authz


def filtro_propiedad(request: Request, columna: str = "owner_id") -> tuple[str, tuple]:
    if not _IDENTIFICADOR.match(columna):
        raise ValueError("Nombre de columna inválido")
    authz = autorizacion(request)
    if authz["alcance"] == "todos":
        return "TRUE", ()
    return f"{columna} = %s", (authz["user_id"],)
