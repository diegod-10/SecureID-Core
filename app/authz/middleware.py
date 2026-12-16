"""PEP (Policy Enforcement Point): middleware ASGI global.

Intercepta TODAS las solicitudes HTTP antes de que lleguen a cualquier endpoint:
  1. Resuelve qué ruta de la app coincide y busca su política en endpoints.POLITICAS.
  2. Ruta pública -> deja pasar. Ruta sin política -> 403 (falla cerrado).
  3. Ruta protegida -> obtiene la identidad con get_current_user() (JWT RS256, Diego),
     pregunta al PDP y aplica la decisión: 403 si deniega, o deja pasar.
  4. Registra cada decisión con log_event() (Diana), incluidos los rechazos 401.

El PEP no contiene reglas: solo hace cumplir lo que decide el PDP.
Los endpoints no tienen checks de permisos propios; leen la decisión en request.state.authz.
"""
from __future__ import annotations

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.routing import Match

from app.authz import policy
from app.authz.endpoints import POLITICAS, PUBLICO


def _identidad_por_defecto(request: Request) -> dict:
    from app.auth.security import get_current_user  # import diferido: requiere claves en el entorno
    return get_current_user(request)


def _auditoria_por_defecto(*args) -> None:
    from app.audit.events import log_event
    log_event(*args)


def rutas(routes):
    """Aplana las rutas de la app. FastAPI >= 0.16x agrupa los routers incluidos en
    objetos _IncludedRouter que no tienen .path; aquí se expanden a sus rutas reales."""
    for route in routes:
        if hasattr(route, "effective_candidates"):
            yield from rutas(route.effective_candidates())
        else:
            yield route


# Marca para rutas que coinciden pero cuya plantilla no se puede determinar.
RUTA_DESCONOCIDA = "<desconocida>"


def _ip(scope) -> str:
    # IP de la conexión TCP. Uvicorn corre con proxy_headers=False, así que
    # X-Forwarded-For NO se tiene en cuenta: el cliente no puede falsificar su IP con un header.
    client = scope.get("client")
    return client[0] if client else "unknown"


class PEP:
    def __init__(self, app, identify=None, audit=None, politicas=None):
        self.app = app
        self.identify = identify or _identidad_por_defecto
        self.audit = audit or _auditoria_por_defecto
        self.politicas = POLITICAS if politicas is None else politicas

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        metodo = "GET" if scope["method"] == "HEAD" else scope["method"]
        plantilla = self._ruta(scope)
        if plantilla is None:
            # Ninguna ruta coincide: el router responderá 404/405 sin ejecutar ningún endpoint.
            return await self.app(scope, receive, send)

        politica = self.politicas.get((metodo, plantilla))
        ip = _ip(scope)
        recurso_log = f"{metodo} {plantilla}"

        if politica == PUBLICO:
            return await self.app(scope, receive, send)
        if politica is None:
            await run_in_threadpool(self.audit, "ruta_sin_politica", None, recurso_log, "denegado", ip)
            return await self._responder(scope, receive, send, 403, "Acceso denegado")

        recurso, accion = politica
        request = Request(scope)
        try:
            user = await run_in_threadpool(self.identify, request)
        except HTTPException as exc:
            # Token ausente, inválido, expirado o con la sesión revocada (401).
            await run_in_threadpool(self.audit, "autenticacion_rechazada", None, f"{recurso}:{accion}",
                                    f"denegado:{exc.status_code}", ip)
            return await self._responder(scope, receive, send, exc.status_code, exc.detail, exc.headers)

        decision = policy.decidir(user, recurso, accion, {"ip": ip})
        if not decision:
            tipo = "intento_elevacion" if decision.motivo == "rbac" else "acceso_denegado"
            await run_in_threadpool(self.audit, tipo, user.get("id"), f"{recurso}:{accion}",
                                    f"denegado:{decision.motivo}", ip)
            return await self._responder(scope, receive, send, 403, "Acceso denegado")

        await run_in_threadpool(self.audit, "acceso", user.get("id"), f"{recurso}:{accion}", "permitido", ip)
        # Los endpoints leen esto para aplicar el filtro de propiedad (ver ownership.py).
        scope.setdefault("state", {})["authz"] = {
            "user_id": user["id"], "rol": user["rol"], "ip": ip,
            "recurso": recurso, "accion": accion, "alcance": decision.alcance,
        }
        return await self.app(scope, receive, send)

    @staticmethod
    def _ruta(scope) -> str | None:
        for route in rutas(scope["app"].router.routes):
            match, _ = route.matches(scope)
            if match == Match.FULL:
                # Sin plantilla conocida (p. ej. un Mount) -> no está en la tabla -> 403.
                return getattr(route, "path", None) or RUTA_DESCONOCIDA
        return None

    @staticmethod
    async def _responder(scope, receive, send, status, detail, headers=None):
        await JSONResponse({"detail": detail}, status_code=status, headers=headers)(scope, receive, send)
