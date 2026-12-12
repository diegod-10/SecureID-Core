"""PDP (Policy Decision Point) de SecureID Core.

Este módulo SOLO decide. No conoce FastAPI, ni la base de datos, ni los endpoints:
recibe quién (user), sobre qué (resource), qué quiere hacer (action) y el contexto
(hora, IP) y devuelve permitir o denegar. Así la lógica de políticas queda
desacoplada del código de negocio, como pide el enunciado.

Orden de evaluación:
  1. Denegar por defecto: rol desconocido, recurso o acción fuera de la matriz -> deny.
  2. RBAC: la matriz de acceso decide si el rol puede hacer la acción sobre el recurso
     y con qué alcance ("propio" = solo sus registros, "todos" = cualquiera).
  3. ABAC: si RBAC permite, se evalúan las reglas dinámicas. Cualquier regla que
     falle deniega (las reglas ABAC solo pueden restringir, nunca conceder).
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from datetime import datetime, time
from zoneinfo import ZoneInfo

ROLES = ("administrador", "gerente", "empleado", "auditor")

# Alcances: "propio" obliga a filtrar la query por owner_id; "todos" no.
PROPIO, TODOS = "propio", "todos"

# ---------------------------------------------------------------------------
# Matriz de control de acceso (RBAC): rol -> recurso -> acción -> alcance.
# Lo que no aparece está DENEGADO.
# Recursos de negocio provisionales hasta cerrar el modelo de datos con Aileen.
# ---------------------------------------------------------------------------
MATRIZ: dict[str, dict[str, dict[str, str]]] = {
    "empleado": {
        "cuenta":     {"leer": PROPIO, "editar": PROPIO},
        "documentos": {"crear": PROPIO, "leer": PROPIO, "editar": PROPIO, "eliminar": PROPIO},
    },
    "gerente": {
        "cuenta":     {"leer": PROPIO, "editar": PROPIO},
        "documentos": {"crear": PROPIO, "leer": TODOS, "editar": PROPIO, "eliminar": PROPIO},
        "reportes":   {"crear": PROPIO, "leer": TODOS},
    },
    "administrador": {
        "cuenta":     {"leer": PROPIO, "editar": PROPIO},
        "documentos": {"leer": TODOS, "eliminar": TODOS},
        "reportes":   {"leer": TODOS},
        "usuarios":   {"leer": TODOS, "editar": TODOS, "eliminar": TODOS},
        # Sin acceso a audit_log: separación de funciones (quien administra no se audita a sí mismo).
    },
    "auditor": {
        "cuenta":     {"leer": PROPIO, "editar": PROPIO},
        "audit_log":  {"leer": TODOS},
        # Solo lectura del log: no puede modificar nada del sistema.
    },
}

RECURSOS = sorted({r for permisos in MATRIZ.values() for r in permisos})
ACCIONES = ("crear", "leer", "editar", "eliminar")


# ---------------------------------------------------------------------------
# Configuración ABAC (variables de entorno, sin valores secretos).
# ---------------------------------------------------------------------------
def _horario() -> tuple[time, time]:
    inicio, fin = os.environ.get("AUTHZ_HORARIO", "07:00-18:00").split("-")
    return time.fromisoformat(inicio), time.fromisoformat(fin)


def _zona() -> ZoneInfo:
    # Los contenedores corren en UTC: la hora laboral se evalúa en la zona local del negocio.
    return ZoneInfo(os.environ.get("AUTHZ_TZ", "America/Panama"))


def _redes_admin() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    # Por defecto: localhost y la red interna de Docker (el host llega como 172.x).
    redes = os.environ.get("AUTHZ_REDES_ADMIN", "127.0.0.0/8,::1/128,172.16.0.0/12")
    return [ipaddress.ip_network(r.strip(), strict=False) for r in redes.split(",") if r.strip()]


@dataclass(frozen=True)
class Decision:
    permitido: bool
    motivo: str               # "ok", "rbac", "abac_horario", "abac_ip", "entrada_invalida"
    alcance: str | None = None  # "propio" / "todos" cuando se permite

    def __bool__(self) -> bool:
        return self.permitido


# ---------------------------------------------------------------------------
# Reglas ABAC. Cada una: condición, recurso afectado y acción restringida.
# Devuelven None si la regla no aplica o se cumple; un motivo si deniega.
# ---------------------------------------------------------------------------
def regla_horario(user, resource, action, context) -> str | None:
    """ABAC-1 Horario laboral.
    Condición: la hora local de la solicitud está entre 07:00 y 18:00.
    Recursos: documentos y reportes (datos de negocio).
    Acciones: todas. Roles: empleado y gerente.
    """
    if user["rol"] not in ("empleado", "gerente") or resource not in ("documentos", "reportes"):
        return None
    ahora = context.get("ahora") or datetime.now(_zona())
    hora = ahora.astimezone(_zona()).time()
    inicio, fin = _horario()
    return None if inicio <= hora < fin else "abac_horario"


def regla_ip(user, resource, action, context) -> str | None:
    """ABAC-2 IP permitida.
    Condición: la IP de origen pertenece a las redes administrativas (AUTHZ_REDES_ADMIN).
    Recursos: usuarios y audit_log (funciones privilegiadas).
    Acciones: todas. Roles: todos los que tengan acceso por RBAC (administrador, auditor).
    """
    if resource not in ("usuarios", "audit_log"):
        return None
    try:
        origen = ipaddress.ip_address(context.get("ip") or "")
    except ValueError:
        return "abac_ip"  # IP ausente o malformada: denegar.
    return None if any(origen in red for red in _redes_admin()) else "abac_ip"


REGLAS_ABAC = (regla_horario, regla_ip)


def decidir(user: dict, resource: str, action: str, context: dict | None = None) -> Decision:
    context = context or {}
    rol = (user or {}).get("rol")
    if rol not in ROLES or not isinstance(resource, str) or action not in ACCIONES:
        return Decision(False, "entrada_invalida")

    alcance = MATRIZ[rol].get(resource, {}).get(action)
    if alcance is None:
        return Decision(False, "rbac")

    for regla in REGLAS_ABAC:
        motivo = regla(user, resource, action, context)
        if motivo:
            return Decision(False, motivo)
    return Decision(True, "ok", alcance)


def check_access(user, resource, action, context) -> bool:
    """Interfaz acordada con el equipo. Devuelve True/False."""
    return decidir(user, resource, action, context).permitido
