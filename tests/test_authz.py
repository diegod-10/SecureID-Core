"""Pruebas del módulo de autorización (PDP + PEP + ownership).

Ejecutar:  pip install -r requirements.txt pytest httpx && python -m pytest tests -q
No requieren base de datos ni Redis: la identidad se simula.
"""
import base64
import os
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from app.authz import policy
from app.authz.endpoints import POLITICAS, PUBLICO
from app.authz.middleware import PEP
from app.authz.ownership import filtro_propiedad

PANAMA = ZoneInfo("America/Panama")
DENTRO = {"ip": "127.0.0.1", "ahora": datetime(2026, 12, 14, 10, 0, tzinfo=PANAMA)}
FUERA = {"ip": "127.0.0.1", "ahora": datetime(2026, 12, 14, 19, 0, tzinfo=PANAMA)}


def u(rol, id="u1"):
    return {"id": id, "rol": rol, "ip": "127.0.0.1"}


# ----------------------------- PDP: RBAC -----------------------------------
@pytest.mark.parametrize("rol,recurso,accion,esperado", [
    ("empleado", "documentos", "leer", True),
    ("empleado", "usuarios", "leer", False),          # escalada vertical
    ("empleado", "audit_log", "leer", False),
    ("empleado", "reportes", "leer", False),
    ("gerente", "reportes", "crear", True),
    ("gerente", "usuarios", "editar", False),
    ("administrador", "usuarios", "editar", True),
    ("administrador", "audit_log", "leer", False),    # separación de funciones
    ("administrador", "documentos", "crear", False),
    ("auditor", "audit_log", "leer", True),
    ("auditor", "audit_log", "eliminar", False),      # el log es inmutable
    ("auditor", "documentos", "leer", False),
])
def test_matriz(rol, recurso, accion, esperado):
    assert policy.check_access(u(rol), recurso, accion, DENTRO) is esperado


@pytest.mark.parametrize("user,recurso,accion", [
    ({"id": "x", "rol": "superadmin"}, "usuarios", "leer"),   # rol inventado
    ({"id": "x"}, "documentos", "leer"),                     # sin rol
    (None, "documentos", "leer"),
    (u("administrador"), "usuarios", "borrar_todo"),         # acción inventada
    (u("administrador"), "inexistente", "leer"),
])
def test_denegar_por_defecto(user, recurso, accion):
    assert not policy.check_access(user, recurso, accion, DENTRO)


def test_alcance_propio_vs_todos():
    assert policy.decidir(u("empleado"), "documentos", "leer", DENTRO).alcance == "propio"
    assert policy.decidir(u("gerente"), "documentos", "leer", DENTRO).alcance == "todos"
    assert policy.decidir(u("gerente"), "documentos", "editar", DENTRO).alcance == "propio"


# ----------------------------- PDP: ABAC -----------------------------------
def test_abac_horario():
    d = policy.decidir(u("empleado"), "documentos", "leer", FUERA)
    assert not d and d.motivo == "abac_horario"
    assert policy.decidir(u("empleado"), "cuenta", "leer", FUERA)       # su cuenta sí, para poder cerrar sesión
    assert policy.decidir(u("auditor"), "audit_log", "leer", FUERA)      # el horario no aplica al auditor


@pytest.mark.parametrize("hora,esperado", [(6, False), (7, True), (17, True), (18, False)])
def test_abac_horario_bordes(hora, esperado):
    ctx = {"ip": "127.0.0.1", "ahora": datetime(2026, 12, 14, hora, 0, tzinfo=PANAMA)}
    assert policy.check_access(u("gerente"), "reportes", "leer", ctx) is esperado


def test_abac_horario_usa_zona_local_no_utc():
    # 23:00 UTC = 18:00 en Panamá -> fuera de horario aunque el contenedor esté en UTC.
    ctx = {"ip": "127.0.0.1", "ahora": datetime(2026, 12, 14, 23, 0, tzinfo=ZoneInfo("UTC"))}
    assert not policy.check_access(u("empleado"), "documentos", "leer", ctx)


@pytest.mark.parametrize("ip,esperado", [
    ("127.0.0.1", True), ("172.18.0.1", True), ("192.168.1.50", False), ("8.8.8.8", False),
    ("", False), ("no-es-ip", False),
])
def test_abac_ip(ip, esperado):
    ctx = {"ip": ip, "ahora": DENTRO["ahora"]}
    assert policy.check_access(u("administrador"), "usuarios", "leer", ctx) is esperado
    assert policy.check_access(u("auditor"), "audit_log", "leer", ctx) is esperado


def test_abac_ip_configurable(monkeypatch):
    monkeypatch.setenv("AUTHZ_REDES_ADMIN", "10.0.0.0/24")
    assert not policy.check_access(u("administrador"), "usuarios", "leer", {"ip": "127.0.0.1"})
    assert policy.check_access(u("administrador"), "usuarios", "leer", {"ip": "10.0.0.7"})


# ----------------------------- PEP -----------------------------------------
TOKENS = {"t-emp": u("empleado", "emp"), "t-emp2": u("empleado", "emp2"),
          "t-adm": u("administrador", "adm"), "t-aud": u("auditor", "aud")}


def identidad_falsa(request: Request):
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    if token not in TOKENS:
        raise HTTPException(401, "Credenciales o sesión inválidas")
    return TOKENS[token]


@pytest.fixture
def cliente(monkeypatch):
    monkeypatch.setenv("AUTHZ_HORARIO", "00:00-23:59")
    eventos = []
    app = FastAPI()
    ejecutados = []

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/documentos/{doc_id}")
    def doc(doc_id: str, request: Request):
        ejecutados.append(doc_id)
        cond, params = filtro_propiedad(request)
        return {"cond": cond, "params": list(params)}

    sub = APIRouter()                 # router incluido, igual que el de autenticación

    @sub.get("/usuarios")
    def usuarios():
        ejecutados.append("usuarios")
        return []
    app.include_router(sub)

    @app.get("/olvidado")          # ruta sin política en la tabla
    def olvidado():
        ejecutados.append("olvidado")
        return {}

    app.add_middleware(PEP, identify=identidad_falsa, audit=lambda *a: eventos.append(a))
    c = TestClient(app, client=("127.0.0.1", 50000))
    c.eventos, c.ejecutados = eventos, ejecutados
    return c


def h(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_pep_publica(cliente):
    assert cliente.get("/health").status_code == 200


def test_pep_sin_token_401_sin_ejecutar_endpoint(cliente):
    assert cliente.get("/documentos/1").status_code == 401
    assert cliente.get("/usuarios").status_code == 401
    assert cliente.ejecutados == []


def test_pep_rechazo_401_queda_auditado(cliente):
    assert cliente.get("/usuarios", headers={"Authorization": "Bearer falso"}).status_code == 401
    assert cliente.eventos[-1] == ("autenticacion_rechazada", None, "usuarios:leer",
                                   "denegado:401", "127.0.0.1")


def test_pep_escalada_vertical_403_y_auditada(cliente):
    r = cliente.get("/usuarios", headers=h("t-emp"))
    assert r.status_code == 403 and cliente.ejecutados == []
    assert cliente.eventos[-1][0] == "intento_elevacion"
    assert cliente.get("/usuarios", headers=h("t-adm")).status_code == 200


def test_pep_ruta_sin_politica_falla_cerrado(cliente):
    assert cliente.get("/olvidado", headers=h("t-adm")).status_code == 403
    assert "olvidado" not in cliente.ejecutados
    assert cliente.eventos[-1][0] == "ruta_sin_politica"


def test_pep_ruta_inexistente_404(cliente):
    assert cliente.get("/no-existe").status_code == 404


def test_pep_head_no_salta_el_pep(cliente):
    assert cliente.head("/usuarios", headers=h("t-emp")).status_code in (403, 405)
    assert cliente.ejecutados == []


def test_pep_x_forwarded_for_ignorado(cliente, monkeypatch):
    # El cliente conecta desde 127.0.0.1; aunque se envíe una IP permitida en el header, se deniega.
    monkeypatch.setenv("AUTHZ_REDES_ADMIN", "10.0.0.0/8")
    r = cliente.get("/usuarios", headers={**h("t-adm"), "X-Forwarded-For": "10.0.0.1"})
    assert r.status_code == 403


def test_pep_filtro_propiedad(cliente):
    r = cliente.get("/documentos/abc", headers=h("t-emp")).json()
    assert r == {"cond": "owner_id = %s", "params": ["emp"]}
    r2 = cliente.get("/documentos/abc", headers=h("t-emp2")).json()
    assert r2["params"] == ["emp2"]          # el dueño sale del token, no de la URL


def test_pep_abac_horario(cliente, monkeypatch):
    monkeypatch.setenv("AUTHZ_HORARIO", "00:00-00:01")
    assert cliente.get("/documentos/abc", headers=h("t-emp")).status_code == 403
    assert cliente.eventos[-1][3] == "denegado:abac_horario"


# ------------------- Cobertura de la app real ------------------------------
def test_todas_las_rutas_de_la_app_tienen_politica():
    """Si alguien agrega un endpoint sin política, esta prueba falla (además el PEP le da 403)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    os.environ.setdefault("JWT_PRIVATE_KEY", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode())
    os.environ.setdefault("MFA_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode())
    os.environ.setdefault("REDIS_HOST", "localhost")
    os.environ.setdefault("REDIS_PORT", "6379")
    os.environ.setdefault("DB_PASSWORD", "test")
    from app.main import app

    from app.authz.middleware import rutas
    faltan, vistas = [], set()
    for route in rutas(app.router.routes):
        vistas.add(getattr(route, "path", None))
        for metodo in getattr(route, "methods", None) or []:
            if metodo != "HEAD" and (metodo, route.path) not in POLITICAS:
                faltan.append((metodo, route.path))
    assert faltan == []
    assert {"/me", "/login", "/mfa/setup"} <= vistas   # comprueba que sí se ven las rutas incluidas


def test_tabla_solo_usa_recursos_y_acciones_validos():
    for clave, valor in POLITICAS.items():
        if valor != PUBLICO:
            recurso, accion = valor
            assert recurso in policy.RECURSOS and accion in policy.ACCIONES, clave
