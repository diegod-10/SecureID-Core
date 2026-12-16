"""Tabla central de políticas por endpoint (la usa el PEP y sirve de documentación).

Clave: (método HTTP, plantilla de ruta tal como se declara en FastAPI).
Valor: PUBLICO, o (recurso, acción) que se consulta al PDP.

Regla de oro: si una ruta existe en la app y NO está en esta tabla, el PEP la deniega
con 403 (falla cerrado). Así, un endpoint nuevo nunca queda expuesto por olvido.
"""
PUBLICO = "publico"

POLITICAS: dict[tuple[str, str], str | tuple[str, str]] = {
    # --- Infraestructura y documentación ---
    ("GET", "/health"): PUBLICO,
    ("GET", "/"): PUBLICO,
    ("GET", "/ui.css"): PUBLICO,
    ("GET", "/ui.js"): PUBLICO,
    ("GET", "/docs"): PUBLICO,
    ("GET", "/docs/oauth2-redirect"): PUBLICO,
    ("GET", "/openapi.json"): PUBLICO,
    ("GET", "/redoc"): PUBLICO,

    # --- Autenticación (módulo de Diego): públicas por naturaleza ---
    ("POST", "/register"): PUBLICO,
    ("POST", "/login"): PUBLICO,
    ("POST", "/refresh"): PUBLICO,          # se autentica con la cookie HttpOnly, no con JWT
    ("POST", "/reset-password"): PUBLICO,
    ("POST", "/reset-password/confirm"): PUBLICO,

    # --- Cuenta propia ---
    ("GET", "/me"): ("cuenta", "leer"),
    ("POST", "/logout"): ("cuenta", "editar"),
    ("POST", "/mfa/setup"): ("cuenta", "editar"),
    ("POST", "/mfa/confirm"): ("cuenta", "editar"),

    # --- Negocio (endpoints de Aileen; ajustar rutas cuando estén) ---
    ("GET", "/documentos"): ("documentos", "leer"),
    ("POST", "/documentos"): ("documentos", "crear"),
    ("GET", "/documentos/{doc_id}"): ("documentos", "leer"),
    ("PUT", "/documentos/{doc_id}"): ("documentos", "editar"),
    ("DELETE", "/documentos/{doc_id}"): ("documentos", "eliminar"),
    ("GET", "/reportes"): ("reportes", "leer"),
    ("POST", "/reportes"): ("reportes", "crear"),

    # --- Administración ---
    ("GET", "/usuarios"): ("usuarios", "leer"),
    ("PUT", "/usuarios/{user_id}/rol"): ("usuarios", "editar"),
    ("DELETE", "/usuarios/{user_id}"): ("usuarios", "eliminar"),

    # --- Auditoría (endpoint de Diana) ---
    ("GET", "/audit"): ("audit_log", "leer"),
}
