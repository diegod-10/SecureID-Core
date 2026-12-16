# Módulo de autorización (AuthZ) — Jorge

Rama: `authz`. Archivos:

| Archivo | Qué es |
|---|---|
| `app/authz/policy.py` | **PDP**: matriz RBAC, reglas ABAC y `check_access()` / `decidir()`. No depende de FastAPI ni de la BD. |
| `app/authz/middleware.py` | **PEP**: middleware ASGI global registrado en `app/main.py`. |
| `app/authz/endpoints.py` | Tabla central método + ruta → (recurso, acción). Es la documentación de endpoints. |
| `app/authz/ownership.py` | `filtro_propiedad()` para las queries (`WHERE id = ? AND owner_id = ?`). |
| `tests/test_authz.py` | 42 pruebas: matriz, ABAC, PEP, IDOR, cobertura de rutas. |

## 1. Flujo de una solicitud

```
Cliente ──► PEP (middleware global)
              │ 1. ¿Qué ruta es? Busca (método, ruta) en endpoints.POLITICAS
              │    - pública ............... pasa
              │    - no está en la tabla ... 403 (falla cerrado)
              │ 2. get_current_user() (Diego) → {id, rol, ip}  ── sin token válido: 401
              │ 3. PDP.decidir(user, recurso, acción, {ip})
              │       RBAC (matriz) → ABAC (horario, IP)
              │ 4. log_event() (Diana): permitido / denegado
              │ 5. 403 si deniega; si permite guarda request.state.authz
              ▼
           Endpoint (sin checks propios) ── usa filtro_propiedad() en la query
```

## 2. Matriz de control de acceso (RBAC)

`P` = solo registros propios (la query filtra por `owner_id`). `T` = todos. `—` = denegado.

| Recurso / acción | Empleado | Gerente | Administrador | Auditor |
|---|---|---|---|---|
| cuenta propia: leer, editar | P | P | P | P |
| documentos: crear | P | P | — | — |
| documentos: leer | P | **T** | T | — |
| documentos: editar | P | P | — | — |
| documentos: eliminar | P | P | T | — |
| reportes: crear | — | P | — | — |
| reportes: leer | — | T | T | — |
| usuarios: leer, editar (rol), eliminar | — | — | T | — |
| audit_log: leer | — | — | — | T |
| audit_log: crear, editar, eliminar | — | — | — | — |

Criterios:
- **Denegar por defecto**: todo lo que no aparece está prohibido. Un rol, recurso o acción desconocidos se deniegan.
- **Menor privilegio**: el empleado solo ve lo suyo; el gerente puede leer el trabajo de todos pero solo modifica lo propio.
- **Separación de funciones**: el administrador gestiona usuarios pero **no** puede leer el audit log; el auditor lee el log pero no puede modificar nada. Nadie puede editar ni borrar el log (además, la BD lo impide).
- El administrador no crea ni edita documentos de negocio: administra, no opera.

> Los recursos `documentos` y `reportes` son provisionales hasta cerrar el modelo de datos con Aileen. Cambiar nombres solo requiere tocar `MATRIZ` y `POLITICAS`.

## 3. Reglas ABAC

Se evalúan **después** de RBAC y solo pueden restringir (nunca conceden un permiso que RBAC no dio).

| Regla | Condición | Recurso afectado | Acción restringida | Roles a los que aplica |
|---|---|---|---|---|
| **ABAC-1 Horario laboral** | Hora local (America/Panama) entre 07:00 y 18:00 (18:00 ya está fuera) | documentos, reportes | todas | empleado, gerente |
| **ABAC-2 IP permitida** | IP de origen dentro de `AUTHZ_REDES_ADMIN` | usuarios, audit_log | todas | quien tenga acceso por RBAC (administrador, auditor) |

Decisiones:
- La **cuenta propia** no tiene restricción horaria, para que un usuario siempre pueda consultar su cuenta y cerrar sesión.
- La hora se calcula en la zona del negocio, no en la del contenedor (que está en UTC). Sin esto la regla quedaría desfasada 5 horas.
- La **IP sale de la conexión TCP**, no del JWT ni de cabeceras. Uvicorn corre con `proxy_headers=False`, así que `X-Forwarded-For` se ignora y un atacante no puede falsificar su IP con un header.
- Una IP ausente o malformada se deniega.
- Configuración por variables de entorno (`AUTHZ_TZ`, `AUTHZ_HORARIO`, `AUTHZ_REDES_ADMIN`): no son secretos, pero así se cambian sin tocar código, y en la demo se puede mostrar la denegación ajustando el horario.

## 4. Documentación de endpoints

| Método y ruta | Recurso : acción | Roles permitidos | ABAC |
|---|---|---|---|
| GET /health, /docs, /openapi.json, /redoc | público | todos | — |
| POST /register, /login, /refresh | público | todos | — (rate limit de Diego en /login) |
| POST /reset-password, /reset-password/confirm | público | todos | — (rate limit de Diego) |
| GET /me | cuenta : leer | los 4 | — |
| POST /logout, /mfa/setup, /mfa/confirm | cuenta : editar | los 4 | — |
| GET /documentos, GET /documentos/{doc_id} | documentos : leer | empleado (propios), gerente, administrador | ABAC-1 (empleado, gerente) |
| POST /documentos | documentos : crear | empleado, gerente | ABAC-1 |
| PUT /documentos/{doc_id} | documentos : editar | empleado y gerente (propios) | ABAC-1 |
| DELETE /documentos/{doc_id} | documentos : eliminar | empleado y gerente (propios), administrador | ABAC-1 (empleado, gerente) |
| GET /reportes | reportes : leer | gerente, administrador | ABAC-1 (gerente) |
| POST /reportes | reportes : crear | gerente | ABAC-1 |
| GET /usuarios | usuarios : leer | administrador | ABAC-2 |
| PUT /usuarios/{user_id}/rol | usuarios : editar | administrador | ABAC-2 |
| DELETE /usuarios/{user_id} | usuarios : eliminar | administrador | ABAC-2 |
| GET /audit | audit_log : leer | auditor | ABAC-2 |

Respuestas del PEP: **401** sin sesión válida, **403** si la política deniega o la ruta no tiene política. El 403 es genérico (no dice qué regla falló) para no dar pistas a un atacante; el motivo exacto queda en el audit log.

## 5. Ownership en las queries (para los endpoints de negocio)

```python
from app.authz.ownership import autorizacion, filtro_propiedad

@router.get("/documentos/{doc_id}")
def leer(doc_id: UUID, request: Request):
    cond, params = filtro_propiedad(request)          # "owner_id = %s" o "TRUE" según el rol
    with db() as conn:
        row = conn.execute(f"SELECT * FROM documentos WHERE id = %s AND {cond}",
                           (doc_id, *params)).fetchone()
    if not row:
        raise HTTPException(404, "No encontrado")    # 404, no 403: no revelar que existe

@router.post("/documentos", status_code=201)
def crear(data: NuevoDocumento, request: Request):
    owner = autorizacion(request)["user_id"]          # el dueño SIEMPRE sale del token
    ...INSERT ... (id, owner_id, ...) VALUES (%s, %s, ...)
```

Reglas para Aileen:
1. **Nunca** aceptar `owner_id` en el body ni en la URL.
2. UPDATE y DELETE también llevan `AND {cond}`; si afectan 0 filas → 404.
3. Los listados (`GET /documentos`) también filtran con `WHERE {cond}`.

## 6. Eventos de auditoría que genera el PEP

| tipo | cuándo | resultado |
|---|---|---|
| `acceso` | la política permite | `permitido` |
| `autenticacion_rechazada` | ruta protegida sin token válido: ausente, inválido, expirado o sesión revocada (401) | `denegado:401` |
| `intento_elevacion` | RBAC deniega (el rol no tiene ese permiso) | `denegado:rbac` |
| `acceso_denegado` | ABAC deniega | `denegado:abac_horario` / `denegado:abac_ip` |
| `ruta_sin_politica` | la ruta existe pero no está en la tabla | `denegado` |

Formato: `log_event(tipo, user_id, "recurso:acción", resultado, ip)`.

## 7. Pruebas

Automáticas (sin BD ni Redis):

```bash
pip install -r requirements.txt pytest httpx
python -m pytest tests -q
```

Incluye una prueba que **falla si alguien agrega un endpoint a la app sin añadirlo a `POLITICAS`**. Así se demuestra que ningún endpoint se salta el PEP.

Manuales contra el sistema levantado (`docker compose up`), con `B=https://localhost:8443`:

| Ataque | Request | Esperado |
|---|---|---|
| Sin token | `curl -k $B/me` | 401 |
| Token alterado / alg:none | `curl -k -H "Authorization: Bearer <token modificado>" $B/me` | 401 |
| Escalada vertical | empleado: `curl -k -H "Authorization: Bearer $T_EMP" $B/usuarios` | 403 y evento `intento_elevacion` |
| Separación de funciones | administrador: `GET $B/audit` | 403 |
| IDOR horizontal | empleado A pide `GET $B/documentos/<id de B>` | 404 |
| IDOR en escritura | empleado A: `PUT`/`DELETE $B/documentos/<id de B>` | 404, el documento de B no cambia |
| Falsificar dueño | `POST $B/documentos` con `"owner_id": "<id de B>"` en el body | el documento queda a nombre de A |
| ABAC horario | levantar con `AUTHZ_HORARIO=07:00-07:01 docker compose up -d` y pedir `GET $B/documentos` como empleado | 403, evento `denegado:abac_horario` |
| ABAC IP | levantar con `AUTHZ_REDES_ADMIN=10.99.0.0/24` y pedir `GET $B/usuarios` como admin | 403, evento `denegado:abac_ip` |
| Falsificar IP | lo anterior + `-H "X-Forwarded-For: 10.99.0.5"` | sigue 403 |
| HEAD / método raro | `curl -k -I -H "Authorization: Bearer $T_EMP" $B/usuarios` | 403/405, nunca 200 |

## 8. Pendientes y riesgos conocidos

- **IP detrás de Docker**: desde el host, la API ve la IP del gateway de Docker (por ejemplo `172.20.0.1`), no la del cliente real. Por eso `172.16.0.0/12` está en las redes permitidas por defecto. **Antes de la auditoría cruzada (Fase 3)** hay que comprobar qué IP llega desde otra máquina de la red del laboratorio y ajustar `AUTHZ_REDES_ADMIN`. Si todas las conexiones externas llegan como el gateway, la regla ABAC-2 no distingue clientes y el equipo auditor podría reportarlo.
- Cuando Aileen tenga los endpoints reales, ajustar rutas y recursos en `endpoints.py` y `policy.py`.
- Con `audit_log` de Diana, `log_event()` persiste los eventos del PEP. Si el registro falla, la solicitud responde 500 y no llega al endpoint: falla cerrado.
- Los rechazos 401 se auditan. Muchas peticiones sin token hacen crecer `audit_log`; el rate limiting y la retención del log deben vigilarse.
- `get_current_user()` se ejecuta dos veces en las rutas de Diego (PEP y `Depends`). Funciona, pero es una consulta extra a la BD; se puede optimizar reutilizando `request.state.authz`.
