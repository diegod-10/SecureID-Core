# Aprovisionamiento del primer administrador

`POST /register` siempre crea cuentas con rol `empleado` y la API no permite elegir el rol. Por eso el primer administrador no puede crearse desde la API: hace falta un procedimiento administrativo fuera de banda, que se ejecuta **una sola vez** por despliegue.

A partir de ese momento, **todos los demás roles** (gerente, auditor, otros administradores) se asignan desde la API con `PUT /usuarios/{user_id}/rol`. Ese endpoint está protegido por el PEP (solo administrador y desde una red permitida), revoca las sesiones del usuario y queda auditado.

## Procedimiento

1. Levantar el sistema: `docker compose up -d --build`.
2. Registrar la cuenta que será administradora con `POST /register`. Puede hacerse desde Swagger en `https://127.0.0.1:8443/docs`.
3. Ejecutar el script dentro del contenedor `api`:

   ```bash
   docker compose exec api python -m scripts.primer_admin --email admin@example.org
   ```

4. Iniciar sesión de nuevo con esa cuenta. Los tokens anteriores ya no son válidos.
5. Con el token del administrador, asignar los demás roles:

   ```http
   PUT /usuarios/{user_id}/rol
   Authorization: Bearer <token del administrador>
   Content-Type: application/json

   {"rol": "auditor"}
   ```

   El `user_id` de cada cuenta aparece en `GET /usuarios`.

## Resultados posibles

| Situación | Salida | Código |
|---|---|---|
| No hay administradores y la cuenta existe | `Administrador aprovisionado: … Sesiones revocadas: N.` | 0 |
| Ya existe un administrador | `Rechazado: ya_existe_administrador` | 1 |
| El correo no está registrado | `Rechazado: cuenta_no_registrada` | 1 |
| No se puede escribir en `audit_log` u otro error de BD | `Error de base de datos, no se modificó ninguna cuenta` | 2 |

Cuando el resultado es un rechazo o un error, no se modifica ninguna cuenta.

**Requisito:** debe existir la tabla `audit_log` (`app/db/03-audit.sql`).

## Controles de seguridad

| Control | Cómo se implementa |
|---|---|
| Solo el primer administrador | Dentro de la transacción se comprueba que no exista ninguna cuenta con rol `administrador`. Si existe, se aborta sin cambios. |
| Sin condición de carrera | La comprobación y el `UPDATE` ocurren en una única transacción, serializada con `pg_advisory_xact_lock`. Dos ejecuciones simultáneas producen un solo administrador. |
| Revocación de sesiones | En la misma transacción se borran las filas de `sessions` de la cuenta. Como `get_current_user` exige una sesión vigente, cualquier token emitido antes del cambio responde 401. |
| Auditoría en la misma transacción | El evento `aprovisionamiento_admin` (resultado `permitido`) se inserta en `audit_log` dentro de la misma transacción que el cambio de rol y la revocación de sesiones. Si el registro falla, todo se revierte: nunca hay un administrador sin su evento. |
| Rechazos auditados | Tras revertir, los rechazos se registran aparte con `denegado:ya_existe_administrador` o `denegado:cuenta_no_registrada` (`user_id` nulo, IP `127.0.0.1`). |
| Menor privilegio | El script usa la cuenta de la aplicación `secureid_app` (`UPDATE` en `users`, `DELETE` en `sessions`, `INSERT` en `audit_log`), no el superusuario `postgres`. No importa `app.auth.security`, así que no necesita las claves JWT ni MFA. |
| Sin superficie remota | No existe endpoint HTTP para este procedimiento: requiere acceso al host y a `docker compose exec`. Un atacante con solo la URL y una cuenta de empleado no puede invocarlo. |

## Verificación

Se comprobó sobre un despliegue nuevo con Docker Compose que integra `main`, `audit` y esta rama (18/18 comprobaciones):

1. Un correo no registrado se rechaza.
2. El primer administrador se aprovisiona y su token anterior pasa a responder 401.
3. Tras un nuevo login, `GET /usuarios` responde 200.
4. Una segunda ejecución con otra cuenta se rechaza, y esa cuenta sigue como empleado.
5. Dos ejecuciones simultáneas producen exactamente un administrador.
6. Tanto la operación aceptada como las rechazadas quedan en `audit_log`.
7. Sin permiso de `INSERT` en `audit_log`, el script termina con código 2 y la cuenta sigue como empleado.
