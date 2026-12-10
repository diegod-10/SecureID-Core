# SecureID Core · Entrega de Diego

## Arranque local en WSL Ubuntu

Extrae el ZIP y entra a la carpeta SecureID-Core. Desde una terminal con Docker Compose v2 y acceso al motor Docker:

```bash
docker compose up --build -d
docker compose ps
docker compose exec api python -m scripts.demo
```

La API y Swagger están en https://localhost:8443/docs. La demo genera un certificado local autofirmado. En el navegador revisa la excepción para localhost. La prueba automática confía directamente en el certificado generado. Deja pasar un minuto entre varias ejecuciones de la demo para que venza la ventana de Redis. Para detener los servicios conservando cuentas y claves usa `docker compose down`.

El inicializador genera claves RSA, una clave AES y contraseñas independientes para PostgreSQL y la aplicación. Los volúmenes las conservan al reiniciar. El lanzador entrega las claves al proceso FastAPI mediante variables de entorno. Puedes sustituir JWT_PRIVATE_KEY y MFA_KEY mediante un .env local siguiendo .env.example. Conserva la clave AES mientras haya cuentas inscritas en MFA.

## Repositorio y coordinación

El ZIP incluye una instantánea del código y **secureid.bundle**, un repositorio Git portable con main, auth, authz, infra y docs. Para trabajar con las ramas desde WSL:

```bash
git clone -b auth secureid.bundle ../secureid-equipo
cd ../secureid-equipo
git branch -a
```

Las cinco ramas parten de la implementación entregada para que cada compañero pueda arrancar la API. Para publicar, crea un repositorio vacío en la cuenta u organización acordada. Dentro del clon ejecuta lo siguiente sustituyendo URL_DEL_REPO por su URL:

```bash
git remote rename origin entrega
git remote add origin URL_DEL_REPO
git push origin 'refs/remotes/entrega/main:refs/heads/main' 'refs/heads/auth:refs/heads/auth' 'refs/remotes/entrega/authz:refs/heads/authz' 'refs/remotes/entrega/infra:refs/heads/infra' 'refs/remotes/entrega/docs:refs/heads/docs'
git branch --set-upstream-to=origin/auth auth
```

Invita a los compañeros con sus cuentas confirmadas. Jorge importa get_current_user(request) de app.auth.security desde su middleware. Devuelve id, rol e ip. app/authz/policy.py contiene la interfaz provisional que deniega por defecto. Aileen extiende app/db/init.sql y app/api/endpoints. Diana sustituye app/audit/events.py por su adaptador a audit_log. Esta entrega cubre el módulo de Diego. El equipo debe integrar las políticas, las tablas de negocio y la auditoría persistente.

## Recorrido manual en Swagger

1. POST /register con email y password (12–128 caracteres). La cuenta nace como empleado. La BD guarda un hash Argon2id con sal.
2. POST /login con los mismos campos, omitiendo code mientras MFA esté desactivado. Copia access_token y pégalo en **Authorize**. GET /me muestra la identidad que recibe el middleware de Jorge. El rol se consulta en PostgreSQL.
3. POST /refresh usa la cookie del navegador, marcada HttpOnly, Secure y SameSite=Strict. La cookie contiene un valor aleatorio opaco cuyo hash queda en la BD. Cada renovación sustituye ese valor. El JWT de acceso usa RS256 y dura hasta 15 minutos. La sesión completa vence a los siete días.
4. POST /mfa/setup pide de nuevo la contraseña y entrega una URI otpauth. Introduce el valor del parámetro secret en el autenticador como clave TOTP con códigos de seis dígitos cada 30 segundos. POST /mfa/confirm recibe code. Se revocan las sesiones anteriores. Espera al siguiente código y vuelve a iniciar sesión incluyendo code. La semilla queda cifrada con AES-GCM y vinculada al identificador de la cuenta.
5. POST /reset-password con email. Abre http://localhost:8025 para leer el correo **simulado** de Mailpit. POST /reset-password/confirm recibe token y password nueva. El token caduca en 10 minutos. Cambiar la contraseña conserva MFA y revoca las sesiones. Mailpit está limitado al equipo local para la demostración.
6. POST /logout con el JWT actual. GET /me con ese JWT debe responder 401. Si quieres cambiar de cuenta, borra el token anterior en Authorize.

## Evidencias para entregar

| Comprobación | Resultado esperado |
|---|---|
| GET /me sin sesión y después con una sesión válida | 401 y luego 200 con id, rol e ip |
| Token de acceso vencido, sin firma válida o con algoritmo distinto de RS256 | 401. El verificador fija el algoritmo y valida firma, vencimiento, emisor y audiencia |
| Cinco contraseñas incorrectas consecutivas para una cuenta de prueba | La cuenta queda bloqueada durante 15 minutos. Tras pasar el minuto del límite por IP, la contraseña correcta sigue recibiendo 401 durante el bloqueo |
| Sexta solicitud de login dentro de un minuto desde la misma IP | 429. Redis lleva un contador separado para recuperación |
| Cuenta con MFA activo | Login requiere contraseña y un código vigente. Reutilizar un código ya aceptado da 401 |
| Confirmar dos veces la misma recuperación | Primera confirmación 200, segunda 400. El JWT anterior da 401 |
| Renovar o cerrar una sesión | La renovación rota la cookie y el cierre revoca la sesión |

Para la sustentación muestra primero /me sin credenciales y después con la sesión de Diego. Explica que tu módulo acredita quién hace la solicitud. Jorge toma esa identidad y decide si esa persona puede realizar la acción sobre el recurso. Puedes demostrar la diferencia entre el bloqueo por cuenta (PostgreSQL, cinco fallos, 15 minutos) y el límite por IP (Redis, cinco solicitudes por minuto). Son decisiones independientes. Confirma con Diana los tiempos de bloqueo y recuperación antes de cerrar la política del equipo.

