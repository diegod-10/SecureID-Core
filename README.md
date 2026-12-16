# SecureID Core — Proyecto Semestral de Ciberseguridad

## Arranque local en WSL Ubuntu


Clona el repositorio oficial desde una terminal con Git,
Docker Compose y acceso al motor Docker.

```bash
git clone https://github.com/diegod-10/SecureID-Core.git
cd SecureID-Core
docker compose up --build -d
docker compose ps -a
docker compose exec api python -m scripts.demo
```


La API y Swagger están en https://localhost:8443/docs. La demo genera un certificado local autofirmado. En el navegador revisa la excepción para localhost. La prueba automática confía directamente en el certificado generado. Deja pasar un minuto entre varias ejecuciones de la demo para que venza la ventana de Redis. Para detener los servicios conservando cuentas y claves usa `docker compose down`.

El inicializador genera claves RSA, una clave AES y contraseñas independientes para PostgreSQL y la aplicación. Los volúmenes las conservan al reiniciar. El lanzador entrega las claves al proceso FastAPI mediante variables de entorno. Puedes sustituir JWT_PRIVATE_KEY y MFA_KEY mediante un .env local siguiendo .env.example. Conserva la clave AES mientras haya cuentas inscritas en MFA.


## Repositorio y coordinación

Repositorio oficial:
https://github.com/diegod-10/SecureID-Core

La rama main contiene los módulos integrados de autenticación, autorización, infraestructura, endpoints de negocio, auditoría persistente y
aprovisionamiento del primer administrador.

### Distribución de responsabilidades

| Integrante | Responsabilidad |
|---|---|
| Diego | Autenticación, JWT, MFA y sesiones |
| Jorge | Autorización RBAC, ABAC, PDP y PEP |
| Aileen | Infraestructura, base de datos, endpoints y pruebas |
| Diana | Auditoría persistente y documentación de políticas |

### Integración de los módulos

La autenticación proporciona la identidad del usuario
mediante get_current_user(request).

El middleware global PEP intercepta las solicitudes
y aplica las decisiones del PDP mediante las políticas
RBAC y ABAC implementadas.

Los endpoints de negocio utilizan filtro_propiedad()
para restringir el acceso a los recursos según su
propietario mediante owner_id.

Las tablas de negocio y los endpoints se encuentran
integrados en la rama principal.

La auditoría persistente se encuentra integrada en
la rama principal. Los eventos de seguridad se
almacenan en PostgreSQL mediante la tabla audit_log
y pueden ser consultados por los usuarios autorizados
a través del endpoint GET /audit.

### Control de versiones

El equipo utiliza GitHub para gestionar los cambios.
Las modificaciones se desarrollan en ramas independientes
y se integran a main mediante Pull Requests revisados
por los integrantes del equipo.


## Interfaz web

Con el sistema levantado, la interfaz está en https://127.0.0.1:8443/ y Swagger sigue en https://127.0.0.1:8443/docs. Permite registro, login con MFA opcional, recuperación de contraseña, documentos, reportes, gestión de roles y consulta de auditoría. El menú se adapta al rol, pero todas las decisiones las toma el PEP en el servidor. Detalles en [FRONTEND.md](FRONTEND.md).

## Aprovisionamiento del primer administrador

Todas las cuentas nacen como `empleado`. El primer administrador se crea una sola vez con:

```bash
docker compose exec api python -m scripts.primer_admin --email admin@example.org
```

La cuenta debe estar registrada antes. El script se niega si ya existe un administrador, revoca las sesiones de la cuenta y registra la operación en auditoría. Los demás roles se asignan con `PUT /usuarios/{user_id}/rol`. Detalles en [docs/aprovisionamiento.md](docs/aprovisionamiento.md).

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


## Infraestructura y endpoints de negocio

Responsable: Aileen Ng.

### Arquitectura del sistema

SecureID Core utiliza Docker Compose para desplegar
los siguientes servicios:

- FastAPI: API REST protegida mediante HTTPS.
- PostgreSQL 16: almacenamiento persistente.
- Redis 7: control de solicitudes.
- Mailpit: simulación de correos electrónicos.
- Init: generación de claves y credenciales.

### Requisitos de instalación

- Git.
- Docker Desktop o Docker Engine.
- Docker Compose v2 o compatible.
- WSL 2 con Ubuntu para usuarios de Windows.
- Navegador web.
- Burp Suite Community Edition para pruebas locales.

### Instalación desde GitHub

```bash
git clone https://github.com/diegod-10/SecureID-Core.git
cd SecureID-Core
git switch main
docker compose up --build -d
docker compose ps -a
```

Swagger:
https://localhost:8443/docs

Mailpit:
http://localhost:8025

### Base de datos

La inicialización utiliza los siguientes archivos:

- app/db/init.sql: usuarios y sesiones.
- app/db/02-negocio.sql: documentos, reportes, índices y permisos de negocio.
- app/db/03-audit.sql: tabla de auditoría persistente, índices y permisos de acceso al registro de eventos.

Las tablas documentos y reportes utilizan identificadores
UUID y una clave foránea owner_id vinculada a users.id.

Los volúmenes de Docker conservan la información,
las claves criptográficas y las credenciales.

Para detener los servicios conservando los datos:

```bash
docker compose stop
```

Para reanudar los servicios:

```bash
docker compose up -d
```

### Endpoints de negocio

| Método | Endpoint | Función |
|---|---|---|
| GET | /documentos | Listar documentos autorizados |
| POST | /documentos | Crear documento |
| GET | /documentos/{doc_id} | Consultar documento |
| PUT | /documentos/{doc_id} | Editar documento |
| DELETE | /documentos/{doc_id} | Eliminar documento |
| GET | /reportes | Listar reportes |
| POST | /reportes | Crear reporte |
| GET | /usuarios | Listar usuarios |
| PUT | /usuarios/{user_id}/rol | Cambiar rol |
| DELETE | /usuarios/{user_id} | Eliminar usuario |

### Medidas de seguridad

- Integración con el middleware global PEP.
- Control de acceso RBAC y ABAC.
- Filtros de propiedad mediante owner_id.
- Consultas SQL parametrizadas.
- Validación de datos mediante Pydantic.
- Asignación del propietario desde la identidad autenticada.
- Rechazo de campos adicionales en las solicitudes.
- Exclusión de contraseñas y secretos MFA de las
  respuestas de los endpoints de usuarios.
- Revocación de sesiones cuando cambia el rol.
- Permisos de base de datos limitados a las operaciones
  requeridas por la aplicación.

### Configuración ABAC

Zona horaria predeterminada: America/Panama.

Horario predeterminado: 07:00-18:00.

Las variables de configuración se encuentran documentadas
en .env.example y docker-compose.yml.

La API y Mailpit se publican únicamente en localhost.
PostgreSQL y Redis no tienen puertos publicados hacia
el anfitrión.

### Resultados de las pruebas manuales

| Comprobación | Resultado observado |
|---|---|
| Registro de empleados | HTTP 201 |
| Inicio de sesión válido | HTTP 200 |
| Solicitud sin autenticación | HTTP 401 |
| Creación de documento propio | HTTP 201 |
| Lectura de documento propio | HTTP 200 |
| Lectura de documento ajeno | HTTP 404 |
| Edición de documento propio | HTTP 200 |
| Edición de documento ajeno | HTTP 404 |
| Eliminación de documento ajeno | HTTP 404 |
| Introducción de owner_id no permitido | HTTP 422 |
| Acceso administrativo como empleado | HTTP 403 |

### Pruebas con Burp Suite

Se utilizó Burp Suite Community Edition sobre el entorno
local del proyecto.

Resultados observados:

- Control de acceso horizontal: HTTP 404.
- Restricción de funciones administrativas: HTTP 403.
- Solicitudes sin autenticación: HTTP 401.

Estas pruebas complementan las verificaciones automatizadas
de autenticación y autorización desarrolladas por el equipo.

### Consideraciones de seguridad

No publicar archivos .env, contraseñas, tokens,
claves privadas ni secretos MFA en GitHub.

No eliminar los volúmenes de Docker si se desea
conservar la información del sistema.

Las pruebas deben realizarse exclusivamente en
entornos propios y autorizados.


## Auditoría persistente

Responsable: Diana.

La auditoría persistente permite registrar y consultar
eventos relevantes de seguridad del sistema, proporcionando
trazabilidad sobre las operaciones realizadas.

### Tabla audit_log

La tabla audit_log se encuentra implementada en
app/db/03-audit.sql y almacena los eventos de seguridad
generados por los módulos de la aplicación.

Cuenta con índices asociados a:

- user_id: identificación del usuario.
- created_at: fecha y hora del evento.
- tipo: clasificación del evento.

La cuenta de base de datos secureid_app dispone únicamente
de permisos SELECT e INSERT sobre audit_log.

No dispone de permisos UPDATE, DELETE ni TRUNCATE sobre
esta tabla, lo que protege los registros existentes
frente a modificaciones o eliminaciones realizadas
por la cuenta de la aplicación.


Los registros de auditoría incluyen los siguientes campos:

| Campo | Descripción |
|---|---|
| id | Identificador del registro de auditoría |
| tipo | Tipo de evento de seguridad |
| user_id | Identificador del usuario asociado al evento |
| recurso | Recurso sobre el cual se realizó la operación |
| resultado | Resultado de la operación |
| ip | Dirección IP de origen |
| created_at | Fecha y hora del evento |


### Endpoint de auditoría

| Método | Endpoint | Función |
|---|---|---|
| GET | /audit | Consultar registros de auditoría |

El sistema dispone de 21 endpoints en total, incluyendo
los 10 endpoints originales de autenticación y servicio,
los 10 endpoints de negocio y el endpoint de auditoría.


#### Parámetros de consulta

| Parámetro | Valor predeterminado | Restricción |
|---|---|---|
| limit | 100 | Mínimo 1 y máximo 500 registros |
| offset | 0 | Número de registros a omitir, mayor o igual a 0 |

El endpoint utiliza paginación para limitar la cantidad
de registros devueltos en cada consulta.

Los eventos se presentan en orden descendente por
created_at e id, mostrando primero los más recientes.

Las consultas utilizan parámetros SQL para gestionar
los valores de limit y offset de forma segura.


### Restricciones de acceso

El acceso al endpoint GET /audit está protegido mediante
autenticación, RBAC y ABAC.

| Rol | Consultar auditoría |
|---|---|
| Empleado | No permitido |
| Gerente | No permitido |
| Administrador | No permitido |
| Auditor | Permitido, sujeto a ABAC |

El usuario debe contar con una sesión válida, tener
el rol auditor y realizar la solicitud desde una red
permitida por AUTHZ_REDES_ADMIN.

La restricción de horario laboral no aplica al auditor
para la consulta de los registros de auditoría.

La prohibición de acceso al administrador aplica el
principio de separación de funciones, evitando que
quien administra el sistema se audite a sí mismo.

### Integración con los módulos de seguridad

La función log_event() registra de manera persistente
los eventos generados por el sistema.

El middleware PEP registra las decisiones de autorización
y los rechazos de autenticación.

Si falla el registro de auditoría requerido por el PEP,
la solicitud responde HTTP 500 y no llega al endpoint,
aplicando el principio de fallo cerrado.

El aprovisionamiento del primer administrador registra
su evento de auditoría dentro de la misma transacción
que realiza el cambio de rol y la revocación de sesiones.

### Resultados esperados de seguridad

| Comprobación | Resultado esperado |
|---|---|
| Auditor autorizado desde una red permitida | HTTP 200 |
| Empleado consulta auditoría | HTTP 403 |
| Gerente consulta auditoría | HTTP 403 |
| Administrador consulta auditoría | HTTP 403 |
| Auditor desde una red no permitida | HTTP 403 |
| Solicitud sin autenticación válida | HTTP 401 |

Estas restricciones garantizan la separación de funciones,
el mínimo privilegio y la trazabilidad de las operaciones.

## Pruebas automatizadas

El proyecto cuenta con 65 pruebas automatizadas que
complementan las pruebas manuales realizadas mediante
Swagger y Burp Suite.

Las pruebas se encuentran organizadas en:

- tests/test_auth.py
- tests/test_account_security.py
- tests/test_authz.py

Las verificaciones incluyen autenticación, validación
de JWT, seguridad de cuentas, control de acceso RBAC,
políticas ABAC, middleware y eventos de auditoría.


## Documentación técnica

La documentación detallada de los módulos de SecureID Core
se encuentra disponible en los siguientes enlaces:

| Módulo | Documentación |
|---|---|
| Autenticación, JWT, MFA y sesiones | [Autenticación](docs/autenticacion.md) |
| Autorización, RBAC, ABAC y PEP | [Autorización](docs/autorizacion.md) |
| Aprovisionamiento del primer administrador | [Aprovisionamiento](docs/aprovisionamiento.md) |
| Interfaz web | [Interfaz](FRONTEND.md) |
| Auditoría persistente y estructura de datos | [Esquema SQL](app/db/03-audit.sql) |
| Endpoint de consulta de auditoría | [Implementación](app/audit/routes.py) |
