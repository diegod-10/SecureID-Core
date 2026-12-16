# SecureID Core — Interfaz web

## Probar en una instalación de laboratorio existente

Conservar el archivo `.env` y los volúmenes existentes. En la carpeta del repositorio, integrar los archivos de este cambio en una rama independiente y ejecutar:

```sh
docker compose up -d --build
docker compose ps -a
```

Abrir https://localhost:8443/ en la máquina anfitriona. Swagger sigue en https://localhost:8443/docs. Usar cuentas de prueba ya creadas en esa instancia. No borrar volúmenes. No ampliar las redes ABAC para habilitar la interfaz.

## Cambios

- `app/frontend/index.html`, `ui.css`, `ui.js`: interfaz en español, sin dependencias externas.
- `app/main.py`: tres rutas explícitas para los archivos de interfaz, con CSP y sin caché.
- `app/authz/endpoints.py`: políticas públicas solo para esos tres archivos. Ninguna política de API existente cambia.

## Funciones

Registro, login con campo TOTP opcional, recuperación y restablecimiento mediante token, preparación y confirmación MFA, perfil, documentos, reportes, asignación de roles, auditoría paginada y cierre de sesión. El panel adapta las opciones al rol, pero el backend continúa aplicando todas las decisiones. Los tokens de acceso se mantienen en memoria; recargar la página requiere iniciar sesión nuevamente. No se incluye renovación automática ni un endpoint nuevo de cambio de contraseña: se utiliza el mecanismo existente de recuperación. El panel de auditoría muestra estadísticas de la página consultada, no totales globales. MFA presenta la URI de configuración; no genera QR. No contiene credenciales de prueba. El correo de recuperación se consulta en Mailpit en el entorno local según su configuración.

## Subir a GitHub

Crear una rama desde main actualizado, copiar únicamente los cinco archivos de código enumerados arriba y este documento, revisar el diff y ejecutar:

```sh
git switch -c frontend-secureid
git status
git add app/frontend app/main.py app/authz/endpoints.py FRONTEND.md
git diff --cached
git commit -m "Agregar interfaz web de SecureID Core"
git push -u origin frontend-secureid
```

Crear el Pull Request hacia main. No incluir `.env`, claves, contraseñas ni datos locales.

## Verificación

JavaScript: `node --check app/frontend/ui.js` satisfactorio. Python: compilación de los dos módulos modificados satisfactoria. Pruebas de autorización: 42 satisfactorias, una bloqueada por ausencia de pyotp en el entorno de revisión. No se ejecutó Docker ni se comprobó el flujo completo con PostgreSQL/Redis; antes de fusionar, probar registro, sesión, recuperación, MFA, los cuatro roles, auditoría y Swagger desde una instancia autorizada. No sustituye las pruebas del equipo.
