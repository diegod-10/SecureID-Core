# Autenticación y sesiones

[Inicio](../README.md) · [Autorización](autorizacion.md)

El módulo de Diego identifica al usuario y comprueba la vigencia de la sesión. El middleware de autorización utiliza esa identidad para decidir si permite cada operación. Las nueve operaciones de cuenta están en [routes.py](../app/auth/routes.py) y la validación de credenciales en [security.py](../app/auth/security.py).

## Recorrido en Swagger

1. Registra una cuenta de prueba con `POST /register`. Usa un correo y una contraseña de 12 a 128 caracteres. La cuenta recibe el rol de empleado.
2. Ejecuta `POST /login` con esos datos. Omite `code` si la cuenta aún no tiene MFA. Copia solo el valor de `access_token` en **Authorize** y consulta `GET /me`.
3. En horario laboral, ejecuta `POST /documentos` con el ejemplo siguiente. Compara el `owner_id` de la respuesta HTTP 201 con el `id` de `GET /me`. Los dos deben coincidir.

   ```json
   {
     "titulo": "Documento de prueba",
     "contenido": "Prueba de integración de SecureID Core."
   }
   ```

4. Abre `GET /documentos` para comprobar que el documento aparece entre los registros autorizados.
5. Cierra la sesión con `POST /logout`. Al repetir `GET /me` con el token anterior, la API debe responder HTTP 401.

## Operaciones de cuenta

| Operación | Comportamiento |
| --- | --- |
| `POST /refresh` | Rota la cookie de renovación y emite otro JWT. Actualiza el token en **Authorize**. |
| `POST /mfa/setup` y `POST /mfa/confirm` | Confirma la contraseña, configura TOTP en el autenticador y envía el código de seis dígitos. La activación revoca las sesiones anteriores. Usa el siguiente código para volver a iniciar sesión. |
| `POST /reset-password` y `POST /reset-password/confirm` | Solicita el correo en Mailpit y confirma el cambio con el token de un solo uso y la nueva contraseña. El token dura diez minutos. El cambio conserva MFA y revoca las sesiones. |

## Protección de cuentas

La aplicación utiliza Argon2id para las contraseñas y AES-GCM para proteger los secretos TOTP. Los JWT de acceso usan RS256 y duran hasta 15 minutos. La sesión vence a los siete días. La cookie de renovación tiene los atributos `HttpOnly`, `Secure` y `SameSite=Strict` y se limita a `/refresh`.

PostgreSQL gestiona el bloqueo de cuenta durante 15 minutos tras cinco fallos consecutivos. Redis limita a cinco solicitudes por minuto por IP y operación en las rutas protegidas por este control. La sexta solicitud dentro de la ventana recibe HTTP 429.

La base de datos guarda un resumen del valor de renovación. Cada renovación lo sustituye. El cierre de sesión elimina la sesión asociada y la siguiente consulta protegida deja de aceptar el JWT anterior.

## Comprobaciones de seguridad

| Caso | Resultado esperado |
| --- | --- |
| Consultar `GET /me` antes y después del inicio de sesión | HTTP 401 sin sesión y HTTP 200 con identidad válida. |
| Presentar un JWT vencido, con firma inválida o sin un campo obligatorio | HTTP 401. |
| Repetir la confirmación con un token de recuperación ya utilizado | HTTP 400 después de la primera confirmación correcta. |
| Iniciar sesión con MFA activo | La cuenta requiere contraseña y un código TOTP vigente que no se haya utilizado. |
| Consultar `GET /me` después de cerrar sesión | HTTP 401. |

La [suite del proyecto](../tests/) incluye [15 pruebas de JWT](../tests/test_auth.py) y [7 de seguridad de cuentas](../tests/test_account_security.py). Las pruebas unitarias de bloqueo utilizan estados simulados. Para documentar una ejecución real, registra por separado las respuestas de la API y el estado de la cuenta sin mostrar credenciales.
