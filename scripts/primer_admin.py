"""Aprovisionamiento del primer administrador de SecureID Core.

Uso (con el stack levantado):
    docker compose exec api python -m scripts.primer_admin --email admin@example.org

La cuenta debe existir (POST /register) y nace como empleado. El script la
promueve a administrador solo si todavía no existe ningún administrador.
Los demás roles se gestionan con PUT /usuarios/{user_id}/rol.

Garantías:
- Solo funciona una vez: si ya hay un administrador, no cambia nada y termina
  con código 1.
- La comprobación y el cambio ocurren en una única transacción, serializada
  con un bloqueo consultivo, así que dos ejecuciones simultáneas no pueden
  crear dos administradores.
- Revoca todas las sesiones de la cuenta: los tokens emitidos antes del cambio
  dejan de valer.
- El evento de auditoría se inserta en audit_log dentro de la MISMA transacción
  que el cambio de rol: si no se puede auditar, el cambio se revierte.
  Los intentos rechazados también se auditan.
- Usa la cuenta de la aplicación (secureid_app), no el superusuario postgres, y
  no importa app.auth.security (que exige las claves JWT/MFA en el entorno).
"""
import argparse
import os
import sys
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

EVENTO = "aprovisionamiento_admin"
RECURSO = "usuarios"
ORIGEN = "127.0.0.1"  # Se ejecuta dentro del contenedor, no llega por la red.
# Clave arbitraria del bloqueo consultivo que serializa este procedimiento.
BLOQUEO = 7_314_001


class Rechazado(Exception):
    pass


def auditar(conn, user_id, resultado):
    """Inserta el evento en audit_log usando la conexión (y transacción) recibida.
    Mismas columnas que app.audit.events.log_event()."""
    conn.execute(
        "INSERT INTO audit_log (tipo, user_id, recurso, resultado, ip) VALUES (%s, %s, %s, %s, %s)",
        (EVENTO, user_id, RECURSO, resultado, ORIGEN))


def conectar():
    if not os.environ.get("DB_PASSWORD"):
        os.environ["DB_PASSWORD"] = Path("/keys/app-pass").read_text()
    return psycopg.connect(
        host=os.environ["DB_HOST"], port=int(os.environ["DB_PORT"]),
        dbname=os.environ["DB_NAME"], user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], row_factory=dict_row,
    )


def promover(conn, email):
    """Promueve la cuenta a administrador. Devuelve (user_id, sesiones_revocadas)."""
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (BLOQUEO,))
        existente = conn.execute(
            "SELECT 1 FROM users WHERE rol = 'administrador' LIMIT 1").fetchone()
        if existente:
            raise Rechazado("ya_existe_administrador")
        usuario = conn.execute(
            "UPDATE users SET rol = 'administrador' WHERE email = %s RETURNING id",
            (email,)).fetchone()
        if not usuario:
            raise Rechazado("cuenta_no_registrada")
        revocadas = conn.execute(
            "DELETE FROM sessions WHERE user_id = %s", (usuario["id"],)).rowcount
        # Dentro de la transacción: si el INSERT falla, el cambio de rol se revierte.
        auditar(conn, usuario["id"], "permitido")
    return str(usuario["id"]), revocadas


def main(argv=None):
    parser = argparse.ArgumentParser(description="Aprovisiona el primer administrador.")
    parser.add_argument("--email", required=True, help="correo de una cuenta ya registrada")
    email = parser.parse_args(argv).email.strip().lower()

    try:
        with conectar() as conn:
            try:
                user_id, revocadas = promover(conn, email)
            except Rechazado as error:
                # La transacción del cambio ya se revirtió; el rechazo se audita aparte.
                with conn.transaction():
                    auditar(conn, None, f"denegado:{error}")
                print(f"Rechazado: {error}. No se modificó ninguna cuenta.", file=sys.stderr)
                return 1
    except psycopg.Error as error:
        print(f"Error de base de datos, no se modificó ninguna cuenta: {error}", file=sys.stderr)
        return 2

    print(f"Administrador aprovisionado: {email} ({user_id}). "
          f"Sesiones revocadas: {revocadas}. Evento registrado en audit_log.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
