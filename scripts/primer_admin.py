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
- Cada ejecución, aceptada o rechazada, se registra con log_event().
- Usa la cuenta de la aplicación (secureid_app), no el superusuario postgres.
"""
import argparse
import logging
import os
import sys
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from app.audit.events import log_event

EVENTO = "aprovisionamiento_admin"
RECURSO = "usuarios"
ORIGEN = "127.0.0.1"  # Se ejecuta dentro del contenedor, no llega por la red.
# Clave arbitraria del bloqueo consultivo que serializa este procedimiento.
BLOQUEO = 7_314_001


class Rechazado(Exception):
    pass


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
    return str(usuario["id"]), revocadas


def main(argv=None):
    parser = argparse.ArgumentParser(description="Aprovisiona el primer administrador.")
    parser.add_argument("--email", required=True, help="correo de una cuenta ya registrada")
    email = parser.parse_args(argv).email.strip().lower()
    # Mientras log_event sea el adaptador que escribe en el log, que se vea en consola.
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    try:
        with conectar() as conn:
            user_id, revocadas = promover(conn, email)
    except Rechazado as error:
        log_event(EVENTO, None, RECURSO, f"denegado:{error}", ORIGEN)
        print(f"Rechazado: {error}. No se modificó ninguna cuenta.", file=sys.stderr)
        return 1

    log_event(EVENTO, user_id, RECURSO, "permitido", ORIGEN)
    print(f"Administrador aprovisionado: {email} ({user_id}). "
          f"Sesiones revocadas: {revocadas}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
