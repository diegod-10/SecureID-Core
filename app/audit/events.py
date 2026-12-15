
import logging

logger = logging.getLogger("uvicorn.error")


def log_event(tipo, user_id, recurso, resultado, ip):
    from app.auth.security import db

    try:
        with db() as conn:
            conn.execute(
                """
                INSERT INTO audit_log
                    (tipo, user_id, recurso, resultado, ip)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (tipo, user_id, recurso, resultado, ip),
            )

        logger.info(
            "audit %s user=%s resource=%s result=%s ip=%s",
            tipo, user_id, recurso, resultado, ip
        )

    except Exception:
        logger.exception("Error al almacenar el evento de auditoria")
        raise
