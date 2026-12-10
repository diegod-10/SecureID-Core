import logging

def log_event(tipo, user_id, recurso, resultado, ip):
    """Adaptador temporal hasta integrar audit_log de Diana."""
    logging.getLogger("uvicorn.error").info("audit %s user=%s resource=%s result=%s ip=%s",
                                           tipo, user_id, recurso, resultado, ip)
