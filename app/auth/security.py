import base64
import hashlib
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import jwt
import psycopg
import pyotp
import redis
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Request, Security
from fastapi.security import HTTPBearer
from psycopg.rows import dict_row

hasher = PasswordHasher()
dummy = hasher.hash(secrets.token_urlsafe(32))
private = os.environ["JWT_PRIVATE_KEY"].replace("\\n", "\n").encode()
public = serialization.load_pem_private_key(private, password=None).public_key()
cipher = AESGCM(base64.urlsafe_b64decode(os.environ["MFA_KEY"]))
cache = redis.Redis(
    host=os.environ["REDIS_HOST"], port=int(os.environ["REDIS_PORT"]),
    socket_timeout=3, socket_connect_timeout=3,
)
issuer = "secureid-core"
audience = "secureid-api"

def db():
    return psycopg.connect(
        host=os.environ["DB_HOST"], port=int(os.environ["DB_PORT"]),
        dbname=os.environ["DB_NAME"], user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], row_factory=dict_row,
    )

def now():
    return datetime.now(timezone.utc)

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def denied():
    return HTTPException(401, "Credenciales o sesión inválidas")

def ip(request):
    return request.client.host if request.client else "unknown"

def limit(request, scope):
    script = """
    local n = redis.call('INCR', KEYS[1])
    if n == 1 then redis.call('EXPIRE', KEYS[1], 60) end
    return n
    """
    try:
        count = cache.eval(script, 1, f"limit:{scope}:{ip(request)}")
    except redis.RedisError:
        raise HTTPException(503, "Control de intentos temporalmente indisponible")
    if count > 5:
        raise HTTPException(429, "Límite de solicitudes alcanzado", headers={"Retry-After": "60"})

def secret_for(row):
    blob = bytes(row["mfa_secret"])
    return cipher.decrypt(blob[:12], blob[12:], row["id"].bytes).decode()

def totp_step(row, code):
    if not code:
        return None
    step = int(time.time()) // 30
    totp = pyotp.TOTP(secret_for(row))
    for candidate in (step, step - 1, step + 1):
        if candidate > row["last_step"] and secrets.compare_digest(totp.at(candidate * 30), code):
            return candidate
    return None

def issue(conn, uid, response, session=None):
    refresh = secrets.token_urlsafe(48)
    if session is None:
        sid = uuid4()
        expiry = now() + timedelta(days=7)
        conn.execute("INSERT INTO sessions VALUES (%s,%s,%s,%s)", (sid, uid, digest(refresh), expiry))
    else:
        sid, expiry = session["id"], session["expires"]
        conn.execute("UPDATE sessions SET refresh_digest=%s WHERE id=%s", (digest(refresh), sid))
    timestamp = now()
    claims = dict(sub=str(uid), sid=str(sid), iss=issuer, aud=audience, iat=timestamp,
                  exp=min(timestamp + timedelta(minutes=15), expiry), kind="access")
    response.set_cookie("refresh", refresh, max_age=max(0, int((expiry-timestamp).total_seconds())),
                        httponly=True, secure=True, samesite="strict", path="/refresh")
    response.headers["Cache-Control"] = "no-store"
    return {"access_token": jwt.encode(claims, private, algorithm="RS256"), "token_type": "bearer"}

def identity(request):
    auth = request.headers.get("authorization", "").split()
    if len(auth) != 2 or auth[0].lower() != "bearer":
        raise denied()
    try:
        claims = jwt.decode(auth[1], public, algorithms=["RS256"], issuer=issuer, audience=audience,
                            options={"require": ["exp","iat","sub","sid","kind","iss","aud"]})
        if claims["kind"] != "access":
            raise denied()
        return UUID(claims["sub"]), UUID(claims["sid"])
    except (jwt.InvalidTokenError, ValueError, TypeError, AttributeError):
        raise denied()

bearer = HTTPBearer(auto_error=False)

def get_current_user(request: Request):
    uid, sid = identity(request)
    with db() as conn:
        row = conn.execute("""SELECT u.rol FROM users u JOIN sessions s ON s.user_id=u.id
                              WHERE u.id=%s AND s.id=%s AND s.expires>now()""", (uid,sid)).fetchone()
    if not row:
        raise denied()
    return {"id": str(uid), "rol": row["rol"], "ip": ip(request)}
