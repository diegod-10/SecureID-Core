import os
import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from uuid import uuid4

import pyotp
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field, SecretStr
from app.audit.events import log_event
from app.auth import security as s

router = APIRouter()

def swagger_user(request: Request, credentials=Depends(s.bearer)):
    return s.get_current_user(request)
class Address(BaseModel):
    email: EmailStr
class Register(Address):
    password: SecretStr = Field(min_length=12, max_length=128)
class Login(Address):
    password: SecretStr = Field(min_length=1, max_length=128)
    code: str | None = Field(None, pattern=r"^[0-9]{6}$")
class Code(BaseModel):
    code: str = Field(pattern=r"^[0-9]{6}$")
class Reset(BaseModel):
    token: str = Field(min_length=32, max_length=128)
    password: SecretStr = Field(min_length=12, max_length=128)

@router.post("/register", status_code=201)
def register(data: Register, request: Request):
    uid = uuid4()
    with s.db() as conn:
        row = conn.execute("""INSERT INTO users(id,email,password_hash) VALUES (%s,%s,%s)
                            ON CONFLICT(email) DO NOTHING RETURNING id""",
                           (uid, data.email.lower(), s.hasher.hash(data.password.get_secret_value()))).fetchone()
        if not row:
            raise HTTPException(409, "Registro no disponible")
    log_event("registro", uid, "cuenta", "ok", s.ip(request))
    return {"id": str(uid), "rol": "empleado"}

@router.post("/login")
def login(data: Login, request: Request, response: Response):
    s.limit(request, "login")
    with s.db() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=%s FOR UPDATE", (data.email.lower(),)).fetchone()
        try:
            valid = s.hasher.verify(row["password_hash"] if row else s.dummy, data.password.get_secret_value())
        except VerifyMismatchError:
            valid = False
        locked = row and row["locked_until"] and row["locked_until"] > s.now()
        step = None
        if valid and row and row["mfa_enabled"] and not locked:
            step = s.totp_step(row, data.code)
            valid = step is not None
        if row and valid and not locked:
            conn.execute("""UPDATE users SET failed=0, locked_until=NULL,
                          last_step=COALESCE(%s,last_step) WHERE id=%s""", (step,row["id"]))
            result = s.issue(conn, row["id"], response)
        else:
            result = None
            if row and not locked:
                failed = row["failed"] + 1
                until = s.now() + timedelta(minutes=15) if failed >= 5 else None
                conn.execute("UPDATE users SET failed=%s,locked_until=%s WHERE id=%s",
                             (0 if until else failed, until, row["id"]))
    log_event("login", row["id"] if row else None, "sesion", "ok" if result else "denegado", s.ip(request))
    if result is None:
        raise s.denied()
    return result

@router.post("/refresh")
def refresh(request: Request, response: Response):
    token = request.cookies.get("refresh", "")
    with s.db() as conn:
        session = conn.execute("""SELECT * FROM sessions WHERE refresh_digest=%s AND expires>now()
                                FOR UPDATE""", (s.digest(token),)).fetchone()
        if not session:
            raise s.denied()
        return s.issue(conn, session["user_id"], response, session)

@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, user=Depends(swagger_user)):
    uid, sid = s.identity(request)
    with s.db() as conn:
        conn.execute("DELETE FROM sessions WHERE id=%s AND user_id=%s", (sid,uid))
    response.delete_cookie("refresh", path="/refresh", secure=True, httponly=True, samesite="strict")

@router.get("/me")
def me(user=Depends(swagger_user)):
    return user

class Reauthenticate(BaseModel):
    password: SecretStr = Field(min_length=1,max_length=128)

@router.post("/mfa/setup")
def setup(data: Reauthenticate, request: Request, response: Response, user=Depends(swagger_user)):
    s.limit(request, "mfa")
    with s.db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=%s FOR UPDATE", (user["id"],)).fetchone()
        try:
            s.hasher.verify(row["password_hash"], data.password.get_secret_value())
        except VerifyMismatchError:
            raise s.denied()
        if row["mfa_enabled"]:
            raise HTTPException(409, "MFA ya activo")
        secret, nonce = pyotp.random_base32(), os.urandom(12)
        blob = nonce + s.cipher.encrypt(nonce, secret.encode(), row["id"].bytes)
        conn.execute("UPDATE users SET mfa_secret=%s WHERE id=%s", (blob,row["id"]))
    response.headers["Cache-Control"] = "no-store"
    return {"uri": pyotp.TOTP(secret).provisioning_uri(row["email"], issuer_name="SecureID Core")}

@router.post("/mfa/confirm")
def confirm(data: Code, request: Request, user=Depends(swagger_user)):
    s.limit(request, "mfa-confirm")
    with s.db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=%s FOR UPDATE", (user["id"],)).fetchone()
        if row["mfa_enabled"] or not row["mfa_secret"]:
            raise HTTPException(409, "No hay activación pendiente")
        step = s.totp_step(row, data.code)
        if step is None:
            raise s.denied()
        conn.execute("UPDATE users SET mfa_enabled=true,last_step=%s WHERE id=%s", (step,row["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id=%s", (row["id"],))
    log_event("activar_mfa", user["id"], "cuenta", "ok", s.ip(request))
    return {"mensaje": "MFA activo. Inicia sesión con el siguiente código."}

@router.post("/reset-password", status_code=202)
def reset_request(data: Address, request: Request):
    s.limit(request, "reset")
    token = secrets.token_urlsafe(32)
    with s.db() as conn:
        row = conn.execute("""UPDATE users SET reset_digest=%s,reset_until=now()+interval '10 minutes'
                            WHERE email=%s RETURNING email""", (s.digest(token), data.email.lower())).fetchone()
        if row:
            mail = EmailMessage()
            mail["From"], mail["To"], mail["Subject"] = "secureid@localhost", row["email"], "SecureID: recuperación"
            mail.set_content(f"Token válido por 10 minutos: {token}")
            with smtplib.SMTP(
                os.environ["SMTP_HOST"], int(os.environ["SMTP_PORT"]), timeout=5
            ) as smtp:
                smtp.send_message(mail)
    return {"mensaje": "Si la cuenta existe, recibirás instrucciones."}

@router.post("/reset-password/confirm")
def reset_confirm(data: Reset, request: Request):
    s.limit(request, "reset-confirm")
    with s.db() as conn:
        row = conn.execute("""SELECT id FROM users WHERE reset_digest=%s AND reset_until>now()
                            FOR UPDATE""", (s.digest(data.token),)).fetchone()
        if not row:
            raise HTTPException(400, "Token inválido o vencido")
        conn.execute("""UPDATE users SET password_hash=%s,reset_digest=NULL,reset_until=NULL,
                      failed=0,locked_until=NULL WHERE id=%s""",
                     (s.hasher.hash(data.password.get_secret_value()), row["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id=%s", (row["id"],))
    log_event("reset", row["id"], "cuenta", "ok", s.ip(request))
    return {"mensaje": "Contraseña actualizada"}
