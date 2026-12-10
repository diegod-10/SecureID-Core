"""Ejecutar dentro de api. Usa una cuenta de prueba nueva en cada ejecución."""
import http.cookiejar
import json
import secrets
import ssl
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlparse

import pyotp

jar = http.cookiejar.CookieJar()
client = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/keys/tls.crt")))
base = "https://localhost:8443"

def call(path, expected, data=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, headers=headers,
                                 data=json.dumps(data).encode() if data is not None else None)
    try:
        response = client.open(req)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        assert response.status == expected, (path, response.status, expected)
        print(path, response.status)
        return json.loads(response.read() or b"{}")

creds = {"email": "demo-" + secrets.token_hex(6) + "@example.org", "password": secrets.token_urlsafe(24)}
uid = call("/register", 201, creds)["id"]
call("/me", 401)
access = call("/login", 200, creds)["access_token"]
me = call("/me", 200, token=access)
assert me["id"] == uid and me["rol"] == "empleado"
assert any(c.secure and c.has_nonstandard_attr("HttpOnly") for c in jar)
access = call("/refresh", 200, {})["access_token"]
uri = call("/mfa/setup", 200, {"password": creds["password"]}, access)["uri"]
totp = pyotp.TOTP(parse_qs(urlparse(uri).query)["secret"][0])
call("/mfa/confirm", 200, {"code": totp.now()}, access)
call("/me", 401, token=access)
call("/login", 401, creds)
print("OK: registro, identidad, renovación, activación MFA y revocación.")
