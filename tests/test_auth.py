import os
import time
import base64
import secrets
import unittest
import runpy
import jwt

from uuid import uuid4
from unittest.mock import patch
from types import SimpleNamespace
from fastapi import HTTPException
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


class TestAuthentication(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        private_key = cls.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        ).decode()

        test_env = {
            "REDIS_HOST": "localhost",
            "REDIS_PORT": "6379",
            "JWT_PRIVATE_KEY": private_key,
            "MFA_KEY": base64.urlsafe_b64encode(
                secrets.token_bytes(32)
            ).decode()
        }

        with patch.dict(os.environ, test_env):
            cls.security = runpy.run_path("app/auth/security.py")

    def setUp(self):
        now = int(time.time())
        self.claims = {
            "sub": str(uuid4()),
            "sid": str(uuid4()),
            "iss": "secureid-core",
            "aud": "secureid-api",
            "iat": now,
            "exp": now + 900,
            "kind": "access"
        }

    def verificar(self):
        token = jwt.encode(
            self.claims, self.key, algorithm="RS256"
        )
        request = SimpleNamespace(
            headers={"authorization": "Bearer " + token}
        )
        return self.security["identity"](request)

    def comprobar_rechazo(self):
        with self.assertRaises(HTTPException) as error:
            self.verificar()
        self.assertEqual(error.exception.status_code, 401)

    def test_token_valido(self):
        uid, sid = self.verificar()
        self.assertEqual(str(uid), self.claims["sub"])
        self.assertEqual(str(sid), self.claims["sid"])

    def test_token_expirado(self):
        self.claims["exp"] = int(time.time()) - 60
        self.comprobar_rechazo()

    def test_emisor_incorrecto(self):
        self.claims["iss"] = "otro-emisor"
        self.comprobar_rechazo()

    def test_destinatario_incorrecto(self):
        self.claims["aud"] = "otra-api"
        self.comprobar_rechazo()

    def test_tipo_incorrecto(self):
        self.claims["kind"] = "refresh"
        self.comprobar_rechazo()

    def test_falta_exp(self):
        del self.claims["exp"]
        self.comprobar_rechazo()

    def test_falta_iat(self):
        del self.claims["iat"]
        self.comprobar_rechazo()

    def test_falta_sub(self):
        del self.claims["sub"]
        self.comprobar_rechazo()

    def test_falta_sid(self):
        del self.claims["sid"]
        self.comprobar_rechazo()

    def test_falta_kind(self):
        del self.claims["kind"]
        self.comprobar_rechazo()

    def test_falta_iss(self):
        del self.claims["iss"]
        self.comprobar_rechazo()

    def test_falta_aud(self):
        del self.claims["aud"]
        self.comprobar_rechazo()



    def test_firma_rsa_no_confiable(self):
        otra_clave = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        with patch.dict(
            self.security["identity"].__globals__,
            {"public": otra_clave.public_key()}
        ):
            self.comprobar_rechazo()


    def test_algoritmo_exclusivo_rs256(self):
        with patch.object(
            jwt, "decode", wraps=jwt.decode
        ) as decoder:
            self.verificar()
            opciones = decoder.call_args.kwargs
            self.assertEqual(
                opciones["algorithms"], ["RS256"]
            )

    def test_verificacion_firma_habilitada(self):
        with patch.object(
            jwt, "decode", wraps=jwt.decode
        ) as decoder:
            self.verificar()
            opciones = decoder.call_args.kwargs.get(
                "options", {}
            )
            self.assertTrue(
                opciones.get("verify_signature", True)
            )

if __name__ == "__main__":
    unittest.main()
