import os
import base64
import secrets
import unittest

from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock
from types import SimpleNamespace
from uuid import uuid4

from fastapi import HTTPException, Response
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


class TestAccountSecurity(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        private_key = key.private_bytes(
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
            from app.auth import routes
            from app.auth import security

        cls.routes = routes
        cls.security = security

    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.request = SimpleNamespace(
            client=SimpleNamespace(host="127.0.0.1")
        )

        self.user = {
            "id": uuid4(),
            "failed": 0,
            "locked_until": None,
            "password_hash": "simulado",
            "mfa_enabled": False
        }

        self.data = self.routes.Login(
            email="prueba@example.org",
            password=secrets.token_urlsafe(24)
        )

        self.conn = MagicMock()
        self.conn.execute.return_value.fetchone.return_value = self.user

        def mock_attribute(obj, name, **kwargs):
            context = patch.object(obj, name, **kwargs)
            self.addCleanup(context.stop)
            return context.start()

        database = mock_attribute(self.security, "db")
        database.return_value.__enter__.return_value = self.conn

        self.cache = mock_attribute(self.security, "cache")
        self.cache.eval.return_value = 1

        self.hasher = mock_attribute(self.security, "hasher")
        self.hasher.verify.return_value = True

        self.issue = mock_attribute(
            self.security, "issue",
            return_value={"access_token": "simulado"}
        )

        mock_attribute(self.security, "now", return_value=self.now)
        mock_attribute(self.routes, "log_event")

    def login(self):
        return self.routes.login(
            self.data, self.request, Response()
        )

    def test_cuenta_bloqueada(self):
        self.user["locked_until"] = self.now + timedelta(minutes=10)

        with self.assertRaises(HTTPException) as error:
            self.login()

        self.assertEqual(error.exception.status_code, 401)
        self.issue.assert_not_called()

    def test_duracion_bloqueo_15_minutos(self):
        from argon2.exceptions import VerifyMismatchError

        self.user["failed"] = 4
        self.hasher.verify.side_effect = VerifyMismatchError()

        with self.assertRaises(HTTPException) as error:
            self.login()

        self.assertEqual(error.exception.status_code, 401)

        sql, params = self.conn.execute.call_args.args
        self.assertIn("locked_until", sql)
        self.assertEqual(params[0], 0)
        self.assertEqual(
            params[1], self.now + timedelta(minutes=15)
        )
        self.assertEqual(params[2], self.user["id"])
        self.issue.assert_not_called()

    def test_bloqueo_expirado(self):
        self.user["locked_until"] = self.now - timedelta(seconds=1)
        result = self.login()

        self.assertIn("access_token", result)
        self.issue.assert_called_once()

    def test_reinicio_contador(self):
        self.user["failed"] = 3
        self.login()

        sql, params = self.conn.execute.call_args.args
        self.assertIn("failed=0", sql)
        self.assertIn("locked_until=NULL", sql)

    def test_limite_permitido(self):
        self.cache.eval.return_value = 5
        self.security.limit(self.request, "login")

        self.cache.eval.assert_called_once()

    def test_limite_excedido(self):
        self.cache.eval.return_value = 6

        with self.assertRaises(HTTPException) as error:
            self.login()

        self.assertEqual(error.exception.status_code, 429)
        self.assertEqual(error.exception.headers["Retry-After"], "60")
        self.conn.execute.assert_not_called()

    def test_redis_indisponible(self):
        import redis

        self.cache.eval.side_effect = redis.RedisError()

        with self.assertRaises(HTTPException) as error:
            self.login()

        self.assertEqual(error.exception.status_code, 503)
        self.conn.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
