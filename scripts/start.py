import os
from pathlib import Path

import uvicorn

for name, file in [("JWT_PRIVATE_KEY", "jwt.pem"), ("MFA_KEY", "mfa"), ("DB_PASSWORD", "app-pass")]:
    if not os.environ.get(name):
        os.environ[name] = (Path("/keys") / file).read_text()
uvicorn.run("app.main:app", host="0.0.0.0", port=8443, proxy_headers=False,
            ssl_keyfile="/keys/tls.pem", ssl_certfile="/keys/tls.crt")
