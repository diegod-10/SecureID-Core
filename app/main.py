from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.auth.routes import router
from app.api.endpoints import documentos, reportes, usuarios
from app.authz.middleware import PEP
from app.audit import routes as audit

app = FastAPI(title="SecureID Core")
app.include_router(router)
app.include_router(documentos.router)
app.include_router(reportes.router)
app.include_router(usuarios.router)
app.include_router(audit.router)
# PEP global: intercepta todas las solicitudes antes de cualquier endpoint.
app.add_middleware(PEP)

@app.exception_handler(RequestValidationError)
async def invalid(request: Request, exc):
    return JSONResponse(status_code=422, content={"detail": "Revisa los campos y formatos de la solicitud."})

@app.get("/health")
def health():
    return {"status": "ok"}

# Interfaz pública: solo archivos estáticos explícitos; las API conservan el PEP.
from pathlib import Path
from fastapi.responses import FileResponse

_UI = Path(__file__).resolve().parent / "frontend"
_UI_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
               "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"}

@app.get("/", include_in_schema=False)
def ui_home():
    return FileResponse(_UI / "index.html", media_type="text/html", headers=_UI_HEADERS)

@app.get("/ui.css", include_in_schema=False)
def ui_style():
    return FileResponse(_UI / "ui.css", media_type="text/css", headers=_UI_HEADERS)

@app.get("/ui.js", include_in_schema=False)
def ui_script():
    return FileResponse(_UI / "ui.js", media_type="text/javascript", headers=_UI_HEADERS)
