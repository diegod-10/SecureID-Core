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
