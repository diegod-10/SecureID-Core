from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.auth.routes import router

app = FastAPI(title="SecureID Core")
app.include_router(router)

@app.exception_handler(RequestValidationError)
async def invalid(request: Request, exc):
    return JSONResponse(status_code=422, content={"detail": "Revisa los campos y formatos de la solicitud."})

@app.get("/health")
def health():
    return {"status": "ok"}
