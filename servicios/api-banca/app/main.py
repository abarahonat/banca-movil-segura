"""API de banca (Atitlán Móvil). Ejecutar: uvicorn app.main:create_app --factory"""
import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import config, db
from .proteccion import Guardia
from .routers import cuentas, transferencias
from .security import ValidadorTokens

log = logging.getLogger("api-banca")


def create_app(settings=None, routers=None) -> FastAPI:
    settings = settings or config.cargar()
    db.inicializar(settings.db_path)
    app = FastAPI(title="API Banca Atitlán", version="2.0.0", docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.validador = ValidadorTokens(settings)
    app.state.guardia = Guardia(settings.umbral_denegaciones, settings.ventana_seg, settings.bloqueo_seg)

    @app.middleware("http")
    async def seguridad(request: Request, call_next):
        rid = uuid.uuid4().hex[:12]
        try:
            resp = await call_next(request)
        except Exception:
            log.exception("error_interno request_id=%s", rid)
            resp = JSONResponse({"detail": "Error interno", "request_id": rid}, status_code=500)
        resp.headers.update({"X-Request-ID": rid, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                             "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                             "X-Frame-Options": "DENY"})
        return resp

    @app.exception_handler(RequestValidationError)
    async def entrada_invalida(request: Request, exc: RequestValidationError):
        # No se refleja el valor recibido (Pydantic lo incluye en "input"): evita eco de datos y oráculos de respuesta.
        errores = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return JSONResponse({"detail": errores}, status_code=422)

    @app.get("/salud", tags=["operación"])
    def salud():
        return {"estado": "ok"}

    for r in routers or (cuentas.router, transferencias.router):
        app.include_router(r)
    return app
