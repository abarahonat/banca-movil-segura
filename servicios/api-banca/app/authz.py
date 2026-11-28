"""Autorización central: función (rol) y objeto (propiedad de la cuenta). Denegación por defecto."""
from fastapi import HTTPException, Request, status

from .eventos import registrar

NO_ENCONTRADA = HTTPException(status.HTTP_404_NOT_FOUND, "Cuenta no encontrada")


def _denegar(request: Request, usuario, motivo: str, exc: HTTPException, **campos):
    s = request.app.state.settings
    registrar(s.eventos_path, "autorizacion_denegada", usuario=usuario.usuario, motivo=motivo, ruta=request.url.path, **campos)
    if request.app.state.guardia.registrar_denegacion(usuario.usuario):
        registrar(s.eventos_path, "bloqueo_por_comportamiento", usuario=usuario.usuario, regla="denegaciones_repetidas")
    raise exc


def exigir_rol(request: Request, usuario, rol: str) -> None:
    if rol not in usuario.roles:
        _denegar(request, usuario, "rol_insuficiente", HTTPException(status.HTTP_403_FORBIDDEN, "Operación no permitida"), rol=rol)


def cuenta_propia(request: Request, usuario, cuenta) -> None:
    if cuenta is None or usuario.cliente_id is None or cuenta["cliente_id"] != usuario.cliente_id:
        _denegar(request, usuario, "cuenta_ajena", NO_ENCONTRADA, cuenta_id=cuenta["id"] if cuenta else None)


OPERACION_NO_ENCONTRADA = HTTPException(status.HTTP_404_NOT_FOUND, "Operación no encontrada")


def operacion_propia(request: Request, usuario, op) -> None:
    if op is None or op["cliente_id"] != usuario.cliente_id:
        _denegar(request, usuario, "operacion_ajena", OPERACION_NO_ENCONTRADA, operacion=op["id"] if op else None)
