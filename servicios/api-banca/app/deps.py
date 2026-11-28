from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import db
from .eventos import registrar
from .security import nivel_autenticacion, roles

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Usuario:
    sub: str
    usuario: str
    roles: frozenset
    acr: int
    cliente_id: int | None
    sid: str | None = None          # sesión del IdP que emitió el token


def conexion(request: Request):
    con = db.conectar(request.app.state.settings.db_path)
    try:
        yield con
    finally:
        con.close()


def usuario_actual(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(_bearer),
                   con=Depends(conexion)) -> Usuario:
    s = request.app.state.settings
    no_auth = HTTPException(status.HTTP_401_UNAUTHORIZED, "Autenticación requerida", headers={"WWW-Authenticate": "Bearer"})
    if cred is None or cred.scheme.lower() != "bearer":
        raise no_auth
    try:
        claims = request.app.state.validador.validar(cred.credentials)
    except (jwt.PyJWTError, ValueError) as e:   # incluye PyJWKClientError (kid ausente o desconocido en el JWKS)
        registrar(s.eventos_path, "token_invalido", motivo=type(e).__name__, ip=request.client.host if request.client else None)
        raise no_auth
    nombre = claims.get("preferred_username", "")
    if request.app.state.guardia.bloqueado(nombre):
        registrar(s.eventos_path, "solicitud_bloqueada", usuario=nombre, ruta=request.url.path)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Actividad anómala detectada; acceso suspendido temporalmente")
    cli = db.cliente_por_usuario(con, nombre)
    request.state.usuario = nombre
    return Usuario(sub=claims["sub"], usuario=nombre, roles=frozenset(roles(claims)), acr=nivel_autenticacion(claims),
                   cliente_id=cli["id"] if cli else None, sid=claims.get("sid"))
