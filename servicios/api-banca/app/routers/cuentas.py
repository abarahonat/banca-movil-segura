from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from .. import db
from ..authz import cuenta_propia, exigir_rol
from ..deps import Usuario, conexion, usuario_actual
from ..schemas import Cuenta, PaginaMovimientos, enmascarar, quetzales

router = APIRouter(prefix="/v1", tags=["cuentas"])


def _cuenta_out(c) -> Cuenta:
    return Cuenta(id=c["id"], numero_enmascarado=enmascarar(c["numero"]), tipo=c["tipo"], saldo=quetzales(c["saldo_centavos"]))


@router.get("/cuentas", response_model=list[Cuenta])
def mis_cuentas(usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    return [_cuenta_out(c) for c in db.cuentas_de(con, usuario.cliente_id or -1)]


@router.get("/cuentas/{cuenta_id}", response_model=Cuenta)
def detalle(cuenta_id: int, request: Request, usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    c = db.cuenta(con, cuenta_id)
    cuenta_propia(request, usuario, c)
    return _cuenta_out(c)


@router.get("/cuentas/{cuenta_id}/movimientos", response_model=PaginaMovimientos)
def movimientos(cuenta_id: int, request: Request,
                pagina: Annotated[int, Query(ge=1, le=10_000)] = 1,
                tamano: Annotated[int, Query(ge=1, le=50)] = 20,
                usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    # Paginación acotada en el contrato (máximo 50): impide la exfiltración masiva en una sola solicitud.
    c = db.cuenta(con, cuenta_id)
    cuenta_propia(request, usuario, c)
    filas = db.movimientos(con, cuenta_id, pagina, tamano)
    return PaginaMovimientos(pagina=pagina, tamano=tamano, total=db.total_movimientos(con, cuenta_id),
                             elementos=[dict(id=f["id"], fecha=f["fecha"], descripcion=f["descripcion"],
                                             monto=quetzales(f["monto_centavos"])) for f in filas])


@router.get("/admin/clientes")
def admin_clientes(request: Request, usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    exigir_rol(request, usuario, "operador")
    return [dict(r) for r in db.clientes(con)]
