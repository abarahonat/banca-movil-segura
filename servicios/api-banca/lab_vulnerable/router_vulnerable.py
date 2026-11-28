"""VERSIÓN VULNERABLE 1.0 de los endpoints de cuentas. Solo para el laboratorio."""
from fastapi import APIRouter, Depends, HTTPException

from app import db
from app.deps import Usuario, conexion, usuario_actual
from app.routers.cuentas import mis_cuentas

router = APIRouter(prefix="/v1", tags=["cuentas (VULNERABLE)"])
router.add_api_route("/cuentas", mis_cuentas, methods=["GET"])


@router.get("/cuentas/{cuenta_id}")
def detalle(cuenta_id: int, usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    c = db.cuenta(con, cuenta_id)                    # H-01: sin verificar el propietario
    if c is None:
        raise HTTPException(404, "Cuenta no encontrada")
    return dict(c)                                   # además devuelve el número completo y cliente_id


@router.get("/cuentas/{cuenta_id}/movimientos")
def movimientos(cuenta_id: int, pagina: int = 1, tamano: int = 20,
                usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    # H-01 y H-02: sin propietario y sin máximo de página (tamano=100000 devuelve todo el historial)
    return [dict(f) for f in db.movimientos(con, cuenta_id, pagina, tamano)]


@router.get("/admin/clientes")
def admin_clientes(usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    return [dict(r) for r in db.clientes(con)]       # H-03: cualquier usuario autenticado
