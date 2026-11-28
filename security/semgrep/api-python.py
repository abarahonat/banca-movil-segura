# Casos de prueba de las reglas propias (semgrep --test).
import jwt


def validar(token, clave):
    # ruleid: py-jwt-sin-lista-de-algoritmos
    jwt.decode(token, clave)
    # ok: py-jwt-sin-lista-de-algoritmos
    jwt.decode(token, clave, algorithms=["RS256"], audience="api-banca")
    # ruleid: py-jwt-sin-verificar-firma
    jwt.decode(token, options={"verify_signature": False}, algorithms=["RS256"])


# ruleid: py-ruta-cuenta-sin-verificar-propiedad
@router.get("/cuentas/{cuenta_id}")
def detalle_vulnerable(cuenta_id: int, usuario=Depends(usuario_actual)):
    return db.cuenta(con, cuenta_id)


# ok: py-ruta-cuenta-sin-verificar-propiedad
@router.get("/cuentas/{cuenta_id}")
def detalle(cuenta_id: int, request: Request, usuario=Depends(usuario_actual)):
    c = db.cuenta(con, cuenta_id)
    cuenta_propia(request, usuario, c)
    return c


# ruleid: py-ruta-admin-sin-rol
@router.get("/admin/clientes")
def admin_vulnerable(usuario=Depends(usuario_actual)):
    return db.clientes(con)


# ok: py-ruta-admin-sin-rol
@router.get("/admin/clientes")
def admin(request: Request, usuario=Depends(usuario_actual)):
    exigir_rol(request, usuario, "operador")
    return db.clientes(con)


# ruleid: py-paginacion-sin-limite
def movimientos_vulnerable(cuenta_id: int, tamano: int = 20):
    return []
