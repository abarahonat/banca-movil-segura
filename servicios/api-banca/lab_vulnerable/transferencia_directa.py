"""v1.0 (laboratorio): transferencia directa en un solo paso, sin beneficiarios registrados, sin límite por operación
ni segunda confirmación. Se conserva solo para reproducir los casos de abuso de la línea base."""
from decimal import Decimal
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app import db
from app.authz import cuenta_propia
from app.deps import Usuario, conexion, usuario_actual
from app.eventos import registrar
from app.schemas import Transferencia, TransferenciaNueva, centavos, enmascarar, quetzales

router = APIRouter(prefix="/v1", tags=["transferencias"])


@router.post("/transferencias", response_model=Transferencia, status_code=status.HTTP_201_CREATED)
def transferir(datos: TransferenciaNueva, request: Request,
               idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=64,
                                                      pattern=r"^[A-Za-z0-9\-]+$")],
               usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    s = request.app.state.settings
    origen = db.cuenta(con, datos.cuenta_origen_id)
    cuenta_propia(request, usuario, origen)                     # solo desde cuentas propias (BOLA)
    previa = db.transferencia_por_clave(con, usuario.cliente_id, idempotency_key)
    if previa:                                                  # reintento: no se duplica el débito
        return Transferencia(id=previa["id"], cuenta_destino_enmascarada=enmascarar(previa["destino_numero"]),
                             monto=quetzales(previa["monto_centavos"]), concepto=previa["concepto"])
    destino = db.cuenta_por_numero(con, datos.cuenta_destino)
    if destino is None or destino["id"] == origen["id"]:
        raise HTTPException(422, "Cuenta destino inválida")
    monto = centavos(datos.monto)
    if datos.monto > Decimal(str(s.limite_mfa)) and usuario.acr < 2:
        # Step-up: montos altos exigen un token emitido con MFA (acr >= 2). Evita el bypass de MFA con un token de un factor.
        registrar(s.eventos_path, "transferencia_sin_mfa", usuario=usuario.usuario, monto=str(datos.monto))
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Se requiere autenticación reforzada (MFA) para este monto",
                            headers={"WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="2"'})
    if db.transferido_hoy(con, usuario.cliente_id) + monto > centavos(Decimal(str(s.limite_diario))):
        registrar(s.eventos_path, "limite_diario_excedido", usuario=usuario.usuario)
        raise HTTPException(422, "Límite diario de transferencias excedido")
    try:
        tid = db.ejecutar_transferencia(con, usuario.cliente_id, origen, destino, monto, datos.concepto, idempotency_key)
    except ValueError:
        raise HTTPException(status.HTTP_409_CONFLICT, "Saldo insuficiente")
    registrar(s.eventos_path, "transferencia", usuario=usuario.usuario, monto=str(datos.monto), destino=enmascarar(destino["numero"]))
    return Transferencia(id=tid, cuenta_destino_enmascarada=enmascarar(destino["numero"]), monto=datos.monto, concepto=datos.concepto)
