"""Transferencias en dos pasos con controles de negocio aplicados siempre en el backend.

1. POST /v1/transferencias          prepara la operación: valida propiedad, beneficiario registrado, límite por
                                    operación, enfriamiento del beneficiario y límite diario; devuelve un resumen y su huella.
2. POST /v1/transferencias/{id}/confirmar
                                    el usuario confirma lo que vio. Se exige MFA (acr >= 2) para montos altos, la misma sesión
                                    del IdP, vigencia de la operación y que los datos sean idénticos a los preparados:
                                    una operación alterada después de su autorización se anula.
"""
import hashlib
import hmac
import time
import uuid
from decimal import Decimal
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Request, status

from .. import db
from ..authz import cuenta_propia, operacion_propia
from ..deps import Usuario, conexion, usuario_actual
from ..eventos import registrar
from ..schemas import (Beneficiario, BeneficiarioNuevo, Confirmacion, OperacionPreparada, Transferencia,
                       TransferenciaNueva, centavos, enmascarar, quetzales)

router = APIRouter(prefix="/v1", tags=["transferencias"])
CLAVE_IDEMPOTENCIA = Header(alias="Idempotency-Key", min_length=16, max_length=64, pattern=r"^[A-Za-z0-9\-]+$")
MFA = {"WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="2"'}


def _huella(op_id: str, origen_id: int, destino: str, monto_centavos: int, concepto: str) -> str:
    return hashlib.sha256(f"{op_id}|{origen_id}|{destino}|{monto_centavos}|{concepto}".encode()).hexdigest()


def _rechazo(request: Request, evento: str, usuario: Usuario, codigo: int, mensaje: str, headers=None, **campos):
    registrar(request.app.state.settings.eventos_path, evento, usuario=usuario.usuario, **campos)
    raise HTTPException(codigo, mensaje, headers=headers)


def _requiere_mfa(request: Request, usuario: Usuario, accion: str, **campos):
    if usuario.acr < 2:
        _rechazo(request, "operacion_sin_mfa" if accion != "transferencia" else "transferencia_sin_mfa", usuario,
                 status.HTTP_403_FORBIDDEN, "Se requiere autenticación reforzada (MFA) para esta operación",
                 headers=MFA, accion=accion, **campos)


# ---------------- Beneficiarios ----------------
@router.get("/beneficiarios", response_model=list[Beneficiario])
def listar_beneficiarios(request: Request, usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    s, ahora = request.app.state.settings, time.time()
    return [Beneficiario(id=b["id"], cuenta_enmascarada=enmascarar(b["cuenta_numero"]), alias=b["alias"],
                         en_enfriamiento=ahora - b["creado_en"] < s.espera_beneficiario_seg)
            for b in db.beneficiarios_de(con, usuario.cliente_id)]


@router.post("/beneficiarios", response_model=Beneficiario, status_code=status.HTTP_201_CREATED)
def registrar_beneficiario(datos: BeneficiarioNuevo, request: Request, usuario: Usuario = Depends(usuario_actual),
                           con=Depends(conexion)):
    # Alta de beneficiario: operación de alto riesgo ante sesiones comprometidas → MFA obligatorio.
    _requiere_mfa(request, usuario, "registro_beneficiario")
    cuenta = db.cuenta_por_numero(con, datos.cuenta)
    if cuenta is None or cuenta["cliente_id"] == usuario.cliente_id:
        raise HTTPException(422, "Cuenta de beneficiario inválida")
    if db.beneficiario(con, usuario.cliente_id, datos.cuenta):
        raise HTTPException(status.HTTP_409_CONFLICT, "El beneficiario ya está registrado")
    bid = db.registrar_beneficiario(con, usuario.cliente_id, datos.cuenta, datos.alias, time.time())
    registrar(request.app.state.settings.eventos_path, "beneficiario_registrado", usuario=usuario.usuario,
              cuenta=enmascarar(datos.cuenta))
    return Beneficiario(id=bid, cuenta_enmascarada=enmascarar(datos.cuenta), alias=datos.alias, en_enfriamiento=True)


# ---------------- Paso 1: preparar ----------------
def _respuesta(op, s, ahora) -> OperacionPreparada:
    monto = quetzales(op["monto_centavos"])
    return OperacionPreparada(id_operacion=op["id"], cuenta_origen_id=op["origen_id"],
                              cuenta_destino_enmascarada=enmascarar(op["destino_numero"]), monto=monto,
                              concepto=op["concepto"], huella=op["huella"], expira_en_seg=max(0, int(op["expira"] - ahora)),
                              requiere_mfa=monto > Decimal(str(s.limite_mfa)))


@router.post("/transferencias", response_model=OperacionPreparada, status_code=status.HTTP_202_ACCEPTED)
def preparar(datos: TransferenciaNueva, request: Request, idempotency_key: Annotated[str, CLAVE_IDEMPOTENCIA],
             usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    s, ahora = request.app.state.settings, time.time()
    origen = db.cuenta(con, datos.cuenta_origen_id)
    cuenta_propia(request, usuario, origen)                          # solo desde cuentas propias (BOLA)
    previa = db.operacion_por_clave(con, usuario.cliente_id, idempotency_key)
    if previa:                                                       # reintento: misma operación
        return _respuesta(previa, s, ahora)
    destino = db.cuenta_por_numero(con, datos.cuenta_destino)
    if destino is None or destino["id"] == origen["id"]:
        raise HTTPException(422, "Cuenta destino inválida")
    monto = centavos(datos.monto)
    if destino["cliente_id"] != usuario.cliente_id:                 # terceros: solo beneficiarios registrados
        ben = db.beneficiario(con, usuario.cliente_id, destino["numero"])
        if ben is None:
            _rechazo(request, "destino_no_registrado", usuario, 422, "La cuenta destino no está registrada como beneficiario",
                     destino=enmascarar(destino["numero"]))
        if ahora - ben["creado_en"] < s.espera_beneficiario_seg and datos.monto > Decimal(str(s.limite_enfriamiento)):
            _rechazo(request, "limite_enfriamiento_excedido", usuario, 422,
                     "Beneficiario en periodo de enfriamiento: monto superior al permitido", monto=str(datos.monto))
    if datos.monto > Decimal(str(s.limite_operacion)):
        _rechazo(request, "limite_operacion_excedido", usuario, 422, "El monto supera el límite por operación",
                 monto=str(datos.monto))
    if db.transferido_hoy(con, usuario.cliente_id) + monto > centavos(Decimal(str(s.limite_diario))):
        _rechazo(request, "limite_diario_excedido", usuario, 422, "Límite diario de transferencias excedido")
    op_id = str(uuid.uuid4())
    db.crear_operacion(con, id=op_id, cliente_id=usuario.cliente_id, origen_id=origen["id"], destino_numero=destino["numero"],
                       monto_centavos=monto, concepto=datos.concepto,
                       huella=_huella(op_id, origen["id"], destino["numero"], monto, datos.concepto), sid=usuario.sid,
                       clave_idempotencia=idempotency_key, creada=ahora, expira=ahora + s.vigencia_confirmacion_seg)
    registrar(s.eventos_path, "transferencia_preparada", usuario=usuario.usuario, operacion=op_id, monto=str(datos.monto))
    return _respuesta(db.operacion(con, op_id), s, ahora)


# ---------------- Paso 2: confirmar ----------------
@router.post("/transferencias/{op_id}/confirmar", response_model=Transferencia, status_code=status.HTTP_201_CREATED)
def confirmar(op_id: Annotated[str, Path(pattern=r"^[0-9a-f\-]{36}$")], datos: Confirmacion, request: Request,
              usuario: Usuario = Depends(usuario_actual), con=Depends(conexion)):
    s, ahora = request.app.state.settings, time.time()
    op = db.operacion(con, op_id)
    operacion_propia(request, usuario, op)                           # la operación de otro cliente no existe (404)
    if op["estado"] != "pendiente":
        _rechazo(request, "confirmacion_repetida", usuario, status.HTTP_409_CONFLICT,
                 f"La operación ya no admite confirmación (estado: {op['estado']})", operacion=op_id)
    if ahora > op["expira"]:
        db.cambiar_estado(con, op_id, "expirada")
        _rechazo(request, "confirmacion_expirada", usuario, status.HTTP_410_GONE, "La operación expiró", operacion=op_id)
    if op["sid"] and usuario.sid and not hmac.compare_digest(op["sid"], usuario.sid):
        _rechazo(request, "confirmacion_otra_sesion", usuario, status.HTTP_403_FORBIDDEN,
                 "La confirmación debe provenir de la misma sesión que preparó la operación", operacion=op_id)
    recibido = {"origen": datos.cuenta_origen_id, "destino": datos.cuenta_destino, "monto": centavos(datos.monto),
                "concepto": datos.concepto}
    esperado = {"origen": op["origen_id"], "destino": op["destino_numero"], "monto": op["monto_centavos"],
                "concepto": op["concepto"]}
    alterados = sorted(k for k in esperado if recibido[k] != esperado[k])
    if alterados or not hmac.compare_digest(datos.huella, op["huella"]):
        db.cambiar_estado(con, op_id, "anulada")
        _rechazo(request, "transferencia_alterada", usuario, status.HTTP_409_CONFLICT,
                 "La operación fue modificada después de su autorización y se anuló", operacion=op_id,
                 campos=alterados or ["huella"])
    if quetzales(op["monto_centavos"]) > Decimal(str(s.limite_mfa)):
        _requiere_mfa(request, usuario, "transferencia", monto=str(quetzales(op["monto_centavos"])))
    origen, destino = db.cuenta(con, op["origen_id"]), db.cuenta_por_numero(con, op["destino_numero"])
    if db.transferido_hoy(con, usuario.cliente_id) + op["monto_centavos"] > centavos(Decimal(str(s.limite_diario))):
        _rechazo(request, "limite_diario_excedido", usuario, 422, "Límite diario de transferencias excedido")
    if not db.cambiar_estado(con, op_id, "confirmada"):               # carrera entre dos confirmaciones
        _rechazo(request, "confirmacion_repetida", usuario, status.HTTP_409_CONFLICT, "La operación ya fue procesada",
                 operacion=op_id)
    try:
        tid = db.ejecutar_transferencia(con, usuario.cliente_id, origen, destino, op["monto_centavos"], op["concepto"],
                                        op["clave_idempotencia"])
    except ValueError:
        db.cambiar_estado_forzado(con, op_id, "anulada")
        raise HTTPException(status.HTTP_409_CONFLICT, "Saldo insuficiente")
    with con:
        con.execute("UPDATE operaciones SET transferencia_id = ? WHERE id = ?", (tid, op_id))
    registrar(s.eventos_path, "transferencia", usuario=usuario.usuario, operacion=op_id,
              monto=str(quetzales(op["monto_centavos"])), destino=enmascarar(op["destino_numero"]))
    return Transferencia(id=tid, cuenta_destino_enmascarada=enmascarar(op["destino_numero"]),
                         monto=quetzales(op["monto_centavos"]), concepto=op["concepto"])
