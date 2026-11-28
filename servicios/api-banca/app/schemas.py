from decimal import Decimal
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

NumeroCuenta = Annotated[str, StringConstraints(pattern=r"^ATL-\d{4}-\d{4}$")]


class Cuenta(BaseModel):
    id: int
    numero_enmascarado: str
    tipo: str
    saldo: Decimal


class Movimiento(BaseModel):
    id: int
    fecha: str
    descripcion: str
    monto: Decimal


class PaginaMovimientos(BaseModel):
    pagina: int
    tamano: int
    total: int
    elementos: list[Movimiento]


class TransferenciaNueva(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cuenta_origen_id: int = Field(gt=0)
    cuenta_destino: NumeroCuenta
    monto: Annotated[Decimal, Field(gt=0, le=100000, max_digits=9, decimal_places=2)]
    concepto: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=80,
                                               pattern=r"^[\w\sáéíóúÁÉÍÓÚñÑ.,\-]+$")]


class Transferencia(BaseModel):
    id: int
    cuenta_destino_enmascarada: str
    monto: Decimal
    concepto: str
    estado: str = "completada"


def enmascarar(numero: str) -> str:
    return "ATL-****-" + numero[-4:]


def quetzales(centavos_: int) -> Decimal:
    return (Decimal(centavos_) / 100).quantize(Decimal("0.01"))


def centavos(d: Decimal) -> int:
    return int((d * 100).to_integral_value())


Alias = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=40,
                                         pattern=r"^[\w\sáéíóúÁÉÍÓÚñÑ.\-]+$")]


class BeneficiarioNuevo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cuenta: NumeroCuenta
    alias: Alias


class Beneficiario(BaseModel):
    id: int
    cuenta_enmascarada: str
    alias: str
    en_enfriamiento: bool


class OperacionPreparada(BaseModel):
    id_operacion: str
    estado: str = "pendiente_confirmacion"
    cuenta_origen_id: int
    cuenta_destino_enmascarada: str
    monto: Decimal
    concepto: str
    huella: str
    expira_en_seg: int
    requiere_mfa: bool


class Confirmacion(BaseModel):
    """El cliente reenvía lo que el usuario vio y aprobó; cualquier diferencia anula la operación."""
    model_config = ConfigDict(extra="forbid")
    cuenta_origen_id: int = Field(gt=0)
    cuenta_destino: NumeroCuenta
    monto: Annotated[Decimal, Field(gt=0, le=100000, max_digits=9, decimal_places=2)]
    concepto: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=80)]
    huella: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
