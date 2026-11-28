"""Configuración desde el entorno. La API no guarda secretos: valida tokens con la clave pública del IdP."""
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    issuer: str
    audience: str
    jwks_url: str | None
    jwks_json: str | None          # solo pruebas: JWKS estático
    db_path: str
    eventos_path: str
    limite_mfa: float               # transferencias mayores exigen autenticación reforzada (acr)
    limite_diario: float
    limite_operacion: float         # monto máximo por transferencia
    limite_enfriamiento: float      # monto máximo hacia un beneficiario recién registrado
    espera_beneficiario_seg: int    # periodo de enfriamiento de un beneficiario nuevo
    vigencia_confirmacion_seg: int  # tiempo para confirmar una operación preparada
    max_pagina: int
    umbral_denegaciones: int        # protección en ejecución: denegaciones por usuario
    ventana_seg: int
    bloqueo_seg: int


def cargar() -> Settings:
    issuer = os.environ.get("OIDC_ISSUER")
    if not issuer:
        raise RuntimeError("OIDC_ISSUER no configurado")
    return Settings(
        issuer=issuer,
        audience=os.environ.get("OIDC_AUDIENCE", "api-banca"),
        jwks_url=os.environ.get("OIDC_JWKS_URL"),
        jwks_json=None,
        db_path=os.environ.get("DB_PATH", str(Path(__file__).resolve().parent.parent / "data" / "banca.db")),
        eventos_path=os.environ.get("EVENTOS_PATH", str(Path(__file__).resolve().parent.parent / "data" / "eventos-api.jsonl")),
        limite_mfa=float(os.environ.get("LIMITE_MFA", "5000")),
        limite_diario=float(os.environ.get("LIMITE_DIARIO", "20000")),
        limite_operacion=float(os.environ.get("LIMITE_OPERACION", "10000")),
        limite_enfriamiento=float(os.environ.get("LIMITE_ENFRIAMIENTO", "1000")),
        espera_beneficiario_seg=int(os.environ.get("ESPERA_BENEFICIARIO_SEG", "3600")),
        vigencia_confirmacion_seg=int(os.environ.get("VIGENCIA_CONFIRMACION_SEG", "120")),
        max_pagina=int(os.environ.get("MAX_PAGINA", "50")),
        umbral_denegaciones=int(os.environ.get("UMBRAL_DENEGACIONES", "5")),
        ventana_seg=int(os.environ.get("VENTANA_SEG", "60")),
        bloqueo_seg=int(os.environ.get("BLOQUEO_SEG", "900")),
    )
