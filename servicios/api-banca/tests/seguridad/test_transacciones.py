"""Reglas de negocio de transacciones: usuarios legítimos y sesiones comprometidas (OWASP API6:2023).

Una sesión comprometida es un token válido en manos de un tercero (robado del dispositivo, de un proxy o por
malware). Los controles de esta suite se aplican en el backend en cada solicitud, con independencia del WAF o de
la limitación de tasa del borde.
"""
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

from tests.conftest import _settings, eventos, h

CONCEPTO = "pago servicios"


def _clave():
    return uuid.uuid4().hex


def _preparar(client, usuario="ana", acr="1", origen=1, destino="ATL-2002-0001", monto=100, sid=None):
    cab = h(usuario, acr=acr, sid=sid)
    return client.post("/v1/transferencias", headers={**cab, "Idempotency-Key": _clave()},
                       json={"cuenta_origen_id": origen, "cuenta_destino": destino, "monto": monto, "concepto": CONCEPTO})


def _confirmar(client, prep, usuario="ana", acr="1", sid=None, **cambios):
    p = prep.json()
    cuerpo = {"cuenta_origen_id": p["cuenta_origen_id"], "cuenta_destino": cambios.pop("cuenta_destino", None),
              "monto": p["monto"], "concepto": p["concepto"], "huella": p["huella"]} | cambios
    return client.post(f"/v1/transferencias/{p['id_operacion']}/confirmar", headers=h(usuario, acr=acr, sid=sid), json=cuerpo)


def _saldo(client, usuario, cid):
    return client.get(f"/v1/cuentas/{cid}", headers=h(usuario)).json()["saldo"]


# ---------------- Usuario legítimo ----------------
def test_usuario_legitimo_flujo_completo(client):
    """ana prepara Q250 a su beneficiario bruno, ve el resumen enmascarado y confirma: 201 y saldos exactos."""
    p = _preparar(client, monto=250)
    assert p.status_code == 202 and p.json()["cuenta_destino_enmascarada"] == "ATL-****-0001" and not p.json()["requiere_mfa"]
    r = _confirmar(client, p, cuenta_destino="ATL-2002-0001")
    assert r.status_code == 201 and r.json()["estado"] == "completada"
    assert _saldo(client, "ana", 1) == "12250.00" and _saldo(client, "bruno", 3) == "9550.00"


def test_transferencia_entre_cuentas_propias_no_requiere_beneficiario(client):
    p = _preparar(client, origen=1, destino="ATL-1001-0002", monto=500)
    assert _confirmar(client, p, cuenta_destino="ATL-1001-0002").status_code == 201


def test_usuario_legitimo_con_mfa_monto_alto(client):
    p = _preparar(client, acr="2", origen=2, monto=6000)
    assert p.json()["requiere_mfa"] is True
    assert _confirmar(client, p, acr="2", cuenta_destino="ATL-2002-0001").status_code == 201


# ---------------- Sesión comprometida ----------------
def test_destino_no_registrado_rechazado(client, cfg):
    """Con la sesión de ana, un atacante intenta enviar fondos a la cuenta de carla (no registrada)."""
    r = _preparar(client, destino="ATL-3003-0001")
    assert r.status_code == 422 and "beneficiario" in r.json()["detail"]
    assert any(e["evento"] == "destino_no_registrado" for e in eventos(cfg))


def test_registro_de_beneficiario_exige_mfa(client):
    cuerpo = {"cuenta": "ATL-3003-0001", "alias": "Carla Mendez"}
    r = client.post("/v1/beneficiarios", headers=h("ana", acr="1"), json=cuerpo)
    assert r.status_code == 403 and 'acr_values="2"' in r.headers["www-authenticate"]
    r = client.post("/v1/beneficiarios", headers=h("ana", acr="2"), json=cuerpo)
    assert r.status_code == 201 and r.json()["en_enfriamiento"] is True


def test_beneficiario_nuevo_en_enfriamiento(client):
    client.post("/v1/beneficiarios", headers=h("ana", acr="2"), json={"cuenta": "ATL-3003-0001", "alias": "Carla Mendez"})
    assert _preparar(client, destino="ATL-3003-0001", monto=1000.01).status_code == 422
    p = _preparar(client, destino="ATL-3003-0001", monto=1000)
    assert _confirmar(client, p, cuenta_destino="ATL-3003-0001").status_code == 201


@pytest.mark.parametrize("cuenta", ["ATL-1001-0002", "ATL-9999-9999", "ATL-2002-0001"])
def test_beneficiario_invalido_o_repetido(client, cuenta):
    r = client.post("/v1/beneficiarios", headers=h("ana", acr="2"), json={"cuenta": cuenta, "alias": "Prueba"})
    assert r.status_code in (409, 422)


def test_limite_por_operacion(client):
    assert _preparar(client, acr="2", origen=2, monto=10000.01).status_code == 422
    assert _preparar(client, acr="2", origen=2, monto=10000).status_code == 202


def test_sin_mfa_al_confirmar_monto_alto(client, cfg):
    p = _preparar(client, origen=2, monto=6000)
    r = _confirmar(client, p, cuenta_destino="ATL-2002-0001")
    assert r.status_code == 403 and _saldo(client, "ana", 2) == "48000.00"
    assert any(e["evento"] == "transferencia_sin_mfa" for e in eventos(cfg))


@pytest.mark.parametrize("cambio", [
    {"monto": "9999.00"}, {"cuenta_destino": "ATL-3003-0001"}, {"concepto": "otro concepto"},
    {"cuenta_origen_id": 2}, {"huella": "0" * 64},
])
def test_operacion_alterada_despues_de_autorizar_se_anula(client, cfg, cambio):
    """Un intermediario modifica la confirmación: 409, la operación queda anulada y no se debita nada."""
    p = _preparar(client, monto=300)
    r = _confirmar(client, p, **({"cuenta_destino": "ATL-2002-0001"} | cambio))
    assert r.status_code == 409 and "modificada" in r.json()["detail"]
    assert _confirmar(client, p, cuenta_destino="ATL-2002-0001").status_code == 409     # anulada: ya no se puede confirmar
    assert _saldo(client, "ana", 1) == "12500.00"
    assert any(e["evento"] == "transferencia_alterada" for e in eventos(cfg))


def test_reenvio_de_confirmacion(client):
    p = _preparar(client, monto=100)
    assert _confirmar(client, p, cuenta_destino="ATL-2002-0001").status_code == 201
    assert _confirmar(client, p, cuenta_destino="ATL-2002-0001").status_code == 409
    assert _saldo(client, "ana", 1) == "12400.00"


def test_confirmacion_desde_otra_sesion(client):
    p = _preparar(client, monto=100, sid="sesion-legitima")
    r = _confirmar(client, p, sid="sesion-del-atacante", cuenta_destino="ATL-2002-0001")
    assert r.status_code == 403


def test_operacion_de_otro_cliente(client):
    """bruno intenta confirmar la operación preparada por ana (BOLA sobre operaciones): 404."""
    p = _preparar(client, monto=100)
    assert _confirmar(client, p, usuario="bruno", cuenta_destino="ATL-2002-0001").status_code == 404


def test_operacion_expirada(tmp_path):
    """Con vigencia de confirmación nula, cualquier confirmación posterior llega tarde: 410 y sin débito."""
    with TestClient(create_app(_settings(tmp_path, vigencia_confirmacion_seg=0))) as c:
        p = _preparar(c, monto=100)
        time.sleep(0.01)
        assert _confirmar(c, p, cuenta_destino="ATL-2002-0001").status_code == 410
        assert _saldo(c, "ana", 1) == "12500.00"
