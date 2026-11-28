"""Reproducción de H-01, H-02 y H-03 en la variante vulnerable aislada y retest en la versión corregida."""
from tests.conftest import h


def test_h01_bola_vulnerable(client_vulnerable):
    r = client_vulnerable.get("/v1/cuentas/3", headers=h("ana"))
    assert r.status_code == 200 and r.json()["numero"] == "ATL-2002-0001" and r.json()["cliente_id"] == 2


def test_h01_retest(client):
    assert client.get("/v1/cuentas/3", headers=h("ana")).status_code == 404


def test_h02_exfiltracion_vulnerable(client_vulnerable):
    r = client_vulnerable.get("/v1/cuentas/3/movimientos?tamano=100000", headers=h("ana"))
    assert r.status_code == 200 and len(r.json()) == 30           # todo el historial ajeno en una solicitud


def test_h02_retest(client):
    assert client.get("/v1/cuentas/1/movimientos?tamano=100000", headers=h("ana")).status_code == 422


def test_h03_bfla_vulnerable(client_vulnerable):
    r = client_vulnerable.get("/v1/admin/clientes", headers=h("ana"))
    assert r.status_code == 200 and len(r.json()) == 3


def test_h03_retest(client):
    assert client.get("/v1/admin/clientes", headers=h("ana")).status_code == 403


def test_h04_transferencia_directa_a_tercero_no_registrado_vulnerable(client_vulnerable):
    """v1.0: con una sesión comprometida se transfieren Q15,000 a una cuenta cualquiera, sin registro ni confirmación."""
    r = client_vulnerable.post("/v1/transferencias", headers={**h("ana", acr="2"), "Idempotency-Key": "h04-reproduccion-0001"},
                               json={"cuenta_origen_id": 2, "cuenta_destino": "ATL-3003-0001", "monto": 15000, "concepto": "pago"})
    assert r.status_code == 201


def test_h04_retest(client):
    r = client.post("/v1/transferencias", headers={**h("ana", acr="2"), "Idempotency-Key": "h04-reproduccion-0001"},
                    json={"cuenta_origen_id": 2, "cuenta_destino": "ATL-3003-0001", "monto": 15000, "concepto": "pago"})
    assert r.status_code == 422
