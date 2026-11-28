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
