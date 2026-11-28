import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.correlacion import correlacionar  # noqa: E402

REGLAS = yaml.safe_load((Path(__file__).resolve().parent.parent / "reglas" / "correlacion.yaml").read_text())["reglas"]


def _t(s):
    return f"2026-11-28T10:00:{s:02d}Z"


def test_fuerza_bruta_keycloak():
    kc = [{"time": _t(i), "type": "LOGIN_ERROR", "details": {"username": "ana"}} for i in range(5)]
    a = correlacionar({"keycloak": kc}, REGLAS)
    assert [x["regla"] for x in a] == ["R-01"] and a[0]["agrupado_por"] == {"details.username": "ana"}


def test_fuera_de_ventana_no_alerta():
    kc = [{"time": f"2026-11-28T10:0{i}:00Z", "type": "LOGIN_ERROR", "details": {"username": "ana"}} for i in range(5)]
    assert correlacionar({"keycloak": kc}, REGLAS) == []


def test_enumeracion_y_exfiltracion():
    api = [{"ts": _t(i), "evento": "autorizacion_denegada", "motivo": "cuenta_ajena", "usuario": "ana"} for i in range(3)]
    gw = [{"ts": _t(9), "uri": "/v1/cuentas/1/movimientos?tamano=100000", "status": 422, "remote_addr": "10.0.0.9"}]
    ids = sorted(x["regla"] for x in correlacionar({"api": api, "gateway": gw}, REGLAS))
    assert ids == ["R-02", "R-04"]


def test_rafaga_continua_genera_una_sola_alerta():
    gw = [{"ts": f"2026-11-28T10:00:{i:02d}Z", "status": 403, "remote_addr": "10.0.0.9", "uri": "/v1/x"} for i in range(40)]
    a = correlacionar({"gateway": gw}, REGLAS)
    assert len(a) == 1 and a[0]["regla"] == "R-03" and a[0]["eventos"] == 40
