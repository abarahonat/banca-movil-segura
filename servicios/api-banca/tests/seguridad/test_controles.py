"""Pruebas de controles de la API (versión segura).

Datos iniciales: ana (cliente 1) cuentas 1 y 2; bruno (cliente 2) cuenta 3; carla (cliente 3, operadora) cuenta 4.
"""
import uuid

import jwt
import pytest

from tests.conftest import CLAVE, OTRA_CLAVE, eventos, h, token


def _clave():
    return uuid.uuid4().hex + "abcd"


# ---------- Acceso legítimo ----------
def test_cuentas_propias(client):
    """Entrada: ana GET /v1/cuentas. Esperado: 200 con sus 2 cuentas y número enmascarado."""
    r = client.get("/v1/cuentas", headers=h("ana"))
    assert r.status_code == 200 and [c["id"] for c in r.json()] == [1, 2]
    assert r.json()[0]["numero_enmascarado"] == "ATL-****-0001" and "cliente_id" not in r.json()[0]


# ---------- BOLA / IDOR (API1:2023) ----------
@pytest.mark.parametrize("ruta", ["/v1/cuentas/3", "/v1/cuentas/3/movimientos", "/v1/cuentas/4"])
def test_bola_cuenta_ajena(client, ruta):
    """Entrada: ana solicita cuentas de bruno (3) y carla (4). Esperado: 404 idéntico a cuenta inexistente."""
    r = client.get(ruta, headers=h("ana"))
    assert r.status_code == 404 and r.json() == client.get("/v1/cuentas/999", headers=h("ana")).json()


def test_bola_transferencia_desde_cuenta_ajena(client):
    """Entrada: ana intenta debitar la cuenta 3 (bruno). Esperado: 404 y saldo de bruno intacto."""
    r = client.post("/v1/transferencias", headers={**h("ana"), "Idempotency-Key": _clave()},
                    json={"cuenta_origen_id": 3, "cuenta_destino": "ATL-1001-0001", "monto": 100, "concepto": "prueba"})
    assert r.status_code == 404
    assert client.get("/v1/cuentas", headers=h("bruno")).json()[0]["saldo"] == "9300.00"


# ---------- Exfiltración por paginación (API4:2023) ----------
@pytest.mark.parametrize("tamano", [0, 51, 1000, 100000])
def test_paginacion_acotada(client, tamano):
    """Entrada: tamano fuera de 1..50. Esperado: 422 sin datos."""
    r = client.get(f"/v1/cuentas/1/movimientos?tamano={tamano}", headers=h("ana"))
    assert r.status_code == 422 and "elementos" not in r.text


def test_paginacion_legitima(client):
    r = client.get("/v1/cuentas/1/movimientos?pagina=2&tamano=10", headers=h("ana")).json()
    assert r["total"] == 30 and len(r["elementos"]) == 10 and r["pagina"] == 2


# ---------- Autenticación (tokens) ----------
@pytest.mark.parametrize("caso, cabecera", [
    ("sin_token", None),
    ("esquema_basic", "Basic YW5hOng="),
    ("malformado", "Bearer abc.def.ghi"),
    ("otra_clave", "Bearer " + token(clave=OTRA_CLAVE)),
    ("alg_none", "Bearer " + jwt.encode({"iss": "https://idp.atitlan.lab/realms/atitlan", "aud": "api-banca", "sub": "x",
                                          "iat": 1, "exp": 9999999999, "preferred_username": "carla",
                                          "realm_access": {"roles": ["operador"]}}, None, algorithm="none")),
    ("hs256_con_otro_secreto", "Bearer " + token(clave="secreto-compartido-de-32-caracteres!!", alg="HS256")),
    ("kid_desconocido", "Bearer " + token(kid="atacante")),
    ("expirado", "Bearer " + token(exp=1)),
    ("audiencia_incorrecta", "Bearer " + token(aud="account")),
    ("emisor_incorrecto", "Bearer " + token(iss="https://idp.atacante.example/realms/x")),
    ("sin_exp", "Bearer " + token(exp=None)),
])
def test_autenticacion_invalida(client, caso, cabecera):
    """Esperado: 401 con WWW-Authenticate: Bearer y sin datos."""
    r = client.get("/v1/cuentas", headers={"Authorization": cabecera} if cabecera else {})
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer", caso


# ---------- Validación de entradas ----------
@pytest.mark.parametrize("cuerpo, campo", [
    ({"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": 10, "concepto": "pago", "cliente_id": 2}, "cliente_id"),
    ({"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": -10, "concepto": "pago"}, "monto"),
    ({"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": "10.001", "concepto": "pago"}, "monto"),
    ({"cuenta_origen_id": 1, "cuenta_destino": "2002' OR '1'='1", "monto": 10, "concepto": "pago"}, "cuenta_destino"),
    ({"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": 10, "concepto": "<script>x</script>"}, "concepto"),
])
def test_entrada_inesperada(client, cuerpo, campo):
    r = client.post("/v1/transferencias", headers={**h("ana"), "Idempotency-Key": _clave()}, json=cuerpo)
    assert r.status_code == 422 and any(campo in map(str, e["loc"]) for e in r.json()["detail"])


def test_error_de_validacion_no_refleja_la_entrada(client):
    carga = "ATL-1' OR '1'='1"
    r = client.post("/v1/transferencias", headers={**h("ana"), "Idempotency-Key": _clave()},
                    json={"cuenta_origen_id": 1, "cuenta_destino": carga, "monto": 10, "concepto": "pago"})
    assert r.status_code == 422 and carga not in r.text and "input" not in r.json()["detail"][0]


def test_sin_clave_idempotencia(client):
    r = client.post("/v1/transferencias", headers=h("ana"),
                    json={"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": 10, "concepto": "pago"})
    assert r.status_code == 422


# ---------- Reglas de negocio de transferencias ----------
def _transferir(client, usuario="ana", monto=100, acr="1", clave=None, origen=1, destino="ATL-2002-0001"):
    """Flujo completo de la app: preparar (202) y confirmar (201) con los mismos datos y la huella recibida."""
    cuerpo = {"cuenta_origen_id": origen, "cuenta_destino": destino, "monto": monto, "concepto": "pago servicios"}
    cab = h(usuario, acr=acr)
    r = client.post("/v1/transferencias", headers={**cab, "Idempotency-Key": clave or _clave()}, json=cuerpo)
    if r.status_code != 202:
        return r
    return client.post(f"/v1/transferencias/{r.json()['id_operacion']}/confirmar", headers=cab,
                       json={**cuerpo, "huella": r.json()["huella"]})


def test_transferencia_legitima_y_saldos(client):
    assert _transferir(client, monto=250.50).status_code == 201
    assert client.get("/v1/cuentas/1", headers=h("ana")).json()["saldo"] == "12249.50"
    assert client.get("/v1/cuentas/3", headers=h("bruno")).json()["saldo"] == "9550.50"


def test_monto_alto_sin_mfa_rechazado(client):
    """Caso de abuso: bypass de MFA con un token de un factor. Esperado: 403 con acr_values=2; con acr=2 se permite."""
    r = _transferir(client, monto=6000, acr="1", origen=2)
    assert r.status_code == 403 and 'acr_values="2"' in r.headers["www-authenticate"]
    assert _transferir(client, monto=6000, acr="2", origen=2).status_code == 201


def test_idempotencia_no_duplica_debito(client):
    """Un reintento con la misma Idempotency-Key devuelve la misma operación y no vuelve a debitar."""
    clave = _clave()
    assert _transferir(client, monto=100, clave=clave).status_code == 201
    assert _transferir(client, monto=100, clave=clave).status_code == 409     # ya confirmada: no se ejecuta de nuevo
    assert client.get("/v1/cuentas/1", headers=h("ana")).json()["saldo"] == "12400.00"


def test_saldo_insuficiente_y_destino_invalido(client):
    assert _transferir(client, usuario="bruno", origen=3, monto=9300.01, acr="2", destino="ATL-1001-0001").status_code == 409
    assert _transferir(client, destino="ATL-9999-9999").status_code == 422
    assert _transferir(client, destino="ATL-1001-0001").status_code == 422   # misma cuenta


def test_limite_diario(client):
    for _ in range(4):
        assert _transferir(client, origen=2, monto=4999, acr="2").status_code == 201
    assert _transferir(client, origen=2, monto=4999, acr="2").status_code == 422


# ---------- Función por rol (BFLA, API5:2023) ----------
def test_admin_requiere_operador(client):
    assert client.get("/v1/admin/clientes", headers=h("ana")).status_code == 403
    assert len(client.get("/v1/admin/clientes", headers=h("carla")).json()) == 3


# ---------- Protección en tiempo de ejecución ----------
def test_enumeracion_bloquea_al_usuario(client, cfg):
    """Caso de abuso: enumeración de cuentas. Esperado: tras 5 denegaciones en 60 s, 429 incluso en recursos propios."""
    for cid in (3, 4, 5, 6, 7):
        assert client.get(f"/v1/cuentas/{cid}", headers=h("ana")).status_code == 404
    assert client.get("/v1/cuentas/1", headers=h("ana")).status_code == 429
    assert client.get("/v1/cuentas", headers=h("bruno")).status_code == 200      # otros usuarios no se afectan
    assert any(e["evento"] == "bloqueo_por_comportamiento" and e["usuario"] == "ana" for e in eventos(cfg))


def test_eventos_sin_tokens(client, cfg):
    client.get("/v1/cuentas/3", headers=h("ana"))
    client.get("/v1/cuentas", headers={"Authorization": "Bearer abc.def.ghi"})
    texto = open(cfg.eventos_path, encoding="utf-8").read()
    assert "autorizacion_denegada" in texto and "token_invalido" in texto and "eyJ" not in texto


def test_cabeceras(client):
    r = client.get("/salud")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_todos_los_endpoints_de_negocio_exigen_token(client):
    """R-20 (riesgo evitado): no existe ninguna ruta /v1 que responda sin autenticación."""
    rutas = {p: ops for p, ops in client.app.openapi()["paths"].items() if p.startswith("/v1/")}
    assert sum(len(ops) for ops in rutas.values()) >= 8
    for p, ops in rutas.items():
        ruta = p.replace("{cuenta_id}", "1").replace("{op_id}", "00000000-0000-0000-0000-000000000000")
        for m in ops:
            assert client.request(m.upper(), ruta).status_code == 401, (m, ruta)
