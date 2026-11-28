"""Regresión del hallazgo de la prueba dinámica de la v1.0: un token sin firma (alg=none) provocaba HTTP 500
cuando la clave se obtenía del JWKS remoto (PyJWKClientError no se trataba como token inválido)."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import ISS, JWKS, _settings, h, token


class _Jwks(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(JWKS.encode())

    def log_message(self, *a):
        pass


@pytest.fixture()
def client_remoto(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), _Jwks)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/certs"
    yield TestClient(create_app(_settings(tmp_path, jwks_url=url, jwks_json=None)), raise_server_exceptions=False)
    srv.shutdown()


def test_token_valido_con_jwks_remoto(client_remoto):
    assert client_remoto.get("/v1/cuentas", headers=h("ana")).status_code == 200


@pytest.mark.parametrize("falso", [
    jwt.encode({"iss": ISS, "aud": "api-banca", "sub": "x", "iat": 1, "exp": 9999999999,
                "preferred_username": "carla"}, None, algorithm="none"),
    token(kid="inexistente"),
    "eyJhbGciOiJSUzI1NiJ9.e30.",
])
def test_token_invalido_devuelve_401_y_no_500(client_remoto, falso):
    r = client_remoto.get("/v1/cuentas", headers={"Authorization": f"Bearer {falso}"})
    assert r.status_code == 401
