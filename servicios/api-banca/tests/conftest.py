import json
import sys
import time
import uuid
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

ISS = "https://idp.atitlan.lab/realms/atitlan"
CLAVE = rsa.generate_private_key(public_exponent=65537, key_size=2048)      # efímera, solo pruebas
OTRA_CLAVE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(CLAVE.public_key()))
_jwk.update({"kid": "lab-1", "use": "sig", "alg": "RS256"})
JWKS = json.dumps({"keys": [_jwk]})
ROLES = {"ana": ["cliente"], "bruno": ["cliente"], "carla": ["cliente", "operador"]}


def token(usuario="ana", acr="1", clave=CLAVE, alg="RS256", kid="lab-1", **cambios):
    ahora = int(time.time())
    claims = {"iss": ISS, "aud": "api-banca", "sub": str(uuid.uuid5(uuid.NAMESPACE_DNS, usuario)), "iat": ahora,
              "exp": ahora + 300, "preferred_username": usuario, "acr": acr, "realm_access": {"roles": ROLES.get(usuario, [])}}
    claims.update(cambios)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, clave, algorithm=alg, headers={"kid": kid})


def h(usuario="ana", **kw):
    return {"Authorization": f"Bearer {token(usuario, **kw)}"}


def _settings(tmp_path, **cambios):
    base = dict(issuer=ISS, audience="api-banca", jwks_url=None, jwks_json=JWKS, db_path=str(tmp_path / "b.db"),
                eventos_path=str(tmp_path / "eventos.jsonl"), limite_mfa=5000.0, limite_diario=20000.0, max_pagina=50,
                umbral_denegaciones=5, ventana_seg=60, bloqueo_seg=900, limite_operacion=10000.0,
                limite_enfriamiento=1000.0, espera_beneficiario_seg=3600, vigencia_confirmacion_seg=120)
    base.update(cambios)
    return Settings(**base)


@pytest.fixture()
def cfg(tmp_path):
    return _settings(tmp_path)


@pytest.fixture()
def client(cfg):
    return TestClient(create_app(cfg))


@pytest.fixture()
def client_vulnerable(tmp_path):
    from lab_vulnerable.router_vulnerable import router
    from lab_vulnerable.transferencia_directa import router as transferencia_directa
    (tmp_path / "v").mkdir()
    return TestClient(create_app(_settings(tmp_path / "v"), (router, transferencia_directa)))


def eventos(cfg):
    p = Path(cfg.eventos_path)
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []
