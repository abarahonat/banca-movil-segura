"""Validación de tokens de acceso emitidos por Keycloak (OIDC).

- Solo RS256 (lista explícita); la clave pública se obtiene del JWKS del emisor configurado,
  nunca de una cabecera del token (jku/x5u se ignoran).
- Se exigen firma, iss, aud, exp, iat y sub.
"""
import json

import jwt
from jwt import PyJWKClient, PyJWKSet

ALGORITMOS = ["RS256"]


class ValidadorTokens:
    def __init__(self, settings):
        self.s = settings
        self._cliente = PyJWKClient(settings.jwks_url, cache_keys=True, lifespan=300) if settings.jwks_url else None
        self._set = PyJWKSet.from_json(settings.jwks_json) if settings.jwks_json else None

    def _clave(self, token: str):
        if self._set is not None:
            kid = jwt.get_unverified_header(token).get("kid")
            for k in self._set.keys:
                if k.key_id == kid:
                    return k.key
            raise jwt.InvalidTokenError("kid desconocido")
        return self._cliente.get_signing_key_from_jwt(token).key

    def validar(self, token: str) -> dict:
        return jwt.decode(token, self._clave(token), algorithms=ALGORITMOS, audience=self.s.audience,
                          issuer=self.s.issuer, options={"require": ["exp", "iat", "iss", "aud", "sub"]})


def roles(claims: dict) -> set[str]:
    return set(claims.get("realm_access", {}).get("roles", []))


def nivel_autenticacion(claims: dict) -> int:
    """acr de Keycloak (ACR to LoA): 1 = un factor, 2 = MFA."""
    try:
        return int(claims.get("acr", "0"))
    except (TypeError, ValueError):
        return 0
