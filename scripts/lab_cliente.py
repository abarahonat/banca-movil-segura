"""Cliente de laboratorio: inicio de sesión OAuth 2.0 Authorization Code + PKCE (S256) contra Keycloak a través del gateway,
tal como lo hace la app móvil con AppAuth, y utilidades HTTP comunes para los scripts de pruebas."""
import base64
import hashlib
import html
import os
import re
import secrets
from urllib.parse import parse_qs, urlencode, urlparse

import requests

BASE = os.environ.get("GATEWAY", "https://localhost:8443")
CA = os.environ.get("LAB_CA", "gateway/certs/ca.crt")
REALM = f"{BASE}/realms/atitlan/protocol/openid-connect"
CLIENTE = "atitlan-movil"
REDIRECCION = "gt.atitlan.movil:/oauth2redirect"
CLAVES = {"ana": "Lab-Ana-2026!", "bruno": "Lab-Bruno-2026!", "carla": "Lab-Carla-2026!"}


def sesion():
    s = requests.Session()
    s.verify = CA
    s.headers["User-Agent"] = "AtitlanMovil/2.0 (lab)"
    return s


def pkce():
    verificador = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    reto = base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest()).rstrip(b"=").decode()
    return verificador, reto


def formulario(s, reto=None, metodo="S256"):
    """Abre /auth y devuelve (respuesta, url del formulario de login o None)."""
    q = {"client_id": CLIENTE, "response_type": "code", "scope": "openid", "redirect_uri": REDIRECCION,
         "state": secrets.token_urlsafe(12)}
    if reto:
        q |= {"code_challenge": reto, "code_challenge_method": metodo}
    r = s.get(f"{REALM}/auth?{urlencode(q)}", allow_redirects=False)
    m = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', r.text)
    return r, (html.unescape(m.group(1)) if m else None)


def enviar_credenciales(s, accion, usuario, clave):
    return s.post(accion, data={"username": usuario, "password": clave, "credentialId": ""}, allow_redirects=False)


def codigo_de(r):
    loc = r.headers.get("Location", "")
    return parse_qs(urlparse(loc).query).get("code", [None])[0] if loc.startswith(REDIRECCION) else None


def canjear(s, codigo, verificador):
    datos = {"grant_type": "authorization_code", "client_id": CLIENTE, "code": codigo, "redirect_uri": REDIRECCION}
    if verificador:
        datos["code_verifier"] = verificador
    return s.post(f"{REALM}/token", data=datos)


def iniciar_sesion(usuario, clave=None):
    s = sesion()
    verificador, reto = pkce()
    _, accion = formulario(s, reto)
    r = enviar_credenciales(s, accion, usuario, clave or CLAVES[usuario])
    codigo = codigo_de(r)
    if not codigo:
        raise RuntimeError(f"inicio de sesión fallido para {usuario}: HTTP {r.status_code}")
    t = canjear(s, codigo, verificador)
    t.raise_for_status()
    return t.json()


def claims(token):
    import json
    cuerpo = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(cuerpo + "=" * (-len(cuerpo) % 4)))


def api(s, metodo, ruta, token=None, **kw):
    h = kw.pop("headers", {})
    if token:
        h["Authorization"] = f"Bearer {token}"
    return s.request(metodo, f"{BASE}{ruta}", headers=h, allow_redirects=False, **kw)
