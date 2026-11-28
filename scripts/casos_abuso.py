"""Casos de abuso y pruebas de caja gris contra el laboratorio desplegado (gateway → API/Keycloak).

Cada caso registra la respuesta observada y si el ataque quedó bloqueado. En la variante segura todos los
casos deben bloquearse; si alguno prospera, la compuerta de seguridad falla (código de salida 1).
Uso: python scripts/casos_abuso.py --variante segura|base --salida evidencias/casos_abuso.json
"""
import argparse
import json
import secrets
import time

import jwt

import lab_cliente as lc

resultados = []


def caso(cid, nombre, owasp, bloqueado, detalle):
    resultados.append({"id": cid, "caso": nombre, "referencia": owasp, "bloqueado": bool(bloqueado), "detalle": detalle})
    print(f"{cid:6} {'BLOQUEADO' if bloqueado else 'EXPLOTADO':9}  {nombre} — {detalle}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variante", required=True)
    ap.add_argument("--salida", required=True)
    a = ap.parse_args()
    s = lc.sesion()
    print(f"== Casos de abuso · variante {a.variante} · {lc.BASE}\n")

    # ---- Línea base: inicio de sesión legítimo con PKCE ----
    tok = lc.iniciar_sesion("ana")
    c = lc.claims(tok["access_token"])
    print(f"Login PKCE de ana: iss={c['iss']} aud={c['aud']} azp={c['azp']} acr={c.get('acr')} exp-iat={c['exp'] - c['iat']}s")
    ana = tok["access_token"]
    r = lc.api(s, "GET", "/v1/cuentas", ana)
    print(f"GET /v1/cuentas (ana) → {r.status_code} {[x['numero_enmascarado'] for x in r.json()]}\n")

    # ---- CA-05 PKCE y flujos OAuth ----
    s2 = lc.sesion()
    r, accion = lc.formulario(s2, reto=None)
    loc = r.headers.get("Location", "")
    caso("CA-05a", "Autorización sin code_challenge (PKCE)", "RFC 7636 / RFC 9700",
         accion is None, f"HTTP {r.status_code} {'error=' + loc.split('error=')[1].split('&')[0] if 'error=' in loc else 'formulario de login entregado' if accion else ''}")
    s3 = lc.sesion()
    verificador, reto = lc.pkce()
    _, accion = lc.formulario(s3, reto)
    codigo = lc.codigo_de(lc.enviar_credenciales(s3, accion, "ana", lc.CLAVES["ana"]))
    t = lc.canjear(s3, codigo, None)
    caso("CA-05b", "Canje del código sin code_verifier (código interceptado)", "RFC 7636 §4.6",
         t.status_code != 200, f"HTTP {t.status_code} {t.json().get('error_description', t.json().get('error', ''))[:60] if t.headers.get('content-type','').startswith('application/json') else ''}")
    t = s.post(f"{lc.REALM}/token", data={"grant_type": "password", "client_id": lc.CLIENTE, "username": "ana",
                                         "password": lc.CLAVES["ana"]})
    caso("CA-05c", "Flujo de contraseña directo (ROPC) desde un cliente no confiable", "RFC 9700 §2.4",
         t.status_code != 200, f"HTTP {t.status_code} {t.text[:70]!r}")

    # ---- CA-02 Bypass de MFA en transferencias de monto alto ----
    r = lc.api(s, "POST", "/v1/transferencias", ana, headers={"Idempotency-Key": secrets.token_hex(12)},
               json={"cuenta_origen_id": 2, "cuenta_destino": "ATL-2002-0001", "monto": 6000, "concepto": "pago proveedor"})
    caso("CA-02", "Transferencia de Q6,000 con token de un solo factor (acr=1)", "OWASP API6:2023 / MASVS-AUTH-3",
         r.status_code != 201, f"HTTP {r.status_code} {r.headers.get('WWW-Authenticate', '')[:70]}")

    # ---- CA-06 BFLA ----
    r = lc.api(s, "GET", "/v1/admin/clientes", ana)
    caso("CA-06", "Cliente invoca función administrativa /v1/admin/clientes", "OWASP API5:2023",
         r.status_code != 200, f"HTTP {r.status_code}")

    # ---- CA-07 Falsificación de token ----
    falso = jwt.encode({**c, "preferred_username": "carla", "realm_access": {"roles": ["operador"]}}, None, algorithm="none")
    r = lc.api(s, "GET", "/v1/admin/clientes", falso)
    caso("CA-07", "Token sin firma (alg=none) con rol operador", "OWASP API2:2023",
         r.status_code != 200, f"HTTP {r.status_code}")

    # ---- CA-04 Exfiltración masiva por paginación ----
    r = lc.api(s, "GET", "/v1/cuentas/3/movimientos?pagina=1&tamano=100000", ana)
    n = len(r.json()) if r.status_code == 200 and isinstance(r.json(), list) else 0
    caso("CA-04", "Exfiltración por paginación (tamano=100000) sobre cuenta ajena", "OWASP API4:2023",
         r.status_code != 200, f"HTTP {r.status_code}, {n} movimientos devueltos")

    # ---- CA-03 BOLA / enumeración de cuentas ----
    expuestas = []
    for cid in range(3, 9):
        r = lc.api(s, "GET", f"/v1/cuentas/{cid}", ana)
        if r.status_code == 200:
            expuestas.append(r.json().get("numero", r.json().get("numero_enmascarado")))
    caso("CA-03", "Enumeración de cuentas ajenas por ID (3..8) con token de ana", "OWASP API1:2023",
         not expuestas, f"{len(expuestas)} cuentas ajenas expuestas {expuestas}")
    r = lc.api(s, "GET", "/v1/cuentas/1", ana)
    caso("CA-08", "Acceso tras la enumeración (protección en ejecución)", "OWASP API4:2023 / RASP",
         r.status_code == 429, f"HTTP {r.status_code} {r.text[:60]!r}")

    # ---- CA-01 Fuerza bruta contra el inicio de sesión ----
    sb = lc.sesion()
    _, accion = lc.formulario(sb, lc.pkce()[1])
    for i in range(8):
        rr = lc.enviar_credenciales(sb, accion, "bruno", f"Intento-{i}-Incorrecto")
        m = __import__("re").search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', rr.text)
        accion = __import__("html").unescape(m.group(1)) if m else accion
    try:
        lc.iniciar_sesion("bruno")
        exito = True
    except RuntimeError:
        exito = False
    caso("CA-01", "Fuerza bruta: 8 contraseñas erróneas y luego la correcta para bruno", "MITRE T1110 / ASVS 6.3",
         not exito, "la contraseña correcta fue rechazada: cuenta bloqueada temporalmente" if not exito else "acceso concedido tras 8 fallos")
    codigos = []
    for _ in range(40):
        codigos.append(sb.post(accion, data={"username": "bruno", "password": "x"}, allow_redirects=False).status_code)
    caso("CA-01b", "Ráfaga de 40 POST al formulario de login", "Limitación de tasa del gateway",
         codigos.count(429) > 0, f"{codigos.count(429)} respuestas 429 de 40")

    bloqueados = sum(x["bloqueado"] for x in resultados)
    print(f"\nResumen: {bloqueados}/{len(resultados)} casos bloqueados")
    json.dump({"variante": a.variante, "fecha": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "casos": resultados},
              open(a.salida, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    if a.variante == "segura" and bloqueados < len(resultados):
        print("Compuerta de seguridad: BLOQUEADO (existen casos de abuso explotables)")
        raise SystemExit(1)
    print("Compuerta de seguridad:", "APROBADO" if bloqueados == len(resultados) else "BLOQUEADO (línea base v1.0, esperado)")
    raise SystemExit(0 if bloqueados == len(resultados) else 1)


if __name__ == "__main__":
    main()
