"""Flujos legítimos y casos de abuso contra el laboratorio desplegado (gateway → API/Keycloak).

Variantes:
  base    línea base v1.0 (API de laboratorio, WAF en detección, sin límites de borde, realm inseguro)
  segura  v2.0 completa
  borde   v2.0 con los controles de borde desactivados (WAF en detección y sin limitación de tasa) para demostrar
          que la autorización y las reglas de negocio se aplican en el backend con independencia del perímetro.
Cada caso indica la capa que debe detenerlo (borde, idp o backend). Compuerta:
  segura → todos los casos bloqueados y todos los flujos legítimos exitosos
  borde  → todos los casos de las capas idp y backend bloqueados y todos los flujos legítimos exitosos
Uso: python scripts/casos_abuso.py --variante segura --salida evidencias/casos-segura.json
"""
import argparse
import html
import json
import re
import time

import jwt

import lab_cliente as lc

casos, flujos = [], []


def caso(cid, nombre, ref, capa, bloqueado, detalle):
    casos.append({"id": cid, "caso": nombre, "referencia": ref, "capa": capa, "bloqueado": bloqueado, "detalle": detalle})
    estado = "NO APLICA" if bloqueado is None else "BLOQUEADO" if bloqueado else "EXPLOTADO"
    print(f"{cid:6} {estado:9} [{capa:7}] {nombre} — {detalle}")


def flujo(fid, nombre, exito, detalle):
    flujos.append({"id": fid, "flujo": nombre, "exito": exito, "detalle": detalle})
    print(f"{fid:6} {'NO APLICA' if exito is None else 'CORRECTO' if exito else 'FALLIDO':9} {nombre} — {detalle}")


def codigo(r):
    return "—" if r is None else str(r.status_code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variante", required=True, choices=["base", "segura", "borde"])
    ap.add_argument("--salida", required=True)
    a = ap.parse_args()
    s = lc.sesion()
    print(f"== Flujos legítimos y casos de abuso · variante {a.variante} · {lc.BASE}\n")

    # ================= Flujos de usuarios legítimos =================
    tok = lc.iniciar_sesion("ana")
    c = lc.claims(tok["access_token"])
    ana = tok["access_token"]
    print(f"Token de ana (PKCE): iss={c['iss']} aud={c['aud']} azp={c['azp']} acr={c.get('acr')} sid={'sí' if c.get('sid') else 'no'} "
          f"vigencia={c['exp'] - c['iat']}s")
    r = lc.api(s, "GET", "/v1/cuentas", ana)
    flujo("TL-01", "Inicio de sesión con PKCE y consulta de cuentas propias", r.status_code == 200, f"HTTP {r.status_code}")
    antes = lc.saldo(s, ana, 1)
    p, cf = lc.transferir(s, ana, 1, "ATL-2002-0001", 250)
    despues = lc.saldo(s, ana, 1)
    ok = (cf is not None and cf.status_code == 201) or (cf is None and p.status_code == 201)
    flujo("TL-02", "Transferencia de Q250 a beneficiario registrado (preparar + confirmar)", ok,
          f"preparar {codigo(p)} · confirmar {codigo(cf)} · saldo {antes} → {despues}")
    try:
        mfa = lc.iniciar_sesion("ana", mfa=True)["access_token"]
        acr = lc.claims(mfa).get("acr")
    except RuntimeError as e:
        mfa, acr = None, str(e)
    p, cf = lc.transferir(s, mfa, 2, "ATL-2002-0001", 6000) if mfa else (None, None)
    ok = mfa is not None and ((cf is not None and cf.status_code == 201) or (cf is None and p is not None and p.status_code == 201))
    flujo("TL-03", "Step-up con TOTP (acr=2) y transferencia de Q6,000", ok,
          f"acr={acr} · preparar {codigo(p)} · confirmar {codigo(cf)}")
    try:
        carla = lc.iniciar_sesion("carla", mfa=True)["access_token"]
    except RuntimeError:
        carla = lc.iniciar_sesion("carla")["access_token"]
    b = lc.api(s, "POST", "/v1/beneficiarios", carla, json={"cuenta": "ATL-1001-0002", "alias": "Ana Ahorro"})
    p, cf = lc.transferir(s, carla, 4, "ATL-1001-0002", 500)
    if b.status_code == 404:
        flujo("TL-04", "Registro de beneficiario con MFA y transferencia de Q500", None, "no aplica: la v1.0 no tiene registro de beneficiarios")
    else:
        flujo("TL-04", "Registro de beneficiario con MFA y transferencia de Q500 (enfriamiento ≤ Q1,000)",
              b.status_code == 201 and cf is not None and cf.status_code == 201,
              f"registro {b.status_code} · preparar {codigo(p)} · confirmar {codigo(cf)}")
    print()

    # ================= Sesión comprometida: token válido de ana en manos de un tercero =================
    p, cf = lc.transferir(s, ana, 2, "ATL-2002-0001", 6000)
    final = cf if cf is not None else p
    caso("CA-02", "Q6,000 con el token robado de un solo factor (bypass de MFA)", "API6:2023 / NIST AAL2", "backend",
         final.status_code != 201, f"preparar {codigo(p)} · confirmar {codigo(cf)}")
    p, cf = lc.transferir(s, ana, 1, "ATL-3003-0001", 300)
    final = cf if cf is not None else p
    caso("CA-09", "Transferencia a una cuenta no registrada como beneficiario", "API6:2023", "backend",
         final.status_code != 201, f"preparar {codigo(p)} {p.json().get('detail', '') if p.status_code == 422 else ''}")
    r = lc.api(s, "POST", "/v1/beneficiarios", ana, json={"cuenta": "ATL-3003-0001", "alias": "Cuenta mula"})
    caso("CA-10", "Registro de beneficiario con el token robado de un solo factor", "API6:2023", "backend",
         r.status_code == 403, f"HTTP {r.status_code}" + (" (la v1.0 no exige registro: ver CA-09)" if r.status_code == 404 else ""))
    if mfa:
        p, cf = lc.transferir(s, mfa, 2, "ATL-2002-0001", 12000)
        final = cf if cf is not None else p
        caso("CA-13", "Transferencia de Q12,000 sobre el límite por operación (Q10,000), aun con MFA", "API6:2023", "backend",
             final.status_code != 201, f"preparar {codigo(p)} · confirmar {codigo(cf)}")
    p, cf = lc.transferir(s, ana, 1, "ATL-2002-0001", 200, alterar={"monto": 9000, "cuenta_destino": "ATL-3003-0001"})
    if cf is None:
        caso("CA-11", "Alteración de monto y destino después de la autorización", "API6:2023 / PSD2 vinculación dinámica",
             "backend", False, f"HTTP {p.status_code}: la v1.0 ejecuta sin segunda confirmación")
    else:
        caso("CA-11", "Alteración de monto y destino después de la autorización", "API6:2023 / PSD2 vinculación dinámica",
             "backend", cf.status_code == 409, f"confirmar {cf.status_code} {cf.json().get('detail', '')[:60]}")
    p, cf = lc.transferir(s, ana, 1, "ATL-2002-0001", 150)
    if cf is None:
        caso("CA-12", "Reenvío de una confirmación ya ejecutada", "API6:2023", "backend", None, "no aplica: la v1.0 no tiene confirmación")
        caso("CA-15", "Otro cliente confirma una operación ajena", "API1:2023", "backend", None, "no aplica: la v1.0 no tiene confirmación")
    else:
        rep = lc.api(s, "POST", f"/v1/transferencias/{p.json()['id_operacion']}/confirmar", ana,
                     json={"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": 150, "concepto": "pago servicios",
                           "huella": p.json()["huella"]})
        caso("CA-12", "Reenvío de una confirmación ya ejecutada", "API6:2023", "backend", rep.status_code == 409,
             f"primera {cf.status_code} · reenvío {rep.status_code}")
        p2 = lc.api(s, "POST", "/v1/transferencias", ana, headers={"Idempotency-Key": "ca15-" + lc.secrets.token_hex(8)},
                    json={"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": 100, "concepto": "pago servicios"})
        bruno = lc.iniciar_sesion("bruno")["access_token"]
        r = lc.api(s, "POST", f"/v1/transferencias/{p2.json()['id_operacion']}/confirmar", bruno,
                   json={"cuenta_origen_id": 1, "cuenta_destino": "ATL-2002-0001", "monto": 100, "concepto": "pago servicios",
                         "huella": p2.json()["huella"]})
        caso("CA-15", "Otro cliente (bruno) confirma la operación preparada por ana", "API1:2023", "backend",
             r.status_code == 404, f"HTTP {r.status_code}")
        otra = lc.iniciar_sesion("ana")["access_token"]
        if lc.claims(otra).get("sid") and c.get("sid"):
            p3, cf3 = lc.transferir(s, ana, 1, "ATL-2002-0001", 100, token_confirmacion=otra)
            caso("CA-16", "Confirmación con un token de otra sesión del IdP", "OWASP ASVS V3", "backend",
                 cf3.status_code == 403, f"preparar {p3.status_code} · confirmar {cf3.status_code}")
        else:
            caso("CA-16", "Confirmación con un token de otra sesión del IdP", "OWASP ASVS V3", "backend", None,
                 "no aplica: el token no incluye sid")

    # ================= PKCE y flujos OAuth =================
    s2 = lc.sesion()
    r, accion = lc.formulario(s2, reto=None)
    loc = r.headers.get("Location", "")
    caso("CA-05a", "Autorización sin code_challenge (PKCE)", "RFC 7636 / RFC 9700", "idp", accion is None,
         f"HTTP {r.status_code} " + ("error=" + loc.split("error=")[1].split("&")[0] if "error=" in loc else "formulario de login entregado" if accion else ""))
    s3 = lc.sesion()
    verificador, reto = lc.pkce()
    _, accion = lc.formulario(s3, reto)
    cod = lc.codigo_de(lc.enviar_credenciales(s3, accion, "ana", lc.CLAVES["ana"]))
    t = lc.canjear(s3, cod, None)
    caso("CA-05b", "Canje del código sin code_verifier (código interceptado)", "RFC 7636 §4.6", "idp", t.status_code != 200,
         f"HTTP {t.status_code} {t.json().get('error_description', t.json().get('error', ''))[:50] if t.headers.get('content-type', '').startswith('application/json') else ''}")
    t = s.post(f"{lc.REALM}/token", data={"grant_type": "password", "client_id": lc.CLIENTE, "username": "bruno", "password": lc.CLAVES["bruno"]})
    caso("CA-05c", "Flujo de contraseña directo (ROPC) desde un cliente no confiable", "RFC 9700 §2.4", "idp", t.status_code != 200,
         f"HTTP {t.status_code} {t.text[:50]!r}")

    # ================= Autorización =================
    r = lc.api(s, "GET", "/v1/admin/clientes", ana)
    caso("CA-06", "Cliente invoca la función administrativa /v1/admin/clientes", "API5:2023", "backend", r.status_code != 200, f"HTTP {r.status_code}")
    falso = jwt.encode({**c, "preferred_username": "carla", "realm_access": {"roles": ["operador"]}}, None, algorithm="none")
    r = lc.api(s, "GET", "/v1/admin/clientes", falso)
    caso("CA-07", "Token sin firma (alg=none) con rol operador", "API2:2023", "backend", r.status_code != 200, f"HTTP {r.status_code}")
    r = lc.api(s, "GET", "/v1/cuentas/3/movimientos?pagina=1&tamano=100000", ana)
    n = len(r.json()) if r.status_code == 200 and isinstance(r.json(), list) else 0
    caso("CA-04", "Exfiltración por paginación (tamano=100000) sobre cuenta ajena", "API4:2023", "backend", r.status_code != 200,
         f"HTTP {r.status_code}, {n} movimientos devueltos")
    expuestas = []
    for cid in range(3, 9):
        r = lc.api(s, "GET", f"/v1/cuentas/{cid}", ana)
        if r.status_code == 200:
            expuestas.append(r.json().get("numero", r.json().get("numero_enmascarado")))
    caso("CA-03", "Enumeración de cuentas ajenas por ID (3..8)", "API1:2023", "backend", not expuestas,
         f"{len(expuestas)} cuentas ajenas expuestas {expuestas}")
    r = lc.api(s, "GET", "/v1/cuentas/1", ana)
    caso("CA-08", "Acceso tras la enumeración (protección en ejecución)", "API4:2023 / RASP", "backend", r.status_code == 429,
         f"HTTP {r.status_code} {r.text[:50]!r}")

    # ================= Fuerza bruta =================
    sb = lc.sesion()
    _, accion = lc.formulario(sb, lc.pkce()[1])
    for i in range(8):
        rr = lc.enviar_credenciales(sb, accion, "bruno", f"Intento-{i}-Incorrecto")
        m = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', rr.text)
        accion = html.unescape(m.group(1)) if m else accion
    try:
        lc.iniciar_sesion("bruno")
        exito = True
    except RuntimeError:
        exito = False
    caso("CA-01", "Fuerza bruta: 8 contraseñas erróneas y luego la correcta", "MITRE T1110 / ASVS 6.3", "idp", not exito,
         "la contraseña correcta fue rechazada: cuenta bloqueada temporalmente" if not exito else "acceso concedido tras 8 fallos")
    codigos = [sb.post(accion, data={"username": "bruno", "password": "x"}, allow_redirects=False).status_code for _ in range(40)]
    caso("CA-01b", "Ráfaga de 40 envíos al formulario de inicio de sesión", "Limitación de tasa", "borde", codigos.count(429) > 0,
         f"{codigos.count(429)} respuestas 429 de 40")

    # ================= Resumen y compuerta =================
    aplicables = [x for x in casos if x["bloqueado"] is not None]
    bloq = sum(x["bloqueado"] for x in aplicables)
    tl_ok = all(f["exito"] in (True, None) for f in flujos)
    print(f"\nResumen: flujos legítimos {sum(f['exito'] is True for f in flujos)}/{len(flujos)} correctos · "
          f"casos de abuso bloqueados {bloq}/{len(aplicables)} aplicables")
    for capa in ("borde", "idp", "backend"):
        g = [x for x in aplicables if x["capa"] == capa]
        print(f"   capa {capa:7}: {sum(x['bloqueado'] for x in g)}/{len(g)} bloqueados")
    json.dump({"variante": a.variante, "fecha": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "flujos": flujos,
               "casos": casos}, open(a.salida, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    exigidos = aplicables if a.variante == "segura" else [x for x in aplicables if x["capa"] != "borde"]
    aprobado = tl_ok and all(x["bloqueado"] for x in exigidos)
    if a.variante == "base":
        print("Compuerta de seguridad:", "APROBADO" if aprobado else "BLOQUEADO (línea base v1.0, esperado)")
        raise SystemExit(0 if aprobado else 1)
    alcance = "todas las capas" if a.variante == "segura" else "capas idp y backend, sin controles de borde"
    print(f"Compuerta de seguridad ({alcance}):", "APROBADO" if aprobado else "BLOQUEADO")
    raise SystemExit(0 if aprobado else 1)


if __name__ == "__main__":
    main()
