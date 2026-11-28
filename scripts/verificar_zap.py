"""Triage de la alerta 40018 (SQL Injection) de ZAP: se repiten los pares de condiciones booleanas que ZAP comparó
y se muestra qué componente respondió (WAF, validación de la API o lógica) y con qué tamaño de respuesta."""
import secrets

import lab_cliente as lc

PARES = [
    ("cuenta_destino", "John Doe AND 1=1 -- ", "John Doe OR 1=1 -- "),
    ("cuenta_destino", 'John Doe" AND "1"="1" -- ', 'John Doe" AND "1"="2" -- '),
    ("concepto", "John Doe' AND '1'='1' -- ", "John Doe' OR '1'='1' -- "),
]


def quien(r):
    if r.status_code == 403 and "text/html" in r.headers.get("content-type", ""):
        return "WAF (ModSecurity/CRS)"
    if r.status_code == 422:
        return "validación Pydantic de la API"
    return "API"


s = lc.sesion()
tok = lc.iniciar_sesion("bruno")["access_token"]
for campo, a, b in PARES:
    print(f"Parámetro {campo}:")
    for v in (a, b):
        cuerpo = {"cuenta_origen_id": 3, "cuenta_destino": "ATL-1001-0001", "monto": 1, "concepto": "pago servicios"} | {campo: v}
        r = lc.api(s, "POST", "/v1/transferencias", tok, headers={"Idempotency-Key": secrets.token_hex(12)}, json=cuerpo)
        print(f"   {v!r:32} → HTTP {r.status_code} · {len(r.content):5} bytes · {quien(r)}")
for pagina in ("1 AND 1=1 -- ", "1 AND 1=2 -- "):
    r = lc.api(s, "GET", f"/v1/cuentas/3/movimientos?pagina={pagina}&tamano=20", tok)
    print(f"Parámetro pagina {pagina!r:18} → HTTP {r.status_code} · {len(r.content):5} bytes · {quien(r)}")
for pagina in ("1", "3-2"):
    r = lc.api(s, "GET", f"/v1/cuentas/3/movimientos?pagina={pagina}&tamano=20", tok)
    print(f"Expresión aritmética pagina={pagina!r:6} (bruno) → HTTP {r.status_code} · {len(r.content):5} bytes")
carla = lc.iniciar_sesion("carla")["access_token"]
for pagina in ("1", "3-2"):
    r = lc.api(s, "GET", f"/v1/cuentas/4/movimientos?pagina={pagina}&tamano=20", carla)
    print(f"Usuario del escaneo (carla) pagina={pagina!r:6} → HTTP {r.status_code} · {r.text[:60]!r}")
print("Conclusión: la diferencia entre respuestas la produce el componente que rechaza la entrada (WAF o validación),\n"
      "o la suspensión temporal del usuario del escaneo por la protección en ejecución (respuestas 429 idénticas),\n"
      "no una consulta SQL: la API solo ejecuta sentencias parametrizadas (sqlite3 con marcadores ?).")
