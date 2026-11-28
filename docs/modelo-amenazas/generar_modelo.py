"""Genera el modelo de amenazas de Atitlán Móvil en el formato nativo de OWASP Threat Dragon (v2).

Fuente única: riesgos.json (la misma matriz del informe). Cada riesgo se registra como amenaza STRIDE en el
elemento del diagrama de flujo de datos que la origina, con su severidad, puntaje DREAD, estado de tratamiento
(Mitigated, Eliminated, Avoided, Transferred, Accepted) y el control con su evidencia de efectividad.
Uso: python generar_modelo.py > atitlan-movil.threat-dragon.json
"""
import json
import sys
import uuid
from pathlib import Path

NS = uuid.UUID("6f1d3c2a-6a8e-4b8f-9a51-0c3b2e9d7a10")       # identificadores deterministas (diffs estables)
uid = lambda *p: str(uuid.uuid5(NS, "/".join(map(str, p))))
R = {r["id"]: r for r in json.loads(Path(__file__).with_name("riesgos.json").read_text(encoding="utf-8"))}
TD_VERSION = "2.6.2"
EJECUCION = "devsecops · ejecución de referencia"

TIPO = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure", "D": "Denial of service",
        "E": "Elevation of privilege"}
ESTADO = {"Mitigar": "Mitigated", "Eliminar": "Eliminated", "Evitar": "Avoided", "Transferir": "Transferred",
          "Aceptar": "Accepted", "Mitigar + Transferir": "Mitigated", "Mitigar + Aceptar": "Mitigated"}


def severidad(r):
    s = r["p0"] * r["i0"]
    return "Critical" if s >= 20 else "High" if s >= 10 else "Medium" if s >= 5 else "Low"


def puertos(cid):
    circ = {"r": 4, "magnet": True, "stroke": "#5F95FF", "strokeWidth": 1, "fill": "#fff", "style": {"visibility": "hidden"}}
    return {"groups": {g: {"position": g, "attrs": {"circle": circ}} for g in ("top", "right", "bottom", "left")},
            "items": [{"group": g, "id": uid(cid, g)} for g in ("top", "right", "bottom", "left")]}


numero = [0]


def amenaza(rid, letra, titulo=None, nota=None):
    r = R[rid]
    numero[0] += 1
    dread = sum(r["d"]) / 5 if r.get("d") else None
    residual = r["p1"] * r["i1"]
    desc = (f"{rid} · {r['v']} ({r['owasp']}). Activos: {r['activos']}. Riesgo inherente P{r['p0']}×I{r['i0']} = {r['p0'] * r['i0']}"
            + (f"; DREAD {dread:.1f}" if dread else "") + f". Evidencia en la línea base v1.0: {r['ev']}." + (f" {nota}" if nota else ""))
    mit = (f"Tratamiento: {r['op']} ({r['tipo']}; impacto {r['imp']}). Control: {r['ctrl']}. "
           + (f"Riesgo residual P{r['p1']}×I{r['i1']} = {residual}." if residual else "Riesgo evitado: la funcionalidad no se implementa.")
           + " Efectividad verificada en el pipeline (casos de abuso, pruebas y análisis de la v2.0; job «Validación técnica»).")
    return {"id": uid("amenaza", rid, letra, titulo or ""), "title": titulo or r["v"], "status": ESTADO[r["op"]],
            "severity": severidad(r), "type": TIPO[letra], "description": desc, "mitigation": mit, "modelType": "STRIDE",
            "new": False, "number": numero[0], "score": f"{dread:.1f}" if dread else ""}


def nodo(cid, forma, tipo, nombre, x, y, w, h, amenazas=(), desc="", extra=None):
    d = {"name": nombre, "description": desc, "type": tipo, "isTrustBoundary": False, "outOfScope": False,
         "reasonOutOfScope": "", "threats": list(amenazas), "hasOpenThreats": any(a["status"] == "Open" for a in amenazas)}
    d.update(extra or {})
    rojo = bool(amenazas)
    attrs = {"text": {"text": nombre}}
    if forma == "store":
        attrs |= {"topLine": {"stroke": "#333333", "strokeWidth": 1, "strokeDasharray": None},
                  "bottomLine": {"stroke": "#333333", "strokeWidth": 1, "strokeDasharray": None}}
    else:
        attrs |= {"body": {"stroke": "#333333", "strokeWidth": 1, "strokeDasharray": None}}
    return {"position": {"x": x, "y": y}, "size": {"width": w, "height": h}, "attrs": attrs, "visible": True, "shape": forma,
            "zIndex": 5, "ports": puertos(cid), "id": uid(cid), "data": d}


def caja(cid, nombre, x, y, w, h):
    return {"position": {"x": x, "y": y}, "size": {"width": w, "height": h}, "attrs": {"label": {"text": nombre}},
            "visible": True, "shape": "trust-boundary-box", "zIndex": -1, "id": uid(cid),
            "data": {"type": "tm.BoundaryBox", "name": nombre, "description": "Límite de confianza", "isTrustBoundary": True,
                     "hasOpenThreats": False}}


def flujo(cid, nombre, origen, destino, amenazas=(), protocolo="HTTPS", cifrado=True, publico=False, bidir=False, vertices=None):
    return {"shape": "flow", "attrs": {"line": {"stroke": "#333333", "targetMarker": {"name": "block"},
                                                "sourceMarker": {"name": "block" if bidir else ""}, "strokeDasharray": None}},
            "width": 200, "height": 100, "zIndex": 10,
            "labels": [{"markup": [{"tagName": "ellipse", "selector": "labelBody"}, {"tagName": "text", "selector": "labelText"}],
                        "attrs": {"labelText": {"text": nombre, "textAnchor": "middle", "textVerticalAnchor": "middle"},
                                  "labelBody": {"ref": "labelText", "refRx": "50%", "refRy": "60%", "fill": "#fff", "strokeWidth": 0}},
                        "position": 0.5}],
            "connector": "smooth",
            "data": {"type": "tm.Flow", "name": nombre, "description": "", "outOfScope": False, "reasonOutOfScope": "",
                     "hasOpenThreats": any(a["status"] == "Open" for a in amenazas), "isBidirectional": bidir,
                     "isEncrypted": cifrado, "isPublicNetwork": publico, "protocol": protocolo, "threats": list(amenazas),
                     "isTrustBoundary": False},
            "id": uid(cid), "source": {"cell": uid(origen)}, "target": {"cell": uid(destino)}, "vertices": vertices or []}


celdas = [
    caja("b-disp", "Dispositivo del cliente (no confiable)", 20, 60, 300, 560),
    caja("b-perim", "Perímetro cloud (subred pública)", 370, 60, 230, 560),
    caja("b-app", "Red privada de aplicación", 650, 60, 330, 330),
    caja("b-datos", "Red privada de datos", 1030, 60, 260, 330),
    caja("b-idp", "Servicio de identidad gestionado", 650, 440, 330, 180),
    nodo("cliente", "actor", "tm.Actor", "Cliente", 90, 90, 160, 70, desc="Titular de cuentas que usa la app"),
    nodo("operador", "actor", "tm.Actor", "Operador del banco", 405, 650, 160, 70, desc="Personal de operaciones (rol operador)"),
    nodo("app", "process", "tm.Process", "App Atitlán Móvil", 120, 250, 110, 110,
         [amenaza("R-06", "S", "Secreto de cliente embebido y flujo de contraseña"), amenaza("R-10", "T", "Ingeniería inversa y reempaquetado del APK"),
          amenaza("R-11", "E", "Componentes exportados e inyección SQL local"), amenaza("R-12", "I", "Tokens y contraseñas en Logcat"),
          amenaza("R-19", "T", "Ejecución en dispositivo con root o Android antiguo")],
         desc="Kotlin; AppAuth (PKCE S256), BiometricPrompt, R8, FLAG_SECURE",
         extra={"privilegeLevel": "", "handlesCardPayment": False, "handlesGoodsOrServices": True, "isWebApplication": False}),
    nodo("keystore", "store", "tm.Store", "Android Keystore\n(token de refresco cifrado)", 80, 470, 190, 80,
         [amenaza("R-08", "I", "Tokens en texto plano y copia de seguridad")],
         extra={"isALog": False, "storesCredentials": True, "isEncrypted": True, "isSigned": False, "storesInventory": False}),
    nodo("gw", "process", "tm.Process", "API Gateway + WAF", 430, 250, 110, 110,
         [amenaza("R-14", "T", "Inyección y ataques web sin WAF bloqueante")],
         desc="ALB + AWS WAF (cloud) · NGINX + ModSecurity + OWASP CRS (laboratorio); TLS 1.3; limitación de tasa"),
    nodo("api", "process", "tm.Process", "api-banca", 700, 110, 110, 110,
         [amenaza("R-01", "I", "BOLA: acceso a cuentas y operaciones ajenas"), amenaza("R-03", "E", "BFLA: función administrativa sin rol"),
          amenaza("R-04", "S", "Transferencias con sesión comprometida (MFA, beneficiarios, límites, alteración)"),
          amenaza("R-02", "I", "Exfiltración masiva por paginación"), amenaza("R-13", "D", "Error 500 ante tokens sin kid"),
          amenaza("R-20", "I", "Consulta de saldo sin autenticación"), amenaza("R-17", "T", "Dependencias vulnerables y cadena de suministro")],
         desc="FastAPI; RS256/JWKS; cuenta_propia(); exigir_rol(); transferencias en dos pasos; protección en ejecución"),
    nodo("monitor", "process", "tm.Process", "Monitor SIEM", 850, 260, 100, 100,
         [amenaza("R-16", "R", "Detección tardía y repudio de operaciones")], desc="Correlación de eventos (reglas R-01 a R-10)"),
    nodo("rds", "store", "tm.Store", "RDS PostgreSQL\n(cuentas y movimientos)", 1070, 110, 190, 80,
         [amenaza("R-15", "I", "Base de datos pública y sin cifrado"), amenaza("R-18", "D", "Indisponibilidad del proveedor cloud")],
         extra={"isALog": False, "storesCredentials": False, "isEncrypted": True, "isSigned": False, "storesInventory": False}),
    nodo("logs", "store", "tm.Store", "Registros de auditoría\n(CloudWatch, S3)", 1070, 270, 190, 80,
         extra={"isALog": True, "storesCredentials": False, "isEncrypted": True, "isSigned": True, "storesInventory": False}),
    nodo("idp", "process", "tm.Process", "Proveedor de identidad\n(Cognito / Keycloak)", 760, 490, 110, 110,
         [amenaza("R-05", "S", "Fuerza bruta y relleno de credenciales"), amenaza("R-07", "S", "Interceptación del código de autorización")],
         desc="OIDC; PKCE S256 obligatorio; MFA TOTP con step-up (acr 2); bloqueo por fuerza bruta"),
]
celdas += [
    flujo("f-cli-app", "Credenciales y aprobación", "cliente", "app", protocolo="UI", cifrado=False),
    flujo("f-app-ks", "Token de refresco cifrado", "app", "keystore", protocolo="Keystore API", bidir=True),
    flujo("f-app-gw", "API REST (TLS 1.3, pin SPKI, Bearer JWT)", "app", "gw", [amenaza("R-09", "I", "Intermediario (MITM) por validación TLS desactivada")],
          publico=True, bidir=True),
    flujo("f-app-idp", "Authorization Code + PKCE (navegador)", "app", "gw", publico=True, vertices=[{"x": 330, "y": 420}]),
    flujo("f-gw-api", "Solicitudes filtradas", "gw", "api", protocolo="HTTP privado"),
    flujo("f-gw-idp", "OIDC /auth /token", "gw", "idp"),
    flujo("f-api-rds", "SQL parametrizado (TLS)", "api", "rds", protocolo="PostgreSQL/TLS"),
    flujo("f-api-idp", "JWKS", "api", "idp"),
    flujo("f-api-logs", "Eventos de seguridad", "api", "logs", protocolo="JSON"),
    flujo("f-gw-logs", "Registro de acceso y auditoría WAF", "gw", "logs", protocolo="JSON", vertices=[{"x": 600, "y": 400}]),
    flujo("f-idp-logs", "Eventos de autenticación", "idp", "logs", protocolo="JSON"),
    flujo("f-logs-mon", "Correlación", "logs", "monitor", protocolo="JSON"),
    flujo("f-op-gw", "Consulta administrativa", "operador", "gw", publico=True),
]

modelo = {
    "version": TD_VERSION,
    "summary": {"title": "Atitlán Móvil · Banca móvil con microservicios en la nube",
                "owner": "Seguridad en Aplicaciones · MASI UMG 2026",
                "description": ("Modelo de amenazas STRIDE de la versión 2.0 de Atitlán Móvil (Banco Atitlán, entidad ficticia). "
                                "Cada amenaza corresponde a un riesgo de la matriz del informe (R-01 a R-20) e incluye su puntaje DREAD, "
                                "su tratamiento y el control verificado en el pipeline DevSecOps."),
                "id": 0},
    "detail": {"contributors": [{"name": n} for n in ("Barahona Tije, Antony Bryan", "Beltrán de la Rosa, Katherine Andrea",
                                                      "González Palencia, Karen Isabel", "Pineda Galindo, José Mario",
                                                      "Quiñonez García, Kenny Gabriel")],
               "diagrams": [{"id": 0, "title": "Flujo de datos de Atitlán Móvil v2.0", "diagramType": "STRIDE",
                             "placeholder": "Diagrama STRIDE", "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                             "version": TD_VERSION, "description": "Límites de confianza: dispositivo, perímetro, red de aplicación, red de datos e identidad.",
                             "cells": celdas}],
               "diagramTop": 1, "reviewer": "Ing. Rafael Alejandro Mejicanos Juárez", "threatTop": numero[0]},
}
json.dump(modelo, sys.stdout, ensure_ascii=False, indent=2)
sys.stdout.write("\n")
