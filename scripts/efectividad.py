"""Pruebas de efectividad de los controles y acta de validación técnica.

Cruza la trazabilidad de security/efectividad.yaml con los resultados de la ejecución actual del pipeline (casos de
abuso de v1.0, v2.0 y v2.0 sin controles de borde, pytest, Semgrep, MobSF, Checkov, WAF, SIEM y SCA).
Para cada riesgo: la línea base debe reproducirlo (riesgo demostrado) y la v2.0 debe detenerlo (control efectivo).
Uso: python scripts/efectividad.py <dir_entradas> <salida.json>
"""
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

import yaml

E = sys.argv[1]


def cargar(nombre, defecto=None):
    ruta = os.path.join(E, nombre)
    if not os.path.exists(ruta):
        return defecto
    if nombre.endswith(".jsonl"):
        return [json.loads(l) for l in open(ruta, encoding="utf-8") if l.strip()]
    return json.load(open(ruta, encoding="utf-8"))


CASOS = {v: {c["id"]: c for c in (cargar(f"casos-{v}.json", {}) or {}).get("casos", [])} for v in ("base", "segura", "borde")}
FLUJOS = {v: {f["id"]: f for f in (cargar(f"casos-{v}.json", {}) or {}).get("flujos", [])} for v in ("base", "segura", "borde")}
JUNIT = {}
for f in glob.glob(os.path.join(E, "junit*.xml")):
    for tc in ET.parse(f).getroot().iter("testcase"):
        JUNIT[f"{tc.get('classname')}::{tc.get('name')}"] = not any(ch.tag in ("failure", "error", "skipped") for ch in tc)
SEM = {v: [r["check_id"].split(".")[-1] for r in (cargar(f"semgrep-{v}.json", {}) or {}).get("results", [])] for v in ("v1", "v2")}
MOB = {}
for v in ("1.0", "2.0"):
    t = cargar(f"atitlan-v{v}-scorecard.json", {}) or {}
    MOB[v] = {"riesgo": [x["title"] for k in ("high", "warning") for x in t.get(k, [])], "seguro": [x["title"] for x in t.get("secure", [])]}


def checkov(nombre):
    d = cargar(nombre, {}) or {}
    d = d[0] if isinstance(d, list) else d
    r = d.get("results", {})
    return {c["check_id"] for c in r.get("failed_checks", [])}, {c["check_id"] for c in r.get("passed_checks", [])}


CK_LAB, CK_TF = checkov("checkov-lab.json"), checkov("checkov-tf.json")
WAF = {v: sum(1 for x in (cargar(f"waf-{v}.json", []) or [])[:9] if x["estado"] == 403) for v in ("base", "segura")}
ALERTAS = {v: {a["regla"] for a in (cargar(f"alertas-{v}.jsonl", []) or [])} for v in ("base", "segura")}
PIP = sum(len(d.get("vulns", [])) for f in glob.glob(os.path.join(E, "pip-audit-*.json"))
          for d in json.load(open(f)).get("dependencies", []))


def evaluar(ev):
    """Devuelve (descripcion, reproducido_en_v1 | None, efectivo_en_v2)."""
    tipo, val = next(iter(ev.items()))
    if tipo == "caso":
        v1 = [CASOS["base"].get(i, {}).get("bloqueado") for i in val]
        v2 = [CASOS["segura"].get(i, {}).get("bloqueado") for i in val]
        bd = [CASOS["borde"].get(i, {}).get("bloqueado") for i in val]
        apl1 = [x for x in v1 if x is not None]
        efectivo = all(x is True for x in v2 if x is not None) and any(x is not None for x in v2)
        capas = {CASOS["segura"].get(i, {}).get("capa") for i in val}
        if capas - {"borde"}:
            efectivo = efectivo and all(x is True for i, x in zip(val, bd) if x is not None and CASOS["borde"][i]["capa"] != "borde")
        return (f"casos {', '.join(val)}: v1.0 {sum(x is False for x in apl1)}/{len(apl1)} explotados; "
                f"v2.0 {sum(x is True for x in v2)}/{sum(x is not None for x in v2)} bloqueados; "
                f"sin borde {sum(x is True for x in bd)}/{sum(x is not None for x in bd)}"), any(x is False for x in apl1), efectivo
    if tipo == "flujos":
        ok = [FLUJOS["segura"].get(i, {}).get("exito") for i in val]
        return f"flujos legítimos {', '.join(val)}: {sum(x is True for x in ok)}/{len(val)} correctos en v2.0", None, all(x is True for x in ok)
    if tipo == "pytest":
        sel = {k: v for k, v in JUNIT.items() if any(p in k for p in val)}
        return f"pytest: {sum(sel.values())}/{len(sel)} pruebas aprobadas", None, bool(sel) and all(sel.values()) and \
            all(any(p in k for k in sel) for p in val)
    if tipo == "semgrep":
        a = sum(SEM["v1"].count(r) for r in val)
        b = sum(SEM["v2"].count(r) for r in val)
        return f"Semgrep {', '.join(val)}: v1.0 {a} hallazgo(s) → v2.0 {b}", a > 0, b == 0
    if tipo == "mobsf":
        f = lambda v: [t for t in MOB[v]["riesgo"] if any(p.lower() in t.lower() for p in val)]
        return f"MobSF «{'», «'.join(val)}»: v1.0 {len(f('1.0'))} → v2.0 {len(f('2.0'))}", len(f("1.0")) > 0, len(f("2.0")) == 0
    if tipo == "mobsf_seguro":
        g = [t for t in MOB["2.0"]["seguro"] if any(p.lower() in t.lower() for p in val)]
        return f"MobSF control reconocido en v2.0: «{'», «'.join(val)}» ({len(g)})", None, len(g) > 0
    if tipo == "checkov":
        a = [c for c in val if c in CK_LAB[0]]
        b = [c for c in val if c in CK_TF[1]]
        return f"Checkov {len(val)} controles: fallan en v1.0 {len(a)}/{len(val)}; aprobados en v2.0 {len(b)}/{len(val)}", len(a) > 0, len(b) == len(val)
    if tipo == "checkov_pasa":
        b = [c for c in val if c in CK_TF[1]]
        return f"Checkov {', '.join(val)} aprobados en v2.0: {len(b)}/{len(val)}", None, len(b) == len(val)
    if tipo == "waf":
        return f"WAF: cargas bloqueadas v1.0 {WAF['base']}/9 → v2.0 {WAF['segura']}/9 (mínimo {val})", WAF["base"] < val, WAF["segura"] >= val
    if tipo == "alertas":
        a, b = ALERTAS["base"] & set(val), ALERTAS["segura"] & set(val)
        return f"SIEM reglas {', '.join(val)}: v1.0 {len(a)}/{len(val)} → v2.0 {len(b)}/{len(val)} disparadas", len(a) < len(val), len(b) == len(val)
    if tipo == "pip_audit":
        return f"pip-audit: {PIP} vulnerabilidad(es) conocida(s)", None, PIP <= val
    raise ValueError(tipo)


def main():
    cfg = yaml.safe_load(open("security/efectividad.yaml", encoding="utf-8"))["riesgos"]
    filas, efectivos = [], 0
    print(f"{'Riesgo':6} {'Antes':9} {'Control':9}  Evidencia")
    for rid, r in cfg.items():
        res = [evaluar(e) for e in r["evidencias"]]
        reproducido = any(x[1] for x in res if x[1] is not None) if any(x[1] is not None for x in res) else None
        efectivo = all(x[2] for x in res)
        efectivos += efectivo
        filas.append({"riesgo": rid, "control": r["control"], "reproducido_v1": reproducido, "efectivo_v2": efectivo,
                      "evidencias": [x[0] for x in res]})
        antes = "N/A" if reproducido is None else "REPRODUC" if reproducido else "no repr."
        print(f"{rid:6} {antes:9} {'EFECTIVO' if efectivo else 'FALLA':9}  {res[0][0]}")
        for x in res[1:]:
            print(f"{'':27}{x[0]}")
    total = len(cfg)
    criterios = [
        ("Todos los controles con prueba de efectividad aprobada", efectivos == total, f"{efectivos}/{total}"),
        ("La línea base reproduce los riesgos técnicos probados", sum(1 for f in filas if f["reproducido_v1"]) >= 15,
         f"{sum(1 for f in filas if f['reproducido_v1'])} riesgos reproducidos"),
        ("Flujos de usuarios legítimos correctos en v2.0", all(f["exito"] for f in FLUJOS["segura"].values()) and len(FLUJOS["segura"]) >= 4,
         f"{sum(f['exito'] is True for f in FLUJOS['segura'].values())}/{len(FLUJOS['segura'])}"),
        ("Autorización y reglas de negocio efectivas sin controles de borde",
         all(c["bloqueado"] for c in CASOS["borde"].values() if c["capa"] != "borde" and c["bloqueado"] is not None) and bool(CASOS["borde"]),
         f"{sum(1 for c in CASOS['borde'].values() if c['capa'] != 'borde' and c['bloqueado'])}/"
         f"{sum(1 for c in CASOS['borde'].values() if c['capa'] != 'borde' and c['bloqueado'] is not None)} casos de capas idp y backend"),
        ("Pruebas automatizadas sin fallos", bool(JUNIT) and all(JUNIT.values()), f"{sum(JUNIT.values())}/{len(JUNIT)}"),
    ]
    puertas = json.loads(os.environ.get("PUERTAS", "{}") or "{}")
    if puertas:
        ok = {k: v.get("result") for k, v in puertas.items()}
        criterios.append(("Todas las puertas del pipeline aprobadas", all(v == "success" for v in ok.values()),
                          ", ".join(f"{k}={v}" for k, v in ok.items())))
    print("\n================ ACTA DE VALIDACIÓN TÉCNICA ================")
    for n, ok, det in criterios:
        print(f"[{'CUMPLE' if ok else 'NO CUMPLE':9}] {n} ({det})")
    aprobada = all(ok for _, ok, _ in criterios)
    print(f"Dictamen de la validación técnica: {'APROBADA' if aprobada else 'RECHAZADA'} · ejecución {os.environ.get('GITHUB_RUN_ID', 'local')} "
          f"· commit {os.environ.get('GITHUB_SHA', '')[:7]}")
    json.dump({"riesgos": filas, "criterios": [{"criterio": n, "cumple": ok, "detalle": d} for n, ok, d in criterios],
               "aprobada": aprobada}, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    raise SystemExit(0 if aprobada else 1)


if __name__ == "__main__":
    main()
