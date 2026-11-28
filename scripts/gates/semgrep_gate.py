"""Puerta de seguridad SAST. Lee el JSON de Semgrep y decide.

Bloqueo  : severidad ERROR y metadata.category == "security" (vulnerabilidad probable).
Advertencia: cualquier otro hallazgo (mantenibilidad, buenas prácticas, WARNING/INFO).
Uso: python scripts/gates/semgrep_gate.py reporte.json
"""
import json
import sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
bloqueos, avisos = [], []
for r in d["results"]:
    meta = r["extra"].get("metadata", {})
    item = (r["check_id"].split(".")[-1], r["path"], r["start"]["line"], r["extra"]["message"].strip().split("\n")[0][:140])
    (bloqueos if r["extra"]["severity"] == "ERROR" and meta.get("category") == "security" else avisos).append(item)
for regla, path, line, msg in avisos:
    print(f"::warning file={path},line={line},title=Semgrep (advertencia) {regla}::{msg}")
for regla, path, line, msg in bloqueos:
    print(f"::error file={path},line={line},title=Semgrep (BLOQUEO) {regla}::{msg}")
print(f"Semgrep: {len(bloqueos)} hallazgo(s) bloqueante(s), {len(avisos)} advertencia(s).")
sys.exit(1 if bloqueos else 0)
