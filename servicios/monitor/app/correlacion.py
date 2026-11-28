"""Motor de correlación del SIEM de laboratorio.

Lee eventos JSONL de varias fuentes (API, gateway/WAF, Keycloak), aplica reglas con umbral y
ventana deslizante y produce alertas JSONL. Uso:
  python -m app.correlacion --api eventos-api.jsonl --gateway gateway.jsonl --keycloak keycloak.jsonl \
      --reglas reglas/correlacion.yaml --salida alertas.jsonl
"""
import argparse
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

import yaml


def _ts(e: dict) -> float:
    v = e.get("ts") or e.get("time") or e.get("@timestamp")
    if isinstance(v, (int, float)):
        return v / 1000 if v > 1e12 else float(v)
    return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()


def _campo(e: dict, ruta: str):
    for parte in ruta.split("."):
        if not isinstance(e, dict):
            return None
        e = e.get(parte)
    return e


def _coincide(e: dict, filtro: dict) -> bool:
    for k, esperado in filtro.items():
        v = _campo(e, k)
        if isinstance(esperado, str) and esperado.startswith("~"):
            if v is None or not re.search(esperado[1:], str(v)):
                return False
        elif isinstance(esperado, list):
            if v not in esperado:
                return False
        elif str(v) != str(esperado):
            return False
    return True


def correlacionar(eventos_por_fuente: dict[str, list[dict]], reglas: list[dict]) -> list[dict]:
    """Una alerta por clave cuando se alcanza el umbral dentro de la ventana. Mientras la actividad continúe
    (eventos separados por menos de ventana_seg), los eventos se agregan a la misma alerta en lugar de abrir otra."""
    alertas = []
    for r in reglas:
        ventanas = defaultdict(deque)
        abiertas: dict[tuple, dict] = {}
        ultimo: dict[tuple, float] = {}
        eventos = sorted((e for e in eventos_por_fuente.get(r["fuente"], []) if _coincide(e, r["filtro"])), key=_ts)
        for e in eventos:
            clave = tuple(str(_campo(e, c)) for c in r["agrupar_por"])
            t = _ts(e)
            if clave in abiertas and t - ultimo[clave] <= r["ventana_seg"]:
                abiertas[clave]["eventos"] += 1
                abiertas[clave]["hasta"] = datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")
                ultimo[clave] = t
                continue
            abiertas.pop(clave, None)
            d = ventanas[clave]
            d.append(t)
            while d and d[0] < t - r["ventana_seg"]:
                d.popleft()
            if len(d) >= r["umbral"]:
                marca = datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")
                alerta = {"ts": marca, "hasta": marca, "regla": r["id"], "nombre": r["nombre"], "severidad": r["severidad"],
                          "fuente": r["fuente"], "agrupado_por": dict(zip(r["agrupar_por"], clave)),
                          "eventos": len(d), "referencia": r.get("referencia")}
                alertas.append(alerta)
                abiertas[clave], ultimo[clave] = alerta, t
                d.clear()
    return sorted(alertas, key=lambda a: a["ts"])


def leer_jsonl(path: str | None) -> list[dict]:
    if not path or not Path(path).exists():
        return []
    salida = []
    for linea in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        linea = linea.strip()
        if linea.startswith("{"):
            try:
                salida.append(json.loads(linea))
            except json.JSONDecodeError:
                continue
    return salida


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--api"); ap.add_argument("--gateway"); ap.add_argument("--keycloak")
    ap.add_argument("--reglas", required=True); ap.add_argument("--salida", required=True)
    a = ap.parse_args(argv)
    reglas = yaml.safe_load(Path(a.reglas).read_text(encoding="utf-8"))["reglas"]
    fuentes = {"api": leer_jsonl(a.api), "gateway": leer_jsonl(a.gateway), "keycloak": leer_jsonl(a.keycloak)}
    alertas = correlacionar(fuentes, reglas)
    Path(a.salida).write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in alertas), encoding="utf-8")
    print(f"Eventos: api={len(fuentes['api'])} gateway={len(fuentes['gateway'])} keycloak={len(fuentes['keycloak'])}")
    for al in alertas:
        print(f"[{al['severidad'].upper():7}] {al['regla']} {al['nombre']} · {al['agrupado_por']} · {al['eventos']} eventos · {al['ts']} → {al['hasta']}")
    print(f"Total de alertas: {len(alertas)}")
    return alertas


if __name__ == "__main__":
    main()
