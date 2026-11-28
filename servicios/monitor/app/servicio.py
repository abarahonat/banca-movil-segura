"""Servicio del SIEM de laboratorio: correlaciona las fuentes montadas y expone alertas y un tablero."""
import html
import os
from collections import Counter
from pathlib import Path

import yaml
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from .correlacion import correlacionar, leer_jsonl

BASE = Path(os.environ.get("FUENTES_DIR", "/fuentes"))
REGLAS = yaml.safe_load(Path(os.environ.get("REGLAS", "/srv/reglas/correlacion.yaml")).read_text(encoding="utf-8"))["reglas"]
app = FastAPI(title="Monitor de seguridad Atitlán", docs_url=None, redoc_url=None)


def _alertas():
    return correlacionar({"api": leer_jsonl(BASE / "eventos-api.jsonl"), "gateway": leer_jsonl(BASE / "acceso.jsonl"),
                          "keycloak": leer_jsonl(BASE / "keycloak.jsonl")}, REGLAS)


@app.get("/alertas")
def alertas():
    return _alertas()


@app.get("/tablero", response_class=HTMLResponse)
def tablero():
    a = _alertas()
    por_regla = Counter(f"{x['regla']} · {x['nombre']}" for x in a)
    filas = "".join(f"<tr><td>{html.escape(k)}</td><td>{v}</td></tr>" for k, v in por_regla.most_common())
    return (f"<!doctype html><meta charset=utf-8><title>Tablero SIEM</title><h1>Alertas: {len(a)}</h1>"
            f"<table border=1 cellpadding=4><tr><th>Regla</th><th>Alertas</th></tr>{filas}</table>")
