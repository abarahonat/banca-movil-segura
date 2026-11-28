"""Eventos de seguridad en JSON (una línea por evento) para el SIEM. Nunca incluyen tokens ni datos de cuenta completos."""
import json
import threading
from datetime import datetime, timezone

_lock = threading.Lock()


def registrar(path: str, evento: str, **campos) -> None:
    linea = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "origen": "api-banca", "evento": evento, **campos}
    with _lock, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(linea, ensure_ascii=False) + "\n")
