"""Exporta los eventos de autenticación del realm (API de administración, solo localhost) a JSONL para el SIEM."""
import json
import os
import sys

import requests

KC = "http://127.0.0.1:8081"
t = requests.post(f"{KC}/realms/master/protocol/openid-connect/token",
                  data={"grant_type": "password", "client_id": "admin-cli", "username": "admin-lab",
                        "password": os.environ["KC_ADMIN_PASSWORD"]}).json()["access_token"]
ev = requests.get(f"{KC}/admin/realms/atitlan/events?max=500", headers={"Authorization": f"Bearer {t}"}).json()
with open(sys.argv[1], "w", encoding="utf-8") as f:
    for e in sorted(ev, key=lambda x: x["time"]):
        f.write(json.dumps({"time": e["time"], "type": e["type"], "error": e.get("error"), "ipAddress": e.get("ipAddress"),
                            "clientId": e.get("clientId"), "details": {"username": e.get("details", {}).get("username")}}) + "\n")
from collections import Counter
print("Eventos de Keycloak exportados:", len(ev), dict(Counter((e["type"], e.get("error")) for e in ev)))
