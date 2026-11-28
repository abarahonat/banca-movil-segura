"""Deriva el realm de la línea base v1.0 (configuración insegura previa) a partir del realm seguro."""
import json
import sys

r = json.load(open(sys.argv[1], encoding="utf-8"))
r["bruteForceProtected"] = False
r["passwordPolicy"] = "length(6)"
c = r["clients"][0]
c["directAccessGrantsEnabled"] = True              # flujo de contraseña (ROPC) habilitado
c["attributes"].pop("pkce.code.challenge.method")  # PKCE opcional
json.dump(r, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("realm v1.0 generado:", sys.argv[2])
