"""Analiza APK con MobSF (API REST) y resume la tarjeta de puntuación para la bitácora del pipeline.
Uso: python scripts/mobsf_resumen.py <apk_v1> <apk_v2> <directorio_salida>
Compuerta: la versión segura (segundo APK) no debe tener hallazgos de severidad alta."""
import json
import os
import sys
import time

import requests

URL = os.environ.get("MOBSF_URL", "http://127.0.0.1:8000")
H = {"Authorization": os.environ["MOBSF_API_KEY"]}


def analizar(apk, salida):
    with open(apk, "rb") as f:
        sub = requests.post(f"{URL}/api/v1/upload", headers=H, files={"file": (os.path.basename(apk), f, "application/octet-stream")}).json()
    h = sub["hash"]
    requests.post(f"{URL}/api/v1/scan", headers=H, data={"hash": h}, timeout=900).raise_for_status()
    tarjeta = requests.post(f"{URL}/api/v1/scorecard", headers=H, data={"hash": h}).json()
    reporte = requests.post(f"{URL}/api/v1/report_json", headers=H, data={"hash": h}).json()
    base = os.path.join(salida, os.path.basename(apk).replace(".apk", ""))
    json.dump(tarjeta, open(base + "-scorecard.json", "w"), ensure_ascii=False, indent=1)
    json.dump(reporte, open(base + "-reporte.json", "w"), ensure_ascii=False, indent=1)
    return tarjeta, reporte


def imprimir(nombre, t, r):
    print(f"\n==================== {nombre} ====================")
    print(f"Paquete: {r.get('package_name')}  versión: {r.get('version_name')}  SHA-256: {r.get('sha256')}")
    print(f"Puntuación de seguridad MobSF: {t.get('security_score')}/100  ·  Calificación: {t.get('grade', '-')}")
    print(f"Hallazgos: altos={len(t.get('high', []))}  advertencias={len(t.get('warning', []))}  "
          f"info={len(t.get('info', []))}  seguros={len(t.get('secure', []))}  hotspots={len(t.get('hotspot', []))}")
    for nivel in ("high", "warning"):
        for x in t.get(nivel, []):
            print(f"  [{nivel.upper():7}] ({x.get('section')}) {x.get('title')}")
    for x in t.get("secure", [])[:12]:
        print(f"  [SEGURO ] ({x.get('section')}) {x.get('title')}")
    perm = r.get("permissions", {})
    print(f"Permisos: {', '.join(sorted(perm))}")
    print("Componentes exportados:", r.get("exported_count"))


def main():
    salida = sys.argv[3]
    os.makedirs(salida, exist_ok=True)
    for _ in range(90):
        try:
            if requests.get(f"{URL}/api_docs", timeout=5).status_code == 200:
                break
        except requests.RequestException:
            pass
        time.sleep(5)
    v1 = analizar(sys.argv[1], salida)
    v2 = analizar(sys.argv[2], salida)
    imprimir("Atitlán Móvil v1.0 (línea base)", *v1)
    imprimir("Atitlán Móvil v2.0 (endurecida)", *v2)
    print(f"\nComparativo: puntuación {v1[0].get('security_score')} → {v2[0].get('security_score')}; "
          f"altos {len(v1[0].get('high', []))} → {len(v2[0].get('high', []))}")
    altos = v2[0].get("high", [])
    if altos:
        print(f"::error title=MobSF (BLOQUEO)::La versión segura tiene {len(altos)} hallazgo(s) alto(s)")
        sys.exit(1)
    print("Compuerta móvil: APROBADO (sin hallazgos altos en v2.0)")


if __name__ == "__main__":
    main()
