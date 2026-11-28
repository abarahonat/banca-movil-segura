# Banca Atitlán · Atitlán Móvil (laboratorio de seguridad)

Proyecto final del curso Seguridad en Aplicaciones (MASI, UMG, 2026), opción A: aplicación de banca móvil
con backend de microservicios detrás de un API Gateway. Banco Atitlán es una entidad ficticia; todos los
datos, usuarios y credenciales del repositorio son de laboratorio.

| Componente | Ruta | Descripción |
|---|---|---|
| App Android | `movil/` | Kotlin. Variante `vulnerable` (línea base v1.0) y `segura` (v2.0: AppAuth + PKCE, Keystore AES-GCM con biometría, pinning SPKI, R8, FLAG_SECURE). |
| API de banca | `servicios/api-banca/` | FastAPI. Cuentas, movimientos y transferencias; validación RS256/JWKS, control de propiedad (BOLA), roles (BFLA), paginación acotada, step-up MFA, idempotencia y protección en ejecución. |
| Monitor (SIEM) | `servicios/monitor/` | Correlación de eventos de la API, del gateway/WAF y de Keycloak con reglas de umbral y ventana. |
| API Gateway | `gateway/` | NGINX + ModSecurity + OWASP CRS: TLS 1.3, parches virtuales, limitación de tasa y superficie mínima. |
| Identidad | `identidad/` | Realm de Keycloak: cliente público con PKCE S256, protección contra fuerza bruta y auditoría de eventos. |
| Nube objetivo | `infra/terraform/` | AWS: VPC por capas, ALB TLS 1.3 + AWS WAF, ECS Fargate, RDS cifrado con KMS, Cognito, CloudTrail, GuardDuty. `infra/lab_inseguro/` reproduce la configuración v1.0. |
| Seguridad | `security/`, `scripts/` | Reglas Semgrep propias con pruebas, políticas OPA, umbrales de Checkov, casos de abuso y pruebas del WAF. |
| Modelo de amenazas | `docs/modelo-amenazas/` | Modelo nativo de OWASP Threat Dragon 2.6.2 (20 amenazas STRIDE con DREAD y tratamiento), generador desde la matriz de riesgos, validador y reporte exportado. |
| Pipeline | `.github/workflows/devsecops.yml` | Puertas: pruebas, SAST, secretos, SCA/SBOM, Android + MobSF, Trivy, Checkov/OPA y pentesting dinámico (v1.0 vs v2.0). |

## Ejecución local del laboratorio

```bash
bash scripts/generar_certs.sh gateway/certs
mkdir -p registros && chmod 0777 registros
KC_ADMIN_PASSWORD=$(openssl rand -hex 24) docker compose up -d --build
cd scripts && GATEWAY=https://localhost:8443 LAB_CA=../gateway/certs/ca.crt python casos_abuso.py --variante segura --salida ../evidencias/casos.json
```

La línea base v1.0 se levanta con `API_TARGET=lab WAF_MODO=DetectionOnly LIMITE_MFA=1000000` y el realm
generado por `scripts/realm_inseguro.py`.
