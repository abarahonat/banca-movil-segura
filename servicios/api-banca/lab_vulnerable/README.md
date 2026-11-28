# VARIANTE VULNERABLE 1.0 DE LA API — SOLO LABORATORIO

Reproduce la API antes de la remediación. No se empaqueta en la imagen (`.dockerignore`) y solo se
ejecuta en la red interna del laboratorio o en `127.0.0.1`, con datos ficticios.

| Defecto | Endpoint | Corrección |
|---|---|---|
| H-01 BOLA (API1:2023) | `GET /v1/cuentas/{id}` y `/v1/cuentas/{id}/movimientos` | `app/authz.py::cuenta_propia` |
| H-02 Consumo/exfiltración sin límite (API4:2023) | `?tamano=` sin máximo | `tamano` entre 1 y 50 en el contrato |
| H-03 BFLA (API5:2023) | `GET /v1/admin/clientes` sin rol | `exigir_rol(..., "operador")` |
