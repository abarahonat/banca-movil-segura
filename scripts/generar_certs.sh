#!/usr/bin/env bash
# Genera una CA de laboratorio y el certificado del gateway (SAN localhost) e imprime el pin SPKI SHA-256.
set -euo pipefail
d="${1:-gateway/certs}"; mkdir -p "$d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=Atitlan Lab CA" \
  -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
  -keyout "$d/servidor.key" -out "$d/servidor.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost,DNS:api.atitlan.lab,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$d/ext.cnf"
openssl x509 -req -in "$d/servidor.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 30 \
  -extfile "$d/ext.cnf" -out "$d/servidor.crt" 2>/dev/null
rm -f "$d/ca.key" "$d/servidor.csr" "$d/ext.cnf" "$d/ca.srl"
chmod 0644 "$d"/*.crt; chmod 0644 "$d/servidor.key"    # legible por el usuario nginx del contenedor (laboratorio)
pin=$(openssl x509 -in "$d/servidor.crt" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
echo "Pin SPKI SHA-256 del gateway: $pin"
echo "$pin" > "$d/pin.txt"
# Clave de contingencia (pin de respaldo): permite rotar el certificado sin publicar una nueva versión de la app.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/respaldo.key 2>/dev/null
respaldo=$(openssl pkey -in /tmp/respaldo.key -pubout -outform der | openssl dgst -sha256 -binary | base64)
rm -f /tmp/respaldo.key
echo "Pin SPKI SHA-256 de respaldo: $respaldo"
echo "$respaldo" > "$d/pin-respaldo.txt"
