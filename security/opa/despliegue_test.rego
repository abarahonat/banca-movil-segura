package despliegue_test

import rego.v1

import data.despliegue

base := {"services": {
	"gateway": {"image": "owasp/modsecurity-crs@sha256:abc", "ports": [{"target": 8443, "published": "8443"}], "environment": {"MODSEC_RULE_ENGINE": "On"}},
	"api-banca": {"image": "atitlan/api-banca:segura", "read_only": true, "cap_drop": ["ALL"], "build": {"target": "segura"}},
	"monitor": {"image": "atitlan/monitor:lab", "read_only": true, "cap_drop": ["ALL"], "ports": [{"host_ip": "127.0.0.1", "target": 8090}]},
}}

test_configuracion_segura_sin_denegaciones if {
	count(despliegue.deny) == 0 with input as base
}

test_keycloak_expuesto if {
	entrada := json.patch(base, [{"op": "add", "path": "/services/keycloak", "value": {"image": "kc@sha256:1", "ports": [{"target": 8080}]}}])
	"P-02 keycloak publica el puerto 8080 en todas las interfaces" in despliegue.deny with input as entrada
}

test_waf_en_deteccion if {
	entrada := json.patch(base, [{"op": "replace", "path": "/services/gateway/environment/MODSEC_RULE_ENGINE", "value": "DetectionOnly"}])
	"P-04 WAF en modo DetectionOnly (se exige On)" in despliegue.deny with input as entrada
}

test_variante_lab if {
	entrada := json.patch(base, [{"op": "replace", "path": "/services/api-banca/build/target", "value": "lab"}])
	"P-05 api-banca construida con el target lab" in despliegue.deny with input as entrada
}

test_privilegiado_y_escritura if {
	entrada := json.patch(base, [
		{"op": "add", "path": "/services/api-banca/privileged", "value": true},
		{"op": "replace", "path": "/services/api-banca/read_only", "value": false},
	])
	r := despliegue.deny with input as entrada
	"P-01 api-banca se ejecuta en modo privilegiado" in r
	"P-03 api-banca no usa read_only" in r
}
