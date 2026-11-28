# Política de despliegue del laboratorio (policy-as-code). Entrada: `docker compose config --format json`.
package despliegue

import rego.v1

publicos := {"gateway"} # únicos servicios que pueden publicar puertos fuera del host

# P-01: ningún contenedor privilegiado.
deny contains msg if {
	some nombre, s in input.services
	s.privileged == true
	msg := sprintf("P-01 %v se ejecuta en modo privilegiado", [nombre])
}

# P-02: solo el gateway expone puertos en todas las interfaces; el resto, a lo sumo en 127.0.0.1.
deny contains msg if {
	some nombre, s in input.services
	not nombre in publicos
	some p in s.ports
	object.get(p, "host_ip", "") in {"", "0.0.0.0", "::"}
	msg := sprintf("P-02 %v publica el puerto %v en todas las interfaces", [nombre, p.target])
}

# P-03: los microservicios propios corren con sistema de archivos de solo lectura y sin capacidades.
deny contains msg if {
	some nombre in {"api-banca", "monitor"}
	s := input.services[nombre]
	not s.read_only
	msg := sprintf("P-03 %v no usa read_only", [nombre])
}

deny contains msg if {
	some nombre in {"api-banca", "monitor"}
	s := input.services[nombre]
	not "ALL" in object.get(s, "cap_drop", [])
	msg := sprintf("P-03 %v no elimina todas las capacidades (cap_drop: ALL)", [nombre])
}

# P-04: el WAF debe estar en modo de bloqueo en la versión segura.
deny contains msg if {
	input.services.gateway.environment.MODSEC_RULE_ENGINE != "On"
	msg := sprintf("P-04 WAF en modo %v (se exige On)", [input.services.gateway.environment.MODSEC_RULE_ENGINE])
}

# P-05: la API no se despliega con la variante de laboratorio.
deny contains msg if {
	input.services["api-banca"].build.target != "segura"
	msg := sprintf("P-05 api-banca construida con el target %v", [input.services["api-banca"].build.target])
}

# A-01 (advertencia): imágenes sin digest inmutable.
warn contains msg if {
	some nombre, s in input.services
	not contains(s.image, "@sha256:")
	not startswith(s.image, "atitlan/")
	msg := sprintf("A-01 %v usa la imagen %v sin digest", [nombre, s.image])
}
