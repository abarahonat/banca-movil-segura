// Valida el modelo con el esquema oficial de OWASP Threat Dragon v2 (ajv, igual que la aplicación) y comprueba que
// cada riesgo de la matriz del informe esté registrado como amenaza con un estado de tratamiento coherente.
const fs = require('fs');
const Ajv = require('ajv'); const addFormats = require('ajv-formats');
const [esquemaRuta, modeloRuta, riesgosRuta] = process.argv.slice(2);
const ajv = new Ajv({ allowUnionTypes: true }); addFormats(ajv);
const validar = ajv.compile(JSON.parse(fs.readFileSync(esquemaRuta, 'utf8')));
const modelo = JSON.parse(fs.readFileSync(modeloRuta, 'utf8'));
const riesgos = JSON.parse(fs.readFileSync(riesgosRuta, 'utf8'));
const valido = validar(modelo);
const celdas = modelo.detail.diagrams.flatMap(d => d.cells);
const amenazas = celdas.flatMap(c => (c.data && c.data.threats || []).map(t => ({ ...t, elemento: c.data.name.replace(/\n/g, ' ') })));
const estado = { 'Mitigar': 'Mitigated', 'Eliminar': 'Eliminated', 'Evitar': 'Avoided', 'Transferir': 'Transferred', 'Aceptar': 'Accepted',
  'Mitigar + Transferir': 'Mitigated', 'Mitigar + Aceptar': 'Mitigated' };
const faltan = [], incoherentes = [];
for (const r of riesgos) {
  const t = amenazas.find(a => a.description.startsWith(r.id + ' '));
  if (!t) faltan.push(r.id); else if (t.status !== estado[r.op]) incoherentes.push(`${r.id}: ${t.status} ≠ ${estado[r.op]}`);
}
const cuenta = (k) => amenazas.reduce((m, a) => (m[a[k]] = (m[a[k]] || 0) + 1, m), {});
console.log(`Modelo: ${modelo.summary.title} · Threat Dragon ${modelo.version}`);
console.log(`Esquema threat-dragon-v2: ${valido ? 'VÁLIDO' : 'INVÁLIDO'} · elementos ${celdas.filter(c => c.shape !== 'flow').length} · flujos ${celdas.filter(c => c.shape === 'flow').length} · amenazas ${amenazas.length}`);
console.log('Por tipo STRIDE:', JSON.stringify(cuenta('type')));
console.log('Por estado:', JSON.stringify(cuenta('status')), '· Por severidad:', JSON.stringify(cuenta('severity')));
for (const a of amenazas.sort((x, y) => x.number - y.number))
  console.log(`  #${String(a.number).padStart(2)} ${a.description.slice(0, 4)} ${a.type.padEnd(22)} ${a.severity.padEnd(8)} ${a.status.padEnd(11)} ${a.elemento}`);
console.log(`Riesgos de la matriz registrados: ${riesgos.length - faltan.length}/${riesgos.length}` + (faltan.length ? ` · faltan ${faltan}` : ''));
if (!valido) console.log(JSON.stringify(validar.errors.slice(0, 5), null, 1));
if (!valido || faltan.length || incoherentes.length) { console.log('Incoherencias:', incoherentes); process.exit(1); }
console.log('Modelo de amenazas: APROBADO');
