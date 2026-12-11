/**
 * Verifica que un deploy sirva exactamente el código de tu build local.
 *
 *   npm ci && npm run build          # desde el código fuente que revisaste
 *   npx tsx scripts/verify-deploy.mts https://tu-dominio
 *
 * Compara el SHA-256 de cada archivo servido contra dist/integrity.json (generado por TU build,
 * no por el servidor) y revisa que la CSP y los encabezados de seguridad estén presentes.
 * Sale con código 1 ante cualquier diferencia.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const base = (process.argv[2] || '').replace(/\/+$/, '');
if (!/^https?:\/\//.test(base)) {
  console.error('Uso: npx tsx scripts/verify-deploy.mts https://tu-dominio');
  process.exit(2);
}
const local = JSON.parse(fs.readFileSync(path.resolve('dist/integrity.json'), 'utf8')) as {
  buildDigest: string;
  files: Record<string, string>;
};

let problems = 0;
const fail = (msg: string) => {
  problems++;
  console.log(`DIFERENTE  ${msg}`);
};

for (const [file, expected] of Object.entries(local.files)) {
  const res = await fetch(`${base}/${file}`, { redirect: 'error', cache: 'no-store' });
  if (!res.ok) {
    fail(`${file}: HTTP ${res.status}`);
    continue;
  }
  const got = crypto.createHash('sha256').update(Buffer.from(await res.arrayBuffer())).digest('hex');
  if (got !== expected) fail(`${file}: servido ${got.slice(0, 16)}… esperado ${expected.slice(0, 16)}…`);
  else console.log(`igual      ${file}`);
}

// La página principal también se sirve en "/" (y en cualquier ruta de la SPA).
const root = await fetch(`${base}/`, { redirect: 'error', cache: 'no-store' });
const rootHash = crypto.createHash('sha256').update(Buffer.from(await root.arrayBuffer())).digest('hex');
if (rootHash !== local.files['index.html']) fail('"/" no sirve el mismo index.html del build');

const csp = root.headers.get('content-security-policy') || '';
for (const directive of ["script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "default-src 'none'"]) {
  if (!csp.includes(directive)) fail(`falta en la CSP: ${directive}`);
}
if (/unsafe-inline|unsafe-eval/.test(csp.split(';').find((d) => d.trim().startsWith('script-src')) || '')) {
  fail('la CSP permite scripts inline o eval');
}
if (base.startsWith('https://') && !root.headers.get('strict-transport-security')) fail('falta Strict-Transport-Security');

console.log(`\nHash del build local: ${local.buildDigest}`);
console.log(problems === 0 ? 'OK: el deploy sirve exactamente tu build.' : `${problems} diferencia(s): NO uses este deploy.`);
process.exit(problems === 0 ? 0 : 1);
