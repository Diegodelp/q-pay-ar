/**
 * Post-build: agrega Subresource Integrity (SRI) a dist/index.html y escribe dist/integrity.json
 * con el SHA-256 de cada archivo y un hash global del build.
 *
 * El hash global es lo que se publica por fuera del servidor (release de GitHub, firma, etc.).
 * Cualquiera puede reconstruir el build desde el código y comparar con scripts/verify-deploy.mts.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const dist = path.resolve(process.argv[2] || 'dist');
const sha = (alg: string, buf: Buffer, enc: 'hex' | 'base64') => crypto.createHash(alg).update(buf).digest(enc);

// 1) SRI en los <script> y <link> locales de index.html
const indexPath = path.join(dist, 'index.html');
let html = fs.readFileSync(indexPath, 'utf8');
html = html.replace(/<(script|link)\b([^>]*?)\s(src|href)="(\/[^"]+)"([^>]*)>/g, (tag, el, before, attr, url, after) => {
  if (/\sintegrity=/.test(tag)) return tag;
  if (el === 'link' && !/rel="(stylesheet|modulepreload)"/.test(tag)) return tag;
  const file = path.join(dist, url.replace(/^\//, ''));
  if (!fs.existsSync(file)) return tag;
  const integrity = `sha384-${sha('sha384', fs.readFileSync(file), 'base64')}`;
  const co = /\scrossorigin/.test(tag) ? '' : ' crossorigin';
  return `<${el}${before} ${attr}="${url}"${after} integrity="${integrity}"${co}>`;
});
fs.writeFileSync(indexPath, html);

// 2) Manifiesto con todos los archivos servidos
function walk(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    return e.isDirectory() ? walk(full) : [full];
  });
}
const files: Record<string, string> = {};
for (const full of walk(dist).sort()) {
  const rel = path.relative(dist, full).split(path.sep).join('/');
  if (rel === 'integrity.json') continue;
  files[rel] = sha('sha256', fs.readFileSync(full), 'hex');
}
const listing = Object.entries(files)
  .map(([f, h]) => `${h}  ${f}`)
  .join('\n');
const buildDigest = sha('sha256', Buffer.from(listing), 'hex');
fs.writeFileSync(path.join(dist, 'integrity.json'), JSON.stringify({ format: 'qpay-build-integrity-v1', buildDigest, files }, null, 2) + '\n');
console.log(`SRI agregado a index.html · ${Object.keys(files).length} archivos · hash del build: ${buildDigest}`);
