/**
 * Build del frontend para las apps (Windows y Android) en dist-app/.
 *
 *   VITE_QPAY_API_BASE=https://guardian.tu-dominio \
 *   VITE_QPAY_SERVER_KEM_PUBKEY=<salida de scripts/pq-identity.mts> \
 *   npx tsx scripts/build-app.mts
 *
 * (o en un archivo .env.app con esas dos líneas). La llave queda FIJADA en el código de la app.
 * Exige https salvo QPAY_ALLOW_HTTP=1 (solo pruebas locales).
 */
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { identityFingerprint } from '../src/lib/pqChannel.ts';
import { base64ToUint8 } from '../src/lib/pqCrypto.ts';

const envFile = path.resolve('.env.app');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*"?([^"]*)"?\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2];
  }
}

const apiBase = (process.env.VITE_QPAY_API_BASE || '').replace(/\/+$/, '');
const pubkey = process.env.VITE_QPAY_SERVER_KEM_PUBKEY || '';
const fail = (msg: string) => {
  console.error(`build-app: ${msg}`);
  process.exit(1);
};
if (!apiBase) fail('falta VITE_QPAY_API_BASE (URL del servidor del Guardián).');
let url: URL;
try {
  url = new URL(apiBase);
} catch {
  fail(`VITE_QPAY_API_BASE inválida: ${apiBase}`);
}
if (url!.protocol !== 'https:' && process.env.QPAY_ALLOW_HTTP !== '1') fail('VITE_QPAY_API_BASE tiene que ser https:// (QPAY_ALLOW_HTTP=1 solo para pruebas locales).');
if (!pubkey) fail('falta VITE_QPAY_SERVER_KEM_PUBKEY (generala con scripts/pq-identity.mts).');
if (base64ToUint8(pubkey).length !== 1184) fail('VITE_QPAY_SERVER_KEM_PUBKEY no es una llave pública ML-KEM-768.');

const env = { ...process.env, VITE_QPAY_API_BASE: apiBase, VITE_QPAY_SERVER_KEM_PUBKEY: pubkey, QPAY_APP_BUILD: '1' };
execSync('npx vite build --outDir dist-app --emptyOutDir', { stdio: 'inherit', env });
execSync('npx tsx scripts/integrity.mts dist-app', { stdio: 'inherit', env });

const fingerprint = identityFingerprint(pubkey);
fs.writeFileSync(path.resolve('desktop/app-config.json'), JSON.stringify({ apiBase, serverFingerprint: fingerprint }, null, 2) + '\n');
console.log(`\nApp apuntando a ${apiBase}\nIdentidad del servidor fijada: ${fingerprint}`);
