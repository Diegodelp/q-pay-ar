/**
 * Genera la identidad postcuántica (ML-KEM-768) del servidor del Guardián.
 *
 *   npx tsx scripts/pq-identity.mts <carpeta-segura-fuera-del-repo>
 *
 * - Escribe la llave SECRETA en <carpeta>/server-pq-identity.secret → va al servidor como
 *   SERVER_PQ_KEM_SECRET_B64 (gestor de secretos, nunca al repo).
 * - Imprime la llave PÚBLICA → va al build de las apps como VITE_QPAY_SERVER_KEM_PUBKEY.
 *   Queda fijada dentro de la app: así la app reconoce al servidor real aunque TLS esté roto.
 */
import fs from 'node:fs';
import path from 'node:path';
import { generateServerIdentity, identityFingerprint } from '../src/lib/pqChannel.ts';

const dir = process.argv[2];
if (!dir) {
  console.error('Uso: npx tsx scripts/pq-identity.mts <carpeta-segura-fuera-del-repo>');
  process.exit(2);
}
const out = path.resolve(dir, 'server-pq-identity.secret');
if (fs.existsSync(out)) {
  console.error(`Ya existe ${out}. No se sobrescribe: rotar la identidad obliga a publicar apps nuevas.`);
  process.exit(1);
}
fs.mkdirSync(path.dirname(out), { recursive: true });
const id = generateServerIdentity();
fs.writeFileSync(out, id.secretKeyB64 + '\n', { mode: 0o600 });
console.log(`Llave secreta guardada en: ${out}`);
console.log(`Huella: ${identityFingerprint(id.publicKeyB64)}\n`);
console.log('Para el build de las apps (público):');
console.log(`VITE_QPAY_SERVER_KEM_PUBKEY=${id.publicKeyB64}`);
