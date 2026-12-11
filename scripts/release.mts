/**
 * Releases firmados con SLH-DSA-SHA2-192s (FIPS 205): una firma que solo depende de funciones hash,
 * la opción más conservadora frente a computadoras cuánticas.
 *
 * Por qué: la firma de código de Windows (Authenticode) y la de los APK de Android usan RSA/ECDSA.
 * Con Shor, alguien podría derivar esas llaves desde los certificados públicos y firmar una
 * "actualización" que el sistema operativo aceptaría. Esta firma es la que hay que verificar
 * antes de instalar.
 *
 *   npx tsx scripts/release.mts keygen <carpeta-segura>          # una vez
 *   npx tsx scripts/release.mts sign <llave.secret> <archivos...>  # en cada release
 *   npx tsx scripts/release.mts verify <release-manifest.json>     # quien descarga
 *
 * La llave pública vive en el repo (release-signing.pub). Se obtiene UNA vez por un canal confiable
 * (el código fuente revisado) y se compara su huella por un segundo canal.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { slh_dsa_sha2_192s as slh } from '@noble/post-quantum/slh-dsa.js';

const ALG = 'SLH-DSA-SHA2-192s';
const PUB_FILE = path.resolve('release-signing.pub');
const sha256File = (f: string) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const fingerprint = (pk: Uint8Array) =>
  crypto.createHash('sha256').update(pk).digest('hex').slice(0, 20).replace(/(.{4})(?=.)/g, '$1-');

const [cmd, ...args] = process.argv.slice(2);

if (cmd === 'keygen') {
  const dir = args[0];
  if (!dir) throw new Error('Uso: release.mts keygen <carpeta-segura-fuera-del-repo>');
  const secretPath = path.resolve(dir, 'release-signing.secret');
  if (fs.existsSync(secretPath) || fs.existsSync(PUB_FILE)) throw new Error('Ya existe una llave de release; no se sobrescribe.');
  const kp = slh.keygen();
  fs.mkdirSync(path.dirname(secretPath), { recursive: true });
  fs.writeFileSync(secretPath, Buffer.from(kp.secretKey).toString('base64') + '\n', { mode: 0o600 });
  fs.writeFileSync(PUB_FILE, `${ALG} ${Buffer.from(kp.publicKey).toString('base64')}\n`);
  console.log(`Secreta: ${secretPath} (fuera del repo, con backup offline)`);
  console.log(`Pública: ${PUB_FILE} (va al repo) · huella ${fingerprint(kp.publicKey)}`);
} else if (cmd === 'sign') {
  const [secretPath, ...files] = args;
  if (!secretPath || files.length === 0) throw new Error('Uso: release.mts sign <llave.secret> <archivos...>');
  const sk = Buffer.from(fs.readFileSync(secretPath, 'utf8').trim(), 'base64');
  const manifest = {
    format: 'qpay-release-v1',
    algorithm: ALG,
    createdAt: new Date().toISOString(),
    files: Object.fromEntries(files.map((f) => [path.basename(f), sha256File(f)])),
  };
  const body = JSON.stringify(manifest, null, 2) + '\n';
  const signature = slh.sign(new TextEncoder().encode(body), new Uint8Array(sk));
  const outDir = path.dirname(path.resolve(files[0]));
  fs.writeFileSync(path.join(outDir, 'release-manifest.json'), body);
  fs.writeFileSync(path.join(outDir, 'release-manifest.json.sig'), Buffer.from(signature).toString('base64') + '\n');
  console.log(`Firmado (${ALG}, ${signature.length} bytes): ${files.map((f) => path.basename(f)).join(', ')}`);
} else if (cmd === 'verify') {
  const manifestPath = path.resolve(args[0] || 'release-manifest.json');
  const [alg, pkB64] = fs.readFileSync(PUB_FILE, 'utf8').trim().split(' ');
  if (alg !== ALG) throw new Error(`Algoritmo de llave inesperado: ${alg}`);
  const pk = new Uint8Array(Buffer.from(pkB64, 'base64'));
  const body = fs.readFileSync(manifestPath);
  const sig = new Uint8Array(Buffer.from(fs.readFileSync(manifestPath + '.sig', 'utf8').trim(), 'base64'));
  if (!slh.verify(sig, new Uint8Array(body), pk)) {
    console.log('FIRMA INVÁLIDA: no instales estos archivos.');
    process.exit(1);
  }
  const manifest = JSON.parse(body.toString('utf8')) as { files: Record<string, string>; createdAt: string };
  let bad = 0;
  for (const [name, expected] of Object.entries(manifest.files)) {
    const f = path.join(path.dirname(manifestPath), name);
    const ok = fs.existsSync(f) && sha256File(f) === expected;
    if (!ok) bad++;
    console.log(`${ok ? 'OK       ' : 'DISTINTO '} ${name}`);
  }
  console.log(`Firma ${ALG} válida · llave ${fingerprint(pk)} · release del ${manifest.createdAt}`);
  if (bad) {
    console.log(`${bad} archivo(s) no coinciden: no instales.`);
    process.exit(1);
  }
  console.log('Todo coincide.');
} else {
  console.error('Uso: release.mts keygen|sign|verify ...');
  process.exit(2);
}
