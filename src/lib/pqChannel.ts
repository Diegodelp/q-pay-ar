/**
 * Canal postcuántico app ↔ Guardián ("qpay-pqc-v1"), independiente de TLS.
 *
 * En la era postcuántica los certificados TLS (ECDSA/RSA) se pueden falsificar, así que la
 * autenticación del servidor no puede depender de ellos. La app trae incorporada (fijada en el
 * build) la llave pública ML-KEM-768 del servidor y hace un apretón de manos al estilo KEMTLS:
 *
 *   cliente → servidor:  ctS = Encaps(pkServidor) · pkE (llave efímera del cliente) · nonce
 *   servidor → cliente:  ctC = Encaps(pkE) · channelId · confirm = HMAC(kConfirm, transcript)
 *   clave de sesión   =  HKDF(ssS ‖ ssC, salt = SHA-256(transcript))
 *
 * - Autenticación: solo quien tiene la llave secreta fijada obtiene ssS y puede producir `confirm`.
 * - Secreto hacia adelante: ssC depende de la llave efímera del cliente, que se descarta. Robar
 *   más tarde la llave del servidor no descifra sesiones grabadas.
 * - Cada llamada viaja con AES-256-GCM, número de secuencia y AAD ligado al canal: no se puede
 *   leer, alterar, reordenar ni reenviar.
 *
 * Usa solo WebCrypto + @noble (funciona igual en navegador, WebView y Node).
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64ToUint8, uint8ToBase64 } from './pqCrypto';

export const PQ_CHANNEL_VERSION = 'qpay-pqc-v1';
/** En FIPS 203 la llave secreta de ML-KEM-768 contiene la pública en [1152, 2336). */
const MLKEM768_PK_OFFSET = 1152;
const MLKEM768_PK_LEN = 1184;

const te = new TextEncoder();
const td = new TextDecoder();

export interface ChannelKeys {
  c2s: Uint8Array;
  s2c: Uint8Array;
}

export interface HandshakeRequest {
  v: typeof PQ_CHANNEL_VERSION;
  ctS: string;
  pkE: string;
  clientNonce: string;
}

export interface HandshakeResponse {
  v: typeof PQ_CHANNEL_VERSION;
  channelId: string;
  ctC: string;
  confirm: string;
}

export interface SealedMessage {
  iv: string;
  ct: string;
}

export function publicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
  return secretKey.slice(MLKEM768_PK_OFFSET, MLKEM768_PK_OFFSET + MLKEM768_PK_LEN);
}

export function generateServerIdentity() {
  const kp = ml_kem768.keygen();
  return { publicKeyB64: uint8ToBase64(kp.publicKey), secretKeyB64: uint8ToBase64(kp.secretKey) };
}

/** Huella corta para mostrar y comparar a ojo (no reemplaza fijar la llave completa). */
export function identityFingerprint(publicKeyB64: string): string {
  const h = sha256(base64ToUint8(publicKeyB64));
  return Array.from(h.slice(0, 10), (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .replace(/(.{4})(?=.)/g, '$1-');
}

function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function transcriptHash(req: HandshakeRequest, channelId: string, ctC: string) {
  return sha256(te.encode([PQ_CHANNEL_VERSION, req.ctS, req.pkE, req.clientNonce, ctC, channelId].join('|')));
}

function deriveKeys(ssS: Uint8Array, ssC: Uint8Array, th: Uint8Array) {
  const okm = hkdf(sha256, concat(ssS, ssC), th, te.encode(`${PQ_CHANNEL_VERSION}/keys`), 96);
  return { keys: { c2s: okm.slice(0, 32), s2c: okm.slice(32, 64) } as ChannelKeys, confirmKey: okm.slice(64, 96) };
}

function equalBytes(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// --- Cliente -----------------------------------------------------------------

export function clientHandshakeStart(serverPublicKeyB64: string) {
  const pk = base64ToUint8(serverPublicKeyB64);
  if (pk.length !== MLKEM768_PK_LEN) throw new Error('Llave del servidor fijada inválida.');
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(pk);
  const eph = ml_kem768.keygen();
  const request: HandshakeRequest = {
    v: PQ_CHANNEL_VERSION,
    ctS: uint8ToBase64(cipherText),
    pkE: uint8ToBase64(eph.publicKey),
    clientNonce: uint8ToBase64(crypto.getRandomValues(new Uint8Array(16))),
  };
  return { request, state: { ssS: sharedSecret, skE: eph.secretKey } };
}

export function clientHandshakeFinish(
  request: HandshakeRequest,
  state: { ssS: Uint8Array; skE: Uint8Array },
  response: HandshakeResponse
): ChannelKeys {
  if (response?.v !== PQ_CHANNEL_VERSION || typeof response.channelId !== 'string') throw new Error('Respuesta de canal inválida.');
  const ssC = ml_kem768.decapsulate(base64ToUint8(response.ctC), state.skE);
  state.skE.fill(0); // la llave efímera no se vuelve a usar: secreto hacia adelante
  const th = transcriptHash(request, response.channelId, response.ctC);
  const { keys, confirmKey } = deriveKeys(state.ssS, ssC, th);
  const expected = hmac(sha256, confirmKey, concat(te.encode('server-confirm|'), th));
  if (!equalBytes(expected, base64ToUint8(response.confirm))) {
    throw new Error('El servidor no pudo probar su identidad postcuántica: posible suplantación.');
  }
  return keys;
}

// --- Servidor ----------------------------------------------------------------

export function serverHandshake(request: HandshakeRequest, serverSecretKey: Uint8Array, channelId: string) {
  if (request?.v !== PQ_CHANNEL_VERSION) throw new Error('Versión de canal no soportada.');
  const ssS = ml_kem768.decapsulate(base64ToUint8(request.ctS), serverSecretKey);
  const pkE = base64ToUint8(request.pkE);
  if (pkE.length !== MLKEM768_PK_LEN) throw new Error('Llave efímera inválida.');
  const { cipherText, sharedSecret: ssC } = ml_kem768.encapsulate(pkE);
  const ctC = uint8ToBase64(cipherText);
  const th = transcriptHash(request, channelId, ctC);
  const { keys, confirmKey } = deriveKeys(ssS, ssC, th);
  const confirm = uint8ToBase64(hmac(sha256, confirmKey, concat(te.encode('server-confirm|'), th)));
  const response: HandshakeResponse = { v: PQ_CHANNEL_VERSION, channelId, ctC, confirm };
  return { response, keys };
}

// --- Mensajes ----------------------------------------------------------------

async function aesKey(raw: Uint8Array, usage: KeyUsage) {
  return crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, [usage]);
}

export function messageAad(direction: 'c2s' | 's2c', channelId: string, seq: number, status?: number) {
  return te.encode(`${PQ_CHANNEL_VERSION}|${direction}|${channelId}|${seq}${status === undefined ? '' : `|${status}`}`);
}

export async function sealJson(key: Uint8Array, aad: Uint8Array, value: unknown): Promise<SealedMessage> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad as BufferSource },
    await aesKey(key, 'encrypt'),
    te.encode(JSON.stringify(value)) as BufferSource
  );
  return { iv: uint8ToBase64(iv), ct: uint8ToBase64(new Uint8Array(ct)) };
}

export async function openJson<T>(key: Uint8Array, aad: Uint8Array, msg: SealedMessage): Promise<T> {
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToUint8(msg.iv) as BufferSource, additionalData: aad as BufferSource },
    await aesKey(key, 'decrypt'),
    base64ToUint8(msg.ct) as BufferSource
  );
  return JSON.parse(td.decode(pt)) as T;
}
