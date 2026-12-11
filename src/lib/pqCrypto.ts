import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export interface PQKeyBundle {
  mlKemPublicKeyB64: string;
  mlKemSecretKeyB64: string;
  mlDsaPublicKeyB64: string;
  mlDsaSecretKeyB64: string;
}

export interface EncryptedVaultBlob {
  v: 1;
  alg: 'PBKDF2-SHA256+AES-256-GCM';
  iter: number;
  saltB64: string;
  ivB64: string;
  ctB64: string;
}

export interface EncapsulatedMemo {
  mlKemCiphertextB64: string;
  ivB64: string;
  encryptedMemoB64: string;
}

export const PQ_SPECS = {
  mlKem768: {
    standard: 'NIST FIPS 203',
    name: 'ML-KEM-768',
    family: 'Module-Lattice KEM',
    nistLevel: 'Categoría 3 (192-bit)',
    publicKeyBytes: 1184,
    secretKeyBytes: 2400,
    ciphertextBytes: 1088,
    sharedSecretBytes: 32,
  },
  mlDsa65: {
    standard: 'NIST FIPS 204',
    name: 'ML-DSA-65',
    family: 'Module-Lattice Signature',
    nistLevel: 'Categoría 3 (192-bit)',
    publicKeyBytes: 1952,
    secretKeyBytes: 4032,
    signatureBytes: 3309,
  },
} as const;

export function uint8ToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToUint8(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function uint8ToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(bytes));
  return uint8ToHex(new Uint8Array(digest));
}

export async function keyFingerprint(pubKeyB64: string): Promise<string> {
  const bytes = base64ToUint8(pubKeyB64);
  const hex = await sha256Hex(bytes);
  return hex.slice(0, 24).match(/.{1,4}/g)?.join(':') ?? hex.slice(0, 24);
}

export function generateUserPQKeys(): PQKeyBundle {
  const kem = ml_kem768.keygen();
  const dsa = ml_dsa65.keygen();
  return {
    mlKemPublicKeyB64: uint8ToBase64(kem.publicKey),
    mlKemSecretKeyB64: uint8ToBase64(kem.secretKey),
    mlDsaPublicKeyB64: uint8ToBase64(dsa.publicKey),
    mlDsaSecretKeyB64: uint8ToBase64(dsa.secretKey),
  };
}

export const VAULT_PBKDF2_ITER = 600_000;

async function deriveAesKeyFromPin(pin: string, salt: Uint8Array, iter = VAULT_PBKDF2_ITER): Promise<CryptoKey> {
  const subtle = globalThis.crypto.subtle;
  const pinBytes = new TextEncoder().encode(pin);
  const baseKey = await subtle.importKey('raw', toArrayBuffer(pinBytes), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations: iter,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export interface VaultSecretPayload {
  mnemonic: string;
  mlKemSecretKeyB64: string;
  mlDsaSecretKeyB64: string;
}

export async function encryptVaultBlob(secrets: VaultSecretPayload, pin: string): Promise<string> {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const iter = VAULT_PBKDF2_ITER;
  const aesKey = await deriveAesKeyFromPin(pin, salt, iter);
  const plaintext = new TextEncoder().encode(JSON.stringify(secrets));
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    aesKey,
    toArrayBuffer(plaintext)
  );
  const blob: EncryptedVaultBlob = {
    v: 1,
    alg: 'PBKDF2-SHA256+AES-256-GCM',
    iter,
    saltB64: uint8ToBase64(salt),
    ivB64: uint8ToBase64(iv),
    ctB64: uint8ToBase64(new Uint8Array(ciphertext)),
  };
  return JSON.stringify(blob);
}

export async function decryptVaultBlob(blobJson: string, pin: string): Promise<VaultSecretPayload> {
  const blob = JSON.parse(blobJson) as EncryptedVaultBlob;
  if (blob.v !== 1) {
    throw new Error('Formato de bóveda no soportado');
  }
  const salt = base64ToUint8(blob.saltB64);
  const iv = base64ToUint8(blob.ivB64);
  const ct = base64ToUint8(blob.ctB64);
  const aesKey = await deriveAesKeyFromPin(pin, salt, blob.iter);
  try {
    const plainBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv) },
      aesKey,
      toArrayBuffer(ct)
    );
    return JSON.parse(new TextDecoder().decode(plainBuf)) as VaultSecretPayload;
  } catch {
    throw new Error('PIN de bóveda incorrecto o datos corruptos');
  }
}

export function signCanonicalPayload(payload: unknown, mlDsaSecretKeyB64: string): string {
  const msgBytes = new TextEncoder().encode(canonicalJson(payload));
  const sk = base64ToUint8(mlDsaSecretKeyB64);
  const sig = ml_dsa65.sign(msgBytes, sk);
  return uint8ToBase64(sig);
}

export function verifyCanonicalPayload(
  payload: unknown,
  signatureB64: string,
  mlDsaPublicKeyB64: string
): boolean {
  try {
    const msgBytes = new TextEncoder().encode(canonicalJson(payload));
    const sig = base64ToUint8(signatureB64);
    const pk = base64ToUint8(mlDsaPublicKeyB64);
    return ml_dsa65.verify(sig, msgBytes, pk);
  } catch {
    return false;
  }
}

export async function encapsulateMemo(
  plaintextMemo: string,
  recipientMlKemPublicKeyB64: string
): Promise<EncapsulatedMemo> {
  const pk = base64ToUint8(recipientMlKemPublicKeyB64);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(pk);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(sharedSecret),
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plainBytes = new TextEncoder().encode(plaintextMemo);
  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    aesKey,
    toArrayBuffer(plainBytes)
  );
  return {
    mlKemCiphertextB64: uint8ToBase64(cipherText),
    ivB64: uint8ToBase64(iv),
    encryptedMemoB64: uint8ToBase64(new Uint8Array(encrypted)),
  };
}

export async function decapsulateMemo(
  encapsulated: EncapsulatedMemo,
  mlKemSecretKeyB64: string
): Promise<string> {
  const ct = base64ToUint8(encapsulated.mlKemCiphertextB64);
  const sk = base64ToUint8(mlKemSecretKeyB64);
  const sharedSecret = ml_kem768.decapsulate(ct, sk);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(sharedSecret),
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );
  const iv = base64ToUint8(encapsulated.ivB64);
  const encryptedBytes = base64ToUint8(encapsulated.encryptedMemoB64);
  const plainBuf = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    aesKey,
    toArrayBuffer(encryptedBytes)
  );
  return new TextDecoder().decode(plainBuf);
}

/**
 * Llave de autenticación derivada de la contraseña (sal distinta a la del cifrado de la bóveda).
 * El servidor guarda solo SHA-256 de esta llave y entrega el blob cifrado únicamente a quien la presenta.
 */
export async function deriveAuthKeyHex(password: string, saltB64: string, iter: number): Promise<string> {
  const subtle = globalThis.crypto.subtle;
  const baseKey = await subtle.importKey('raw', toArrayBuffer(new TextEncoder().encode(password)), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', salt: toArrayBuffer(base64ToUint8(saltB64)), iterations: iter, hash: 'SHA-256' },
    baseKey,
    256
  );
  return uint8ToHex(new Uint8Array(bits));
}

export function randomB64(bytes = 16): string {
  return uint8ToBase64(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
}

/**
 * Firma una acción con ML-DSA-65 incluyendo nonce de un solo uso y timestamp.
 * El servidor verifica acción, alias, campos ligados, frescura y que el nonce no se haya usado.
 */
export function signAction(
  mlDsaSecretKeyB64: string,
  alias: string,
  action: string,
  fields: Record<string, unknown> = {}
): { signedPayload: Record<string, unknown>; signature: string } {
  const nonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const signedPayload = { ...fields, action, alias, nonce, ts: Date.now() };
  return { signedPayload, signature: signCanonicalPayload(signedPayload, mlDsaSecretKeyB64) };
}
