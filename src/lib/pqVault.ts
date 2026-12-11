/**
 * Bóveda PQ personal (Q-Pay AR v3).
 *
 * Script P2WSH (todo dentro de reglas de consenso actuales, sin soft fork):
 *
 *   OP_IF
 *     OP_SHA256 <H_guardian> OP_EQUALVERIFY          rama normal: secreto del Guardián
 *   OP_ELSE
 *     <csv> OP_CHECKSEQUENCEVERIFY OP_DROP           rama de rescate: espera relativa
 *   OP_ENDIF
 *   OP_SHA256 <H_user> OP_EQUALVERIFY                secreto del usuario (sale de la semilla)
 *   <N> <pk_1> ... <pk_N> <N> OP_CHECKMULTISIG       N llaves del usuario
 *
 * Propiedades:
 * - En reposo: aunque alguien conozca todas las llaves públicas y tenga Shor, no puede
 *   gastar sin los dos preimágenes SHA-256 (rama normal) o sin el del usuario + la espera CSV.
 * - El servidor nunca ve llaves públicas ni el script de UTXOs sin gastar: solo la dirección
 *   (que es SHA-256 del script) y su propio hash H_guardian.
 * - Todas las derivaciones son hardened: una llave hija filtrada no compromete a las demás.
 * - Al gastar, los secretos y llaves se revelan: esa ventana se cubre enviando la transacción
 *   directo a un minero (nunca al mempool público). No hay forma de cerrarla sin soft fork.
 */
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js';
import { Address, OutScript, p2tr, p2wsh } from '@scure/btc-signer/payment.js';
import { Script, ScriptNum } from '@scure/btc-signer/script.js';
import { SigHash, Transaction } from '@scure/btc-signer/transaction.js';
import { compareBytes, equalBytes, pubSchnorr, sha256, signECDSA } from '@scure/btc-signer/utils.js';

export type VaultTier = 5 | 10 | 20;

/** ~6 meses de bloques. Máximo permitido por BIP-68 en bloques: 65535. */
export const RECOVERY_CSV_BLOCKS = 26_280;
export const VAULT_PURPOSE = 9000;
export const DUST_SATS = 546;
const TX_OPTS = { allowUnknownInputs: true, allowUnknownOutputs: true } as const;

export type VaultNetworkName = 'mainnet' | 'signet' | 'regtest';
const NETWORKS = {
  mainnet: { bech32: 'bc', pubKeyHash: 0x00, scriptHash: 0x05, wif: 0x80 },
  signet: { bech32: 'tb', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef },
  regtest: { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef },
};
let NET = NETWORKS.mainnet;
/** Red para codificar direcciones (por defecto mainnet; regtest/signet para pruebas reales). */
export function setVaultNetwork(name: VaultNetworkName) {
  NET = NETWORKS[name];
}
const SEQUENCE_GUARDIAN_PATH = 0xfffffffe;
const SEQUENCE_DISABLE_FLAG = 1 << 31;
const SEQUENCE_TYPE_FLAG = 1 << 22;

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function fromHex(hex: string): Uint8Array {
  const clean = String(hex).trim();
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) {
    throw new Error('Hex inválido.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

export function normalizeMnemonic(m: string): string {
  return m.trim().toLowerCase().replace(/\s+/g, ' ');
}

const masterCache = new Map<string, HDKey>();
function masterFromMnemonic(mnemonic: string): HDKey {
  const key = normalizeMnemonic(mnemonic);
  let master = masterCache.get(key);
  if (!master) {
    master = HDKey.fromMasterSeed(mnemonicToSeedSync(key));
    masterCache.set(key, master);
  }
  return master;
}

export function clearVaultKeyCache() {
  masterCache.clear();
}

// ---------------------------------------------------------------------------
// Material por slot (lado usuario) y Guardián
// ---------------------------------------------------------------------------

export interface UserSlotMaterial {
  slot: number;
  multisigN: VaultTier;
  /** Llaves ordenadas lexicográficamente, como aparecen en el script. */
  pubkeys: Uint8Array[];
  privByPubHex: Map<string, Uint8Array>;
  userSecret: Uint8Array;
  userHash: Uint8Array;
}

export function deriveUserSlotMaterial(mnemonic: string, slot: number, multisigN: VaultTier): UserSlotMaterial {
  if (!Number.isInteger(slot) || slot < 0 || slot >= 0x80000000) throw new Error('Slot inválido.');
  const master = masterFromMnemonic(mnemonic);
  const privByPubHex = new Map<string, Uint8Array>();
  const pubkeys: Uint8Array[] = [];
  for (let k = 0; k < multisigN; k++) {
    const child = master.derive(`m/${VAULT_PURPOSE}'/0'/${slot}'/${k}'`);
    if (!child.privateKey || !child.publicKey) throw new Error('No se pudo derivar la llave de la bóveda.');
    pubkeys.push(child.publicKey);
    privByPubHex.set(toHex(child.publicKey), child.privateKey);
  }
  pubkeys.sort(compareBytes);
  const secretNode = master.derive(`m/${VAULT_PURPOSE}'/1'/${slot}'`);
  if (!secretNode.privateKey) throw new Error('No se pudo derivar el secreto de la bóveda.');
  const userSecret = sha256(new Uint8Array([...utf8('qpay/hashlock/v1'), ...secretNode.privateKey]));
  return { slot, multisigN, pubkeys, privByPubHex, userSecret, userHash: sha256(userSecret) };
}

/** Secreto del Guardián para un slot: HMAC de su semilla. Nunca sale del servidor salvo dentro de un gasto. */
export function guardianSecretFor(guardianSeedHex: string, accountId: string, slot: number): Uint8Array {
  return hmac(nobleSha256, fromHex(guardianSeedHex), utf8(`qpay/guardian/v1/${accountId}/${slot}`));
}

export function guardianHashFor(guardianSeedHex: string, accountId: string, slot: number): string {
  return toHex(sha256(guardianSecretFor(guardianSeedHex, accountId, slot)));
}

// ---------------------------------------------------------------------------
// Script de la bóveda
// ---------------------------------------------------------------------------

export interface VaultScriptParts {
  guardianHash: Uint8Array;
  csvBlocks: number;
  userHash: Uint8Array;
  pubkeys: Uint8Array[];
}

export function buildVaultWitnessScript(parts: VaultScriptParts): Uint8Array {
  const n = parts.pubkeys.length;
  if (![5, 10, 20].includes(n)) throw new Error('La bóveda admite 5, 10 o 20 llaves.');
  if (parts.guardianHash.length !== 32 || parts.userHash.length !== 32) throw new Error('Hash de 32 bytes requerido.');
  if (!Number.isInteger(parts.csvBlocks) || parts.csvBlocks < 1 || parts.csvBlocks > 0xffff) {
    throw new Error('CSV fuera de rango.');
  }
  return Script.encode([
    'IF',
    'SHA256',
    parts.guardianHash,
    'EQUALVERIFY',
    'ELSE',
    parts.csvBlocks,
    'CHECKSEQUENCEVERIFY',
    'DROP',
    'ENDIF',
    'SHA256',
    parts.userHash,
    'EQUALVERIFY',
    n,
    ...parts.pubkeys,
    n,
    'CHECKMULTISIG',
  ]);
}

function scriptNumber(item: unknown): number | null {
  if (typeof item === 'number') return item;
  if (item instanceof Uint8Array) {
    try {
      return Number(ScriptNum().decode(item));
    } catch {
      return null;
    }
  }
  return null;
}

/** Parser estricto: solo acepta exactamente la plantilla de la bóveda (se re-codifica y compara). */
export function parseVaultWitnessScript(ws: Uint8Array): VaultScriptParts {
  const d = Script.decode(ws);
  const fail = (): never => {
    throw new Error('El witnessScript no corresponde a la plantilla de bóveda Q-Pay.');
  };
  if (d.length < 20) return fail();
  const n = scriptNumber(d[12]);
  if (n === null || ![5, 10, 20].includes(n) || d.length !== 15 + n) return fail();
  const pubkeys = d.slice(13, 13 + n);
  const parts: VaultScriptParts = {
    guardianHash: d[2] as Uint8Array,
    csvBlocks: scriptNumber(d[5]) ?? -1,
    userHash: d[10] as Uint8Array,
    pubkeys: pubkeys as Uint8Array[],
  };
  if (!pubkeys.every((p) => p instanceof Uint8Array && p.length === 33)) fail();
  if (!(parts.guardianHash instanceof Uint8Array) || !(parts.userHash instanceof Uint8Array)) fail();
  let rebuilt: Uint8Array;
  try {
    rebuilt = buildVaultWitnessScript(parts);
  } catch {
    return fail();
  }
  if (!equalBytes(rebuilt, ws)) fail();
  return parts;
}

export interface VaultAddressInfo {
  slot: number;
  multisigN: VaultTier;
  address: string;
  witnessScript: Uint8Array;
}

export function deriveVaultAddress(
  mnemonic: string,
  slot: number,
  multisigN: VaultTier,
  guardianHashHex: string,
  csvBlocks = RECOVERY_CSV_BLOCKS
): VaultAddressInfo {
  const m = deriveUserSlotMaterial(mnemonic, slot, multisigN);
  const witnessScript = buildVaultWitnessScript({
    guardianHash: fromHex(guardianHashHex),
    csvBlocks,
    userHash: m.userHash,
    pubkeys: m.pubkeys,
  });
  return { slot, multisigN, address: p2wsh({ type: 'unknown', script: witnessScript }, NET).address, witnessScript };
}

export function isWshAddress(address: string): boolean {
  try {
    return Address(NET).decode(address).type === 'wsh';
  } catch {
    return false;
  }
}

export function addressToScript(address: string): Uint8Array {
  return OutScript.encode(Address(NET).decode(address));
}

export function scriptToAddress(script: Uint8Array): string | null {
  try {
    return Address(NET).encode(OutScript.decode(script));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Tamaños y fees
// ---------------------------------------------------------------------------

function compactSizeLen(n: number) {
  return n < 0xfd ? 1 : n <= 0xffff ? 3 : 5;
}

export function vaultInputVbytes(multisigN: number, path: 'guardian' | 'recovery' = 'guardian'): number {
  const scriptLen = 81 + 34 * multisigN + (multisigN > 16 ? 2 : 0);
  const items = [0, ...Array(multisigN).fill(72), 32, ...(path === 'guardian' ? [32, 1] : [0]), scriptLen];
  const witness = compactSizeLen(items.length) + items.reduce((s, len) => s + compactSizeLen(len) + len, 0);
  return 41 + Math.ceil(witness / 4);
}

export function estimateSpendVbytes(inputs: Array<{ kind: 'vault' | 'p2tr'; multisigN: number }>, outputs: number, path: 'guardian' | 'recovery' = 'guardian') {
  let vb = 11 + outputs * 43; // salidas P2WSH (43 vB)
  for (const i of inputs) vb += i.kind === 'vault' ? vaultInputVbytes(i.multisigN, path) : 58;
  return vb;
}

// ---------------------------------------------------------------------------
// Construcción y firma del lado del usuario
// ---------------------------------------------------------------------------

export interface SpendInputSpec {
  txid: string;
  vout: number;
  amountSats: number;
  kind: 'vault' | 'p2tr';
  slot: number;
  multisigN: number;
  /** H_guardian del slot (requerido para entradas de bóveda). */
  guardianHashHex?: string;
}

export type InputWitnessPayload =
  | { kind: 'vault'; witnessScriptHex: string; sigsHex: string[]; userSecretHex: string }
  | { kind: 'p2tr'; sigHex: string };

export interface BuiltSpend {
  txid: string;
  unsignedTxHex: string;
  inputWitnesses: InputWitnessPayload[];
  /** Solo en rama de rescate: transacción completa lista para difundir sin el Guardián. */
  fullTxHex?: string;
  vbytes: number;
}

export function buildAndSignSpend(params: {
  mnemonic: string;
  inputs: SpendInputSpec[];
  outputs: Array<{ address: string; amountSats: number }>;
  path: 'guardian' | 'recovery';
  csvBlocks?: number;
}): BuiltSpend {
  const { mnemonic, inputs, outputs, path } = params;
  const csvBlocks = params.csvBlocks ?? RECOVERY_CSV_BLOCKS;
  if (inputs.length === 0) throw new Error('No hay entradas.');
  if (outputs.length === 0) throw new Error('No hay salidas.');

  const tx = new Transaction({ version: 2, ...TX_OPTS });
  const master = masterFromMnemonic(mnemonic);
  const scripts: Array<{ ws: Uint8Array; material: UserSlotMaterial } | null> = [];

  for (const input of inputs) {
    if (input.kind === 'vault') {
      if (!input.guardianHashHex) throw new Error(`Falta H_guardian del slot ${input.slot}.`);
      const material = deriveUserSlotMaterial(mnemonic, input.slot, input.multisigN as VaultTier);
      const ws = buildVaultWitnessScript({
        guardianHash: fromHex(input.guardianHashHex),
        csvBlocks,
        userHash: material.userHash,
        pubkeys: material.pubkeys,
      });
      tx.addInput({
        txid: fromHex(input.txid),
        index: input.vout,
        sequence: path === 'recovery' ? csvBlocks : SEQUENCE_GUARDIAN_PATH,
        witnessUtxo: { script: p2wsh({ type: 'unknown', script: ws }, NET).script, amount: BigInt(input.amountSats) },
      });
      scripts.push({ ws, material });
    } else {
      if (path === 'recovery') throw new Error('El rescate CSV solo aplica a entradas de bóveda.');
      const child = master.derive(`m/86'/0'/0'/0/${input.slot}`);
      if (!child.privateKey) throw new Error('No se pudo derivar la llave Taproot.');
      const pay = p2tr(pubSchnorr(child.privateKey), undefined, NET);
      tx.addInput({
        txid: fromHex(input.txid),
        index: input.vout,
        sequence: SEQUENCE_GUARDIAN_PATH,
        witnessUtxo: { script: pay.script, amount: BigInt(input.amountSats) },
        tapInternalKey: pay.tapInternalKey,
      });
      scripts.push(null);
    }
  }
  for (const o of outputs) {
    if (!Number.isInteger(o.amountSats) || o.amountSats < DUST_SATS) throw new Error('Salida por debajo del dust.');
    tx.addOutputAddress(o.address, BigInt(o.amountSats), NET);
  }

  const unsignedTxHex = toHex(tx.toBytes(true, false));
  const txid = tx.id;
  const inputWitnesses: InputWitnessPayload[] = [];

  for (let i = 0; i < inputs.length; i++) {
    const s = scripts[i];
    if (s) {
      const z = tx.preimageWitnessV0(i, s.ws, SigHash.ALL, BigInt(inputs[i].amountSats));
      const sigsHex = s.material.pubkeys.map((pk) => {
        const priv = s.material.privByPubHex.get(toHex(pk))!;
        return toHex(new Uint8Array([...signECDSA(z, priv, true), SigHash.ALL]));
      });
      inputWitnesses.push({
        kind: 'vault',
        witnessScriptHex: toHex(s.ws),
        sigsHex,
        userSecretHex: toHex(s.material.userSecret),
      });
    } else {
      const child = master.derive(`m/86'/0'/0'/0/${inputs[i].slot}`);
      tx.signIdx(child.privateKey!, i);
      const sig = tx.getInput(i).tapKeySig;
      if (!sig) throw new Error('No se pudo firmar la entrada Taproot.');
      inputWitnesses.push({ kind: 'p2tr', sigHex: toHex(sig) });
    }
  }

  const result: BuiltSpend = {
    txid,
    unsignedTxHex,
    inputWitnesses,
    vbytes: estimateSpendVbytes(
      inputs.map((i) => ({ kind: i.kind, multisigN: i.multisigN })),
      outputs.length,
      path
    ),
  };

  if (path === 'recovery') {
    const full = Transaction.fromRaw(fromHex(unsignedTxHex), TX_OPTS);
    inputWitnesses.forEach((w, i) => {
      if (w.kind !== 'vault') return;
      full.updateInput(i, {
        finalScriptWitness: recoveryPathWitness(w.sigsHex.map(fromHex), fromHex(w.userSecretHex), fromHex(w.witnessScriptHex)),
      });
    });
    result.fullTxHex = full.hex;
  }
  return result;
}

export function guardianPathWitness(sigs: Uint8Array[], userSecret: Uint8Array, guardianSecret: Uint8Array, ws: Uint8Array) {
  return [new Uint8Array(0), ...sigs, userSecret, guardianSecret, new Uint8Array([1]), ws];
}

export function recoveryPathWitness(sigs: Uint8Array[], userSecret: Uint8Array, ws: Uint8Array) {
  return [new Uint8Array(0), ...sigs, userSecret, new Uint8Array(0), ws];
}

// ---------------------------------------------------------------------------
// Verificación (Guardián y enclave del minero). Implementa la semántica de consenso
// de esta plantilla concreta; no es un intérprete general de Bitcoin Script.
// ---------------------------------------------------------------------------

export interface Prevout {
  address: string;
  amountSats: number;
  kind: 'vault' | 'p2tr';
  /** Antigüedad (en bloques) del UTXO; necesaria para la rama de rescate. */
  ageBlocks?: number;
}

export interface InputVerification {
  inputIndex: number;
  kind: 'vault' | 'p2tr';
  path: 'guardian' | 'recovery' | 'taproot_key';
  multisigN: number;
  scriptHashMatched: boolean;
  userHashlock: boolean | null;
  guardianHashlock: boolean | null;
  csvSatisfied: boolean | null;
  sigsVerified: number;
  sigsRequired: number;
  sighashHex: string;
  guardianHashHex: string | null;
}

export function parseTx(hex: string): Transaction {
  return Transaction.fromRaw(fromHex(hex), TX_OPTS);
}

export function verifyInput(tx: Transaction, idx: number, prevouts: Prevout[]): InputVerification {
  const prev = prevouts[idx];
  const input = tx.getInput(idx);
  const wit = input.finalScriptWitness;
  if (!wit || wit.length === 0) throw new Error(`Entrada #${idx}: falta witness.`);
  const decoded = Address(NET).decode(prev.address);

  if (prev.kind === 'p2tr') {
    if (decoded.type !== 'tr' || wit.length !== 1) throw new Error(`Entrada #${idx}: Taproot inválido.`);
    const sig = wit[0];
    if (sig.length !== 64 && !(sig.length === 65 && sig[64] === SigHash.ALL)) {
      throw new Error(`Entrada #${idx}: firma Schnorr inválida.`);
    }
    const hashType = sig.length === 64 ? SigHash.DEFAULT : SigHash.ALL;
    const msg = tx.preimageWitnessV1(
      idx,
      prevouts.map((p) => addressToScript(p.address)),
      hashType,
      prevouts.map((p) => BigInt(p.amountSats))
    );
    const ok = schnorr.verify(sig.slice(0, 64), msg, decoded.pubkey);
    if (!ok) throw new Error(`Entrada #${idx}: firma Schnorr rechazada.`);
    return {
      inputIndex: idx,
      kind: 'p2tr',
      path: 'taproot_key',
      multisigN: 1,
      scriptHashMatched: true,
      userHashlock: null,
      guardianHashlock: null,
      csvSatisfied: null,
      sigsVerified: 1,
      sigsRequired: 1,
      sighashHex: toHex(msg),
      guardianHashHex: null,
    };
  }

  if (decoded.type !== 'wsh') throw new Error(`Entrada #${idx}: la dirección no es P2WSH.`);
  const ws = wit[wit.length - 1];
  if (!equalBytes(sha256(ws), decoded.hash)) throw new Error(`Entrada #${idx}: SHA256(witnessScript) no coincide.`);
  const parts = parseVaultWitnessScript(ws);
  const n = parts.pubkeys.length;
  const selector = wit[wit.length - 2];

  let path: 'guardian' | 'recovery';
  let userSecret: Uint8Array;
  let sigs: Uint8Array[];
  let csvSatisfied: boolean | null = null;
  let guardianHashlock: boolean | null = null;

  if (selector.length === 1 && selector[0] === 1) {
    path = 'guardian';
    if (wit.length !== n + 5) throw new Error(`Entrada #${idx}: witness de tamaño inesperado.`);
    const gSecret = wit[wit.length - 3];
    guardianHashlock = gSecret.length === 32 && equalBytes(sha256(gSecret), parts.guardianHash);
    if (!guardianHashlock) throw new Error(`Entrada #${idx}: secreto del Guardián inválido.`);
    userSecret = wit[wit.length - 4];
    sigs = wit.slice(1, 1 + n);
  } else if (selector.length === 0) {
    path = 'recovery';
    if (wit.length !== n + 4) throw new Error(`Entrada #${idx}: witness de tamaño inesperado.`);
    const seq = input.sequence ?? 0xffffffff;
    const seqOk =
      tx.version >= 2 &&
      (seq & SEQUENCE_DISABLE_FLAG) === 0 &&
      (seq & SEQUENCE_TYPE_FLAG) === 0 &&
      (seq & 0xffff) >= parts.csvBlocks;
    const ageOk = (prev.ageBlocks ?? -1) >= (seq & 0xffff);
    csvSatisfied = seqOk && ageOk;
    if (!seqOk) throw new Error(`Entrada #${idx}: nSequence no cumple el CSV del script.`);
    if (!ageOk) {
      throw new Error(
        `Entrada #${idx}: la rama de rescate requiere ${parts.csvBlocks} bloques de antigüedad (tiene ${prev.ageBlocks ?? 0}).`
      );
    }
    userSecret = wit[wit.length - 3];
    sigs = wit.slice(1, 1 + n);
  } else {
    throw new Error(`Entrada #${idx}: selector OP_IF no mínimo.`);
  }

  if (wit[0].length !== 0) throw new Error(`Entrada #${idx}: el dummy de CHECKMULTISIG debe ser vacío.`);
  const userHashlock = userSecret.length === 32 && equalBytes(sha256(userSecret), parts.userHash);
  if (!userHashlock) throw new Error(`Entrada #${idx}: secreto del usuario inválido.`);

  const z = tx.preimageWitnessV0(idx, ws, SigHash.ALL, BigInt(prev.amountSats));
  let verified = 0;
  for (let k = 0; k < n; k++) {
    const s = sigs[k];
    if (!s || s.length < 9 || s[s.length - 1] !== SigHash.ALL) {
      throw new Error(`Entrada #${idx}: firma #${k + 1} sin SIGHASH_ALL.`);
    }
    let ok = false;
    try {
      ok = secp256k1.verify(s.slice(0, -1), z, parts.pubkeys[k], { format: 'der', prehash: false, lowS: true });
    } catch {
      ok = false;
    }
    if (!ok) throw new Error(`Entrada #${idx}: firma ECDSA #${k + 1} inválida.`);
    verified++;
  }

  return {
    inputIndex: idx,
    kind: 'vault',
    path,
    multisigN: n,
    scriptHashMatched: true,
    userHashlock,
    guardianHashlock,
    csvSatisfied,
    sigsVerified: verified,
    sigsRequired: n,
    sighashHex: toHex(z),
    guardianHashHex: toHex(parts.guardianHash),
  };
}

export function verifyTransaction(tx: Transaction, prevouts: Prevout[]) {
  if (tx.inputsLength !== prevouts.length) throw new Error('Cantidad de entradas inesperada.');
  const inputs = prevouts.map((_, i) => verifyInput(tx, i, prevouts));
  const totalIn = prevouts.reduce((s, p) => s + p.amountSats, 0);
  const outputs: Array<{ vout: number; address: string | null; amountSats: number }> = [];
  for (let i = 0; i < tx.outputsLength; i++) {
    const o = tx.getOutput(i);
    outputs.push({ vout: i, address: o.script ? scriptToAddress(o.script) : null, amountSats: Number(o.amount ?? 0n) });
  }
  const totalOut = outputs.reduce((s, o) => s + o.amountSats, 0);
  return { inputs, outputs, totalIn, totalOut, feeSats: totalIn - totalOut, vsize: tx.vsize };
}
