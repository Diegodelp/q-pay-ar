/**
 * Sismógrafo cuántico (fase 2): canarios on-chain + respuesta automática pre-autorizada.
 *
 * - Escalera global: UTXOs Taproot cuya llave privada está, a propósito, en [1, 2^k).
 *   Clásicamente cuesta ~2^(k/2) (canguro de Pollard). Con Shor para logaritmos cortos
 *   (Ekerå–Håstad) los qubits necesarios crecen con k, así que los peldaños bajos caerían
 *   antes que una llave completa de 256 bits. Que se mueva un peldaño alto es evidencia
 *   temprana de un atacante cuántico.
 * - Canario personal: UTXO cebo derivado de la semilla del usuario. Si se mueve sin su firma,
 *   la semilla se filtró o la llave se rompió.
 *
 * En la demo los canarios son simulados y el disparo se provoca a mano. En producción el
 * monitor observaría estas direcciones con un nodo propio (filtros de bloque / scantxoutset).
 */
import crypto from 'node:crypto';
import { p2tr } from '@scure/btc-signer/payment.js';
import { pubSchnorr } from '@scure/btc-signer/utils.js';
import { db } from './db.ts';
import { SecurityMode } from '../src/types/wallet.ts';

export const LADDER_RUNGS = [136, 152, 168, 184, 200, 256] as const;
export const PERSONAL_CANARY_SATS = 10_000;

export type SeismicLevel = 0 | 1 | 2 | 3;

export interface CanaryRow {
  id: string;
  kind: 'ladder' | 'personal';
  account_id: string | null;
  rung_bits: number | null;
  derivation_index: number | null;
  address: string;
  amount_sats: number;
  status: 'armed' | 'tripped' | 'retired';
  armed_at: string;
  tripped_at: string | null;
  tripped_txid: string | null;
}

export interface AutoPolicyRow {
  account_id: string;
  threshold: number;
  target_mode: SecurityMode;
  ml_dsa_signature: string;
  signed_payload_json: string;
  created_at: string;
}

export interface PresignedSweepRow {
  id: string;
  account_id: string;
  txid: string;
  tx_hex: string;
  input_ids_json: string;
  ml_dsa_signature: string;
  signed_payload_json: string;
  status: 'held' | 'broadcast' | 'stale' | 'replaced';
  created_at: string;
  broadcast_at: string | null;
}

export interface SeismicEventRow {
  id: string;
  canary_id: string;
  account_id: string | null;
  level: number;
  detail: string;
  created_at: string;
}

db.exec(`
  CREATE TABLE IF NOT EXISTS canaries (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
    rung_bits INTEGER,
    derivation_index INTEGER,
    address TEXT NOT NULL UNIQUE,
    amount_sats INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'armed',
    armed_at TEXT NOT NULL,
    tripped_at TEXT,
    tripped_txid TEXT
  );
  CREATE TABLE IF NOT EXISTS auto_policies (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    threshold INTEGER NOT NULL,
    target_mode TEXT NOT NULL,
    ml_dsa_signature TEXT NOT NULL,
    signed_payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS presigned_sweeps (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    txid TEXT NOT NULL,
    tx_hex TEXT NOT NULL,
    input_ids_json TEXT NOT NULL,
    ml_dsa_signature TEXT NOT NULL,
    signed_payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    broadcast_at TEXT
  );
  CREATE TABLE IF NOT EXISTS seismic_events (
    id TEXT PRIMARY KEY,
    canary_id TEXT NOT NULL,
    account_id TEXT,
    level INTEGER NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_canaries_kind ON canaries(kind, status);
  CREATE INDEX IF NOT EXISTS idx_sweeps_account ON presigned_sweeps(account_id, status);
`);

/** Nivel que implica el movimiento de un peldaño de k bits. */
export function levelForRung(bits: number): SeismicLevel {
  if (bits >= 200) return 3; // ningún método clásico conocido se acerca a 2^100
  if (bits >= 160) return 2; // 2^80+ pasos: fuera del alcance clásico práctico
  return 1; // un actor clásico muy grande podría lograrlo: vigilar
}

export const LEVEL_LABELS: Record<SeismicLevel, string> = {
  0: 'Calma',
  1: 'Temblor',
  2: 'Sismo',
  3: 'Terremoto',
};

/** Llave privada aleatoria en [1, 2^bits), codificada en 32 bytes. */
function reducedRangeKey(bits: number): Uint8Array {
  const n = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
  for (;;) {
    const raw = BigInt('0x' + crypto.randomBytes(32).toString('hex'));
    const k = bits >= 256 ? raw : raw & ((1n << BigInt(bits)) - 1n);
    if (k === 0n || k >= n) continue;
    return Uint8Array.from(Buffer.from(k.toString(16).padStart(64, '0'), 'hex'));
  }
}

/**
 * Crea un peldaño nuevo. La llave privada se descarta: en producción el operador financiaría
 * la dirección y publicaría solo el rango; nadie (ni el operador) conserva la llave.
 */
function armLadderRung(bits: number) {
  const priv = reducedRangeKey(bits);
  const address = p2tr(pubSchnorr(priv)).address!;
  priv.fill(0);
  db.prepare(
    `INSERT INTO canaries (id, kind, rung_bits, address, amount_sats, status, armed_at)
     VALUES (?, 'ladder', ?, ?, ?, 'armed', ?)`
  ).run(`can_${crypto.randomUUID()}`, bits, address, 50_000 + bits * 500, new Date().toISOString());
}

export function seedLadder() {
  for (const bits of LADDER_RUNGS) {
    const exists = db.prepare(`SELECT 1 FROM canaries WHERE kind = 'ladder' AND rung_bits = ? AND status = 'armed'`).get(bits);
    const trippedLive = db.prepare(`SELECT 1 FROM canaries WHERE kind = 'ladder' AND rung_bits = ? AND status = 'tripped'`).get(bits);
    if (!exists && !trippedLive) armLadderRung(bits);
  }
}

/** Reemplaza un peldaño disparado por uno nuevo (el disparado queda en el historial). */
export function rearmLadderRung(canaryId: string) {
  const c = db.prepare(`SELECT * FROM canaries WHERE id = ? AND kind = 'ladder'`).get(canaryId) as CanaryRow | undefined;
  if (!c || c.status !== 'tripped') return false;
  db.transaction(() => {
    db.prepare(`UPDATE canaries SET status = 'retired' WHERE id = ?`).run(c.id);
    armLadderRung(c.rung_bits!);
  })();
  return true;
}

export function globalLevel(): SeismicLevel {
  const rows = db.prepare(`SELECT rung_bits FROM canaries WHERE kind = 'ladder' AND status = 'tripped'`).all() as Array<{ rung_bits: number }>;
  return rows.reduce<SeismicLevel>((max, r) => Math.max(max, levelForRung(r.rung_bits)) as SeismicLevel, 0);
}

export function personalTripped(accountId: string): boolean {
  return Boolean(db.prepare(`SELECT 1 FROM canaries WHERE kind = 'personal' AND account_id = ? AND status = 'tripped'`).get(accountId));
}

/** Nivel efectivo para una cuenta: el global, o 3 si su canario personal se movió. */
export function accountLevel(accountId: string): SeismicLevel {
  return personalTripped(accountId) ? 3 : globalLevel();
}

const MODE_RANK: Record<SecurityMode, number> = { NORMAL: 0, WARNING: 1, QUANTUM_ALERT: 2 };
export function stricterMode(a: SecurityMode, b: SecurityMode): SecurityMode {
  return MODE_RANK[a] >= MODE_RANK[b] ? a : b;
}

export function recordEvent(canaryId: string, accountId: string | null, level: number, detail: string) {
  db.prepare(`INSERT INTO seismic_events (id, canary_id, account_id, level, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)`).run(
    `evt_${crypto.randomUUID()}`,
    canaryId,
    accountId,
    level,
    detail,
    new Date().toISOString()
  );
}

export function serializeCanary(c: CanaryRow) {
  return {
    id: c.id,
    kind: c.kind,
    rungBits: c.rung_bits,
    derivationIndex: c.derivation_index,
    address: c.address,
    amountSats: c.amount_sats,
    status: c.status,
    armedAt: c.armed_at,
    trippedAt: c.tripped_at,
    trippedTxid: c.tripped_txid,
    impliedLevel: c.kind === 'personal' ? 3 : levelForRung(c.rung_bits!),
  };
}
