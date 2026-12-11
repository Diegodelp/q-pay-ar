import Database from 'better-sqlite3';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { deriveVaultAddress, guardianHashFor } from '../src/lib/pqVault.ts';
import { encapsulateMemo, generateUserPQKeys, signCanonicalPayload } from '../src/lib/pqCrypto.ts';
import { createBip39Mnemonic } from '../src/lib/btcHd.ts';

export interface AccountRow {
  id: string;
  alias: string;
  display_name: string;
  lightning_sats: number;
  usdc_balance: number;
  security_mode: 'NORMAL' | 'WARNING' | 'QUANTUM_ALERT';
  default_multisig_n: number;
  next_slot: number;
  receive_address: string | null;
  genesis_credited: number;
  ml_kem_public_key: string;
  ml_dsa_public_key: string;
  guardian_ml_kem_public_key: string;
  encrypted_vault_blob: string;
  auth_salt: string;
  auth_iter: number;
  auth_verifier: string;
  is_system: number;
  is_merchant: number;
  created_at: string;
}

export interface GuardianKeyRow {
  account_id: string;
  guardian_seed_hex: string;
  ml_kem_secret_key: string;
}

export interface VaultAddressRow {
  address: string;
  account_id: string;
  slot: number;
  multisig_n: number;
  status: 'free' | 'pinned' | 'reserved' | 'used' | 'retired';
  reserved_by: string | null;
  created_at: string;
}

export interface UtxoRow {
  id: string;
  account_id: string;
  txid: string;
  vout: number;
  address: string;
  script_type: 'pq_vault' | 'p2tr_exposed';
  slot: number;
  multisig_n: number;
  amount_sats: number;
  status: 'virgin' | 'spent';
  exposed: number;
  confirmed_height: number;
  spent_in_txid: string | null;
  created_at: string;
}

export interface LedgerRow {
  id: string;
  tx_type: string;
  sender_id: string;
  recipient_id: string;
  sender_alias: string;
  recipient_alias: string;
  asset: 'BTC' | 'LN' | 'USDC';
  amount: number;
  secondary_asset: string | null;
  secondary_amount: number | null;
  btc_usd_rate: number | null;
  btc_txid: string | null;
  btc_raw_hex: string | null;
  fee_sats: number | null;
  co_signed_by_guardian: number;
  broadcast_mode: 'private_pool' | null;
  miner_tunnel_ciphertext: string | null;
  miner_tunnel_iv: string | null;
  miner_tunnel_encrypted_tx: string | null;
  miner_pool_alias: string | null;
  miner_receipt_signature: string | null;
  miner_receipt_pubkey: string | null;
  miner_receipt_payload_json: string | null;
  ml_dsa_signature: string;
  sender_ml_dsa_public_key: string;
  signed_payload_json: string;
  ml_kem_ciphertext: string | null;
  memo_iv: string | null;
  encrypted_memo: string | null;
  created_at: string;
}

// Base nueva (v4): archivo distinto para no tocar datos de versiones anteriores.
export const dataDir = path.resolve(process.env.DATA_DIR || path.join(process.cwd(), 'data'));
fs.mkdirSync(dataDir, { recursive: true });
export const db = new Database(path.join(dataDir, 'qpay-v4.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ---------------------------------------------------------------------------
// Cifrado en reposo de los secretos del Guardián (y de las cuentas del sistema).
// AES-256-GCM con una clave maestra que NO vive en la base. Cada valor lleva IV propio y
// queda ligado (AAD) a su cuenta y campo: una fila copiada a otra cuenta no descifra.
// ---------------------------------------------------------------------------

function loadGuardianMasterKey(): Buffer {
  const env = process.env.GUARDIAN_MASTER_KEY;
  if (env) {
    if (!/^[0-9a-fA-F]{64}$/.test(env)) throw new Error('GUARDIAN_MASTER_KEY tiene que ser 64 caracteres hex (32 bytes).');
    return Buffer.from(env, 'hex');
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('GUARDIAN_MASTER_KEY es obligatoria en producción (64 caracteres hex).');
  }
  // Solo desarrollo: clave en un archivo aparte. Sigue estando en el mismo disco, así que no protege
  // contra quien se lleve la carpeta entera; sí contra quien se lleve solo el .sqlite o un backup de él.
  const file = path.join(dataDir, 'guardian-master.DEV-ONLY.key');
  if (fs.existsSync(file)) return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  const k = crypto.randomBytes(32);
  fs.writeFileSync(file, k.toString('hex'), { mode: 0o600 });
  console.warn(`[guardián] Sin GUARDIAN_MASTER_KEY: generé una clave de desarrollo en ${file}. No usar en producción.`);
  return k;
}

const GUARDIAN_MASTER_KEY = loadGuardianMasterKey();
const SEAL_PREFIX = 'gk1:';

export function sealSecret(accountId: string, field: string, plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', GUARDIAN_MASTER_KEY, iv);
  c.setAAD(Buffer.from(`qpay/guardian-at-rest/v1|${accountId}|${field}`));
  const ct = Buffer.concat([c.update(plaintext, 'utf8'), c.final()]);
  return SEAL_PREFIX + Buffer.concat([iv, ct, c.getAuthTag()]).toString('base64');
}

export function openSecret(accountId: string, field: string, stored: string): string {
  if (!stored.startsWith(SEAL_PREFIX)) throw new Error(`Secreto sin cifrar en ${field}.`);
  const raw = Buffer.from(stored.slice(SEAL_PREFIX.length), 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', GUARDIAN_MASTER_KEY, raw.subarray(0, 12));
  d.setAAD(Buffer.from(`qpay/guardian-at-rest/v1|${accountId}|${field}`));
  d.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]).toString('utf8');
}

db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    alias TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    lightning_sats INTEGER NOT NULL DEFAULT 0,
    usdc_balance REAL NOT NULL DEFAULT 0,
    security_mode TEXT NOT NULL DEFAULT 'NORMAL',
    default_multisig_n INTEGER NOT NULL DEFAULT 5,
    next_slot INTEGER NOT NULL DEFAULT 0,
    receive_address TEXT,
    genesis_credited INTEGER NOT NULL DEFAULT 0,
    ml_kem_public_key TEXT NOT NULL,
    ml_dsa_public_key TEXT NOT NULL,
    guardian_ml_kem_public_key TEXT NOT NULL,
    encrypted_vault_blob TEXT NOT NULL,
    auth_salt TEXT NOT NULL,
    auth_iter INTEGER NOT NULL,
    auth_verifier TEXT NOT NULL,
    is_system INTEGER NOT NULL DEFAULT 0,
    is_merchant INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );

  -- Secretos del Guardián. En producción esto vive en otro servidor/HSM, no en esta base.
  CREATE TABLE IF NOT EXISTS guardian_keys (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    guardian_seed_hex TEXT NOT NULL,
    ml_kem_secret_key TEXT NOT NULL
  );

  -- Solo direcciones (SHA-256 del script). Nunca llaves públicas ni scripts de UTXOs sin gastar.
  CREATE TABLE IF NOT EXISTS vault_addresses (
    address TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL,
    multisig_n INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'free',
    reserved_by TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (account_id, slot)
  );

  CREATE TABLE IF NOT EXISTS utxos (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    txid TEXT NOT NULL,
    vout INTEGER NOT NULL,
    address TEXT NOT NULL,
    script_type TEXT NOT NULL,
    slot INTEGER NOT NULL,
    multisig_n INTEGER NOT NULL,
    amount_sats INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'virgin',
    exposed INTEGER NOT NULL DEFAULT 0,
    confirmed_height INTEGER NOT NULL,
    spent_in_txid TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (txid, vout)
  );

  CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS auth_challenges (
    nonce TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS ledger (
    id TEXT PRIMARY KEY,
    tx_type TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    sender_alias TEXT NOT NULL,
    recipient_alias TEXT NOT NULL,
    asset TEXT NOT NULL,
    amount REAL NOT NULL,
    secondary_asset TEXT,
    secondary_amount REAL,
    btc_usd_rate REAL,
    btc_txid TEXT,
    btc_raw_hex TEXT,
    fee_sats INTEGER,
    co_signed_by_guardian INTEGER NOT NULL DEFAULT 0,
    broadcast_mode TEXT,
    miner_tunnel_ciphertext TEXT,
    miner_tunnel_iv TEXT,
    miner_tunnel_encrypted_tx TEXT,
    miner_pool_alias TEXT,
    miner_receipt_signature TEXT,
    miner_receipt_pubkey TEXT,
    miner_receipt_payload_json TEXT,
    ml_dsa_signature TEXT NOT NULL,
    sender_ml_dsa_public_key TEXT NOT NULL,
    signed_payload_json TEXT NOT NULL,
    ml_kem_ciphertext TEXT,
    memo_iv TEXT,
    encrypted_memo TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS system_keys (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    mnemonic TEXT NOT NULL,
    ml_dsa_secret_key TEXT NOT NULL,
    ml_kem_secret_key TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_utxos_account ON utxos(account_id, status);
  CREATE INDEX IF NOT EXISTS idx_utxos_address ON utxos(address);
  CREATE INDEX IF NOT EXISTS idx_addr_account ON vault_addresses(account_id, status, slot);
  CREATE INDEX IF NOT EXISTS idx_ledger_sender ON ledger(sender_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_ledger_recipient ON ledger(recipient_id, created_at DESC);
  CREATE TABLE IF NOT EXISTS guardian_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`);

// La base recuerda con qué clave se cifró: arrancar con otra clave falla de inmediato
// (en vez de fallar más tarde, en medio de un gasto).
(() => {
  const check = db.prepare(`SELECT v FROM guardian_meta WHERE k = 'key_check'`).get() as { v: string } | undefined;
  if (check) {
    try {
      if (openSecret('meta', 'key_check', check.v) !== 'qpay-guardian-ok') throw new Error();
    } catch {
      throw new Error('GUARDIAN_MASTER_KEY no corresponde a esta base: no se pueden abrir los secretos del Guardián.');
    }
  } else {
    db.prepare(`INSERT INTO guardian_meta (k, v) VALUES ('key_check', ?)`).run(sealSecret('meta', 'key_check', 'qpay-guardian-ok'));
  }
  // Migración: cifra filas que hayan quedado en claro de versiones anteriores.
  db.transaction(() => {
    const gks = db.prepare('SELECT * FROM guardian_keys').all() as GuardianKeyRow[];
    for (const g of gks) {
      if (!g.guardian_seed_hex.startsWith(SEAL_PREFIX)) {
        db.prepare('UPDATE guardian_keys SET guardian_seed_hex = ?, ml_kem_secret_key = ? WHERE account_id = ?').run(
          sealSecret(g.account_id, 'guardian_seed', g.guardian_seed_hex),
          sealSecret(g.account_id, 'guardian_ml_kem_sk', g.ml_kem_secret_key),
          g.account_id
        );
      }
    }
    const sks = db.prepare('SELECT * FROM system_keys').all() as Array<{ account_id: string; mnemonic: string; ml_dsa_secret_key: string; ml_kem_secret_key: string }>;
    for (const k of sks) {
      if (!k.mnemonic.startsWith(SEAL_PREFIX)) {
        db.prepare('UPDATE system_keys SET mnemonic = ?, ml_dsa_secret_key = ?, ml_kem_secret_key = ? WHERE account_id = ?').run(
          sealSecret(k.account_id, 'system_mnemonic', k.mnemonic),
          sealSecret(k.account_id, 'system_ml_dsa_sk', k.ml_dsa_secret_key),
          sealSecret(k.account_id, 'system_ml_kem_sk', k.ml_kem_secret_key),
          k.account_id
        );
      }
    }
  })();
})();

export function insertGuardianKeys(accountId: string, guardianSeedHex: string, mlKemSecretKeyB64: string) {
  db.prepare('INSERT INTO guardian_keys (account_id, guardian_seed_hex, ml_kem_secret_key) VALUES (?, ?, ?)').run(
    accountId,
    sealSecret(accountId, 'guardian_seed', guardianSeedHex),
    sealSecret(accountId, 'guardian_ml_kem_sk', mlKemSecretKeyB64)
  );
}

export function randomTxidHex(): string {
  return crypto.randomBytes(32).toString('hex');
}

// ---------------------------------------------------------------------------
// Cadena simulada: altura de bloque derivada del reloj (10 min por bloque por defecto).
// ---------------------------------------------------------------------------
const CHAIN_EPOCH_MS = Date.UTC(2026, 0, 1);
export const SIM_SECONDS_PER_BLOCK = Math.max(0.001, Number(process.env.SIM_SECONDS_PER_BLOCK) || 600);
export function chainHeight(): number {
  return Math.floor((Date.now() - CHAIN_EPOCH_MS) / 1000 / SIM_SECONDS_PER_BLOCK);
}

export function utxoBalance(accountId: string): number {
  const r = db
    .prepare(`SELECT COALESCE(SUM(amount_sats),0) AS t FROM utxos WHERE account_id = ? AND status = 'virgin'`)
    .get(accountId) as { t: number };
  return r.t;
}

export function getGuardian(accountId: string): GuardianKeyRow {
  const gk = db.prepare('SELECT * FROM guardian_keys WHERE account_id = ?').get(accountId) as GuardianKeyRow | undefined;
  if (!gk) throw new Error('Guardián no disponible para la cuenta.');
  try {
    return {
      account_id: gk.account_id,
      guardian_seed_hex: openSecret(accountId, 'guardian_seed', gk.guardian_seed_hex),
      ml_kem_secret_key: openSecret(accountId, 'guardian_ml_kem_sk', gk.ml_kem_secret_key),
    };
  } catch {
    // Fila alterada, copiada de otra cuenta o cifrada con otra clave.
    console.error(`[guardián] No se pudieron abrir los secretos de la cuenta ${accountId}.`);
    throw new Error('Secretos del Guardián ilegibles.');
  }
}

/** Fija (pin) la dirección de recepción visible de la cuenta: la primera libre. */
export function pinNextReceiveAddress(accountId: string): string | null {
  const next = db
    .prepare(`SELECT address FROM vault_addresses WHERE account_id = ? AND status = 'free' ORDER BY slot ASC LIMIT 1`)
    .get(accountId) as { address: string } | undefined;
  if (!next) {
    db.prepare(`UPDATE accounts SET receive_address = NULL WHERE id = ?`).run(accountId);
    return null;
  }
  db.prepare(`UPDATE vault_addresses SET status = 'pinned' WHERE address = ?`).run(next.address);
  db.prepare(`UPDATE accounts SET receive_address = ? WHERE id = ?`).run(next.address, accountId);
  return next.address;
}

export function freeAddressCount(accountId: string): number {
  return (
    db
      .prepare(`SELECT COUNT(*) AS c FROM vault_addresses WHERE account_id = ? AND status = 'free'`)
      .get(accountId) as { c: number }
  ).c;
}

/** Cuentas de sistema (demo): el servidor tiene su semilla y genera sus direcciones. */
export function topUpSystemAddresses(accountId: string, min = 5, batch = 20) {
  const sys = db.prepare('SELECT mnemonic FROM system_keys WHERE account_id = ?').get(accountId) as
    | { mnemonic: string }
    | undefined;
  if (!sys || freeAddressCount(accountId) >= min) return;
  const mnemonic = openSecret(accountId, 'system_mnemonic', sys.mnemonic);
  const acc = db.prepare('SELECT * FROM accounts WHERE id = ?').get(accountId) as AccountRow;
  const gk = getGuardian(accountId);
  const insert = db.prepare(
    `INSERT INTO vault_addresses (address, account_id, slot, multisig_n, status, created_at) VALUES (?, ?, ?, ?, 'free', ?)`
  );
  const now = new Date().toISOString();
  db.transaction(() => {
    for (let s = acc.next_slot; s < acc.next_slot + batch; s++) {
      const info = deriveVaultAddress(mnemonic, s, 5, guardianHashFor(gk.guardian_seed_hex, accountId, s));
      insert.run(info.address, accountId, s, 5, now);
    }
    db.prepare('UPDATE accounts SET next_slot = ? WHERE id = ?').run(acc.next_slot + batch, accountId);
    if (!acc.receive_address) pinNextReceiveAddress(accountId);
  })();
}

export function seedSystemDirectory() {
  const existing = db.prepare('SELECT COUNT(*) AS c FROM accounts WHERE is_system = 1').get() as { c: number };
  if (existing.c === 0) {
    const presets = [
      { alias: 'satoshi.store.ar', name: 'Tienda Lightning Palermo', ln: 840_000, usdc: 1850, merchant: 1 },
      { alias: 'minero.privado.ar', name: 'Nodo Minero Privado Sur', ln: 300_000, usdc: 4200, merchant: 1 },
      { alias: 'sofia.qpay.ar', name: 'Sofía Mendizábal', ln: 210_000, usdc: 940, merchant: 0 },
      { alias: 'lucas.qpay.ar', name: 'Lucas Echeverría', ln: 155_000, usdc: 510, merchant: 0 },
    ];
    const now = new Date().toISOString();
    db.transaction(() => {
      for (const p of presets) {
        const id = `sys_${crypto.randomUUID()}`;
        const pq = generateUserPQKeys();
        const gpq = generateUserPQKeys();
        db.prepare(
          `INSERT INTO accounts (id, alias, display_name, lightning_sats, usdc_balance, ml_kem_public_key, ml_dsa_public_key,
             guardian_ml_kem_public_key, encrypted_vault_blob, auth_salt, auth_iter, auth_verifier, is_system, is_merchant, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'system-managed', '', 0, '', 1, ?, ?)`
        ).run(id, p.alias, p.name, p.ln, p.usdc, pq.mlKemPublicKeyB64, pq.mlDsaPublicKeyB64, gpq.mlKemPublicKeyB64, p.merchant, now);
        db.prepare(`INSERT INTO system_keys (account_id, mnemonic, ml_dsa_secret_key, ml_kem_secret_key) VALUES (?, ?, ?, ?)`).run(
          id,
          sealSecret(id, 'system_mnemonic', createBip39Mnemonic()),
          sealSecret(id, 'system_ml_dsa_sk', pq.mlDsaSecretKeyB64),
          sealSecret(id, 'system_ml_kem_sk', pq.mlKemSecretKeyB64)
        );
        insertGuardianKeys(id, crypto.randomBytes(32).toString('hex'), gpq.mlKemSecretKeyB64);
      }
    })();
  }
  const systems = db.prepare('SELECT id FROM accounts WHERE is_system = 1').all() as Array<{ id: string }>;
  for (const s of systems) topUpSystemAddresses(s.id);
}

export function getSystemAccount(alias: string): { account: AccountRow; keys: { ml_dsa_secret_key: string; ml_kem_secret_key: string } } | null {
  const account = db.prepare('SELECT * FROM accounts WHERE alias = ? AND is_system = 1').get(alias) as AccountRow | undefined;
  if (!account) return null;
  const raw = db.prepare('SELECT ml_dsa_secret_key, ml_kem_secret_key FROM system_keys WHERE account_id = ?').get(account.id) as {
    ml_dsa_secret_key: string;
    ml_kem_secret_key: string;
  };
  const keys = {
    ml_dsa_secret_key: openSecret(account.id, 'system_ml_dsa_sk', raw.ml_dsa_secret_key),
    ml_kem_secret_key: openSecret(account.id, 'system_ml_kem_sk', raw.ml_kem_secret_key),
  };
  return { account, keys };
}

export async function createInboundLightning(recipient: AccountRow, amount: number, memoText: string) {
  const sofia = getSystemAccount('sofia.qpay.ar');
  if (!sofia) return null;
  const timestamp = new Date().toISOString();
  const payload = {
    action: 'lightning_pay',
    alias: sofia.account.alias,
    recipientAlias: recipient.alias,
    asset: 'LN',
    amount,
    nonce: crypto.randomBytes(12).toString('hex'),
    ts: Date.now(),
  };
  const signature = signCanonicalPayload(payload, sofia.keys.ml_dsa_secret_key);
  const enc = await encapsulateMemo(memoText, recipient.ml_kem_public_key);
  db.transaction(() => {
    db.prepare(`UPDATE accounts SET lightning_sats = lightning_sats + ? WHERE id = ?`).run(amount, recipient.id);
    insertLedger({
      tx_type: 'inbound_crypto',
      sender_id: sofia.account.id,
      recipient_id: recipient.id,
      sender_alias: sofia.account.alias,
      recipient_alias: recipient.alias,
      asset: 'LN',
      amount,
      ml_dsa_signature: signature,
      sender_ml_dsa_public_key: sofia.account.ml_dsa_public_key,
      signed_payload_json: JSON.stringify(payload),
      ml_kem_ciphertext: enc.mlKemCiphertextB64,
      memo_iv: enc.ivB64,
      encrypted_memo: enc.encryptedMemoB64,
      created_at: timestamp,
    });
  })();
}

const LEDGER_COLUMNS = [
  'id', 'tx_type', 'sender_id', 'recipient_id', 'sender_alias', 'recipient_alias', 'asset', 'amount',
  'secondary_asset', 'secondary_amount', 'btc_usd_rate', 'btc_txid', 'btc_raw_hex', 'fee_sats',
  'co_signed_by_guardian', 'broadcast_mode', 'miner_tunnel_ciphertext', 'miner_tunnel_iv',
  'miner_tunnel_encrypted_tx', 'miner_pool_alias', 'miner_receipt_signature', 'miner_receipt_pubkey',
  'miner_receipt_payload_json', 'ml_dsa_signature', 'sender_ml_dsa_public_key', 'signed_payload_json',
  'ml_kem_ciphertext', 'memo_iv', 'encrypted_memo', 'created_at',
] as const;

export function insertLedger(row: Partial<LedgerRow> & Pick<LedgerRow, 'tx_type' | 'sender_id' | 'recipient_id' | 'sender_alias' | 'recipient_alias' | 'asset' | 'amount' | 'ml_dsa_signature' | 'sender_ml_dsa_public_key' | 'signed_payload_json'>): string {
  const full: Record<string, unknown> = {
    id: `tx_${crypto.randomUUID()}`,
    co_signed_by_guardian: 0,
    created_at: new Date().toISOString(),
    ...row,
  };
  const values = LEDGER_COLUMNS.map((c) => (full[c] === undefined ? null : full[c]));
  db.prepare(`INSERT INTO ledger (${LEDGER_COLUMNS.join(', ')}) VALUES (${LEDGER_COLUMNS.map(() => '?').join(', ')})`).run(
    ...values
  );
  return full.id as string;
}
